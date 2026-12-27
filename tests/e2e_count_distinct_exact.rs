//! Regression test:
//! `COUNT(DISTINCT x)` on `spans` must return the exact distinct count on the vectorized
//! fast path (matching `SELECT DISTINCT` row path and `uniqExact(x)`) even above the 512-item
//! HLL sparse limit, while `uniq(x)` continues using HLL++. It must also stay exact when a
//! matching spans MV with a `uniq` state exists, and across shards through the coordinator.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};
use trajectdb::query::executor::{execute_statement_with_ctx, QueryResult};
use trajectdb::query::parser::parse_query;
use trajectdb::server::http::spawn_server;

/// Run `sql` with the database's default query context and return the rows plus how many times
/// the vectorized span aggregation path answered it.
fn run_counted(db: &TrajectDb, sql: &str) -> (Vec<Vec<JsonValue>>, u64) {
    let qctx = db.default_query_ctx(None);
    let res = execute_statement_with_ctx(db, parse_query(sql).unwrap(), None, "", &qctx)
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    (res.rows, qctx.exec_stats.vectorized_span_aggs())
}

/// POST `sql` to the coordinator and return column `col` (position `col_idx`) of every row.
fn coord_column(addr: &str, sql: &str, col_idx: usize, col: &str) -> Vec<JsonValue> {
    let mut s = TcpStream::connect(addr).expect("connect coordinator");
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let body = format!(
        r#"{{"query":"{}"}}"#,
        sql.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    assert_eq!(code, 200, "{sql}: coordinator answered {head}: {resp}");
    let parsed = trajectdb::codec::json::parse(resp).unwrap();
    let rows = parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("{sql}: no rows in {resp}"));
    rows.iter()
        .map(|r| match r {
            JsonValue::Array(a) => a[col_idx].clone(),
            JsonValue::Object(m) => m[col].clone(),
            other => panic!("{sql}: unexpected row {other:?}"),
        })
        .collect()
}

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_e2e_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_count_distinct_exact_100k_vectorized_matches_row_path() {
    let dir = TempDir::new("100k");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.auto_cost_estimation = false;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    // The SELECT DISTINCT row-plan twins retain 200k row maps and reserve every distinct key.
    cfg.max_query_memory_bytes = 2 * 1024 * 1024 * 1024;
    let db = TrajectDb::open(cfg).unwrap();

    const K: usize = 100_000;
    let base: u64 = 1_760_000_000_000_000_000;
    let tid = TraceId::from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();

    // Ingest 200,000 spans (K=100,000 distinct session_ids, each appearing with name='a' and name='b')
    // across 4 flushed segments so cross-segment merges are exercised.
    let chunk = 25_000usize;
    for seg in 0..4usize {
        let start = seg * chunk;
        let end = start + chunk;
        let mut batch = Vec::with_capacity(chunk * 2);
        for i in start..end {
            let sess = format!("s{i:06}");
            for (ni, name) in ["a", "b"].into_iter().enumerate() {
                let id_num = ((i * 2 + ni) as u64) + 1;
                let ts = base + id_num * 10;
                batch.push(Span {
                    trace_id: tid,
                    span_id: SpanId(id_num.to_be_bytes()),
                    name: name.into(),
                    kind: SpanKind::Llm,
                    session_id: sess.clone(),
                    start_ns: ts,
                    end_ns: ts + 1_000,
                    ..Span::default()
                });
            }
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // 1. Ungrouped: vectorized fast path vs SELECT DISTINCT row path vs uniqExact
    let fast_all = db
        .query("SELECT count(DISTINCT session_id) AS c FROM spans")
        .unwrap();
    let row_all = db
        .query("SELECT DISTINCT count(DISTINCT session_id) AS c FROM spans")
        .unwrap();
    let uex_all = db
        .query("SELECT uniqExact(session_id) AS c FROM spans")
        .unwrap();
    assert_eq!(fast_all.rows, vec![vec![JsonValue::Int(K as i64)]], "vectorized COUNT(DISTINCT) must be exact {K}");
    assert_eq!(row_all.rows, fast_all.rows, "SELECT DISTINCT row path must match vectorized");
    assert_eq!(uex_all.rows, fast_all.rows, "uniqExact must match COUNT(DISTINCT)");

    // 2. GROUP BY name: each group has K = 100,000 distinct session_ids
    let fast_grp = db
        .query("SELECT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC")
        .unwrap();
    let row_grp = db
        .query("SELECT DISTINCT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC")
        .unwrap();
    assert_eq!(
        fast_grp.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(K as i64)],
            vec![JsonValue::String("b".into()), JsonValue::Int(K as i64)],
        ],
        "grouped vectorized COUNT(DISTINCT) must be exact {K} per group"
    );
    assert_eq!(row_grp.rows, fast_grp.rows);
    let uex_grp = db
        .query("SELECT name, uniqExact(session_id) AS c FROM spans GROUP BY name ORDER BY name ASC")
        .unwrap();
    assert_eq!(uex_grp.rows, fast_grp.rows, "grouped uniqExact must match COUNT(DISTINCT)");

    // 3. WHERE name = 'a'
    let fast_where = db
        .query("SELECT count(DISTINCT session_id) AS c FROM spans WHERE name = 'a'")
        .unwrap();
    let row_where = db
        .query("SELECT DISTINCT count(DISTINCT session_id) AS c FROM spans WHERE name = 'a'")
        .unwrap();
    assert_eq!(fast_where.rows, vec![vec![JsonValue::Int(K as i64)]]);
    assert_eq!(row_where.rows, fast_where.rows);
    let uex_where = db
        .query("SELECT uniqExact(session_id) AS c FROM spans WHERE name = 'a'")
        .unwrap();
    assert_eq!(uex_where.rows, fast_where.rows, "filtered uniqExact must match COUNT(DISTINCT)");

    // 4. Positive control: uniq(session_id) still runs via HLL++ (within 3% of K)
    let hll = db.query("SELECT uniq(session_id) AS c FROM spans").unwrap();
    let hll_val = hll.rows[0][0].as_i64().unwrap();
    assert!(
        (hll_val - K as i64).abs() < 3_000,
        "uniq() HLL estimate should be within ~3% of {K}, got {hll_val}"
    );

    // 4b. Path proof: each plain query above is answered by the vectorized span aggregation and
    // its SELECT DISTINCT twin is not, so the equalities above compare the two paths.
    for (fast_sql, row_sql) in [
        (
            "SELECT count(DISTINCT session_id) AS c FROM spans",
            "SELECT DISTINCT count(DISTINCT session_id) AS c FROM spans",
        ),
        (
            "SELECT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC",
            "SELECT DISTINCT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC",
        ),
        (
            "SELECT count(DISTINCT session_id) AS c FROM spans WHERE name = 'a'",
            "SELECT DISTINCT count(DISTINCT session_id) AS c FROM spans WHERE name = 'a'",
        ),
    ] {
        let (fast_rows, fast_vec) = run_counted(&db, fast_sql);
        let (row_rows, row_vec) = run_counted(&db, row_sql);
        assert!(
            fast_vec >= 1,
            "{fast_sql} must be answered by the vectorized span aggregation"
        );
        assert_eq!(row_vec, 0, "{row_sql} must not use the vectorized span aggregation");
        assert_eq!(fast_rows, row_rows, "{fast_sql} must match its SELECT DISTINCT twin");
    }

    // 5. Transparent MV rewrite must NOT silently downgrade COUNT(DISTINCT) to an MV HLL state!
    // This legacy `CREATE MATERIALIZED VIEW <name> AS SELECT` form is a snapshot MV, which the
    // transparent rewrite never reads; the rewrite itself is exercised by
    // `test_count_distinct_not_answered_from_mv_uniq_state` below.
    db.query("CREATE MATERIALIZED VIEW mv_sess_uniq AS SELECT name, uniq(session_id) AS u FROM spans GROUP BY name")
        .unwrap();
    let after_mv = db
        .query("SELECT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC")
        .unwrap();
    assert_eq!(
        after_mv.rows,
        vec![
            vec![JsonValue::String("a".into()), JsonValue::Int(K as i64)],
            vec![JsonValue::String("b".into()), JsonValue::Int(K as i64)],
        ],
        "COUNT(DISTINCT) with a matching uniq() MV present must remain exact {K}"
    );
}

fn llm_span(trace_id: TraceId, id_num: u64, name: &str, session_id: String) -> Span {
    let ts = 1_760_000_000_000_000_000u64 + id_num * 10;
    Span {
        trace_id,
        span_id: SpanId(id_num.to_be_bytes()),
        name: name.into(),
        kind: SpanKind::Llm,
        session_id,
        start_ns: ts,
        end_ns: ts + 1_000,
        ..Span::default()
    }
}

/// Exact distinct counts agree across flushed segments and the unflushed memtable on the
/// vectorized plan, its `SELECT DISTINCT` row-plan twin and `uniqExact`. Spans `1..=K` are named
/// `a` and `K+1..=2K` are named `b`; both halves cycle through the same `K` session_ids, and the
/// last part stays in the memtable. `K` is well past the 512 values an HLL sketch keeps exactly.
#[test]
fn test_exact_distinct_across_segments_and_memtable() {
    const K: u64 = 6_000;
    const PARTS: u64 = 6;
    const PER_PART: u64 = 2 * K / PARTS;
    let dir = TempDir::new("memtable");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.auto_cost_estimation = false;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();
    let tid = TraceId::from_hex("0102030405060708090a0b0c0d0e0f12").unwrap();
    for part in 0..PARTS {
        let batch = (part * PER_PART + 1..=(part + 1) * PER_PART)
            .map(|i| {
                let name = if i <= K { "a" } else { "b" };
                llm_span(tid, i, name, format!("s{:06}", (i - 1) % K))
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        if part + 1 < PARTS {
            db.flush().unwrap();
        }
    }

    let k = K as i64;
    let mut mismatches = Vec::new();
    for (select, rest, want) in [
        ("", "", vec![vec![JsonValue::Int(k)]]),
        (
            "name, ",
            " GROUP BY name ORDER BY name ASC",
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(k)],
                vec![JsonValue::String("b".into()), JsonValue::Int(k)],
            ],
        ),
        ("", " WHERE name = 'b'", vec![vec![JsonValue::Int(k)]]),
    ] {
        for (distinct, agg) in [
            ("", "count(DISTINCT session_id)"),
            ("DISTINCT ", "count(DISTINCT session_id)"),
            ("", "uniqExact(session_id)"),
            ("DISTINCT ", "uniqExact(session_id)"),
        ] {
            let sql = format!("SELECT {distinct}{select}{agg} AS c FROM spans{rest}");
            let rows = db.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows;
            if rows != want {
                mismatches.push((sql, rows));
            }
        }
    }
    assert!(mismatches.is_empty(), "{mismatches:?}");
}

/// Transparent MV rewrite never answers `COUNT(DISTINCT)` from an MV `uniq` state. The MV is an
/// incremental spans MV (`*State` aggregates, unconditional count) created before ingest, so it
/// covers every span and a grouped `uniq()` query is answered from it. Each group has 20,000
/// distinct values, above the 4,096 at which the MV `uniq` state becomes an approximate HLL.
#[test]
fn test_count_distinct_not_answered_from_mv_uniq_state() {
    let dir = TempDir::new("mv");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.auto_cost_estimation = false;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW mv_sess_uniq ENGINE = AggregatingMergeTree() ORDER BY name \
         AS SELECT name, countState() AS n, uniqState(session_id) AS u FROM spans GROUP BY name",
    )
    .unwrap();

    const K: usize = 20_000;
    let tid = TraceId::from_hex("0102030405060708090a0b0c0d0e0f11").unwrap();
    let mut batch = Vec::with_capacity(K * 2);
    for i in 0..K {
        for (ni, name) in ["a", "b"].into_iter().enumerate() {
            batch.push(llm_span(tid, (i * 2 + ni) as u64 + 1, name, format!("s{i:06}")));
        }
    }
    db.ingest_spans(batch).unwrap();

    let mv_used = |r: &QueryResult| {
        r.extra_json
            .as_ref()
            .and_then(|v| v.get("mv_rewrite"))
            .cloned()
    };

    // Positive control: the MV is a live rewrite candidate for this data.
    let uniq = db
        .query("SELECT name, uniq(session_id) AS u FROM spans GROUP BY name ORDER BY name ASC")
        .unwrap();
    assert_eq!(
        mv_used(&uniq),
        Some(JsonValue::String("mv_sess_uniq".into())),
        "grouped uniq() must be answered from the MV: {:?}",
        uniq.extra_json
    );
    assert_eq!(uniq.rows.len(), 2);

    let k = K as i64;
    for (sql, want) in [
        (
            "SELECT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC",
            vec![
                vec![JsonValue::String("a".into()), JsonValue::Int(k)],
                vec![JsonValue::String("b".into()), JsonValue::Int(k)],
            ],
        ),
        (
            "SELECT count(DISTINCT session_id) AS c FROM spans",
            vec![vec![JsonValue::Int(k)]],
        ),
    ] {
        let res = db.query(sql).unwrap();
        assert_eq!(
            mv_used(&res),
            None,
            "{sql} must not be answered from the MV uniq state"
        );
        assert_eq!(res.rows, want, "{sql} must be exact");
    }
}

/// Multi-shard `COUNT(DISTINCT)` merges exact distinct sets, not HLL sketches. Each shard holds
/// 6,000 distinct session_ids (an HLL sketch is exact only up to 512), and 2,000 of them are on
/// both shards, so only an exact union returns 10,000 (summing the shards would return 12,000).
#[test]
fn test_count_distinct_exact_across_two_shards() {
    const PER_SHARD: usize = 6_000;
    const OVERLAP: usize = 2_000;
    const UNION: i64 = (2 * PER_SHARD - OVERLAP) as i64;

    let dir = TempDir::new("dist");
    let mut ring = ConsistentHashRing::new(64);
    let mut _dbs = Vec::new();
    let mut _srvs = Vec::new();
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tdb-shard-{sid}");
        cfg.enable_query_cache = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        let tid = TraceId::new_random();
        let first = sid as usize * (PER_SHARD - OVERLAP);
        let mut batch = Vec::with_capacity(PER_SHARD * 2);
        for i in first..first + PER_SHARD {
            for (ni, name) in ["a", "b"].into_iter().enumerate() {
                let id_num = u64::from(sid) * 1_000_000 + (i * 2 + ni) as u64 + 1;
                batch.push(llm_span(tid, id_num, name, format!("s{i:06}")));
            }
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        _dbs.push(db);
        _srvs.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    for sql in [
        "SELECT count(DISTINCT session_id) AS c FROM spans",
        "SELECT uniqExact(session_id) AS c FROM spans",
        "SELECT count(DISTINCT session_id) AS c FROM spans WHERE name = 'a'",
    ] {
        let got: Vec<Option<i64>> = coord_column(&addr, sql, 0, "c")
            .iter()
            .map(JsonValue::as_i64)
            .collect();
        assert_eq!(got, vec![Some(UNION)], "{sql} must be the exact union across shards");
    }
    let grouped =
        "SELECT name, count(DISTINCT session_id) AS c FROM spans GROUP BY name ORDER BY name ASC";
    assert_eq!(
        coord_column(&addr, grouped, 0, "name"),
        vec![JsonValue::String("a".into()), JsonValue::String("b".into())],
        "{grouped}"
    );
    let got: Vec<Option<i64>> = coord_column(&addr, grouped, 1, "c")
        .iter()
        .map(JsonValue::as_i64)
        .collect();
    assert_eq!(got, vec![Some(UNION), Some(UNION)], "{grouped} must be exact per group");
    coord.stop();
}

/// Exact shard union and opt-in HLL in one coordinator query. Each shard holds 1,024 distinct
/// session_ids (above the 512-item HLL sparse limit) and 512 of them are on both shards, so
/// `COUNT(DISTINCT)` and `uniqExact` must return exactly 1,536 (summing the shards would return
/// 2,048), while `uniq` in the same SELECT stays an HLL estimate near 1,536.
#[test]
fn exact_shard_union_and_opt_in_hll() {
    const PER_SHARD: usize = 1_024;
    const OVERLAP: usize = 512;
    const UNION: i64 = (2 * PER_SHARD - OVERLAP) as i64;

    let dir = TempDir::new("union_hll");
    let mut ring = ConsistentHashRing::new(64);
    let mut _dbs = Vec::new();
    let mut _srvs = Vec::new();
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tdb-hll-shard-{sid}");
        cfg.enable_query_cache = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        let tid = TraceId::new_random();
        let first = sid as usize * (PER_SHARD - OVERLAP);
        let batch: Vec<Span> = (first..first + PER_SHARD)
            .map(|i| {
                let id_num = u64::from(sid) * 1_000_000 + i as u64 + 1;
                llm_span(tid, id_num, "a", format!("s{i:06}"))
            })
            .collect();
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        _dbs.push(db);
        _srvs.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    let sql = "SELECT count(DISTINCT session_id) AS c, uniqExact(session_id) AS e, \
               uniq(session_id) AS u FROM spans";
    for (col_idx, col) in [(0, "c"), (1, "e")] {
        let got: Vec<Option<i64>> = coord_column(&addr, sql, col_idx, col)
            .iter()
            .map(JsonValue::as_i64)
            .collect();
        assert_eq!(got, vec![Some(UNION)], "{sql}: {col} must be the exact union across shards");
    }
    let approx: Vec<Option<i64>> = coord_column(&addr, sql, 2, "u")
        .iter()
        .map(JsonValue::as_i64)
        .collect();
    assert_eq!(approx.len(), 1, "{sql}: one row expected, got {approx:?}");
    let u = approx[0].unwrap_or_else(|| panic!("{sql}: uniq returned no integer: {approx:?}"));
    assert!(
        (1_400..=1_650).contains(&u),
        "{sql}: uniq must stay an HLL estimate near {UNION}, got {u}"
    );
    coord.stop();
}

/// Two shards through the coordinator honor added-column `DEFAULT` values on `SELECT` filters
/// identically before and after `flush()`, summing each shard's matches.
#[test]
fn test_added_column_default_filter_across_two_shards() {
    let dir = TempDir::new("added_default_2shards");
    let mut ring = ConsistentHashRing::new(64);
    let mut dbs = Vec::new();
    let mut srvs = Vec::new();

    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tdb-def-shard-{sid}");
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        db.query("ALTER TABLE spans ADD COLUMN prompt_version LowCardinality(String) DEFAULT 'v1'")
            .unwrap();
        let tid = TraceId::new_random();
        let base_id = u64::from(sid) * 100 + 1;
        let s_none = llm_span(tid, base_id, "none", format!("s{sid}_0"));
        let mut s_v1 = llm_span(tid, base_id + 1, "v1", format!("s{sid}_1"));
        s_v1.attributes
            .insert("prompt_version".into(), JsonValue::String("v1".into()));
        let mut s_v2 = llm_span(tid, base_id + 2, "v2", format!("s{sid}_2"));
        s_v2.attributes
            .insert("prompt_version".into(), JsonValue::String("v2".into()));
        db.ingest_spans(vec![s_none, s_v1, s_v2]).unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        srvs.push(srv);
    }

    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    let case1_sums: &[(&str, i64)] = &[
        ("prompt_version = 'v1'", 4),
        ("prompt_version IN ('v1')", 4),
        ("prompt_version != 'v2'", 4),
        ("prompt_version LIKE 'v1%'", 4),
        ("NOT (prompt_version = 'v2')", 4),
        ("prompt_version NOT IN ('v2')", 4),
        ("prompt_version = 'v2'", 2),
        ("prompt_version IS NULL", 0),
        ("prompt_version IS NOT NULL", 6),
        ("prompt_version < 'v2'", 4),
        ("upper(prompt_version) = 'V1'", 4),
    ];

    for flushed in [false, true] {
        if flushed {
            for db in &dbs {
                db.flush().unwrap();
            }
        }
        for &(pred, expected) in case1_sums {
            let sql = format!("SELECT count() AS c FROM spans WHERE {pred}");
            let got: Vec<Option<i64>> = coord_column(&addr, &sql, 0, "c")
                .iter()
                .map(JsonValue::as_i64)
                .collect();
            assert_eq!(
                got,
                vec![Some(expected)],
                "2-shard coordinator flushed={flushed} sql={sql}"
            );
        }
    }

    coord.stop();
    for srv in srvs {
        srv.stop();
    }
}


/// Two shards through the coordinator honor added-column `DEFAULT` values on `GROUP BY`, `min`,
/// `count(DISTINCT ...)`, `SELECT DISTINCT`, and `LIMIT BY` before and after `flush()`, and a
/// mixed cluster where one shard has no default (matching v1.13.2) returns without error.
#[test]
fn test_added_column_default_case_8_values_across_two_shards() {
    let dir = TempDir::new("added_default_case8_2shards");
    let mut ring = ConsistentHashRing::new(64);
    let mut dbs = Vec::new();
    let mut srvs = Vec::new();

    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tdb-c8-shard-{sid}");
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        db.query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'a'")
            .unwrap();
        db.query("ALTER TABLE spans ADD COLUMN project_id String DEFAULT 'p1'")
            .unwrap();
        let tid = TraceId::new_random();
        let base_id = u64::from(sid) * 100 + 1;
        let s_none = llm_span(tid, base_id, "none", format!("s{sid}_0"));
        let mut s_set = llm_span(tid, base_id + 1, "staging", format!("s{sid}_1"));
        s_set
            .attributes
            .insert("environment".into(), JsonValue::String("staging".into()));
        s_set
            .attributes
            .insert("project_id".into(), JsonValue::String("p2".into()));
        db.ingest_spans(vec![s_none, s_set]).unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        srvs.push(srv);
    }

    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    for flushed in [false, true] {
        if flushed {
            for db in &dbs {
                db.flush().unwrap();
            }
        }
        let envs = coord_column(
            &addr,
            "SELECT environment, count() AS c FROM spans GROUP BY environment ORDER BY environment ASC",
            0,
            "environment",
        );
        let cnts: Vec<Option<i64>> = coord_column(
            &addr,
            "SELECT environment, count() AS c FROM spans GROUP BY environment ORDER BY environment ASC",
            1,
            "c",
        )
        .iter()
        .map(JsonValue::as_i64)
        .collect();
        assert_eq!(
            envs,
            vec![
                JsonValue::String("a".into()),
                JsonValue::String("staging".into()),
            ],
            "2-shard Case 8 GROUP BY environment keys flushed={flushed}"
        );
        assert_eq!(
            cnts,
            vec![Some(2), Some(2)],
            "2-shard Case 8 GROUP BY environment counts flushed={flushed}"
        );

        let min_env = coord_column(&addr, "SELECT min(environment) AS m FROM spans", 0, "m");
        assert_eq!(
            min_env,
            vec![JsonValue::String("a".into())],
            "2-shard Case 8 min(environment) flushed={flushed}"
        );

        let cd_env: Vec<Option<i64>> = coord_column(
            &addr,
            "SELECT count(DISTINCT environment) AS d FROM spans",
            0,
            "d",
        )
        .iter()
        .map(JsonValue::as_i64)
        .collect();
        assert_eq!(
            cd_env,
            vec![Some(2)],
            "2-shard Case 8 count(DISTINCT environment) flushed={flushed}"
        );

        let dist_proj = coord_column(
            &addr,
            "SELECT DISTINCT project_id FROM spans ORDER BY project_id ASC",
            0,
            "project_id",
        );
        assert_eq!(
            dist_proj,
            vec![
                JsonValue::String("p1".into()),
                JsonValue::String("p2".into()),
            ],
            "2-shard Case 8 SELECT DISTINCT project_id flushed={flushed}"
        );

        let lim_proj = coord_column(
            &addr,
            "SELECT project_id FROM spans ORDER BY project_id ASC LIMIT 1 BY project_id",
            0,
            "project_id",
        );
        assert_eq!(
            lim_proj,
            vec![
                JsonValue::String("p1".into()),
                JsonValue::String("p2".into()),
            ],
            "2-shard Case 8 LIMIT 1 BY project_id flushed={flushed}"
        );

        let raw_envs = coord_column(
            &addr,
            "SELECT attributes.environment AS raw_env, count() AS c FROM spans GROUP BY attributes.environment",
            0,
            "raw_env",
        );
        assert!(
            raw_envs.iter().any(|v| matches!(v, JsonValue::Null)),
            "2-shard Case 8 GROUP BY attributes.environment keeps NULL flushed={flushed}: {raw_envs:?}"
        );
    }

    coord.stop();
    for srv in srvs {
        srv.stop();
    }

    // Mixed-version behavior check: shard 0 returns defaulted `'a'` while shard 1 (no default,
    // matching v1.13.2 shard responses) returns NULL for missing rows; coordinator merges cleanly.
    let dir_mix = TempDir::new("added_default_mixed_2shards");
    let mut ring_mix = ConsistentHashRing::new(64);
    let mut srvs_mix = Vec::new();
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir_mix.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tdb-mix-shard-{sid}");
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        if sid == 0 {
            db.query("ALTER TABLE spans ADD COLUMN environment String DEFAULT 'a'")
                .unwrap();
        }
        let tid = TraceId::new_random();
        let base_id = u64::from(sid) * 100 + 1;
        let s_none = llm_span(tid, base_id, "none", format!("m{sid}_0"));
        let mut s_set = llm_span(tid, base_id + 1, "staging", format!("m{sid}_1"));
        s_set
            .attributes
            .insert("environment".into(), JsonValue::String("staging".into()));
        db.ingest_spans(vec![s_none, s_set]).unwrap();
        db.flush().unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring_mix.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        srvs_mix.push(srv);
    }
    let coord_mix =
        spawn_coordinator_with_config(ring_mix, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr_mix = coord_mix.addr.to_string();
    let mix_cnts: Vec<i64> = coord_column(
        &addr_mix,
        "SELECT environment, count() AS c FROM spans GROUP BY environment",
        1,
        "c",
    )
    .iter()
    .map(|v| v.as_i64().unwrap())
    .collect();
    assert_eq!(
        mix_cnts.iter().sum::<i64>(),
        4,
        "mixed-shard GROUP BY environment must succeed without error and sum all 4 spans"
    );
    let mix_min = coord_column(&addr_mix, "SELECT min(environment) AS m FROM spans", 0, "m");
    assert_eq!(mix_min, vec![JsonValue::String("a".into())]);
    coord_mix.stop();
    for srv in srvs_mix {
        srv.stop();
    }
}

#[test]
fn test_select_added_column_org_and_parent_two_shards() {
    let dir = TempDir::new("added_org_parent_2shards");
    let mut ring = ConsistentHashRing::new(64);
    let mut dbs = Vec::new();
    let mut srvs = Vec::new();

    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.node_id = format!("tdb-orgpar-shard-{sid}");
        cfg.enable_query_cache = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).unwrap());
        db.query("ALTER TABLE spans ADD COLUMN organization_id String DEFAULT 'org_def'")
            .unwrap();
        db.query("ALTER TABLE spans ADD COLUMN parent_id String")
            .unwrap();

        let tid = TraceId::new_random();
        let base_id = u64::from(sid) * 100 + 1;
        let s_none = llm_span(tid, base_id, "none", format!("s{sid}_0"));
        let mut s_set = llm_span(tid, base_id + 1, "set", format!("s{sid}_1"));
        s_set
            .attributes
            .insert("organization_id".into(), JsonValue::String("org_set".into()));
        s_set
            .attributes
            .insert("parent_id".into(), JsonValue::String(format!("par_{sid}")));
        db.ingest_spans(vec![s_none, s_set]).unwrap();

        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        srvs.push(srv);
    }

    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    for flushed in [false, true] {
        if flushed {
            for db in &dbs {
                db.flush().unwrap();
            }
        }
        let coord_cnt = |sql: &str| {
            coord_column(&addr, sql, 0, "c")
                .first()
                .and_then(JsonValue::as_i64)
                .unwrap_or(-1)
        };
        assert_eq!(
            coord_cnt("SELECT count() AS c FROM spans WHERE organization_id = 'org_def'"),
            2,
            "2-shard organization_id = org_def flushed={flushed}"
        );
        assert_eq!(
            coord_cnt("SELECT count() AS c FROM spans WHERE organization_id IS NULL"),
            0,
            "2-shard organization_id IS NULL flushed={flushed}"
        );
        assert_eq!(
            coord_cnt("SELECT count() AS c FROM spans WHERE parent_id IS NULL"),
            2,
            "2-shard parent_id IS NULL (no default) flushed={flushed}"
        );
        assert_eq!(
            coord_cnt("SELECT count() AS c FROM spans WHERE parent_id IS NOT NULL"),
            2,
            "2-shard parent_id IS NOT NULL (no default) flushed={flushed}"
        );

        let org_keys = coord_column(
            &addr,
            "SELECT organization_id, count() AS c FROM spans GROUP BY organization_id ORDER BY organization_id ASC",
            0,
            "organization_id",
        );
        let org_cnts: Vec<Option<i64>> = coord_column(
            &addr,
            "SELECT organization_id, count() AS c FROM spans GROUP BY organization_id ORDER BY organization_id ASC",
            1,
            "c",
        )
        .iter()
        .map(JsonValue::as_i64)
        .collect();
        assert_eq!(
            org_keys,
            vec![
                JsonValue::String("org_def".into()),
                JsonValue::String("org_set".into()),
            ],
            "2-shard GROUP BY organization_id keys flushed={flushed}"
        );
        assert_eq!(org_cnts, vec![Some(2), Some(2)]);

        let cd_org: Vec<Option<i64>> = coord_column(
            &addr,
            "SELECT count(DISTINCT organization_id) AS d FROM spans",
            0,
            "d",
        )
        .iter()
        .map(JsonValue::as_i64)
        .collect();
        assert_eq!(cd_org, vec![Some(2)]);

        let cd_par: Vec<Option<i64>> = coord_column(
            &addr,
            "SELECT count(DISTINCT parent_id) AS d FROM spans",
            0,
            "d",
        )
        .iter()
        .map(JsonValue::as_i64)
        .collect();
        assert_eq!(cd_par, vec![Some(2)]);

        let dist_org = coord_column(
            &addr,
            "SELECT DISTINCT organization_id FROM spans ORDER BY organization_id ASC",
            0,
            "organization_id",
        );
        assert_eq!(
            dist_org,
            vec![
                JsonValue::String("org_def".into()),
                JsonValue::String("org_set".into()),
            ]
        );

        let lim_org = coord_column(
            &addr,
            "SELECT organization_id FROM spans ORDER BY organization_id ASC LIMIT 1 BY organization_id",
            0,
            "organization_id",
        );
        assert_eq!(
            lim_org,
            vec![
                JsonValue::String("org_def".into()),
                JsonValue::String("org_set".into()),
            ]
        );

        let raw_orgs = coord_column(
            &addr,
            "SELECT attributes.organization_id AS raw_org, count() AS c FROM spans GROUP BY attributes.organization_id",
            0,
            "raw_org",
        );
        assert!(
            raw_orgs.iter().any(|v| matches!(v, JsonValue::Null)),
            "2-shard GROUP BY attributes.organization_id keeps NULL flushed={flushed}: {raw_orgs:?}"
        );
    }

    coord.stop();
    for srv in srvs {
        srv.stop();
    }
}
