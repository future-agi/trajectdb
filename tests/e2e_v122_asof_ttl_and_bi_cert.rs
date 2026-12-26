//! E2E v122 — First-Class SQL `ASOF JOIN` / `ASOF LEFT JOIN`, Enforced Custom-Table `.ctseg` `TTL`
//! Eviction, and hand-written PGwire Simple Query catalog smoke tests.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::{DbConfig, TrajectDb};

static V122_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = V122_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "trajectdb_v122_{tag}_{}_{id}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Test 1: First-Class SQL `ASOF JOIN` & `ASOF LEFT JOIN` (`>=`, `>`, `<=`, `<`, ISO TS, NULLs)
// ═════════════════════════════════════════════════════════════════════════════════════════════
#[test]
fn asof_join_and_asof_left_join_exact_semantics() {
    let dir = TempDir::new("asof");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE TABLE trades (sym String, ts Int64, qty Int64) ENGINE = MergeTree ORDER BY (sym, ts)",
    )
    .unwrap();
    db.query(
        "CREATE TABLE quotes (sym String, ts Int64, bid Float64) ENGINE = MergeTree ORDER BY (sym, ts)",
    )
    .unwrap();

    db.query(
        "INSERT INTO trades (sym, ts, qty) VALUES \
         ('AAPL', 100, 10), \
         ('AAPL', 105, 20), \
         ('AAPL', 120, 30), \
         ('AAPL', 90, 5), \
         ('MSFT', 200, 15), \
         ('NVDA', 150, 7)",
    )
    .unwrap();
    db.query(
        "INSERT INTO quotes (sym, ts, bid) VALUES \
         ('AAPL', 95, 180.0), \
         ('AAPL', 100, 181.0), \
         ('AAPL', 110, 182.5), \
         ('MSFT', 180, 410.0), \
         ('MSFT', 210, 415.0)",
    )
    .unwrap();

    // 1. Standard `ASOF JOIN` (`t.ts >= q.ts` -> closest preceding or equal quote!)
    // - AAPL@90: no quote <= 90 -> dropped by inner ASOF JOIN
    // - AAPL@100: matches 100 -> bid=181.0
    // - AAPL@105: matches 100 -> bid=181.0
    // - AAPL@120: matches 110 -> bid=182.5
    // - MSFT@200: matches 180 -> bid=410.0
    // - NVDA@150: no quote -> dropped
    let res_ge = db
        .query(
            "SELECT t.sym, t.ts, q.ts AS qts, q.bid \
             FROM trades t ASOF JOIN quotes q ON t.sym = q.sym AND t.ts >= q.ts \
             ORDER BY t.sym ASC, t.ts ASC",
        )
        .unwrap();
    assert_eq!(
        res_ge.rows,
        vec![
            vec![
                JsonValue::String("AAPL".into()),
                JsonValue::Int(100),
                JsonValue::Int(100),
                JsonValue::Float(181.0)
            ],
            vec![
                JsonValue::String("AAPL".into()),
                JsonValue::Int(105),
                JsonValue::Int(100),
                JsonValue::Float(181.0)
            ],
            vec![
                JsonValue::String("AAPL".into()),
                JsonValue::Int(120),
                JsonValue::Int(110),
                JsonValue::Float(182.5)
            ],
            vec![
                JsonValue::String("MSFT".into()),
                JsonValue::Int(200),
                JsonValue::Int(180),
                JsonValue::Float(410.0)
            ],
        ]
    );

    // 2. `ASOF LEFT JOIN` (`t.ts > q.ts` strict strictly-earlier + NULL-padded unmatched rows!)
    // - AAPL@90 -> NULL
    // - AAPL@100 -> matches 95 (180.0, NOT 100!)
    // - AAPL@105 -> matches 100 (181.0)
    // - AAPL@120 -> matches 110 (182.5)
    // - MSFT@200 -> matches 180 (410.0)
    // - NVDA@150 -> NULL
    let res_left_gt = db
        .query(
            "SELECT t.sym, t.ts, q.bid \
             FROM trades t ASOF LEFT JOIN quotes q ON t.sym = q.sym AND t.ts > q.ts \
             ORDER BY t.sym ASC, t.ts ASC",
        )
        .unwrap();
    assert_eq!(res_left_gt.rows.len(), 6);
    assert_eq!(res_left_gt.rows[0], vec![JsonValue::String("AAPL".into()), JsonValue::Int(90), JsonValue::Null]);
    assert_eq!(res_left_gt.rows[1], vec![JsonValue::String("AAPL".into()), JsonValue::Int(100), JsonValue::Float(180.0)]);
    assert_eq!(res_left_gt.rows[5], vec![JsonValue::String("NVDA".into()), JsonValue::Int(150), JsonValue::Null]);

    // 3. Forward `ASOF JOIN` (`t.ts <= q.ts` -> closest following quote!)
    // - AAPL@90 -> 95 (180.0)
    // - AAPL@100 -> 100 (181.0)
    // - AAPL@105 -> 110 (182.5)
    // - MSFT@200 -> 210 (415.0)
    let res_le = db
        .query(
            "SELECT t.sym, t.ts, q.ts AS qts, q.bid \
             FROM trades t LEFT ASOF JOIN quotes q ON t.sym = q.sym AND t.ts <= q.ts \
             ORDER BY t.sym ASC, t.ts ASC",
        )
        .unwrap();
    assert_eq!(res_le.rows.len(), 6);
    assert_eq!(res_le.rows[0][3], JsonValue::Float(180.0)); // AAPL@90 -> 95
    assert_eq!(res_le.rows[2][3], JsonValue::Float(182.5)); // AAPL@105 -> 110
    assert_eq!(res_le.rows[3][3], JsonValue::Null);         // AAPL@120 -> no quote >= 120
    assert_eq!(res_le.rows[4][3], JsonValue::Float(415.0)); // MSFT@200 -> 210

    // 4. Reversed predicate order (`q.ts <= t.ts`) + ISO-8601 timestamp ASOF JOIN!
    db.query("CREATE TABLE events_ts (k String, ts String) ENGINE = MergeTree")
        .unwrap();
    db.query("CREATE TABLE rates_ts (k String, ts String, rate Float64) ENGINE = MergeTree")
        .unwrap();
    db.query(
        "INSERT INTO events_ts (k, ts) VALUES \
         ('USD', '2026-06-15T12:30:00Z'), ('USD', '2026-06-15T14:00:00Z')",
    )
    .unwrap();
    db.query(
        "INSERT INTO rates_ts (k, ts, rate) VALUES \
         ('USD', '2026-06-15T12:00:00Z', 1.08), ('USD', '2026-06-15T13:00:00Z', 1.09)",
    )
    .unwrap();
    let res_iso = db
        .query(
            "SELECT e.ts, r.rate FROM events_ts e ASOF JOIN rates_ts r \
             ON e.k = r.k AND r.ts <= e.ts ORDER BY e.ts ASC",
        )
        .unwrap();
    assert_eq!(
        res_iso.rows,
        vec![
            vec![JsonValue::String("2026-06-15T12:30:00Z".into()), JsonValue::Float(1.08)],
            vec![JsonValue::String("2026-06-15T14:00:00Z".into()), JsonValue::Float(1.09)],
        ]
    );
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Test 2: REAL Enforced Custom-Table `.ctseg` `TTL` Eviction on Compaction (`OPTIMIZE TABLE`)
// ═════════════════════════════════════════════════════════════════════════════════════════════
#[test]
fn custom_table_ttl_eviction_enforced_on_compaction() {
    let dir = TempDir::new("ttl_enforce");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE TABLE ttl_logs (id Int64, ts Int64, msg String) \
         ENGINE = MergeTree ORDER BY id TTL ts + INTERVAL 1 DAY DELETE",
    )
    .unwrap();

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old_ts = now_s - 5 * 86_400; // 5 days ago -> EXPIRED!
    let fresh_ts = now_s - 60;       // 60 seconds ago -> LIVE!

    db.query(&format!(
        "INSERT INTO ttl_logs (id, ts, msg) VALUES \
         (1, {old_ts}, 'expired_1'), \
         (2, {old_ts}, 'expired_2'), \
         (3, {fresh_ts}, 'live_1'), \
         (4, {fresh_ts}, 'live_2')"
    ))
    .unwrap();

    // Before compaction: all 4 rows present
    let pre = db.query("SELECT COUNT(*) FROM ttl_logs").unwrap();
    assert_eq!(pre.rows[0][0], JsonValue::Int(4));

    // Trigger `OPTIMIZE TABLE ttl_logs FINAL` -> enforces TTL eviction!
    db.query("OPTIMIZE TABLE ttl_logs FINAL").unwrap();

    let post = db
        .query("SELECT id, msg FROM ttl_logs ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        post.rows,
        vec![
            vec![JsonValue::Int(3), JsonValue::String("live_1".into())],
            vec![JsonValue::Int(4), JsonValue::String("live_2".into())],
        ],
        "TTL compaction must evict the 2 expired rows and keep the 2 live rows"
    );

    // Also test `ALTER TABLE ... MODIFY TTL` with ISO-8601 DateTime string column!
    db.query(
        "CREATE TABLE ttl_iso (id Int64, created_at String) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO ttl_iso (id, created_at) VALUES \
         (1, '2020-01-01T00:00:00Z'), \
         (2, '2099-01-01T00:00:00Z')",
    )
    .unwrap();
    db.query("ALTER TABLE ttl_iso MODIFY TTL created_at + INTERVAL 30 DAY")
        .unwrap();
    let rep = db.custom_tables().compact_table("ttl_iso").unwrap();
    assert_eq!(rep.rows_before, 2);
    assert_eq!(rep.rows_after, 1);
    assert_eq!(rep.tombstones_purged, 1);
    let post_iso = db.query("SELECT id FROM ttl_iso").unwrap();
    assert_eq!(post_iso.rows, vec![vec![JsonValue::Int(2)]]);
}

// ═════════════════════════════════════════════════════════════════════════════════════════════
// Test 3. PGwire catalog smoke checks over an unauthenticated local connection
// ═════════════════════════════════════════════════════════════════════════════════════════════
fn pg_send_startup(stream: &mut TcpStream) {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes()); // Protocol 3.0
    body.extend_from_slice(b"user\0default\0database\0default\0\0");
    let len = (body.len() + 4) as u32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
    // Drain until ReadyForQuery ('Z')
    pg_read_until_ready(stream);
}

fn pg_read_until_ready(stream: &mut TcpStream) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).expect("read pg msg hdr");
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len.saturating_sub(4)];
        if !payload.is_empty() {
            stream.read_exact(&mut payload).expect("read pg payload");
        }
        msgs.push((tag, payload));
        if tag == b'Z' {
            break;
        }
    }
    msgs
}

fn pg_simple_query(stream: &mut TcpStream, sql: &str) -> (bool, usize) {
    let mut payload = sql.as_bytes().to_vec();
    payload.push(0);
    let len = (payload.len() + 4) as u32;
    stream.write_all(b"Q").unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&payload).unwrap();
    stream.flush().unwrap();
    let msgs = pg_read_until_ready(stream);
    let has_err = msgs.iter().any(|(t, _)| *t == b'E');
    let data_rows = msgs.iter().filter(|(t, _)| *t == b'D').count();
    (!has_err, data_rows)
}

#[test]
fn pgwire_catalog_simple_query_smoke() {
    let dir = TempDir::new("bi_pgwire");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query("CREATE TABLE bi_orders (id Int64, region String, amount Float64) ENGINE = MergeTree")
        .unwrap();
    db.query("INSERT INTO bi_orders (id, region, amount) VALUES (1, 'us', 99.5)")
        .unwrap();

    let pg = spawn_pgwire_server(db, "127.0.0.1:0").expect("spawn pgwire");
    let mut stream = TcpStream::connect(&pg.addr).expect("connect pgwire");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    pg_send_startup(&mut stream);

    // These 13 hand-written Simple Query messages exercise catalog discovery.
    // Each must return no ErrorResponse and at least one row. This does not
    // exercise a particular BI client, extended queries, metadata types or values.
    let bi_queries = [
        ("SELECT version()", true),
        ("SELECT current_database()", true),
        ("SELECT current_schema()", true),
        ("SELECT current_user", true),
        ("SELECT table_schema, table_name, table_type FROM information_schema.tables", true),
        ("SELECT table_name, column_name, data_type FROM information_schema.columns WHERE table_name = 'bi_orders'", true),
        ("SELECT schema_name FROM information_schema.schemata", true),
        ("SELECT nspname FROM pg_catalog.pg_namespace", true),
        ("SELECT relname, relkind FROM pg_catalog.pg_class", true),
        ("SELECT typname, oid FROM pg_catalog.pg_type", true),
        ("SELECT name, setting FROM pg_catalog.pg_settings", true),
        ("SELECT datname FROM pg_catalog.pg_database", true),
        ("SELECT region, SUM(amount) FROM bi_orders GROUP BY region", true),
    ];
    for (sql, expect_rows) in bi_queries {
        let (ok, rows) = pg_simple_query(&mut stream, sql);
        assert!(ok, "PGwire catalog smoke query failed: {sql}");
        if expect_rows {
            assert!(rows >= 1, "PGwire catalog smoke query returned 0 rows: {sql}");
        }
    }
    drop(stream);
    drop(pg);
}

#[test]
fn eval_lsm_cold_trace_and_top_created_respect_query_deadline() {
    use std::time::Instant;
    use trajectdb::error::DbError;
    use trajectdb::model::eval::{EvalScore, ScoreSource};
    use trajectdb::model::ids::TraceId;
    use trajectdb::query::executor::QueryExecutionContext;
    use trajectdb::storage::eval_lsm::{EvalLsmStore, EvalScoreFilter, EvalScoreGroupBy};

    let dir = TempDir::new("eval_lsm_cold_deadline");
    let tid = TraceId([0x42; 16]);
    {
        let mut lsm = EvalLsmStore::open(&dir.0, 64 * 1024 * 1024).unwrap();
        for i in 0..20u64 {
            let sc = EvalScore {
                score_id: format!("sc_{i:03}"),
                trace_id: if i < 10 { tid } else { TraceId([0x43; 16]) },
                span_id: None,
                name: "quality".into(),
                value_num: Some((i as f64) / 20.0),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "ok".into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
                version_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
            };
            lsm.put_score(&sc).unwrap();
            if i == 9 || i == 19 {
                lsm.flush().unwrap();
            }
        }
    }

    // Reopen so `hot_score_cache` is guaranteed cold and all entries live in flushed SSTs.
    let lsm = EvalLsmStore::open(&dir.0, 64 * 1024 * 1024).unwrap();
    let trace_filter = EvalScoreFilter {
        trace_id: Some(tid),
        ..EvalScoreFilter::default()
    };
    let top_filter = EvalScoreFilter {
        desc_created_at: true,
        limit: Some(5),
        ..EvalScoreFilter::default()
    };

    // Positive controls without a deadline succeed on both cold fast paths and aggregation.
    let ok_trace = lsm.query_scores_filtered_until(&trace_filter, None).unwrap();
    assert_eq!(ok_trace.len(), 10, "cold trace lookup positive control");
    let ok_top = lsm.query_scores_filtered_until(&top_filter, None).unwrap();
    assert_eq!(ok_top.len(), 5, "cold top-by-created lookup positive control");
    let ok_agg = lsm
        .aggregate_scores_filtered_until(&trace_filter, EvalScoreGroupBy::Name, None)
        .unwrap();
    assert_eq!(ok_agg.len(), 1, "cold trace aggregation positive control");

    // Reopen again to ensure the hot score cache remains cold before testing expired deadlines.
    drop(lsm);
    let lsm_cold = EvalLsmStore::open(&dir.0, 64 * 1024 * 1024).unwrap();
    let expired = Some(Instant::now() - Duration::from_secs(1));

    let err_trace = lsm_cold.query_scores_filtered_until(&trace_filter, expired);
    assert!(
        matches!(err_trace, Err(DbError::Timeout(_))),
        "cold trace lookup with expired deadline must return Timeout, got {err_trace:?}"
    );
    let err_top = lsm_cold.query_scores_filtered_until(&top_filter, expired);
    assert!(
        matches!(err_top, Err(DbError::Timeout(_))),
        "cold top-by-created lookup with expired deadline must return Timeout, got {err_top:?}"
    );
    let err_agg =
        lsm_cold.aggregate_scores_filtered_until(&trace_filter, EvalScoreGroupBy::Name, expired);
    assert!(
        matches!(err_agg, Err(DbError::Timeout(_))),
        "cold trace aggregation with expired deadline must return Timeout, got {err_agg:?}"
    );
    drop(lsm_cold);

    // SQL layer: verify query_with_ctx forwards the query deadline into EvalLsmStore paths.
    let sql_dir = TempDir::new("eval_lsm_sql_deadline");
    {
        let db = TrajectDb::open(DbConfig::new(&sql_dir.0)).unwrap();
        for i in 0..8u64 {
            db.put_score(EvalScore {
                score_id: format!("sql_sc_{i:03}"),
                trace_id: tid,
                span_id: None,
                name: "quality".into(),
                value_num: Some(0.5),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: "ok".into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
                version_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
            })
            .unwrap();
        }
        db.flush().unwrap();
    }
    let db = TrajectDb::open(DbConfig::new(&sql_dir.0)).unwrap();
    let expired_ctx = QueryExecutionContext {
        deadline: Some(Instant::now() - Duration::from_secs(1)),
        ..QueryExecutionContext::default()
    };
    let sql_trace = format!(
        "SELECT score_id FROM scores WHERE trace_id = '{}'",
        tid.to_hex()
    );
    let sql_top = "SELECT score_id FROM scores ORDER BY created_at DESC LIMIT 3";
    let sql_agg = format!(
        "SELECT name, COUNT(*) FROM scores WHERE trace_id = '{}' GROUP BY name",
        tid.to_hex()
    );
    assert_eq!(db.query(&sql_trace).unwrap().rows.len(), 8);
    assert_eq!(db.query(sql_top).unwrap().rows.len(), 3);
    assert_eq!(db.query(&sql_agg).unwrap().rows.len(), 1);
    for sql in [sql_trace.as_str(), sql_top, sql_agg.as_str()] {
        let stmt = trajectdb::query::parser::parse_query(sql).unwrap();
        let res = trajectdb::query::executor::execute_statement_with_ctx(
            &db,
            stmt,
            None,
            "default",
            &expired_ctx,
        );
        assert!(
            matches!(res, Err(DbError::Timeout(_))),
            "SQL score query with expired deadline must return Timeout for `{sql}`, got {res:?}"
        );
    }

    // Human annotations: verify GET /api/v1/annotations and list_annotations_by_str_with_filter_until
    // honor max_query_ms / query deadlines across both SQL lookup and per-trace cold reads.
    let ann_dir = TempDir::new("eval_lsm_annotations_deadline");
    {
        let ann_db = TrajectDb::open(DbConfig::new(&ann_dir.0)).unwrap();
        for i in 0..5u64 {
            ann_db
                .put_score(EvalScore {
                    score_id: format!("ann_{i:03}"),
                    trace_id: tid,
                    span_id: None,
                    name: "review".into(),
                    value_num: Some(1.0),
                    value_bool: None,
                    value_cat: Some("pass".into()),
                    source: ScoreSource::Human,
                    evaluator_version: "alice".into(),
                    rationale: "verified".into(),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    created_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
                    version_ns: 1_700_000_000_000_000_000 + i * 1_000_000,
                })
                .unwrap();
        }
        ann_db.flush().unwrap();
    }
    {
        // Positive control with default 30 s deadline succeeds over HTTP GET /api/v1/annotations.
        let ann_db = TrajectDb::open(DbConfig::new(&ann_dir.0)).unwrap();
        let ok_resp = trajectdb::server::routes::handle_request(
            &ann_db,
            &trajectdb::server::http::HttpRequest {
                method: "GET".into(),
                path: "/api/v1/annotations".into(),
                query: format!("trace_id={}&limit=10", tid.to_hex()),
                headers: std::collections::HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(
            ok_resp.status,
            200,
            "GET /api/v1/annotations positive control failed: {}",
            String::from_utf8_lossy(&ok_resp.body)
        );
        let ok_list = trajectdb::codec::json::parse(
            std::str::from_utf8(&ok_resp.body).unwrap(),
        )
        .unwrap();
        assert_eq!(ok_list.as_array().map(<[_]>::len), Some(5));

        // Explicit expired deadline returns DbError::Timeout on list_annotations_by_str_with_filter_until.
        let err_ann = ann_db.list_annotations_by_str_with_filter_until(
            Some(&tid.to_hex()),
            Some("alice"),
            10,
            None,
            None,
            Some(Instant::now() - Duration::from_secs(1)),
        );
        assert!(
            matches!(err_ann, Err(DbError::Timeout(_))),
            "list_annotations_by_str_with_filter_until with expired deadline must return Timeout, got {err_ann:?}"
        );
    }
    {
        // Configured max_query_ms = Some(0) causes GET /api/v1/annotations to return HTTP 504 Timeout.
        let mut cfg_timeout = DbConfig::new(&ann_dir.0);
        cfg_timeout.max_query_ms = Some(0);
        let ann_db_timeout = TrajectDb::open(cfg_timeout).unwrap();
        let timeout_resp = trajectdb::server::routes::handle_request(
            &ann_db_timeout,
            &trajectdb::server::http::HttpRequest {
                method: "GET".into(),
                path: "/api/v1/annotations".into(),
                query: format!("trace_id={}&limit=10", tid.to_hex()),
                headers: std::collections::HashMap::new(),
                body: Vec::new(),
            },
        );
        assert_eq!(
            timeout_resp.status,
            504,
            "GET /api/v1/annotations with expired max_query_ms must return HTTP 504, got {} ({})",
            timeout_resp.status,
            String::from_utf8_lossy(&timeout_resp.body)
        );
    }
}
