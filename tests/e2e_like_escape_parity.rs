//! E2E verification:
//! `LIKE` / `ILIKE` / `NOT LIKE` / `NOT ILIKE` with `ESCAPE '<c>'` across:
//! - Custom MergeTree table (flushed)
//! - Flushed spans `name` (vectorized columnar path with trigram/FST)
//! - Flushed spans `attributes->'k'`
//! - Cluster coordinator `FROM (SELECT name FROM spans)` derived-table path vs single node.
//! - Unflushed and flushed rows (rows and `count(*)`), escape letters under `ILIKE`, non-ASCII
//!   escapes, two-shard coordinator direct, derived and `HAVING` queries.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_e2e_{prefix}_{}_{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn query_strings(db: &TrajectDb, sql: &str) -> Vec<String> {
    let mut out: Vec<String> = db
        .query(sql)
        .unwrap_or_else(|e| panic!("SQL `{sql}` failed: {e}"))
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    out.sort();
    out
}

fn post_coord_rows(addr: &str, sql: &str) -> Vec<JsonValue> {
    let mut obj = std::collections::BTreeMap::new();
    obj.insert("sql".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(obj).to_canonical_string();
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let body_part = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    let jv = json::parse(body_part)
        .unwrap_or_else(|e| panic!("invalid JSON from coord for `{sql}`: {e} ({resp})"));
    jv.get("rows")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("missing rows for `{sql}`: {body_part}"))
        .to_vec()
}

fn post_coord_query(addr: &str, sql: &str) -> Vec<String> {
    let mut out: Vec<String> = post_coord_rows(addr, sql)
        .iter()
        .map(|r| {
            r.as_object()
                .and_then(|m| m.values().next())
                .or_else(|| r.as_array().and_then(|a| a.first()))
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string()
        })
        .collect();
    out.sort();
    out
}

#[test]
fn like_escape_and_coordinator_single_node_parity() {
    let g = DirGuard(temp_dir("parity"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Fixture rows: `100%`, `100\x`, `a_b`, `axb`
    let fixtures = ["100%", r"100\x", "a_b", "axb"];

    // 1. Custom MergeTree table (flushed)
    db.query("CREATE TABLE t (s String) ENGINE = MergeTree ORDER BY s")
        .unwrap();
    for val in &fixtures {
        let escaped = val.replace('\'', "''");
        db.query(&format!("INSERT INTO t VALUES ('{escaped}')"))
            .unwrap();
    }
    db.custom_tables().flush_table("t").unwrap();

    // 2. Flushed spans `name` (vectorized columnar + trigram/FST) and `attributes->'k'`
    for (i, val) in fixtures.iter().enumerate() {
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: (*val).into(),
            start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000,
            end_ns: 1_700_000_000_001_000_000 + (i as u64) * 1_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("k".into(), JsonValue::String((*val).into()));
        db.ingest_span(sp).unwrap();
    }
    db.flush().unwrap();

    // Verify ESCAPE '#' across custom table, spans.name, and spans attributes->'k'
    for (label, sel_prefix, col_expr) in [
        ("custom_table", "SELECT s FROM t WHERE", "s"),
        ("spans.name", "SELECT name FROM spans WHERE", "name"),
        (
            "spans.attrs",
            "SELECT attributes->'k' FROM spans WHERE",
            "attributes->'k'",
        ),
    ] {
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} LIKE 'a#_b' ESCAPE '#'")),
            vec!["a_b"],
            "{label}: LIKE 'a#_b' ESCAPE '#'"
        );
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} LIKE '100#%' ESCAPE '#'")),
            vec!["100%"],
            "{label}: LIKE '100#%' ESCAPE '#'"
        );
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} ILIKE 'A#_B' ESCAPE '#'")),
            vec!["a_b"],
            "{label}: ILIKE 'A#_B' ESCAPE '#'"
        );
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} NOT LIKE 'a#_b' ESCAPE '#'")),
            vec!["100%", r"100\x", "axb"],
            "{label}: NOT LIKE 'a#_b' ESCAPE '#'"
        );
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} NOT ILIKE 'A#_B' ESCAPE '#'")),
            vec!["100%", r"100\x", "axb"],
            "{label}: NOT ILIKE 'A#_B' ESCAPE '#'"
        );
        // Standard SQL literal backslash: `LIKE '100\%'` matches `100\x` (literal `\` + `%` wildcard)
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} LIKE '100\\%'")),
            vec![r"100\x"],
            "{label}: Standard SQL LIKE '100\\%' keeps literal backslash"
        );
        // Explicit `ESCAPE '\'` matches literal `%`
        assert_eq!(
            query_strings(&db, &format!("{sel_prefix} {col_expr} LIKE '100\\%' ESCAPE '\\'")),
            vec!["100%"],
            "{label}: LIKE '100\\%' ESCAPE '\\' matches literal 100%"
        );
    }

    // Multi-character ESCAPE must fail closed
    assert!(
        db.query("SELECT s FROM t WHERE s LIKE 'a##_b' ESCAPE '##'").is_err(),
        "multi-char ESCAPE must return an error"
    );

    // 3. Coordinator `FROM (SELECT name FROM spans)` path MUST agree with single-node!
    let shard_srv =
        spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let coord_port = free_port();
    let coord_addr = format!("127.0.0.1:{coord_port}");
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard_srv.addr)]);
    let coord = spawn_coordinator(ring, &coord_addr).unwrap();

    for (q_direct, q_derived, expected) in [
        (
            "SELECT name FROM spans WHERE name LIKE '100\\%'",
            "SELECT name FROM (SELECT name FROM spans) WHERE name LIKE '100\\%'",
            vec![r"100\x"],
        ),
        (
            "SELECT name FROM spans WHERE name LIKE 'a#_b' ESCAPE '#'",
            "SELECT name FROM (SELECT name FROM spans) WHERE name LIKE 'a#_b' ESCAPE '#'",
            vec!["a_b"],
        ),
        (
            "SELECT name FROM spans WHERE name LIKE '100#%' ESCAPE '#'",
            "SELECT name FROM (SELECT name FROM spans) WHERE name LIKE '100#%' ESCAPE '#'",
            vec!["100%"],
        ),
        (
            "SELECT name FROM spans WHERE name NOT LIKE 'a#_b' ESCAPE '#'",
            "SELECT name FROM (SELECT name FROM spans) WHERE name NOT LIKE 'a#_b' ESCAPE '#'",
            vec!["100%", r"100\x", "axb"],
        ),
        (
            "SELECT name FROM spans WHERE name ILIKE 'A#_B' ESCAPE '#'",
            "SELECT name FROM (SELECT name FROM spans) WHERE name ILIKE 'A#_B' ESCAPE '#'",
            vec!["a_b"],
        ),
    ] {
        let single = query_strings(&db, q_direct);
        let coord_derived = post_coord_query(&coord_addr, q_derived);
        assert_eq!(single, expected, "single-node mismatch for `{q_direct}`");
        assert_eq!(
            coord_derived, single,
            "coordinator derived-table path disagreed with single-node for `{q_derived}`"
        );
    }

    drop(coord);
    shard_srv.stop();
}

/// Fixture values, already in byte order: `%` < `\` and `_` < `x`.
const TDB_VALUES: [&str; 4] = ["100%", r"100\x", "a_b", "axb"];

/// `(operator, pattern and optional ESCAPE, indexes of the matching TDB_VALUES)`.
const TDB_CHECKS: [(&str, &[usize]); 10] = [
    ("LIKE 'a#_b' ESCAPE '#'", &[2]),
    ("LIKE '100#%' ESCAPE '#'", &[0]),
    ("NOT LIKE 'a#_b' ESCAPE '#'", &[0, 1, 3]),
    ("NOT LIKE '100#%' ESCAPE '#'", &[1, 2, 3]),
    // The escape is found before ILIKE folds the pattern's letter case.
    ("ILIKE 'AX_B' ESCAPE 'X'", &[2]),
    ("NOT ILIKE 'A#_B' ESCAPE '#'", &[0, 1, 3]),
    ("LIKE '100#%%' ESCAPE '#'", &[0]),
    // A non-ASCII escape character.
    ("LIKE 'aé_b' ESCAPE 'é'", &[2]),
    // Standard SQL: without ESCAPE a backslash is an ordinary character.
    (r"LIKE '100\%'", &[1]),
    (r"LIKE '100\%' ESCAPE '\'", &[0]),
];

fn tdb_expected(ids: &[usize]) -> Vec<String> {
    ids.iter().map(|&i| TDB_VALUES[i].to_string()).collect()
}

/// Insert the chosen fixtures into a `samples` custom table and as spans (`name` and
/// `attributes['k']`).
fn tdb_seed(db: &TrajectDb, ids: &[usize]) {
    db.query("CREATE TABLE samples (s String) ENGINE = MergeTree ORDER BY s")
        .unwrap();
    for &i in ids {
        let value = TDB_VALUES[i];
        db.query(&format!("INSERT INTO samples VALUES ('{value}')"))
            .unwrap();
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: value.into(),
            start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000,
            end_ns: 1_700_000_000_001_000_000 + (i as u64) * 1_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("k".into(), JsonValue::String(value.into()));
        db.ingest_span(sp).unwrap();
    }
}

/// SQL truth value of a result cell (`NULL` is `None`).
fn tdb_truth(sql: &str, cell: &JsonValue) -> Option<bool> {
    match cell {
        JsonValue::Bool(b) => Some(*b),
        JsonValue::Int(i) => Some(*i != 0),
        JsonValue::Null => None,
        other => panic!("`{sql}`: expected a boolean cell, got {other:?}"),
    }
}

#[test]
fn escaped_patterns_before_and_after_flush() {
    let g = DirGuard(temp_dir("flush"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    tdb_seed(&db, &[0, 1, 2, 3]);

    for flushed in [false, true] {
        if flushed {
            db.custom_tables().flush_table("samples").unwrap();
            db.flush().unwrap();
        }
        for (pattern, ids) in TDB_CHECKS {
            for (table, key, filter) in [
                ("samples", "s", "s"),
                ("spans", "name", "name"),
                ("spans", "name", "attributes->'k'"),
            ] {
                let sql = format!("SELECT {key} FROM {table} WHERE {filter} {pattern}");
                assert_eq!(
                    query_strings(&db, &sql),
                    tdb_expected(ids),
                    "`{sql}` (flushed={flushed})"
                );
                let count = format!("SELECT count(*) FROM {table} WHERE {filter} {pattern}");
                let rows = db
                    .query(&count)
                    .unwrap_or_else(|e| panic!("SQL `{count}` failed: {e}"))
                    .rows;
                assert_eq!(
                    rows[0][0].as_i64(),
                    Some(ids.len() as i64),
                    "`{count}` (flushed={flushed})"
                );
            }
        }
    }

    // Scalar forms: a doubled escape is one literal escape character, an empty ESCAPE disables
    // escaping, and a NULL operand gives NULL.
    let sql = "SELECT 'a#b' LIKE 'a##b' ESCAPE '#', 'axB' ILIKE 'a_b' ESCAPE '', \
               NULL NOT LIKE 'a#_b' ESCAPE '#', 'a_b' ILIKE 'AX_B' ESCAPE 'X'";
    let rows = db
        .query(sql)
        .unwrap_or_else(|e| panic!("SQL `{sql}` failed: {e}"))
        .rows;
    let truth: Vec<Option<bool>> = rows[0].iter().map(|c| tdb_truth(sql, c)).collect();
    assert_eq!(truth, vec![Some(true), Some(true), None, Some(true)], "{sql}");

    // A multi-character escape string is an error.
    assert!(
        db.query("SELECT 'a' LIKE 'a' ESCAPE 'ab'").is_err(),
        "multi-char ESCAPE must return an error"
    );
}

#[test]
fn two_shard_coordinator_direct_derived_and_having() {
    let g = DirGuard(temp_dir("two_shard"));
    let mut ring = ConsistentHashRing::new(64);
    let mut servers = Vec::new();
    for sid in 0..2usize {
        let db = TrajectDb::open(DbConfig::new(g.0.join(sid.to_string()))).unwrap();
        // Shard 0 holds `100%` and `a_b`; shard 1 holds `100\x` and `axb`.
        tdb_seed(&db, &[sid, sid + 2]);
        db.custom_tables().flush_table("samples").unwrap();
        db.flush().unwrap();
        let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
        ring.add_shard(sid as u32, vec![format!("http://{}", srv.addr)]);
        servers.push(srv);
    }
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord = spawn_coordinator(ring, &coord_addr).unwrap();

    for (pattern, ids) in TDB_CHECKS {
        for (src, col, filter) in [
            ("spans", "name", "name"),
            ("(SELECT name FROM spans)", "name", "name"),
            ("(SELECT name, attributes FROM spans)", "name", "attributes->'k'"),
            ("(SELECT s FROM samples)", "s", "s"),
        ] {
            let sql = format!("SELECT {col} FROM {src} WHERE {filter} {pattern}");
            assert_eq!(
                post_coord_query(&coord_addr, &sql),
                tdb_expected(ids),
                "coordinator `{sql}`"
            );
        }
    }

    // `HAVING` over a group key is evaluated on the coordinator after the shard merge.
    let having_checks: [(&str, &[usize]); 2] = [
        ("LIKE 'a#_b' ESCAPE '#'", &[2]),
        ("NOT ILIKE 'A#_B' ESCAPE '#'", &[0, 1, 3]),
    ];
    for (pattern, ids) in having_checks {
        let sql =
            format!("SELECT name, count(*) AS c FROM spans GROUP BY name HAVING name {pattern}");
        let mut names: Vec<String> = post_coord_rows(&coord_addr, &sql)
            .iter()
            .map(|r| {
                r.get("name")
                    .or_else(|| r.as_array().and_then(|a| a.first()))
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("coordinator `{sql}`: no name in {r:?}"))
                    .to_string()
            })
            .collect();
        names.sort();
        assert_eq!(names, tdb_expected(ids), "coordinator `{sql}`");
    }

    coord.stop();
    for srv in servers {
        srv.stop();
    }
}

fn post_coord_clickhouse_lines(addr: &str, sql: &str) -> Vec<String> {
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
        sql.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    let status_line = resp.lines().next().unwrap_or("");
    assert!(
        status_line.contains(" 200 "),
        "ClickHouse POST / `{sql}` failed: {resp}"
    );
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    let mut lines: Vec<String> = body
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect();
    lines.sort();
    lines
}

#[test]
fn shuffle_join_preserves_like_escape_dialect() {
    let g = DirGuard(temp_dir("shuffle_like_dialect"));
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(16);
    for (sid, ids) in [(0u32, &[0usize, 2][..]), (1u32, &[1usize, 3][..])] {
        let db = TrajectDb::open(DbConfig::new(g.0.join(format!("shard_{sid}")))).unwrap();
        tdb_seed(&db, ids);
        let addr = format!("127.0.0.1:{}", free_port());
        let srv = spawn_server_with_config(db, HttpServerConfig::new(addr.clone())).unwrap();
        ring.add_shard(sid, vec![format!("http://{addr}")]);
        servers.push(srv);
    }
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord = spawn_coordinator(ring, &coord_addr).unwrap();

    // `a\_b`: in ClickHouse dialect (`POST /`), `\_` escapes `_` so it matches `a_b`.
    // In Standard SQL (`POST /api/v1/query`), `\` is literal so it matches no rows.
    for sql in [
        r#"SELECT s.name FROM spans s JOIN samples t ON s.name = t.s WHERE s.name LIKE 'a\_b'"#,
        r#"SELECT s.name FROM spans s JOIN samples t ON s.name = t.s AND s.name LIKE 'a\_b'"#,
    ] {
        let ch_rows = post_coord_clickhouse_lines(&coord_addr, sql);
        assert_eq!(
            ch_rows,
            vec!["a_b".to_string()],
            "ClickHouse POST / shuffle join must match literal a_b for `{sql}`"
        );
        let rest_rows = post_coord_query(&coord_addr, sql);
        assert!(
            rest_rows.is_empty(),
            "Standard SQL REST shuffle join must return empty for `{sql}`, got {rest_rows:?}"
        );
    }

    coord.stop();
    for srv in servers {
        srv.stop();
    }
}

#[test]
fn sql_pattern_like_limits_cover_constants_and_running_queries() {
    use std::time::Instant;
    use trajectdb::error::DbError;

    let dir = DirGuard(temp_dir("like_limits"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_ms = Some(2_000);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    let oversized = "_".repeat(256 * 1024 + 1);
    for sql in [
        format!("SELECT 'x' LIKE '{oversized}'"),
        format!("SELECT count() FROM spans WHERE name NOT ILIKE '{oversized}'"),
        format!("SELECT count() FROM spans WHERE attributes->'k' LIKE '{oversized}' ESCAPE '#'"),
    ] {
        assert!(matches!(db.query(&sql), Err(DbError::ResourceExhausted(_))));
    }
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "pattern_limits".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_001_000_000,
        output_text: "a".repeat(1_000_000),
        ..Span::default()
    }).unwrap();
    db.flush().unwrap();
    let pat = "%_".repeat(125_000);
    let started = Instant::now();
    let res = db.query(&format!("SELECT output_text LIKE '{pat}' FROM spans"));
    assert!(matches!(res, Err(DbError::Timeout(_))), "{res:?}");
    assert!(started.elapsed() < Duration::from_secs(8));

    std::thread::scope(|scope| {
        let bg = scope.spawn(|| db.query(&format!("SELECT output_text ILIKE '{pat}' FROM spans")));
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(4) && !bg.is_finished() {
            let processes = db.query("SHOW PROCESSLIST").unwrap();
            if let Some(id) = processes.rows.iter().find_map(|row| {
                let sql = row.get(2)?.as_str()?;
                sql.contains("output_text ILIKE").then(|| row.first()?.as_str())?
            }) {
                db.query(&format!("KILL QUERY '{id}'")).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let res = bg.join().unwrap();
        assert!(matches!(res, Err(DbError::QueryCancelled(_))), "{res:?}");
    });
}

#[test]
fn sql_pattern_fuzzy_unicode_row_and_column_parity_and_deadline() {
    use trajectdb::error::DbError;

    let dir = DirGuard(temp_dir("fuzzy_limits"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    cfg.max_query_ms = Some(500);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "café 東京".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_001_000_000,
        ..Span::default()
    }).unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for needle in ["'CAFÉ 京東', 1", "'café 東京', 0"] {
            for col in ["name, ", ""] {
                let sql = format!("SELECT name FROM spans WHERE FUZZY_SEARCH({col}{needle})");
                assert_eq!(query_strings(&db, &sql), vec!["café 東京"]);
            }
        }
    }
    let query = format!(
        "SELECT FUZZY_SEARCH('{}', '{}', 1)",
        "zzz ".repeat(50_000) + "abc", "abc ".repeat(15_000),
    );
    assert!(matches!(db.query(&query), Err(DbError::Timeout(_))));
}
