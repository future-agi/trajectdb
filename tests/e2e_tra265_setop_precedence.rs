use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, CoordinatorQueryPlanKind, parse_shard_spec,
    spawn_coordinator_with_config, validate_coordinator_multi_shard_sql,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::http::spawn_server;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra265_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_query_vals(addr: &str, sql: &str) -> Vec<i64> {
    http_query_first_cells(addr, sql)
        .iter()
        .map(|v| {
            v.as_i64()
                .unwrap_or_else(|| panic!("non-integer cell {v:?} for `{sql}`"))
        })
        .collect()
}

/// First-column cells as booleans. A boolean cell may come back as JSON `true`/`false` or as a
/// ClickHouse-style `1`/`0`; anything else fails the test.
fn http_query_truths(addr: &str, sql: &str) -> Vec<bool> {
    http_query_first_cells(addr, sql)
        .iter()
        .map(|v| match v {
            JsonValue::Bool(b) => *b,
            JsonValue::Int(0) => false,
            JsonValue::Int(1) => true,
            other => panic!("non-boolean cell {other:?} for `{sql}`"),
        })
        .collect()
}

fn http_query_first_cells(addr: &str, sql: &str) -> Vec<JsonValue> {
    let body = format!(
        r#"{{"sql":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let jbody = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    assert_eq!(status, 200, "coordinator query `{sql}` failed: {jbody}");
    let parsed = trajectdb::codec::json::parse(jbody).expect("parse json");
    let rows = parsed.get("rows").and_then(|v| v.as_array()).expect("rows");
    rows.iter()
        .map(|r| match r {
            JsonValue::Object(m) => m.values().next().cloned().expect("empty row object"),
            JsonValue::Array(a) => a.first().cloned().expect("empty row array"),
            other => panic!("unexpected row {other:?}"),
        })
        .collect()
}

#[test]
fn test_tra265_intersect_precedence_single_node_and_subqueries() {
    // Nested set-op subqueries recurse through `execute_select_with_ctes_depth`, whose
    // unoptimized debug stack frame exceeds Rust's default 2 MiB test-thread stack.
    let handle = std::thread::Builder::new()
        .name("tra265-single".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            run_single_node_setop_checks();
        })
        .expect("spawn tra265 test thread");
    handle.join().expect("tra265 test thread panicked");
}

fn run_single_node_setop_checks() {
    let dir = TempDirGuard::new("single");
    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();

    // 1. UNION vs INTERSECT
    let r = db
        .query("SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);

    // Derived table form
    let r = db
        .query("SELECT * FROM (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3) t")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);

    // CTE form
    let r = db
        .query("WITH c AS (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3) SELECT x FROM c")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);

    // IN subquery form
    let r = db
        .query("SELECT 1 IN (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3)")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Bool(true)]]);

    // EXISTS subquery form: {1} UNION ({2} INTERSECT {3}) = {1} is not empty, so EXISTS is
    // true. A left-to-right fold, ({1} UNION {2}) INTERSECT {3} = {}, would make it false.
    let r = db
        .query("SELECT EXISTS (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3)")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Bool(true)]]);
    // {1} EXCEPT ({1} INTERSECT {2}) = {1}; left to right, ({1} EXCEPT {1}) INTERSECT {2} = {}.
    let r = db
        .query("SELECT EXISTS (SELECT 1 AS x EXCEPT SELECT 1 INTERSECT SELECT 2)")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Bool(true)]]);
    // Control: an empty chain gives false in either order.
    let r = db
        .query("SELECT EXISTS (SELECT 1 AS x INTERSECT SELECT 2)")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Bool(false)]]);

    // 2. EXCEPT vs INTERSECT
    let r = db
        .query("SELECT 1 AS x EXCEPT SELECT 1 INTERSECT SELECT 2")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);

    // 3. UNION ALL vs INTERSECT
    let r = db
        .query("SELECT 1 AS x UNION ALL SELECT 1 INTERSECT SELECT 1")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(1)]]
    );

    // 4. Multi-op chain with trailing ORDER BY
    let r = db
        .query("SELECT 3 AS x UNION SELECT 1 INTERSECT SELECT 1 UNION SELECT 2 ORDER BY x")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::Int(1)],
            vec![JsonValue::Int(2)],
            vec![JsonValue::Int(3)],
        ]
    );

    // 6. Positive controls: same-precedence left-to-right & parentheses
    let r = db
        .query("SELECT 1 AS x UNION SELECT 2 EXCEPT SELECT 1")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(2)]]);

    let r = db
        .query("SELECT 1 AS x EXCEPT SELECT 1 UNION SELECT 1")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);

    let r = db
        .query("(SELECT 1 AS x UNION SELECT 2) INTERSECT SELECT 2")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(2)]]);

    let r = db
        .query("SELECT 1 AS x UNION (SELECT 2 INTERSECT SELECT 3)")
        .unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);
}

#[test]
fn test_tra265_coordinator_routes_only_tableless_ctes_to_one_shard() {
    for sql in [
        "WITH c AS (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3) SELECT x FROM c",
        "WITH a AS (SELECT 1 AS x), b AS (SELECT x + 1 AS y FROM a) SELECT y FROM b",
        "SELECT EXISTS (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3)",
    ] {
        assert_eq!(
            validate_coordinator_multi_shard_sql(sql),
            Ok(CoordinatorQueryPlanKind::SingleShardMetadata),
            "{sql}"
        );
    }
    // Anything that can read shard data must keep multi-shard routing.
    for sql in [
        "WITH c AS (SELECT * FROM spans) SELECT * FROM c",
        "WITH events AS (SELECT 2 AS id) SELECT id FROM analytics.events",
        "WITH c AS (SELECT 1 AS x) SELECT x FROM c WHERE x IN (SELECT 1 FROM spans)",
        "WITH c AS (SELECT 1 AS x) SELECT x FROM c UNION SELECT 1 FROM spans",
        "WITH c AS (SELECT 1 AS x UNION SELECT 1 FROM spans) SELECT x FROM c",
        "WITH c AS (SELECT 1 AS x) SELECT x FROM (SELECT x FROM c UNION SELECT 1 FROM spans) t",
        "WITH spans AS (SELECT 1 AS x) SELECT x FROM spans",
        "SELECT EXISTS (SELECT 1 AS x UNION SELECT 1 FROM spans)",
    ] {
        assert_ne!(
            validate_coordinator_multi_shard_sql(sql),
            Ok(CoordinatorQueryPlanKind::SingleShardMetadata),
            "{sql}"
        );
    }
}

#[test]
fn test_tra265_intersect_precedence_two_shard_coordinator() {
    let dir0 = TempDirGuard::new("shard0");
    let dir1 = TempDirGuard::new("shard1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).unwrap();

    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).unwrap();
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let addr = coord.addr.to_string();

    assert_eq!(
        http_query_vals(&addr, "SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3"),
        vec![1]
    );
    assert_eq!(
        http_query_vals(&addr, "SELECT 1 AS x EXCEPT SELECT 1 INTERSECT SELECT 2"),
        vec![1]
    );
    assert_eq!(
        http_query_vals(&addr, "SELECT 1 AS x UNION ALL SELECT 1 INTERSECT SELECT 1"),
        vec![1, 1]
    );
    assert_eq!(
        http_query_vals(
            &addr,
            "SELECT 3 AS x UNION SELECT 1 INTERSECT SELECT 1 UNION SELECT 2 ORDER BY x"
        ),
        vec![1, 2, 3]
    );
    // Positive controls through coordinator
    assert_eq!(
        http_query_vals(&addr, "SELECT 1 AS x UNION SELECT 2 EXCEPT SELECT 1"),
        vec![2]
    );
    assert_eq!(
        http_query_vals(&addr, "(SELECT 1 AS x UNION SELECT 2) INTERSECT SELECT 2"),
        vec![2]
    );
    assert_eq!(
        http_query_vals(
            &addr,
            "SELECT * FROM (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3) t"
        ),
        vec![1]
    );
    assert_eq!(
        http_query_vals(&addr, "SELECT 1 AS x UNION (SELECT 2 INTERSECT SELECT 3)"),
        vec![1]
    );
    // CTE form of check 1: a CTE over constant set operations reads no shard data, so the
    // coordinator runs it on one shard instead of rejecting it as a cross-shard CTE.
    assert_eq!(
        http_query_vals(
            &addr,
            "WITH c AS (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3) SELECT x FROM c"
        ),
        vec![1]
    );
    // EXISTS form of check 1: the query reads no table, so one shard answers it and applies
    // the subquery's set-operation precedence; left to right it would be false.
    assert_eq!(
        http_query_truths(
            &addr,
            "SELECT EXISTS (SELECT 1 AS x UNION SELECT 2 INTERSECT SELECT 3)"
        ),
        vec![true]
    );
    assert_eq!(
        http_query_truths(&addr, "SELECT EXISTS (SELECT 1 AS x INTERSECT SELECT 2)"),
        vec![false]
    );

    drop(coord);
    drop(srv0);
    drop(srv1);
}
