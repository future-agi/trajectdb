use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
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
            "trajectdb_tra266_{tag}_{}_{id}",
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

fn http_query(addr: &str, sql: &str) -> (u16, JsonValue) {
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
    let parsed = trajectdb::codec::json::parse(jbody)
        .unwrap_or_else(|_| JsonValue::String(jbody.to_string()));
    (status, parsed)
}

#[test]
fn test_cast_pg_aliases_decimal_scale_and_unknown_type_error() {
    let dir = TempDirGuard::new("single");
    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();

    // 1. All PG/SQL alias casts return numeric values and compare numerically
    let r = db
        .query(
            "SELECT \
             CAST(10 AS INT4) > CAST(9 AS INT4) AS a, \
             9.5::float8 < 10 AS b, \
             9.5::float4 < 10 AS c, \
             2::smallint < 10 AS d, \
             2::int2 < 10 AS e, \
             3::tinyint < 10 AS f, \
             CAST(10 AS INT4) AS v_int4, \
             9.5::float8 AS v_f8, \
             9.5::float4 AS v_f4, \
             2::smallint AS v_si, \
             2::int2 AS v_i2, \
             3::tinyint AS v_ti",
        )
        .unwrap();
    assert_eq!(r.rows.len(), 1);
    let row = &r.rows[0];
    assert_eq!(row[0], JsonValue::Bool(true), "CAST(10 AS INT4) > CAST(9 AS INT4)");
    assert_eq!(row[1], JsonValue::Bool(true), "9.5::float8 < 10");
    assert_eq!(row[2], JsonValue::Bool(true), "9.5::float4 < 10");
    assert_eq!(row[3], JsonValue::Bool(true), "2::smallint < 10");
    assert_eq!(row[4], JsonValue::Bool(true), "2::int2 < 10");
    assert_eq!(row[5], JsonValue::Bool(true), "3::tinyint < 10");
    assert_eq!(row[6], JsonValue::Int(10));
    assert_eq!(row[7], JsonValue::Float(9.5));
    assert_eq!(row[8], JsonValue::Float(9.5));
    assert_eq!(row[9], JsonValue::Int(2));
    assert_eq!(row[10], JsonValue::Int(2));
    assert_eq!(row[11], JsonValue::Int(3));

    // 2. NUMERIC(10,2) and Decimal(10,2) apply scale rounding and return a number
    let r = db
        .query("SELECT CAST(1.239 AS NUMERIC(10,2)), CAST(1.239 AS Decimal(10,2))")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![vec![JsonValue::Float(1.24), JsonValue::Float(1.24)]]
    );

    // 3. Table WHERE and ORDER BY with ::float8 and ::int4
    db.query("CREATE TABLE t (id Int64, v Float64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1, 9.5), (2, 25), (3, 100)")
        .unwrap();

    let r = db.query("SELECT id FROM t WHERE v::float8 < 10").unwrap();
    assert_eq!(r.rows, vec![vec![JsonValue::Int(1)]]);

    let r = db.query("SELECT id FROM t ORDER BY v::float8").unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::Int(1)],
            vec![JsonValue::Int(2)],
            vec![JsonValue::Int(3)],
        ]
    );

    let r = db.query("SELECT id FROM t ORDER BY v::int4 DESC").unwrap();
    assert_eq!(
        r.rows,
        vec![
            vec![JsonValue::Int(3)],
            vec![JsonValue::Int(2)],
            vec![JsonValue::Int(1)],
        ]
    );

    // 4. Unknown CAST target returns an error (both direct and over HTTP 400)
    let err = db
        .query("SELECT CAST(1 AS NOSUCHTYPE)")
        .expect_err("CAST to NOSUCHTYPE must fail");
    assert!(
        err.to_string().contains("NOSUCHTYPE") || err.to_string().contains("unsupported"),
        "unexpected error for NOSUCHTYPE: {err}"
    );

    // 6. Positive controls
    let r = db
        .query("SELECT CAST(10 AS Int32) > CAST(9 AS Int32), 9.5::Float64 < 10, CAST(42 AS String), CAST('7' AS Int64) + 1")
        .unwrap();
    assert_eq!(
        r.rows,
        vec![vec![
            JsonValue::Bool(true),
            JsonValue::Bool(true),
            JsonValue::String("42".into()),
            JsonValue::Int(8),
        ]]
    );

    // HTTP check on single node
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let (status, _) = http_query(&srv.addr.to_string(), "SELECT CAST(1 AS NOSUCHTYPE)");
    assert_eq!(status, 400, "HTTP CAST to NOSUCHTYPE must return 400");
    drop(srv);
}

#[test]
fn test_two_shard_coordinator_parity() {
    let dir0 = TempDirGuard::new("shard0");
    let dir1 = TempDirGuard::new("shard1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).unwrap();

    for db in [&db0, &db1] {
        db.query("CREATE TABLE t (id Int64, v Float64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
    }
    db0.query("INSERT INTO t VALUES (1, 9.5), (3, 100)").unwrap();
    db1.query("INSERT INTO t VALUES (2, 25)").unwrap();

    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).unwrap();
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let (st, j) = http_query(
        &coord.addr.to_string(),
        "SELECT CAST(10 AS INT4) > CAST(9 AS INT4) AS a, 9.5::float8 < 10 AS b, CAST(1.239 AS NUMERIC(10,2)) AS c",
    );
    assert_eq!(st, 200, "coordinator cast expr query failed: {j:?}");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
    assert_eq!(rows.len(), 1);
    let r0 = &rows[0];
    assert_eq!(r0.get("a"), Some(&JsonValue::Bool(true)));
    assert_eq!(r0.get("b"), Some(&JsonValue::Bool(true)));
    assert_eq!(r0.get("c"), Some(&JsonValue::Float(1.24)));

    let (st, j) = http_query(
        &coord.addr.to_string(),
        "SELECT id FROM t WHERE v::float8 < 10",
    );
    assert_eq!(st, 200, "coordinator WHERE v::float8 < 10 failed: {j:?}");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get("id"), Some(&JsonValue::Int(1)));

    let (st, j) = http_query(
        &coord.addr.to_string(),
        "SELECT id FROM t ORDER BY v::float8",
    );
    assert_eq!(st, 200, "coordinator ORDER BY v::float8 failed: {j:?}");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
    let ids: Vec<Option<&JsonValue>> = rows.iter().map(|r| r.get("id")).collect();
    assert_eq!(
        ids,
        vec![
            Some(&JsonValue::Int(1)),
            Some(&JsonValue::Int(2)),
            Some(&JsonValue::Int(3)),
        ]
    );

    let coord_ids = |sql: &str| -> Vec<JsonValue> {
        let (st, j) = http_query(&coord.addr.to_string(), sql);
        assert_eq!(st, 200, "coordinator `{sql}` failed: {j:?}");
        let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
        rows.iter()
            .map(|r| r.get("id").cloned().unwrap_or(JsonValue::Null))
            .collect()
    };
    assert_eq!(
        coord_ids("SELECT id FROM t ORDER BY v::int4 DESC"),
        vec![JsonValue::Int(3), JsonValue::Int(2), JsonValue::Int(1)]
    );
    assert_eq!(
        coord_ids("SELECT id FROM t WHERE v::float4 < 10"),
        vec![JsonValue::Int(1)]
    );
    for sql in [
        "SELECT id FROM t WHERE v::smallint < 20",
        "SELECT id FROM t WHERE v::int2 < 20",
        "SELECT id FROM t WHERE v::tinyint < 20",
        "SELECT id FROM t WHERE CAST(v AS Decimal(10,2)) < 10",
    ] {
        assert_eq!(coord_ids(sql), vec![JsonValue::Int(1)], "{sql}");
    }

    let (st, j) = http_query(
        &coord.addr.to_string(),
        "SELECT id, v::int4 AS i4, v::int2 AS i2, v::smallint AS si, v::tinyint AS ti FROM t WHERE id >= 2 ORDER BY id",
    );
    assert_eq!(st, 200, "coordinator int4/int2/smallint/tinyint projection failed: {j:?}");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
    assert_eq!(rows.len(), 2, "rows: {rows:?}");
    for (row, id, val) in [(&rows[0], 2, 25), (&rows[1], 3, 100)] {
        assert_eq!(row.get("id"), Some(&JsonValue::Int(id)));
        for col in ["i4", "i2", "si", "ti"] {
            assert_eq!(
                row.get(col),
                Some(&JsonValue::Int(val)),
                "id {id} column {col}: {row:?}"
            );
        }
    }

    // Check 5 value types for the float and decimal casts: each cast value must come back
    // from the coordinator as a JSON number (Float), not as a string, on every shard's rows.
    let (st, j) = http_query(
        &coord.addr.to_string(),
        "SELECT id, v::float4 AS f4, v::float8 AS f8, CAST(v AS Decimal(10,2)) AS d FROM t ORDER BY id",
    );
    assert_eq!(st, 200, "coordinator float4/float8/Decimal projection failed: {j:?}");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
    assert_eq!(rows.len(), 3, "rows: {rows:?}");
    for (row, id, val) in [(&rows[0], 1, 9.5), (&rows[1], 2, 25.0), (&rows[2], 3, 100.0)] {
        assert_eq!(row.get("id"), Some(&JsonValue::Int(id)), "{row:?}");
        for col in ["f4", "f8", "d"] {
            assert_eq!(
                row.get(col),
                Some(&JsonValue::Float(val)),
                "id {id} column {col}: {row:?}"
            );
        }
    }

    drop(coord);
    drop(srv0);
    drop(srv1);
}

/// The coordinator evaluates some casts itself: a projection or `HAVING` over merged aggregates
/// and the outer query of a derived table. An unknown target type there must fail as it does on
/// a single node, not turn into `NULL`.
#[test]
fn test_coordinator_unknown_cast_target_fails_where_the_coordinator_evaluates_it() {
    let dir0 = TempDirGuard::new("castcheck0");
    let dir1 = TempDirGuard::new("castcheck1");
    let db0 = TrajectDb::open(DbConfig::new(dir0.path())).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(dir1.path())).unwrap();
    for db in [&db0, &db1] {
        db.query("CREATE TABLE t (id Int64, v Float64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
    }
    db0.query("INSERT INTO t VALUES (1, 9.5), (3, 100)").unwrap();
    db1.query("INSERT INTO t VALUES (2, 25)").unwrap();

    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).unwrap();
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr)).unwrap();
    let coord =
        spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();
    let single_addr = srv0.addr.to_string();

    // Control: a supported target over a merged aggregate still works.
    let (st, j) = http_query(&coord_addr, "SELECT CAST(count() AS Int64) AS c FROM t");
    assert_eq!(st, 200, "supported cast over count(): {j:?}");
    let rows = j.get("rows").and_then(|v| v.as_array()).expect("rows");
    assert_eq!(rows.len(), 1, "rows: {rows:?}");
    assert_eq!(rows[0].get("c"), Some(&JsonValue::Int(3)), "{rows:?}");

    for sql in [
        "SELECT CAST(count() AS NOSUCHTYPE) AS c FROM t",
        "SELECT id, count() AS n FROM t GROUP BY id HAVING CAST(n AS NOSUCHTYPE) IS NULL",
        "SELECT CAST(c AS NOSUCHTYPE) AS x FROM (SELECT count() AS c FROM t) AS s",
    ] {
        let (single_status, single_body) = http_query(&single_addr, sql);
        assert_eq!(single_status, 400, "single node `{sql}`: {single_body:?}");
        assert!(
            single_body.to_canonical_string().contains("NOSUCHTYPE"),
            "single node `{sql}` must fail on the target type: {single_body:?}"
        );
        let (st, j) = http_query(&coord_addr, sql);
        assert_eq!(st, 400, "coordinator `{sql}` must fail like a single node: {j:?}");
        let text = j.to_canonical_string();
        assert!(
            text.contains("NOSUCHTYPE"),
            "coordinator `{sql}` must name the target type: {text}"
        );
    }

    drop(coord);
    drop(srv0);
    drop(srv1);
}
