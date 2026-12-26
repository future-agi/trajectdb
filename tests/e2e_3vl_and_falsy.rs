//! E2E verification:
//! 3-Valued Logic (3VL) `AND` must treat any non-NULL falsy operand (`Bool(false)`,
//! `Int(0)` / `UInt8(0)`, `Float(0.0)`) as `FALSE` before checking `NULL`, across:
//! - Row path & flushed 300-row MergeTree table
//! - Projections, `WHERE`, `GROUP BY ... HAVING`
//! - Cluster coordinator (HTTP `/api/v1/query`, `HAVING`, and derived-table `FROM (SELECT ...)`).
//!
//! `OR` shares one evaluator across the same paths: a true Boolean or nonzero numeric flag
//! dominates `NULL`, including when a two-shard coordinator merges groups itself.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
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

fn is_falsy_non_null(v: &JsonValue) -> bool {
    matches!(v, JsonValue::Bool(false) | JsonValue::Int(0))
}

fn is_truthy_non_null(v: &JsonValue) -> bool {
    matches!(v, JsonValue::Bool(true) | JsonValue::Int(1))
}

fn post_query(addr: &str, sql: &str) -> JsonValue {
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
    json::parse(body_part).unwrap_or_else(|e| panic!("invalid JSON for `{sql}`: {e} ({resp})"))
}

fn row_val<'a>(row: &'a JsonValue, col: &str, idx: usize) -> &'a JsonValue {
    row.as_object()
        .and_then(|m| m.get(col))
        .or_else(|| row.as_array().and_then(|a| a.get(idx)))
        .expect("missing column in row")
}

/// Run `sql` through `addr` and return the named columns of every row.
fn query_rows(addr: &str, sql: &str, cols: &[&str]) -> Vec<Vec<JsonValue>> {
    let result = post_query(addr, sql);
    let rows = result
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("`{sql}` returned no rows: {result}"));
    rows.iter()
        .map(|row| {
            cols.iter()
                .enumerate()
                .map(|(idx, col)| row_val(row, col, idx).clone())
                .collect()
        })
        .collect()
}

#[test]
fn test_3vl_and_falsy_short_circuit_single_node_and_coordinator() {
    let g = DirGuard(temp_dir("3vl_and"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE b3 (id Int64, f8 UInt8, fi Int64, v Nullable(String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO b3 VALUES (1, 0, 0, NULL)").unwrap();

    db.query("CREATE TABLE b3_big (id Int64, f8 UInt8, fi Int64, v Nullable(String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut big_ndjson = String::new();
    for id in 1..=300 {
        big_ndjson.push_str(&format!("{{\"id\":{id},\"f8\":0,\"fi\":0,\"v\":null}}\n"));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("b3_big", big_ndjson.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("b3_big").unwrap();

    // 1. Repro SELECT on both b3 (1 row) and b3_big (300 rows flushed)
    for tbl in ["b3", "b3_big"] {
        let res = db
            .query(&format!(
                "SELECT (f8 AND NULL) AS a, (NULL AND fi) AS b, (0 AND NULL) AS c, NOT (f8 AND NULL) AS d FROM {tbl} WHERE id = 1"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert!(is_falsy_non_null(&res.rows[0][0]), "{tbl} a={:?}", res.rows[0][0]);
        assert!(is_falsy_non_null(&res.rows[0][1]), "{tbl} b={:?}", res.rows[0][1]);
        assert!(is_falsy_non_null(&res.rows[0][2]), "{tbl} c={:?}", res.rows[0][2]);
        assert!(is_truthy_non_null(&res.rows[0][3]), "{tbl} d={:?}", res.rows[0][3]);

        // 2. Float 0.0, Int 0, Int 1, true, false with NULL
        let r2 = db
            .query(&format!(
                "SELECT (0.0 AND NULL) AS p0, (NULL AND 0) AS p1, (1 AND NULL) AS p2, (true AND NULL) AS p3, (false AND NULL) AS p4 FROM {tbl} WHERE id = 1"
            ))
            .unwrap();
        assert!(is_falsy_non_null(&r2.rows[0][0]), "{tbl} 0.0 AND NULL={:?}", r2.rows[0][0]);
        assert!(is_falsy_non_null(&r2.rows[0][1]), "{tbl} NULL AND 0={:?}", r2.rows[0][1]);
        assert_eq!(r2.rows[0][2], JsonValue::Null, "{tbl} 1 AND NULL must stay NULL");
        assert_eq!(r2.rows[0][3], JsonValue::Null, "{tbl} true AND NULL must stay NULL");
        assert_eq!(r2.rows[0][4], JsonValue::Bool(false), "{tbl} false AND NULL must be false");
    }

    // 3. WHERE NOT (f8 AND v = 'x')
    let c1 = db
        .query("SELECT count(*) FROM b3 WHERE NOT (f8 AND v = 'x')")
        .unwrap();
    assert_eq!(c1.rows[0][0].as_i64(), Some(1));
    let c300 = db
        .query("SELECT count(*) FROM b3_big WHERE NOT (f8 AND v = 'x')")
        .unwrap();
    assert_eq!(c300.rows[0][0].as_i64(), Some(300));

    // 4. GROUP BY ... HAVING NOT (min(f8) AND NULL)
    let h1 = db
        .query("SELECT id FROM b3 GROUP BY id HAVING NOT (min(f8) AND NULL)")
        .unwrap();
    assert_eq!(h1.rows.len(), 1);
    assert_eq!(h1.rows[0][0].as_i64(), Some(1));

    // 5. Cluster coordinator path (direct + derived subquery + HAVING)
    let shard_srv =
        spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let coord_port = free_port();
    let coord_addr = format!("127.0.0.1:{coord_port}");
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard_srv.addr)]);
    let coord = spawn_coordinator(ring, &coord_addr).unwrap();

    // Coordinator derived subquery exercises `eval_derived_binop`
    let j_der = post_query(
        &coord_addr,
        "SELECT (f8 AND NULL) AS a, (NULL AND fi) AS b, (1 AND NULL) AS t, NOT (f8 AND NULL) AS d FROM (SELECT id, f8, fi FROM b3 WHERE id = 1)",
    );
    let r0 = j_der
        .get("rows")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .unwrap_or_else(|| panic!("missing rows in coord derived: {j_der}"));
    assert!(is_falsy_non_null(row_val(r0, "a", 0)), "coord derived a={r0}");
    assert!(is_falsy_non_null(row_val(r0, "b", 1)), "coord derived b={r0}");
    assert_eq!(row_val(r0, "t", 2), &JsonValue::Null, "coord derived 1 AND NULL={r0}");
    assert!(is_truthy_non_null(row_val(r0, "d", 3)), "coord derived d={r0}");

    // Coordinator GROUP BY HAVING exercises `eval_having_val_guarded`
    let j_hav = post_query(
        &coord_addr,
        "SELECT id FROM b3 GROUP BY id HAVING NOT (min(f8) AND NULL)",
    );
    assert_eq!(
        j_hav.get("rows").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(1),
        "coord HAVING NOT (min(f8) AND NULL) must return 1 row: {j_hav}"
    );

    drop(coord);
    shard_srv.stop();
}

/// With rows on two shards the coordinator merges the groups and evaluates `AND` / `OR` over the
/// merged aggregates itself (`eval_having_val_guarded`), and over derived-table rows
/// (`eval_derived_binop`). A nonzero numeric flag must dominate `NULL` in `OR` there exactly as
/// it does on a single node, in projections and in `HAVING`.
#[test]
fn two_shard_numeric_flags_dominate_null_in_coordinator_or() {
    use JsonValue::{Bool, Int, Null};
    let g = DirGuard(temp_dir("two_shard_or"));
    let mut ring = ConsistentHashRing::new(64);
    let mut servers = Vec::new();
    for (sid, row) in [(0u32, "(1, 0, 0, NULL)"), (1, "(2, 1, 1, 'x')")] {
        let db = TrajectDb::open(DbConfig::new(g.0.join(format!("shard_{sid}")))).unwrap();
        db.query("CREATE TABLE b3 (id Int64, f8 UInt8, fi Int64, v Nullable(String)) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(&format!("INSERT INTO b3 VALUES {row}")).unwrap();
        let server = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
        ring.add_shard(sid, vec![format!("http://{}", server.addr)]);
        servers.push(server);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let addr = coord.addr.clone();

    assert_eq!(
        query_rows(
            &addr,
            "SELECT id, (min(f8) AND NULL) AS flag FROM b3 GROUP BY id ORDER BY id",
            &["id", "flag"],
        ),
        vec![vec![Int(1), Bool(false)], vec![Int(2), Null]]
    );
    assert_eq!(
        query_rows(
            &addr,
            "SELECT id, (min(f8) OR NULL) AS a, (NULL OR min(fi)) AS b FROM b3 GROUP BY id ORDER BY id",
            &["id", "a", "b"],
        ),
        vec![vec![Int(1), Null, Null], vec![Int(2), Bool(true), Bool(true)]]
    );
    assert_eq!(
        query_rows(&addr, "SELECT id FROM b3 GROUP BY id HAVING min(f8) OR NULL", &["id"]),
        vec![vec![Int(2)]]
    );
    let derived = query_rows(
        &addr,
        "SELECT (f8 OR NULL) AS a, (NULL OR fi) AS b, (0 OR NULL) AS c FROM (SELECT id, f8, fi FROM b3 WHERE id = 2)",
        &["a", "b", "c"],
    );
    assert_eq!(derived.len(), 1, "coord derived OR rows: {derived:?}");
    assert!(is_truthy_non_null(&derived[0][0]), "coord derived f8 OR NULL={derived:?}");
    assert!(is_truthy_non_null(&derived[0][1]), "coord derived NULL OR fi={derived:?}");
    assert_eq!(derived[0][2], Null, "coord derived 0 OR NULL={derived:?}");

    coord.stop();
    for server in servers {
        server.stop();
    }
}

#[test]
fn bool_number_where_across_sources() {
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::{Span, SpanKind, SpanStatus};
    use trajectdb::storage::external_lake::ExternalAccessPolicy;
    use JsonValue::{Bool, Int, Null};

    let g = DirGuard(temp_dir("bool_num_sources"));
    let db_dir = g.0.join("db");
    let lake_root = g.0.join("lake");
    std::fs::create_dir_all(&lake_root).unwrap();
    let pq_path = lake_root.join("flags.parquet");
    let cols = vec!["id".to_string(), "ok".to_string(), "n".to_string()];
    let rows = vec![
        vec![Int(1), Bool(true), Int(1)],
        vec![Int(2), Bool(false), Int(0)],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

    let cfg = DbConfig::new(&db_dir)
        .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE t (id Int64, ok Bool, n Int64, tags Array(String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1, 1, 1, ['x']), (2, 0, 0, [])")
        .unwrap();
    db.query("CREATE VIEW v_t AS SELECT id, ok, n, tags FROM t")
        .unwrap();
    db.query(&format!(
        "CREATE EXTERNAL TABLE lake_flags FORMAT PARQUET LOCATION 'file://{}'",
        pq_path.display()
    ))
    .unwrap();
    for (i, (ok, n)) in [(1u8, (true, 1i64)), (2u8, (false, 0i64))] {
        let mut sp = Span {
            trace_id: TraceId([i; 16]),
            span_id: SpanId([i; 8]),
            parent_span_id: None,
            name: format!("s{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000 + u64::from(i),
            end_ns: 1_700_000_000_000_000_100 + u64::from(i),
            ..Default::default()
        };
        sp.attributes.insert("ok".into(), Bool(ok));
        sp.attributes.insert("n".into(), Int(n));
        db.ingest_spans(vec![sp]).unwrap();
    }

    for phase in ["hot", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        // Custom table, derived table (merged & non-merged with LIMIT), and SQL view.
        for (src_name, from_sql) in [
            ("table", "t"),
            ("derived_merged", "(SELECT id, ok, n, tags FROM t) d"),
            ("derived_limit", "(SELECT id, ok, n, tags FROM t LIMIT 100) d"),
            ("view", "v_t"),
        ] {
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE ok = 1")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: ok = 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE ok != 1")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: ok != 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE ok > 0")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: ok > 0"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE ok IN (0, 1)")).unwrap().rows,
                vec![vec![Int(2)]],
                "{phase} {src_name}: ok IN (0, 1)"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE ok BETWEEN 0 AND 1")).unwrap().rows,
                vec![vec![Int(2)]],
                "{phase} {src_name}: ok BETWEEN 0 AND 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE has(tags, 'x') = 1")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: has(tags, 'x') = 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE (id > 1) = 1")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: (id > 1) = 1"
            );
            assert_eq!(
                db.query(&format!("SELECT countIf(ok = 0) FROM {from_sql}")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: countIf(ok = 0)"
            );
            assert_eq!(
                db.query(&format!("SELECT max(ok) = 1 FROM {from_sql}")).unwrap().rows,
                vec![vec![Bool(true)]],
                "{phase} {src_name}: max(ok) = 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE ok IS DISTINCT FROM 1")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: ok IS DISTINCT FROM 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE equals(ok, 1)")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} {src_name}: equals(ok, 1)"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE n = true")).unwrap().rows,
                vec![vec![Int(0)]],
                "{phase} {src_name}: n = true stays 0"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM {from_sql} WHERE n = (1 = 1)")).unwrap().rows,
                vec![vec![Int(0)]],
                "{phase} {src_name}: n = (1 = 1) stays 0"
            );
        }

        // Spans (`attributes->'ok'`, `attributes.ok`, `attrs_bool['ok']`).
        for expr in ["attributes->'ok'", "attributes.ok", "attrs_bool['ok']"] {
            assert_eq!(
                db.query(&format!("SELECT count() FROM spans WHERE {expr} = 1")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} spans: {expr} = 1"
            );
            assert_eq!(
                db.query(&format!("SELECT count() FROM spans WHERE {expr} > 0")).unwrap().rows,
                vec![vec![Int(1)]],
                "{phase} spans: {expr} > 0"
            );
        }
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE attributes->'n' = true").unwrap().rows,
            vec![vec![Int(0)]],
            "{phase} spans: attributes->'n' = true stays 0"
        );
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE attributes->'n' = (1 = 1)").unwrap().rows,
            vec![vec![Int(0)]],
            "{phase} spans: attributes->'n' = (1 = 1) stays 0"
        );

        // External Parquet lake file.
        assert_eq!(
            db.query("SELECT count() FROM lake_flags WHERE ok = 1").unwrap().rows,
            vec![vec![Int(1)]],
            "{phase} lake: ok = 1"
        );
        assert_eq!(
            db.query("SELECT count() FROM lake_flags WHERE ok != 1").unwrap().rows,
            vec![vec![Int(1)]],
            "{phase} lake: ok != 1"
        );
        assert_eq!(
            db.query("SELECT count() FROM lake_flags WHERE ok > 0").unwrap().rows,
            vec![vec![Int(1)]],
            "{phase} lake: ok > 0"
        );
        assert_eq!(
            db.query("SELECT count() FROM lake_flags WHERE ok IN (0, 1)").unwrap().rows,
            vec![vec![Int(2)]],
            "{phase} lake: ok IN (0, 1)"
        );
        assert_eq!(
            db.query("SELECT count() FROM lake_flags WHERE ok BETWEEN 0 AND 1").unwrap().rows,
            vec![vec![Int(2)]],
            "{phase} lake: ok BETWEEN 0 AND 1"
        );
        assert_eq!(
            db.query("SELECT count() FROM lake_flags WHERE n = true").unwrap().rows,
            vec![vec![Int(0)]],
            "{phase} lake: n = true stays 0"
        );
        assert_eq!(
            db.query("SELECT id, NULLIF(ok, 1) FROM t ORDER BY id").unwrap().rows,
            vec![vec![Int(1), Null], vec![Int(2), Bool(false)]],
            "{phase} table: NULLIF(ok, 1)"
        );
    }
}

#[test]
fn bool_number_delete_and_recovery() {
    use JsonValue::Int;
    let g = DirGuard(temp_dir("bool_num_delete_recovery"));
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query("CREATE TABLE nums1 (n Int64) ENGINE = MergeTree ORDER BY n").unwrap();
        db.query("INSERT INTO nums1 VALUES (1)").unwrap();
        db.query("CREATE TABLE nums100 (n Int64) ENGINE = MergeTree ORDER BY n").unwrap();
        let vals: Vec<String> = (1..=100).map(|v| format!("({v})")).collect();
        db.query(&format!("INSERT INTO nums100 VALUES {}", vals.join(", "))).unwrap();

        for (tbl, flush_before, pred, keep_id) in [
            ("d_hot", false, "ok != 1", 1),
            ("d_flushed", true, "ok != 1", 1),
            ("d_cast", true, "ok != 1::INTEGER", 1),
            ("d_arith", true, "ok != (2 - 1)", 1),
            ("d_subq", true, "ok != (SELECT 1)", 1),
            ("d_in1", true, "ok IN (SELECT n FROM nums1)", 2),
            ("d_notin1", true, "ok NOT IN (SELECT n FROM nums1)", 1),
            ("d_in100", true, "ok IN (SELECT n FROM nums100)", 2),
            ("d_notin100", true, "ok NOT IN (SELECT n FROM nums100)", 1),
        ] {
            db.query(&format!(
                "CREATE TABLE {tbl} (id Int64, ok Bool) ENGINE = MergeTree ORDER BY id"
            ))
            .unwrap();
            db.query(&format!("INSERT INTO {tbl} VALUES (1, 1), (2, 0)")).unwrap();
            if flush_before {
                db.flush().unwrap();
            }
            let sel = db
                .query(&format!("SELECT count() FROM {tbl} WHERE {pred}"))
                .unwrap()
                .rows;
            assert_eq!(sel, vec![vec![Int(1)]], "SELECT parity for {tbl} ({pred})");
            db.query(&format!("DELETE FROM {tbl} WHERE {pred}")).unwrap();
            assert_eq!(
                db.query(&format!("SELECT id FROM {tbl} ORDER BY id")).unwrap().rows,
                vec![vec![Int(keep_id)]],
                "DELETE parity for {tbl} ({pred})"
            );
        }
    }

    // Reopen and verify all persisted deletes survived recovery.
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    for (tbl, keep_id) in [
        ("d_hot", 1),
        ("d_flushed", 1),
        ("d_cast", 1),
        ("d_arith", 1),
        ("d_subq", 1),
        ("d_in1", 2),
        ("d_notin1", 1),
        ("d_in100", 2),
        ("d_notin100", 1),
    ] {
        assert_eq!(
            db.query(&format!("SELECT id FROM {tbl} ORDER BY id")).unwrap().rows,
            vec![vec![Int(keep_id)]],
            "reopen recovery for {tbl}"
        );
    }
}
