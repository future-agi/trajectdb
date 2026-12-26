//! OTLP attribute lookup and predicates have the same semantics on every storage tier.
use std::{collections::HashMap, fs, path::PathBuf, sync::Arc};
use trajectdb::codec::json::JsonValue::{Int, String as Str};
use trajectdb::storage::attr_store::{DecodedAttrColRepr as Repr, DecodedAttrColumn};
use trajectdb::{DbConfig, SpanId, TrajectDb};

struct Store(PathBuf);
impl Store {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("attr_literals_{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(&self.0);
        cfg.enable_query_cache = false;
        TrajectDb::open(cfg).unwrap()
    }
    fn open_with_spill(&self, spill_threshold_bytes: usize) -> TrajectDb {
        let mut cfg = DbConfig::new(&self.0);
        cfg.enable_query_cache = false;
        cfg.query_spill_threshold_bytes = Some(spill_threshold_bytes);
        TrajectDb::open(cfg).unwrap()
    }
}
impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn ingest(db: &TrajectDb, n: u64, attrs: &str) {
    let payload = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"33333333333333333333333333333333","spanId":"{n:016x}","name":"step","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{attrs}]}}]}}]}}]}}"#
    );
    assert_eq!(db.ingest_otlp_json(&payload).unwrap(), 1);
}

#[test]
fn tra360_boolean_comparison_in_every_string_representation() {
    use trajectdb::codec::{columnar::FsstStringCol, fsst::FsstTable};
    let table = Arc::new(FsstTable::train(&[b"True", b"False"]));
    let data = table.compress_str(b"True");
    let col = FsstStringCol {
        table,
        offsets: vec![0, data.len() as u32],
        data,
    };
    for repr in [
        Repr::DictStr {
            row_ids: vec![0],
            dict: vec!["True".into()],
            val_ids: vec![0],
        },
        Repr::DictStrRle {
            row_ids: vec![0],
            dict: vec!["True".into()],
            run_ids: vec![0],
            run_ends: vec![1],
        },
        Repr::DirectStr {
            row_ids: vec![0],
            vals: vec!["True".into()],
        },
        Repr::FsstStr {
            row_ids: vec![0],
            col,
        },
        Repr::Map(HashMap::from([(0, Str("True".into()))])),
    ] {
        let column = DecodedAttrColumn { repr };
        for eq in [true, false] {
            let mut mask = [0];
            column.eval_bool_cmp_mask(true, eq, 2, &mut mask);
            assert_eq!(mask, [u64::from(eq)], "{column:?}");
        }
    }
}

#[test]
fn tra360_boolean_strings_and_nulls_across_flush() {
    for (yes, no, overflow) in [
        (r#""stringValue":"True""#, r#""stringValue":"FALSE""#, false),
        (r#""stringValue":"true""#, r#""stringValue":"false""#, false),
        (r#""boolValue":true"#, r#""boolValue":false"#, false),
        (r#""stringValue":"TRUE""#, r#""stringValue":"False""#, true),
    ] {
        let dir = Store::new();
        let db = dir.open();
        let extra = if overflow {
            (0..2050)
                .map(|i| format!(r#"{{"key":"a_{i}","value":{{"intValue":"1"}}}},"#))
                .collect::<String>()
        } else {
            String::new()
        };
        for (n, inner) in [(1, yes), (2, no)] {
            ingest(
                &db,
                n,
                &format!(r#"{extra}{{"key":"cache_hit","value":{{{inner}}}}}"#),
            );
        }
        ingest(&db, 3, "");
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            for (condition, id) in [
                ("= true", 1),
                ("= false", 2),
                ("!= true", 2),
                ("!= false", 1),
            ] {
                let filter = format!("attributes->'cache_hit' {condition}");
                assert_eq!(
                    db.query(&format!("SELECT count(*) FROM spans WHERE {filter}"))
                        .unwrap()
                        .rows,
                    vec![vec![Int(1)]],
                    "{phase} {filter}"
                );
                let rows = db
                    .query(&format!("SELECT span_id FROM spans AS s WHERE {filter}"))
                    .unwrap()
                    .rows;
                assert_eq!(
                    rows,
                    vec![vec![Str(format!("{id:016x}"))]],
                    "{phase} {filter}"
                );
            }
        }
    }
}

#[test]
fn tra361_numeric_arrow_preserves_object_keys_and_indexes_arrays() {
    let dir = Store::new();
    let db = dir.open();
    let attrs = r#"{"key":"tool_calls","value":{"arrayValue":{"values":[{"kvlistValue":{"values":[{"key":"name","value":{"stringValue":"search"}}]}}]}}},{"key":"m","value":{"kvlistValue":{"values":[{"key":"0","value":{"kvlistValue":{"values":[{"key":"name","value":{"stringValue":"x"}}]}}}]}}}"#;
    ingest(&db, 3, attrs);
    let check = |db: &TrajectDb, n| {
        for src in ["spans", "spans AS s"] {
            let sql = format!(
                "SELECT count(attributes->'tool_calls'->0->'name') AS a, count(attributes->'tool_calls[0].name') AS b, count(attributes->'tool_calls'->5->'name') AS absent, count(attributes->'m'->0->'name') AS obj FROM {src}"
            );
            assert_eq!(
                db.query(&sql).unwrap().rows,
                vec![vec![Int(n), Int(n), Int(0), Int(n)]],
                "{src}"
            );
        }
        assert_eq!(
            db.query("SELECT count(attributes->'tool_calls') FROM spans")
                .unwrap()
                .rows,
            vec![vec![Int(n)]]
        );
        let sql = "SELECT attributes->'tool_calls'->0->'name' FROM spans WHERE attributes->'tool_calls'->0->'name' = 'search' LIMIT 1";
        assert_eq!(
            db.query(sql).unwrap().rows,
            vec![vec![Str("search".into())]]
        );
    };
    check(&db, 1);
    db.flush().unwrap();
    check(&db, 1);
    drop(db);
    let db = dir.open();
    check(&db, 1);
    ingest(&db, 4, &attrs.replace("search", "fetch"));
    ingest(&db, 5, "");
    check(&db, 2);
    db.flush().unwrap();
    check(&db, 2);
}

#[test]
fn tra360_inequality_counts_other_present_values_but_not_nulls() {
    let dir = Store::new();
    let db = dir.open();
    ingest(&db, 1, r#"{"key":"flag","value":{"intValue":"1"}}"#);
    ingest(&db, 2, "");
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db.flush().unwrap();
        }
        let sql = "SELECT count() FROM spans WHERE attributes->'flag' != true";
        assert_eq!(db.query(sql).unwrap().rows, vec![vec![Int(1)]], "{phase}");
    }
}

#[test]
fn bool_attr_number() {
    let dir = Store::new();
    let db = dir.open();
    ingest(
        &db,
        1,
        r#"{"key":"b","value":{"boolValue":true}},{"key":"n","value":{"intValue":"1"}}"#,
    );
    ingest(
        &db,
        2,
        r#"{"key":"b","value":{"boolValue":false}},{"key":"n","value":{"intValue":"0"}}"#,
    );
    ingest(&db, 3, "");

    db.query("CREATE VIEW v_spans AS SELECT span_id, attributes FROM spans")
        .unwrap();

    // 1. Raw spans path (before any MV exists) and SQL view, both hot and cold.
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db.flush().unwrap();
        }
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE attributes->'b' = 1")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: raw attributes->'b' = 1"
        );
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE attributes->'b' > 0")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: raw attributes->'b' > 0"
        );
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE attributes->'n' = true")
                .unwrap()
                .rows,
            vec![vec![Int(0)]],
            "{phase}: raw attributes->'n' = true keeps numeric-attr vs bool-literal rule"
        );
        assert_eq!(
            db.query("SELECT count() FROM spans WHERE attributes->'n' IN (true)")
                .unwrap()
                .rows,
            vec![vec![Int(0)]],
            "{phase}: raw attributes->'n' IN (true)"
        );
        assert_eq!(
            db.query("SELECT count() FROM v_spans WHERE attributes->'b' = 1")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: view attributes->'b' = 1"
        );
        assert_eq!(
            db.query("SELECT count() FROM v_spans WHERE attributes->'b' > 0")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: view attributes->'b' > 0"
        );
        assert_eq!(
            db.query("SELECT count() FROM v_spans WHERE attributes->'n' = true")
                .unwrap()
                .rows,
            vec![vec![Int(0)]],
            "{phase}: view attributes->'n' = true"
        );
        assert_eq!(
            db.query(
                "SELECT count(*) FROM (SELECT attributes->'n' AS v FROM spans LIMIT 10) WHERE v = true"
            )
            .unwrap()
            .rows,
            vec![vec![Int(0)]],
            "{phase}: derived table over spans with LIMIT keeps non-coercing comparison"
        );
        assert_eq!(
            db.query(
                "SELECT count(*) FROM (SELECT attributes->'n' AS v FROM spans) d WHERE v = true"
            )
            .unwrap()
            .rows,
            vec![vec![Int(0)]],
            "{phase}: plain derived table over spans keeps non-coercing comparison"
        );
    }

    // 2. Transparent materialized view rewrite path (`mv_rewrite.rs::json_eq_loose`).
    db.query(
        "CREATE MATERIALIZED VIEW mv_bool_attr POPULATE AS \
         SELECT attributes->'b' AS b, attributes->'n' AS n, count(*) AS cnt \
         FROM spans GROUP BY attributes->'b', attributes->'n'",
    )
    .unwrap();
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE attributes->'b' = 1")
            .unwrap()
            .rows,
        vec![vec![Int(1)]],
        "mv rewrite: attributes->'b' = 1"
    );
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE attributes->'b' IN (1)")
            .unwrap()
            .rows,
        vec![vec![Int(1)]],
        "mv rewrite: attributes->'b' IN (1)"
    );
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE attributes->'n' = true")
            .unwrap()
            .rows,
        vec![vec![Int(0)]],
        "mv rewrite: attributes->'n' = true"
    );
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE attributes->'n' IN (true)")
            .unwrap()
            .rows,
        vec![vec![Int(0)]],
        "mv rewrite: attributes->'n' IN (true)"
    );
}

fn http_coord_query(addr: &str, sql: &str) -> Vec<Vec<trajectdb::codec::json::JsonValue>> {
    use std::collections::BTreeMap;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::codec::json::{self, JsonValue};

    let mut body_map = BTreeMap::new();
    body_map.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(body_map).to_canonical_string();
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(addr).expect("connect coordinator");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header = String::from_utf8_lossy(&raw[..sep]);
    assert!(
        header.starts_with("HTTP/1.1 200"),
        "coordinator query failed: {header}\nSQL: {sql}\nBody: {}",
        String::from_utf8_lossy(&raw[sep + 4..])
    );
    let parsed = json::parse(&String::from_utf8_lossy(&raw[sep + 4..])).expect("valid JSON");
    let cols: Vec<String> = parsed
        .get("columns")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    parsed
        .get("rows")
        .and_then(|r| r.as_array())
        .map(|arr| {
            arr.iter()
                .map(|row| match row {
                    JsonValue::Array(a) => a.clone(),
                    JsonValue::Object(m) => cols
                        .iter()
                        .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect(),
                    other => vec![other.clone()],
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn numeric_span_attr_bool_literal_exception_consistent_across_all_paths() {
    use trajectdb::cluster::coordinator::{
        parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::codec::json::JsonValue::Bool;
    use trajectdb::server::http::spawn_server;

    let attr_exprs = ["attributes->'n'", "cache_hit"];
    let predicates = [
        "= true",
        "IN (true)",
        "> false",
        "BETWEEN false AND true",
    ];

    let assert_all_paths = |db: &TrajectDb, label: &str| {
        for attr in attr_exprs {
            for pred in predicates {
                let where_sql = format!("SELECT count(*) FROM spans WHERE {attr} {pred}");
                assert_eq!(
                    db.query(&where_sql).unwrap().rows,
                    vec![vec![Int(0)]],
                    "{label}: {where_sql}"
                );
                let having_sql = format!(
                    "SELECT {attr} AS v, count(*) FROM spans GROUP BY {attr} HAVING {attr} {pred}"
                );
                assert!(
                    db.query(&having_sql).unwrap().rows.is_empty(),
                    "{label}: {having_sql}"
                );
                let having_alias_sql = format!(
                    "SELECT {attr} AS v, count(*) FROM spans GROUP BY {attr} HAVING v {pred}"
                );
                assert!(
                    db.query(&having_alias_sql).unwrap().rows.is_empty(),
                    "{label}: {having_alias_sql}"
                );
            }

            // One query per path that MUST find rows (verifies data is present and predicates fire).
            let where_hit_sql = format!("SELECT count(*) FROM spans WHERE {attr} = 1");
            assert_eq!(
                db.query(&where_hit_sql).unwrap().rows,
                vec![vec![Int(1)]],
                "{label}: {where_hit_sql}"
            );
            let where_neq_sql = format!("SELECT count(*) FROM spans WHERE {attr} != true");
            assert_eq!(
                db.query(&where_neq_sql).unwrap().rows,
                vec![vec![Int(2)]],
                "{label}: {where_neq_sql}"
            );
            let having_hit_sql = format!(
                "SELECT {attr} AS v, count(*) FROM spans GROUP BY {attr} HAVING v = 1"
            );
            assert_eq!(
                db.query(&having_hit_sql).unwrap().rows,
                vec![vec![Int(1), Int(1)]],
                "{label}: {having_hit_sql}"
            );

            // ORDER BY referencing alias compared with `true`: group 0 must win over group 1.
            let order_by_sql = format!(
                "SELECT {attr} AS v, count(*) FROM spans WHERE {attr} IS NOT NULL \
                 GROUP BY {attr} ORDER BY v = true DESC, v LIMIT 1"
            );
            assert_eq!(
                db.query(&order_by_sql).unwrap().rows,
                vec![vec![Int(0), Int(1)]],
                "{label}: {order_by_sql}"
            );

            // Alias reused in the SELECT list: `v = true` stays false for both 0 and 1.
            let alias_select_sql = format!(
                "SELECT {attr} AS v, (v = true) AS hit, count(*) FROM spans \
                 WHERE {attr} IS NOT NULL GROUP BY {attr} ORDER BY v"
            );
            assert_eq!(
                db.query(&alias_select_sql).unwrap().rows,
                vec![
                    vec![Int(0), Bool(false), Int(1)],
                    vec![Int(1), Bool(false), Int(1)],
                ],
                "{label}: {alias_select_sql}"
            );
        }
    };

    // 1. In-memory (hot + cold fast-path) and Materialized Views on a single server.
    let dir_mem = Store::new();
    let db_mem = dir_mem.open();
    ingest(&db_mem, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
    ingest(&db_mem, 2, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);
    ingest(&db_mem, 3, r#"{"key":"n","value":{"intValue":"0"}}"#);
    ingest(&db_mem, 4, r#"{"key":"cache_hit","value":{"intValue":"0"}}"#);

    assert_all_paths(&db_mem, "hot-in-memory");
    db_mem.flush().unwrap();
    assert_all_paths(&db_mem, "cold-fast-path");

    // Materialized views covering promoted `cache_hit` and `attributes->'n'`.
    db_mem
        .query(
            "CREATE MATERIALIZED VIEW mv_cache_hit_bool POPULATE AS \
             SELECT cache_hit, count(*) AS cnt FROM spans GROUP BY cache_hit",
        )
        .unwrap();
    db_mem
        .query(
            "CREATE MATERIALIZED VIEW mv_attr_n_bool POPULATE AS \
             SELECT attributes->'n' AS n, count(*) AS cnt FROM spans GROUP BY attributes->'n'",
        )
        .unwrap();
    for attr in attr_exprs {
        for pred in predicates {
            let sql = format!("SELECT count(*) FROM spans WHERE {attr} {pred}");
            assert_eq!(
                db_mem.query(&sql).unwrap().rows,
                vec![vec![Int(0)]],
                "mv-rewrite: {sql}"
            );
        }
        // Positive MV rewrite query that must find a row.
        let hit_sql = format!("SELECT count(*) FROM spans WHERE {attr} = 1");
        assert_eq!(
            db_mem.query(&hit_sql).unwrap().rows,
            vec![vec![Int(1)]],
            "mv-rewrite positive: {hit_sql}"
        );
    }

    // DELETE (and ALTER TABLE spans DELETE) with CAST(1 AS Bool), `(SELECT true)`, and `(1 = 1)`
    // must fold and agree with SELECT (deletes 0 spans).
    for attr in attr_exprs {
        for rhs in ["CAST(1 AS Bool)", "(SELECT true)", "(1 = 1)"] {
            let sel_sql = format!("SELECT count(*) FROM spans WHERE {attr} = {rhs}");
            assert_eq!(
                db_mem.query(&sel_sql).unwrap().rows,
                vec![vec![Int(0)]],
                "select folded bool: {sel_sql}"
            );
            let del_sql = format!("DELETE FROM spans WHERE {attr} = {rhs}");
            assert_eq!(
                db_mem.query(&del_sql).unwrap().rows,
                vec![vec![Str("DELETE".into()), Int(0)]],
                "delete folded bool: {del_sql}"
            );
            let alt_sql = format!("ALTER TABLE spans DELETE WHERE {attr} = {rhs}");
            assert_eq!(
                db_mem.query(&alt_sql).unwrap().rows,
                vec![vec![Str("ALTER TABLE spans".into()), Int(0)]],
                "alter delete folded bool: {alt_sql}"
            );
        }
    }
    assert_eq!(
        db_mem.query("SELECT count(*) FROM spans").unwrap().rows,
        vec![vec![Int(4)]],
        "all 4 numeric-attribute spans must remain after folded-bool DELETEs"
    );

    // Sanity check: DELETE still matches a boolean span attribute compared with numeric 1 / `(SELECT 1)`.
    ingest(&db_mem, 5, r#"{"key":"b","value":{"boolValue":true}}"#);
    assert_eq!(
        db_mem
            .query("DELETE FROM spans WHERE attributes->'b' = 1")
            .unwrap()
            .rows,
        vec![vec![Str("DELETE".into()), Int(1)]]
    );
    ingest(&db_mem, 6, r#"{"key":"b","value":{"boolValue":true}}"#);
    assert_eq!(
        db_mem
            .query("DELETE FROM spans WHERE attributes->'b' = (SELECT 1)")
            .unwrap()
            .rows,
        vec![vec![Str("DELETE".into()), Int(1)]]
    );

    // 2. Tiny spill limit (exercises both general external-spill and fast-path external-spill).
    let dir_spill = Store::new();
    let db_spill = dir_spill.open_with_spill(1);
    ingest(&db_spill, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
    ingest(&db_spill, 2, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);
    ingest(&db_spill, 3, r#"{"key":"n","value":{"intValue":"0"}}"#);
    ingest(&db_spill, 4, r#"{"key":"cache_hit","value":{"intValue":"0"}}"#);
    assert_all_paths(&db_spill, "hot-spill");
    db_spill.flush().unwrap();
    assert_all_paths(&db_spill, "cold-spill");

    // 3. 2-shard Coordinator (WHERE, HAVING, ORDER BY, alias reused in SELECT, and positive hits).
    let dir_s0 = Store::new();
    let dir_s1 = Store::new();
    let db_s0 = dir_s0.open();
    let db_s1 = dir_s1.open();
    ingest(&db_s0, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
    ingest(&db_s0, 2, r#"{"key":"cache_hit","value":{"intValue":"0"}}"#);
    ingest(&db_s1, 3, r#"{"key":"n","value":{"intValue":"0"}}"#);
    ingest(&db_s1, 4, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);
    let srv0 = spawn_server(db_s0.clone(), "127.0.0.1:0", 2).unwrap();
    let srv1 = spawn_server(db_s1.clone(), "127.0.0.1:0", 2).unwrap();
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    for phase in ["2shard-hot", "2shard-cold"] {
        if phase == "2shard-cold" {
            db_s0.flush().unwrap();
            db_s1.flush().unwrap();
        }
        for attr in attr_exprs {
            for pred in predicates {
                let where_sql = format!("SELECT count(*) FROM spans WHERE {attr} {pred}");
                assert_eq!(
                    http_coord_query(&coord_addr, &where_sql),
                    vec![vec![Int(0)]],
                    "{phase}: {where_sql}"
                );
                let having_sql = format!(
                    "SELECT {attr} AS v, count(*) FROM spans GROUP BY {attr} HAVING {attr} {pred}"
                );
                assert!(
                    http_coord_query(&coord_addr, &having_sql).is_empty(),
                    "{phase}: {having_sql}"
                );
                let having_alias_sql = format!(
                    "SELECT {attr} AS v, count(*) FROM spans GROUP BY {attr} HAVING v {pred}"
                );
                assert!(
                    http_coord_query(&coord_addr, &having_alias_sql).is_empty(),
                    "{phase}: {having_alias_sql}"
                );
            }
            // Positive query that must find a row on the 2-shard path.
            let where_hit = format!("SELECT count(*) FROM spans WHERE {attr} = 1");
            assert_eq!(
                http_coord_query(&coord_addr, &where_hit),
                vec![vec![Int(1)]],
                "{phase}: {where_hit}"
            );
            let having_hit = format!(
                "SELECT {attr} AS v, count(*) FROM spans GROUP BY {attr} HAVING v = 1"
            );
            assert_eq!(
                http_coord_query(&coord_addr, &having_hit),
                vec![vec![Int(1), Int(1)]],
                "{phase}: {having_hit}"
            );
            // ORDER BY on 2-shard coordinator (reusing alias `v` in `(v = true) AS hit`).
            let order_by_sql = format!(
                "SELECT {attr} AS v, (v = true) AS hit, count(*) FROM spans WHERE {attr} IS NOT NULL \
                 GROUP BY {attr} ORDER BY hit DESC, v LIMIT 1"
            );
            assert_eq!(
                http_coord_query(&coord_addr, &order_by_sql),
                vec![vec![Int(0), Bool(false), Int(1)]],
                "{phase}: {order_by_sql}"
            );
            // Alias reused in SELECT list on 2-shard coordinator.
            let alias_select_sql = format!(
                "SELECT {attr} AS v, (v = true) AS hit, count(*) FROM spans \
                 WHERE {attr} IS NOT NULL GROUP BY {attr} ORDER BY v"
            );
            assert_eq!(
                http_coord_query(&coord_addr, &alias_select_sql),
                vec![
                    vec![Int(0), Bool(false), Int(1)],
                    vec![Int(1), Bool(false), Int(1)],
                ],
                "{phase}: {alias_select_sql}"
            );
        }
    }
    coord.stop();
    srv0.stop();
    srv1.stop();
}

#[test]
fn spans_bool_literal_order_by_alias_and_two_shard_parity() {
    use trajectdb::cluster::coordinator::{
        parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
    };
    use trajectdb::codec::json::JsonValue::{Bool, Null};
    use trajectdb::server::http::spawn_server;

    // 1. `ORDER BY v = true DESC, v LIMIT 1` with n = 1 and n = 0 must return group 0
    // in memory (hot & cold) and with spill (hot & cold).
    let q_order = "SELECT name, attributes->'n' AS v, count(*) FROM spans \
                   GROUP BY attributes->'n' ORDER BY v = true DESC, v LIMIT 1";
    for use_spill in [false, true] {
        let dir = Store::new();
        let db = if use_spill {
            dir.open_with_spill(1)
        } else {
            dir.open()
        };
        ingest(&db, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
        ingest(&db, 2, r#"{"key":"n","value":{"intValue":"0"}}"#);
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            let rows = db.query(q_order).unwrap().rows;
            assert_eq!(
                rows,
                vec![vec![Str("step".into()), Int(0), Int(1)]],
                "spill={use_spill} phase={phase}: {q_order}"
            );
        }
    }

    // 2. `SELECT cache_hit = true AS hit, count(*) FROM spans GROUP BY cache_hit` with 1 -> false.
    let q_cache = "SELECT cache_hit = true AS hit, count(*) FROM spans GROUP BY cache_hit";
    for use_spill in [false, true] {
        let dir = Store::new();
        let db = if use_spill {
            dir.open_with_spill(1)
        } else {
            dir.open()
        };
        ingest(&db, 1, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);
        for phase in ["hot", "cold"] {
            if phase == "cold" {
                db.flush().unwrap();
            }
            let rows = db.query(q_cache).unwrap().rows;
            assert_eq!(
                rows,
                vec![vec![Bool(false), Int(1)]],
                "spill={use_spill} phase={phase}: {q_cache}"
            );
        }
    }

    // 3. `SELECT attributes->'n' AS v, if(v = true, count(*), 0) AS x FROM spans GROUP BY attributes->'n'`
    // on two shards, with and without a HAVING: identical results with x = 0.
    let dir_s0 = Store::new();
    let dir_s1 = Store::new();
    let db_s0 = dir_s0.open();
    let db_s1 = dir_s1.open();
    ingest(
        &db_s0,
        1,
        r#"{"key":"n","value":{"intValue":"1"}},{"key":"b","value":{"boolValue":true}},{"key":"gen_ai.usage.input_tokens","value":{"intValue":"1"}}"#,
    );
    ingest(
        &db_s1,
        2,
        r#"{"key":"n","value":{"intValue":"1"}},{"key":"b","value":{"boolValue":true}}"#,
    );
    ingest(
        &db_s1,
        3,
        r#"{"key":"n","value":{"intValue":"0"}},{"key":"b","value":{"boolValue":false}}"#,
    );
    for (db_shard, row_sql) in [(&db_s0, "(1, 1)"), (&db_s1, "(2, 0)")] {
        db_shard
            .query("CREATE TABLE ct_nullif (id Int64, n Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db_shard
            .query(&format!("INSERT INTO ct_nullif VALUES {row_sql}"))
            .unwrap();
    }
    let srv0 = spawn_server(db_s0.clone(), "127.0.0.1:0", 2).unwrap();
    let srv1 = spawn_server(db_s1.clone(), "127.0.0.1:0", 2).unwrap();
    let spec = format!("0=http://{},1=http://{}", srv0.addr, srv1.addr);
    let ring = parse_shard_spec(&spec).unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_addr = coord.addr.to_string();

    let q_no_having = "SELECT attributes->'n' AS v, if(v = true, count(*), 0) AS x \
                       FROM spans GROUP BY attributes->'n' ORDER BY v";
    let q_with_having = "SELECT attributes->'n' AS v, if(v = true, count(*), 0) AS x \
                         FROM spans GROUP BY attributes->'n' HAVING count(*) > 0 ORDER BY v";
    let q_nullif_no_having = "SELECT attributes->'n' AS v, NULLIF(v, true) AS x \
                              FROM spans GROUP BY attributes->'n' ORDER BY v";
    let q_nullif_with_having = "SELECT attributes->'n' AS v, NULLIF(v, true) AS x \
                                FROM spans GROUP BY attributes->'n' HAVING count(*) > 0 ORDER BY v";
    let q_nullif_bool = "SELECT attributes->'b' AS b, NULLIF(b, 1) AS x \
                         FROM spans GROUP BY attributes->'b' ORDER BY b";
    let q_ct_nullif = "SELECT id, NULLIF(max(n), true) AS x, NULLIF(1, true) AS c \
                       FROM ct_nullif GROUP BY id ORDER BY id";
    let expected_if = vec![vec![Int(0), Int(0)], vec![Int(1), Int(0)]];
    let expected_nullif = vec![vec![Int(0), Int(0)], vec![Int(1), Int(1)]];
    let expected_nullif_bool = vec![
        vec![Bool(false), Bool(false)],
        vec![Bool(true), Null],
    ];
    let expected_ct_nullif = vec![
        vec![Int(1), Null, Null],
        vec![Int(2), Int(0), Null],
    ];
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db_s0.flush().unwrap();
            db_s1.flush().unwrap();
        }
        let no_hav = http_coord_query(&coord_addr, q_no_having);
        let with_hav = http_coord_query(&coord_addr, q_with_having);
        assert_eq!(no_hav, expected_if, "{phase}: without HAVING");
        assert_eq!(with_hav, expected_if, "{phase}: with HAVING");
        assert_eq!(no_hav, with_hav, "{phase}: with vs without HAVING must match");

        // Single-node AND 2-shard NULLIF(v, true) on spans must keep v non-NULL (v1.13.2 rule),
        // while NULLIF(b, 1) on spans and NULLIF(max(n), true) / NULLIF(1, true) on custom tables
        // compare Bool as 1/0.
        assert_eq!(
            db_s1.query(q_nullif_no_having).unwrap().rows,
            expected_nullif,
            "{phase}: single-node NULLIF(v, true) without HAVING"
        );
        assert_eq!(
            db_s1.query(q_nullif_with_having).unwrap().rows,
            expected_nullif,
            "{phase}: single-node NULLIF(v, true) with HAVING"
        );
        assert_eq!(
            http_coord_query(&coord_addr, q_nullif_no_having),
            expected_nullif,
            "{phase}: 2-shard NULLIF(v, true) without HAVING"
        );
        assert_eq!(
            http_coord_query(&coord_addr, q_nullif_with_having),
            expected_nullif,
            "{phase}: 2-shard NULLIF(v, true) with HAVING"
        );
        assert_eq!(
            db_s1.query(q_nullif_bool).unwrap().rows,
            expected_nullif_bool,
            "{phase}: single-node NULLIF(b, 1) on spans"
        );
        assert_eq!(
            http_coord_query(&coord_addr, q_nullif_bool),
            expected_nullif_bool,
            "{phase}: 2-shard NULLIF(b, 1) on spans"
        );
        assert_eq!(
            db_s0.query(q_ct_nullif).unwrap().rows,
            vec![vec![Int(1), Null, Null]],
            "{phase}: single-node custom table NULLIF(max(n), true) and NULLIF(1, true)"
        );
        assert_eq!(
            http_coord_query(&coord_addr, q_ct_nullif),
            expected_ct_nullif,
            "{phase}: 2-shard custom table NULLIF(max(n), true) and NULLIF(1, true)"
        );
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT name, NULLIF(max(input_tokens), true) AS x FROM spans GROUP BY name",
            ),
            vec![vec![Str("step".into()), Int(1)]],
            "{phase}: 2-shard coordinator NULLIF(max(input_tokens), true) on spans"
        );

        // Folded constants in HAVING and SELECT on 2 shards (`v = (1 = 1)`).
        let q_hav_const = "SELECT attributes->'n' AS v, count(*) FROM spans \
                           GROUP BY attributes->'n' HAVING v = (1 = 1)";
        assert!(
            db_s1.query(q_hav_const).unwrap().rows.is_empty(),
            "{phase}: single-node HAVING v = (1 = 1) on spans"
        );
        assert!(
            http_coord_query(&coord_addr, q_hav_const).is_empty(),
            "{phase}: 2-shard HAVING v = (1 = 1) on spans"
        );
        let q_sel_const = "SELECT attributes->'n' AS v, if(v = (1 = 1), count(*), 0) AS x \
                           FROM spans GROUP BY attributes->'n' ORDER BY v";
        assert_eq!(
            http_coord_query(&coord_addr, q_sel_const),
            expected_if,
            "{phase}: 2-shard SELECT if(v = (1 = 1), count(*), 0)"
        );

        // Derived tables over spans give 0 everywhere (with and without LIMIT) on 2 shards.
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT count(*) FROM (SELECT attributes->'n' AS v FROM spans) d WHERE v = true",
            ),
            vec![vec![Int(0)]],
            "{phase}: 2-shard plain derived table over spans keeps non-coercing comparison"
        );
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT count(*) FROM (SELECT attributes->'n' AS v FROM spans LIMIT 10) d WHERE v = true",
            ),
            vec![vec![Int(0)]],
            "{phase}: 2-shard LIMIT derived table over spans keeps non-coercing comparison"
        );

        // Two-shard JOINs reading spans (WHERE, ON, HAVING, ORDER BY).
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT count(*) FROM spans s INNER JOIN ct_nullif c ON s.name = 'step' WHERE c.n = true",
            ),
            vec![vec![Int(0)]],
            "{phase}: 2-shard JOIN reading spans WHERE c.n = true"
        );
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT count(*) FROM spans s INNER JOIN ct_nullif c ON s.name = 'step' WHERE c.n != true",
            ),
            vec![vec![Int(6)]],
            "{phase}: 2-shard JOIN reading spans WHERE c.n != true"
        );
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT count(*) FROM spans s INNER JOIN ct_nullif c ON s.name = 'step' AND c.n = true",
            ),
            vec![vec![Int(0)]],
            "{phase}: 2-shard JOIN reading spans ON c.n = true"
        );
        assert!(
            http_coord_query(
                &coord_addr,
                "SELECT c.id, max(c.n) FROM spans s INNER JOIN ct_nullif c ON s.name = 'step' \
                 GROUP BY c.id HAVING max(c.n) = true",
            )
            .is_empty(),
            "{phase}: 2-shard JOIN reading spans HAVING max(c.n) = true"
        );
        assert_eq!(
            http_coord_query(
                &coord_addr,
                "SELECT c.n FROM spans s INNER JOIN ct_nullif c ON s.name = 'step' \
                 GROUP BY c.n ORDER BY c.n = true DESC, c.n LIMIT 1",
            ),
            vec![vec![Int(0)]],
            "{phase}: 2-shard JOIN reading spans ORDER BY c.n = true DESC, c.n LIMIT 1"
        );
    }
    coord.stop();
    srv0.stop();
    srv1.stop();

    // 4. Statement-level spans rule also covers known numeric columns on spans (e.g. HAVING
    // max(input_tokens) = true) and JOINs involving spans, while standalone custom tables
    // continue comparing numbers with true/false as 1/0.
    let dir_join = Store::new();
    let db_join = dir_join.open();
    let payload = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"33333333333333333333333333333333","spanId":"0000000000000001","name":"step","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{"key":"gen_ai.usage.input_tokens","value":{"intValue":"1"}}]}]}]}]}"#;
    assert_eq!(db_join.ingest_otlp_json(payload).unwrap(), 1);
    db_join
        .query("CREATE TABLE ct_flags (name String, n Int64) ENGINE = MergeTree ORDER BY name")
        .unwrap();
    db_join
        .query("INSERT INTO ct_flags VALUES ('step', 1)")
        .unwrap();
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db_join.flush().unwrap();
        }
        assert!(
            db_join
                .query("SELECT name, max(input_tokens) FROM spans GROUP BY name HAVING max(input_tokens) = true")
                .unwrap()
                .rows
                .is_empty(),
            "{phase}: HAVING max(input_tokens) = true on spans"
        );
        assert!(
            db_join
                .query("SELECT name, max(input_tokens) AS cache_hit FROM spans GROUP BY name HAVING cache_hit = true")
                .unwrap()
                .rows
                .is_empty(),
            "{phase}: HAVING max(input_tokens) AS cache_hit = true on spans"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM spans s INNER JOIN ct_flags c ON s.name = c.name WHERE c.n = true")
                .unwrap()
                .rows,
            vec![vec![Int(0)]],
            "{phase}: JOIN reading spans keeps non-coercing number vs bool literal"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM ct_flags WHERE n = true")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: standalone custom table compares number with true as 1"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM spans s INNER JOIN ct_flags c ON s.name = c.name WHERE c.n != true")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: JOIN reading spans WHERE c.n != true must keep row"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM ct_flags c INNER JOIN spans s ON c.name = s.name WHERE c.n != true")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: custom table LEFT joined to spans WHERE c.n != true must keep row"
        );

        // Quantified `= ANY(ARRAY[true])` / `!= ALL(ARRAY[true])` and `NULLIF(max(input_tokens), true)`
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM spans WHERE input_tokens = ANY(ARRAY[true])")
                .unwrap()
                .rows,
            vec![vec![Int(0)]],
            "{phase}: spans input_tokens = ANY(ARRAY[true])"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM spans WHERE input_tokens != ALL(ARRAY[true])")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: spans input_tokens != ALL(ARRAY[true])"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM ct_flags WHERE n = ANY(ARRAY[true])")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: custom table n = ANY(ARRAY[true])"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM ct_flags WHERE n = ALL(ARRAY[true])")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: custom table n = ALL(ARRAY[true])"
        );
        assert_eq!(
            db_join
                .query("SELECT name, NULLIF(max(input_tokens), true) FROM spans GROUP BY name")
                .unwrap()
                .rows,
            vec![vec![Str("step".into()), Int(1)]],
            "{phase}: single-node NULLIF(max(input_tokens), true) on spans"
        );
    }

    // Filter pushed to right side of a JOIN (`spans JOIN scores WHERE c.value_num != true`)
    // must NOT drop the score row when the outer statement reads spans.
    db_join
        .query("INSERT INTO scores (trace_id, span_id, name, value_num) VALUES ('33333333333333333333333333333333', '0000000000000001', 'quality', 1.0)")
        .unwrap();
    for phase in ["hot", "cold"] {
        if phase == "cold" {
            db_join.flush().unwrap();
        }
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM spans s INNER JOIN scores c ON s.span_id = c.span_id WHERE c.value_num != true")
                .unwrap()
                .rows,
            vec![vec![Int(1)]],
            "{phase}: spans JOIN scores WHERE c.value_num != true must keep row"
        );
        assert_eq!(
            db_join
                .query("SELECT count(*) FROM spans s INNER JOIN scores c ON s.span_id = c.span_id WHERE c.value_num = true")
                .unwrap()
                .rows,
            vec![vec![Int(0)]],
            "{phase}: spans JOIN scores WHERE c.value_num = true must match 0 rows"
        );
    }
}
