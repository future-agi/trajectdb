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
    }

    // 2. Transparent materialized view rewrite path (`mv_rewrite.rs::json_eq_loose_for_key`).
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
    use trajectdb::server::http::spawn_server;

    let attr_exprs = ["attributes->'n'", "cache_hit"];
    let predicates = [
        "= true",
        "IN (true)",
        "> false",
        "BETWEEN false AND true",
    ];

    let assert_all_zero = |db: &TrajectDb, label: &str| {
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
        }
    };

    // 1. In-memory (hot + cold fast-path) and Materialized Views on a single server.
    let dir_mem = Store::new();
    let db_mem = dir_mem.open();
    ingest(&db_mem, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
    ingest(&db_mem, 2, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);

    assert_all_zero(&db_mem, "hot-in-memory");
    db_mem.flush().unwrap();
    assert_all_zero(&db_mem, "cold-fast-path");

    // Materialized views covering promoted `cache_hit` and `attributes->'n'`.
    db_mem
        .query(
            "CREATE MATERIALIZED VIEW mv_cache_hit_bool POPULATE AS              SELECT cache_hit, count(*) AS cnt FROM spans GROUP BY cache_hit",
        )
        .unwrap();
    db_mem
        .query(
            "CREATE MATERIALIZED VIEW mv_attr_n_bool POPULATE AS              SELECT attributes->'n' AS n, count(*) AS cnt FROM spans GROUP BY attributes->'n'",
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
    }

    // DELETE with constant CAST(1 AS Bool) must agree with SELECT (deletes 0 spans).
    for attr in attr_exprs {
        let sel_sql = format!("SELECT count(*) FROM spans WHERE {attr} = CAST(1 AS Bool)");
        assert_eq!(
            db_mem.query(&sel_sql).unwrap().rows,
            vec![vec![Int(0)]],
            "select cast bool: {sel_sql}"
        );
        let del_sql = format!("DELETE FROM spans WHERE {attr} = CAST(1 AS Bool)");
        assert_eq!(
            db_mem.query(&del_sql).unwrap().rows,
            vec![vec![Str("DELETE".into()), Int(0)]],
            "delete cast bool: {del_sql}"
        );
    }
    assert_eq!(
        db_mem.query("SELECT count(*) FROM spans").unwrap().rows,
        vec![vec![Int(2)]],
        "both numeric-attribute spans must remain after DELETE ... = CAST(1 AS Bool)"
    );

    // Sanity check: DELETE still matches a boolean span attribute compared with numeric 1.
    ingest(&db_mem, 3, r#"{"key":"b","value":{"boolValue":true}}"#);
    assert_eq!(
        db_mem
            .query("DELETE FROM spans WHERE attributes->'b' = 1")
            .unwrap()
            .rows,
        vec![vec![Str("DELETE".into()), Int(1)]]
    );

    // 2. Tiny spill limit (exercises both general external-spill and fast-path external-spill).
    let dir_spill = Store::new();
    let db_spill = dir_spill.open_with_spill(1);
    ingest(&db_spill, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
    ingest(&db_spill, 2, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);
    assert_all_zero(&db_spill, "hot-spill");
    db_spill.flush().unwrap();
    assert_all_zero(&db_spill, "cold-spill");

    // 3. 2-shard Coordinator (WHERE + Dremel HAVING with =, IN, >, BETWEEN on both shards).
    let dir_s0 = Store::new();
    let dir_s1 = Store::new();
    let db_s0 = dir_s0.open();
    let db_s1 = dir_s1.open();
    ingest(&db_s0, 1, r#"{"key":"n","value":{"intValue":"1"}}"#);
    ingest(&db_s1, 2, r#"{"key":"cache_hit","value":{"intValue":"1"}}"#);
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
        }
    }
}
