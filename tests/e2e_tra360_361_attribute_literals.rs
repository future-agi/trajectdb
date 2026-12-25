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
