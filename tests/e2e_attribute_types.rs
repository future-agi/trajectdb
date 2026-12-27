//! Typed group keys and dotted paths survive segment boundaries and compaction.

use std::collections::BTreeMap;
use std::fs;
use trajectdb::codec::json::{
    self,
    JsonValue::{Bool, Float, Int, String as Str},
};
use trajectdb::storage::attr_store::{DEFAULT_MAX_DYNAMIC_PATHS, ShreddedAttrBlock};
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn with_db(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("attr_types_{}", SpanId::new_random().to_hex()));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();
    test(&db);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

fn ingest(db: &TrajectDb, id: &str, attrs: &str) {
    let body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","spanId":"{id}","name":"GET","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{attrs}]}}]}}]}}]}}"#
    );
    assert_eq!(db.ingest_otlp_json(&body).unwrap(), 1);
}

const A: &str = "1111111111111111";
const B: &str = "2222222222222222";
const C: &str = "3333333333333333";
const BAD_GATEWAY: &str = r#"{"key":"http.response.status_code","value":{"intValue":"503"}}"#;
const UNKNOWN: &str = r#"{"key":"http.response.status_code","value":{"stringValue":"unknown"}}"#;

fn count(db: &TrajectDb, predicate: &str, expected: i64) {
    let sql = format!("SELECT count(*) FROM spans WHERE {predicate}");
    assert_eq!(
        db.query(&sql).unwrap().rows,
        vec![vec![Int(expected)]],
        "{sql}"
    );
}

#[test]
fn numeric_predicates_and_projections_preserve_otlp_types() {
    for mixed in [false, true] {
        with_db(|db| {
            ingest(db, A, BAD_GATEWAY);
            ingest(db, B, &BAD_GATEWAY.replace("503", "200"));
            if mixed {
                ingest(db, C, UNKNOWN);
            }
            let check = || {
                count(db, "attributes->'http.response.status_code' >= 500", 1);
                count(db, "attributes->'http.response.status_code' = 503", 1);
                count(
                    db,
                    "attributes->'http.response.status_code' = 'unknown'",
                    mixed as i64,
                );
                assert_eq!(db.query("SELECT span_id FROM spans WHERE attributes->'http.response.status_code' >= 500").unwrap().rows,vec![vec![Str(A.into())]]);
                assert_eq!(db.query("SELECT attributes->'http.response.status_code' FROM spans WHERE span_id = '2222222222222222'").unwrap().rows,vec![vec![Int(200)]]);
            };
            check();
            db.flush().unwrap();
            check();
            db.query("OPTIMIZE TABLE spans").unwrap();
            check();
        });
    }
}

#[test]
fn mixed_group_keys_survive_two_flushes_and_compaction() {
    with_db(|db| {
        ingest(db, A, BAD_GATEWAY);
        db.flush().unwrap();
        ingest(db, B, BAD_GATEWAY);
        ingest(db, C, UNKNOWN);
        let check = || {
            let rows=db.query("SELECT attributes->'http.response.status_code' AS code, count() FROM spans GROUP BY code").unwrap().rows;
            assert_eq!(rows.len(), 2, "{rows:?}");
            assert!(rows.contains(&vec![Int(503), Int(2)]));
            assert!(rows.contains(&vec![Str("unknown".into()), Int(1)]));
        };
        check();
        db.flush().unwrap();
        check();
        db.query("OPTIMIZE TABLE spans").unwrap();
        check();
    });
}

#[test]
fn mixed_boolean_and_numeric_strings() {
    with_db(|db| {
        ingest(
            db,
            A,
            r#"{"key":"retry.count","value":{"intValue":"7"}},{"key":"string_id","value":{"stringValue":"0088"}}"#,
        );
        ingest(
            db,
            B,
            r#"{"key":"retry.count","value":{"boolValue":true}},{"key":"string_id","value":{"stringValue":"unknown"}}"#,
        );
        for step in 0..2 {
            if step == 1 {
                db.flush().unwrap();
            }
            count(db, "attributes->'retry.count' = 7", 1);
            count(db, "attributes->'string_id' >= 80", 1);
            count(db, "attributes->'string_id' = 88", 1);
            for predicate in [
                "attributes->'retry.count' >= 7",
                "88 = attributes->'string_id'",
            ] {
                let sql = format!("SELECT span_id FROM spans WHERE {predicate}");
                assert_eq!(
                    db.query(&sql).unwrap().rows,
                    vec![vec![Str(A.into())]],
                    "{sql}"
                );
            }
        }
    });
}

#[test]
fn typed_attribute_roundtrip_across_hot_and_tail() {
    let values = [
        Int(9007199254740993),
        Float(2.5),
        Bool(true),
        Str("3".into()),
    ];
    for hot in [0, DEFAULT_MAX_DYNAMIC_PATHS] {
        for pair in values.windows(2) {
            let maps = pair
                .iter()
                .map(|v| BTreeMap::from([("k".into(), v.clone())]))
                .collect::<Vec<_>>();
            let refs = maps.iter().collect::<Vec<_>>();
            let encoded = ShreddedAttrBlock::build(&refs, hot).encode();
            let block = ShreddedAttrBlock::decode(&encoded).unwrap();
            let col = block.read_attribute("k").unwrap();
            for (i, value) in pair.iter().enumerate() {
                assert_eq!(col.get_row(i as u32).as_ref(), Some(value));
            }
        }
    }
}

#[test]
fn dotted_literals_win_over_nested_values_and_deduplicate() {
    for hot in [0, DEFAULT_MAX_DYNAMIC_PATHS] {
        let attrs = json::parse(r#"{"http":{"method":"GET"},"http.method":"PUT"}"#).unwrap();
        let control = json::parse(r#"{"http.method":"POST"}"#).unwrap();
        let block = ShreddedAttrBlock::build(
            &[attrs.as_object().unwrap(), control.as_object().unwrap()],
            hot,
        );
        let col = block.read_attribute("http.method").unwrap();
        assert_eq!(col.len(), 2);
        assert_eq!(col.get_row(0), Some(Str("PUT".into())));
        assert_eq!(col.get_row(1), Some(Str("POST".into())));
    }
    for (literal, nested) in [("GET", true), ("PUT", true), ("GET", false)] {
        with_db(|db| {
            let pfx = if nested {
                r#"{"key":"http","value":{"kvlistValue":{"values":[{"key":"method","value":{"stringValue":"GET"}}]}}},"#
            } else {
                ""
            };
            let key = r#"{"key":"http.method","value":{"stringValue":"POST"}}"#;
            ingest(db, A, &format!("{pfx}{}", key.replace("POST", literal)));
            ingest(db, B, key);
            for step in 0..2 {
                if step == 1 {
                    db.flush().unwrap();
                }
                count(db, &format!("attributes->'http.method' = '{literal}'"), 1);
                count(db, "attributes->'http.method' = 'POST'", 1);
                let groups=db.query("SELECT attributes->'http.method' AS m, count() FROM spans GROUP BY m ORDER BY m").unwrap().rows;
                // ORDER BY m must return the groups in ascending byte order
                // ("GET" < "POST" < "PUT"), not just the right set of groups.
                let mut ordered = [literal, "POST"];
                ordered.sort_unstable();
                assert_eq!(
                    groups,
                    ordered
                        .iter()
                        .map(|v| vec![Str((*v).into()), Int(1)])
                        .collect::<Vec<_>>(),
                    "step {step}: {groups:?}"
                );
                assert_eq!(
                    db.query("SELECT count(attributes->'http.method') FROM spans")
                        .unwrap()
                        .rows,
                    vec![vec![Int(2)]]
                );
            }
        });
    }
}
