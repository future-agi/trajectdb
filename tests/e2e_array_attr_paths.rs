//! Array paths must read the same values in the memtable and flushed segments.
use std::path::PathBuf;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};

const TRACE: &str = "22222222222222222222222222222222";
const FIRST: &str =
    r#"{"key":"retrieval_ids","value":{"arrayValue":{"values":[{"stringValue":"doc-17"}]}}}"#;
const SECOND: &str =
    r#"{"key":"retrieval_ids","value":{"arrayValue":{"values":[{"stringValue":"doc-3"}]}}}"#;
const EMPTY: &str = r#"{"key":"retrieval_ids","value":{"arrayValue":{"values":[]}}}"#;
const NUMERIC: &str = r#"{"key":"latencies_ms","value":{"arrayValue":{"values":[{"intValue":"120"},{"intValue":"30"}]}}}"#;
const COUNT: &str = "SELECT count(*), count(attributes->'retrieval_ids[0]') FROM spans";

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("tra289-{}-{tag}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn open(&self) -> TrajectDb {
        let mut config = DbConfig::new(&self.0);
        config.enable_query_cache = false;
        TrajectDb::open(config).unwrap()
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn ingest(db: &TrajectDb, id: u64, attr: &str) {
    let span = format!(
        r#"{{"traceId":"{TRACE}","spanId":"{id:016x}","name":"retrieve","startTimeUnixNano":"1760000000000000000","endTimeUnixNano":"1760000000001000000","attributes":[{attr}]}}"#
    );
    let body = format!(r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{span}]}}]}}]}}"#);
    assert_eq!(db.ingest_otlp_json(&body).unwrap(), 1);
}

fn assert_numbers(db: &TrajectDb, sql: &str, expected: &[i64]) {
    let rows = db.query(sql).unwrap().rows;
    assert_eq!(rows.len(), 1, "{sql}: {rows:?}");
    let values: Vec<_> = rows[0]
        .iter()
        .map(|v| v.as_i64().unwrap_or_else(|| panic!("{sql}: {rows:?}")))
        .collect();
    assert_eq!(values, expected, "{sql}");
}

#[test]
fn count_first_element_after_flush_and_reopen() {
    let dir = TestDir::new("reopen");
    let db = dir.open();
    ingest(&db, 1, FIRST);
    assert_numbers(&db, COUNT, &[1, 1]);
    db.flush().unwrap();
    assert_numbers(&db, COUNT, &[1, 1]);
    drop(db);
    assert_numbers(&dir.open(), COUNT, &[1, 1]);
}

#[test]
fn count_across_flushed_and_unflushed_spans() {
    let dir = TestDir::new("mixed");
    let db = dir.open();
    ingest(&db, 1, FIRST);
    db.flush().unwrap();
    ingest(&db, 2, SECOND);
    assert_numbers(&db, COUNT, &[2, 2]);
}

#[test]
fn empty_and_missing_arrays_do_not_count() {
    let dir = TestDir::new("empty");
    let db = dir.open();
    ingest(&db, 1, FIRST);
    ingest(&db, 2, EMPTY);
    ingest(&db, 3, "");
    assert_numbers(&db, COUNT, &[3, 1]);
    db.flush().unwrap();
    assert_numbers(&db, COUNT, &[3, 1]);
}

#[test]
fn aggregate_numeric_array_elements() {
    let dir = TestDir::new("numeric");
    let db = dir.open();
    ingest(&db, 1, NUMERIC);
    let sql =
        "SELECT sum(attributes->'latencies_ms[0]'), max(attributes->'latencies_ms[1]') FROM spans";
    assert_numbers(&db, sql, &[120, 30]);
    db.flush().unwrap();
    assert_numbers(&db, sql, &[120, 30]);
}

#[test]
fn whole_array_and_out_of_bounds_controls() {
    let dir = TestDir::new("controls");
    let db = dir.open();
    ingest(&db, 1, FIRST);
    let check = || {
        assert_numbers(
            &db,
            "SELECT count(attributes->'retrieval_ids') FROM spans",
            &[1],
        );
        assert_numbers(
            &db,
            "SELECT count(attributes->'retrieval_ids[5]') FROM spans",
            &[0],
        );
        let spans = db.get_trace_spans_hydrated_by_str(TRACE).unwrap();
        assert_eq!(
            spans[0].attributes["retrieval_ids"],
            JsonValue::Array(vec![JsonValue::String("doc-17".into())])
        );
    };
    check();
    db.flush().unwrap();
    check();
}

#[test]
fn filter_projection_and_group_by_read_elements() {
    use JsonValue::{Int, String as Str};
    let dir = TestDir::new("filter");
    let db = dir.open();
    ingest(&db, 1, FIRST);
    ingest(&db, 2, SECOND);
    ingest(&db, 3, FIRST);
    let check = || {
        let sql = "SELECT attributes->'retrieval_ids[0]' AS doc FROM spans WHERE attributes->'retrieval_ids[0]' = 'doc-3' LIMIT 1";
        assert_eq!(db.query(sql).unwrap().rows, vec![vec![Str("doc-3".into())]]);
        let sql = "SELECT attributes->'retrieval_ids[0]' AS doc, count(*) FROM spans GROUP BY doc ORDER BY doc";
        assert_eq!(
            db.query(sql).unwrap().rows,
            vec![
                vec![Str("doc-17".into()), Int(2)],
                vec![Str("doc-3".into()), Int(1)]
            ]
        );
    };
    check();
    db.flush().unwrap();
    check();
}

#[test]
fn prefilters_do_not_treat_element_paths_as_column_names() {
    let dir = TestDir::new("prefilter");
    let db = dir.open();
    ingest(&db, 1, FIRST);
    ingest(&db, 2, SECOND);
    ingest(&db, 3, EMPTY);
    let check = || {
        for condition in [
            "IS NOT NULL",
            "LIKE 'doc-%'",
            "~ '^doc-'",
            "IN ('doc-17', 'doc-3')",
            "IN (SELECT 'doc-17' UNION ALL SELECT 'doc-3')",
        ] {
            let sql = format!(
                "SELECT count(*) FROM spans WHERE name = 'retrieve' AND attributes->'retrieval_ids[0]' {condition}"
            );
            assert_numbers(&db, &sql, &[2]);
        }
    };
    check();
    db.flush().unwrap();
    check();
}

#[test]
fn nested_arrays_resolve_on_wide_segments_without_bloom_exceptions() {
    let dir = TestDir::new("wide");
    let db = dir.open();
    let attrs = (0..257)
        .map(|i| EMPTY.replace("retrieval_ids", &format!("other{i}")))
        .chain([format!(
            r#"{{"key":"meta","value":{{"kvlistValue":{{"values":[{NUMERIC}]}}}}}}"#
        )])
        .collect::<Vec<_>>()
        .join(",");
    ingest(&db, 1, &attrs);
    let check = || {
        let sql = "SELECT sum(attributes->'$.meta.latencies_ms[0]') FROM spans";
        assert_numbers(&db, sql, &[120]);
        assert_numbers(
            &db,
            &format!("{sql} WHERE attributes->'meta.latencies_ms[1]' > 20"),
            &[120],
        );
    };
    check();
    db.flush().unwrap();
    check();
}

#[test]
fn preserve_array_types_literal_keys_and_offloaded_values() {
    let dir = TestDir::new("types");
    let db = dir.open();
    ingest(&db, 1, &FIRST.replace("doc-17", &"z".repeat(4096)));
    ingest(
        &db,
        2,
        r#"{"key":"retrieval_ids","value":{"stringValue":"[\"doc-17\"]"}}"#,
    );
    ingest(
        &db,
        3,
        &format!(r#"{FIRST},{{"key":"retrieval_ids[0]","value":{{"stringValue":"literal"}}}}"#),
    );
    let check = |db: &TrajectDb| {
        assert_numbers(db, COUNT, &[3, 2]);
        let sql = "SELECT attributes->'retrieval_ids[0]' AS doc, count(*) FROM spans GROUP BY doc";
        let rows = db.query(sql).unwrap().rows;
        assert_eq!(rows.len(), 3);
        for key in [
            JsonValue::String("z".repeat(4096)),
            JsonValue::String("literal".into()),
            JsonValue::Null,
        ] {
            assert!(rows.contains(&vec![key, JsonValue::Int(1)]));
        }
    };
    check(&db);
    db.flush().unwrap();
    check(&db);
    drop(db);
    check(&dir.open());
}

#[test]
fn aggregate_multiple_row_groups_segments_and_deletions() {
    use trajectdb::model::ids::SpanId;
    let dir = TestDir::new("segments");
    let db = dir.open();
    ingest(&db, 1, NUMERIC);
    let seed = db.get_trace_spans_hydrated_by_str(TRACE).unwrap().remove(0);
    let rows = (2u64..=1030)
        .map(|i| {
            let mut span = seed.clone();
            span.span_id = SpanId(i.to_be_bytes());
            if i % 10 == 0 {
                span.name = "remove".into();
            }
            span
        })
        .collect();
    db.ingest_spans(rows).unwrap();
    db.flush().unwrap();
    ingest(&db, 1031, NUMERIC);
    db.flush().unwrap();
    db.query("DELETE FROM spans WHERE name = 'remove'").unwrap();
    ingest(&db, 1032, NUMERIC);
    let sql = "SELECT count(*), sum(attributes->'latencies_ms[0]'), avg(attributes->'latencies_ms[1]') FROM spans";
    assert_numbers(&db, sql, &[929, 929 * 120, 30]);
    assert_numbers(
        &db,
        &format!("{sql} WHERE name = 'retrieve'"),
        &[929, 929 * 120, 30],
    );
}
