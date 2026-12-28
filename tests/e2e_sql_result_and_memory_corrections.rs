//! Regression tests for low-severity SQL faults: results that differed between two execution
//! paths, clauses that were accepted and dropped, and memory that was charged twice or never
//! given back.
//!
//! The corrected results that can reach stored data are checked at apply level 3 too, where a
//! replicated log entry keeps the result of earlier builds.

use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;

const BASE_NS: u64 = 1_760_000_000_000_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "trajectdb_sql_corrections_{tag}_{}_{}",
            std::process::id(),
            trajectdb::model::ids::now_unix_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_with(tag: &str, tune: impl FnOnce(&mut DbConfig)) -> (TempDir, TrajectDb) {
    let dir = TempDir::new(tag);
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    tune(&mut cfg);
    let db = TrajectDb::open(cfg).unwrap();
    (dir, db)
}

fn open(tag: &str) -> (TempDir, TrajectDb) {
    open_with(tag, |_| {})
}

fn run(db: &TrajectDb, sql: &str) {
    if let Err(e) = db.query(sql) {
        panic!("{sql}: {e}");
    }
}

fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    match db.query(sql) {
        Ok(r) => r.rows,
        Err(e) => panic!("{sql}: {e}"),
    }
}

fn cell(db: &TrajectDb, sql: &str) -> JsonValue {
    rows(db, sql)[0][0].clone()
}

fn text(s: &str) -> JsonValue {
    JsonValue::String(s.into())
}

fn span(n: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        start_ns: BASE_NS + n,
        end_ns: BASE_NS + n + 1_000,
        ..Span::default()
    }
}

fn three_rows(db: &TrajectDb) {
    run(db, "CREATE TABLE t (id Int64, x Int64) ENGINE=MergeTree ORDER BY id");
    run(db, "INSERT INTO t VALUES (1, 10), (2, 20), (3, 30)");
}

#[test]
fn window_functions_and_asof_joins_release_intermediate_memory() {
    // The copy of a long text that LIKE, SUBSTRING or CASE reads is freed at once, and so is its
    // charge. 2,000 rows x 6 windows x 4 KB is far above the budget; the results are small.
    let (_dir, db) = open_with("window_mem", |c| c.max_query_memory_bytes = 40 * 1024 * 1024);
    let body = "word ".repeat(820);
    db.ingest_spans(
        (0..2_000)
            .map(|i| Span {
                user_id: format!("u{}", i % 7),
                output_text: format!("{i} {body}"),
                ..span(i)
            })
            .collect(),
    )
    .unwrap();
    let sums: Vec<String> = (0..6)
        .map(|k| {
            format!(
                "SUM(CASE WHEN output_text LIKE '%{k} word%' THEN 1 ELSE 0 END) OVER (PARTITION BY user_id ORDER BY start_ns) AS s{k}"
            )
        })
        .collect();
    let lags: Vec<String> = (1..7)
        .map(|k| {
            format!(
                "LAG(SUBSTRING(output_text, {k}, 80)) OVER (PARTITION BY user_id ORDER BY start_ns) AS l{k}"
            )
        })
        .collect();
    // Arguments that are the long text itself are dropped with their partition.
    let counts: Vec<String> = (0..6)
        .map(|k| {
            format!(
                "COUNT(COALESCE(output_text, '')) OVER (PARTITION BY user_id ORDER BY start_ns ROWS BETWEEN {k} PRECEDING AND CURRENT ROW) AS c{k}"
            )
        })
        .collect();
    for windows in [sums, lags, counts] {
        let sql = format!("SELECT span_id, {} FROM spans", windows.join(", "));
        assert_eq!(rows(&db, &sql).len(), 2_000);
    }
}

#[test]
fn score_variance_keeps_the_digits_of_large_values() {
    let (_dir, db) = open("score_stddev");
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    for (i, v) in [100_000_001u64, 100_000_002, 100_000_003].iter().enumerate() {
        run(
            &db,
            &format!(
                "INSERT INTO scores (score_id, trace_id, name, value) VALUES ('s{i}', '{tid}', 'q', {v})"
            ),
        );
    }
    let near = |sql: &str, want: f64| {
        let got = cell(&db, sql).as_f64().unwrap();
        assert!((got - want).abs() < 1e-9, "{sql}: {got}, expected {want}");
    };
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush().unwrap();
        }
        near("SELECT stddevPop(value_num) FROM scores", (2.0f64 / 3.0).sqrt());
        near("SELECT varPop(value_num) FROM scores", 2.0 / 3.0);
        near("SELECT stddevSamp(value_num) FROM scores", 1.0);
        near("SELECT varSamp(value_num) FROM scores", 1.0);
        near(
            "SELECT varSamp(value_num) AS v FROM scores GROUP BY name HAVING varSamp(value_num) > 0.5",
            1.0,
        );
    }
    for (id, v) in [("h1", "2.0e154"), ("h2", "2.2e154")] {
        run(
            &db,
            &format!(
                "INSERT INTO scores (score_id, trace_id, name, value) VALUES ('{id}', '4bf92f3577b34da6a3ce929d0e0e4799', 'huge', {v})"
            ),
        );
    }
    let huge = cell(
        &db,
        "SELECT stddevPop(value_num) FROM scores WHERE trace_id = '4bf92f3577b34da6a3ce929d0e0e4799' GROUP BY name",
    )
    .as_f64()
    .unwrap();
    assert!((huge / 1e153 - 1.0).abs() < 1e-9, "{huge}");
    // One value has no sample variance; the averages next to it stay as they were.
    assert_eq!(
        rows(&db, "SELECT varSamp(value_num), avg(value_num) FROM scores WHERE score_id = 's0'")[0],
        vec![JsonValue::Null, JsonValue::Float(100_000_001.0)]
    );
    let _entry = ApplyLevelScope::enter(3);
    near("SELECT stddevPop(value_num) FROM scores WHERE name = 'q'", 0.0);
}

#[test]
fn attribute_paths_read_the_same_before_and_after_a_flush() {
    // An attribute path is looked up in the borrowed map. Every shape of key gives the same
    // answer before and after the flush.
    let (_dir, db) = open("attr_paths");
    let attrs = |s: &str| match json::parse(s).unwrap() {
        JsonValue::Object(m) => m,
        other => panic!("{other:?}"),
    };
    db.ingest_spans(vec![
        Span {
            attributes: attrs(r#"{"a":"1","n":{"x":"1","y":{"z":"2"}},"d.e":"1"}"#),
            ..span(1)
        },
        Span {
            attributes: attrs(r#"{"a":"2","n":{"x":"1"},"list":["1","2"]}"#),
            ..span(2)
        },
        Span { attributes: attrs(r#"{"other":"1"}"#), ..span(3) },
    ])
    .unwrap();
    let sql = "SELECT countIf(attributes->'a'='1'), countIf(attributes->'n.x'='1'), \
               countIf(attributes->'n.y.z'='2'), countIf(attributes->'d.e'='1'), \
               countIf(attributes->'missing'='1'), countIf(attributes->'n.missing'='1') FROM spans";
    let want: Vec<JsonValue> = [1, 2, 1, 1, 0, 0].into_iter().map(JsonValue::Int).collect();
    assert_eq!(rows(&db, sql)[0], want, "memtable");
    db.flush().unwrap();
    assert_eq!(rows(&db, sql)[0], want, "flushed");
}

#[test]
fn string_group_by_charges_each_group_once() {
    // 16,100 groups need about 134 MB of accumulators, half of the default 256 MiB budget. The
    // charge for building a group ends when the group moves into the result.
    let (_dir, db) = open("group_mem");
    db.ingest_spans(
        (0..16_100u64)
            .map(|i| Span {
                session_id: format!("{i:08}-aaaa-bbbb-cccc-dddddddddddd"),
                ..span(i)
            })
            .collect(),
    )
    .unwrap();
    db.flush().unwrap();
    assert_eq!(
        rows(&db, "SELECT session_id, uniq(trace_id) FROM spans GROUP BY session_id").len(),
        16_100
    );
}

#[test]
fn ranked_text_applies_row_policy_attributes_in_any_case() {
    let (_dir, db) = open("bm25_policy");
    let mut own = Span { output_text: "timeout in tool".into(), ..span(1) };
    own.attributes.insert("Customer_Id".into(), text("acme"));
    let mut other = Span { output_text: "timeout elsewhere".into(), ..span(2) };
    other.attributes.insert("Customer_Id".into(), text("globex"));
    let own_id = own.span_id.to_hex();
    db.ingest_spans(vec![own, other]).unwrap();
    run(&db, "CREATE ROLE support");
    run(&db, "GRANT SELECT ON spans TO support");
    run(&db, "CREATE POLICY p ON spans FOR support USING (customer_id = 'acme')");
    for sql in [
        "SELECT span_id FROM spans",
        "SELECT span_id FROM spans ORDER BY BM25_SCORE('timeout') DESC LIMIT 10",
    ] {
        assert_eq!(
            db.query_as_role(sql, Some("support")).unwrap().rows,
            vec![vec![text(&own_id)]],
            "{sql}"
        );
    }
    // In a log entry the ranked query keeps the exact match of the attribute name.
    let _entry = ApplyLevelScope::enter(3);
    let ranked = "SELECT span_id FROM spans ORDER BY BM25_SCORE('timeout') DESC LIMIT 10";
    assert!(db.query_as_role(ranked, Some("support")).unwrap().rows.is_empty());
}

#[test]
fn not_empty_of_a_map_is_the_negation_of_empty() {
    let (_dir, db) = open("not_empty");
    run(
        &db,
        "CREATE TABLE tm (id Int64, m Map(String,String), a Array(Int64), s String) ENGINE=MergeTree ORDER BY id",
    );
    run(
        &db,
        "CREATE MATERIALIZED VIEW mv ENGINE=AggregatingMergeTree ORDER BY id AS SELECT id, sum(if(notEmpty(m), 1, 0)) AS n, sum(if(empty(m), 1, 0)) AS e FROM tm GROUP BY id",
    );
    run(&db, "INSERT INTO tm VALUES (1, map(), [], ''), (2, map('k','v'), [1], 'x')");
    let flags = "SELECT empty(m), notEmpty(m), empty(a), notEmpty(a), empty(s), notEmpty(s) FROM tm ORDER BY id";
    let alternating = |first: bool| -> Vec<JsonValue> {
        (0..6).map(|i| JsonValue::Bool((i % 2 == 0) == first)).collect()
    };
    assert_eq!(rows(&db, flags), vec![alternating(true), alternating(false)]);
    let counts: Vec<Vec<i64>> = rows(&db, "SELECT id, n, e FROM mv ORDER BY id")
        .iter()
        .map(|r| r.iter().map(|v| v.as_f64().unwrap() as i64).collect())
        .collect();
    assert_eq!(counts, [[1, 0, 1], [2, 1, 0]]);
    let _entry = ApplyLevelScope::enter(3);
    assert_eq!(cell(&db, "SELECT notEmpty(m) FROM tm WHERE id = 1"), JsonValue::Bool(true));
}

#[test]
fn rows_frame_accepts_any_offset() {
    let (_dir, db) = open("frame_offset");
    three_rows(&db);
    let sums = |frame: &str| {
        rows(&db, &format!("SELECT id, sum(x) OVER (ORDER BY id ROWS BETWEEN {frame}) AS s FROM t ORDER BY id"))
    };
    let huge = i64::MAX;
    let following = format!("CURRENT ROW AND {huge} FOLLOWING");
    assert_eq!(sums(&following), sums("CURRENT ROW AND UNBOUNDED FOLLOWING"));
    assert_eq!(
        sums(&format!("{huge} PRECEDING AND CURRENT ROW")),
        sums("UNBOUNDED PRECEDING AND CURRENT ROW")
    );
    assert!(sums(&format!("{huge} FOLLOWING AND {huge} FOLLOWING")).iter().all(|r| r[1] == JsonValue::Null));
    let _entry = ApplyLevelScope::enter(3);
    let kept: Vec<JsonValue> = sums(&following).into_iter().map(|r| r[1].clone()).collect();
    assert_eq!(kept, [JsonValue::Int(60), JsonValue::Null, JsonValue::Null]);
}
