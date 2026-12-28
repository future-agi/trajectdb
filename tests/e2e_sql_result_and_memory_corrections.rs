//! Regression tests for low-severity SQL faults: results that differed between two execution
//! paths, clauses that were accepted and dropped, and memory that was charged twice or never
//! given back.
//!
//! The corrected results that can reach stored data are checked at apply level 3 too, where a
//! replicated log entry keeps the result of earlier builds.

use std::collections::HashMap;
use std::path::PathBuf;

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::http::{HttpRequest, HttpResponse};
use trajectdb::server::routes::handle_request;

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

fn err(db: &TrajectDb, sql: &str) -> String {
    match db.query(sql) {
        Ok(r) => panic!("{sql}: expected an error, got {:?}", r.rows),
        Err(e) => e.to_string(),
    }
}

fn text(s: &str) -> JsonValue {
    JsonValue::String(s.into())
}

fn arr(items: Vec<JsonValue>) -> JsonValue {
    JsonValue::Array(items)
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
fn ranked_text_uses_the_complete_index() {
    let (_dir, db) = open("bm25_index");
    let doc = |n: u64, words: &str| Span { output_text: words.into(), ..span(n) };
    let mut docs: Vec<Span> = (0..300).map(|n| doc(n, "plain filler text")).collect();
    docs.extend((300..303).map(|n| doc(n, "rare finding")));
    docs.extend((303..400).map(|n| doc(n, &format!("common word {}", "pad ".repeat(n as usize % 9)))));
    db.ingest_spans(docs).unwrap();
    db.flush().unwrap();
    let ranked = |word: &str, limit: usize| {
        rows(
            &db,
            &format!(
                "SELECT span_id, BM25_SCORE('{word}') AS s FROM spans ORDER BY BM25_SCORE('{word}') DESC LIMIT {limit}"
            ),
        )
    };
    let scores = |r: &[Vec<JsonValue>]| -> Vec<f64> { r.iter().map(|x| x[1].as_f64().unwrap()).collect() };
    let check = |stage: &str, rare: usize, common: usize| {
        assert_eq!(ranked("rare", 10).len(), rare, "{stage}");
        let all = scores(&ranked("common", 1_000));
        assert_eq!(all.len(), common, "{stage}");
        assert_eq!(scores(&ranked("common", 5)), all[..5], "{stage}");
        assert!(ranked("absent", 10).is_empty(), "{stage}");
    };
    check("flushed", 3, 97);
    let fresh = doc(401, "rare finding");
    let fresh_id = fresh.span_id.to_hex();
    db.ingest_spans(vec![fresh, doc(402, "common word")]).unwrap();
    check("one part in the memtable", 4, 98);
    assert!(
        ranked("rare", 10).iter().any(|r| r[0] == text(&fresh_id)),
        "an unflushed span takes part in the ranking"
    );
    // The ID as it was sent is indexed too, but it is not searchable text.
    let doc = format!(
        r#"{{"trace_id":"order-7781","span_id":"step-1","start_ns":{BASE_NS},"end_ns":{},"output_text":"rare limit"}}"#,
        BASE_NS + 5
    );
    db.ingest_spans(vec![Span::from_json(&json::parse(&doc).unwrap()).unwrap()]).unwrap();
    assert!(ranked("order", 10).is_empty());
    assert_eq!(ranked("rare", 10).len(), 5);
}

#[test]
fn ranked_text_skips_words_of_a_replaced_voice_turn() {
    // The index keeps the words of a voice turn that was replaced by a corrected one.
    let (_dir, db) = open("bm25_linked");
    // Each span has text of its own, so the index is complete, and there are more spans than hits
    // the index is asked for.
    let docs: Vec<Span> =
        (1..=60).map(|n| Span { output_text: "plain call".into(), ..span(n) }).collect();
    let (tid, sid) = (docs[0].trace_id.to_hex(), docs[0].span_id.to_hex());
    db.ingest_spans(docs).unwrap();
    for words in ["refund approved", "refund denied"] {
        let turn = format!(
            r#"{{"turn_id":"t1","session_id":"s1","trace_id":"{tid}","span_id":"{sid}","turn_index":0,"speech_start_ns":{BASE_NS},"speech_end_ns":{},"generated_text":"{words}"}}"#,
            BASE_NS + 5
        );
        let resp = post(&db, "/api/v1/voice/turns", "", &turn, &[]);
        assert!(resp.status < 300, "{}: {}", resp.status, body(&resp));
    }
    let hits = |word: &str| {
        rows(&db, &format!("SELECT span_id FROM spans ORDER BY BM25_SCORE('{word}') DESC LIMIT 10"))
    };
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush().unwrap();
        }
        assert_eq!(hits("denied"), vec![vec![text(&sid)]], "{stage}");
        assert!(hits("approved").is_empty(), "{stage}");
    }
}

#[test]
fn modify_column_applies_every_clause() {
    let (_dir, db) = open("modify_column");
    run(&db, "CREATE TABLE t (id Int64, score Float64) ENGINE=MergeTree ORDER BY id");
    let ddl = |db: &TrajectDb| cell(db, "SHOW CREATE TABLE t").as_str().unwrap().to_string();
    let modify = "ALTER TABLE t MODIFY COLUMN score Float64 DEFAULT 1.0 CODEC(ZSTD(3)) COMMENT 'x'";
    {
        let _entry = ApplyLevelScope::enter(3);
        run(&db, modify);
        let kept = ddl(&db);
        assert!(!kept.contains("ZSTD") && !kept.contains("COMMENT"), "{kept}");
    }
    run(&db, modify);
    let changed = ddl(&db);
    assert!(changed.contains("CODEC(ZSTD(3))") && changed.contains("COMMENT 'x'"), "{changed}");
    run(&db, "INSERT INTO t (id) VALUES (1)");
    run(
        &db,
        "ALTER TABLE t MODIFY COLUMN score Float64 REMOVE DEFAULT REMOVE CODEC REMOVE COMMENT",
    );
    let removed = ddl(&db);
    for gone in ["DEFAULT", "CODEC", "COMMENT"] {
        assert!(!removed.contains(gone), "{gone}: {removed}");
    }
    run(&db, "INSERT INTO t (id) VALUES (2)");
    assert_eq!(
        rows(&db, "SELECT score FROM t ORDER BY id"),
        vec![vec![JsonValue::Float(1.0)], vec![JsonValue::Float(0.0)]]
    );
    // A change of type alone keeps the other properties.
    run(&db, "ALTER TABLE t MODIFY COLUMN score Float64 COMMENT 'kept'");
    run(&db, "ALTER TABLE t MODIFY COLUMN score Float32");
    assert!(ddl(&db).contains("COMMENT 'kept'"));
    // A new kind of default replaces the one before.
    for (clause, kept, gone) in [
        ("MATERIALIZED id * 2", "MATERIALIZED", "ALIAS"),
        ("ALIAS id * 3", "ALIAS", "MATERIALIZED"),
        ("DEFAULT 4", "DEFAULT", "ALIAS"),
        ("MATERIALIZED id * 2", "MATERIALIZED", "DEFAULT"),
        ("REMOVE MATERIALIZED", "score", "MATERIALIZED"),
    ] {
        run(&db, &format!("ALTER TABLE t MODIFY COLUMN score Float32 {clause}"));
        let now = ddl(&db);
        assert!(now.contains(kept) && !now.contains(gone), "{clause}: {now}");
    }
    // The expression is stored, not evaluated, so an earlier default still fills in the value.
    run(&db, "ALTER TABLE t MODIFY COLUMN score Float64 DEFAULT 5");
    run(&db, "ALTER TABLE t MODIFY COLUMN score Float64 MATERIALIZED id * 2");
    run(&db, "INSERT INTO t (id) VALUES (3)");
    assert_eq!(cell(&db, "SELECT score FROM t WHERE id = 3"), JsonValue::Float(5.0));
    // An empty text clears the property.
    run(&db, "ALTER TABLE t MODIFY COLUMN score Float32 REMOVE MATERIALIZED COMMENT ''");
    assert!(!ddl(&db).contains("COMMENT"), "{}", ddl(&db));
    for (clause, word) in [("TTL now()", "TTL"), ("REMOVE NOTHING", "NOTHING")] {
        let e = err(&db, &format!("ALTER TABLE t MODIFY COLUMN score Float32 {clause}"));
        assert!(e.contains(word), "{clause}: {e}");
    }
    // A migration may carry clauses that an added column of a built-in table does not store.
    run(&db, "ALTER TABLE spans ADD COLUMN batch_no Int64 DEFAULT 7");
    run(&db, "ALTER TABLE spans MODIFY COLUMN batch_no Int64 CODEC(ZSTD(3)) COMMENT 'x'");
    db.ingest_spans(vec![span(1)]).unwrap();
    assert_eq!(cell(&db, "SELECT batch_no FROM spans"), JsonValue::Int(7));
    run(&db, "ALTER TABLE spans MODIFY COLUMN batch_no Int64 REMOVE DEFAULT");
    assert_ne!(cell(&db, "SELECT batch_no FROM spans"), JsonValue::Int(7));
}

#[test]
fn select_star_lists_every_joined_table_without_rows() {
    let (_dir, db) = open("join_star");
    for (t, v) in [("a", "av"), ("b", "bv"), ("c", "cv"), ("e", "ev")] {
        run(&db, &format!("CREATE TABLE {t} (k Int64, {v} String) ENGINE=MergeTree ORDER BY k"));
    }
    run(&db, "INSERT INTO b VALUES (1, 'b1')");
    run(&db, "INSERT INTO c VALUES (1, 'c1'), (3, 'c3')");
    let queries = [
        "SELECT * FROM a JOIN b ON a.k=b.k",
        "SELECT * FROM a JOIN b ON a.k=b.k RIGHT JOIN c ON c.k=a.k",
        "SELECT * FROM a JOIN b ON a.k=b.k LEFT JOIN c ON c.k=a.k",
        "SELECT * FROM a JOIN (SELECT k, bv AS renamed FROM b) AS q ON a.k=q.k",
        "SELECT * FROM a JOIN b USING (k)",
        "SELECT * FROM a LEFT SEMI JOIN b ON a.k=b.k",
        "SELECT * FROM a JOIN e ON a.k=e.k LEFT JOIN c ON c.k=a.k",
        "WITH q AS (SELECT k, bv AS renamed FROM b) SELECT * FROM a LEFT JOIN q ON a.k=q.k",
        "SELECT * FROM a JOIN (SELECT k, count() FROM b GROUP BY k) AS q ON a.k=q.k",
        "SELECT * FROM a JOIN b ON a.k=b.k LEFT JOIN c ON c.k=a.k WHERE a.av < b.bv",
        "SELECT * FROM a JOIN b ON a.k=b.k LEFT JOIN c ON c.k=a.k WHERE a.av > b.bv",
        "SELECT * FROM a JOIN spans s ON a.av=s.trace_id",
        "SELECT * FROM a JOIN traces s ON a.av=s.trace_id",
        "SELECT * FROM a LEFT JOIN spans s ON a.av=s.trace_id",
        "SELECT * FROM a LEFT JOIN traces s ON a.av=s.trace_id",
        "SELECT * FROM a JOIN users s ON a.av=s.user_id",
        "SELECT * FROM a JOIN conversations s ON a.av=s.conversation_id",
        "SELECT * FROM a JOIN scores s ON a.av=s.trace_id",
    ];
    let headers = |stage: &str| -> Vec<Vec<String>> {
        queries
            .iter()
            .map(|q| db.query(q).unwrap_or_else(|e| panic!("{stage}: {q}: {e}")).columns)
            .collect()
    };
    let empty = headers("empty left side");
    assert_eq!(empty[1], ["k", "av", "bv", "cv"]);
    // At level 3 a log entry keeps the narrower list.
    {
        let _entry = ApplyLevelScope::enter(3);
        assert_eq!(db.query(queries[1]).unwrap().columns, ["k", "av", "cv"]);
    }
    run(&db, "INSERT INTO a VALUES (1, 'a1')");
    // `e` has no rows yet: an inner join with an empty right side ends the loop as well.
    assert_eq!(headers("empty right side"), empty);
    run(&db, "INSERT INTO e VALUES (1, 'e1')");
    assert_eq!(headers("matching rows"), empty);

    // Listing the columns needs the same grant as reading them.
    run(&db, "DELETE FROM a WHERE k = 1");
    run(&db, "CREATE ROLE narrow");
    run(&db, "GRANT SELECT ON a TO narrow");
    let as_narrow = |sql: &str| db.query_as_role(sql, Some("narrow"));
    for sql in [queries[0], queries[3]] {
        let denied = as_narrow(sql).unwrap_err().to_string();
        assert!(denied.contains("permission denied"), "{sql}: {denied}");
    }
    // A view may be called like a built-in table; a read finds the view.
    run(&db, "CREATE MATERIALIZED VIEW sessions ENGINE=SummingMergeTree ORDER BY bv AS SELECT bv, count() AS cnt FROM b GROUP BY bv");
    let viewed = "SELECT * FROM a JOIN sessions s ON a.av=s.bv";
    assert_eq!(db.query(viewed).unwrap().columns, ["k", "av", "bv", "cnt"]);
    run(&db, "GRANT SELECT ON sessions TO narrow");
    assert_eq!(as_narrow(viewed).unwrap().columns, ["k", "av", "bv", "cnt"]);
    // The tables have no owner. The grant is enough, as it is when rows match.
    run(&db, "GRANT SELECT ON b TO narrow");
    for (sql, columns) in [(queries[0], &empty[0]), (queries[3], &empty[3])] {
        let res = as_narrow(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        assert!(res.rows.is_empty() && res.columns == *columns, "{sql}: {:?}", res.columns);
    }
}

#[test]
fn fleet_wide_analyses_skip_over_long_prompt_chains() {
    let (_dir, db) = open("long_chain");
    let chat = |n: usize, tag: &str| -> Span {
        let messages: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"role":"user","content":"{tag} {i}"}}"#))
            .collect();
        let doc = format!(
            r#"{{"trace_id":"{}","span_id":"{}","start_ns":{BASE_NS},"end_ns":{},"input_tokens":10,"attributes":{{"project_id":"p"}},"input_messages":[{}]}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            BASE_NS + 5,
            messages.join(",")
        );
        Span::from_json(&json::parse(&doc).unwrap()).unwrap()
    };
    let (long, limit) = (chat(4_097, "long"), chat(4_096, "limit"));
    let (long_id, limit_id) = (long.trace_id.to_hex(), limit.trace_id.to_hex());
    db.ingest_spans(vec![long, limit, chat(3, "short"), chat(3, "other")]).unwrap();
    let report = db.query("ANALYZE KV_CACHE WHERE project_id = 'p'").unwrap();
    let extra = report.extra_json.unwrap();
    assert_eq!(extra.get("spans_over_depth_limit"), Some(&JsonValue::Int(1)));
    assert_eq!(extra.get("traces_analyzed"), Some(&JsonValue::Int(4)));
    run(&db, "DIFF TRAJECTORY FAILURE_CLUSTER WHERE project_id = 'p'");
    // Asking for the long trace itself is a request the server cannot answer, not damaged data.
    let e = err(&db, &format!("DIFF TRAJECTORY '{long_id}' VS '{limit_id}'"));
    assert!(e.contains("4096 messages") && !e.to_lowercase().contains("corrupt"), "{e}");
}

#[test]
fn recall_memory_as_of_refuses_a_value_that_is_not_a_timestamp() {
    let (_dir, db) = open("recall_as_of");
    for bad in ["'soon'", "1.5", "-5", "later", "'2026-01-01'"] {
        let e = err(&db, &format!("RECALL MEMORY 'x' USER 'u' AS OF {bad} LIMIT 5"));
        assert!(e.contains("RECALL MEMORY AS OF"), "{bad}: {e}");
    }
    for good in ["1500000", "'1500000'"] {
        run(&db, &format!("RECALL MEMORY 'x' USER 'u' AS OF {good} LIMIT 5"));
    }
    // A migration in a log entry is parsed as when it was written.
    let _entry = ApplyLevelScope::enter(3);
    run(&db, "RECALL MEMORY 'x' USER 'u' AS OF 'soon' LIMIT 5");
}

#[test]
fn min_and_max_of_the_cost_ignore_nan() {
    let (_dir, db) = open("nan_cost");
    // Sorts first in the segment, so its rows fill whole words of the filter mask.
    let trace = TraceId::from_hex("00000000000000000000000000000001").unwrap();
    let mut spans: Vec<Span> = (0..200u64)
        .map(|i| Span {
            trace_id: trace,
            model: "m1".into(),
            cost_usd: 1.0 + 1.0 / (3.0 + i as f64),
            ..span(i)
        })
        .collect();
    spans[0].cost_usd = 1.0 / 7.0;
    spans[1].cost_usd = 100.0 / 3.0;
    spans[4].cost_usd = f64::NAN;
    spans[5].cost_usd = f64::from_bits(0x7FF0_0000_0000_0001);
    spans.extend((200..400u64).map(|i| Span {
        model: "m2".into(),
        cost_usd: 2.0 + 1.0 / i as f64,
        ..span(i)
    }));
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();
    let want = vec![JsonValue::Float(1.0 / 7.0), JsonValue::Float(100.0 / 3.0)];
    for sql in [
        "SELECT min(cost_usd), max(cost_usd) FROM spans WHERE model='m1'",
        "SELECT min(cost_usd), max(cost_usd) FROM spans WHERE model='m1' GROUP BY model",
        "SELECT min(cost_usd), max(cost_usd) FROM spans",
    ] {
        assert_eq!(rows(&db, sql)[0], want, "{sql}");
    }
    let _entry = ApplyLevelScope::enter(3);
    assert_eq!(
        rows(&db, "SELECT min(cost_usd), max(cost_usd) FROM spans")[0],
        vec![JsonValue::Null, JsonValue::Null]
    );
}

#[test]
fn sums_of_integer_span_columns_do_not_wrap() {
    let (_dir, db) = open("wide_sum");
    db.ingest_spans(
        (0..3)
            .map(|i| Span {
                start_ns: 1,
                end_ns: i64::MAX as u64,
                input_tokens: (1 << 62) + i,
                output_tokens: 1 << 62,
                ..span(i)
            })
            .collect(),
    )
    .unwrap();
    let queries = [
        ("SELECT sum(duration_ns) FROM spans", 3.0 * i64::MAX as f64),
        ("SELECT avg(duration_ns) FROM spans", i64::MAX as f64),
        ("SELECT sum(duration_ns) FROM spans WHERE input_tokens > 5", 3.0 * i64::MAX as f64),
        ("SELECT sum(total_tokens) FROM spans", 6.0 * (1u64 << 62) as f64),
        ("SELECT sum(total_tokens) FROM spans WHERE input_tokens > 5", 6.0 * (1u64 << 62) as f64),
        ("SELECT sum(duration_ns) FROM spans GROUP BY kind", 3.0 * i64::MAX as f64),
    ];
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush().unwrap();
        }
        for (sql, want) in queries {
            let got = cell(&db, sql).as_f64().unwrap();
            assert!((got / want - 1.0).abs() < 1e-12, "{stage}: {sql}: {got}, expected {want}");
        }
    }
    // A log entry keeps the sum of a segment modulo 2^64.
    let _entry = ApplyLevelScope::enter(3);
    let kept = (3 * i64::MAX as u128) as u64 as f64;
    for sql in [queries[0].0, queries[2].0] {
        assert_eq!(cell(&db, sql).as_f64(), Some(kept), "{sql}");
    }
}

#[test]
fn array_flatten_flattens_every_level_and_keeps_tuples() {
    let (_dir, db) = open("flatten");
    let ints = |v: &[i64]| arr(v.iter().map(|i| JsonValue::Int(*i)).collect());
    let literal = "SELECT arrayFlatten([[[1]],[[2,3]]])";
    assert_eq!(cell(&db, literal), ints(&[1, 2, 3]));
    assert_eq!(cell(&db, "SELECT arrayFlatten([[[[1]],[[2]]],[[[3,4]]]])"), ints(&[1, 2, 3, 4]));
    assert_eq!(cell(&db, "SELECT arrayFlatten([[1],[2,3]])"), ints(&[1, 2, 3]));
    assert_eq!(cell(&db, "SELECT arrayFlatten([[],[[1],[]]])"), ints(&[1]));
    // Tuples are not arrays and stay whole.
    let pairs = arr(vec![ints(&[1, 2]), ints(&[3, 4])]);
    assert_eq!(cell(&db, "SELECT arrayFlatten([[(1,2)],[(3,4)]])"), pairs);
    assert_eq!(cell(&db, "SELECT arrayFlatten([(1,2),(3,4)])"), pairs);
    run(
        &db,
        "CREATE TABLE n (id Int64, a Array(Array(Array(Int64))), t Array(Array(Tuple(Int64,Int64)))) ENGINE=MergeTree ORDER BY id",
    );
    run(&db, "INSERT INTO n VALUES (1, [[[1]],[[2,3]]], [[(1,2)],[(3,4)]])");
    assert_eq!(
        rows(&db, "SELECT arrayFlatten(a), arrayFlatten(t) FROM n")[0],
        vec![ints(&[1, 2, 3]), pairs.clone()]
    );
    // An aggregate, an outer column and a lambda parameter are evaluated before the function
    // sees them. Their tuples survive as well.
    run(&db, "CREATE TABLE p (id Int64, t Array(Tuple(Int64,Int64)), n Array(Array(Array(Int64)))) ENGINE=MergeTree ORDER BY id");
    run(&db, "INSERT INTO p VALUES (1, [(1,2),(3,4)], [[[1]]])");
    assert_eq!(cell(&db, "SELECT arrayFlatten(groupArray(t)) FROM p"), pairs);
    assert_eq!(cell(&db, "SELECT arrayFlatten([[(1,2)],[(3,4)]]) AS f FROM p GROUP BY id"), pairs);
    assert_eq!(
        cell(&db, "SELECT arrayMap(n -> arrayFlatten(n), [[[(1,2)],[(3,4)]]]) FROM p"),
        arr(vec![pairs.clone()])
    );
    assert_eq!(
        cell(&db, "SELECT (SELECT arrayFlatten(n.t) FROM p WHERE p.id = n.id) FROM n"),
        pairs
    );
    // A nested call, an element and a derived table keep the type.
    let nested = "[[[(1,2)]],[[(3,4)]]]";
    run(&db, "CREATE TABLE g (id Int64, t Array(Array(Array(Tuple(Int64,Int64)))), b Array(Array(Array(Array(Int64))))) ENGINE=MergeTree ORDER BY id");
    run(&db, &format!("INSERT INTO g VALUES (1, {nested}, [[[[1]],[[2,3]]]])"));
    for sql in [
        format!("SELECT arrayFlatten(arrayFlatten({nested}))"),
        "SELECT arrayFlatten(arrayFlatten(t)) FROM g".into(),
        "SELECT arrayFlatten(x) FROM (SELECT arrayFlatten(t) AS x FROM g)".into(),
        "WITH q AS (SELECT arrayFlatten(t) AS x FROM g) SELECT arrayFlatten(x) FROM q".into(),
        "SELECT arrayFlatten(x) FROM (SELECT arrayFlatten(groupArray(t)) AS x FROM g)".into(),
    ] {
        assert_eq!(cell(&db, &sql), pairs, "{sql}");
    }
    assert_eq!(cell(&db, "SELECT arrayFlatten(b[1]) FROM g"), ints(&[1, 2, 3]));
    // `ARRAY JOIN t` puts one element in the place of the column.
    let halves = [arr(vec![ints(&[1, 2])]), arr(vec![ints(&[3, 4])])];
    for sql in [
        "SELECT arrayFlatten(t) FROM g ARRAY JOIN t",
        "SELECT arrayFlatten(x) FROM g ARRAY JOIN t AS x",
        "SELECT arrayFlatten(t) FROM (SELECT t FROM g ARRAY JOIN t)",
    ] {
        let got: Vec<JsonValue> = rows(&db, sql).into_iter().map(|r| r[0].clone()).collect();
        assert_eq!(got, halves, "{sql}");
    }
    for sql in [
        "SELECT arrayFlatten(t) FROM n ARRAY JOIN t",
        "SELECT arrayFlatten(t) FROM (SELECT t FROM n ARRAY JOIN t)",
    ] {
        let got: Vec<JsonValue> = rows(&db, sql).into_iter().map(|r| r[0].clone()).collect();
        assert_eq!(got, halves, "{sql}");
    }
    assert_eq!(cell(&db, "SELECT arrayFlatten(b) FROM (SELECT b FROM g ARRAY JOIN b)"), ints(&[1, 2, 3]));
    // Numbers in a column named like a time are sorted as numbers.
    run(&db, "CREATE TABLE f (id Int64, timestamp Array(Float64)) ENGINE=MergeTree ORDER BY id");
    run(&db, "INSERT INTO f VALUES (1, [1.9]), (2, [1.2])");
    for sql in [
        "SELECT id FROM f ARRAY JOIN timestamp ORDER BY timestamp, id",
        "SELECT id FROM (SELECT id, timestamp FROM f ARRAY JOIN timestamp) ORDER BY timestamp, id",
    ] {
        assert_eq!(rows(&db, sql), vec![vec![JsonValue::Int(2)], vec![JsonValue::Int(1)]], "{sql}");
    }
    // Such an element is no array of the column's type any more: a key it lacks reads as in a
    // plain map. Tuples made of arrays, and nullable ones, stay whole as well.
    run(&db, "CREATE TABLE h (id Int64, m Array(Array(Map(String,String))), t Array(Array(Array(Tuple(Array(Int64),Array(Int64))))), u Array(Array(Array(Nullable(Tuple(Int64,Int64)))))) ENGINE=MergeTree ORDER BY id");
    run(&db, &format!("INSERT INTO h VALUES (1, [[map('a','1')]], [[[([1],[2])]]], {nested})"));
    let mapped = "SELECT x['a'], x['b'] FROM (SELECT arrayFlatten(m) AS x FROM h) ARRAY JOIN x";
    assert_eq!(rows(&db, mapped), vec![vec![text("1"), text("")]]);
    let of_arrays = arr(vec![arr(vec![ints(&[1]), ints(&[2])])]);
    for sql in [
        "SELECT arrayFlatten(t) FROM h ARRAY JOIN t",
        "SELECT arrayFlatten(t) FROM (SELECT t FROM h ARRAY JOIN t)",
    ] {
        assert_eq!(cell(&db, sql), of_arrays, "{sql}");
    }
    assert_eq!(cell(&db, "SELECT arrayFlatten(arrayFlatten(u)) FROM h"), pairs);
    // The nesting cannot be given by the caller.
    assert_eq!(cell(&db, "SELECT arrayFlatten([(1,2),(3,4)], 2, false)"), pairs);
    assert_eq!(cell(&db, "SELECT arrayFlatten([[1]], 9223372036854775807, false)"), ints(&[1]));
    let _entry = ApplyLevelScope::enter(3);
    assert_eq!(cell(&db, literal), arr(vec![ints(&[1]), ints(&[2, 3])]));
}

#[test]
fn trace_reads_find_the_tenant_when_none_is_named() {
    let (_dir, db) = open("trace_tenant");
    let chat = |tenant: &str, tid: &str| -> Span {
        let doc = format!(
            r#"{{"trace_id":"{tid}","span_id":"{}","start_ns":{BASE_NS},"end_ns":{},"attributes":{{"tenant_id":"{tenant}"}},"input_messages":[{{"role":"user","content":"hello {tenant}"}}]}}"#,
            SpanId::new_random().to_hex(),
            BASE_NS + 5
        );
        Span::from_json(&json::parse(&doc).unwrap()).unwrap()
    };
    let (own, shared) = ("4bf92f3577b34da6a3ce929d0e0e4736", "4bf92f3577b34da6a3ce929d0e0e4737");
    db.ingest_spans(vec![chat("acme", own), chat("acme", shared), chat("globex", shared)]).unwrap();
    let explicit = rows(&db, &format!("REHYDRATE TRAJECTORY '{own}' TENANT 'acme'"));
    assert!(!explicit.is_empty());
    assert_eq!(rows(&db, &format!("REHYDRATE TRAJECTORY '{own}'")), explicit);
    assert_eq!(
        rows(&db, &format!("ANALYZE COMPACTION '{own}'"))[0][1],
        text("acme"),
        "ANALYZE COMPACTION names the owner"
    );
    // Compaction history recorded for the default tenant stays readable without a TENANT clause
    // after spans of another tenant arrive under the same trace ID.
    let (seed, kept) = ("4bf92f3577b34da6a3ce929d0e0e4738", "4bf92f3577b34da6a3ce929d0e0e4739");
    db.ingest_spans(vec![chat("default", seed)]).unwrap();
    let head = db.get_trace_spans(&TraceId::from_hex(seed).unwrap()).unwrap()[0]
        .context_dag_head
        .unwrap()
        .0;
    db.record_compaction_trace_head(kept, "default", head).unwrap();
    db.ingest_spans(vec![chat("acme", kept)]).unwrap();
    let recorded = rows(&db, &format!("REHYDRATE TRAJECTORY '{kept}' TENANT 'default'"));
    assert!(!recorded.is_empty());
    assert_eq!(rows(&db, &format!("REHYDRATE TRAJECTORY '{kept}'")), recorded);
    let e = err(&db, &format!("REHYDRATE TRAJECTORY '{shared}'"));
    assert!(e.contains("acme, globex") && e.contains("TENANT"), "{e}");
    for path in ["/api/v1/compaction/rehydrate", "/api/v1/compaction/analyze"] {
        let resp = post(&db, path, "", &format!(r#"{{"trace_id":"{own}"}}"#), &[]);
        assert_eq!(resp.status, 200, "{path}: {}", body(&resp));
    }

    // A role with a row policy that names no tenant must not reach another tenant's trace.
    run(&db, "CREATE ROLE agent_reader");
    run(&db, "GRANT SELECT ON spans TO agent_reader");
    run(&db, "CREATE POLICY p ON spans FOR agent_reader USING (agent_name = 'planner')");
    let sql = format!("REHYDRATE TRAJECTORY '{own}'");
    assert!(db.query_as_role(&sql, Some("agent_reader")).is_err());
}

#[test]
fn subqueries_in_order_by_group_by_limit_by_and_array_join() {
    let (_dir, db) = open("order_subquery");
    three_rows(&db);
    run(&db, "CREATE TABLE vip (id Int64) ENGINE=MergeTree ORDER BY id");
    run(&db, "INSERT INTO vip VALUES (3)");
    let ids = |sql: &str| -> Vec<i64> { rows(&db, sql).iter().map(|r| r[0].as_i64().unwrap()).collect() };
    let order = "SELECT id FROM t ORDER BY id IN (SELECT id FROM vip) DESC, id";
    assert_eq!(ids(order), [3, 1, 2]);
    assert_eq!(ids("SELECT id FROM t ORDER BY id = (SELECT max(id) FROM vip) DESC, id LIMIT 2"), [3, 1]);
    assert_eq!(ids("SELECT id FROM t ORDER BY id LIMIT 1 BY id IN (SELECT id FROM vip)"), [1, 3]);
    assert_eq!(
        ids("SELECT count() AS n FROM t GROUP BY id IN (SELECT id FROM vip) ORDER BY n"),
        [1, 2]
    );
    // Next to a subquery in WHERE, whose set is replaced and dropped before the rows are read.
    assert_eq!(
        ids("SELECT id FROM t WHERE id IN (SELECT id FROM vip) ORDER BY id LIMIT 1 BY id IN (SELECT id FROM vip)"),
        [3]
    );
    assert_eq!(
        ids("SELECT v FROM t ARRAY JOIN (SELECT groupArray(id) FROM vip) AS v WHERE id IN (SELECT id FROM vip)"),
        [3]
    );
    // Correlated, alone and next to one in WHERE.
    let by_match = "ORDER BY (SELECT count() FROM vip WHERE vip.id = t.id) DESC, id";
    assert_eq!(ids(&format!("SELECT id FROM t {by_match}")), [3, 1, 2]);
    assert_eq!(
        ids(&format!("SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t AS u WHERE u.id = t.id) {by_match}")),
        [3, 1, 2]
    );
    assert_eq!(ids("SELECT id FROM t ORDER BY id NOT IN (SELECT id FROM vip), id DESC"), [3, 2, 1]);
    // Over a derived table, by an output alias of an aggregate query, as a ROLLUP key and on a UNION.
    assert_eq!(
        ids("SELECT d.x FROM (SELECT id AS x FROM t) AS d ORDER BY (SELECT count() FROM vip WHERE vip.id = d.x) DESC, d.x"),
        [3, 1, 2]
    );
    assert_eq!(
        ids("SELECT count() AS n FROM (SELECT id AS x FROM t) AS d GROUP BY (SELECT count() FROM vip WHERE vip.id = d.x) ORDER BY n"),
        [1, 2]
    );
    assert_eq!(
        ids("SELECT id AS k, count() FROM t GROUP BY id ORDER BY (SELECT count() FROM vip WHERE vip.id = k) DESC, k"),
        [3, 1, 2]
    );
    let key = "(SELECT count() FROM vip WHERE vip.id = t.id)";
    let mut rolled: Vec<(Option<i64>, i64)> = rows(
        &db,
        &format!("SELECT {key} AS c, x, count() AS n FROM t GROUP BY {key}, x WITH ROLLUP"),
    )
    .iter()
    .filter(|r| r[1] == JsonValue::Null)
    .map(|r| (r[0].as_i64(), r[2].as_i64().unwrap()))
    .collect();
    rolled.sort();
    assert_eq!(rolled, [(None, 3), (Some(0), 2), (Some(1), 1)]);
    assert_eq!(
        ids("SELECT id FROM t UNION ALL SELECT id FROM vip ORDER BY id IN (SELECT id FROM vip) DESC, id"),
        [3, 3, 1, 2]
    );
    let by_outer = "SELECT id FROM t UNION ALL SELECT id FROM vip ORDER BY (SELECT count() FROM vip WHERE vip.id = t.id) DESC";
    assert!(err(&db, by_outer).contains("outer columns"));
    // An output alias reaches no subquery in HAVING, where the names mean the inner columns.
    run(&db, "CREATE TABLE ev (id Int64, kind String) ENGINE=MergeTree ORDER BY id");
    run(&db, "INSERT INTO ev VALUES (1, 'a'), (2, 'a'), (3, 'a')");
    run(&db, "CREATE TABLE kinds (name String) ENGINE=MergeTree ORDER BY name");
    run(&db, "INSERT INTO kinds VALUES ('a')");
    let own_alias = |least: i64| {
        rows(&db, &format!(
            "SELECT kind, count() AS n FROM ev GROUP BY kind HAVING EXISTS (SELECT kinds.name, count() AS n FROM kinds WHERE kinds.name = ev.kind GROUP BY kinds.name HAVING n > {least})"
        ))
    };
    assert_eq!(own_alias(0), vec![vec![text("a"), JsonValue::Int(3)]]);
    assert!(own_alias(1).is_empty());
    for (sub, found) in [
        ("SELECT n FROM kinds AS v(n) WHERE n = ev.kind GROUP BY n", true),
        (
            "SELECT kinds.name FROM kinds WHERE kinds.name = 'none' AND ev.kind = 'a' UNION ALL SELECT kind FROM (SELECT kind, 1 AS n FROM ev) AS w WHERE n > 1",
            false,
        ),
    ] {
        let sql = format!("SELECT kind, count() AS n FROM ev GROUP BY kind HAVING EXISTS ({sub})");
        assert_eq!(rows(&db, &sql).len(), usize::from(found), "{sql}");
    }
    let _entry = ApplyLevelScope::enter(3);
    let repeated = "SELECT id FROM t WHERE id IN (SELECT id FROM vip) ORDER BY id LIMIT 1 BY id IN (SELECT id FROM vip)";
    for sql in [order, repeated] {
        assert!(err(&db, sql).contains("not precomputed"), "{sql}");
    }
}

fn post(
    db: &TrajectDb,
    path: &str,
    query: &str,
    payload: &str,
    headers: &[(&str, &str)],
) -> HttpResponse {
    handle_request(
        db,
        &HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: query.into(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
            body: payload.as_bytes().to_vec(),
        },
    )
}

fn body(resp: &HttpResponse) -> String {
    String::from_utf8_lossy(&resp.body).trim().to_string()
}

#[test]
fn use_database_holds_for_the_http_session() {
    let (_dir, db) = open("session_db");
    let ch = |query: &str, sql: &str| -> String {
        let resp = post(&db, "/", query, sql, &[]);
        assert_eq!(resp.status, 200, "{query} {sql}: {}", body(&resp));
        body(&resp)
    };
    ch("session_id=s1", "CREATE DATABASE analytics");
    ch("session_id=s1", "USE analytics");
    assert_eq!(ch("session_id=s1", "SELECT currentDatabase()"), "analytics");
    ch("session_id=s1", "CREATE TABLE t (id Int64) ENGINE=MergeTree ORDER BY id");
    assert_eq!(cell(&db, "SELECT database FROM system.tables WHERE name = 't' OR name LIKE '%.t'"), text("analytics"));
    ch("session_id=s1", "INSERT INTO t VALUES (7)");
    ch("session_id=s1", "INSERT INTO t FORMAT JSONEachRow {\"id\":8}");
    assert_eq!(ch("session_id=s1", "SELECT id FROM t ORDER BY id"), "7\n8");
    // The database of the request wins, other sessions and plain requests keep the default.
    assert_eq!(ch("session_id=s1&database=default", "SELECT currentDatabase()"), "default");
    assert_eq!(ch("session_id=s1&database=", "SELECT currentDatabase()"), "default");
    assert_eq!(ch("session_id=s2", "SELECT currentDatabase()"), "default");
    assert_eq!(ch("", "SELECT currentDatabase()"), "default");
    // Without a session USE still succeeds and holds for nothing.
    ch("", "USE analytics");
    assert_eq!(ch("", "SELECT currentDatabase()"), "default");
    // An unknown database changes nothing, and the session can go back.
    assert_ne!(post(&db, "/", "session_id=s1", "USE missing", &[]).status, 200);
    assert_eq!(ch("session_id=s1", "SELECT currentDatabase()"), "analytics");
    ch("session_id=s1", "USE default");
    assert_eq!(ch("session_id=s1", "SELECT currentDatabase()"), "default");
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

#[test]
fn explain_of_semi_and_anti_joins_with_a_small_probe_side() {
    let (_dir, db) = open("explain_semi");
    three_rows(&db);
    run(&db, "CREATE TABLE u (id Int64) ENGINE=MergeTree ORDER BY id");
    run(&db, "INSERT INTO u VALUES (1), (2), (3)");
    for kind in ["LEFT SEMI", "LEFT ANTI"] {
        let plan = cell(
            &db,
            &format!("EXPLAIN SELECT a.id FROM t a {kind} JOIN u b ON a.id = b.id WHERE a.id = 1"),
        );
        assert!(!plan.as_str().unwrap().is_empty(), "{kind}");
    }
}

#[test]
fn hybrid_search_shows_the_ingested_ids() {
    let (_dir, db) = open("hybrid_ids");
    let doc = format!(
        r#"{{"trace_id":"order-7781","span_id":"step-1","start_ns":{BASE_NS},"end_ns":{},"output_text":"rate limit"}}"#,
        BASE_NS + 5
    );
    db.ingest_spans(vec![Span::from_json(&json::parse(&doc).unwrap()).unwrap(), Span {
        output_text: "rate limit reached".into(),
        ..span(9)
    }])
    .unwrap();
    let hits = rows(&db, "HYBRID SEARCH 'rate limit' LIMIT 5");
    assert_eq!(hits.len(), 2);
    assert!(hits.iter().any(|r| r[0] == text("order-7781") && r[1] == text("step-1")), "{hits:?}");
    assert!(hits.iter().any(|r| r[0].as_str().unwrap().len() == 32), "{hits:?}");
}

#[test]
fn insert_into_scores_refuses_an_unknown_source() {
    let (_dir, db) = open("score_source");
    let insert = |source: &str| {
        format!(
            "INSERT INTO scores (trace_id, name, value, source) VALUES ('4bf92f3577b34da6a3ce929d0e0e4736', 'q', 0.9, '{source}')"
        )
    };
    let e = err(&db, &insert("LLM_JUGDE"));
    assert!(e.contains("LLM_JUGDE"), "{e}");
    assert_eq!(cell(&db, "SELECT count() FROM scores"), JsonValue::Int(0));
    run(&db, &insert("LLM_JUDGE"));
    run(
        &db,
        "INSERT INTO scores (trace_id, name, value) VALUES ('4bf92f3577b34da6a3ce929d0e0e4736', 'no_source', 0.9)",
    );
    assert_eq!(cell(&db, "SELECT source FROM scores WHERE name = 'q'"), text("LLM_JUDGE"));
}

#[test]
fn system_tables_list_granted_shared_tables() {
    let (_dir, db) = open("catalog");
    for t in ["events", "secret", "guarded"] {
        run(&db, &format!("CREATE TABLE {t} (id Int64, tenant String) ENGINE=MergeTree ORDER BY id"));
        run(&db, &format!("INSERT INTO {t} VALUES (1, 'x'), (2, 'y')"));
    }
    db.flush().unwrap();
    run(&db, "CREATE ROLE analyst");
    run(&db, "GRANT SELECT ON events TO analyst");
    run(&db, "GRANT SELECT ON guarded TO analyst");
    let as_analyst = |sql: &str| db.query_as_role(sql, Some("analyst")).unwrap().rows;
    let listed = "SELECT name, total_rows FROM system.tables WHERE name IN ('events','secret','guarded') ORDER BY name";
    let with_rows = |n: i64| {
        vec![
            vec![text("events"), JsonValue::Int(n)],
            vec![text("guarded"), JsonValue::Int(n)],
        ]
    };
    assert_eq!(as_analyst(listed), with_rows(2));
    let admin_parts = rows(&db, "SELECT DISTINCT table FROM system.parts WHERE table = 'events'");
    assert_eq!(as_analyst("SELECT DISTINCT table FROM system.parts WHERE table = 'events'"), admin_parts);
    // A row policy hides rows of shared tables, and so their number.
    run(&db, "CREATE POLICY g ON guarded FOR analyst USING (tenant = 'x')");
    assert_eq!(as_analyst(listed), with_rows(0));
    assert_eq!(
        as_analyst("SELECT DISTINCT table FROM system.columns WHERE table IN ('events','secret','guarded') ORDER BY table"),
        vec![vec![text("events")], vec![text("guarded")]]
    );
    assert!(as_analyst("SELECT table FROM system.parts").is_empty());
    // The rows of a view are restricted by the policies on its source.
    run(&db, "CREATE MATERIALIZED VIEW per_tenant ENGINE=AggregatingMergeTree ORDER BY tenant AS SELECT tenant, count() AS n FROM guarded GROUP BY tenant");
    run(&db, "GRANT SELECT ON per_tenant TO analyst");
    run(&db, "CREATE MATERIALIZED VIEW snapshot AS SELECT id FROM events");
    let view = |name: &str| as_analyst(&format!("SELECT total_rows FROM system.tables WHERE name = '{name}'"));
    assert_eq!(view("per_tenant"), vec![vec![JsonValue::Int(0)]]);
    assert!(view("snapshot").is_empty());
    run(&db, "GRANT SELECT ON snapshot TO analyst");
    assert_eq!(view("snapshot"), vec![vec![JsonValue::Int(0)]]);
    {
        let _entry = ApplyLevelScope::enter(3);
        assert!(as_analyst("SELECT name FROM system.tables WHERE name = 'events'").is_empty());
    }
    let shown = as_analyst("SHOW TABLES");
    assert!(shown.iter().any(|r| r[0] == text("events")) && !shown.iter().any(|r| r[0] == text("secret")));
}

#[test]
fn nan_attributes_do_not_match_large_bounds() {
    let (_dir, db) = open("nan_attr");
    let with = |n: u64, x: f64| {
        let mut sp = span(n);
        sp.attributes.insert("x".into(), JsonValue::Float(x));
        sp
    };
    db.ingest_spans(vec![with(1, f64::NAN), with(2, 1.8e18)]).unwrap();
    let count = |op: &str, bound: &str| {
        cell(&db, &format!("SELECT count() FROM spans WHERE attributes['x'] {op} {bound}")).as_i64().unwrap()
    };
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush().unwrap();
        }
        for bound in ["5", "1766400000000000000", "1766400000000000000.0"] {
            for (op, want) in [(">", 1), (">=", 1), ("<", 0), ("<=", 0), ("=", 0), ("!=", 2)] {
                assert_eq!(count(op, bound), want, "{stage}: x {op} {bound}");
            }
        }
    }
    let _entry = ApplyLevelScope::enter(3);
    assert_eq!(count(">", "1766400000000000000"), 2);
}
