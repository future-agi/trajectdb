//! A filter on a parent or joined row cannot restrict the set of spans supplying MATCHES.
//! A filter qualified with the span source's alias reads the same values on every scan path,
//! with and without LIMIT. Vector filters and tie keys must see SQL-visible values.
use std::fs;
use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const START: u64 = 1_790_000_000_000_000_000;
fn span(i: u64, trace: u8) -> Span {
    Span {
        trace_id: TraceId([trace; 16]),
        span_id: SpanId(i.to_be_bytes()),
        name: format!("step{i}"),
        start_ns: START + i * 1000,
        end_ns: START + i * 1000 + 500,
        ..Span::default()
    }
}
fn database(test: impl FnOnce(&TrajectDb)) {
    let dir = std::env::temp_dir().join(format!("qualified_{}", SpanId::new_random().to_hex()));
    let mut config = DbConfig::new(&dir);
    config.enable_query_cache = false;
    config.auto_sketch_embeddings = false;
    let db = TrajectDb::open(config).unwrap();
    test(&db);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
fn rows(db: &TrajectDb, sql: &str) -> Vec<Vec<JsonValue>> {
    db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}")).rows
}
fn text_fixture(db: &TrajectDb) {
    let mut root = span(1, 1);
    root.model = "model_a".into();
    root.experiment_id = "run1".into();
    let mut other = span(2, 2);
    other.model = "model_a".into();
    db.ingest_spans(vec![root.clone(), other]).unwrap();
    db.flush().unwrap();
    let mut child = span(9, 1);
    child.parent_span_id = Some(root.span_id);
    child.output_text = "childneedle".into();
    let mut different = span(10, 3);
    different.output_text = "childneedle".into();
    db.ingest_spans(vec![child, different]).unwrap();
    db.flush().unwrap();
}
/// A span longer than the in-memory index limit makes MATCHES use the exact scan.
fn incomplete(db: &TrajectDb) {
    let mut long = span(15, 4);
    long.output_text = "padding ".repeat(500);
    db.ingest_span(long).unwrap();
    db.flush().unwrap();
}
fn check_trace(db: &TrajectDb, clause: &str) {
    let sql = format!("SELECT trace_id FROM traces WHERE {clause} AND MATCHES 'childneedle'");
    let expected = vec![vec![JsonValue::String(TraceId([1; 16]).to_hex())]];
    assert_eq!(rows(db, &sql), expected, "complete: {sql}");
    incomplete(db);
    assert_eq!(rows(db, &sql), expected, "exact: {sql}");
}
#[test]
fn tra11_trace_time_can_precede_its_matching_child() {
    database(|db| {
        text_fixture(db);
        check_trace(
            db,
            &format!("start_ns BETWEEN {START} AND {}", START + 4000),
        );
        assert!(
            rows(
                db,
                &format!(
                    "SELECT trace_id FROM spans WHERE start_ns<={} AND MATCHES 'childneedle'",
                    START + 4000
                )
            )
            .is_empty()
        );
    });
}
#[test]
fn tra11_trace_model_can_differ_from_matching_child() {
    database(|db| {
        text_fixture(db);
        check_trace(db, "model='model_a'");
    });
}
#[test]
fn tra11_joined_row_filter_preserves_late_match() {
    database(|db| {
        text_fixture(db);
        db.query("CREATE TABLE runs(trace_id String, start_ns Int64, model String) ENGINE=MergeTree ORDER BY trace_id").unwrap();
        db.query(&format!(
            "INSERT INTO runs VALUES ('{}',{},'external')",
            TraceId([1; 16]).to_hex(),
            START + 500
        ))
        .unwrap();
        let sql = format!(
            "SELECT s.span_id FROM spans s INNER JOIN runs r ON s.trace_id=r.trace_id WHERE r.start_ns<{} AND MATCHES 'childneedle'",
            START + 1000
        );
        let expected = vec![vec![JsonValue::String(SpanId(9u64.to_be_bytes()).to_hex())]];
        assert_eq!(rows(db, &sql), expected, "complete: {sql}");
        incomplete(db);
        assert_eq!(rows(db, &sql), expected, "exact: {sql}");
        let sql = format!(
            "SELECT t.trace_id FROM traces t INNER JOIN spans s ON t.trace_id=s.trace_id WHERE s.start_ns<{} AND MATCHES 'childneedle'",
            START + 1500
        );
        assert_eq!(
            rows(db, &sql),
            vec![vec![JsonValue::String(TraceId([1; 16]).to_hex())]],
            "rollup: {sql}"
        );
    });
}
#[test]
fn tra237_alias_embedding_in_filter_projection_and_order() {
    database(|db| {
        let mut spans = Vec::new();
        for i in 1..=10 {
            let mut s = span(i, 1);
            if i != 10 {
                s.embedding = Some(vec![1., i as f32, 0.]);
            }
            spans.push(s);
        }
        db.ingest_spans(spans).unwrap();
        for phase in ["memory", "flushed"] {
            if phase == "flushed" {
                db.flush().unwrap();
            }
            let expected = rows(
                db,
                "SELECT span_id,embedding,COSINE_DISTANCE(embedding,[1,0,0]) AS d FROM spans WHERE embedding IS NOT NULL ORDER BY d LIMIT 5",
            );
            assert_eq!(expected.len(), 5);
            for filter in [
                "s.embedding IS NOT NULL",
                "COSINE_DISTANCE(s.embedding,[1,0,0])<1",
                "NOT (s.embedding IS NULL)",
            ] {
                for order in [
                    "d",
                    "COSINE_DISTANCE(s.embedding,[1,0,0])",
                    "COSINE_DISTANCE(embedding,[1,0,0])",
                ] {
                    let sql = format!(
                        "SELECT s.span_id AS id,s.embedding AS v,COSINE_DISTANCE(s.embedding,[1,0,0]) AS d FROM spans AS s WHERE {filter} ORDER BY {order} LIMIT 5"
                    );
                    assert_eq!(rows(db, &sql), expected, "{phase}: {sql}");
                }
            }
        }
    });
}
#[test]
fn tra237_break_distance_ties_on_display_ids() {
    database(|db| {
        let ids = [
            "00000000-0000-4000-8000-000000000001",
            "00000000-0000-4000-8000-000000000002",
            "00000000-0000-4000-8000-000000000003",
            "00000000-0000-4000-8000-000000000004",
            "0000000000000001",
            "0000000000000002",
            "step-a",
            "step-b",
        ];
        for (i, id) in ids.iter().rev().enumerate() {
            let mut s = span(100 + i as u64, 1);
            s.set_raw_ids(None, Some(id), None);
            s.embedding = Some(vec![1., 0., 0.]);
            db.ingest_span(s).unwrap();
            if i == 3 {
                db.flush().unwrap();
            }
        }
        for phase in ["mixed", "flushed"] {
            if phase == "flushed" {
                db.flush().unwrap();
            }
            let expected = rows(
                db,
                "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding,[1,0,0]),span_id",
            );
            assert_eq!(
                expected,
                ids.iter()
                    .map(|s| vec![JsonValue::String(s.to_string())])
                    .collect::<Vec<_>>()
            );
            for offset in [0, 2, 4] {
                let sql = format!(
                    "SELECT span_id FROM spans ORDER BY COSINE_DISTANCE(embedding,[1,0,0]),span_id LIMIT 3 OFFSET {offset}"
                );
                assert_eq!(
                    rows(db, &sql),
                    expected[offset..offset + 3],
                    "{phase}: {sql}"
                );
            }
        }
    });
}

#[test]
fn tra11_experiment_rollup_and_correlated_match_use_their_own_bounds() {
    database(|db| {
        text_fixture(db);
        incomplete(db);
        let expected = vec![vec![JsonValue::String(TraceId([1; 16]).to_hex())]];
        // With and without LIMIT these take the streaming LIMIT scan, the streaming hydrate
        // scan and the general scan; each must read `c.<column>` from the span row.
        for predicate in [
            "c.trace_id='01010101010101010101010101010101' AND MATCHES 'childneedle'",
            "c.name='step9' AND c.output_text LIKE '%childneedle%'",
        ] {
            for lim in ["", " LIMIT 1"] {
                let sql = format!("SELECT c.trace_id FROM spans c WHERE {predicate}{lim}");
                assert_eq!(rows(db, &sql), expected, "{sql}");
            }
        }
        let sql = format!(
            "SELECT trace_id FROM experiment('run1') WHERE start_ns<={} AND MATCHES 'childneedle'",
            START + 4000
        );
        assert_eq!(rows(db, &sql), expected, "{sql}");
        let sql = format!(
            "SELECT s.trace_id FROM spans s WHERE s.start_ns<={} AND EXISTS (SELECT 1 FROM spans c WHERE c.trace_id=s.trace_id AND MATCHES 'childneedle')",
            START + 4000
        );
        assert_eq!(rows(db, &sql), expected, "{sql}");
    });
}

#[test]
fn tra11_visible_lww_child_can_match_an_earlier_trace_start() {
    database(|db| {
        let mut root = span(1, 1);
        root.attributes.insert("_version".into(), JsonValue::Int(1));
        let mut child = span(9, 1);
        child.parent_span_id = Some(root.span_id);
        child
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        child.output_text = "oldword".into();
        db.ingest_spans_lww(vec![root, child.clone()]).unwrap();
        db.flush().unwrap();
        child
            .attributes
            .insert("_version".into(), JsonValue::Int(2));
        child.output_text = "childneedle".into();
        db.ingest_spans_lww(vec![child]).unwrap();
        for flush in [false, true] {
            if flush {
                db.flush().unwrap();
            }
            for (term, count) in [("childneedle", 1), ("oldword", 0)] {
                let sql = format!(
                    "SELECT trace_id FROM traces WHERE start_ns<={} AND MATCHES '{term}'",
                    START + 4000
                );
                assert_eq!(rows(db, &sql).len(), count, "{sql}");
            }
        }
    });
}


#[test]
fn traces_join_promoted() {
    use trajectdb::model::eval::{EvalScore, ScoreSource};

    database(|db| {
        let seed_trace = |trace_byte: u8, proj: Option<&str>, root_svc: Option<&str>, child_svc: Option<&str>, score_name: &str| -> TraceId {
            let mut root = span(u64::from(trace_byte) * 10 + 1, trace_byte);
            let mut child = span(u64::from(trace_byte) * 10 + 2, trace_byte);
            child.parent_span_id = Some(root.span_id);
            if let Some(p) = proj {
                root.attributes.insert("project_id".into(), JsonValue::String(p.into()));
                child.attributes.insert("project_id".into(), JsonValue::String(p.into()));
            }
            if let Some(s) = root_svc {
                root.attributes.insert("service_name".into(), JsonValue::String(s.into()));
            }
            if let Some(s) = child_svc {
                child.attributes.insert("service_name".into(), JsonValue::String(s.into()));
            }
            let tid = root.trace_id;
            db.ingest_spans(vec![root, child]).unwrap();
            db.put_score(EvalScore {
                score_id: format!("sc_{trace_byte}"),
                trace_id: tid,
                span_id: None,
                name: score_name.into(),
                value_num: Some(0.9),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: START,
                version_ns: START,
            })
            .unwrap();
            tid
        };

        let tid_p = seed_trace(1, Some("p"), Some("svc_root_p"), Some("svc_child_p"), "score_p");
        let _tid_q = seed_trace(2, Some("q"), Some("svc_root_q"), Some("svc_child_q"), "score_q");
        let _tid_none = seed_trace(3, None, None, None, "score_none");
        db.flush().unwrap();

        let p_hex = tid_p.to_hex();

        // Traces on LEFT of scores: both SELECT * and named columns.
        let r_left_star = db
            .query("SELECT * FROM traces t JOIN scores sc ON t.trace_id = sc.trace_id WHERE t.project_id = 'p'")
            .unwrap();
        assert_eq!(r_left_star.rows.len(), 1, "traces left SELECT * WHERE t.project_id = 'p'");
        assert_eq!(r_left_star.rows[0][0].as_str(), Some(p_hex.as_str()));

        let r_left_unaliased = db
            .query("SELECT * FROM traces JOIN scores sc ON traces.trace_id = sc.trace_id WHERE traces.project_id = 'p'")
            .unwrap();
        assert_eq!(r_left_unaliased.rows.len(), 1, "traces left unaliased WHERE traces.project_id = 'p'");
        assert_eq!(r_left_unaliased.rows[0][0].as_str(), Some(p_hex.as_str()));

        let r_left_named = rows(
            db,
            "SELECT t.trace_id, sc.name FROM traces t JOIN scores sc ON t.trace_id = sc.trace_id WHERE t.project_id = 'p'",
        );
        assert_eq!(
            r_left_named,
            vec![vec![
                JsonValue::String(p_hex.clone()),
                JsonValue::String("score_p".into()),
            ]]
        );

        // Traces on RIGHT of scores: both SELECT * and named columns, aliased and unaliased.
        let r_right_star = db
            .query("SELECT * FROM scores sc JOIN traces t ON sc.trace_id = t.trace_id WHERE t.project_id = 'p'")
            .unwrap();
        assert_eq!(r_right_star.rows.len(), 1, "traces right SELECT * WHERE t.project_id = 'p'");
        assert!(
            !r_right_star.columns.iter().any(|c| c == "service_name"),
            "right join wildcard must not add promoted columns to SELECT *"
        );

        let r_right_named = rows(
            db,
            "SELECT sc.name, t.trace_id FROM scores sc JOIN traces t ON sc.trace_id = t.trace_id WHERE t.project_id = 'p'",
        );
        assert_eq!(
            r_right_named,
            vec![vec![
                JsonValue::String("score_p".into()),
                JsonValue::String(p_hex.clone()),
            ]]
        );

        let r_right_unaliased = db
            .query("SELECT * FROM scores sc JOIN traces ON sc.trace_id = traces.trace_id WHERE traces.project_id = 'p'")
            .unwrap();
        assert_eq!(r_right_unaliased.rows.len(), 1, "traces right unaliased WHERE traces.project_id = 'p'");

        // Unqualified promoted key present only on traces resolves after join loop.
        let r_unqual_trace_only = rows(
            db,
            "SELECT sc.name FROM scores sc JOIN traces t ON sc.trace_id = t.trace_id WHERE service_name = 'svc_child_p'",
        );
        assert_eq!(
            r_unqual_trace_only,
            vec![vec![JsonValue::String("score_p".into())]]
        );

        // Control: scores JOIN traces JOIN spans with unqualified `service_name` MUST still read
        // from `spans` (root span has 'svc_root_p', whereas trace rollup has latest 'svc_child_p').
        let r_ctrl = rows(
            db,
            "SELECT sp.name, service_name FROM scores sc JOIN traces t ON sc.trace_id = t.trace_id JOIN spans sp ON sc.trace_id = sp.trace_id WHERE service_name = 'svc_root_p'",
        );
        assert_eq!(
            r_ctrl,
            vec![vec![
                JsonValue::String("step11".into()),
                JsonValue::String("svc_root_p".into()),
            ]],
            "control: unqualified service_name in scores JOIN traces JOIN spans must read spans"
        );
    });
}
