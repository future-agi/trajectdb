//! A retried operation can reuse its displayed IDs with a different payload.
//! Only rows that pass this query's filters can supply a ranking vector.
use trajectdb::storage::vector::{DEFAULT_SKETCH_DIM, embed_text_sketch};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, TraceId, TrajectDb};

const TEXT: &str = "database connection pool exhausted";

fn span(id: u8, model: &str, output: &str) -> Span {
    Span {
        trace_id: TraceId([id; 16]),
        span_id: SpanId([id; 8]),
        kind: SpanKind::Llm,
        output_text: output.into(),
        model: model.into(),
        experiment_id: "run1".into(),
        start_ns: 1_790_000_000_000_000_000 + id as u64,
        end_ns: 1_790_000_000_000_000_100 + id as u64,
        ..Span::default()
    }
}

fn ranking(explicit: bool, source: &str, filter: &str, expected: u8) {
    let dir = std::env::temp_dir().join(format!("similar_retry_{}", SpanId::new_random().to_hex()));
    let mut config = DbConfig::new(&dir);
    config.enable_query_cache = false;
    config.auto_sketch_embeddings = !explicit;
    let db = TrajectDb::open(config).unwrap();
    let mut original = span(1, "old", "birdsong sunrise");
    let mut retry = span(1, "new", TEXT);
    let mut alternative = span(2, "new", "database connection");
    if explicit {
        let query = embed_text_sketch(TEXT, DEFAULT_SKETCH_DIM);
        original.embedding = Some(query.iter().map(|x| -x).collect());
        retry.embedding = Some(query);
        alternative.embedding = Some(vec![0.0; DEFAULT_SKETCH_DIM]);
    }
    db.ingest_spans(vec![original, alternative]).unwrap();
    db.sync_secondary_indexes();
    assert_eq!(db.stats().unwrap().vector_nodes, 2);
    db.flush().unwrap();
    db.ingest_span(retry).unwrap();
    db.sync_secondary_indexes();
    let sql = format!("SELECT trace_id FROM {source} WHERE {filter} SIMILAR_TO '{TEXT}' TOP 1");
    let mut failures = vec![];
    for phase in ["mixed", "flushed", "rebuilt"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }
        if phase == "rebuilt" {
            db.rebuild_secondary_indexes().unwrap();
        }
        let control = db
            .query("SELECT span_id FROM spans WHERE model='new'")
            .unwrap();
        assert_eq!(control.rows.len(), 2);
        let actual = db.query(&sql).unwrap().rows;
        if actual.len() != 1 || actual[0][0].as_str() != Some(&TraceId([expected; 16]).to_hex()) {
            failures.push((phase, actual));
        }
    }
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
    assert!(failures.is_empty(), "{sql}: {failures:?}");
}

#[test]
fn columnar_explicit_vectors_follow_the_filtered_row() {
    ranking(true, "spans", "model='new' AND", 1);
}
#[test]
fn columnar_sketches_follow_the_filtered_row() {
    ranking(false, "spans", "model='new' AND", 1);
}
#[test]
fn materialized_vectors_follow_the_filtered_row() {
    ranking(true, "spans s", "s.model='new' AND", 1);
}
#[test]
fn rollup_uses_closest_payload_for_repeated_key() {
    ranking(true, "traces", "", 1);
}
#[test]
fn experiment_uses_closest_payload_for_repeated_key() {
    ranking(true, "experiment('run1')", "", 1);
}
#[test]
fn materialized_filter_excludes_a_closer_retry() {
    ranking(
        true,
        "spans s",
        "s.output_text!='database connection pool exhausted' AND",
        2,
    );
}
#[test]
fn materialized_filter_precedes_duplicate_key_reduction() {
    ranking(
        true,
        "spans s",
        "(s.model='old' OR s.span_id='0202020202020202') AND",
        2,
    );
}

#[test]
fn join_filter_precedes_duplicate_key_reduction() {
    ranking(
        true,
        "spans s INNER JOIN spans t ON s.model=t.model",
        "t.span_id='0202020202020202' AND",
        1,
    );
}

#[test]
fn no_score_for_a_retry_without_an_eligible_embedding() {
    let dir = std::env::temp_dir().join(format!("similar_empty_{}", SpanId::new_random().to_hex()));
    let mut config = DbConfig::new(&dir);
    config.enable_query_cache = false;
    config.auto_sketch_embeddings = false;
    let db = TrajectDb::open(config).unwrap();
    let vector = embed_text_sketch(TEXT, DEFAULT_SKETCH_DIM);
    let mut old = span(1, "old", TEXT);
    old.embedding = Some(vector.clone());
    let mut old2 = span(2, "old", TEXT);
    old2.embedding = Some(vector.clone());
    db.ingest_spans(vec![old, old2]).unwrap();
    db.flush().unwrap();
    db.sync_secondary_indexes();
    let missing = span(1, "new", TEXT);
    let mut resized = span(2, "new", TEXT);
    resized.embedding = Some(vec![0.5, 0.5]);
    let mut good = span(3, "new", TEXT);
    good.embedding = Some(vector);
    let expected = good.span_id.to_hex();
    db.ingest_spans(vec![missing, resized, good]).unwrap();
    let mut failures = vec![];
    for flush in [false, true] {
        if flush {
            db.flush().unwrap();
        }
        for source in ["spans", "spans s"] {
            let sql = format!(
                "SELECT span_id,output_text FROM {source} WHERE model='new' AND SIMILAR_TO '{TEXT}' TOP 5"
            );
            let actual = db.query(&sql).unwrap().rows;
            if actual.len() != 1 || actual[0][0].as_str() != Some(&expected) {
                failures.push((flush, sql, actual));
            }
        }
    }
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
    assert!(failures.is_empty(), "{failures:?}");
}

#[test]
fn source_column_aliases_keep_the_score_private() {
    let dir = std::env::temp_dir().join(format!("similar_alias_{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open_path(&dir).unwrap();
    db.ingest_span(span(1, "new", TEXT)).unwrap();
    let columns = db.query("SELECT * FROM spans LIMIT 1").unwrap().columns;
    // Rename the non-key columns. Wildcards should still contain exactly
    // the declared SQL columns before and after applying the ranking.
    let names: Vec<_> = columns
        .iter()
        .enumerate()
        .map(|(i, name)| match name.as_str() {
            "trace_id" | "span_id" => name.to_owned(),
            _ => format!("field{i}"),
        })
        .collect();
    let base = format!("SELECT * FROM spans AS s({})", names.join(","));
    let control = db.query(&base).unwrap();
    let ranked = db
        .query(&format!("{base} WHERE SIMILAR_TO '{TEXT}' TOP 1"))
        .unwrap();
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
    assert_eq!(control.rows.len(), 1);
    assert_eq!(ranked.columns, names);
    assert_eq!(ranked.rows, control.rows);
}
