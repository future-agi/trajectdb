use std::collections::HashMap;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
use trajectdb::eval::diff::ExperimentDiffReport;
use trajectdb::model::eval::{EvalScore, Experiment, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::Span;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::eval_lsm::{
    reset_score_entries_buffered_on_this_thread,
    reset_score_rows_decoded_or_cloned_on_this_thread, score_entries_buffered_on_this_thread,
    score_rows_decoded_or_cloned_on_this_thread,
};
use trajectdb::{DbConfig, TrajectDb};

// Both read counters are per thread: reads by other tests running in the same process, in this
// file or any other, never add to them, so the bounds below hold under any test runner.

fn make_score(score_id: String, tid: TraceId, name: &str, exp: &str, val: f64, at: u64) -> EvalScore {
    EvalScore {
        score_id,
        trace_id: tid,
        span_id: None,
        name: name.into(),
        value_num: Some(val),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: exp.into(),
        dataset_item_id: String::new(),
        created_ns: at,
        version_ns: at,
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tra311_{tag}_{}",
            TraceId::new_random().to_hex()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Every field of `report`, with its flips sorted by dataset item, so the reports of two stores
/// holding the same experiments compare equal. The `Debug` form also compares NaN statistics.
fn diff_debug(mut report: ExperimentDiffReport) -> String {
    report.regressions.sort_by(|a, b| a.dataset_item_id.cmp(&b.dataset_item_id));
    report.improvements.sort_by(|a, b| a.dataset_item_id.cmp(&b.dataset_item_id));
    format!("{report:?}")
}

fn make_span(tid: TraceId, sid: u64, exp: &str) -> Span {
    let now = now_unix_nanos();
    Span {
        trace_id: tid,
        span_id: SpanId(sid.to_be_bytes()),
        start_ns: now,
        end_ns: now + 1_000_000,
        name: "op".into(),
        experiment_id: exp.into(),
        cost_usd: 0.1,
        ..Span::default()
    }
}

#[test]
fn tra311_list_annotations_and_diff_do_not_scan_all_scores() -> Result<()> {
    let dir = TempDir::new("ann_diff_bounded");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;

    // Load 10,000 automated scores across 1,000 traces and flush to SST.
    let mut batch = Vec::with_capacity(10_000);
    let base_ns = now_unix_nanos();
    for t in 1..=1_000u128 {
        let tid = TraceId(t.to_be_bytes());
        for s in 0..10u32 {
            batch.push(EvalScore {
                score_id: format!("auto_{t}_{s}"),
                trace_id: tid,
                span_id: None,
                name: "correctness".into(),
                value_num: Some(0.8),
                value_bool: None,
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "judge-v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: base_ns + (t as u64) * 10 + s as u64,
                version_ns: base_ns + (t as u64) * 10 + s as u64,
            });
        }
    }
    db.put_scores(batch)?;

    let target_tid = TraceId([0xaa; 16]);
    db.add_annotation(
        target_tid,
        None,
        "helpful",
        Some("good".into()),
        Some(1.0),
        "great answer",
        "alice",
    )?;
    db.flush()?;

    // Check 1 & 2: list_annotations(Some(target_tid)) and repeat after a write invalidates hot cache.
    reset_score_rows_decoded_or_cloned_on_this_thread();
    let res1 = db.list_annotations(Some(target_tid), None, 10, None)?;
    let decoded1 = score_rows_decoded_or_cloned_on_this_thread();
    assert_eq!(res1.len(), 1);
    assert_eq!(res1[0].name, "helpful");
    // The returned annotation itself was decoded or cloned on this thread, so the per-thread
    // counter sees the read it bounds.
    assert!(
        decoded1 >= 1,
        "list_annotations(Some(T)) read was not counted on the calling thread"
    );
    assert!(
        decoded1 <= 4,
        "list_annotations(Some(T)) decoded/cloned {decoded1} score rows, expected <= 4"
    );

    // Put one score to invalidate the hot cache, then call list_annotations again.
    db.put_score(EvalScore {
        score_id: "cache_buster".into(),
        trace_id: TraceId([0xbb; 16]),
        span_id: None,
        name: "correctness".into(),
        value_num: Some(0.5),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "judge-v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: base_ns + 999_999,
        version_ns: base_ns + 999_999,
    })?;

    reset_score_rows_decoded_or_cloned_on_this_thread();
    let res2 = db.list_annotations(Some(target_tid), Some("alice"), 10, None)?;
    let decoded2 = score_rows_decoded_or_cloned_on_this_thread();
    assert_eq!(res2.len(), 1);
    assert!(
        decoded2 >= 1,
        "second list_annotations(Some(T)) read was not counted on the calling thread"
    );
    assert!(
        decoded2 <= 4,
        "second list_annotations(Some(T)) after cache invalidation decoded/cloned {decoded2} rows, expected <= 4"
    );

    // Check 3: diff_experiments("a", "b", "correctness") decodes only a/b traces' scores.
    db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
        r#"{"name":"exp_a"}"#,
    )?)?)?;
    db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
        r#"{"name":"exp_b"}"#,
    )?)?)?;

    let mut exp_spans = Vec::new();
    let mut exp_scores = Vec::new();
    for i in 0..10u8 {
        let tid_a = TraceId([0xc0 + i; 16]);
        let tid_b = TraceId([0xd0 + i; 16]);
        let mut sa = make_span(tid_a, 1, "exp_a");
        sa.dataset_item_id = format!("item_{i}");
        let mut sb = make_span(tid_b, 1, "exp_b");
        sb.dataset_item_id = format!("item_{i}");
        exp_spans.push(sa);
        exp_spans.push(sb);
        exp_scores.push(EvalScore {
            score_id: format!("sc_a_{i}"),
            trace_id: tid_a,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(0.9),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "exp_a".into(),
            dataset_item_id: format!("item_{i}"),
            created_ns: base_ns + 1_000_000 + i as u64,
            version_ns: base_ns + 1_000_000 + i as u64,
        });
        exp_scores.push(EvalScore {
            score_id: format!("sc_b_{i}"),
            trace_id: tid_b,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(0.5),
            value_bool: Some(false),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "exp_b".into(),
            dataset_item_id: format!("item_{i}"),
            created_ns: base_ns + 1_000_100 + i as u64,
            version_ns: base_ns + 1_000_100 + i as u64,
        });
    }
    // Upper bound on the score keys the two experiment-scoped reads may buffer: the 20
    // experiment-tagged scores of exp_a and exp_b, with slack. It is independent of the 10,000
    // unrelated scores, which the full-store LWW merge would have buffered.
    let exp_scores_ab: u64 = 20;
    let max_buffered = 2 * exp_scores_ab;
    // The same experiments in a store without the unrelated scores give the reference report.
    let clean_dir = TempDir::new("ann_diff_clean");
    let clean = {
        let clean_db = TrajectDb::open(DbConfig::new(&clean_dir.0))?;
        for name in ["exp_a", "exp_b"] {
            clean_db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
                &format!(r#"{{"name":"{name}"}}"#),
            )?)?)?;
        }
        clean_db.ingest_spans(exp_spans.clone())?;
        clean_db.put_scores(exp_scores.clone())?;
        clean_db.flush()?;
        diff_debug(clean_db.diff_experiments("exp_a", "exp_b", "correctness")?)
    };
    db.ingest_spans(exp_spans)?;
    db.put_scores(exp_scores)?;
    db.flush()?;

    reset_score_rows_decoded_or_cloned_on_this_thread();
    reset_score_entries_buffered_on_this_thread();
    let rep = db.diff_experiments("exp_a", "exp_b", "correctness")?;
    let decoded_diff = score_rows_decoded_or_cloned_on_this_thread();
    let buffered_diff = score_entries_buffered_on_this_thread();
    assert_eq!(rep.exp_a.trace_count, 10);
    assert_eq!(rep.exp_b.trace_count, 10);
    assert_eq!(rep.paired_items, 10);
    assert!((rep.exp_a.mean_score - 0.9).abs() < 1e-9);
    assert!((rep.exp_b.mean_score - 0.5).abs() < 1e-9);
    assert!(
        decoded_diff <= 25,
        "diff_experiments decoded/cloned {decoded_diff} score rows, expected <= 25"
    );
    assert!(
        buffered_diff <= max_buffered,
        "diff_experiments buffered {buffered_diff} score keys, expected <= {max_buffered}"
    );
    assert_eq!(diff_debug(rep), clean, "the unrelated scores changed the diff report");

    // Check 3 with an unflushed memtable: 1,000 more unrelated scores stay in the memtable, so
    // the store has overlapping score sources and the reads take the candidate-key path. The
    // buffered keys must still be bounded by the a/b experiment scores, not by the store.
    let unflushed: Vec<EvalScore> = (1..=1_000u128)
        .map(|t| {
            make_score(
                format!("auto_mem_{t}"),
                TraceId((5_000 + t).to_be_bytes()),
                "correctness",
                "",
                0.7,
                base_ns + 2_000_000 + t as u64,
            )
        })
        .collect();
    db.put_scores(unflushed)?;

    reset_score_rows_decoded_or_cloned_on_this_thread();
    reset_score_entries_buffered_on_this_thread();
    let rep_mem = db.diff_experiments("exp_a", "exp_b", "correctness")?;
    let decoded_mem = score_rows_decoded_or_cloned_on_this_thread();
    let buffered_mem = score_entries_buffered_on_this_thread();
    assert_eq!(rep_mem.exp_a.trace_count, 10);
    assert_eq!(rep_mem.exp_b.trace_count, 10);
    assert_eq!(rep_mem.paired_items, 10);
    assert!((rep_mem.exp_a.mean_score - 0.9).abs() < 1e-9);
    assert!((rep_mem.exp_b.mean_score - 0.5).abs() < 1e-9);
    assert!(
        decoded_mem <= 25,
        "diff_experiments with an unflushed memtable decoded/cloned {decoded_mem} score rows, expected <= 25"
    );
    assert!(
        buffered_mem > 0,
        "scores in the memtable must make diff_experiments take the overlapping-source disk path"
    );
    assert!(
        buffered_mem <= max_buffered,
        "diff_experiments with an unflushed memtable buffered {buffered_mem} score keys over 11,000 \
         unrelated scores, expected <= {max_buffered}"
    );
    assert_eq!(
        diff_debug(rep_mem),
        clean,
        "the unrelated scores in the memtable changed the diff report"
    );

    // Positive control: RLS isolation on list_annotations.
    db.query("CREATE ROLE su_role SUPERUSER API_KEY 'su_k'")?;
    db.query_as_role("CREATE ROLE other_tenant API_KEY 'ot_k'", Some("su_role"))?;
    db.query_as_role("GRANT SELECT ON * TO other_tenant", Some("su_role"))?;
    db.query_as_role(
        "CREATE POLICY ot_p ON spans FOR other_tenant USING (project_id = 'other_only')",
        Some("su_role"),
    )?;
    let hidden = db.list_annotations(Some(target_tid), None, 10, Some("other_tenant"))?;
    assert!(hidden.is_empty());
    Ok(())
}

#[test]
fn tra311_pareto_skips_unrelated_spans_under_1mib_budget_and_enforces_budget_on_huge_exp() -> Result<()> {
    let dir = TempDir::new("pareto_1mib");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 1024 * 1024; // 1 MiB (~2,048 spans max)
    let db = TrajectDb::open(cfg)?;

    // Ingest 3,000 unrelated spans (no experiment_id) + 10 spans for experiment "a".
    let unrelated: Vec<Span> = (1..=3_000u64)
        .map(|i| make_span(TraceId(u128::from(i).to_be_bytes()), 1, ""))
        .collect();
    db.ingest_spans(unrelated)?;
    db.flush()?;

    db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
        r#"{"name":"a"}"#,
    )?)?)?;
    let mut exp_spans = Vec::new();
    let mut exp_scores = Vec::new();
    let base_ns = now_unix_nanos();
    for i in 1..=10u64 {
        let tid = TraceId(u128::from(100_000 + i).to_be_bytes());
        exp_spans.push(make_span(tid, 1, "a"));
        exp_scores.push(EvalScore {
            score_id: format!("pa_{i}"),
            trace_id: tid,
            span_id: None,
            name: "correctness".into(),
            value_num: Some(0.95),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: "a".into(),
            dataset_item_id: format!("q{i}"),
            created_ns: base_ns + i,
            version_ns: base_ns + i,
        });
    }
    // Experiment "a" alone, in a store without the unrelated spans and scores, gives the
    // reference summaries and frontier.
    let clean_dir = TempDir::new("pareto_clean");
    let (clean_summaries, clean_frontier) = {
        let clean_db = TrajectDb::open(DbConfig::new(&clean_dir.0))?;
        clean_db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
            r#"{"name":"a"}"#,
        )?)?)?;
        clean_db.ingest_spans(exp_spans.clone())?;
        clean_db.put_scores(exp_scores.clone())?;
        clean_db.flush()?;
        let (summaries, frontier) = clean_db.pareto_experiments("correctness")?;
        (format!("{summaries:?}"), frontier)
    };
    db.ingest_spans(exp_spans)?;
    db.put_scores(exp_scores)?;
    db.flush()?;

    // Check 4: Pareto succeeds both via library and HTTP route (200, not 500!).
    let (summaries, frontier) = db.pareto_experiments("correctness")?;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].experiment_id, "a");
    assert_eq!(frontier, vec!["a".to_string()]);
    // Check 3: the unrelated spans change neither the summaries nor the frontier.
    assert_eq!(format!("{summaries:?}"), clean_summaries);
    assert_eq!(frontier, clean_frontier);

    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "GET".into(),
            path: "/api/v1/experiments/pareto".into(),
            query: "metric=correctness".into(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        resp.status,
        200,
        "GET /api/v1/experiments/pareto failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let parsed = trajectdb::codec::json::parse(&String::from_utf8_lossy(&resp.body))?;
    let arr = parsed
        .get("experiments")
        .and_then(JsonValue::as_array)
        .expect("experiments array");
    assert_eq!(arr.len(), 1);

    // Pareto with an unflushed memtable: 1,000 unrelated scores with no experiment stay in the
    // memtable, so the experiment-tagged score read takes the overlapping-source candidate-key
    // path. It must buffer only the 10 experiment-tagged score keys, never the unrelated scores.
    let unflushed: Vec<EvalScore> = (1..=1_000u64)
        .map(|i| {
            make_score(
                format!("pa_auto_mem_{i}"),
                TraceId(u128::from(i).to_be_bytes()),
                "correctness",
                "",
                0.4,
                base_ns + 1_000 + i,
            )
        })
        .collect();
    db.put_scores(unflushed)?;
    reset_score_entries_buffered_on_this_thread();
    let (summaries_mem, frontier_mem) = db.pareto_experiments("correctness")?;
    let buffered_pareto = score_entries_buffered_on_this_thread();
    assert_eq!(summaries_mem.len(), 1);
    assert_eq!(summaries_mem[0].experiment_id, "a");
    assert!((summaries_mem[0].mean_score - 0.95).abs() < 1e-9);
    assert_eq!(frontier_mem, vec!["a".to_string()]);
    assert_eq!(format!("{summaries_mem:?}"), clean_summaries);
    assert_eq!(frontier_mem, clean_frontier);
    assert!(
        buffered_pareto > 0,
        "scores in the memtable must make pareto_experiments take the overlapping-source disk path"
    );
    assert!(
        buffered_pareto <= 10,
        "pareto_experiments buffered {buffered_pareto} score keys over 1,000 unflushed unrelated \
         scores, expected <= 10 (the experiment-tagged scores only)"
    );

    // Check 5 positive control: an experiment whose OWN 3,000 spans exceed 1 MiB still errors.
    let huge_exp: Vec<Span> = (1..=3_000u64)
        .map(|i| make_span(TraceId(u128::from(200_000 + i).to_be_bytes()), 1, "huge_exp"))
        .collect();
    db.ingest_spans(huge_exp)?;
    let err = db
        .pareto_experiments("correctness")
        .expect_err("experiment exceeding 1 MiB budget must still error");
    assert!(
        err.to_string().contains("max_query_memory_bytes"),
        "unexpected error: {err}"
    );
    Ok(())
}

/// Listing annotations without a trace reads the newest annotations through the score zone
/// maps: SSTs that hold only automated scores are skipped and only annotations are decoded. A
/// write before the next listing does not rebuild the hot score cache.
#[test]
fn listing_annotations_without_trace_decodes_only_annotations() -> Result<()> {
    let dir = TempDir::new("list_no_trace");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let base_ns = now_unix_nanos();
    for batch in 0..2u128 {
        let scores: Vec<EvalScore> = (0..10_000u128)
            .map(|i| {
                let n = batch * 10_000 + i;
                make_score(
                    format!("auto_{n}"),
                    TraceId((1 + n).to_be_bytes()),
                    "correctness",
                    "",
                    0.8,
                    base_ns + n as u64,
                )
            })
            .collect();
        db.put_scores(scores)?;
        db.flush()?;
    }
    let target_tid = TraceId([0xab; 16]);
    db.add_annotation(
        target_tid,
        None,
        "helpful",
        Some("good".into()),
        Some(1.0),
        "great answer",
        "alice",
    )?;
    db.flush()?;

    reset_score_rows_decoded_or_cloned_on_this_thread();
    let listed = db.list_annotations(None, None, 10, None)?;
    let decoded = score_rows_decoded_or_cloned_on_this_thread();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "helpful");
    assert!(
        decoded >= 1,
        "list_annotations(None) read was not counted on the calling thread"
    );
    assert!(
        decoded <= 4,
        "list_annotations(None) decoded/cloned {decoded} score rows over 20,000 automated scores, \
         expected <= 4"
    );

    // A write empties the hot score cache; the next listing must not rebuild it.
    db.put_score(make_score(
        "auto_late".into(),
        TraceId([0xcd; 16]),
        "correctness",
        "",
        0.1,
        base_ns + 50_000,
    ))?;
    reset_score_rows_decoded_or_cloned_on_this_thread();
    let again = db.list_annotations(None, Some("alice"), 10, None)?;
    let decoded_again = score_rows_decoded_or_cloned_on_this_thread();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].name, "helpful");
    assert!(
        decoded_again <= 4,
        "list_annotations(None) after a write decoded/cloned {decoded_again} score rows, \
         expected <= 4"
    );
    Ok(())
}

/// Positive control for listing: annotations come back newest first, truncated to the limit,
/// and the trace and annotator filters keep that order, before and after a flush.
#[test]
fn tra311_annotation_listing_order_and_truncation() -> Result<()> {
    let dir = TempDir::new("list_order");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let base_ns = now_unix_nanos();
    let (t1, t2, t3) = (TraceId([0x11; 16]), TraceId([0x22; 16]), TraceId([0x33; 16]));
    // (score id, trace, annotator, created_ns offset); every created_ns is distinct.
    let rows = [
        ("h1", t1, "alice", 10),
        ("h2", t2, "bob", 20),
        ("h3", t1, "carol", 30),
        ("h4", t3, "bob", 40),
        ("h5", t1, "alice", 50),
    ];
    let annotations: Vec<EvalScore> = rows
        .iter()
        .map(|&(id, tid, annotator, at)| {
            let mut sc = make_score(id.into(), tid, "helpful", "", 1.0, base_ns + at);
            sc.source = ScoreSource::Human;
            sc.evaluator_version = annotator.into();
            sc
        })
        .collect();
    db.put_scores(annotations)?;
    // Automated scores on the same traces are never listed.
    db.put_scores(vec![
        make_score("auto_1".into(), t1, "correctness", "", 0.5, base_ns + 60),
        make_score("auto_2".into(), t2, "correctness", "", 0.5, base_ns + 70),
    ])?;
    let ids = |scores: Vec<EvalScore>| -> Vec<String> {
        scores.into_iter().map(|s| s.score_id).collect()
    };
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush()?;
        }
        assert_eq!(
            ids(db.list_annotations(None, None, 3, None)?),
            ["h5", "h4", "h3"],
            "{stage}: the 3 newest, newest first"
        );
        assert_eq!(
            ids(db.list_annotations(Some(t1), None, 10, None)?),
            ["h5", "h3", "h1"],
            "{stage}: one trace, newest first"
        );
        assert_eq!(
            ids(db.list_annotations(None, Some("bob"), 10, None)?),
            ["h4", "h2"],
            "{stage}: one annotator, newest first"
        );
        assert_eq!(
            ids(db.list_annotations(Some(t1), Some("alice"), 1, None)?),
            ["h5"],
            "{stage}: trace and annotator, truncated to 1"
        );
    }
    Ok(())
}

/// Positive control for diff and Pareto on a small store: three paired items per experiment,
/// with means, pairs, flips, summaries and frontier computed by hand.
#[test]
fn tra311_small_store_diff_and_pareto_match_hand_computed_values() -> Result<()> {
    let dir = TempDir::new("small_diff");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    for name in ["a", "b"] {
        db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
            &format!(r#"{{"name":"{name}"}}"#),
        )?)?)?;
    }
    let base_ns = now_unix_nanos();
    // Item i: experiment a scores A[i], experiment b scores B[i].
    let a_scores = [0.9, 0.6, 0.3];
    let b_scores = [0.5, 0.6, 0.9];
    let mut spans = Vec::new();
    let mut scores = Vec::new();
    for i in 0..3usize {
        for (exp, value, first) in [("a", a_scores[i], 0x40u8), ("b", b_scores[i], 0x50)] {
            let tid = TraceId([first + i as u8; 16]);
            let mut sp = make_span(tid, 1, exp);
            sp.dataset_item_id = format!("item_{i}");
            spans.push(sp);
            let at = base_ns + i as u64;
            let mut sc = make_score(format!("{exp}_{i}"), tid, "correctness", exp, value, at);
            sc.dataset_item_id = format!("item_{i}");
            scores.push(sc);
        }
    }
    db.ingest_spans(spans)?;
    db.put_scores(scores)?;
    db.flush()?;

    let rep = db.diff_experiments("a", "b", "correctness")?;
    assert_eq!((rep.exp_a.trace_count, rep.exp_b.trace_count), (3, 3));
    assert_eq!(rep.paired_items, 3);
    assert!((rep.exp_a.mean_score - 0.6).abs() < 1e-9, "{}", rep.exp_a.mean_score);
    assert!((rep.exp_b.mean_score - 2.0 / 3.0).abs() < 1e-9, "{}", rep.exp_b.mean_score);
    // Item 0 drops by 0.4, item 1 is unchanged and item 2 rises by 0.6.
    let flips = |v: &[trajectdb::eval::diff::ItemFlip]| -> Vec<(String, i64)> {
        v.iter()
            .map(|f| (f.dataset_item_id.clone(), (f.delta * 10.0).round() as i64))
            .collect()
    };
    assert_eq!(flips(rep.regressions.as_slice()), [("item_0".to_string(), -4i64)]);
    assert_eq!(flips(rep.improvements.as_slice()), [("item_2".to_string(), 6i64)]);

    // Equal cost and latency, so b, with the higher mean, dominates a.
    let (mut summaries, frontier) = db.pareto_experiments("correctness")?;
    summaries.sort_by(|x, y| x.experiment_id.cmp(&y.experiment_id));
    let got: Vec<(&str, usize)> = summaries
        .iter()
        .map(|s| (s.experiment_id.as_str(), s.trace_count))
        .collect();
    assert_eq!(got, [("a", 3usize), ("b", 3usize)]);
    assert!((summaries[0].mean_score - 0.6).abs() < 1e-9);
    assert!((summaries[1].mean_score - 2.0 / 3.0).abs() < 1e-9);
    assert!((summaries[0].mean_cost_usd - summaries[1].mean_cost_usd).abs() < 1e-12);
    assert_eq!(frontier, vec!["b".to_string()]);
    Ok(())
}

/// Listing annotations without a trace for a role with a span RLS policy: the order and limit
/// cannot be pushed down, so the score read gets only `source = HUMAN`. With the hot score cache
/// cold and overlapping score sources (two L0 SSTs and a memtable), it neither rebuilds the hot
/// index from all 20,000 automated scores nor merges every score key.
#[test]
fn listing_annotations_under_span_rls_reads_only_annotation_keys() -> Result<()> {
    let dir = TempDir::new("list_rls");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let base_ns = now_unix_nanos();
    for batch in 0..2u128 {
        let scores: Vec<EvalScore> = (0..10_000u128)
            .map(|i| {
                let n = batch * 10_000 + i;
                make_score(
                    format!("auto_{n}"),
                    TraceId((1 + n).to_be_bytes()),
                    "correctness",
                    "",
                    0.8,
                    base_ns + n as u64,
                )
            })
            .collect();
        db.put_scores(scores)?;
        db.flush()?;
    }
    // Span RLS hides a trace with no visible span, so the annotated trace gets one.
    let target_tid = TraceId([0xab; 16]);
    let mut span = make_span(target_tid, 1, "");
    span.attributes
        .insert("project_id".into(), JsonValue::String("acme".into()));
    db.ingest_spans(vec![span])?;
    db.add_annotation(
        target_tid,
        None,
        "helpful",
        Some("good".into()),
        Some(1.0),
        "great answer",
        "alice",
    )?;
    db.query("CREATE ROLE su_role SUPERUSER API_KEY 'su_k'")?;
    db.query_as_role("CREATE ROLE acme_reader API_KEY 'acme_k'", Some("su_role"))?;
    db.query_as_role("GRANT SELECT ON * TO acme_reader", Some("su_role"))?;
    db.query_as_role(
        "CREATE POLICY acme_p ON spans FOR acme_reader USING (project_id = 'acme')",
        Some("su_role"),
    )?;
    // One more automated score: the memtable holds scores and the hot score cache is cold.
    db.put_score(make_score(
        "auto_late".into(),
        TraceId([0xcd; 16]),
        "correctness",
        "",
        0.1,
        base_ns + 50_000,
    ))?;

    reset_score_rows_decoded_or_cloned_on_this_thread();
    reset_score_entries_buffered_on_this_thread();
    let listed = db.list_annotations(None, None, 10, Some("acme_reader"))?;
    let decoded = score_rows_decoded_or_cloned_on_this_thread();
    let buffered = score_entries_buffered_on_this_thread();
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert_eq!(listed[0].name, "helpful");
    assert!(
        decoded <= 4,
        "list_annotations(None) under span RLS decoded/cloned {decoded} score rows over 20,001 \
         automated scores, expected <= 4"
    );
    assert!(
        buffered <= 4,
        "list_annotations(None) under span RLS buffered {buffered} score entries over 20,001 \
         automated scores, expected <= 4"
    );
    Ok(())
}

/// Experiment diff and Pareto charge the scores they hold to the per-query memory budget, not
/// only the spans they load.
#[test]
fn diff_and_pareto_charge_held_scores_to_the_query_budget() -> Result<()> {
    let dir = TempDir::new("score_budget");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 128 * 1024;
    let db = TrajectDb::open(cfg)?;
    db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
        r#"{"name":"a"}"#,
    )?)?)?;
    let base_ns = now_unix_nanos();
    let tid = TraceId(u128::from(7_000u64).to_be_bytes());
    db.ingest_spans(vec![make_span(tid, 1, "a")])?;
    let score = |i: u64| {
        let mut sc = make_score(format!("big_{i}"), tid, "correctness", "a", 0.5, base_ns + i);
        sc.rationale = "r".repeat(2048);
        sc
    };

    // About 10 KiB of held scores fit the 128 KiB budget.
    db.put_scores((0..4).map(score).collect())?;
    db.flush()?;
    let (summaries, _) = db.pareto_experiments("correctness")?;
    assert_eq!(summaries.len(), 1);
    db.diff_experiments("a", "b", "correctness")?;

    // About 470 KiB of held scores do not.
    db.put_scores((4..200).map(score).collect())?;
    db.flush()?;
    let err = db
        .pareto_experiments("correctness")
        .expect_err("Pareto holding scores over the budget must be refused");
    assert!(
        err.to_string().contains("max_query_memory_bytes"),
        "unexpected error: {err}"
    );
    let err = db
        .diff_experiments("a", "b", "correctness")
        .expect_err("diff holding scores over the budget must be refused");
    assert!(
        err.to_string().contains("max_query_memory_bytes"),
        "unexpected error: {err}"
    );
    Ok(())
}

/// Experiments `exp_a` and `exp_b` in `db`: 10 paired items, each with one span and one
/// `correctness` score per experiment, on traces of their own.
fn put_ab_experiments(db: &TrajectDb, base_ns: u64) -> Result<()> {
    for name in ["exp_a", "exp_b"] {
        db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
            &format!(r#"{{"name":"{name}"}}"#),
        )?)?)?;
    }
    let mut spans = Vec::new();
    let mut scores = Vec::new();
    for i in 0..10u8 {
        for (exp, first, value) in [("exp_a", 0xc0u8, 0.9), ("exp_b", 0xd0, 0.5)] {
            let tid = TraceId([first + i; 16]);
            let mut sp = make_span(tid, 1, exp);
            sp.dataset_item_id = format!("item_{i}");
            spans.push(sp);
            let at = base_ns + 1_000_000 + u64::from(i);
            let mut sc = make_score(format!("{exp}_{i}"), tid, "correctness", exp, value, at);
            sc.dataset_item_id = format!("item_{i}");
            scores.push(sc);
        }
    }
    db.ingest_spans(spans)?;
    db.put_scores(scores)?;
    db.flush()?;
    Ok(())
}

/// Checks 1 and 3 at scale: 600,000 automated scores over 60,000 traces, in 12 flushed SSTs,
/// more than the hot score cache holds. A trace-scoped annotation listing decodes only the
/// trace's own rows. The experiment diff decodes and buffers only the experiments' scores and
/// equals the report of a store without the unrelated scores. Run it with `--ignored`.
#[test]
#[ignore = "scale: writes 600,000 scores; run with --ignored"]
fn tra311_600k_scores_listing_and_diff_stay_bounded() -> Result<()> {
    const TRACES: u128 = 60_000;
    const PER_TRACE: u128 = 10;
    const BATCH_TRACES: u128 = 5_000;
    let dir = TempDir::new("scale_600k");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    let base_ns = now_unix_nanos();
    for start in (1..=TRACES).step_by(BATCH_TRACES as usize) {
        let batch: Vec<EvalScore> = (start..start + BATCH_TRACES)
            .flat_map(|t| {
                (0..PER_TRACE).map(move |s| {
                    let tid = TraceId(t.to_be_bytes());
                    let at = base_ns + (t * PER_TRACE + s) as u64;
                    make_score(format!("auto_{t}_{s}"), tid, "correctness", "", 0.8, at)
                })
            })
            .collect();
        db.put_scores(batch)?;
        db.flush()?;
    }
    let target_tid = TraceId([0xaa; 16]);
    db.add_annotation(
        target_tid,
        None,
        "helpful",
        Some("good".into()),
        Some(1.0),
        "great answer",
        "alice",
    )?;
    put_ab_experiments(&db, base_ns)?;

    let clean_dir = TempDir::new("scale_600k_clean");
    let clean_db = TrajectDb::open(DbConfig::new(&clean_dir.0))?;
    put_ab_experiments(&clean_db, base_ns)?;
    let clean = diff_debug(clean_db.diff_experiments("exp_a", "exp_b", "correctness")?);
    drop(clean_db);

    // Check 1: trace T holds one row, the annotation.
    reset_score_rows_decoded_or_cloned_on_this_thread();
    let listed = db.list_annotations(Some(target_tid), None, 10, None)?;
    let decoded = score_rows_decoded_or_cloned_on_this_thread();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "helpful");
    assert!(
        decoded <= 4,
        "list_annotations(Some(T)) over 600,000 scores decoded/cloned {decoded} score rows, \
         expected <= 4"
    );

    // Check 3: 20 experiment scores among 600,000 unrelated ones.
    reset_score_rows_decoded_or_cloned_on_this_thread();
    reset_score_entries_buffered_on_this_thread();
    let rep = db.diff_experiments("exp_a", "exp_b", "correctness")?;
    let decoded = score_rows_decoded_or_cloned_on_this_thread();
    let buffered = score_entries_buffered_on_this_thread();
    assert!(
        decoded <= 25,
        "diff_experiments over 600,000 scores decoded/cloned {decoded} score rows, expected <= 25"
    );
    assert!(
        buffered <= 40,
        "diff_experiments over 600,000 scores buffered {buffered} score keys, expected <= 40"
    );
    assert_eq!(diff_debug(rep), clean, "the unrelated scores changed the diff report");
    Ok(())
}

/// Experiments `a` and `b`: 10 traces each with one `correctness` score. Each of `a`'s traces
/// has `a_spans_per_trace` tagged spans (span ids 1 to `a_spans_per_trace`), each of `b`'s
/// traces one tagged span. Trace X has an untagged span and belongs to `a` only through a
/// `latency_judge` score tagged `a`. 150 `tone` scores tagged `a`, each with a 4 KiB rationale,
/// sit on `a`'s traces.
fn membership_fixture(base_ns: u64, a_spans_per_trace: u64) -> (Vec<Span>, Vec<EvalScore>) {
    let mut spans = Vec::new();
    let mut scores = Vec::new();
    for i in 0..10u8 {
        let tid_a = TraceId([0x60 + i; 16]);
        let tid_b = TraceId([0x70 + i; 16]);
        for sid in 1..=a_spans_per_trace {
            let mut sa = make_span(tid_a, sid, "a");
            sa.dataset_item_id = format!("item_{i}");
            spans.push(sa);
        }
        let mut sb = make_span(tid_b, 1, "b");
        sb.dataset_item_id = format!("item_{i}");
        spans.push(sb);
        let at = base_ns + u64::from(i);
        let a_value = if i % 2 == 0 { 0.9 } else { 0.3 };
        let mut sc_a = make_score(format!("corr_a_{i}"), tid_a, "correctness", "a", a_value, at);
        sc_a.value_bool = Some(a_value >= 0.5);
        sc_a.dataset_item_id = format!("item_{i}");
        let mut sc_b = make_score(format!("corr_b_{i}"), tid_b, "correctness", "b", 0.5, at + 100);
        sc_b.value_bool = Some(i % 3 == 0);
        sc_b.dataset_item_id = format!("item_{i}");
        scores.push(sc_a);
        scores.push(sc_b);
    }
    let tid_x = TraceId([0x5a; 16]);
    spans.push(make_span(tid_x, 1, ""));
    scores.push(make_score("lj_x".into(), tid_x, "latency_judge", "a", 0.7, base_ns + 500));
    for j in 0..150u64 {
        let tid = TraceId([0x60 + (j % 10) as u8; 16]);
        let mut sc = make_score(format!("tone_{j}"), tid, "tone", "a", 0.2, base_ns + 1_000 + j);
        sc.rationale = "r".repeat(4096);
        scores.push(sc);
    }
    (spans, scores)
}

/// TRA-311 experiment membership: experiment scores of other metrics only link their traces.
/// Diff and Pareto equal the library functions applied to the input spans and every input
/// score, with the memtable unflushed and after a flush. Trace X joins `a` through its
/// `latency_judge` score alone, so summary `a` holds 11 traces, 10 of them scored.
#[test]
fn tra311_other_metric_experiment_scores_link_traces_like_the_oracle() -> Result<()> {
    use trajectdb::eval::diff;

    let dir = TempDir::new("metric_links");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;
    for name in ["a", "b"] {
        db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
            &format!(r#"{{"name":"{name}"}}"#),
        )?)?)?;
    }
    let (spans, scores) = membership_fixture(now_unix_nanos(), 1);

    // The oracle: the library functions over the test's own spans and every score.
    let items_a = diff::collect_experiment_traces("a", "correctness", &spans, &scores);
    let items_b = diff::collect_experiment_traces("b", "correctness", &spans, &scores);
    assert_eq!((items_a.len(), items_b.len()), (11, 10));
    let want_diff = diff_debug(diff::diff_experiments(
        "a",
        "b",
        "correctness",
        &items_a,
        &items_b,
    ));
    let mut want_summaries = vec![
        diff::summarize_experiment("a", &items_a),
        diff::summarize_experiment("b", &items_b),
    ];
    // Means 0.6 and 0.5: the same order as the engine's sort by mean score.
    want_summaries.sort_by(|x, y| y.mean_score.total_cmp(&x.mean_score));
    let want_frontier = diff::pareto_frontier(&want_summaries);
    let want_summaries = format!("{want_summaries:?}");

    db.ingest_spans(spans)?;
    db.put_scores(scores)?;
    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.flush()?;
        }
        let rep = db.diff_experiments("a", "b", "correctness")?;
        assert_eq!(
            (rep.exp_a.trace_count, rep.exp_a.scored_count),
            (11, 10),
            "{stage}: summary a"
        );
        assert_eq!(
            (rep.exp_b.trace_count, rep.exp_b.scored_count),
            (10, 10),
            "{stage}: summary b"
        );
        assert_eq!(diff_debug(rep), want_diff, "{stage}: diff differs from the oracle");
        let (summaries, frontier) = db.pareto_experiments("correctness")?;
        assert_eq!(
            format!("{summaries:?}"),
            want_summaries,
            "{stage}: Pareto summaries differ from the oracle"
        );
        assert_eq!(frontier, want_frontier, "{stage}: Pareto frontier differs from the oracle");
    }
    Ok(())
}

/// TRA-311: the budget charged for experiment scores of other metrics is released once they
/// are dropped, so the spans loaded next fit the same 1 MiB budget.
///
/// Charges to the diff's and Pareto's query budget (1,048,576 bytes), by
/// `eval_score_budget_bytes` and `load_full_traces_bounded`:
/// - read phase: 150 `tone` scores at 256 + 4,096 + 4 + 1 + 2 bytes plus their 6 to 8 byte
///   ids, 654,940 bytes; 20 `correctness` scores at 284 bytes, 5,680 bytes; the
///   `latency_judge` score, 276 bytes. 660,896 bytes in all.
/// - span phase: 911 spans (90 on each of `a`'s 10 traces, 1 on each of `b`'s 10 traces, 1 on
///   trace X) at 512 bytes each, 466,432 bytes. The spans carry no output text.
///
/// Holding every experiment score through the span phase needs 660,896 + 466,432 =
/// 1,127,328 bytes, over the budget: this store fails with `max_query_memory_bytes` at dev
/// before this change, which keeps every score it reads. Keeping only the `correctness` scores
/// plus 48 bytes for each of the 21 linked traces needs 5,680 + 1,008 + 466,432 = 473,120
/// bytes. The tagged-span scan runs under its own 1 MiB budget and holds 910 spans,
/// 465,920 bytes. `diff_and_pareto_charge_held_scores_to_the_query_budget` still covers held
/// `correctness` scores over the budget.
#[test]
fn tra311_other_metric_scores_release_their_budget_before_spans_load() -> Result<()> {
    let dir = TempDir::new("metric_links_budget");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.max_query_memory_bytes = 1024 * 1024;
    let db = TrajectDb::open(cfg)?;
    for name in ["a", "b"] {
        db.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
            &format!(r#"{{"name":"{name}"}}"#),
        )?)?)?;
    }
    let (spans, scores) = membership_fixture(now_unix_nanos(), 90);
    assert_eq!(spans.len(), 911);
    db.ingest_spans(spans)?;
    db.put_scores(scores)?;
    db.flush()?;

    let rep = db.diff_experiments("a", "b", "correctness")?;
    assert_eq!((rep.exp_a.trace_count, rep.exp_a.scored_count), (11, 10));
    assert_eq!((rep.exp_b.trace_count, rep.exp_b.scored_count), (10, 10));
    let (summaries, frontier) = db.pareto_experiments("correctness")?;
    let mut got: Vec<(&str, usize)> = summaries
        .iter()
        .map(|s| (s.experiment_id.as_str(), s.trace_count))
        .collect();
    got.sort();
    assert_eq!(got, [("a", 11usize), ("b", 10usize)]);
    assert!(!frontier.is_empty());
    Ok(())
}

/// Experiment diff and Pareto push the metric filter down into experiment-scoped score reads
/// (skipping decoding/buffering unrelated metrics while preserving trace-to-experiment links)
/// and enforce `max_query_memory_bytes` incrementally during the scan rather than after walking
/// and materializing the entire store.
#[test]
fn diff_and_pareto_push_metric_filter_and_enforce_scan_budget_incrementally() -> Result<()> {
    // Part A: 600 unrelated-metric scores (4 KiB rationale each = ~2.5 MiB) on experiments `a`
    // and `b` must be skipped without decoding or exhausting a 512 KiB budget, while still
    // preserving trace X's membership link from its `latency_judge` score.
    let dir_a = TempDir::new("metric_pushdown");
    let mut cfg_a = DbConfig::new(&dir_a.0);
    cfg_a.max_query_memory_bytes = 512 * 1024;
    let db_a = TrajectDb::open(cfg_a)?;
    for name in ["a", "b"] {
        db_a.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
            &format!(r#"{{"name":"{name}"}}"#),
        )?)?)?;
    }
    let base_ns = now_unix_nanos();
    let (spans, mut scores) = membership_fixture(base_ns, 1);
    for j in 0..450u64 {
        let exp = if j % 2 == 0 { "a" } else { "b" };
        let base_byte = if exp == "a" { 0x60u8 } else { 0x70u8 };
        let tid = TraceId([base_byte + (j % 10) as u8; 16]);
        let mut sc = make_score(
            format!("extra_tone_{j}"),
            tid,
            "tone",
            exp,
            0.3,
            base_ns + 50_000 + j,
        );
        sc.rationale = "x".repeat(4096);
        scores.push(sc);
    }
    db_a.ingest_spans(spans)?;
    db_a.put_scores(scores)?;
    db_a.flush()?;

    // Verify on flushed disjoint SSTs, then again with an unflushed memtable (overlapping sources).
    for stage in ["flushed_disjoint", "unflushed_overlapping"] {
        if stage == "unflushed_overlapping" {
            let mem_unrelated: Vec<EvalScore> = (0..100u64)
                .map(|j| {
                    let tid = TraceId([0x60 + (j % 10) as u8; 16]);
                    let mut sc = make_score(
                        format!("mem_tone_{j}"),
                        tid,
                        "tone",
                        "a",
                        0.4,
                        base_ns + 200_000 + j,
                    );
                    sc.rationale = "m".repeat(4096);
                    sc
                })
                .collect();
            db_a.put_scores(mem_unrelated)?;
        }

        reset_score_rows_decoded_or_cloned_on_this_thread();
        reset_score_entries_buffered_on_this_thread();
        let rep = db_a.diff_experiments("a", "b", "correctness")?;
        let diff_decoded = score_rows_decoded_or_cloned_on_this_thread();
        let diff_buffered = score_entries_buffered_on_this_thread();
        assert_eq!(
            (rep.exp_a.trace_count, rep.exp_a.scored_count),
            (11, 10),
            "{stage}: diff trace X must remain linked"
        );
        assert_eq!((rep.exp_b.trace_count, rep.exp_b.scored_count), (10, 10), "{stage}");
        assert!(
            diff_decoded <= 25,
            "{stage}: diff decoded {diff_decoded} rows despite 600+ unrelated-metric scores (expected <= 25)"
        );
        assert!(
            diff_buffered <= 25,
            "{stage}: diff buffered {diff_buffered} keys despite 600+ unrelated-metric scores (expected <= 25)"
        );

        reset_score_rows_decoded_or_cloned_on_this_thread();
        reset_score_entries_buffered_on_this_thread();
        let (summaries, frontier) = db_a.pareto_experiments("correctness")?;
        let pareto_decoded = score_rows_decoded_or_cloned_on_this_thread();
        let pareto_buffered = score_entries_buffered_on_this_thread();
        let mut counts: Vec<(&str, usize, usize)> = summaries
            .iter()
            .map(|s| (s.experiment_id.as_str(), s.trace_count, s.scored_count))
            .collect();
        counts.sort();
        assert_eq!(counts, [("a", 11, 10), ("b", 10, 10)], "{stage}: pareto links");
        assert!(!frontier.is_empty(), "{stage}");
        assert!(
            pareto_decoded <= 45,
            "{stage}: pareto decoded {pareto_decoded} rows despite 600+ unrelated-metric scores (expected <= 45)"
        );
        assert!(
            pareto_buffered <= 25,
            "{stage}: pareto buffered {pareto_buffered} keys despite 600+ unrelated-metric scores (expected <= 25)"
        );
    }

    // Part B: 500 target-metric scores (~2.3 KiB each = ~1.15 MiB total) under a 64 KiB budget
    // must abort incrementally mid-scan instead of decoding all 500 scores first.
    let dir_b = TempDir::new("incremental_scan_budget");
    let mut cfg_b = DbConfig::new(&dir_b.0);
    cfg_b.max_query_memory_bytes = 64 * 1024;
    let db_b = TrajectDb::open(cfg_b)?;
    db_b.put_experiment(Experiment::from_json(&trajectdb::codec::json::parse(
        r#"{"name":"big"}"#,
    )?)?)?;
    let tid_big = TraceId([0x99; 16]);
    db_b.ingest_spans(vec![make_span(tid_big, 1, "big")])?;
    let big_scores: Vec<EvalScore> = (0..500u64)
        .map(|i| {
            let mut sc = make_score(
                format!("big_corr_{i}"),
                tid_big,
                "correctness",
                "big",
                0.8,
                base_ns + 500_000 + i,
            );
            sc.rationale = "b".repeat(2048);
            sc
        })
        .collect();
    db_b.put_scores(big_scores)?;
    db_b.flush()?;

    for stage in ["flushed_disjoint", "unflushed_overlapping"] {
        if stage == "unflushed_overlapping" {
            let mut extra = make_score(
                "big_corr_mem".into(),
                tid_big,
                "correctness",
                "big",
                0.8,
                base_ns + 900_000,
            );
            extra.rationale = "b".repeat(2048);
            db_b.put_score(extra)?;
        }

        reset_score_rows_decoded_or_cloned_on_this_thread();
        let err = db_b
            .diff_experiments("big", "other", "correctness")
            .expect_err("diff over 1.15 MiB of matching scores must fail under 64 KiB budget");
        let decoded_diff = score_rows_decoded_or_cloned_on_this_thread();
        assert!(
            err.to_string().contains("max_query_memory_bytes"),
            "{stage}: unexpected diff error: {err}"
        );
        assert!(
            decoded_diff < 80,
            "{stage}: diff decoded {decoded_diff} of 500 scores before enforcing 64 KiB budget (expected mid-scan abort < 80)"
        );

        reset_score_rows_decoded_or_cloned_on_this_thread();
        let err = db_b
            .pareto_experiments("correctness")
            .expect_err("pareto over 1.15 MiB of matching scores must fail under 64 KiB budget");
        let decoded_pareto = score_rows_decoded_or_cloned_on_this_thread();
        assert!(
            err.to_string().contains("max_query_memory_bytes"),
            "{stage}: unexpected pareto error: {err}"
        );
        assert!(
            decoded_pareto < 80,
            "{stage}: pareto decoded {decoded_pareto} of 500 scores before enforcing 64 KiB budget (expected mid-scan abort < 80)"
        );
    }

    Ok(())
}
