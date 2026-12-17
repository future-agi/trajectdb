use std::collections::HashMap;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::Result;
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
    db.ingest_spans(exp_spans)?;
    db.put_scores(exp_scores)?;
    db.flush()?;

    // Check 4: Pareto succeeds both via library and HTTP route (200, not 500!).
    let (summaries, frontier) = db.pareto_experiments("correctness")?;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].experiment_id, "a");
    assert_eq!(frontier, vec!["a".to_string()]);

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
