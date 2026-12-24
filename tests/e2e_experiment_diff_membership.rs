use std::path::PathBuf;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::Result;
use trajectdb::model::eval::{EvalScore, Experiment, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::Span;
use trajectdb::{DbConfig, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tra313_{tag}_{}",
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

fn make_span(tid: TraceId, sid: u64, parent: Option<u64>, exp: &str, item: &str, cost: f64) -> Span {
    let now = now_unix_nanos();
    Span {
        trace_id: tid,
        span_id: SpanId(sid.to_be_bytes()),
        parent_span_id: parent.map(|p| SpanId(p.to_be_bytes())),
        start_ns: now,
        end_ns: now + 5_000_000,
        name: if parent.is_none() { "root" } else { "child_llm" }.into(),
        experiment_id: exp.into(),
        dataset_item_id: item.into(),
        cost_usd: cost,
        ..Span::default()
    }
}

fn make_score(tid: TraceId, exp: &str, item: &str, val: f64) -> EvalScore {
    let now = now_unix_nanos();
    EvalScore {
        score_id: format!("sc_{}_{}", exp, tid.to_hex()),
        trace_id: tid,
        span_id: None,
        name: "correctness".into(),
        value_num: Some(val),
        value_bool: Some(val >= 0.5),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "judge-v1".into(),
        rationale: String::new(),
        experiment_id: exp.into(),
        dataset_item_id: item.into(),
        created_ns: now,
        version_ns: now,
    }
}

#[test]
fn score_linked_experiments_memtable_and_flushed() -> Result<()> {
    let dir = TempDir::new("score_linked");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;

    db.put_experiment(Experiment::from_json(&json::parse(r#"{"name":"prompt_v1"}"#)?)?)?;
    db.put_experiment(Experiment::from_json(&json::parse(r#"{"name":"prompt_v2"}"#)?)?)?;

    // 5 traces for v1 and 5 for v2 with NO experiment_id on spans, plus 1 unrelated trace.
    let mut spans = Vec::new();
    let mut scores = Vec::new();
    for i in 1..=5u8 {
        let item = format!("q{i}");
        let tid_v1 = TraceId([0x10 + i; 16]);
        let tid_v2 = TraceId([0x20 + i; 16]);
        spans.push(make_span(tid_v1, 1, None, "", "", 0.0));
        spans.push(make_span(tid_v1, 2, Some(1), "", "", 0.15));
        spans.push(make_span(tid_v2, 1, None, "", "", 0.0));
        spans.push(make_span(tid_v2, 2, Some(1), "", "", 0.20));
        scores.push(make_score(tid_v1, "prompt_v1", &item, 0.9));
        scores.push(make_score(tid_v2, "prompt_v2", &item, 0.6));
    }
    // Positive control: unrelated trace with no tag and no score.
    spans.push(make_span(TraceId([0xee; 16]), 1, None, "", "", 99.0));

    db.ingest_spans(spans)?;
    db.put_scores(scores)?;

    for phase in ["memtable", "flushed"] {
        let rep = db.diff_experiments("prompt_v1", "prompt_v2", "correctness")?;
        assert_eq!(rep.exp_a.trace_count, 5, "{phase}");
        assert_eq!(rep.exp_b.trace_count, 5, "{phase}");
        assert!((rep.exp_a.mean_score - 0.9).abs() < 1e-9, "{phase}");
        assert!((rep.exp_b.mean_score - 0.6).abs() < 1e-9, "{phase}");
        assert_eq!(rep.paired_items, 5, "{phase}");
        assert!((rep.exp_a.mean_cost_usd - 0.15).abs() < 1e-9, "{phase}");
        assert!((rep.exp_a.mean_steps - 2.0).abs() < 1e-9, "{phase}");

        let (pareto, _) = db.pareto_experiments("correctness")?;
        let names: Vec<&str> = pareto.iter().map(|s| s.experiment_id.as_str()).collect();
        assert!(names.contains(&"prompt_v1"), "{phase}: {names:?}");
        assert!(names.contains(&"prompt_v2"), "{phase}: {names:?}");

        let sql_res = db.query("DIFF EXPERIMENTS 'prompt_v1' VS 'prompt_v2' METRIC 'correctness'")?;
        assert_eq!(sql_res.rows.len(), 2, "{phase}");
        assert_eq!(sql_res.rows[0][1], JsonValue::Int(5), "{phase}");
        assert_eq!(sql_res.rows[1][1], JsonValue::Int(5), "{phase}");
        let detail = sql_res.extra_json.as_ref().expect("detail json");
        assert_eq!(detail.get("paired_items"), Some(&JsonValue::Int(5)), "{phase}");

        if phase == "memtable" {
            db.flush()?;
        }
    }
    Ok(())
}

#[test]
fn root_tagged_experiments_include_untagged_child_cost_and_steps() -> Result<()> {
    let dir = TempDir::new("root_tagged");
    let db = TrajectDb::open(DbConfig::new(&dir.0))?;

    db.put_experiment(Experiment::from_json(&json::parse(r#"{"name":"prompt_v1"}"#)?)?)?;
    db.put_experiment(Experiment::from_json(&json::parse(r#"{"name":"prompt_v2"}"#)?)?)?;

    let mut spans = Vec::new();
    let mut scores = Vec::new();
    for i in 1..=5u8 {
        let item = format!("q{i}");
        let tid_v1 = TraceId([0x30 + i; 16]);
        let tid_v2 = TraceId([0x40 + i; 16]);
        // Only root span carries experiment_id; child carries cost_usd = 0.25 and NO experiment_id!
        spans.push(make_span(tid_v1, 1, None, "prompt_v1", &item, 0.0));
        spans.push(make_span(tid_v1, 2, Some(1), "", "", 0.25));
        spans.push(make_span(tid_v2, 1, None, "prompt_v2", &item, 0.0));
        spans.push(make_span(tid_v2, 2, Some(1), "", "", 0.35));
        scores.push(make_score(tid_v1, "prompt_v1", &item, 0.9));
        scores.push(make_score(tid_v2, "prompt_v2", &item, 0.6));
    }
    // Unrelated trace must not be counted in either experiment.
    spans.push(make_span(TraceId([0xff; 16]), 1, None, "", "", 10.0));

    db.ingest_spans(spans)?;
    db.put_scores(scores)?;

    for phase in ["memtable", "flushed"] {
        let rep = db.diff_experiments("prompt_v1", "prompt_v2", "correctness")?;
        assert_eq!(rep.exp_a.trace_count, 5, "{phase}");
        assert_eq!(rep.exp_b.trace_count, 5, "{phase}");
        assert!((rep.exp_a.mean_cost_usd - 0.25).abs() < 1e-9, "{phase}: got {}", rep.exp_a.mean_cost_usd);
        assert!((rep.exp_a.mean_steps - 2.0).abs() < 1e-9, "{phase}: got {}", rep.exp_a.mean_steps);
        assert!((rep.exp_b.mean_cost_usd - 0.35).abs() < 1e-9, "{phase}");
        assert!((rep.exp_b.mean_steps - 2.0).abs() < 1e-9, "{phase}");

        let (pareto, _) = db.pareto_experiments("correctness")?;
        let p_v1 = pareto
            .iter()
            .find(|s| s.experiment_id == "prompt_v1")
            .expect("prompt_v1 in pareto");
        assert!(
            (p_v1.mean_cost_usd - rep.exp_a.mean_cost_usd).abs() < 1e-9,
            "{phase}: pareto {} != diff {}",
            p_v1.mean_cost_usd,
            rep.exp_a.mean_cost_usd
        );

        let sql_res = db.query("DIFF EXPERIMENTS 'prompt_v1' VS 'prompt_v2' METRIC 'correctness'")?;
        let detail = sql_res.extra_json.as_ref().expect("detail json");
        let exp_a_steps = detail
            .get("exp_a")
            .and_then(|v| v.get("mean_steps"))
            .and_then(JsonValue::as_f64)
            .expect("exp_a.mean_steps");
        assert!((exp_a_steps - 2.0).abs() < 1e-9, "{phase}: sql mean_steps={exp_a_steps}");

        if phase == "memtable" {
            db.flush()?;
        }
    }
    Ok(())
}
