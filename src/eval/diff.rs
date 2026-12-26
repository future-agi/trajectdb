//! Experiment Statistical Diff Engine, Pareto Frontier Analyzer, and LCS Trajectory Divergence Finder.

use std::collections::{BTreeMap, HashMap};

use crate::codec::json::JsonValue;
use crate::error::Result;
use crate::eval::stats::{
    holm_bonferroni_adjust, mean, mcnemar_test, paired_bootstrap_ci, paired_t_test, pass_pow_k,
    percentile, unbiased_pass_at_k, welch_t_test, BootstrapCi, McNemarResult, WelchTResult,
};
use crate::model::eval::EvalScore;
use crate::model::ids::TraceId;
use crate::model::span::Span;
use crate::query::executor::QueryExecutionContext;

#[derive(Debug, Clone)]
pub struct TraceSummaryForEval {
    pub trace_id: TraceId,
    pub experiment_id: String,
    pub dataset_item_id: String,
    pub total_cost_usd: f64,
    pub total_duration_ms: f64,
    pub step_count: usize,
    pub error_count: usize,
    pub score_value: Option<f64>,
    pub passed: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ItemFlip {
    pub dataset_item_id: String,
    pub trace_a: TraceId,
    pub trace_b: TraceId,
    pub score_a: f64,
    pub score_b: f64,
    pub delta: f64,
    pub cost_delta_usd: f64,
    pub step_delta: i64,
}

#[derive(Debug, Clone)]
pub struct ExperimentSummary {
    pub experiment_id: String,
    pub trace_count: usize,
    pub scored_count: usize,
    pub mean_score: f64,
    pub pass_rate: f64,
    pub pass_at_1: f64,
    pub pass_pow_3: f64,
    pub mean_cost_usd: f64,
    pub p50_latency_ms: f64,
    pub p95_latency_ms: f64,
    pub mean_steps: f64,
}

#[derive(Debug, Clone)]
pub struct ExperimentDiffReport {
    pub metric_name: String,
    pub exp_a: ExperimentSummary,
    pub exp_b: ExperimentSummary,
    pub paired_items: usize,
    /// Exact paired Student's t-test over per-item mean scores (supports k >= 1 samples per item!).
    pub paired_t: WelchTResult,
    pub welch: WelchTResult,
    pub mcnemar: McNemarResult,
    /// Holm-Bonferroni family-wise error adjusted p-values `[paired_t_adj, mcnemar_adj]`.
    pub holm_adjusted_p_values: Vec<f64>,
    pub bootstrap_score_delta: BootstrapCi,
    pub bootstrap_cost_delta: BootstrapCi,
    pub regressions: Vec<ItemFlip>,
    pub improvements: Vec<ItemFlip>,
}

impl ExperimentDiffReport {
    /// Frontier CI Non-Inferiority & Regression Gate:
    /// - Fails loudly if `paired_items < 5` (never silently waves through unlabelled/underpowered runs!).
    /// - Fails if the 95% paired bootstrap lower confidence bound falls below `-max_allowed_drop`
    ///   (true non-inferiority check) OR if a Holm-adjusted statistically significant drop exceeds `max_allowed_drop`.
    pub fn ci_regression_gate(&self, max_allowed_drop: f64, alpha: f64) -> std::result::Result<(), String> {
        const MIN_PAIRED_ITEMS: usize = 5;
        if self.paired_items < MIN_PAIRED_ITEMS {
            return Err(format!(
                "REGRESSION GATE FAILED on metric '{}': insufficient paired items ({} < {MIN_PAIRED_ITEMS}; ensure dataset_item_id is populated on both experiments)",
                self.metric_name, self.paired_items
            ));
        }
        let adj_p = self.holm_adjusted_p_values.first().copied().unwrap_or(self.paired_t.p_value);
        if self.paired_t.delta_b_minus_a < -max_allowed_drop && adj_p < alpha {
            return Err(format!(
                "REGRESSION GATE FAILED on metric '{}': significant drop delta={:+.4} (adj_p={:.4} < {alpha}, paired_items={}, regressions={})",
                self.metric_name,
                self.paired_t.delta_b_minus_a,
                adj_p,
                self.paired_items,
                self.regressions.len()
            ));
        }
        if self.bootstrap_score_delta.ci_low_95 < -max_allowed_drop {
            return Err(format!(
                "REGRESSION GATE FAILED (non-inferiority) on metric '{}': 95% bootstrap CI [{:+.4}, {:+.4}] extends below -{:.4} (paired_items={})",
                self.metric_name,
                self.bootstrap_score_delta.ci_low_95,
                self.bootstrap_score_delta.ci_high_95,
                max_allowed_drop,
                self.paired_items
            ));
        }
        Ok(())
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("metric".into(), JsonValue::String(self.metric_name.clone()));
        m.insert("paired_items".into(), JsonValue::Int(self.paired_items as i64));
        m.insert("exp_a".into(), summary_to_json(&self.exp_a));
        m.insert("exp_b".into(), summary_to_json(&self.exp_b));

        let mut pt = BTreeMap::new();
        pt.insert("delta_b_minus_a".into(), JsonValue::Float(self.paired_t.delta_b_minus_a));
        pt.insert("t_statistic".into(), JsonValue::Float(self.paired_t.t_statistic));
        pt.insert("df".into(), JsonValue::Float(self.paired_t.degrees_of_freedom));
        pt.insert("p_value".into(), JsonValue::Float(self.paired_t.p_value));
        pt.insert(
            "holm_adjusted_p".into(),
            JsonValue::Float(self.holm_adjusted_p_values.first().copied().unwrap_or(1.0)),
        );
        pt.insert("significant_at_05".into(), JsonValue::Bool(self.paired_t.significant_at_05));
        m.insert("paired_t_test".into(), JsonValue::Object(pt));

        let mut wm = BTreeMap::new();
        wm.insert(
            "delta_b_minus_a".into(),
            if self.welch.delta_b_minus_a.is_finite() {
                JsonValue::Float(self.welch.delta_b_minus_a)
            } else {
                JsonValue::Null
            },
        );
        wm.insert("t_statistic".into(), JsonValue::Float(self.welch.t_statistic));
        wm.insert("df".into(), JsonValue::Float(self.welch.degrees_of_freedom));
        wm.insert("p_value".into(), JsonValue::Float(self.welch.p_value));
        wm.insert("significant_at_05".into(), JsonValue::Bool(self.welch.significant_at_05));
        m.insert("welch_t_test".into(), JsonValue::Object(wm));

        let mut mm = BTreeMap::new();
        mm.insert("both_pass".into(), JsonValue::Int(self.mcnemar.both_pass as i64));
        mm.insert("both_fail".into(), JsonValue::Int(self.mcnemar.both_fail as i64));
        mm.insert("regressions_a_only".into(), JsonValue::Int(self.mcnemar.a_only_pass as i64));
        mm.insert("improvements_b_only".into(), JsonValue::Int(self.mcnemar.b_only_pass as i64));
        mm.insert("p_value".into(), JsonValue::Float(self.mcnemar.p_value));
        mm.insert("significant_at_05".into(), JsonValue::Bool(self.mcnemar.significant_at_05));
        m.insert("mcnemar_test".into(), JsonValue::Object(mm));

        let mut bs = BTreeMap::new();
        bs.insert("point_estimate".into(), JsonValue::Float(self.bootstrap_score_delta.point_estimate));
        bs.insert("ci_low_95".into(), JsonValue::Float(self.bootstrap_score_delta.ci_low_95));
        bs.insert("ci_high_95".into(), JsonValue::Float(self.bootstrap_score_delta.ci_high_95));
        bs.insert("excludes_zero".into(), JsonValue::Bool(self.bootstrap_score_delta.excludes_zero));
        m.insert("bootstrap_score_delta_95ci".into(), JsonValue::Object(bs));

        let mut bc = BTreeMap::new();
        bc.insert("point_estimate".into(), JsonValue::Float(self.bootstrap_cost_delta.point_estimate));
        bc.insert("ci_low_95".into(), JsonValue::Float(self.bootstrap_cost_delta.ci_low_95));
        bc.insert("ci_high_95".into(), JsonValue::Float(self.bootstrap_cost_delta.ci_high_95));
        m.insert("bootstrap_cost_delta_95ci".into(), JsonValue::Object(bc));

        m.insert(
            "regressions".into(),
            JsonValue::Array(self.regressions.iter().map(flip_to_json).collect()),
        );
        m.insert(
            "improvements".into(),
            JsonValue::Array(self.improvements.iter().map(flip_to_json).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn render_ascii(&self) -> String {
        let holm_p = self
            .holm_adjusted_p_values
            .first()
            .copied()
            .unwrap_or(self.paired_t.p_value);
        let fmt_score = |s: &ExperimentSummary| {
            if s.scored_count > 0 && s.mean_score.is_finite() {
                format!("{:.4}", s.mean_score)
            } else {
                "N/A".to_string()
            }
        };
        let mean_a_str = fmt_score(&self.exp_a);
        let mean_b_str = fmt_score(&self.exp_b);
        format!(
            "=== Experiment Diff: {} vs {} (metric='{}', paired={}) ===\n\
             {:<20} | mean_score={} | pass_rate={:.1}% | pass^3={:.1}% | mean_cost=${:.4} | p95={:.1}ms | steps={:.1}\n\
             {:<20} | mean_score={} | pass_rate={:.1}% | pass^3={:.1}% | mean_cost=${:.4} | p95={:.1}ms | steps={:.1}\n\
             Score Delta (B - A): {:+.4}  95% Bootstrap CI: [{:+.4}, {:+.4}] (excludes_zero={})\n\
             Paired t-test:       t={:.3}, df={:.1}, p={:.5}, holm_p={:.5} (significant={})\n\
             Welch's t-test:      t={:.3}, df={:.1}, p={:.5} (significant={})\n\
             McNemar's test:      regressions={}, improvements={}, p={:.5} (significant={})\n\
             Cost Delta (B - A):  {:+.5} USD/trace  95% CI: [{:+.5}, {:+.5}]\n",
            self.exp_a.experiment_id,
            self.exp_b.experiment_id,
            self.metric_name,
            self.paired_items,
            self.exp_a.experiment_id,
            mean_a_str,
            self.exp_a.pass_rate * 100.0,
            self.exp_a.pass_pow_3 * 100.0,
            self.exp_a.mean_cost_usd,
            self.exp_a.p95_latency_ms,
            self.exp_a.mean_steps,
            self.exp_b.experiment_id,
            mean_b_str,
            self.exp_b.pass_rate * 100.0,
            self.exp_b.pass_pow_3 * 100.0,
            self.exp_b.mean_cost_usd,
            self.exp_b.p95_latency_ms,
            self.exp_b.mean_steps,
            self.bootstrap_score_delta.point_estimate,
            self.bootstrap_score_delta.ci_low_95,
            self.bootstrap_score_delta.ci_high_95,
            self.bootstrap_score_delta.excludes_zero,
            self.paired_t.t_statistic,
            self.paired_t.degrees_of_freedom,
            self.paired_t.p_value,
            holm_p,
            self.paired_t.significant_at_05,
            self.welch.t_statistic,
            self.welch.degrees_of_freedom,
            self.welch.p_value,
            self.welch.significant_at_05,
            self.mcnemar.a_only_pass,
            self.mcnemar.b_only_pass,
            self.mcnemar.p_value,
            self.mcnemar.significant_at_05,
            self.bootstrap_cost_delta.point_estimate,
            self.bootstrap_cost_delta.ci_low_95,
            self.bootstrap_cost_delta.ci_high_95,
        )
    }
}

fn summary_to_json(s: &ExperimentSummary) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("experiment_id".into(), JsonValue::String(s.experiment_id.clone()));
    m.insert("trace_count".into(), JsonValue::Int(s.trace_count as i64));
    m.insert("scored_count".into(), JsonValue::Int(s.scored_count as i64));
    m.insert(
        "mean_score".into(),
        if s.scored_count > 0 && s.mean_score.is_finite() {
            JsonValue::Float(s.mean_score)
        } else {
            JsonValue::Null
        },
    );
    m.insert("pass_rate".into(), JsonValue::Float(s.pass_rate));
    m.insert("pass_at_1".into(), JsonValue::Float(s.pass_at_1));
    m.insert("pass_pow_3".into(), JsonValue::Float(s.pass_pow_3));
    m.insert("mean_cost_usd".into(), JsonValue::Float(s.mean_cost_usd));
    m.insert("p50_latency_ms".into(), JsonValue::Float(s.p50_latency_ms));
    m.insert("p95_latency_ms".into(), JsonValue::Float(s.p95_latency_ms));
    m.insert("mean_steps".into(), JsonValue::Float(s.mean_steps));
    JsonValue::Object(m)
}

fn flip_to_json(f: &ItemFlip) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("dataset_item_id".into(), JsonValue::String(f.dataset_item_id.clone()));
    m.insert("trace_a".into(), JsonValue::String(f.trace_a.to_hex()));
    m.insert("trace_b".into(), JsonValue::String(f.trace_b.to_hex()));
    m.insert("score_a".into(), JsonValue::Float(f.score_a));
    m.insert("score_b".into(), JsonValue::Float(f.score_b));
    m.insert("delta".into(), JsonValue::Float(f.delta));
    m.insert("cost_delta_usd".into(), JsonValue::Float(f.cost_delta_usd));
    m.insert("step_delta".into(), JsonValue::Int(f.step_delta));
    JsonValue::Object(m)
}

pub fn summarize_experiment(exp_id: &str, items: &[TraceSummaryForEval]) -> ExperimentSummary {
    let scores: Vec<f64> = items.iter().filter_map(|i| i.score_value).collect();
    let passes: Vec<bool> = items.iter().filter_map(|i| i.passed).collect();
    let costs: Vec<f64> = items.iter().map(|i| i.total_cost_usd).collect();
    let lats: Vec<f64> = items.iter().map(|i| i.total_duration_ms).collect();
    let steps: Vec<f64> = items.iter().map(|i| i.step_count as f64).collect();

    let c = passes.iter().filter(|&&b| b).count();
    let n = passes.len();

    // True per-item pass@1 and pass^3 (mean over tasks of item-level probabilities, NOT global_rate^3!):
    let mut by_item: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for item in items {
        if let Some(p) = item.passed {
            let key = if !item.dataset_item_id.is_empty() {
                item.dataset_item_id.clone()
            } else {
                item.trace_id.to_hex()
            };
            let entry = by_item.entry(key).or_insert((0, 0));
            entry.0 += 1;
            if p {
                entry.1 += 1;
            }
        }
    }
    let (item_pass_at_1, item_pass_pow_3) = if by_item.is_empty() {
        (0.0, 0.0)
    } else {
        let m = by_item.len() as f64;
        let p1: f64 = by_item
            .values()
            .map(|&(ni, ci)| unbiased_pass_at_k(ni, ci, 1))
            .sum::<f64>()
            / m;
        let pp3: f64 = by_item
            .values()
            .map(|&(ni, ci)| pass_pow_k(ni, ci, 3))
            .sum::<f64>()
            / m;
        (p1, pp3)
    };

    ExperimentSummary {
        experiment_id: exp_id.to_string(),
        trace_count: items.len(),
        scored_count: scores.len(),
        mean_score: if scores.is_empty() {
            f64::NAN
        } else {
            mean(&scores)
        },
        pass_rate: if n > 0 { c as f64 / n as f64 } else { 0.0 },
        pass_at_1: item_pass_at_1,
        pass_pow_3: item_pass_pow_3,
        mean_cost_usd: mean(&costs),
        p50_latency_ms: percentile(&lats, 50.0),
        p95_latency_ms: percentile(&lats, 95.0),
        mean_steps: mean(&steps),
    }
}

/// Build TraceSummaryForEval records from spans & eval scores for a given experiment and metric.
/// Matches ALL spans of any trace that carries `experiment_id` on any span or on any linked score,
/// deterministically ordered.
pub fn collect_experiment_traces(
    exp_id: &str,
    metric_name: &str,
    all_spans: &[Span],
    all_scores: &[EvalScore],
) -> Vec<TraceSummaryForEval> {
    collect_experiment_traces_with_links(
        exp_id,
        metric_name,
        all_spans,
        all_scores,
        &std::collections::HashSet::new(),
    )
}

/// [`collect_experiment_traces`] where `score_linked` also names traces linked to `exp_id`
/// through scores not passed in `all_scores`, such as its scores of other metrics. A trace
/// belongs to the experiment through any span or score tagged with it, whatever the metric, so
/// passing only the `metric_name` scores plus the trace ids of the others gives the same result
/// as passing every score.
pub fn collect_experiment_traces_with_links(
    exp_id: &str,
    metric_name: &str,
    all_spans: &[Span],
    all_scores: &[EvalScore],
    score_linked: &std::collections::HashSet<TraceId>,
) -> Vec<TraceSummaryForEval> {
    let mut matching_traces: std::collections::HashSet<TraceId> = all_spans
        .iter()
        .filter(|s| s.experiment_id == exp_id)
        .map(|s| s.trace_id)
        .collect();
    for sc in all_scores {
        if sc.experiment_id == exp_id {
            matching_traces.insert(sc.trace_id);
        }
    }
    matching_traces.extend(score_linked.iter().copied());

    let mut by_trace: BTreeMap<TraceId, Vec<&Span>> = BTreeMap::new();
    for s in all_spans {
        if matching_traces.contains(&s.trace_id) {
            by_trace.entry(s.trace_id).or_default().push(s);
        }
    }

    let mut score_by_trace: HashMap<TraceId, &EvalScore> = HashMap::new();
    for sc in all_scores {
        if sc.name == metric_name
            && (sc.experiment_id == exp_id || by_trace.contains_key(&sc.trace_id))
        {
            match score_by_trace.get(&sc.trace_id) {
                Some(prev) if prev.version_ns.max(prev.created_ns) > sc.version_ns.max(sc.created_ns) => {}
                _ => {
                    score_by_trace.insert(sc.trace_id, sc);
                }
            }
        }
    }

    let mut out = Vec::with_capacity(by_trace.len());
    for (tid, spans) in by_trace {
        let min_s = spans.iter().map(|s| s.start_ns).min().unwrap_or(0);
        let max_e = spans.iter().map(|s| s.end_ns).max().unwrap_or(min_s);
        let cost: f64 = spans.iter().map(|s| s.cost_usd).sum();
        let errs = spans
            .iter()
            .filter(|s| s.status == crate::model::span::SpanStatus::Error)
            .count();
        let item_id = spans
            .iter()
            .find(|s| !s.dataset_item_id.is_empty())
            .map(|s| s.dataset_item_id.clone())
            .or_else(|| score_by_trace.get(&tid).map(|sc| sc.dataset_item_id.clone()))
            .unwrap_or_default();

        let score_val = score_by_trace.get(&tid).and_then(|sc| sc.effective_numeric());
        let passed = score_by_trace.get(&tid).and_then(|sc| sc.effective_pass());

        out.push(TraceSummaryForEval {
            trace_id: tid,
            experiment_id: exp_id.to_string(),
            dataset_item_id: item_id,
            total_cost_usd: cost,
            total_duration_ms: (max_e.saturating_sub(min_s) as f64) / 1e6,
            step_count: spans.len(),
            error_count: errs,
            score_value: score_val,
            passed,
        });
    }
    out
}

pub fn diff_experiments(
    exp_a_id: &str,
    exp_b_id: &str,
    metric_name: &str,
    items_a: &[TraceSummaryForEval],
    items_b: &[TraceSummaryForEval],
) -> ExperimentDiffReport {
    let sum_a = summarize_experiment(exp_a_id, items_a);
    let sum_b = summarize_experiment(exp_b_id, items_b);

    let scores_a: Vec<f64> = items_a.iter().filter_map(|i| i.score_value).collect();
    let scores_b: Vec<f64> = items_b.iter().filter_map(|i| i.score_value).collect();
    let welch = welch_t_test(&scores_a, &scores_b);

    // Group by dataset_item_id so multi-sample pass@k runs aggregate ALL k samples per item
    // instead of silently collapsing to 1 sample!
    let mut map_a: BTreeMap<&str, Vec<&TraceSummaryForEval>> = BTreeMap::new();
    for ia in items_a {
        if !ia.dataset_item_id.is_empty() {
            map_a.entry(ia.dataset_item_id.as_str()).or_default().push(ia);
        }
    }
    let mut map_b: BTreeMap<&str, Vec<&TraceSummaryForEval>> = BTreeMap::new();
    for ib in items_b {
        if !ib.dataset_item_id.is_empty() {
            map_b.entry(ib.dataset_item_id.as_str()).or_default().push(ib);
        }
    }

    let mut paired_a_pass = Vec::new();
    let mut paired_b_pass = Vec::new();
    let mut paired_a_score = Vec::new();
    let mut paired_b_score = Vec::new();
    let mut paired_a_cost = Vec::new();
    let mut paired_b_cost = Vec::new();
    let mut regressions = Vec::new();
    let mut improvements = Vec::new();

    for (item_id, group_b) in &map_b {
        let Some(group_a) = map_a.get(item_id) else {
            continue;
        };
        let cost_a = group_a.iter().map(|x| x.total_cost_usd).sum::<f64>() / group_a.len() as f64;
        let cost_b = group_b.iter().map(|x| x.total_cost_usd).sum::<f64>() / group_b.len() as f64;
        paired_a_cost.push(cost_a);
        paired_b_cost.push(cost_b);

        let pa_vals: Vec<bool> = group_a.iter().filter_map(|x| x.passed).collect();
        let pb_vals: Vec<bool> = group_b.iter().filter_map(|x| x.passed).collect();
        if !pa_vals.is_empty() && !pb_vals.is_empty() {
            let pass_a = pa_vals.iter().filter(|&&p| p).count() * 2 >= pa_vals.len();
            let pass_b = pb_vals.iter().filter(|&&p| p).count() * 2 >= pb_vals.len();
            paired_a_pass.push(pass_a);
            paired_b_pass.push(pass_b);
        }

        let sa_vals: Vec<f64> = group_a.iter().filter_map(|x| x.score_value).collect();
        let sb_vals: Vec<f64> = group_b.iter().filter_map(|x| x.score_value).collect();
        if !sa_vals.is_empty() && !sb_vals.is_empty() {
            let sa = mean(&sa_vals);
            let sb = mean(&sb_vals);
            paired_a_score.push(sa);
            paired_b_score.push(sb);
            let delta = sb - sa;
            let rep_a = group_a[0];
            let rep_b = group_b[0];
            let steps_a =
                (group_a.iter().map(|x| x.step_count).sum::<usize>() / group_a.len()) as i64;
            let steps_b =
                (group_b.iter().map(|x| x.step_count).sum::<usize>() / group_b.len()) as i64;
            if delta < -0.05 {
                regressions.push(ItemFlip {
                    dataset_item_id: (*item_id).to_string(),
                    trace_a: rep_a.trace_id,
                    trace_b: rep_b.trace_id,
                    score_a: sa,
                    score_b: sb,
                    delta,
                    cost_delta_usd: cost_b - cost_a,
                    step_delta: steps_b - steps_a,
                });
            } else if delta > 0.05 {
                improvements.push(ItemFlip {
                    dataset_item_id: (*item_id).to_string(),
                    trace_a: rep_a.trace_id,
                    trace_b: rep_b.trace_id,
                    score_a: sa,
                    score_b: sb,
                    delta,
                    cost_delta_usd: cost_b - cost_a,
                    step_delta: steps_b - steps_a,
                });
            }
        }
    }

    regressions.sort_by(|x, y| x.delta.total_cmp(&y.delta));
    improvements.sort_by(|x, y| y.delta.total_cmp(&x.delta));

    let paired_t = paired_t_test(&paired_a_score, &paired_b_score);
    let mcnemar = mcnemar_test(&paired_a_pass, &paired_b_pass);
    let holm_adjusted_p_values = holm_bonferroni_adjust(&[paired_t.p_value, mcnemar.p_value]);
    let bootstrap_score_delta = paired_bootstrap_ci(&paired_a_score, &paired_b_score, 2000, 1337);
    let bootstrap_cost_delta = paired_bootstrap_ci(&paired_a_cost, &paired_b_cost, 2000, 7331);

    ExperimentDiffReport {
        metric_name: metric_name.to_string(),
        exp_a: sum_a,
        exp_b: sum_b,
        paired_items: paired_a_score.len(),
        paired_t,
        welch,
        mcnemar,
        holm_adjusted_p_values,
        bootstrap_score_delta,
        bootstrap_cost_delta,
        regressions,
        improvements,
    }
}

/// Pareto-optimal experiments across (higher mean_score, lower mean_cost_usd, lower p95_latency_ms).
/// Ungraded experiments (`scored_count == 0` or non-finite `mean_score`) are excluded so they
/// neither join the Pareto frontier nor dominate graded runs.
pub fn pareto_frontier(summaries: &[ExperimentSummary]) -> Vec<String> {
    let scored: Vec<&ExperimentSummary> = summaries
        .iter()
        .filter(|s| s.scored_count > 0 && s.mean_score.is_finite())
        .collect();
    let mut frontier = Vec::new();
    for (i, a) in scored.iter().enumerate() {
        let dominated = scored.iter().enumerate().any(|(j, b)| {
            i != j
                && b.mean_score >= a.mean_score
                && b.mean_cost_usd <= a.mean_cost_usd
                && b.p95_latency_ms <= a.p95_latency_ms
                && (b.mean_score > a.mean_score
                    || b.mean_cost_usd < a.mean_cost_usd
                    || b.p95_latency_ms < a.p95_latency_ms)
        });
        if !dominated {
            frontier.push(a.experiment_id.clone());
        }
    }
    frontier
}

#[derive(Debug, Clone)]
pub struct TrajectoryStepDiff {
    pub op: String, // "SAME", "ONLY_A", "ONLY_B", "CHANGED"
    pub step_a: Option<usize>,
    pub step_b: Option<usize>,
    pub label_a: String,
    pub label_b: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct TrajectoryDiffReport {
    pub trace_a: TraceId,
    pub trace_b: TraceId,
    pub first_divergence_step: Option<usize>,
    pub lcs_similarity: f64,
    pub steps_a: usize,
    pub steps_b: usize,
    pub cost_delta_usd: f64,
    pub diffs: Vec<TrajectoryStepDiff>,
}

impl TrajectoryDiffReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("trace_a".into(), JsonValue::String(self.trace_a.to_hex()));
        m.insert("trace_b".into(), JsonValue::String(self.trace_b.to_hex()));
        if let Some(d) = self.first_divergence_step {
            m.insert("first_divergence_step".into(), JsonValue::Int(d as i64));
        }
        m.insert("lcs_similarity".into(), JsonValue::Float(self.lcs_similarity));
        m.insert("steps_a".into(), JsonValue::Int(self.steps_a as i64));
        m.insert("steps_b".into(), JsonValue::Int(self.steps_b as i64));
        m.insert("cost_delta_usd".into(), JsonValue::Float(self.cost_delta_usd));
        m.insert(
            "diffs".into(),
            JsonValue::Array(
                self.diffs
                    .iter()
                    .map(|d| {
                        let mut dm = BTreeMap::new();
                        dm.insert("op".into(), JsonValue::String(d.op.clone()));
                        if let Some(sa) = d.step_a {
                            dm.insert("step_a".into(), JsonValue::Int(sa as i64));
                        }
                        if let Some(sb) = d.step_b {
                            dm.insert("step_b".into(), JsonValue::Int(sb as i64));
                        }
                        dm.insert("label_a".into(), JsonValue::String(d.label_a.clone()));
                        dm.insert("label_b".into(), JsonValue::String(d.label_b.clone()));
                        dm.insert("detail".into(), JsonValue::String(d.detail.clone()));
                        JsonValue::Object(dm)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }

    pub fn render_ascii(&self) -> String {
        let mut out = format!(
            "=== Trajectory Diff: {} ({} steps) vs {} ({} steps) ===\n\
             LCS Similarity: {:.1}% | First Divergence Step: {:?} | Cost Delta: {:+.4} USD\n",
            self.trace_a.to_hex(),
            self.steps_a,
            self.trace_b.to_hex(),
            self.steps_b,
            self.lcs_similarity * 100.0,
            self.first_divergence_step,
            self.cost_delta_usd
        );
        for d in &self.diffs {
            let marker = match d.op.as_str() {
                "SAME" => "  ",
                "ONLY_A" => "- ",
                "ONLY_B" => "+ ",
                _ => "~ ",
            };
            out.push_str(&format!(
                "{marker}[{}] A={} | B={}  {}\n",
                d.op, d.label_a, d.label_b, d.detail
            ));
        }
        out
    }
}

/// Order spans by deterministic tree-DFS (preserving parent->child subagent hierarchy!)
/// and return `(ordered_spans, depths)` so concurrent subagents never interleave arbitrarily.
fn order_spans_tree_dfs_with_ctx(
    mut spans: Vec<Span>,
    qctx: Option<&QueryExecutionContext>,
) -> Result<(Vec<Span>, Vec<usize>)> {
    if let Some(ctx) = qctx {
        ctx.check()?;
        let overhead = spans.len().saturating_mul(96);
        ctx.reserve_memory(overhead)?;
    }
    struct ReleaseOnDrop<'a> {
        qctx: Option<&'a QueryExecutionContext>,
        bytes: usize,
    }
    impl Drop for ReleaseOnDrop<'_> {
        fn drop(&mut self) {
            if let Some(ctx) = self.qctx {
                ctx.release_memory(self.bytes);
            }
        }
    }
    let _guard = ReleaseOnDrop {
        qctx,
        bytes: spans.len().saturating_mul(96),
    };
    spans.sort_by(|x, y| {
        x.start_ns
            .cmp(&y.start_ns)
            .then_with(|| x.step_index.cmp(&y.step_index))
    });
    let ids: std::collections::HashSet<_> = spans.iter().map(|s| s.span_id).collect();
    let mut children: HashMap<Option<crate::model::ids::SpanId>, Vec<usize>> = HashMap::new();
    for (idx, sp) in spans.iter().enumerate() {
        if (idx & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        let parent = sp.parent_span_id.filter(|p| ids.contains(p) && *p != sp.span_id);
        children.entry(parent).or_default().push(idx);
    }
    let mut visited = vec![false; spans.len()];
    let mut order = Vec::with_capacity(spans.len());
    let mut stack: Vec<(usize, usize)> = Vec::new();
    if let Some(roots) = children.get(&None) {
        for &r in roots.iter().rev() {
            stack.push((r, 0));
        }
    }
    let mut steps = 0usize;
    while let Some((idx, depth)) = stack.pop() {
        if (steps & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        steps += 1;
        if visited[idx] {
            continue;
        }
        visited[idx] = true;
        order.push((idx, depth));
        if let Some(ch) = children.get(&Some(spans[idx].span_id)) {
            for &c in ch.iter().rev() {
                if !visited[c] {
                    stack.push((c, depth + 1));
                }
            }
        }
    }
    for (idx, &v) in visited.iter().enumerate() {
        if !v {
            order.push((idx, 0));
        }
    }
    let mut out_spans = Vec::with_capacity(spans.len());
    let mut out_depths = Vec::with_capacity(spans.len());
    let mut slots: Vec<Option<Span>> = spans.into_iter().map(Some).collect();
    for (idx, depth) in order {
        if let Some(s) = slots[idx].take() {
            out_spans.push(s);
            out_depths.push(depth);
        }
    }
    Ok((out_spans, out_depths))
}

/// Linear-memory O(min(m, n)) two-row LCS length for huge (10k+ step) traces without 800MB DP table,
/// honoring cooperative query deadline and memory budget checks.
fn lcs_len_linear_mem_with_ctx(
    a: &[String],
    b: &[String],
    qctx: Option<&QueryExecutionContext>,
) -> Result<usize> {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let row_bytes = (short.len() + 1)
        .saturating_mul(std::mem::size_of::<usize>())
        .saturating_mul(2);
    if let Some(ctx) = qctx {
        ctx.check()?;
        ctx.reserve_memory(row_bytes)?;
    }
    struct ReleaseRows<'a> {
        qctx: Option<&'a QueryExecutionContext>,
        bytes: usize,
    }
    impl Drop for ReleaseRows<'_> {
        fn drop(&mut self) {
            if let Some(ctx) = self.qctx {
                ctx.release_memory(self.bytes);
            }
        }
    }
    let _rows_guard = ReleaseRows {
        qctx,
        bytes: row_bytes,
    };
    let mut prev = vec![0usize; short.len() + 1];
    let mut curr = vec![0usize; short.len() + 1];
    let mut iter_count = 0usize;
    for x in long {
        if let Some(ctx) = qctx {
            ctx.check()?;
        }
        for (j, y) in short.iter().enumerate() {
            if (iter_count & 4095) == 0
                && let Some(ctx) = qctx
            {
                ctx.check()?;
            }
            iter_count = iter_count.wrapping_add(1);
            curr[j + 1] = if x == y {
                prev[j] + 1
            } else {
                prev[j + 1].max(curr[j])
            };
        }
        std::mem::swap(&mut prev, &mut curr);
        curr.fill(0);
    }
    Ok(prev[short.len()])
}

/// Align two agent trajectories using tree-aware DFS + LCS dynamic programming (with automatic
/// linear-memory fallback for 10k+ step trajectories so memory stays O(min(m, n))!).
pub fn diff_trajectories(
    trace_a: TraceId,
    spans_a: Vec<Span>,
    trace_b: TraceId,
    spans_b: Vec<Span>,
) -> TrajectoryDiffReport {
    diff_trajectories_with_ctx(trace_a, spans_a, trace_b, spans_b, None)
        .expect("diff_trajectories with no QueryExecutionContext cannot fail")
}

/// Align two agent trajectories using tree-aware DFS + LCS dynamic programming while honoring
/// cooperative `QueryExecutionContext` deadline and memory budget checks.
pub fn diff_trajectories_with_ctx(
    trace_a: TraceId,
    spans_a: Vec<Span>,
    trace_b: TraceId,
    spans_b: Vec<Span>,
    qctx: Option<&QueryExecutionContext>,
) -> Result<TrajectoryDiffReport> {
    if let Some(ctx) = qctx {
        ctx.check()?;
    }
    let (spans_a, depths_a) = order_spans_tree_dfs_with_ctx(spans_a, qctx)?;
    let (spans_b, depths_b) = order_spans_tree_dfs_with_ctx(spans_b, qctx)?;

    let sig = |(s, depth): (&Span, &usize)| -> String {
        let base = if !s.tool_name.is_empty() {
            format!("{}:{}", s.kind.as_str(), s.tool_name)
        } else if !s.model.is_empty() && !s.name.is_empty() && s.name != s.model {
            format!("{}:{}:{}", s.kind.as_str(), s.model, s.name)
        } else if !s.model.is_empty() {
            format!("{}:{}", s.kind.as_str(), s.model)
        } else {
            format!("{}:{}", s.kind.as_str(), s.name)
        };
        if *depth > 0 {
            format!("d{depth}:{base}")
        } else {
            base
        }
    };

    let mut sig_bytes = 0usize;
    let mut la = Vec::with_capacity(spans_a.len());
    for (idx, pair) in spans_a.iter().zip(&depths_a).enumerate() {
        if (idx & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        let s = sig(pair);
        let b = std::mem::size_of::<String>() + s.len();
        if let Some(ctx) = qctx {
            ctx.reserve_memory(b)?;
            sig_bytes = sig_bytes.saturating_add(b);
        }
        la.push(s);
    }
    let mut lb = Vec::with_capacity(spans_b.len());
    for (idx, pair) in spans_b.iter().zip(&depths_b).enumerate() {
        if (idx & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        let s = sig(pair);
        let b = std::mem::size_of::<String>() + s.len();
        if let Some(ctx) = qctx {
            ctx.reserve_memory(b)?;
            sig_bytes = sig_bytes.saturating_add(b);
        }
        lb.push(s);
    }
    struct ReleaseMem<'a> {
        qctx: Option<&'a QueryExecutionContext>,
        bytes: usize,
    }
    impl Drop for ReleaseMem<'_> {
        fn drop(&mut self) {
            if let Some(ctx) = self.qctx
                && self.bytes > 0
            {
                ctx.release_memory(self.bytes);
            }
        }
    }
    let _sig_guard = ReleaseMem {
        qctx,
        bytes: sig_bytes,
    };
    let m = la.len();
    let n = lb.len();

    // Linear-memory guard: if m*n > 200_000 (~1.6 MiB), compute exact LCS similarity in O(min(m,n)) RAM
    // and perform greedy lookahead alignment instead of allocating an 800MB table!
    if m.saturating_mul(n) > 200_000 {
        let lcs_len = lcs_len_linear_mem_with_ctx(&la, &lb, qctx)?;
        let lcs_similarity = (lcs_len as f64) / (m.max(n).max(1) as f64);
        let mut diffs = Vec::new();
        let mut i = 0usize;
        let mut j = 0usize;
        let mut first_div = None;
        while i < m && j < n && diffs.len() < 512 {
            if let Some(ctx) = qctx {
                ctx.check()?;
            }
            if la[i] == lb[j] {
                let status_diff = spans_a[i].status != spans_b[j].status;
                let args_diff = spans_a[i].tool_args_ref != spans_b[j].tool_args_ref;
                let prompt_diff = (spans_a[i].context_dag_head.is_some()
                    || spans_b[j].context_dag_head.is_some())
                    && spans_a[i].context_dag_head != spans_b[j].context_dag_head;
                if status_diff || args_diff || prompt_diff {
                    if first_div.is_none() {
                        first_div = Some(i);
                    }
                    diffs.push(TrajectoryStepDiff {
                        op: "CHANGED".into(),
                        step_a: Some(i),
                        step_b: Some(j),
                        label_a: la[i].clone(),
                        label_b: lb[j].clone(),
                        detail: format!(
                            "span={}, status {} -> {}, args_changed={}, prompt_changed={}",
                            spans_a[i].name,
                            spans_a[i].status.as_str(),
                            spans_b[j].status.as_str(),
                            args_diff,
                            prompt_diff
                        ),
                    });
                } else {
                    diffs.push(TrajectoryStepDiff {
                        op: "SAME".into(),
                        step_a: Some(i),
                        step_b: Some(j),
                        label_a: la[i].clone(),
                        label_b: lb[j].clone(),
                        detail: format!("status={}", spans_a[i].status.as_str()),
                    });
                }
                i += 1;
                j += 1;
            } else {
                if first_div.is_none() {
                    first_div = Some(i);
                }
                if lb[j..n.min(j + 16)].contains(&la[i]) {
                    diffs.push(TrajectoryStepDiff {
                        op: "ONLY_B".into(),
                        step_a: None,
                        step_b: Some(j),
                        label_a: "-".into(),
                        label_b: lb[j].clone(),
                        detail: format!("status={}", spans_b[j].status.as_str()),
                    });
                    j += 1;
                } else {
                    diffs.push(TrajectoryStepDiff {
                        op: "ONLY_A".into(),
                        step_a: Some(i),
                        step_b: None,
                        label_a: la[i].clone(),
                        label_b: "-".into(),
                        detail: format!("status={}", spans_a[i].status.as_str()),
                    });
                    i += 1;
                }
            }
        }
        let cost_a: f64 = spans_a.iter().map(|s| s.cost_usd).sum();
        let cost_b: f64 = spans_b.iter().map(|s| s.cost_usd).sum();
        return Ok(TrajectoryDiffReport {
            trace_a,
            trace_b,
            first_divergence_step: first_div,
            lcs_similarity,
            steps_a: m,
            steps_b: n,
            cost_delta_usd: cost_b - cost_a,
            diffs,
        });
    }

    let dp_bytes = (m + 1)
        .saturating_mul(n + 1)
        .saturating_mul(std::mem::size_of::<usize>());
    if let Some(ctx) = qctx {
        ctx.check()?;
        ctx.reserve_memory(dp_bytes)?;
    }
    let _dp_guard = ReleaseMem {
        qctx,
        bytes: dp_bytes,
    };
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        if let Some(ctx) = qctx {
            ctx.check()?;
        }
        for j in (0..n).rev() {
            dp[i][j] = if la[i] == lb[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let lcs_len = dp[0][0];
    let max_len = m.max(n).max(1);
    let lcs_similarity = (lcs_len as f64) / (max_len as f64);

    let mut diffs = Vec::new();
    let mut i = 0;
    let mut j = 0;
    let mut first_div = None;

    while i < m && j < n {
        if ((i + j) & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        if la[i] == lb[j] {
            let status_diff = spans_a[i].status != spans_b[j].status;
            let args_diff = spans_a[i].tool_args_ref != spans_b[j].tool_args_ref;
            let prompt_diff = (spans_a[i].context_dag_head.is_some()
                || spans_b[j].context_dag_head.is_some())
                && spans_a[i].context_dag_head != spans_b[j].context_dag_head;
            if status_diff || args_diff || prompt_diff {
                if first_div.is_none() {
                    first_div = Some(i);
                }
                diffs.push(TrajectoryStepDiff {
                    op: "CHANGED".into(),
                    step_a: Some(i),
                    step_b: Some(j),
                    label_a: la[i].clone(),
                    label_b: lb[j].clone(),
                    detail: format!(
                        "span={}, status {} -> {}, args_changed={}, prompt_changed={}",
                        spans_a[i].name,
                        spans_a[i].status.as_str(),
                        spans_b[j].status.as_str(),
                        args_diff,
                        prompt_diff
                    ),
                });
            } else {
                diffs.push(TrajectoryStepDiff {
                    op: "SAME".into(),
                    step_a: Some(i),
                    step_b: Some(j),
                    label_a: la[i].clone(),
                    label_b: lb[j].clone(),
                    detail: format!("status={}", spans_a[i].status.as_str()),
                });
            }
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            if first_div.is_none() {
                first_div = Some(i);
            }
            diffs.push(TrajectoryStepDiff {
                op: "ONLY_A".into(),
                step_a: Some(i),
                step_b: None,
                label_a: la[i].clone(),
                label_b: "-".into(),
                detail: format!("status={}", spans_a[i].status.as_str()),
            });
            i += 1;
        } else {
            if first_div.is_none() {
                first_div = Some(i);
            }
            diffs.push(TrajectoryStepDiff {
                op: "ONLY_B".into(),
                step_a: None,
                step_b: Some(j),
                label_a: "-".into(),
                label_b: lb[j].clone(),
                detail: format!("status={}", spans_b[j].status.as_str()),
            });
            j += 1;
        }
    }
    while i < m {
        if (i & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        if first_div.is_none() {
            first_div = Some(i);
        }
        diffs.push(TrajectoryStepDiff {
            op: "ONLY_A".into(),
            step_a: Some(i),
            step_b: None,
            label_a: la[i].clone(),
            label_b: "-".into(),
            detail: format!("status={}", spans_a[i].status.as_str()),
        });
        i += 1;
    }
    while j < n {
        if (j & 4095) == 0
            && let Some(ctx) = qctx
        {
            ctx.check()?;
        }
        if first_div.is_none() {
            first_div = Some(m);
        }
        diffs.push(TrajectoryStepDiff {
            op: "ONLY_B".into(),
            step_a: None,
            step_b: Some(j),
            label_a: "-".into(),
            label_b: lb[j].clone(),
            detail: format!("status={}", spans_b[j].status.as_str()),
        });
        j += 1;
    }

    let cost_a: f64 = spans_a.iter().map(|s| s.cost_usd).sum();
    let cost_b: f64 = spans_b.iter().map(|s| s.cost_usd).sum();

    Ok(TrajectoryDiffReport {
        trace_a,
        trace_b,
        first_divergence_step: first_div,
        lcs_similarity,
        steps_a: m,
        steps_b: n,
        cost_delta_usd: cost_b - cost_a,
        diffs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::eval::ScoreSource;
    use crate::model::ids::SpanId;

    fn span(tid: u8, exp: &str, item: &str) -> Span {
        let start = 1_000 * u64::from(tid);
        Span {
            trace_id: TraceId([tid; 16]),
            span_id: SpanId([tid; 8]),
            start_ns: start,
            end_ns: start + 500 * u64::from(tid),
            name: "op".into(),
            experiment_id: exp.into(),
            dataset_item_id: item.into(),
            cost_usd: 0.25,
            ..Span::default()
        }
    }

    fn score(id: &str, tid: u8, name: &str, exp: &str, val: f64, at: u64) -> EvalScore {
        EvalScore {
            score_id: id.into(),
            trace_id: TraceId([tid; 16]),
            span_id: None,
            name: name.into(),
            value_num: Some(val),
            value_bool: Some(val >= 0.5),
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

    /// the scores of the requested metric plus the trace ids linked through the
    /// experiment's scores of other metrics give the same traces as every score.
    #[test]
    fn metric_scores_with_links_match_collecting_over_all_scores() {
        let spans = vec![
            span(1, "e", "q1"),
            span(2, "e", "q2"),
            // Trace 3 has no tagged span: it belongs to `e` only through a `tone` score.
            span(3, "", "q3"),
            span(4, "", "q4"),
            span(5, "f", "q1"),
        ];
        let all_scores = vec![
            score("s1", 1, "acc", "e", 0.9, 10),
            score("s2", 2, "acc", "e", 0.4, 11),
            score("t1", 1, "tone", "e", 0.1, 12),
            score("t3", 3, "tone", "e", 0.2, 13),
            // An untagged `acc` score on trace 3 counts once trace 3 belongs to `e`.
            score("s3", 3, "acc", "", 0.7, 14),
            score("s4", 4, "acc", "f", 0.3, 15),
            score("t4", 4, "tone", "f", 0.6, 16),
            score("s5", 5, "acc", "f", 0.8, 17),
        ];
        let metric_only: Vec<EvalScore> = all_scores
            .iter()
            .filter(|sc| sc.name == "acc")
            .cloned()
            .collect();
        for exp in ["e", "f", "absent"] {
            let links: std::collections::HashSet<TraceId> = all_scores
                .iter()
                .filter(|sc| sc.experiment_id == exp)
                .map(|sc| sc.trace_id)
                .collect();
            let want = collect_experiment_traces(exp, "acc", &spans, &all_scores);
            let got =
                collect_experiment_traces_with_links(exp, "acc", &spans, &metric_only, &links);
            assert_eq!(format!("{got:?}"), format!("{want:?}"), "experiment {exp}");
        }

        // Trace 3 is a member of `e` only through its `tone` score: without the links the
        // metric scores alone would drop it.
        let want_e = collect_experiment_traces("e", "acc", &spans, &all_scores);
        assert_eq!(want_e.len(), 3);
        assert!(want_e.iter().any(|t| t.trace_id == TraceId([3; 16])
            && t.score_value == Some(0.7)));
        let unlinked = collect_experiment_traces("e", "acc", &spans, &metric_only);
        assert_eq!(unlinked.len(), 2);
        // The empty link set is `collect_experiment_traces`.
        let empty = std::collections::HashSet::new();
        assert_eq!(
            format!("{:?}", collect_experiment_traces_with_links("e", "acc", &spans, &metric_only, &empty)),
            format!("{unlinked:?}")
        );
    }
}
