//! RLVR, Preference Mining (DPO / GRPO / SFT / PRM), and Recursive Self-Improvement Lineage Engine.
//!
//! Strictly enforces **Reward Integrity**: unlabelled traces NEVER receive fabricated heuristic rewards,
//! GRPO groups NEVER mix rollouts from different policy generations/versions, and DPO pairs ONLY
//! claim a shared prompt prefix when Merkle-DAG prefix hashes genuinely match.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::JsonValue;
use crate::eval::stats::{pass_pow_k, unbiased_pass_at_k};
use crate::model::eval::EvalScore;
use crate::model::ids::{Hash256, TraceId};
use crate::model::rl::{DpoPair, GrpoGroup, GrpoRollout, PolicyGeneration, RlSignal};
use crate::model::span::{Span, SpanStatus};
use crate::storage::merkle_dag::MerkleDagStore;
use crate::storage::trajectory::TraceTree;

/// Explicit provenance of a rollout's reward so heterogeneous reward scales NEVER mix inside GRPO/DPO!
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RewardSource {
    OutcomeSignal,
    PrmMean,
    EvalMetric(String),
}

fn is_reward_eval_metric(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "reward"
            | "correctness"
            | "accuracy"
            | "pass"
            | "passed"
            | "verifier"
            | "verifier_reward"
            | "outcome_reward"
            | "score"
            | "quality"
            | "success"
            | "task_success"
    )
}

#[derive(Debug, Clone)]
pub struct TraceRlView {
    pub trace_id: TraceId,
    pub group_id: String,
    pub generation_id: String,
    pub policy_version: u64,
    /// `true` if signals within this trace spanned multiple distinct non-zero policy checkpoints!
    pub mixed_policy: bool,
    /// Explicit verified reward (`None` if no RL signal or explicit reward EvalScore was logged — NEVER fabricated!).
    pub reward: Option<f64>,
    pub reward_source: Option<RewardSource>,
    pub has_verified_reward: bool,
    /// Explicit verified pass/fail (`None` when not explicitly logged — NEVER guessed from `reward >= 0.5`!).
    pub passed: Option<bool>,
    pub steps: usize,
    pub cost_usd: f64,
    pub kl_divergence: Option<f64>,
    pub has_anomaly: bool,
    pub error_count: usize,
    pub first_dag_head: Option<Hash256>,
    /// Full un-truncated final output text (for real trainer export & contamination checks).
    pub output_preview: String,
    /// Full prompt text for trainer export.
    pub full_prompt_text: String,
    /// All trajectory text (prompts + tool args + tool results + outputs across ALL spans) for contamination checks!
    pub full_trajectory_text: String,
    /// Token-level RLVR training arrays stitched in step order with strict length-alignment checks!
    pub token_ids: Vec<u32>,
    pub sampler_logprobs: Vec<f32>,
    pub ref_logprobs: Vec<f32>,
    pub loss_mask: Vec<u8>,
}

/// Build unified RL trajectory views combining traces, RL signals, and explicit reward Eval scores.
/// - Deduplicates signals by `signal_id` and orders strictly by `(step_index, created_ns)`.
/// - Validates token-array length alignment per signal so offsets NEVER silently shift.
/// - Flags `mixed_policy = true` if a trace spans a mid-rollout weight update.
/// - Only accepts explicit verified RL signals or explicit reward metrics (NEVER latency/cost/toxicity!).
pub fn build_rl_views(
    spans: &[Span],
    scores: &[EvalScore],
    rl_signals: &[RlSignal],
    merkle: &MerkleDagStore,
) -> Vec<TraceRlView> {
    let mut by_trace: HashMap<TraceId, Vec<Span>> = HashMap::new();
    for s in spans {
        by_trace.entry(s.trace_id).or_default().push(s.clone());
    }

    let mut sig_by_trace: HashMap<TraceId, Vec<&RlSignal>> = HashMap::new();
    let mut seen_sig_ids: HashSet<&str> = HashSet::new();
    for sig in rl_signals {
        if !sig.signal_id.is_empty() && !seen_sig_ids.insert(sig.signal_id.as_str()) {
            continue; // Deduplicate retried/replayed signals by signal_id
        }
        sig_by_trace.entry(sig.trace_id).or_default().push(sig);
    }
    for list in sig_by_trace.values_mut() {
        list.sort_by_key(|s| (s.step_index, s.created_ns));
    }

    let mut score_by_trace: HashMap<TraceId, Vec<&EvalScore>> = HashMap::new();
    for sc in scores {
        score_by_trace.entry(sc.trace_id).or_default().push(sc);
    }
    for list in score_by_trace.values_mut() {
        list.sort_by_key(|s| (s.version_ns.max(s.created_ns), s.created_ns));
    }

    let mut views = Vec::with_capacity(by_trace.len());
    for (tid, mut sps) in by_trace {
        sps.sort_by_key(|s| (s.start_ns, s.step_index));
        let first_dag_head = sps.iter().find_map(|s| s.context_dag_head);
        let full_prompt_text = first_dag_head
            .and_then(|h| merkle.reconstruct_messages(h).ok())
            .map(|msgs| {
                msgs.into_iter()
                    .map(|m| m.content)
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();

        // Collect ALL text across EVERY span (prompts, tool args/results, outputs) for leak-proof contamination scanning!
        let mut traj_parts: Vec<String> = Vec::new();
        if !full_prompt_text.is_empty() {
            traj_parts.push(full_prompt_text.clone());
        }
        for s in &sps {
            for m in &s.input_messages {
                if !m.content.is_empty() {
                    traj_parts.push(m.content.clone());
                }
            }
            if !s.tool_args.is_empty() {
                traj_parts.push(s.tool_args.clone());
            } else if let Some(h) = s.tool_args_ref
                && let Ok(b) = merkle.read_blob(h)
                && let Ok(txt) = String::from_utf8(b)
            {
                traj_parts.push(txt);
            }
            if !s.tool_result.is_empty() {
                traj_parts.push(s.tool_result.clone());
            } else if let Some(h) = s.tool_result_ref
                && let Ok(b) = merkle.read_blob(h)
                && let Ok(txt) = String::from_utf8(b)
            {
                traj_parts.push(txt);
            }
            if !s.output_text.is_empty() {
                traj_parts.push(s.output_text.clone());
            } else if let Some(h) = s.output_blob_ref
                && let Ok(b) = merkle.read_blob(h)
                && let Ok(txt) = String::from_utf8(b)
            {
                traj_parts.push(txt);
            }
        }
        let full_trajectory_text = traj_parts.join("\n");

        let group_from_span = sps
            .iter()
            .find(|s| !s.rollout_group_id.is_empty())
            .map(|s| s.rollout_group_id.clone())
            .or_else(|| {
                sps.iter()
                    .find(|s| !s.dataset_item_id.is_empty())
                    .map(|s| s.dataset_item_id.clone())
            })
            .unwrap_or_default();
        let gen_from_span = sps
            .iter()
            .find(|s| !s.generation_id.is_empty())
            .map(|s| s.generation_id.clone())
            .or_else(|| {
                sps.iter()
                    .find(|s| !s.experiment_id.is_empty())
                    .map(|s| s.experiment_id.clone())
            })
            .unwrap_or_default();

        let output_full = sps
            .iter()
            .rev()
            .find_map(|s| {
                if !s.output_text.is_empty() {
                    Some(s.output_text.clone())
                } else {
                    s.output_blob_ref
                        .and_then(|h| merkle.read_blob(h).ok())
                        .and_then(|b| String::from_utf8(b).ok())
                }
            })
            .unwrap_or_default();

        let tree = TraceTree::build(tid, sps);

        let sigs = sig_by_trace.get(&tid).map(|v| v.as_slice()).unwrap_or(&[]);
        let scs = score_by_trace.get(&tid).map(|v| v.as_slice()).unwrap_or(&[]);

        let group_id = sigs
            .iter()
            .rev()
            .find(|s| !s.rollout_group_id.is_empty())
            .map(|s| s.rollout_group_id.clone())
            .unwrap_or(group_from_span);

        let generation_id = sigs
            .iter()
            .rev()
            .find(|s| !s.generation_id.is_empty())
            .map(|s| s.generation_id.clone())
            .unwrap_or(gen_from_span);

        let distinct_policies: HashSet<u64> = sigs
            .iter()
            .map(|s| s.policy_version)
            .filter(|&v| v > 0)
            .collect();
        let mixed_policy = distinct_policies.len() > 1;
        let policy_version = distinct_policies.into_iter().max().unwrap_or(0);

        // Stitch token-level RLVR arrays in strict step order with ZERO padding and ZERO silent gaps!
        // If ANY token-bearing signal has misaligned array lengths OR mixes present/absent logprobs,
        // drop the entire trace's token payload so PPO/GRPO NEVER trains on fabricated 0.0 logprobs or gapped sequences!
        let mut token_ids = Vec::new();
        let mut sampler_logprobs = Vec::new();
        let mut ref_logprobs = Vec::new();
        let mut loss_mask = Vec::new();
        let token_sigs: Vec<&&RlSignal> = sigs.iter().filter(|s| !s.token_ids.is_empty()).collect();
        let any_has_sampler = token_sigs.iter().any(|s| !s.sampler_logprobs.is_empty());
        let any_has_ref = token_sigs.iter().any(|s| !s.ref_logprobs.is_empty());
        let any_has_mask = token_sigs.iter().any(|s| !s.loss_mask.is_empty());

        let mut token_payload_valid = true;
        for s in &token_sigs {
            let n = s.token_ids.len();
            let sampler_ok = if any_has_sampler {
                s.sampler_logprobs.len() == n
            } else {
                s.sampler_logprobs.is_empty()
            };
            let ref_ok = if any_has_ref {
                s.ref_logprobs.len() == n
            } else {
                s.ref_logprobs.is_empty()
            };
            let mask_ok = if any_has_mask {
                s.loss_mask.len() == n
            } else {
                s.loss_mask.is_empty()
            };
            if !sampler_ok || !ref_ok || !mask_ok {
                token_payload_valid = false;
                break;
            }
        }
        if token_payload_valid {
            for s in &token_sigs {
                token_ids.extend_from_slice(&s.token_ids);
                if any_has_sampler {
                    sampler_logprobs.extend_from_slice(&s.sampler_logprobs);
                }
                if any_has_ref {
                    ref_logprobs.extend_from_slice(&s.ref_logprobs);
                }
                if any_has_mask {
                    loss_mask.extend_from_slice(&s.loss_mask);
                }
            }
        }

        // STRICT REWARD INTEGRITY:
        // Only derive reward from explicit verified RL signals OR explicitly named reward EvalScores,
        // tagging EvalScores with their exact metric name so distinct scales (e.g., 0-1 accuracy vs 1-10 quality) NEVER mix!
        let (reward, reward_source) = if let Some(r) =
            sigs.iter().rev().find_map(|s| s.outcome_reward)
        {
            (Some(r), Some(RewardSource::OutcomeSignal))
        } else {
            let prms: Vec<f64> = sigs.iter().filter_map(|s| s.prm_reward).collect();
            if !prms.is_empty() {
                (
                    Some(prms.iter().sum::<f64>() / prms.len() as f64),
                    Some(RewardSource::PrmMean),
                )
            } else if let Some((metric_name, ev)) = scs
                .iter()
                .rev()
                .filter(|s| is_reward_eval_metric(&s.name))
                .find_map(|s| {
                    s.effective_numeric()
                        .map(|v| (s.name.trim().to_ascii_lowercase(), v))
                })
            {
                (Some(ev), Some(RewardSource::EvalMetric(metric_name)))
            } else {
                (None, None)
            }
        };

        let has_verified_reward = reward.is_some();

        // STRICT PASS INTEGRITY: ONLY explicit `verifier_passed` or explicit boolean `EvalScore.value_bool`!
        // NEVER threshold continuous numeric scores (`>= 0.5`) into fake pass/fail!
        let passed = sigs
            .iter()
            .rev()
            .find_map(|s| s.verifier_passed)
            .or_else(|| {
                scs.iter()
                    .rev()
                    .filter(|s| is_reward_eval_metric(&s.name))
                    .find_map(|s| s.value_bool)
            });

        let kls: Vec<f64> = sigs.iter().filter_map(|s| s.kl_divergence()).collect();
        let kl_divergence = if kls.is_empty() {
            None
        } else {
            Some(kls.iter().sum::<f64>() / kls.len() as f64)
        };

        views.push(TraceRlView {
            trace_id: tid,
            group_id,
            generation_id,
            policy_version,
            mixed_policy,
            reward,
            reward_source,
            has_verified_reward,
            passed,
            steps: tree.span_count,
            cost_usd: tree.total_cost_usd,
            kl_divergence,
            has_anomaly: !tree.anomalies.is_empty(),
            error_count: tree.error_count,
            first_dag_head,
            output_preview: output_full,
            full_prompt_text,
            full_trajectory_text,
            token_ids,
            sampler_logprobs,
            ref_logprobs,
            loss_mask,
        });
    }
    views
}

/// Mine DPO/SimPO preference pairs `(chosen, rejected)` strictly from **verified-reward** rollouts:
/// - Excludes unlabelled & mixed-policy traces.
/// - Isolates by `(group_id, generation_id, policy_version, reward_source)` so chosen & rejected
///   share the same policy generation & reward scale!
/// - Rejects mismatched-prompt pairs when Merkle prompt heads differ.
/// - Includes `prompt_text` and emits ALL valid disjoint top-vs-bottom pairs (no arbitrary 4-pair cap!).
pub fn mine_dpo_pairs(views: &[TraceRlView], min_margin: f64) -> Vec<DpoPair> {
    let mut by_key: BTreeMap<(&str, &str, u64, &RewardSource), Vec<&TraceRlView>> = BTreeMap::new();
    for v in views {
        if !v.group_id.is_empty()
            && v.has_verified_reward
            && !v.mixed_policy
            && let Some(ref rsrc) = v.reward_source
        {
            by_key
                .entry((
                    v.group_id.as_str(),
                    v.generation_id.as_str(),
                    v.policy_version,
                    rsrc,
                ))
                .or_default()
                .push(v);
        }
    }

    let mut pairs = Vec::new();
    for ((gid, gen_id, pver, _), mut items) in by_key {
        if items.len() < 2 {
            continue;
        }
        items.sort_by(|a, b| {
            b.reward
                .unwrap_or(f64::NEG_INFINITY)
                .total_cmp(&a.reward.unwrap_or(f64::NEG_INFINITY))
                .then_with(|| b.token_ids.len().cmp(&a.token_ids.len()))
        });

        let max_pairs = items.len() / 2;
        for k in 0..max_pairs {
            let best = items[k];
            let worst = items[items.len() - 1 - k];
            let (Some(rb), Some(rw)) = (best.reward, worst.reward) else {
                continue;
            };
            let margin = rb - rw;
            if margin < min_margin {
                break;
            }
            // STRICT PREFIX INTEGRITY: if prompt hashes exist and DIFFER, skip mismatched prompt pair!
            let shared_prefix_hash = match (best.first_dag_head, worst.first_dag_head) {
                (Some(a), Some(b)) if a == b => Some(a),
                (Some(_), Some(_)) => continue,
                (Some(_), None) | (None, Some(_)) => continue,
                (None, None) => None,
            };
            pairs.push(DpoPair {
                group_id: gid.to_string(),
                generation_id: gen_id.to_string(),
                policy_version: pver,
                shared_prefix_hash,
                prompt_text: best.full_prompt_text.clone(),
                chosen_trace_id: best.trace_id,
                rejected_trace_id: worst.trace_id,
                chosen_reward: rb,
                rejected_reward: rw,
                reward_margin: margin,
                chosen_steps: best.steps,
                rejected_steps: worst.steps,
                chosen_output_preview: best.output_preview.clone(),
                rejected_output_preview: worst.output_preview.clone(),
                chosen_token_ids: best.token_ids.clone(),
                rejected_token_ids: worst.token_ids.clone(),
            });
        }
    }
    pairs.sort_by(|a, b| b.reward_margin.total_cmp(&a.reward_margin));
    pairs
}

/// Mine GRPO rollout groups with group-relative normalized advantages `A_i = (R_i - mean) / std`:
/// - Excludes unlabelled & mixed-policy traces.
/// - Groups strictly by `(group_id, generation_id, policy_version, reward_source)` so neither
///   policy checkpoints nor reward scales ever mix inside the advantage denominator!
pub fn mine_grpo_groups_filtered(
    views: &[TraceRlView],
    min_std: f64,
    min_policy_version: Option<u64>,
) -> Vec<GrpoGroup> {
    let mut by_key: BTreeMap<(&str, &str, u64, &RewardSource), Vec<&TraceRlView>> = BTreeMap::new();
    for v in views {
        if v.group_id.is_empty() || !v.has_verified_reward || v.mixed_policy {
            continue;
        }
        let Some(ref rsrc) = v.reward_source else {
            continue;
        };
        if let Some(min_pv) = min_policy_version
            && v.policy_version < min_pv
        {
            continue;
        }
        by_key
            .entry((
                v.group_id.as_str(),
                v.generation_id.as_str(),
                v.policy_version,
                rsrc,
            ))
            .or_default()
            .push(v);
    }

    let mut groups = Vec::new();
    for ((gid, gen_id, pver, _), items) in by_key {
        if items.len() < 2 {
            continue;
        }
        let prompt_text = items
            .iter()
            .find(|i| !i.full_prompt_text.is_empty())
            .map(|i| i.full_prompt_text.clone())
            .unwrap_or_default();
        let n = items.len() as f64;
        let mean_r = items.iter().filter_map(|i| i.reward).sum::<f64>() / n;
        let var = items
            .iter()
            .filter_map(|i| i.reward)
            .map(|r| (r - mean_r).powi(2))
            .sum::<f64>()
            / n;
        let std_r = var.sqrt();
        if std_r < min_std {
            continue; // Zero-signal group: skipped for GRPO efficiency
        }
        let mut rollouts: Vec<GrpoRollout> = items
            .into_iter()
            .filter_map(|i| {
                let r = i.reward?;
                Some(GrpoRollout {
                    trace_id: i.trace_id,
                    reward: r,
                    advantage: (r - mean_r) / (std_r + 1e-8),
                    steps: i.steps,
                    kl_divergence: i.kl_divergence,
                    output_text: i.output_preview.clone(),
                    token_ids: i.token_ids.clone(),
                    sampler_logprobs: i.sampler_logprobs.clone(),
                    ref_logprobs: i.ref_logprobs.clone(),
                    loss_mask: i.loss_mask.clone(),
                })
            })
            .collect();
        rollouts.sort_by(|a, b| b.advantage.total_cmp(&a.advantage));
        groups.push(GrpoGroup {
            group_id: gid.to_string(),
            generation_id: gen_id.to_string(),
            policy_version: pver,
            prompt_text,
            mean_reward: mean_r,
            std_reward: std_r,
            rollouts,
        });
    }
    groups.sort_by(|a, b| b.std_reward.total_cmp(&a.std_reward));
    groups
}

/// Convenience wrapper for GRPO mining across all policy versions (each policy version normalized independently).
pub fn mine_grpo_groups(views: &[TraceRlView], min_std: f64) -> Vec<GrpoGroup> {
    mine_grpo_groups_filtered(views, min_std, None)
}

/// Rejection-sampling SFT mining: keep ONLY verified high-reward single-policy trajectories without retry-thrashing anomalies.
pub fn mine_clean_sft(
    views: &[TraceRlView],
    min_reward: f64,
    reject_anomalies: bool,
) -> Vec<&TraceRlView> {
    let mut out: Vec<&TraceRlView> = views
        .iter()
        .filter(|v| {
            !v.mixed_policy
                && v.reward.is_some_and(|r| r >= min_reward)
                && (!reject_anomalies || !v.has_anomaly)
        })
        .collect();
    out.sort_by(|a, b| {
        b.reward
            .unwrap_or(f64::NEG_INFINITY)
            .total_cmp(&a.reward.unwrap_or(f64::NEG_INFINITY))
    });
    out
}

#[derive(Debug, Clone)]
pub struct GenerationProgress {
    pub generation_id: String,
    pub parent_generation_id: String,
    pub training_method: String,
    pub traces: usize,
    pub mean_reward: f64,
    pub pass_at_1: f64,
    pub pass_pow_3: f64,
    pub mean_cost_usd: f64,
    pub mean_kl: f64,
    pub error_rate: f64,
}

impl GenerationProgress {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "generation_id".into(),
            JsonValue::String(self.generation_id.clone()),
        );
        m.insert(
            "parent_generation_id".into(),
            JsonValue::String(self.parent_generation_id.clone()),
        );
        m.insert(
            "training_method".into(),
            JsonValue::String(self.training_method.clone()),
        );
        m.insert("traces".into(), JsonValue::Int(self.traces as i64));
        m.insert("mean_reward".into(), JsonValue::Float(self.mean_reward));
        m.insert("pass_at_1".into(), JsonValue::Float(self.pass_at_1));
        m.insert("pass_pow_3".into(), JsonValue::Float(self.pass_pow_3));
        m.insert("mean_cost_usd".into(), JsonValue::Float(self.mean_cost_usd));
        m.insert("mean_kl".into(), JsonValue::Float(self.mean_kl));
        m.insert("error_rate".into(), JsonValue::Float(self.error_rate));
        JsonValue::Object(m)
    }
}

/// Compute recursive self-improvement progression metrics across all policy generations.
pub fn compute_generation_lineage(
    generations: &[PolicyGeneration],
    views: &[TraceRlView],
) -> Vec<GenerationProgress> {
    let meta: HashMap<&str, &PolicyGeneration> = generations
        .iter()
        .map(|g| (g.generation_id.as_str(), g))
        .collect();

    let mut grouped: BTreeMap<String, Vec<&TraceRlView>> = BTreeMap::new();
    for g in generations {
        grouped.entry(g.generation_id.clone()).or_default();
    }
    for v in views {
        if !v.generation_id.is_empty() {
            grouped.entry(v.generation_id.clone()).or_default().push(v);
        }
    }

    let mut out = Vec::new();
    for (gid, items) in grouped {
        let n = items.len();
        let scored_items: Vec<f64> = items.iter().filter_map(|i| i.reward).collect();
        // Item-level unbiased pass@1 and pass^3 grouped by prompt/group_id (never global p^3!)
        let mut by_prompt: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for item in &items {
            if let Some(p) = item.passed {
                let key = if !item.group_id.is_empty() {
                    item.group_id.clone()
                } else {
                    item.trace_id.to_hex()
                };
                let entry = by_prompt.entry(key).or_insert((0, 0));
                entry.0 += 1;
                if p {
                    entry.1 += 1;
                }
            }
        }
        let (pass_at_1, pass_pow_3) = if by_prompt.is_empty() {
            (0.0, 0.0)
        } else {
            let m = by_prompt.len() as f64;
            let p1 = by_prompt
                .values()
                .map(|&(ni, ci)| unbiased_pass_at_k(ni, ci, 1))
                .sum::<f64>()
                / m;
            let p3 = by_prompt
                .values()
                .map(|&(ni, ci)| pass_pow_k(ni, ci, 3))
                .sum::<f64>()
                / m;
            (p1, p3)
        };
        let mean_reward = if !scored_items.is_empty() {
            scored_items.iter().sum::<f64>() / scored_items.len() as f64
        } else {
            0.0
        };
        let mean_cost = if n > 0 {
            items.iter().map(|i| i.cost_usd).sum::<f64>() / n as f64
        } else {
            0.0
        };
        let kls: Vec<f64> = items.iter().filter_map(|i| i.kl_divergence).collect();
        let mean_kl = if kls.is_empty() {
            0.0
        } else {
            kls.iter().sum::<f64>() / kls.len() as f64
        };
        let errs = items.iter().filter(|i| i.error_count > 0).count();
        let gmeta = meta.get(gid.as_str());

        out.push(GenerationProgress {
            generation_id: gid,
            parent_generation_id: gmeta
                .and_then(|g| g.parent_generation_id.clone())
                .unwrap_or_default(),
            training_method: gmeta
                .map(|g| g.training_method.clone())
                .unwrap_or_else(|| "BASELINE".into()),
            traces: n,
            mean_reward,
            pass_at_1,
            pass_pow_3,
            mean_cost_usd: mean_cost,
            mean_kl,
            error_rate: if n > 0 { errs as f64 / n as f64 } else { 0.0 },
        });
    }
    out
}

/// Also compute guardrail safety rate helper across spans.
pub fn guardrail_violation_count(spans: &[Span]) -> usize {
    spans
        .iter()
        .filter(|s| {
            s.kind == crate::model::span::SpanKind::Guardrail && s.status == SpanStatus::Error
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;

    #[test]
    fn test_rl_reward_integrity_no_fabrication_and_policy_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_rl_integrity_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let merkle = MerkleDagStore::open(&dir).unwrap();

        let t_unlabelled = TraceId::new_random();
        let t_g1_a = TraceId::new_random();
        let t_g1_b = TraceId::new_random();
        let t_g2_a = TraceId::new_random();
        let t_g2_b = TraceId::new_random();

        let mk_span = |tid: TraceId, gen_id: &str| Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            rollout_group_id: "prompt_1".into(),
            generation_id: gen_id.into(),
            status: SpanStatus::Ok,
            ..Span::default()
        };
        let spans = vec![
            mk_span(t_unlabelled, "gen_1"),
            mk_span(t_g1_a, "gen_1"),
            mk_span(t_g1_b, "gen_1"),
            mk_span(t_g2_a, "gen_2"),
            mk_span(t_g2_b, "gen_2"),
        ];
        let signals = vec![
            RlSignal {
                trace_id: t_g1_a,
                rollout_group_id: "prompt_1".into(),
                generation_id: "gen_1".into(),
                policy_version: 1,
                outcome_reward: Some(1.0),
                token_ids: vec![101, 202, 303],
                sampler_logprobs: vec![-0.2, -0.3, -0.1],
                loss_mask: vec![0, 1, 1],
                ..RlSignal::default()
            },
            RlSignal {
                trace_id: t_g1_b,
                rollout_group_id: "prompt_1".into(),
                generation_id: "gen_1".into(),
                policy_version: 1,
                outcome_reward: Some(0.0),
                token_ids: vec![101, 404],
                sampler_logprobs: vec![-0.4, -1.2],
                loss_mask: vec![0, 1],
                ..RlSignal::default()
            },
            RlSignal {
                trace_id: t_g2_a,
                rollout_group_id: "prompt_1".into(),
                generation_id: "gen_2".into(),
                policy_version: 2,
                outcome_reward: Some(0.9),
                ..RlSignal::default()
            },
            RlSignal {
                trace_id: t_g2_b,
                rollout_group_id: "prompt_1".into(),
                generation_id: "gen_2".into(),
                policy_version: 2,
                outcome_reward: Some(0.2),
                ..RlSignal::default()
            },
        ];

        let views = build_rl_views(&spans, &[], &signals, &merkle);
        // Unlabelled error-free trace MUST NOT receive a fabricated reward!
        let unlab = views.iter().find(|v| v.trace_id == t_unlabelled).unwrap();
        assert!(!unlab.has_verified_reward);
        assert!(unlab.reward.is_none());

        // GRPO MUST keep gen_1 (policy_version=1) and gen_2 (policy_version=2) in SEPARATE groups!
        let grpo = mine_grpo_groups(&views, 0.05);
        assert_eq!(grpo.len(), 2);
        assert!(grpo.iter().any(|g| g.generation_id == "gen_1" && g.policy_version == 1 && g.rollouts.len() == 2));
        assert!(grpo.iter().any(|g| g.generation_id == "gen_2" && g.policy_version == 2 && g.rollouts.len() == 2));

        // Token-level RLVR arrays preserved end-to-end!
        let g1 = grpo.iter().find(|g| g.policy_version == 1).unwrap();
        assert_eq!(g1.rollouts[0].token_ids, vec![101, 202, 303]);
        assert_eq!(g1.rollouts[0].loss_mask, vec![0, 1, 1]);

        // Staleness filter excludes policy_version < 2
        let fresh = mine_grpo_groups_filtered(&views, 0.05, Some(2));
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].policy_version, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
