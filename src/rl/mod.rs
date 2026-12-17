//! RLVR, Preference Mining (DPO / GRPO / SFT / PRM), and Recursive Self-Improvement Lineage Engine.
//!
//! Strictly enforces **Reward Integrity**: unlabelled traces NEVER receive fabricated heuristic rewards,
//! GRPO groups NEVER mix rollouts from different policy generations/versions, and DPO pairs ONLY
//! claim a shared prompt prefix when Merkle-DAG prefix hashes genuinely match.

pub mod forest_io;

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::eval::stats::{pass_pow_k, unbiased_pass_at_k};
use crate::model::eval::EvalScore;
use crate::model::ids::{Hash256, TraceId};
use crate::model::rl::{DpoPair, GrpoGroup, GrpoRollout, PolicyGeneration, RlSignal};
use crate::model::span::{ChatMessage, Span, SpanStatus};
use crate::storage::merkle_dag::{DagNode, MerkleDagStore, MerkleReadHandle};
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
    /// Maximal (leaf) Merkle-DAG context head(s) across all spans of the trace, used by the
    /// rollout forest so multi-turn rollouts are scored at their final turn(s) rather than
    /// collapsed onto `first_dag_head`.
    pub leaf_dag_heads: Vec<Hash256>,
    /// Set when the Merkle-DAG walk that resolves `leaf_dag_heads` failed for this trace (for
    /// example a cycle or an unreadable DAG node). `leaf_dag_heads` is then empty, and
    /// [`forest_io::compute_rollout_forest_from_views`] returns this error for the trace instead
    /// of scoring it at `first_dag_head`, the same as the spans path.
    pub leaf_dag_heads_error: Option<String>,
    /// `true` if any span's `context_dag_head` could not be reconstructed from the Merkle store.
    /// Contamination gates treat such traces as fail-closed (excluded/flagged).
    pub prompt_unreadable: bool,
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

/// Token-level RLVR arrays of one trace, stitched across all of its RL signals in step order.
#[derive(Debug, Clone, Default)]
pub struct StitchedSignalTokens {
    pub token_ids: Vec<u32>,
    pub sampler_logprobs: Vec<f32>,
    pub ref_logprobs: Vec<f32>,
    pub loss_mask: Vec<u8>,
    /// `false` when at least one token-bearing signal has misaligned or partially present
    /// sidecar arrays; the arrays are then left empty rather than silently shifted.
    pub payload_valid: bool,
}

/// Policy / grouping identity and reward resolved from all RL signals of one trace.
#[derive(Debug, Clone)]
pub struct TraceSignalSummary {
    pub group_id: String,
    pub generation_id: String,
    pub policy_version: u64,
    pub mixed_policy: bool,
    pub tokens: StitchedSignalTokens,
    /// Signal-derived reward (`outcome_reward`, else mean `prm_reward`).
    pub reward: Option<(f64, RewardSource)>,
    /// Last explicit `verifier_passed` across the signals.
    pub verifier_passed: Option<bool>,
}

/// Group RL signals per trace: deduplicate by `(trace_id, signal_id)` and order each trace's
/// signals by `(step_index, created_ns)` numerically.
///
/// Every consumer that assembles a rollout from signals (trainer views, DLPack export, forest)
/// should use this so step order never depends on string-sorted LSM keys.
pub fn order_signals_by_trace(rl_signals: &[RlSignal]) -> HashMap<TraceId, Vec<&RlSignal>> {
    let mut sig_by_trace: HashMap<TraceId, Vec<&RlSignal>> = HashMap::new();
    let mut seen_sig_ids: HashSet<(TraceId, &str)> = HashSet::new();
    for sig in rl_signals {
        if !sig.signal_id.is_empty()
            && !seen_sig_ids.insert((sig.trace_id, sig.signal_id.as_str()))
        {
            continue; // Deduplicate retried/replayed signals by signal_id
        }
        sig_by_trace.entry(sig.trace_id).or_default().push(sig);
    }
    for list in sig_by_trace.values_mut() {
        list.sort_by_key(|s| (s.step_index, s.created_ns));
    }
    sig_by_trace
}

/// Stitch token-level RLVR arrays in strict step order with ZERO padding and ZERO silent gaps.
fn stitch_signal_tokens(sigs: &[&RlSignal]) -> StitchedSignalTokens {
    let token_sigs: Vec<&&RlSignal> = sigs.iter().filter(|s| !s.token_ids.is_empty()).collect();
    let any_has_sampler = token_sigs.iter().any(|s| !s.sampler_logprobs.is_empty());
    let any_has_ref = token_sigs.iter().any(|s| !s.ref_logprobs.is_empty());
    let any_has_mask = token_sigs.iter().any(|s| !s.loss_mask.is_empty());

    let mut out = StitchedSignalTokens {
        payload_valid: true,
        ..Default::default()
    };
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
            out.payload_valid = false;
            return out;
        }
    }
    for s in &token_sigs {
        out.token_ids.extend_from_slice(&s.token_ids);
        if any_has_sampler {
            out.sampler_logprobs.extend_from_slice(&s.sampler_logprobs);
        }
        if any_has_ref {
            out.ref_logprobs.extend_from_slice(&s.ref_logprobs);
        }
        if any_has_mask {
            out.loss_mask.extend_from_slice(&s.loss_mask);
        }
    }
    out
}

/// Resolve group / generation / policy checkpoint, stitched tokens and signal reward for one
/// trace from its step-ordered, deduplicated signals (see [`order_signals_by_trace`]).
pub fn summarize_trace_signals(sigs: &[&RlSignal]) -> TraceSignalSummary {
    let group_id = sigs
        .iter()
        .rev()
        .find(|s| !s.rollout_group_id.is_empty())
        .map(|s| s.rollout_group_id.clone())
        .unwrap_or_default();
    let generation_id = sigs
        .iter()
        .rev()
        .find(|s| !s.generation_id.is_empty())
        .map(|s| s.generation_id.clone())
        .unwrap_or_default();
    let distinct_policies: HashSet<u64> = sigs
        .iter()
        .map(|s| s.policy_version)
        .filter(|&v| v > 0)
        .collect();
    let mixed_policy = distinct_policies.len() > 1;
    let policy_version = distinct_policies.into_iter().max().unwrap_or(0);

    let reward = if let Some(r) = sigs.iter().rev().find_map(|s| s.outcome_reward) {
        Some((r, RewardSource::OutcomeSignal))
    } else {
        let prms: Vec<f64> = sigs.iter().filter_map(|s| s.prm_reward).collect();
        if prms.is_empty() {
            None
        } else {
            Some((
                prms.iter().sum::<f64>() / prms.len() as f64,
                RewardSource::PrmMean,
            ))
        }
    };

    TraceSignalSummary {
        group_id,
        generation_id,
        policy_version,
        mixed_policy,
        tokens: stitch_signal_tokens(sigs),
        reward,
        verifier_passed: sigs.iter().rev().find_map(|s| s.verifier_passed),
    }
}

/// Resolve the terminal (maximal/leaf) Merkle-DAG prompt head(s) for a trace from its spans,
/// using ONLY DAG node headers (zero payload chunk decompression).
///
/// - For a single-span trace or a trace whose spans all share one head, returns that head with
///   zero DAG lookups.
/// - For a linear multi-turn trace (`[Q]` -> `[Q, left]` -> ...), every earlier span's head is a
///   strict ancestor of the final span's head, so only the deepest/final leaf head is returned.
/// - For a branching trace whose span heads do not nest (for example, parallel sub-agents logged
///   under one trace), every maximal leaf head is returned in `(start_ns, step_index)` order so
///   the trace's reward is attached at each leaf branch rather than collapsing onto the first
///   span's prompt.
pub fn resolve_trace_forest_heads(
    spans: &[&Span],
    merkle: &MerkleReadHandle,
) -> Result<Vec<Hash256>> {
    let mut distinct: Vec<Hash256> = Vec::new();
    let mut seen: HashSet<Hash256> = HashSet::new();
    for s in spans {
        if let Some(h) = s.context_dag_head
            && seen.insert(h)
        {
            distinct.push(h);
        }
    }
    if distinct.len() <= 1 {
        return Ok(distinct);
    }

    let mut subsumed: HashSet<Hash256> = HashSet::new();
    for &head in &distinct {
        let mut walk_seen: HashSet<Hash256> = HashSet::new();
        walk_seen.insert(head);
        let mut curr = match merkle.resolve_dag_node(head)? {
            Some(node) => node.parent_hash,
            None => continue,
        };
        let mut guard = 0usize;
        while let Some(h) = curr {
            if !walk_seen.insert(h) {
                return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
            }
            guard += 1;
            if guard > 100_000 {
                return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
            }
            if seen.contains(&h) {
                subsumed.insert(h);
            }
            curr = match merkle.resolve_dag_node(h)? {
                Some(node) => node.parent_hash,
                None => break,
            };
        }
    }

    Ok(distinct
        .into_iter()
        .filter(|h| !subsumed.contains(h))
        .collect())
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

    let sig_by_trace = order_signals_by_trace(rl_signals);

    let mut score_by_trace: HashMap<TraceId, Vec<&EvalScore>> = HashMap::new();
    for sc in scores {
        score_by_trace.entry(sc.trace_id).or_default().push(sc);
    }
    for list in score_by_trace.values_mut() {
        list.sort_by_key(|s| (s.version_ns.max(s.created_ns), s.created_ns));
    }

    let merkle_handle = merkle.read_handle();
    let mut views = Vec::with_capacity(by_trace.len());
    for (tid, mut sps) in by_trace {
        sps.sort_by_key(|s| (s.start_ns, s.step_index));
        let prompt = sps
            .iter()
            .find(|s| s.context_dag_head.is_some() || !s.input_messages.is_empty());
        let first_dag_head = prompt.and_then(|s| {
            s.context_dag_head
                .or_else(|| DagNode::inline_head(&s.input_messages))
        });
        let sps_refs: Vec<&Span> = sps.iter().collect();
        // A failed DAG walk is recorded, not papered over with `first_dag_head`: the rollout
        // forest views path then fails for this trace like the spans path does (`TRA-331`).
        let (leaf_dag_heads, leaf_dag_heads_error) =
            match resolve_trace_forest_heads(&sps_refs, &merkle_handle) {
                Ok(heads) => (heads, None),
                Err(e) => (Vec::new(), Some(e.to_string())),
            };
        let mut prompt_unreadable = false;
        let full_prompt_text = if let Some(s) = prompt
            && !s.input_messages.is_empty()
        {
            s.input_messages
                .iter()
                .map(|m| m.content.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            match first_dag_head {
                Some(h) => match merkle.reconstruct_messages(h) {
                    Ok(msgs) => msgs
                        .into_iter()
                        .map(|m| m.content)
                        .collect::<Vec<_>>()
                        .join("\n"),
                    Err(_) => {
                        prompt_unreadable = true;
                        String::new()
                    }
                },
                None => String::new(),
            }
        };

        // Collect ALL text across EVERY span (prompts from every distinct context_dag_head,
        // inline input_messages, tool args/results, outputs) for leak-proof contamination scanning.
        let mut traj_parts: Vec<String> = Vec::new();
        if !full_prompt_text.is_empty() && prompt.is_some_and(|s| s.input_messages.is_empty()) {
            traj_parts.push(full_prompt_text.clone());
        }
        let mut seen_dag_heads: HashSet<Hash256> = HashSet::new();
        let mut seen_chunk_hashes: HashSet<Hash256> = HashSet::new();
        if let Some(h) = first_dag_head {
            seen_dag_heads.insert(h);
            if let Ok(chain) = merkle.node_chain(h) {
                for node in chain {
                    seen_chunk_hashes.insert(node.chunk_hash);
                }
            }
        }
        for s in &sps {
            if let Some(h) = s.context_dag_head
                && seen_dag_heads.insert(h)
            {
                match merkle.node_chain(h) {
                    Ok(chain) => {
                        let new_chunks: Vec<Hash256> = chain
                            .into_iter()
                            .filter_map(|n| seen_chunk_hashes.insert(n.chunk_hash).then_some(n.chunk_hash))
                            .collect();
                        if !new_chunks.is_empty() {
                            match merkle.read_blobs_batch(&new_chunks) {
                                Ok(blobs) => {
                                    for bytes in blobs {
                                        let Ok(txt) = std::str::from_utf8(&bytes) else {
                                            prompt_unreadable = true;
                                            continue;
                                        };
                                        let Ok(val) = json::parse(txt) else {
                                            prompt_unreadable = true;
                                            continue;
                                        };
                                        if let Some(m) = ChatMessage::from_json(&val)
                                            && !m.content.is_empty()
                                        {
                                            traj_parts.push(m.content);
                                        }
                                    }
                                }
                                Err(_) => {
                                    prompt_unreadable = true;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        prompt_unreadable = true;
                    }
                }
            }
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

        let summary = summarize_trace_signals(sigs);
        let group_id = if summary.group_id.is_empty() {
            group_from_span
        } else {
            summary.group_id.clone()
        };
        let generation_id = if summary.generation_id.is_empty() {
            gen_from_span
        } else {
            summary.generation_id.clone()
        };
        let mixed_policy = summary.mixed_policy;
        let policy_version = summary.policy_version;

        // Token-level RLVR arrays are stitched in strict step order; a misaligned signal drops the
        // whole trace's token payload so PPO/GRPO NEVER trains on fabricated logprobs or gaps.
        let StitchedSignalTokens {
            token_ids,
            sampler_logprobs,
            ref_logprobs,
            loss_mask,
            ..
        } = summary.tokens;

        // STRICT REWARD INTEGRITY:
        // Only derive reward from explicit verified RL signals OR explicitly named reward EvalScores,
        // tagging EvalScores with their exact metric name so distinct scales (e.g., 0-1 accuracy vs 1-10 quality) NEVER mix!
        let (reward, reward_source) = if let Some((r, src)) = summary.reward {
            (Some(r), Some(src))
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
            leaf_dag_heads,
            leaf_dag_heads_error,
            prompt_unreadable,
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

/// Default uncached input token price (`$3.00 / 1M` tokens).
pub const DEFAULT_UNCACHED_USD_PER_1M: f64 = 3.0;
/// Default cached KV-prefix input token price (`$0.30 / 1M` tokens, 90% prompt-cache discount).
pub const DEFAULT_CACHED_USD_PER_1M: f64 = 0.30;

/// Fleet-wide RadixAttention / KV-cache prefix reuse telemetry computed strictly from
/// 77-byte `DagNode` metadata (ZERO payload decompression!).
#[derive(Debug, Clone, PartialEq)]
pub struct FleetKvCacheTelemetry {
    /// Total logical prompt/context tokens across all rollouts (`sum_u N(u) * approx_tokens(u)`).
    pub total_logical_tokens: u64,
    /// Unique prefix tokens that must be prefilled once (`sum_u approx_tokens(u)`).
    pub unique_prefix_tokens: u64,
    /// Shared prefix tokens served from KV-cache across rollouts (`sum_u (N(u) - 1) * approx_tokens(u)`).
    pub shared_prefix_tokens: u64,
    /// Exact fleet KV-cache hit ratio (`shared_prefix_tokens / total_logical_tokens` in `[0.0, 1.0]`).
    pub cache_hit_ratio: f64,
    /// Configured uncached input price (`$/1M` tokens).
    pub uncached_usd_per_1m: f64,
    /// Configured cached KV-prefix price (`$/1M` tokens).
    pub cached_usd_per_1m: f64,
    /// Baseline cost with zero prefix caching (`USD`).
    pub uncached_cost_usd: f64,
    /// Actual cost with fleet prefix caching (`USD`).
    pub cached_cost_usd: f64,
    /// Estimated dollar savings from cross-rollout KV-cache reuse (`USD`).
    pub estimated_savings_usd: f64,
}

impl FleetKvCacheTelemetry {
    fn from_tokens(
        total_logical_tokens: u64,
        unique_prefix_tokens: u64,
        shared_prefix_tokens: u64,
        uncached_usd_per_1m: f64,
        cached_usd_per_1m: f64,
    ) -> Self {
        let uncached_rate = if uncached_usd_per_1m.is_finite() {
            uncached_usd_per_1m.max(0.0)
        } else {
            0.0
        };
        let cached_rate = if cached_usd_per_1m.is_finite() {
            cached_usd_per_1m.max(0.0)
        } else {
            0.0
        };
        let cache_hit_ratio = if total_logical_tokens > 0 {
            (shared_prefix_tokens as f64) / (total_logical_tokens as f64)
        } else {
            0.0
        };
        let uncached_cost_usd = (total_logical_tokens as f64 / 1_000_000.0) * uncached_rate;
        let cached_cost_usd = (unique_prefix_tokens as f64 / 1_000_000.0) * uncached_rate
            + (shared_prefix_tokens as f64 / 1_000_000.0) * cached_rate;
        let estimated_savings_usd =
            (shared_prefix_tokens as f64 / 1_000_000.0) * (uncached_rate - cached_rate).max(0.0);
        Self {
            total_logical_tokens,
            unique_prefix_tokens,
            shared_prefix_tokens,
            cache_hit_ratio,
            uncached_usd_per_1m: uncached_rate,
            cached_usd_per_1m: cached_rate,
            uncached_cost_usd,
            cached_cost_usd,
            estimated_savings_usd,
        }
    }

    /// Re-evaluate estimated dollar savings at any custom `$/1M` uncached-vs-cached pricing tier in O(1).
    pub fn estimated_savings_usd_at(&self, uncached_usd_per_1m: f64, cached_usd_per_1m: f64) -> f64 {
        let u = if uncached_usd_per_1m.is_finite() {
            uncached_usd_per_1m.max(0.0)
        } else {
            0.0
        };
        let c = if cached_usd_per_1m.is_finite() {
            cached_usd_per_1m.max(0.0)
        } else {
            0.0
        };
        (self.shared_prefix_tokens as f64 / 1_000_000.0) * (u - c).max(0.0)
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "total_logical_tokens".into(),
            JsonValue::Int(self.total_logical_tokens as i64),
        );
        m.insert(
            "unique_prefix_tokens".into(),
            JsonValue::Int(self.unique_prefix_tokens as i64),
        );
        m.insert(
            "shared_prefix_tokens".into(),
            JsonValue::Int(self.shared_prefix_tokens as i64),
        );
        m.insert(
            "cache_hit_ratio".into(),
            JsonValue::Float(self.cache_hit_ratio),
        );
        m.insert(
            "uncached_usd_per_1m".into(),
            JsonValue::Float(self.uncached_usd_per_1m),
        );
        m.insert(
            "cached_usd_per_1m".into(),
            JsonValue::Float(self.cached_usd_per_1m),
        );
        m.insert(
            "uncached_cost_usd".into(),
            JsonValue::Float(self.uncached_cost_usd),
        );
        m.insert(
            "cached_cost_usd".into(),
            JsonValue::Float(self.cached_cost_usd),
        );
        m.insert(
            "estimated_savings_usd".into(),
            JsonValue::Float(self.estimated_savings_usd),
        );
        JsonValue::Object(m)
    }
}

/// One node in the fleet-wide Merkle-DAG rollout radix forest with exact bottom-up
/// Bellman prefix value `V(u)`, reward variance `Var(u)`, counterfactual step advantage
/// `ΔV(u) = V(u) - V(parent(u))`, and branching divergence metrics.
#[derive(Debug, Clone)]
pub struct RolloutForestNode {
    pub node_hash: Hash256,
    pub parent_hash: Option<Hash256>,
    pub chunk_hash: Hash256,
    pub root_hash: Hash256,
    /// 1-based step depth along the Merkle prefix chain.
    pub depth: u32,
    /// Approximate token count of THIS step's message (`DagNode::approx_tokens`).
    pub approx_tokens: u32,
    /// Cumulative prefix tokens from root through this node.
    pub prefix_tokens: u64,
    /// Number of fleet rollouts traversing this prefix node (`N(u)`).
    pub rollout_count: usize,
    /// Number of fleet rollouts terminating directly at this node.
    pub terminal_rollout_count: usize,
    /// Rollout count of `parent(u)` (`N(parent(u))`), or `rollout_count` for roots.
    pub parent_rollout_count: usize,
    /// Deterministic sorted list of child prefix node hashes.
    pub children: Vec<Hash256>,
    /// Exact bottom-up Bellman prefix value `V(u) = E[reward | subtree(u)]`.
    pub value: f64,
    /// Parent's Bellman prefix value `V(parent(u))` (`None` for root nodes).
    pub parent_value: Option<f64>,
    /// Exact counterfactual step advantage `ΔV(u) = V(u) - V(parent(u))` (`0.0` for roots).
    pub delta_v: f64,
    /// Exact population reward variance across all rollouts in `subtree(u)`: `Var(u)`.
    pub reward_variance: f64,
    /// Minimum rollout reward in `subtree(u)`.
    pub min_reward: f64,
    /// Maximum rollout reward in `subtree(u)`.
    pub max_reward: f64,
    /// Step-level branching divergence score: `|ΔV(u)| * sqrt(N(u) / N(parent(u)))`,
    /// equal to the RMS contribution of step `u` to parent between-branch variance.
    /// Zero for roots and unbranched linear steps; maximized at high-impact decision forks.
    pub divergence_score: f64,
    /// Exact Law-of-Total-Variance between-branch variance at this node (`Var_between(u)`):
    /// `sum_c (N(c)/N(u)) * (V(c) - V(u))^2 + (N_term/N(u)) * (V_term - V(u))^2`.
    /// Strictly `> 0` iff this node is a decision fork whose branches diverge in expected reward.
    pub fork_between_variance: f64,
    /// Deterministic representative trace ID from `subtree(u)`.
    pub sample_trace_id: TraceId,
}

impl RolloutForestNode {
    /// Population reward standard deviation `sqrt(Var(u))`.
    #[inline]
    pub fn reward_std(&self) -> f64 {
        self.reward_variance.max(0.0).sqrt()
    }

    /// `true` if rollouts branch at this node (`>= 2` children, or child continuation + early termination).
    #[inline]
    pub fn is_fork_point(&self) -> bool {
        self.children.len() > 1 || (!self.children.is_empty() && self.terminal_rollout_count > 0)
    }

    /// Shared KV-cache prefix tokens contributed by this node across the fleet: `(N(u) - 1) * approx_tokens`.
    #[inline]
    pub fn shared_prefix_tokens(&self) -> u64 {
        (self.rollout_count.saturating_sub(1) as u64).saturating_mul(self.approx_tokens as u64)
    }

    /// Serialize this forest node as a SQL-ready JSON row map (zero decompression).
    pub fn to_json_row(&self, kv_cache: &FleetKvCacheTelemetry) -> BTreeMap<String, JsonValue> {
        let mut m = BTreeMap::new();
        m.insert("node_hash".into(), JsonValue::String(self.node_hash.to_hex()));
        m.insert(
            "parent_hash".into(),
            self.parent_hash
                .map(|h| JsonValue::String(h.to_hex()))
                .unwrap_or(JsonValue::Null),
        );
        m.insert(
            "chunk_hash".into(),
            JsonValue::String(self.chunk_hash.to_hex()),
        );
        m.insert("root_hash".into(), JsonValue::String(self.root_hash.to_hex()));
        m.insert("depth".into(), JsonValue::Int(self.depth as i64));
        m.insert(
            "approx_tokens".into(),
            JsonValue::Int(self.approx_tokens as i64),
        );
        m.insert(
            "prefix_tokens".into(),
            JsonValue::Int(self.prefix_tokens as i64),
        );
        m.insert(
            "rollout_count".into(),
            JsonValue::Int(self.rollout_count as i64),
        );
        m.insert(
            "terminal_rollout_count".into(),
            JsonValue::Int(self.terminal_rollout_count as i64),
        );
        m.insert(
            "child_count".into(),
            JsonValue::Int(self.children.len() as i64),
        );
        m.insert("value".into(), JsonValue::Float(self.value));
        m.insert(
            "parent_value".into(),
            self.parent_value
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        );
        m.insert("delta_v".into(), JsonValue::Float(self.delta_v));
        m.insert("abs_delta_v".into(), JsonValue::Float(self.delta_v.abs()));
        m.insert(
            "reward_variance".into(),
            JsonValue::Float(self.reward_variance),
        );
        m.insert("reward_std".into(), JsonValue::Float(self.reward_std()));
        m.insert("min_reward".into(), JsonValue::Float(self.min_reward));
        m.insert("max_reward".into(), JsonValue::Float(self.max_reward));
        m.insert(
            "divergence_score".into(),
            JsonValue::Float(self.divergence_score),
        );
        m.insert(
            "fork_between_variance".into(),
            JsonValue::Float(self.fork_between_variance),
        );
        m.insert(
            "is_fork_point".into(),
            JsonValue::Bool(self.is_fork_point()),
        );
        m.insert(
            "shared_prefix_tokens".into(),
            JsonValue::Int(self.shared_prefix_tokens() as i64),
        );
        m.insert(
            "sample_trace_id".into(),
            JsonValue::String(self.sample_trace_id.to_hex()),
        );
        m.insert(
            "fleet_cache_hit_ratio".into(),
            JsonValue::Float(kv_cache.cache_hit_ratio),
        );
        m.insert(
            "fleet_estimated_savings_usd".into(),
            JsonValue::Float(kv_cache.estimated_savings_usd),
        );
        m
    }
}

/// Numerically stable Welford / Chan parallel mean & variance accumulator for exact
/// bottom-up Bellman tree merges without catastrophic cancellation.
#[derive(Debug, Clone, Copy)]
struct ChanStats {
    n: usize,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
    min_trace_id: TraceId,
}

impl ChanStats {
    fn empty() -> Self {
        Self {
            n: 0,
            mean: 0.0,
            m2: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            min_trace_id: TraceId([0xFF; 16]),
        }
    }

    fn single(reward: f64, trace_id: TraceId) -> Self {
        Self {
            n: 1,
            mean: reward,
            m2: 0.0,
            min: reward,
            max: reward,
            min_trace_id: trace_id,
        }
    }

    fn push(&mut self, reward: f64, trace_id: TraceId) {
        self.n += 1;
        let delta = reward - self.mean;
        self.mean += delta / (self.n as f64);
        let delta2 = reward - self.mean;
        self.m2 += delta * delta2;
        if reward < self.min {
            self.min = reward;
        }
        if reward > self.max {
            self.max = reward;
        }
        if trace_id < self.min_trace_id {
            self.min_trace_id = trace_id;
        }
    }

    fn merge(&mut self, other: &Self) {
        if other.n == 0 {
            return;
        }
        if self.n == 0 {
            *self = *other;
            return;
        }
        let na = self.n as f64;
        let nb = other.n as f64;
        let total = na + nb;
        let delta = other.mean - self.mean;
        self.mean += delta * (nb / total);
        self.m2 += other.m2 + delta * delta * (na * nb / total);
        self.n += other.n;
        if other.min < self.min {
            self.min = other.min;
        }
        if other.max > self.max {
            self.max = other.max;
        }
        if other.min_trace_id < self.min_trace_id {
            self.min_trace_id = other.min_trace_id;
        }
    }

    #[inline]
    fn variance(&self) -> f64 {
        if self.n == 0 {
            0.0
        } else {
            (self.m2 / (self.n as f64)).max(0.0)
        }
    }
}

/// Zero-decompression fleet-wide Merkle-DAG rollout radix forest & step-level counterfactual
/// credit assignment engine (GRPO / MCTS / SWE-bench / Tree-of-Thought).
///
/// Built purely from `(trace_id, context_dag_head, reward)` triples and 77-byte `DagNode`
/// pointers WITHOUT reading or decompressing a single byte of prompt/response payload text.
/// Only the top-K highest-divergence decision steps are selectively hydrated on demand via
/// `ZDF2` 64 KiB seekable frames.
#[derive(Debug, Clone)]
pub struct MerkleRolloutForest {
    pub rollout_count: usize,
    pub root_hashes: Vec<Hash256>,
    pub nodes: HashMap<Hash256, RolloutForestNode>,
    pub fleet_mean_reward: f64,
    pub fleet_reward_variance: f64,
    pub kv_cache: FleetKvCacheTelemetry,
}

impl MerkleRolloutForest {
    /// Construct the exact fleet rollout radix forest using default KV-cache pricing
    /// (`$3.00 / 1M` uncached vs `$0.30 / 1M` cached) with ZERO payload decompression.
    pub fn build(
        rollouts: &[(TraceId, Hash256, f64)],
        merkle: &MerkleReadHandle,
    ) -> Result<Self> {
        Self::build_with_pricing(
            rollouts,
            merkle,
            DEFAULT_UNCACHED_USD_PER_1M,
            DEFAULT_CACHED_USD_PER_1M,
        )
    }

    /// Construct the exact fleet rollout radix forest with configurable `$/1M` uncached-vs-cached
    /// token pricing and ZERO payload decompression.
    ///
    /// Non-finite rewards (`NaN`, `±Inf`) are skipped to preserve strict reward integrity.
    pub fn build_with_pricing(
        rollouts: &[(TraceId, Hash256, f64)],
        merkle: &MerkleReadHandle,
        uncached_usd_per_1m: f64,
        cached_usd_per_1m: f64,
    ) -> Result<Self> {
        let mut loaded_nodes: HashMap<Hash256, DagNode> = HashMap::new();
        let mut children_map: HashMap<Hash256, Vec<Hash256>> = HashMap::new();
        let mut root_set: HashSet<Hash256> = HashSet::new();
        let mut terminal_stats: HashMap<Hash256, ChanStats> = HashMap::new();
        let mut valid_rollouts = 0usize;

        let mut walk: Vec<DagNode> = Vec::new();
        let mut walk_seen: HashSet<Hash256> = HashSet::new();

        for &(trace_id, head, reward) in rollouts {
            if !reward.is_finite() {
                continue;
            }
            if !loaded_nodes.contains_key(&head) {
                walk.clear();
                walk_seen.clear();
                let mut curr = Some(head);
                let mut guard = 0usize;
                while let Some(h) = curr {
                    if loaded_nodes.contains_key(&h) {
                        break;
                    }
                    if !walk_seen.insert(h) {
                        return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
                    }
                    guard += 1;
                    if guard > 100_000 {
                        return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
                    }
                    let Some(node) = merkle.resolve_dag_node(h)? else {
                        return Err(DbError::NotFound(format!("DAG node {}", h.to_hex())));
                    };
                    curr = node.parent_hash;
                    walk.push(node);
                }
                for node in walk.drain(..) {
                    if let Some(p) = node.parent_hash {
                        children_map.entry(p).or_default().push(node.node_hash);
                    } else {
                        root_set.insert(node.node_hash);
                    }
                    loaded_nodes.insert(node.node_hash, node);
                }
            }

            valid_rollouts += 1;
            terminal_stats
                .entry(head)
                .and_modify(|st| st.push(reward, trace_id))
                .or_insert_with(|| ChanStats::single(reward, trace_id));
        }

        if valid_rollouts == 0 {
            return Ok(Self {
                rollout_count: 0,
                root_hashes: Vec::new(),
                nodes: HashMap::new(),
                fleet_mean_reward: 0.0,
                fleet_reward_variance: 0.0,
                kv_cache: FleetKvCacheTelemetry::from_tokens(
                    0,
                    0,
                    0,
                    uncached_usd_per_1m,
                    cached_usd_per_1m,
                ),
            });
        }

        // Deterministic BFS topological order from roots -> leaves.
        let mut root_hashes: Vec<Hash256> = root_set.into_iter().collect();
        root_hashes.sort_unstable();
        for kids in children_map.values_mut() {
            kids.sort_unstable();
        }

        let mut bfs_order: Vec<Hash256> = Vec::with_capacity(loaded_nodes.len());
        let mut root_of: HashMap<Hash256, Hash256> = HashMap::with_capacity(loaded_nodes.len());
        let mut depth_of: HashMap<Hash256, u32> = HashMap::with_capacity(loaded_nodes.len());
        let mut prefix_tokens_of: HashMap<Hash256, u64> = HashMap::with_capacity(loaded_nodes.len());

        for &r in &root_hashes {
            let dn = loaded_nodes[&r];
            bfs_order.push(r);
            root_of.insert(r, r);
            depth_of.insert(r, 1);
            prefix_tokens_of.insert(r, dn.approx_tokens as u64);
        }

        let mut cursor = 0usize;
        while cursor < bfs_order.len() {
            let u = bfs_order[cursor];
            cursor += 1;
            let u_root = root_of[&u];
            let u_depth = depth_of[&u];
            let u_ptok = prefix_tokens_of[&u];
            if let Some(kids) = children_map.get(&u) {
                for &c in kids {
                    let cdn = loaded_nodes[&c];
                    bfs_order.push(c);
                    root_of.insert(c, u_root);
                    depth_of.insert(c, u_depth.saturating_add(1));
                    prefix_tokens_of.insert(c, u_ptok.saturating_add(cdn.approx_tokens as u64));
                }
            }
        }

        // Exact bottom-up Bellman propagation: leaves -> roots via Chan's parallel variance merge.
        let mut sub_stats: HashMap<Hash256, ChanStats> = HashMap::with_capacity(loaded_nodes.len());
        let mut fork_between_var: HashMap<Hash256, f64> =
            HashMap::with_capacity(loaded_nodes.len());

        for &u in bfs_order.iter().rev() {
            let mut acc = terminal_stats
                .get(&u)
                .copied()
                .unwrap_or_else(ChanStats::empty);
            let kids = children_map.get(&u).map(|v| v.as_slice()).unwrap_or(&[]);
            for &c in kids {
                if let Some(cs) = sub_stats.get(&c) {
                    acc.merge(cs);
                }
            }

            let mut between = 0.0f64;
            if acc.n > 0 && !kids.is_empty() {
                let n_u = acc.n as f64;
                for &c in kids {
                    if let Some(cs) = sub_stats.get(&c)
                        && cs.n > 0
                    {
                        let dv = cs.mean - acc.mean;
                        between += (cs.n as f64 / n_u) * dv * dv;
                    }
                }
                if let Some(ts) = terminal_stats.get(&u)
                    && ts.n > 0
                {
                    let dv = ts.mean - acc.mean;
                    between += (ts.n as f64 / n_u) * dv * dv;
                }
            }

            sub_stats.insert(u, acc);
            fork_between_var.insert(u, between.max(0.0));
        }

        let mut fleet_acc = ChanStats::empty();
        for &r in &root_hashes {
            if let Some(rs) = sub_stats.get(&r) {
                fleet_acc.merge(rs);
            }
        }

        let mut total_logical_tokens = 0u64;
        let mut unique_prefix_tokens = 0u64;
        let mut shared_prefix_tokens = 0u64;
        let mut nodes: HashMap<Hash256, RolloutForestNode> =
            HashMap::with_capacity(loaded_nodes.len());

        for &u in &bfs_order {
            let dn = loaded_nodes[&u];
            let st = sub_stats[&u];
            let term_n = terminal_stats.get(&u).map(|t| t.n).unwrap_or(0);
            let (parent_value, parent_rollout_count, delta_v, divergence_score) =
                if let Some(p) = dn.parent_hash
                    && let Some(pst) = sub_stats.get(&p)
                {
                    let dv = st.mean - pst.mean;
                    let branch_frac = if pst.n > 0 {
                        (st.n as f64) / (pst.n as f64)
                    } else {
                        0.0
                    };
                    let div_score = dv.abs() * branch_frac.sqrt();
                    (Some(pst.mean), pst.n, dv, div_score)
                } else {
                    (None, st.n, 0.0, 0.0)
                };

            let tok = dn.approx_tokens as u64;
            total_logical_tokens =
                total_logical_tokens.saturating_add((st.n as u64).saturating_mul(tok));
            unique_prefix_tokens = unique_prefix_tokens.saturating_add(tok);
            shared_prefix_tokens = shared_prefix_tokens
                .saturating_add((st.n.saturating_sub(1) as u64).saturating_mul(tok));

            nodes.insert(
                u,
                RolloutForestNode {
                    node_hash: u,
                    parent_hash: dn.parent_hash,
                    chunk_hash: dn.chunk_hash,
                    root_hash: root_of[&u],
                    depth: depth_of[&u],
                    approx_tokens: dn.approx_tokens,
                    prefix_tokens: prefix_tokens_of[&u],
                    rollout_count: st.n,
                    terminal_rollout_count: term_n,
                    parent_rollout_count,
                    children: children_map.remove(&u).unwrap_or_default(),
                    value: st.mean,
                    parent_value,
                    delta_v,
                    reward_variance: st.variance(),
                    min_reward: st.min,
                    max_reward: st.max,
                    divergence_score,
                    fork_between_variance: fork_between_var[&u],
                    sample_trace_id: st.min_trace_id,
                },
            );
        }

        let kv_cache = FleetKvCacheTelemetry::from_tokens(
            total_logical_tokens,
            unique_prefix_tokens,
            shared_prefix_tokens,
            uncached_usd_per_1m,
            cached_usd_per_1m,
        );

        Ok(Self {
            rollout_count: valid_rollouts,
            root_hashes,
            nodes,
            fleet_mean_reward: fleet_acc.mean,
            fleet_reward_variance: fleet_acc.variance(),
            kv_cache,
        })
    }

    /// O(1) lookup of a forest node by its BLAKE3 `node_hash`.
    pub fn get_node(&self, node_hash: Hash256) -> Option<&RolloutForestNode> {
        self.nodes.get(&node_hash)
    }

    /// Estimate dollar savings at any custom `$/1M` uncached-vs-cached pricing tier in O(1).
    pub fn estimated_savings_usd(&self, uncached_usd_per_1m: f64, cached_usd_per_1m: f64) -> f64 {
        self.kv_cache
            .estimated_savings_usd_at(uncached_usd_per_1m, cached_usd_per_1m)
    }

    #[inline]
    fn cmp_nodes_by_divergence(a: &RolloutForestNode, b: &RolloutForestNode) -> std::cmp::Ordering {
        b.divergence_score
            .total_cmp(&a.divergence_score)
            .then_with(|| b.delta_v.abs().total_cmp(&a.delta_v.abs()))
            .then_with(|| b.rollout_count.cmp(&a.rollout_count))
            .then_with(|| b.delta_v.total_cmp(&a.delta_v))
            .then_with(|| b.fork_between_variance.total_cmp(&a.fork_between_variance))
            .then_with(|| a.depth.cmp(&b.depth))
            .then_with(|| a.node_hash.cmp(&b.node_hash))
    }

    /// Return the top-`k` decision-step nodes where rollouts diverged in expected reward,
    /// ranked by descending `divergence_score = |ΔV(u)| * sqrt(N(u) / N(parent(u)))`,
    /// breaking ties by `|ΔV(u)|`, `rollout_count`, signed `ΔV(u)`, `fork_between_variance`,
    /// `depth`, and `node_hash`.
    pub fn top_divergence_nodes(&self, k: usize) -> Vec<&RolloutForestNode> {
        if k == 0 {
            return Vec::new();
        }
        let mut ranked: Vec<&RolloutForestNode> = self
            .nodes
            .values()
            .filter(|n| n.divergence_score > 0.0)
            .collect();
        ranked.sort_by(|a, b| Self::cmp_nodes_by_divergence(a, b));
        ranked.truncate(k);
        ranked
    }

    /// Return the top-`k` decision-step nodes ranked strictly by descending `|ΔV(u)|`
    /// (breaking ties by `divergence_score`, `rollout_count`, signed `ΔV(u)`, `depth`, `node_hash`).
    pub fn top_advantage_nodes(&self, k: usize) -> Vec<&RolloutForestNode> {
        if k == 0 {
            return Vec::new();
        }
        let mut ranked: Vec<&RolloutForestNode> = self
            .nodes
            .values()
            .filter(|n| n.delta_v.abs() > 0.0)
            .collect();
        ranked.sort_by(|a, b| {
            b.delta_v
                .abs()
                .total_cmp(&a.delta_v.abs())
                .then_with(|| b.divergence_score.total_cmp(&a.divergence_score))
                .then_with(|| b.rollout_count.cmp(&a.rollout_count))
                .then_with(|| b.delta_v.total_cmp(&a.delta_v))
                .then_with(|| a.depth.cmp(&b.depth))
                .then_with(|| a.node_hash.cmp(&b.node_hash))
        });
        ranked.truncate(k);
        ranked
    }

    /// Return parent decision fork points whose branches diverge in expected reward,
    /// ordered by descending `fork_between_variance` (Law of Total Variance explained by fork).
    pub fn fork_points(&self) -> Vec<&RolloutForestNode> {
        let mut forks: Vec<&RolloutForestNode> = self
            .nodes
            .values()
            .filter(|n| n.is_fork_point() && n.fork_between_variance > 0.0)
            .collect();
        forks.sort_by(|a, b| {
            b.fork_between_variance
                .total_cmp(&a.fork_between_variance)
                .then_with(|| b.rollout_count.cmp(&a.rollout_count))
                .then_with(|| a.depth.cmp(&b.depth))
                .then_with(|| a.node_hash.cmp(&b.node_hash))
        });
        forks
    }

    /// Selectively hydrate ONLY ONE decision step's message payload via `ZDF2` 64 KiB seekable
    /// frames (never decompressing the rest of the rollout fleet!).
    pub fn hydrate_divergence_step(
        &self,
        merkle: &MerkleReadHandle,
        node_hash: Hash256,
    ) -> Result<Option<String>> {
        let Some(node) = self.nodes.get(&node_hash) else {
            return Ok(None);
        };
        let Some(bytes) = merkle.read_blob_optional(node.chunk_hash)? else {
            return Ok(None);
        };
        let text = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        };
        Ok(Some(text))
    }

    /// Selectively hydrate and parse ONE decision step as a typed [`ChatMessage`].
    pub fn hydrate_divergence_message(
        &self,
        merkle: &MerkleReadHandle,
        node_hash: Hash256,
    ) -> Result<Option<ChatMessage>> {
        let Some(raw) = self.hydrate_divergence_step(merkle, node_hash)? else {
            return Ok(None);
        };
        let val = json::parse(&raw)?;
        Ok(ChatMessage::from_json_owned(val))
    }

    /// Canonical column list for `SELECT * FROM merkle_credit(...)` SQL table-function wiring.
    pub fn sql_columns() -> Vec<String> {
        vec![
            "node_hash".into(),
            "parent_hash".into(),
            "chunk_hash".into(),
            "root_hash".into(),
            "depth".into(),
            "approx_tokens".into(),
            "prefix_tokens".into(),
            "rollout_count".into(),
            "terminal_rollout_count".into(),
            "child_count".into(),
            "value".into(),
            "parent_value".into(),
            "delta_v".into(),
            "abs_delta_v".into(),
            "reward_variance".into(),
            "reward_std".into(),
            "min_reward".into(),
            "max_reward".into(),
            "divergence_score".into(),
            "fork_between_variance".into(),
            "is_fork_point".into(),
            "shared_prefix_tokens".into(),
            "sample_trace_id".into(),
            "fleet_cache_hit_ratio".into(),
            "fleet_estimated_savings_usd".into(),
        ]
    }

    /// Materialize zero-decompression SQL-ready JSON row maps ordered identically to
    /// [`Self::top_divergence_nodes`] (descending `divergence_score`, `|ΔV(u)|`, `rollout_count`,
    /// signed `ΔV(u)`, `fork_between_variance`, ascending `depth`, `node_hash`).
    pub fn to_json_rows(&self) -> Vec<BTreeMap<String, JsonValue>> {
        let mut ordered: Vec<&RolloutForestNode> = self.nodes.values().collect();
        ordered.sort_by(|a, b| Self::cmp_nodes_by_divergence(a, b));
        ordered
            .into_iter()
            .map(|n| n.to_json_row(&self.kv_cache))
            .collect()
    }

    /// Materialize SQL-ready JSON rows while selectively hydrating `"hydrated_step"` ONLY for the
    /// top `hydrate_top_k` highest-divergence decision nodes via `ZDF2` 64 KiB seekable frames.
    pub fn to_json_rows_hydrated(
        &self,
        merkle: &MerkleReadHandle,
        hydrate_top_k: usize,
    ) -> Result<Vec<BTreeMap<String, JsonValue>>> {
        let top_hashes: HashSet<Hash256> = self
            .top_divergence_nodes(hydrate_top_k)
            .into_iter()
            .map(|n| n.node_hash)
            .collect();
        let mut ordered: Vec<&RolloutForestNode> = self.nodes.values().collect();
        ordered.sort_by(|a, b| Self::cmp_nodes_by_divergence(a, b));
        let mut rows = Vec::with_capacity(ordered.len());
        for node in ordered {
            let mut row = node.to_json_row(&self.kv_cache);
            let hydrated = if top_hashes.contains(&node.node_hash) {
                self.hydrate_divergence_step(merkle, node.node_hash)?
                    .map(JsonValue::String)
                    .unwrap_or(JsonValue::Null)
            } else {
                JsonValue::Null
            };
            row.insert("hydrated_step".into(), hydrated);
            rows.push(row);
        }
        Ok(rows)
    }

    /// Serialize full forest summary + KV-cache telemetry + node credit rows as a JSON object.
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "rollout_count".into(),
            JsonValue::Int(self.rollout_count as i64),
        );
        m.insert(
            "unique_nodes".into(),
            JsonValue::Int(self.nodes.len() as i64),
        );
        m.insert(
            "root_count".into(),
            JsonValue::Int(self.root_hashes.len() as i64),
        );
        m.insert(
            "fleet_mean_reward".into(),
            JsonValue::Float(self.fleet_mean_reward),
        );
        m.insert(
            "fleet_reward_variance".into(),
            JsonValue::Float(self.fleet_reward_variance),
        );
        m.insert("kv_cache".into(), self.kv_cache.to_json());
        m.insert(
            "nodes".into(),
            JsonValue::Array(
                self.to_json_rows()
                    .into_iter()
                    .map(JsonValue::Object)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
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

    #[test]
    fn test_merkle_rollout_forest_zero_decompression_bellman_credit_and_zdf2_hydration() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_rollout_forest_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        store.begin_solid_batch();

        // Build >200 KiB across 65 unique ~3.2 KiB chunks so ZDF2 emits >= 3 independently
        // seekable 64 KiB trained-dictionary frames!
        let shared_prefix = vec![
            ChatMessage::new(
                "system",
                format!(
                    "Frontier SWE-bench coding agent prompt. {}",
                    "detailed_repo_guidelines_and_tools ".repeat(90)
                ),
            ),
            ChatMessage::new(
                "user",
                format!(
                    "Resolve concurrency deadlock in scheduler.rs. {}",
                    "stacktrace_and_repro_context ".repeat(95)
                ),
            ),
            ChatMessage::new(
                "assistant",
                format!(
                    "Analyzing lock graph across scheduler worker queues. {}",
                    "analysis_trace_block ".repeat(110)
                ),
            ),
        ];

        // Decision fork at depth 4: winning branch vs failing branch
        let win_fork_msg = ChatMessage::new(
            "assistant",
            format!(
                "ACTION_WIN: apply lock-free atomic CAS fix. {}",
                "atomic_patch_diff_context ".repeat(100)
            ),
        );
        let fail_fork_msg = ChatMessage::new(
            "assistant",
            format!(
                "ACTION_FAIL: wrap entire scheduler in global mutex. {}",
                "coarse_mutex_patch_context ".repeat(100)
            ),
        );

        let (prefix_head_opt, _) = store.intern_messages(&shared_prefix).unwrap();
        let fork_parent_hash = prefix_head_opt.unwrap();

        let mut win_prefix = shared_prefix.clone();
        win_prefix.push(win_fork_msg.clone());
        let win_fork_hash = store.intern_messages(&win_prefix).unwrap().0.unwrap();

        let mut fail_prefix = shared_prefix.clone();
        fail_prefix.push(fail_fork_msg.clone());
        let fail_fork_hash = store.intern_messages(&fail_prefix).unwrap().0.unwrap();

        let mut rollouts: Vec<(TraceId, Hash256, f64)> = Vec::with_capacity(60);
        for i in 0..30usize {
            let mut msgs = win_prefix.clone();
            msgs.push(ChatMessage::new(
                "tool",
                format!(
                    "Win rollout {i}: cargo test passed 100%. {}",
                    "verbose_green_test_output ".repeat(115)
                ),
            ));
            let head = store.intern_messages(&msgs).unwrap().0.unwrap();
            rollouts.push((TraceId::new_random(), head, 1.0));
        }
        for i in 0..30usize {
            let mut msgs = fail_prefix.clone();
            msgs.push(ChatMessage::new(
                "tool",
                format!(
                    "Fail rollout {i}: deadlock timeout after 30s. {}",
                    "verbose_deadlock_dump_output ".repeat(115)
                ),
            ));
            let head = store.intern_messages(&msgs).unwrap().0.unwrap();
            rollouts.push((TraceId::new_random(), head, 0.0));
        }

        store.end_solid_batch().unwrap();
        store.sync_local_only().unwrap();

        // Clear ALL caches & counters to strictly prove ZERO payload reads during forest build!
        let handle = store.read_handle();
        handle.clear_solid_caches();

        let forest = MerkleRolloutForest::build_with_pricing(&rollouts, &handle, 3.0, 0.30).unwrap();

        // 1. IRONCLAD PROOF OF ZERO PAYLOAD DECOMPRESSION!
        assert_eq!(
            handle.chunk_reads(),
            0,
            "forest construction MUST perform 0 payload chunk reads"
        );
        assert_eq!(
            handle.solid_bytes_decompressed(),
            0,
            "forest construction MUST decompress 0 solid bytes"
        );
        assert_eq!(
            handle.dict_frames_decompressed(),
            0,
            "forest construction MUST decompress 0 ZDF2 frames"
        );

        // 2. Exact topology & fleet stats
        assert_eq!(forest.rollout_count, 60);
        assert_eq!(forest.root_hashes.len(), 1);
        assert_eq!(forest.nodes.len(), 3 + 2 + 60); // 3 shared prefix + 2 fork actions + 60 unique leaves
        assert!((forest.fleet_mean_reward - 0.5).abs() < 1e-12);
        assert!((forest.fleet_reward_variance - 0.25).abs() < 1e-12);

        // 3. Exact Bellman V(u), Var(u), ΔV(u) at prefix, fork parent, fork children, and leaves
        let parent_node = forest.get_node(fork_parent_hash).unwrap();
        assert_eq!(parent_node.depth, 3);
        assert_eq!(parent_node.rollout_count, 60);
        assert!((parent_node.value - 0.5).abs() < 1e-12);
        assert!((parent_node.reward_variance - 0.25).abs() < 1e-12);
        assert!((parent_node.delta_v - 0.0).abs() < 1e-12);
        assert!(parent_node.is_fork_point());
        assert!((parent_node.fork_between_variance - 0.25).abs() < 1e-12);

        let win_node = forest.get_node(win_fork_hash).unwrap();
        assert_eq!(win_node.depth, 4);
        assert_eq!(win_node.rollout_count, 30);
        assert!((win_node.value - 1.0).abs() < 1e-12);
        assert!((win_node.parent_value.unwrap() - 0.5).abs() < 1e-12);
        assert!((win_node.delta_v - 0.5).abs() < 1e-12);
        assert!((win_node.reward_variance - 0.0).abs() < 1e-12);
        let expected_div = 0.5 * (30.0f64 / 60.0f64).sqrt();
        assert!((win_node.divergence_score - expected_div).abs() < 1e-12);

        let fail_node = forest.get_node(fail_fork_hash).unwrap();
        assert_eq!(fail_node.depth, 4);
        assert_eq!(fail_node.rollout_count, 30);
        assert!((fail_node.value - 0.0).abs() < 1e-12);
        assert!((fail_node.delta_v - (-0.5)).abs() < 1e-12);
        assert!((fail_node.divergence_score - expected_div).abs() < 1e-12);

        // Every leaf continuation under win_fork/fail_fork has exact ΔV = 0.0
        for &(_, leaf_head, r) in &rollouts {
            let leaf = forest.get_node(leaf_head).unwrap();
            assert_eq!(leaf.depth, 5);
            assert_eq!(leaf.rollout_count, 1);
            assert!((leaf.value - r).abs() < 1e-12);
            assert!((leaf.delta_v - 0.0).abs() < 1e-12);
            assert!((leaf.divergence_score - 0.0).abs() < 1e-12);
        }

        // 4. `top_divergence_nodes` pinpoints ONLY the two exact decision fork steps!
        let top = forest.top_divergence_nodes(10);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].node_hash, win_fork_hash); // Positive ΔV tie-breaks ahead of equal-magnitude negative ΔV
        assert_eq!(top[1].node_hash, fail_fork_hash);

        let forks = forest.fork_points();
        assert_eq!(forks.len(), 1);
        assert_eq!(forks[0].node_hash, fork_parent_hash);

        // 5. Exact fleet-wide KV-cache prefix reuse telemetry & configurable $/1M dollar savings!
        let expected_logical: u64 = forest
            .nodes
            .values()
            .map(|n| (n.rollout_count as u64) * (n.approx_tokens as u64))
            .sum();
        let expected_unique: u64 = forest.nodes.values().map(|n| n.approx_tokens as u64).sum();
        let expected_shared = expected_logical - expected_unique;
        assert_eq!(forest.kv_cache.total_logical_tokens, expected_logical);
        assert_eq!(forest.kv_cache.unique_prefix_tokens, expected_unique);
        assert_eq!(forest.kv_cache.shared_prefix_tokens, expected_shared);
        assert_eq!(
            forest.kv_cache.unique_prefix_tokens + forest.kv_cache.shared_prefix_tokens,
            forest.kv_cache.total_logical_tokens
        );
        let expected_ratio = expected_shared as f64 / expected_logical as f64;
        assert!((forest.kv_cache.cache_hit_ratio - expected_ratio).abs() < 1e-12);
        assert!(
            forest.kv_cache.cache_hit_ratio > 0.75,
            "60-way shared prefix fleet should have >75% KV-cache reuse, got {:.3}",
            forest.kv_cache.cache_hit_ratio
        );
        let expected_savings_default = (expected_shared as f64 / 1_000_000.0) * (3.0 - 0.30);
        assert!((forest.kv_cache.estimated_savings_usd - expected_savings_default).abs() < 1e-12);
        let custom_savings = forest.estimated_savings_usd(15.0, 1.50);
        assert!((custom_savings - expected_savings_default * 5.0).abs() < 1e-12);

        // 6. `to_json_rows()` stays 100% zero-decompression and matches canonical SQL columns!
        let rows = forest.to_json_rows();
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(rows.len(), forest.nodes.len());
        let cols = MerkleRolloutForest::sql_columns();
        for c in &cols {
            assert!(rows[0].contains_key(c), "missing SQL column {c}");
        }
        assert_eq!(
            rows[0].get("node_hash").and_then(|v| v.as_str()),
            Some(win_fork_hash.to_hex().as_str())
        );
        assert_eq!(rows[0].get("delta_v").and_then(|v| v.as_f64()), Some(0.5));

        // 7. Selective ZDF2 64 KiB frame hydration of ONLY the top-1 divergence decision step!
        let hydrated_raw = forest
            .hydrate_divergence_step(&handle, win_fork_hash)
            .unwrap()
            .unwrap();
        assert!(hydrated_raw.contains("ACTION_WIN: apply lock-free atomic CAS fix"));
        assert_eq!(
            handle.chunk_reads(),
            1,
            "selective hydration must read ONLY 1 chunk across the entire 65-chunk fleet!"
        );
        assert_eq!(
            handle.dict_frames_decompressed(),
            1,
            "ZDF2 seekable hydration must decompress EXACTLY 1 64 KiB frame"
        );
        assert!(
            handle.solid_bytes_decompressed() < 96 * 1024,
            "ZDF2 seekable hydration must decompress ~64 KiB instead of >200 KiB solid block, got {} B",
            handle.solid_bytes_decompressed()
        );

        let hydrated_msg = forest
            .hydrate_divergence_message(&handle, win_fork_hash)
            .unwrap()
            .unwrap();
        assert_eq!(hydrated_msg.role, "assistant");
        assert!(hydrated_msg.content.contains("ACTION_WIN"));

        // Unknown node_hash returns Ok(None) cleanly
        assert!(
            forest
                .hydrate_divergence_step(&handle, Hash256([0xEE; 32]))
                .unwrap()
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merkle_rollout_forest_asymmetric_mcts_internal_terminals_and_law_of_total_variance() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_merkle_rollout_mcts_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = MerkleDagStore::open(&dir).unwrap();

        // Root A: asymmetric MCTS tree with early termination on internal node + rare breakthrough!
        let root_a_msg = ChatMessage::new("system", "Math reasoning system prompt");
        let step1_a = vec![root_a_msg, ChatMessage::new("user", "Prove theorem T")];
        let step1_a_hash = store.intern_messages(&step1_a).unwrap().0.unwrap();

        let mut win_path = step1_a.clone();
        win_path.push(ChatMessage::new("assistant", "BREAKTHROUGH_LEMMA_PROOF"));
        let win_hash = store.intern_messages(&win_path).unwrap().0.unwrap();

        let mut sub_path = step1_a.clone();
        sub_path.push(ChatMessage::new("assistant", "Generic induction attempt"));
        let sub_hash = store.intern_messages(&sub_path).unwrap().0.unwrap();

        let mut sub_partial = sub_path.clone();
        sub_partial.push(ChatMessage::new("assistant", "Partial progress branch"));
        let sub_partial_hash = store.intern_messages(&sub_partial).unwrap().0.unwrap();

        let mut sub_fail = sub_path.clone();
        sub_fail.push(ChatMessage::new("assistant", "Dead-end algebra branch"));
        let sub_fail_hash = store.intern_messages(&sub_fail).unwrap().0.unwrap();

        // Root B: separate prompt where two rollouts end at the EXACT SAME head with different rewards!
        let root_b_msgs = vec![
            ChatMessage::new("system", "Separate prompt root B"),
            ChatMessage::new("assistant", "Shared final response B"),
        ];
        let root_b_head = store.intern_messages(&root_b_msgs).unwrap().0.unwrap();

        let mut rollouts = Vec::new();
        // 1 early-stopped rollout terminating directly at internal node `step1_a_hash` (r = 0.0)
        rollouts.push((TraceId::new_random(), step1_a_hash, 0.0));
        // 1 breakthrough rollout (r = 1.0)
        rollouts.push((TraceId::new_random(), win_hash, 1.0));
        // 4 partial rollouts (r = 0.25) + 4 failed rollouts (r = 0.0)
        for _ in 0..4 {
            rollouts.push((TraceId::new_random(), sub_partial_hash, 0.25));
            rollouts.push((TraceId::new_random(), sub_fail_hash, 0.0));
        }
        // Root B: 2 rollouts on same head (r = 0.2 and r = 0.8 -> V = 0.5, Var = 0.09)
        rollouts.push((TraceId::new_random(), root_b_head, 0.2));
        rollouts.push((TraceId::new_random(), root_b_head, 0.8));
        // Non-finite rewards MUST be ignored without polluting Bellman values!
        rollouts.push((TraceId::new_random(), win_hash, f64::NAN));
        rollouts.push((TraceId::new_random(), win_hash, f64::INFINITY));

        let handle = store.read_handle();
        handle.clear_solid_caches();

        let forest = MerkleRolloutForest::build(&rollouts, &handle).unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(forest.rollout_count, 12);
        assert_eq!(forest.root_hashes.len(), 2);

        // Verify exact Bellman values on Root A subtree:
        // Total rewards under step1_a: 0.0 + 1.0 + 4*0.25 + 4*0.0 = 2.0 across 10 rollouts -> V = 0.2!
        let n_step1 = forest.get_node(step1_a_hash).unwrap();
        assert_eq!(n_step1.rollout_count, 10);
        assert_eq!(n_step1.terminal_rollout_count, 1);
        assert!((n_step1.value - 0.2).abs() < 1e-12);
        assert!(n_step1.is_fork_point());

        // Breakthrough node: V = 1.0, parent V = 0.2 -> exact ΔV = +0.8!
        let n_win = forest.get_node(win_hash).unwrap();
        assert!((n_win.value - 1.0).abs() < 1e-12);
        assert!((n_win.delta_v - 0.8).abs() < 1e-12);

        // Subtree `sub_hash`: 4*0.25 + 4*0.0 = 1.0 across 8 rollouts -> V = 0.125, ΔV = -0.075
        let n_sub = forest.get_node(sub_hash).unwrap();
        assert_eq!(n_sub.rollout_count, 8);
        assert!((n_sub.value - 0.125).abs() < 1e-12);
        assert!((n_sub.delta_v - (-0.075)).abs() < 1e-12);

        // Root B shared head: V = 0.5, Var = ((0.2-0.5)^2 + (0.8-0.5)^2)/2 = 0.09
        let n_b = forest.get_node(root_b_head).unwrap();
        assert_eq!(n_b.rollout_count, 2);
        assert_eq!(n_b.terminal_rollout_count, 2);
        assert!((n_b.value - 0.5).abs() < 1e-12);
        assert!((n_b.reward_variance - 0.09).abs() < 1e-12);
        assert!((n_b.delta_v - 0.0).abs() < 1e-12);

        // Verify exact Telescoping Bellman Identity along EVERY rollout path:
        //   V(head) - V(root) == sum_{u on path from root..head} ΔV(u)
        for &(_, head, r) in &rollouts {
            if !r.is_finite() {
                continue;
            }
            let mut sum_dv = 0.0;
            let mut curr = Some(head);
            let mut root_val = 0.0;
            while let Some(h) = curr {
                let node = forest.get_node(h).unwrap();
                sum_dv += node.delta_v;
                if node.parent_hash.is_none() {
                    root_val = node.value;
                }
                curr = node.parent_hash;
            }
            let head_val = forest.get_node(head).unwrap().value;
            assert!(
                ((head_val - root_val) - sum_dv).abs() < 1e-12,
                "telescoping Bellman identity failed: {} != {}",
                head_val - root_val,
                sum_dv
            );
        }

        // Verify exact Law of Total Variance at `sub_hash` (pure children fork):
        //   Var(sub) == fork_between_variance(sub) + sum_c (N(c)/N(sub)) * Var(c)
        let within_sub: f64 = n_sub
            .children
            .iter()
            .map(|c| {
                let cn = forest.get_node(*c).unwrap();
                (cn.rollout_count as f64 / n_sub.rollout_count as f64) * cn.reward_variance
            })
            .sum();
        assert!(
            (n_sub.reward_variance - (n_sub.fork_between_variance + within_sub)).abs() < 1e-12
        );

        // Verify exact Law of Total Variance at `step1_a_hash` (mixed internal terminal + children):
        let within_step1: f64 = n_step1
            .children
            .iter()
            .map(|c| {
                let cn = forest.get_node(*c).unwrap();
                (cn.rollout_count as f64 / n_step1.rollout_count as f64) * cn.reward_variance
            })
            .sum(); // terminal rollout at step1_a has count=1 -> Var_term = 0.0
        assert!(
            (n_step1.reward_variance - (n_step1.fork_between_variance + within_step1)).abs()
                < 1e-12
        );

        // Breakthrough node `win_hash` MUST rank #1 by both `top_divergence_nodes` and `top_advantage_nodes`!
        assert_eq!(forest.top_divergence_nodes(1)[0].node_hash, win_hash);
        assert_eq!(forest.top_advantage_nodes(1)[0].node_hash, win_hash);

        // `to_json_rows_hydrated(&handle, 2)` hydrates ONLY the top 2 divergence nodes!
        let hydrated_rows = forest.to_json_rows_hydrated(&handle, 2).unwrap();
        assert_eq!(handle.chunk_reads(), 2);
        let non_null_hydrated = hydrated_rows
            .iter()
            .filter(|r| matches!(r.get("hydrated_step"), Some(JsonValue::String(_))))
            .count();
        assert_eq!(non_null_hydrated, 2);
        assert!(
            hydrated_rows[0]
                .get("hydrated_step")
                .and_then(|v| v.as_str())
                .unwrap()
                .contains("BREAKTHROUGH_LEMMA_PROOF")
        );

        // Empty fleet edge case
        let empty = MerkleRolloutForest::build(&[], &handle).unwrap();
        assert_eq!(empty.rollout_count, 0);
        assert!(empty.nodes.is_empty());
        assert!(empty.top_divergence_nodes(5).is_empty());
        assert_eq!(empty.kv_cache.cache_hit_ratio, 0.0);
        assert_eq!(empty.kv_cache.estimated_savings_usd, 0.0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
