//! First-Class RL, Preference Mining (DPO / GRPO / PRM / SFT / RLVR), Token-Level Rollouts,
//! and Recursive Self-Improvement Lineage Models.

use std::collections::BTreeMap;

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};

/// Tracks one generation in a recursive self-improvement loop (`gen_0 -> gen_1 -> gen_2 ...`).
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyGeneration {
    pub generation_id: String,
    pub parent_generation_id: Option<String>,
    pub model_name: String,
    pub policy_weights_sha: String,
    pub training_method: String, // "GRPO", "DPO", "SFT", "RLVR", "ONLINE_DISTILL"
    pub training_dataset_ref: String,
    pub notes: String,
    pub created_ns: u64,
}

impl PolicyGeneration {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "generation_id".into(),
            JsonValue::String(self.generation_id.clone()),
        );
        if let Some(p) = &self.parent_generation_id {
            m.insert("parent_generation_id".into(), JsonValue::String(p.clone()));
        }
        m.insert("model_name".into(), JsonValue::String(self.model_name.clone()));
        m.insert(
            "policy_weights_sha".into(),
            JsonValue::String(self.policy_weights_sha.clone()),
        );
        m.insert(
            "training_method".into(),
            JsonValue::String(self.training_method.clone()),
        );
        m.insert(
            "training_dataset_ref".into(),
            JsonValue::String(self.training_dataset_ref.clone()),
        );
        m.insert("notes".into(), JsonValue::String(self.notes.clone()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let generation_id = v
            .get("generation_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("generation missing generation_id".into()))?
            .to_string();
        Ok(Self {
            generation_id,
            parent_generation_id: v
                .get("parent_generation_id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
            model_name: v
                .get("model_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            policy_weights_sha: v
                .get("policy_weights_sha")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            training_method: v
                .get("training_method")
                .and_then(|x| x.as_str())
                .unwrap_or("GRPO")
                .to_string(),
            training_dataset_ref: v
                .get("training_dataset_ref")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            notes: v
                .get("notes")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Step-level, token-level, or outcome-level RLVR rollout signal (PRM, ORM, token IDs,
/// sampler logprobs, reference logprobs, loss mask, policy version, verifier outcome, KL).
#[derive(Debug, Clone, PartialEq)]
pub struct RlSignal {
    pub signal_id: String,
    pub trace_id: TraceId,
    pub span_id: Option<SpanId>,
    pub rollout_group_id: String,
    pub generation_id: String,
    /// Monotonic policy checkpoint version (prevents off-policy mixing inside GRPO groups!).
    pub policy_version: u64,
    pub step_index: u32,
    pub prm_reward: Option<f64>,
    pub outcome_reward: Option<f64>,
    pub verifier_passed: Option<bool>,
    pub logprob_sum: Option<f64>,
    pub ref_logprob_sum: Option<f64>,
    pub entropy: Option<f64>,
    pub verifier: String,
    /// Exact token-level RLVR payload for PPO / GRPO / Reinforce++ importance-ratio training!
    pub token_ids: Vec<u32>,
    pub sampler_logprobs: Vec<f32>,
    pub ref_logprobs: Vec<f32>,
    /// Binary mask (`1` = policy-generated token included in gradient loss; `0` = prompt/env/tool token).
    pub loss_mask: Vec<u8>,
    pub prm_token_scores: Vec<f32>,
    pub created_ns: u64,
}

impl Default for RlSignal {
    fn default() -> Self {
        Self {
            signal_id: format!("rl_{}", SpanId::new_random().to_hex()),
            trace_id: TraceId::ZERO,
            span_id: None,
            rollout_group_id: String::new(),
            generation_id: String::new(),
            policy_version: 0,
            step_index: 0,
            prm_reward: None,
            outcome_reward: None,
            verifier_passed: None,
            logprob_sum: None,
            ref_logprob_sum: None,
            entropy: None,
            verifier: "unit_test".into(),
            token_ids: Vec::new(),
            sampler_logprobs: Vec::new(),
            ref_logprobs: Vec::new(),
            loss_mask: Vec::new(),
            prm_token_scores: Vec::new(),
            created_ns: now_unix_nanos(),
        }
    }
}

impl RlSignal {
    pub fn lsm_key(&self) -> String {
        let sp = self
            .span_id
            .map(|s| s.to_hex())
            .unwrap_or_else(|| "outcome".into());
        format!(
            "{}:{}:{}:{}",
            self.trace_id.to_hex(),
            self.step_index,
            sp,
            self.signal_id
        )
    }

    pub fn kl_divergence(&self) -> Option<f64> {
        if !self.sampler_logprobs.is_empty()
            && self.sampler_logprobs.len() == self.ref_logprobs.len()
        {
            let mut sum = 0.0f64;
            let mut count = 0usize;
            for (i, (&lp, &rlp)) in self
                .sampler_logprobs
                .iter()
                .zip(self.ref_logprobs.iter())
                .enumerate()
            {
                if self.loss_mask.is_empty() || self.loss_mask.get(i).copied().unwrap_or(1) != 0 {
                    sum += (lp - rlp) as f64;
                    count += 1;
                }
            }
            if count > 0 {
                return Some(sum);
            }
        }
        match (self.logprob_sum, self.ref_logprob_sum) {
            (Some(lp), Some(rlp)) => Some(lp - rlp),
            _ => None,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("signal_id".into(), JsonValue::String(self.signal_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.to_hex()));
        if let Some(s) = self.span_id {
            m.insert("span_id".into(), JsonValue::String(s.to_hex()));
        }
        m.insert(
            "rollout_group_id".into(),
            JsonValue::String(self.rollout_group_id.clone()),
        );
        m.insert(
            "generation_id".into(),
            JsonValue::String(self.generation_id.clone()),
        );
        m.insert(
            "policy_version".into(),
            JsonValue::Int(self.policy_version as i64),
        );
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        if let Some(v) = self.prm_reward {
            m.insert("prm_reward".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.outcome_reward {
            m.insert("outcome_reward".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.verifier_passed {
            m.insert("verifier_passed".into(), JsonValue::Bool(v));
        }
        if let Some(v) = self.logprob_sum {
            m.insert("logprob_sum".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.ref_logprob_sum {
            m.insert("ref_logprob_sum".into(), JsonValue::Float(v));
        }
        if let Some(v) = self.entropy {
            m.insert("entropy".into(), JsonValue::Float(v));
        }
        m.insert("verifier".into(), JsonValue::String(self.verifier.clone()));
        if !self.token_ids.is_empty() {
            m.insert(
                "token_ids".into(),
                JsonValue::Array(
                    self.token_ids
                        .iter()
                        .map(|&t| JsonValue::Int(t as i64))
                        .collect(),
                ),
            );
        }
        if !self.sampler_logprobs.is_empty() {
            m.insert(
                "sampler_logprobs".into(),
                JsonValue::Array(
                    self.sampler_logprobs
                        .iter()
                        .map(|&f| JsonValue::Float(f as f64))
                        .collect(),
                ),
            );
        }
        if !self.ref_logprobs.is_empty() {
            m.insert(
                "ref_logprobs".into(),
                JsonValue::Array(
                    self.ref_logprobs
                        .iter()
                        .map(|&f| JsonValue::Float(f as f64))
                        .collect(),
                ),
            );
        }
        if !self.loss_mask.is_empty() {
            m.insert(
                "loss_mask".into(),
                JsonValue::Array(
                    self.loss_mask
                        .iter()
                        .map(|&b| JsonValue::Int(b as i64))
                        .collect(),
                ),
            );
        }
        if !self.prm_token_scores.is_empty() {
            m.insert(
                "prm_token_scores".into(),
                JsonValue::Array(
                    self.prm_token_scores
                        .iter()
                        .map(|&f| JsonValue::Float(f as f64))
                        .collect(),
                ),
            );
        }
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let trace_str = v
            .get("trace_id")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("rl signal missing trace_id".into()))?;
        let trace_id = TraceId::parse_flexible(trace_str)?;
        let span_id = match v.get("span_id").and_then(|x| x.as_str()) {
            Some(s) if !s.is_empty() => Some(SpanId::parse_flexible(s)?),
            _ => None,
        };
        let token_ids = v
            .get("token_ids")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|i| i.as_u64().map(|u| u as u32))
                    .collect()
            })
            .unwrap_or_default();
        let sampler_logprobs = v
            .get("sampler_logprobs")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.as_f64().map(|v| v as f32))
                    .collect()
            })
            .unwrap_or_default();
        let ref_logprobs = v
            .get("ref_logprobs")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.as_f64().map(|v| v as f32))
                    .collect()
            })
            .unwrap_or_default();
        let loss_mask = v
            .get("loss_mask")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|i| i.as_u64().map(|u| if u > 0 { 1u8 } else { 0u8 }))
                    .collect()
            })
            .unwrap_or_default();
        let prm_token_scores = v
            .get("prm_token_scores")
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.as_f64().map(|v| v as f32))
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            signal_id: v
                .get("signal_id")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("rl_{}", SpanId::new_random().to_hex())),
            trace_id,
            span_id,
            rollout_group_id: v
                .get("rollout_group_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            generation_id: v
                .get("generation_id")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            policy_version: v
                .get("policy_version")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
            step_index: v.get("step_index").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            prm_reward: v.get("prm_reward").and_then(|x| x.as_f64()),
            outcome_reward: v.get("outcome_reward").and_then(|x| x.as_f64()),
            verifier_passed: v.get("verifier_passed").and_then(|x| x.as_bool()),
            logprob_sum: v.get("logprob_sum").and_then(|x| x.as_f64()),
            ref_logprob_sum: v.get("ref_logprob_sum").and_then(|x| x.as_f64()),
            entropy: v.get("entropy").and_then(|x| x.as_f64()),
            verifier: v
                .get("verifier")
                .and_then(|x| x.as_str())
                .unwrap_or("unit_test")
                .to_string(),
            token_ids,
            sampler_logprobs,
            ref_logprobs,
            loss_mask,
            prm_token_scores,
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Mined DPO / SimPO preference pair contrasting a winning vs losing trajectory on the same prompt/group.
#[derive(Debug, Clone)]
pub struct DpoPair {
    pub group_id: String,
    pub generation_id: String,
    pub policy_version: u64,
    /// `Some(h)` ONLY when `chosen` and `rejected` genuinely share the exact same Merkle prompt prefix!
    pub shared_prefix_hash: Option<Hash256>,
    /// Shared prompt text required by DPO/SimPO trainers (never omitted!).
    pub prompt_text: String,
    pub chosen_trace_id: TraceId,
    pub rejected_trace_id: TraceId,
    pub chosen_reward: f64,
    pub rejected_reward: f64,
    pub reward_margin: f64,
    pub chosen_steps: usize,
    pub rejected_steps: usize,
    /// Full un-truncated chosen/rejected outputs for direct SFT/DPO trainer consumption.
    pub chosen_output_preview: String,
    pub rejected_output_preview: String,
    pub chosen_token_ids: Vec<u32>,
    pub rejected_token_ids: Vec<u32>,
}

impl DpoPair {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("group_id".into(), JsonValue::String(self.group_id.clone()));
        m.insert(
            "generation_id".into(),
            JsonValue::String(self.generation_id.clone()),
        );
        m.insert(
            "policy_version".into(),
            JsonValue::Int(self.policy_version as i64),
        );
        if let Some(h) = self.shared_prefix_hash {
            m.insert("shared_prefix_hash".into(), JsonValue::String(h.to_hex()));
        }
        m.insert(
            "prompt_text".into(),
            JsonValue::String(self.prompt_text.clone()),
        );
        m.insert(
            "chosen_trace_id".into(),
            JsonValue::String(self.chosen_trace_id.to_hex()),
        );
        m.insert(
            "rejected_trace_id".into(),
            JsonValue::String(self.rejected_trace_id.to_hex()),
        );
        m.insert("chosen_reward".into(), JsonValue::Float(self.chosen_reward));
        m.insert(
            "rejected_reward".into(),
            JsonValue::Float(self.rejected_reward),
        );
        m.insert("reward_margin".into(), JsonValue::Float(self.reward_margin));
        m.insert(
            "chosen_steps".into(),
            JsonValue::Int(self.chosen_steps as i64),
        );
        m.insert(
            "rejected_steps".into(),
            JsonValue::Int(self.rejected_steps as i64),
        );
        m.insert(
            "chosen_output".into(),
            JsonValue::String(self.chosen_output_preview.clone()),
        );
        m.insert(
            "rejected_output".into(),
            JsonValue::String(self.rejected_output_preview.clone()),
        );
        if !self.chosen_token_ids.is_empty() {
            m.insert(
                "chosen_token_ids".into(),
                JsonValue::Array(
                    self.chosen_token_ids
                        .iter()
                        .map(|&t| JsonValue::Int(t as i64))
                        .collect(),
                ),
            );
        }
        if !self.rejected_token_ids.is_empty() {
            m.insert(
                "rejected_token_ids".into(),
                JsonValue::Array(
                    self.rejected_token_ids
                        .iter()
                        .map(|&t| JsonValue::Int(t as i64))
                        .collect(),
                ),
            );
        }
        JsonValue::Object(m)
    }
}

/// Mined GRPO rollout with group-relative advantage `A_i = (R_i - mean) / std` and exact token-level
/// RLVR arrays (`token_ids`, `sampler_logprobs`, `ref_logprobs`, `loss_mask`) for PPO/GRPO updates!
#[derive(Debug, Clone)]
pub struct GrpoRollout {
    pub trace_id: TraceId,
    pub reward: f64,
    pub advantage: f64,
    pub steps: usize,
    pub kl_divergence: Option<f64>,
    pub output_text: String,
    pub token_ids: Vec<u32>,
    pub sampler_logprobs: Vec<f32>,
    pub ref_logprobs: Vec<f32>,
    pub loss_mask: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct GrpoGroup {
    pub group_id: String,
    pub generation_id: String,
    pub policy_version: u64,
    /// Shared group prompt text required by GRPO trainers.
    pub prompt_text: String,
    pub mean_reward: f64,
    pub std_reward: f64,
    pub rollouts: Vec<GrpoRollout>,
}

impl GrpoGroup {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("group_id".into(), JsonValue::String(self.group_id.clone()));
        m.insert(
            "generation_id".into(),
            JsonValue::String(self.generation_id.clone()),
        );
        m.insert(
            "policy_version".into(),
            JsonValue::Int(self.policy_version as i64),
        );
        m.insert(
            "prompt_text".into(),
            JsonValue::String(self.prompt_text.clone()),
        );
        m.insert(
            "group_size".into(),
            JsonValue::Int(self.rollouts.len() as i64),
        );
        m.insert("mean_reward".into(), JsonValue::Float(self.mean_reward));
        m.insert("std_reward".into(), JsonValue::Float(self.std_reward));
        m.insert(
            "rollouts".into(),
            JsonValue::Array(
                self.rollouts
                    .iter()
                    .map(|r| {
                        let mut rm = BTreeMap::new();
                        rm.insert("trace_id".into(), JsonValue::String(r.trace_id.to_hex()));
                        rm.insert("reward".into(), JsonValue::Float(r.reward));
                        rm.insert("advantage".into(), JsonValue::Float(r.advantage));
                        rm.insert("steps".into(), JsonValue::Int(r.steps as i64));
                        if let Some(kl) = r.kl_divergence {
                            rm.insert("kl_divergence".into(), JsonValue::Float(kl));
                        }
                        if !r.output_text.is_empty() {
                            rm.insert("output_text".into(), JsonValue::String(r.output_text.clone()));
                        }
                        if !r.token_ids.is_empty() {
                            rm.insert(
                                "token_ids".into(),
                                JsonValue::Array(
                                    r.token_ids
                                        .iter()
                                        .map(|&t| JsonValue::Int(t as i64))
                                        .collect(),
                                ),
                            );
                        }
                        if !r.sampler_logprobs.is_empty() {
                            rm.insert(
                                "sampler_logprobs".into(),
                                JsonValue::Array(
                                    r.sampler_logprobs
                                        .iter()
                                        .map(|&f| JsonValue::Float(f as f64))
                                        .collect(),
                                ),
                            );
                        }
                        if !r.ref_logprobs.is_empty() {
                            rm.insert(
                                "ref_logprobs".into(),
                                JsonValue::Array(
                                    r.ref_logprobs
                                        .iter()
                                        .map(|&f| JsonValue::Float(f as f64))
                                        .collect(),
                                ),
                            );
                        }
                        if !r.loss_mask.is_empty() {
                            rm.insert(
                                "loss_mask".into(),
                                JsonValue::Array(
                                    r.loss_mask
                                        .iter()
                                        .map(|&b| JsonValue::Int(b as i64))
                                        .collect(),
                                ),
                            );
                        }
                        JsonValue::Object(rm)
                    })
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}
