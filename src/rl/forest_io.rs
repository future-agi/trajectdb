//! First-Class RLVR / GRPO `MerkleRolloutForest` Query, Advantage Estimation & Arrow IPC Engine.
//!
//! Computes exact step- and prefix-level advantages (**GRPO**, **Bellman**, **GAE**, **RLOO**)
//! directly on top of [`MerkleRolloutForest`] with **ZERO payload chunk reads** during forest
//! construction, selective top-K `ZDF2` step hydration, and zero-copy Apache Arrow IPC streaming
//! ready for PyArrow / PyTorch / JAX / Arrow Flight consumers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use arrow_array::builder::{
    BooleanBuilder, Float64Builder, StringBuilder, UInt32Builder, UInt64Builder,
};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_ipc::writer::StreamWriter as ArrowIpcStreamWriter;
use arrow_schema::{DataType, Field, Schema};

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{Hash256, TraceId};
use crate::model::rl::RlSignal;
use crate::model::span::Span;
use crate::rl::{
    is_reward_eval_metric, MerkleRolloutForest, RolloutForestNode, TraceRlView,
    DEFAULT_CACHED_USD_PER_1M, DEFAULT_UNCACHED_USD_PER_1M,
};
use crate::storage::merkle_dag::{MerkleDagStore, MerkleReadHandle};

const DEFAULT_GAMMA: f64 = 0.99;
const DEFAULT_GAE_LAMBDA: f64 = 0.95;
const MIN_GAMMA: f64 = 1e-9;
const ARROW_IPC_BATCH_ROWS: usize = 4096;

/// Supported prefix-level RLVR advantage estimation methods over a [`MerkleRolloutForest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloutForestMethod {
    Grpo,
    Bellman,
    Gae,
    Rloo,
}

impl RolloutForestMethod {
    /// Parse a method string (`grpo`, `bellman`, `gae`, `rloo`), case-insensitive.
    pub fn from_str_opt(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "grpo" => Some(Self::Grpo),
            "bellman" => Some(Self::Bellman),
            "gae" => Some(Self::Gae),
            "rloo" => Some(Self::Rloo),
            _ => None,
        }
    }

    /// Canonical lowercase name of this advantage method.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Grpo => "grpo",
            Self::Bellman => "bellman",
            Self::Gae => "gae",
            Self::Rloo => "rloo",
        }
    }
}

/// Query configuration for building and scoring a [`MerkleRolloutForest`].
#[derive(Debug, Clone)]
pub struct RolloutForestQuery {
    /// Optional prompt group filter matching `rollout_group_id` or `dataset_item_id`.
    pub prompt_group: Option<String>,
    /// Optional project/tenant filter matching span `project_id` / `tracer_project_id` / tenant scope.
    pub project_id: Option<String>,
    /// Discount factor `gamma` in `(0.0, 1.0]` (default `0.99`).
    pub gamma: f64,
    /// GAE trace-decay factor `lambda` in `[0.0, 1.0]` (default `0.95`).
    pub gae_lambda: f64,
    /// Advantage computation method (default [`RolloutForestMethod::Grpo`]).
    pub method: RolloutForestMethod,
    /// Optional row cap applied after deterministic divergence ranking.
    pub limit: Option<usize>,
    /// Number of top-divergence nodes to selectively hydrate via `ZDF2` frames (default `0` = zero chunk reads).
    pub hydrate_top_k: usize,
    /// Uncached input token price (`$/1M` tokens, default `$3.00`).
    pub input_price_per_1m: f64,
    /// Cached KV-prefix input token price (`$/1M` tokens, default `$0.30`).
    pub cached_price_per_1m: f64,
}

impl Default for RolloutForestQuery {
    fn default() -> Self {
        Self {
            prompt_group: None,
            project_id: None,
            gamma: DEFAULT_GAMMA,
            gae_lambda: DEFAULT_GAE_LAMBDA,
            method: RolloutForestMethod::Grpo,
            limit: None,
            hydrate_top_k: 0,
            input_price_per_1m: DEFAULT_UNCACHED_USD_PER_1M,
            cached_price_per_1m: DEFAULT_CACHED_USD_PER_1M,
        }
    }
}

impl RolloutForestQuery {
    #[inline]
    pub fn clamped_gamma(&self) -> f64 {
        if self.gamma.is_finite() {
            self.gamma.clamp(MIN_GAMMA, 1.0)
        } else {
            DEFAULT_GAMMA
        }
    }

    #[inline]
    pub fn clamped_gae_lambda(&self) -> f64 {
        if self.gae_lambda.is_finite() {
            self.gae_lambda.clamp(0.0, 1.0)
        } else {
            DEFAULT_GAE_LAMBDA
        }
    }
}

/// One scored Merkle-DAG rollout prefix row suitable for Arrow IPC, Arrow Flight, JSON, or SQL.
#[derive(Debug, Clone, PartialEq)]
pub struct RolloutForestRow {
    pub node_hash: String,
    pub parent_hash: Option<String>,
    pub depth: u32,
    pub rollout_count: u64,
    pub terminal_rollout_count: u64,
    pub value: f64,
    pub delta_v: f64,
    pub advantage: f64,
    pub reward_variance: f64,
    pub divergence_score: f64,
    pub is_fork_point: bool,
    pub approx_tokens: u32,
    pub method: String,
    pub hydrated_step: Option<String>,
}

impl RolloutForestRow {
    /// Convert this row into a JSON object matching the canonical schema.
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("node_hash".into(), JsonValue::String(self.node_hash.clone()));
        m.insert(
            "parent_hash".into(),
            self.parent_hash
                .as_ref()
                .map(|s| JsonValue::String(s.clone()))
                .unwrap_or(JsonValue::Null),
        );
        m.insert("depth".into(), JsonValue::Int(self.depth as i64));
        m.insert(
            "rollout_count".into(),
            JsonValue::Int(self.rollout_count as i64),
        );
        m.insert(
            "terminal_rollout_count".into(),
            JsonValue::Int(self.terminal_rollout_count as i64),
        );
        m.insert("value".into(), JsonValue::Float(self.value));
        m.insert("delta_v".into(), JsonValue::Float(self.delta_v));
        m.insert("advantage".into(), JsonValue::Float(self.advantage));
        m.insert(
            "reward_variance".into(),
            JsonValue::Float(self.reward_variance),
        );
        m.insert(
            "divergence_score".into(),
            JsonValue::Float(self.divergence_score),
        );
        m.insert("is_fork_point".into(), JsonValue::Bool(self.is_fork_point));
        m.insert(
            "approx_tokens".into(),
            JsonValue::Int(self.approx_tokens as i64),
        );
        m.insert("method".into(), JsonValue::String(self.method.clone()));
        m.insert(
            "hydrated_step".into(),
            self.hydrated_step
                .as_ref()
                .map(|s| JsonValue::String(s.clone()))
                .unwrap_or(JsonValue::Null),
        );
        JsonValue::Object(m)
    }
}

#[inline]
fn sanitize_finite(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

/// Compute exact per-node advantages across a built [`MerkleRolloutForest`].
fn compute_node_advantages(
    forest: &MerkleRolloutForest,
    query: &RolloutForestQuery,
) -> HashMap<Hash256, f64> {
    let mut adv_map: HashMap<Hash256, f64> = HashMap::with_capacity(forest.nodes.len());
    if forest.nodes.is_empty() {
        return adv_map;
    }

    let gamma = query.clamped_gamma();
    let gae_lambda = query.clamped_gae_lambda();

    match query.method {
        RolloutForestMethod::Grpo => {
            let fleet_mean = forest.fleet_mean_reward;
            let fleet_std = forest.fleet_reward_variance.max(0.0).sqrt();
            for (&h, node) in &forest.nodes {
                let adv = if fleet_std == 0.0 || !fleet_std.is_finite() {
                    0.0
                } else {
                    sanitize_finite((node.value - fleet_mean) / fleet_std.max(1e-8))
                };
                adv_map.insert(h, adv);
            }
        }
        RolloutForestMethod::Bellman => {
            for (&h, node) in &forest.nodes {
                let adv = match node.parent_value {
                    Some(parent_v) => sanitize_finite(gamma * node.value - parent_v),
                    None => 0.0,
                };
                adv_map.insert(h, adv);
            }
        }
        RolloutForestMethod::Gae => {
            // Process strictly bottom-up (deepest depth first) so every child's GAE advantage
            // is finalized before its parent aggregates the rollout-count-weighted expectation.
            let mut order: Vec<(u32, Hash256)> = forest
                .nodes
                .iter()
                .map(|(&h, n)| (n.depth, h))
                .collect();
            order.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

            let decay = gamma * gae_lambda;
            for (_, h) in order {
                let node = &forest.nodes[&h];
                let delta_t = match node.parent_value {
                    Some(parent_v) => sanitize_finite(gamma * node.value - parent_v),
                    None => 0.0,
                };
                let expected_child_adv = if node.children.is_empty() || node.rollout_count == 0 {
                    0.0
                } else {
                    let mut weighted_sum = 0.0f64;
                    for &c in &node.children {
                        if let (Some(cn), Some(&c_adv)) = (forest.nodes.get(&c), adv_map.get(&c)) {
                            weighted_sum += (cn.rollout_count as f64) * c_adv;
                        }
                    }
                    // Rollouts terminating directly at `node` contribute 0.0 future advantage.
                    weighted_sum / (node.rollout_count as f64)
                };
                let gae = sanitize_finite(delta_t + decay * expected_child_adv);
                adv_map.insert(h, gae);
            }
        }
        RolloutForestMethod::Rloo => {
            let total_rollouts = forest.rollout_count;
            let total_reward_sum: f64 = forest
                .root_hashes
                .iter()
                .filter_map(|r| forest.nodes.get(r))
                .map(|n| n.value * (n.rollout_count as f64))
                .sum();
            for (&h, node) in &forest.nodes {
                let adv = if total_rollouts > node.rollout_count {
                    let remaining = (total_rollouts - node.rollout_count) as f64;
                    let loo_mean =
                        (total_reward_sum - node.value * (node.rollout_count as f64)) / remaining;
                    sanitize_finite(node.value - loo_mean)
                } else {
                    0.0
                };
                adv_map.insert(h, adv);
            }
        }
    }

    adv_map
}

/// Build the forest & scored rows directly from pre-filtered `(TraceId, head, verified_reward)` triples
/// with ZERO payload chunk reads unless `query.hydrate_top_k > 0`.
pub fn compute_rollout_forest_from_triples(
    rollouts: &[(TraceId, Hash256, f64)],
    merkle: &MerkleReadHandle,
    query: &RolloutForestQuery,
) -> Result<(MerkleRolloutForest, Vec<RolloutForestRow>)> {
    let forest = MerkleRolloutForest::build_with_pricing(
        rollouts,
        merkle,
        query.input_price_per_1m,
        query.cached_price_per_1m,
    )?;

    if forest.nodes.is_empty() {
        return Ok((forest, Vec::new()));
    }

    let advantages = compute_node_advantages(&forest, query);
    let method_name = query.method.as_str();

    // Deterministic sort: highest `divergence_score` desc, then `delta_v` desc, then `node_hash` asc.
    let mut ordered: Vec<&RolloutForestNode> = forest.nodes.values().collect();
    ordered.sort_by(|a, b| {
        b.divergence_score
            .total_cmp(&a.divergence_score)
            .then_with(|| b.delta_v.total_cmp(&a.delta_v))
            .then_with(|| a.node_hash.cmp(&b.node_hash))
    });

    if let Some(lim) = query.limit {
        ordered.truncate(lim);
    }

    let mut rows = Vec::with_capacity(ordered.len());
    for (idx, node) in ordered.into_iter().enumerate() {
        let hydrated_step = if idx < query.hydrate_top_k {
            forest.hydrate_divergence_step(merkle, node.node_hash)?
        } else {
            None
        };
        let advantage = advantages.get(&node.node_hash).copied().unwrap_or(0.0);
        rows.push(RolloutForestRow {
            node_hash: node.node_hash.to_hex(),
            parent_hash: node.parent_hash.map(|h| h.to_hex()),
            depth: node.depth,
            rollout_count: node.rollout_count as u64,
            terminal_rollout_count: node.terminal_rollout_count as u64,
            value: node.value,
            delta_v: node.delta_v,
            advantage,
            reward_variance: node.reward_variance,
            divergence_score: node.divergence_score,
            is_fork_point: node.is_fork_point(),
            approx_tokens: node.approx_tokens,
            method: method_name.to_string(),
            hydrated_step,
        });
    }

    Ok((forest, rows))
}

/// Build and score a [`MerkleRolloutForest`] from pre-built [`TraceRlView`] records.
///
/// - Filters by `prompt_group` (if set, matching `view.group_id`).
/// - Uses ONLY views with finite verified rewards (`has_verified_reward == true`).
/// - Attaches each view's reward at every head in `leaf_dag_heads` (the trace's maximal Merkle-DAG
///   context heads, see [`super::resolve_trace_forest_heads`]). It falls back to `first_dag_head`
///   only when `leaf_dag_heads` is empty because no span of the trace carries a `context_dag_head`.
/// - Returns an error, like the spans path, when a selected view's DAG walk failed
///   (`leaf_dag_heads_error` is set), instead of scoring that trace at `first_dag_head`.
/// - Performs ZERO payload chunk reads during forest build (`hydrate_top_k == 0`).
pub fn compute_rollout_forest_from_views(
    views: &[TraceRlView],
    merkle: &MerkleReadHandle,
    query: &RolloutForestQuery,
) -> Result<(MerkleRolloutForest, Vec<RolloutForestRow>)> {
    let prompt_filter = query
        .prompt_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut rollouts: Vec<(TraceId, Hash256, f64)> = Vec::with_capacity(views.len());
    for v in views {
        if let Some(pg) = prompt_filter
            && v.group_id != pg
        {
            continue;
        }
        if !v.has_verified_reward {
            continue;
        }
        let Some(reward) = v.reward else {
            continue;
        };
        if !reward.is_finite() {
            continue;
        }
        if let Some(err) = &v.leaf_dag_heads_error {
            return Err(DbError::Corruption(format!(
                "rollout forest: cannot resolve the Merkle-DAG leaf heads of trace {}: {err}",
                v.trace_id.to_hex()
            )));
        }
        if !v.leaf_dag_heads.is_empty() {
            for &head in &v.leaf_dag_heads {
                rollouts.push((v.trace_id, head, reward));
            }
        } else if let Some(head) = v.first_dag_head {
            rollouts.push((v.trace_id, head, reward));
        }
    }

    compute_rollout_forest_from_triples(&rollouts, merkle, query)
}

fn span_project_id(sp: &Span) -> Option<String> {
    for k in ["project_id", "tracer_project_id"] {
        if let Some(val) = sp.attributes.get(k) {
            match val {
                JsonValue::String(s) if !s.trim().is_empty() => return Some(s.trim().to_string()),
                JsonValue::Int(i) => return Some(i.to_string()),
                _ => {}
            }
        }
    }
    let scope = sp.tenant_scope();
    if scope.is_empty() {
        None
    } else {
        Some(scope)
    }
}

/// Lock-free zero-decompression forest construction directly from raw spans, eval scores, and
/// RL signals using a [`MerkleReadHandle`] (ZERO payload chunk reads during build!).
pub fn compute_rollout_forest_from_spans_with_handle(
    spans: &[Span],
    scores: &[EvalScore],
    rl_signals: &[RlSignal],
    merkle: &MerkleReadHandle,
    query: &RolloutForestQuery,
) -> Result<(MerkleRolloutForest, Vec<RolloutForestRow>)> {
    let mut by_trace: HashMap<TraceId, Vec<&Span>> = HashMap::new();
    for s in spans {
        if s.is_lww_deleted() {
            continue;
        }
        by_trace.entry(s.trace_id).or_default().push(s);
    }

    let mut sig_by_trace: HashMap<TraceId, Vec<&RlSignal>> = HashMap::new();
    let mut seen_sig_ids: HashSet<&str> = HashSet::new();
    for sig in rl_signals {
        if !sig.signal_id.is_empty() && !seen_sig_ids.insert(sig.signal_id.as_str()) {
            continue;
        }
        if by_trace.contains_key(&sig.trace_id) {
            sig_by_trace.entry(sig.trace_id).or_default().push(sig);
        }
    }
    for list in sig_by_trace.values_mut() {
        list.sort_by_key(|s| (s.step_index, s.created_ns));
    }

    let mut score_by_trace: HashMap<TraceId, Vec<&EvalScore>> = HashMap::new();
    for sc in scores {
        if crate::engine::eval_score_is_deleted(sc) {
            continue;
        }
        if by_trace.contains_key(&sc.trace_id) {
            score_by_trace.entry(sc.trace_id).or_default().push(sc);
        }
    }
    for list in score_by_trace.values_mut() {
        list.sort_by_key(|s| (s.version_ns.max(s.created_ns), s.created_ns));
    }

    let project_filter = query
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let prompt_filter = query
        .prompt_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut rollouts: Vec<(TraceId, Hash256, f64)> = Vec::with_capacity(by_trace.len());
    for (tid, mut sps) in by_trace {
        sps.sort_by_key(|s| (s.start_ns, s.step_index));

        if let Some(want_proj) = project_filter {
            let trace_proj = sps.iter().find_map(|s| span_project_id(s));
            if trace_proj.as_deref() != Some(want_proj) {
                continue;
            }
        }

        let sigs = sig_by_trace.get(&tid).map(|v| v.as_slice()).unwrap_or(&[]);
        let scs = score_by_trace
            .get(&tid)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);

        if let Some(want_group) = prompt_filter {
            let matched = sps
                .iter()
                .any(|s| s.rollout_group_id == want_group || s.dataset_item_id == want_group)
                || sigs.iter().any(|s| s.rollout_group_id == want_group)
                || scs.iter().any(|s| s.dataset_item_id == want_group);
            if !matched {
                continue;
            }
        }

        let leaf_heads = super::resolve_trace_forest_heads(&sps, merkle)?;
        if leaf_heads.is_empty() {
            continue;
        }

        // Strict Reward Integrity: ONLY explicit verified RL signals or explicit reward EvalScores!
        let reward: Option<f64> = if let Some(r) = sigs.iter().rev().find_map(|s| s.outcome_reward)
        {
            Some(r)
        } else {
            let prms: Vec<f64> = sigs.iter().filter_map(|s| s.prm_reward).collect();
            if !prms.is_empty() {
                Some(prms.iter().sum::<f64>() / prms.len() as f64)
            } else {
                scs.iter()
                    .rev()
                    .filter(|s| is_reward_eval_metric(&s.name))
                    .find_map(|s| s.effective_numeric())
            }
        };

        let Some(r) = reward else {
            continue;
        };
        if !r.is_finite() {
            continue;
        }

        for head in leaf_heads {
            rollouts.push((tid, head, r));
        }
    }

    compute_rollout_forest_from_triples(&rollouts, merkle, query)
}

/// Build and score a [`MerkleRolloutForest`] directly from raw spans, eval scores, RL signals,
/// and a [`MerkleDagStore`] with ZERO payload chunk reads during forest construction.
pub fn compute_rollout_forest_from_spans(
    spans: &[Span],
    scores: &[EvalScore],
    rl_signals: &[RlSignal],
    merkle: &MerkleDagStore,
    query: &RolloutForestQuery,
) -> Result<(MerkleRolloutForest, Vec<RolloutForestRow>)> {
    let handle = merkle.read_handle();
    compute_rollout_forest_from_spans_with_handle(spans, scores, rl_signals, &handle, query)
}

/// Canonical Apache Arrow schema for [`RolloutForestRow`] streams and Flight batches.
pub fn rollout_forest_arrow_schema() -> Arc<Schema> {
    Arc::new(Schema::new(vec![
        Field::new("node_hash", DataType::Utf8, false),
        Field::new("parent_hash", DataType::Utf8, true),
        Field::new("depth", DataType::UInt32, false),
        Field::new("rollout_count", DataType::UInt64, false),
        Field::new("terminal_rollout_count", DataType::UInt64, false),
        Field::new("value", DataType::Float64, false),
        Field::new("delta_v", DataType::Float64, false),
        Field::new("advantage", DataType::Float64, false),
        Field::new("reward_variance", DataType::Float64, false),
        Field::new("divergence_score", DataType::Float64, false),
        Field::new("is_fork_point", DataType::Boolean, false),
        Field::new("approx_tokens", DataType::UInt32, false),
        Field::new("method", DataType::Utf8, false),
        Field::new("hydrated_step", DataType::Utf8, true),
    ]))
}

/// Materialize a zero-copy Apache Arrow [`RecordBatch`] from scored [`RolloutForestRow`]s.
pub fn rollout_forest_record_batch(rows: &[RolloutForestRow]) -> Result<RecordBatch> {
    let schema = rollout_forest_arrow_schema();
    let n = rows.len();

    let mut node_hash = StringBuilder::with_capacity(n, n * 64);
    let mut parent_hash = StringBuilder::with_capacity(n, n * 64);
    let mut depth = UInt32Builder::with_capacity(n);
    let mut rollout_count = UInt64Builder::with_capacity(n);
    let mut terminal_rollout_count = UInt64Builder::with_capacity(n);
    let mut value = Float64Builder::with_capacity(n);
    let mut delta_v = Float64Builder::with_capacity(n);
    let mut advantage = Float64Builder::with_capacity(n);
    let mut reward_variance = Float64Builder::with_capacity(n);
    let mut divergence_score = Float64Builder::with_capacity(n);
    let mut is_fork_point = BooleanBuilder::with_capacity(n);
    let mut approx_tokens = UInt32Builder::with_capacity(n);
    let mut method = StringBuilder::with_capacity(n, n * 8);
    let mut hydrated_step = StringBuilder::with_capacity(n, 0);

    for r in rows {
        node_hash.append_value(&r.node_hash);
        match &r.parent_hash {
            Some(p) => parent_hash.append_value(p),
            None => parent_hash.append_null(),
        }
        depth.append_value(r.depth);
        rollout_count.append_value(r.rollout_count);
        terminal_rollout_count.append_value(r.terminal_rollout_count);
        value.append_value(r.value);
        delta_v.append_value(r.delta_v);
        advantage.append_value(r.advantage);
        reward_variance.append_value(r.reward_variance);
        divergence_score.append_value(r.divergence_score);
        is_fork_point.append_value(r.is_fork_point);
        approx_tokens.append_value(r.approx_tokens);
        method.append_value(&r.method);
        match &r.hydrated_step {
            Some(s) => hydrated_step.append_value(s),
            None => hydrated_step.append_null(),
        }
    }

    let cols: Vec<ArrayRef> = vec![
        Arc::new(node_hash.finish()),
        Arc::new(parent_hash.finish()),
        Arc::new(depth.finish()),
        Arc::new(rollout_count.finish()),
        Arc::new(terminal_rollout_count.finish()),
        Arc::new(value.finish()),
        Arc::new(delta_v.finish()),
        Arc::new(advantage.finish()),
        Arc::new(reward_variance.finish()),
        Arc::new(divergence_score.finish()),
        Arc::new(is_fork_point.finish()),
        Arc::new(approx_tokens.finish()),
        Arc::new(method.finish()),
        Arc::new(hydrated_step.finish()),
    ];

    RecordBatch::try_new(schema, cols)
        .map_err(|e| DbError::Storage(format!("rollout forest RecordBatch build error: {e}")))
}

/// Encode scored [`RolloutForestRow`]s as a standard Apache Arrow IPC Stream
/// (`application/vnd.apache.arrow.stream`, readable directly by `pyarrow.ipc.open_stream`).
pub fn encode_rollout_forest_arrow_ipc(rows: &[RolloutForestRow]) -> Result<Vec<u8>> {
    let schema = rollout_forest_arrow_schema();
    let mut out = Vec::new();
    let mut writer = ArrowIpcStreamWriter::try_new(&mut out, &schema)
        .map_err(|e| DbError::Storage(format!("rollout forest Arrow IPC init error: {e}")))?;

    if !rows.is_empty() {
        for chunk in rows.chunks(ARROW_IPC_BATCH_ROWS) {
            let batch = rollout_forest_record_batch(chunk)?;
            writer
                .write(&batch)
                .map_err(|e| DbError::Storage(format!("rollout forest Arrow IPC write error: {e}")))?;
        }
    }
    writer
        .finish()
        .map_err(|e| DbError::Storage(format!("rollout forest Arrow IPC finish error: {e}")))?;
    Ok(out)
}

/// Serialize a [`MerkleRolloutForest`] summary + scored rows to a structured JSON object.
pub fn rollout_forest_to_json(
    forest: &MerkleRolloutForest,
    rows: &[RolloutForestRow],
) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "rollout_count".into(),
        JsonValue::Int(forest.rollout_count as i64),
    );
    m.insert(
        "unique_nodes".into(),
        JsonValue::Int(forest.nodes.len() as i64),
    );
    m.insert(
        "root_count".into(),
        JsonValue::Int(forest.root_hashes.len() as i64),
    );
    m.insert(
        "fleet_mean_reward".into(),
        JsonValue::Float(forest.fleet_mean_reward),
    );
    m.insert(
        "fleet_reward_variance".into(),
        JsonValue::Float(forest.fleet_reward_variance),
    );
    m.insert("kv_cache".into(), forest.kv_cache.to_json());
    m.insert(
        "method".into(),
        JsonValue::String(
            rows.first()
                .map(|r| r.method.clone())
                .unwrap_or_else(|| RolloutForestMethod::Grpo.as_str().to_string()),
        ),
    );
    m.insert("row_count".into(), JsonValue::Int(rows.len() as i64));
    m.insert(
        "rows".into(),
        JsonValue::Array(rows.iter().map(RolloutForestRow::to_json).collect()),
    );
    JsonValue::Object(m)
}

/// Canonical SQL column names matching [`rollout_forest_arrow_schema`] and [`rollout_forest_to_sql_rows`].
pub fn rollout_forest_sql_columns() -> Vec<String> {
    vec![
        "node_hash".into(),
        "parent_hash".into(),
        "depth".into(),
        "rollout_count".into(),
        "terminal_rollout_count".into(),
        "value".into(),
        "delta_v".into(),
        "advantage".into(),
        "reward_variance".into(),
        "divergence_score".into(),
        "is_fork_point".into(),
        "approx_tokens".into(),
        "method".into(),
        "hydrated_step".into(),
    ]
}

/// Convert scored [`RolloutForestRow`]s into positional SQL rows matching [`rollout_forest_sql_columns`].
pub fn rollout_forest_to_sql_rows(rows: &[RolloutForestRow]) -> Vec<Vec<JsonValue>> {
    rows.iter()
        .map(|r| {
            vec![
                JsonValue::String(r.node_hash.clone()),
                r.parent_hash
                    .as_ref()
                    .map(|p| JsonValue::String(p.clone()))
                    .unwrap_or(JsonValue::Null),
                JsonValue::Int(r.depth as i64),
                JsonValue::Int(r.rollout_count as i64),
                JsonValue::Int(r.terminal_rollout_count as i64),
                JsonValue::Float(r.value),
                JsonValue::Float(r.delta_v),
                JsonValue::Float(r.advantage),
                JsonValue::Float(r.reward_variance),
                JsonValue::Float(r.divergence_score),
                JsonValue::Bool(r.is_fork_point),
                JsonValue::Int(r.approx_tokens as i64),
                JsonValue::String(r.method.clone()),
                r.hydrated_step
                    .as_ref()
                    .map(|s| JsonValue::String(s.clone()))
                    .unwrap_or(JsonValue::Null),
            ]
        })
        .collect()
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(DbError::InvalidArgument(format!(
                        "truncated percent-escape in rollout forest parameter '{input}'"
                    )));
                }
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push(((h << 4) | l) as u8);
                        i += 3;
                    }
                    _ => {
                        return Err(DbError::InvalidArgument(format!(
                            "invalid percent-escape in rollout forest parameter '{input}'"
                        )));
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        DbError::InvalidArgument("invalid UTF-8 in percent-decoded rollout forest parameter".into())
    })
}

fn json_as_finite_f64(val: &JsonValue, field: &str) -> Result<f64> {
    let num = match val {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        _ => {
            return Err(DbError::InvalidArgument(format!(
                "rollout forest parameter '{field}' must be a finite number"
            )));
        }
    };
    if !num.is_finite() {
        return Err(DbError::InvalidArgument(format!(
            "rollout forest parameter '{field}' must be finite"
        )));
    }
    Ok(num)
}

fn json_as_usize(val: &JsonValue, field: &str) -> Result<usize> {
    match val {
        JsonValue::Int(i) if *i >= 0 => usize::try_from(*i).map_err(|_| {
            DbError::InvalidArgument(format!("rollout forest parameter '{field}' out of range"))
        }),
        _ => Err(DbError::InvalidArgument(format!(
            "rollout forest parameter '{field}' must be a non-negative integer"
        ))),
    }
}

/// Parse Arrow Flight / HTTP rollout-forest ticket parameters from either:
/// - a JSON object (e.g. `{"prompt_group":"math-1","method":"grpo","gamma":0.99,"limit":1000}`), OR
/// - a URL query string (e.g. `prompt_group=math-1&method=rloo&gamma=0.95`), OR
/// - an empty string (defaults).
pub fn parse_rollout_forest_ticket_params(spec: &str) -> Result<RolloutForestQuery> {
    let trimmed = spec.trim();
    let mut q = RolloutForestQuery::default();
    if trimmed.is_empty() {
        return Ok(q);
    }

    if trimmed.starts_with('{') {
        let parsed = json::parse(trimmed).map_err(|e| {
            DbError::InvalidArgument(format!("invalid JSON in rl_rollout_forest spec: {e}"))
        })?;
        let Some(obj) = parsed.as_object() else {
            return Err(DbError::InvalidArgument(
                "rl_rollout_forest JSON spec must be an object".into(),
            ));
        };

        if let Some(v) = obj.get("prompt_group").or_else(|| obj.get("group_id")) {
            match v {
                JsonValue::Null => q.prompt_group = None,
                JsonValue::String(s) => {
                    let t = s.trim();
                    q.prompt_group = if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    };
                }
                _ => {
                    return Err(DbError::InvalidArgument(
                        "rollout forest parameter 'prompt_group' must be a string".into(),
                    ));
                }
            }
        }
        if let Some(v) = obj.get("project_id") {
            match v {
                JsonValue::Null => q.project_id = None,
                JsonValue::String(s) => {
                    let t = s.trim();
                    q.project_id = if t.is_empty() {
                        None
                    } else {
                        Some(t.to_string())
                    };
                }
                _ => {
                    return Err(DbError::InvalidArgument(
                        "rollout forest parameter 'project_id' must be a string".into(),
                    ));
                }
            }
        }
        if let Some(v) = obj.get("gamma")
            && !matches!(v, JsonValue::Null)
        {
            q.gamma = json_as_finite_f64(v, "gamma")?.clamp(MIN_GAMMA, 1.0);
        }
        if let Some(v) = obj.get("gae_lambda").or_else(|| obj.get("lambda"))
            && !matches!(v, JsonValue::Null)
        {
            q.gae_lambda = json_as_finite_f64(v, "gae_lambda")?.clamp(0.0, 1.0);
        }
        if let Some(v) = obj.get("method")
            && !matches!(v, JsonValue::Null)
        {
            let s = v.as_str().ok_or_else(|| {
                DbError::InvalidArgument(
                    "rollout forest parameter 'method' must be a string".into(),
                )
            })?;
            q.method = RolloutForestMethod::from_str_opt(s).ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "unsupported rollout forest method '{s}' (expected grpo, bellman, gae, or rloo)"
                ))
            })?;
        }
        if let Some(v) = obj.get("limit") {
            match v {
                JsonValue::Null => q.limit = None,
                other => q.limit = Some(json_as_usize(other, "limit")?.min(500_000)),
            }
        }
        if let Some(v) = obj.get("hydrate_top_k")
            && !matches!(v, JsonValue::Null)
        {
            q.hydrate_top_k = json_as_usize(v, "hydrate_top_k")?.min(256);
        }
        if let Some(v) = obj.get("input_price_per_1m")
            && !matches!(v, JsonValue::Null)
        {
            q.input_price_per_1m = json_as_finite_f64(v, "input_price_per_1m")?.max(0.0);
        }
        if let Some(v) = obj.get("cached_price_per_1m")
            && !matches!(v, JsonValue::Null)
        {
            q.cached_price_per_1m = json_as_finite_f64(v, "cached_price_per_1m")?.max(0.0);
        }
        return Ok(q);
    }

    let qs = trimmed.strip_prefix('?').unwrap_or(trimmed);
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            return Err(DbError::InvalidArgument(format!(
                "malformed rl_rollout_forest parameter '{pair}' (expected key=value)"
            )));
        };
        let key = percent_decode(raw_k.trim())?;
        let val = percent_decode(raw_v.trim())?;
        let key_low = key.trim().to_ascii_lowercase();
        let val_trim = val.trim();
        if key_low.is_empty() {
            return Err(DbError::InvalidArgument(
                "empty parameter key in rl_rollout_forest spec".into(),
            ));
        }

        match key_low.as_str() {
            "prompt_group" | "group_id" => {
                q.prompt_group = if val_trim.is_empty() {
                    None
                } else {
                    Some(val_trim.to_string())
                };
            }
            "project_id" => {
                q.project_id = if val_trim.is_empty() {
                    None
                } else {
                    Some(val_trim.to_string())
                };
            }
            "gamma" => {
                let g: f64 = val_trim.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid gamma '{val_trim}'"))
                })?;
                if !g.is_finite() {
                    return Err(DbError::InvalidArgument("gamma must be finite".into()));
                }
                q.gamma = g.clamp(MIN_GAMMA, 1.0);
            }
            "gae_lambda" | "lambda" => {
                let l: f64 = val_trim.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid gae_lambda '{val_trim}'"))
                })?;
                if !l.is_finite() {
                    return Err(DbError::InvalidArgument("gae_lambda must be finite".into()));
                }
                q.gae_lambda = l.clamp(0.0, 1.0);
            }
            "method" => {
                q.method = RolloutForestMethod::from_str_opt(val_trim).ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "unsupported rollout forest method '{val_trim}' (expected grpo, bellman, gae, or rloo)"
                    ))
                })?;
            }
            "limit" => {
                let lim: usize = val_trim.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid limit '{val_trim}'"))
                })?;
                q.limit = Some(lim.min(500_000));
            }
            "hydrate_top_k" => {
                let k: usize = val_trim.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid hydrate_top_k '{val_trim}'"))
                })?;
                q.hydrate_top_k = k.min(256);
            }
            "input_price_per_1m" => {
                let p: f64 = val_trim.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid input_price_per_1m '{val_trim}'"))
                })?;
                if !p.is_finite() {
                    return Err(DbError::InvalidArgument(
                        "input_price_per_1m must be finite".into(),
                    ));
                }
                q.input_price_per_1m = p.max(0.0);
            }
            "cached_price_per_1m" => {
                let p: f64 = val_trim.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid cached_price_per_1m '{val_trim}'"))
                })?;
                if !p.is_finite() {
                    return Err(DbError::InvalidArgument(
                        "cached_price_per_1m must be finite".into(),
                    ));
                }
                q.cached_price_per_1m = p.max(0.0);
            }
            other => {
                return Err(DbError::InvalidArgument(format!(
                    "unknown rl_rollout_forest parameter '{other}'"
                )));
            }
        }
    }

    Ok(q)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    use arrow_array::{Array, BooleanArray, Float64Array, StringArray, UInt32Array, UInt64Array};
    use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;

    use crate::model::eval::ScoreSource;
    use crate::model::ids::SpanId;
    use crate::model::span::{ChatMessage, SpanKind, SpanStatus};

    struct TwoBranchFixture {
        dir: std::path::PathBuf,
        store: MerkleDagStore,
        spans: Vec<Span>,
        scores: Vec<EvalScore>,
        signals: Vec<RlSignal>,
        root_hash: Hash256,
        fork_parent_hash: Hash256,
        win_branch_hash: Hash256,
        lose_branch_hash: Hash256,
        win_leaf_a: Hash256,
        win_leaf_b: Hash256,
    }

    fn build_two_branch_fixture() -> TwoBranchFixture {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_forest_io_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = MerkleDagStore::open(&dir).unwrap();
        store.begin_solid_batch();

        let sys = ChatMessage::new("system", "Coding agent system prompt.");
        let usr = ChatMessage::new("user", "Fix bug in parser.rs");
        let root_hash = store
            .intern_messages(std::slice::from_ref(&sys))
            .unwrap()
            .0
            .unwrap();
        let fork_parent_hash = store
            .intern_messages(&[sys.clone(), usr.clone()])
            .unwrap()
            .0
            .unwrap();

        let win_branch_msg = ChatMessage::new("assistant", "WIN_ACTION: fix boundary check");
        let lose_branch_msg = ChatMessage::new("assistant", "LOSE_ACTION: disable check");

        let win_branch_hash = store
            .intern_messages(&[sys.clone(), usr.clone(), win_branch_msg.clone()])
            .unwrap()
            .0
            .unwrap();
        let lose_branch_hash = store
            .intern_messages(&[sys.clone(), usr.clone(), lose_branch_msg.clone()])
            .unwrap()
            .0
            .unwrap();

        // Two leaves under win_branch (rewards 1.0 and 0.6 -> V(win_branch) = 0.8)
        let win_leaf_a = store
            .intern_messages(&[
                sys.clone(),
                usr.clone(),
                win_branch_msg.clone(),
                ChatMessage::new("tool", "tests passed 100%"),
            ])
            .unwrap()
            .0
            .unwrap();
        let win_leaf_b = store
            .intern_messages(&[
                sys.clone(),
                usr.clone(),
                win_branch_msg.clone(),
                ChatMessage::new("tool", "tests passed 60%"),
            ])
            .unwrap()
            .0
            .unwrap();

        // Two leaves under lose_branch (rewards 0.0 and 0.0 -> V(lose_branch) = 0.0)
        let lose_leaf_a = store
            .intern_messages(&[
                sys.clone(),
                usr.clone(),
                lose_branch_msg.clone(),
                ChatMessage::new("tool", "compile error A"),
            ])
            .unwrap()
            .0
            .unwrap();
        let lose_leaf_b = store
            .intern_messages(&[
                sys.clone(),
                usr.clone(),
                lose_branch_msg.clone(),
                ChatMessage::new("tool", "compile error B"),
            ])
            .unwrap()
            .0
            .unwrap();

        store.end_solid_batch().unwrap();
        store.sync_local_only().unwrap();

        let mk_span = |tid: TraceId, head: Hash256, group: &str, project: &str| {
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "llm_step".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                rollout_group_id: group.into(),
                context_dag_head: Some(head),
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(project.into()));
            sp
        };

        let t1 = TraceId::new_random();
        let t2 = TraceId::new_random();
        let t3 = TraceId::new_random();
        let t4 = TraceId::new_random();
        let t_unlabelled = TraceId::new_random();
        let t_other_proj = TraceId::new_random();

        let spans = vec![
            mk_span(t1, win_leaf_a, "math-1", "proj-a"),
            mk_span(t2, win_leaf_b, "math-1", "proj-a"),
            mk_span(t3, lose_leaf_a, "math-1", "proj-a"),
            mk_span(t4, lose_leaf_b, "math-1", "proj-a"),
            // Unlabelled trace MUST NEVER receive a fabricated reward!
            mk_span(t_unlabelled, win_leaf_a, "math-1", "proj-a"),
            // Different project trace for project_id filtering!
            mk_span(t_other_proj, win_leaf_a, "math-1", "proj-b"),
        ];

        let signals = vec![
            RlSignal {
                trace_id: t1,
                rollout_group_id: "math-1".into(),
                outcome_reward: Some(1.0),
                ..RlSignal::default()
            },
            RlSignal {
                trace_id: t2,
                rollout_group_id: "math-1".into(),
                outcome_reward: Some(0.6),
                ..RlSignal::default()
            },
            RlSignal {
                trace_id: t3,
                rollout_group_id: "math-1".into(),
                outcome_reward: Some(0.0),
                ..RlSignal::default()
            },
            RlSignal {
                trace_id: t_other_proj,
                rollout_group_id: "math-1".into(),
                outcome_reward: Some(10.0),
                ..RlSignal::default()
            },
        ];

        // Use an explicit reward EvalScore for t4 so both RlSignal and EvalScore paths are tested!
        let scores = vec![EvalScore {
            score_id: "sc_t4".into(),
            trace_id: t4,
            span_id: None,
            name: "reward".into(),
            value_num: Some(0.0),
            value_bool: Some(false),
            value_cat: None,
            source: ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1,
            version_ns: 1,
        }];

        TwoBranchFixture {
            dir,
            store,
            spans,
            scores,
            signals,
            root_hash,
            fork_parent_hash,
            win_branch_hash,
            lose_branch_hash,
            win_leaf_a,
            win_leaf_b,
        }
    }

    #[test]
    fn test_forest_io_methods_exact_identities_and_zero_chunk_reads() {
        let TwoBranchFixture {
            dir,
            store,
            spans,
            scores,
            signals,
            root_hash,
            fork_parent_hash,
            win_branch_hash,
            lose_branch_hash,
            win_leaf_a,
            win_leaf_b,
        } = build_two_branch_fixture();

        let handle = store.read_handle();
        handle.clear_solid_caches();

        // Rewards for proj-a / math-1: [1.0, 0.6, 0.0, 0.0]
        // fleet_mean = 0.4
        // fleet_var  = ((0.6)^2 + (0.2)^2 + (-0.4)^2 + (-0.4)^2) / 4 = (0.36 + 0.04 + 0.16 + 0.16) / 4 = 0.18
        // fleet_std  = sqrt(0.18)
        let base_q = RolloutForestQuery {
            prompt_group: Some("math-1".into()),
            project_id: Some("proj-a".into()),
            gamma: 0.9,
            gae_lambda: 0.8,
            method: RolloutForestMethod::Grpo,
            limit: None,
            hydrate_top_k: 0,
            ..RolloutForestQuery::default()
        };

        // 1. GRPO + ZERO chunk reads proof
        let (forest, grpo_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &base_q,
        )
        .unwrap();
        assert_eq!(
            handle.chunk_reads(),
            0,
            "compute_rollout_forest_from_spans MUST perform 0 chunk reads when hydrate_top_k == 0"
        );
        assert_eq!(forest.rollout_count, 4);
        assert!((forest.fleet_mean_reward - 0.4).abs() < 1e-12);
        assert!((forest.fleet_reward_variance - 0.18).abs() < 1e-12);

        let by_hash = |rows: &[RolloutForestRow], h: Hash256| -> RolloutForestRow {
            let hx = h.to_hex();
            rows.iter().find(|r| r.node_hash == hx).unwrap().clone()
        };

        let expected_std = 0.18f64.sqrt();
        let grpo_win = by_hash(&grpo_rows, win_branch_hash);
        let grpo_lose = by_hash(&grpo_rows, lose_branch_hash);
        let grpo_root = by_hash(&grpo_rows, root_hash);
        assert!((grpo_win.advantage - (0.8 - 0.4) / expected_std).abs() < 1e-12);
        assert!((grpo_lose.advantage - (0.0 - 0.4) / expected_std).abs() < 1e-12);
        assert!((grpo_root.advantage - 0.0).abs() < 1e-12);
        assert_eq!(grpo_win.method, "grpo");
        assert!(grpo_rows.iter().all(|r| r.hydrated_step.is_none()));

        // 2. Bellman discounted step advantage: gamma * V(u) - V(parent(u)) (0.0 for roots)
        let bellman_q = RolloutForestQuery {
            method: RolloutForestMethod::Bellman,
            ..base_q.clone()
        };
        let (_, bellman_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &bellman_q,
        )
        .unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        let b_root = by_hash(&bellman_rows, root_hash);
        let b_win = by_hash(&bellman_rows, win_branch_hash);
        let b_lose = by_hash(&bellman_rows, lose_branch_hash);
        let b_leaf_a = by_hash(&bellman_rows, win_leaf_a);
        assert!((b_root.advantage - 0.0).abs() < 1e-12);
        assert!((b_win.advantage - (0.9 * 0.8 - 0.4)).abs() < 1e-12);
        assert!((b_lose.advantage - (0.9 * 0.0 - 0.4)).abs() < 1e-12);
        assert!((b_leaf_a.advantage - (0.9 * 1.0 - 0.8)).abs() < 1e-12);

        // When gamma = 1.0, Bellman advantage == delta_v identically for EVERY node!
        let bellman_g1 = RolloutForestQuery {
            gamma: 1.0,
            method: RolloutForestMethod::Bellman,
            ..base_q.clone()
        };
        let (_, bellman_g1_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &bellman_g1,
        )
        .unwrap();
        for r in &bellman_g1_rows {
            assert!(
                (r.advantage - r.delta_v).abs() < 1e-12,
                "gamma=1 Bellman must equal delta_v"
            );
        }

        // 3. GAE exact bottom-up propagation + lambda=0 equivalence to Bellman!
        let gae_q = RolloutForestQuery {
            gamma: 0.9,
            gae_lambda: 0.8,
            method: RolloutForestMethod::Gae,
            ..base_q.clone()
        };
        let (_, gae_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &gae_q,
        )
        .unwrap();
        assert_eq!(handle.chunk_reads(), 0);

        let g_leaf_a = by_hash(&gae_rows, win_leaf_a);
        let g_leaf_b = by_hash(&gae_rows, win_leaf_b);
        let g_win = by_hash(&gae_rows, win_branch_hash);
        let g_fork = by_hash(&gae_rows, fork_parent_hash);
        let expected_leaf_a = 0.9 * 1.0 - 0.8;
        let expected_leaf_b = 0.9 * 0.6 - 0.8;
        let expected_win = (0.9 * 0.8 - 0.4) + (0.9 * 0.8) * (0.5 * expected_leaf_a + 0.5 * expected_leaf_b);
        let expected_lose = (0.9 * 0.0 - 0.4) + (0.9 * 0.8) * (0.9 * 0.0 - 0.0);
        let expected_fork = (0.9 * 0.4 - 0.4) + (0.9 * 0.8) * (0.5 * expected_win + 0.5 * expected_lose);
        assert!((g_leaf_a.advantage - expected_leaf_a).abs() < 1e-12);
        assert!((g_leaf_b.advantage - expected_leaf_b).abs() < 1e-12);
        assert!((g_win.advantage - expected_win).abs() < 1e-12);
        assert!((g_fork.advantage - expected_fork).abs() < 1e-12);

        // When gae_lambda = 0.0, GAE == Bellman identically for EVERY node!
        let gae_l0 = RolloutForestQuery {
            gamma: 0.9,
            gae_lambda: 0.0,
            method: RolloutForestMethod::Gae,
            ..base_q.clone()
        };
        let (_, gae_l0_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &gae_l0,
        )
        .unwrap();
        for (gr, br) in gae_l0_rows.iter().zip(bellman_rows.iter()) {
            assert_eq!(gr.node_hash, br.node_hash);
            assert!((gr.advantage - br.advantage).abs() < 1e-12);
        }

        // 4. RLOO exact Leave-One-Out identity
        let rloo_q = RolloutForestQuery {
            method: RolloutForestMethod::Rloo,
            ..base_q.clone()
        };
        let (_, rloo_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &rloo_q,
        )
        .unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        // total_reward_sum = 1.6, total_rollouts = 4
        // win_branch: value = 0.8, count = 2 -> loo_mean = (1.6 - 1.6) / 2 = 0.0 -> adv = +0.8
        // lose_branch: value = 0.0, count = 2 -> loo_mean = (1.6 - 0.0) / 2 = 0.8 -> adv = -0.8
        // win_leaf_a: value = 1.0, count = 1 -> loo_mean = (1.6 - 1.0) / 3 = 0.2 -> adv = +0.8
        // root (count == total_rollouts == 4): adv = 0.0
        assert!((by_hash(&rloo_rows, win_branch_hash).advantage - 0.8).abs() < 1e-12);
        assert!((by_hash(&rloo_rows, lose_branch_hash).advantage - (-0.8)).abs() < 1e-12);
        assert!((by_hash(&rloo_rows, win_leaf_a).advantage - 0.8).abs() < 1e-12);
        assert!((by_hash(&rloo_rows, root_hash).advantage - 0.0).abs() < 1e-12);

        // 5. Selective hydration reads ONLY `hydrate_top_k` chunks and respects `limit`!
        let hydrate_q = RolloutForestQuery {
            limit: Some(3),
            hydrate_top_k: 1,
            ..base_q.clone()
        };
        let (_, hydrated_rows) = compute_rollout_forest_from_spans_with_handle(
            &spans, &scores, &signals, &handle, &hydrate_q,
        )
        .unwrap();
        assert_eq!(hydrated_rows.len(), 3);
        assert_eq!(handle.chunk_reads(), 1);
        assert!(hydrated_rows[0]
            .hydrated_step
            .as_deref()
            .unwrap()
            .contains("WIN_ACTION"));
        assert!(hydrated_rows[1].hydrated_step.is_none());
        assert!(hydrated_rows[2].hydrated_step.is_none());

        // 6. Zero-variance GRPO edge case produces finite 0.0 (never NaN/Inf!)
        let zero_var_triples = vec![
            (TraceId::new_random(), win_leaf_a, 0.75),
            (TraceId::new_random(), win_leaf_b, 0.75),
        ];
        let (_, zv_rows) =
            compute_rollout_forest_from_triples(&zero_var_triples, &handle, &base_q).unwrap();
        assert!(!zv_rows.is_empty());
        for r in &zv_rows {
            assert!(r.advantage.is_finite());
            assert_eq!(r.advantage, 0.0);
        }

        // 7. Arrow IPC roundtrip via `arrow_ipc::reader::StreamReader` + JSON + SQL adapters!
        let ipc_bytes = encode_rollout_forest_arrow_ipc(&hydrated_rows).unwrap();
        let reader =
            ArrowIpcStreamReader::try_new(Cursor::new(ipc_bytes), None).expect("valid Arrow IPC");
        let schema = reader.schema();
        assert_eq!(schema.fields().len(), 14);
        assert_eq!(
            schema
                .fields()
                .iter()
                .map(|f| f.name().clone())
                .collect::<Vec<_>>(),
            rollout_forest_sql_columns()
        );
        let batches: Vec<RecordBatch> = reader.map(|b| b.unwrap()).collect();
        assert_eq!(batches.len(), 1);
        let batch = &batches[0];
        assert_eq!(batch.num_rows(), 3);

        let col_hash = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let col_depth = batch
            .column(2)
            .as_any()
            .downcast_ref::<UInt32Array>()
            .unwrap();
        let col_cnt = batch
            .column(3)
            .as_any()
            .downcast_ref::<UInt64Array>()
            .unwrap();
        let col_adv = batch
            .column(7)
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        let col_fork = batch
            .column(10)
            .as_any()
            .downcast_ref::<BooleanArray>()
            .unwrap();
        let col_hyd = batch
            .column(13)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();

        assert_eq!(col_hash.value(0), hydrated_rows[0].node_hash);
        assert_eq!(col_depth.value(0), hydrated_rows[0].depth);
        assert_eq!(col_cnt.value(0), hydrated_rows[0].rollout_count);
        assert!((col_adv.value(0) - hydrated_rows[0].advantage).abs() < 1e-12);
        assert_eq!(col_fork.value(0), hydrated_rows[0].is_fork_point);
        assert!(!col_hyd.is_null(0));
        assert!(col_hyd.value(0).contains("WIN_ACTION"));
        assert!(col_hyd.is_null(1));

        let sql_rows = rollout_forest_to_sql_rows(&hydrated_rows);
        assert_eq!(sql_rows.len(), 3);
        assert_eq!(sql_rows[0].len(), 14);

        let js = rollout_forest_to_json(&forest, &hydrated_rows);
        assert_eq!(js.get("rollout_count").and_then(|v| v.as_u64()), Some(4));
        assert_eq!(js.get("row_count").and_then(|v| v.as_u64()), Some(3));

        // 8. Empty rows still produce a valid Arrow IPC stream with exact schema!
        let empty_ipc = encode_rollout_forest_arrow_ipc(&[]).unwrap();
        let empty_reader =
            ArrowIpcStreamReader::try_new(Cursor::new(empty_ipc), None).expect("empty Arrow IPC");
        assert_eq!(empty_reader.schema().fields().len(), 14);
        assert_eq!(empty_reader.count(), 0);

        // 9. `compute_rollout_forest_from_views` parity check!
        let proj_a_spans: Vec<Span> = spans
            .iter()
            .filter(|s| span_project_id(s).as_deref() == Some("proj-a"))
            .cloned()
            .collect();
        let views = crate::rl::build_rl_views(&proj_a_spans, &scores, &signals, &store);
        handle.clear_solid_caches();
        let (v_forest, v_rows) =
            compute_rollout_forest_from_views(&views, &handle, &base_q).unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(v_forest.rollout_count, forest.rollout_count);
        assert_eq!(v_rows.len(), grpo_rows.len());
        assert_eq!(v_rows[0].node_hash, grpo_rows[0].node_hash);
        assert!((v_rows[0].advantage - grpo_rows[0].advantage).abs() < 1e-12);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_rollout_forest_ticket_params_edge_cases() {
        // Empty spec -> defaults
        let def = parse_rollout_forest_ticket_params("   ").unwrap();
        assert_eq!(def.method, RolloutForestMethod::Grpo);
        assert!((def.gamma - 0.99).abs() < 1e-12);
        assert!((def.gae_lambda - 0.95).abs() < 1e-12);
        assert_eq!(def.hydrate_top_k, 0);
        assert!(def.limit.is_none());

        // JSON object spec
        let j = parse_rollout_forest_ticket_params(
            r#"{"prompt_group":"math-1","project_id":"proj-x","method":"GAE","gamma":0.97,"gae_lambda":0.9,"limit":500,"hydrate_top_k":3,"input_price_per_1m":5.0,"cached_price_per_1m":0.5}"#,
        )
        .unwrap();
        assert_eq!(j.prompt_group.as_deref(), Some("math-1"));
        assert_eq!(j.project_id.as_deref(), Some("proj-x"));
        assert_eq!(j.method, RolloutForestMethod::Gae);
        assert!((j.gamma - 0.97).abs() < 1e-12);
        assert!((j.gae_lambda - 0.9).abs() < 1e-12);
        assert_eq!(j.limit, Some(500));
        assert_eq!(j.hydrate_top_k, 3);
        assert!((j.input_price_per_1m - 5.0).abs() < 1e-12);
        assert!((j.cached_price_per_1m - 0.5).abs() < 1e-12);

        // Query-string spec with percent-encoding + clamping
        let qs = parse_rollout_forest_ticket_params(
            "prompt_group=math%20group+1&method=rloo&gamma=2.5&gae_lambda=-0.5&limit=100",
        )
        .unwrap();
        assert_eq!(qs.prompt_group.as_deref(), Some("math group 1"));
        assert_eq!(qs.method, RolloutForestMethod::Rloo);
        assert!((qs.gamma - 1.0).abs() < 1e-12);
        assert!((qs.gae_lambda - 0.0).abs() < 1e-12);
        assert_eq!(qs.limit, Some(100));

        // Clamping gamma <= 0 strictly into (0.0, 1.0]
        let low_g = parse_rollout_forest_ticket_params("gamma=0.0&method=bellman").unwrap();
        assert!(low_g.gamma > 0.0 && low_g.gamma <= 1.0);
        assert_eq!(low_g.method, RolloutForestMethod::Bellman);

        // Invalid specs rejected cleanly
        assert!(parse_rollout_forest_ticket_params("method=ppo_unknown").is_err());
        assert!(parse_rollout_forest_ticket_params(r#"{"method":"invalid"}"#).is_err());
        assert!(parse_rollout_forest_ticket_params(r#"{"limit":-5}"#).is_err());
        assert!(parse_rollout_forest_ticket_params("not_a_kv_pair").is_err());
        assert!(parse_rollout_forest_ticket_params("gamma=nan").is_err());
        assert!(parse_rollout_forest_ticket_params("unknown_param=1").is_err());
        assert!(parse_rollout_forest_ticket_params("prompt_group=%ZZ").is_err());
    }
}
