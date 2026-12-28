//! Real-Time LLM Prompt KV-Cache Cliff Detector (`ANALYZE KV_CACHE`) and
//! Agent Loop / Tool-Thrash Waste Detector (`DETECT AGENT_LOOPS`).
//!
//! - KV-Cache Cliff Detector runs in O(N) over columnar metadata + BLAKE3 Merkle-DAG prefix
//!   headers with ZERO full-prompt decompression when `hydrate_cliff_samples == false`.
//! - Agent Loop Detector hashes span action signatures once via BLAKE3 (`0` quadratic string
//!   comparisons) and classifies consecutive tool thrash, oscillating ping-pong cycles, and
//!   context-bloat retry spirals without double-counting overlapping spans.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::JsonValue;
use crate::crypto::blake3::Blake3Hasher;
use crate::error::{DbError, Result};
use crate::model::ids::{Hash256, TraceId};
use crate::model::pricing::lookup_pricing;
use crate::model::span::{Span, SpanKind, SpanStatus};
use crate::query::merkle_diff::{hydrate_chunk_preview, resolve_dag_chain_within_limit};
use crate::storage::merkle_dag::{DagNode, MerkleReadHandle};

/// Configuration for [`analyze_kv_cache_cliffs`].
#[derive(Debug, Clone)]
pub struct KvCacheAnalysisConfig {
    /// USD price per 1,000,000 uncached input tokens. `None` uses the price of each span's model,
    /// or `$3.00` for a model without a known price.
    pub input_price_per_1m: Option<f64>,
    /// USD price per 1,000,000 KV-cached input tokens. `None` uses the price of each span's model,
    /// or `$0.30` when the model has no known price or `input_price_per_1m` is set.
    pub cached_price_per_1m: Option<f64>,
    /// Minimum distinct divergent child hashes under one shared prefix to emit a cliff (default `2`).
    pub min_cliff_traces: usize,
    /// Maximum number of cliffs returned, ranked by wasted cost descending (default `20`).
    pub max_cliffs: usize,
    /// When `true`, selectively hydrates 1 sample mutated message chunk per emitted cliff (default `false`).
    pub hydrate_cliff_samples: bool,
}

impl Default for KvCacheAnalysisConfig {
    fn default() -> Self {
        Self {
            input_price_per_1m: None,
            cached_price_per_1m: None,
            min_cliff_traces: 2,
            max_cliffs: 20,
            hydrate_cliff_samples: false,
        }
    }
}

/// High-fanout Merkle-DAG prefix mutation point that busts downstream LLM KV-cache reuse.
#[derive(Debug, Clone)]
pub struct KvCacheCliff {
    /// Shared prefix node hash immediately preceding the cache bust, or `"<root>"` if turn 0 mutated.
    pub parent_prefix_hash: String,
    /// Zero-indexed turn/message depth where the prefix mutated (`0` = turn 0, `1` = turn 1, ...).
    pub mutation_depth: u32,
    pub distinct_divergent_children: usize,
    pub affected_traces: usize,
    pub total_suffix_tokens_invalidated: u64,
    pub wasted_cost_usd: f64,
    pub sample_mutated_preview: Option<String>,
}

impl KvCacheCliff {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "parent_prefix_hash".into(),
            JsonValue::String(self.parent_prefix_hash.clone()),
        );
        m.insert(
            "mutation_depth".into(),
            JsonValue::Int(self.mutation_depth as i64),
        );
        m.insert(
            "distinct_divergent_children".into(),
            JsonValue::Int(self.distinct_divergent_children as i64),
        );
        m.insert(
            "affected_traces".into(),
            JsonValue::Int(self.affected_traces as i64),
        );
        m.insert(
            "total_suffix_tokens_invalidated".into(),
            JsonValue::Int(self.total_suffix_tokens_invalidated as i64),
        );
        m.insert("wasted_cost_usd".into(), JsonValue::Float(self.wasted_cost_usd));
        m.insert(
            "sample_mutated_preview".into(),
            match &self.sample_mutated_preview {
                Some(s) => JsonValue::String(s.clone()),
                None => JsonValue::Null,
            },
        );
        JsonValue::Object(m)
    }
}

/// Fleet-wide LLM prompt KV-cache efficiency and cliff-invalidation telemetry report.
#[derive(Debug, Clone)]
pub struct KvCacheTelemetryReport {
    pub traces_analyzed: usize,
    pub spans_analyzed: usize,
    pub total_prompt_tokens: u64,
    pub cached_prefix_tokens: u64,
    pub uncached_tokens: u64,
    pub cache_hit_ratio: f64,
    pub estimated_savings_usd: f64,
    pub wasted_miss_cost_usd: f64,
    /// Spans whose prompt chain is longer than the analysis reads
    /// ([`crate::query::merkle_diff::MAX_MERKLE_DEPTH`]). They count with their reported token
    /// numbers and cannot show up in `cliffs`.
    pub spans_over_depth_limit: usize,
    pub cliffs: Vec<KvCacheCliff>,
}

impl KvCacheTelemetryReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "traces_analyzed".into(),
            JsonValue::Int(self.traces_analyzed as i64),
        );
        m.insert(
            "spans_analyzed".into(),
            JsonValue::Int(self.spans_analyzed as i64),
        );
        m.insert(
            "total_prompt_tokens".into(),
            JsonValue::Int(self.total_prompt_tokens as i64),
        );
        m.insert(
            "cached_prefix_tokens".into(),
            JsonValue::Int(self.cached_prefix_tokens as i64),
        );
        m.insert(
            "uncached_tokens".into(),
            JsonValue::Int(self.uncached_tokens as i64),
        );
        m.insert("cache_hit_ratio".into(), JsonValue::Float(self.cache_hit_ratio));
        m.insert(
            "estimated_savings_usd".into(),
            JsonValue::Float(self.estimated_savings_usd),
        );
        m.insert(
            "wasted_miss_cost_usd".into(),
            JsonValue::Float(self.wasted_miss_cost_usd),
        );
        if self.spans_over_depth_limit > 0 {
            m.insert(
                "spans_over_depth_limit".into(),
                JsonValue::Int(self.spans_over_depth_limit as i64),
            );
        }
        m.insert(
            "cliffs".into(),
            JsonValue::Array(self.cliffs.iter().map(KvCacheCliff::to_json).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn to_sql_rows(&self) -> (Vec<String>, Vec<Vec<JsonValue>>) {
        let cols = vec![
            "parent_prefix_hash".into(),
            "mutation_depth".into(),
            "distinct_divergent_children".into(),
            "affected_traces".into(),
            "total_suffix_tokens_invalidated".into(),
            "wasted_cost_usd".into(),
            "sample_mutated_preview".into(),
        ];
        let rows = self
            .cliffs
            .iter()
            .map(|c| {
                vec![
                    JsonValue::String(c.parent_prefix_hash.clone()),
                    JsonValue::Int(c.mutation_depth as i64),
                    JsonValue::Int(c.distinct_divergent_children as i64),
                    JsonValue::Int(c.affected_traces as i64),
                    JsonValue::Int(c.total_suffix_tokens_invalidated as i64),
                    JsonValue::Float(c.wasted_cost_usd),
                    match &c.sample_mutated_preview {
                        Some(s) => JsonValue::String(s.clone()),
                        None => JsonValue::Null,
                    },
                ]
            })
            .collect();
        (cols, rows)
    }
}

/// USD saved per input token of `model` that is read from the cache. An explicit price in `cfg`
/// overrides the known price of the model, also when it equals the default.
fn kv_price_delta(cfg: &KvCacheAnalysisConfig, model: &str) -> Result<f64> {
    let known = lookup_pricing(model);
    let input = cfg
        .input_price_per_1m
        .or_else(|| known.map(|p| p.input_per_million))
        .unwrap_or(3.0);
    let cached = cfg
        .cached_price_per_1m
        .or_else(|| {
            known
                .filter(|_| cfg.input_price_per_1m.is_none())
                .map(|p| p.cache_read_per_million)
        })
        .unwrap_or(0.30);
    if cached > input {
        return Err(DbError::InvalidArgument(format!(
            "cached price {cached} per million tokens exceeds the input price {input}; give both \
             input_price and cached_price"
        )));
    }
    Ok((input - cached) / 1_000_000.0)
}

/// Analyze LLM prompt KV-cache reuse and detect high-fanout prefix-invalidation cliffs in O(N)
/// using Merkle-DAG metadata headers (ZERO payload chunk reads when `hydrate_cliff_samples == false`),
/// with seamless columnar `input_tokens` / `cache_read_tokens` fallback for spans lacking `context_dag_head`.
pub fn analyze_kv_cache_cliffs(
    spans: &[Span],
    merkle: &MerkleReadHandle,
    cfg: &KvCacheAnalysisConfig,
) -> Result<KvCacheTelemetryReport> {
    let mut trace_set: HashSet<TraceId> = HashSet::new();
    let mut ordered_spans: Vec<&Span> = Vec::with_capacity(spans.len());
    for sp in spans {
        trace_set.insert(sp.trace_id);
        ordered_spans.push(sp);
    }
    ordered_spans.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.step_index.cmp(&b.step_index))
            .then_with(|| a.trace_id.cmp(&b.trace_id))
            .then_with(|| a.span_id.cmp(&b.span_id))
    });

    struct ChildMiss {
        chunk_hash: Hash256,
        trace_id: TraceId,
        suffix_tokens: u64,
        wasted_cost_usd: f64,
    }

    #[derive(Default)]
    struct ParentFanout {
        children: HashMap<Hash256, ChildMiss>,
    }

    let mut node_cache: HashMap<Hash256, DagNode> = HashMap::new();
    let mut warm_prefix_nodes: HashSet<Hash256> = HashSet::new();
    let mut fanout_by_parent: HashMap<(Option<Hash256>, u32), ParentFanout> = HashMap::new();

    let mut total_prompt_tokens = 0u64;
    let mut cached_prefix_tokens = 0u64;
    let mut uncached_tokens = 0u64;
    let mut estimated_savings_usd = 0.0;
    let mut wasted_miss_cost_usd = 0.0;
    let mut spans_over_depth_limit = 0usize;

    for sp in &ordered_spans {
        let price_delta_per_token = kv_price_delta(cfg, &sp.model)?;
        if let Some(head) = sp.context_dag_head {
            match resolve_dag_chain_within_limit(head, merkle, &mut node_cache) {
                Ok(Some(chain)) if !chain.is_empty() => {
                    let n = chain.len();
                    let mut suffix_tokens = vec![0u64; n];
                    let mut running = 0u64;
                    for i in (0..n).rev() {
                        running = running.saturating_add(chain[i].approx_tokens as u64);
                        suffix_tokens[i] = running;
                    }
                    let span_total = suffix_tokens[0];

                    // Simulate causal prefix KV-cache lookup against previously warmed nodes.
                    let mut hit_len = 0usize;
                    while hit_len < n && warm_prefix_nodes.contains(&chain[hit_len].node_hash) {
                        hit_len += 1;
                    }
                    let span_uncached = if hit_len < n { suffix_tokens[hit_len] } else { 0 };
                    let span_cached = span_total.saturating_sub(span_uncached);

                    total_prompt_tokens = total_prompt_tokens.saturating_add(span_total);
                    cached_prefix_tokens = cached_prefix_tokens.saturating_add(span_cached);
                    uncached_tokens = uncached_tokens.saturating_add(span_uncached);
                    estimated_savings_usd += (span_cached as f64) * price_delta_per_token;
                    wasted_miss_cost_usd += (span_uncached as f64) * price_delta_per_token;

                    for node in &chain[hit_len..] {
                        warm_prefix_nodes.insert(node.node_hash);
                    }

                    // Record each distinct `(parent, depth) -> child` edge on its first miss so
                    // high-fanout prefix mutations (turn-0/1 timestamps, UUIDs, unpinned ordering)
                    // surface with exact downstream invalidated token counts.
                    for d in 0..n {
                        let parent_key = if d == 0 {
                            None
                        } else {
                            Some(chain[d - 1].node_hash)
                        };
                        let child_hash = chain[d].node_hash;
                        let entry = fanout_by_parent
                            .entry((parent_key, d as u32))
                            .or_default();
                        entry.children.entry(child_hash).or_insert(ChildMiss {
                            chunk_hash: chain[d].chunk_hash,
                            trace_id: sp.trace_id,
                            suffix_tokens: suffix_tokens[d],
                            wasted_cost_usd: (suffix_tokens[d] as f64) * price_delta_per_token,
                        });
                    }
                    continue;
                }
                Ok(Some(_)) => {}
                Ok(None) => spans_over_depth_limit += 1,
                Err(DbError::NotFound(_)) => {
                    // Gracefully fall through to columnar token counters below.
                }
                Err(e) => return Err(e),
            }
        }

        // Columnar fallback for spans without `context_dag_head` (or missing DAG head).
        if sp.input_tokens > 0 {
            let raw_cached = if sp.cache_read_tokens > 0 {
                sp.cache_read_tokens
            } else {
                sp.attributes
                    .get("cached_tokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
            };
            let span_cached = raw_cached.min(sp.input_tokens);
            let span_uncached = sp.input_tokens.saturating_sub(span_cached);
            total_prompt_tokens = total_prompt_tokens.saturating_add(sp.input_tokens);
            cached_prefix_tokens = cached_prefix_tokens.saturating_add(span_cached);
            uncached_tokens = uncached_tokens.saturating_add(span_uncached);
            estimated_savings_usd += (span_cached as f64) * price_delta_per_token;
            wasted_miss_cost_usd += (span_uncached as f64) * price_delta_per_token;
        }
    }

    let min_fanout = cfg.min_cliff_traces.max(2);

    struct RankedCliff {
        sample_chunk_hash: Hash256,
        cliff: KvCacheCliff,
    }

    let mut ranked_cliffs: Vec<RankedCliff> = Vec::new();
    for ((parent_opt, mutation_depth), fanout) in fanout_by_parent {
        let distinct_divergent_children = fanout.children.len();
        if distinct_divergent_children < min_fanout {
            continue;
        }
        let mut affected: HashSet<TraceId> = HashSet::with_capacity(distinct_divergent_children);
        let mut total_suffix_tokens_invalidated = 0u64;
        let mut cliff_wasted_cost_usd = 0.0;
        let mut sample: Option<(u64, Hash256, Hash256)> = None;

        for (child_hash, miss) in fanout.children {
            affected.insert(miss.trace_id);
            total_suffix_tokens_invalidated =
                total_suffix_tokens_invalidated.saturating_add(miss.suffix_tokens);
            cliff_wasted_cost_usd += miss.wasted_cost_usd;
            let take = match sample {
                None => true,
                Some((best_tok, best_h, _)) => {
                    miss.suffix_tokens > best_tok
                        || (miss.suffix_tokens == best_tok && child_hash < best_h)
                }
            };
            if take {
                sample = Some((miss.suffix_tokens, child_hash, miss.chunk_hash));
            }
        }

        let wasted_cost_usd = cliff_wasted_cost_usd;
        let parent_prefix_hash = parent_opt
            .map(|h| h.to_hex())
            .unwrap_or_else(|| "<root>".to_string());
        let sample_chunk_hash = sample.map(|(_, _, ch)| ch).unwrap_or(Hash256::ZERO);

        ranked_cliffs.push(RankedCliff {
            sample_chunk_hash,
            cliff: KvCacheCliff {
                parent_prefix_hash,
                mutation_depth,
                distinct_divergent_children,
                affected_traces: affected.len(),
                total_suffix_tokens_invalidated,
                wasted_cost_usd,
                sample_mutated_preview: None,
            },
        });
    }

    ranked_cliffs.sort_by(|a, b| {
        b.cliff
            .wasted_cost_usd
            .total_cmp(&a.cliff.wasted_cost_usd)
            .then_with(|| {
                b.cliff
                    .total_suffix_tokens_invalidated
                    .cmp(&a.cliff.total_suffix_tokens_invalidated)
            })
            .then_with(|| a.cliff.mutation_depth.cmp(&b.cliff.mutation_depth))
            .then_with(|| a.cliff.parent_prefix_hash.cmp(&b.cliff.parent_prefix_hash))
    });
    ranked_cliffs.truncate(cfg.max_cliffs);

    if cfg.hydrate_cliff_samples {
        for item in &mut ranked_cliffs {
            if !item.sample_chunk_hash.is_zero() {
                item.cliff.sample_mutated_preview =
                    hydrate_chunk_preview(merkle, item.sample_chunk_hash)?;
            }
        }
    }

    let cache_hit_ratio = if total_prompt_tokens > 0 {
        (cached_prefix_tokens as f64) / (total_prompt_tokens as f64)
    } else {
        0.0
    };
    Ok(KvCacheTelemetryReport {
        traces_analyzed: trace_set.len(),
        spans_analyzed: spans.len(),
        total_prompt_tokens,
        cached_prefix_tokens,
        uncached_tokens,
        cache_hit_ratio,
        estimated_savings_usd,
        wasted_miss_cost_usd,
        spans_over_depth_limit,
        cliffs: ranked_cliffs.into_iter().map(|r| r.cliff).collect(),
    })
}

/// Classification of detected agent loop & tool-thrashing pathologies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentLoopKind {
    ConsecutiveToolThrash,
    OscillatingCycle,
    ContextBloatRetrySpiral,
}

impl AgentLoopKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentLoopKind::ConsecutiveToolThrash => "CONSECUTIVE_TOOL_THRASH",
            AgentLoopKind::OscillatingCycle => "OSCILLATING_CYCLE",
            AgentLoopKind::ContextBloatRetrySpiral => "CONTEXT_BLOAT_RETRY_SPIRAL",
        }
    }
}

/// Configuration thresholds for [`detect_agent_loops`].
#[derive(Debug, Clone)]
pub struct AgentLoopConfig {
    /// Minimum consecutive identical tool/action invocations to flag (default `3`).
    pub min_consecutive_repeats: usize,
    /// Minimum full `A -> B` ping-pong cycles to flag (default `2`, i.e. `A -> B -> A -> B` = 4 spans).
    pub min_oscillation_cycles: usize,
    /// Minimum monotonically escalating LLM retry turns to flag a context-bloat spiral (default `3`).
    pub min_bloat_retries: usize,
    /// Maximum number of top-impact findings returned (default `100`).
    pub limit: usize,
}

impl Default for AgentLoopConfig {
    fn default() -> Self {
        Self {
            min_consecutive_repeats: 3,
            min_oscillation_cycles: 2,
            min_bloat_retries: 3,
            limit: 100,
        }
    }
}

/// Single detected agent loop / tool-thrashing pathology with exact wasted resource attribution.
#[derive(Debug, Clone)]
pub struct AgentLoopFinding {
    pub trace_id: String,
    pub project_id: String,
    pub loop_kind: AgentLoopKind,
    pub signature: String,
    pub start_step: usize,
    pub repeat_count: usize,
    pub wasted_spans: usize,
    pub wasted_tokens: u64,
    pub wasted_cost_usd: f64,
    pub wasted_latency_ms: f64,
}

impl AgentLoopFinding {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("project_id".into(), JsonValue::String(self.project_id.clone()));
        m.insert(
            "loop_kind".into(),
            JsonValue::String(self.loop_kind.as_str().to_string()),
        );
        m.insert("signature".into(), JsonValue::String(self.signature.clone()));
        m.insert("start_step".into(), JsonValue::Int(self.start_step as i64));
        m.insert(
            "repeat_count".into(),
            JsonValue::Int(self.repeat_count as i64),
        );
        m.insert(
            "wasted_spans".into(),
            JsonValue::Int(self.wasted_spans as i64),
        );
        m.insert(
            "wasted_tokens".into(),
            JsonValue::Int(self.wasted_tokens as i64),
        );
        m.insert("wasted_cost_usd".into(), JsonValue::Float(self.wasted_cost_usd));
        m.insert(
            "wasted_latency_ms".into(),
            JsonValue::Float(self.wasted_latency_ms),
        );
        JsonValue::Object(m)
    }
}

/// Fleet-wide summary of detected agent loops, wasted tokens, wasted dollars, and wasted latency.
#[derive(Debug, Clone)]
pub struct AgentLoopReport {
    pub traces_scanned: usize,
    /// Total number of loops detected across all scanned traces (before `cfg.limit` truncation).
    pub loops_detected: usize,
    /// Total wasted spans across all detected loops.
    pub total_wasted_spans: usize,
    /// Total wasted tokens across all detected loops.
    pub total_wasted_tokens: u64,
    /// Total wasted USD cost across all detected loops.
    pub total_wasted_cost_usd: f64,
    /// Total wasted latency (ms) across all detected loops.
    pub total_wasted_latency_ms: f64,
    /// Top findings ranked by `wasted_cost_usd` desc then `wasted_tokens` desc (up to `cfg.limit`).
    pub findings: Vec<AgentLoopFinding>,
}

impl AgentLoopReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "traces_scanned".into(),
            JsonValue::Int(self.traces_scanned as i64),
        );
        m.insert(
            "loops_detected".into(),
            JsonValue::Int(self.loops_detected as i64),
        );
        m.insert(
            "total_wasted_spans".into(),
            JsonValue::Int(self.total_wasted_spans as i64),
        );
        m.insert(
            "total_wasted_tokens".into(),
            JsonValue::Int(self.total_wasted_tokens as i64),
        );
        m.insert(
            "total_wasted_cost_usd".into(),
            JsonValue::Float(self.total_wasted_cost_usd),
        );
        m.insert(
            "total_wasted_latency_ms".into(),
            JsonValue::Float(self.total_wasted_latency_ms),
        );
        m.insert(
            "findings".into(),
            JsonValue::Array(self.findings.iter().map(AgentLoopFinding::to_json).collect()),
        );
        JsonValue::Object(m)
    }

    pub fn to_sql_rows(&self) -> (Vec<String>, Vec<Vec<JsonValue>>) {
        let cols = vec![
            "trace_id".into(),
            "project_id".into(),
            "loop_kind".into(),
            "signature".into(),
            "start_step".into(),
            "repeat_count".into(),
            "wasted_spans".into(),
            "wasted_tokens".into(),
            "wasted_cost_usd".into(),
            "wasted_latency_ms".into(),
        ];
        let rows = self
            .findings
            .iter()
            .map(|f| {
                vec![
                    JsonValue::String(f.trace_id.clone()),
                    JsonValue::String(f.project_id.clone()),
                    JsonValue::String(f.loop_kind.as_str().to_string()),
                    JsonValue::String(f.signature.clone()),
                    JsonValue::Int(f.start_step as i64),
                    JsonValue::Int(f.repeat_count as i64),
                    JsonValue::Int(f.wasted_spans as i64),
                    JsonValue::Int(f.wasted_tokens as i64),
                    JsonValue::Float(f.wasted_cost_usd),
                    JsonValue::Float(f.wasted_latency_ms),
                ]
            })
            .collect();
        (cols, rows)
    }
}

struct CompactSpanSig {
    exact_hash: [u8; 32],
    action_hash: [u8; 32],
    label: String,
    is_llm: bool,
    is_tool_like: bool,
}

fn build_span_signature(s: &Span) -> CompactSpanSig {
    let is_llm = s.kind == SpanKind::Llm;
    let is_tool_like = matches!(s.kind, SpanKind::Tool | SpanKind::Mcp | SpanKind::Retriever)
        || !s.tool_name.is_empty()
        || s.tool_args_ref.is_some()
        || !s.tool_args.is_empty();

    let label = if !s.tool_name.is_empty() {
        s.tool_name.clone()
    } else if !s.name.is_empty() {
        s.name.clone()
    } else if !s.model.is_empty() {
        s.model.clone()
    } else {
        s.kind.as_str().to_string()
    };

    let mut ah = Blake3Hasher::new();
    ah.update(&[s.kind as u8, 0x1F]);
    ah.update(label.as_bytes());
    let action_hash = ah.finalize();

    let mut eh = Blake3Hasher::new();
    eh.update(&action_hash);
    eh.update(&[0x1E]);
    if let Some(args_ref) = s.tool_args_ref {
        eh.update(&[0x01]);
        eh.update(&args_ref.0);
    } else if !s.tool_args.is_empty() {
        eh.update(&[0x01]);
        let arg_digest = crate::crypto::blake3::hash(s.tool_args.as_bytes());
        eh.update(&arg_digest);
    } else {
        eh.update(&[0x00]);
    }
    let exact_hash = eh.finalize();

    CompactSpanSig {
        exact_hash,
        action_hash,
        label,
        is_llm,
        is_tool_like,
    }
}

fn sum_wasted_metrics(slice: &[&Span]) -> (u64, f64, f64) {
    let mut tokens = 0u64;
    let mut cost = 0.0;
    let mut latency_ms = 0.0;
    for s in slice {
        tokens = tokens.saturating_add(s.total_tokens());
        cost += s.cost_usd;
        latency_ms += s.duration_ms();
    }
    (tokens, cost, latency_ms)
}

fn is_bloat_spiral_window(spans: &[&Span], llm_idxs: &[usize], min_bloat: usize) -> bool {
    if llm_idxs.len() < min_bloat {
        return false;
    }
    for w in llm_idxs.windows(2) {
        if spans[w[1]].input_tokens <= spans[w[0]].input_tokens {
            return false;
        }
    }
    let win_start = llm_idxs[0];
    let win_end = *llm_idxs.last().unwrap();
    let first_in = spans[win_start].input_tokens;
    let last_in = spans[win_end].input_tokens;
    if first_in == 0 || last_in <= first_in {
        return false;
    }

    let has_error = spans[win_start..=win_end]
        .iter()
        .any(|s| s.status == SpanStatus::Error);
    let has_truncation = spans[win_start..=win_end].iter().any(|s| {
        matches!(
            s.finish_reason.to_ascii_lowercase().as_str(),
            "length" | "max_tokens" | "error"
        )
    });
    if has_error || has_truncation {
        return true;
    }

    let total_delta = last_in.saturating_sub(first_in);
    let growth_ratio = (last_in as f64) / (first_in as f64);
    let steep_every_step = llm_idxs.windows(2).all(|w| {
        let prev = spans[w[0]].input_tokens;
        let cur = spans[w[1]].input_tokens;
        cur.saturating_sub(prev) >= 1000 || (cur as f64) >= (prev as f64) * 1.5
    });
    steep_every_step && growth_ratio >= 2.0 && total_delta >= 2000
}

/// Detect consecutive tool thrash, oscillating `A <-> B` cycles, and context-bloat retry spirals
/// across a batch of spans without double-counting overlapping spans.
pub fn detect_agent_loops(spans: &[Span], cfg: &AgentLoopConfig) -> AgentLoopReport {
    let mut by_trace: BTreeMap<TraceId, Vec<&Span>> = BTreeMap::new();
    for sp in spans {
        by_trace.entry(sp.trace_id).or_default().push(sp);
    }

    let traces_scanned = by_trace.len();
    let min_consec = cfg.min_consecutive_repeats.max(2);
    let min_cycles = cfg.min_oscillation_cycles.max(2);
    let min_bloat = cfg.min_bloat_retries.max(2);

    let mut all_findings: Vec<AgentLoopFinding> = Vec::new();

    for (_tid, mut trace_spans) in by_trace {
        if trace_spans.len() < 2 {
            continue;
        }
        trace_spans.sort_by(|a, b| {
            a.start_ns
                .cmp(&b.start_ns)
                .then_with(|| a.step_index.cmp(&b.step_index))
                .then_with(|| a.span_id.cmp(&b.span_id))
        });

        let trace_id = trace_spans[0].display_trace_id().into_owned();
        let project_id = trace_spans
            .iter()
            .map(|s| s.tenant_scope())
            .find(|p| !p.is_empty())
            .unwrap_or_default();
        let has_explicit_steps = trace_spans.iter().any(|s| s.step_index > 0);
        let step_of = |idx: usize| -> usize {
            if has_explicit_steps {
                trace_spans[idx].step_index as usize
            } else {
                idx
            }
        };

        let n = trace_spans.len();
        let sigs: Vec<CompactSpanSig> = trace_spans
            .iter()
            .map(|s| build_span_signature(s))
            .collect();
        let mut claimed = vec![false; n];

        // Pass 1: ConsecutiveToolThrash — identical consecutive tool/action calls (`A, A, A, ...`).
        let mut i = 0usize;
        while i < n {
            if claimed[i] || !sigs[i].is_tool_like {
                i += 1;
                continue;
            }
            let target = sigs[i].exact_hash;
            let mut end = i + 1;
            while end < n
                && !claimed[end]
                && sigs[end].is_tool_like
                && sigs[end].exact_hash == target
            {
                end += 1;
            }
            let run_len = end - i;
            if run_len >= min_consec {
                let wasted = &trace_spans[i + 1..end];
                let (wasted_tokens, wasted_cost_usd, wasted_latency_ms) =
                    sum_wasted_metrics(wasted);
                all_findings.push(AgentLoopFinding {
                    trace_id: trace_id.clone(),
                    project_id: project_id.clone(),
                    loop_kind: AgentLoopKind::ConsecutiveToolThrash,
                    signature: sigs[i].label.clone(),
                    start_step: step_of(i),
                    repeat_count: run_len,
                    wasted_spans: wasted.len(),
                    wasted_tokens,
                    wasted_cost_usd,
                    wasted_latency_ms,
                });
                claimed[i..end].fill(true);
                i = end;
            } else {
                i += 1;
            }
        }

        // Pass 2: ContextBloatRetrySpiral — monotonically escalating LLM `input_tokens` across
        // unclaimed contiguous segments (tolerating intermediate tool/error spans inside the
        // spiral). Runs before `OscillatingCycle` so `LLM(2k)->TOOL(err)->LLM(6k)->TOOL(err)->LLM(12k)`
        // is accurately diagnosed as a context-bloat retry spiral rather than split into a
        // shorter generic oscillation sub-slice.
        let mut seg_start = 0usize;
        while seg_start < n {
            while seg_start < n && claimed[seg_start] {
                seg_start += 1;
            }
            if seg_start >= n {
                break;
            }
            let mut seg_end = seg_start;
            while seg_end < n && !claimed[seg_end] {
                seg_end += 1;
            }

            let llm_idxs: Vec<usize> = (seg_start..seg_end)
                .filter(|&k| sigs[k].is_llm && trace_spans[k].input_tokens > 0)
                .collect();

            let mut r = 0usize;
            while r < llm_idxs.len() {
                let mut r_end = r + 1;
                while r_end < llm_idxs.len()
                    && trace_spans[llm_idxs[r_end]].input_tokens
                        > trace_spans[llm_idxs[r_end - 1]].input_tokens
                {
                    r_end += 1;
                }

                // A run with an error or a truncated reply counts as a whole, however small its
                // steps are. Only a run that fails as a whole is split at each small step, so a
                // steep part of it is still found.
                let whole = is_bloat_spiral_window(&trace_spans, &llm_idxs[r..r_end], min_bloat);
                let mut candidate_start = r;
                while candidate_start < r_end {
                    let mut candidate_end = if whole { r_end } else { candidate_start + 1 };
                    while candidate_end < r_end {
                        let prev = trace_spans[llm_idxs[candidate_end - 1]].input_tokens;
                        let cur = trace_spans[llm_idxs[candidate_end]].input_tokens;
                        let steep = cur.saturating_sub(prev) >= 1000
                            || (cur as f64) >= (prev as f64) * 1.5;
                        if !steep {
                            break;
                        }
                        candidate_end += 1;
                    }
                    let run_slice = &llm_idxs[candidate_start..candidate_end];
                    if is_bloat_spiral_window(&trace_spans, run_slice, min_bloat) {
                        let win_start = run_slice[0];
                        let win_end = *run_slice.last().unwrap();
                        let wasted = &trace_spans[win_start + 1..=win_end];
                        let (wasted_tokens, wasted_cost_usd, wasted_latency_ms) =
                            sum_wasted_metrics(wasted);
                        let first_span = trace_spans[win_start];
                        let model_label = if !first_span.model.is_empty() {
                            first_span.model.as_str()
                        } else if !first_span.name.is_empty() {
                            first_span.name.as_str()
                        } else {
                            "LLM"
                        };
                        let signature = format!(
                            "{model_label} ({} -> {} input_tokens)",
                            first_span.input_tokens, trace_spans[win_end].input_tokens
                        );
                        all_findings.push(AgentLoopFinding {
                            trace_id: trace_id.clone(),
                            project_id: project_id.clone(),
                            loop_kind: AgentLoopKind::ContextBloatRetrySpiral,
                            signature,
                            start_step: step_of(win_start),
                            repeat_count: run_slice.len(),
                            wasted_spans: wasted.len(),
                            wasted_tokens,
                            wasted_cost_usd,
                            wasted_latency_ms,
                        });
                        claimed[win_start..=win_end].fill(true);
                    }
                    // A failed short candidate advances one LLM at a time so a later
                    // steep suffix is still considered. A diagnosed candidate is consumed.
                    if candidate_end - candidate_start >= min_bloat {
                        candidate_start = candidate_end;
                    } else {
                        candidate_start += 1;
                    }
                }
                r = r_end;
            }

            seg_start = seg_end;
        }

        // Pass 3: OscillatingCycle — alternating `A -> B -> A -> B` ping-pong cycles over
        // unclaimed spans.
        let mut i = 0usize;
        while i + 2 * min_cycles <= n {
            if claimed[i] || claimed[i + 1] {
                i += 1;
                continue;
            }
            let a_hash = sigs[i].action_hash;
            let b_hash = sigs[i + 1].action_hash;
            if a_hash == b_hash {
                i += 1;
                continue;
            }

            let mut cycles = 1usize;
            while i + 2 * (cycles + 1) <= n {
                let p0 = i + 2 * cycles;
                let p1 = p0 + 1;
                if !claimed[p0]
                    && !claimed[p1]
                    && sigs[p0].action_hash == a_hash
                    && sigs[p1].action_hash == b_hash
                {
                    cycles += 1;
                } else {
                    break;
                }
            }

            if cycles >= min_cycles {
                let end = i + 2 * cycles;
                let wasted = &trace_spans[i + 2..end];
                let (wasted_tokens, wasted_cost_usd, wasted_latency_ms) =
                    sum_wasted_metrics(wasted);
                all_findings.push(AgentLoopFinding {
                    trace_id: trace_id.clone(),
                    project_id: project_id.clone(),
                    loop_kind: AgentLoopKind::OscillatingCycle,
                    signature: format!("{} <-> {}", sigs[i].label, sigs[i + 1].label),
                    start_step: step_of(i),
                    repeat_count: cycles,
                    wasted_spans: wasted.len(),
                    wasted_tokens,
                    wasted_cost_usd,
                    wasted_latency_ms,
                });
                claimed[i..end].fill(true);
                i = end;
            } else {
                i += 1;
            }
        }
    }

    all_findings.sort_by(|a, b| {
        b.wasted_cost_usd
            .total_cmp(&a.wasted_cost_usd)
            .then_with(|| b.wasted_tokens.cmp(&a.wasted_tokens))
            .then_with(|| b.wasted_spans.cmp(&a.wasted_spans))
            .then_with(|| a.trace_id.cmp(&b.trace_id))
            .then_with(|| a.start_step.cmp(&b.start_step))
    });

    let loops_detected = all_findings.len();
    let total_wasted_spans: usize = all_findings.iter().map(|f| f.wasted_spans).sum();
    let total_wasted_tokens: u64 = all_findings.iter().map(|f| f.wasted_tokens).sum();
    let total_wasted_cost_usd: f64 = all_findings.iter().map(|f| f.wasted_cost_usd).sum();
    let total_wasted_latency_ms: f64 = all_findings.iter().map(|f| f.wasted_latency_ms).sum();

    all_findings.truncate(cfg.limit);

    AgentLoopReport {
        traces_scanned,
        loops_detected,
        total_wasted_spans,
        total_wasted_tokens,
        total_wasted_cost_usd,
        total_wasted_latency_ms,
        findings: all_findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;
    use crate::model::span::ChatMessage;
    use crate::storage::merkle_dag::MerkleDagStore;

    fn temp_kv_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "trajectdb_kv_telemetry_{tag}_{}",
            SpanId::new_random().to_hex()
        ))
    }

    #[test]
    fn test_kv_cache_turn1_timestamp_bust_10k_across_20_traces_zero_chunk_reads() {
        let dir = temp_kv_dir("turn1_bust");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        // Shared 500-token system prompt (~2000 chars).
        let sys_msg = ChatMessage::new("system", "S".repeat(1_984));
        // Massive 10,000-token static context (~40,000 chars) placed AFTER a dynamic timestamp!
        let big_ctx = ChatMessage::new("user", "C".repeat(39_984));

        let (sys_head, _) = store.intern_messages(std::slice::from_ref(&sys_msg)).unwrap();
        let expected_parent_hash = sys_head.unwrap().to_hex();

        let mut spans = Vec::with_capacity(20);
        let mut per_trace_suffix_tokens = 0u64;
        let mut per_trace_sys_tokens = 0u64;

        for i in 0..20u64 {
            let ts_msg = ChatMessage::new(
                "user",
                format!("Current timestamp: 2026-12-05T03:37:{i:02}Z"),
            );
            let msgs = vec![sys_msg.clone(), ts_msg, big_ctx.clone()];
            let (head_opt, depth) = store.intern_messages(&msgs).unwrap();
            let head = head_opt.unwrap();

            if i == 0 {
                let chain = store.node_chain(head).unwrap();
                assert_eq!(chain.len(), 3);
                per_trace_sys_tokens = chain[0].approx_tokens as u64;
                per_trace_suffix_tokens =
                    (chain[1].approx_tokens as u64) + (chain[2].approx_tokens as u64);
                assert!(
                    per_trace_suffix_tokens >= 10_000,
                    "expected >=10K suffix tokens, got {per_trace_suffix_tokens}"
                );
            }

            spans.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("llm_call_{i}"),
                kind: SpanKind::Llm,
                start_ns: 1_000_000 + i * 1_000_000,
                end_ns: 1_500_000 + i * 1_000_000,
                status: SpanStatus::Ok,
                step_index: 0,
                context_dag_head: Some(head),
                context_depth: depth,
                ..Default::default()
            });
        }

        let handle = store.read_handle();
        handle.clear_solid_caches();
        assert_eq!(handle.chunk_reads(), 0);

        let cfg = KvCacheAnalysisConfig::default(); // $3.00/1M uncached, $0.30/1M cached
        let report = analyze_kv_cache_cliffs(&spans, &handle, &cfg).unwrap();

        // Strictly ZERO chunk reads when `hydrate_cliff_samples == false`!
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(report.traces_analyzed, 20);
        assert_eq!(report.spans_analyzed, 20);

        // Exact token & dollar math:
        // Trace 0 cold-loads `sys + suffix`; traces 1..19 hit `sys` (19 * sys) and miss `suffix` (19 * suffix).
        let expected_total = 20 * (per_trace_sys_tokens + per_trace_suffix_tokens);
        let expected_cached = 19 * per_trace_sys_tokens;
        let expected_uncached = expected_total - expected_cached;
        assert_eq!(report.total_prompt_tokens, expected_total);
        assert_eq!(report.cached_prefix_tokens, expected_cached);
        assert_eq!(report.uncached_tokens, expected_uncached);
        assert!(
            (report.cache_hit_ratio - (expected_cached as f64 / expected_total as f64)).abs()
                < 1e-12
        );

        let delta_rate = (3.0 - 0.30) / 1_000_000.0;
        assert!(
            (report.estimated_savings_usd - (expected_cached as f64) * delta_rate).abs() < 1e-12
        );
        assert!(
            (report.wasted_miss_cost_usd - (expected_uncached as f64) * delta_rate).abs() < 1e-12
        );

        // Exact cliff detection at parent = sys_head, mutation_depth = 1!
        assert_eq!(report.cliffs.len(), 1);
        let cliff = &report.cliffs[0];
        assert_eq!(cliff.parent_prefix_hash, expected_parent_hash);
        assert_eq!(cliff.mutation_depth, 1);
        assert_eq!(cliff.distinct_divergent_children, 20);
        assert_eq!(cliff.affected_traces, 20);
        assert_eq!(
            cliff.total_suffix_tokens_invalidated,
            20 * per_trace_suffix_tokens
        );
        let expected_cliff_waste = (20 * per_trace_suffix_tokens) as f64 * delta_rate;
        assert!((cliff.wasted_cost_usd - expected_cliff_waste).abs() < 1e-12);
        assert!(cliff.sample_mutated_preview.is_none());

        // Verify JSON + SQL rows.
        let (cols, rows) = report.to_sql_rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(cols.len(), rows[0].len());
        let j = report.to_json();
        assert_eq!(j.get("traces_analyzed").and_then(|v| v.as_i64()), Some(20));

        // Optional sample hydration reads at most 1 chunk per cliff!
        let mut hydrated_cfg = cfg.clone();
        hydrated_cfg.hydrate_cliff_samples = true;
        let hydrated_report = analyze_kv_cache_cliffs(&spans, &handle, &hydrated_cfg).unwrap();
        assert_eq!(handle.chunk_reads(), 1);
        assert!(hydrated_report.cliffs[0]
            .sample_mutated_preview
            .as_deref()
            .unwrap()
            .contains("Current timestamp:"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_kv_cache_uses_model_pricing_for_columnar_fallback() {
        let dir = temp_kv_dir("model_pricing");
        let store = MerkleDagStore::open(&dir).unwrap();
        let spans = vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o-mini".into(),
            input_tokens: 1_000,
            cache_read_tokens: 0,
            ..Default::default()
        }];
        let report = analyze_kv_cache_cliffs(
            &spans,
            &store.read_handle(),
            &KvCacheAnalysisConfig::default(),
        )
        .unwrap();
        // gpt-4o-mini is $0.15/$0.075 per million, so 1,000 uncached tokens cost $0.000075.
        assert!((report.wasted_miss_cost_usd - 0.000075).abs() < 1e-12);
        assert!((report.estimated_savings_usd).abs() < 1e-12);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_kv_cache_fallback_without_dag_head_and_turn0_root_cliff() {
        let dir = temp_kv_dir("fallback_and_root");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        // 3 traces mutating turn 0 (`<root>`) + 1 trace without `context_dag_head`.
        let mut spans = Vec::new();
        for i in 0..3u64 {
            let msgs = vec![
                ChatMessage::new("system", format!("Dynamic sys prompt UUID-{i}")),
                ChatMessage::new("user", "payload ".repeat(500)),
            ];
            let (head, depth) = store.intern_messages(&msgs).unwrap();
            spans.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                start_ns: i * 1000,
                end_ns: i * 1000 + 500,
                context_dag_head: head,
                context_depth: depth,
                ..Default::default()
            });
        }
        // Fallback span without Merkle head: 1000 input, 700 cached, 300 uncached.
        spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            start_ns: 99_000,
            end_ns: 100_000,
            input_tokens: 1_000,
            cache_read_tokens: 700,
            context_dag_head: None,
            ..Default::default()
        });

        let handle = store.read_handle();
        let report =
            analyze_kv_cache_cliffs(&spans, &handle, &KvCacheAnalysisConfig::default()).unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(report.traces_analyzed, 4);
        assert_eq!(report.cached_prefix_tokens, 700);
        assert_eq!(report.cliffs.len(), 1);
        assert_eq!(report.cliffs[0].parent_prefix_hash, "<root>");
        assert_eq!(report.cliffs[0].mutation_depth, 0);
        assert_eq!(report.cliffs[0].distinct_divergent_children, 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_agent_loops_all_three_pathologies_and_no_double_counting() {
        let mut spans = Vec::new();

        // Trace 1: ConsecutiveToolThrash — 4 consecutive identical `sql_query` calls.
        let t_thrash = TraceId([0x11; 16]);
        for step in 0..4u32 {
            let mut sp = Span {
                trace_id: t_thrash,
                span_id: SpanId::new_random(),
                name: "run_sql".into(),
                kind: SpanKind::Tool,
                tool_name: "sql_query".into(),
                tool_args: "{\"sql\":\"SELECT * FROM missing\"}".into(),
                start_ns: (step as u64) * 10_000_000,
                end_ns: (step as u64) * 10_000_000 + 5_000_000, // 5ms each
                status: SpanStatus::Error,
                input_tokens: 200,
                output_tokens: 50,
                cost_usd: 0.02,
                step_index: step,
                ..Default::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("proj_alpha".into()));
            spans.push(sp);
        }

        // Trace 2: OscillatingCycle — `search_docs -> parse_json -> search_docs -> parse_json -> search_docs -> parse_json` (3 cycles).
        let t_osc = TraceId([0x22; 16]);
        for step in 0..6u32 {
            let tool = if step % 2 == 0 {
                "search_docs"
            } else {
                "parse_json"
            };
            spans.push(Span {
                trace_id: t_osc,
                span_id: SpanId::new_random(),
                name: tool.into(),
                kind: SpanKind::Tool,
                tool_name: tool.into(),
                tool_args: format!("{{\"iter\":{step}}}"),
                start_ns: (step as u64) * 20_000_000,
                end_ns: (step as u64) * 20_000_000 + 10_000_000, // 10ms each
                status: SpanStatus::Ok,
                input_tokens: 300,
                output_tokens: 100,
                cost_usd: 0.05,
                step_index: step,
                ..Default::default()
            });
        }

        // Trace 3: ContextBloatRetrySpiral — alternating LLM (escalating 2K -> 6K -> 12K -> 20K) + error tool retries.
        let t_bloat = TraceId([0x33; 16]);
        let llm_inputs = [2_000u64, 6_000, 12_000, 20_000];
        let mut step_ctr = 0u32;
        for (idx, &inp) in llm_inputs.iter().enumerate() {
            spans.push(Span {
                trace_id: t_bloat,
                span_id: SpanId::new_random(),
                name: "llm_retry".into(),
                kind: SpanKind::Llm,
                model: "claude-sonnet-4".into(),
                start_ns: (step_ctr as u64) * 100_000_000,
                end_ns: (step_ctr as u64) * 100_000_000 + 50_000_000, // 50ms each
                status: SpanStatus::Ok,
                input_tokens: inp,
                output_tokens: 500,
                cost_usd: 0.10,
                step_index: step_ctr,
                ..Default::default()
            });
            step_ctr += 1;
            if idx + 1 < llm_inputs.len() {
                spans.push(Span {
                    trace_id: t_bloat,
                    span_id: SpanId::new_random(),
                    name: "compile_code".into(),
                    kind: SpanKind::Tool,
                    tool_name: "cargo_check".into(),
                    start_ns: (step_ctr as u64) * 100_000_000,
                    end_ns: (step_ctr as u64) * 100_000_000 + 25_000_000, // 25ms each
                    status: SpanStatus::Error,
                    input_tokens: 0,
                    output_tokens: 0,
                    cost_usd: 0.0,
                    step_index: step_ctr,
                    ..Default::default()
                });
                step_ctr += 1;
            }
        }

        // Trace 4: Healthy normal multi-turn trace (must NOT be flagged!).
        let t_healthy = TraceId([0x44; 16]);
        for (step, (kind, name, inp)) in [
            (SpanKind::Llm, "turn_0", 500u64),
            (SpanKind::Tool, "read_file", 0),
            (SpanKind::Llm, "turn_1", 700),
            (SpanKind::Tool, "edit_file", 0),
            (SpanKind::Llm, "turn_2", 850),
        ]
        .into_iter()
        .enumerate()
        {
            spans.push(Span {
                trace_id: t_healthy,
                span_id: SpanId::new_random(),
                name: name.into(),
                kind,
                tool_name: if kind == SpanKind::Tool {
                    name.into()
                } else {
                    String::new()
                },
                start_ns: (step as u64) * 10_000_000,
                end_ns: (step as u64) * 10_000_000 + 5_000_000,
                status: SpanStatus::Ok,
                input_tokens: inp,
                output_tokens: 100,
                cost_usd: 0.005,
                step_index: step as u32,
                ..Default::default()
            });
        }

        let report = detect_agent_loops(&spans, &AgentLoopConfig::default());
        assert_eq!(report.traces_scanned, 4);
        assert_eq!(report.loops_detected, 3);
        assert_eq!(report.findings.len(), 3);

        // Ranked by wasted_cost_usd descending:
        // 1. ContextBloatRetrySpiral: 3 wasted LLM retries × $0.10 = $0.30 (6 wasted spans: 3 LLM + 3 error tools)
        // 2. OscillatingCycle: 4 wasted spans × $0.05 = $0.20 (3 cycles -> 2 wasted cycles)
        // 3. ConsecutiveToolThrash: 3 wasted spans × $0.02 = $0.06
        let f0 = &report.findings[0];
        assert_eq!(f0.loop_kind, AgentLoopKind::ContextBloatRetrySpiral);
        assert_eq!(f0.repeat_count, 4);
        assert_eq!(f0.wasted_spans, 6);
        assert_eq!(f0.wasted_tokens, (6_000 + 500) + (12_000 + 500) + (20_000 + 500));
        assert!((f0.wasted_cost_usd - 0.30).abs() < 1e-9);
        assert!((f0.wasted_latency_ms - 225.0).abs() < 1e-6);

        let f1 = &report.findings[1];
        assert_eq!(f1.loop_kind, AgentLoopKind::OscillatingCycle);
        assert_eq!(f1.signature, "search_docs <-> parse_json");
        assert_eq!(f1.repeat_count, 3);
        assert_eq!(f1.wasted_spans, 4);
        assert_eq!(f1.wasted_tokens, 4 * 400);
        assert!((f1.wasted_cost_usd - 0.20).abs() < 1e-9);
        assert!((f1.wasted_latency_ms - 40.0).abs() < 1e-6);

        let f2 = &report.findings[2];
        assert_eq!(f2.loop_kind, AgentLoopKind::ConsecutiveToolThrash);
        assert_eq!(f2.project_id, "proj_alpha");
        assert_eq!(f2.signature, "sql_query");
        assert_eq!(f2.start_step, 0);
        assert_eq!(f2.repeat_count, 4);
        assert_eq!(f2.wasted_spans, 3);
        assert_eq!(f2.wasted_tokens, 3 * 250);
        assert!((f2.wasted_cost_usd - 0.06).abs() < 1e-9);
        assert!((f2.wasted_latency_ms - 15.0).abs() < 1e-6);

        assert_eq!(report.total_wasted_spans, 6 + 4 + 3);
        assert!((report.total_wasted_cost_usd - 0.56).abs() < 1e-9);

        let (cols, rows) = report.to_sql_rows();
        assert_eq!(rows.len(), 3);
        assert_eq!(cols.len(), rows[0].len());
        let j = report.to_json();
        assert_eq!(j.get("loops_detected").and_then(|v| v.as_i64()), Some(3));
    }

    #[test]
    fn test_kv_cache_perfect_reuse_zero_cliffs_and_cliff_ranking() {
        let dir = temp_kv_dir("perfect_and_rank");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let msgs = vec![
            ChatMessage::new("system", "Stable system prompt ".repeat(100)),
            ChatMessage::new("user", "Stable static knowledge base ".repeat(400)),
        ];
        let (head, depth) = store.intern_messages(&msgs).unwrap();
        let head = head.unwrap();
        let per_trace_tokens: u64 = store
            .node_chain(head)
            .unwrap()
            .iter()
            .map(|n| n.approx_tokens as u64)
            .sum();

        let spans: Vec<Span> = (0..10u64)
            .map(|i| Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                start_ns: i * 1_000,
                end_ns: i * 1_000 + 500,
                context_dag_head: Some(head),
                context_depth: depth,
                ..Default::default()
            })
            .collect();

        let handle = store.read_handle();
        handle.clear_solid_caches();
        let report =
            analyze_kv_cache_cliffs(&spans, &handle, &KvCacheAnalysisConfig::default()).unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        assert!(report.cliffs.is_empty());
        assert_eq!(report.total_prompt_tokens, 10 * per_trace_tokens);
        assert_eq!(report.cached_prefix_tokens, 9 * per_trace_tokens);
        assert_eq!(report.uncached_tokens, per_trace_tokens);
        assert!((report.cache_hit_ratio - 0.9).abs() < 1e-12);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_agent_loops_args_ref_pure_llm_bloat_multi_loop_same_trace_and_limit() {
        let mut spans = Vec::new();

        // Trace A: TWO distinct non-overlapping loops in the SAME trace:
        // Steps 0..3: ConsecutiveToolThrash via identical `tool_args_ref`.
        // Steps 3..7: OscillatingCycle `fetch <-> validate`.
        let trace_a = TraceId([0xAA; 16]);
        let same_args = Hash256::of(b"{\"q\":\"same\"}");
        for step in 0..3u32 {
            spans.push(Span {
                trace_id: trace_a,
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "lookup".into(),
                tool_args_ref: Some(same_args),
                start_ns: (step as u64) * 1_000_000,
                end_ns: (step as u64) * 1_000_000 + 500_000,
                input_tokens: 100,
                cost_usd: 0.01,
                step_index: step,
                ..Default::default()
            });
        }
        for k in 0..4u32 {
            let step = 3 + k;
            let tool = if k % 2 == 0 { "fetch" } else { "validate" };
            spans.push(Span {
                trace_id: trace_a,
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: tool.into(),
                start_ns: (step as u64) * 1_000_000,
                end_ns: (step as u64) * 1_000_000 + 500_000,
                input_tokens: 150,
                cost_usd: 0.02,
                step_index: step,
                ..Default::default()
            });
        }

        // Trace B: Different `tool_args_ref` on consecutive calls -> NOT ConsecutiveToolThrash!
        let trace_b = TraceId([0xBB; 16]);
        for step in 0..4u32 {
            spans.push(Span {
                trace_id: trace_b,
                span_id: SpanId::new_random(),
                kind: SpanKind::Tool,
                tool_name: "lookup".into(),
                tool_args_ref: Some(Hash256::of(&step.to_le_bytes())),
                start_ns: (step as u64) * 1_000_000,
                end_ns: (step as u64) * 1_000_000 + 500_000,
                cost_usd: 0.01,
                step_index: step,
                ..Default::default()
            });
        }

        // Trace C: Pure LLM steep context bloat (OK status, no errors) 1000 -> 2500 -> 6000 -> 14000.
        let trace_c = TraceId([0xCC; 16]);
        for (step, inp) in [1_000u64, 2_500, 6_000, 14_000].into_iter().enumerate() {
            spans.push(Span {
                trace_id: trace_c,
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                model: "gpt-4o".into(),
                start_ns: (step as u64) * 1_000_000,
                end_ns: (step as u64) * 1_000_000 + 500_000,
                status: SpanStatus::Ok,
                input_tokens: inp,
                output_tokens: 200,
                cost_usd: 0.08,
                step_index: step as u32,
                ..Default::default()
            });
        }

        // Verify limit=2 caps returned findings while preserving total fleet waste metrics.
        let cfg = AgentLoopConfig {
            limit: 2,
            ..Default::default()
        };
        let report = detect_agent_loops(&spans, &cfg);
        assert_eq!(report.traces_scanned, 3);
        assert_eq!(report.loops_detected, 3);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(
            report.findings[0].loop_kind,
            AgentLoopKind::ContextBloatRetrySpiral
        );
        assert_eq!(report.findings[1].loop_kind, AgentLoopKind::OscillatingCycle);
        // Total includes all 3 detected loops (0.24 + 0.04 + 0.02 = 0.30).
        assert!((report.total_wasted_cost_usd - 0.30).abs() < 1e-9);
    }
}
