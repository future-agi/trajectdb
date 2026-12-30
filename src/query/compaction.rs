//! Native AI Agent Context-Compaction Rehydration & Forensics Engine (`v1.9.0`).
//!
//! Operates directly over first-class [`CompactionEdge`] (`EDGE_COMPACTION_SUMMARY`) links inside
//! [`MerkleDagStore`]:
//! - **Rehydration (`rehydrate_trajectory`)**: iterative `O(|V|)` (zero recursion, stack-safe even
//!   for 500–1024 deep compaction chains!) reconstruction in `ExactLlmView`, `FullLossless`, and
//!   `AtTurn(N)` modes with SHA-256 verification digests and exact boundary markers.
//! - **Compaction & KV-Cache Forensics (`analyze_compaction` / `analyze_compaction_with_turns`)**:
//!   compression ratios, cumulative tokens saved, genuine prompt-mutation vs intentional-compaction
//!   KV-cache cliff attribution, and deterministic pure-Rust dropped-entity / fact recall.
//! - **Fleet Failure Causality (`analyze_fleet_compaction_causality`)**: `O(|V|)` DAG-memoized
//!   Mutual Information + Pearson `χ²` + G-test + Lift statistics identifying which compaction
//!   strategies, depths, or entity-drop regimes causally drive downstream agent failure — with
//!   zero LLM calls.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::codec::base64::hex_encode;
use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3::Blake3Hasher;
pub use crate::edge_compaction::{
    compute_entity_recall, extract_entities_from_text, EntityKind, EntityRecallReport,
    ExtractedEntity,
};
use crate::error::{DbError, Result};
use crate::model::ids::Hash256;
use crate::model::span::{ChatMessage, ToolCall};
use crate::storage::merkle_dag::{
    CompactionEdge, DagNode, MerkleDagStore, MerkleReadHandle, MAX_COMPACTION_CHAIN_DEPTH,
};

// ================================================================================================
// 1. Rehydration Modes & Result Types
// ================================================================================================

/// Hard upper bound on materialized turns per trajectory rehydration (RT4-P0-4 DoS/OOM guard).
pub const MAX_REHYDRATED_TURNS: usize = 262_144;
/// Hard upper bound on iterative DFS stack transitions during rehydration/timeline resolution.
pub const MAX_DFS_STEPS: usize = 1_000_000;

/// Mode controlling how [`rehydrate_trajectory`] resolves compaction edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RehydrateMode {
    /// Exact prompt context the LLM actually saw at the latest turn, substituting compacted
    /// turn ranges with their summary nodes.
    ExactLlmView,
    /// Iteratively expand `1..K` nested compaction boundaries in `O(|V|)` (zero recursion,
    /// stack-safe!) to recover 100% of original uncompacted turns in chronological order.
    FullLossless,
    /// Exact prompt context the LLM actually saw at 0-based chronological turn index `N`
    /// across arbitrary multi-compaction chains.
    AtTurn(usize),
}

impl RehydrateMode {
    pub fn label(&self) -> String {
        match self {
            RehydrateMode::ExactLlmView => "exact_llm_view".to_string(),
            RehydrateMode::FullLossless => "full_lossless".to_string(),
            RehydrateMode::AtTurn(n) => format!("at_turn:{n}"),
        }
    }
}

/// One materialized turn in a [`RehydratedTrajectory`].
#[derive(Debug, Clone, PartialEq)]
pub struct RehydratedTurn {
    /// 0-based position in the returned `turns` vector.
    pub turn_index: usize,
    /// 0-based position in the full uncompacted chronological history (`None` for summary turns).
    pub original_turn_index: Option<usize>,
    pub node_hash: [u8; 32],
    pub chunk_hash: [u8; 32],
    pub role: String,
    pub content: String,
    pub name: Option<String>,
    pub tool_call_id: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub parts: Option<Arc<[JsonValue]>>,
    pub approx_tokens: u64,
    pub is_compaction_summary: bool,
    pub compaction_seq: Option<u32>,
    /// Nesting depth from which this turn was recovered (`0` = live uncompacted turn).
    pub compaction_depth: usize,
}

impl RehydratedTurn {
    pub fn to_chat_message(&self) -> ChatMessage {
        ChatMessage {
            role: self.role.clone(),
            content: self.content.clone(),
            name: self.name.clone(),
            tool_call_id: self.tool_call_id.clone(),
            tool_calls: self.tool_calls.clone(),
            parts: self.parts.clone(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("turn_index".into(), JsonValue::Int(self.turn_index as i64));
        m.insert(
            "original_turn_index".into(),
            match self.original_turn_index {
                Some(i) => JsonValue::Int(i as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "node_hash".into(),
            JsonValue::String(hex_encode(&self.node_hash)),
        );
        m.insert(
            "chunk_hash".into(),
            JsonValue::String(hex_encode(&self.chunk_hash)),
        );
        m.insert("role".into(), JsonValue::String(self.role.clone()));
        m.insert("content".into(), JsonValue::String(self.content.clone()));
        if let Some(parts) = &self.parts {
            m.insert("parts".into(), JsonValue::Array(parts.to_vec()));
        }
        m.insert(
            "name".into(),
            match &self.name {
                Some(n) => JsonValue::String(n.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "tool_call_id".into(),
            match &self.tool_call_id {
                Some(id) => JsonValue::String(id.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "tool_calls".into(),
            JsonValue::Array(self.tool_calls.iter().map(ToolCall::to_json).collect()),
        );
        m.insert(
            "approx_tokens".into(),
            JsonValue::Int(self.approx_tokens as i64),
        );
        m.insert(
            "is_compaction_summary".into(),
            JsonValue::Bool(self.is_compaction_summary),
        );
        m.insert(
            "compaction_seq".into(),
            match self.compaction_seq {
                Some(seq) => JsonValue::Int(seq as i64),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "compaction_depth".into(),
            JsonValue::Int(self.compaction_depth as i64),
        );
        JsonValue::Object(m)
    }
}

/// Exact compaction boundary annotation inside a [`RehydratedTrajectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionBoundary {
    pub edge_id: [u8; 32],
    pub compaction_seq: u32,
    pub strategy: String,
    pub summary_node_hash: [u8; 32],
    pub pre_compaction_head: [u8; 32],
    pub post_compaction_first_hash: Option<[u8; 32]>,
    /// Inclusive start turn index in `RehydratedTrajectory::turns`.
    pub start_turn_index: usize,
    /// Exclusive end turn index in `RehydratedTrajectory::turns`.
    pub end_turn_index: usize,
    /// `0` = outermost visible compaction, `1+` = nested inside an outer compaction.
    pub nesting_depth: usize,
    pub compacted_turn_count: usize,
    pub pre_tokens: u64,
    pub summary_tokens: u64,
    pub timestamp_ns: i64,
}

impl CompactionBoundary {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("edge_id".into(), JsonValue::String(hex_encode(&self.edge_id)));
        m.insert(
            "compaction_seq".into(),
            JsonValue::Int(self.compaction_seq as i64),
        );
        m.insert("strategy".into(), JsonValue::String(self.strategy.clone()));
        m.insert(
            "summary_node_hash".into(),
            JsonValue::String(hex_encode(&self.summary_node_hash)),
        );
        m.insert(
            "pre_compaction_head".into(),
            JsonValue::String(hex_encode(&self.pre_compaction_head)),
        );
        m.insert(
            "post_compaction_first_hash".into(),
            match self.post_compaction_first_hash {
                Some(h) => JsonValue::String(hex_encode(&h)),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "start_turn_index".into(),
            JsonValue::Int(self.start_turn_index as i64),
        );
        m.insert(
            "end_turn_index".into(),
            JsonValue::Int(self.end_turn_index as i64),
        );
        m.insert(
            "nesting_depth".into(),
            JsonValue::Int(self.nesting_depth as i64),
        );
        m.insert(
            "compacted_turn_count".into(),
            JsonValue::Int(self.compacted_turn_count as i64),
        );
        m.insert("pre_tokens".into(), JsonValue::Int(self.pre_tokens as i64));
        m.insert(
            "summary_tokens".into(),
            JsonValue::Int(self.summary_tokens as i64),
        );
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns));
        JsonValue::Object(m)
    }
}

/// Complete rehydrated trajectory returned by [`rehydrate_trajectory`].
#[derive(Debug, Clone, PartialEq)]
pub struct RehydratedTrajectory {
    pub trace_id: String,
    pub tenant_id: String,
    pub mode: RehydrateMode,
    pub turns: Vec<RehydratedTurn>,
    pub boundaries: Vec<CompactionBoundary>,
    pub reconstructed_tokens: u64,
    pub original_uncompacted_tokens: u64,
    /// Whether `original_uncompacted_tokens` was computed. `false` when a compacted turn could not
    /// be read, so the full history of the trace is not known.
    pub original_tokens_known: bool,
    /// Canonical SHA-256 digest over the reconstructed message stream (matches [`sha256_messages`]).
    pub sha256_digest: [u8; 32],
    pub compactions_traversed: usize,
}

impl RehydratedTrajectory {
    pub fn sha256_hex(&self) -> String {
        hex_encode(&self.sha256_digest)
    }

    pub fn messages(&self) -> Vec<ChatMessage> {
        self.turns.iter().map(RehydratedTurn::to_chat_message).collect()
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert("mode".into(), JsonValue::String(self.mode.label()));
        m.insert(
            "turn_count".into(),
            JsonValue::Int(self.turns.len() as i64),
        );
        m.insert(
            "turns".into(),
            JsonValue::Array(self.turns.iter().map(RehydratedTurn::to_json).collect()),
        );
        m.insert(
            "boundaries".into(),
            JsonValue::Array(
                self.boundaries
                    .iter()
                    .map(CompactionBoundary::to_json)
                    .collect(),
            ),
        );
        m.insert(
            "reconstructed_tokens".into(),
            JsonValue::Int(self.reconstructed_tokens as i64),
        );
        m.insert(
            "original_uncompacted_tokens".into(),
            if self.original_tokens_known {
                JsonValue::Int(self.original_uncompacted_tokens as i64)
            } else {
                JsonValue::Null
            },
        );
        m.insert(
            "sha256_digest".into(),
            JsonValue::String(self.sha256_hex()),
        );
        m.insert(
            "compactions_traversed".into(),
            JsonValue::Int(self.compactions_traversed as i64),
        );
        JsonValue::Object(m)
    }
}

/// Compute the canonical SHA-256 verification digest over an ordered slice of [`ChatMessage`]s.
/// Matches [`RehydratedTrajectory::sha256_digest`] bit-for-bit for verification parity.
pub fn sha256_messages(messages: &[ChatMessage]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"trajectdb:rehydrate:sha256:v1\0");
    hasher.update((messages.len() as u64).to_le_bytes());
    for msg in messages {
        let canon = msg.canonical_bytes();
        hasher.update((canon.len() as u64).to_le_bytes());
        hasher.update(&canon);
    }
    hasher.finalize().into()
}

// ================================================================================================
// 2. Iterative O(|V|) Trajectory Rehydration Engine
// ================================================================================================

/// Rehydrate a compacted (or uncompacted) trajectory from [`MerkleDagStore`] with strict
/// fail-closed tenant verification and zero recursion.
pub fn rehydrate_trajectory(
    dag: &MerkleDagStore,
    trace_id: &str,
    tenant_id: &str,
    mode: RehydrateMode,
) -> Result<RehydratedTrajectory> {
    rehydrate_trajectory_from_head(dag, trace_id, tenant_id, None, mode)
}

/// Rehydrate a trajectory from an optional explicit `head_override` (e.g., a historical span's
/// `context_dag_head`) while applying all tenant-verified compaction edges for `trace_id`.
pub fn rehydrate_trajectory_from_head(
    dag: &MerkleDagStore,
    trace_id: &str,
    tenant_id: &str,
    head_override: Option<Hash256>,
    mode: RehydrateMode,
) -> Result<RehydratedTrajectory> {
    let merkle = dag.read_handle();
    rehydrate_trajectory_with_handle(&merkle, trace_id, tenant_id, head_override, mode)
}

/// Lock-free rehydration directly over a [`MerkleReadHandle`].
pub fn rehydrate_trajectory_with_handle(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    head_override: Option<Hash256>,
    mode: RehydrateMode,
) -> Result<RehydratedTrajectory> {
    // Strict fail-closed tenant validation via MerkleReadHandle.
    let edges = merkle.compaction_edges_for_trace(trace_id, tenant_id)?;
    let recorded_head = merkle.trace_head(trace_id, tenant_id)?;

    let mut node_cache: HashMap<Hash256, DagNode> = HashMap::new();
    let live_chain = resolve_live_chain_nodes(
        merkle,
        trace_id,
        tenant_id,
        head_override,
        recorded_head,
        &edges,
        &mut node_cache,
    )?;

    let view = TimelineView {
        edge_by_summary: edges.iter().map(|e| (e.summary_node_hash, e)).collect(),
        ..TimelineView::default()
    };

    // Compute exact full-timeline spans iteratively in O(|V|) so we have `original_uncompacted_tokens`,
    // `original_turn_index`, and `AtTurn(N)` span boundaries without ever using call-stack recursion.
    let timeline =
        compute_full_timeline_iterative(merkle, &live_chain, &view, &mut node_cache)?;
    render_trajectory(
        merkle,
        trace_id,
        tenant_id,
        mode,
        &live_chain,
        &view,
        Some(&timeline),
        &mut node_cache,
    )
}

/// The records a trajectory is rendered with. `skip` and `unstored` are filled only by
/// [`rehydrate_trajectory_from_prompts`]; without them every record is expanded in full.
#[derive(Default)]
struct TimelineView<'a> {
    /// Record of each summary node in the chain or inside another record.
    edge_by_summary: HashMap<[u8; 32], &'a CompactionEdge>,
    /// Number of leading compacted turns of a summary that the chain already shows before it.
    skip: HashMap<[u8; 32], usize>,
    /// Summaries that were never stored as a message.
    unstored: HashSet<[u8; 32]>,
}

impl<'a> TimelineView<'a> {
    /// The turns shown when `summary` is expanded.
    fn expansion(&self, summary: &[u8; 32], edge: &'a CompactionEdge) -> &'a [[u8; 32]] {
        let skip = self.skip.get(summary).copied().unwrap_or(0);
        edge.compacted_turn_hashes.get(skip..).unwrap_or(&[])
    }
}

/// Render a resolved chain in `mode`. `timeline` may be absent only for `ExactLlmView`; the
/// original turn numbers and token total are then unknown.
#[allow(clippy::too_many_arguments)]
fn render_trajectory(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    mode: RehydrateMode,
    live_chain: &[DagNode],
    view: &TimelineView<'_>,
    timeline: Option<&FullTimelineMeta>,
    node_cache: &mut HashMap<Hash256, DagNode>,
) -> Result<RehydratedTrajectory> {
    let edge_by_summary = &view.edge_by_summary;
    let no_timeline =
        || DbError::NotFound(format!("full history of trace '{trace_id}' is not stored"));

    struct EmittedSlot {
        node: DagNode,
        original_turn_index: Option<usize>,
        is_summary: bool,
        compaction_seq: Option<u32>,
        compaction_depth: usize,
    }

    let (slots, boundaries, compactions_traversed): (
        Vec<EmittedSlot>,
        Vec<CompactionBoundary>,
        usize,
    ) = match mode {
        RehydrateMode::ExactLlmView => {
            if live_chain.len() > MAX_REHYDRATED_TURNS {
                return Err(DbError::ResourceExhausted(format!(
                    "trajectory exceeds MAX_REHYDRATED_TURNS ({MAX_REHYDRATED_TURNS})"
                )));
            }
            let mut out = Vec::with_capacity(live_chain.len().min(65_536));
            let mut bounds = Vec::new();
            let mut traversed = 0usize;
            let mut orig_cursor = 0usize;
            for node in live_chain {
                if let Some(&edge) = edge_by_summary.get(&node.node_hash.0) {
                    let idx = out.len();
                    let span =
                        timeline.and_then(|t| t.summary_spans.get(&node.node_hash.0).copied());
                    if view.unstored.contains(&node.node_hash.0) {
                        if let Some((_, span_end)) = span {
                            orig_cursor = span_end;
                        }
                        continue;
                    }
                    out.push(EmittedSlot {
                        node: *node,
                        original_turn_index: None,
                        is_summary: true,
                        compaction_seq: Some(edge.compaction_seq),
                        compaction_depth: 0,
                    });
                    bounds.push(CompactionBoundary {
                        edge_id: edge.edge_id,
                        compaction_seq: edge.compaction_seq,
                        strategy: edge.strategy.clone(),
                        summary_node_hash: edge.summary_node_hash,
                        pre_compaction_head: edge.pre_compaction_head,
                        post_compaction_first_hash: edge.post_compaction_first_hash,
                        start_turn_index: idx,
                        end_turn_index: idx + 1,
                        nesting_depth: 0,
                        compacted_turn_count: edge.compacted_turn_hashes.len(),
                        pre_tokens: edge.pre_tokens,
                        summary_tokens: edge.summary_tokens,
                        timestamp_ns: edge.timestamp_ns,
                    });
                    traversed += 1;
                    if let Some((_, span_end)) = span {
                        orig_cursor = span_end;
                    }
                } else {
                    out.push(EmittedSlot {
                        node: *node,
                        original_turn_index: timeline.map(|_| orig_cursor),
                        is_summary: false,
                        compaction_seq: None,
                        compaction_depth: 0,
                    });
                    orig_cursor += 1;
                }
            }
            (out, bounds, traversed)
        }
        RehydrateMode::FullLossless => {
            let timeline = timeline.ok_or_else(no_timeline)?;
            if timeline.full_turn_count > MAX_REHYDRATED_TURNS {
                return Err(DbError::ResourceExhausted(format!(
                    "FullLossless trajectory exceeds MAX_REHYDRATED_TURNS ({MAX_REHYDRATED_TURNS})"
                )));
            }
            enum Work {
                Visit { hash: [u8; 32], depth: usize },
                Exit {
                    summary: [u8; 32],
                    depth: usize,
                    start_idx: usize,
                },
            }
            let mut stack: Vec<Work> = Vec::with_capacity(live_chain.len().min(32_768) * 2);
            for node in live_chain.iter().rev() {
                stack.push(Work::Visit {
                    hash: node.node_hash.0,
                    depth: 0,
                });
            }
            let mut active: HashSet<[u8; 32]> = HashSet::new();
            let mut out: Vec<EmittedSlot> =
                Vec::with_capacity(timeline.full_turn_count.min(MAX_REHYDRATED_TURNS).min(65_536));
            let mut bounds: Vec<CompactionBoundary> = Vec::new();
            let mut traversed = 0usize;
            let mut dfs_steps = 0usize;

            while let Some(item) = stack.pop() {
                dfs_steps += 1;
                if dfs_steps > MAX_DFS_STEPS {
                    return Err(DbError::ResourceExhausted(format!(
                        "FullLossless compaction rehydration exceeded MAX_DFS_STEPS ({MAX_DFS_STEPS})"
                    )));
                }
                match item {
                    Work::Visit { hash, depth } => {
                        if let Some(&edge) = edge_by_summary.get(&hash) {
                            if depth >= MAX_COMPACTION_CHAIN_DEPTH {
                                return Err(DbError::Corruption(format!(
                                    "compaction depth exceeded MAX_COMPACTION_CHAIN_DEPTH ({MAX_COMPACTION_CHAIN_DEPTH})"
                                )));
                            }
                            if !active.insert(hash) {
                                return Err(DbError::Corruption(
                                    "cycle detected during FullLossless compaction rehydration"
                                        .into(),
                                ));
                            }
                            traversed += 1;
                            let start_idx = out.len();
                            stack.push(Work::Exit {
                                summary: hash,
                                depth,
                                start_idx,
                            });
                            for &th in view.expansion(&hash, edge).iter().rev() {
                                stack.push(Work::Visit {
                                    hash: th,
                                    depth: depth + 1,
                                });
                            }
                        } else {
                            if out.len() >= MAX_REHYDRATED_TURNS {
                                return Err(DbError::ResourceExhausted(format!(
                                    "FullLossless trajectory exceeded MAX_REHYDRATED_TURNS ({MAX_REHYDRATED_TURNS})"
                                )));
                            }
                            let node = resolve_node_cached(merkle, Hash256(hash), node_cache)?;
                            let orig_idx = out.len();
                            out.push(EmittedSlot {
                                node,
                                original_turn_index: Some(orig_idx),
                                is_summary: false,
                                compaction_seq: None,
                                compaction_depth: depth,
                            });
                        }
                    }
                    Work::Exit {
                        summary,
                        depth,
                        start_idx,
                    } => {
                        active.remove(&summary);
                        if let Some(&edge) = edge_by_summary.get(&summary) {
                            bounds.push(CompactionBoundary {
                                edge_id: edge.edge_id,
                                compaction_seq: edge.compaction_seq,
                                strategy: edge.strategy.clone(),
                                summary_node_hash: edge.summary_node_hash,
                                pre_compaction_head: edge.pre_compaction_head,
                                post_compaction_first_hash: edge.post_compaction_first_hash,
                                start_turn_index: start_idx,
                                end_turn_index: out.len(),
                                nesting_depth: depth,
                                compacted_turn_count: edge.compacted_turn_hashes.len(),
                                pre_tokens: edge.pre_tokens,
                                summary_tokens: edge.summary_tokens,
                                timestamp_ns: edge.timestamp_ns,
                            });
                        }
                    }
                }
            }
            bounds.sort_by_key(|b| (b.compaction_seq, b.start_turn_index));
            (out, bounds, traversed)
        }
        RehydrateMode::AtTurn(target_turn) => {
            let timeline = timeline.ok_or_else(no_timeline)?;
            if timeline.full_turn_count == 0 || target_turn >= timeline.full_turn_count {
                return Err(DbError::InvalidArgument(format!(
                    "turn index {target_turn} out of bounds for trajectory '{trace_id}' ({} total turns)",
                    timeline.full_turn_count
                )));
            }
            let mut walk: Vec<([u8; 32], usize)> = live_chain
                .iter()
                .rev()
                .map(|n| (n.node_hash.0, 0usize))
                .collect();
            let mut out = Vec::new();
            let mut bounds = Vec::new();
            let mut traversed = 0usize;
            let mut orig_cursor = 0usize;
            let mut dfs_steps = 0usize;

            while let Some((hash, depth)) = walk.pop() {
                dfs_steps += 1;
                if dfs_steps > MAX_DFS_STEPS {
                    return Err(DbError::ResourceExhausted(format!(
                        "AtTurn compaction rehydration exceeded MAX_DFS_STEPS ({MAX_DFS_STEPS})"
                    )));
                }
                if orig_cursor > target_turn {
                    break;
                }
                if out.len() >= MAX_REHYDRATED_TURNS {
                    return Err(DbError::ResourceExhausted(format!(
                        "AtTurn trajectory exceeded MAX_REHYDRATED_TURNS ({MAX_REHYDRATED_TURNS})"
                    )));
                }
                if let Some(&edge) = edge_by_summary.get(&hash) {
                    if depth >= MAX_COMPACTION_CHAIN_DEPTH {
                        return Err(DbError::Corruption(
                            "compaction chain depth exceeded during AtTurn rehydration".into(),
                        ));
                    }
                    let (_, span_end) = timeline.summary_spans[&hash];
                    let eff_turn = timeline.effective_turns[&hash];
                    if eff_turn <= target_turn && view.unstored.contains(&hash) {
                        orig_cursor = span_end;
                    } else if eff_turn <= target_turn {
                        let node = resolve_node_cached(merkle, Hash256(hash), node_cache)?;
                        let idx = out.len();
                        out.push(EmittedSlot {
                            node,
                            original_turn_index: None,
                            is_summary: true,
                            compaction_seq: Some(edge.compaction_seq),
                            compaction_depth: depth,
                        });
                        bounds.push(CompactionBoundary {
                            edge_id: edge.edge_id,
                            compaction_seq: edge.compaction_seq,
                            strategy: edge.strategy.clone(),
                            summary_node_hash: edge.summary_node_hash,
                            pre_compaction_head: edge.pre_compaction_head,
                            post_compaction_first_hash: edge.post_compaction_first_hash,
                            start_turn_index: idx,
                            end_turn_index: idx + 1,
                            nesting_depth: depth,
                            compacted_turn_count: edge.compacted_turn_hashes.len(),
                            pre_tokens: edge.pre_tokens,
                            summary_tokens: edge.summary_tokens,
                            timestamp_ns: edge.timestamp_ns,
                        });
                        traversed += 1;
                        orig_cursor = span_end;
                    } else {
                        for &th in view.expansion(&hash, edge).iter().rev() {
                            walk.push((th, depth + 1));
                        }
                    }
                } else {
                    let node = resolve_node_cached(merkle, Hash256(hash), node_cache)?;
                    out.push(EmittedSlot {
                        node,
                        original_turn_index: Some(orig_cursor),
                        is_summary: false,
                        compaction_seq: None,
                        compaction_depth: depth,
                    });
                    orig_cursor += 1;
                }
            }
            (out, bounds, traversed)
        }
    };

    // Deduplicated batch blob read in ONE call!
    let mut unique_chunk_hashes: Vec<Hash256> = Vec::with_capacity(slots.len());
    let mut chunk_to_idx: HashMap<Hash256, usize> = HashMap::with_capacity(slots.len());
    for slot in &slots {
        chunk_to_idx.entry(slot.node.chunk_hash).or_insert_with(|| {
            let idx = unique_chunk_hashes.len();
            unique_chunk_hashes.push(slot.node.chunk_hash);
            idx
        });
    }
    let blobs = merkle.read_blobs_batch(&unique_chunk_hashes)?;
    let mut parsed_msgs: Vec<ChatMessage> = Vec::with_capacity(blobs.len());
    for raw in &blobs {
        parsed_msgs.push(decode_chat_message_blob(raw)?);
    }

    let mut turns = Vec::with_capacity(slots.len());
    let mut reconstructed_tokens = 0u64;
    let mut sha_hasher = Sha256::new();
    sha_hasher.update(b"trajectdb:rehydrate:sha256:v1\0");
    sha_hasher.update((slots.len() as u64).to_le_bytes());

    for (turn_index, slot) in slots.into_iter().enumerate() {
        let msg = &parsed_msgs[chunk_to_idx[&slot.node.chunk_hash]];
        let canon = msg.canonical_bytes();
        sha_hasher.update((canon.len() as u64).to_le_bytes());
        sha_hasher.update(&canon);
        let tok = slot.node.approx_tokens as u64;
        reconstructed_tokens = reconstructed_tokens.saturating_add(tok);
        turns.push(RehydratedTurn {
            turn_index,
            original_turn_index: slot.original_turn_index,
            node_hash: slot.node.node_hash.0,
            chunk_hash: slot.node.chunk_hash.0,
            role: msg.role.clone(),
            content: msg.content.clone(),
            name: msg.name.clone(),
            tool_call_id: msg.tool_call_id.clone(),
            tool_calls: msg.tool_calls.clone(),
            parts: msg.parts.clone(),
            approx_tokens: tok,
            is_compaction_summary: slot.is_summary,
            compaction_seq: slot.compaction_seq,
            compaction_depth: slot.compaction_depth,
        });
    }

    Ok(RehydratedTrajectory {
        trace_id: trace_id.to_string(),
        tenant_id: tenant_id.to_string(),
        mode,
        turns,
        boundaries,
        reconstructed_tokens,
        original_uncompacted_tokens: timeline.map_or(0, |t| t.full_tokens),
        original_tokens_known: timeline.is_some(),
        sha256_digest: sha_hasher.finalize().into(),
        compactions_traversed,
    })
}

struct FullTimelineMeta {
    full_turn_count: usize,
    full_tokens: u64,
    summary_spans: HashMap<[u8; 32], (usize, usize)>,
    effective_turns: HashMap<[u8; 32], usize>,
}

fn compute_full_timeline_iterative(
    merkle: &MerkleReadHandle,
    live_chain: &[DagNode],
    view: &TimelineView<'_>,
    node_cache: &mut HashMap<Hash256, DagNode>,
) -> Result<FullTimelineMeta> {
    let edge_by_summary = &view.edge_by_summary;
    enum Work {
        Visit { hash: [u8; 32], depth: usize },
        Exit {
            summary: [u8; 32],
            start: usize,
            start_tokens: u64,
        },
    }
    let mut stack: Vec<Work> = live_chain
        .iter()
        .rev()
        .map(|n| Work::Visit {
            hash: n.node_hash.0,
            depth: 0,
        })
        .collect();
    let mut active: HashSet<[u8; 32]> = HashSet::new();
    let mut subtree_memo: HashMap<[u8; 32], (usize, u64)> = HashMap::new();
    let mut summary_spans: HashMap<[u8; 32], (usize, usize)> = HashMap::new();
    let mut effective_turns: HashMap<[u8; 32], usize> = HashMap::new();
    let mut full_turn_count = 0usize;
    let mut full_tokens = 0u64;
    let mut dfs_steps = 0usize;

    while let Some(item) = stack.pop() {
        dfs_steps += 1;
        if dfs_steps > MAX_DFS_STEPS {
            return Err(DbError::ResourceExhausted(format!(
                "compaction timeline resolution exceeded MAX_DFS_STEPS ({MAX_DFS_STEPS})"
            )));
        }
        match item {
            Work::Visit { hash, depth } => {
                if let Some(&edge) = edge_by_summary.get(&hash) {
                    if depth >= MAX_COMPACTION_CHAIN_DEPTH {
                        return Err(DbError::Corruption(format!(
                            "compaction chain depth exceeded MAX_COMPACTION_CHAIN_DEPTH ({MAX_COMPACTION_CHAIN_DEPTH})"
                        )));
                    }
                    if !active.insert(hash) {
                        return Err(DbError::Corruption(
                            "cycle detected in compaction chain during timeline resolution".into(),
                        ));
                    }
                    // O(|V|) DAG memoization: reuse precomputed subtree turn/token totals if already visited!
                    if let Some(&(sub_turns, sub_tokens)) = subtree_memo.get(&hash) {
                        active.remove(&hash);
                        let start = full_turn_count;
                        full_turn_count = full_turn_count.saturating_add(sub_turns);
                        if full_turn_count > MAX_REHYDRATED_TURNS {
                            return Err(DbError::ResourceExhausted(format!(
                                "compaction trajectory exceeds MAX_REHYDRATED_TURNS ({MAX_REHYDRATED_TURNS})"
                            )));
                        }
                        full_tokens = full_tokens.saturating_add(sub_tokens);
                        summary_spans.entry(hash).or_insert((start, full_turn_count));
                        effective_turns.entry(hash).or_insert(full_turn_count);
                        continue;
                    }
                    stack.push(Work::Exit {
                        summary: hash,
                        start: full_turn_count,
                        start_tokens: full_tokens,
                    });
                    for &th in view.expansion(&hash, edge).iter().rev() {
                        stack.push(Work::Visit {
                            hash: th,
                            depth: depth + 1,
                        });
                    }
                } else {
                    let node = resolve_node_cached(merkle, Hash256(hash), node_cache)?;
                    full_turn_count = full_turn_count.saturating_add(1);
                    if full_turn_count > MAX_REHYDRATED_TURNS {
                        return Err(DbError::ResourceExhausted(format!(
                            "compaction trajectory exceeds MAX_REHYDRATED_TURNS ({MAX_REHYDRATED_TURNS})"
                        )));
                    }
                    full_tokens = full_tokens.saturating_add(node.approx_tokens as u64);
                }
            }
            Work::Exit {
                summary,
                start,
                start_tokens,
            } => {
                active.remove(&summary);
                let span_end = full_turn_count;
                let sub_turns = span_end.saturating_sub(start);
                let sub_tokens = full_tokens.saturating_sub(start_tokens);
                subtree_memo.insert(summary, (sub_turns, sub_tokens));
                summary_spans.insert(summary, (start, span_end));
                // Account for sliding-window compactions where `pre_compaction_head` was later than
                // `compacted_turn_hashes.last()` (uncompacted recent turns preserved after summary).
                let mut eff = span_end;
                if let Some(&edge) = edge_by_summary.get(&summary)
                    && let Some(&last_compacted) = edge.compacted_turn_hashes.last()
                    && edge.pre_compaction_head != last_compacted
                    && let (Ok(pre_node), Ok(last_node)) = (
                        resolve_node_cached(merkle, Hash256(edge.pre_compaction_head), node_cache),
                        resolve_node_cached(merkle, Hash256(last_compacted), node_cache),
                    )
                {
                    let kept_recent = pre_node.depth.saturating_sub(last_node.depth) as usize;
                    eff = span_end.saturating_add(kept_recent);
                }
                effective_turns.insert(summary, eff);
            }
        }
    }

    Ok(FullTimelineMeta {
        full_turn_count,
        full_tokens,
        summary_spans,
        effective_turns,
    })
}

fn resolve_live_chain_nodes(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    head_override: Option<Hash256>,
    recorded_head: Option<[u8; 32]>,
    edges: &[CompactionEdge],
    node_cache: &mut HashMap<Hash256, DagNode>,
) -> Result<Vec<DagNode>> {
    let head = if let Some(h) = head_override {
        h
    } else if let Some(h) = recorded_head {
        Hash256(h)
    } else if let Some(last) = edges.last() {
        Hash256(
            last.post_compaction_first_hash
                .unwrap_or(last.summary_node_hash),
        )
    } else {
        return Err(DbError::NotFound(format!(
            "no compaction edges or recorded trace head found for trace '{trace_id}' (tenant '{tenant_id}')"
        )));
    };

    let mut chain = resolve_chain_cached(merkle, head, node_cache)?;
    // Support detached post-compaction segments where post-compaction turns started with `parent_hash = None`.
    if head_override.is_none()
        && let Some(last) = edges.last()
        && !chain.iter().any(|n| n.node_hash.0 == last.summary_node_hash)
        && merkle
            .resolve_dag_node(Hash256(last.summary_node_hash))?
            .is_some()
    {
        let mut prefix =
            resolve_chain_cached(merkle, Hash256(last.summary_node_hash), node_cache)?;
        prefix.extend(chain);
        chain = prefix;
    }
    Ok(chain)
}

fn resolve_node_cached(
    merkle: &MerkleReadHandle,
    hash: Hash256,
    cache: &mut HashMap<Hash256, DagNode>,
) -> Result<DagNode> {
    if let Some(&n) = cache.get(&hash) {
        return Ok(n);
    }
    note_dag_node_read();
    let node = merkle
        .resolve_dag_node(hash)?
        .ok_or_else(|| DbError::NotFound(format!("DAG node {}", hash.to_hex())))?;
    cache.insert(hash, node);
    Ok(node)
}

fn resolve_chain_cached(
    merkle: &MerkleReadHandle,
    head: Hash256,
    cache: &mut HashMap<Hash256, DagNode>,
) -> Result<Vec<DagNode>> {
    let mut chain = Vec::new();
    let mut curr = Some(head);
    let mut guard = 0usize;
    while let Some(h) = curr {
        guard += 1;
        if guard > 100_000 {
            return Err(DbError::Corruption("cycle detected in Merkle-DAG".into()));
        }
        let node = resolve_node_cached(merkle, h, cache)?;
        chain.push(node);
        curr = node.parent_hash;
    }
    chain.reverse();
    Ok(chain)
}

fn decode_chat_message_blob(raw: &[u8]) -> Result<ChatMessage> {
    let s = std::str::from_utf8(raw)
        .map_err(|e| DbError::Corruption(format!("invalid UTF-8 in message chunk: {e}")))?;
    let val = json::parse(s)?;
    ChatMessage::from_json_owned(val)
        .ok_or_else(|| DbError::Corruption("message chunk JSON could not decode ChatMessage".into()))
}

fn extract_entities_from_message(msg: &ChatMessage) -> BTreeSet<ExtractedEntity> {
    let mut tool_names: Vec<&str> = Vec::with_capacity(msg.tool_calls.len() + 1);
    if let Some(ref n) = msg.name
        && matches!(msg.role.as_str(), "tool" | "function")
    {
        tool_names.push(n.as_str());
    }
    for tc in &msg.tool_calls {
        if !tc.name.is_empty() {
            tool_names.push(tc.name.as_str());
        }
    }
    let mut entities = extract_entities_from_text(&msg.content, &tool_names);
    for tc in &msg.tool_calls {
        if !tc.arguments.is_empty() {
            entities.extend(extract_entities_from_text(&tc.arguments, &[]));
        }
    }
    entities
}

// ================================================================================================
// 2b. Newest Conversation of a Trace (direct reads only)
// ================================================================================================
//
// Replicated entries and the public functions above keep `resolve_live_chain_nodes` with its exact
// lookups, so an entry of an older leader still gives the answer that leader recorded.

thread_local! {
    static DAG_NODE_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[inline]
fn note_dag_node_read() {
    DAG_NODE_READS.with(|c| c.set(c.get().wrapping_add(1)));
}

/// Number of DAG nodes this thread has read from the store for rehydration and analysis.
#[doc(hidden)]
pub fn dag_node_reads_on_this_thread() -> u64 {
    DAG_NODE_READS.with(std::cell::Cell::get)
}

/// One prompt of a trace. The caller lists them in span order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PromptHead {
    pub(crate) head: Hash256,
    /// Written on the branch that is read, not inherited from `main`.
    pub(crate) on_branch: bool,
}

/// Compaction records and recorded trace heads of one trace, joined over all spellings of its ID.
#[derive(Debug, Clone, Default)]
pub(crate) struct CompactionRecords {
    /// Ordered by `compaction_seq`, each compaction once.
    pub(crate) edges: Vec<CompactionEdge>,
    /// The head recorded under the requested spelling comes first.
    pub(crate) heads: Vec<[u8; 32]>,
}

impl CompactionRecords {
    pub(crate) fn is_empty(&self) -> bool {
        self.edges.is_empty() && self.heads.is_empty()
    }
}

/// Spellings under which a client may have recorded `trace_id`: as sent, plain hex, dashed, and
/// both in capitals.
fn compaction_trace_id_candidates(trace_id: &str) -> Vec<String> {
    let trimmed = trace_id.trim();
    let mut out = vec![trace_id.to_string()];
    let mut push_unique = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    push_unique(trimmed.to_string());
    if let Ok(tid) = crate::model::ids::TraceId::from_hex(trimmed) {
        let hex = tid.to_hex();
        let dashed = format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        );
        let (hex_upper, dashed_upper) = (hex.to_ascii_uppercase(), dashed.to_ascii_uppercase());
        for spelling in [hex, dashed, hex_upper, dashed_upper] {
            push_unique(spelling);
        }
    }
    out
}

/// Look up the records and heads of `trace_id` under every spelling. The requested spelling must
/// belong to `tenant_id`; any other spelling that belongs to another tenant is left out.
pub(crate) fn compaction_records_any_spelling(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
) -> Result<CompactionRecords> {
    let mut out = CompactionRecords::default();
    let mut seen_ids: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_summaries: HashSet<[u8; 32]> = HashSet::new();
    for (i, spelling) in compaction_trace_id_candidates(trace_id).iter().enumerate() {
        let found = merkle
            .compaction_edges_for_trace(spelling, tenant_id)
            .and_then(|edges| Ok((edges, merkle.trace_head(spelling, tenant_id)?)));
        let (edges, head) = match found {
            Ok(found) => found,
            Err(DbError::PermissionDenied(_)) if i > 0 => continue,
            Err(e) => return Err(e),
        };
        for edge in edges {
            if seen_ids.insert(edge.edge_id) && seen_summaries.insert(edge.summary_node_hash) {
                out.edges.push(edge);
            }
        }
        if let Some(head) = head
            && !out.heads.contains(&head)
        {
            out.heads.push(head);
        }
    }
    out.edges
        .sort_by_key(|e| (e.compaction_seq, e.timestamp_ns, e.edge_id));
    Ok(out)
}

/// [`analyze_compaction_with_handle`] for direct reads: records are found under every spelling of
/// the trace ID, and a trace without prompts, records and head is not found.
pub(crate) fn analyze_compaction_any_spelling(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    turn_heads: &[Hash256],
    trace_has_spans: bool,
) -> Result<CompactionAnalysis> {
    let records = compaction_records_any_spelling(merkle, trace_id, tenant_id)?;
    if records.is_empty() && !trace_has_spans {
        return Err(DbError::NotFound(format!(
            "trace '{trace_id}' not found (tenant '{tenant_id}')"
        )));
    }
    let recorded_head = records.heads.first().copied();
    analyze_compaction_records(
        merkle,
        trace_id,
        tenant_id,
        &records.edges,
        recorded_head,
        turn_heads,
    )
}

/// Rehydrate the newest conversation of a trace from its prompts, records and recorded heads.
pub(crate) fn rehydrate_trajectory_from_prompts(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    records: &CompactionRecords,
    prompts: &[PromptHead],
    mode: RehydrateMode,
) -> Result<RehydratedTrajectory> {
    let mut reader = ChainReader {
        merkle,
        nodes: HashMap::new(),
        missing: HashSet::new(),
    };
    let not_found = || {
        DbError::NotFound(format!(
            "no stored conversation found for trace '{trace_id}' (tenant '{tenant_id}')"
        ))
    };
    let (chain, view) =
        resolve_conversation_chain(&mut reader, records, prompts)?.ok_or_else(not_found)?;
    let timeline =
        match compute_full_timeline_iterative(merkle, &chain, &view, &mut reader.nodes) {
            Ok(timeline) => Some(timeline),
            // The prompt itself is stored, so it can be shown without the history behind it.
            Err(DbError::NotFound(_) | DbError::ResourceExhausted(_))
                if mode == RehydrateMode::ExactLlmView =>
            {
                None
            }
            Err(e) => return Err(e),
        };
    let out = render_trajectory(
        merkle,
        trace_id,
        tenant_id,
        mode,
        &chain,
        &view,
        timeline.as_ref(),
        &mut reader.nodes,
    )?;
    if out.turns.is_empty() {
        return Err(not_found());
    }
    Ok(out)
}

/// Reads each DAG node once per request, and remembers the ones that are not stored.
struct ChainReader<'m> {
    merkle: &'m MerkleReadHandle,
    nodes: HashMap<Hash256, DagNode>,
    missing: HashSet<Hash256>,
}

impl ChainReader<'_> {
    fn node(&mut self, hash: Hash256) -> Result<Option<DagNode>> {
        if let Some(&node) = self.nodes.get(&hash) {
            return Ok(Some(node));
        }
        if self.missing.contains(&hash) {
            return Ok(None);
        }
        note_dag_node_read();
        let node = self.merkle.resolve_dag_node(hash)?;
        match node {
            Some(node) => {
                self.nodes.insert(hash, node);
            }
            None => {
                self.missing.insert(hash);
            }
        }
        Ok(node)
    }

    /// The chain that ends at `head`, oldest message first, or `None` when `head` is not stored.
    fn chain(&mut self, head: Hash256) -> Result<Option<Vec<DagNode>>> {
        if self.node(head)?.is_none() {
            return Ok(None);
        }
        resolve_chain_cached(self.merkle, head, &mut self.nodes).map(Some)
    }

    /// Whether the message at `chunk` is a system message. An unreadable one counts as not.
    fn is_system_message(&self, chunk: Hash256) -> bool {
        self.merkle
            .read_blob(chunk)
            .and_then(|raw| decode_chat_message_blob(&raw))
            .is_ok_and(|msg| matches!(msg.role.as_str(), "system" | "developer"))
    }
}

/// Groups prompts that share at least one message. Messages are compared by content
/// (`chunk_hash`), because a node hash also depends on every message before it.
#[derive(Default)]
struct PromptGroups {
    parent: Vec<usize>,
    by_node: HashMap<Hash256, usize>,
    by_chunk: HashMap<Hash256, usize>,
    /// First prompt, in span order, that contains a node.
    first_prompt: HashMap<Hash256, usize>,
}

impl PromptGroups {
    fn root(&mut self, mut group: usize) -> usize {
        while self.parent[group] != group {
            self.parent[group] = self.parent[self.parent[group]];
            group = self.parent[group];
        }
        group
    }

    fn join(&mut self, a: usize, b: usize) -> usize {
        let (a, b) = (self.root(a), self.root(b));
        self.parent[b] = a;
        a
    }

    /// Add the chain that ends at `head`. The walk stops at the first known node, so shared
    /// beginnings are read once.
    fn add(
        &mut self,
        reader: &mut ChainReader<'_>,
        head: Hash256,
        prompt: Option<usize>,
    ) -> Result<Option<usize>> {
        let mut group = None;
        let mut cur = Some(head);
        while let Some(hash) = cur {
            if let Some(&known) = self.by_node.get(&hash) {
                group = Some(match group {
                    Some(g) => self.join(known, g),
                    None => self.root(known),
                });
                break;
            }
            let Some(node) = reader.node(hash)? else {
                break;
            };
            let g = match group {
                Some(g) => g,
                None => {
                    self.parent.push(self.parent.len());
                    self.parent.len() - 1
                }
            };
            self.by_node.insert(hash, g);
            if let Some(i) = prompt {
                self.first_prompt.insert(hash, i);
            }
            let same_text = *self.by_chunk.entry(node.chunk_hash).or_insert(g);
            group = Some(self.join(same_text, g));
            cur = node.parent_hash;
        }
        Ok(group)
    }
}

/// A turn of the uncompacted history. `node` is `None` when the turn is not stored.
#[derive(Clone, Copy)]
struct HistoryTurn {
    hash: [u8; 32],
    node: Option<DagNode>,
}

impl HistoryTurn {
    fn same_message(&self, other: &HistoryTurn) -> bool {
        matches!((self.node, other.node), (Some(a), Some(b)) if a.chunk_hash == b.chunk_hash)
    }
}

/// Expand `hashes` into the original turns behind them, calling `visit` for each until it returns
/// `false`. Stops at the limits that rendering refuses anyway.
fn walk_history(
    reader: &mut ChainReader<'_>,
    edge_by_summary: &HashMap<[u8; 32], &CompactionEdge>,
    hashes: &[[u8; 32]],
    mut visit: impl FnMut(HistoryTurn) -> bool,
) -> Result<()> {
    let mut stack: Vec<([u8; 32], usize)> = hashes.iter().rev().map(|h| (*h, 0)).collect();
    let mut turns = 0usize;
    let mut steps = 0usize;
    while let Some((hash, depth)) = stack.pop() {
        steps += 1;
        if steps > MAX_DFS_STEPS || turns >= MAX_REHYDRATED_TURNS {
            break;
        }
        if depth < MAX_COMPACTION_CHAIN_DEPTH
            && let Some(edge) = edge_by_summary.get(&hash)
        {
            stack.extend(edge.compacted_turn_hashes.iter().rev().map(|h| (*h, depth + 1)));
            continue;
        }
        turns += 1;
        let node = reader.node(Hash256(hash))?;
        if !visit(HistoryTurn { hash, node }) {
            break;
        }
    }
    Ok(())
}

/// The newest record that no other record compacted. Each spelling of a trace ID counts its
/// records from 1, so the sequence decides within a spelling and the time between spellings.
fn newest_open_edge<'a>(
    edges: &'a [CompactionEdge],
    nested: &HashSet<[u8; 32]>,
) -> Option<&'a CompactionEdge> {
    let mut by_spelling: BTreeMap<&str, &CompactionEdge> = BTreeMap::new();
    for edge in edges {
        if !nested.contains(&edge.edge_id) {
            // `edges` is ordered by sequence, so the last one of a spelling stays.
            by_spelling.insert(edge.trace_id.as_str(), edge);
        }
    }
    by_spelling
        .into_values()
        .max_by_key(|e| (e.timestamp_ns, e.compaction_seq, e.edge_id))
        .or(edges.last())
}

/// Map every node that carries a summary to its record: the recorded node itself, and nodes with
/// the same message elsewhere, as in a prompt that repeats the summary behind another beginning.
fn index_summaries<'a>(
    reader: &mut ChainReader<'_>,
    edges: &'a [CompactionEdge],
    chain: &[DagNode],
) -> Result<HashMap<[u8; 32], &'a CompactionEdge>> {
    let mut by_node: HashMap<[u8; 32], &CompactionEdge> =
        edges.iter().map(|e| (e.summary_node_hash, e)).collect();
    // Later records win for a repeated text, as the newest summary is the one a prompt repeats.
    let mut by_chunk: HashMap<Hash256, usize> = HashMap::new();
    for (i, edge) in edges.iter().enumerate() {
        if let Some(node) = reader.node(Hash256(edge.summary_node_hash))? {
            by_chunk.insert(node.chunk_hash, i);
        }
    }
    let mut first_user: HashMap<[u8; 32], usize> = HashMap::new();
    for (i, edge) in edges.iter().enumerate() {
        for &turn in &edge.compacted_turn_hashes {
            first_user.entry(turn).or_insert(i);
        }
    }
    for (&turn, &user) in &first_user {
        if by_node.contains_key(&turn) {
            continue;
        }
        // Only an earlier record can be inside a later one, which also rules out cycles.
        if let Some(node) = reader.node(Hash256(turn))?
            && let Some(&i) = by_chunk.get(&node.chunk_hash)
            && i < user
        {
            by_node.insert(turn, &edges[i]);
        }
    }
    if has_cycle(edges, &by_node) {
        by_node = edges.iter().map(|e| (e.summary_node_hash, e)).collect();
    }
    for node in chain {
        if !first_user.contains_key(&node.node_hash.0)
            && let Some(&i) = by_chunk.get(&node.chunk_hash)
        {
            by_node.entry(node.node_hash.0).or_insert(&edges[i]);
        }
    }
    Ok(by_node)
}

fn has_cycle(edges: &[CompactionEdge], by_node: &HashMap<[u8; 32], &CompactionEdge>) -> bool {
    let mut open: HashMap<[u8; 32], usize> = edges.iter().map(|e| (e.edge_id, 0)).collect();
    let inner = |edge: &CompactionEdge| {
        edge.compacted_turn_hashes
            .iter()
            .filter_map(|h| by_node.get(h).map(|e| e.edge_id))
            .collect::<Vec<_>>()
    };
    let by_id: HashMap<[u8; 32], &CompactionEdge> = edges.iter().map(|e| (e.edge_id, e)).collect();
    for edge in edges {
        for id in inner(edge) {
            *open.entry(id).or_insert(0) += 1;
        }
    }
    let mut ready: Vec<[u8; 32]> = open.iter().filter(|(_, n)| **n == 0).map(|(id, _)| *id).collect();
    let mut done = 0usize;
    while let Some(id) = ready.pop() {
        done += 1;
        for next in by_id.get(&id).map(|e| inner(e)).unwrap_or_default() {
            if let Some(n) = open.get_mut(&next) {
                *n -= 1;
                if *n == 0 {
                    ready.push(next);
                }
            }
        }
    }
    done < open.len()
}

/// Position of a prompt, a compaction or a recorded head in the order of the trace. Prompt `i`
/// stands at `2 * i`, and what lies between two prompts stands at the odd number.
type TracePosition = i64;

/// Resolve the newest conversation of a trace and place every compaction it does not show.
///
/// Returns the chain to render, where a summary stands for the turns it replaced, and the records
/// to expand it with. `None` when nothing of the trace is stored.
fn resolve_conversation_chain<'a>(
    reader: &mut ChainReader<'_>,
    records: &'a CompactionRecords,
    prompts: &[PromptHead],
) -> Result<Option<(Vec<DagNode>, TimelineView<'a>)>> {
    let edges = records.edges.as_slice();
    let by_node = index_summaries(reader, edges, &[])?;
    let nested: HashSet<[u8; 32]> = edges
        .iter()
        .flat_map(|e| e.compacted_turn_hashes.iter())
        .filter_map(|h| by_node.get(h).map(|e| e.edge_id))
        .collect();
    let last = newest_open_edge(edges, &nested);
    let mut chain = match pick_conversation(reader, records, last, prompts)? {
        Some(chain) => chain,
        // Nothing but the record is stored: its compacted turns can still be shown.
        None => match last {
            Some(last) => vec![summary_marker(last)],
            None => return Ok(None),
        },
    };

    let mut view = TimelineView {
        edge_by_summary: index_summaries(reader, edges, &chain)?,
        ..TimelineView::default()
    };
    place_missing_summaries(reader, edges, &nested, &mut chain, &view.edge_by_summary)?;
    for edge in edges {
        if reader.node(Hash256(edge.summary_node_hash))?.is_none() {
            view.unstored.insert(edge.summary_node_hash);
        }
    }
    skip_repeated_system_messages(reader, &chain, &mut view)?;
    Ok(Some((chain, view)))
}

/// Stands for a summary in the chain. Rendering looks up its record and never shows it when the
/// summary itself is not stored.
fn summary_marker(edge: &CompactionEdge) -> DagNode {
    DagNode {
        node_hash: Hash256(edge.summary_node_hash),
        parent_hash: None,
        chunk_hash: Hash256::ZERO,
        depth: 0,
        approx_tokens: 0,
    }
}

/// Choose the prompt, recorded head or stored summary that the newest conversation ends at.
fn pick_conversation(
    reader: &mut ChainReader<'_>,
    records: &CompactionRecords,
    last: Option<&CompactionEdge>,
    prompts: &[PromptHead],
) -> Result<Option<Vec<DagNode>>> {
    let edges = records.edges.as_slice();
    struct StoredPrompt {
        node: DagNode,
        on_branch: bool,
        group: usize,
    }
    let mut groups = PromptGroups::default();
    let mut stored: Vec<StoredPrompt> = Vec::with_capacity(prompts.len());
    for prompt in prompts {
        let Some(node) = reader.node(prompt.head)? else {
            continue;
        };
        if let Some(group) = groups.add(reader, prompt.head, Some(stored.len()))? {
            stored.push(StoredPrompt {
                node,
                on_branch: prompt.on_branch,
                group,
            });
        }
    }

    // Everything the records name belongs to the main conversation.
    let mut main: Option<usize> = None;
    let named = edges
        .iter()
        .flat_map(|e| {
            [Some(e.pre_compaction_head), Some(e.summary_node_hash), e.post_compaction_first_hash]
                .into_iter()
                .flatten()
                .chain(e.compacted_turn_hashes.iter().copied())
        })
        .chain(records.heads.iter().copied());
    for hash in named {
        if let Some(group) = groups.add(reader, Hash256(hash), None)? {
            main = Some(match main {
                Some(m) => groups.join(m, group),
                None => group,
            });
        }
    }
    // Without a record the longest prompt marks the main conversation, and the newest of equals.
    if main.is_none() {
        main = stored.iter().max_by_key(|p| p.node.depth).map(|p| p.group);
    }
    let main = main.map(|m| groups.root(m));
    let linked: Vec<bool> = stored
        .iter()
        .map(|p| Some(groups.root(p.group)) == main)
        .collect();

    // Nodes a record has compacted or left behind.
    let mut left_behind: HashSet<Hash256> = HashSet::new();
    let mut replaced: HashSet<Hash256> = HashSet::new();
    for edge in edges {
        replaced.extend(edge.compacted_turn_hashes.iter().map(|h| Hash256(*h)));
        let mut cur = Some(Hash256(edge.pre_compaction_head));
        while let Some(hash) = cur {
            if !left_behind.insert(hash) {
                break;
            }
            cur = reader.node(hash)?.and_then(|n| n.parent_hash);
        }
    }

    // A compaction stands behind the last prompt that ended at its `pre_compaction_head`.
    let mut last_prompt_at: HashMap<Hash256, usize> = HashMap::new();
    for (i, p) in stored.iter().enumerate() {
        last_prompt_at.insert(p.node.node_hash, i);
    }
    let compaction_position = |edge: &CompactionEdge| -> TracePosition {
        let pre = Hash256(edge.pre_compaction_head);
        last_prompt_at
            .get(&pre)
            .or_else(|| groups.first_prompt.get(&pre))
            .map_or(-1, |&i| 2 * i as TracePosition + 1)
    };
    let last_position = last.map(compaction_position);

    // On a branch the prompts written there decide, unless none of them is in the conversation.
    let branch_only = stored.iter().zip(&linked).any(|(p, linked)| p.on_branch && *linked);

    // The newest recorded head that no record compacted.
    let mut newest_head: Option<(TracePosition, Vec<DagNode>)> = None;
    if !branch_only {
        for &head in &records.heads {
            let head = Hash256(head);
            if replaced.contains(&head) || left_behind.contains(&head) {
                continue;
            }
            let Some(head_chain) = reader.chain(head)? else {
                continue;
            };
            let mut position = TracePosition::MIN;
            if let Some(&i) = last_prompt_at.get(&head) {
                position = 2 * i as TracePosition;
            } else if let Some(&i) = groups.first_prompt.get(&head) {
                position = 2 * i as TracePosition - 1;
            } else {
                let in_chain: HashSet<Hash256> = head_chain
                    .iter()
                    .flat_map(|n| [n.node_hash, n.chunk_hash])
                    .collect();
                for node in &head_chain {
                    if let Some(&i) = last_prompt_at.get(&node.node_hash) {
                        position = position.max(2 * i as TracePosition + 1);
                    }
                }
                for edge in edges {
                    let summary = Hash256(edge.summary_node_hash);
                    let follows = in_chain.contains(&summary)
                        || edge
                            .post_compaction_first_hash
                            .is_some_and(|h| in_chain.contains(&Hash256(h)))
                        || reader
                            .node(summary)?
                            .is_some_and(|n| in_chain.contains(&n.chunk_hash));
                    if follows {
                        position = position.max(compaction_position(edge));
                    }
                }
            }
            if newest_head.as_ref().is_none_or(|(best, _)| position > *best) {
                newest_head = Some((position, head_chain));
            }
        }
    }

    let newest_linked = (0..stored.len())
        .rev()
        .find(|&i| linked[i] && (!branch_only || stored[i].on_branch));
    let position_of = |i: usize| 2 * i as TracePosition;
    let mut picked = newest_linked;
    if let (Some(last), Some(last_position)) = (last, last_position) {
        // A client may go on after a compaction without repeating anything of it. Then the newest
        // later prompt continues the conversation, although it shares no message with it.
        let went_on = newest_linked.is_some_and(|i| position_of(i) > last_position)
            || newest_head.as_ref().is_some_and(|(position, chain)| {
                *position >= last_position
                    && chain
                        .last()
                        .is_some_and(|n| n.node_hash.0 != last.summary_node_hash)
            });
        if !went_on {
            picked = (0..stored.len())
                .rev()
                .find(|&i| {
                    position_of(i) > last_position && (!branch_only || stored[i].on_branch)
                })
                .or(newest_linked);
        }
    }

    // Turns that the last compaction kept are only in the chain it started from. Without them a
    // recorded head that the compaction took in full has nothing left to show but the summary.
    let kept_turns =
        last.is_some_and(|e| e.compacted_turn_hashes.last() != Some(&e.pre_compaction_head));
    let compacted_head = last.is_some_and(|e| records.heads.contains(&e.pre_compaction_head));

    if let Some((position, head_chain)) = newest_head
        && picked.is_none_or(|i| position > position_of(i))
    {
        return Ok(Some(head_chain));
    }
    if let Some(i) = picked {
        let head = stored[i].node.node_hash;
        // The conversation has not gone on in a prompt since the last compaction.
        let before_last = last_position.is_some_and(|at| position_of(i) < at || at < 0)
            && left_behind.contains(&head);
        if before_last
            && let Some(first_later) = last.and_then(|e| e.post_compaction_first_hash)
            && let Some(chain) = reader.chain(Hash256(first_later))?
        {
            return Ok(Some(chain));
        }
        if before_last
            && compacted_head
            && !kept_turns
            && let Some(last) = last
            && let Some(chain) = reader.chain(Hash256(last.summary_node_hash))?
        {
            return Ok(Some(chain));
        }
        return reader.chain(head);
    }
    let Some(last) = last else {
        // Only a prompt outside the conversation is left, for example on a new branch.
        return match stored.last() {
            Some(p) => reader.chain(p.node.node_hash),
            None => Ok(None),
        };
    };
    if let Some(first_later) = last.post_compaction_first_hash
        && let Some(chain) = reader.chain(Hash256(first_later))?
    {
        return Ok(Some(chain));
    }
    if kept_turns
        && compacted_head
        && let Some(chain) = reader.chain(Hash256(last.pre_compaction_head))?
    {
        return Ok(Some(chain));
    }
    reader.chain(Hash256(last.summary_node_hash))
}

/// Put the summary of every compaction that `chain` does not show behind the messages the chain
/// shares with the prompt it was made from, in the order of the compactions.
///
/// A record is left out when it is inside a later summary, or when the shared beginning still
/// holds one of its compacted turns: the prompt then branched off before that compaction.
fn place_missing_summaries(
    reader: &mut ChainReader<'_>,
    edges: &[CompactionEdge],
    nested: &HashSet<[u8; 32]>,
    chain: &mut Vec<DagNode>,
    edge_by_summary: &HashMap<[u8; 32], &CompactionEdge>,
) -> Result<()> {
    let shown: HashSet<[u8; 32]> = chain
        .iter()
        .filter_map(|n| edge_by_summary.get(&n.node_hash.0).map(|e| e.edge_id))
        .collect();
    if edges
        .iter()
        .all(|e| nested.contains(&e.edge_id) || shown.contains(&e.edge_id))
    {
        return Ok(());
    }

    // The chain in original turns, and how many of them stand behind each node of the chain.
    let mut turns: Vec<HistoryTurn> = Vec::new();
    let mut turns_per_node: Vec<usize> = Vec::with_capacity(chain.len());
    for node in chain.iter() {
        let before = turns.len();
        walk_history(reader, edge_by_summary, &[node.node_hash.0], |turn| {
            turns.push(turn);
            true
        })?;
        turns_per_node.push(turns.len() - before);
    }
    let mut leading_system = turns
        .iter()
        .take_while(|t| t.node.is_some_and(|n| reader.is_system_message(n.chunk_hash)))
        .count();
    // Sequence of the summary at each place of the chain.
    let order: HashMap<[u8; 32], usize> =
        edges.iter().enumerate().map(|(i, e)| (e.edge_id, i)).collect();
    let mut order_at: Vec<Option<usize>> = chain
        .iter()
        .map(|n| edge_by_summary.get(&n.node_hash.0).and_then(|e| order.get(&e.edge_id).copied()))
        .collect();

    for (seq, edge) in edges.iter().enumerate() {
        if nested.contains(&edge.edge_id) || shown.contains(&edge.edge_id) {
            continue;
        }
        // The prompt this compaction was made from, or what is still stored of it.
        let mut source: Option<Vec<DagNode>> = None;
        for &head in std::iter::once(&edge.pre_compaction_head)
            .chain(edge.compacted_turn_hashes.iter().rev())
        {
            source = match reader.chain(Hash256(head)) {
                Ok(chain) => chain,
                Err(DbError::NotFound(_)) => None,
                Err(e) => return Err(e),
            };
            if source.is_some() {
                break;
            }
        }
        let source: Vec<[u8; 32]> = source.unwrap_or_default().iter().map(|n| n.node_hash.0).collect();

        let mut shared: Vec<HistoryTurn> = Vec::new();
        walk_history(reader, edge_by_summary, &source, |turn| {
            let same = turns.get(shared.len()).is_some_and(|t| t.same_message(&turn));
            if same {
                shared.push(turn);
            }
            same
        })?;
        if shared.len() > leading_system {
            let late: HashSet<[u8; 32]> = shared[leading_system..].iter().map(|t| t.hash).collect();
            let late_text: HashSet<Hash256> = shared[leading_system..]
                .iter()
                .filter_map(|t| t.node.map(|n| n.chunk_hash))
                .collect();
            let in_source: HashSet<[u8; 32]> = source.iter().copied().collect();
            let mut branched_off_before = false;
            walk_history(reader, edge_by_summary, &edge.compacted_turn_hashes, |turn| {
                branched_off_before = late.contains(&turn.hash)
                    || (!in_source.contains(&turn.hash)
                        && turn.node.is_some_and(|n| late_text.contains(&n.chunk_hash)));
                !branched_off_before
            })?;
            if branched_off_before {
                continue;
            }
        }

        // Behind the shared beginning, and never in front of the system prompt of the chain.
        let behind = shared.len().max(leading_system);
        let mut covered = 0usize;
        let mut at = 0usize;
        while at < chain.len() && covered + turns_per_node[at] <= behind {
            covered += turns_per_node[at];
            at += 1;
        }
        if let Some(earlier) = order_at.iter().rposition(|o| o.is_some_and(|o| o < seq)) {
            at = at.max(earlier + 1);
        }
        if let Some(later) = order_at.iter().position(|o| o.is_some_and(|o| o > seq)) {
            at = at.min(later);
        }
        let turn_at: usize = turns_per_node[..at].iter().sum();
        let mut added: Vec<HistoryTurn> = Vec::new();
        walk_history(reader, edge_by_summary, &[edge.summary_node_hash], |turn| {
            added.push(turn);
            true
        })?;
        chain.insert(
            at,
            reader
                .node(Hash256(edge.summary_node_hash))?
                .unwrap_or_else(|| summary_marker(edge)),
        );
        turns_per_node.insert(at, added.len());
        order_at.insert(at, Some(seq));
        turns.splice(turn_at..turn_at, added);
        leading_system = leading_system.min(turn_at);
    }
    Ok(())
}

/// A compaction that also took the system prompt repeats it when it is expanded behind that same
/// prompt. Mark those leading turns so the history shows the system prompt once.
fn skip_repeated_system_messages(
    reader: &mut ChainReader<'_>,
    chain: &[DagNode],
    view: &mut TimelineView<'_>,
) -> Result<()> {
    if view.edge_by_summary.is_empty() {
        return Ok(());
    }
    let leading: Vec<Hash256> = chain
        .iter()
        .take_while(|n| {
            !view.edge_by_summary.contains_key(&n.node_hash.0)
                && reader.is_system_message(n.chunk_hash)
        })
        .map(|n| n.chunk_hash)
        .collect();
    if leading.is_empty() {
        return Ok(());
    }
    for node in &chain[leading.len()..] {
        if !view.edge_by_summary.contains_key(&node.node_hash.0) {
            continue;
        }
        let mut repeated = 0usize;
        walk_history(reader, &view.edge_by_summary, &[node.node_hash.0], |turn| {
            let same = turn
                .node
                .is_some_and(|n| leading.get(repeated) == Some(&n.chunk_hash));
            repeated += usize::from(same);
            same
        })?;
        for _ in 0..repeated {
            // Drop the first turn that is still shown, inside the innermost summary that holds it.
            let mut path = vec![node.node_hash.0];
            while let Some(&summary) = path.last() {
                let Some(&edge) = view.edge_by_summary.get(&summary) else {
                    break;
                };
                match view.expansion(&summary, edge).first() {
                    Some(first) if view.edge_by_summary.contains_key(first) => path.push(*first),
                    Some(_) => {
                        *view.skip.entry(summary).or_insert(0) += 1;
                        break;
                    }
                    // Nothing is left of this one: go on behind it.
                    None => {
                        path.pop();
                        if let Some(&outer) = path.last() {
                            *view.skip.entry(outer).or_insert(0) += 1;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

// ================================================================================================
// 3. Compaction Analysis & KV-Cache Cliff vs Intentional Compaction Attribution
// ================================================================================================

/// Classification of a prompt prefix divergence event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvCliffAttribution {
    /// Expected prefix reset caused by a recorded [`CompactionEdge`].
    IntentionalCompaction {
        compaction_seq: u32,
        edge_id: [u8; 32],
    },
    /// Unexplained prefix mutation (e.g., mutated system prompt, dynamic timestamp/UUID injection,
    /// or mid-history rewrite without compaction) causing wasted KV-cache recomputation.
    GenuinePromptMutation,
}

impl KvCliffAttribution {
    pub fn kind_str(&self) -> &'static str {
        match self {
            KvCliffAttribution::IntentionalCompaction { .. } => "intentional_compaction",
            KvCliffAttribution::GenuinePromptMutation => "genuine_prompt_mutation",
        }
    }
}

/// One attributed KV-cache prefix divergence event along a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributedKvCliff {
    pub step_index: usize,
    pub shared_prefix_messages: usize,
    pub shared_prefix_tokens: u64,
    pub invalidated_tokens: u64,
    pub attribution: KvCliffAttribution,
    pub reason: String,
}

impl AttributedKvCliff {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("step_index".into(), JsonValue::Int(self.step_index as i64));
        m.insert(
            "shared_prefix_messages".into(),
            JsonValue::Int(self.shared_prefix_messages as i64),
        );
        m.insert(
            "shared_prefix_tokens".into(),
            JsonValue::Int(self.shared_prefix_tokens as i64),
        );
        m.insert(
            "invalidated_tokens".into(),
            JsonValue::Int(self.invalidated_tokens as i64),
        );
        m.insert(
            "attribution".into(),
            JsonValue::String(self.attribution.kind_str().into()),
        );
        match self.attribution {
            KvCliffAttribution::IntentionalCompaction {
                compaction_seq,
                edge_id,
            } => {
                m.insert(
                    "compaction_seq".into(),
                    JsonValue::Int(compaction_seq as i64),
                );
                m.insert("edge_id".into(), JsonValue::String(hex_encode(&edge_id)));
            }
            KvCliffAttribution::GenuinePromptMutation => {
                m.insert("compaction_seq".into(), JsonValue::Null);
                m.insert("edge_id".into(), JsonValue::Null);
            }
        }
        m.insert("reason".into(), JsonValue::String(self.reason.clone()));
        JsonValue::Object(m)
    }
}

/// Real vs compaction-induced KV-cache cliff attribution summary for a trace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvCompactionAttribution {
    pub total_prefix_breaks: usize,
    pub intentional_compaction_breaks: usize,
    pub genuine_prompt_mutation_cliffs: usize,
    /// KV-cache tokens wasted due to genuine unintended prompt mutations.
    pub wasted_kv_cache_tokens: u64,
    /// One-time KV-cache tokens invalidated at intentional compaction boundaries.
    pub compaction_reset_kv_tokens: u64,
    /// Cumulative downstream KV-cache / prompt tokens saved across turns following compaction.
    pub saved_kv_cache_tokens: u64,
    /// `saved_kv_cache_tokens - compaction_reset_kv_tokens - wasted_kv_cache_tokens`.
    pub net_kv_token_benefit: i64,
    pub events: Vec<AttributedKvCliff>,
}

impl KvCompactionAttribution {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "total_prefix_breaks".into(),
            JsonValue::Int(self.total_prefix_breaks as i64),
        );
        m.insert(
            "intentional_compaction_breaks".into(),
            JsonValue::Int(self.intentional_compaction_breaks as i64),
        );
        m.insert(
            "genuine_prompt_mutation_cliffs".into(),
            JsonValue::Int(self.genuine_prompt_mutation_cliffs as i64),
        );
        m.insert(
            "wasted_kv_cache_tokens".into(),
            JsonValue::Int(self.wasted_kv_cache_tokens as i64),
        );
        m.insert(
            "compaction_reset_kv_tokens".into(),
            JsonValue::Int(self.compaction_reset_kv_tokens as i64),
        );
        m.insert(
            "saved_kv_cache_tokens".into(),
            JsonValue::Int(self.saved_kv_cache_tokens as i64),
        );
        m.insert(
            "net_kv_token_benefit".into(),
            JsonValue::Int(self.net_kv_token_benefit),
        );
        m.insert(
            "events".into(),
            JsonValue::Array(self.events.iter().map(AttributedKvCliff::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Per-compaction-event token, KV-cache, and dropped-entity forensics breakdown.
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionEventAnalysis {
    pub edge_id: [u8; 32],
    pub compaction_seq: u32,
    pub strategy: String,
    pub pre_tokens: u64,
    pub summary_tokens: u64,
    pub tokens_saved: u64,
    pub compression_ratio: f64,
    pub compacted_turn_count: usize,
    pub entity_retention_ratio: f64,
    pub entity_drop_rate: f64,
    pub preserved_entities: Vec<ExtractedEntity>,
    pub dropped_entities: Vec<ExtractedEntity>,
    pub kv_invalidated_tokens: u64,
    pub kv_saved_tokens: u64,
    pub timestamp_ns: i64,
}

impl CompactionEventAnalysis {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("edge_id".into(), JsonValue::String(hex_encode(&self.edge_id)));
        m.insert(
            "compaction_seq".into(),
            JsonValue::Int(self.compaction_seq as i64),
        );
        m.insert("strategy".into(), JsonValue::String(self.strategy.clone()));
        m.insert("pre_tokens".into(), JsonValue::Int(self.pre_tokens as i64));
        m.insert(
            "summary_tokens".into(),
            JsonValue::Int(self.summary_tokens as i64),
        );
        m.insert(
            "tokens_saved".into(),
            JsonValue::Int(self.tokens_saved as i64),
        );
        m.insert(
            "compression_ratio".into(),
            JsonValue::Float(self.compression_ratio),
        );
        m.insert(
            "compacted_turn_count".into(),
            JsonValue::Int(self.compacted_turn_count as i64),
        );
        m.insert(
            "entity_retention_ratio".into(),
            JsonValue::Float(self.entity_retention_ratio),
        );
        m.insert(
            "entity_drop_rate".into(),
            JsonValue::Float(self.entity_drop_rate),
        );
        m.insert(
            "preserved_entities".into(),
            JsonValue::Array(
                self.preserved_entities
                    .iter()
                    .map(ExtractedEntity::to_json)
                    .collect(),
            ),
        );
        m.insert(
            "dropped_entities".into(),
            JsonValue::Array(
                self.dropped_entities
                    .iter()
                    .map(ExtractedEntity::to_json)
                    .collect(),
            ),
        );
        m.insert(
            "kv_invalidated_tokens".into(),
            JsonValue::Int(self.kv_invalidated_tokens as i64),
        );
        m.insert(
            "kv_saved_tokens".into(),
            JsonValue::Int(self.kv_saved_tokens as i64),
        );
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns));
        JsonValue::Object(m)
    }
}

/// Complete single-trace compaction forensics report returned by [`analyze_compaction`].
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionAnalysis {
    pub trace_id: String,
    pub tenant_id: String,
    pub compaction_count: usize,
    pub max_nesting_depth: usize,
    pub total_pre_tokens: u64,
    pub total_summary_tokens: u64,
    pub cumulative_tokens_saved: u64,
    pub overall_compression_ratio: f64,
    pub entity_retention_ratio: f64,
    pub entity_drop_rate: f64,
    pub preserved_entities: Vec<ExtractedEntity>,
    pub dropped_entities: Vec<ExtractedEntity>,
    pub kv_attribution: KvCompactionAttribution,
    pub events: Vec<CompactionEventAnalysis>,
}

impl CompactionAnalysis {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert(
            "compaction_count".into(),
            JsonValue::Int(self.compaction_count as i64),
        );
        m.insert(
            "max_nesting_depth".into(),
            JsonValue::Int(self.max_nesting_depth as i64),
        );
        m.insert(
            "total_pre_tokens".into(),
            JsonValue::Int(self.total_pre_tokens as i64),
        );
        m.insert(
            "total_summary_tokens".into(),
            JsonValue::Int(self.total_summary_tokens as i64),
        );
        m.insert(
            "cumulative_tokens_saved".into(),
            JsonValue::Int(self.cumulative_tokens_saved as i64),
        );
        m.insert(
            "overall_compression_ratio".into(),
            JsonValue::Float(self.overall_compression_ratio),
        );
        m.insert(
            "entity_retention_ratio".into(),
            JsonValue::Float(self.entity_retention_ratio),
        );
        m.insert(
            "entity_drop_rate".into(),
            JsonValue::Float(self.entity_drop_rate),
        );
        m.insert(
            "preserved_entities".into(),
            JsonValue::Array(
                self.preserved_entities
                    .iter()
                    .map(ExtractedEntity::to_json)
                    .collect(),
            ),
        );
        m.insert(
            "dropped_entities".into(),
            JsonValue::Array(
                self.dropped_entities
                    .iter()
                    .map(ExtractedEntity::to_json)
                    .collect(),
            ),
        );
        m.insert("kv_attribution".into(), self.kv_attribution.to_json());
        m.insert(
            "events".into(),
            JsonValue::Array(
                self.events
                    .iter()
                    .map(CompactionEventAnalysis::to_json)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Analyze compaction efficiency, dropped-entity recall, and KV-cache cliff attribution for a
/// single trace using its Merkle-DAG and recorded [`CompactionEdge`]s.
pub fn analyze_compaction(
    dag: &MerkleDagStore,
    trace_id: &str,
    tenant_id: &str,
) -> Result<CompactionAnalysis> {
    analyze_compaction_with_turns(dag, trace_id, tenant_id, &[])
}

/// Analyze compaction efficiency, dropped-entity recall, and step-by-step KV-cache cliff vs
/// intentional-compaction attribution across an explicit sequence of per-turn DAG heads.
pub fn analyze_compaction_with_turns(
    dag: &MerkleDagStore,
    trace_id: &str,
    tenant_id: &str,
    turn_heads: &[Hash256],
) -> Result<CompactionAnalysis> {
    let merkle = dag.read_handle();
    analyze_compaction_with_handle(&merkle, trace_id, tenant_id, turn_heads)
}

/// Lock-free compaction forensics directly over a [`MerkleReadHandle`] (never holds `DbInner::read()`).
pub fn analyze_compaction_with_handle(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    turn_heads: &[Hash256],
) -> Result<CompactionAnalysis> {
    let edges = merkle.compaction_edges_for_trace(trace_id, tenant_id)?;
    let recorded_head = merkle.trace_head(trace_id, tenant_id)?;
    analyze_compaction_records(merkle, trace_id, tenant_id, &edges, recorded_head, turn_heads)
}

/// Compaction forensics over records and a trace head that the caller has already looked up.
fn analyze_compaction_records(
    merkle: &MerkleReadHandle,
    trace_id: &str,
    tenant_id: &str,
    edges: &[CompactionEdge],
    recorded_head: Option<[u8; 32]>,
    turn_heads: &[Hash256],
) -> Result<CompactionAnalysis> {
    let mut node_cache: HashMap<Hash256, DagNode> = HashMap::new();

    // Compute exact nesting depth across trace edges iteratively.
    let max_nesting_depth = compute_edges_max_nesting_depth(edges);

    // Pre-collect all unique chunks across compacted turns and summaries in ONE batch read.
    let mut unique_chunks: Vec<Hash256> = Vec::new();
    let mut chunk_idx: HashMap<Hash256, usize> = HashMap::new();
    let mut edge_turn_chunks: Vec<(Vec<Hash256>, Hash256)> = Vec::with_capacity(edges.len());

    for edge in edges {
        let mut pre_chunks = Vec::with_capacity(edge.compacted_turn_hashes.len());
        for &th in &edge.compacted_turn_hashes {
            let node = resolve_node_cached(merkle, Hash256(th), &mut node_cache)?;
            chunk_idx.entry(node.chunk_hash).or_insert_with(|| {
                let idx = unique_chunks.len();
                unique_chunks.push(node.chunk_hash);
                idx
            });
            pre_chunks.push(node.chunk_hash);
        }
        let sum_node = resolve_node_cached(merkle, Hash256(edge.summary_node_hash), &mut node_cache)?;
        chunk_idx.entry(sum_node.chunk_hash).or_insert_with(|| {
            let idx = unique_chunks.len();
            unique_chunks.push(sum_node.chunk_hash);
            idx
        });
        edge_turn_chunks.push((pre_chunks, sum_node.chunk_hash));
    }

    let blobs = if unique_chunks.is_empty() {
        Vec::new()
    } else {
        merkle.read_blobs_batch(&unique_chunks)?
    };
    let mut msgs: Vec<ChatMessage> = Vec::with_capacity(blobs.len());
    let mut chunk_entities: Vec<BTreeSet<ExtractedEntity>> = Vec::with_capacity(blobs.len());
    for raw in &blobs {
        let msg = decode_chat_message_blob(raw)?;
        let ents = extract_entities_from_message(&msg);
        msgs.push(msg);
        chunk_entities.push(ents);
    }

    // Compute KV-cache attribution (either from explicit step-by-step `turn_heads` or directly from
    // the compaction boundary transitions + post-compaction chain lengths in the Merkle-DAG).
    let (kv_attribution, per_edge_kv): (KvCompactionAttribution, HashMap<[u8; 32], (u64, u64)>) =
        if !turn_heads.is_empty() {
            attribute_kv_cliffs_from_turns(merkle, edges, turn_heads, &mut node_cache)?
        } else {
            attribute_kv_cliffs_from_edges(merkle, edges, recorded_head, &mut node_cache)?
        };

    // Per-event & trace-wide entity recall and token accounting.
    let mut events = Vec::with_capacity(edges.len());
    let mut total_pre_tokens = 0u64;
    let mut total_summary_tokens = 0u64;
    let mut cumulative_tokens_saved = 0u64;

    // Track trace-wide unique entities across non-summary original compacted turns vs final surviving summaries.
    let summary_hash_set: HashSet<[u8; 32]> = edges.iter().map(|e| e.summary_node_hash).collect();
    let compacted_summary_set: HashSet<[u8; 32]> = edges
        .iter()
        .flat_map(|e| e.compacted_turn_hashes.iter().copied())
        .filter(|h| summary_hash_set.contains(h))
        .collect();
    let mut trace_all_pre_entities: BTreeSet<ExtractedEntity> = BTreeSet::new();
    let mut surviving_summary_text = String::new();
    let mut surviving_summary_tools: Vec<String> = Vec::new();

    for (i, edge) in edges.iter().enumerate() {
        let (pre_chunks, sum_chunk) = &edge_turn_chunks[i];
        let mut event_pre_entities = BTreeSet::new();
        for (j, ch) in pre_chunks.iter().enumerate() {
            let ents = &chunk_entities[chunk_idx[ch]];
            event_pre_entities.extend(ents.iter().cloned());
            // Include non-summary original turns in trace-wide recall pool.
            if !summary_hash_set.contains(&edge.compacted_turn_hashes[j]) {
                trace_all_pre_entities.extend(ents.iter().cloned());
            }
        }
        let sum_msg = &msgs[chunk_idx[sum_chunk]];
        let sum_tools: Vec<&str> = collect_msg_tool_names(sum_msg);
        let recall = compute_entity_recall(&event_pre_entities, &sum_msg.content, &sum_tools);

        // Surviving (outermost, uncompacted) summaries represent the final retained knowledge.
        if !compacted_summary_set.contains(&edge.summary_node_hash) {
            if !surviving_summary_text.is_empty() {
                surviving_summary_text.push('\n');
            }
            surviving_summary_text.push_str(&sum_msg.content);
            for t in &sum_tools {
                surviving_summary_tools.push((*t).to_string());
            }
        }

        let tokens_saved = edge.pre_tokens.saturating_sub(edge.summary_tokens);
        let compression_ratio = if edge.summary_tokens > 0 {
            (edge.pre_tokens as f64) / (edge.summary_tokens as f64)
        } else if edge.pre_tokens > 0 {
            edge.pre_tokens as f64
        } else {
            1.0
        };
        total_pre_tokens = total_pre_tokens.saturating_add(edge.pre_tokens);
        total_summary_tokens = total_summary_tokens.saturating_add(edge.summary_tokens);
        cumulative_tokens_saved = cumulative_tokens_saved.saturating_add(tokens_saved);

        let (kv_inv, kv_sav) = per_edge_kv.get(&edge.edge_id).copied().unwrap_or((0, 0));
        events.push(CompactionEventAnalysis {
            edge_id: edge.edge_id,
            compaction_seq: edge.compaction_seq,
            strategy: edge.strategy.clone(),
            pre_tokens: edge.pre_tokens,
            summary_tokens: edge.summary_tokens,
            tokens_saved,
            compression_ratio,
            compacted_turn_count: edge.compacted_turn_hashes.len(),
            entity_retention_ratio: recall.entity_retention_ratio,
            entity_drop_rate: recall.entity_drop_rate,
            preserved_entities: recall.preserved_entities,
            dropped_entities: recall.dropped_entities,
            kv_invalidated_tokens: kv_inv,
            kv_saved_tokens: kv_sav,
            timestamp_ns: edge.timestamp_ns,
        });
    }

    let surv_tool_refs: Vec<&str> = surviving_summary_tools.iter().map(String::as_str).collect();
    let overall_recall =
        compute_entity_recall(&trace_all_pre_entities, &surviving_summary_text, &surv_tool_refs);

    let overall_compression_ratio = if total_summary_tokens > 0 {
        (total_pre_tokens as f64) / (total_summary_tokens as f64)
    } else if total_pre_tokens > 0 {
        total_pre_tokens as f64
    } else {
        1.0
    };

    Ok(CompactionAnalysis {
        trace_id: trace_id.to_string(),
        tenant_id: tenant_id.to_string(),
        compaction_count: edges.len(),
        max_nesting_depth,
        total_pre_tokens,
        total_summary_tokens,
        cumulative_tokens_saved,
        overall_compression_ratio,
        entity_retention_ratio: overall_recall.entity_retention_ratio,
        entity_drop_rate: overall_recall.entity_drop_rate,
        preserved_entities: overall_recall.preserved_entities,
        dropped_entities: overall_recall.dropped_entities,
        kv_attribution,
        events,
    })
}

fn collect_msg_tool_names(msg: &ChatMessage) -> Vec<&str> {
    let mut out = Vec::with_capacity(msg.tool_calls.len() + 1);
    if let Some(ref n) = msg.name
        && matches!(msg.role.as_str(), "tool" | "function")
    {
        out.push(n.as_str());
    }
    for tc in &msg.tool_calls {
        if !tc.name.is_empty() {
            out.push(tc.name.as_str());
        }
    }
    out
}

fn compute_edges_max_nesting_depth(edges: &[CompactionEdge]) -> usize {
    if edges.is_empty() {
        return 0;
    }
    let m = edges.len();
    let sum_to_idx: HashMap<[u8; 32], usize> = edges
        .iter()
        .enumerate()
        .map(|(i, e)| (e.summary_node_hash, i))
        .collect();
    let mut deps: Vec<Vec<usize>> = vec![Vec::new(); m];
    let mut rev: Vec<Vec<usize>> = vec![Vec::new(); m];
    let mut in_deg: Vec<usize> = vec![0; m];

    for (i, e) in edges.iter().enumerate() {
        let mut seen = HashSet::new();
        for &th in &e.compacted_turn_hashes {
            if let Some(&j) = sum_to_idx.get(&th)
                && seen.insert(j)
            {
                deps[i].push(j);
                rev[j].push(i);
                in_deg[i] += 1;
            }
        }
    }
    let mut queue: Vec<usize> = (0..m).filter(|&i| in_deg[i] == 0).collect();
    let mut depth = vec![1usize; m];
    let mut qh = 0usize;
    let mut max_d = 1usize;
    while qh < queue.len() {
        let j = queue[qh];
        qh += 1;
        let mut d = 1usize;
        for &dep in &deps[j] {
            d = d.max(depth[dep].saturating_add(1));
        }
        depth[j] = d;
        max_d = max_d.max(d);
        for &p in &rev[j] {
            in_deg[p] -= 1;
            if in_deg[p] == 0 {
                queue.push(p);
            }
        }
    }
    max_d
}

type EdgeKvMap = HashMap<[u8; 32], (u64, u64)>;

fn attribute_kv_cliffs_from_turns(
    merkle: &MerkleReadHandle,
    edges: &[CompactionEdge],
    turn_heads: &[Hash256],
    node_cache: &mut HashMap<Hash256, DagNode>,
) -> Result<(KvCompactionAttribution, EdgeKvMap)> {
    let edge_by_summary: HashMap<[u8; 32], &CompactionEdge> =
        edges.iter().map(|e| (e.summary_node_hash, e)).collect();

    let mut attr = KvCompactionAttribution::default();
    let mut per_edge: HashMap<[u8; 32], (u64, u64)> = HashMap::new();
    let mut prev_chain: Vec<DagNode> = Vec::new();
    let mut prev_summaries: HashSet<[u8; 32]> = HashSet::new();
    // Active edges currently saving prompt tokens on every subsequent turn.
    let mut active_saving_edges: Vec<([u8; 32], u64)> = Vec::new();

    for (step_idx, &head) in turn_heads.iter().enumerate() {
        let chain = resolve_chain_cached(merkle, head, node_cache)?;
        if step_idx == 0 {
            for n in &chain {
                if let Some(&edge) = edge_by_summary.get(&n.node_hash.0) {
                    prev_summaries.insert(n.node_hash.0);
                    let per_turn_save = edge.pre_tokens.saturating_sub(edge.summary_tokens);
                    active_saving_edges.push((edge.edge_id, per_turn_save));
                }
            }
            prev_chain = chain;
            continue;
        }

        // Credit downstream KV-cache savings for active compactions on this turn.
        for &(eid, per_turn_save) in &active_saving_edges {
            attr.saved_kv_cache_tokens = attr.saved_kv_cache_tokens.saturating_add(per_turn_save);
            per_edge.entry(eid).or_insert((0, 0)).1 = per_edge
                .entry(eid)
                .or_insert((0, 0))
                .1
                .saturating_add(per_turn_save);
        }

        let min_len = prev_chain.len().min(chain.len());
        let mut shared = 0usize;
        while shared < min_len && prev_chain[shared].node_hash == chain[shared].node_hash {
            shared += 1;
        }

        let cur_summaries: HashSet<[u8; 32]> = chain
            .iter()
            .filter(|n| edge_by_summary.contains_key(&n.node_hash.0))
            .map(|n| n.node_hash.0)
            .collect();

        if shared < prev_chain.len() {
            let shared_tokens: u64 = chain[..shared]
                .iter()
                .map(|n| n.approx_tokens as u64)
                .sum();
            let prev_tokens: u64 = prev_chain.iter().map(|n| n.approx_tokens as u64).sum();
            let invalidated_tokens = prev_tokens.saturating_sub(shared_tokens);

            // Detect newly introduced CompactionEdge summary node at or after `shared`.
            let introduced_edge = chain
                .iter()
                .enumerate()
                .find_map(|(pos, n)| {
                    if !prev_summaries.contains(&n.node_hash.0) {
                        edge_by_summary.get(&n.node_hash.0).map(|&e| (pos, e))
                    } else {
                        None
                    }
                });

            if let Some((sum_pos, edge)) = introduced_edge {
                // Check whether the prefix BEFORE the summary node (`0..sum_pos`) was preserved intact!
                if shared >= sum_pos {
                    // Pure intentional compaction boundary!
                    attr.total_prefix_breaks += 1;
                    attr.intentional_compaction_breaks += 1;
                    attr.compaction_reset_kv_tokens = attr
                        .compaction_reset_kv_tokens
                        .saturating_add(invalidated_tokens);
                    per_edge.entry(edge.edge_id).or_insert((0, 0)).0 = per_edge
                        .entry(edge.edge_id)
                        .or_insert((0, 0))
                        .0
                        .saturating_add(invalidated_tokens);
                    attr.events.push(AttributedKvCliff {
                        step_index: step_idx,
                        shared_prefix_messages: shared,
                        shared_prefix_tokens: shared_tokens,
                        invalidated_tokens,
                        attribution: KvCliffAttribution::IntentionalCompaction {
                            compaction_seq: edge.compaction_seq,
                            edge_id: edge.edge_id,
                        },
                        reason: format!(
                            "Intentional compaction #{} (strategy '{}') replaced {} turns; one-time KV reset of {} tokens",
                            edge.compaction_seq,
                            edge.strategy,
                            edge.compacted_turn_hashes.len(),
                            invalidated_tokens
                        ),
                    });
                } else {
                    // BOTH a genuine prompt mutation BEFORE the summary (e.g., mutated system prompt!)
                    // AND an intentional compaction boundary!
                    let mutated_prefix_tokens: u64 = prev_chain[shared..sum_pos.min(prev_chain.len())]
                        .iter()
                        .map(|n| n.approx_tokens as u64)
                        .sum();
                    let compaction_tokens = invalidated_tokens.saturating_sub(mutated_prefix_tokens);

                    attr.total_prefix_breaks += 2;
                    attr.genuine_prompt_mutation_cliffs += 1;
                    attr.wasted_kv_cache_tokens = attr
                        .wasted_kv_cache_tokens
                        .saturating_add(mutated_prefix_tokens);
                    attr.events.push(AttributedKvCliff {
                        step_index: step_idx,
                        shared_prefix_messages: shared,
                        shared_prefix_tokens: shared_tokens,
                        invalidated_tokens: mutated_prefix_tokens,
                        attribution: KvCliffAttribution::GenuinePromptMutation,
                        reason: format!(
                            "Genuine prompt prefix mutation at message[{shared}] prior to compaction #{}; wasted {} KV tokens",
                            edge.compaction_seq, mutated_prefix_tokens
                        ),
                    });

                    attr.intentional_compaction_breaks += 1;
                    attr.compaction_reset_kv_tokens = attr
                        .compaction_reset_kv_tokens
                        .saturating_add(compaction_tokens);
                    per_edge.entry(edge.edge_id).or_insert((0, 0)).0 = per_edge
                        .entry(edge.edge_id)
                        .or_insert((0, 0))
                        .0
                        .saturating_add(compaction_tokens);
                    attr.events.push(AttributedKvCliff {
                        step_index: step_idx,
                        shared_prefix_messages: sum_pos,
                        shared_prefix_tokens: shared_tokens.saturating_add(mutated_prefix_tokens),
                        invalidated_tokens: compaction_tokens,
                        attribution: KvCliffAttribution::IntentionalCompaction {
                            compaction_seq: edge.compaction_seq,
                            edge_id: edge.edge_id,
                        },
                        reason: format!(
                            "Intentional compaction #{} (strategy '{}') reset {} compacted KV tokens",
                            edge.compaction_seq, edge.strategy, compaction_tokens
                        ),
                    });
                }

                // Replace any compacted prior summary savings with this new compaction's cumulative savings.
                let compacted_set: HashSet<[u8; 32]> =
                    edge.compacted_turn_hashes.iter().copied().collect();
                let compacted_edge_ids: HashSet<[u8; 32]> = compacted_set
                    .iter()
                    .filter_map(|h| edge_by_summary.get(h).map(|e| e.edge_id))
                    .collect();
                let inherited_per_turn: u64 = active_saving_edges
                    .iter()
                    .filter(|(eid, _)| compacted_edge_ids.contains(eid))
                    .map(|(_, s)| *s)
                    .sum();
                active_saving_edges.retain(|(eid, _)| !compacted_edge_ids.contains(eid));
                let delta_save = edge.pre_tokens.saturating_sub(edge.summary_tokens);
                active_saving_edges.push((edge.edge_id, inherited_per_turn.saturating_add(delta_save)));
            } else {
                // No CompactionEdge explains this prefix divergence -> Genuine prompt mutation cliff!
                attr.total_prefix_breaks += 1;
                attr.genuine_prompt_mutation_cliffs += 1;
                attr.wasted_kv_cache_tokens = attr
                    .wasted_kv_cache_tokens
                    .saturating_add(invalidated_tokens);
                let reason = if shared == 0 {
                    format!(
                        "Genuine root/system prompt mutation at message[0]; wasted {invalidated_tokens} KV-cache tokens"
                    )
                } else {
                    format!(
                        "Genuine uncompacted prefix rewrite at message[{shared}]; wasted {invalidated_tokens} KV-cache tokens"
                    )
                };
                attr.events.push(AttributedKvCliff {
                    step_index: step_idx,
                    shared_prefix_messages: shared,
                    shared_prefix_tokens: shared_tokens,
                    invalidated_tokens,
                    attribution: KvCliffAttribution::GenuinePromptMutation,
                    reason,
                });
            }
        }

        prev_chain = chain;
        prev_summaries = cur_summaries;
    }

    attr.net_kv_token_benefit = (attr.saved_kv_cache_tokens as i64)
        .saturating_sub(attr.compaction_reset_kv_tokens as i64)
        .saturating_sub(attr.wasted_kv_cache_tokens as i64);

    Ok((attr, per_edge))
}

fn attribute_kv_cliffs_from_edges(
    merkle: &MerkleReadHandle,
    edges: &[CompactionEdge],
    recorded_head: Option<[u8; 32]>,
    node_cache: &mut HashMap<Hash256, DagNode>,
) -> Result<(KvCompactionAttribution, EdgeKvMap)> {
    let mut attr = KvCompactionAttribution::default();
    let mut per_edge: HashMap<[u8; 32], (u64, u64)> = HashMap::new();
    if edges.is_empty() {
        return Ok((attr, per_edge));
    }

    for (i, edge) in edges.iter().enumerate() {
        let pre_chain = resolve_chain_cached(merkle, Hash256(edge.pre_compaction_head), node_cache)?;
        let sum_chain = resolve_chain_cached(merkle, Hash256(edge.summary_node_hash), node_cache)?;
        let sum_pos = sum_chain.len().saturating_sub(1);

        let min_len = pre_chain.len().min(sum_chain.len());
        let mut shared = 0usize;
        while shared < min_len && pre_chain[shared].node_hash == sum_chain[shared].node_hash {
            shared += 1;
        }
        let shared_tokens: u64 = sum_chain[..shared]
            .iter()
            .map(|n| n.approx_tokens as u64)
            .sum();
        let pre_chain_tokens: u64 = pre_chain.iter().map(|n| n.approx_tokens as u64).sum();
        let invalidated_tokens = pre_chain_tokens.saturating_sub(shared_tokens);

        // Estimate downstream post-compaction turns until next compaction (or trace head).
        let post_turns: u64 = if let Some(next_edge) = edges.get(i + 1) {
            let next_pre_chain =
                resolve_chain_cached(merkle, Hash256(next_edge.pre_compaction_head), node_cache)?;
            if let Some(pos) = next_pre_chain
                .iter()
                .position(|n| n.node_hash.0 == edge.summary_node_hash)
            {
                (next_pre_chain.len().saturating_sub(pos + 1)) as u64
            } else {
                u64::from(edge.post_compaction_first_hash.is_some())
            }
        } else if let Some(rh) = recorded_head {
            let head_chain = resolve_chain_cached(merkle, Hash256(rh), node_cache)?;
            if let Some(pos) = head_chain
                .iter()
                .position(|n| n.node_hash.0 == edge.summary_node_hash)
            {
                (head_chain.len().saturating_sub(pos + 1)) as u64
            } else {
                head_chain.len() as u64
            }
        } else if let Some(post_h) = edge.post_compaction_first_hash {
            let post_chain = resolve_chain_cached(merkle, Hash256(post_h), node_cache)?;
            if let Some(pos) = post_chain
                .iter()
                .position(|n| n.node_hash.0 == edge.summary_node_hash)
            {
                (post_chain.len().saturating_sub(pos + 1)) as u64
            } else {
                post_chain.len() as u64
            }
        } else {
            0
        };

        let per_turn_saved = edge.pre_tokens.saturating_sub(edge.summary_tokens);
        let saved_tokens = per_turn_saved.saturating_mul(post_turns);
        attr.saved_kv_cache_tokens = attr.saved_kv_cache_tokens.saturating_add(saved_tokens);

        if shared >= sum_pos {
            attr.total_prefix_breaks += 1;
            attr.intentional_compaction_breaks += 1;
            attr.compaction_reset_kv_tokens = attr
                .compaction_reset_kv_tokens
                .saturating_add(invalidated_tokens);
            per_edge.insert(edge.edge_id, (invalidated_tokens, saved_tokens));
            attr.events.push(AttributedKvCliff {
                step_index: i,
                shared_prefix_messages: shared,
                shared_prefix_tokens: shared_tokens,
                invalidated_tokens,
                attribution: KvCliffAttribution::IntentionalCompaction {
                    compaction_seq: edge.compaction_seq,
                    edge_id: edge.edge_id,
                },
                reason: format!(
                    "Intentional compaction #{} (strategy '{}'); reset {} KV tokens, saved {} KV tokens over {} post-turns",
                    edge.compaction_seq, edge.strategy, invalidated_tokens, saved_tokens, post_turns
                ),
            });
        } else {
            // Prefix BEFORE summary mutated across compaction -> flag genuine prompt mutation too!
            let mutated_prefix_tokens: u64 = pre_chain[shared..sum_pos.min(pre_chain.len())]
                .iter()
                .map(|n| n.approx_tokens as u64)
                .sum();
            let compaction_tokens = invalidated_tokens.saturating_sub(mutated_prefix_tokens);

            attr.total_prefix_breaks += 2;
            attr.genuine_prompt_mutation_cliffs += 1;
            attr.wasted_kv_cache_tokens = attr
                .wasted_kv_cache_tokens
                .saturating_add(mutated_prefix_tokens);
            attr.events.push(AttributedKvCliff {
                step_index: i,
                shared_prefix_messages: shared,
                shared_prefix_tokens: shared_tokens,
                invalidated_tokens: mutated_prefix_tokens,
                attribution: KvCliffAttribution::GenuinePromptMutation,
                reason: format!(
                    "Genuine prompt prefix mutation at message[{shared}] prior to compaction #{}; wasted {mutated_prefix_tokens} KV tokens",
                    edge.compaction_seq
                ),
            });

            attr.intentional_compaction_breaks += 1;
            attr.compaction_reset_kv_tokens = attr
                .compaction_reset_kv_tokens
                .saturating_add(compaction_tokens);
            per_edge.insert(edge.edge_id, (compaction_tokens, saved_tokens));
            attr.events.push(AttributedKvCliff {
                step_index: i,
                shared_prefix_messages: sum_pos,
                shared_prefix_tokens: shared_tokens.saturating_add(mutated_prefix_tokens),
                invalidated_tokens: compaction_tokens,
                attribution: KvCliffAttribution::IntentionalCompaction {
                    compaction_seq: edge.compaction_seq,
                    edge_id: edge.edge_id,
                },
                reason: format!(
                    "Intentional compaction #{} (strategy '{}') reset {} compacted KV tokens",
                    edge.compaction_seq, edge.strategy, compaction_tokens
                ),
            });
        }
    }

    attr.net_kv_token_benefit = (attr.saved_kv_cache_tokens as i64)
        .saturating_sub(attr.compaction_reset_kv_tokens as i64)
        .saturating_sub(attr.wasted_kv_cache_tokens as i64);

    Ok((attr, per_edge))
}

// ================================================================================================
// 4. O(|V|) DAG-Memoized Fleet Compaction-Induced Failure Causality Engine
// ================================================================================================

/// Fleet trajectory outcome row passed to [`analyze_fleet_compaction_causality`].
#[derive(Debug, Clone)]
pub struct TraceOutcomeInput {
    pub trace_id: String,
    pub tenant_id: String,
    pub succeeded: bool,
}

impl TraceOutcomeInput {
    pub fn new(
        trace_id: impl Into<String>,
        tenant_id: impl Into<String>,
        succeeded: bool,
    ) -> Self {
        Self {
            trace_id: trace_id.into(),
            tenant_id: tenant_id.into(),
            succeeded,
        }
    }
}

/// Configuration for [`analyze_fleet_compaction_causality`].
#[derive(Debug, Clone)]
pub struct FleetCausalityConfig {
    /// Minimum traces exposing a factor to evaluate and emit it (default `5`).
    pub min_support: u64,
    /// Entity drop rate threshold (`0.0..=1.0`) defining high entity loss (default `0.30`).
    pub high_entity_drop_threshold: f64,
    /// Aggressive token compression ratio threshold (`pre / summary >= X`, default `10.0`).
    pub aggressive_compression_ratio: f64,
    /// Whether to run DAG-memoized entity-drop recall across fleet edges (default `true`).
    pub analyze_entity_drops: bool,
    /// Maximum ranked causal findings returned (default `32`).
    pub top_k: usize,
}

impl Default for FleetCausalityConfig {
    fn default() -> Self {
        Self {
            min_support: 5,
            high_entity_drop_threshold: 0.30,
            aggressive_compression_ratio: 10.0,
            analyze_entity_drops: true,
            top_k: 32,
        }
    }
}

/// Category of compaction causal factor scored across an agent fleet.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompactionFactorKind {
    /// Trace experienced at least one compaction event.
    AnyCompaction,
    /// Trace used a specific compaction strategy (`"sliding_summary"`, `"aggressive_truncate"`, etc.).
    Strategy(String),
    /// Trace reached compaction nesting/chain depth `>= K`.
    CompactionDepthAtLeast(usize),
    /// Trace experienced high entity-drop rate (`>= threshold`).
    HighEntityDrop,
    /// Trace dropped at least one entity of this specific kind (`FilePath`, `ErrorCode`, `Constraint`, ...).
    DroppedEntityKind(EntityKind),
    /// Trace applied aggressive token compression (`ratio >= threshold`).
    AggressiveCompression,
    /// Interaction factor: specific strategy combined with high entity drop rate.
    StrategyWithHighEntityDrop(String),
}

impl CompactionFactorKind {
    pub fn label(&self) -> String {
        match self {
            CompactionFactorKind::AnyCompaction => "compacted:any".to_string(),
            CompactionFactorKind::Strategy(s) => format!("strategy:{s}"),
            CompactionFactorKind::CompactionDepthAtLeast(k) => format!("depth:>={k}"),
            CompactionFactorKind::HighEntityDrop => "entity_drop:high".to_string(),
            CompactionFactorKind::DroppedEntityKind(k) => {
                format!("dropped_entity_kind:{}", k.as_str())
            }
            CompactionFactorKind::AggressiveCompression => "compression:aggressive".to_string(),
            CompactionFactorKind::StrategyWithHighEntityDrop(s) => {
                format!("strategy_high_drop:{s}")
            }
        }
    }
}

/// Exact Mutual Information + Pearson `χ²` + Lift statistical finding for one compaction factor.
#[derive(Debug, Clone, PartialEq)]
pub struct CompactionCausalFinding {
    pub factor: CompactionFactorKind,
    pub factor_label: String,
    pub exposed_total: u64,
    pub exposed_failed: u64,
    pub unexposed_total: u64,
    pub unexposed_failed: u64,
    pub exposed_fail_rate: f64,
    pub unexposed_fail_rate: f64,
    pub baseline_fail_rate: f64,
    /// `exposed_fail_rate - baseline_fail_rate`.
    pub failure_rate_lift: f64,
    /// `exposed_fail_rate - unexposed_fail_rate`.
    pub contrast_lift: f64,
    /// `exposed_fail_rate / unexposed_fail_rate` (or vs baseline when unexposed_fail_rate == 0).
    pub relative_risk: f64,
    /// Exact binary Mutual Information `I(Factor; Failed)` in bits.
    pub mutual_information_bits: f64,
    /// Exact Pearson Chi-Squared (`1 df`) over the 2x2 contingency table.
    pub chi2: f64,
    /// Exact G-test (log-likelihood ratio, `1 df`): `2 * N * ln(2) * I_bits`.
    pub g_statistic: f64,
    /// `true` when `chi2 >= 3.841` (`p < 0.05`) and `failure_rate_lift > 0.0`.
    pub statistically_significant_failure_driver: bool,
}

impl CompactionCausalFinding {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "factor_label".into(),
            JsonValue::String(self.factor_label.clone()),
        );
        m.insert(
            "exposed_total".into(),
            JsonValue::Int(self.exposed_total as i64),
        );
        m.insert(
            "exposed_failed".into(),
            JsonValue::Int(self.exposed_failed as i64),
        );
        m.insert(
            "unexposed_total".into(),
            JsonValue::Int(self.unexposed_total as i64),
        );
        m.insert(
            "unexposed_failed".into(),
            JsonValue::Int(self.unexposed_failed as i64),
        );
        m.insert(
            "exposed_fail_rate".into(),
            JsonValue::Float(self.exposed_fail_rate),
        );
        m.insert(
            "unexposed_fail_rate".into(),
            JsonValue::Float(self.unexposed_fail_rate),
        );
        m.insert(
            "baseline_fail_rate".into(),
            JsonValue::Float(self.baseline_fail_rate),
        );
        m.insert(
            "failure_rate_lift".into(),
            JsonValue::Float(self.failure_rate_lift),
        );
        m.insert(
            "contrast_lift".into(),
            JsonValue::Float(self.contrast_lift),
        );
        m.insert(
            "relative_risk".into(),
            JsonValue::Float(self.relative_risk),
        );
        m.insert(
            "mutual_information_bits".into(),
            JsonValue::Float(self.mutual_information_bits),
        );
        m.insert("chi2".into(), JsonValue::Float(self.chi2));
        m.insert("g_statistic".into(), JsonValue::Float(self.g_statistic));
        m.insert(
            "statistically_significant_failure_driver".into(),
            JsonValue::Bool(self.statistically_significant_failure_driver),
        );
        JsonValue::Object(m)
    }
}

/// Fleet-wide compaction-induced failure causality report.
#[derive(Debug, Clone, PartialEq)]
pub struct FleetCompactionCausalityReport {
    pub traces_analyzed: usize,
    pub compacted_traces: usize,
    pub total_failed_traces: u64,
    pub baseline_fleet_fail_rate: f64,
    pub total_compaction_edges: usize,
    /// Number of distinct Merkle chunks decompressed & entity-extracted (`O(|V|)`).
    pub unique_chunks_extracted: usize,
    /// Total turn references evaluated across all fleet compaction edges (`Σ|T_i|`).
    pub total_turn_references: u64,
    /// Number of edge entity-recall evaluations satisfied directly from the DAG memoization cache.
    pub edge_recall_cache_hits: u64,
    pub findings: Vec<CompactionCausalFinding>,
}

impl FleetCompactionCausalityReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "traces_analyzed".into(),
            JsonValue::Int(self.traces_analyzed as i64),
        );
        m.insert(
            "compacted_traces".into(),
            JsonValue::Int(self.compacted_traces as i64),
        );
        m.insert(
            "total_failed_traces".into(),
            JsonValue::Int(self.total_failed_traces as i64),
        );
        m.insert(
            "baseline_fleet_fail_rate".into(),
            JsonValue::Float(self.baseline_fleet_fail_rate),
        );
        m.insert(
            "total_compaction_edges".into(),
            JsonValue::Int(self.total_compaction_edges as i64),
        );
        m.insert(
            "unique_chunks_extracted".into(),
            JsonValue::Int(self.unique_chunks_extracted as i64),
        );
        m.insert(
            "total_turn_references".into(),
            JsonValue::Int(self.total_turn_references as i64),
        );
        m.insert(
            "edge_recall_cache_hits".into(),
            JsonValue::Int(self.edge_recall_cache_hits as i64),
        );
        m.insert(
            "findings".into(),
            JsonValue::Array(
                self.findings
                    .iter()
                    .map(CompactionCausalFinding::to_json)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Discover whether context compaction (overall, by strategy, by nesting depth `K`, by aggressive
/// compression ratio, or by entity-drop rate / entity category) causally predicts downstream agent
/// failure across a fleet of traces in `O(|V|)` DAG-memoized time with zero LLM calls!
pub fn analyze_fleet_compaction_causality(
    dag: &MerkleDagStore,
    outcomes: &[TraceOutcomeInput],
    config: &FleetCausalityConfig,
) -> Result<FleetCompactionCausalityReport> {
    let n_total = outcomes.len();
    if n_total == 0 {
        return Ok(FleetCompactionCausalityReport {
            traces_analyzed: 0,
            compacted_traces: 0,
            total_failed_traces: 0,
            baseline_fleet_fail_rate: 0.0,
            total_compaction_edges: 0,
            unique_chunks_extracted: 0,
            total_turn_references: 0,
            edge_recall_cache_hits: 0,
            findings: Vec::new(),
        });
    }

    let merkle = dag.read_handle();
    let mut node_cache: HashMap<Hash256, DagNode> = HashMap::new();
    let mut per_trace_edges: Vec<Vec<CompactionEdge>> = Vec::with_capacity(n_total);
    let mut total_edges = 0usize;
    let mut compacted_traces = 0usize;
    let mut total_failed = 0u64;
    let mut total_turn_refs = 0u64;

    // Phase 1: Collect tenant-verified compaction edges for every trace & deduplicate chunks.
    let mut unique_chunks: Vec<Hash256> = Vec::new();
    let mut chunk_to_idx: HashMap<Hash256, usize> = HashMap::new();
    let mut summary_chunk_set: HashSet<Hash256> = HashSet::new();

    for item in outcomes {
        if !item.succeeded {
            total_failed += 1;
        }
        let edges = merkle.compaction_edges_for_trace(&item.trace_id, &item.tenant_id)?;
        if !edges.is_empty() {
            compacted_traces += 1;
            total_edges += edges.len();
            if config.analyze_entity_drops {
                for edge in &edges {
                    total_turn_refs += edge.compacted_turn_hashes.len() as u64;
                    for &th in &edge.compacted_turn_hashes {
                        let node = resolve_node_cached(&merkle, Hash256(th), &mut node_cache)?;
                        chunk_to_idx.entry(node.chunk_hash).or_insert_with(|| {
                            let idx = unique_chunks.len();
                            unique_chunks.push(node.chunk_hash);
                            idx
                        });
                    }
                    let snode = resolve_node_cached(
                        &merkle,
                        Hash256(edge.summary_node_hash),
                        &mut node_cache,
                    )?;
                    chunk_to_idx.entry(snode.chunk_hash).or_insert_with(|| {
                        let idx = unique_chunks.len();
                        unique_chunks.push(snode.chunk_hash);
                        idx
                    });
                    summary_chunk_set.insert(snode.chunk_hash);
                }
            } else {
                for edge in &edges {
                    total_turn_refs += edge.compacted_turn_hashes.len() as u64;
                }
            }
        }
        per_trace_edges.push(edges);
    }

    // Phase 2: O(|V|) single batch read & single extraction per UNIQUE chunk hash!
    struct CachedSummaryInfo {
        text_lower: String,
        /// `text_lower` with each ban next to its action, if that differs.
        text_bans: Option<String>,
        entities: BTreeSet<ExtractedEntity>,
        entities_lower: HashSet<(EntityKind, String)>,
        tool_set: HashSet<String>,
    }

    let mut chunk_entities: Vec<Arc<BTreeSet<ExtractedEntity>>> =
        Vec::with_capacity(unique_chunks.len());
    let mut summary_infos: HashMap<usize, CachedSummaryInfo> =
        HashMap::with_capacity(summary_chunk_set.len());

    if config.analyze_entity_drops && !unique_chunks.is_empty() {
        let blobs = merkle.read_blobs_batch(&unique_chunks)?;
        for (i, raw) in blobs.iter().enumerate() {
            let msg = decode_chat_message_blob(raw)?;
            let ents = extract_entities_from_message(&msg);
            if summary_chunk_set.contains(&unique_chunks[i]) {
                let text_lower = msg.content.to_ascii_lowercase();
                let entities_lower: HashSet<(EntityKind, String)> = ents
                    .iter()
                    .map(|e| (e.kind, e.value.to_ascii_lowercase()))
                    .collect();
                let tool_set: HashSet<String> = collect_msg_tool_names(&msg)
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                summary_infos.insert(
                    i,
                    CachedSummaryInfo {
                        text_bans: crate::edge_compaction::strip_ban_fillers(&text_lower),
                        text_lower,
                        entities: ents.clone(),
                        entities_lower,
                        tool_set,
                    },
                );
            }
            chunk_entities.push(Arc::new(ents));
        }
    }

    // Phase 3: Single linear pass accumulating exact 2x2 contingency counts for all factors!
    #[derive(Clone)]
    struct MemoEdgeRecall {
        total_pre: usize,
        dropped_count: usize,
        dropped_kinds_mask: u8,
    }
    let mut recall_memo: HashMap<([u8; 32], usize), MemoEdgeRecall> = HashMap::new();
    let mut edge_recall_cache_hits = 0u64;

    // factor -> (exposed_total, exposed_failed)
    let mut factor_counts: BTreeMap<CompactionFactorKind, (u64, u64)> = BTreeMap::new();

    for (idx, item) in outcomes.iter().enumerate() {
        let failed = !item.succeeded;
        let edges = &per_trace_edges[idx];
        if edges.is_empty() {
            continue;
        }

        let mut trace_factors: BTreeSet<CompactionFactorKind> = BTreeSet::new();
        trace_factors.insert(CompactionFactorKind::AnyCompaction);

        let depth = compute_edges_max_nesting_depth(edges);
        for k in 1..=depth.min(8) {
            trace_factors.insert(CompactionFactorKind::CompactionDepthAtLeast(k));
        }
        if depth > 8 {
            trace_factors.insert(CompactionFactorKind::CompactionDepthAtLeast(depth));
        }

        let mut trace_strategies: BTreeSet<String> = BTreeSet::new();
        let mut trace_total_pre_tok = 0u64;
        let mut trace_total_sum_tok = 0u64;
        let mut trace_max_edge_drop_rate = 0.0f64;
        let mut trace_dropped_kinds_mask = 0u8;

        for edge in edges {
            trace_strategies.insert(edge.strategy.clone());
            trace_factors.insert(CompactionFactorKind::Strategy(edge.strategy.clone()));
            trace_total_pre_tok = trace_total_pre_tok.saturating_add(edge.pre_tokens);
            trace_total_sum_tok = trace_total_sum_tok.saturating_add(edge.summary_tokens);

            if config.analyze_entity_drops {
                let sum_node = node_cache[&Hash256(edge.summary_node_hash)];
                let sum_cidx = chunk_to_idx[&sum_node.chunk_hash];

                // Build canonical key `(BLAKE3(pre_chunk_indices), sum_cidx)` for O(1) edge recall memoization.
                let mut kh = Blake3Hasher::new();
                kh.update(b"edge_recall_memo\0");
                let mut pre_cidxs: Vec<usize> =
                    Vec::with_capacity(edge.compacted_turn_hashes.len());
                for &th in &edge.compacted_turn_hashes {
                    let cidx = chunk_to_idx[&node_cache[&Hash256(th)].chunk_hash];
                    pre_cidxs.push(cidx);
                }
                pre_cidxs.sort_unstable();
                pre_cidxs.dedup();
                for &ci in &pre_cidxs {
                    kh.update(&(ci as u64).to_le_bytes());
                }
                let memo_key = (kh.finalize(), sum_cidx);

                let edge_recall = if let Some(cached) = recall_memo.get(&memo_key) {
                    edge_recall_cache_hits += 1;
                    cached.clone()
                } else {
                    let sum_info = &summary_infos[&sum_cidx];
                    let mut pre_union: BTreeSet<&ExtractedEntity> = BTreeSet::new();
                    for &ci in &pre_cidxs {
                        for ent in chunk_entities[ci].iter() {
                            pre_union.insert(ent);
                        }
                    }
                    let total_pre = pre_union.len();
                    let mut dropped_count = 0usize;
                    let mut kinds_mask = 0u8;
                    for ent in pre_union {
                        let preserved = is_entity_preserved_cached(
                            ent,
                            &sum_info.text_lower,
                            sum_info.text_bans.as_deref().unwrap_or(&sum_info.text_lower),
                            &sum_info.entities,
                            &sum_info.entities_lower,
                            &sum_info.tool_set,
                        );
                        if !preserved {
                            dropped_count += 1;
                            kinds_mask |= entity_kind_bit(ent.kind);
                        }
                    }
                    let r = MemoEdgeRecall {
                        total_pre,
                        dropped_count,
                        dropped_kinds_mask: kinds_mask,
                    };
                    recall_memo.insert(memo_key, r.clone());
                    r
                };

                if edge_recall.total_pre > 0 {
                    let drop_rate =
                        (edge_recall.dropped_count as f64) / (edge_recall.total_pre as f64);
                    if drop_rate > trace_max_edge_drop_rate {
                        trace_max_edge_drop_rate = drop_rate;
                    }
                    if drop_rate >= config.high_entity_drop_threshold {
                        trace_factors.insert(CompactionFactorKind::StrategyWithHighEntityDrop(
                            edge.strategy.clone(),
                        ));
                    }
                }
                trace_dropped_kinds_mask |= edge_recall.dropped_kinds_mask;
            }
        }

        let ratio = if trace_total_sum_tok > 0 {
            (trace_total_pre_tok as f64) / (trace_total_sum_tok as f64)
        } else {
            1.0
        };
        if ratio >= config.aggressive_compression_ratio {
            trace_factors.insert(CompactionFactorKind::AggressiveCompression);
        }

        if config.analyze_entity_drops {
            if trace_max_edge_drop_rate >= config.high_entity_drop_threshold {
                trace_factors.insert(CompactionFactorKind::HighEntityDrop);
                for s in &trace_strategies {
                    trace_factors.insert(CompactionFactorKind::StrategyWithHighEntityDrop(s.clone()));
                }
            }
            for &kind in ALL_ENTITY_KINDS {
                if (trace_dropped_kinds_mask & entity_kind_bit(kind)) != 0 {
                    trace_factors.insert(CompactionFactorKind::DroppedEntityKind(kind));
                }
            }
        }

        for factor in trace_factors {
            let entry = factor_counts.entry(factor).or_insert((0, 0));
            entry.0 += 1;
            if failed {
                entry.1 += 1;
            }
        }
    }

    // Phase 4: Exact Mutual Information + Pearson χ² + G-test + Lift for every candidate factor.
    let n_u64 = n_total as u64;
    let total_succeeded = n_u64 - total_failed;
    let baseline_fail_rate = (total_failed as f64) / (n_u64 as f64);
    let min_support = config.min_support.max(1);

    let mut findings: Vec<CompactionCausalFinding> = Vec::with_capacity(factor_counts.len());
    for (factor, (n1, f1)) in factor_counts {
        if n1 < min_support {
            continue;
        }
        let s1 = n1 - f1;
        let n0 = n_u64 - n1;
        let f0 = total_failed - f1;
        let s0 = total_succeeded - s1;

        let exposed_fail_rate = (f1 as f64) / (n1 as f64);
        let unexposed_fail_rate = if n0 > 0 {
            (f0 as f64) / (n0 as f64)
        } else {
            0.0
        };
        let failure_rate_lift = exposed_fail_rate - baseline_fail_rate;
        let contrast_lift = exposed_fail_rate - unexposed_fail_rate;
        let relative_risk = if n0 > 0 && unexposed_fail_rate > 0.0 {
            exposed_fail_rate / unexposed_fail_rate
        } else if baseline_fail_rate > 0.0 {
            exposed_fail_rate / baseline_fail_rate
        } else {
            1.0
        };

        let mi_bits = (mi_cell_bits(f1, n1, total_failed, n_u64)
            + mi_cell_bits(s1, n1, total_succeeded, n_u64)
            + mi_cell_bits(f0, n0, total_failed, n_u64)
            + mi_cell_bits(s0, n0, total_succeeded, n_u64))
        .max(0.0);

        let chi2 = if n1 > 0 && n0 > 0 && total_failed > 0 && total_succeeded > 0 {
            let det = (f1 as f64) * (s0 as f64) - (s1 as f64) * (f0 as f64);
            let num = (n_u64 as f64) * det * det;
            let den =
                (n1 as f64) * (n0 as f64) * (total_failed as f64) * (total_succeeded as f64);
            sanitize_finite(num / den).max(0.0)
        } else {
            0.0
        };
        let g_statistic = sanitize_finite(2.0 * (n_u64 as f64) * std::f64::consts::LN_2 * mi_bits);
        let significant = chi2 >= 3.841 && failure_rate_lift > 0.0;
        let factor_label = factor.label();

        findings.push(CompactionCausalFinding {
            factor,
            factor_label,
            exposed_total: n1,
            exposed_failed: f1,
            unexposed_total: n0,
            unexposed_failed: f0,
            exposed_fail_rate,
            unexposed_fail_rate,
            baseline_fail_rate,
            failure_rate_lift,
            contrast_lift,
            relative_risk,
            mutual_information_bits: mi_bits,
            chi2,
            g_statistic,
            statistically_significant_failure_driver: significant,
        });
    }

    let cmp = |a: &CompactionCausalFinding, b: &CompactionCausalFinding| -> Ordering {
        b.chi2
            .total_cmp(&a.chi2)
            .then_with(|| b.mutual_information_bits.total_cmp(&a.mutual_information_bits))
            .then_with(|| b.failure_rate_lift.total_cmp(&a.failure_rate_lift))
            .then_with(|| a.factor_label.cmp(&b.factor_label))
    };
    findings.sort_by(cmp);
    if config.top_k < findings.len() {
        findings.truncate(config.top_k);
    }

    Ok(FleetCompactionCausalityReport {
        traces_analyzed: n_total,
        compacted_traces,
        total_failed_traces: total_failed,
        baseline_fleet_fail_rate: baseline_fail_rate,
        total_compaction_edges: total_edges,
        unique_chunks_extracted: unique_chunks.len(),
        total_turn_references: total_turn_refs,
        edge_recall_cache_hits,
        findings,
    })
}

const ALL_ENTITY_KINDS: &[EntityKind] = &[
    EntityKind::FilePath,
    EntityKind::ErrorCode,
    EntityKind::Identifier,
    EntityKind::Url,
    EntityKind::NumericConstant,
    EntityKind::ToolName,
    EntityKind::Constraint,
];

#[inline]
fn entity_kind_bit(kind: EntityKind) -> u8 {
    match kind {
        EntityKind::FilePath => 1 << 0,
        EntityKind::ErrorCode => 1 << 1,
        EntityKind::Identifier => 1 << 2,
        EntityKind::Url => 1 << 3,
        EntityKind::NumericConstant => 1 << 4,
        EntityKind::ToolName => 1 << 5,
        EntityKind::Constraint => 1 << 6,
    }
}

fn is_entity_preserved_cached(
    ent: &ExtractedEntity,
    summary_lower: &str,
    summary_bans: &str,
    summary_entities: &BTreeSet<ExtractedEntity>,
    summary_entities_lower: &HashSet<(EntityKind, String)>,
    summary_tool_set: &HashSet<String>,
) -> bool {
    if summary_entities.contains(ent) {
        return true;
    }
    let val_lower = ent.value.to_ascii_lowercase();
    if summary_entities_lower.contains(&(ent.kind, val_lower.clone())) {
        return true;
    }
    match ent.kind {
        EntityKind::ToolName => {
            summary_tool_set.contains(&val_lower)
                || contains_ident_boundary(summary_lower, &val_lower)
        }
        EntityKind::FilePath | EntityKind::Url => summary_lower.contains(&val_lower),
        EntityKind::ErrorCode => {
            if contains_ident_boundary(summary_lower, &val_lower) {
                return true;
            }
            if let Some(code) = val_lower.strip_prefix("http_") {
                return summary_lower.contains(&format!("http {code}"))
                    || summary_lower.contains(&format!("http/{code}"))
                    || summary_lower.contains(&format!("status {code}"))
                    || summary_lower.contains(&format!("error {code}"));
            }
            false
        }
        EntityKind::Identifier | EntityKind::NumericConstant => {
            contains_ident_boundary(summary_lower, &val_lower)
        }
        EntityKind::Constraint => {
            // Direct O(|summary|) check via pub(crate) edge_compaction::constraint_preserved_in_summary
            // (eliminates O(C * |summary|) quadratic entity re-extraction!).
            crate::edge_compaction::constraint_preserved_in_summary(
                &val_lower,
                summary_lower,
                summary_bans,
            )
        }
    }
}

fn contains_ident_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + nb.len();
        let left_ok = pos == 0 || !(hb[pos - 1].is_ascii_alphanumeric() || hb[pos - 1] == b'_');
        let right_ok = end == hb.len() || !(hb[end].is_ascii_alphanumeric() || hb[end] == b'_');
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
        while start < hb.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

#[inline]
fn mi_cell_bits(joint: u64, marg_x: u64, marg_y: u64, total: u64) -> f64 {
    if joint == 0 || marg_x == 0 || marg_y == 0 || total == 0 {
        return 0.0;
    }
    let jf = joint as f64;
    let tf = total as f64;
    let ratio = (jf * tf) / ((marg_x as f64) * (marg_y as f64));
    (jf / tf) * ratio.log2()
}

#[inline]
fn sanitize_finite(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ids::SpanId;

    #[test]
    fn test_compaction_rehydrate_and_forensics_unit() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_compaction_unit_{}",
            SpanId::new_random().to_hex()
        ));
        let mut dag = MerkleDagStore::open(&dir).unwrap();

        let m0 = ChatMessage::new(
            "system",
            "You are a Rust systems engineer. NEVER modify Cargo.toml.",
        );
        let m1 = ChatMessage::new("user", "Fix E0597 in src/storage/wal.rs (timeout 500ms).");
        let m2 = ChatMessage {
            role: "assistant".into(),
            content: "Inspecting wal_commit via tool:fs_read.".into(),
            name: None,
            tool_call_id: None,
            parts: None,
            tool_calls: vec![ToolCall {
                id: "tc1".into(),
                name: "fs_read".into(),
                arguments: r#"{"path":"src/storage/wal.rs"}"#.into(),
            }],
        };
        let (h2_opt, _) = dag.intern_messages(&[m0.clone(), m1.clone(), m2.clone()]).unwrap();
        let chain_pre = dag.node_chain(h2_opt.unwrap()).unwrap();
        let (_n0, n1, n2) = (
            chain_pre[0].node_hash.0,
            chain_pre[1].node_hash.0,
            chain_pre[2].node_hash.0,
        );

        let s1_msg = ChatMessage::new(
            "system",
            "[Summary 1] Working on src/storage/wal.rs; timeout 500ms.",
        );
        let m3 = ChatMessage::new("user", "Now run unit tests.");
        let (h_final_opt, _) = dag
            .intern_messages(&[m0.clone(), s1_msg.clone(), m3.clone()])
            .unwrap();
        let chain_post = dag.node_chain(h_final_opt.unwrap()).unwrap();
        let s1 = chain_post[1].node_hash.0;
        let n3 = chain_post[2].node_hash.0;

        let edge = CompactionEdge::new(
            "trace-u1",
            "tenant-u",
            1,
            n2,
            vec![n1, n2],
            s1,
            Some(n3),
            2000,
            250,
            1_700_000_000,
            "sliding_summary",
            BTreeMap::new(),
        );
        dag.record_compaction_edge(edge).unwrap();
        dag.record_trace_head("trace-u1", "tenant-u", n3).unwrap();

        let llm = rehydrate_trajectory(&dag, "trace-u1", "tenant-u", RehydrateMode::ExactLlmView)
            .unwrap();
        assert_eq!(llm.turns.len(), 3);
        assert_eq!(llm.sha256_digest, sha256_messages(&[m0.clone(), s1_msg, m3.clone()]));

        let full =
            rehydrate_trajectory(&dag, "trace-u1", "tenant-u", RehydrateMode::FullLossless).unwrap();
        assert_eq!(full.turns.len(), 4);
        assert_eq!(
            full.sha256_digest,
            sha256_messages(&[m0.clone(), m1.clone(), m2.clone(), m3.clone()])
        );

        let at2 = rehydrate_trajectory(&dag, "trace-u1", "tenant-u", RehydrateMode::AtTurn(2))
            .unwrap();
        assert_eq!(at2.sha256_digest, sha256_messages(&[m0, m1, m2]));

        let analysis = analyze_compaction(&dag, "trace-u1", "tenant-u").unwrap();
        assert_eq!(analysis.compaction_count, 1);
        assert!((analysis.overall_compression_ratio - 8.0).abs() < 1e-9);
        assert_eq!(analysis.cumulative_tokens_saved, 1750);
        assert!(analysis.dropped_entities.iter().any(|e| e.kind == EntityKind::ErrorCode && e.value == "E0597"));
        assert!(analysis.dropped_entities.iter().any(|e| e.kind == EntityKind::ToolName && e.value == "fs_read"));
        assert!(analysis.preserved_entities.iter().any(|e| e.kind == EntityKind::FilePath && e.value == "src/storage/wal.rs"));
        assert!(analysis.to_json().get("overall_compression_ratio").is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_reopen_duplicate_dashed_and_undashed_compaction_records_returns_each_turn_once() {
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::{Span, SpanKind};
        use crate::{DbConfig, TrajectDb};

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_dup_compaction_reopen_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let tid = TraceId::new_random();
        let undashed = tid.to_hex();
        let dashed = format!(
            "{}-{}-{}-{}-{}",
            &undashed[0..8],
            &undashed[8..12],
            &undashed[12..16],
            &undashed[16..20],
            &undashed[20..32]
        );

        let m_a = ChatMessage::new("user", "Turn A before compaction.");
        let m_b = ChatMessage::new("assistant", "Turn B before compaction.");
        let m_sum = ChatMessage::new("system", "[Summary] Compacted A+B.");
        let m_c = ChatMessage::new("user", "Turn C after compaction.");

        {
            let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
            db.ingest_span(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                name: "pre_turns".into(),
                start_ns: 1_000,
                end_ns: 2_000,
                step_index: 1,
                input_messages: vec![m_a.clone(), m_b.clone()],
                ..Span::default()
            })
            .unwrap();
            let pre_head = db.get_trace_spans(&tid).unwrap()[0]
                .context_dag_head
                .expect("pre head");

            let helper = TraceId::new_random();
            db.ingest_span(Span {
                trace_id: helper,
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                start_ns: 1_100,
                end_ns: 1_200,
                step_index: 1,
                input_messages: vec![m_a.clone()],
                ..Span::default()
            })
            .unwrap();
            db.ingest_span(Span {
                trace_id: helper,
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                start_ns: 2_100,
                end_ns: 2_200,
                step_index: 2,
                input_messages: vec![m_sum.clone()],
                ..Span::default()
            })
            .unwrap();
            db.ingest_span(Span {
                trace_id: helper,
                span_id: SpanId::new_random(),
                kind: SpanKind::Llm,
                start_ns: 2_300,
                end_ns: 2_400,
                step_index: 3,
                input_messages: vec![m_sum.clone(), m_c.clone()],
                ..Span::default()
            })
            .unwrap();
            let hspans = db.get_trace_spans(&helper).unwrap();
            let pre0_hash = hspans
                .iter()
                .find(|s| s.step_index == 1)
                .unwrap()
                .context_dag_head
                .unwrap();
            let sum_hash = hspans
                .iter()
                .find(|s| s.step_index == 2)
                .unwrap()
                .context_dag_head
                .unwrap();
            let post_head = hspans
                .iter()
                .find(|s| s.step_index == 3)
                .unwrap()
                .context_dag_head
                .unwrap();

            // The same compaction, recorded once under each spelling of the trace ID.
            let edge_undashed = CompactionEdge::new(
                &undashed,
                "default",
                1,
                pre_head.0,
                vec![pre0_hash.0, pre_head.0],
                sum_hash.0,
                Some(post_head.0),
                80,
                20,
                3_000,
                "summary",
                BTreeMap::new(),
            );
            let edge_dashed = CompactionEdge::new(
                &dashed,
                "default",
                1,
                pre_head.0,
                vec![pre0_hash.0, pre_head.0],
                sum_hash.0,
                Some(post_head.0),
                80,
                20,
                3_001,
                "summary",
                BTreeMap::new(),
            );
            assert_ne!(edge_undashed.edge_id, edge_dashed.edge_id);

            db.record_compaction_edge(edge_undashed).unwrap();
            db.record_compaction_edge(edge_dashed).unwrap();
            db.record_compaction_trace_head(&undashed, "default", post_head.0)
                .unwrap();
            db.record_compaction_trace_head(&dashed, "default", post_head.0)
                .unwrap();
        }

        // After a restart both spellings show each turn once and count the compaction once.
        let reopened = TrajectDb::open(DbConfig::new(&dir))
            .expect("store with duplicate dashed/undashed compaction records must reopen cleanly");
        for query_tid in [&undashed, &dashed] {
            let full = reopened
                .rehydrate_trajectory(query_tid, "default", RehydrateMode::FullLossless)
                .unwrap();
            let contents: Vec<&str> = full.turns.iter().map(|t| t.content.as_str()).collect();
            assert_eq!(
                contents,
                vec![
                    "Turn A before compaction.",
                    "Turn B before compaction.",
                    "Turn C after compaction.",
                ],
                "FULL_LOSSLESS for `{query_tid}` must return each turn exactly once"
            );
            let analysis = reopened.analyze_compaction(query_tid, "default").unwrap();
            assert_eq!(
                analysis.compaction_count, 1,
                "ANALYZE COMPACTION for `{query_tid}` must count duplicate spelling edges once"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flipped_positive_rule_is_dropped_by_server_analysis() {
        for (summary, preserved) in [
            ("Never encrypt backups before upload.", false),
            ("Always encrypt backups before upload. Never log keys.", true),
        ] {
            let dir = std::env::temp_dir().join(format!(
                "trajectdb_compaction_flip_{}",
                SpanId::new_random().to_hex()
            ));
            let mut dag = MerkleDagStore::open(&dir).unwrap();
            let system = ChatMessage::new("system", "You are a deployment agent.");
            let rule = ChatMessage::new("user", "Always encrypt backups before upload.");
            let (pre, _) = dag.intern_messages(&[system.clone(), rule]).unwrap();
            let compacted = dag.node_chain(pre.unwrap()).unwrap()[1].node_hash.0;
            let next = ChatMessage::new("user", "Continue.");
            let (post, _) = dag
                .intern_messages(&[system, ChatMessage::new("system", summary), next])
                .unwrap();
            let chain = dag.node_chain(post.unwrap()).unwrap();
            let (summary_hash, head) = (chain[1].node_hash.0, chain[2].node_hash.0);
            dag.record_compaction_edge(CompactionEdge::new(
                "trace-flip",
                "tenant-u",
                1,
                compacted,
                vec![compacted],
                summary_hash,
                Some(head),
                200,
                50,
                1_700_000_000,
                "sliding_summary",
                BTreeMap::new(),
            ))
            .unwrap();
            dag.record_trace_head("trace-flip", "tenant-u", head).unwrap();

            let analysis = analyze_compaction(&dag, "trace-flip", "tenant-u").unwrap();
            let event = &analysis.events[0];
            let has = |list: &[ExtractedEntity]| list.iter().any(|e| e.kind == EntityKind::Constraint);
            assert_eq!(has(&event.dropped_entities), !preserved, "{summary}");
            assert_eq!(has(&analysis.dropped_entities), !preserved, "{summary}");
            assert_eq!(has(&event.preserved_entities), preserved, "{summary}");
            assert_eq!(has(&analysis.preserved_entities), preserved, "{summary}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
