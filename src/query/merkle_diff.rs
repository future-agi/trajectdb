//! O(common_prefix) Merkle-DAG Counterfactual Branch Diff, Failure-Cluster Fork Attribution,
//! and Fused Hybrid AI Query Planner.
//!
//! All Merkle-DAG traversals operate strictly on fixed-size 77-byte `DagNode` metadata headers
//! (`node_hash`, `parent_hash`, `chunk_hash`, `depth`, `approx_tokens`) with ZERO payload chunk
//! reads or decompression unless selective divergence hydration is explicitly requested.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codec::json::{self, JsonValue};
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{Hash256, TraceId};
use crate::model::span::{ChatMessage, Span, SpanStatus};
use crate::query::executor::QueryScratch;
use crate::storage::merkle_dag::{DagNode, MerkleReadHandle};

/// Hard depth safety ceiling for Merkle-DAG parent-pointer traversals so corrupt or
/// maliciously deep graphs can never cause unbounded CPU/RAM consumption.
pub const MAX_MERKLE_DEPTH: usize = 4096;

/// Maximum UTF-8 character length of selectively hydrated divergence previews.
const MAX_PREVIEW_CHARS: usize = 256;

/// Metadata-only view of a single node in a Merkle-DAG prefix chain (zero payload reads).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleChainNode {
    pub hash: Hash256,
    pub parent: Option<Hash256>,
    pub depth: u32,
    pub approx_tokens: u32,
}

impl From<DagNode> for MerkleChainNode {
    #[inline]
    fn from(n: DagNode) -> Self {
        Self {
            hash: n.node_hash,
            parent: n.parent_hash,
            depth: n.depth,
            approx_tokens: n.approx_tokens,
        }
    }
}

/// Walk parent pointers from `head` to root using ONLY DAG metadata headers (zero payload reads),
/// enforcing cycle detection and [`MAX_MERKLE_DEPTH`], returning nodes ordered root-to-head.
pub(crate) fn resolve_dag_chain_cached(
    head: Hash256,
    merkle: &MerkleReadHandle,
    cache: &mut HashMap<Hash256, DagNode>,
) -> Result<Vec<DagNode>> {
    resolve_dag_chain_within_limit(head, merkle, cache)?.ok_or_else(|| {
        DbError::InvalidArgument(format!(
            "the prompt chain at Merkle-DAG node {} is longer than the {MAX_MERKLE_DEPTH} messages this analysis reads",
            head.to_hex()
        ))
    })
}

/// [`resolve_dag_chain_cached`] that returns `None` for a chain of more than [`MAX_MERKLE_DEPTH`]
/// nodes. Such a chain is valid, since ingest has no message limit, so a scan over many traces
/// can leave it out and go on.
pub(crate) fn resolve_dag_chain_within_limit(
    head: Hash256,
    merkle: &MerkleReadHandle,
    cache: &mut HashMap<Hash256, DagNode>,
) -> Result<Option<Vec<DagNode>>> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut curr = Some(head);
    while let Some(h) = curr {
        if !visited.insert(h) {
            return Err(DbError::Corruption(format!(
                "cycle detected in Merkle-DAG at node {}",
                h.to_hex()
            )));
        }
        if chain.len() >= MAX_MERKLE_DEPTH {
            return Ok(None);
        }
        let node = if let Some(&cached) = cache.get(&h) {
            cached
        } else {
            let Some(resolved) = merkle.resolve_dag_node(h)? else {
                return Err(DbError::NotFound(format!(
                    "Merkle-DAG node {} not found",
                    h.to_hex()
                )));
            };
            cache.insert(h, resolved);
            resolved
        };
        curr = node.parent_hash;
        chain.push(node);
    }
    chain.reverse();
    Ok(Some(chain))
}

/// Walk parent pointers from `head` to root using ONLY DAG metadata headers (`0` payload chunk
/// reads), with cycle detection and `MAX_MERKLE_DEPTH` cap.
///
/// Returned nodes are ordered chronologically from root (index 0) to `head` (last element).
pub fn merkle_chain_metadata(
    head: Hash256,
    merkle: &MerkleReadHandle,
) -> Result<Vec<MerkleChainNode>> {
    let mut cache = HashMap::new();
    let nodes = resolve_dag_chain_cached(head, merkle, &mut cache)?;
    Ok(nodes.into_iter().map(MerkleChainNode::from).collect())
}

/// Result of a metadata-only Lowest Common Ancestor (LCA) computation over two Merkle-DAG heads.
#[derive(Debug, Clone, PartialEq)]
pub struct MerkleLcaResult {
    pub lca_hash: Hash256,
    pub common_prefix_depth: usize,
    pub shared_prefix_tokens: u64,
    pub total_tokens_a: u64,
    pub total_tokens_b: u64,
    pub prefix_share_ratio: f64,
}

impl MerkleLcaResult {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("lca_hash".into(), JsonValue::String(self.lca_hash.to_hex()));
        m.insert(
            "common_prefix_depth".into(),
            JsonValue::Int(self.common_prefix_depth as i64),
        );
        m.insert(
            "shared_prefix_tokens".into(),
            JsonValue::Int(self.shared_prefix_tokens as i64),
        );
        m.insert(
            "total_tokens_a".into(),
            JsonValue::Int(self.total_tokens_a as i64),
        );
        m.insert(
            "total_tokens_b".into(),
            JsonValue::Int(self.total_tokens_b as i64),
        );
        m.insert(
            "prefix_share_ratio".into(),
            JsonValue::Float(self.prefix_share_ratio),
        );
        JsonValue::Object(m)
    }
}

/// Compute exact Merkle-DAG LCA and prefix-share ratio between two DAG heads using ONLY
/// metadata headers (`0` payload chunk reads).
///
/// Returns `Ok(None)` when the two chains share no common root node (diverged at turn 0).
pub fn merkle_lca(
    head_a: Hash256,
    head_b: Hash256,
    merkle: &MerkleReadHandle,
) -> Result<Option<MerkleLcaResult>> {
    let mut cache = HashMap::new();
    let chain_a = resolve_dag_chain_cached(head_a, merkle, &mut cache)?;
    if chain_a.is_empty() {
        return Ok(None);
    }
    if head_a == head_b {
        let total: u64 = chain_a.iter().map(|n| n.approx_tokens as u64).sum();
        let ratio = (total as f64) / (total.max(1) as f64);
        return Ok(Some(MerkleLcaResult {
            lca_hash: head_a,
            common_prefix_depth: chain_a.len(),
            shared_prefix_tokens: total,
            total_tokens_a: total,
            total_tokens_b: total,
            prefix_share_ratio: ratio,
        }));
    }
    let chain_b = resolve_dag_chain_cached(head_b, merkle, &mut cache)?;
    if chain_b.is_empty() {
        return Ok(None);
    }

    let min_len = chain_a.len().min(chain_b.len());
    let mut shared = 0usize;
    while shared < min_len && chain_a[shared].node_hash == chain_b[shared].node_hash {
        shared += 1;
    }
    if shared == 0 {
        return Ok(None);
    }

    let lca_hash = chain_a[shared - 1].node_hash;
    let shared_prefix_tokens: u64 = chain_a[..shared]
        .iter()
        .map(|n| n.approx_tokens as u64)
        .sum();
    let total_tokens_a: u64 = chain_a.iter().map(|n| n.approx_tokens as u64).sum();
    let total_tokens_b: u64 = chain_b.iter().map(|n| n.approx_tokens as u64).sum();
    let denom = total_tokens_a.max(total_tokens_b).max(1) as f64;
    let prefix_share_ratio = (shared_prefix_tokens as f64) / denom;

    Ok(Some(MerkleLcaResult {
        lca_hash,
        common_prefix_depth: shared,
        shared_prefix_tokens,
        total_tokens_a,
        total_tokens_b,
        prefix_share_ratio,
    }))
}

/// Counterfactual branch diff between two agent trajectories computed over BLAKE3 Merkle-DAG
/// prefix chains with optional selective hydration of ONLY the two diverging chunks.
#[derive(Debug, Clone)]
pub struct MerkleBranchDiff {
    pub trace_a: TraceId,
    pub trace_b: TraceId,
    pub head_a: Option<Hash256>,
    pub head_b: Option<Hash256>,
    pub lca_hash: Option<Hash256>,
    pub common_prefix_depth: usize,
    pub divergence_step_index: usize,
    pub shared_prefix_tokens: u64,
    pub prefix_share_ratio: f64,
    pub branch_a_len: usize,
    pub branch_b_len: usize,
    pub branch_a_div_hash: Option<Hash256>,
    pub branch_b_div_hash: Option<Hash256>,
    pub branch_a_div_span_name: Option<String>,
    pub branch_b_div_span_name: Option<String>,
    pub branch_a_div_preview: Option<String>,
    pub branch_b_div_preview: Option<String>,
    pub chunk_reads_used: u64,
}

impl MerkleBranchDiff {
    pub fn to_json(&self) -> JsonValue {
        let (cols, vals) = self.to_sql_row();
        let mut m = BTreeMap::new();
        for (c, v) in cols.into_iter().zip(vals) {
            m.insert(c, v);
        }
        JsonValue::Object(m)
    }

    pub fn to_sql_row(&self) -> (Vec<String>, Vec<JsonValue>) {
        let cols = vec![
            "trace_a".into(),
            "trace_b".into(),
            "head_a".into(),
            "head_b".into(),
            "lca_hash".into(),
            "common_prefix_depth".into(),
            "divergence_step_index".into(),
            "shared_prefix_tokens".into(),
            "prefix_share_ratio".into(),
            "branch_a_len".into(),
            "branch_b_len".into(),
            "branch_a_div_hash".into(),
            "branch_b_div_hash".into(),
            "branch_a_div_span_name".into(),
            "branch_b_div_span_name".into(),
            "branch_a_div_preview".into(),
            "branch_b_div_preview".into(),
            "chunk_reads_used".into(),
        ];
        let vals = vec![
            JsonValue::String(self.trace_a.to_hex()),
            JsonValue::String(self.trace_b.to_hex()),
            opt_hash_json(self.head_a),
            opt_hash_json(self.head_b),
            opt_hash_json(self.lca_hash),
            JsonValue::Int(self.common_prefix_depth as i64),
            JsonValue::Int(self.divergence_step_index as i64),
            JsonValue::Int(self.shared_prefix_tokens as i64),
            JsonValue::Float(self.prefix_share_ratio),
            JsonValue::Int(self.branch_a_len as i64),
            JsonValue::Int(self.branch_b_len as i64),
            opt_hash_json(self.branch_a_div_hash),
            opt_hash_json(self.branch_b_div_hash),
            opt_str_json(&self.branch_a_div_span_name),
            opt_str_json(&self.branch_b_div_span_name),
            opt_str_json(&self.branch_a_div_preview),
            opt_str_json(&self.branch_b_div_preview),
            JsonValue::Int(self.chunk_reads_used as i64),
        ];
        (cols, vals)
    }
}

/// Selectively hydrate a single content-addressed chunk into a bounded human-readable preview.
pub(crate) fn hydrate_chunk_preview(
    merkle: &MerkleReadHandle,
    chunk_hash: Hash256,
) -> Result<Option<String>> {
    let Some(bytes) = merkle.read_blob_optional(chunk_hash)? else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&bytes);
    let formatted = if let Ok(val) = json::parse(&text)
        && let Some(msg) = ChatMessage::from_json_owned(val)
    {
        if !msg.content.is_empty() {
            format!("[{}] {}", msg.role, msg.content)
        } else if !msg.tool_calls.is_empty() {
            let calls: Vec<String> = msg
                .tool_calls
                .iter()
                .map(|tc| format!("{}({})", tc.name, tc.arguments))
                .collect();
            format!("[{}] tool_calls: {}", msg.role, calls.join(", "))
        } else {
            format!("[{}]", msg.role)
        }
    } else {
        text.into_owned()
    };
    Ok(Some(truncate_chars(&formatted, MAX_PREVIEW_CHARS)))
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut iter = s.chars();
    let taken: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() {
        format!("{taken}...")
    } else {
        taken
    }
}

#[inline]
fn opt_hash_json(h: Option<Hash256>) -> JsonValue {
    match h {
        Some(v) => JsonValue::String(v.to_hex()),
        None => JsonValue::Null,
    }
}

#[inline]
fn opt_str_json(s: &Option<String>) -> JsonValue {
    match s {
        Some(v) => JsonValue::String(v.clone()),
        None => JsonValue::Null,
    }
}

fn sort_spans_chronological(spans: &[Span]) -> Vec<&Span> {
    let mut ordered: Vec<&Span> = spans.iter().collect();
    ordered.sort_by(|a, b| {
        a.start_ns
            .cmp(&b.start_ns)
            .then_with(|| a.step_index.cmp(&b.step_index))
            .then_with(|| a.span_id.cmp(&b.span_id))
    });
    ordered
}

fn span_display_name(s: &Span) -> String {
    if !s.name.is_empty() {
        s.name.clone()
    } else if !s.tool_name.is_empty() {
        s.tool_name.clone()
    } else if !s.model.is_empty() {
        s.model.clone()
    } else {
        s.kind.as_str().to_string()
    }
}

fn span_step_signature(s: &Span) -> String {
    if !s.tool_name.is_empty() {
        format!("{}:{}", s.kind.as_str(), s.tool_name)
    } else if !s.name.is_empty() {
        format!("{}:{}", s.kind.as_str(), s.name)
    } else if !s.model.is_empty() {
        format!("{}:{}", s.kind.as_str(), s.model)
    } else {
        s.kind.as_str().to_string()
    }
}

/// Text that shows what a span did: its tool call, else its output, status message or input.
/// Fields that ingest moved out of the span are read from the blob store one at a time, only until
/// one has text, and `scratch` is charged for the bytes read. A blob that is gone is passed over.
fn span_fallback_preview(
    s: &Span,
    merkle: &MerkleReadHandle,
    scratch: &mut Option<&mut QueryScratch<'_>>,
) -> Result<Option<String>> {
    let mut charge = |bytes: usize| match scratch {
        Some(scratch) => scratch.reserve(bytes),
        None => Ok(()),
    };
    let mut field = |inline: &str, blob: Option<Hash256>| -> Result<Option<String>> {
        if !inline.is_empty() {
            return Ok(Some(inline.to_string()));
        }
        let Some(hash) = blob else {
            return Ok(None);
        };
        let bytes = merkle.read_blob_optional(hash)?.unwrap_or_default();
        charge(bytes.len())?;
        Ok((!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned()))
    };
    let raw = if let Some(args) = field(&s.tool_args, s.tool_args_ref)? {
        format!("{}({args})", span_display_name(s))
    } else if let Some(output) = field(&s.output_text, s.output_blob_ref)? {
        output
    } else if !s.status_message.is_empty() {
        s.status_message.clone()
    } else if let Some(stored) = s.attributes.get("input") {
        let mut value = stored.clone();
        match crate::engine::hydrate_attr_value(&mut value, merkle) {
            Ok(bytes) => charge(bytes)?,
            Err(DbError::NotFound(_)) => return Ok(None),
            Err(e) => return Err(e),
        }
        match value {
            JsonValue::Null => String::new(),
            JsonValue::String(text) => text,
            other => other.to_canonical_string(),
        }
    } else {
        s.input_text()
    };
    Ok((!raw.is_empty()).then(|| truncate_chars(&raw, MAX_PREVIEW_CHARS)))
}

/// Find the deepest `context_dag_head` across a trace's spans using O(1) metadata lookups.
fn find_deepest_dag_head(
    ordered_spans: &[&Span],
    merkle: &MerkleReadHandle,
    cache: &mut HashMap<Hash256, DagNode>,
) -> Result<Option<Hash256>> {
    let mut best: Option<(u32, u32, u64, Hash256)> = None;
    for &sp in ordered_spans {
        let Some(head) = sp.context_dag_head else {
            continue;
        };
        let depth = if let Some(&cached) = cache.get(&head) {
            cached.depth
        } else if let Some(node) = merkle.resolve_dag_node(head)? {
            cache.insert(head, node);
            node.depth
        } else {
            sp.context_depth
        };
        let key = (depth, sp.step_index, sp.start_ns);
        let replace = match best {
            None => true,
            Some((bd, bs, bt, _)) => key > (bd, bs, bt),
        };
        if replace {
            best = Some((depth, sp.step_index, sp.start_ns, head));
        }
    }
    Ok(best.map(|(_, _, _, h)| h))
}

/// Locate the most relevant span name for a divergence occurring at 0-indexed Merkle turn `div_idx`.
fn find_divergence_span_name(
    ordered_spans: &[&Span],
    div_idx: usize,
    merkle: &MerkleReadHandle,
    cache: &mut HashMap<Hash256, DagNode>,
) -> Option<String> {
    let target_depth = (div_idx + 1) as u32;
    // Prefer the earliest span whose DAG depth reaches or exceeds `target_depth`.
    for &sp in ordered_spans {
        let Some(head) = sp.context_dag_head else {
            continue;
        };
        let depth = if let Some(&cached) = cache.get(&head) {
            cached.depth
        } else if let Ok(Some(node)) = merkle.resolve_dag_node(head) {
            cache.insert(head, node);
            node.depth
        } else {
            sp.context_depth
        };
        if depth >= target_depth {
            return Some(span_display_name(sp));
        }
    }
    // Next try matching explicit `step_index`.
    if let Some(&sp) = ordered_spans
        .iter()
        .find(|s| s.step_index as usize == div_idx)
    {
        return Some(span_display_name(sp));
    }
    // Finally fall back to chronological span at `div_idx` or last span.
    ordered_spans
        .get(div_idx)
        .or_else(|| ordered_spans.last())
        .map(|s| span_display_name(s))
}

/// Counterfactually diff two agent trajectories in `O(depth)` using their BLAKE3 Merkle-DAG
/// heads (`0` chunk reads when `hydrate_divergence == false`, `<= 2` chunk reads when `true`).
///
/// Falls back cleanly to chronological step-name / tool-name sequence diffing when either trace
/// lacks `context_dag_head`.
pub fn diff_trajectories_merkle(
    trace_a: TraceId,
    spans_a: &[Span],
    trace_b: TraceId,
    spans_b: &[Span],
    merkle: &MerkleReadHandle,
    hydrate_divergence: bool,
) -> Result<MerkleBranchDiff> {
    diff_trajectories_merkle_charged(
        trace_a,
        spans_a,
        trace_b,
        spans_b,
        merkle,
        hydrate_divergence,
        None,
    )
}

/// Like [`diff_trajectories_merkle`], charging `scratch` for the stored text read for previews.
pub(crate) fn diff_trajectories_merkle_charged(
    trace_a: TraceId,
    spans_a: &[Span],
    trace_b: TraceId,
    spans_b: &[Span],
    merkle: &MerkleReadHandle,
    hydrate_divergence: bool,
    mut scratch: Option<&mut QueryScratch<'_>>,
) -> Result<MerkleBranchDiff> {
    let reads_before = merkle.chunk_reads();
    let ordered_a = sort_spans_chronological(spans_a);
    let ordered_b = sort_spans_chronological(spans_b);
    let mut node_cache: HashMap<Hash256, DagNode> = HashMap::new();

    let head_a = find_deepest_dag_head(&ordered_a, merkle, &mut node_cache)?;
    let head_b = find_deepest_dag_head(&ordered_b, merkle, &mut node_cache)?;

    if let (Some(ha), Some(hb)) = (head_a, head_b) {
        let chain_a = resolve_dag_chain_cached(ha, merkle, &mut node_cache)?;
        let chain_b = if ha == hb {
            chain_a.clone()
        } else {
            resolve_dag_chain_cached(hb, merkle, &mut node_cache)?
        };

        let min_len = chain_a.len().min(chain_b.len());
        let mut common = 0usize;
        while common < min_len && chain_a[common].node_hash == chain_b[common].node_hash {
            common += 1;
        }

        // Check whether earlier chronologically aligned DAG steps shared an identical context
        // head before a mid-trajectory prompt rewrite (such as changing the system prompt) broke
        // the Merkle root on later turns. Gated behind apply level 2 so level-1 replicated DML
        // subqueries preserve baseline deepest-head comparison semantics.
        let use_step_prefix =
            !crate::cluster::apply_level::legacy_merkle_step_prefix_diff_active();
        let dag_spans_a: Vec<&Span> = if use_step_prefix {
            ordered_a
                .iter()
                .copied()
                .filter(|s| s.context_dag_head.is_some())
                .collect()
        } else {
            Vec::new()
        };
        let dag_spans_b: Vec<&Span> = if use_step_prefix {
            ordered_b
                .iter()
                .copied()
                .filter(|s| s.context_dag_head.is_some())
                .collect()
        } else {
            Vec::new()
        };
        let mut shared_dag_steps = 0usize;
        let max_shared_steps = dag_spans_a.len().min(dag_spans_b.len());
        while shared_dag_steps < max_shared_steps
            && dag_spans_a[shared_dag_steps].context_dag_head
                == dag_spans_b[shared_dag_steps].context_dag_head
        {
            shared_dag_steps += 1;
        }

        let total_tokens_a: u64 = chain_a.iter().map(|n| n.approx_tokens as u64).sum();
        let total_tokens_b: u64 = chain_b.iter().map(|n| n.approx_tokens as u64).sum();
        let denom = total_tokens_a.max(total_tokens_b).max(1) as f64;

        let shared_step_chain = if use_step_prefix && shared_dag_steps > 0 {
            let shared_head = dag_spans_a[shared_dag_steps - 1]
                .context_dag_head
                .expect("filtered to Some");
            Some(resolve_dag_chain_cached(shared_head, merkle, &mut node_cache)?)
        } else {
            None
        };

        let (
            lca_hash,
            common_prefix_depth,
            shared_prefix_tokens,
            div_node_a,
            div_node_b,
            branch_a_div_span_name,
            branch_b_div_span_name,
        ) = if let Some(ref sc) = shared_step_chain
            && common < sc.len()
        {
            let lca = sc.last().map(|n| n.node_hash);
            let shared_toks: u64 = sc.iter().map(|n| n.approx_tokens as u64).sum();
            let div_span_a = dag_spans_a.get(shared_dag_steps).copied();
            let div_span_b = dag_spans_b.get(shared_dag_steps).copied();
            let (dn_a, dn_b) = match (
                div_span_a.and_then(|s| s.context_dag_head),
                div_span_b.and_then(|s| s.context_dag_head),
            ) {
                (Some(da_h), Some(db_h)) => {
                    let ca = resolve_dag_chain_cached(da_h, merkle, &mut node_cache)?;
                    let cb = resolve_dag_chain_cached(db_h, merkle, &mut node_cache)?;
                    let mlen = ca.len().min(cb.len());
                    let mut c = 0usize;
                    while c < mlen && ca[c].node_hash == cb[c].node_hash {
                        c += 1;
                    }
                    (ca.get(c).copied(), cb.get(c).copied())
                }
                (Some(da_h), None) => {
                    let ca = resolve_dag_chain_cached(da_h, merkle, &mut node_cache)?;
                    (ca.get(sc.len()).or_else(|| ca.first()).copied(), None)
                }
                (None, Some(db_h)) => {
                    let cb = resolve_dag_chain_cached(db_h, merkle, &mut node_cache)?;
                    (None, cb.get(sc.len()).or_else(|| cb.first()).copied())
                }
                (None, None) => (None, None),
            };
            (
                lca,
                sc.len(),
                shared_toks,
                dn_a,
                dn_b,
                div_span_a.map(span_display_name),
                div_span_b.map(span_display_name),
            )
        } else {
            let lca = if common > 0 {
                Some(chain_a[common - 1].node_hash)
            } else {
                None
            };
            let shared_toks: u64 = chain_a[..common]
                .iter()
                .map(|n| n.approx_tokens as u64)
                .sum();
            let dn_a = chain_a.get(common).copied();
            let dn_b = chain_b.get(common).copied();
            let name_a = if dn_a.is_some() {
                find_divergence_span_name(&ordered_a, common, merkle, &mut node_cache)
            } else {
                None
            };
            let name_b = if dn_b.is_some() {
                find_divergence_span_name(&ordered_b, common, merkle, &mut node_cache)
            } else {
                None
            };
            (lca, common, shared_toks, dn_a, dn_b, name_a, name_b)
        };
        let prefix_share_ratio = ((shared_prefix_tokens as f64) / denom).min(1.0);

        let branch_a_div_preview = if hydrate_divergence {
            match div_node_a {
                Some(n) => hydrate_chunk_preview(merkle, n.chunk_hash)?,
                None => None,
            }
        } else {
            None
        };
        let branch_b_div_preview = if hydrate_divergence {
            match div_node_b {
                Some(n) => hydrate_chunk_preview(merkle, n.chunk_hash)?,
                None => None,
            }
        } else {
            None
        };

        let chunk_reads_used = merkle.chunk_reads().saturating_sub(reads_before);
        return Ok(MerkleBranchDiff {
            trace_a,
            trace_b,
            head_a: Some(ha),
            head_b: Some(hb),
            lca_hash,
            common_prefix_depth,
            divergence_step_index: common_prefix_depth,
            shared_prefix_tokens,
            prefix_share_ratio,
            branch_a_len: chain_a.len(),
            branch_b_len: chain_b.len(),
            branch_a_div_hash: div_node_a.map(|n| n.node_hash),
            branch_b_div_hash: div_node_b.map(|n| n.node_hash),
            branch_a_div_span_name,
            branch_b_div_span_name,
            branch_a_div_preview,
            branch_b_div_preview,
            chunk_reads_used,
        });
    }

    // Clean fallback: step-name / tool-name sequence diff when traces lack `context_dag_head`.
    let sigs_a: Vec<String> = ordered_a.iter().map(|s| span_step_signature(s)).collect();
    let sigs_b: Vec<String> = ordered_b.iter().map(|s| span_step_signature(s)).collect();
    let min_len = sigs_a.len().min(sigs_b.len());
    let mut common = 0usize;
    while common < min_len && sigs_a[common] == sigs_b[common] {
        common += 1;
    }

    let shared_prefix_tokens: u64 = ordered_a[..common].iter().map(|s| s.input_tokens).sum();
    let total_tokens_a: u64 = ordered_a.iter().map(|s| s.input_tokens).sum();
    let total_tokens_b: u64 = ordered_b.iter().map(|s| s.input_tokens).sum();
    let prefix_share_ratio = if total_tokens_a > 0 || total_tokens_b > 0 {
        (shared_prefix_tokens as f64) / (total_tokens_a.max(total_tokens_b).max(1) as f64)
    } else if ordered_a.is_empty() && ordered_b.is_empty() {
        1.0
    } else {
        (common as f64) / (ordered_a.len().max(ordered_b.len()).max(1) as f64)
    };

    let branch_a_div_span_name = ordered_a.get(common).map(|s| span_display_name(s));
    let branch_b_div_span_name = ordered_b.get(common).map(|s| span_display_name(s));
    let branch_a_div_preview = if hydrate_divergence {
        match ordered_a.get(common) {
            Some(s) => span_fallback_preview(s, merkle, &mut scratch)?,
            None => None,
        }
    } else {
        None
    };
    let branch_b_div_preview = if hydrate_divergence {
        match ordered_b.get(common) {
            Some(s) => span_fallback_preview(s, merkle, &mut scratch)?,
            None => None,
        }
    } else {
        None
    };

    let chunk_reads_used = merkle.chunk_reads().saturating_sub(reads_before);
    Ok(MerkleBranchDiff {
        trace_a,
        trace_b,
        head_a,
        head_b,
        lca_hash: None,
        common_prefix_depth: common,
        divergence_step_index: common,
        shared_prefix_tokens,
        prefix_share_ratio,
        branch_a_len: ordered_a.len(),
        branch_b_len: ordered_b.len(),
        branch_a_div_hash: None,
        branch_b_div_hash: None,
        branch_a_div_span_name,
        branch_b_div_span_name,
        branch_a_div_preview,
        branch_b_div_preview,
        chunk_reads_used,
    })
}

/// High-impact Merkle-DAG fork node separating passing vs failing agent trajectories.
#[derive(Debug, Clone)]
pub struct FailureClusterMerkleDiff {
    pub lca_hash: String,
    pub divergence_depth: usize,
    pub passing_count: usize,
    pub failing_count: usize,
    pub shared_prefix_tokens: u64,
    pub failing_branch_hash: String,
    pub passing_branch_hash: String,
    pub failing_branch_preview: Option<String>,
    pub passing_branch_preview: Option<String>,
    pub failure_rate_delta: f64,
    pub sample_failing_trace: String,
    pub sample_passing_trace: String,
}

impl FailureClusterMerkleDiff {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("lca_hash".into(), JsonValue::String(self.lca_hash.clone()));
        m.insert(
            "divergence_depth".into(),
            JsonValue::Int(self.divergence_depth as i64),
        );
        m.insert(
            "passing_count".into(),
            JsonValue::Int(self.passing_count as i64),
        );
        m.insert(
            "failing_count".into(),
            JsonValue::Int(self.failing_count as i64),
        );
        m.insert(
            "shared_prefix_tokens".into(),
            JsonValue::Int(self.shared_prefix_tokens as i64),
        );
        m.insert(
            "failing_branch_hash".into(),
            JsonValue::String(self.failing_branch_hash.clone()),
        );
        m.insert(
            "passing_branch_hash".into(),
            JsonValue::String(self.passing_branch_hash.clone()),
        );
        m.insert(
            "failing_branch_preview".into(),
            opt_str_json(&self.failing_branch_preview),
        );
        m.insert(
            "passing_branch_preview".into(),
            opt_str_json(&self.passing_branch_preview),
        );
        m.insert(
            "failure_rate_delta".into(),
            JsonValue::Float(self.failure_rate_delta),
        );
        m.insert(
            "sample_failing_trace".into(),
            JsonValue::String(self.sample_failing_trace.clone()),
        );
        m.insert(
            "sample_passing_trace".into(),
            JsonValue::String(self.sample_passing_trace.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Group passing vs failing traces, walk Merkle-DAG metadata with zero decompression, locate
/// every fork node splitting passing and failing continuations, rank by impact
/// `((failing_count * passing_count) / total) * |failure_rate_delta|`, and selectively hydrate
/// ONLY the top-`hydrate_top_k` diverging branch actions.
pub fn diff_failure_clusters_merkle(
    spans: &[Span],
    scores: &[EvalScore],
    merkle: &MerkleReadHandle,
    hydrate_top_k: usize,
    limit: usize,
) -> Result<Vec<FailureClusterMerkleDiff>> {
    diff_failure_clusters_counting_skipped(spans, scores, merkle, hydrate_top_k, limit)
        .map(|(clusters, _)| clusters)
}

/// [`diff_failure_clusters_merkle`] with the number of traces it left out because their prompt
/// chain is longer than [`MAX_MERKLE_DEPTH`] messages.
pub(crate) fn diff_failure_clusters_counting_skipped(
    spans: &[Span],
    scores: &[EvalScore],
    merkle: &MerkleReadHandle,
    hydrate_top_k: usize,
    limit: usize,
) -> Result<(Vec<FailureClusterMerkleDiff>, usize)> {
    if limit == 0 || spans.is_empty() {
        return Ok((Vec::new(), 0));
    }
    let mut over_limit = 0usize;

    // Group spans by trace_id deterministically.
    let mut spans_by_trace: BTreeMap<TraceId, Vec<&Span>> = BTreeMap::new();
    for sp in spans {
        spans_by_trace.entry(sp.trace_id).or_default().push(sp);
    }

    // Resolve latest EvalScore per (trace_id, metric_name).
    let mut latest_scores: HashMap<(TraceId, &str), &EvalScore> = HashMap::new();
    for sc in scores {
        let key = (sc.trace_id, sc.name.as_str());
        let sc_ts = sc.version_ns.max(sc.created_ns);
        match latest_scores.get(&key) {
            Some(prev) if prev.version_ns.max(prev.created_ns) > sc_ts => {}
            _ => {
                latest_scores.insert(key, sc);
            }
        }
    }
    let mut eval_pass_by_trace: HashMap<TraceId, bool> = HashMap::new();
    for ((tid, _), sc) in latest_scores {
        if let Some(passed) = sc.effective_pass() {
            eval_pass_by_trace
                .entry(tid)
                .and_modify(|cur| *cur = *cur && passed)
                .or_insert(passed);
        }
    }

    #[derive(Default)]
    struct ChildOutcome {
        chunk_hash: Hash256,
        pass_count: usize,
        fail_count: usize,
        sample_pass_trace: Option<TraceId>,
        sample_fail_trace: Option<TraceId>,
    }

    #[derive(Default)]
    struct ForkAccum {
        divergence_depth: usize,
        shared_prefix_tokens: u64,
        children: HashMap<Hash256, ChildOutcome>,
    }

    let mut node_cache: HashMap<Hash256, DagNode> = HashMap::new();
    let mut forks: HashMap<(Option<Hash256>, usize), ForkAccum> = HashMap::new();

    for (tid, mut trace_spans) in spans_by_trace {
        trace_spans.sort_by(|a, b| {
            a.start_ns
                .cmp(&b.start_ns)
                .then_with(|| a.step_index.cmp(&b.step_index))
                .then_with(|| a.span_id.cmp(&b.span_id))
        });

        let Some(head) = find_deepest_dag_head(&trace_spans, merkle, &mut node_cache)? else {
            continue;
        };
        let chain = match resolve_dag_chain_within_limit(head, merkle, &mut node_cache) {
            Ok(Some(c)) => c,
            Ok(None) => {
                over_limit += 1;
                continue;
            }
            Err(DbError::NotFound(_)) => continue,
            Err(e) => return Err(e),
        };
        if chain.is_empty() {
            continue;
        }

        let passed = eval_pass_by_trace
            .get(&tid)
            .copied()
            .unwrap_or_else(|| !trace_spans.iter().any(|s| s.status == SpanStatus::Error));

        let mut prefix_tokens = 0u64;
        for (depth, node) in chain.iter().enumerate() {
            let parent_key = if depth == 0 {
                None
            } else {
                Some(chain[depth - 1].node_hash)
            };
            let fork = forks
                .entry((parent_key, depth))
                .or_insert_with(|| ForkAccum {
                    divergence_depth: depth,
                    shared_prefix_tokens: prefix_tokens,
                    children: HashMap::new(),
                });
            let child = fork
                .children
                .entry(node.node_hash)
                .or_insert_with(|| ChildOutcome {
                    chunk_hash: node.chunk_hash,
                    ..Default::default()
                });
            if passed {
                child.pass_count += 1;
                if child.sample_pass_trace.is_none() {
                    child.sample_pass_trace = Some(tid);
                }
            } else {
                child.fail_count += 1;
                if child.sample_fail_trace.is_none() {
                    child.sample_fail_trace = Some(tid);
                }
            }
            prefix_tokens = prefix_tokens.saturating_add(node.approx_tokens as u64);
        }
    }

    struct RankedCluster {
        impact: f64,
        fail_chunk_hash: Hash256,
        pass_chunk_hash: Hash256,
        cluster: FailureClusterMerkleDiff,
    }

    let mut ranked: Vec<RankedCluster> = Vec::new();
    for ((parent_opt, _), fork) in forks {
        if fork.children.len() < 2 {
            continue;
        }
        let passing_count: usize = fork.children.values().map(|c| c.pass_count).sum();
        let failing_count: usize = fork.children.values().map(|c| c.fail_count).sum();
        if passing_count == 0 || failing_count == 0 {
            continue;
        }

        // Select the branch with the highest failure rate (having fail_count > 0) and the
        // distinct branch with the lowest failure rate (highest pass rate, having pass_count > 0).
        let mut child_stats: Vec<(Hash256, &ChildOutcome, f64)> = fork
            .children
            .iter()
            .map(|(&ch, co)| {
                let tot = (co.pass_count + co.fail_count).max(1) as f64;
                (ch, co, (co.fail_count as f64) / tot)
            })
            .collect();

        // Sort descending by (fail_rate, fail_count, hash) to find strongest failing continuation.
        child_stats.sort_by(|a, b| {
            b.2.total_cmp(&a.2)
                .then_with(|| b.1.fail_count.cmp(&a.1.fail_count))
                .then_with(|| a.0.cmp(&b.0))
        });
        let Some(&(fail_hash, fail_co, fail_rate)) =
            child_stats.iter().find(|(_, co, _)| co.fail_count > 0)
        else {
            continue;
        };

        // Find distinct child with lowest failure rate (highest pass rate) and pass_count > 0.
        let mut pass_candidates: Vec<(Hash256, &ChildOutcome, f64)> = child_stats
            .iter()
            .copied()
            .filter(|(h, co, _)| *h != fail_hash && co.pass_count > 0)
            .collect();
        pass_candidates.sort_by(|a, b| {
            a.2.total_cmp(&b.2)
                .then_with(|| b.1.pass_count.cmp(&a.1.pass_count))
                .then_with(|| a.0.cmp(&b.0))
        });
        let Some(&(pass_hash, pass_co, pass_fail_rate)) = pass_candidates.first() else {
            continue;
        };

        let failure_rate_delta = fail_rate - pass_fail_rate;
        if failure_rate_delta.abs() <= 1e-12 {
            continue;
        }
        let total = (failing_count + passing_count).max(1) as f64;
        let impact =
            ((failing_count as f64) * (passing_count as f64) / total) * failure_rate_delta.abs();

        let lca_hash = parent_opt
            .map(|h| h.to_hex())
            .unwrap_or_else(|| "<root>".to_string());
        let sample_failing_trace = fail_co
            .sample_fail_trace
            .map(|t| t.to_hex())
            .unwrap_or_default();
        let sample_passing_trace = pass_co
            .sample_pass_trace
            .map(|t| t.to_hex())
            .unwrap_or_default();

        ranked.push(RankedCluster {
            impact,
            fail_chunk_hash: fail_co.chunk_hash,
            pass_chunk_hash: pass_co.chunk_hash,
            cluster: FailureClusterMerkleDiff {
                lca_hash,
                divergence_depth: fork.divergence_depth,
                passing_count,
                failing_count,
                shared_prefix_tokens: fork.shared_prefix_tokens,
                failing_branch_hash: fail_hash.to_hex(),
                passing_branch_hash: pass_hash.to_hex(),
                failing_branch_preview: None,
                passing_branch_preview: None,
                failure_rate_delta,
                sample_failing_trace,
                sample_passing_trace,
            },
        });
    }

    ranked.sort_by(|a, b| {
        b.impact
            .total_cmp(&a.impact)
            .then_with(|| b.cluster.failing_count.cmp(&a.cluster.failing_count))
            .then_with(|| a.cluster.divergence_depth.cmp(&b.cluster.divergence_depth))
            .then_with(|| a.cluster.lca_hash.cmp(&b.cluster.lca_hash))
    });
    ranked.truncate(limit);

    let hydrate_n = hydrate_top_k.min(ranked.len());
    for item in ranked.iter_mut().take(hydrate_n) {
        item.cluster.failing_branch_preview = hydrate_chunk_preview(merkle, item.fail_chunk_hash)?;
        item.cluster.passing_branch_preview = hydrate_chunk_preview(merkle, item.pass_chunk_hash)?;
    }

    Ok((ranked.into_iter().map(|r| r.cluster).collect(), over_limit))
}

pub fn failure_clusters_to_sql_rows(
    clusters: &[FailureClusterMerkleDiff],
) -> (Vec<String>, Vec<Vec<JsonValue>>) {
    let cols = vec![
        "lca_hash".into(),
        "divergence_depth".into(),
        "passing_count".into(),
        "failing_count".into(),
        "shared_prefix_tokens".into(),
        "failing_branch_hash".into(),
        "passing_branch_hash".into(),
        "failing_branch_preview".into(),
        "passing_branch_preview".into(),
        "failure_rate_delta".into(),
        "sample_failing_trace".into(),
        "sample_passing_trace".into(),
    ];
    let rows = clusters
        .iter()
        .map(|c| {
            vec![
                JsonValue::String(c.lca_hash.clone()),
                JsonValue::Int(c.divergence_depth as i64),
                JsonValue::Int(c.passing_count as i64),
                JsonValue::Int(c.failing_count as i64),
                JsonValue::Int(c.shared_prefix_tokens as i64),
                JsonValue::String(c.failing_branch_hash.clone()),
                JsonValue::String(c.passing_branch_hash.clone()),
                opt_str_json(&c.failing_branch_preview),
                opt_str_json(&c.passing_branch_preview),
                JsonValue::Float(c.failure_rate_delta),
                JsonValue::String(c.sample_failing_trace.clone()),
                JsonValue::String(c.sample_passing_trace.clone()),
            ]
        })
        .collect();
    (cols, rows)
}

pub fn failure_clusters_to_json(clusters: &[FailureClusterMerkleDiff]) -> JsonValue {
    JsonValue::Array(clusters.iter().map(FailureClusterMerkleDiff::to_json).collect())
}

/// Fused AI search / index primitive participating in a multi-modal hybrid query intersection.
#[derive(Debug, Clone, PartialEq)]
pub enum HybridPrimitive {
    VectorSearch {
        query_dim: usize,
        top_k: usize,
        metric: String,
        estimated_candidates: usize,
    },
    FullTextFst {
        terms: Vec<String>,
        estimated_candidates: usize,
    },
    TrajectoryPattern {
        pattern: String,
        estimated_candidates: usize,
    },
    MerklePrefixShare {
        anchor_head: Hash256,
        min_share_ratio: f64,
        estimated_candidates: usize,
    },
}

impl HybridPrimitive {
    #[inline]
    pub fn estimated_candidates(&self) -> usize {
        match self {
            HybridPrimitive::VectorSearch {
                estimated_candidates,
                ..
            }
            | HybridPrimitive::FullTextFst {
                estimated_candidates,
                ..
            }
            | HybridPrimitive::TrajectoryPattern {
                estimated_candidates,
                ..
            }
            | HybridPrimitive::MerklePrefixShare {
                estimated_candidates,
                ..
            } => *estimated_candidates,
        }
    }

    #[inline]
    fn cost_rank(&self) -> u8 {
        match self {
            HybridPrimitive::FullTextFst { .. } => 0,
            HybridPrimitive::MerklePrefixShare { .. } => 1,
            HybridPrimitive::VectorSearch { .. } => 2,
            HybridPrimitive::TrajectoryPattern { .. } => 3,
        }
    }

    pub fn describe(&self) -> String {
        match self {
            HybridPrimitive::VectorSearch {
                query_dim,
                top_k,
                metric,
                estimated_candidates,
            } => format!(
                "VectorSearch(dim={query_dim}, top_k={top_k}, metric={metric}, est_candidates={estimated_candidates})"
            ),
            HybridPrimitive::FullTextFst {
                terms,
                estimated_candidates,
            } => format!(
                "FullTextFst(terms=[{}], est_candidates={estimated_candidates})",
                terms.join(", ")
            ),
            HybridPrimitive::TrajectoryPattern {
                pattern,
                estimated_candidates,
            } => format!(
                "TrajectoryPattern(pattern='{pattern}', est_candidates={estimated_candidates})"
            ),
            HybridPrimitive::MerklePrefixShare {
                anchor_head,
                min_share_ratio,
                estimated_candidates,
            } => {
                let hex = anchor_head.to_hex();
                let short = &hex[..12.min(hex.len())];
                format!(
                    "MerklePrefixShare(anchor={short}.., min_share={min_share_ratio:.2}, est_candidates={estimated_candidates})"
                )
            }
        }
    }
}

/// Cost-based selective-index-first execution plan for fused multi-modal AI queries
/// (Vector HNSW + Full-Text FST + Trajectory Pattern + Merkle Prefix Share).
#[derive(Debug, Clone)]
pub struct HybridAiQueryPlan {
    pub ordered_stages: Vec<HybridPrimitive>,
    pub estimated_final_candidates: usize,
}

impl HybridAiQueryPlan {
    /// Order primitives from most selective (smallest candidate set) to least selective, breaking
    /// ties by index lookup cost (`FullTextFst` < `MerklePrefixShare` < `VectorSearch` < `TrajectoryPattern`).
    pub fn plan(mut primitives: Vec<HybridPrimitive>, total_traces: usize) -> Self {
        primitives.sort_by(|a, b| {
            a.estimated_candidates()
                .cmp(&b.estimated_candidates())
                .then_with(|| a.cost_rank().cmp(&b.cost_rank()))
        });

        let estimated_final_candidates = if primitives.is_empty() {
            total_traces
        } else if total_traces == 0 || primitives.iter().any(|p| p.estimated_candidates() == 0) {
            0
        } else {
            let min_cand = primitives[0].estimated_candidates().min(total_traces);
            let mut est = min_cand as f64;
            for p in &primitives[1..] {
                let sel = (p.estimated_candidates().min(total_traces) as f64) / (total_traces as f64);
                est *= sel;
            }
            (est.round() as usize).clamp(1, min_cand)
        };

        Self {
            ordered_stages: primitives,
            estimated_final_candidates,
        }
    }

    /// Format a clean indented `EXPLAIN` plan showing selective-index-first intersection order.
    pub fn format_explain(&self) -> String {
        let mut lines = Vec::with_capacity(self.ordered_stages.len() + 1);
        lines.push(format!(
            "HybridAiQueryPlan(stages={}, estimated_final_candidates={})",
            self.ordered_stages.len(),
            self.estimated_final_candidates
        ));
        for (idx, stage) in self.ordered_stages.iter().enumerate() {
            let role = if idx == 0 {
                "SELECTIVE_SEED"
            } else {
                "FUSED_INTERSECT"
            };
            lines.push(format!(
                "  Stage {} [{role}]: {}",
                idx + 1,
                stage.describe()
            ));
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "stage_count".into(),
            JsonValue::Int(self.ordered_stages.len() as i64),
        );
        m.insert(
            "estimated_final_candidates".into(),
            JsonValue::Int(self.estimated_final_candidates as i64),
        );
        m.insert(
            "stages".into(),
            JsonValue::Array(
                self.ordered_stages
                    .iter()
                    .map(|s| JsonValue::String(s.describe()))
                    .collect(),
            ),
        );
        m.insert("explain".into(), JsonValue::String(self.format_explain()));
        JsonValue::Object(m)
    }
}

/// Execute a [`HybridAiQueryPlan`] in selective-first order, passing the shrinking candidate set
/// into every subsequent stage and short-circuiting immediately if the intersection becomes empty.
pub fn execute_fused_hybrid_intersection<F>(
    plan: &HybridAiQueryPlan,
    mut eval_stage: F,
) -> Result<Vec<TraceId>>
where
    F: FnMut(&HybridPrimitive, Option<&HashSet<TraceId>>) -> Result<HashSet<TraceId>>,
{
    if plan.ordered_stages.is_empty() {
        return Ok(Vec::new());
    }

    let mut current: Option<HashSet<TraceId>> = None;
    for stage in &plan.ordered_stages {
        let stage_hits = eval_stage(stage, current.as_ref())?;
        let next = match current {
            None => stage_hits,
            Some(prev) => {
                if prev.len() <= stage_hits.len() {
                    prev.into_iter().filter(|id| stage_hits.contains(id)).collect()
                } else {
                    stage_hits.into_iter().filter(|id| prev.contains(id)).collect()
                }
            }
        };
        if next.is_empty() {
            return Ok(Vec::new());
        }
        current = Some(next);
    }

    let mut out: Vec<TraceId> = current.unwrap_or_default().into_iter().collect();
    out.sort_unstable();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::eval::ScoreSource;
    use crate::model::ids::SpanId;
    use crate::model::span::SpanKind;
    use crate::storage::merkle_dag::MerkleDagStore;

    fn temp_merkle_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "trajectdb_merkle_diff_{tag}_{}",
            SpanId::new_random().to_hex()
        ))
    }

    fn make_large_turns(prefix_turns: usize, bytes_per_turn: usize) -> Vec<ChatMessage> {
        let pad = "x".repeat(bytes_per_turn);
        (0..prefix_turns)
            .map(|i| {
                let role = if i == 0 {
                    "system"
                } else if i % 2 == 1 {
                    "user"
                } else {
                    "assistant"
                };
                ChatMessage::new(role, format!("turn_{i:02}: {pad}"))
            })
            .collect()
    }

    fn make_trace_span(
        trace_id: TraceId,
        step_index: u32,
        name: &str,
        head: Option<Hash256>,
        depth: u32,
        status: SpanStatus,
    ) -> Span {
        Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: name.to_string(),
            kind: SpanKind::Llm,
            start_ns: 1_000_000 + (step_index as u64) * 100_000,
            end_ns: 1_050_000 + (step_index as u64) * 100_000,
            status,
            step_index,
            context_dag_head: head,
            context_depth: depth,
            ..Default::default()
        }
    }

    #[test]
    fn test_zero_chunk_reads_lca_and_unhydrated_diff_on_50kb_20_turn_prompts() {
        let dir = temp_merkle_dir("50kb_20turn");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        // 20 turns × ~2.6KB/turn => >50KB full prompt per trajectory.
        // Shared turns 0..12 (12 turns), diverge at turn index 12 (the 13th message).
        let shared = make_large_turns(12, 2_600);

        let mut branch_a = shared.clone();
        branch_a.push(ChatMessage::new(
            "assistant",
            format!("BRANCH_A_ACTION_CALL_VALIDATOR {}", "a".repeat(2_600)),
        ));
        for i in 13..20 {
            branch_a.push(ChatMessage::new(
                "user",
                format!("branch_a_turn_{i} {}", "a".repeat(2_600)),
            ));
        }

        let mut branch_b = shared.clone();
        branch_b.push(ChatMessage::new(
            "assistant",
            format!("BRANCH_B_ACTION_DROP_TABLE {}", "b".repeat(2_600)),
        ));
        for i in 13..20 {
            branch_b.push(ChatMessage::new(
                "user",
                format!("branch_b_turn_{i} {}", "b".repeat(2_600)),
            ));
        }

        let total_bytes_a: usize = branch_a.iter().map(|m| m.content.len()).sum();
        assert!(total_bytes_a > 50_000, "expected >50KB prompt, got {total_bytes_a}");

        let (head_a_opt, depth_a) = store.intern_messages(&branch_a).unwrap();
        let (head_b_opt, depth_b) = store.intern_messages(&branch_b).unwrap();
        let head_a = head_a_opt.unwrap();
        let head_b = head_b_opt.unwrap();
        assert_eq!(depth_a, 20);
        assert_eq!(depth_b, 20);

        let handle = store.read_handle();
        handle.clear_solid_caches();
        assert_eq!(handle.chunk_reads(), 0);

        // 1. Metadata chain walk: 0 chunk reads!
        let meta_a = merkle_chain_metadata(head_a, &handle).unwrap();
        assert_eq!(meta_a.len(), 20);
        assert_eq!(meta_a[0].parent, None);
        assert_eq!(meta_a[0].depth, 1);
        assert_eq!(meta_a[19].hash, head_a);
        assert_eq!(meta_a[19].depth, 20);
        assert_eq!(handle.chunk_reads(), 0);

        // 2. Merkle LCA: 0 chunk reads!
        let lca = merkle_lca(head_a, head_b, &handle).unwrap().unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(lca.common_prefix_depth, 12);
        assert_eq!(lca.lca_hash, meta_a[11].hash);
        assert!(lca.prefix_share_ratio > 0.55 && lca.prefix_share_ratio < 0.65);

        // 3. Unhydrated trajectory diff: 0 chunk reads!
        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let spans_a = vec![make_trace_span(
            tid_a,
            19,
            "agent_turn_a",
            Some(head_a),
            depth_a,
            SpanStatus::Ok,
        )];
        let spans_b = vec![make_trace_span(
            tid_b,
            19,
            "agent_turn_b",
            Some(head_b),
            depth_b,
            SpanStatus::Error,
        )];

        let diff_unhydrated =
            diff_trajectories_merkle(tid_a, &spans_a, tid_b, &spans_b, &handle, false).unwrap();
        assert_eq!(diff_unhydrated.chunk_reads_used, 0);
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(diff_unhydrated.common_prefix_depth, 12);
        assert_eq!(diff_unhydrated.divergence_step_index, 12);
        assert_eq!(diff_unhydrated.lca_hash, Some(meta_a[11].hash));
        assert_eq!(diff_unhydrated.branch_a_len, 20);
        assert_eq!(diff_unhydrated.branch_b_len, 20);
        assert!(diff_unhydrated.branch_a_div_hash.is_some());
        assert!(diff_unhydrated.branch_b_div_hash.is_some());
        assert_ne!(
            diff_unhydrated.branch_a_div_hash,
            diff_unhydrated.branch_b_div_hash
        );
        assert!(diff_unhydrated.branch_a_div_preview.is_none());
        assert!(diff_unhydrated.branch_b_div_preview.is_none());

        // Verify JSON & SQL row serialization alignment.
        let (cols, row) = diff_unhydrated.to_sql_row();
        assert_eq!(cols.len(), row.len());
        let j = diff_unhydrated.to_json();
        assert_eq!(j.get("divergence_step_index").and_then(|v| v.as_i64()), Some(12));
        assert_eq!(j.get("chunk_reads_used").and_then(|v| v.as_i64()), Some(0));

        // 4. Hydrated trajectory diff: <= 2 chunk reads across 40 total messages!
        let diff_hydrated =
            diff_trajectories_merkle(tid_a, &spans_a, tid_b, &spans_b, &handle, true).unwrap();
        assert!(
            diff_hydrated.chunk_reads_used <= 2 && diff_hydrated.chunk_reads_used > 0,
            "expected 1..=2 chunk reads, got {}",
            diff_hydrated.chunk_reads_used
        );
        assert_eq!(handle.chunk_reads(), diff_hydrated.chunk_reads_used);
        assert!(diff_hydrated
            .branch_a_div_preview
            .as_deref()
            .unwrap()
            .contains("BRANCH_A_ACTION_CALL_VALIDATOR"));
        assert!(diff_hydrated
            .branch_b_div_preview
            .as_deref()
            .unwrap()
            .contains("BRANCH_B_ACTION_DROP_TABLE"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_diff_fallback_without_context_dag_head() {
        let dir = temp_merkle_dir("fallback");
        let store = MerkleDagStore::open(&dir).unwrap();
        let handle = store.read_handle();

        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let mut s_a0 = make_trace_span(tid_a, 0, "plan", None, 0, SpanStatus::Ok);
        s_a0.tool_name = "search".into();
        s_a0.input_tokens = 100;
        let mut s_a1 = make_trace_span(tid_a, 1, "exec", None, 0, SpanStatus::Ok);
        s_a1.tool_name = "edit_file".into();
        s_a1.input_tokens = 200;

        let mut s_b0 = make_trace_span(tid_b, 0, "plan", None, 0, SpanStatus::Ok);
        s_b0.tool_name = "search".into();
        s_b0.input_tokens = 100;
        let mut s_b1 = make_trace_span(tid_b, 1, "exec_bad", None, 0, SpanStatus::Error);
        s_b1.tool_name = "delete_file".into();
        s_b1.tool_args = "{\"path\":\"/etc\"}".into();
        s_b1.input_tokens = 300;

        let diff = diff_trajectories_merkle(
            tid_a,
            &[s_a0, s_a1],
            tid_b,
            &[s_b0, s_b1],
            &handle,
            true,
        )
        .unwrap();
        assert_eq!(diff.chunk_reads_used, 0);
        assert_eq!(diff.head_a, None);
        assert_eq!(diff.head_b, None);
        assert_eq!(diff.lca_hash, None);
        assert_eq!(diff.common_prefix_depth, 1);
        assert_eq!(diff.divergence_step_index, 1);
        assert_eq!(diff.branch_a_div_span_name.as_deref(), Some("exec"));
        assert_eq!(diff.branch_b_div_span_name.as_deref(), Some("exec_bad"));
        assert!(diff
            .branch_b_div_preview
            .as_deref()
            .unwrap()
            .contains("/etc"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_previews_read_one_stored_field_and_charge_it() {
        use crate::query::executor::QueryExecutionContext;
        let dir = temp_merkle_dir("preview_blobs");
        let mut store = MerkleDagStore::open(&dir).unwrap();
        let args = "x".repeat(100_000);
        let args_ref = store.intern_blob(args.as_bytes()).unwrap();
        let handle = store.read_handle();
        let (a, b) = (TraceId::new_random(), TraceId::new_random());
        let mut left = make_trace_span(a, 0, "left", None, 0, SpanStatus::Ok);
        left.tool_args_ref = Some(args_ref);
        // Neither of these is read when the tool call has text.
        left.output_blob_ref = Some(Hash256([9; 32]));
        left.attributes.insert(
            "input".into(),
            JsonValue::String(format!("__tdb_cdc__:{}", Hash256([8; 32]).to_hex())),
        );
        // A blob that is gone leaves the preview empty and never shows its storage marker.
        let mut right = make_trace_span(b, 0, "right", None, 0, SpanStatus::Ok);
        right.output_blob_ref = left.output_blob_ref;
        right.attributes = left.attributes.clone();

        let diff = |budget: usize| {
            let qctx = QueryExecutionContext {
                max_memory_bytes: budget,
                ..QueryExecutionContext::default()
            };
            let mut scratch = QueryScratch::new(&qctx);
            let (left, right) = (left.clone(), right.clone());
            diff_trajectories_merkle_charged(
                a, &[left], b, &[right], &handle, true, Some(&mut scratch),
            )
            .map(|d| (d, scratch.charged_bytes()))
        };
        let (found, charged) = diff(1 << 20).unwrap();
        assert!(found.branch_a_div_preview.unwrap().starts_with("left(xxx"));
        assert_eq!(found.branch_b_div_preview, None);
        assert_eq!(charged, args.len());
        assert!(matches!(diff(50_000), Err(DbError::ResourceExhausted(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_failure_cluster_fork_identification_and_selective_hydration() {
        let dir = temp_merkle_dir("failure_clusters");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let prefix = vec![
            ChatMessage::new("system", "You are a coding assistant."),
            ChatMessage::new("user", "Fix the failing parser test."),
        ];
        let (prefix_head, _) = store.intern_messages(&prefix).unwrap();
        let expected_lca = prefix_head.unwrap();

        let mut spans = Vec::new();
        let mut scores = Vec::new();

        // 6 passing traces take safe_patch branch at depth 2.
        for i in 0..6 {
            let mut msgs = prefix.clone();
            msgs.push(ChatMessage::new("assistant", "ACTION: run_unit_tests_first"));
            msgs.push(ChatMessage::new("user", format!("pass_detail_{i}")));
            let (head, depth) = store.intern_messages(&msgs).unwrap();
            let tid = TraceId::new_random();
            spans.push(make_trace_span(tid, 3, "llm_pass", head, depth, SpanStatus::Ok));
            scores.push(EvalScore {
                score_id: format!("sc_pass_{i}"),
                trace_id: tid,
                span_id: None,
                name: "accuracy".into(),
                value_num: Some(1.0),
                value_bool: Some(true),
                value_cat: None,
                source: ScoreSource::UnitTest,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 100,
                version_ns: 100,
            });
        }

        // 4 failing traces take reckless_delete branch at depth 2.
        for i in 0..4 {
            let mut msgs = prefix.clone();
            msgs.push(ChatMessage::new("assistant", "ACTION: rm_rf_tests_dir"));
            msgs.push(ChatMessage::new("user", format!("fail_detail_{i}")));
            let (head, depth) = store.intern_messages(&msgs).unwrap();
            let tid = TraceId::new_random();
            spans.push(make_trace_span(tid, 3, "llm_fail", head, depth, SpanStatus::Ok));
            scores.push(EvalScore {
                score_id: format!("sc_fail_{i}"),
                trace_id: tid,
                span_id: None,
                name: "accuracy".into(),
                value_num: Some(0.0),
                value_bool: Some(false),
                value_cat: None,
                source: ScoreSource::UnitTest,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 100,
                version_ns: 100,
            });
        }

        let handle = store.read_handle();
        handle.clear_solid_caches();

        // Zero-hydration cluster diff: 0 chunk reads!
        let unhydrated = diff_failure_clusters_merkle(&spans, &scores, &handle, 0, 10).unwrap();
        assert_eq!(handle.chunk_reads(), 0);
        assert_eq!(unhydrated.len(), 1);
        let c = &unhydrated[0];
        assert_eq!(c.lca_hash, expected_lca.to_hex());
        assert_eq!(c.divergence_depth, 2);
        assert_eq!(c.passing_count, 6);
        assert_eq!(c.failing_count, 4);
        assert!((c.failure_rate_delta - 1.0).abs() < 1e-9);
        assert!(c.failing_branch_preview.is_none());
        assert!(c.passing_branch_preview.is_none());

        // Hydrate top-1 cluster: <= 2 chunk reads!
        let hydrated = diff_failure_clusters_merkle(&spans, &scores, &handle, 1, 10).unwrap();
        assert!(handle.chunk_reads() <= 2);
        assert!(hydrated[0]
            .failing_branch_preview
            .as_deref()
            .unwrap()
            .contains("rm_rf_tests_dir"));
        assert!(hydrated[0]
            .passing_branch_preview
            .as_deref()
            .unwrap()
            .contains("run_unit_tests_first"));

        let (cols, rows) = failure_clusters_to_sql_rows(&hydrated);
        assert_eq!(rows.len(), 1);
        assert_eq!(cols.len(), rows[0].len());
        let json_arr = failure_clusters_to_json(&hydrated);
        assert_eq!(json_arr.as_array().map(|a| a.len()), Some(1));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_corrupt_cycle_and_max_depth_safety() {
        let dir = temp_merkle_dir("corrupt_cycle");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let a = Hash256::of(b"node_a");
        let b = Hash256::of(b"node_b");
        let chunk = Hash256::of(b"dummy_chunk");
        store
            .commit_prepared_dag_nodes(vec![
                DagNode {
                    node_hash: a,
                    parent_hash: Some(b),
                    chunk_hash: chunk,
                    depth: 2,
                    approx_tokens: 10,
                },
                DagNode {
                    node_hash: b,
                    parent_hash: Some(a),
                    chunk_hash: chunk,
                    depth: 1,
                    approx_tokens: 10,
                },
            ])
            .unwrap();

        let handle = store.read_handle();
        let err = merkle_chain_metadata(a, &handle).unwrap_err();
        assert!(
            matches!(err, DbError::Corruption(ref s) if s.contains("cycle")),
            "expected cycle corruption error, got {err:?}"
        );
        assert_eq!(handle.chunk_reads(), 0);

        // Also test max-depth cap (`MAX_MERKLE_DEPTH + 1` acyclic chain).
        let mut deep_nodes = Vec::with_capacity(MAX_MERKLE_DEPTH + 2);
        let mut prev: Option<Hash256> = None;
        for i in 0..=(MAX_MERKLE_DEPTH + 1) {
            let h = Hash256::of(&i.to_le_bytes());
            deep_nodes.push(DagNode {
                node_hash: h,
                parent_hash: prev,
                chunk_hash: chunk,
                depth: (i + 1) as u32,
                approx_tokens: 4,
            });
            prev = Some(h);
        }
        let deep_head = prev.unwrap();
        store.commit_prepared_dag_nodes(deep_nodes).unwrap();

        let depth_err = merkle_chain_metadata(deep_head, &handle).unwrap_err();
        assert!(
            matches!(depth_err, DbError::InvalidArgument(ref s) if s.contains("4096 messages")),
            "expected a limit error, got {depth_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_fused_hybrid_planner_selective_first_and_short_circuit() {
        let anchor = Hash256::of(b"anchor");
        let primitives = vec![
            HybridPrimitive::TrajectoryPattern {
                pattern: "TOOL(bash, ERROR) >> TOOL(bash){>=3}".into(),
                estimated_candidates: 500,
            },
            HybridPrimitive::VectorSearch {
                query_dim: 1536,
                top_k: 100,
                metric: "cosine".into(),
                estimated_candidates: 100,
            },
            HybridPrimitive::FullTextFst {
                terms: vec!["deadlock".into(), "timeout".into()],
                estimated_candidates: 8,
            },
            HybridPrimitive::MerklePrefixShare {
                anchor_head: anchor,
                min_share_ratio: 0.75,
                estimated_candidates: 40,
            },
        ];

        let plan = HybridAiQueryPlan::plan(primitives, 10_000);
        assert_eq!(plan.ordered_stages.len(), 4);
        assert_eq!(plan.ordered_stages[0].estimated_candidates(), 8);
        assert_eq!(plan.ordered_stages[1].estimated_candidates(), 40);
        assert_eq!(plan.ordered_stages[2].estimated_candidates(), 100);
        assert_eq!(plan.ordered_stages[3].estimated_candidates(), 500);
        assert!(plan.estimated_final_candidates <= 8);

        let explain = plan.format_explain();
        assert!(explain.contains("Stage 1 [SELECTIVE_SEED]: FullTextFst"));
        assert!(explain.contains("Stage 2 [FUSED_INTERSECT]: MerklePrefixShare"));
        assert!(explain.contains("Stage 3 [FUSED_INTERSECT]: VectorSearch"));
        assert!(explain.contains("Stage 4 [FUSED_INTERSECT]: TrajectoryPattern"));

        // Verify candidate set shrinking across stages.
        let t1 = TraceId([1u8; 16]);
        let t2 = TraceId([2u8; 16]);
        let t3 = TraceId([3u8; 16]);
        let t4 = TraceId([4u8; 16]);

        let mut seen_candidate_sizes = Vec::new();
        let res = execute_fused_hybrid_intersection(&plan, |stage, cands| {
            seen_candidate_sizes.push(cands.map(HashSet::len));
            match stage {
                HybridPrimitive::FullTextFst { .. } => Ok([t1, t2, t3, t4].into_iter().collect()),
                HybridPrimitive::MerklePrefixShare { .. } => Ok([t1, t2, t3].into_iter().collect()),
                HybridPrimitive::VectorSearch { .. } => Ok([t2, t3].into_iter().collect()),
                HybridPrimitive::TrajectoryPattern { .. } => Ok([t2].into_iter().collect()),
            }
        })
        .unwrap();
        assert_eq!(res, vec![t2]);
        assert_eq!(seen_candidate_sizes, vec![None, Some(4), Some(3), Some(2)]);

        // Verify immediate short-circuit on empty intersection (stages 3 & 4 NEVER called!).
        let mut stages_executed = 0usize;
        let empty_res = execute_fused_hybrid_intersection(&plan, |stage, _cands| {
            stages_executed += 1;
            match stage {
                HybridPrimitive::FullTextFst { .. } => Ok([t1, t2].into_iter().collect()),
                HybridPrimitive::MerklePrefixShare { .. } => Ok([t3, t4].into_iter().collect()),
                _ => unreachable!("later stages must short-circuit when intersection is empty"),
            }
        })
        .unwrap();
        assert!(empty_res.is_empty());
        assert_eq!(stages_executed, 2);

        // Tie-breaking by index cost weight and zero-candidate estimation.
        let tied = HybridAiQueryPlan::plan(
            vec![
                HybridPrimitive::TrajectoryPattern {
                    pattern: "LLM >> TOOL(bash)".into(),
                    estimated_candidates: 25,
                },
                HybridPrimitive::FullTextFst {
                    terms: vec!["panic".into()],
                    estimated_candidates: 25,
                },
            ],
            1_000,
        );
        assert!(matches!(
            tied.ordered_stages[0],
            HybridPrimitive::FullTextFst { .. }
        ));
        assert!(matches!(
            tied.ordered_stages[1],
            HybridPrimitive::TrajectoryPattern { .. }
        ));

        let zero_plan = HybridAiQueryPlan::plan(
            vec![HybridPrimitive::FullTextFst {
                terms: vec!["impossible".into()],
                estimated_candidates: 0,
            }],
            1_000,
        );
        assert_eq!(zero_plan.estimated_final_candidates, 0);
    }

    #[test]
    fn test_lca_identical_disjoint_and_strict_prefix_chains() {
        let dir = temp_merkle_dir("edge_cases");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let base = vec![
            ChatMessage::new("system", "Fixed system prompt"),
            ChatMessage::new("user", "Step 1 question"),
            ChatMessage::new("assistant", "Step 1 answer"),
        ];
        let mut extended = base.clone();
        extended.push(ChatMessage::new("user", "Step 2 follow-up"));
        extended.push(ChatMessage::new("assistant", "Step 2 response"));

        let disjoint = vec![
            ChatMessage::new("system", "COMPLETELY DIFFERENT SYSTEM PROMPT"),
            ChatMessage::new("user", "Unrelated query"),
        ];

        let (h_base, d_base) = store.intern_messages(&base).unwrap();
        let (h_ext, d_ext) = store.intern_messages(&extended).unwrap();
        let (h_disj, d_disj) = store.intern_messages(&disjoint).unwrap();
        let h_base = h_base.unwrap();
        let h_ext = h_ext.unwrap();
        let h_disj = h_disj.unwrap();

        let handle = store.read_handle();
        handle.clear_solid_caches();

        // Identical heads -> 1.0 share ratio, 0 chunk reads, no diverging hashes.
        let same_lca = merkle_lca(h_base, h_base, &handle).unwrap().unwrap();
        assert_eq!(same_lca.lca_hash, h_base);
        assert_eq!(same_lca.common_prefix_depth, 3);
        assert!((same_lca.prefix_share_ratio - 1.0).abs() < 1e-12);

        // Disjoint roots -> None LCA, divergence at step 0.
        assert!(merkle_lca(h_base, h_disj, &handle).unwrap().is_none());
        let tid_a = TraceId::new_random();
        let tid_b = TraceId::new_random();
        let sp_base = vec![make_trace_span(tid_a, 2, "base", Some(h_base), d_base, SpanStatus::Ok)];
        let sp_disj = vec![make_trace_span(tid_b, 1, "disj", Some(h_disj), d_disj, SpanStatus::Ok)];
        let disj_diff =
            diff_trajectories_merkle(tid_a, &sp_base, tid_b, &sp_disj, &handle, false).unwrap();
        assert_eq!(disj_diff.lca_hash, None);
        assert_eq!(disj_diff.common_prefix_depth, 0);
        assert_eq!(disj_diff.divergence_step_index, 0);
        assert_eq!(disj_diff.prefix_share_ratio, 0.0);
        assert!(disj_diff.branch_a_div_hash.is_some());
        assert!(disj_diff.branch_b_div_hash.is_some());
        assert_eq!(handle.chunk_reads(), 0);

        // Strict prefix (`base` len 3 vs `extended` len 5) -> hydrated diff reads ONLY 1 chunk!
        let sp_ext = vec![make_trace_span(tid_b, 4, "ext", Some(h_ext), d_ext, SpanStatus::Ok)];
        let pref_diff =
            diff_trajectories_merkle(tid_a, &sp_base, tid_b, &sp_ext, &handle, true).unwrap();
        assert_eq!(pref_diff.lca_hash, Some(h_base));
        assert_eq!(pref_diff.common_prefix_depth, 3);
        assert_eq!(pref_diff.divergence_step_index, 3);
        assert_eq!(pref_diff.branch_a_div_hash, None);
        assert!(pref_diff.branch_b_div_hash.is_some());
        assert_eq!(pref_diff.branch_a_div_preview, None);
        assert!(pref_diff
            .branch_b_div_preview
            .as_deref()
            .unwrap()
            .contains("Step 2 follow-up"));
        assert_eq!(pref_diff.chunk_reads_used, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_failure_cluster_status_fallback_and_impact_ranking_with_hydrate_top_k() {
        let dir = temp_merkle_dir("cluster_ranking");
        let mut store = MerkleDagStore::open(&dir).unwrap();

        let mut spans = Vec::new();
        // Fork 1 (higher impact): 5 pass vs 5 fail (impact = 25/10 * 1.0 = 2.5).
        let p1 = vec![ChatMessage::new("system", "workflow_alpha")];
        for i in 0..5 {
            let mut m = p1.clone();
            m.push(ChatMessage::new("assistant", "alpha_good_branch"));
            m.push(ChatMessage::new("user", format!("ok_{i}")));
            let (h, d) = store.intern_messages(&m).unwrap();
            spans.push(make_trace_span(TraceId::new_random(), 2, "ok", h, d, SpanStatus::Ok));
        }
        for i in 0..5 {
            let mut m = p1.clone();
            m.push(ChatMessage::new("assistant", "alpha_bad_branch"));
            m.push(ChatMessage::new("user", format!("err_{i}")));
            let (h, d) = store.intern_messages(&m).unwrap();
            spans.push(make_trace_span(TraceId::new_random(), 2, "err", h, d, SpanStatus::Error));
        }

        // Fork 2 (lower impact): 2 pass vs 1 fail (impact = 2/3 * 1.0 = 0.667).
        let p2 = vec![ChatMessage::new("system", "workflow_beta")];
        for i in 0..2 {
            let mut m = p2.clone();
            m.push(ChatMessage::new("assistant", "beta_good_branch"));
            m.push(ChatMessage::new("user", format!("ok_{i}")));
            let (h, d) = store.intern_messages(&m).unwrap();
            spans.push(make_trace_span(TraceId::new_random(), 2, "ok", h, d, SpanStatus::Ok));
        }
        {
            let mut m = p2.clone();
            m.push(ChatMessage::new("assistant", "beta_bad_branch"));
            m.push(ChatMessage::new("user", "err_0"));
            let (h, d) = store.intern_messages(&m).unwrap();
            spans.push(make_trace_span(TraceId::new_random(), 2, "err", h, d, SpanStatus::Error));
        }

        let handle = store.read_handle();
        handle.clear_solid_caches();

        // Empty `scores` -> falls back cleanly to `SpanStatus::Error` classification!
        // `hydrate_top_k = 1`, `limit = 5` -> ONLY rank-1 cluster is hydrated (<= 2 chunk reads)!
        let clusters = diff_failure_clusters_merkle(&spans, &[], &handle, 1, 5).unwrap();
        assert!(clusters.len() >= 2);
        assert_eq!(clusters[0].passing_count, 5);
        assert_eq!(clusters[0].failing_count, 5);
        assert!(clusters[0]
            .failing_branch_preview
            .as_deref()
            .unwrap()
            .contains("alpha_bad_branch"));
        assert!(clusters[0]
            .passing_branch_preview
            .as_deref()
            .unwrap()
            .contains("alpha_good_branch"));
        // Rank-2 cluster must NOT be hydrated because hydrate_top_k == 1!
        assert!(clusters[1].failing_branch_preview.is_none());
        assert!(clusters[1].passing_branch_preview.is_none());
        assert!(handle.chunk_reads() <= 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
