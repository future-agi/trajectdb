//! Factorized Homomorphic Merkle-DAG Query Algebra & Counterfactual Trajectory Engine (`v1.7.0`).
//!
//! Traditional row-oriented and columnar databases materialize each multi-turn AI agent trajectory
//! independently, forcing full-history scans, BM25 ranking, causal root-cause analysis, and KV-cache
//! simulations to scale with total logical turns `O(S * T)`.
//!
//! Because multi-turn agent trajectories share deep prompt, tool-definition, and reasoning prefixes,
//! [`FactorizedMerkleDag`] stores every unique prefix state ONCE in a strictly topological,
//! content-addressed BLAKE3 array (`parent < node_id`, cycle-proof by construction). Every algebraic
//! query reduces to cache-friendly, zero-recursion linear sweeps:
//!
//! - **Top-down propagation (`0..V`)** for prefix-monoid homomorphisms:
//!   - Operator 1: Homomorphic Boolean Semiring `(u64, |, 0)` multi-pattern & PII/secret scan.
//!   - Operator 2: Homomorphic Additive Monoid `(Vec<u32>, +, 0) x (u64, +, 0)` exact full-history BM25.
//! - **Bottom-up aggregation (`(0..V).rev()`)** for subtree statistics:
//!   - Operator 3: Exact `O(|V|)` Causal Failure-Fork Discovery (lift, relative risk, mutual
//!     information in bits, Pearson chi-squared, G-test, reward delta, and wasted failure cost).
//!   - Operator 4: Counterfactual KV-Cache Refactor & Load-Balanced `R`-Replica GPU Prefix-Affinity
//!     Router (dynamic root normalization, context truncation, LPT subtree partitioning, and exact
//!     bottom-up bitmask-OR multi-replica KV-cache simulation).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};

use crate::codec::base64::hex_encode;
use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3::Blake3Hasher;
use crate::engine::{eval_score_is_deleted, SpanScanFilter, TrajectDb};
use crate::error::{DbError, Result};
use crate::model::ids::{Hash256, TraceId};
use crate::model::span::{ChatMessage, Span, SpanStatus};
use crate::security::RlsPolicy;
use crate::storage::merkle_dag::DagNode;

/// Hard upper bound on unique prefix nodes in a single in-memory `FactorizedMerkleDag`.
pub const MAX_DAG_NODES: usize = 10_000_000;
/// Hard upper bound on prefix chain depth (stack-safe: all traversals are strictly iterative).
pub const MAX_DAG_DEPTH: u32 = 250_000;
/// Maximum simultaneous literal/substring patterns in one 64-bit Boolean semiring sweep.
pub const MAX_PATTERN_SLOTS: usize = 64;
/// Maximum unique query terms in one factorized BM25 sweep.
pub const MAX_BM25_QUERY_TERMS: usize = 256;
/// Maximum GPU replicas supported by the prefix-affinity router.
pub const MAX_GPU_REPLICAS: usize = 1024;
/// Minimum unique node count before spawning worker threads via `std::thread::scope`.
const PARALLEL_NODE_THRESHOLD: usize = 2048;
/// Default cap on worker threads used for parallel per-node payload evaluation.
const DEFAULT_MAX_PARALLEL_WORKERS: usize = 8;

/// Convenience alias for callers referencing the factorized engine by its query-engine name.
pub type MerkleDagQueryEngine = FactorizedMerkleDag;

#[inline]
fn sanitize_finite(v: f64) -> f64 {
    if v.is_finite() { v } else { 0.0 }
}

#[inline]
fn default_parallel_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, DEFAULT_MAX_PARALLEL_WORKERS)
}

#[inline]
fn estimate_tokens_from_bytes(payload: &[u8]) -> u32 {
    if payload.is_empty() {
        0
    } else {
        payload.len().div_ceil(4).min(u32::MAX as usize) as u32
    }
}

/// Compute the canonical content-addressed 256-bit BLAKE3 prefix hash for a node:
/// `BLAKE3(has_parent || parent_hash || role_len_le32 || role || payload)`.
pub fn compute_prefix_hash(parent_hash: Option<[u8; 32]>, role: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = Blake3Hasher::new();
    match parent_hash {
        Some(ph) => {
            hasher.update(&[0x01]);
            hasher.update(&ph);
        }
        None => {
            hasher.update(&[0x00]);
            hasher.update(&[0u8; 32]);
        }
    }
    hasher.update(&(role.len() as u32).to_le_bytes());
    hasher.update(role.as_bytes());
    hasher.update(payload);
    hasher.finalize()
}

/// Unique prefix node stored in strict topological order (`parent < node_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagPrefixNode {
    /// Content-addressed 256-bit BLAKE3 prefix hash.
    pub hash: [u8; 32],
    /// Strictly topological parent index (`parent < self_id`), guaranteeing acyclicity.
    pub parent: Option<u32>,
    /// 1-indexed depth from the root (`depth == 1` at roots, `parent.depth + 1` for children).
    pub depth: u32,
    /// Message or turn role (e.g. `"system"`, `"user"`, `"assistant"`, `"tool"`).
    pub role: String,
    /// Raw payload bytes for this turn.
    pub payload: Vec<u8>,
    /// Token count attributed to this turn.
    pub token_count: u32,
}

/// Trajectory or span endpoint attached to a head prefix node `head_node ∈ [0..V)`.
#[derive(Debug, Clone, PartialEq)]
pub struct TrajectoryEndpoint {
    pub span_id: String,
    pub trace_id: String,
    pub head_node: u32,
    pub failed: bool,
    pub reward: f64,
    pub latency_ms: f64,
    pub cost_usd: f64,
    pub model: String,
    pub tenant_id: String,
}

/// Metadata supplied when appending a trajectory to [`FactorizedMerkleDag`].
#[derive(Debug, Clone, Default)]
pub struct TrajectoryMeta {
    pub span_id: String,
    pub trace_id: String,
    pub failed: bool,
    pub reward: f64,
    pub latency_ms: f64,
    pub cost_usd: f64,
    pub model: String,
    pub tenant_id: String,
}

/// Single turn input for standalone trajectory construction.
#[derive(Debug, Clone)]
pub struct TurnInput<'a> {
    pub role: &'a str,
    pub payload: &'a [u8],
    pub token_count: Option<u32>,
}

impl<'a> TurnInput<'a> {
    pub fn new(role: &'a str, payload: &'a [u8]) -> Self {
        Self {
            role,
            payload,
            token_count: None,
        }
    }

    pub fn with_tokens(role: &'a str, payload: &'a [u8], token_count: u32) -> Self {
        Self {
            role,
            payload,
            token_count: Some(token_count),
        }
    }
}

/// Unordered raw DAG node descriptor validated and topologically sorted by
/// [`FactorizedMerkleDag::from_raw_nodes`].
#[derive(Debug, Clone)]
pub struct RawDagNode {
    pub hash: [u8; 32],
    pub parent_hash: Option<[u8; 32]>,
    pub role: String,
    pub payload: Vec<u8>,
    pub token_count: Option<u32>,
}

/// Unordered raw trajectory endpoint referencing a prefix node by its 32-byte BLAKE3 hash.
#[derive(Debug, Clone)]
pub struct RawTrajectoryEndpoint {
    pub span_id: String,
    pub trace_id: String,
    pub head_hash: [u8; 32],
    pub failed: bool,
    pub reward: f64,
    pub latency_ms: f64,
    pub cost_usd: f64,
    pub model: String,
    pub tenant_id: String,
}

/// Exact structural compression statistics comparing factorized DAG storage against flat storage.
#[derive(Debug, Clone, PartialEq)]
pub struct DagCompressionStats {
    pub unique_nodes: usize,
    pub unique_roots: usize,
    pub total_trajectories: usize,
    pub total_logical_turns: u64,
    pub unique_payload_bytes: u64,
    pub total_logical_payload_bytes: u64,
    pub node_compression_ratio: f64,
    pub byte_compression_ratio: f64,
    pub max_depth: u32,
}

impl DagCompressionStats {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("unique_nodes".into(), JsonValue::Int(self.unique_nodes as i64));
        m.insert("unique_roots".into(), JsonValue::Int(self.unique_roots as i64));
        m.insert(
            "total_trajectories".into(),
            JsonValue::Int(self.total_trajectories as i64),
        );
        m.insert(
            "total_logical_turns".into(),
            JsonValue::Int(self.total_logical_turns as i64),
        );
        m.insert(
            "unique_payload_bytes".into(),
            JsonValue::Int(self.unique_payload_bytes as i64),
        );
        m.insert(
            "total_logical_payload_bytes".into(),
            JsonValue::Int(self.total_logical_payload_bytes as i64),
        );
        m.insert(
            "node_compression_ratio".into(),
            JsonValue::Float(sanitize_finite(self.node_compression_ratio)),
        );
        m.insert(
            "byte_compression_ratio".into(),
            JsonValue::Float(sanitize_finite(self.byte_compression_ratio)),
        );
        m.insert("max_depth".into(), JsonValue::Int(self.max_depth as i64));
        JsonValue::Object(m)
    }
}

/// Topological, content-addressed Factorized Merkle-DAG Index supporting `O(|V|)` homomorphic
/// query execution with zero recursion and zero pointer chasing.
#[derive(Debug, Clone, Default)]
pub struct FactorizedMerkleDag {
    nodes: Vec<DagPrefixNode>,
    hash_to_id: HashMap<[u8; 32], u32>,
    trajectories: Vec<TrajectoryEndpoint>,
}

impl FactorizedMerkleDag {
    /// Create an empty `FactorizedMerkleDag`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an empty `FactorizedMerkleDag` with pre-allocated capacities.
    pub fn with_capacity(nodes_cap: usize, trajectories_cap: usize) -> Self {
        Self {
            nodes: Vec::with_capacity(nodes_cap),
            hash_to_id: HashMap::with_capacity(nodes_cap),
            trajectories: Vec::with_capacity(trajectories_cap),
        }
    }

    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub fn trajectory_count(&self) -> usize {
        self.trajectories.len()
    }

    #[inline]
    pub fn nodes(&self) -> &[DagPrefixNode] {
        &self.nodes
    }

    #[inline]
    pub fn trajectories(&self) -> &[TrajectoryEndpoint] {
        &self.trajectories
    }

    #[inline]
    pub fn get_node(&self, id: u32) -> Option<&DagPrefixNode> {
        self.nodes.get(id as usize)
    }

    #[inline]
    pub fn lookup_hash(&self, hash: &[u8; 32]) -> Option<u32> {
        self.hash_to_id.get(hash).copied()
    }

    /// Intern a single content-addressed prefix node under `parent`.
    ///
    /// Because `parent` must refer to an already-existing node (`parent < self.nodes.len()`),
    /// strict topological ordering (`parent < v`) and acyclicity hold by construction.
    pub fn intern_node(
        &mut self,
        parent: Option<u32>,
        role: impl Into<String>,
        payload: Vec<u8>,
        token_count: Option<u32>,
    ) -> Result<u32> {
        let role = role.into();
        let (parent_hash, depth) = self.prefix_context(parent)?;
        self.intern_prefix(DagPrefixNode {
            hash: compute_prefix_hash(parent_hash, &role, &payload),
            parent,
            depth,
            role,
            token_count: token_count.unwrap_or_else(|| estimate_tokens_from_bytes(&payload)),
            payload,
        })
    }

    fn prefix_context(&self, parent: Option<u32>) -> Result<(Option<[u8; 32]>, u32)> {
        Ok(match parent {
            Some(p) => {
                let p_idx = p as usize;
                let p_node = self.nodes.get(p_idx).ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "parent node index {p} out of bounds (node_count={})",
                        self.nodes.len()
                    ))
                })?;
                let next_depth = p_node.depth.checked_add(1).ok_or_else(|| {
                    DbError::ResourceExhausted("Merkle-DAG depth u32 overflow".into())
                })?;
                if next_depth > MAX_DAG_DEPTH {
                    return Err(DbError::ResourceExhausted(format!(
                        "Merkle-DAG depth {next_depth} exceeds safety cap {MAX_DAG_DEPTH}"
                    )));
                }
                (Some(p_node.hash), next_depth)
            }
            None => (None, 1),
        })
    }

    fn intern_prefix(&mut self, node: DagPrefixNode) -> Result<u32> {
        let hash = node.hash;
        if let Some(&existing_id) = self.hash_to_id.get(&hash) {
            return Ok(existing_id);
        }

        if self.nodes.len() >= MAX_DAG_NODES {
            return Err(DbError::ResourceExhausted(format!(
                "FactorizedMerkleDag node count reached safety cap {MAX_DAG_NODES}"
            )));
        }
        let id = u32::try_from(self.nodes.len())
            .map_err(|_| DbError::ResourceExhausted("node count exceeds u32::MAX".into()))?;
        self.nodes.push(node);
        self.hash_to_id.insert(hash, id);
        Ok(id)
    }

    fn intern_inline_message(
        &mut self,
        parent: Option<u32>,
        msg: ChatMessage,
    ) -> Result<u32> {
        // Include every ancestor in the same hash domain as the Merkle DAG,
        // including a flat system message preceding a multipart user turn.
        let (parent_hash, depth) = self.prefix_context(parent)?;
        let (node, _) = DagNode::for_message(&msg, parent_hash.map(Hash256), depth);
        let (role, payload) = format_chat_message_payload(msg);
        self.intern_prefix(DagPrefixNode {
            hash: node.node_hash.0,
            parent,
            depth,
            role,
            payload,
            token_count: node.approx_tokens,
        })
    }

    /// Intern a full sequence of turns from root to leaf and register a trajectory endpoint.
    /// Returns the index of the newly added [`TrajectoryEndpoint`].
    pub fn add_trajectory(
        &mut self,
        turns: &[TurnInput<'_>],
        meta: TrajectoryMeta,
    ) -> Result<usize> {
        if turns.is_empty() {
            return Err(DbError::InvalidArgument(
                "trajectory must contain at least one turn".into(),
            ));
        }
        let mut parent: Option<u32> = None;
        for t in turns {
            let id = self.intern_node(parent, t.role, t.payload.to_vec(), t.token_count)?;
            parent = Some(id);
        }
        let head_node = parent.expect("non-empty turns produces a head node");
        self.add_trajectory_with_head(head_node, meta)
    }

    /// Attach a trajectory endpoint to an existing prefix node `head_node` in `O(1)`.
    pub fn add_trajectory_with_head(
        &mut self,
        head_node: u32,
        meta: TrajectoryMeta,
    ) -> Result<usize> {
        if (head_node as usize) >= self.nodes.len() {
            return Err(DbError::InvalidArgument(format!(
                "trajectory head_node {head_node} out of bounds (node_count={})",
                self.nodes.len()
            )));
        }
        let idx = self.trajectories.len();
        self.trajectories.push(TrajectoryEndpoint {
            span_id: meta.span_id,
            trace_id: meta.trace_id,
            head_node,
            failed: meta.failed,
            reward: sanitize_finite(meta.reward),
            latency_ms: sanitize_finite(meta.latency_ms).max(0.0),
            cost_usd: sanitize_finite(meta.cost_usd).max(0.0),
            model: meta.model,
            tenant_id: meta.tenant_id,
        });
        Ok(idx)
    }

    /// Build a strictly topological [`FactorizedMerkleDag`] from unordered raw nodes and
    /// trajectory endpoints using iterative Kahn's topological sort (zero recursion).
    ///
    /// Rejects cycles, dangling parent hashes, conflicting duplicate hashes, depth limit
    /// violations, and dangling trajectory head references.
    pub fn from_raw_nodes(
        raw_nodes: Vec<RawDagNode>,
        raw_trajectories: Vec<RawTrajectoryEndpoint>,
    ) -> Result<Self> {
        if raw_nodes.len() > MAX_DAG_NODES {
            return Err(DbError::ResourceExhausted(format!(
                "raw DAG node count {} exceeds safety cap {MAX_DAG_NODES}",
                raw_nodes.len()
            )));
        }
        if raw_nodes.is_empty() {
            if !raw_trajectories.is_empty() {
                return Err(DbError::NotFound(
                    "trajectory head hash references missing node in empty DAG".into(),
                ));
            }
            return Ok(Self::new());
        }

        let n = raw_nodes.len();
        let mut raw_index: HashMap<[u8; 32], usize> = HashMap::with_capacity(n);
        for (i, rn) in raw_nodes.iter().enumerate() {
            if raw_index.insert(rn.hash, i).is_some() {
                return Err(DbError::Corruption(format!(
                    "duplicate Merkle-DAG node hash {}",
                    hex_encode(&rn.hash)
                )));
            }
        }

        // Build parent -> children adjacency and in-degrees (each node has 0 or 1 parent).
        let mut children: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut in_degree: Vec<u8> = vec![0; n];
        let mut roots: Vec<usize> = Vec::new();

        for (i, rn) in raw_nodes.iter().enumerate() {
            match rn.parent_hash {
                Some(ph) => {
                    if ph == rn.hash {
                        return Err(DbError::Corruption(format!(
                            "cycle detected in Merkle-DAG: self-loop at node {}",
                            hex_encode(&rn.hash)
                        )));
                    }
                    let &p_raw = raw_index.get(&ph).ok_or_else(|| {
                        DbError::NotFound(format!(
                            "Merkle-DAG node {} references missing parent {}",
                            hex_encode(&rn.hash),
                            hex_encode(&ph)
                        ))
                    })?;
                    children[p_raw].push(i);
                    in_degree[i] = 1;
                }
                None => {
                    roots.push(i);
                }
            }
        }

        // Deterministic topological ordering: sort roots and each node's children by hash.
        roots.sort_unstable_by(|&a, &b| raw_nodes[a].hash.cmp(&raw_nodes[b].hash));
        for ch_list in &mut children {
            if ch_list.len() > 1 {
                ch_list.sort_unstable_by(|&a, &b| raw_nodes[a].hash.cmp(&raw_nodes[b].hash));
            }
        }

        let mut queue: VecDeque<usize> = VecDeque::from(roots);
        let mut topo_raw_order: Vec<usize> = Vec::with_capacity(n);
        let mut raw_to_dense: Vec<u32> = vec![u32::MAX; n];
        let mut depths: Vec<u32> = vec![0; n];

        while let Some(u) = queue.pop_front() {
            let dense_id = topo_raw_order.len() as u32;
            let u_depth = match raw_nodes[u].parent_hash {
                Some(ph) => {
                    let p_raw = raw_index[&ph];
                    let d = depths[p_raw].checked_add(1).ok_or_else(|| {
                        DbError::ResourceExhausted("Merkle-DAG depth u32 overflow".into())
                    })?;
                    if d > MAX_DAG_DEPTH {
                        return Err(DbError::ResourceExhausted(format!(
                            "Merkle-DAG depth {d} exceeds safety cap {MAX_DAG_DEPTH}"
                        )));
                    }
                    d
                }
                None => 1,
            };
            depths[u] = u_depth;
            raw_to_dense[u] = dense_id;
            topo_raw_order.push(u);

            for &c in &children[u] {
                in_degree[c] = in_degree[c].saturating_sub(1);
                if in_degree[c] == 0 {
                    queue.push_back(c);
                }
            }
        }

        if topo_raw_order.len() != n {
            return Err(DbError::Corruption(format!(
                "cycle detected in Merkle-DAG ({} cyclic/unreachable nodes out of {n})",
                n - topo_raw_order.len()
            )));
        }

        // Materialize nodes in topological order without extra payload cloning.
        let mut raw_slots: Vec<Option<RawDagNode>> = raw_nodes.into_iter().map(Some).collect();
        let mut nodes = Vec::with_capacity(n);
        let mut hash_to_id = HashMap::with_capacity(n);

        for (dense_idx, &u) in topo_raw_order.iter().enumerate() {
            let rn = raw_slots[u].take().expect("node visited exactly once");
            let parent = rn.parent_hash.map(|ph| {
                let p_raw = raw_index[&ph];
                raw_to_dense[p_raw]
            });
            let tokens = rn
                .token_count
                .unwrap_or_else(|| estimate_tokens_from_bytes(&rn.payload));
            hash_to_id.insert(rn.hash, dense_idx as u32);
            nodes.push(DagPrefixNode {
                hash: rn.hash,
                parent,
                depth: depths[u],
                role: rn.role,
                payload: rn.payload,
                token_count: tokens,
            });
        }

        let mut trajectories = Vec::with_capacity(raw_trajectories.len());
        for rt in raw_trajectories {
            let &head_node = hash_to_id.get(&rt.head_hash).ok_or_else(|| {
                DbError::NotFound(format!(
                    "trajectory '{}' references missing head hash {}",
                    rt.span_id,
                    hex_encode(&rt.head_hash)
                ))
            })?;
            trajectories.push(TrajectoryEndpoint {
                span_id: rt.span_id,
                trace_id: rt.trace_id,
                head_node,
                failed: rt.failed,
                reward: sanitize_finite(rt.reward),
                latency_ms: sanitize_finite(rt.latency_ms).max(0.0),
                cost_usd: sanitize_finite(rt.cost_usd).max(0.0),
                model: rt.model,
                tenant_id: rt.tenant_id,
            });
        }

        let dag = Self {
            nodes,
            hash_to_id,
            trajectories,
        };
        dag.validate_invariants()?;
        Ok(dag)
    }

    /// Build directly from a live [`TrajectDb`] instance, strictly scoped to `tenant_filter`
    /// when provided.
    ///
    /// - Resolves every unique ancestor `DagNode` at most once across all matching spans (`O(|V| + |S|)`).
    /// - Batch-reads every unique message chunk blob at most once via `MerkleReadHandle`.
    /// - Enforces tenant isolation strictly BEFORE walking Merkle nodes so unauthorized tenants'
    ///   nodes and trajectories are never loaded into the factorized index.
    pub fn from_db(db: &TrajectDb, tenant_filter: Option<&str>) -> Result<Self> {
        Self::from_db_with_role(db, tenant_filter, None)
    }

    /// Build directly from a live [`TrajectDb`] instance with both explicit `tenant_filter`
    /// and RBAC/RLS enforcement for `active_role`, inheriting the database's default query
    /// memory budget and deadline.
    pub fn from_db_with_role(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
    ) -> Result<Self> {
        let qctx = db.default_query_ctx(None);
        Self::from_db_with_role_and_ctx(db, tenant_filter, active_role, &qctx)
    }

    /// Build directly from a live [`TrajectDb`] instance under an explicit
    /// [`crate::query::executor::QueryExecutionContext`], charging span scans, DAG nodes, and
    /// prompt payload buffers against the query memory budget and checking deadline/cancellation.
    pub fn from_db_with_role_and_ctx(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> Result<Self> {
        let (dag, _, _, _scratch) =
            Self::from_db_with_role_and_ctx_inner(db, tenant_filter, active_role, qctx, true)?;
        Ok(dag)
    }

    /// Internal builder that returns the live [`crate::query::executor::QueryScratch`] guard so
    /// the DAG's memory reservation remains active throughout post-build compute execution.
    pub(crate) fn from_db_with_role_and_ctx_guarded<'a>(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
        qctx: &'a crate::query::executor::QueryExecutionContext,
    ) -> Result<(Self, crate::query::executor::QueryScratch<'a>)> {
        let (dag, _, _, scratch) =
            Self::from_db_with_role_and_ctx_inner(db, tenant_filter, active_role, qctx, true)?;
        Ok((dag, scratch))
    }

    /// Build a header-only [`FactorizedMerkleDag`] (without reading Merkle chunk payloads) under
    /// `qctx`, returning the node-hash-to-chunk-hash map and [`crate::storage::merkle_dag::MerkleReadHandle`]
    /// so callers such as `DISCOVER CAUSAL_FORKS` can hydrate previews only for returned rows.
    pub fn from_db_headers_only_with_role_and_ctx(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> Result<(
        Self,
        HashMap<[u8; 32], Hash256>,
        crate::storage::merkle_dag::MerkleReadHandle,
    )> {
        let (dag, node_chunks, merkle_handle, _scratch) =
            Self::from_db_with_role_and_ctx_inner(db, tenant_filter, active_role, qctx, false)?;
        Ok((dag, node_chunks, merkle_handle))
    }

    /// Internal header-only builder returning the live [`crate::query::executor::QueryScratch`]
    /// guard so DAG header allocations remain charged throughout post-build compute execution.
    #[allow(clippy::type_complexity)]
    pub(crate) fn from_db_headers_only_with_role_and_ctx_guarded<'a>(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
        qctx: &'a crate::query::executor::QueryExecutionContext,
    ) -> Result<(
        Self,
        HashMap<[u8; 32], Hash256>,
        crate::storage::merkle_dag::MerkleReadHandle,
        crate::query::executor::QueryScratch<'a>,
    )> {
        Self::from_db_with_role_and_ctx_inner(db, tenant_filter, active_role, qctx, false)
    }

    /// Run `discover_causal_failure_forks` from live database node headers under `qctx` and hydrate
    /// role/preview payloads only for the final top-K findings.
    pub fn discover_causal_forks_from_db_with_ctx(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
        config: &CausalForkConfig,
        qctx: &crate::query::executor::QueryExecutionContext,
    ) -> Result<CausalForkDiscoveryResult> {
        let (dag, node_chunks, merkle_handle, mut build_scratch) =
            Self::from_db_headers_only_with_role_and_ctx_guarded(
                db,
                tenant_filter,
                active_role,
                qctx,
            )?;
        qctx.check()?;
        let mut res = dag.discover_causal_failure_forks_with_ctx(config, Some(qctx))?;
        if !res.findings.is_empty() && !node_chunks.is_empty() {
            for finding in &mut res.findings {
                qctx.check()?;
                if let Some(&chunk_hash) = node_chunks.get(&finding.child_hash) {
                    let blob = merkle_handle.read_blob(chunk_hash)?;
                    build_scratch.reserve(blob.len())?;
                    let (role, payload) = parse_merkle_chunk_role_and_payload(blob);
                    finding.child_role = role;
                    finding.payload_preview =
                        preview_utf8_bytes(&payload, config.preview_max_bytes);
                }
            }
        }
        drop(build_scratch);
        Ok(res)
    }

    #[allow(clippy::type_complexity)]
    fn from_db_with_role_and_ctx_inner<'a>(
        db: &TrajectDb,
        tenant_filter: Option<&str>,
        active_role: Option<&str>,
        qctx: &'a crate::query::executor::QueryExecutionContext,
        load_payloads: bool,
    ) -> Result<(
        Self,
        HashMap<[u8; 32], Hash256>,
        crate::storage::merkle_dag::MerkleReadHandle,
        crate::query::executor::QueryScratch<'a>,
    )> {
        qctx.check()?;
        let mut scratch = crate::query::executor::QueryScratch::new(qctx);

        // Phase 1: Brief read lock to resolve RBAC/RLS, Merkle handle, eval scores, and RL signals.
        let (span_pols, merkle_handle, eval_scores, rl_signals) = {
            let inner = db
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut pols: Vec<RlsPolicy> = Vec::new();
            if let Some(rn) = active_role {
                let Some(rdef) = inner.eval_lsm.get_role(rn)? else {
                    return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
                };
                if !rdef.is_superuser {
                    if !rdef.allows_table("spans") {
                        return Err(DbError::PermissionDenied(format!(
                            "role '{}' lacks SELECT privilege on table 'spans'",
                            rdef.role_name
                        )));
                    }
                    for p in inner.eval_lsm.all_policies()? {
                        if p.role_name.eq_ignore_ascii_case(rn)
                            && (p.table_name == "spans" || p.table_name == "*")
                        {
                            pols.push(p);
                        }
                    }
                }
            }
            let handle = inner.merkle.read_handle();
            let scores = inner.eval_lsm.all_scores()?;
            let sigs = inner.eval_lsm.all_rl_signals()?;
            (pols, handle, scores, sigs)
        };

        // Phase 2: Bounded span scan with RLS policies and caller query context enforced.
        qctx.check()?;
        let scan_filter = SpanScanFilter {
            rls_policies: if span_pols.is_empty() {
                None
            } else {
                Some(span_pols.as_slice())
            },
            qctx: Some(qctx),
            ..Default::default()
        };
        let all_spans = db.scan_spans_bounded(&scan_filter)?;

        // Filter authorized, non-deleted spans strictly by tenant BEFORE touching Merkle storage.
        // Fail closed when tenant_filter is Some("") or whitespace.
        let mut authorized_spans: Vec<Span> = Vec::with_capacity(all_spans.len());
        let mut allowed_traces: HashSet<TraceId> = HashSet::new();
        for sp in all_spans {
            if sp.is_lww_deleted() {
                continue;
            }
            if let Some(raw_want) = tenant_filter {
                let want = raw_want.trim();
                if want.is_empty() {
                    continue;
                }
                let matched = ["tenant_id", "project_id", "org_id", "workspace_id"]
                    .iter()
                    .any(|key| {
                        sp.attributes
                            .get(*key)
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty() && s == want)
                    })
                    || span_effective_tenant(&sp) == want;
                if !matched {
                    continue;
                }
            }
            if sp.context_dag_head.is_some() || !sp.input_messages.is_empty() {
                allowed_traces.insert(sp.trace_id);
                authorized_spans.push(sp);
            }
        }

        if authorized_spans.is_empty() {
            return Ok((Self::new(), HashMap::new(), merkle_handle, scratch));
        }

        // Index verified RL signals and eval reward scores strictly for authorized traces.
        struct TraceSignalReward {
            step_index: u32,
            created_ns: u64,
            outcome_reward: Option<f64>,
            prm_reward: Option<f64>,
        }
        let mut reward_by_trace: HashMap<TraceId, f64> = HashMap::new();
        let mut sig_by_trace: HashMap<TraceId, Vec<TraceSignalReward>> = HashMap::new();
        for sig in rl_signals {
            if allowed_traces.contains(&sig.trace_id) {
                sig_by_trace
                    .entry(sig.trace_id)
                    .or_default()
                    .push(TraceSignalReward {
                        step_index: sig.step_index,
                        created_ns: sig.created_ns,
                        outcome_reward: sig.outcome_reward,
                        prm_reward: sig.prm_reward,
                    });
            }
        }
        for (tid, mut list) in sig_by_trace {
            list.sort_by_key(|x| (x.step_index, x.created_ns));
            if let Some(r) = list.iter().rev().find_map(|x| x.outcome_reward) {
                if r.is_finite() {
                    reward_by_trace.insert(tid, r);
                }
            } else {
                let prms: Vec<f64> = list
                    .iter()
                    .filter_map(|x| x.prm_reward)
                    .filter(|r| r.is_finite())
                    .collect();
                if !prms.is_empty() {
                    reward_by_trace.insert(tid, prms.iter().sum::<f64>() / prms.len() as f64);
                }
            }
        }
        let mut score_by_trace: HashMap<TraceId, Vec<(u64, u64, f64)>> = HashMap::new();
        for sc in eval_scores {
            if eval_score_is_deleted(&sc) || !allowed_traces.contains(&sc.trace_id) {
                continue;
            }
            if is_reward_eval_metric(&sc.name)
                && let Some(val) = sc.effective_numeric()
                && val.is_finite()
            {
                score_by_trace
                    .entry(sc.trace_id)
                    .or_default()
                    .push((sc.version_ns.max(sc.created_ns), sc.created_ns, val));
            }
        }
        for (tid, mut list) in score_by_trace {
            if reward_by_trace.contains_key(&tid) {
                continue;
            }
            list.sort_by_key(|x| (x.0, x.1));
            if let Some(&(_, _, val)) = list.last() {
                reward_by_trace.insert(tid, val);
            }
        }

        // Phase 3: O(|V| + |S|) iterative ancestor discovery across Merkle DagNodes.
        // Whenever an ancestor walk encounters a node already in `dag_nodes`, it terminates
        // immediately, so every unique node in the DAG is resolved at most once.
        let mut dag_nodes: HashMap<Hash256, DagNode> = HashMap::new();
        let mut inline_fallback_spans: Vec<Span> = Vec::new();
        let mut dag_backed_spans: Vec<(Span, Hash256)> = Vec::new();

        for sp in authorized_spans {
            if let Some(head) = sp.context_dag_head {
                let mut curr = Some(head);
                let mut walk_seen: HashSet<Hash256> = HashSet::new();
                let mut steps: u32 = 0;
                while let Some(h) = curr {
                    if dag_nodes.contains_key(&h) {
                        break;
                    }
                    if !walk_seen.insert(h) {
                        return Err(DbError::Corruption(format!(
                            "cycle detected in TrajectDb Merkle-DAG at node {}",
                            h.to_hex()
                        )));
                    }
                    steps = steps.saturating_add(1);
                    if steps > MAX_DAG_DEPTH {
                        return Err(DbError::ResourceExhausted(format!(
                            "TrajectDb Merkle-DAG depth exceeded safety cap {MAX_DAG_DEPTH}"
                        )));
                    }
                    let Some(node) = merkle_handle.resolve_dag_node(h)? else {
                        return Err(DbError::NotFound(format!(
                            "Merkle-DAG node {} referenced by span {} not found",
                            h.to_hex(),
                            sp.display_span_id()
                        )));
                    };
                    if steps.is_multiple_of(256) {
                        qctx.check()?;
                    }
                    if dag_nodes.len() >= MAX_DAG_NODES {
                        return Err(DbError::ResourceExhausted(format!(
                            "FactorizedMerkleDag node count reached safety cap {MAX_DAG_NODES}"
                        )));
                    }
                    scratch.reserve(std::mem::size_of::<(Hash256, crate::storage::merkle_dag::DagNode)>() + 64)?;
                    curr = node.parent_hash;
                    dag_nodes.insert(h, node);
                }
                dag_backed_spans.push((sp, head));
            } else if !sp.input_messages.is_empty() {
                inline_fallback_spans.push(sp);
            }
        }

        // Phase 4: Chunk resolution (full budgeted batches when `load_payloads`, or zero-payload
        // headers-only mode for structure-only operators).
        qctx.check()?;
        let mut node_chunk_hashes: HashMap<[u8; 32], Hash256> = HashMap::new();
        let mut raw_nodes: Vec<RawDagNode> = Vec::with_capacity(dag_nodes.len());
        if load_payloads {
            let mut unique_chunk_hashes: Vec<Hash256> = Vec::new();
            let mut chunk_hash_idx: HashMap<Hash256, usize> = HashMap::new();
            for node in dag_nodes.values() {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    chunk_hash_idx.entry(node.chunk_hash)
                {
                    let idx = unique_chunk_hashes.len();
                    e.insert(idx);
                    unique_chunk_hashes.push(node.chunk_hash);
                }
            }
            let mut tmp_chunks_scratch = crate::query::executor::QueryScratch::new(qctx);
            let mut parsed_chunks: Vec<(String, Vec<u8>)> =
                Vec::with_capacity(unique_chunk_hashes.len());
            let mut cursor = 0usize;
            while cursor < unique_chunk_hashes.len() {
                qctx.check()?;
                let remaining = qctx
                    .max_memory_bytes
                    .saturating_sub(qctx.used_bytes.load(std::sync::atomic::Ordering::Relaxed));
                // Adapt batch size to remaining budget so tight query budgets never read dozens
                // of full blobs into RAM before accounting them.
                let batch_len = if remaining < 4 * 1024 * 1024 {
                    1
                } else if remaining < 16 * 1024 * 1024 {
                    4
                } else {
                    16
                };
                let end = (cursor + batch_len).min(unique_chunk_hashes.len());
                let hash_batch = &unique_chunk_hashes[cursor..end];
                cursor = end;
                if hash_batch.len() == 1 {
                    let blob = merkle_handle.read_blob(hash_batch[0])?;
                    let (role, payload) = parse_merkle_chunk_role_and_payload(blob);
                    tmp_chunks_scratch.reserve(
                        std::mem::size_of::<(String, Vec<u8>)>() + role.len() + payload.len(),
                    )?;
                    parsed_chunks.push((role, payload));
                } else {
                    let blobs = merkle_handle.read_blobs_batch(hash_batch)?;
                    for blob in blobs {
                        let (role, payload) = parse_merkle_chunk_role_and_payload(blob);
                        tmp_chunks_scratch.reserve(
                            std::mem::size_of::<(String, Vec<u8>)>() + role.len() + payload.len(),
                        )?;
                        parsed_chunks.push((role, payload));
                    }
                }
            }

            for (idx, node) in dag_nodes.values().enumerate() {
                if idx.is_multiple_of(256) {
                    qctx.check()?;
                }
                let c_idx = chunk_hash_idx[&node.chunk_hash];
                let (role, payload) = &parsed_chunks[c_idx];
                scratch.reserve(
                    std::mem::size_of::<RawDagNode>() + role.len() + payload.len(),
                )?;
                raw_nodes.push(RawDagNode {
                    hash: node.node_hash.0,
                    parent_hash: node.parent_hash.map(|p| p.0),
                    role: role.clone(),
                    payload: payload.clone(),
                    token_count: Some(node.approx_tokens),
                });
            }
            drop(parsed_chunks);
            drop(tmp_chunks_scratch);
        } else {
            node_chunk_hashes.reserve(dag_nodes.len());
            for (idx, node) in dag_nodes.values().enumerate() {
                if idx.is_multiple_of(256) {
                    qctx.check()?;
                }
                scratch.reserve(
                    std::mem::size_of::<RawDagNode>()
                        + std::mem::size_of::<([u8; 32], Hash256)>(),
                )?;
                node_chunk_hashes.insert(node.node_hash.0, node.chunk_hash);
                raw_nodes.push(RawDagNode {
                    hash: node.node_hash.0,
                    parent_hash: node.parent_hash.map(|p| p.0),
                    role: String::new(),
                    payload: Vec::new(),
                    token_count: Some(node.approx_tokens),
                });
            }
        }

        let mut raw_trajectories: Vec<RawTrajectoryEndpoint> =
            Vec::with_capacity(dag_backed_spans.len());
        for (idx, (sp, head)) in dag_backed_spans.into_iter().enumerate() {
            if idx.is_multiple_of(256) {
                qctx.check()?;
            }
            let reward = resolve_span_reward(&sp, &reward_by_trace);
            let span_id = sp.display_span_id().into_owned();
            let trace_id = sp.display_trace_id().into_owned();
            let tenant_id = span_effective_tenant(&sp);
            let model = sp.model.clone();
            scratch.reserve(
                std::mem::size_of::<RawTrajectoryEndpoint>()
                    + span_id.len()
                    + trace_id.len()
                    + model.len()
                    + tenant_id.len(),
            )?;
            raw_trajectories.push(RawTrajectoryEndpoint {
                span_id,
                trace_id,
                head_hash: head.0,
                failed: sp.status == SpanStatus::Error,
                reward,
                latency_ms: sp.duration_ms(),
                cost_usd: sp.cost_usd,
                model,
                tenant_id,
            });
        }

        qctx.check()?;
        let mut dag = Self::from_raw_nodes(raw_nodes, raw_trajectories)?;

        // Append any inline-message spans that had no persisted `context_dag_head`.
        for (idx, mut sp) in inline_fallback_spans.into_iter().enumerate() {
            if idx.is_multiple_of(256) {
                qctx.check()?;
            }
            let reward = resolve_span_reward(&sp, &reward_by_trace);
            let mut parent: Option<u32> = None;
            for msg in std::mem::take(&mut sp.input_messages) {
                scratch.reserve(
                    std::mem::size_of::<DagPrefixNode>() + msg.role.len() + msg.content.len(),
                )?;
                parent = Some(dag.intern_inline_message(parent, msg)?);
            }
            if let Some(head_node) = parent {
                let span_id = sp.display_span_id().into_owned();
                let trace_id = sp.display_trace_id().into_owned();
                let tenant_id = span_effective_tenant(&sp);
                let model = sp.model.clone();
                scratch.reserve(
                    std::mem::size_of::<TrajectoryMeta>()
                        + span_id.len()
                        + trace_id.len()
                        + model.len()
                        + tenant_id.len(),
                )?;
                dag.add_trajectory_with_head(
                    head_node,
                    TrajectoryMeta {
                        span_id,
                        trace_id,
                        failed: sp.status == SpanStatus::Error,
                        reward,
                        latency_ms: sp.duration_ms(),
                        cost_usd: sp.cost_usd,
                        model,
                        tenant_id,
                    },
                )?;
            }
        }

        Ok((dag, node_chunk_hashes, merkle_handle, scratch))
    }

    /// Verify strict topological order (`parent < v`), depth consistency, and valid trajectory heads.
    pub fn validate_invariants(&self) -> Result<()> {
        for (v, node) in self.nodes.iter().enumerate() {
            match node.parent {
                Some(p) => {
                    if (p as usize) >= v {
                        return Err(DbError::Corruption(format!(
                            "topological invariant violated: node {v} has parent {p} >= {v}"
                        )));
                    }
                    let expected_depth = self.nodes[p as usize].depth.saturating_add(1);
                    if node.depth != expected_depth {
                        return Err(DbError::Corruption(format!(
                            "depth invariant violated at node {v}: got {}, expected {expected_depth}",
                            node.depth
                        )));
                    }
                }
                None => {
                    if node.depth != 1 {
                        return Err(DbError::Corruption(format!(
                            "root node {v} has invalid depth {} (expected 1)",
                            node.depth
                        )));
                    }
                }
            }
        }
        for (idx, traj) in self.trajectories.iter().enumerate() {
            if (traj.head_node as usize) >= self.nodes.len() {
                return Err(DbError::Corruption(format!(
                    "trajectory {idx} head_node {} out of bounds (V={})",
                    traj.head_node,
                    self.nodes.len()
                )));
            }
        }
        Ok(())
    }

    /// Reconstruct the root-to-head sequence of node indices for trajectory `traj_idx` iteratively.
    pub fn reconstruct_trajectory_nodes(&self, traj_idx: usize) -> Vec<u32> {
        let Some(traj) = self.trajectories.get(traj_idx) else {
            return Vec::new();
        };
        let head = traj.head_node;
        let depth = self.nodes[head as usize].depth as usize;
        let mut chain = Vec::with_capacity(depth);
        let mut curr = Some(head);
        while let Some(v) = curr {
            chain.push(v);
            curr = self.nodes[v as usize].parent;
        }
        chain.reverse();
        chain
    }

    /// Compute exact compression statistics across the DAG in `O(|V| + |S|)`.
    pub fn compression_stats(&self) -> DagCompressionStats {
        let v_len = self.nodes.len();
        let mut cum_bytes: Vec<u64> = vec![0; v_len];
        let mut unique_roots = 0usize;
        let mut unique_payload_bytes = 0u64;
        let mut max_depth = 0u32;

        for (v, node) in self.nodes.iter().enumerate() {
            let local_b = node.payload.len() as u64;
            unique_payload_bytes = unique_payload_bytes.saturating_add(local_b);
            if node.depth > max_depth {
                max_depth = node.depth;
            }
            cum_bytes[v] = match node.parent {
                Some(p) => cum_bytes[p as usize].saturating_add(local_b),
                None => {
                    unique_roots += 1;
                    local_b
                }
            };
        }

        let mut total_logical_turns = 0u64;
        let mut total_logical_payload_bytes = 0u64;
        for traj in &self.trajectories {
            let h = traj.head_node as usize;
            total_logical_turns = total_logical_turns.saturating_add(self.nodes[h].depth as u64);
            total_logical_payload_bytes = total_logical_payload_bytes.saturating_add(cum_bytes[h]);
        }

        let node_compression_ratio = if v_len > 0 {
            total_logical_turns as f64 / v_len as f64
        } else {
            1.0
        };
        let byte_compression_ratio = if unique_payload_bytes > 0 {
            total_logical_payload_bytes as f64 / unique_payload_bytes as f64
        } else {
            1.0
        };

        DagCompressionStats {
            unique_nodes: v_len,
            unique_roots,
            total_trajectories: self.trajectories.len(),
            total_logical_turns,
            unique_payload_bytes,
            total_logical_payload_bytes,
            node_compression_ratio,
            byte_compression_ratio,
            max_depth,
        }
    }

    // ============================================================================================
    // OPERATOR 1 — Homomorphic Boolean Semiring Scan (u64, |, 0)
    // ============================================================================================

    /// Evaluate up to 64 literal/substring patterns simultaneously over the entire trajectory fleet
    /// in `O(|V| + |S|)` using the Boolean OR-semiring `(u64, |, 0)`.
    ///
    /// Every unique Merkle node payload is scanned AT MOST ONCE (parallelized across CPU cores
    /// when `|V| >= 2048`), followed by a single cache-friendly top-down sweep `0..V`.
    pub fn scan_patterns_semiring(
        &self,
        patterns: &[&str],
        case_insensitive: bool,
    ) -> Result<SemiringPatternScanResult> {
        self.scan_patterns_semiring_with_threads(
            patterns,
            case_insensitive,
            default_parallel_threads(),
        )
    }

    /// Identical to [`Self::scan_patterns_semiring`] with an explicit worker thread budget
    /// (`max_threads = 1` runs strictly single-threaded).
    pub fn scan_patterns_semiring_with_threads(
        &self,
        patterns: &[&str],
        case_insensitive: bool,
        max_threads: usize,
    ) -> Result<SemiringPatternScanResult> {
        self.scan_patterns_semiring_with_threads_and_ctx(patterns, case_insensitive, max_threads, None)
    }

    /// Context-aware variant of [`Self::scan_patterns_semiring`] enforcing `qctx` memory budget,
    /// deadline, and cooperative cancellation across node evaluation, monoid sweep, and projection.
    pub fn scan_patterns_semiring_with_ctx(
        &self,
        patterns: &[&str],
        case_insensitive: bool,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<SemiringPatternScanResult> {
        self.scan_patterns_semiring_with_threads_and_ctx(
            patterns,
            case_insensitive,
            default_parallel_threads(),
            qctx,
        )
    }

    pub fn scan_patterns_semiring_with_threads_and_ctx(
        &self,
        patterns: &[&str],
        case_insensitive: bool,
        max_threads: usize,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<SemiringPatternScanResult> {
        let mut scratch = OptQueryScratch::new(qctx);
        scratch.check()?;
        if patterns.len() > MAX_PATTERN_SLOTS {
            return Err(DbError::InvalidArgument(format!(
                "scan_patterns_semiring supports at most {MAX_PATTERN_SLOTS} patterns per sweep, got {}",
                patterns.len()
            )));
        }
        let p_count = patterns.len();
        let v_len = self.nodes.len();
        let s_len = self.trajectories.len();
        if p_count == 0 || v_len == 0 {
            return Ok(SemiringPatternScanResult {
                patterns: patterns.iter().map(|s| (*s).to_string()).collect(),
                case_insensitive,
                nodes_evaluated: 0,
                trajectories_scanned: s_len,
                matched_trajectories: Vec::new(),
                per_pattern_trajectory_counts: vec![0; p_count],
                per_pattern_introducing_node_counts: vec![0; p_count],
            });
        }

        let compiled = CompiledPatternSet::new(patterns, case_insensitive);
        let work_bytes = v_len
            .checked_mul(
                std::mem::size_of::<u64>() * 2 + std::mem::size_of::<u32>(),
            )
            .ok_or_else(|| DbError::ResourceExhausted("pattern scan working buffer overflow".into()))?;
        scratch.reserve(work_bytes)?;
        let mut local_mask: Vec<u64> = vec![0; v_len];
        let workers = max_threads.max(1);

        if workers > 1 && v_len >= PARALLEL_NODE_THRESHOLD {
            let chunk_size = v_len.div_ceil(workers);
            let aborted = std::sync::atomic::AtomicBool::new(false);
            let first_err: std::sync::Mutex<Option<DbError>> = std::sync::Mutex::new(None);
            std::thread::scope(|scope| {
                let mut rem_masks = local_mask.as_mut_slice();
                let mut offset = 0usize;
                while !rem_masks.is_empty() {
                    let take = chunk_size.min(rem_masks.len());
                    let (mask_chunk, rest) = rem_masks.split_at_mut(take);
                    let node_chunk = &self.nodes[offset..offset + take];
                    let comp_ref = &compiled;
                    let aborted_ref = &aborted;
                    let err_ref = &first_err;
                    scope.spawn(move || {
                        let mut lower_buf = Vec::new();
                        for (i, (dst, node)) in
                            mask_chunk.iter_mut().zip(node_chunk.iter()).enumerate()
                        {
                            if i.is_multiple_of(128) {
                                if aborted_ref.load(std::sync::atomic::Ordering::Relaxed) {
                                    break;
                                }
                                if let Some(ctx) = qctx
                                    && let Err(e) = ctx.check()
                                {
                                    aborted_ref.store(true, std::sync::atomic::Ordering::Release);
                                    if let Ok(mut g) = err_ref.lock()
                                        && g.is_none()
                                    {
                                        *g = Some(e);
                                    }
                                    break;
                                }
                            }
                            *dst = comp_ref.eval_payload(&node.payload, &mut lower_buf);
                        }
                    });
                    rem_masks = rest;
                    offset += take;
                }
            });
            if let Some(e) = first_err.into_inner().ok().flatten() {
                return Err(e);
            }
        } else {
            let mut lower_buf = Vec::new();
            for (i, (dst, node)) in local_mask.iter_mut().zip(self.nodes.iter()).enumerate() {
                if i.is_multiple_of(128) {
                    scratch.check()?;
                }
                *dst = compiled.eval_payload(&node.payload, &mut lower_buf);
            }
        }

        // Top-down monoid sweep: cum_mask[v] = local_mask[v] | cum_mask[parent[v]]
        // Simultaneously track exact shallowest introducing node `first_intro[v]` and
        // per-pattern root-cause introduction counts in O(|V|).
        let mut cum_mask: Vec<u64> = vec![0; v_len];
        let mut first_intro: Vec<u32> = vec![u32::MAX; v_len];
        let mut per_pattern_introducing_node_counts: Vec<usize> = vec![0; p_count];

        for v in 0..v_len {
            if v.is_multiple_of(1024) {
                scratch.check()?;
            }
            let (p_cum, p_intro) = match self.nodes[v].parent {
                Some(p) => (cum_mask[p as usize], first_intro[p as usize]),
                None => (0u64, u32::MAX),
            };
            let loc = local_mask[v];
            cum_mask[v] = loc | p_cum;
            first_intro[v] = if p_intro != u32::MAX {
                p_intro
            } else if loc != 0 {
                v as u32
            } else {
                u32::MAX
            };
            let newly_introduced = loc & !p_cum;
            if newly_introduced != 0 {
                let mut bits = newly_introduced;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    per_pattern_introducing_node_counts[tz] += 1;
                    bits &= bits - 1;
                }
            }
        }

        // O(|S|) trajectory projection: O(1) lookup per trajectory endpoint.
        let mut matched_trajectories = Vec::new();
        let mut per_pattern_trajectory_counts = vec![0usize; p_count];

        for (traj_idx, traj) in self.trajectories.iter().enumerate() {
            if traj_idx.is_multiple_of(1024) {
                scratch.check()?;
            }
            let h = traj.head_node as usize;
            let mask = cum_mask[h];
            if mask != 0 {
                let intro = first_intro[h];
                let intro_node = &self.nodes[intro as usize];
                let mut bits = mask;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    per_pattern_trajectory_counts[tz] += 1;
                    bits &= bits - 1;
                }
                scratch.reserve(
                    std::mem::size_of::<PatternMatchRecord>()
                        + traj.span_id.len()
                        + traj.trace_id.len(),
                )?;
                matched_trajectories.push(PatternMatchRecord {
                    trajectory_idx: traj_idx,
                    span_id: traj.span_id.clone(),
                    trace_id: traj.trace_id.clone(),
                    head_node: traj.head_node,
                    match_mask: mask,
                    first_intro_node: intro,
                    first_intro_hash: intro_node.hash,
                    first_intro_depth: intro_node.depth,
                });
            }
        }

        Ok(SemiringPatternScanResult {
            patterns: patterns.iter().map(|s| (*s).to_string()).collect(),
            case_insensitive,
            nodes_evaluated: v_len,
            trajectories_scanned: s_len,
            matched_trajectories,
            per_pattern_trajectory_counts,
            per_pattern_introducing_node_counts,
        })
    }

    /// Scan the entire trajectory fleet for 6 built-in PII & secret classes (`ApiKey`, `Email`,
    /// `Ssn`, `CreditCard` with Luhn verification, `Jwt`, `PrivateKey`) in ONE `O(|V| + |S|)`
    /// Boolean semiring pass, reporting exact matches and exact first-introducing Merkle nodes.
    pub fn scan_pii_secrets_semiring(&self) -> Result<PiiSecretScanResult> {
        self.scan_pii_secrets_semiring_with_threads_and_ctx(default_parallel_threads(), None)
    }

    /// Context-aware variant of [`Self::scan_pii_secrets_semiring`] enforcing `qctx` memory budget,
    /// deadline, and cooperative cancellation.
    pub fn scan_pii_secrets_semiring_with_ctx(
        &self,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<PiiSecretScanResult> {
        self.scan_pii_secrets_semiring_with_threads_and_ctx(default_parallel_threads(), qctx)
    }

    /// Identical to [`Self::scan_pii_secrets_semiring`] with an explicit worker thread budget.
    pub fn scan_pii_secrets_semiring_with_threads(
        &self,
        max_threads: usize,
    ) -> Result<PiiSecretScanResult> {
        self.scan_pii_secrets_semiring_with_threads_and_ctx(max_threads, None)
    }

    pub fn scan_pii_secrets_semiring_with_threads_and_ctx(
        &self,
        max_threads: usize,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<PiiSecretScanResult> {
        let mut scratch = OptQueryScratch::new(qctx);
        scratch.check()?;
        let v_len = self.nodes.len();
        let s_len = self.trajectories.len();
        if v_len == 0 {
            return Ok(PiiSecretScanResult {
                nodes_evaluated: 0,
                trajectories_scanned: s_len,
                matched_trajectories: Vec::new(),
                per_kind_trajectory_counts: [0; PII_KIND_COUNT],
                per_kind_introducing_node_counts: [0; PII_KIND_COUNT],
            });
        }

        let work_bytes = v_len
            .checked_mul(
                std::mem::size_of::<u64>() * 2
                    + std::mem::size_of::<u32>()
                    + std::mem::size_of::<[u32; PII_KIND_COUNT]>(),
            )
            .ok_or_else(|| DbError::ResourceExhausted("PII scan working buffer overflow".into()))?;
        scratch.reserve(work_bytes)?;
        let mut local_mask: Vec<u64> = vec![0; v_len];
        let workers = max_threads.max(1);

        if workers > 1 && v_len >= PARALLEL_NODE_THRESHOLD {
            let chunk_size = v_len.div_ceil(workers);
            let aborted = std::sync::atomic::AtomicBool::new(false);
            let first_err: std::sync::Mutex<Option<DbError>> = std::sync::Mutex::new(None);
            std::thread::scope(|scope| {
                let mut rem_masks = local_mask.as_mut_slice();
                let mut offset = 0usize;
                while !rem_masks.is_empty() {
                    let take = chunk_size.min(rem_masks.len());
                    let (mask_chunk, rest) = rem_masks.split_at_mut(take);
                    let node_chunk = &self.nodes[offset..offset + take];
                    let aborted_ref = &aborted;
                    let err_ref = &first_err;
                    scope.spawn(move || {
                        for (i, (dst, node)) in
                            mask_chunk.iter_mut().zip(node_chunk.iter()).enumerate()
                        {
                            if i.is_multiple_of(128) {
                                if aborted_ref.load(std::sync::atomic::Ordering::Relaxed) {
                                    break;
                                }
                                if let Some(ctx) = qctx
                                    && let Err(e) = ctx.check()
                                {
                                    aborted_ref.store(true, std::sync::atomic::Ordering::Release);
                                    if let Ok(mut g) = err_ref.lock()
                                        && g.is_none()
                                    {
                                        *g = Some(e);
                                    }
                                    break;
                                }
                            }
                            *dst = detect_pii_secrets(&node.payload);
                        }
                    });
                    rem_masks = rest;
                    offset += take;
                }
            });
            if let Some(e) = first_err.into_inner().ok().flatten() {
                return Err(e);
            }
        } else {
            for (i, (dst, node)) in local_mask.iter_mut().zip(self.nodes.iter()).enumerate() {
                if i.is_multiple_of(128) {
                    scratch.check()?;
                }
                *dst = detect_pii_secrets(&node.payload);
            }
        }

        // Single linear top-down sweep 0..V computing cumulative PII mask, shallowest overall
        // introducing node, and exact per-kind first-introducing node in O(|V|).
        let mut cum_mask: Vec<u64> = vec![0; v_len];
        let mut first_any_intro: Vec<u32> = vec![u32::MAX; v_len];
        let mut first_kind_intro: Vec<[u32; PII_KIND_COUNT]> =
            vec![[u32::MAX; PII_KIND_COUNT]; v_len];
        let mut per_kind_introducing_node_counts = [0usize; PII_KIND_COUNT];

        for v in 0..v_len {
            if v.is_multiple_of(1024) {
                scratch.check()?;
            }
            let loc = local_mask[v];
            let (p_cum, p_any, mut kind_intro) = match self.nodes[v].parent {
                Some(p) => (
                    cum_mask[p as usize],
                    first_any_intro[p as usize],
                    first_kind_intro[p as usize],
                ),
                None => (0u64, u32::MAX, [u32::MAX; PII_KIND_COUNT]),
            };

            cum_mask[v] = loc | p_cum;
            first_any_intro[v] = if p_any != u32::MAX {
                p_any
            } else if loc != 0 {
                v as u32
            } else {
                u32::MAX
            };

            let newly_introduced = loc & !p_cum;
            if newly_introduced != 0 {
                let mut bits = newly_introduced;
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    if tz < PII_KIND_COUNT {
                        kind_intro[tz] = v as u32;
                        per_kind_introducing_node_counts[tz] += 1;
                    }
                    bits &= bits - 1;
                }
            }
            first_kind_intro[v] = kind_intro;
        }

        let mut matched_trajectories = Vec::new();
        let mut per_kind_trajectory_counts = [0usize; PII_KIND_COUNT];

        for (traj_idx, traj) in self.trajectories.iter().enumerate() {
            if traj_idx.is_multiple_of(1024) {
                scratch.check()?;
            }
            let h = traj.head_node as usize;
            let mask = cum_mask[h];
            if mask != 0 {
                let intro = first_any_intro[h];
                let intro_node = &self.nodes[intro as usize];
                let kind_arr = first_kind_intro[h];
                let mut per_kind_intro = [None; PII_KIND_COUNT];
                for k in 0..PII_KIND_COUNT {
                    if (mask & (1u64 << k)) != 0 {
                        per_kind_trajectory_counts[k] += 1;
                        if kind_arr[k] != u32::MAX {
                            per_kind_intro[k] = Some(kind_arr[k]);
                        }
                    }
                }
                scratch.reserve(
                    std::mem::size_of::<PiiMatchRecord>()
                        + traj.span_id.len()
                        + traj.trace_id.len(),
                )?;
                matched_trajectories.push(PiiMatchRecord {
                    trajectory_idx: traj_idx,
                    span_id: traj.span_id.clone(),
                    trace_id: traj.trace_id.clone(),
                    head_node: traj.head_node,
                    pii_mask: mask,
                    first_intro_node: intro,
                    first_intro_hash: intro_node.hash,
                    first_intro_depth: intro_node.depth,
                    first_intro_by_kind: per_kind_intro,
                });
            }
        }

        Ok(PiiSecretScanResult {
            nodes_evaluated: v_len,
            trajectories_scanned: s_len,
            matched_trajectories,
            per_kind_trajectory_counts,
            per_kind_introducing_node_counts,
        })
    }

    // ============================================================================================
    // OPERATOR 2 — Homomorphic Exact Full-History BM25 Search
    // ============================================================================================

    /// Execute mathematically exact Robertson-Walker BM25 (`k1 = 1.2, b = 0.75`) over full
    /// multi-turn trajectory histories in `O(|V| * m + |S| * m)`, achieving `< 1e-9` score
    /// parity against full flat-document BM25 while tokenizing each unique Merkle node ONCE.
    pub fn search_bm25_factorized(&self, query: &str, top_k: usize) -> Result<FactorizedBm25Result> {
        self.search_bm25_factorized_with_ctx(query, top_k, None)
    }

    /// Context-aware variant of [`Self::search_bm25_factorized`] enforcing `qctx` memory budget,
    /// deadline, and cooperative cancellation.
    pub fn search_bm25_factorized_with_ctx(
        &self,
        query: &str,
        top_k: usize,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<FactorizedBm25Result> {
        let cfg = Bm25Config {
            top_k,
            ..Bm25Config::default()
        };
        self.search_bm25_factorized_with_config_and_ctx(
            query,
            &cfg,
            default_parallel_threads(),
            qctx,
        )
    }

    /// Execute exact factorized BM25 with explicit hyperparameters and thread budget.
    pub fn search_bm25_factorized_with_config(
        &self,
        query: &str,
        config: &Bm25Config,
        max_threads: usize,
    ) -> Result<FactorizedBm25Result> {
        self.search_bm25_factorized_with_config_and_ctx(query, config, max_threads, None)
    }

    /// Context-aware variant of [`Self::search_bm25_factorized_with_config`] charging the `tf_flat`
    /// matrix and working buffers against `qctx` before allocation and checking `qctx` periodically.
    pub fn search_bm25_factorized_with_config_and_ctx(
        &self,
        query: &str,
        config: &Bm25Config,
        max_threads: usize,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<FactorizedBm25Result> {
        let mut scratch = OptQueryScratch::new(qctx);
        scratch.check()?;
        if !config.k1.is_finite() || config.k1 < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "BM25 k1 must be finite and >= 0.0, got {}",
                config.k1
            )));
        }
        if !config.b.is_finite() || !(0.0..=1.0).contains(&config.b) {
            return Err(DbError::InvalidArgument(format!(
                "BM25 b must be finite and in [0.0, 1.0], got {}",
                config.b
            )));
        }

        let query_terms = parse_bm25_query_terms(query);
        if query_terms.len() > MAX_BM25_QUERY_TERMS {
            return Err(DbError::InvalidArgument(format!(
                "BM25 query has {} unique terms, exceeding cap {MAX_BM25_QUERY_TERMS}",
                query_terms.len()
            )));
        }

        let m = query_terms.len();
        let v_len = self.nodes.len();
        let s_len = self.trajectories.len();

        if m == 0 || v_len == 0 || s_len == 0 {
            return Ok(FactorizedBm25Result {
                query_terms,
                doc_frequencies: vec![0; m],
                idf_weights: vec![0.0; m],
                avg_doc_len: 0.0,
                total_trajectories: s_len,
                matched_trajectories: 0,
                nodes_evaluated: 0,
                hits: Vec::new(),
            });
        }

        let total_tf_cells = v_len.checked_mul(m).ok_or_else(|| {
            DbError::ResourceExhausted("BM25 cumulative term-frequency matrix overflow".into())
        })?;
        let tf_bytes = total_tf_cells
            .checked_mul(std::mem::size_of::<u32>())
            .ok_or_else(|| {
                DbError::ResourceExhausted("BM25 cumulative term-frequency matrix overflow".into())
            })?;
        let len_bytes = v_len
            .checked_mul(std::mem::size_of::<u64>())
            .ok_or_else(|| DbError::ResourceExhausted("BM25 document length buffer overflow".into()))?;
        scratch.reserve(tf_bytes.saturating_add(len_bytes))?;
        let mut tf_flat: Vec<u32> = vec![0; total_tf_cells];
        let mut cum_len: Vec<u64> = vec![0; v_len];

        let matcher = CompiledBm25Query::new(&query_terms);
        let workers = max_threads.max(1);

        // Phase 1: Tokenize & count query TFs ONCE per unique Merkle node `v`.
        if workers > 1 && v_len >= PARALLEL_NODE_THRESHOLD {
            let chunk_size = v_len.div_ceil(workers);
            let aborted = std::sync::atomic::AtomicBool::new(false);
            let first_err: std::sync::Mutex<Option<DbError>> = std::sync::Mutex::new(None);
            std::thread::scope(|scope| {
                let mut rem_tf = tf_flat.as_mut_slice();
                let mut rem_len = cum_len.as_mut_slice();
                let mut offset = 0usize;
                while !rem_len.is_empty() {
                    let take = chunk_size.min(rem_len.len());
                    let (len_chunk, next_len) = rem_len.split_at_mut(take);
                    let (tf_chunk, next_tf) = rem_tf.split_at_mut(take * m);
                    let node_chunk = &self.nodes[offset..offset + take];
                    let matcher_ref = &matcher;
                    let aborted_ref = &aborted;
                    let err_ref = &first_err;
                    scope.spawn(move || {
                        for (i, node) in node_chunk.iter().enumerate() {
                            if i.is_multiple_of(128) {
                                if aborted_ref.load(std::sync::atomic::Ordering::Relaxed) {
                                    break;
                                }
                                if let Some(ctx) = qctx
                                    && let Err(e) = ctx.check()
                                {
                                    aborted_ref.store(true, std::sync::atomic::Ordering::Release);
                                    if let Ok(mut g) = err_ref.lock()
                                        && g.is_none()
                                    {
                                        *g = Some(e);
                                    }
                                    break;
                                }
                            }
                            let tf_row = &mut tf_chunk[i * m..(i + 1) * m];
                            len_chunk[i] = matcher_ref.eval_payload(&node.payload, tf_row);
                        }
                    });
                    rem_len = next_len;
                    rem_tf = next_tf;
                    offset += take;
                }
            });
            if let Some(e) = first_err.into_inner().ok().flatten() {
                return Err(e);
            }
        } else {
            for (v, node) in self.nodes.iter().enumerate() {
                if v.is_multiple_of(128) {
                    scratch.check()?;
                }
                let tf_row = &mut tf_flat[v * m..(v + 1) * m];
                cum_len[v] = matcher.eval_payload(&node.payload, tf_row);
            }
        }

        // Phase 2: In-place top-down additive monoid sweep `0..V`.
        // Since `parent < v`, `tf_flat[p*m..(p+1)*m]` and `cum_len[p]` are finalized before `v`.
        for v in 0..v_len {
            if v.is_multiple_of(1024) {
                scratch.check()?;
            }
            if let Some(p) = self.nodes[v].parent {
                let p = p as usize;
                cum_len[v] = cum_len[v].saturating_add(cum_len[p]);
                let (left, right) = tf_flat.split_at_mut(v * m);
                let parent_row = &left[p * m..(p + 1) * m];
                let curr_row = &mut right[..m];
                for (dst, &src) in curr_row.iter_mut().zip(parent_row.iter()) {
                    *dst = dst.saturating_add(src);
                }
            }
        }

        // Phase 3: Exact corpus-wide `df[t]` and `avgdl` in `O(|S| * m)` without touching payloads.
        let mut df: Vec<u64> = vec![0; m];
        let mut total_doc_len: u128 = 0;
        for (i, traj) in self.trajectories.iter().enumerate() {
            if i.is_multiple_of(1024) {
                scratch.check()?;
            }
            let h = traj.head_node as usize;
            total_doc_len += cum_len[h] as u128;
            let row = &tf_flat[h * m..(h + 1) * m];
            for (d, &tf) in df.iter_mut().zip(row.iter()) {
                if tf > 0 {
                    *d += 1;
                }
            }
        }

        let n_f = s_len as f64;
        let avgdl = ((total_doc_len as f64) / n_f).max(1.0);
        let idf: Vec<f64> = df
            .iter()
            .map(|&d| {
                let df_f = d as f64;
                (((n_f - df_f + 0.5) / (df_f + 0.5)) + 1.0).ln()
            })
            .collect();

        // Phase 4: Exact Robertson-Walker BM25 scoring over every trajectory + Top-K selection.
        let k1 = config.k1;
        let b = config.b;
        let k1_plus_1 = k1 + 1.0;
        let one_minus_b = 1.0 - b;

        let mut candidates: Vec<(usize, f64)> = Vec::new();
        for (traj_idx, traj) in self.trajectories.iter().enumerate() {
            if traj_idx.is_multiple_of(1024) {
                scratch.check()?;
            }
            let h = traj.head_node as usize;
            let row = &tf_flat[h * m..(h + 1) * m];
            let dl = cum_len[h] as f64;
            let norm = k1 * (one_minus_b + b * (dl / avgdl));
            let mut score = 0.0f64;
            let mut any_match = false;
            for t in 0..m {
                let tf = row[t];
                if tf > 0 {
                    any_match = true;
                    let tf_f = tf as f64;
                    score += idf[t] * (tf_f * k1_plus_1) / (tf_f + norm);
                }
            }
            if any_match && score > 0.0 {
                scratch.reserve(std::mem::size_of::<(usize, f64)>())?;
                candidates.push((traj_idx, score));
            }
        }

        let matched_trajectories = candidates.len();
        let cmp_hit = |a: &(usize, f64), b: &(usize, f64)| -> Ordering {
            // Enumeration order can change on a fresh DAG build. Use stable
            // identity for ties during both top-k selection and final sorting.
            b.1.total_cmp(&a.1).then_with(|| {
                let left = &self.trajectories[a.0];
                let right = &self.trajectories[b.0];
                left.tenant_id
                    .cmp(&right.tenant_id)
                    .then_with(|| left.trace_id.cmp(&right.trace_id))
                    .then_with(|| left.span_id.cmp(&right.span_id))
                    .then_with(|| a.0.cmp(&b.0))
            })
        };

        let k = config.top_k.min(candidates.len());
        if k > 0 && k < candidates.len() {
            candidates.select_nth_unstable_by(k - 1, cmp_hit);
            candidates.truncate(k);
        } else if k == 0 {
            candidates.clear();
        }
        candidates.sort_by(cmp_hit);

        let hits = candidates
            .into_iter()
            .map(|(traj_idx, score)| {
                let traj = &self.trajectories[traj_idx];
                let h = traj.head_node as usize;
                Bm25TrajectoryHit {
                    trajectory_idx: traj_idx,
                    span_id: traj.span_id.clone(),
                    trace_id: traj.trace_id.clone(),
                    head_node: traj.head_node,
                    score,
                    doc_len: cum_len[h],
                    term_frequencies: tf_flat[h * m..(h + 1) * m].to_vec(),
                }
            })
            .collect();

        Ok(FactorizedBm25Result {
            query_terms,
            doc_frequencies: df,
            idf_weights: idf,
            avg_doc_len: avgdl,
            total_trajectories: s_len,
            matched_trajectories,
            nodes_evaluated: v_len,
            hits,
        })
    }

    // ============================================================================================
    // OPERATOR 3 — Exact O(|V|) Causal Failure-Fork Discovery
    // ============================================================================================

    /// Discover the exact prompt/tool/reasoning fork turns responsible for agent fleet failures in
    /// ONE bottom-up reverse sweep `(0..V).rev()` with zero recursion and zero LLM calls.
    pub fn discover_causal_failure_forks(
        &self,
        config: &CausalForkConfig,
    ) -> Result<CausalForkDiscoveryResult> {
        self.discover_causal_failure_forks_with_ctx(config, None)
    }

    /// Context-aware variant of [`Self::discover_causal_failure_forks`] accounting working buffers
    /// in `QueryScratch` and checking `qctx` periodically.
    pub fn discover_causal_failure_forks_with_ctx(
        &self,
        config: &CausalForkConfig,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<CausalForkDiscoveryResult> {
        let mut scratch = OptQueryScratch::new(qctx);
        scratch.check()?;
        let v_len = self.nodes.len();
        let s_len = self.trajectories.len();
        if v_len == 0 || s_len == 0 {
            return Ok(CausalForkDiscoveryResult {
                nodes_analyzed: v_len,
                trajectories_analyzed: s_len,
                total_failed_trajectories: 0,
                baseline_fleet_fail_rate: 0.0,
                candidate_forks_evaluated: 0,
                findings: Vec::new(),
            });
        }

        let work_bytes = v_len
            .checked_mul(
                std::mem::size_of::<u64>() * 4
                    + std::mem::size_of::<f64>() * 4
                    + std::mem::size_of::<u32>(),
            )
            .ok_or_else(|| DbError::ResourceExhausted("causal fork working buffer overflow".into()))?;
        scratch.reserve(work_bytes)?;
        let mut sub_total: Vec<u64> = vec![0; v_len];
        let mut sub_failed: Vec<u64> = vec![0; v_len];
        let mut sub_reward_sum: Vec<f64> = vec![0.0; v_len];
        let mut sub_cost_sum: Vec<f64> = vec![0.0; v_len];
        let mut sub_latency_sum: Vec<f64> = vec![0.0; v_len];
        let mut active_children: Vec<u32> = vec![0; v_len];

        let mut total_failed_fleet = 0u64;
        for (i, traj) in self.trajectories.iter().enumerate() {
            if i.is_multiple_of(1024) {
                scratch.check()?;
            }
            let h = traj.head_node as usize;
            sub_total[h] += 1;
            if traj.failed {
                sub_failed[h] += 1;
                total_failed_fleet += 1;
            }
            sub_reward_sum[h] += sanitize_finite(traj.reward);
            sub_cost_sum[h] += sanitize_finite(traj.cost_usd).max(0.0);
            sub_latency_sum[h] += sanitize_finite(traj.latency_ms).max(0.0);
        }

        // Single reverse sweep `(0..V).rev()`: exact subtree accumulation in `O(|V|)`.
        for v in (0..v_len).rev() {
            if v.is_multiple_of(1024) {
                scratch.check()?;
            }
            if sub_total[v] == 0 {
                continue;
            }
            if let Some(p) = self.nodes[v].parent {
                let p = p as usize;
                sub_total[p] += sub_total[v];
                sub_failed[p] += sub_failed[v];
                sub_reward_sum[p] += sub_reward_sum[v];
                sub_cost_sum[p] += sub_cost_sum[v];
                sub_latency_sum[p] += sub_latency_sum[v];
                active_children[p] = active_children[p].saturating_add(1);
            }
        }

        // Exact multi-way fork mutual information `I(child_branch; failed | parent = p)` in bits
        // accumulated in ONE O(|V|) pass over edges `p -> c` (including any early terminations at p).
        let mut fork_mi_bits: Vec<f64> = vec![0.0; v_len];
        let mut child_total_sum: Vec<u64> = vec![0; v_len];
        let mut child_failed_sum: Vec<u64> = vec![0; v_len];

        for c in 0..v_len {
            if c.is_multiple_of(1024) {
                scratch.check()?;
            }
            let nc = sub_total[c];
            if nc == 0 {
                continue;
            }
            let Some(p_u32) = self.nodes[c].parent else {
                continue;
            };
            let p = p_u32 as usize;
            let np = sub_total[p];
            let fp = sub_failed[p];
            let sp = np - fp;
            child_total_sum[p] += nc;
            child_failed_sum[p] += sub_failed[c];
            if np == 0 || fp == 0 || sp == 0 {
                continue;
            }
            let fc = sub_failed[c];
            let sc = nc - fc;
            fork_mi_bits[p] += mi_cell_bits(fc, nc, fp, np) + mi_cell_bits(sc, nc, sp, np);
        }
        // Account for trajectories terminating directly at `p` (as an implicit terminal branch).
        for p in 0..v_len {
            if p.is_multiple_of(1024) {
                scratch.check()?;
            }
            let np = sub_total[p];
            if np > child_total_sum[p] {
                let n_term = np - child_total_sum[p];
                let f_term = sub_failed[p] - child_failed_sum[p];
                let s_term = n_term - f_term;
                let fp = sub_failed[p];
                let sp = np - fp;
                if fp > 0 && sp > 0 {
                    fork_mi_bits[p] +=
                        mi_cell_bits(f_term, n_term, fp, np) + mi_cell_bits(s_term, n_term, sp, np);
                }
            }
        }

        let min_support = config.min_support.max(1);
        let mut candidate_forks_evaluated = 0usize;
        let mut findings: Vec<CausalForkFinding> = Vec::new();

        for c in 0..v_len {
            if c.is_multiple_of(1024) {
                scratch.check()?;
            }
            let nc = sub_total[c];
            if nc < min_support {
                continue;
            }
            let Some(p_u32) = self.nodes[c].parent else {
                continue;
            };
            let p = p_u32 as usize;
            let np = sub_total[p];
            if np <= nc {
                continue;
            }
            if config.require_multi_child_fork && active_children[p] < 2 {
                continue;
            }

            candidate_forks_evaluated += 1;

            let fp = sub_failed[p];
            let sp = np - fp;
            let fc = sub_failed[c];
            let sc = nc - fc;
            let no = np - nc;
            let fo = fp - fc;
            let so = sp - sc;

            let parent_fail_rate = (fp as f64) / (np as f64);
            let child_fail_rate = (fc as f64) / (nc as f64);
            let failure_rate_lift = child_fail_rate - parent_fail_rate;

            if config.only_positive_lift && failure_rate_lift <= 0.0 {
                continue;
            }
            if failure_rate_lift < config.min_failure_lift {
                continue;
            }

            let relative_risk = child_fail_rate / parent_fail_rate.max(1e-9);

            // Exact binary branch MI `I(1[branch == c]; failed | parent = p)` in bits.
            let mi_bits = (mi_cell_bits(fc, nc, fp, np)
                + mi_cell_bits(sc, nc, sp, np)
                + mi_cell_bits(fo, no, fp, np)
                + mi_cell_bits(so, no, sp, np))
            .max(0.0);

            // Exact Pearson Chi-Squared (1 df) over 2x2 contingency table conditioned on parent p.
            let chi2 = if nc > 0 && no > 0 && fp > 0 && sp > 0 {
                let det = (fc as f64) * (so as f64) - (sc as f64) * (fo as f64);
                let num = (np as f64) * det * det;
                let den = (nc as f64) * (no as f64) * (fp as f64) * (sp as f64);
                sanitize_finite(num / den).max(0.0)
            } else {
                0.0
            };

            if chi2 < config.min_chi2 {
                continue;
            }

            // Exact G-test (likelihood-ratio statistic, 1 df): G = 2 * N_p * ln(2) * I_bits.
            let g_statistic = sanitize_finite(2.0 * (np as f64) * std::f64::consts::LN_2 * mi_bits);

            let parent_avg_reward = sub_reward_sum[p] / (np as f64);
            let child_avg_reward = sub_reward_sum[c] / (nc as f64);
            let reward_delta = child_avg_reward - parent_avg_reward;
            let avg_cost = sub_cost_sum[c] / (nc as f64);
            let wasted_cost_usd = sanitize_finite((fc as f64) * avg_cost);
            let avg_latency_ms = sanitize_finite(sub_latency_sum[c] / (nc as f64));

            let child_node = &self.nodes[c];
            let parent_node = &self.nodes[p];
            let preview = preview_utf8_bytes(&child_node.payload, config.preview_max_bytes);
            scratch.reserve(
                std::mem::size_of::<CausalForkFinding>()
                    + child_node.role.len()
                    + preview.len(),
            )?;
            findings.push(CausalForkFinding {
                parent_node: p_u32,
                parent_hash: parent_node.hash,
                child_node: c as u32,
                child_hash: child_node.hash,
                fork_depth: child_node.depth,
                child_role: child_node.role.clone(),
                payload_preview: preview,
                parent_total: np,
                parent_failed: fp,
                parent_fail_rate,
                child_total: nc,
                child_failed: fc,
                child_fail_rate,
                failure_rate_lift,
                relative_risk,
                mutual_information_bits: mi_bits,
                fork_mutual_information_bits: fork_mi_bits[p].max(0.0),
                chi2,
                g_statistic,
                parent_avg_reward,
                child_avg_reward,
                reward_delta,
                avg_latency_ms,
                wasted_cost_usd,
            });
        }

        let cmp_finding = |a: &CausalForkFinding, b: &CausalForkFinding| -> Ordering {
            b.chi2
                .total_cmp(&a.chi2)
                .then_with(|| b.mutual_information_bits.total_cmp(&a.mutual_information_bits))
                .then_with(|| b.failure_rate_lift.total_cmp(&a.failure_rate_lift))
                .then_with(|| b.wasted_cost_usd.total_cmp(&a.wasted_cost_usd))
                .then_with(|| a.child_node.cmp(&b.child_node))
        };

        let k = config.top_k.min(findings.len());
        if k > 0 && k < findings.len() {
            findings.select_nth_unstable_by(k - 1, cmp_finding);
            findings.truncate(k);
        } else if k == 0 {
            findings.clear();
        }
        findings.sort_by(cmp_finding);

        let baseline_fleet_fail_rate = (total_failed_fleet as f64) / (s_len as f64);
        Ok(CausalForkDiscoveryResult {
            nodes_analyzed: v_len,
            trajectories_analyzed: s_len,
            total_failed_trajectories: total_failed_fleet,
            baseline_fleet_fail_rate,
            candidate_forks_evaluated,
            findings,
        })
    }

    // ============================================================================================
    // OPERATOR 4 — Counterfactual KV-Cache Refactor & R-Replica GPU Prefix-Affinity Router
    // ============================================================================================

    /// Simulate baseline vs counterfactual KV-cache efficiency (e.g., normalizing dynamic
    /// timestamps/UUIDs in system prompts and/or bounding context turns) AND compute an optimal
    /// load-balanced `R`-replica GPU prefix-affinity routing plan in `O(|V| log |V| + |S|)`.
    pub fn simulate_kv_counterfactual_and_routing(
        &self,
        config: &KvCounterfactualConfig,
    ) -> Result<KvCounterfactualRoutingResult> {
        self.simulate_kv_counterfactual_and_routing_with_ctx(config, None)
    }

    /// Context-aware variant of [`Self::simulate_kv_counterfactual_and_routing`] charging working
    /// arrays, counterfactual maps, and replica bitsets against `qctx` and checking `qctx` periodically.
    pub fn simulate_kv_counterfactual_and_routing_with_ctx(
        &self,
        config: &KvCounterfactualConfig,
        qctx: Option<&crate::query::executor::QueryExecutionContext>,
    ) -> Result<KvCounterfactualRoutingResult> {
        let mut scratch = OptQueryScratch::new(qctx);
        scratch.check()?;
        if !config.input_usd_per_1m.is_finite() || config.input_usd_per_1m < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "input_usd_per_1m must be finite and >= 0.0, got {}",
                config.input_usd_per_1m
            )));
        }
        if !config.cached_input_usd_per_1m.is_finite() || config.cached_input_usd_per_1m < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "cached_input_usd_per_1m must be finite and >= 0.0, got {}",
                config.cached_input_usd_per_1m
            )));
        }
        if config.num_gpu_replicas == 0 || config.num_gpu_replicas > MAX_GPU_REPLICAS {
            return Err(DbError::InvalidArgument(format!(
                "num_gpu_replicas must be in 1..={MAX_GPU_REPLICAS}, got {}",
                config.num_gpu_replicas
            )));
        }
        if !config.max_load_imbalance.is_finite() || config.max_load_imbalance < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "max_load_imbalance must be finite and >= 0.0, got {}",
                config.max_load_imbalance
            )));
        }
        if !config.monthly_scale_factor.is_finite() || config.monthly_scale_factor < 0.0 {
            return Err(DbError::InvalidArgument(format!(
                "monthly_scale_factor must be finite and >= 0.0, got {}",
                config.monthly_scale_factor
            )));
        }
        if config.max_context_turns == Some(0) {
            return Err(DbError::InvalidArgument(
                "max_context_turns must be >= 1 when specified".into(),
            ));
        }

        let v_len = self.nodes.len();
        let s_len = self.trajectories.len();
        if v_len == 0 || s_len == 0 {
            let empty_sim = KvSimulationMetrics::default();
            let empty_routing = ReplicaRoutingMetrics::empty(config.num_gpu_replicas);
            return Ok(KvCounterfactualRoutingResult {
                baseline: empty_sim.clone(),
                counterfactual: empty_sim,
                counterfactual_collapsed_nodes: 0,
                counterfactual_snapshot_savings_usd: 0.0,
                monthly_counterfactual_savings_usd: 0.0,
                routing: empty_routing,
                monthly_combined_savings_usd: 0.0,
            });
        }

        let base_bytes = v_len
            .checked_mul(std::mem::size_of::<CompactDagNode>())
            .and_then(|n| n.checked_add(s_len.saturating_mul(std::mem::size_of::<u32>())))
            .ok_or_else(|| DbError::ResourceExhausted("KV simulation buffer overflow".into()))?;
        scratch.reserve(base_bytes)?;

        // 1. Baseline lightweight DAG view & exact KV simulation.
        let baseline_nodes: Vec<CompactDagNode> = self
            .nodes
            .iter()
            .map(|n| CompactDagNode {
                hash: n.hash,
                parent: n.parent,
                depth: n.depth,
                token_count: n.token_count,
            })
            .collect();
        let baseline_heads: Vec<u32> = self.trajectories.iter().map(|t| t.head_node).collect();
        let baseline = simulate_single_cache_kv(&baseline_nodes, &baseline_heads, config, qctx)?;

        // 2. Counterfactual O(|V|) top-down DAG transformation (strip dynamic root prefix + max turns).
        let (cf_nodes, cf_heads) = if !config.strip_dynamic_root_prefix
            && config.max_context_turns.is_none()
        {
            scratch.reserve(base_bytes)?;
            (baseline_nodes.clone(), baseline_heads.clone())
        } else {
            build_counterfactual_compact_dag(
                &self.nodes,
                &baseline_heads,
                config.strip_dynamic_root_prefix,
                config.max_context_turns,
                qctx,
            )?
        };

        let counterfactual = simulate_single_cache_kv(&cf_nodes, &cf_heads, config, qctx)?;
        let counterfactual_collapsed_nodes = baseline
            .unique_nodes
            .saturating_sub(counterfactual.unique_nodes);
        let counterfactual_snapshot_savings_usd =
            sanitize_finite(baseline.total_cost_usd - counterfactual.total_cost_usd);
        let monthly_counterfactual_savings_usd =
            sanitize_finite(counterfactual_snapshot_savings_usd * config.monthly_scale_factor);

        // 3. Optimal R-Replica GPU Prefix-Affinity Router on the active counterfactual DAG.
        let routing = simulate_r_replica_routing(&cf_nodes, &cf_heads, config, qctx)?;

        // Baseline random-routed cost (if we had NOT refactored prefixes AND used random routing).
        let baseline_random_cost = if !config.strip_dynamic_root_prefix
            && config.max_context_turns.is_none()
        {
            routing.random_routing_cost_usd
        } else {
            simulate_random_routing_cost_only(&baseline_nodes, &baseline_heads, config, qctx)?
        };
        let monthly_combined_savings_usd = sanitize_finite(
            (baseline_random_cost - routing.merkle_routing_cost_usd) * config.monthly_scale_factor,
        );

        Ok(KvCounterfactualRoutingResult {
            baseline,
            counterfactual,
            counterfactual_collapsed_nodes,
            counterfactual_snapshot_savings_usd,
            monthly_counterfactual_savings_usd,
            routing,
            monthly_combined_savings_usd,
        })
    }
}

/// Optional wrapper around [`crate::query::executor::QueryScratch`] for compute kernels that
/// support both standalone (`qctx = None`) and query-budgeted (`qctx = Some(...)`) execution.
struct OptQueryScratch<'a> {
    qctx: Option<&'a crate::query::executor::QueryExecutionContext>,
    scratch: Option<crate::query::executor::QueryScratch<'a>>,
}

impl<'a> OptQueryScratch<'a> {
    fn new(qctx: Option<&'a crate::query::executor::QueryExecutionContext>) -> Self {
        Self {
            qctx,
            scratch: qctx.map(crate::query::executor::QueryScratch::new),
        }
    }

    #[inline]
    fn check(&self) -> Result<()> {
        if let Some(ctx) = self.qctx {
            ctx.check()?;
        }
        Ok(())
    }

    #[inline]
    fn reserve(&mut self, bytes: usize) -> Result<()> {
        if let Some(ref mut s) = self.scratch {
            s.reserve(bytes)?;
        }
        Ok(())
    }
}

// ================================================================================================
// Operator 1 Types & Pure-Rust Pattern / PII-Secret Scanners
// ================================================================================================

/// Built-in PII & secret detector classes packed into bits `0..6` of a `u64` semiring bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PiiSecretKind {
    ApiKey = 0,
    Email = 1,
    Ssn = 2,
    CreditCard = 3,
    Jwt = 4,
    PrivateKey = 5,
}

pub const PII_KIND_COUNT: usize = 6;
const ALL_PII_MASK: u64 = (1u64 << PII_KIND_COUNT) - 1;

impl PiiSecretKind {
    pub const ALL: [PiiSecretKind; PII_KIND_COUNT] = [
        PiiSecretKind::ApiKey,
        PiiSecretKind::Email,
        PiiSecretKind::Ssn,
        PiiSecretKind::CreditCard,
        PiiSecretKind::Jwt,
        PiiSecretKind::PrivateKey,
    ];

    #[inline]
    pub const fn bit_index(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn bit_mask(self) -> u64 {
        1u64 << (self as u8)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            PiiSecretKind::ApiKey => "api_key",
            PiiSecretKind::Email => "email",
            PiiSecretKind::Ssn => "ssn",
            PiiSecretKind::CreditCard => "credit_card",
            PiiSecretKind::Jwt => "jwt",
            PiiSecretKind::PrivateKey => "private_key",
        }
    }
}

/// One matched trajectory from [`FactorizedMerkleDag::scan_patterns_semiring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatternMatchRecord {
    pub trajectory_idx: usize,
    pub span_id: String,
    pub trace_id: String,
    pub head_node: u32,
    pub match_mask: u64,
    pub first_intro_node: u32,
    pub first_intro_hash: [u8; 32],
    pub first_intro_depth: u32,
}

impl PatternMatchRecord {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "trajectory_idx".into(),
            JsonValue::Int(self.trajectory_idx as i64),
        );
        m.insert("span_id".into(), JsonValue::String(self.span_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("head_node".into(), JsonValue::Int(self.head_node as i64));
        m.insert("match_mask".into(), JsonValue::Int(self.match_mask as i64));
        m.insert(
            "first_intro_node".into(),
            JsonValue::Int(self.first_intro_node as i64),
        );
        m.insert(
            "first_intro_hash".into(),
            JsonValue::String(hex_encode(&self.first_intro_hash)),
        );
        m.insert(
            "first_intro_depth".into(),
            JsonValue::Int(self.first_intro_depth as i64),
        );
        JsonValue::Object(m)
    }
}

/// Result of [`FactorizedMerkleDag::scan_patterns_semiring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemiringPatternScanResult {
    pub patterns: Vec<String>,
    pub case_insensitive: bool,
    pub nodes_evaluated: usize,
    pub trajectories_scanned: usize,
    pub matched_trajectories: Vec<PatternMatchRecord>,
    pub per_pattern_trajectory_counts: Vec<usize>,
    pub per_pattern_introducing_node_counts: Vec<usize>,
}

impl SemiringPatternScanResult {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "patterns".into(),
            JsonValue::Array(
                self.patterns
                    .iter()
                    .map(|p| JsonValue::String(p.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "case_insensitive".into(),
            JsonValue::Bool(self.case_insensitive),
        );
        m.insert(
            "nodes_evaluated".into(),
            JsonValue::Int(self.nodes_evaluated as i64),
        );
        m.insert(
            "trajectories_scanned".into(),
            JsonValue::Int(self.trajectories_scanned as i64),
        );
        m.insert(
            "matched_count".into(),
            JsonValue::Int(self.matched_trajectories.len() as i64),
        );
        m.insert(
            "per_pattern_trajectory_counts".into(),
            JsonValue::Array(
                self.per_pattern_trajectory_counts
                    .iter()
                    .map(|&c| JsonValue::Int(c as i64))
                    .collect(),
            ),
        );
        m.insert(
            "per_pattern_introducing_node_counts".into(),
            JsonValue::Array(
                self.per_pattern_introducing_node_counts
                    .iter()
                    .map(|&c| JsonValue::Int(c as i64))
                    .collect(),
            ),
        );
        m.insert(
            "matched_trajectories".into(),
            JsonValue::Array(
                self.matched_trajectories
                    .iter()
                    .map(PatternMatchRecord::to_json)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// One matched trajectory from [`FactorizedMerkleDag::scan_pii_secrets_semiring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiMatchRecord {
    pub trajectory_idx: usize,
    pub span_id: String,
    pub trace_id: String,
    pub head_node: u32,
    pub pii_mask: u64,
    pub first_intro_node: u32,
    pub first_intro_hash: [u8; 32],
    pub first_intro_depth: u32,
    pub first_intro_by_kind: [Option<u32>; PII_KIND_COUNT],
}

impl PiiMatchRecord {
    #[inline]
    pub fn has_kind(&self, kind: PiiSecretKind) -> bool {
        (self.pii_mask & kind.bit_mask()) != 0
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "trajectory_idx".into(),
            JsonValue::Int(self.trajectory_idx as i64),
        );
        m.insert("span_id".into(), JsonValue::String(self.span_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("head_node".into(), JsonValue::Int(self.head_node as i64));
        m.insert("pii_mask".into(), JsonValue::Int(self.pii_mask as i64));
        let mut kinds = Vec::new();
        let mut intro_by_kind = BTreeMap::new();
        for kind in PiiSecretKind::ALL {
            if self.has_kind(kind) {
                kinds.push(JsonValue::String(kind.as_str().into()));
                if let Some(node_id) = self.first_intro_by_kind[kind.bit_index()] {
                    intro_by_kind.insert(kind.as_str().into(), JsonValue::Int(node_id as i64));
                }
            }
        }
        m.insert("detected_kinds".into(), JsonValue::Array(kinds));
        m.insert(
            "first_intro_node".into(),
            JsonValue::Int(self.first_intro_node as i64),
        );
        m.insert(
            "first_intro_hash".into(),
            JsonValue::String(hex_encode(&self.first_intro_hash)),
        );
        m.insert(
            "first_intro_depth".into(),
            JsonValue::Int(self.first_intro_depth as i64),
        );
        m.insert(
            "first_intro_by_kind".into(),
            JsonValue::Object(intro_by_kind),
        );
        JsonValue::Object(m)
    }
}

/// Result of [`FactorizedMerkleDag::scan_pii_secrets_semiring`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiiSecretScanResult {
    pub nodes_evaluated: usize,
    pub trajectories_scanned: usize,
    pub matched_trajectories: Vec<PiiMatchRecord>,
    pub per_kind_trajectory_counts: [usize; PII_KIND_COUNT],
    pub per_kind_introducing_node_counts: [usize; PII_KIND_COUNT],
}

impl PiiSecretScanResult {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "nodes_evaluated".into(),
            JsonValue::Int(self.nodes_evaluated as i64),
        );
        m.insert(
            "trajectories_scanned".into(),
            JsonValue::Int(self.trajectories_scanned as i64),
        );
        m.insert(
            "matched_count".into(),
            JsonValue::Int(self.matched_trajectories.len() as i64),
        );
        let mut by_kind = BTreeMap::new();
        let mut intro_by_kind = BTreeMap::new();
        for kind in PiiSecretKind::ALL {
            by_kind.insert(
                kind.as_str().into(),
                JsonValue::Int(self.per_kind_trajectory_counts[kind.bit_index()] as i64),
            );
            intro_by_kind.insert(
                kind.as_str().into(),
                JsonValue::Int(self.per_kind_introducing_node_counts[kind.bit_index()] as i64),
            );
        }
        m.insert(
            "per_kind_trajectory_counts".into(),
            JsonValue::Object(by_kind),
        );
        m.insert(
            "per_kind_introducing_node_counts".into(),
            JsonValue::Object(intro_by_kind),
        );
        m.insert(
            "matched_trajectories".into(),
            JsonValue::Array(
                self.matched_trajectories
                    .iter()
                    .map(PiiMatchRecord::to_json)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Compiled pattern matcher optimized for multi-pattern evaluation over node payloads.
struct CompiledPatternSet {
    needles: Vec<Vec<u8>>,
    case_insensitive: bool,
    all_ascii: bool,
}

impl CompiledPatternSet {
    fn new(patterns: &[&str], case_insensitive: bool) -> Self {
        let all_ascii = patterns.iter().all(|p| p.is_ascii());
        let needles = patterns
            .iter()
            .map(|p| {
                if case_insensitive {
                    if all_ascii {
                        p.as_bytes().iter().map(u8::to_ascii_lowercase).collect()
                    } else {
                        p.to_lowercase().into_bytes()
                    }
                } else {
                    p.as_bytes().to_vec()
                }
            })
            .collect();
        Self {
            needles,
            case_insensitive,
            all_ascii,
        }
    }

    #[inline]
    fn eval_payload(&self, payload: &[u8], scratch: &mut Vec<u8>) -> u64 {
        let haystack: &[u8] = if !self.case_insensitive {
            payload
        } else if self.all_ascii {
            scratch.clear();
            scratch.reserve(payload.len());
            scratch.extend(payload.iter().map(u8::to_ascii_lowercase));
            scratch.as_slice()
        } else {
            let lowered = String::from_utf8_lossy(payload).to_lowercase();
            scratch.clear();
            scratch.extend_from_slice(lowered.as_bytes());
            scratch.as_slice()
        };

        let mut mask = 0u64;
        for (idx, needle) in self.needles.iter().enumerate() {
            if contains_subslice_fast(haystack, needle) {
                mask |= 1u64 << idx;
            }
        }
        mask
    }
}

/// Evaluate up to 64 patterns against a single payload buffer (shared by flat-scan oracles/tests).
pub fn match_patterns_bytes(payload: &[u8], patterns: &[&str], case_insensitive: bool) -> u64 {
    debug_assert!(patterns.len() <= MAX_PATTERN_SLOTS);
    let compiled = CompiledPatternSet::new(patterns, case_insensitive);
    let mut scratch = Vec::new();
    compiled.eval_payload(payload, &mut scratch)
}

#[inline]
fn contains_subslice_fast(haystack: &[u8], needle: &[u8]) -> bool {
    let nlen = needle.len();
    if nlen == 0 {
        return true;
    }
    let hlen = haystack.len();
    if nlen > hlen {
        return false;
    }
    let first = needle[0];
    if nlen == 1 {
        return haystack.contains(&first);
    }
    let last = needle[nlen - 1];
    let last_off = nlen - 1;
    let limit = hlen - nlen;
    let mut i = 0usize;
    while i <= limit {
        if haystack[i] == first
            && haystack[i + last_off] == last
            && &haystack[i..i + nlen] == needle
        {
            return true;
        }
        i += 1;
    }
    false
}

/// Standard Luhn mod-10 checksum verification over raw decimal digits (`0..=9`, length 13..=19).
pub fn luhn_valid(digits: &[u8]) -> bool {
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        if d > 9 {
            return false;
        }
        let mut v = d as u32;
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[inline]
fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

#[inline]
fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

#[inline]
fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

/// Single-pass pure-Rust PII & secret detector returning a 6-bit [`PiiSecretKind`] bitmask.
pub fn detect_pii_secrets(payload: &[u8]) -> u64 {
    let n = payload.len();
    if n < 5 {
        return 0;
    }
    let mut mask = 0u64;
    let mut i = 0usize;

    while i < n {
        if mask == ALL_PII_MASK {
            break;
        }
        let b = payload[i];
        match b {
            b'@' => {
                if (mask & PiiSecretKind::Email.bit_mask()) == 0 && check_email_at(payload, i) {
                    mask |= PiiSecretKind::Email.bit_mask();
                }
            }
            b'-' => {
                if (mask & PiiSecretKind::PrivateKey.bit_mask()) == 0
                    && check_private_key_at(payload, i)
                {
                    mask |= PiiSecretKind::PrivateKey.bit_mask();
                }
                if (mask & PiiSecretKind::Ssn.bit_mask()) == 0 && check_ssn_at_first_dash(payload, i)
                {
                    mask |= PiiSecretKind::Ssn.bit_mask();
                }
            }
            b's' | b'A' | b'g' | b'x' => {
                if (mask & PiiSecretKind::ApiKey.bit_mask()) == 0 && check_api_key_at(payload, i) {
                    mask |= PiiSecretKind::ApiKey.bit_mask();
                }
            }
            b'e' => {
                if (mask & PiiSecretKind::Jwt.bit_mask()) == 0 && check_jwt_at(payload, i) {
                    mask |= PiiSecretKind::Jwt.bit_mask();
                }
            }
            b'2'..=b'6'
                if (mask & PiiSecretKind::CreditCard.bit_mask()) == 0
                    && check_credit_card_at(payload, i) =>
            {
                mask |= PiiSecretKind::CreditCard.bit_mask();
            }
            _ => {}
        }
        i += 1;
    }

    mask
}

fn check_api_key_at(b: &[u8], i: usize) -> bool {
    if i > 0 && is_ident_byte(b[i - 1]) {
        return false;
    }
    let rest = &b[i..];
    // OpenAI / Anthropic / Stripe: `sk-...` or `sk_live_...` / `sk_test_...`
    if rest.starts_with(b"sk-") {
        let mut len = 3;
        while len < rest.len() && (rest[len].is_ascii_alphanumeric() || matches!(rest[len], b'_' | b'-')) {
            len += 1;
        }
        return len >= 23;
    }
    if rest.starts_with(b"sk_live_") || rest.starts_with(b"sk_test_") {
        let mut len = 8;
        while len < rest.len() && rest[len].is_ascii_alphanumeric() {
            len += 1;
        }
        return len >= 24;
    }
    // AWS Access Key ID: `AKIA` + 16 uppercase `[A-Z0-9]` bounded after.
    if rest.starts_with(b"AKIA") && rest.len() >= 20 {
        let valid_body = rest[4..20]
            .iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit());
        let valid_end = rest.len() == 20 || !is_ident_byte(rest[20]);
        if valid_body && valid_end {
            return true;
        }
    }
    // Google API Key: `AIza` + 35 `[A-Za-z0-9_-]` bounded after.
    if rest.starts_with(b"AIza") && rest.len() >= 39 {
        let valid_body = rest[4..39].iter().all(|&c| is_b64url_byte(c));
        let valid_end = rest.len() == 39 || !is_b64url_byte(rest[39]);
        if valid_body && valid_end {
            return true;
        }
    }
    // GitHub PATs: `ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_` + >= 30 `[A-Za-z0-9_]`
    if rest.len() >= 34
        && (rest.starts_with(b"ghp_")
            || rest.starts_with(b"gho_")
            || rest.starts_with(b"ghu_")
            || rest.starts_with(b"ghs_")
            || rest.starts_with(b"ghr_"))
    {
        let mut len = 4;
        while len < rest.len() && is_ident_byte(rest[len]) {
            len += 1;
        }
        return len >= 34;
    }
    // Slack tokens: `xoxb-` / `xoxp-` / `xoxa-` + >= 20 `[A-Za-z0-9-]`
    if rest.len() >= 25
        && (rest.starts_with(b"xoxb-") || rest.starts_with(b"xoxp-") || rest.starts_with(b"xoxa-"))
    {
        let mut len = 5;
        while len < rest.len() && (rest[len].is_ascii_alphanumeric() || rest[len] == b'-') {
            len += 1;
        }
        return len >= 25;
    }
    false
}

fn check_email_at(b: &[u8], at: usize) -> bool {
    if at == 0 || at + 4 >= b.len() {
        return false;
    }
    // Scan local part backward.
    let mut start = at;
    while start > 0 && is_email_local_byte(b[start - 1]) {
        start -= 1;
    }
    let local = &b[start..at];
    if local.is_empty() || local.len() > 64 {
        return false;
    }
    if local[0] == b'.' || local[local.len() - 1] == b'.' {
        return false;
    }
    if !local.iter().any(u8::is_ascii_alphanumeric) {
        return false;
    }
    if local.windows(2).any(|w| w == b"..") {
        return false;
    }

    // Scan domain part forward.
    let mut end = at + 1;
    while end < b.len() && is_email_domain_byte(b[end]) {
        end += 1;
    }
    // Trim trailing sentence punctuation `.` if email is at end of sentence (e.g. `a@b.com.`).
    while end > at + 1 && b[end - 1] == b'.' {
        end -= 1;
    }
    let domain = &b[at + 1..end];
    if domain.len() < 4 || domain.len() > 253 {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label: &[u8] = &[];
    for label in domain.split(|&c| c == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label[0] == b'-' || label[label.len() - 1] == b'-' {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return false;
    }
    if last_label.len() < 2 || last_label.len() > 24 {
        return false;
    }
    last_label.iter().all(u8::is_ascii_alphabetic)
}

fn check_ssn_at_first_dash(b: &[u8], dash1: usize) -> bool {
    if dash1 < 3 || dash1 + 7 >= b.len() {
        return false;
    }
    let start = dash1 - 3;
    let end = dash1 + 8; // 3 + 1 + 2 + 1 + 4 = 11 bytes total (`start..end`)
    if start > 0 && (b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'-') {
        return false;
    }
    if end < b.len() && (b[end].is_ascii_alphanumeric() || b[end] == b'-') {
        return false;
    }
    if b[start + 6] != b'-' {
        return false;
    }
    let d = |idx: usize| -> Option<u32> {
        let c = b[idx];
        if c.is_ascii_digit() {
            Some((c - b'0') as u32)
        } else {
            None
        }
    };
    let (Some(a0), Some(a1), Some(a2)) = (d(start), d(start + 1), d(start + 2)) else {
        return false;
    };
    let (Some(g0), Some(g1)) = (d(start + 4), d(start + 5)) else {
        return false;
    };
    let (Some(s0), Some(s1), Some(s2), Some(s3)) =
        (d(start + 7), d(start + 8), d(start + 9), d(start + 10))
    else {
        return false;
    };

    let area = a0 * 100 + a1 * 10 + a2;
    let group = g0 * 10 + g1;
    let serial = s0 * 1000 + s1 * 100 + s2 * 10 + s3;
    // SSA allocation rules: area 001..=899 excluding 666, group 01..=99, serial 0001..=9999.
    (1..=899).contains(&area) && area != 666 && group >= 1 && serial >= 1
}

fn check_credit_card_at(b: &[u8], start: usize) -> bool {
    if start > 0 && b[start - 1].is_ascii_alphanumeric() {
        return false;
    }
    if start >= 2 && b[start - 1] == b'-' && b[start - 2].is_ascii_digit() {
        return false;
    }

    let mut digits = [0u8; 20];
    let mut dlen = 0usize;
    let mut sep: Option<u8> = None;
    let mut prev_was_sep = false;
    let mut pos = start;

    while pos < b.len() {
        let c = b[pos];
        if c.is_ascii_digit() {
            if dlen >= 20 {
                return false;
            }
            digits[dlen] = c - b'0';
            dlen += 1;
            prev_was_sep = false;
            pos += 1;
        } else if (c == b'-' || c == b' ') && !prev_was_sep {
            if pos + 1 >= b.len() || !b[pos + 1].is_ascii_digit() {
                break;
            }
            match sep {
                None => sep = Some(c),
                Some(existing) if existing != c => return false,
                _ => {}
            }
            prev_was_sep = true;
            pos += 1;
        } else {
            break;
        }
    }

    if !(13..=19).contains(&dlen) {
        return false;
    }
    // Reject if immediately followed by alphanumeric (e.g. hex hash or longer digit run).
    if pos < b.len() && b[pos].is_ascii_alphanumeric() {
        return false;
    }
    if pos + 1 < b.len() && b[pos] == b'-' && b[pos + 1].is_ascii_digit() {
        return false;
    }

    let slice = &digits[..dlen];
    if !valid_card_iin_and_len(slice) {
        return false;
    }
    luhn_valid(slice)
}

fn valid_card_iin_and_len(d: &[u8]) -> bool {
    let n = d.len();
    let d1 = d[0];
    let d2 = d[0] * 10 + d[1];
    let d3 = (d2 as u16) * 10 + (d[2] as u16);
    let d4 = d3 * 10 + (d[3] as u16);

    // Visa: starts with 4, length 13, 16, or 19
    if d1 == 4 && matches!(n, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51..=55 or 2221..=2720, length 16
    if ((51..=55).contains(&d2) || (2221..=2720).contains(&d4)) && n == 16 {
        return true;
    }
    // American Express: 34 or 37, length 15
    if (d2 == 34 || d2 == 37) && n == 15 {
        return true;
    }
    // Discover: 6011, 644..=649, or 65, length 16..=19
    if (d4 == 6011 || (644..=649).contains(&d3) || d2 == 65) && (16..=19).contains(&n) {
        return true;
    }
    // Diners Club: 300..=305, 36, 38, length 14..=19
    if ((300..=305).contains(&d3) || d2 == 36 || d2 == 38) && (14..=19).contains(&n) {
        return true;
    }
    // JCB: 3528..=3589, length 16..=19
    if (3528..=3589).contains(&d4) && (16..=19).contains(&n) {
        return true;
    }
    false
}

fn check_jwt_at(b: &[u8], i: usize) -> bool {
    if i > 0 && (is_b64url_byte(b[i - 1]) || b[i - 1] == b'.') {
        return false;
    }
    let rest = &b[i..];
    if rest.len() < 40 || !rest.starts_with(b"eyJ") {
        return false;
    }
    let mut pos = 0usize;
    while pos < rest.len() && is_b64url_byte(rest[pos]) {
        pos += 1;
    }
    let seg1_len = pos;
    if seg1_len < 10 || pos >= rest.len() || rest[pos] != b'.' {
        return false;
    }
    pos += 1;
    let seg2_start = pos;
    while pos < rest.len() && is_b64url_byte(rest[pos]) {
        pos += 1;
    }
    let seg2_len = pos - seg2_start;
    if seg2_len < 10 || pos >= rest.len() || rest[pos] != b'.' {
        return false;
    }
    pos += 1;
    let seg3_start = pos;
    while pos < rest.len() && is_b64url_byte(rest[pos]) {
        pos += 1;
    }
    let seg3_len = pos - seg3_start;
    if seg3_len < 16 {
        return false;
    }
    pos == rest.len() || (!is_b64url_byte(rest[pos]) && rest[pos] != b'.')
}

fn check_private_key_at(b: &[u8], i: usize) -> bool {
    let rest = &b[i..];
    if !rest.starts_with(b"-----BEGIN ") {
        return false;
    }
    let window = &rest[11..rest.len().min(56)];
    contains_subslice_fast(window, b"PRIVATE KEY-----")
        || contains_subslice_fast(window, b"PRIVATE KEY BLOCK-----")
}

// ================================================================================================
// Operator 2 Types & Exact Zero-Allocation BM25 Tokenizer
// ================================================================================================

/// Hyperparameters for [`FactorizedMerkleDag::search_bm25_factorized_with_config`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Bm25Config {
    pub k1: f64,
    pub b: f64,
    pub top_k: usize,
}

impl Default for Bm25Config {
    fn default() -> Self {
        Self {
            k1: 1.2,
            b: 0.75,
            top_k: 20,
        }
    }
}

/// One ranked trajectory hit from exact factorized full-history BM25 search.
#[derive(Debug, Clone, PartialEq)]
pub struct Bm25TrajectoryHit {
    pub trajectory_idx: usize,
    pub span_id: String,
    pub trace_id: String,
    pub head_node: u32,
    pub score: f64,
    pub doc_len: u64,
    pub term_frequencies: Vec<u32>,
}

impl Bm25TrajectoryHit {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "trajectory_idx".into(),
            JsonValue::Int(self.trajectory_idx as i64),
        );
        m.insert("span_id".into(), JsonValue::String(self.span_id.clone()));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("head_node".into(), JsonValue::Int(self.head_node as i64));
        m.insert("score".into(), JsonValue::Float(sanitize_finite(self.score)));
        m.insert("doc_len".into(), JsonValue::Int(self.doc_len as i64));
        m.insert(
            "term_frequencies".into(),
            JsonValue::Array(
                self.term_frequencies
                    .iter()
                    .map(|&tf| JsonValue::Int(tf as i64))
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Complete result from [`FactorizedMerkleDag::search_bm25_factorized`].
#[derive(Debug, Clone, PartialEq)]
pub struct FactorizedBm25Result {
    pub query_terms: Vec<String>,
    pub doc_frequencies: Vec<u64>,
    pub idf_weights: Vec<f64>,
    pub avg_doc_len: f64,
    pub total_trajectories: usize,
    pub matched_trajectories: usize,
    pub nodes_evaluated: usize,
    pub hits: Vec<Bm25TrajectoryHit>,
}

impl FactorizedBm25Result {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "query_terms".into(),
            JsonValue::Array(
                self.query_terms
                    .iter()
                    .map(|t| JsonValue::String(t.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "doc_frequencies".into(),
            JsonValue::Array(
                self.doc_frequencies
                    .iter()
                    .map(|&d| JsonValue::Int(d as i64))
                    .collect(),
            ),
        );
        m.insert(
            "idf_weights".into(),
            JsonValue::Array(
                self.idf_weights
                    .iter()
                    .map(|&w| JsonValue::Float(sanitize_finite(w)))
                    .collect(),
            ),
        );
        m.insert(
            "avg_doc_len".into(),
            JsonValue::Float(sanitize_finite(self.avg_doc_len)),
        );
        m.insert(
            "total_trajectories".into(),
            JsonValue::Int(self.total_trajectories as i64),
        );
        m.insert(
            "matched_trajectories".into(),
            JsonValue::Int(self.matched_trajectories as i64),
        );
        m.insert(
            "nodes_evaluated".into(),
            JsonValue::Int(self.nodes_evaluated as i64),
        );
        m.insert(
            "hits".into(),
            JsonValue::Array(self.hits.iter().map(Bm25TrajectoryHit::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Tokenize a BM25 query into deduplicated lowercase terms preserving first-appearance order.
pub fn parse_bm25_query_terms(query: &str) -> Vec<String> {
    let mut terms = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut buf = String::new();
    for ch in query.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lc in ch.to_lowercase() {
                buf.push(lc);
            }
        } else if !buf.is_empty() {
            if seen.insert(buf.clone()) {
                terms.push(std::mem::take(&mut buf));
            } else {
                buf.clear();
            }
        }
    }
    if !buf.is_empty() && seen.insert(buf.clone()) {
        terms.push(buf);
    }
    terms
}

/// Pre-compiled query term filter enabling zero-allocation single-pass ASCII node tokenization.
struct CompiledBm25Query {
    terms: Vec<Vec<u8>>,
    all_ascii: bool,
    min_len: usize,
    max_len: usize,
    first_byte_mask: u128,
}

impl CompiledBm25Query {
    fn new(query_terms: &[String]) -> Self {
        let all_ascii = query_terms.iter().all(|t| t.is_ascii());
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        let mut first_byte_mask = 0u128;
        let mut terms = Vec::with_capacity(query_terms.len());

        for t in query_terms {
            let bytes = t.as_bytes();
            min_len = min_len.min(bytes.len());
            max_len = max_len.max(bytes.len());
            if let Some(&b0) = bytes.first()
                && b0 < 128
            {
                first_byte_mask |= 1u128 << (b0.to_ascii_lowercase() as u32);
            }
            terms.push(bytes.to_vec());
        }

        Self {
            terms,
            all_ascii,
            min_len,
            max_len,
            first_byte_mask,
        }
    }

    /// Count total tokens (`local_len`) and add per-query-term occurrences into `tf_out`.
    #[inline]
    fn eval_payload(&self, payload: &[u8], tf_out: &mut [u32]) -> u64 {
        if payload.is_empty() {
            return 0;
        }
        // Ultra-fast zero-allocation ASCII path when both query and payload are pure ASCII.
        if self.all_ascii && payload.is_ascii() {
            let n = payload.len();
            let mut i = 0usize;
            let mut token_count = 0u64;
            while i < n {
                while i < n && !is_ident_byte(payload[i]) {
                    i += 1;
                }
                if i >= n {
                    break;
                }
                let start = i;
                i += 1;
                while i < n && is_ident_byte(payload[i]) {
                    i += 1;
                }
                token_count += 1;
                let tlen = i - start;
                if tlen >= self.min_len && tlen <= self.max_len {
                    let b0 = payload[start].to_ascii_lowercase();
                    if (self.first_byte_mask & (1u128 << (b0 as u32))) != 0 {
                        let tok = &payload[start..i];
                        for (ti, qterm) in self.terms.iter().enumerate() {
                            if qterm.len() == tlen && tok.eq_ignore_ascii_case(qterm) {
                                tf_out[ti] = tf_out[ti].saturating_add(1);
                                break;
                            }
                        }
                    }
                }
            }
            return token_count;
        }

        // Full UTF-8 fallback when payload or query contains non-ASCII characters.
        let text = String::from_utf8_lossy(payload);
        let mut token_count = 0u64;
        let mut buf = String::new();
        for ch in text.chars() {
            if ch.is_alphanumeric() || ch == '_' {
                for lc in ch.to_lowercase() {
                    buf.push(lc);
                }
            } else if !buf.is_empty() {
                token_count += 1;
                let b = buf.as_bytes();
                if b.len() >= self.min_len && b.len() <= self.max_len {
                    for (ti, qterm) in self.terms.iter().enumerate() {
                        if b == qterm.as_slice() {
                            tf_out[ti] = tf_out[ti].saturating_add(1);
                            break;
                        }
                    }
                }
                buf.clear();
            }
        }
        if !buf.is_empty() {
            token_count += 1;
            let b = buf.as_bytes();
            if b.len() >= self.min_len && b.len() <= self.max_len {
                for (ti, qterm) in self.terms.iter().enumerate() {
                    if b == qterm.as_slice() {
                        tf_out[ti] = tf_out[ti].saturating_add(1);
                        break;
                    }
                }
            }
        }
        token_count
    }
}

/// Public helper exposing the exact BM25 tokenizer and per-term counter used by
/// [`FactorizedMerkleDag::search_bm25_factorized`], enabling exact parity verification against
/// flat-document BM25 oracles.
pub fn count_tokens_and_query_tf(
    payload: &[u8],
    query_terms: &[String],
    tf_out: &mut [u32],
) -> u64 {
    debug_assert_eq!(query_terms.len(), tf_out.len());
    let matcher = CompiledBm25Query::new(query_terms);
    matcher.eval_payload(payload, tf_out)
}

// ================================================================================================
// Operator 3 Types & Exact Information-Theoretic / Chi-Squared Helpers
// ================================================================================================

/// Configuration for [`FactorizedMerkleDag::discover_causal_failure_forks`].
#[derive(Debug, Clone)]
pub struct CausalForkConfig {
    /// Minimum trajectories passing through child branch `c` (default `5`).
    pub min_support: u64,
    /// Minimum failure-rate lift `fail_rate(c) - fail_rate(p)` (default `0.0`).
    pub min_failure_lift: f64,
    /// Minimum 1-df Pearson chi-squared statistic (default `0.0`; `3.841` for `p < 0.05`).
    pub min_chi2: f64,
    /// Maximum ranked findings returned (default `20`).
    pub top_k: usize,
    /// Maximum byte length for safe UTF-8 payload previews (default `256`).
    pub preview_max_bytes: usize,
    /// When `true` (default), retain only branches with strictly positive failure-rate lift.
    pub only_positive_lift: bool,
    /// When `true` (default), require parent `p` to have `>= 2` active child branches.
    pub require_multi_child_fork: bool,
}

impl Default for CausalForkConfig {
    fn default() -> Self {
        Self {
            min_support: 5,
            min_failure_lift: 0.0,
            min_chi2: 0.0,
            top_k: 20,
            preview_max_bytes: 256,
            only_positive_lift: true,
            require_multi_child_fork: true,
        }
    }
}

/// One statistically ranked root-cause failure fork edge `parent -> child`.
#[derive(Debug, Clone, PartialEq)]
pub struct CausalForkFinding {
    pub parent_node: u32,
    pub parent_hash: [u8; 32],
    pub child_node: u32,
    pub child_hash: [u8; 32],
    pub fork_depth: u32,
    pub child_role: String,
    pub payload_preview: String,
    pub parent_total: u64,
    pub parent_failed: u64,
    pub parent_fail_rate: f64,
    pub child_total: u64,
    pub child_failed: u64,
    pub child_fail_rate: f64,
    pub failure_rate_lift: f64,
    pub relative_risk: f64,
    /// Exact binary branch mutual information `I(1[branch == c]; failed | parent = p)` in bits.
    pub mutual_information_bits: f64,
    /// Exact multi-way fork mutual information `I(child_branch; failed | parent = p)` in bits.
    pub fork_mutual_information_bits: f64,
    /// Exact 1-df Pearson Chi-Squared statistic for branch `c` vs siblings under `parent = p`.
    pub chi2: f64,
    /// Exact 1-df G-test (log-likelihood ratio) statistic.
    pub g_statistic: f64,
    pub parent_avg_reward: f64,
    pub child_avg_reward: f64,
    pub reward_delta: f64,
    pub avg_latency_ms: f64,
    pub wasted_cost_usd: f64,
}

impl CausalForkFinding {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("parent_node".into(), JsonValue::Int(self.parent_node as i64));
        m.insert(
            "parent_hash".into(),
            JsonValue::String(hex_encode(&self.parent_hash)),
        );
        m.insert("child_node".into(), JsonValue::Int(self.child_node as i64));
        m.insert(
            "child_hash".into(),
            JsonValue::String(hex_encode(&self.child_hash)),
        );
        m.insert("fork_depth".into(), JsonValue::Int(self.fork_depth as i64));
        m.insert(
            "child_role".into(),
            JsonValue::String(self.child_role.clone()),
        );
        m.insert(
            "payload_preview".into(),
            JsonValue::String(self.payload_preview.clone()),
        );
        m.insert(
            "parent_total".into(),
            JsonValue::Int(self.parent_total as i64),
        );
        m.insert(
            "parent_failed".into(),
            JsonValue::Int(self.parent_failed as i64),
        );
        m.insert(
            "parent_fail_rate".into(),
            JsonValue::Float(sanitize_finite(self.parent_fail_rate)),
        );
        m.insert("child_total".into(), JsonValue::Int(self.child_total as i64));
        m.insert(
            "child_failed".into(),
            JsonValue::Int(self.child_failed as i64),
        );
        m.insert(
            "child_fail_rate".into(),
            JsonValue::Float(sanitize_finite(self.child_fail_rate)),
        );
        m.insert(
            "failure_rate_lift".into(),
            JsonValue::Float(sanitize_finite(self.failure_rate_lift)),
        );
        m.insert(
            "relative_risk".into(),
            JsonValue::Float(sanitize_finite(self.relative_risk)),
        );
        m.insert(
            "mutual_information_bits".into(),
            JsonValue::Float(sanitize_finite(self.mutual_information_bits)),
        );
        m.insert(
            "fork_mutual_information_bits".into(),
            JsonValue::Float(sanitize_finite(self.fork_mutual_information_bits)),
        );
        m.insert("chi2".into(), JsonValue::Float(sanitize_finite(self.chi2)));
        m.insert(
            "g_statistic".into(),
            JsonValue::Float(sanitize_finite(self.g_statistic)),
        );
        m.insert(
            "parent_avg_reward".into(),
            JsonValue::Float(sanitize_finite(self.parent_avg_reward)),
        );
        m.insert(
            "child_avg_reward".into(),
            JsonValue::Float(sanitize_finite(self.child_avg_reward)),
        );
        m.insert(
            "reward_delta".into(),
            JsonValue::Float(sanitize_finite(self.reward_delta)),
        );
        m.insert(
            "avg_latency_ms".into(),
            JsonValue::Float(sanitize_finite(self.avg_latency_ms)),
        );
        m.insert(
            "wasted_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.wasted_cost_usd)),
        );
        JsonValue::Object(m)
    }
}

/// Fleet-wide result of [`FactorizedMerkleDag::discover_causal_failure_forks`].
#[derive(Debug, Clone, PartialEq)]
pub struct CausalForkDiscoveryResult {
    pub nodes_analyzed: usize,
    pub trajectories_analyzed: usize,
    pub total_failed_trajectories: u64,
    pub baseline_fleet_fail_rate: f64,
    pub candidate_forks_evaluated: usize,
    pub findings: Vec<CausalForkFinding>,
}

impl CausalForkDiscoveryResult {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "nodes_analyzed".into(),
            JsonValue::Int(self.nodes_analyzed as i64),
        );
        m.insert(
            "trajectories_analyzed".into(),
            JsonValue::Int(self.trajectories_analyzed as i64),
        );
        m.insert(
            "total_failed_trajectories".into(),
            JsonValue::Int(self.total_failed_trajectories as i64),
        );
        m.insert(
            "baseline_fleet_fail_rate".into(),
            JsonValue::Float(sanitize_finite(self.baseline_fleet_fail_rate)),
        );
        m.insert(
            "candidate_forks_evaluated".into(),
            JsonValue::Int(self.candidate_forks_evaluated as i64),
        );
        m.insert(
            "findings".into(),
            JsonValue::Array(
                self.findings
                    .iter()
                    .map(CausalForkFinding::to_json)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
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

fn preview_utf8_bytes(payload: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 || payload.is_empty() {
        return String::new();
    }
    let s = String::from_utf8_lossy(payload);
    if s.len() <= max_bytes {
        return s.into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str("...");
    out
}

// ================================================================================================
// Operator 4 Types, Counterfactual Normalizer & R-Replica GPU Prefix-Affinity Router
// ================================================================================================

/// Configuration for [`FactorizedMerkleDag::simulate_kv_counterfactual_and_routing`].
#[derive(Debug, Clone)]
pub struct KvCounterfactualConfig {
    /// USD per 1,000,000 uncached prefill input tokens (default `$3.00`).
    pub input_usd_per_1m: f64,
    /// USD per 1,000,000 KV-cached input tokens (default `$0.30`).
    pub cached_input_usd_per_1m: f64,
    /// Normalize dynamic timestamps, UUIDs, and request/session IDs in root/system prompts so
    /// disparate cache-busted roots collapse into shared Merkle prefixes (default `true`).
    pub strip_dynamic_root_prefix: bool,
    /// Optional hard context-window truncation at turn depth `<= max_context_turns` (default `None`).
    pub max_context_turns: Option<u32>,
    /// Number of GPU inference replicas `R` for prefix-affinity partitioning (default `8`).
    pub num_gpu_replicas: usize,
    /// Maximum relative load imbalance target `(max - avg) / avg` when splitting heavy subtrees
    /// across replicas (default `0.15`).
    pub max_load_imbalance: f64,
    /// Multiplier projecting snapshot cost delta to monthly USD savings (default `30.0`, i.e., 1-day snapshot).
    pub monthly_scale_factor: f64,
}

impl Default for KvCounterfactualConfig {
    fn default() -> Self {
        Self {
            input_usd_per_1m: 3.0,
            cached_input_usd_per_1m: 0.30,
            strip_dynamic_root_prefix: true,
            max_context_turns: None,
            num_gpu_replicas: 8,
            max_load_imbalance: 0.15,
            monthly_scale_factor: 30.0,
        }
    }
}

/// Exact KV-cache metrics for a single global cache (baseline or counterfactual).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KvSimulationMetrics {
    pub unique_nodes: usize,
    pub unique_roots: usize,
    pub total_prefill_tokens: u64,
    pub cached_tokens: u64,
    pub uncached_tokens: u64,
    pub kv_hit_ratio: f64,
    pub total_cost_usd: f64,
    /// Cumulative multi-turn sequential prefill tokens (`sum_{s} sum_{t=1..D_s} tokens(1..t)`).
    pub multiturn_prefill_tokens: u64,
    pub multiturn_cached_tokens: u64,
    pub multiturn_kv_hit_ratio: f64,
    pub multiturn_cost_usd: f64,
}

impl KvSimulationMetrics {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("unique_nodes".into(), JsonValue::Int(self.unique_nodes as i64));
        m.insert("unique_roots".into(), JsonValue::Int(self.unique_roots as i64));
        m.insert(
            "total_prefill_tokens".into(),
            JsonValue::Int(self.total_prefill_tokens as i64),
        );
        m.insert(
            "cached_tokens".into(),
            JsonValue::Int(self.cached_tokens as i64),
        );
        m.insert(
            "uncached_tokens".into(),
            JsonValue::Int(self.uncached_tokens as i64),
        );
        m.insert(
            "kv_hit_ratio".into(),
            JsonValue::Float(sanitize_finite(self.kv_hit_ratio)),
        );
        m.insert(
            "total_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.total_cost_usd)),
        );
        m.insert(
            "multiturn_prefill_tokens".into(),
            JsonValue::Int(self.multiturn_prefill_tokens as i64),
        );
        m.insert(
            "multiturn_cached_tokens".into(),
            JsonValue::Int(self.multiturn_cached_tokens as i64),
        );
        m.insert(
            "multiturn_kv_hit_ratio".into(),
            JsonValue::Float(sanitize_finite(self.multiturn_kv_hit_ratio)),
        );
        m.insert(
            "multiturn_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.multiturn_cost_usd)),
        );
        JsonValue::Object(m)
    }
}

/// Concrete `prefix_hash -> replica_id` routing rule emitted by the LPT subtree partitioner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixRoutingRule {
    pub prefix_hash: [u8; 32],
    pub node_id: u32,
    pub depth: u32,
    pub replica_id: usize,
    pub trajectory_count: u64,
    pub subtree_tokens: u64,
    pub shared_prefix_tokens: u64,
}

impl PrefixRoutingRule {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "prefix_hash".into(),
            JsonValue::String(hex_encode(&self.prefix_hash)),
        );
        m.insert("node_id".into(), JsonValue::Int(self.node_id as i64));
        m.insert("depth".into(), JsonValue::Int(self.depth as i64));
        m.insert("replica_id".into(), JsonValue::Int(self.replica_id as i64));
        m.insert(
            "trajectory_count".into(),
            JsonValue::Int(self.trajectory_count as i64),
        );
        m.insert(
            "subtree_tokens".into(),
            JsonValue::Int(self.subtree_tokens as i64),
        );
        m.insert(
            "shared_prefix_tokens".into(),
            JsonValue::Int(self.shared_prefix_tokens as i64),
        );
        JsonValue::Object(m)
    }
}

/// Exact comparison of Random Routing vs Merkle Prefix-Affinity Routing across `R` GPU replicas.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplicaRoutingMetrics {
    pub num_replicas: usize,
    /// Snapshot-level (infinite-HBM) exact bitmask-OR random vs Merkle prefix-affinity routing.
    pub random_routing_cached_tokens: u64,
    pub random_routing_uncached_tokens: u64,
    pub random_routing_hit_ratio: f64,
    pub random_routing_cost_usd: f64,
    pub merkle_routing_cached_tokens: u64,
    pub merkle_routing_uncached_tokens: u64,
    pub merkle_routing_hit_ratio: f64,
    pub merkle_routing_cost_usd: f64,
    /// Multi-turn sequential request-level stateless L7 random routing vs Merkle prefix-affinity.
    pub stateless_l7_random_multiturn_hit_ratio: f64,
    pub stateless_l7_random_multiturn_cost_usd: f64,
    pub merkle_multiturn_hit_ratio: f64,
    pub merkle_multiturn_cost_usd: f64,
    pub routing_snapshot_savings_usd: f64,
    pub routing_multiturn_savings_usd: f64,
    pub monthly_routing_savings_usd: f64,
    pub monthly_multiturn_routing_savings_usd: f64,
    pub replica_token_loads: Vec<u64>,
    pub replica_trajectory_counts: Vec<u64>,
    pub load_imbalance_ratio: f64,
    pub rules: Vec<PrefixRoutingRule>,
}

impl ReplicaRoutingMetrics {
    fn empty(num_replicas: usize) -> Self {
        Self {
            num_replicas,
            random_routing_cached_tokens: 0,
            random_routing_uncached_tokens: 0,
            random_routing_hit_ratio: 0.0,
            random_routing_cost_usd: 0.0,
            merkle_routing_cached_tokens: 0,
            merkle_routing_uncached_tokens: 0,
            merkle_routing_hit_ratio: 0.0,
            merkle_routing_cost_usd: 0.0,
            stateless_l7_random_multiturn_hit_ratio: 0.0,
            stateless_l7_random_multiturn_cost_usd: 0.0,
            merkle_multiturn_hit_ratio: 0.0,
            merkle_multiturn_cost_usd: 0.0,
            routing_snapshot_savings_usd: 0.0,
            routing_multiturn_savings_usd: 0.0,
            monthly_routing_savings_usd: 0.0,
            monthly_multiturn_routing_savings_usd: 0.0,
            replica_token_loads: vec![0; num_replicas],
            replica_trajectory_counts: vec![0; num_replicas],
            load_imbalance_ratio: 0.0,
            rules: Vec::new(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "num_replicas".into(),
            JsonValue::Int(self.num_replicas as i64),
        );
        m.insert(
            "random_routing_cached_tokens".into(),
            JsonValue::Int(self.random_routing_cached_tokens as i64),
        );
        m.insert(
            "random_routing_uncached_tokens".into(),
            JsonValue::Int(self.random_routing_uncached_tokens as i64),
        );
        m.insert(
            "random_routing_hit_ratio".into(),
            JsonValue::Float(sanitize_finite(self.random_routing_hit_ratio)),
        );
        m.insert(
            "random_routing_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.random_routing_cost_usd)),
        );
        m.insert(
            "merkle_routing_cached_tokens".into(),
            JsonValue::Int(self.merkle_routing_cached_tokens as i64),
        );
        m.insert(
            "merkle_routing_uncached_tokens".into(),
            JsonValue::Int(self.merkle_routing_uncached_tokens as i64),
        );
        m.insert(
            "merkle_routing_hit_ratio".into(),
            JsonValue::Float(sanitize_finite(self.merkle_routing_hit_ratio)),
        );
        m.insert(
            "merkle_routing_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.merkle_routing_cost_usd)),
        );
        m.insert(
            "stateless_l7_random_multiturn_hit_ratio".into(),
            JsonValue::Float(sanitize_finite(self.stateless_l7_random_multiturn_hit_ratio)),
        );
        m.insert(
            "stateless_l7_random_multiturn_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.stateless_l7_random_multiturn_cost_usd)),
        );
        m.insert(
            "merkle_multiturn_hit_ratio".into(),
            JsonValue::Float(sanitize_finite(self.merkle_multiturn_hit_ratio)),
        );
        m.insert(
            "merkle_multiturn_cost_usd".into(),
            JsonValue::Float(sanitize_finite(self.merkle_multiturn_cost_usd)),
        );
        m.insert(
            "routing_snapshot_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.routing_snapshot_savings_usd)),
        );
        m.insert(
            "routing_multiturn_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.routing_multiturn_savings_usd)),
        );
        m.insert(
            "monthly_routing_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.monthly_routing_savings_usd)),
        );
        m.insert(
            "monthly_multiturn_routing_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.monthly_multiturn_routing_savings_usd)),
        );
        m.insert(
            "replica_token_loads".into(),
            JsonValue::Array(
                self.replica_token_loads
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        m.insert(
            "replica_trajectory_counts".into(),
            JsonValue::Array(
                self.replica_trajectory_counts
                    .iter()
                    .map(|&v| JsonValue::Int(v as i64))
                    .collect(),
            ),
        );
        m.insert(
            "load_imbalance_ratio".into(),
            JsonValue::Float(sanitize_finite(self.load_imbalance_ratio)),
        );
        m.insert("rule_count".into(), JsonValue::Int(self.rules.len() as i64));
        m.insert(
            "rules".into(),
            JsonValue::Array(self.rules.iter().map(PrefixRoutingRule::to_json).collect()),
        );
        JsonValue::Object(m)
    }
}

/// Complete report from [`FactorizedMerkleDag::simulate_kv_counterfactual_and_routing`].
#[derive(Debug, Clone, PartialEq)]
pub struct KvCounterfactualRoutingResult {
    pub baseline: KvSimulationMetrics,
    pub counterfactual: KvSimulationMetrics,
    pub counterfactual_collapsed_nodes: usize,
    pub counterfactual_snapshot_savings_usd: f64,
    pub monthly_counterfactual_savings_usd: f64,
    pub routing: ReplicaRoutingMetrics,
    pub monthly_combined_savings_usd: f64,
}

impl KvCounterfactualRoutingResult {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("baseline".into(), self.baseline.to_json());
        m.insert("counterfactual".into(), self.counterfactual.to_json());
        m.insert(
            "counterfactual_collapsed_nodes".into(),
            JsonValue::Int(self.counterfactual_collapsed_nodes as i64),
        );
        m.insert(
            "counterfactual_snapshot_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.counterfactual_snapshot_savings_usd)),
        );
        m.insert(
            "monthly_counterfactual_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.monthly_counterfactual_savings_usd)),
        );
        m.insert("routing".into(), self.routing.to_json());
        m.insert(
            "monthly_combined_savings_usd".into(),
            JsonValue::Float(sanitize_finite(self.monthly_combined_savings_usd)),
        );
        JsonValue::Object(m)
    }
}

#[derive(Debug, Clone, Copy)]
struct CompactDagNode {
    hash: [u8; 32],
    parent: Option<u32>,
    depth: u32,
    token_count: u32,
}

#[inline]
fn compute_kv_cost_usd(
    uncached_tokens: u64,
    cached_tokens: u64,
    input_usd_per_1m: f64,
    cached_input_usd_per_1m: f64,
) -> f64 {
    let uncached = (uncached_tokens as f64) * (input_usd_per_1m / 1_000_000.0);
    let cached = (cached_tokens as f64) * (cached_input_usd_per_1m / 1_000_000.0);
    sanitize_finite(uncached + cached)
}

fn simulate_single_cache_kv(
    nodes: &[CompactDagNode],
    heads: &[u32],
    cfg: &KvCounterfactualConfig,
    qctx: Option<&crate::query::executor::QueryExecutionContext>,
) -> Result<KvSimulationMetrics> {
    let mut scratch = OptQueryScratch::new(qctx);
    scratch.check()?;
    let v_len = nodes.len();
    if v_len == 0 || heads.is_empty() {
        return Ok(KvSimulationMetrics::default());
    }

    scratch.reserve(v_len.saturating_mul(std::mem::size_of::<u64>() * 2))?;
    let mut sub_count: Vec<u64> = vec![0; v_len];
    let mut sub_depth_sum: Vec<u64> = vec![0; v_len];
    for (i, &h) in heads.iter().enumerate() {
        if i.is_multiple_of(1024) {
            scratch.check()?;
        }
        let idx = h as usize;
        sub_count[idx] += 1;
        sub_depth_sum[idx] += nodes[idx].depth as u64;
    }

    for v in (0..v_len).rev() {
        if v.is_multiple_of(1024) {
            scratch.check()?;
        }
        if sub_count[v] == 0 {
            continue;
        }
        if let Some(p) = nodes[v].parent {
            let p = p as usize;
            sub_count[p] += sub_count[v];
            sub_depth_sum[p] += sub_depth_sum[v];
        }
    }

    let mut unique_active_nodes = 0usize;
    let mut unique_active_roots = 0usize;
    let mut total_prefill: u128 = 0;
    let mut cached: u128 = 0;
    let mut uncached: u128 = 0;
    let mut mt_prefill: u128 = 0;
    let mut mt_cached: u128 = 0;
    let mut mt_uncached: u128 = 0;

    for v in 0..v_len {
        if v.is_multiple_of(1024) {
            scratch.check()?;
        }
        let k = sub_count[v];
        if k == 0 {
            continue;
        }
        unique_active_nodes += 1;
        if nodes[v].parent.is_none() {
            unique_active_roots += 1;
        }
        let tok = nodes[v].token_count as u128;
        total_prefill += (k as u128) * tok;
        uncached += tok;
        cached += ((k - 1) as u128) * tok;

        let depth_minus_1 = (nodes[v].depth.saturating_sub(1)) as u64;
        let uses = sub_depth_sum[v].saturating_sub(k.saturating_mul(depth_minus_1));
        if uses > 0 {
            mt_prefill += (uses as u128) * tok;
            mt_uncached += tok;
            mt_cached += ((uses - 1) as u128) * tok;
        }
    }

    let total_prefill_tokens = total_prefill.min(u64::MAX as u128) as u64;
    let cached_tokens = cached.min(u64::MAX as u128) as u64;
    let uncached_tokens = uncached.min(u64::MAX as u128) as u64;
    let kv_hit_ratio = if total_prefill > 0 {
        (cached as f64) / (total_prefill as f64)
    } else {
        0.0
    };
    let total_cost_usd = compute_kv_cost_usd(
        uncached_tokens,
        cached_tokens,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    );

    let multiturn_prefill_tokens = mt_prefill.min(u64::MAX as u128) as u64;
    let multiturn_cached_tokens = mt_cached.min(u64::MAX as u128) as u64;
    let multiturn_uncached_tokens = mt_uncached.min(u64::MAX as u128) as u64;
    let multiturn_kv_hit_ratio = if mt_prefill > 0 {
        (mt_cached as f64) / (mt_prefill as f64)
    } else {
        0.0
    };
    let multiturn_cost_usd = compute_kv_cost_usd(
        multiturn_uncached_tokens,
        multiturn_cached_tokens,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    );

    Ok(KvSimulationMetrics {
        unique_nodes: unique_active_nodes,
        unique_roots: unique_active_roots,
        total_prefill_tokens,
        cached_tokens,
        uncached_tokens,
        kv_hit_ratio,
        total_cost_usd,
        multiturn_prefill_tokens,
        multiturn_cached_tokens,
        multiturn_kv_hit_ratio,
        multiturn_cost_usd,
    })
}

fn build_counterfactual_compact_dag(
    orig_nodes: &[DagPrefixNode],
    orig_heads: &[u32],
    strip_dynamic_root_prefix: bool,
    max_context_turns: Option<u32>,
    qctx: Option<&crate::query::executor::QueryExecutionContext>,
) -> Result<(Vec<CompactDagNode>, Vec<u32>)> {
    let mut scratch = OptQueryScratch::new(qctx);
    scratch.check()?;
    let v_len = orig_nodes.len();
    let est_bytes = v_len
        .checked_mul(
            std::mem::size_of::<CompactDagNode>()
                + std::mem::size_of::<([u8; 32], u32)>()
                + std::mem::size_of::<u32>(),
        )
        .and_then(|n| n.checked_add(orig_heads.len().saturating_mul(std::mem::size_of::<u32>())))
        .ok_or_else(|| DbError::ResourceExhausted("counterfactual DAG buffer overflow".into()))?;
    scratch.reserve(est_bytes)?;
    let mut cf_nodes: Vec<CompactDagNode> = Vec::with_capacity(v_len);
    let mut cf_hash_to_id: HashMap<[u8; 32], u32> = HashMap::with_capacity(v_len);
    // Maps every original node `v` to its active counterfactual node index (falling back to
    // truncated ancestor when `depth > max_context_turns`).
    let mut orig_to_cf: Vec<u32> = vec![0; v_len];

    for v in 0..v_len {
        if v.is_multiple_of(512) {
            scratch.check()?;
        }
        let node = &orig_nodes[v];
        if let Some(max_t) = max_context_turns
            && node.depth > max_t
        {
            let p = node
                .parent
                .expect("node with depth > max_context_turns >= 1 always has a parent");
            orig_to_cf[v] = orig_to_cf[p as usize];
            continue;
        }

        let cf_parent = node.parent.map(|p| orig_to_cf[p as usize]);
        let cf_parent_hash = cf_parent.map(|cp| cf_nodes[cp as usize].hash);

        let cf_hash = if !strip_dynamic_root_prefix {
            node.hash
        } else if node.depth == 1 || node.role.eq_ignore_ascii_case("system") {
            let normalized = normalize_dynamic_prompt_tokens(&node.payload);
            compute_prefix_hash(cf_parent_hash, &node.role, &normalized)
        } else {
            compute_prefix_hash(cf_parent_hash, &node.role, &node.payload)
        };

        let cf_id = if let Some(&existing) = cf_hash_to_id.get(&cf_hash) {
            existing
        } else {
            let id = cf_nodes.len() as u32;
            cf_nodes.push(CompactDagNode {
                hash: cf_hash,
                parent: cf_parent,
                depth: node.depth,
                token_count: node.token_count,
            });
            cf_hash_to_id.insert(cf_hash, id);
            id
        };
        orig_to_cf[v] = cf_id;
    }

    let cf_heads = orig_heads
        .iter()
        .map(|&h| orig_to_cf[h as usize])
        .collect();
    Ok((cf_nodes, cf_heads))
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct FrontierEntry {
    weight: u64,
    node_id: u32,
}

impl Ord for FrontierEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.weight
            .cmp(&other.weight)
            .then_with(|| other.node_id.cmp(&self.node_id))
    }
}

impl PartialOrd for FrontierEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
struct ReplicaLoadEntry {
    load: u64,
    replica_id: usize,
}

impl Ord for ReplicaLoadEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap on `load`, tie-break on smallest `replica_id`.
        other
            .load
            .cmp(&self.load)
            .then_with(|| other.replica_id.cmp(&self.replica_id))
    }
}

impl PartialOrd for ReplicaLoadEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[inline]
fn deterministic_random_replica(traj_idx: usize, num_replicas: usize) -> usize {
    let mut z = (traj_idx as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) % num_replicas
}

/// Exact bottom-up bitmask-OR count of distinct replicas touching each node `v ∈ [0..V)`.
fn count_distinct_replicas_per_node(
    nodes: &[CompactDagNode],
    heads: &[u32],
    traj_replicas: &[usize],
    num_replicas: usize,
    qctx: Option<&crate::query::executor::QueryExecutionContext>,
) -> Result<Vec<u64>> {
    let mut scratch = OptQueryScratch::new(qctx);
    scratch.check()?;
    let v_len = nodes.len();
    if num_replicas <= 64 {
        scratch.reserve(v_len.saturating_mul(std::mem::size_of::<u64>()))?;
        let mut masks: Vec<u64> = vec![0; v_len];
        for (i, (&h, &r)) in heads.iter().zip(traj_replicas.iter()).enumerate() {
            if i.is_multiple_of(1024) {
                scratch.check()?;
            }
            masks[h as usize] |= 1u64 << r;
        }
        for v in (0..v_len).rev() {
            if v.is_multiple_of(1024) {
                scratch.check()?;
            }
            let m = masks[v];
            if m != 0
                && let Some(p) = nodes[v].parent
            {
                masks[p as usize] |= m;
            }
        }
        Ok(masks.into_iter().map(|m| m.count_ones() as u64).collect())
    } else {
        let words = num_replicas.div_ceil(64);
        let bitset_words = v_len.checked_mul(words).ok_or_else(|| {
            DbError::ResourceExhausted("KV routing replica bitset overflow".into())
        })?;
        let bitset_bytes = bitset_words
            .checked_mul(std::mem::size_of::<u64>())
            .ok_or_else(|| {
                DbError::ResourceExhausted("KV routing replica bitset overflow".into())
            })?;
        scratch.reserve(
            bitset_bytes.saturating_add(v_len.saturating_mul(std::mem::size_of::<u64>())),
        )?;
        let mut bitset: Vec<u64> = vec![0; bitset_words];
        for (i, (&h, &r)) in heads.iter().zip(traj_replicas.iter()).enumerate() {
            if i.is_multiple_of(1024) {
                scratch.check()?;
            }
            bitset[(h as usize) * words + (r / 64)] |= 1u64 << (r % 64);
        }
        for v in (0..v_len).rev() {
            if v.is_multiple_of(512) {
                scratch.check()?;
            }
            if let Some(p) = nodes[v].parent {
                let p = p as usize;
                let (left, right) = bitset.split_at_mut(v * words);
                let p_slice = &mut left[p * words..(p + 1) * words];
                let c_slice = &right[..words];
                for (dst, &src) in p_slice.iter_mut().zip(c_slice.iter()) {
                    *dst |= src;
                }
            }
        }
        let mut counts = Vec::with_capacity(v_len);
        for v in 0..v_len {
            if v.is_multiple_of(1024) {
                scratch.check()?;
            }
            let ones: u64 = bitset[v * words..(v + 1) * words]
                .iter()
                .map(|w| w.count_ones() as u64)
                .sum();
            counts.push(ones);
        }
        Ok(counts)
    }
}

fn simulate_random_routing_cost_only(
    nodes: &[CompactDagNode],
    heads: &[u32],
    cfg: &KvCounterfactualConfig,
    qctx: Option<&crate::query::executor::QueryExecutionContext>,
) -> Result<f64> {
    let mut scratch = OptQueryScratch::new(qctx);
    scratch.check()?;
    let v_len = nodes.len();
    let r = cfg.num_gpu_replicas;
    scratch.reserve(
        v_len
            .saturating_mul(std::mem::size_of::<u64>())
            .saturating_add(heads.len().saturating_mul(std::mem::size_of::<usize>())),
    )?;
    let mut sub_count: Vec<u64> = vec![0; v_len];
    for (i, &h) in heads.iter().enumerate() {
        if i.is_multiple_of(1024) {
            scratch.check()?;
        }
        sub_count[h as usize] += 1;
    }
    for v in (0..v_len).rev() {
        if v.is_multiple_of(1024) {
            scratch.check()?;
        }
        if sub_count[v] > 0
            && let Some(p) = nodes[v].parent
        {
            sub_count[p as usize] += sub_count[v];
        }
    }
    let rand_replicas: Vec<usize> = (0..heads.len())
        .map(|i| deterministic_random_replica(i, r))
        .collect();
    let rand_touches = count_distinct_replicas_per_node(nodes, heads, &rand_replicas, r, qctx)?;
    let mut cached: u128 = 0;
    let mut uncached: u128 = 0;
    for v in 0..v_len {
        if v.is_multiple_of(1024) {
            scratch.check()?;
        }
        let k = sub_count[v];
        if k == 0 {
            continue;
        }
        let touches = rand_touches[v].min(k);
        let tok = nodes[v].token_count as u128;
        uncached += (touches as u128) * tok;
        cached += ((k - touches) as u128) * tok;
    }
    Ok(compute_kv_cost_usd(
        uncached.min(u64::MAX as u128) as u64,
        cached.min(u64::MAX as u128) as u64,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    ))
}

fn simulate_r_replica_routing(
    nodes: &[CompactDagNode],
    heads: &[u32],
    cfg: &KvCounterfactualConfig,
    qctx: Option<&crate::query::executor::QueryExecutionContext>,
) -> Result<ReplicaRoutingMetrics> {
    let mut scratch = OptQueryScratch::new(qctx);
    scratch.check()?;
    let v_len = nodes.len();
    let s_len = heads.len();
    let r = cfg.num_gpu_replicas;
    if v_len == 0 || s_len == 0 {
        return Ok(ReplicaRoutingMetrics::empty(r));
    }

    let work_bytes = v_len
        .checked_mul(
            std::mem::size_of::<u64>() * 5
                + std::mem::size_of::<u32>() * 3
                + std::mem::size_of::<usize>() * 2,
        )
        .and_then(|n| n.checked_add(s_len.saturating_mul(std::mem::size_of::<usize>() * 2)))
        .ok_or_else(|| DbError::ResourceExhausted("KV routing working buffer overflow".into()))?;
    scratch.reserve(work_bytes)?;

    // Top-down cumulative prefix tokens per node.
    let mut cum_tokens: Vec<u64> = vec![0; v_len];
    for v in 0..v_len {
        if v.is_multiple_of(1024) {
            scratch.check()?;
        }
        let local_t = nodes[v].token_count as u64;
        cum_tokens[v] = match nodes[v].parent {
            Some(p) => cum_tokens[p as usize].saturating_add(local_t),
            None => local_t,
        };
    }

    // Bottom-up subtree counts, subtree total prefill work tokens, multi-turn depth sums,
    // and flat CSR active-child adjacency lists.
    let mut term_count: Vec<u64> = vec![0; v_len];
    let mut sub_count: Vec<u64> = vec![0; v_len];
    let mut sub_depth_sum: Vec<u64> = vec![0; v_len];
    let mut sub_work_tokens: Vec<u64> = vec![0; v_len];

    for (i, &h) in heads.iter().enumerate() {
        if i.is_multiple_of(1024) {
            scratch.check()?;
        }
        let idx = h as usize;
        term_count[idx] += 1;
        sub_count[idx] += 1;
        sub_depth_sum[idx] += nodes[idx].depth as u64;
        sub_work_tokens[idx] = sub_work_tokens[idx].saturating_add(cum_tokens[idx]);
    }

    let mut child_degree: Vec<u32> = vec![0; v_len];
    for v in (0..v_len).rev() {
        if v.is_multiple_of(1024) {
            scratch.check()?;
        }
        if sub_count[v] == 0 {
            continue;
        }
        if let Some(p) = nodes[v].parent {
            let p = p as usize;
            sub_count[p] += sub_count[v];
            sub_depth_sum[p] += sub_depth_sum[v];
            sub_work_tokens[p] = sub_work_tokens[p].saturating_add(sub_work_tokens[v]);
            child_degree[p] += 1;
        }
    }

    // Build flat CSR children array in O(|V|).
    let mut child_offsets: Vec<usize> = vec![0; v_len + 1];
    for v in 0..v_len {
        child_offsets[v + 1] = child_offsets[v] + (child_degree[v] as usize);
    }
    let mut child_ids: Vec<u32> = vec![0; child_offsets[v_len]];
    let mut cursor = child_offsets[..v_len].to_vec();
    for v in 0..v_len {
        if sub_count[v] == 0 {
            continue;
        }
        if let Some(p) = nodes[v].parent {
            let p = p as usize;
            child_ids[cursor[p]] = v as u32;
            cursor[p] += 1;
        }
    }

    // Collect active roots into a max-heap by subtree token weight.
    let mut total_work_tokens = 0u64;
    let mut frontier: BinaryHeap<FrontierEntry> = BinaryHeap::new();
    for v in 0..v_len {
        if nodes[v].parent.is_none() && sub_count[v] > 0 {
            total_work_tokens = total_work_tokens.saturating_add(sub_work_tokens[v]);
            frontier.push(FrontierEntry {
                weight: sub_work_tokens[v],
                node_id: v as u32,
            });
        }
    }

    // Split overly heavy roots/subtrees ONLY when necessary to respect `max_load_imbalance` or
    // populate all `R` replicas, preserving maximum prefix locality inside each pinned subtree.
    let target_per_replica = (total_work_tokens as f64) / (r as f64);
    let max_unit_weight = ((target_per_replica * (1.0 + cfg.max_load_imbalance)).ceil() as u64)
        .max(1);
    let mut terminal_remainders: Vec<(u32, u64, u64)> = Vec::new();
    let mut unsplit_heavy: Vec<FrontierEntry> = Vec::new();

    if r > 1 {
        let mut split_iters = 0usize;
        while let Some(top) = frontier.peek().copied() {
            if split_iters.is_multiple_of(1024) {
                scratch.check()?;
            }
            split_iters += 1;
            let u = top.node_id as usize;
            let c_start = child_offsets[u];
            let c_end = child_offsets[u + 1];
            let has_children = c_start < c_end;
            let need_more_units = frontier.len() + unsplit_heavy.len() < r;
            let too_heavy = top.weight > max_unit_weight;

            if !too_heavy && !need_more_units {
                break;
            }
            frontier.pop();
            if !has_children {
                unsplit_heavy.push(top);
                continue;
            }
            if term_count[u] > 0 {
                let rem_w = term_count[u].saturating_mul(cum_tokens[u]);
                terminal_remainders.push((top.node_id, rem_w, term_count[u]));
            }
            for &c in &child_ids[c_start..c_end] {
                frontier.push(FrontierEntry {
                    weight: sub_work_tokens[c as usize],
                    node_id: c,
                });
            }
        }
    }

    // Gather final disjoint assignment units sorted descending by token weight (LPT scheduling).
    // `(node_id, weight, traj_count, is_terminal_only)`
    let mut units: Vec<(u32, u64, u64, bool)> =
        Vec::with_capacity(frontier.len() + unsplit_heavy.len() + terminal_remainders.len());
    for e in frontier.into_iter().chain(unsplit_heavy) {
        units.push((e.node_id, e.weight, sub_count[e.node_id as usize], false));
    }
    for (nid, w, cnt) in terminal_remainders {
        units.push((nid, w, cnt, true));
    }
    units.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut replica_heap: BinaryHeap<ReplicaLoadEntry> = (0..r)
        .map(|rid| ReplicaLoadEntry {
            load: 0,
            replica_id: rid,
        })
        .collect();
    let mut replica_token_loads = vec![0u64; r];
    let mut replica_trajectory_counts = vec![0u64; r];
    let mut node_replica: Vec<u32> = vec![u32::MAX; v_len];
    scratch.reserve(units.len().saturating_mul(std::mem::size_of::<PrefixRoutingRule>()))?;
    let mut rules: Vec<PrefixRoutingRule> = Vec::with_capacity(units.len());

    for (nid, weight, traj_cnt, is_terminal_only) in units {
        let best = replica_heap.pop().expect("R >= 1");
        let rid = best.replica_id;
        let new_load = best.load.saturating_add(weight);
        replica_token_loads[rid] = new_load;
        replica_trajectory_counts[rid] = replica_trajectory_counts[rid].saturating_add(traj_cnt);
        replica_heap.push(ReplicaLoadEntry {
            load: new_load,
            replica_id: rid,
        });

        node_replica[nid as usize] = rid as u32;
        if !is_terminal_only {
            rules.push(PrefixRoutingRule {
                prefix_hash: nodes[nid as usize].hash,
                node_id: nid,
                depth: nodes[nid as usize].depth,
                replica_id: rid,
                trajectory_count: traj_cnt,
                subtree_tokens: weight,
                shared_prefix_tokens: cum_tokens[nid as usize],
            });
        }
    }

    // Top-down O(|V|) inheritance: every descendant inside a pinned subtree gets its ancestor's replica.
    for v in 0..v_len {
        if node_replica[v] == u32::MAX
            && let Some(p) = nodes[v].parent
            && node_replica[p as usize] != u32::MAX
        {
            node_replica[v] = node_replica[p as usize];
        }
    }

    let merkle_traj_replicas: Vec<usize> = heads
        .iter()
        .map(|&h| {
            let assigned = node_replica[h as usize];
            if assigned == u32::MAX {
                0
            } else {
                assigned as usize
            }
        })
        .collect();
    let random_traj_replicas: Vec<usize> = (0..s_len)
        .map(|i| deterministic_random_replica(i, r))
        .collect();

    // Exact bottom-up bitmask-OR distinct replica counts for BOTH Merkle and Random routing!
    let merkle_touches =
        count_distinct_replicas_per_node(nodes, heads, &merkle_traj_replicas, r, qctx)?;
    let random_touches =
        count_distinct_replicas_per_node(nodes, heads, &random_traj_replicas, r, qctx)?;

    let mut total_snap_tokens: u128 = 0;
    let mut rand_snap_cached: u128 = 0;
    let mut rand_snap_uncached: u128 = 0;
    let mut merkle_snap_cached: u128 = 0;
    let mut merkle_snap_uncached: u128 = 0;

    let mut total_mt_tokens: u128 = 0;
    let mut merkle_mt_cached: u128 = 0;
    let mut merkle_mt_uncached: u128 = 0;
    let mut l7_rand_mt_cached_f: f64 = 0.0;

    let r_f = r as f64;
    for v in 0..v_len {
        let k = sub_count[v];
        if k == 0 {
            continue;
        }
        let tok = nodes[v].token_count as u128;
        total_snap_tokens += (k as u128) * tok;

        let rt = random_touches[v].min(k);
        rand_snap_uncached += (rt as u128) * tok;
        rand_snap_cached += ((k - rt) as u128) * tok;

        let mt = merkle_touches[v].min(k);
        merkle_snap_uncached += (mt as u128) * tok;
        merkle_snap_cached += ((k - mt) as u128) * tok;

        // Exact multi-turn sequential prefill accounting (`uses = sum_{s in subtree} (D_s - d + 1)`).
        let depth_minus_1 = nodes[v].depth.saturating_sub(1) as u64;
        let uses = sub_depth_sum[v].saturating_sub(k.saturating_mul(depth_minus_1));
        if uses > 0 {
            total_mt_tokens += (uses as u128) * tok;
            let mt_misses = merkle_touches[v].min(uses);
            merkle_mt_uncached += (mt_misses as u128) * tok;
            merkle_mt_cached += ((uses - mt_misses) as u128) * tok;

            // Under stateless L7 random routing across `R` replicas with active-turn KV residency,
            // each of the `uses - 1` reuse turns hits the hot KV block with probability `1 / R`
            // (reduces identically to `uses - 1` when `R == 1`).
            l7_rand_mt_cached_f += (((uses - 1) as f64) / r_f) * (tok as f64);
        }
    }

    let random_routing_cached_tokens = rand_snap_cached.min(u64::MAX as u128) as u64;
    let random_routing_uncached_tokens = rand_snap_uncached.min(u64::MAX as u128) as u64;
    let random_routing_hit_ratio = if total_snap_tokens > 0 {
        (rand_snap_cached as f64) / (total_snap_tokens as f64)
    } else {
        0.0
    };
    let random_routing_cost_usd = compute_kv_cost_usd(
        random_routing_uncached_tokens,
        random_routing_cached_tokens,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    );

    let merkle_routing_cached_tokens = merkle_snap_cached.min(u64::MAX as u128) as u64;
    let merkle_routing_uncached_tokens = merkle_snap_uncached.min(u64::MAX as u128) as u64;
    let merkle_routing_hit_ratio = if total_snap_tokens > 0 {
        (merkle_snap_cached as f64) / (total_snap_tokens as f64)
    } else {
        0.0
    };
    let merkle_routing_cost_usd = compute_kv_cost_usd(
        merkle_routing_uncached_tokens,
        merkle_routing_cached_tokens,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    );

    let merkle_multiturn_hit_ratio = if total_mt_tokens > 0 {
        (merkle_mt_cached as f64) / (total_mt_tokens as f64)
    } else {
        0.0
    };
    let merkle_multiturn_cost_usd = compute_kv_cost_usd(
        merkle_mt_uncached.min(u64::MAX as u128) as u64,
        merkle_mt_cached.min(u64::MAX as u128) as u64,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    );

    let l7_rand_mt_cached = l7_rand_mt_cached_f.round().clamp(0.0, total_mt_tokens as f64) as u64;
    let l7_rand_mt_uncached = (total_mt_tokens.min(u64::MAX as u128) as u64)
        .saturating_sub(l7_rand_mt_cached);
    let stateless_l7_random_multiturn_hit_ratio = if total_mt_tokens > 0 {
        l7_rand_mt_cached_f / (total_mt_tokens as f64)
    } else {
        0.0
    };
    let stateless_l7_random_multiturn_cost_usd = compute_kv_cost_usd(
        l7_rand_mt_uncached,
        l7_rand_mt_cached,
        cfg.input_usd_per_1m,
        cfg.cached_input_usd_per_1m,
    );

    let routing_snapshot_savings_usd =
        sanitize_finite(random_routing_cost_usd - merkle_routing_cost_usd);
    let routing_multiturn_savings_usd =
        sanitize_finite(stateless_l7_random_multiturn_cost_usd - merkle_multiturn_cost_usd);
    let monthly_routing_savings_usd =
        sanitize_finite(routing_snapshot_savings_usd * cfg.monthly_scale_factor);
    let monthly_multiturn_routing_savings_usd =
        sanitize_finite(routing_multiturn_savings_usd * cfg.monthly_scale_factor);

    let max_load = replica_token_loads.iter().copied().max().unwrap_or(0) as f64;
    let avg_load = (replica_token_loads.iter().sum::<u64>() as f64) / r_f;
    let load_imbalance_ratio = if avg_load > 0.0 {
        sanitize_finite((max_load - avg_load) / avg_load).max(0.0)
    } else {
        0.0
    };

    Ok(ReplicaRoutingMetrics {
        num_replicas: r,
        random_routing_cached_tokens,
        random_routing_uncached_tokens,
        random_routing_hit_ratio,
        random_routing_cost_usd,
        merkle_routing_cached_tokens,
        merkle_routing_uncached_tokens,
        merkle_routing_hit_ratio,
        merkle_routing_cost_usd,
        stateless_l7_random_multiturn_hit_ratio,
        stateless_l7_random_multiturn_cost_usd,
        merkle_multiturn_hit_ratio,
        merkle_multiturn_cost_usd,
        routing_snapshot_savings_usd,
        routing_multiturn_savings_usd,
        monthly_routing_savings_usd,
        monthly_multiturn_routing_savings_usd,
        replica_token_loads,
        replica_trajectory_counts,
        load_imbalance_ratio,
        rules,
    })
}

/// Normalize dynamic cache-busting fields (ISO-8601 timestamps, dates, UUIDs, epoch timestamps,
/// and dynamic `request_id`/`trace_id`/`session_id`/`timestamp` values) into canonical placeholders.
pub fn normalize_dynamic_prompt_tokens(payload: &[u8]) -> Vec<u8> {
    const DYNAMIC_KEYS: &[&[u8]] = &[
        b"request_id",
        b"req_id",
        b"trace_id",
        b"span_id",
        b"session_id",
        b"correlation_id",
        b"run_id",
        b"invocation_id",
        b"current_time",
        b"timestamp",
        b"unix_ts",
        b"nonce",
        b"call_id",
    ];

    let n = payload.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;

    while i < n {
        // 1. Dynamic key=value or key: value fields (case-insensitive key match).
        if (i == 0 || !is_ident_byte(payload[i - 1]))
            && let Some((key_len, val_end)) = match_dynamic_kv(payload, i, DYNAMIC_KEYS)
        {
            out.extend_from_slice(&payload[i..i + key_len]);
            out.extend_from_slice(b"=<DYNAMIC>");
            i = val_end;
            continue;
        }

        // 2. Canonical 36-byte UUID (`8-4-4-4-12` hex digits).
        if i + 36 <= n
            && (i == 0 || !payload[i - 1].is_ascii_hexdigit())
            && is_uuid_36(&payload[i..i + 36])
            && (i + 36 == n || !payload[i + 36].is_ascii_hexdigit())
        {
            out.extend_from_slice(b"<UUID>");
            i += 36;
            continue;
        }

        // 3. ISO-8601 timestamp (`YYYY-MM-DD[T ]HH:MM:SS(.frac)?(Z|[+-]HH:?MM)?`) or ISO date.
        if i + 10 <= n
            && (i == 0 || !payload[i - 1].is_ascii_digit())
            && is_iso_date_10(&payload[i..i + 10])
        {
            if let Some(ts_len) = match_iso_timestamp_len(&payload[i..]) {
                out.extend_from_slice(b"<TIMESTAMP>");
                i += ts_len;
                continue;
            }
            if i + 10 == n || !payload[i + 10].is_ascii_digit() {
                out.extend_from_slice(b"<DATE>");
                i += 10;
                continue;
            }
        }

        // 4. Standalone 10..=19 digit Unix epoch timestamp.
        if payload[i].is_ascii_digit() && (i == 0 || !is_ident_byte(payload[i - 1])) {
            let mut end = i;
            while end < n && payload[end].is_ascii_digit() {
                end += 1;
            }
            let dlen = end - i;
            if (10..=19).contains(&dlen) && (end == n || !is_ident_byte(payload[end])) {
                out.extend_from_slice(b"<EPOCH>");
                i = end;
                continue;
            }
        }

        out.push(payload[i]);
        i += 1;
    }

    out
}

fn match_dynamic_kv(b: &[u8], i: usize, keys: &[&[u8]]) -> Option<(usize, usize)> {
    let rest = &b[i..];
    for &key in keys {
        if rest.len() > key.len() + 1 && rest[..key.len()].eq_ignore_ascii_case(key) {
            let mut pos = key.len();
            // Optional closing quote around JSON key: `"request_id": "..."`
            if pos < rest.len() && rest[pos] == b'"' {
                pos += 1;
            }
            while pos < rest.len() && rest[pos] == b' ' {
                pos += 1;
            }
            if pos >= rest.len() || (rest[pos] != b'=' && rest[pos] != b':') {
                continue;
            }
            pos += 1;
            while pos < rest.len() && rest[pos] == b' ' {
                pos += 1;
            }
            if pos >= rest.len() {
                continue;
            }
            let val_end = if rest[pos] == b'"' || rest[pos] == b'\'' {
                let quote = rest[pos];
                let mut qpos = pos + 1;
                while qpos < rest.len() && rest[qpos] != quote && rest[qpos] != b'\n' {
                    qpos += 1;
                }
                if qpos < rest.len() && rest[qpos] == quote {
                    qpos + 1
                } else {
                    qpos
                }
            } else {
                let mut vpos = pos;
                while vpos < rest.len()
                    && !matches!(
                        rest[vpos],
                        b' ' | b'\t' | b'\r' | b'\n' | b',' | b';' | b'}' | b']' | b')'
                    )
                {
                    vpos += 1;
                }
                vpos
            };
            if val_end > pos {
                return Some((key.len(), i + val_end));
            }
        }
    }
    None
}

fn is_uuid_36(s: &[u8]) -> bool {
    if s.len() != 36 {
        return false;
    }
    for (idx, &c) in s.iter().enumerate() {
        let is_dash = matches!(idx, 8 | 13 | 18 | 23);
        if is_dash {
            if c != b'-' {
                return false;
            }
        } else if !c.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_iso_date_10(s: &[u8]) -> bool {
    s.len() >= 10
        && s[0..4].iter().all(u8::is_ascii_digit)
        && s[4] == b'-'
        && s[5..7].iter().all(u8::is_ascii_digit)
        && s[7] == b'-'
        && s[8..10].iter().all(u8::is_ascii_digit)
}

fn match_iso_timestamp_len(s: &[u8]) -> Option<usize> {
    if s.len() < 19 {
        return None;
    }
    if !matches!(s[10], b'T' | b't' | b' ') {
        return None;
    }
    if !(s[11..13].iter().all(u8::is_ascii_digit)
        && s[13] == b':'
        && s[14..16].iter().all(u8::is_ascii_digit)
        && s[16] == b':'
        && s[17..19].iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    let mut pos = 19usize;
    if pos < s.len() && s[pos] == b'.' {
        let frac_start = pos + 1;
        let mut f = frac_start;
        while f < s.len() && s[f].is_ascii_digit() {
            f += 1;
        }
        if f > frac_start {
            pos = f;
        }
    }
    if pos < s.len() {
        if matches!(s[pos], b'Z' | b'z') {
            pos += 1;
        } else if (s[pos] == b'+' || s[pos] == b'-') && pos + 5 <= s.len() {
            if pos + 6 <= s.len()
                && s[pos + 1..pos + 3].iter().all(u8::is_ascii_digit)
                && s[pos + 3] == b':'
                && s[pos + 4..pos + 6].iter().all(u8::is_ascii_digit)
            {
                pos += 6;
            } else if s[pos + 1..pos + 5].iter().all(u8::is_ascii_digit) {
                pos += 5;
            }
        }
    }
    Some(pos)
}

// ================================================================================================
// TrajectDb Integration Helpers
// ================================================================================================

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

fn span_effective_tenant(sp: &Span) -> String {
    for k in ["tenant_id", "project_id", "org_id", "workspace_id"] {
        if let Some(val) = sp.attributes.get(k) {
            match val {
                JsonValue::String(s) if !s.trim().is_empty() => return s.trim().to_string(),
                JsonValue::Int(i) => return i.to_string(),
                _ => {}
            }
        }
    }
    String::new()
}

fn resolve_span_reward(sp: &Span, reward_by_trace: &HashMap<TraceId, f64>) -> f64 {
    if let Some(&r) = reward_by_trace.get(&sp.trace_id) {
        return sanitize_finite(r);
    }
    if let Some(r) = sp.attributes.get("reward").and_then(|v| v.as_f64()) {
        return sanitize_finite(r);
    }
    0.0
}

fn format_chat_message_payload(msg: ChatMessage) -> (String, Vec<u8>) {
    let mut out = if let Some(mut name) = msg.name {
        name.reserve(msg.content.len() + 1);
        name.push('\n');
        name.push_str(&msg.content);
        name
    } else {
        msg.content
    };
    for tc in &msg.tool_calls {
        out.reserve(tc.name.len() + tc.arguments.len() + 3);
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&tc.name);
        out.push('(');
        out.push_str(&tc.arguments);
        out.push(')');
    }
    (msg.role, out.into_bytes())
}

fn parse_merkle_chunk_role_and_payload(raw_bytes: Vec<u8>) -> (String, Vec<u8>) {
    if let Ok(s) = std::str::from_utf8(&raw_bytes)
        && let Ok(val) = json::parse(s)
        && let Some(msg) = ChatMessage::from_json_owned(val)
    {
        return format_chat_message_payload(msg);
    }
    ("blob".to_string(), raw_bytes)
}

// ================================================================================================
// Unit Tests
// ================================================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(id: &str, failed: bool, reward: f64, cost_usd: f64) -> TrajectoryMeta {
        TrajectoryMeta {
            span_id: format!("span-{id}"),
            trace_id: format!("trace-{id}"),
            failed,
            reward,
            latency_ms: 120.0,
            cost_usd,
            model: "claude-sonnet-4".into(),
            tenant_id: "tenant-alpha".into(),
        }
    }

    #[test]
    fn test_luhn_and_pii_detectors_accuracy_and_false_positives() {
        // Valid Luhn cards
        assert!(luhn_valid(&[4, 5, 3, 2, 0, 1, 5, 1, 1, 2, 8, 3, 0, 3, 6, 6]));
        assert!(luhn_valid(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]));
        // Invalid check digit
        assert!(!luhn_valid(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2]));
        // Too short
        assert!(!luhn_valid(&[4, 1, 1, 1, 1, 1]));

        // API keys
        assert_eq!(
            detect_pii_secrets(b"Authorization: Bearer sk-proj-0123456789abcdefghijklmno"),
            PiiSecretKind::ApiKey.bit_mask()
        );
        assert_eq!(
            detect_pii_secrets(b"aws_key=AKIAIOSFODNN7EXAMPLE"),
            PiiSecretKind::ApiKey.bit_mask()
        );
        assert_eq!(
            detect_pii_secrets(b"token=ghp_1234567890abcdefghijklmnopqrstuvwxyz"),
            PiiSecretKind::ApiKey.bit_mask()
        );
        // Must NOT false-positive on normal hyphenated identifiers containing `sk-`
        assert_eq!(
            detect_pii_secrets(b"task-scheduling-worker-pool-with-long-name-1234567890"),
            0
        );

        // Email
        assert_eq!(
            detect_pii_secrets(b"Contact alice.smith+ops@corp.example.io for access."),
            PiiSecretKind::Email.bit_mask()
        );
        assert_eq!(detect_pii_secrets(b"not-an-email @localhost a@b"), 0);

        // SSN (valid vs SSA-invalid area/group/serial)
        assert_eq!(
            detect_pii_secrets(b"applicant ssn: 123-45-6789 verified"),
            PiiSecretKind::Ssn.bit_mask()
        );
        assert_eq!(detect_pii_secrets(b"invalid 000-45-6789 666-45-6789 901-45-6789 123-00-6789 123-45-0000"), 0);
        assert_eq!(detect_pii_secrets(b"date 2026-12-05 and long 1234-56-7890"), 0);

        // Credit cards (valid Luhn vs invalid Luhn)
        assert_eq!(
            detect_pii_secrets(b"card=4532-0151-1283-0366"),
            PiiSecretKind::CreditCard.bit_mask()
        );
        assert_eq!(
            detect_pii_secrets(b"card=4532-0151-1283-0367"),
            0
        );

        // JWT
        let jwt = b"Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        assert_eq!(detect_pii_secrets(jwt), PiiSecretKind::Jwt.bit_mask());

        // PEM Private key
        assert_eq!(
            detect_pii_secrets(b"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA"),
            PiiSecretKind::PrivateKey.bit_mask()
        );
    }

    #[test]
    fn inline_and_persisted_multipart_nodes_share_identity_and_display_text() {
        use crate::SpanId;

        let dir = std::env::temp_dir().join(format!("inline_parts_{}", SpanId::new_random().to_hex()));
        let db = TrajectDb::open_path(&dir).expect("open database");
        let turn = |uri: &str| {
            let source = json::parse(&format!(
                r#"{{"role":"user","parts":[{{"type":"text","content":"look"}},{{"type":"uri","uri":"{uri}"}}]}}"#
            ))
            .expect("message");
            Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "chat".into(),
                input_messages: vec![
                    ChatMessage::new("system", "look"),
                    ChatMessage::from_json(&source).expect("project message"),
                ],
                ..Span::default()
            }
        };
        db.ingest_span(turn("file:///a")).expect("persist message");
        // Insert uninterned spans directly to exercise the no-head fallback.
        db.inner.read().expect("read database").span_memtable.insert_batch(
            vec![turn("file:///a"), turn("file:///b")],
            2,
            3,
            1024,
        );
        let dag = FactorizedMerkleDag::from_db(&db, None).expect("build DAG");
        assert_eq!(dag.trajectory_count(), 3);
        assert_eq!(dag.node_count(), 3);
        for node in dag.nodes() {
            assert_eq!(node.payload.as_slice(), b"look");
            assert_eq!(node.token_count, 5);
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_semiring_pattern_and_pii_first_intro_node_exact() {
        let mut dag = FactorizedMerkleDag::new();
        let root = dag
            .intern_node(None, "system", b"Agent instructions v1".to_vec(), Some(10))
            .unwrap();
        let pii_branch = dag
            .intern_node(
                Some(root),
                "tool",
                b"fetched profile email=eng@example.com".to_vec(),
                Some(12),
            )
            .unwrap();
        let deep_secret = dag
            .intern_node(
                Some(pii_branch),
                "assistant",
                b"retrying with AKIAIOSFODNN7EXAMPLE and timeout".to_vec(),
                Some(14),
            )
            .unwrap();
        let clean_branch = dag
            .intern_node(Some(root), "assistant", b"all checks passed".to_vec(), Some(8))
            .unwrap();

        dag.add_trajectory_with_head(deep_secret, meta("t1", true, 0.0, 0.05))
            .unwrap();
        dag.add_trajectory_with_head(pii_branch, meta("t2", false, 1.0, 0.02))
            .unwrap();
        dag.add_trajectory_with_head(clean_branch, meta("t3", false, 1.0, 0.01))
            .unwrap();

        let pii = dag.scan_pii_secrets_semiring().unwrap();
        assert_eq!(pii.nodes_evaluated, 4);
        assert_eq!(pii.matched_trajectories.len(), 2);
        let m0 = &pii.matched_trajectories[0];
        assert_eq!(m0.trajectory_idx, 0);
        assert!(m0.has_kind(PiiSecretKind::Email));
        assert!(m0.has_kind(PiiSecretKind::ApiKey));
        assert_eq!(m0.first_intro_node, pii_branch);
        assert_eq!(
            m0.first_intro_by_kind[PiiSecretKind::Email.bit_index()],
            Some(pii_branch)
        );
        assert_eq!(
            m0.first_intro_by_kind[PiiSecretKind::ApiKey.bit_index()],
            Some(deep_secret)
        );
        assert_eq!(
            pii.per_kind_introducing_node_counts[PiiSecretKind::Email.bit_index()],
            1
        );
        assert_eq!(
            pii.per_kind_trajectory_counts[PiiSecretKind::Email.bit_index()],
            2
        );

        let pat = dag
            .scan_patterns_semiring(&["TIMEOUT", "instructions"], true)
            .unwrap();
        assert_eq!(pat.matched_trajectories.len(), 3);
        assert_eq!(pat.per_pattern_trajectory_counts, vec![1, 3]);
        assert_eq!(pat.per_pattern_introducing_node_counts, vec![1, 1]);
        assert_eq!(pat.matched_trajectories[0].first_intro_node, root);
        assert!(pat.to_json().get("matched_count").is_some());
        assert!(pii.to_json().get("per_kind_trajectory_counts").is_some());
    }

    #[test]
    fn test_bm25_factorized_matches_flat_oracle_exact() {
        let mut dag = FactorizedMerkleDag::new();
        let docs: &[&[(&str, &str)]] = &[
            &[
                ("system", "rust database query engine"),
                ("user", "optimize merkle dag bm25 search"),
                ("assistant", "merkle dag factorized bm25 executes in linear time"),
            ],
            &[
                ("system", "rust database query engine"),
                ("user", "debug deadlock timeout in scheduler"),
                ("assistant", "scheduler deadlock fixed with ordered locks"),
            ],
            &[
                ("system", "rust database query engine"),
                ("user", "optimize merkle dag bm25 search"),
                ("assistant", "standard inverted index fallback without merkle"),
            ],
            &[
                ("system", "python notebook helper"),
                ("user", "plot csv histogram"),
                ("assistant", "generated matplotlib chart"),
            ],
        ];
        for (i, turns) in docs.iter().enumerate() {
            let inputs: Vec<TurnInput<'_>> = turns
                .iter()
                .map(|(r, p)| TurnInput::new(r, p.as_bytes()))
                .collect();
            dag.add_trajectory(&inputs, meta(&format!("d{i}"), false, 1.0, 0.01))
                .unwrap();
        }

        let query = "merkle bm25 database";
        let res = dag.search_bm25_factorized(query, 10).unwrap();
        assert_eq!(res.hits.len(), 3);

        // Brute-force flat BM25 oracle over materialized concatenated docs.
        let qterms = parse_bm25_query_terms(query);
        let n = docs.len() as f64;
        let mut doc_tfs = Vec::new();
        let mut doc_lens = Vec::new();
        let mut df = vec![0u64; qterms.len()];
        for turns in docs {
            let flat = turns
                .iter()
                .map(|(_, p)| *p)
                .collect::<Vec<_>>()
                .join("\n");
            let mut tf = vec![0u32; qterms.len()];
            let dl = count_tokens_and_query_tf(flat.as_bytes(), &qterms, &mut tf);
            for (d, &c) in df.iter_mut().zip(tf.iter()) {
                if c > 0 {
                    *d += 1;
                }
            }
            doc_tfs.push(tf);
            doc_lens.push(dl);
        }
        let avgdl = (doc_lens.iter().sum::<u64>() as f64 / n).max(1.0);
        let idf: Vec<f64> = df
            .iter()
            .map(|&d| (((n - d as f64 + 0.5) / (d as f64 + 0.5)) + 1.0).ln())
            .collect();

        for hit in &res.hits {
            let dl = doc_lens[hit.trajectory_idx] as f64;
            let tf = &doc_tfs[hit.trajectory_idx];
            let mut expected = 0.0;
            for t in 0..qterms.len() {
                if tf[t] > 0 {
                    let tf_f = tf[t] as f64;
                    expected +=
                        idf[t] * (tf_f * 2.2) / (tf_f + 1.2 * (0.25 + 0.75 * dl / avgdl));
                }
            }
            assert!(
                (hit.score - expected).abs() < 1e-12,
                "score mismatch for traj {}: got {} expected {}",
                hit.trajectory_idx,
                hit.score,
                expected
            );
            assert_eq!(hit.doc_len, doc_lens[hit.trajectory_idx]);
            assert_eq!(hit.term_frequencies, doc_tfs[hit.trajectory_idx]);
        }
        assert!(res.to_json().get("hits").is_some());
    }

    #[test]
    fn test_causal_failure_fork_discovery_exact_stats() {
        let mut dag = FactorizedMerkleDag::new();
        let root = dag
            .intern_node(None, "system", b"Shared coding agent root".to_vec(), Some(100))
            .unwrap();
        let good_fork = dag
            .intern_node(
                Some(root),
                "tool",
                b"run_safe_sql_v2".to_vec(),
                Some(20),
            )
            .unwrap();
        let bad_fork = dag
            .intern_node(
                Some(root),
                "tool",
                b"run_broken_legacy_sql_v1".to_vec(),
                Some(20),
            )
            .unwrap();

        // Good fork: 100 trajectories, 5 failures (5% fail rate).
        for i in 0..100 {
            let failed = i < 5;
            dag.add_trajectory_with_head(
                good_fork,
                meta(&format!("g{i}"), failed, if failed { 0.0 } else { 1.0 }, 0.10),
            )
            .unwrap();
        }
        // Bad fork: 100 trajectories, 85 failures (85% fail rate).
        for i in 0..100 {
            let failed = i < 85;
            dag.add_trajectory_with_head(
                bad_fork,
                meta(&format!("b{i}"), failed, if failed { 0.0 } else { 1.0 }, 0.20),
            )
            .unwrap();
        }

        let report = dag
            .discover_causal_failure_forks(&CausalForkConfig::default())
            .unwrap();
        assert_eq!(report.findings.len(), 1);
        let top = &report.findings[0];
        assert_eq!(top.child_node, bad_fork);
        assert_eq!(top.parent_node, root);
        assert!((top.parent_fail_rate - 0.45).abs() < 1e-12);
        assert!((top.child_fail_rate - 0.85).abs() < 1e-12);
        assert!((top.failure_rate_lift - 0.40).abs() < 1e-12);
        // Exact chi2 for 2x2 table [[85, 15], [5, 95]]: 200*(85*95 - 15*5)^2 / (100*100*90*110)
        let expected_chi2 = 200.0 * (85.0 * 95.0 - 15.0 * 5.0_f64).powi(2)
            / (100.0 * 100.0 * 90.0 * 110.0);
        assert!((top.chi2 - expected_chi2).abs() < 1e-9);
        assert!(top.mutual_information_bits > 0.4);
        assert!((top.wasted_cost_usd - 17.0).abs() < 1e-9);
        assert!(report.to_json().get("findings").is_some());
    }

    #[test]
    fn test_counterfactual_dynamic_root_collapse_and_replica_routing() {
        let mut dag = FactorizedMerkleDag::new();
        // 64 distinct sessions with dynamic timestamps/UUIDs in turn 1, sharing identical static body
        // and identical turn 2 tool definitions.
        for s in 0..64 {
            let root_text = format!(
                "You are an SRE agent. timestamp=2026-12-05T12:{:02}:{:02}Z request_id=550e8400-e29b-41d4-a716-44665544{:04x}\nStatic instructions.",
                s / 60,
                s % 60,
                s
            );
            let r = dag
                .intern_node(None, "system", root_text.into_bytes(), Some(1000))
                .unwrap();
            let t2 = dag
                .intern_node(Some(r), "system", b"Shared tool definitions schema".to_vec(), Some(500))
                .unwrap();
            let branch = dag
                .intern_node(
                    Some(t2),
                    "user",
                    format!("Cluster workflow #{}", s % 8).into_bytes(),
                    Some(200),
                )
                .unwrap();
            for j in 0..4 {
                let leaf = dag
                    .intern_node(
                        Some(branch),
                        "assistant",
                        format!("Response step {j}").into_bytes(),
                        Some(100),
                    )
                    .unwrap();
                dag.add_trajectory_with_head(leaf, meta(&format!("s{s}_{j}"), false, 1.0, 0.05))
                    .unwrap();
            }
        }

        let res = dag
            .simulate_kv_counterfactual_and_routing(&KvCounterfactualConfig {
                num_gpu_replicas: 8,
                strip_dynamic_root_prefix: true,
                ..KvCounterfactualConfig::default()
            })
            .unwrap();

        assert_eq!(res.baseline.unique_roots, 64);
        assert_eq!(res.counterfactual.unique_roots, 1);
        assert!(res.counterfactual.kv_hit_ratio > res.baseline.kv_hit_ratio);
        assert!(res.counterfactual_snapshot_savings_usd > 0.0);
        assert!(res.routing.merkle_routing_hit_ratio >= res.routing.random_routing_hit_ratio);
        assert!(
            res.routing.merkle_multiturn_hit_ratio
                > res.routing.stateless_l7_random_multiturn_hit_ratio
        );
        assert!(!res.routing.rules.is_empty());
        assert!(res.to_json().get("routing").is_some());
    }

    #[test]
    fn test_cycle_rejection_and_deep_chain_stack_safety() {
        // 1. Cycle rejection via `from_raw_nodes`
        let h_a = compute_prefix_hash(None, "user", b"A");
        let h_b = compute_prefix_hash(Some(h_a), "assistant", b"B");
        let cyclic = vec![
            RawDagNode {
                hash: h_a,
                parent_hash: Some(h_b),
                role: "user".into(),
                payload: b"A".to_vec(),
                token_count: Some(1),
            },
            RawDagNode {
                hash: h_b,
                parent_hash: Some(h_a),
                role: "assistant".into(),
                payload: b"B".to_vec(),
                token_count: Some(1),
            },
        ];
        let err = FactorizedMerkleDag::from_raw_nodes(cyclic, Vec::new()).unwrap_err();
        assert!(matches!(err, DbError::Corruption(_)));

        // 2. Stack safety on a 10,000-deep chain in unit test (50,000 tested in E2E)
        let mut dag = FactorizedMerkleDag::with_capacity(10_000, 1);
        let mut p = None;
        for i in 0..10_000u32 {
            let payload = if i == 0 {
                b"origin needle_token secret=AKIAIOSFODNN7EXAMPLE".to_vec()
            } else {
                format!("step {i}").into_bytes()
            };
            p = Some(dag.intern_node(p, "assistant", payload, Some(4)).unwrap());
        }
        dag.add_trajectory_with_head(p.unwrap(), meta("deep", false, 1.0, 1.0))
            .unwrap();
        let pii = dag.scan_pii_secrets_semiring().unwrap();
        assert_eq!(pii.matched_trajectories.len(), 1);
        assert_eq!(pii.matched_trajectories[0].first_intro_node, 0);
        let bm25 = dag.search_bm25_factorized("needle_token", 5).unwrap();
        assert_eq!(bm25.hits.len(), 1);
        assert_eq!(bm25.hits[0].term_frequencies, vec![1]);
    }

    #[test]
    fn test_merkle_dag_queries_enforce_memory_budget_and_cancel() {
        use crate::engine::{DbConfig, TrajectDb};
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "tdb_dag_budget_test_{}",
            SpanId::new_random().to_hex()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.max_query_memory_bytes = 2 * 1024 * 1024; // 2 MiB budget
        let db = TrajectDb::open(cfg).expect("open db");

        // Ingest 160 LLM spans each with a unique 20 KiB turn (~3.2 MiB unique prompt text > 2 MiB
        // budget) organized under a shared root with two child branches so causal fork discovery
        // has a genuine multi-child fork to report.
        let shared_sys = ChatMessage::new("system", "shared_system_prompt_prefix");
        let fork_ok = ChatMessage::new("user", "branch_healthy_route");
        let fork_fail = ChatMessage::new("user", "branch_failing_route_preview");
        let mut batch = Vec::with_capacity(160);
        for i in 0..160usize {
            let failing = i < 80;
            let branch = if failing {
                fork_fail.clone()
            } else {
                fork_ok.clone()
            };
            let unique_pad = format!("turn_{i:04}_needle_{}", "x".repeat(20 * 1024));
            let sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("llm_{i}"),
                kind: SpanKind::Llm,
                status: if failing {
                    SpanStatus::Error
                } else {
                    SpanStatus::Ok
                },
                start_ns: 1_700_000_000_000_000_000 + i as u64,
                end_ns: 1_700_000_000_000_100_000 + i as u64,
                input_messages: vec![
                    shared_sys.clone(),
                    branch,
                    ChatMessage::new("assistant", unique_pad),
                ],
                ..Span::default()
            };
            batch.push(sp);
        }
        db.ingest_spans(batch).expect("ingest spans");
        db.flush().expect("flush spans");

        // Control: re-opening the same store with a generous budget succeeds for every operator
        // across both SQL and all 5 REST routes.
        let make_post = |path: &str, body: &str| crate::server::http::HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: body.as_bytes().to_vec(),
        };
        drop(db);
        {
            let mut large_cfg = DbConfig::new(&dir);
            large_cfg.auto_sketch_embeddings = false;
            large_cfg.async_secondary_indexing = false;
            large_cfg.max_query_memory_bytes = 64 * 1024 * 1024;
            let large_db = TrajectDb::open(large_cfg).expect("open large-budget db");
            for sql in [
                "SCAN MERKLE_PII LIMIT 5",
                "SCAN MERKLE_PATTERNS ('turn_0001_needle') LIMIT 5",
                "SEARCH MERKLE_BM25 'turn_0001_needle' LIMIT 5",
                "DISCOVER CAUSAL_FORKS MIN_SUPPORT 5 LIMIT 1",
                "SIMULATE KV_ROUTING REPLICAS 4",
                "SIMULATE KV_ROUTING REPLICAS 4 NO_STRIP_DYNAMIC",
            ] {
                let res = large_db
                    .query(sql)
                    .unwrap_or_else(|e| panic!("control '{sql}' failed under 64 MiB: {e}"));
                if sql.starts_with("DISCOVER") {
                    assert_eq!(res.rows.len(), 1);
                    assert!(
                        res.rows[0][12]
                            .as_str()
                            .unwrap_or("")
                            .contains("branch_failing_route_preview")
                    );
                }
            }
            for (path, body) in [
                ("/api/v1/merkle/scan-pii", r#"{"limit":5}"#),
                (
                    "/api/v1/merkle/scan-patterns",
                    r#"{"patterns":["turn_0001_needle"],"limit":5}"#,
                ),
                (
                    "/api/v1/merkle/bm25",
                    r#"{"query":"turn_0001_needle","top_k":5}"#,
                ),
                (
                    "/api/v1/merkle/causal-forks",
                    r#"{"min_support":5,"top_k":1}"#,
                ),
                (
                    "/api/v1/merkle/simulate-kv",
                    r#"{"replicas":4,"strip_dynamic_root_prefix":true}"#,
                ),
                (
                    "/api/v1/merkle/simulate-kv",
                    r#"{"replicas":4,"strip_dynamic_root_prefix":false}"#,
                ),
            ] {
                let resp = crate::server::routes::handle_request(&large_db, &make_post(path, body));
                assert_eq!(
                    resp.status, 200,
                    "REST control {path} {body} failed under 64 MiB: {}",
                    String::from_utf8_lossy(&resp.body)
                );
            }
        }

        // Under the 2 MiB budget: payload-loading operators MUST fail with ResourceExhausted.
        let mut tight_cfg = DbConfig::new(&dir);
        tight_cfg.auto_sketch_embeddings = false;
        tight_cfg.async_secondary_indexing = false;
        tight_cfg.max_query_memory_bytes = 2 * 1024 * 1024;
        let tight_db = TrajectDb::open(tight_cfg).expect("open tight-budget db");

        for sql in [
            "SCAN MERKLE_PII LIMIT 5",
            "SCAN MERKLE_PATTERNS ('turn_0001_needle') LIMIT 5",
            "SEARCH MERKLE_BM25 'turn_0001_needle' LIMIT 5",
            "SIMULATE KV_ROUTING REPLICAS 4",
        ] {
            let err = tight_db
                .query(sql)
                .expect_err(&format!("'{sql}' must enforce the 2 MiB query memory budget"));
            assert!(
                matches!(err, DbError::ResourceExhausted(_)),
                "expected ResourceExhausted for '{sql}', got {err:?}"
            );
        }

        // REST routes under tight 2 MiB budget: payload-loading routes MUST return 429, while
        // header-only causal-forks and non-stripping simulate-kv MUST succeed with 200.
        for (path, body) in [
            ("/api/v1/merkle/scan-pii", r#"{"limit":5}"#),
            (
                "/api/v1/merkle/scan-patterns",
                r#"{"patterns":["turn_0001_needle"],"limit":5}"#,
            ),
            (
                "/api/v1/merkle/bm25",
                r#"{"query":"turn_0001_needle","top_k":5}"#,
            ),
            (
                "/api/v1/merkle/simulate-kv",
                r#"{"replicas":4,"strip_dynamic_root_prefix":true}"#,
            ),
        ] {
            let resp = crate::server::routes::handle_request(&tight_db, &make_post(path, body));
            assert_eq!(
                resp.status, 429,
                "REST {path} {body} must return 429 under 2 MiB budget, got {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        for (path, body) in [
            (
                "/api/v1/merkle/causal-forks",
                r#"{"min_support":5,"top_k":1}"#,
            ),
            (
                "/api/v1/merkle/simulate-kv",
                r#"{"replicas":4,"strip_dynamic_root_prefix":false}"#,
            ),
        ] {
            let resp = crate::server::routes::handle_request(&tight_db, &make_post(path, body));
            assert_eq!(
                resp.status, 200,
                "header-only REST {path} {body} must succeed under 2 MiB budget, got {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }

        // Header-only SQL `SIMULATE KV_ROUTING ... NO_STRIP_DYNAMIC` also fits within 2 MiB.
        let kv_hdr = tight_db
            .query("SIMULATE KV_ROUTING REPLICAS 4 NO_STRIP_DYNAMIC")
            .expect("SIMULATE KV_ROUTING NO_STRIP_DYNAMIC must fit in 2 MiB via header-only traversal");
        assert_eq!(kv_hdr.rows.len(), 1);

        // DISCOVER CAUSAL_FORKS works from node headers and only loads previews for the returned
        // top-K rows, so it succeeds within the 2 MiB budget and returns the exact preview.
        let disc = tight_db
            .query("DISCOVER CAUSAL_FORKS MIN_SUPPORT 5 LIMIT 1")
            .expect("DISCOVER CAUSAL_FORKS LIMIT 1 must fit in 2 MiB via header-only traversal");
        assert_eq!(disc.rows.len(), 1);
        assert!(
            disc.rows[0][12]
                .as_str()
                .unwrap_or("")
                .contains("branch_failing_route_preview")
        );

        // Post-build compute kernel memory budget and cooperative cancellation enforcement.
        let (hdr_dag, _, _) = FactorizedMerkleDag::from_db_headers_only_with_role_and_ctx(
            &tight_db,
            None,
            None,
            &tight_db.default_query_ctx(None),
        )
        .expect("header-only build");
        let tiny_mem_ctx = crate::query::executor::QueryExecutionContext::new(
            None,
            1024, // 1 KiB — too small for BM25 tf_flat or replica bitsets
            None,
        );
        let many_terms = (0..64)
            .map(|i| format!("term_{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(matches!(
            hdr_dag.search_bm25_factorized_with_ctx(&many_terms, 5, Some(&tiny_mem_ctx)),
            Err(DbError::ResourceExhausted(_))
        ));
        let wide_kv_cfg = KvCounterfactualConfig {
            num_gpu_replicas: 512,
            strip_dynamic_root_prefix: false,
            ..Default::default()
        };
        assert!(matches!(
            hdr_dag.simulate_kv_counterfactual_and_routing_with_ctx(
                &wide_kv_cfg,
                Some(&tiny_mem_ctx)
            ),
            Err(DbError::ResourceExhausted(_))
        ));
        let cancelled_ctx = crate::query::executor::QueryExecutionContext::new(
            None,
            64 * 1024 * 1024,
            Some(Arc::new(AtomicBool::new(true))),
        );
        assert!(matches!(
            hdr_dag.scan_pii_secrets_semiring_with_ctx(Some(&cancelled_ctx)),
            Err(DbError::QueryCancelled(_))
        ));
        assert!(matches!(
            hdr_dag.scan_patterns_semiring_with_ctx(&["needle"], false, Some(&cancelled_ctx)),
            Err(DbError::QueryCancelled(_))
        ));
        assert!(matches!(
            hdr_dag.search_bm25_factorized_with_ctx("needle", 5, Some(&cancelled_ctx)),
            Err(DbError::QueryCancelled(_))
        ));
        assert!(matches!(
            hdr_dag.discover_causal_failure_forks_with_ctx(
                &CausalForkConfig::default(),
                Some(&cancelled_ctx)
            ),
            Err(DbError::QueryCancelled(_))
        ));
        assert!(matches!(
            hdr_dag.simulate_kv_counterfactual_and_routing_with_ctx(
                &wide_kv_cfg,
                Some(&cancelled_ctx)
            ),
            Err(DbError::QueryCancelled(_))
        ));

        // Pre-cancelled query context (KILL QUERY) must cancel immediately.
        let cancelled = Arc::new(AtomicBool::new(true));
        let cancel_err = tight_db
            .query_with_cancel(
                "DISCOVER CAUSAL_FORKS MIN_SUPPORT 5 LIMIT 1",
                None,
                "dag_cancel_sess",
                Some(cancelled),
            )
            .expect_err("cancelled DISCOVER CAUSAL_FORKS must fail");
        assert!(
            matches!(cancel_err, DbError::QueryCancelled(_)),
            "expected QueryCancelled, got {cancel_err:?}"
        );

        drop(tight_db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
