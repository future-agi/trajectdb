//! Pure-Rust HNSW (Hierarchical Navigable Small World) Vector Index with SQ8 Scalar Quantization,
//! Cosine/L2/Dot metrics, persistence (`.thnsw`), and a deterministic zero-API semantic sketch embedder.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};

use crate::codec::compress::CompressionProfile;
use crate::codec::lz4;
use crate::codec::tensor::{decode_f32_tensor_lossless, encode_f32_tensor_lossless, MAX_TENSOR_ELEMS};
use crate::codec::varint;
use crate::crypto::blake3;
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};
use crate::model::ids::{Rng64, SpanId, TraceId};
use crate::storage::fulltext::for_each_token;

const THNSW_MAGIC: &[u8; 4] = b"THNS";
const THNSW_V3_MAGIC: &[u8; 4] = b"THN3";
const THNSW_V3_FLAG_EXACT_VECTORS: u8 = 0x01;
/// Chunked graph file for graphs above the single-block limit of `THN3`. This release reads it
/// and does not write it.
///
/// After the magic: the graph header as in `THN3`, the graph chunk count (`u32`), then per chunk
/// its node count (`u32`), its length (`u32`) and an LZ4 frame of whole nodes. Then one flag byte
/// and, with [`THNSW_V4_FLAG_EXACT_VECTORS`], the first node with an exact vector (`u64`), the
/// exact chunk count (`u32`) and per chunk its length (`u32`) and a `TV01` tensor of whole
/// vectors. A CRC32C of all of it ends the file. Deleted nodes are never in it.
const THNSW_V4_MAGIC: &[u8; 4] = b"THN4";
const THNSW_V4_FLAG_EXACT_VECTORS: u8 = 0x01;
/// The most bytes one graph chunk of a `THN4` file unpacks to.
const THNSW_V4_GRAPH_CHUNK_BYTES: usize = 64 * 1024 * 1024;
/// The most values one exact-vector chunk of a `THN4` file unpacks to.
const THNSW_V4_EXACT_CHUNK_ELEMS: usize = 16 * 1024 * 1024;
/// Maximum live vectors persisted in a single `.thnsw` file (matches the reader's cap).
pub(crate) const MAX_HNSW_NODES: usize = 10_000_000;
/// Compact `THN3` graph payload marking an index that exceeds the single-file persistence limit.
const THNSW_OVERSIZE_PAYLOAD: &[u8] = &[1, 0xFF, 0xFF, 0xFF, 0xFF, 0];
pub const DEFAULT_SKETCH_DIM: usize = 128;

#[cfg(test)]
thread_local! {
    static TEST_MAX_HNSW_GRAPH_BYTES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestHnswGraphLimitGuard {
    prev: Option<usize>,
}

#[cfg(test)]
impl TestHnswGraphLimitGuard {
    pub(crate) fn enter(limit_bytes: usize) -> Self {
        let prev = TEST_MAX_HNSW_GRAPH_BYTES.with(|c| c.replace(Some(limit_bytes)));
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for TestHnswGraphLimitGuard {
    fn drop(&mut self) {
        TEST_MAX_HNSW_GRAPH_BYTES.with(|c| c.set(self.prev));
    }
}

fn max_hnsw_graph_bytes() -> usize {
    #[cfg(test)]
    if let Some(limit) = TEST_MAX_HNSW_GRAPH_BYTES.with(|c| c.get()) {
        return limit;
    }
    u32::MAX as usize
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DistanceMetric {
    Cosine = 0,
    L2 = 1,
    Dot = 2,
}

#[derive(Debug, Clone)]
pub struct VectorHit {
    pub node_id: u32,
    pub trace_id: TraceId,
    pub span_id: SpanId,
    pub raw_trace_id: Option<String>,
    pub raw_span_id: Option<String>,
    pub distance: f32,
    pub similarity: f32,
}

impl VectorHit {
    pub fn display_trace_id(&self) -> String {
        self.raw_trace_id
            .clone()
            .unwrap_or_else(|| self.trace_id.to_hex())
    }

    pub fn display_span_id(&self) -> String {
        self.raw_span_id
            .clone()
            .unwrap_or_else(|| self.span_id.to_hex())
    }
}

/// SQ8 scalar-quantized vector (4x memory reduction vs f32).
#[derive(Debug, Clone)]
struct Sq8Vec {
    min: f32,
    scale: f32,
    codes: Vec<u8>,
}

/// **RaBitQ 1-Bit Randomized Binary Vector Quantization (Gao & Long, SIGMOD 2024)**:
/// Applies an exact orthogonal **Randomized Walsh-Hadamard Rotation (`D · H · x`)** to eliminate
/// axis-alignment & sparsity skew, then quantizes each rotated coordinate to 1 sign bit packed into
/// `ceil(dim / 64)` `u64` words (**32× smaller than f32** — 128-dim vector = 16 bytes!).
/// Enables 2-instruction hardware `XOR + POPCNT` candidate pruning before exact SIMD SQ8 rerank.
#[derive(Debug, Clone)]
struct RaBitQCode {
    bits: Vec<u64>,
}

/// Two-round orthogonal Randomized Walsh-Hadamard Rotation (`H · D2 · H · D1 · x`, `O(d log d)`):
/// Two independent Rademacher sign diagonals eliminate sparse 2-term / 4-term cancellation
/// while preserving exact inner products & L2 norms!
fn rabitq_hadamard_rotate(v: &[f32]) -> Vec<f32> {
    let n = v.len();
    let pow2 = n.next_power_of_two();
    let mut buf = vec![0.0f32; pow2];
    buf[..n].copy_from_slice(v);

    for seed in [0x9e37_79b9_7f4a_7c15u64, 0xd1b5_4a32_d192_ed03u64] {
        for (i, slot) in buf.iter_mut().enumerate() {
            let mut z = (i as u64).wrapping_add(seed);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            if (z >> 63) != 0 {
                *slot = -*slot;
            }
        }
        let mut h = 1usize;
        while h < pow2 {
            let step = h << 1;
            let mut i = 0usize;
            while i < pow2 {
                for j in i..i + h {
                    let a = buf[j];
                    let b = buf[j + h];
                    buf[j] = a + b;
                    buf[j + h] = a - b;
                }
                i += step;
            }
            h = step;
        }
    }
    buf
}

impl RaBitQCode {
    fn encode(v: &[f32]) -> Self {
        let rotated = rabitq_hadamard_rotate(v);
        let words = rotated.len().div_ceil(64).max(1);
        let mut bits = vec![0u64; words];
        for (i, &x) in rotated.iter().enumerate() {
            // Balanced tie-breaking on exact 0.0 avoids all-1 bias on sparse/zero vectors
            if x > 0.0 || (x == 0.0 && (i & 1) == 0) {
                bits[i / 64] |= 1u64 << (i & 63);
            }
        }
        Self { bits }
    }

    /// Exact RaBitQ / Charikar angular cosine distance estimator via hardware `XOR + POPCNT`:
    /// `est_cos = cos(pi * hamming / rotated_dim)` -> `dist = 1 - est_cos`.
    #[inline(always)]
    fn approx_cosine_dist(&self, other: &RaBitQCode, dim: usize) -> f32 {
        let rdim = dim.next_power_of_two().max(1);
        let ham = crate::query::simd::simd_rabitq_hamming_u64(&self.bits, &other.bits);
        let est_cos = (std::f32::consts::PI * (ham as f32) / (rdim as f32)).cos();
        1.0 - est_cos
    }
}

impl Sq8Vec {
    fn encode(v: &[f32]) -> Self {
        let mut min = f32::INFINITY;
        let mut max = f32::NEG_INFINITY;
        for &x in v {
            if x < min {
                min = x;
            }
            if x > max {
                max = x;
            }
        }
        let span = max - min;
        let scale = if span > 1e-12 { span / 255.0 } else { 1.0 };
        let codes = v
            .iter()
            .map(|&x| (((x - min) / scale).round().clamp(0.0, 255.0)) as u8)
            .collect();
        Self { min, scale, codes }
    }

    fn decode(&self) -> Vec<f32> {
        self.codes
            .iter()
            .map(|&c| self.min + (c as f32) * self.scale)
            .collect()
    }
}

#[derive(Debug, Clone)]
struct HnswNode {
    trace_id: TraceId,
    span_id: SpanId,
    vector: Sq8Vec,
    rabitq: RaBitQCode,
    /// True when the stored vector has zero (or non-finite) L2 norm, so its cosine distance is undefined.
    is_zero_norm: bool,
    /// neighbors[layer] = list of neighbor node_ids
    neighbors: Vec<Vec<u32>>,
}

#[derive(Clone, Copy)]
struct OrdF32(f32);

impl PartialEq for OrdF32 {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}
impl Eq for OrdF32 {}
impl PartialOrd for OrdF32 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for OrdF32 {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Candidate {
    dist: OrdF32,
    id: u32,
}

impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap by default
        self.dist.cmp(&other.dist).then_with(|| self.id.cmp(&other.id))
    }
}
impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MinCandidate {
    dist: OrdF32,
    id: u32,
}

impl Ord for MinCandidate {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap (reversed)
        other.dist.cmp(&self.dist).then_with(|| other.id.cmp(&self.id))
    }
}
impl PartialOrd for MinCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug)]
struct ExactStatsCache {
    elems: AtomicUsize,
    compressed_bytes: AtomicU64,
}

impl ExactStatsCache {
    fn new(elems: usize, compressed_bytes: u64) -> Self {
        Self {
            elems: AtomicUsize::new(elems),
            compressed_bytes: AtomicU64::new(compressed_bytes),
        }
    }

    fn get(&self, expected_elems: usize) -> Option<u64> {
        if self.elems.load(AtomicOrdering::Acquire) == expected_elems {
            let b = self.compressed_bytes.load(AtomicOrdering::Acquire);
            if b > 0 || expected_elems == 0 {
                return Some(b);
            }
        }
        None
    }

    fn set(&self, elems: usize, compressed_bytes: u64) {
        self.compressed_bytes
            .store(compressed_bytes, AtomicOrdering::Release);
        self.elems.store(elems, AtomicOrdering::Release);
    }
}

impl Clone for ExactStatsCache {
    fn clone(&self) -> Self {
        Self::new(
            self.elems.load(AtomicOrdering::Acquire),
            self.compressed_bytes.load(AtomicOrdering::Acquire),
        )
    }
}

/// Arena-allocated HNSW vector index with SQ8 + 1-bit RaBitQ search codes and
/// bit-exact lossless full-precision `f32` vector storage (`TV01` persistence).
#[derive(Debug, Clone)]
pub struct HnswIndex {
    dim: usize,
    metric: DistanceMetric,
    m: usize,
    m_max0: usize,
    ef_construction: usize,
    ef_search: usize,
    level_mult: f64,
    entry_point: Option<u32>,
    max_level: usize,
    nodes: Vec<HnswNode>,
    lookup: HashMap<(TraceId, SpanId), u32>,
    deleted_nodes: HashSet<u32>,
    rng: Rng64,
    compression_profile: CompressionProfile,
    /// First node index covered by `exact_vectors` (`0` for fresh indexes; `n` for legacy v1/v2 loads).
    exact_start_node: usize,
    /// Contiguous full-precision `f32` vectors (`(nodes.len() - exact_start_node) * dim` elements).
    exact_vectors: Vec<f32>,
    /// Cached compressed byte count for `exact_vectors` (`TV01` frame length).
    exact_stats_cache: ExactStatsCache,
}

impl HnswIndex {
    pub fn new(dim: usize, metric: DistanceMetric) -> Self {
        let m = 16usize;
        Self {
            dim: dim.max(1),
            metric,
            m,
            m_max0: m * 2,
            ef_construction: 64,
            ef_search: 48,
            level_mult: 1.0 / (m as f64).ln(),
            entry_point: None,
            max_level: 0,
            nodes: Vec::new(),
            lookup: HashMap::new(),
            deleted_nodes: HashSet::new(),
            rng: Rng64::from_seed(0x7472_616A_6563_7464),
            compression_profile: CompressionProfile::Balanced,
            exact_start_node: 0,
            exact_vectors: Vec::new(),
            exact_stats_cache: ExactStatsCache::new(0, 0),
        }
    }

    pub fn set_compression_profile(&mut self, profile: CompressionProfile) {
        if self.compression_profile != profile {
            self.compression_profile = profile;
            self.exact_stats_cache.set(0, 0);
        }
    }

    pub fn compression_profile(&self) -> CompressionProfile {
        self.compression_profile
    }

    pub fn len(&self) -> usize {
        self.nodes.len().saturating_sub(self.deleted_nodes.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// O(1) logical tombstone removal of `(trace_id, span_id)` from HNSW search results
    /// while preserving graph traversal connectivity. Compacted out automatically on `save()`.
    pub fn remove(&mut self, trace_id: TraceId, span_id: SpanId) -> bool {
        let Some(id) = self.lookup.remove(&(trace_id, span_id)) else {
            return false;
        };
        let idx = id as usize;
        if idx >= self.exact_start_node && idx < self.nodes.len() {
            let rel = idx - self.exact_start_node;
            if let Some(start) = rel.checked_mul(self.dim)
                && let Some(end) = start.checked_add(self.dim)
                && end <= self.exact_vectors.len()
            {
                self.exact_vectors[start..end].fill(0.0);
                self.exact_stats_cache.set(0, 0);
            }
        }
        self.deleted_nodes.insert(id)
    }

    /// Logical tombstone removal of every node belonging to any trace in `traces`.
    pub fn remove_traces(&mut self, traces: &HashSet<TraceId>) -> usize {
        if traces.is_empty() || self.lookup.is_empty() {
            return 0;
        }
        let matching: Vec<(TraceId, SpanId)> = self
            .lookup
            .keys()
            .filter(|(tid, _)| traces.contains(tid))
            .copied()
            .collect();
        let mut removed = 0usize;
        for (tid, sid) in matching {
            if self.remove(tid, sid) {
                removed += 1;
            }
        }
        removed
    }

    /// Returns `true` if a live (non-deleted) node exists for `(trace_id, span_id)`.
    pub fn contains(&self, trace_id: TraceId, span_id: SpanId) -> bool {
        self.lookup.contains_key(&(trace_id, span_id))
    }

    #[inline]
    fn is_excluded_from_search(&self, id: u32) -> bool {
        self.deleted_nodes.contains(&id)
            || (self.metric == DistanceMetric::Cosine && self.nodes[id as usize].is_zero_norm)
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    pub fn live_ids(&self) -> impl Iterator<Item = (TraceId, SpanId)> + '_ {
        self.lookup.keys().copied()
    }

    /// Retrieve the bit-exact full-precision `f32` vector for `node_id` if stored.
    /// Returns `None` for legacy v1/v2 `.thnsw` nodes that predate `TV01` lossless persistence.
    pub fn get_exact_vector(&self, node_id: u32) -> Option<&[f32]> {
        let idx = node_id as usize;
        if idx < self.exact_start_node || idx >= self.nodes.len() {
            return None;
        }
        let rel = idx - self.exact_start_node;
        let start = rel.checked_mul(self.dim)?;
        let end = start.checked_add(self.dim)?;
        self.exact_vectors.get(start..end)
    }

    /// Retrieve the bit-exact full-precision `f32` vector for `(trace_id, span_id)` if stored.
    pub fn get_exact_vector_for_span(&self, trace_id: TraceId, span_id: SpanId) -> Option<&[f32]> {
        let &id = self.lookup.get(&(trace_id, span_id))?;
        self.get_exact_vector(id)
    }

    /// Return `(raw_bytes, compressed_bytes)` for bit-exact `TV01` lossless vector storage.
    pub fn lossless_vector_stats(&self) -> (u64, u64) {
        let elems = self.exact_vectors.len();
        if elems == 0 {
            return (0, 0);
        }
        let raw_bytes = (elems as u64).saturating_mul(4);
        if let Some(cached) = self.exact_stats_cache.get(elems) {
            return (raw_bytes, cached);
        }
        let comp_bytes = if elems <= MAX_TENSOR_ELEMS {
            let profile = if elems > 4_000_000 {
                CompressionProfile::Fast
            } else {
                self.compression_profile
            };
            encode_f32_tensor_lossless(&self.exact_vectors, profile).len() as u64
        } else {
            raw_bytes
        };
        self.exact_stats_cache.set(elems, comp_bytes);
        (raw_bytes, comp_bytes)
    }

    /// Insert a vector for `(trace_id, span_id)`. Preserves exact `f32` bits when `raw_vec.len() == dim`
    /// while building fast SQ8 + RaBitQ search codes.
    pub fn insert(&mut self, trace_id: TraceId, span_id: SpanId, raw_vec: &[f32]) -> u32 {
        if let Some(&existing) = self.lookup.get(&(trace_id, span_id)) {
            return existing;
        }
        let vec = adapt_to_dim(raw_vec, self.dim, self.metric == DistanceMetric::Cosine);
        let id = self.nodes.len() as u32;

        // Draw level from exponential distribution
        let u = self.rng.next_f64().clamp(1e-9, 1.0 - 1e-9);
        let level = ((-u.ln()) * self.level_mult).floor() as usize;
        let level = level.min(12);

        let is_zero_norm = vec_is_zero_norm(&vec);
        self.nodes.push(HnswNode {
            trace_id,
            span_id,
            vector: Sq8Vec::encode(&vec),
            rabitq: RaBitQCode::encode(&vec),
            is_zero_norm,
            neighbors: vec![Vec::new(); level + 1],
        });
        if raw_vec.len() == self.dim {
            self.exact_vectors.extend_from_slice(raw_vec);
        } else {
            let mut adapted = vec![0.0f32; self.dim];
            for (i, &val) in raw_vec.iter().enumerate() {
                if val.is_finite() {
                    adapted[i % self.dim] += val;
                }
            }
            self.exact_vectors.extend_from_slice(&adapted);
        }
        self.exact_stats_cache.set(0, 0);
        self.lookup.insert((trace_id, span_id), id);

        let Some(mut curr_ep) = self.entry_point else {
            self.entry_point = Some(id);
            self.max_level = level;
            return id;
        };

        let mut curr_dist = self.dist_to_node(&vec, curr_ep);

        // Phase 1: Greedy descent from top layer to level + 1
        for lc in (level + 1..=self.max_level).rev() {
            let mut changed = true;
            while changed {
                changed = false;
                let nbrs = &self.nodes[curr_ep as usize].neighbors[lc];
                for &nbr in nbrs {
                    let d = self.dist_to_node(&vec, nbr);
                    if d < curr_dist {
                        curr_dist = d;
                        curr_ep = nbr;
                        changed = true;
                    }
                }
            }
        }

        // Phase 2: Bidirectional connection on layers min(level, max_level)..=0
        let top_connect = level.min(self.max_level);
        for lc in (0..=top_connect).rev() {
            let candidates = self.search_layer(&vec, curr_ep, self.ef_construction, lc, false);
            let m_limit = if lc == 0 { self.m_max0 } else { self.m };
            // Prefer live neighbors so newly inserted / re-embedded vectors stay connected to
            // live regions instead of wasting edge budget on tombstoned nodes.
            let mut selected: Vec<u32> = candidates
                .iter()
                .filter(|c| c.id != id && !self.deleted_nodes.contains(&c.id))
                .take(m_limit)
                .map(|c| c.id)
                .collect();
            if selected.is_empty() {
                selected = candidates
                    .iter()
                    .filter(|c| c.id != id)
                    .take(m_limit)
                    .map(|c| c.id)
                    .collect();
            }

            if let Some(first) = candidates.first() {
                curr_ep = first.id;
            }

            self.nodes[id as usize].neighbors[lc] = selected.clone();

            for &nbr in &selected {
                if !self.nodes[nbr as usize].neighbors[lc].contains(&id) {
                    self.nodes[nbr as usize].neighbors[lc].push(id);
                }
                if self.nodes[nbr as usize].neighbors[lc].len() > m_limit {
                    self.prune_neighbors(nbr, lc, m_limit);
                }
            }
        }

        if level > self.max_level {
            self.max_level = level;
            self.entry_point = Some(id);
        }
        id
    }

    /// Retrieve top-k approximate nearest neighbors using **RaBitQ 1-bit hardware POPCNT
    /// upper-layer descent & beam pre-filter (SIGMOD 2024)** followed by exact SIMD SQ8 reranking.
    pub fn search(&self, query_raw: &[f32], k: usize) -> Vec<VectorHit> {
        let Some(mut curr_ep) = self.entry_point else {
            return Vec::new();
        };
        let live_len = self.len();
        let k = k.min(10_000).min(live_len);
        if k == 0 {
            return Vec::new();
        }
        let query = adapt_to_dim(query_raw, self.dim, self.metric == DistanceMetric::Cosine);
        if self.metric == DistanceMetric::Cosine && vec_is_zero_norm(&query) {
            return Vec::new();
        }
        let q_rabitq = (self.metric == DistanceMetric::Cosine && self.dim >= 32)
            .then(|| RaBitQCode::encode(&query));

        // 2-Stage SIGMOD 2024 RaBitQ 1-Bit Hardware `POPCNT` Full-Candidate Shortlist + SIMD SQ8 Rerank!
        // For graphs up to 32,768 nodes, all 1-bit RaBitQ codes fit inside L2 cache (~512 KiB);
        // integer `XOR + POPCNT` scans every node in microseconds (immune to HNSW isolated-outlier
        // in-degree drop!) then reranks the top `rerank_k` shortlist with exact AVX2/NEON SQ8!
        if let Some(ref qr) = q_rabitq
            && self.nodes.len() <= 32_768
        {
            return self.search_rabitq_full_scan(&query, qr, k, live_len);
        }

        // Exact scan for small graphs where RaBitQ is not active (e.g. low-dimensional
        // explicit embedding partitions or non-cosine metrics): guarantees 100% recall
        // and exact full-precision distances even after many updates or deletions.
        if q_rabitq.is_none() && self.nodes.len() <= 32_768 {
            return self.search_linear_full_scan(&query, k);
        }

        let mut curr_dist = self.dist_to_node(&query, curr_ep);

        for lc in (1..=self.max_level).rev() {
            let mut changed = true;
            while changed {
                changed = false;
                for &nbr in &self.nodes[curr_ep as usize].neighbors[lc] {
                    // RaBitQ 2-instruction fast reject on upper greedy descent when graph is large
                    if let Some(ref qr) = q_rabitq
                        && self.nodes.len() > 512
                    {
                        let approx = qr.approx_cosine_dist(&self.nodes[nbr as usize].rabitq, self.dim);
                        if approx > curr_dist + 0.45 {
                            continue;
                        }
                    }
                    let d = self.dist_to_node(&query, nbr);
                    if d < curr_dist {
                        curr_dist = d;
                        curr_ep = nbr;
                        changed = true;
                    }
                }
            }
        }

        let ef = self.ef_search.max(k * 2);
        let results = if let Some(ref qr) = q_rabitq
            && self.nodes.len() > 512
        {
            self.search_layer_rabitq(&query, qr, curr_ep, ef, 0)
        } else {
            self.search_layer(&query, curr_ep, ef, 0, true)
        };
        let mut hits: Vec<VectorHit> = results
            .into_iter()
            .filter(|c| !self.is_excluded_from_search(c.id))
            .take(k)
            .map(|c| self.candidate_to_hit(c))
            .collect();
        // If heavy deletions left the entry component unable to reach `k` live valid nodes,
        // fall back to a fast live-only scan so callers still receive up to `min(k, live_valid)` hits.
        if hits.len() < k && live_len > hits.len() {
            hits = if let Some(ref qr) = q_rabitq {
                self.search_rabitq_full_scan(&query, qr, k, live_len)
            } else {
                self.search_linear_full_scan(&query, k)
            };
        }
        hits
    }

    fn candidate_to_hit(&self, c: Candidate) -> VectorHit {
        let node = &self.nodes[c.id as usize];
        let similarity = match self.metric {
            DistanceMetric::Cosine => (1.0 - c.dist.0).clamp(-1.0, 1.0),
            DistanceMetric::L2 => 1.0 / (1.0 + c.dist.0),
            DistanceMetric::Dot => -c.dist.0,
        };
        VectorHit {
            node_id: c.id,
            trace_id: node.trace_id,
            span_id: node.span_id,
            raw_trace_id: None,
            raw_span_id: None,
            distance: c.dist.0,
            similarity,
        }
    }

    fn search_rabitq_full_scan(
        &self,
        query: &[f32],
        qr: &RaBitQCode,
        k: usize,
        live_len: usize,
    ) -> Vec<VectorHit> {
        let rerank_k = (k.saturating_mul(12)).max(96).min(live_len);
        // Max-heap by (hamming_dist, id) keeps the `rerank_k` SMALLEST Hamming distances
        let mut shortlist: BinaryHeap<(u32, u32)> = BinaryHeap::with_capacity(rerank_k + 1);
        for (idx, node) in self.nodes.iter().enumerate() {
            let id = idx as u32;
            if self.is_excluded_from_search(id) {
                continue;
            }
            let ham = crate::query::simd::simd_rabitq_hamming_u64(&qr.bits, &node.rabitq.bits);
            if shortlist.len() < rerank_k {
                shortlist.push((ham, id));
            } else if let Some(&(worst_ham, _)) = shortlist.peek()
                && ham < worst_ham
            {
                shortlist.pop();
                shortlist.push((ham, id));
            }
        }
        let mut reranked: Vec<Candidate> = shortlist
            .into_iter()
            .map(|(_, id)| Candidate {
                dist: OrdF32(self.exact_dist_to_node(query, id)),
                id,
            })
            .collect();
        reranked.sort_by_key(|c| c.dist);
        reranked
            .into_iter()
            .take(k)
            .map(|c| self.candidate_to_hit(c))
            .collect()
    }

    fn search_linear_full_scan(&self, query: &[f32], k: usize) -> Vec<VectorHit> {
        let mut best: BinaryHeap<Candidate> = BinaryHeap::with_capacity(k.saturating_add(1));
        for idx in 0..self.nodes.len() {
            let id = idx as u32;
            if self.is_excluded_from_search(id) {
                continue;
            }
            let d = self.exact_dist_to_node(query, id);
            if best.len() < k {
                best.push(Candidate { dist: OrdF32(d), id });
            } else if let Some(worst) = best.peek()
                && d < worst.dist.0
            {
                best.pop();
                best.push(Candidate { dist: OrdF32(d), id });
            }
        }
        let mut sorted: Vec<Candidate> = best.into_vec();
        sorted.sort_by_key(|c| c.dist);
        sorted
            .into_iter()
            .map(|c| self.candidate_to_hit(c))
            .collect()
    }

    /// Fast 1-bit RaBitQ hardware `XOR + POPCNT` beam search + exact SIMD SQ8 rerank.
    /// Excluded (deleted or zero-norm cosine) nodes are traversed for connectivity but never
    /// consume `ef` result slots, preventing clusters of tombstones from starving live hits.
    fn search_layer_rabitq(
        &self,
        query: &[f32],
        q_rabitq: &RaBitQCode,
        ep: u32,
        ef: usize,
        layer: usize,
    ) -> Vec<Candidate> {
        let mut visited: HashSet<u32> =
            HashSet::with_capacity((ef.saturating_mul(2)).min(self.nodes.len()));
        let mut candidates: BinaryHeap<MinCandidate> = BinaryHeap::new();
        let mut results: BinaryHeap<Candidate> = BinaryHeap::new();

        let d0 = self.dist_to_node(query, ep);
        visited.insert(ep);
        candidates.push(MinCandidate { dist: OrdF32(d0), id: ep });
        if !self.is_excluded_from_search(ep) {
            results.push(Candidate { dist: OrdF32(d0), id: ep });
        }

        while let Some(curr) = candidates.pop() {
            let worst = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
            if curr.dist.0 > worst && results.len() >= ef {
                break;
            }
            if layer < self.nodes[curr.id as usize].neighbors.len() {
                for &nbr in &self.nodes[curr.id as usize].neighbors[layer] {
                    if !visited.insert(nbr) {
                        continue;
                    }
                    let worst_now = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
                    if results.len() >= ef {
                        // 2-instruction RaBitQ hardware POPCNT fast-reject before full SQ8 dot!
                        let est =
                            q_rabitq.approx_cosine_dist(&self.nodes[nbr as usize].rabitq, self.dim);
                        if est > worst_now + 0.40 {
                            continue;
                        }
                    }
                    let d = self.dist_to_node(query, nbr);
                    if d < worst_now || results.len() < ef {
                        candidates.push(MinCandidate { dist: OrdF32(d), id: nbr });
                        if !self.is_excluded_from_search(nbr) {
                            results.push(Candidate { dist: OrdF32(d), id: nbr });
                            if results.len() > ef {
                                results.pop();
                            }
                        }
                    }
                }
            }
        }

        let mut sorted: Vec<Candidate> = results.into_vec();
        sorted.sort_by_key(|a| a.dist);
        sorted
    }

    pub fn get_vector(&self, trace_id: TraceId, span_id: SpanId) -> Option<Vec<f32>> {
        let &id = self.lookup.get(&(trace_id, span_id))?;
        if let Some(exact) = self.get_exact_vector(id) {
            Some(exact.to_vec())
        } else {
            Some(self.nodes[id as usize].vector.decode())
        }
    }

    fn search_layer(
        &self,
        query: &[f32],
        ep: u32,
        ef: usize,
        layer: usize,
        skip_excluded: bool,
    ) -> Vec<Candidate> {
        let mut visited: HashSet<u32> = HashSet::with_capacity((ef.saturating_mul(2)).min(self.nodes.len()));
        let mut candidates: BinaryHeap<MinCandidate> = BinaryHeap::new();
        let mut results: BinaryHeap<Candidate> = BinaryHeap::new();

        let d0 = self.dist_to_node(query, ep);
        visited.insert(ep);
        candidates.push(MinCandidate { dist: OrdF32(d0), id: ep });
        if !skip_excluded || !self.is_excluded_from_search(ep) {
            results.push(Candidate { dist: OrdF32(d0), id: ep });
        }

        while let Some(curr) = candidates.pop() {
            let worst = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
            if curr.dist.0 > worst && results.len() >= ef {
                break;
            }
            if layer < self.nodes[curr.id as usize].neighbors.len() {
                for &nbr in &self.nodes[curr.id as usize].neighbors[layer] {
                    if !visited.insert(nbr) {
                        continue;
                    }
                    let d = self.dist_to_node(query, nbr);
                    let worst_now = results.peek().map(|r| r.dist.0).unwrap_or(f32::INFINITY);
                    if d < worst_now || results.len() < ef {
                        candidates.push(MinCandidate { dist: OrdF32(d), id: nbr });
                        if !skip_excluded || !self.is_excluded_from_search(nbr) {
                            results.push(Candidate { dist: OrdF32(d), id: nbr });
                            if results.len() > ef {
                                results.pop();
                            }
                        }
                    }
                }
            }
        }

        let mut sorted: Vec<Candidate> = results.into_vec();
        sorted.sort_by_key(|a| a.dist);
        sorted
    }

    fn prune_neighbors(&mut self, node_id: u32, layer: usize, max_conn: usize) {
        let base_vec = self.nodes[node_id as usize].vector.decode();
        let mut scored: Vec<(f32, u32)> = self.nodes[node_id as usize].neighbors[layer]
            .iter()
            .map(|&nbr| (self.dist_to_node(&base_vec, nbr), nbr))
            .collect();
        scored.sort_by(|a, b| a.0.total_cmp(&b.0));
        scored.truncate(max_conn);
        self.nodes[node_id as usize].neighbors[layer] = scored.into_iter().map(|(_, id)| id).collect();
    }

    fn dist_to_node(&self, query: &[f32], node_id: u32) -> f32 {
        let target = &self.nodes[node_id as usize].vector;
        distance_sq8(query, target, self.metric)
    }

    fn exact_dist_to_node(&self, query: &[f32], node_id: u32) -> f32 {
        let Some(raw) = self.get_exact_vector(node_id) else {
            return self.dist_to_node(query, node_id);
        };
        match self.metric {
            DistanceMetric::Cosine => {
                let sim = cosine_similarity(query, raw);
                (1.0 - sim).max(0.0)
            }
            DistanceMetric::L2 => {
                let mut sum = 0.0f32;
                for (&a, &b) in query.iter().zip(raw.iter()) {
                    let d = a - b;
                    sum += d * d;
                }
                sum.sqrt()
            }
            DistanceMetric::Dot => {
                let mut dot = 0.0f32;
                for (&a, &b) in query.iter().zip(raw.iter()) {
                    dot += a * b;
                }
                -dot
            }
        }
    }

    fn compact_live_nodes(&self) -> HnswIndex {
        let mut compacted = HnswIndex::new(self.dim, self.metric);
        compacted.set_compression_profile(self.compression_profile);
        for (idx, node) in self.nodes.iter().enumerate() {
            if self.deleted_nodes.contains(&(idx as u32)) {
                continue;
            }
            if let Some(exact) = self.get_exact_vector(idx as u32) {
                compacted.insert(node.trace_id, node.span_id, exact);
            } else {
                let approx = node.vector.decode();
                compacted.insert(node.trace_id, node.span_id, &approx);
            }
        }
        compacted
    }

    fn encode_graph_raw(&self) -> Vec<u8> {
        let mut raw = Vec::new();
        varint::encode_u64(self.dim as u64, &mut raw);
        raw.push(self.metric as u8);
        varint::encode_u64(self.max_level as u64, &mut raw);
        match self.entry_point {
            Some(ep) => {
                raw.push(1);
                varint::encode_u64(ep as u64, &mut raw);
            }
            None => raw.push(0),
        }
        varint::encode_u64(self.nodes.len() as u64, &mut raw);
        for node in &self.nodes {
            raw.extend_from_slice(&node.trace_id.0);
            raw.extend_from_slice(&node.span_id.0);
            raw.extend_from_slice(&node.vector.min.to_le_bytes());
            raw.extend_from_slice(&node.vector.scale.to_le_bytes());
            raw.extend_from_slice(&node.vector.codes);
            varint::encode_u64(node.neighbors.len() as u64, &mut raw);
            for layer in &node.neighbors {
                varint::encode_u64(layer.len() as u64, &mut raw);
                for &nbr in layer {
                    varint::encode_u64(nbr as u64, &mut raw);
                }
            }
        }
        raw
    }

    fn finish_v3_bytes(&self, comp: &[u8], comp_len: u32) -> Result<Vec<u8>> {
        let has_exact = !self.exact_vectors.is_empty()
            && self.exact_vectors.len() <= MAX_TENSOR_ELEMS
            && self.exact_start_node <= self.nodes.len();
        let tv01_block = if has_exact {
            let encoded = encode_f32_tensor_lossless(&self.exact_vectors, self.compression_profile);
            self.exact_stats_cache
                .set(self.exact_vectors.len(), encoded.len() as u64);
            Some(encoded)
        } else {
            None
        };

        let extra_cap = tv01_block.as_ref().map_or(0, |b| 8 + 4 + b.len() + 4);
        let mut out = Vec::with_capacity(4 + 4 + comp.len() + 1 + extra_cap + 4);
        out.extend_from_slice(THNSW_V3_MAGIC);
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(comp);
        if let Some(ref tv01) = tv01_block {
            let tv01_len = u32::try_from(tv01.len())
                .map_err(|_| DbError::Codec("TV01 exact-vector block exceeds u32::MAX".into()))?;
            out.push(THNSW_V3_FLAG_EXACT_VECTORS);
            out.extend_from_slice(&(self.exact_start_node as u64).to_le_bytes());
            out.extend_from_slice(&tv01_len.to_le_bytes());
            out.extend_from_slice(tv01);
            out.extend_from_slice(&crc32c(tv01).to_le_bytes());
        } else {
            out.push(0u8);
        }
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    fn oversize_marker_bytes() -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 4 + THNSW_OVERSIZE_PAYLOAD.len() + 1 + 4);
        out.extend_from_slice(THNSW_V3_MAGIC);
        out.extend_from_slice(&(THNSW_OVERSIZE_PAYLOAD.len() as u32).to_le_bytes());
        out.extend_from_slice(THNSW_OVERSIZE_PAYLOAD);
        out.push(0u8);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Return `true` when `bytes` is a CRC32C-valid `THN3` oversize marker written by
    /// [`Self::to_file_bytes`].
    pub fn is_oversize_marker(bytes: &[u8]) -> bool {
        let expected_len = 4 + 4 + THNSW_OVERSIZE_PAYLOAD.len() + 1 + 4;
        if bytes.len() != expected_len || &bytes[0..4] != THNSW_V3_MAGIC {
            return false;
        }
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return false;
        }
        let comp_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
        comp_len == THNSW_OVERSIZE_PAYLOAD.len()
            && &bytes[8..8 + THNSW_OVERSIZE_PAYLOAD.len()] == THNSW_OVERSIZE_PAYLOAD
            && bytes[8 + THNSW_OVERSIZE_PAYLOAD.len()] == 0u8
    }

    /// Serialize HNSW graph to `.thnsw` (v3 `THN3`) bytes in RAM with LZ4 graph + optional
    /// bit-exact `TV01` lossless vector block & CRC32C.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if !self.deleted_nodes.is_empty() {
            return self.compact_live_nodes().to_bytes();
        }
        let mut raw = self.encode_graph_raw();
        let comp = lz4::compress(&raw);
        crate::crypto::aead::zeroize_bytes(&mut raw);
        drop(raw);
        let limit = max_hnsw_graph_bytes();
        let comp_len = u32::try_from(comp.len())
            .ok()
            .filter(|&len| (len as usize) <= limit)
            .ok_or_else(|| DbError::Codec("HNSW graph payload exceeds u32::MAX".into()))?;
        self.finish_v3_bytes(&comp, comp_len)
    }

    /// Serialize HNSW graph to `.thnsw` (`THN3`) file bytes, returning a compact `THN3` oversize
    /// marker instead of failing when the graph plus 5-byte LZ4 frame header exceeds `u32::MAX`
    /// bytes or live vectors exceed [`MAX_HNSW_NODES`].
    pub fn to_file_bytes(&self) -> Result<Vec<u8>> {
        let limit = max_hnsw_graph_bytes();
        let live = self.len();
        if live > MAX_HNSW_NODES {
            return Ok(Self::oversize_marker_bytes());
        }
        // Each serialized live node writes at least 16 (trace_id) + 8 (span_id) + 4 (min) +
        // 4 (scale) + dim (SQ8 codes) + 1 (layers_len) + 1 (layer-0 len) = dim + 34 bytes,
        // plus 5 bytes for the LZ4 frame header. Check before copying/compacting.
        let min_unpacked = (live as u128).saturating_mul((self.dim as u128).saturating_add(34));
        if min_unpacked.saturating_add(5) > limit as u128 {
            return Ok(Self::oversize_marker_bytes());
        }
        if !self.deleted_nodes.is_empty() {
            return self.compact_live_nodes().to_file_bytes();
        }
        let mut raw = self.encode_graph_raw();
        if raw.len().saturating_add(5) > limit {
            crate::crypto::aead::zeroize_bytes(&mut raw);
            drop(raw);
            return Ok(Self::oversize_marker_bytes());
        }
        let comp = lz4::compress(&raw);
        crate::crypto::aead::zeroize_bytes(&mut raw);
        drop(raw);
        let Ok(comp_len) = u32::try_from(comp.len()) else {
            return Ok(Self::oversize_marker_bytes());
        };
        if (comp_len as usize) > limit {
            return Ok(Self::oversize_marker_bytes());
        }
        self.finish_v3_bytes(&comp, comp_len)
    }

    /// Return `true` when `bytes` is a CRC32C-valid `THNS` or `THN3` vector graph whose
    /// LZ4 frame declares an uncompressed length or carries a compressed payload above the
    /// 256 MiB single-block `lz4::decompress` load limit.
    pub fn graph_over_load_limit(bytes: &[u8]) -> bool {
        const GRAPH_LOAD_LIMIT_BYTES: usize = 256 * 1024 * 1024;
        if bytes.len() < 8 {
            return false;
        }
        let magic = &bytes[0..4];
        let is_v3 = if magic == THNSW_V3_MAGIC {
            true
        } else if magic == THNSW_MAGIC {
            false
        } else {
            return false;
        };
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return false;
        }
        let body = &bytes[4..bytes.len() - 4];
        let comp = if is_v3 {
            if body.len() < 5 {
                return false;
            }
            let comp_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
            let Some(comp_end) = 4usize.checked_add(comp_len) else {
                return false;
            };
            if comp_end >= body.len() {
                return false;
            }
            &body[4..comp_end]
        } else {
            body
        };
        if comp.len() < 5 || !matches!(comp[0], 0 | 1) {
            return false;
        }
        let declared_len = u32::from_le_bytes(comp[1..5].try_into().unwrap()) as usize;
        declared_len > GRAPH_LOAD_LIMIT_BYTES || comp.len() > GRAPH_LOAD_LIMIT_BYTES
    }

    /// Deserialize HNSW graph from `.thnsw` bytes in RAM (supports v3 `THN3`, chunked `THN4` and
    /// legacy `THNS`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_inner(bytes, false)
    }

    /// Deserialize HNSW graph from `.thnsw` bytes in RAM, allowing single-block LZ4 graphs
    /// above 256 MiB (up to `u32::MAX`) on startup paths that do not run a rebuild.
    pub fn from_bytes_large(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_inner(bytes, true)
    }

    fn from_bytes_inner(bytes: &[u8], allow_large_legacy: bool) -> Result<Self> {
        if bytes.len() < 8 {
            return Err(DbError::Corruption("truncated .thnsw file".into()));
        }
        let magic = &bytes[0..4];
        let is_v4 = magic == THNSW_V4_MAGIC;
        let is_v3 = magic == THNSW_V3_MAGIC;
        if !is_v4 && !is_v3 && magic != THNSW_MAGIC {
            return Err(DbError::Corruption("invalid .thnsw magic".into()));
        }
        let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
            return Err(DbError::Corruption("CRC32C mismatch in .thnsw".into()));
        }

        let body = &bytes[4..bytes.len() - 4];
        if is_v4 {
            return Self::from_chunked_body(
                body,
                THNSW_V4_GRAPH_CHUNK_BYTES,
                THNSW_V4_EXACT_CHUNK_ELEMS,
            );
        }
        let (mut raw, trailer) = if is_v3 {
            if body.len() < 5 {
                return Err(DbError::Corruption("truncated THN3 header".into()));
            }
            let comp_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
            let comp_end = 4usize
                .checked_add(comp_len)
                .ok_or_else(|| DbError::Corruption("THN3 graph length overflow".into()))?;
            if comp_end >= body.len() {
                return Err(DbError::Corruption("truncated THN3 graph payload".into()));
            }
            let comp = &body[4..comp_end];
            let trailer = &body[comp_end..];
            if comp == THNSW_OVERSIZE_PAYLOAD && trailer == [0] {
                return Err(DbError::PayloadTooLarge(
                    "HNSW graph exceeds single-file persistence limit".into(),
                ));
            }
            let raw = if allow_large_legacy {
                lz4::decompress_vector_graph_legacy(comp)?
            } else {
                lz4::decompress(comp)?
            };
            (raw, Some(trailer))
        } else {
            let raw = if allow_large_legacy {
                lz4::decompress_vector_graph_legacy(body)?
            } else {
                lz4::decompress(body)?
            };
            (raw, None)
        };

        let res = (|| -> Result<Self> {
            let mut pos = 0;
            let dim = varint::decode_u64(&raw, &mut pos)? as usize;
            if dim == 0 || dim > 65_536 {
                return Err(DbError::Corruption(format!("invalid HNSW dim {dim}")));
            }
            let metric = match raw.get(pos).copied().unwrap_or(0) {
                1 => DistanceMetric::L2,
                2 => DistanceMetric::Dot,
                _ => DistanceMetric::Cosine,
            };
            pos += 1;
            let max_level = varint::decode_u64(&raw, &mut pos)? as usize;
            if max_level > 64 {
                return Err(DbError::Corruption(format!(
                    "invalid HNSW max_level {max_level}"
                )));
            }
            let has_ep = raw.get(pos).copied().unwrap_or(0);
            pos += 1;
            let entry_point = if has_ep != 0 {
                Some(varint::decode_u64(&raw, &mut pos)? as u32)
            } else {
                None
            };
            let n = varint::decode_u64(&raw, &mut pos)? as usize;
            if n > MAX_HNSW_NODES {
                return Err(DbError::Corruption(format!("excessive HNSW node count {n}")));
            }
            if let Some(ep) = entry_point {
                if (ep as usize) >= n {
                    return Err(DbError::Corruption(format!(
                        "HNSW entry_point {ep} out of bounds for {n} nodes"
                    )));
                }
            } else if n > 0 {
                return Err(DbError::Corruption(
                    "HNSW has nodes but missing entry_point".into(),
                ));
            }
            let mut nodes = Vec::with_capacity(n.min(4096));
            let mut lookup = HashMap::with_capacity(n.min(4096));
            for id in 0..n {
                let need = pos
                    .checked_add(32)
                    .and_then(|v| v.checked_add(dim))
                    .ok_or_else(|| DbError::Corruption("HNSW node offset overflow".into()))?;
                if need > raw.len() {
                    return Err(DbError::Corruption("truncated HNSW node".into()));
                }
                let mut tid = [0u8; 16];
                tid.copy_from_slice(&raw[pos..pos + 16]);
                pos += 16;
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&raw[pos..pos + 8]);
                pos += 8;
                let min = f32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let scale = f32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap());
                pos += 4;
                let codes = raw[pos..pos + dim].to_vec();
                pos += dim;
                let layers_len = varint::decode_u64(&raw, &mut pos)? as usize;
                if layers_len == 0 || layers_len > 65 {
                    return Err(DbError::Corruption(format!(
                        "invalid HNSW layers_len {layers_len}"
                    )));
                }
                let mut neighbors = Vec::with_capacity(layers_len);
                for _ in 0..layers_len {
                    let llen = varint::decode_u64(&raw, &mut pos)? as usize;
                    if llen > 4096 {
                        return Err(DbError::Corruption(format!(
                            "excessive HNSW neighbor list {llen}"
                        )));
                    }
                    let mut layer = Vec::with_capacity(llen);
                    for _ in 0..llen {
                        let nbr = varint::decode_u64(&raw, &mut pos)? as u32;
                        if (nbr as usize) >= n {
                            return Err(DbError::Corruption(format!(
                                "HNSW neighbor {nbr} out of bounds for {n} nodes"
                            )));
                        }
                        layer.push(nbr);
                    }
                    neighbors.push(layer);
                }
                let t = TraceId(tid);
                let s = SpanId(sid);
                lookup.insert((t, s), id as u32);
                let sq8 = Sq8Vec { min, scale, codes };
                let decoded_for_flags = sq8.decode();
                let is_zero_norm = vec_is_zero_norm(&decoded_for_flags);
                let rabitq = RaBitQCode::encode(&decoded_for_flags);
                nodes.push(HnswNode {
                    trace_id: t,
                    span_id: s,
                    vector: sq8,
                    rabitq,
                    is_zero_norm,
                    neighbors,
                });
            }

            let (exact_start_node, exact_vectors, exact_comp_bytes) = if let Some(tr) = trailer {
                if tr.is_empty() {
                    return Err(DbError::Corruption("truncated THN3 trailer flags".into()));
                }
                let flags = tr[0];
                if (flags & !THNSW_V3_FLAG_EXACT_VECTORS) != 0 {
                    return Err(DbError::Corruption(format!(
                        "unknown THN3 trailer flags {flags:#04x}"
                    )));
                }
                if (flags & THNSW_V3_FLAG_EXACT_VECTORS) != 0 {
                    if tr.len() < 1 + 8 + 4 + 4 {
                        return Err(DbError::Corruption(
                            "truncated THN3 TV01 exact-vector header".into(),
                        ));
                    }
                    let start_node =
                        u64::from_le_bytes(tr[1..9].try_into().unwrap()) as usize;
                    if start_node > n {
                        return Err(DbError::Corruption(format!(
                            "THN3 exact_start_node {start_node} exceeds node count {n}"
                        )));
                    }
                    let tv01_len =
                        u32::from_le_bytes(tr[9..13].try_into().unwrap()) as usize;
                    let tv01_end = 13usize
                        .checked_add(tv01_len)
                        .ok_or_else(|| DbError::Corruption("THN3 TV01 length overflow".into()))?;
                    if tv01_end + 4 != tr.len() {
                        return Err(DbError::Corruption(
                            "THN3 TV01 block length mismatch".into(),
                        ));
                    }
                    let tv01 = &tr[13..tv01_end];
                    let block_crc =
                        u32::from_le_bytes(tr[tv01_end..tv01_end + 4].try_into().unwrap());
                    if crc32c(tv01) != block_crc {
                        return Err(DbError::Corruption(
                            "THN3 TV01 exact-vector block CRC32C mismatch".into(),
                        ));
                    }
                    let expected_elems = (n - start_node)
                        .checked_mul(dim)
                        .ok_or_else(|| {
                            DbError::Corruption("THN3 exact vector element overflow".into())
                        })?;
                    let decoded = decode_f32_tensor_lossless(tv01, expected_elems)?;
                    if decoded.len() != expected_elems {
                        return Err(DbError::Corruption(format!(
                            "THN3 TV01 decoded {} elements != expected {expected_elems}",
                            decoded.len()
                        )));
                    }
                    (start_node, decoded, tv01.len() as u64)
                } else {
                    (n, Vec::new(), 0u64)
                }
            } else {
                // Legacy v1/v2 THNS file: no exact vectors persisted
                (n, Vec::new(), 0u64)
            };

            let mut idx = HnswIndex::new(dim, metric);
            idx.max_level = max_level;
            idx.entry_point = entry_point;
            idx.nodes = nodes;
            idx.lookup = lookup;
            idx.exact_start_node = exact_start_node;
            idx.exact_vectors = exact_vectors;
            idx.exact_stats_cache = ExactStatsCache::new(idx.exact_vectors.len(), exact_comp_bytes);
            Ok(idx)
        })();
        crate::crypto::aead::zeroize_bytes(&mut raw);
        res
    }

    /// Read the part of a `THN4` file between the magic and the CRC. A chunk that declares more
    /// than `graph_chunk_bytes` or `exact_chunk_elems` is refused before it is unpacked.
    fn from_chunked_body(
        body: &[u8],
        graph_chunk_bytes: usize,
        exact_chunk_elems: usize,
    ) -> Result<Self> {
        fn take<'a>(body: &'a [u8], pos: &mut usize, len: usize, what: &str) -> Result<&'a [u8]> {
            let part = pos
                .checked_add(len)
                .and_then(|end| body.get(*pos..end))
                .ok_or_else(|| DbError::Corruption(format!("truncated THN4 {what}")))?;
            *pos += len;
            Ok(part)
        }
        fn take_u32(body: &[u8], pos: &mut usize, what: &str) -> Result<usize> {
            let part = take(body, pos, 4, what)?;
            Ok(u32::from_le_bytes(part.try_into().unwrap()) as usize)
        }

        let mut pos = 0usize;
        let dim = varint::decode_u64(body, &mut pos)?;
        if dim == 0 || dim > 65_536 {
            return Err(DbError::Corruption(format!("invalid HNSW dim {dim}")));
        }
        let dim = dim as usize;
        let metric = match take(body, &mut pos, 1, "metric")?[0] {
            0 => DistanceMetric::Cosine,
            1 => DistanceMetric::L2,
            2 => DistanceMetric::Dot,
            other => return Err(DbError::Corruption(format!("unknown THN4 metric {other}"))),
        };
        let max_level = varint::decode_u64(body, &mut pos)?;
        if max_level > 64 {
            return Err(DbError::Corruption(format!("invalid HNSW max_level {max_level}")));
        }
        let entry_point = match take(body, &mut pos, 1, "entry point flag")?[0] {
            0 => None,
            _ => Some(varint::decode_u64(body, &mut pos)?),
        };
        let n = varint::decode_u64(body, &mut pos)?;
        if n > MAX_HNSW_NODES as u64 {
            return Err(DbError::Corruption(format!("excessive HNSW node count {n}")));
        }
        if entry_point.is_none() != (n == 0) || entry_point.is_some_and(|ep| ep >= n) {
            return Err(DbError::Corruption(format!(
                "HNSW entry point {entry_point:?} does not fit {n} nodes"
            )));
        }
        let n = n as usize;

        let mut nodes: Vec<HnswNode> = Vec::with_capacity(n.min(4096));
        let mut lookup = HashMap::with_capacity(n.min(4096));
        for _ in 0..take_u32(body, &mut pos, "graph chunk count")? {
            let chunk_nodes = take_u32(body, &mut pos, "graph chunk header")?;
            let chunk_len = take_u32(body, &mut pos, "graph chunk header")?;
            if chunk_nodes == 0 || chunk_nodes > n - nodes.len() {
                return Err(DbError::Corruption(format!(
                    "THN4 graph chunk of {chunk_nodes} nodes after {} of {n}",
                    nodes.len()
                )));
            }
            let chunk = take(body, &mut pos, chunk_len, "graph chunk")?;
            let mut raw = lz4::decompress_bounded(chunk, graph_chunk_bytes)?;
            let mut raw_pos = 0usize;
            let decoded: Result<()> = (0..chunk_nodes).try_for_each(|_| {
                let node = Self::decode_chunked_node(&raw, &mut raw_pos, dim, n)?;
                lookup.insert((node.trace_id, node.span_id), nodes.len() as u32);
                nodes.push(node);
                Ok(())
            });
            let left = raw.len() - raw_pos.min(raw.len());
            crate::crypto::aead::zeroize_bytes(&mut raw);
            decoded?;
            if left != 0 {
                return Err(DbError::Corruption(format!(
                    "THN4 graph chunk has {left} trailing bytes"
                )));
            }
        }
        if nodes.len() != n || lookup.len() != n {
            return Err(DbError::Corruption(format!(
                "THN4 holds {} nodes of {} spans, not {n}",
                nodes.len(),
                lookup.len()
            )));
        }

        // A search follows the links of a layer without looking whether the other node has it.
        let has_layer = |id: u32, layer: usize| nodes[id as usize].neighbors.len() > layer;
        let linked = nodes.iter().all(|node| {
            let mut upper = node.neighbors.iter().enumerate().skip(1);
            upper.all(|(layer, ids)| ids.iter().all(|&id| has_layer(id, layer)))
        });
        if !linked || entry_point.is_some_and(|ep| !has_layer(ep as u32, max_level as usize)) {
            return Err(DbError::Corruption("THN4 graph links a node to a layer it lacks".into()));
        }

        // The nodes in front of `exact_start_node` have only rounded values. They are never
        // passed off as exact ones.
        let mut exact_start_node = n;
        let mut exact_vectors = Vec::new();
        let mut exact_comp_bytes = 0u64;
        match take(body, &mut pos, 1, "flags")?[0] {
            0 => {}
            THNSW_V4_FLAG_EXACT_VECTORS => {
                let start = take(body, &mut pos, 8, "exact-vector header")?;
                let start = u64::from_le_bytes(start.try_into().unwrap());
                if start >= n as u64 {
                    return Err(DbError::Corruption(format!(
                        "THN4 exact vectors start at node {start} of {n}"
                    )));
                }
                exact_start_node = start as usize;
                let expected = (n - exact_start_node)
                    .checked_mul(dim)
                    .ok_or_else(|| DbError::Corruption("THN4 exact vector overflow".into()))?;
                for _ in 0..take_u32(body, &mut pos, "exact chunk count")? {
                    let chunk_len = take_u32(body, &mut pos, "exact chunk header")?;
                    let chunk = take(body, &mut pos, chunk_len, "exact chunk")?;
                    let vals = decode_f32_tensor_lossless(chunk, exact_chunk_elems)?;
                    if vals.is_empty()
                        || !vals.len().is_multiple_of(dim)
                        || vals.len() > expected - exact_vectors.len()
                    {
                        return Err(DbError::Corruption(format!(
                            "THN4 exact chunk of {} values after {} of {expected}",
                            vals.len(),
                            exact_vectors.len()
                        )));
                    }
                    exact_vectors.extend_from_slice(&vals);
                    exact_comp_bytes = exact_comp_bytes.saturating_add(chunk.len() as u64);
                }
                if exact_vectors.len() != expected {
                    return Err(DbError::Corruption(format!(
                        "THN4 holds {} exact values, not {expected}",
                        exact_vectors.len()
                    )));
                }
            }
            other => {
                return Err(DbError::Corruption(format!("unknown THN4 flags {other:#04x}")));
            }
        }
        if pos != body.len() {
            return Err(DbError::Corruption(format!(
                "THN4 file has {} trailing bytes",
                body.len() - pos
            )));
        }

        let mut idx = HnswIndex::new(dim, metric);
        idx.max_level = max_level as usize;
        idx.entry_point = entry_point.map(|ep| ep as u32);
        idx.nodes = nodes;
        idx.lookup = lookup;
        idx.exact_start_node = exact_start_node;
        idx.exact_vectors = exact_vectors;
        idx.exact_stats_cache = ExactStatsCache::new(idx.exact_vectors.len(), exact_comp_bytes);
        Ok(idx)
    }

    /// One node of a `THN4` graph chunk, in the layout [`Self::encode_graph_raw`] writes.
    fn decode_chunked_node(raw: &[u8], pos: &mut usize, dim: usize, n: usize) -> Result<HnswNode> {
        let fixed = pos
            .checked_add(32 + dim)
            .and_then(|end| raw.get(*pos..end))
            .ok_or_else(|| DbError::Corruption("truncated HNSW node".into()))?;
        *pos += fixed.len();
        let layers = varint::decode_u64(raw, pos)?;
        if layers == 0 || layers > 65 {
            return Err(DbError::Corruption(format!("invalid HNSW layers_len {layers}")));
        }
        let mut neighbors = Vec::with_capacity(layers as usize);
        for _ in 0..layers {
            let len = varint::decode_u64(raw, pos)?;
            if len > 4096 {
                return Err(DbError::Corruption(format!("excessive HNSW neighbor list {len}")));
            }
            let mut layer = Vec::with_capacity(len as usize);
            for _ in 0..len {
                let nbr = varint::decode_u64(raw, pos)?;
                if nbr >= n as u64 {
                    return Err(DbError::Corruption(format!(
                        "HNSW neighbor {nbr} out of bounds for {n} nodes"
                    )));
                }
                layer.push(nbr as u32);
            }
            neighbors.push(layer);
        }
        let vector = Sq8Vec {
            min: f32::from_le_bytes(fixed[24..28].try_into().unwrap()),
            scale: f32::from_le_bytes(fixed[28..32].try_into().unwrap()),
            codes: fixed[32..].to_vec(),
        };
        let rounded = vector.decode();
        Ok(HnswNode {
            trace_id: TraceId(fixed[..16].try_into().unwrap()),
            span_id: SpanId(fixed[16..24].try_into().unwrap()),
            rabitq: RaBitQCode::encode(&rounded),
            is_zero_norm: vec_is_zero_norm(&rounded),
            vector,
            neighbors,
        })
    }

    /// Persist HNSW graph to `.thnsw` (v3 `THN3`) with LZ4 graph + optional bit-exact `TV01`
    /// lossless vector block & CRC32C. 100% backwards-compatible with legacy `THNS` v1/v2 on load.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let out = self.to_bytes()?;
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("thnsw.tmp");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&out)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let data = fs::read(path.as_ref())?;
        Self::from_bytes(&data)
    }
}

/// Deterministic zero-API semantic sketch embedder (signed feature hashing over word unigrams,
/// word bigrams, and character trigrams -> L2-normalized 128-dim vector).
pub fn embed_text_sketch(text: &str, dim: usize) -> Vec<f32> {
    let mut vec = vec![0.0f32; dim.max(1)];
    embed_text_sketch_into(text, &mut vec, &mut String::new());
    vec
}

/// Reuse both buffers when scoring spans outside the in-memory index.
pub(crate) fn embed_text_sketch_into(text: &str, out: &mut [f32], bigram: &mut String) {
    out.fill(0.0);
    bigram.clear();
    for_each_token(text, |tok| {
        accumulate_feature(tok.as_bytes(), 2.0, out);
        for win in tok.as_bytes().windows(3) {
            accumulate_feature(win, 0.5, out);
        }
        if !bigram.is_empty() {
            bigram.push(' ');
            bigram.push_str(tok);
            accumulate_feature(bigram.as_bytes(), 1.5, out);
            bigram.clear();
        }
        bigram.push_str(tok);
    });
    l2_normalize(out);
}

fn accumulate_feature(feat: &[u8], weight: f32, vec: &mut [f32]) {
    let h = blake3::hash(feat);
    let idx1 = (u32::from_le_bytes(h[0..4].try_into().unwrap()) as usize) % vec.len();
    let sign1 = if (h[4] & 1) == 0 { 1.0 } else { -1.0 };
    vec[idx1] += sign1 * weight;

    let idx2 = (u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize) % vec.len();
    let sign2 = if (h[12] & 1) == 0 { 1.0 } else { -1.0 };
    vec[idx2] += sign2 * (weight * 0.5);
}

#[inline]
fn vec_is_zero_norm(v: &[f32]) -> bool {
    let mut norm_sq = 0.0f64;
    for &x in v {
        if !x.is_finite() {
            return true;
        }
        let xf = x as f64;
        norm_sq += xf * xf;
    }
    !norm_sq.is_finite() || norm_sq <= 1e-24
}

pub fn l2_normalize(v: &mut [f32]) {
    let max_abs = v.iter().map(|x| x.abs()).fold(0.0f32, f32::max);
    if !max_abs.is_finite() || max_abs <= 1e-30 {
        return;
    }
    let inv_max = 1.0f64 / (max_abs as f64);
    let mut sum_sq = 0.0f64;
    for &x in v.iter() {
        let s = (x as f64) * inv_max;
        sum_sq += s * s;
    }
    let norm = sum_sq.sqrt() * (max_abs as f64);
    if norm > 1e-12 && norm.is_finite() {
        let inv_norm = 1.0f64 / norm;
        for x in v.iter_mut() {
            *x = ((*x as f64) * inv_norm) as f32;
        }
    }
}

fn adapt_to_dim(raw: &[f32], dim: usize, normalize: bool) -> Vec<f32> {
    let mut out = if raw.len() == dim {
        raw.iter()
            .map(|&v| if v.is_finite() { v } else { 0.0 })
            .collect()
    } else {
        let mut v = vec![0.0f32; dim];
        for (i, &val) in raw.iter().enumerate() {
            if val.is_finite() {
                v[i % dim] += val;
            }
        }
        v
    };
    if normalize {
        l2_normalize(&mut out);
    }
    out
}

fn distance_sq8(a: &[f32], b: &Sq8Vec, metric: DistanceMetric) -> f32 {
    crate::query::simd::simd_sq8_distance(a, &b.codes, b.min, b.scale, metric as u8)
}

pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = (na * nb).sqrt();
    if denom < 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `idx` without its deleted nodes. Unlike the copy that `to_bytes` makes, it keeps the nodes
    /// that have only rounded values out of the exact vectors.
    fn live_copy(idx: &HnswIndex) -> HnswIndex {
        let mut live = HnswIndex::new(idx.dim, idx.metric);
        let mut rounded = 0usize;
        for (id, node) in idx.nodes.iter().enumerate() {
            if idx.deleted_nodes.contains(&(id as u32)) {
                continue;
            }
            match idx.get_exact_vector(id as u32) {
                Some(exact) => live.insert(node.trace_id, node.span_id, exact),
                None => {
                    assert_eq!(rounded, live.nodes.len(), "rounded nodes stand in front");
                    rounded += 1;
                    live.insert(node.trace_id, node.span_id, &node.vector.decode())
                }
            };
        }
        live.exact_vectors.drain(..rounded * idx.dim);
        live.exact_start_node = rounded;
        live
    }

    /// Append the CRC32C that ends every `.thnsw` file.
    fn seal(mut bytes: Vec<u8>) -> Vec<u8> {
        let crc = crc32c(&bytes);
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes
    }

    /// A `THN4` file and the offsets of its graph chunk count and of its flag byte.
    struct Chunked {
        bytes: Vec<u8>,
        graph_at: usize,
        flags_at: usize,
    }

    /// Write `idx` as `THN4` with at most `chunk_nodes` nodes and exact vectors per chunk.
    fn chunked(idx: &HnswIndex, chunk_nodes: usize) -> Chunked {
        if !idx.deleted_nodes.is_empty() {
            return chunked(&live_copy(idx), chunk_nodes);
        }
        // `encode_graph_raw` writes the header and then every node. A copy with only the nodes
        // of one chunk gives their bytes; the header in front of them is cut off.
        let encode = |nodes: &[HnswNode]| {
            let mut part = HnswIndex::new(idx.dim, idx.metric);
            part.max_level = idx.max_level;
            part.entry_point = idx.entry_point;
            part.nodes = nodes.to_vec();
            part.encode_graph_raw()
        };
        let count_len = |n: usize| {
            let mut buf = Vec::new();
            varint::encode_u64(n as u64, &mut buf);
            buf.len()
        };
        let empty = encode(&[]);
        let prefix = empty.len() - count_len(0);

        let mut out = THNSW_V4_MAGIC.to_vec();
        out.extend_from_slice(&empty[..prefix]);
        varint::encode_u64(idx.nodes.len() as u64, &mut out);
        let graph_at = out.len();
        out.extend_from_slice(&(idx.nodes.len().div_ceil(chunk_nodes) as u32).to_le_bytes());
        for nodes in idx.nodes.chunks(chunk_nodes) {
            let raw = encode(nodes);
            let comp = lz4::compress(&raw[prefix + count_len(nodes.len())..]);
            out.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
            out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            out.extend_from_slice(&comp);
        }
        let flags_at = out.len();
        if idx.exact_vectors.is_empty() {
            out.push(0);
        } else {
            out.push(THNSW_V4_FLAG_EXACT_VECTORS);
            out.extend_from_slice(&(idx.exact_start_node as u64).to_le_bytes());
            let elems = chunk_nodes * idx.dim;
            out.extend_from_slice(&(idx.exact_vectors.len().div_ceil(elems) as u32).to_le_bytes());
            for vals in idx.exact_vectors.chunks(elems) {
                let tv01 = encode_f32_tensor_lossless(vals, idx.compression_profile);
                out.extend_from_slice(&(tv01.len() as u32).to_le_bytes());
                out.extend_from_slice(&tv01);
            }
        }
        Chunked {
            bytes: seal(out),
            graph_at,
            flags_at,
        }
    }

    fn nth_id(i: usize) -> (TraceId, SpanId) {
        let n = i as u64 + 1;
        (TraceId(u128::from(n).to_be_bytes()), SpanId(n.to_be_bytes()))
    }

    fn nth_vector(i: usize, dim: usize) -> Vec<f32> {
        let mut v: Vec<f32> = (0..dim)
            .map(|d| ((i * 7 + d * 13) % 97) as f32 * 0.031_25 - 1.5)
            .collect();
        // A negative zero shows whether a value came back bit for bit.
        v[0] = -0.0;
        v
    }

    fn filled(n: usize, dim: usize, metric: DistanceMetric) -> HnswIndex {
        let mut idx = HnswIndex::new(dim, metric);
        for i in 0..n {
            let (t, s) = nth_id(i);
            idx.insert(t, s, &nth_vector(i, dim));
        }
        idx
    }

    fn bits(v: &[f32]) -> Vec<u32> {
        v.iter().map(|x| x.to_bits()).collect()
    }

    #[test]
    fn thn4_reader_accepts_chunked_graph_and_refuses_bad_chunk() {
        let dim = 6usize;
        for metric in [DistanceMetric::Cosine, DistanceMetric::L2, DistanceMetric::Dot] {
            let mut idx = filled(50, dim, metric);
            let deleted = [0usize, 13, 49];
            for i in deleted {
                let (t, s) = nth_id(i);
                assert!(idx.remove(t, s));
            }
            let file = chunked(&idx, 8).bytes;
            {
                // The graph is above the limit of one block, and each chunk is far below it.
                let _limit = TestHnswGraphLimitGuard::enter(200);
                assert!(matches!(idx.to_bytes(), Err(DbError::Codec(_))));
                assert!(HnswIndex::is_oversize_marker(&idx.to_file_bytes().unwrap()));
                assert!(HnswIndex::from_bytes(&file).is_ok());
            }
            assert!(!HnswIndex::graph_over_load_limit(&file));
            assert!(!HnswIndex::is_oversize_marker(&file));
            for read in [HnswIndex::from_bytes(&file), HnswIndex::from_bytes_large(&file)] {
                let read = read.unwrap();
                assert_eq!((read.len(), read.dim(), read.metric), (47, dim, metric));
                assert!(read.lossless_vector_stats().1 > 0);
                for i in 0..50 {
                    let (t, s) = nth_id(i);
                    let got = read.get_exact_vector_for_span(t, s).map(bits);
                    let want = (!deleted.contains(&i)).then(|| bits(&nth_vector(i, dim)));
                    assert_eq!(got, want, "span {i}");
                }
                // Same hits as the same graph read from one block.
                let block = HnswIndex::from_bytes(&idx.to_bytes().unwrap()).unwrap();
                let hits = |x: &HnswIndex| -> Vec<(SpanId, u32)> {
                    x.search(&nth_vector(30, dim), 5)
                        .iter()
                        .map(|h| (h.span_id, h.distance.to_bits()))
                        .collect()
                };
                assert_eq!(hits(&read).len(), 5);
                assert_eq!(hits(&read), hits(&block));
            }
        }

        let empty = HnswIndex::new(dim, DistanceMetric::L2);
        assert!(HnswIndex::from_bytes(&chunked(&empty, 8).bytes).unwrap().is_empty());

        // An index file on disk goes through the same reader.
        let idx = filled(50, dim, DistanceMetric::L2);
        let Chunked {
            bytes: good,
            graph_at,
            flags_at,
        } = chunked(&idx, 8);
        let path = std::env::temp_dir().join(format!("thn4_{}.thnsw", SpanId::new_random().to_hex()));
        fs::write(&path, &good).unwrap();
        assert_eq!(HnswIndex::load(&path).unwrap().len(), 50);
        let _ = fs::remove_file(&path);

        // A chunk above the limit is refused, one at the limit is not.
        let body = &good[4..good.len() - 4];
        let first_len = u32::from_le_bytes(good[graph_at + 13..graph_at + 17].try_into().unwrap());
        let first_len = first_len as usize;
        let fits = |graph: usize, exact: usize| HnswIndex::from_chunked_body(body, graph, exact);
        assert!(fits(first_len - 1, 8 * dim).is_err());
        assert!(fits(64 * 1024, 8 * dim).is_ok());
        assert!(fits(64 * 1024, 8 * dim - 1).is_err());

        let refuse = |what: &str, bytes: Vec<u8>| {
            for read in [
                HnswIndex::from_bytes(&seal(bytes.clone())),
                HnswIndex::from_bytes_large(&seal(bytes.clone())),
            ] {
                match read {
                    Err(DbError::Corruption(_) | DbError::Codec(_)) => {}
                    other => panic!("{what}: {:?}", other.map(|x| x.len())),
                }
            }
        };
        let plain = &good[..good.len() - 4];
        let patched = |at: usize, value: u32| {
            let mut bad = plain.to_vec();
            bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
            bad
        };
        // Cut off at every byte, and with one byte too many.
        for cut in 4..plain.len() {
            refuse("cut off", plain[..cut].to_vec());
        }
        refuse("trailing byte", [plain, &[0]].concat());
        // Every changed byte fails the CRC.
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 0x10;
            assert!(HnswIndex::from_bytes(&bad).is_err(), "changed byte {at}");
        }
        refuse("one chunk too few", patched(graph_at, 6));
        refuse("one chunk too many", patched(graph_at, 8));
        refuse("no chunks", patched(graph_at, 0));
        refuse("chunk without nodes", patched(graph_at + 4, 0));
        refuse("one node too few in a chunk", patched(graph_at + 4, 7));
        refuse("one node too many in a chunk", patched(graph_at + 4, 9));
        refuse("chunk with more nodes than the graph", patched(graph_at + 4, 51));
        refuse("chunk longer than the file", patched(graph_at + 8, u32::MAX));
        refuse(
            "chunk that declares more than the limit",
            patched(graph_at + 13, THNSW_V4_GRAPH_CHUNK_BYTES as u32 + 1),
        );
        refuse("one exact chunk too few", patched(flags_at + 9, 6));
        refuse("one exact chunk too many", patched(flags_at + 9, 8));
        refuse("exact values for fewer nodes", patched(flags_at + 1, 1));
        refuse("exact values start past the end", patched(flags_at + 1, 50));
        let mut unknown = plain.to_vec();
        unknown[flags_at] |= 0x80;
        refuse("unknown flag", unknown);
        // The same span twice: its older vector must not come back.
        let mut twice = idx.clone();
        twice.nodes[49] = twice.nodes[0].clone();
        refuse("span stored twice", {
            let bytes = chunked(&twice, 8).bytes;
            bytes[..bytes.len() - 4].to_vec()
        });
        let mut stray = idx.clone();
        stray.nodes[20].neighbors[0].push(50);
        refuse("neighbor out of range", {
            let bytes = chunked(&stray, 8).bytes;
            bytes[..bytes.len() - 4].to_vec()
        });
        let low = idx.nodes.iter().position(|n| n.neighbors.len() == 1).unwrap();
        let mut stray = idx.clone();
        stray.nodes[20].neighbors = vec![Vec::new(), vec![low as u32]];
        refuse("neighbor without that layer", {
            let bytes = chunked(&stray, 8).bytes;
            bytes[..bytes.len() - 4].to_vec()
        });
        let mut stray = idx.clone();
        assert!(stray.max_level > 0);
        stray.entry_point = Some(low as u32);
        refuse("entry point without the top layer", {
            let bytes = chunked(&stray, 8).bytes;
            bytes[..bytes.len() - 4].to_vec()
        });
    }

    #[test]
    fn thn4_rounded_vectors_are_not_marked_exact_after_a_delete() {
        let dim = 6usize;
        let start = 15usize;
        let mut idx = filled(50, dim, DistanceMetric::L2);
        // An old file has no exact vectors: its nodes stand in front of those written later.
        idx.exact_vectors.drain(..start * dim);
        idx.exact_start_node = start;
        let check = |read: &HnswIndex, deleted: &[usize], front: usize| {
            assert_eq!(read.len(), 50 - deleted.len());
            assert_eq!(read.exact_start_node, front);
            for i in 0..50 {
                let (t, s) = nth_id(i);
                let got = read.get_exact_vector_for_span(t, s).map(bits);
                let want = (i >= start && !deleted.contains(&i)).then(|| bits(&nth_vector(i, dim)));
                assert_eq!(got, want, "span {i} with {deleted:?} deleted");
                assert_eq!(read.get_vector(t, s).is_some(), !deleted.contains(&i));
            }
        };
        check(&HnswIndex::from_bytes(&chunked(&idx, 8).bytes).unwrap(), &[], start);
        for (deleted, front) in [(3usize, start - 1), (start, start), (49, start)] {
            let mut less = idx.clone();
            let (t, s) = nth_id(deleted);
            assert!(less.remove(t, s));
            let read = HnswIndex::from_bytes(&chunked(&less, 8).bytes).unwrap();
            check(&read, &[deleted], front);
        }

        // No node has an exact vector.
        idx.exact_vectors.clear();
        idx.exact_start_node = 50;
        let (t, s) = nth_id(3);
        assert!(idx.remove(t, s));
        let read = HnswIndex::from_bytes(&chunked(&idx, 8).bytes).unwrap();
        assert_eq!((read.len(), read.exact_start_node), (49, 49));
        assert_eq!(read.lossless_vector_stats(), (0, 0));
        assert!((0..50).map(nth_id).all(|(t, s)| read.get_exact_vector_for_span(t, s).is_none()));
    }

    /// A store whose index file is `THN4` opens with it, also with a key, passes the integrity
    /// check, and writes `THN3` again at the next flush.
    #[cfg(feature = "full")]
    #[test]
    fn store_reads_thn4_file_and_writes_thn3_back() {
        use crate::crypto::aead::KeyRing;
        use crate::engine::{DbConfig, TrajectDb};
        use crate::model::span::Span;

        let dim = 6usize;
        for key in [None, Some([7u8; 32])] {
            let ring = || key.map(|k| KeyRing::new(1, k));
            let dir = std::env::temp_dir().join(format!("thn4_store_{}", SpanId::new_random().to_hex()));
            let open = |read_only: bool| {
                let mut cfg = DbConfig::new(&dir);
                cfg.vector_dim = dim;
                cfg.auto_sketch_embeddings = false;
                cfg.async_secondary_indexing = false;
                cfg.read_only = read_only;
                cfg.key_ring = ring();
                TrajectDb::open(cfg).unwrap()
            };
            let ingest = |db: &TrajectDb, i: usize| {
                let (trace_id, span_id) = nth_id(i);
                db.ingest_span(Span {
                    trace_id,
                    span_id,
                    name: format!("span {i}"),
                    embedding: Some(nth_vector(i, dim)),
                    start_ns: 1_700_000_000_000_000_000 + i as u64,
                    end_ns: 1_700_000_000_000_001_000 + i as u64,
                    ..Span::default()
                })
                .unwrap();
            };
            let finds = |db: &TrajectDb, i: usize| {
                let hits = db.search_vector_raw(&nth_vector(i, dim), 1).unwrap();
                hits.first().is_some_and(|h| (h.trace_id, h.span_id) == nth_id(i))
            };
            {
                let db = open(false);
                ingest(&db, 0);
                db.flush().unwrap();
            }
            // Span 1 is only in the index file, so a read-only server that finds it has read the
            // file. A writable one indexes the stored spans again when the file was replaced.
            let path = dir.join("indexes").join("vectors.thnsw");
            let aad = b"trajectdb:idx:hnsw";
            let mut file = chunked(&filled(2, dim, DistanceMetric::Cosine), 1).bytes;
            if let Some(ring) = ring() {
                file = ring.encrypt(aad, &file).unwrap();
            }
            fs::write(&path, file).unwrap();
            {
                let db = open(true);
                assert!(finds(&db, 0) && finds(&db, 1), "read-only, key: {}", key.is_some());
            }
            {
                let db = open(false);
                assert!(finds(&db, 0), "writable, key: {}", key.is_some());
                let stored = fs::read(&path).unwrap();
                assert!(key.is_some() || stored.starts_with(THNSW_V4_MAGIC));
                let report = db.verify_integrity().unwrap();
                assert!(report.corruptions_found.is_empty(), "{:?}", report.corruptions_found);
                assert!(report.indexes_checked > 0);
                ingest(&db, 2);
                db.flush().unwrap();
            }
            let mut file = fs::read(&path).unwrap();
            if let Some(ring) = ring() {
                file = ring.decrypt(aad, &file).unwrap();
            }
            assert_eq!(&file[..4], THNSW_V3_MAGIC);
            let read = HnswIndex::from_bytes(&file).unwrap();
            assert!([0, 2].map(nth_id).iter().all(|&(t, s)| read.contains(t, s)));
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn store_with_one_delete_still_writes_thn3() {
        let dim = 6usize;
        let mut idx = filled(50, dim, DistanceMetric::Cosine);
        let (t, s) = nth_id(20);
        assert!(idx.remove(t, s));
        // The same index after a chunked file was read also goes back to `THN3`.
        let reread = HnswIndex::from_bytes(&chunked(&idx, 8).bytes).unwrap();
        for idx in [&idx, &reread] {
            for file in [idx.to_bytes().unwrap(), idx.to_file_bytes().unwrap()] {
                assert_eq!(&file[..4], THNSW_V3_MAGIC);
                let read = HnswIndex::from_bytes(&file).unwrap();
                assert_eq!(read.len(), 49);
                assert!(!read.contains(t, s));
                assert_eq!(read.nodes.len(), 49, "no trace of the deleted node");
            }
        }
    }

    #[test]
    fn test_hnsw_semantic_retrieval_and_persistence() {
        let mut hnsw = HnswIndex::new(DEFAULT_SKETCH_DIM, DistanceMetric::Cosine);
        let samples = [
            "HTTP 429 rate limit exceeded calling Anthropic API retry after 30s",
            "Anthropic API returned 429 too many requests rate limit backoff",
            "PostgreSQL connection refused on port 5432 authentication timeout",
            "SQL syntax error near SELECT FROM users missing semicolon",
            "Rust borrow checker error cannot borrow mutable more than once",
        ];
        let mut ids = Vec::new();
        for txt in samples {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let emb = embed_text_sketch(txt, DEFAULT_SKETCH_DIM);
            hnsw.insert(tid, sid, &emb);
            ids.push((tid, sid));
        }

        let q = embed_text_sketch("429 rate limit anthropic api error", DEFAULT_SKETCH_DIM);
        let hits = hnsw.search(&q, 2);
        assert_eq!(hits.len(), 2);
        assert!(hits[0].trace_id == ids[0].0 || hits[0].trace_id == ids[1].0);
        assert!(hits[1].trace_id == ids[0].0 || hits[1].trace_id == ids[1].0);

        let p = std::env::temp_dir().join(format!("thnsw_test_{}.thnsw", SpanId::new_random().to_hex()));
        hnsw.save(&p).unwrap();
        let loaded = HnswIndex::load(&p).unwrap();
        let hits2 = loaded.search(&q, 2);
        assert_eq!(hits2[0].trace_id, hits[0].trace_id);
        let (raw_b, comp_b) = loaded.lossless_vector_stats();
        assert_eq!(raw_b, (samples.len() * DEFAULT_SKETCH_DIM * 4) as u64);
        assert!(comp_b > 0);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn test_hnsw_lossless_exact_vectors_and_legacy_v1_compat() {
        let mut hnsw = HnswIndex::new(64, DistanceMetric::Cosine);
        let mut v0 = vec![0.0f32; 64];
        v0[0] = -0.0f32;
        for (i, slot) in v0.iter_mut().enumerate().skip(1) {
            *slot = ((i as f32) * 0.013_75) - 0.4;
        }
        let n0 = hnsw.insert(TraceId::new_random(), SpanId::new_random(), &v0);
        let p = std::env::temp_dir().join(format!("thnsw_v3_{}.thnsw", SpanId::new_random().to_hex()));
        hnsw.save(&p).unwrap();

        let loaded = HnswIndex::load(&p).unwrap();
        let got = loaded.get_exact_vector(n0).expect("exact vector persisted");
        assert_eq!(got.len(), 64);
        assert_eq!(got[0].to_bits(), (-0.0f32).to_bits());
        for (a, b) in v0.iter().zip(got.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }
        let _ = fs::remove_file(&p);

        // Verify legacy THNS v1/v2 file loads cleanly with exact_vectors empty
        let mut raw = Vec::new();
        varint::encode_u64(4, &mut raw);
        raw.push(DistanceMetric::Cosine as u8);
        varint::encode_u64(0, &mut raw);
        raw.push(1);
        varint::encode_u64(0, &mut raw);
        varint::encode_u64(1, &mut raw);
        raw.extend_from_slice(&TraceId::new_random().0);
        raw.extend_from_slice(&SpanId::new_random().0);
        raw.extend_from_slice(&0.0f32.to_le_bytes());
        raw.extend_from_slice(&1.0f32.to_le_bytes());
        raw.extend_from_slice(&[10, 20, 30, 40]);
        varint::encode_u64(1, &mut raw);
        varint::encode_u64(0, &mut raw);
        let comp = lz4::compress(&raw);
        let mut legacy = Vec::with_capacity(8 + comp.len());
        legacy.extend_from_slice(THNSW_MAGIC);
        legacy.extend_from_slice(&comp);
        let crc = crc32c(&legacy);
        legacy.extend_from_slice(&crc.to_le_bytes());

        let lp = std::env::temp_dir().join(format!("thnsw_legacy_{}.thnsw", SpanId::new_random().to_hex()));
        fs::write(&lp, &legacy).unwrap();
        let legacy_idx = HnswIndex::load(&lp).unwrap();
        assert_eq!(legacy_idx.len(), 1);
        assert!(legacy_idx.get_exact_vector(0).is_none());
        assert_eq!(legacy_idx.lossless_vector_stats(), (0, 0));
        let _ = fs::remove_file(&lp);
    }

    #[test]
    fn test_graph_over_load_limit() {
        let make_thn3 = |payload: &[u8]| {
            let mut out = Vec::with_capacity(4 + 4 + payload.len() + 1 + 4);
            out.extend_from_slice(THNSW_V3_MAGIC);
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(payload);
            out.push(0u8);
            let crc = crc32c(&out);
            out.extend_from_slice(&crc.to_le_bytes());
            out
        };
        let make_thns = |payload: &[u8]| {
            let mut out = Vec::with_capacity(4 + payload.len() + 4);
            out.extend_from_slice(THNSW_MAGIC);
            out.extend_from_slice(payload);
            let crc = crc32c(&out);
            out.extend_from_slice(&crc.to_le_bytes());
            out
        };

        // 256 MiB + 1 declared uncompressed length -> true for both THN3 and THNS.
        let over_payload = [1u8, 0x01, 0x00, 0x00, 0x10, 0x00];
        let over_thn3 = make_thn3(&over_payload);
        assert!(HnswIndex::graph_over_load_limit(&over_thn3));
        assert!(HnswIndex::from_bytes(&over_thn3).is_err());

        let over_thns = make_thns(&over_payload);
        assert!(HnswIndex::graph_over_load_limit(&over_thns));
        assert!(HnswIndex::from_bytes(&over_thns).is_err());

        // Flipped bit breaks outer CRC -> false.
        let mut bad_crc = over_thn3.clone();
        bad_crc[9] ^= 0x01;
        assert!(!HnswIndex::graph_over_load_limit(&bad_crc));

        // Exact 256 MiB declared length is not over the load limit -> false.
        let at_limit = make_thn3(&[1u8, 0x00, 0x00, 0x00, 0x10, 0x00]);
        assert!(!HnswIndex::graph_over_load_limit(&at_limit));

        // Unknown LZ4 mode byte -> false.
        let bad_mode = make_thn3(&[0x7Fu8, 0x01, 0x00, 0x00, 0x10, 0x00]);
        assert!(!HnswIndex::graph_over_load_limit(&bad_mode));

        // Wrong magic -> false.
        let mut wrong_magic = over_thn3;
        wrong_magic[..4].copy_from_slice(b"NOPE");
        let n = wrong_magic.len();
        let crc = crc32c(&wrong_magic[..n - 4]);
        wrong_magic[n - 4..].copy_from_slice(&crc.to_le_bytes());
        assert!(!HnswIndex::graph_over_load_limit(&wrong_magic));
    }

    #[test]
    fn test_from_bytes_large_loads_oversized_thn3_and_thns() {
        let dim = 65_536usize;
        let n = 4_100usize;
        let t0 = TraceId::new_random();
        let s0 = SpanId::new_random();

        let mut raw = Vec::with_capacity(n * (dim + 36));
        varint::encode_u64(dim as u64, &mut raw);
        raw.push(0u8); // DistanceMetric::Cosine
        varint::encode_u64(0, &mut raw); // max_level = 0
        raw.push(1u8); // has_entry_point = true
        varint::encode_u64(0, &mut raw); // entry_point = 0
        varint::encode_u64(n as u64, &mut raw);

        let mut codes0 = vec![0u8; dim];
        codes0[..dim / 2].fill(255u8);
        let codes_other = vec![128u8; dim];
        for i in 0..n {
            if i == 0 {
                raw.extend_from_slice(&t0.0);
                raw.extend_from_slice(&s0.0);
                raw.extend_from_slice(&0.0f32.to_le_bytes());
                raw.extend_from_slice(&(1.0f32 / 255.0).to_le_bytes());
                raw.extend_from_slice(&codes0);
            } else {
                let mut tid = [0u8; 16];
                tid[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let mut sid = [0u8; 8];
                sid.copy_from_slice(&(i as u64).to_le_bytes());
                raw.extend_from_slice(&tid);
                raw.extend_from_slice(&sid);
                raw.extend_from_slice(&0.0f32.to_le_bytes());
                raw.extend_from_slice(&(1.0f32 / 255.0).to_le_bytes());
                raw.extend_from_slice(&codes_other);
            }
            varint::encode_u64(1, &mut raw);
            varint::encode_u64(0, &mut raw);
        }
        assert!(raw.len() > 256 * 1024 * 1024);
        let comp = lz4::compress(&raw);
        drop(raw);

        // THN3 wrapper
        let mut thn3 = Vec::with_capacity(4 + 4 + comp.len() + 1 + 4);
        thn3.extend_from_slice(THNSW_V3_MAGIC);
        thn3.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        thn3.extend_from_slice(&comp);
        thn3.push(0u8);
        let crc3 = crc32c(&thn3);
        thn3.extend_from_slice(&crc3.to_le_bytes());

        // Legacy THNS wrapper
        let mut thns = Vec::with_capacity(4 + comp.len() + 4);
        thns.extend_from_slice(THNSW_MAGIC);
        thns.extend_from_slice(&comp);
        let crc1 = crc32c(&thns);
        thns.extend_from_slice(&crc1.to_le_bytes());

        let mut q0 = vec![0.0f32; dim];
        q0[..dim / 2].fill(1.0f32);

        for bytes in [&thn3, &thns] {
            assert!(HnswIndex::from_bytes(bytes).is_err());
            let idx = HnswIndex::from_bytes_large(bytes).unwrap();
            assert_eq!(idx.dim(), dim);
            assert_eq!(idx.len(), n);
            let hits = idx.search(&q0, 3);
            assert!(hits.iter().any(|h| h.trace_id == t0 && h.span_id == s0));
        }
    }

    #[test]
    fn test_to_file_bytes_matches_to_bytes_and_oversize_marker_roundtrip() {
        // A graph that fits produces the exact same bytes as `to_bytes` (with and without
        // logically deleted nodes).
        let mut small = HnswIndex::new(4, DistanceMetric::Cosine);
        let t0 = TraceId::new_random();
        let s0 = SpanId::new_random();
        let t1 = TraceId::new_random();
        let s1 = SpanId::new_random();
        small.insert(t0, s0, &[1.0, 0.2, 0.3, 0.4]);
        assert_eq!(small.to_file_bytes().unwrap(), small.to_bytes().unwrap());
        small.insert(t1, s1, &[0.2, 1.0, 0.1, 0.5]);
        small.remove(t1, s1);
        assert_eq!(small.to_file_bytes().unwrap(), small.to_bytes().unwrap());
        assert!(!HnswIndex::is_oversize_marker(&small.to_file_bytes().unwrap()));

        // An oversized graph produces the compact THN3 oversize marker; both `from_bytes` and
        // `from_bytes_large` return `PayloadTooLarge` without unpacking.
        let mut big = HnswIndex::new(3, DistanceMetric::Cosine);
        let mut ids = Vec::new();
        for i in 0..8usize {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            let angle = (i as f32) * 0.37 + 0.1;
            big.insert(tid, sid, &[angle.cos(), angle.sin(), 0.25 + (i as f32) * 0.1]);
            ids.push((tid, sid));
        }
        {
            let _limit = TestHnswGraphLimitGuard::enter(200);
            // Fitting 4-wide single-vector index still produces identical bytes to `to_bytes`.
            assert_eq!(small.to_file_bytes().unwrap(), small.to_bytes().unwrap());

            // 8 3-wide vectors exceed limit 200 -> `to_bytes` fails with Codec, `to_file_bytes`
            // emits the exact THN3 oversize marker.
            assert!(matches!(big.to_bytes(), Err(DbError::Codec(_))));
            let marker = big.to_file_bytes().unwrap();
            assert!(HnswIndex::is_oversize_marker(&marker));
            assert!(HnswIndex::graph_over_load_limit(&marker));
            assert_eq!(&marker[0..4], THNSW_V3_MAGIC);
            assert_eq!(u32::from_le_bytes(marker[4..8].try_into().unwrap()), 6);
            assert_eq!(&marker[8..14], THNSW_OVERSIZE_PAYLOAD);
            assert_eq!(marker[14], 0);
            assert!(matches!(
                HnswIndex::from_bytes(&marker),
                Err(DbError::PayloadTooLarge(_))
            ));
            assert!(matches!(
                HnswIndex::from_bytes_large(&marker),
                Err(DbError::PayloadTooLarge(_))
            ));

            // Tampering with the marker fails outer CRC as Corruption, not PayloadTooLarge.
            let mut tampered = marker.clone();
            tampered[13] ^= 0x01;
            assert!(!HnswIndex::is_oversize_marker(&tampered));
            assert!(!HnswIndex::graph_over_load_limit(&tampered));
            assert!(matches!(
                HnswIndex::from_bytes(&tampered),
                Err(DbError::Corruption(_))
            ));
            assert!(matches!(
                HnswIndex::from_bytes_large(&tampered),
                Err(DbError::Corruption(_))
            ));

            // Deleting enough vectors so the live graph fits again writes the real compacted graph.
            let mut trimmed = big.clone();
            for &(tid, sid) in &ids[1..] {
                assert!(trimmed.remove(tid, sid));
            }
            let compacted_file = trimmed.to_file_bytes().unwrap();
            assert!(!HnswIndex::is_oversize_marker(&compacted_file));
            assert_eq!(compacted_file, trimmed.to_bytes().unwrap());
            let loaded = HnswIndex::from_bytes(&compacted_file).unwrap();
            assert_eq!(loaded.len(), 1);
            assert!(loaded.contains(ids[0].0, ids[0].1));
        }
    }
}
