//! Cost-Based Multi-Table Join Optimizer (DPccp + Greedy Fallback) and
//! Cache-Line-Aligned Split-Block Bloom Filter for Semi-Join Pushdown.
//!
//! - [`BloomJoinFilter`]: Putze et al. (2007) / DuckDB / Parquet 256-bit Split-Block
//!   Bloom Filter (`8 x u32` per block, 32-byte aligned so every probe touches a single
//!   64-byte L1 cache line) with zero false negatives and bounded memory cap.
//! - [`CostBasedJoinOptimizer`]:
//!   - Exact DPccp (Moerkotte & Neumann, SIGMOD '06) connected-subset dynamic programming
//!     for `<= 12` relations, placing smaller estimated cardinality on the `build` side for
//!     `Inner` joins and pushing semi-join Bloom filters whenever `build_rows * 4.0 < probe_rows`.
//!   - Automatic greedy lowest-cost connected-pair fallback for `> 12` relations.
//!   - Safe cross-join fallback for disconnected join graphs.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use crate::query::ast::{HybridQueryKind, VectorDistanceOp};

/// Maximum memory budget for a single [`BloomJoinFilter`] (64 MiB = 2,097,152 blocks of 32 bytes).
/// Prevents OOM on huge build sides while preserving 0% false negatives.
pub const MAX_BLOOM_BYTES: usize = 64 * 1024 * 1024;
const BLOCK_BYTES: usize = 32;
const MAX_BLOOM_BLOCKS: usize = MAX_BLOOM_BYTES / BLOCK_BYTES;

/// Standard Split-Block Bloom Filter odd multiplicative salts (Parquet / Impala / DuckDB).
const SBBF_SALT: [u32; 8] = [
    0x47b6_137b,
    0x4497_4d91,
    0x8824_ad5b,
    0xa2b7_289d,
    0x7054_95c7,
    0x2df1_424b,
    0x9efc_4947,
    0x5c6b_fb31,
];

/// Fast, well-avalanched 64-bit SplitMix64 hash mixer shared with `morsel.rs`.
#[inline]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Fast 64-bit hash for arbitrary byte slices (8-byte unrolled mixer + SplitMix64 finalizer).
#[inline]
pub(crate) fn hash_bytes64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ (bytes.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let (chunks, rem) = bytes.as_chunks::<8>();
    for c in chunks {
        let w = u64::from_le_bytes(*c);
        h = mix64(h ^ w);
    }
    if !rem.is_empty() {
        let mut tail = 0u64;
        for (i, &b) in rem.iter().enumerate() {
            tail |= (b as u64) << (i * 8);
        }
        h = mix64(h ^ tail);
    }
    mix64(h)
}

/// Single 256-bit (`8 x u32`) Split-Block Bloom Filter block.
/// 32-byte alignment guarantees every block lies completely inside a single 64-byte L1 cache line.
#[repr(C, align(32))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BloomBlock {
    words: [u32; 8],
}

#[inline]
fn make_block_mask(key_lo: u32) -> [u32; 8] {
    [
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[0]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[1]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[2]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[3]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[4]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[5]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[6]) >> 27),
        1u32 << (key_lo.wrapping_mul(SBBF_SALT[7]) >> 27),
    ]
}

/// Cache-line-aligned Split-Block 256-bit (`8 x u32`) Bloom Filter for hash-join semi-join pushdown.
///
/// Guarantees **0% false negatives**: every inserted key will always return `true` from
/// `may_contain_*` and set its corresponding bit in `filter_batch_u64`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomJoinFilter {
    blocks: Vec<BloomBlock>,
    block_mask: usize,
    item_count: usize,
}

impl BloomJoinFilter {
    /// Create a Split-Block Bloom Filter sized for `n` expected distinct items at target `fp_rate`.
    ///
    /// Memory is bounded by [`MAX_BLOOM_BYTES`] (64 MiB) so huge build sides never OOM.
    pub fn with_expected_items(n: usize, fp_rate: f64) -> Self {
        let p = if fp_rate.is_finite() {
            fp_rate.clamp(1e-6, 0.5)
        } else {
            0.01
        };
        // Invert (1 - exp(-8 / b))^8 = p with a 1.3x margin for Poisson block-load variance.
        let root = p.powf(0.125);
        let denom = -(1.0 - root).ln();
        let bits_per_item = if denom > 0.0 && denom.is_finite() {
            (8.0 / denom) * 1.3
        } else {
            12.0
        };
        let total_bits = ((n.max(1) as f64) * bits_per_item).ceil() as usize;
        let raw_blocks = total_bits.div_ceil(256).max(1);
        let num_blocks = raw_blocks
            .checked_next_power_of_two()
            .unwrap_or(MAX_BLOOM_BLOCKS)
            .min(MAX_BLOOM_BLOCKS);
        Self {
            blocks: vec![BloomBlock::default(); num_blocks],
            block_mask: num_blocks - 1,
            item_count: 0,
        }
    }

    /// Number of 256-bit blocks backing this filter (always a power of two >= 1).
    #[inline]
    pub fn num_blocks(&self) -> usize {
        self.blocks.len()
    }

    /// Total heap memory footprint in bytes.
    #[inline]
    pub fn byte_size(&self) -> usize {
        self.blocks.len() * BLOCK_BYTES
    }

    /// Number of items inserted so far.
    #[inline]
    pub fn item_count(&self) -> usize {
        self.item_count
    }

    /// Returns `true` when zero items have been inserted.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.item_count == 0
    }

    /// Insert a pre-mixed 64-bit hash into the filter.
    #[inline]
    pub(crate) fn insert_hash(&mut self, h: u64) {
        let block_idx = ((h >> 32) as usize) & self.block_mask;
        let mask = make_block_mask(h as u32);
        let words = &mut self.blocks[block_idx].words;
        for i in 0..8 {
            words[i] |= mask[i];
        }
        self.item_count = self.item_count.saturating_add(1);
    }

    /// Check whether a pre-mixed 64-bit hash may be present (branchless, single cache line).
    #[inline]
    pub(crate) fn may_contain_hash(&self, h: u64) -> bool {
        let block_idx = ((h >> 32) as usize) & self.block_mask;
        let mask = make_block_mask(h as u32);
        let words = &self.blocks[block_idx].words;
        let mut miss = 0u32;
        for i in 0..8 {
            miss |= mask[i] & !words[i];
        }
        miss == 0
    }

    /// Insert a `u64` join key.
    #[inline]
    pub fn insert_u64(&mut self, key: u64) {
        self.insert_hash(mix64(key));
    }

    /// Insert an `i64` join key.
    #[inline]
    pub fn insert_i64(&mut self, key: i64) {
        self.insert_u64(key as u64);
    }

    /// Insert a byte-slice join key.
    #[inline]
    pub fn insert_bytes(&mut self, key: &[u8]) {
        self.insert_hash(hash_bytes64(key));
    }

    /// Probe whether a `u64` join key may exist in the build set (0% false negatives).
    #[inline]
    pub fn may_contain_u64(&self, key: u64) -> bool {
        self.may_contain_hash(mix64(key))
    }

    /// Probe whether an `i64` join key may exist in the build set (0% false negatives).
    #[inline]
    pub fn may_contain_i64(&self, key: i64) -> bool {
        self.may_contain_u64(key as u64)
    }

    /// Probe whether a byte-slice join key may exist in the build set (0% false negatives).
    #[inline]
    pub fn may_contain_bytes(&self, key: &[u8]) -> bool {
        self.may_contain_hash(hash_bytes64(key))
    }

    /// Vectorized batch probe writing 64-row packed bitmask words into `out_bitmap`.
    ///
    /// Bit `i` (`out_bitmap[i >> 6] & (1u64 << (i & 63))`) is set to `1` iff
    /// `self.may_contain_u64(keys[i])` is `true`. Trailing unused bits/words are zeroed.
    pub fn filter_batch_u64(&self, keys: &[u64], out_bitmap: &mut [u64]) {
        for w in out_bitmap.iter_mut() {
            *w = 0;
        }
        let max_rows = keys.len().min(out_bitmap.len().saturating_mul(64));
        let full_words = max_rows / 64;
        for (word_idx, dst) in out_bitmap.iter_mut().take(full_words).enumerate() {
            let base = word_idx * 64;
            let chunk = &keys[base..base + 64];
            let mut bits = 0u64;
            for (bit, &k) in chunk.iter().enumerate() {
                if self.may_contain_u64(k) {
                    bits |= 1u64 << bit;
                }
            }
            *dst = bits;
        }
        let rem = max_rows % 64;
        if rem > 0 {
            let base = full_words * 64;
            let mut bits = 0u64;
            for (bit, &k) in keys[base..base + rem].iter().enumerate() {
                if self.may_contain_u64(k) {
                    bits |= 1u64 << bit;
                }
            }
            out_bitmap[full_words] = bits;
        }
    }

    /// Merge another identically-sized Bloom filter into `self` via bitwise OR.
    /// Returns `true` if sizes matched and merge succeeded.
    pub fn merge_from(&mut self, other: &BloomJoinFilter) -> bool {
        if self.blocks.len() != other.blocks.len() {
            return false;
        }
        for (dst, src) in self.blocks.iter_mut().zip(other.blocks.iter()) {
            for i in 0..8 {
                dst.words[i] |= src.words[i];
            }
        }
        self.item_count = self.item_count.saturating_add(other.item_count);
        true
    }
}

// ── Cost-Based Multi-Table Join Optimizer ────────────────────────────────────────────────────────

/// Maximum relation count solved via exact DPccp connected-subset dynamic programming.
/// Beyond this threshold, [`CostBasedJoinOptimizer`] switches automatically to the
/// polynomial-time greedy lowest-cost connected-pair optimizer.
pub const MAX_DPCCP_RELATIONS: usize = 12;

/// Minimum `probe_rows / build_rows` ratio required to activate Bloom semi-join pushdown.
const BLOOM_PUSHDOWN_RATIO: f64 = 4.0;
const MAX_EST_ROWS: f64 = 1e18;

/// Relation statistics fed into [`CostBasedJoinOptimizer`].
#[derive(Debug, Clone)]
pub struct TableStats {
    pub name: String,
    pub row_count: u64,
    pub avg_row_bytes: u32,
    pub column_ndv: HashMap<String, u64>,
    /// Estimated post-filter selectivity fraction in `[1e-6, 1.0]`.
    pub selectivity: f64,
}

impl TableStats {
    /// Effective post-filter estimated row count (`row_count * clamped_selectivity`).
    #[inline]
    pub fn effective_rows(&self) -> f64 {
        if self.row_count == 0 {
            return 0.0;
        }
        let sel = if self.selectivity.is_finite() {
            self.selectivity.clamp(1e-6, 1.0)
        } else {
            1.0
        };
        (self.row_count as f64) * sel
    }

    #[inline]
    fn column_ndv_est(&self, col: &str) -> f64 {
        if let Some(&ndv) = self.column_ndv.get(col) {
            (ndv.max(1)) as f64
        } else {
            (self.row_count.max(1)) as f64
        }
    }
}

/// Join semantics recognized by the cost-based optimizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CboJoinType {
    Inner,
    Left,
    Semi,
    Anti,
}

impl CboJoinType {
    fn as_str(self) -> &'static str {
        match self {
            CboJoinType::Inner => "Inner",
            CboJoinType::Left => "Left",
            CboJoinType::Semi => "Semi",
            CboJoinType::Anti => "Anti",
        }
    }
}

/// Equi-join edge between two input relations (`left_rel.left_col = right_rel.right_col`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinEdge {
    pub left_rel: usize,
    pub right_rel: usize,
    pub left_col: String,
    pub right_col: String,
    pub join_type: CboJoinType,
}

/// Costed physical join plan tree produced by [`CostBasedJoinOptimizer::optimize`].
#[derive(Debug, Clone)]
pub enum JoinPlanNode {
    Scan {
        rel_idx: usize,
        table_name: String,
        estimated_rows: f64,
        bloom_filters_pushed: Vec<String>,
    },
    HashJoin {
        build: Box<JoinPlanNode>,
        probe: Box<JoinPlanNode>,
        /// Equi-join key pairs ordered as `(build_col, probe_col)`.
        join_keys: Vec<(String, String)>,
        join_type: CboJoinType,
        estimated_rows: f64,
        estimated_cost: f64,
        push_bloom_to_probe: bool,
    },
}

impl JoinPlanNode {
    /// Estimated output cardinality of this plan subtree.
    #[inline]
    pub fn estimated_rows(&self) -> f64 {
        match self {
            JoinPlanNode::Scan { estimated_rows, .. } => *estimated_rows,
            JoinPlanNode::HashJoin { estimated_rows, .. } => *estimated_rows,
        }
    }

    /// Cumulative estimated cost of this plan subtree (`0.0` for leaf scans).
    #[inline]
    pub fn estimated_cost(&self) -> f64 {
        match self {
            JoinPlanNode::Scan { .. } => 0.0,
            JoinPlanNode::HashJoin { estimated_cost, .. } => *estimated_cost,
        }
    }

    /// Render a human-readable indented costed `EXPLAIN` tree showing estimated rows,
    /// cumulative cost, build/probe orientation, join keys, and pushed Bloom semi-join filters.
    pub fn format_explain(&self) -> String {
        let mut lines = Vec::new();
        self.write_explain(0, None, &mut lines);
        lines.join("\n")
    }

    fn write_explain(&self, indent: usize, role: Option<&str>, out: &mut Vec<String>) {
        let pad = "  ".repeat(indent);
        let prefix = match role {
            Some(r) => format!("{pad}{r}: "),
            None => pad,
        };
        match self {
            JoinPlanNode::Scan {
                rel_idx,
                table_name,
                estimated_rows,
                bloom_filters_pushed,
            } => {
                if bloom_filters_pushed.is_empty() {
                    out.push(format!(
                        "{prefix}Scan(table={table_name}, rel={rel_idx}, est_rows={estimated_rows:.1})"
                    ));
                } else {
                    out.push(format!(
                        "{prefix}Scan(table={table_name}, rel={rel_idx}, est_rows={estimated_rows:.1}, bloom_filters=[{}])",
                        bloom_filters_pushed.join(", ")
                    ));
                }
            }
            JoinPlanNode::HashJoin {
                build,
                probe,
                join_keys,
                join_type,
                estimated_rows,
                estimated_cost,
                push_bloom_to_probe,
            } => {
                let keys_fmt = if join_keys.is_empty() {
                    "CROSS".to_string()
                } else {
                    join_keys
                        .iter()
                        .map(|(b, p)| format!("{b}={p}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.push(format!(
                    "{prefix}HashJoin(type={}, keys=[{keys_fmt}], est_rows={estimated_rows:.1}, est_cost={estimated_cost:.1}, bloom_pushdown={push_bloom_to_probe})",
                    join_type.as_str()
                ));
                build.write_explain(indent + 1, Some("Build"), out);
                probe.write_explain(indent + 1, Some("Probe"), out);
            }
        }
    }
}

/// Evaluates join cost, cardinality, build/probe orientation, and Bloom pushdown eligibility.
#[derive(Clone, Copy)]
struct JoinEval {
    build_is_s1: bool,
    join_type: CboJoinType,
    output_rows: f64,
    step_cost: f64,
    push_bloom_to_probe: bool,
}

/// Output estimate of a semi or anti join: at least one row, but never more than the probe side.
/// A selective filter on a small table can estimate the probe side itself below one row, so the
/// two limits are applied one after the other (`f64::clamp` panics when `min > max`).
#[inline]
fn semi_anti_output_rows(probe_rows: f64, kept_rows: f64) -> f64 {
    kept_rows.max(1.0).min(probe_rows)
}

fn evaluate_join_pair(
    tables: &[TableStats],
    s1_rows: f64,
    s2_rows: f64,
    connecting_edges: &[(&JoinEdge, bool)], // (edge, edge.left_rel is in s1)
) -> Option<JoinEval> {
    if connecting_edges.is_empty() {
        // Cross join fallback: place smaller side on build.
        let build_is_s1 = s1_rows <= s2_rows;
        let (build_rows, probe_rows) = if build_is_s1 {
            (s1_rows, s2_rows)
        } else {
            (s2_rows, s1_rows)
        };
        let output_rows = (build_rows * probe_rows).min(MAX_EST_ROWS);
        let step_cost = build_rows * 2.0 + probe_rows * 1.0 + output_rows * 0.5;
        return Some(JoinEval {
            build_is_s1,
            join_type: CboJoinType::Inner,
            output_rows,
            step_cost,
            push_bloom_to_probe: false,
        });
    }

    // Determine effective join type and verify strict homogeneity & directional consistency.
    // Mixing Inner with non-Inner, mixing distinct non-Inner types (e.g. Left + Anti), or having
    // opposing non-Inner directions on the same cut is illegal and rejected (`None`).
    let mut join_type = CboJoinType::Inner;
    let mut required_probe_is_s1: Option<bool> = None;
    let mut saw_inner = false;
    let mut saw_non_inner = false;
    for &(edge, left_in_s1) in connecting_edges {
        if edge.join_type != CboJoinType::Inner {
            if saw_inner {
                return None;
            }
            if saw_non_inner && edge.join_type != join_type {
                return None;
            }
            // In SQL `L LEFT/SEMI/ANTI JOIN R`, L is the probe side and R is the build side.
            if let Some(prev) = required_probe_is_s1
                && prev != left_in_s1
            {
                return None;
            }
            saw_non_inner = true;
            required_probe_is_s1 = Some(left_in_s1);
            join_type = edge.join_type;
        } else {
            if saw_non_inner {
                return None;
            }
            saw_inner = true;
        }
    }

    let build_is_s1 = match required_probe_is_s1 {
        Some(probe_is_s1) => !probe_is_s1,
        None => s1_rows <= s2_rows,
    };
    let (build_rows, probe_rows) = if build_is_s1 {
        (s1_rows, s2_rows)
    } else {
        (s2_rows, s1_rows)
    };

    // System-R containment selectivity across all connecting join keys.
    let mut combined_sel = 1.0f64;
    for &(edge, _) in connecting_edges {
        let ndv_l = tables[edge.left_rel].column_ndv_est(&edge.left_col);
        let ndv_r = tables[edge.right_rel].column_ndv_est(&edge.right_col);
        let max_ndv = ndv_l.max(ndv_r).max(1.0);
        combined_sel *= 1.0 / max_ndv;
    }

    let raw_inner = if build_rows == 0.0 || probe_rows == 0.0 {
        0.0
    } else {
        (build_rows * probe_rows * combined_sel).clamp(1.0, MAX_EST_ROWS)
    };

    let output_rows = match join_type {
        CboJoinType::Inner => raw_inner,
        CboJoinType::Left => raw_inner.max(probe_rows).min(MAX_EST_ROWS),
        CboJoinType::Semi => {
            if build_rows == 0.0 || probe_rows == 0.0 {
                0.0
            } else {
                let match_prob = (build_rows * combined_sel).clamp(0.0, 1.0);
                semi_anti_output_rows(probe_rows, probe_rows * match_prob)
            }
        }
        CboJoinType::Anti => {
            if probe_rows == 0.0 {
                0.0
            } else if build_rows == 0.0 {
                probe_rows
            } else {
                let match_prob = (build_rows * combined_sel).clamp(0.0, 0.99);
                semi_anti_output_rows(probe_rows, probe_rows * (1.0 - match_prob))
            }
        }
    };

    let step_cost = build_rows * 2.0 + probe_rows * 1.0 + output_rows * 0.5;
    let push_bloom_to_probe = matches!(join_type, CboJoinType::Inner | CboJoinType::Semi)
        && build_rows * BLOOM_PUSHDOWN_RATIO < probe_rows;

    Some(JoinEval {
        build_is_s1,
        join_type,
        output_rows,
        step_cost,
        push_bloom_to_probe,
    })
}

/// Default maximum number of relations admitted to cost-based join reordering before
/// preserving written SQL join order.
pub const DEFAULT_MAX_CBO_RELATIONS: usize = 64;
/// Default maximum number of join edges admitted to cost-based join reordering before
/// preserving written SQL join order.
pub const DEFAULT_MAX_CBO_EDGES: usize = 256;
/// Default maximum number of candidate pair cost evaluations in greedy join ordering.
pub const DEFAULT_MAX_GREEDY_EVALS: usize = 4096;

/// Limits and optional cooperative cancellation hook for [`CostBasedJoinOptimizer`].
pub struct CboOptimizeOptions<'a> {
    pub max_relations: usize,
    pub max_edges: usize,
    pub max_greedy_evals: usize,
    pub check_cancel: Option<&'a dyn Fn() -> bool>,
}

impl Default for CboOptimizeOptions<'_> {
    fn default() -> Self {
        Self {
            max_relations: DEFAULT_MAX_CBO_RELATIONS,
            max_edges: DEFAULT_MAX_CBO_EDGES,
            max_greedy_evals: DEFAULT_MAX_GREEDY_EVALS,
            check_cancel: None,
        }
    }
}

/// Execution telemetry returned by [`CostBasedJoinOptimizer::optimize_with_options`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CboOptimizeStats {
    pub greedy_pair_evals: usize,
    pub fell_back_to_written_order: bool,
    pub cancelled: bool,
}

/// Output of [`CostBasedJoinOptimizer::optimize_with_options`].
#[derive(Debug, Clone)]
pub struct CboOptimizeOutput {
    /// `None` when planning fell back to written order and the join graph has no written-order
    /// plan (see [`build_written_order_plan`]); the caller then runs the joins as parsed.
    pub plan: Option<JoinPlanNode>,
    pub stats: CboOptimizeStats,
}

struct GreedyBudget<'a> {
    /// Use [`optimize_component_greedy`], which has no limits, instead of the bounded planner.
    unbounded: bool,
    max_evals: usize,
    evals: usize,
    exhausted: bool,
    cancelled: bool,
    check_cancel: Option<&'a dyn Fn() -> bool>,
}

impl<'a> GreedyBudget<'a> {
    fn from_opts(opts: &CboOptimizeOptions<'a>) -> Self {
        Self {
            unbounded: false,
            max_evals: opts.max_greedy_evals,
            evals: 0,
            exhausted: false,
            cancelled: false,
            check_cancel: opts.check_cancel,
        }
    }

    fn unbounded() -> Self {
        Self {
            unbounded: true,
            max_evals: usize::MAX,
            evals: 0,
            exhausted: false,
            cancelled: false,
            check_cancel: None,
        }
    }

    #[inline]
    fn poll_cancel(&mut self) -> bool {
        if self.cancelled {
            return true;
        }
        if self.check_cancel.is_some_and(|f| f()) {
            self.cancelled = true;
            return true;
        }
        false
    }

    #[inline]
    fn try_consume_eval(&mut self) -> bool {
        if self.poll_cancel() {
            return false;
        }
        if self.evals >= self.max_evals {
            self.exhausted = true;
            return false;
        }
        self.evals += 1;
        true
    }
}

/// Join order that places the preserved side of every non-`Inner` edge before its other side.
/// Graphs whose non-`Inner` edges all point forward (`left_rel < right_rel`) keep the written
/// order `0..n`; otherwise the lowest-numbered ready relation goes first. Cyclic graphs keep
/// the written order.
fn non_inner_preserving_order(n: usize, valid_edges: &[&JoinEdge]) -> Vec<usize> {
    if valid_edges
        .iter()
        .all(|e| e.join_type == CboJoinType::Inner || e.left_rel < e.right_rel)
    {
        return (0..n).collect();
    }
    let mut indeg = vec![0usize; n];
    let mut out_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for &e in valid_edges {
        if e.join_type != CboJoinType::Inner {
            out_adj[e.left_rel].push(e.right_rel);
            indeg[e.right_rel] += 1;
        }
    }
    let mut ready: BinaryHeap<Reverse<usize>> =
        (0..n).filter(|&i| indeg[i] == 0).map(Reverse).collect();
    let mut topo = Vec::with_capacity(n);
    while let Some(Reverse(u)) = ready.pop() {
        topo.push(u);
        for &v in &out_adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                ready.push(Reverse(v));
            }
        }
    }
    if topo.len() == n { topo } else { (0..n).collect() }
}

/// Join `next_rel` onto `current_plan` through `connecting` edges (`(edge, edge.left_rel is in
/// current_plan)`), keeping the preserved side of `Left`/`Semi`/`Anti` joins on the probe side.
fn join_next_relation(
    tables: &[TableStats],
    current_plan: JoinPlanNode,
    next_rel: usize,
    connecting: &[(&JoinEdge, bool)],
    allow_bloom: bool,
) -> JoinPlanNode {
    let next_scan = JoinPlanNode::Scan {
        rel_idx: next_rel,
        table_name: tables[next_rel].name.clone(),
        estimated_rows: tables[next_rel].effective_rows(),
        bloom_filters_pushed: Vec::new(),
    };
    let eval = if let Some(ev) = evaluate_join_pair(
        tables,
        current_plan.estimated_rows(),
        next_scan.estimated_rows(),
        connecting,
    ) {
        ev
    } else {
        // Synthetic mixed-type edge cut: NEVER drop predicates into a keyless CROSS JOIN!
        // Keep `current_plan` on probe and `next_scan` on build with Bloom pushdown disabled.
        let dom_type = connecting
            .iter()
            .find_map(|(e, _)| (e.join_type != CboJoinType::Inner).then_some(e.join_type))
            .unwrap_or(CboJoinType::Inner);
        let probe_rows = current_plan.estimated_rows();
        let build_rows = next_scan.estimated_rows();
        let output_rows = match dom_type {
            CboJoinType::Left => probe_rows.clamp(1.0, MAX_EST_ROWS),
            CboJoinType::Semi | CboJoinType::Anti => probe_rows.min(MAX_EST_ROWS),
            CboJoinType::Inner => (probe_rows * build_rows).min(MAX_EST_ROWS),
        };
        JoinEval {
            build_is_s1: false,
            join_type: dom_type,
            output_rows,
            step_cost: build_rows * 2.0 + probe_rows * 1.0 + output_rows * 0.5,
            push_bloom_to_probe: false,
        }
    };

    let mut join_keys = Vec::with_capacity(connecting.len());
    for &(edge, left_in_cur) in connecting {
        let left_in_build = if eval.build_is_s1 {
            left_in_cur
        } else {
            !left_in_cur
        };
        if left_in_build {
            join_keys.push((edge.left_col.clone(), edge.right_col.clone()));
        } else {
            join_keys.push((edge.right_col.clone(), edge.left_col.clone()));
        }
    }

    let (build, probe) = if eval.build_is_s1 {
        (current_plan, next_scan)
    } else {
        (next_scan, current_plan)
    };
    let total_cost = build.estimated_cost() + probe.estimated_cost() + eval.step_cost;
    JoinPlanNode::HashJoin {
        build: Box::new(build),
        probe: Box::new(probe),
        join_keys,
        join_type: eval.join_type,
        estimated_rows: eval.output_rows,
        estimated_cost: total_cost,
        push_bloom_to_probe: allow_bloom && eval.push_bloom_to_probe,
    }
}

/// Group `edges` by the step that joins them when relations `0..n` join in written order.
///
/// Relation `i` joins the accumulated relations `0..i` through every edge whose later endpoint
/// is `i`, exactly like the `i`-th `JOIN` clause of a flat SQL `FROM` list, so a join key may skip
/// relations. [`JoinEdge`] carries no nesting, so this returns `None` instead of guessing one when
/// the edges are not such a list:
/// - a non-`Inner` edge preserves the later relation (`left_rel > right_rel`, a right join),
/// - the edges that join one relation mix join types (for example `a LEFT JOIN (b JOIN c)`),
/// - an edge names an unknown relation or joins a relation to itself.
fn written_order_steps(n: usize, edges: &[JoinEdge]) -> Option<Vec<Vec<(&JoinEdge, bool)>>> {
    let mut edges_by_step: Vec<Vec<(&JoinEdge, bool)>> = vec![Vec::new(); n];
    for e in edges {
        let step = e.left_rel.max(e.right_rel);
        if step >= n
            || e.left_rel == e.right_rel
            || (e.join_type != CboJoinType::Inner && e.left_rel > e.right_rel)
            || edges_by_step[step]
                .first()
                .is_some_and(|(first, _)| first.join_type != e.join_type)
        {
            return None;
        }
        edges_by_step[step].push((e, e.left_rel < e.right_rel));
    }
    Some(edges_by_step)
}

/// Build a left-deep join plan in written relation order `0..tables.len()` without pair
/// enumeration, in near-linear time in relations and edges.
///
/// Returns `None` when the edges are not a flat SQL `FROM` list: a right join, a relation joined
/// through mixed join types (for example `a LEFT JOIN (b JOIN c)`), or an edge that names an
/// unknown relation or the same relation twice.
pub fn build_written_order_plan(
    tables: &[TableStats],
    edges: &[JoinEdge],
) -> Option<JoinPlanNode> {
    let edges_by_step = written_order_steps(tables.len(), edges)?;
    Some(left_deep_plan(tables, &edges_by_step))
}

/// Join relations `0..tables.len()` left to right, relation `i` through `edges_by_step[i]`.
fn left_deep_plan(
    tables: &[TableStats],
    edges_by_step: &[Vec<(&JoinEdge, bool)>],
) -> JoinPlanNode {
    let Some(first) = tables.first() else {
        return JoinPlanNode::Scan {
            rel_idx: 0,
            table_name: "<empty>".to_string(),
            estimated_rows: 0.0,
            bloom_filters_pushed: Vec::new(),
        };
    };
    let mut plan = JoinPlanNode::Scan {
        rel_idx: 0,
        table_name: first.name.clone(),
        estimated_rows: first.effective_rows(),
        bloom_filters_pushed: Vec::new(),
    };
    for (rel, connecting) in edges_by_step.iter().enumerate().skip(1) {
        plan = join_next_relation(tables, plan, rel, connecting, false);
    }
    plan
}

/// Stand-in for a subplan abandoned by an exhausted or cancelled [`GreedyBudget`];
/// [`CostBasedJoinOptimizer::optimize_with_options`] discards it.
fn abandoned_plan() -> JoinPlanNode {
    left_deep_plan(&[], &[])
}

/// Cost-based multi-table join optimizer using exact DPccp (`<= 12` tables) and
/// bounded adjacency-cached greedy connected-pair ordering (`> 12` tables).
pub struct CostBasedJoinOptimizer;

impl CostBasedJoinOptimizer {
    /// Compute the lowest-cost physical [`JoinPlanNode`] tree for `tables` and `edges` without
    /// any limit or cancellation.
    ///
    /// Returns `None` for every join graph that [`build_written_order_plan`] cannot represent.
    /// The caller then runs the joins as parsed. Graphs of `Inner` edges between known, distinct
    /// relations always get a plan.
    ///
    /// Replicated apply, leader trials, DML, DDL, migrations, and stored-view evaluation plan
    /// their joins with this function. Its join order decides which rows an unordered `LIMIT`
    /// stores, so it must stay the same in every release that replays the same log. Direct reads
    /// use [`Self::optimize_with_options`].
    pub fn optimize(tables: &[TableStats], edges: &[JoinEdge]) -> Option<JoinPlanNode> {
        let edges_by_step = written_order_steps(tables.len(), edges)?;
        if tables.len() < 2 {
            return Some(left_deep_plan(tables, &edges_by_step));
        }
        Some(Self::plan_with_budget(
            tables,
            edges,
            &mut GreedyBudget::unbounded(),
        ))
    }

    /// Compute a physical [`JoinPlanNode`] tree under explicit relation, edge, greedy-evaluation,
    /// and cancellation bounds. Preserves written order when over budget or cancelled.
    pub fn optimize_with_options(
        tables: &[TableStats],
        edges: &[JoinEdge],
        opts: &CboOptimizeOptions<'_>,
    ) -> CboOptimizeOutput {
        if tables.len() < 2 {
            return CboOptimizeOutput {
                plan: Some(left_deep_plan(tables, &vec![Vec::new(); tables.len()])),
                stats: CboOptimizeStats::default(),
            };
        }
        let mut budget = GreedyBudget::from_opts(opts);
        let over_cap = tables.len() > opts.max_relations || edges.len() > opts.max_edges;
        let planned = if budget.poll_cancel() || over_cap {
            None
        } else {
            let root = Self::plan_with_budget(tables, edges, &mut budget);
            (!budget.exhausted && !budget.cancelled).then_some(root)
        };
        let fell_back = planned.is_none();
        CboOptimizeOutput {
            plan: planned.or_else(|| build_written_order_plan(tables, edges)),
            stats: CboOptimizeStats {
                greedy_pair_evals: budget.evals,
                fell_back_to_written_order: fell_back,
                cancelled: budget.cancelled,
            },
        }
    }

    /// Plan two or more relations. The result is meaningless once `budget` is exhausted or
    /// cancelled.
    fn plan_with_budget(
        tables: &[TableStats],
        edges: &[JoinEdge],
        budget: &mut GreedyBudget<'_>,
    ) -> JoinPlanNode {
        // Filter valid, non-self edges.
        let n = tables.len();
        let valid_edges: Vec<&JoinEdge> = edges
            .iter()
            .filter(|e| e.left_rel < n && e.right_rel < n && e.left_rel != e.right_rel)
            .collect();

        // Restrict free DPccp / greedy reordering strictly to pure `Inner` join subgraphs.
        // Whenever any `Left`/`Semi`/`Anti` boundary exists, optimize only the leading pure-`Inner`
        // subgraph and preserve explicit join order across every non-`Inner` boundary so
        // non-associative rewrites like `(A LEFT JOIN B) INNER JOIN C -> A LEFT JOIN (B INNER JOIN C)`
        // can NEVER occur!
        let has_non_inner = valid_edges
            .iter()
            .any(|e| e.join_type != CboJoinType::Inner);
        let mut root = if !has_non_inner {
            optimize_inner_subgraph_budgeted(
                tables,
                &(0..n).collect::<Vec<_>>(),
                &valid_edges,
                budget,
            )
        } else {
            optimize_preserving_non_inner_boundaries_budgeted(tables, &valid_edges, budget)
        };
        if !budget.exhausted && !budget.cancelled {
            // Push Bloom semi-join filter annotations down into the exact target Scan nodes.
            attach_bloom_filters(&mut root, &valid_edges);
        }
        root
    }
}

/// Optimize a pure-`Inner` relation subset using connected-component DPccp (`<= 12` relations)
/// or greedy connected-pair ordering (`> 12` relations), combining disconnected components via
/// lowest-cost cross-join ordering.
fn optimize_inner_subgraph_budgeted(
    tables: &[TableStats],
    rels: &[usize],
    all_edges: &[&JoinEdge],
    budget: &mut GreedyBudget<'_>,
) -> JoinPlanNode {
    if rels.is_empty() {
        return JoinPlanNode::Scan {
            rel_idx: 0,
            table_name: "<empty>".to_string(),
            estimated_rows: 0.0,
            bloom_filters_pushed: Vec::new(),
        };
    }
    if rels.len() == 1 {
        let rel = rels[0];
        return JoinPlanNode::Scan {
            rel_idx: rel,
            table_name: tables[rel].name.clone(),
            estimated_rows: tables[rel].effective_rows(),
            bloom_filters_pushed: Vec::new(),
        };
    }

    let rel_set: HashSet<usize> = rels.iter().copied().collect();
    let inner_edges: Vec<&JoinEdge> = all_edges
        .iter()
        .copied()
        .filter(|e| {
            e.join_type == CboJoinType::Inner
                && rel_set.contains(&e.left_rel)
                && rel_set.contains(&e.right_rel)
        })
        .collect();

    let components = find_connected_components_in_subset(rels, &inner_edges);
    let mut comp_plans: Vec<(Vec<usize>, JoinPlanNode)> = Vec::with_capacity(components.len());
    for comp in components {
        let plan = if comp.len() == 1 {
            let rel = comp[0];
            JoinPlanNode::Scan {
                rel_idx: rel,
                table_name: tables[rel].name.clone(),
                estimated_rows: tables[rel].effective_rows(),
                bloom_filters_pushed: Vec::new(),
            }
        } else if comp.len() <= MAX_DPCCP_RELATIONS {
            optimize_component_dpccp(tables, &comp, &inner_edges)
        } else if budget.unbounded {
            optimize_component_greedy(tables, &comp, &inner_edges)
        } else {
            optimize_component_greedy_budgeted(tables, &comp, &inner_edges, budget)
        };
        if budget.exhausted || budget.cancelled {
            return abandoned_plan();
        }
        comp_plans.push((comp, plan));
    }

    // Combine disconnected components via lowest-cost cross-join ordering.
    while comp_plans.len() > 1 {
        let mut best_pair = (0usize, 1usize);
        let mut best_cost = f64::INFINITY;
        for i in 0..comp_plans.len() {
            for j in (i + 1)..comp_plans.len() {
                let r1 = comp_plans[i].1.estimated_rows();
                let r2 = comp_plans[j].1.estimated_rows();
                let (b, p) = if r1 <= r2 { (r1, r2) } else { (r2, r1) };
                let out = (b * p).min(MAX_EST_ROWS);
                let cost = b * 2.0 + p * 1.0 + out * 0.5;
                if cost < best_cost {
                    best_cost = cost;
                    best_pair = (i, j);
                }
            }
        }
        let (i, j) = best_pair;
        let (mut rels_j, plan_j) = comp_plans.remove(j);
        let (mut rels_i, plan_i) = comp_plans.remove(i);
        let r_i = plan_i.estimated_rows();
        let r_j = plan_j.estimated_rows();
        let (build, probe) = if r_i <= r_j {
            (plan_i, plan_j)
        } else {
            (plan_j, plan_i)
        };
        let b_rows = build.estimated_rows();
        let p_rows = probe.estimated_rows();
        let out_rows = (b_rows * p_rows).min(MAX_EST_ROWS);
        let step_cost = b_rows * 2.0 + p_rows * 1.0 + out_rows * 0.5;
        let total_cost = build.estimated_cost() + probe.estimated_cost() + step_cost;
        rels_i.append(&mut rels_j);
        comp_plans.push((
            rels_i,
            JoinPlanNode::HashJoin {
                build: Box::new(build),
                probe: Box::new(probe),
                join_keys: Vec::new(),
                join_type: CboJoinType::Inner,
                estimated_rows: out_rows,
                estimated_cost: total_cost,
                push_bloom_to_probe: false,
            },
        ));
    }

    comp_plans.pop().map(|(_, p)| p).unwrap_or_else(|| {
        let rel = rels[0];
        JoinPlanNode::Scan {
            rel_idx: rel,
            table_name: tables[rel].name.clone(),
            estimated_rows: tables[rel].effective_rows(),
            bloom_filters_pushed: Vec::new(),
        }
    })
}

/// Preserve explicit join order across `Left`/`Semi`/`Anti` boundaries while still optimizing
/// any leading pure-`Inner` prefix subgraph with DPccp/greedy.
fn optimize_preserving_non_inner_boundaries_budgeted(
    tables: &[TableStats],
    valid_edges: &[&JoinEdge],
    budget: &mut GreedyBudget<'_>,
) -> JoinPlanNode {
    let n = tables.len();
    // Establish a deterministic join order respecting every non-Inner `left_rel -> right_rel`
    // dependency. For standard SQL left-to-right plans (`left_rel < right_rel`), this yields
    // `[0, 1, ..., n - 1]` verbatim; if a caller specifies reversed indices (e.g. `1 -> 0 Left`),
    // Kahn's topological sort orders `left_rel` before `right_rel` without losing edges.
    let order = non_inner_preserving_order(n, valid_edges);

    // Find the first position in `order` that is the RHS of any non-Inner edge.
    let mut pos_of = vec![0usize; n];
    for (pos, &rel) in order.iter().enumerate() {
        pos_of[rel] = pos;
    }
    let first_non_inner_pos = valid_edges
        .iter()
        .filter(|e| e.join_type != CboJoinType::Inner)
        .map(|e| pos_of[e.right_rel].max(pos_of[e.left_rel]))
        .min()
        .unwrap_or(1)
        .max(1);

    // Optimize the maximal pure-`Inner` prefix `order[..first_non_inner_pos]` freely!
    let prefix_rels = &order[..first_non_inner_pos];
    let mut current_plan = optimize_inner_subgraph_budgeted(tables, prefix_rels, valid_edges, budget);
    let mut current_rels: HashSet<usize> = prefix_rels.iter().copied().collect();

    // Advance strictly one relation at a time across/after non-Inner boundaries so no `Inner`
    // join can ever be pushed below a `Left`/`Semi`/`Anti` boundary and no predicate is dropped.
    for &next_rel in &order[first_non_inner_pos..] {
        let mut connecting: Vec<(&JoinEdge, bool)> = Vec::new();
        for &e in valid_edges {
            if current_rels.contains(&e.left_rel) && e.right_rel == next_rel {
                connecting.push((e, true));
            } else if e.left_rel == next_rel && current_rels.contains(&e.right_rel) {
                connecting.push((e, false));
            }
        }

        current_plan = join_next_relation(tables, current_plan, next_rel, &connecting, true);
        current_rels.insert(next_rel);
    }

    current_plan
}

fn find_connected_components_in_subset(
    rels: &[usize],
    edges: &[&JoinEdge],
) -> Vec<Vec<usize>> {
    let mut rel_to_idx: HashMap<usize, usize> = HashMap::with_capacity(rels.len());
    for (idx, &r) in rels.iter().enumerate() {
        rel_to_idx.insert(r, idx);
    }
    let m = rels.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); m];
    for e in edges {
        if let (Some(&u), Some(&v)) = (rel_to_idx.get(&e.left_rel), rel_to_idx.get(&e.right_rel)) {
            adj[u].push(v);
            adj[v].push(u);
        }
    }
    let mut visited = vec![false; m];
    let mut components = Vec::new();
    for start in 0..m {
        if visited[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut stack = vec![start];
        visited[start] = true;
        while let Some(u) = stack.pop() {
            comp.push(rels[u]);
            for &v in &adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    stack.push(v);
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components
}

// ── Exact DPccp (Moerkotte & Neumann, SIGMOD '06) ────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct DpEntry {
    est_rows: f64,
    est_cost: f64,
    build_mask: u32,
    probe_mask: u32,
    join_type: CboJoinType,
    push_bloom_to_probe: bool,
}

struct DpccpState<'a> {
    tables: &'a [TableStats],
    comp: &'a [usize],
    local_edges: Vec<(&'a JoinEdge, usize, usize)>, // (edge, local_left, local_right)
    adj: Vec<u32>,
    dp: Vec<Option<DpEntry>>,
}

impl<'a> DpccpState<'a> {
    #[inline]
    fn neighborhood(&self, subset: u32) -> u32 {
        let mut n = 0u32;
        let mut s = subset;
        while s != 0 {
            let v = s.trailing_zeros() as usize;
            n |= self.adj[v];
            s &= s - 1;
        }
        n & !subset
    }

    fn emit_csg_cmp(&mut self, s1: u32, s2: u32) {
        let (Some(e1), Some(e2)) = (self.dp[s1 as usize], self.dp[s2 as usize]) else {
            return;
        };
        let mut connecting: Vec<(&JoinEdge, bool)> = Vec::new();
        for &(edge, ll, lr) in &self.local_edges {
            let lb = 1u32 << ll;
            let rb = 1u32 << lr;
            if (s1 & lb) != 0 && (s2 & rb) != 0 {
                connecting.push((edge, true));
            } else if (s2 & lb) != 0 && (s1 & rb) != 0 {
                connecting.push((edge, false));
            }
        }
        if connecting.is_empty() {
            return;
        }
        let Some(eval) = evaluate_join_pair(self.tables, e1.est_rows, e2.est_rows, &connecting)
        else {
            return;
        };
        let total_cost = e1.est_cost + e2.est_cost + eval.step_cost;
        let union = (s1 | s2) as usize;
        let replace = match self.dp[union] {
            None => true,
            Some(prev) => total_cost < prev.est_cost,
        };
        if replace {
            let (build_mask, probe_mask) = if eval.build_is_s1 { (s1, s2) } else { (s2, s1) };
            self.dp[union] = Some(DpEntry {
                est_rows: eval.output_rows,
                est_cost: total_cost,
                build_mask,
                probe_mask,
                join_type: eval.join_type,
                push_bloom_to_probe: eval.push_bloom_to_probe,
            });
        }
    }

    fn enumerate_cmp_rec(&mut self, s1: u32, s2: u32, x: u32) {
        let n_s2 = self.neighborhood(s2) & !x;
        if n_s2 == 0 {
            return;
        }
        let subsets = non_empty_subsets(n_s2);
        for &sub in &subsets {
            self.emit_csg_cmp(s1, s2 | sub);
        }
        let x_new = x | n_s2;
        for &sub in &subsets {
            self.enumerate_cmp_rec(s1, s2 | sub, x_new);
        }
    }

    fn emit_csg(&mut self, s1: u32) {
        let min_v = s1.trailing_zeros();
        let b_min = (1u32 << (min_v + 1)) - 1;
        let x = s1 | b_min;
        let n_s1 = self.neighborhood(s1) & !x;
        if n_s1 == 0 {
            return;
        }
        // Iterate v in n_s1 in descending bit order (Moerkotte & Neumann 2006, EmitCsg).
        let mut rem = n_s1;
        let mut bits = Vec::new();
        while rem != 0 {
            let v = rem.trailing_zeros();
            bits.push(v);
            rem &= rem - 1;
        }
        for &v in bits.iter().rev() {
            let s2 = 1u32 << v;
            self.emit_csg_cmp(s1, s2);
            // Exclude vertices in n_s1 that are <= v so every connected complement S2
            // is enumerated strictly once (from its lowest-index neighbor in N(S1)).
            let b_v_mask = (1u32 << (v + 1)) - 1;
            let x_v = x | (n_s1 & b_v_mask);
            self.enumerate_cmp_rec(s1, s2, x_v);
        }
    }

    fn enumerate_csg_rec(&mut self, s1: u32, x: u32) {
        let n_s1 = self.neighborhood(s1) & !x;
        if n_s1 == 0 {
            return;
        }
        let subsets = non_empty_subsets(n_s1);
        for &sub in &subsets {
            self.emit_csg(s1 | sub);
        }
        let x_new = x | n_s1;
        for &sub in &subsets {
            self.enumerate_csg_rec(s1 | sub, x_new);
        }
    }

    fn materialize(&self, mask: u32) -> JoinPlanNode {
        if mask.count_ones() == 1 {
            let local = mask.trailing_zeros() as usize;
            let rel = self.comp[local];
            return JoinPlanNode::Scan {
                rel_idx: rel,
                table_name: self.tables[rel].name.clone(),
                estimated_rows: self.tables[rel].effective_rows(),
                bloom_filters_pushed: Vec::new(),
            };
        }
        let entry = self.dp[mask as usize].expect("DPccp full component must be populated");
        let build = self.materialize(entry.build_mask);
        let probe = self.materialize(entry.probe_mask);
        let mut join_keys = Vec::new();
        for &(edge, ll, lr) in &self.local_edges {
            let lb = 1u32 << ll;
            let rb = 1u32 << lr;
            if (entry.build_mask & lb) != 0 && (entry.probe_mask & rb) != 0 {
                join_keys.push((edge.left_col.clone(), edge.right_col.clone()));
            } else if (entry.build_mask & rb) != 0 && (entry.probe_mask & lb) != 0 {
                join_keys.push((edge.right_col.clone(), edge.left_col.clone()));
            }
        }
        JoinPlanNode::HashJoin {
            build: Box::new(build),
            probe: Box::new(probe),
            join_keys,
            join_type: entry.join_type,
            estimated_rows: entry.est_rows,
            estimated_cost: entry.est_cost,
            push_bloom_to_probe: entry.push_bloom_to_probe,
        }
    }
}

/// Enumerate all non-empty subsets of `mask` in increasing numerical order.
fn non_empty_subsets(mask: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let mut sub = mask;
    while sub != 0 {
        out.push(sub);
        sub = (sub - 1) & mask;
    }
    out.reverse();
    out
}

fn optimize_component_dpccp(
    tables: &[TableStats],
    comp: &[usize],
    all_edges: &[&JoinEdge],
) -> JoinPlanNode {
    let k = comp.len();
    let mut global_to_local = HashMap::with_capacity(k);
    for (local, &global) in comp.iter().enumerate() {
        global_to_local.insert(global, local);
    }

    let mut adj = vec![0u32; k];
    let mut local_edges = Vec::new();
    for &e in all_edges {
        if let (Some(&ll), Some(&lr)) =
            (global_to_local.get(&e.left_rel), global_to_local.get(&e.right_rel))
        {
            adj[ll] |= 1u32 << lr;
            adj[lr] |= 1u32 << ll;
            local_edges.push((e, ll, lr));
        }
    }

    let total_masks = 1usize << k;
    let mut dp = vec![None; total_masks];
    for (local, &global) in comp.iter().enumerate() {
        dp[1usize << local] = Some(DpEntry {
            est_rows: tables[global].effective_rows(),
            est_cost: 0.0,
            build_mask: 0,
            probe_mask: 0,
            join_type: CboJoinType::Inner,
            push_bloom_to_probe: false,
        });
    }

    let mut state = DpccpState {
        tables,
        comp,
        local_edges,
        adj,
        dp,
    };

    for i in (0..k).rev() {
        let s = 1u32 << i;
        state.emit_csg(s);
        let b_i = (1u32 << (i + 1)) - 1;
        state.enumerate_csg_rec(s, b_i);
    }

    let full_mask = (1u32 << k) - 1;
    if state.dp[full_mask as usize].is_some() {
        state.materialize(full_mask)
    } else {
        // Fallback if directional non-inner edge constraints prevented a connected DPccp plan.
        optimize_component_greedy(tables, comp, all_edges)
    }
}

// ── Greedy Lowest-Cost Connected-Pair Optimizer (`> 12` relations) ───────────────────────────────

/// Greedy connected-pair planner used by [`CostBasedJoinOptimizer::optimize`]. It re-evaluates
/// every pair in each round, and equal-cost pairs resolve by forest position, unlike
/// [`optimize_component_greedy_budgeted`]. Do not change its join order: replay depends on it.
fn optimize_component_greedy(
    tables: &[TableStats],
    comp: &[usize],
    all_edges: &[&JoinEdge],
) -> JoinPlanNode {
    let mut forest: Vec<(HashSet<usize>, JoinPlanNode)> = comp
        .iter()
        .map(|&rel| {
            let mut set = HashSet::with_capacity(1);
            set.insert(rel);
            let node = JoinPlanNode::Scan {
                rel_idx: rel,
                table_name: tables[rel].name.clone(),
                estimated_rows: tables[rel].effective_rows(),
                bloom_filters_pushed: Vec::new(),
            };
            (set, node)
        })
        .collect();

    struct GreedyCandidate<'a> {
        i: usize,
        j: usize,
        eval: JoinEval,
        connecting: Vec<(&'a JoinEdge, bool)>,
    }

    while forest.len() > 1 {
        let mut best: Option<GreedyCandidate<'_>> = None;

        for i in 0..forest.len() {
            for j in (i + 1)..forest.len() {
                let mut connecting = Vec::new();
                for &edge in all_edges {
                    if forest[i].0.contains(&edge.left_rel)
                        && forest[j].0.contains(&edge.right_rel)
                    {
                        connecting.push((edge, true));
                    } else if forest[j].0.contains(&edge.left_rel)
                        && forest[i].0.contains(&edge.right_rel)
                    {
                        connecting.push((edge, false));
                    }
                }
                if connecting.is_empty() {
                    continue;
                }
                if let Some(eval) = evaluate_join_pair(
                    tables,
                    forest[i].1.estimated_rows(),
                    forest[j].1.estimated_rows(),
                    &connecting,
                ) {
                    let is_better = match &best {
                        None => true,
                        Some(prev) => {
                            eval.step_cost < prev.eval.step_cost
                                || (eval.step_cost == prev.eval.step_cost
                                    && eval.output_rows < prev.eval.output_rows)
                        }
                    };
                    if is_better {
                        best = Some(GreedyCandidate {
                            i,
                            j,
                            eval,
                            connecting,
                        });
                    }
                }
            }
        }

        // Inside a connected pure-`Inner` component, a connected pair always exists.
        // Never drop connecting predicates into a keyless CROSS JOIN!
        let GreedyCandidate {
            i,
            j,
            eval,
            connecting,
        } = match best {
            Some(found) => found,
            None => {
                // Only reached if a caller invoked `optimize_component_greedy` directly on a
                // disconnected subset; preserve any connecting edges if present.
                let mut fallback_pair = (0usize, 1usize);
                let mut fallback_eval = evaluate_join_pair(
                    tables,
                    forest[0].1.estimated_rows(),
                    forest[1].1.estimated_rows(),
                    &[],
                )
                .unwrap();
                let mut fallback_conn: Vec<(&JoinEdge, bool)> = Vec::new();
                for i in 0..forest.len() {
                    for j in (i + 1)..forest.len() {
                        let mut conn = Vec::new();
                        for &edge in all_edges {
                            if forest[i].0.contains(&edge.left_rel)
                                && forest[j].0.contains(&edge.right_rel)
                            {
                                conn.push((edge, true));
                            } else if forest[j].0.contains(&edge.left_rel)
                                && forest[i].0.contains(&edge.right_rel)
                            {
                                conn.push((edge, false));
                            }
                        }
                        if !conn.is_empty() {
                            let r1 = forest[i].1.estimated_rows();
                            let r2 = forest[j].1.estimated_rows();
                            let dom = conn
                                .iter()
                                .find_map(|(e, _)| {
                                    (e.join_type != CboJoinType::Inner).then_some(e.join_type)
                                })
                                .unwrap_or(CboJoinType::Inner);
                            fallback_pair = (i, j);
                            fallback_eval = JoinEval {
                                build_is_s1: r1 <= r2,
                                join_type: dom,
                                output_rows: r1.max(r2).min(MAX_EST_ROWS),
                                step_cost: r1 * 2.0 + r2 * 2.0,
                                push_bloom_to_probe: false,
                            };
                            fallback_conn = conn;
                            break;
                        }
                        let ev = evaluate_join_pair(
                            tables,
                            forest[i].1.estimated_rows(),
                            forest[j].1.estimated_rows(),
                            &[],
                        )
                        .unwrap();
                        if ev.step_cost < fallback_eval.step_cost {
                            fallback_pair = (i, j);
                            fallback_eval = ev;
                        }
                    }
                    if !fallback_conn.is_empty() {
                        break;
                    }
                }
                GreedyCandidate {
                    i: fallback_pair.0,
                    j: fallback_pair.1,
                    eval: fallback_eval,
                    connecting: fallback_conn,
                }
            }
        };

        let mut join_keys = Vec::with_capacity(connecting.len());
        for &(edge, left_in_i) in &connecting {
            let left_in_build = if eval.build_is_s1 { left_in_i } else { !left_in_i };
            if left_in_build {
                join_keys.push((edge.left_col.clone(), edge.right_col.clone()));
            } else {
                join_keys.push((edge.right_col.clone(), edge.left_col.clone()));
            }
        }

        let (set_j, plan_j) = forest.remove(j);
        let (mut set_i, plan_i) = forest.remove(i);
        let (build, probe) = if eval.build_is_s1 {
            (plan_i, plan_j)
        } else {
            (plan_j, plan_i)
        };
        let total_cost = build.estimated_cost() + probe.estimated_cost() + eval.step_cost;
        set_i.extend(set_j);
        forest.push((
            set_i,
            JoinPlanNode::HashJoin {
                build: Box::new(build),
                probe: Box::new(probe),
                join_keys,
                join_type: eval.join_type,
                estimated_rows: eval.output_rows,
                estimated_cost: total_cost,
                push_bloom_to_probe: eval.push_bloom_to_probe,
            },
        ));
    }

    forest.pop().unwrap().1
}

/// Bounded adjacency-cached greedy connected-pair optimizer.
///
/// Maintains only adjacent active cluster pairs and caches each pair's [`JoinEval`] across merge
/// rounds so unaffected pairs are never re-evaluated and edges are never rescanned globally.
/// Polls cancellation and checks the evaluation budget on every round and candidate evaluation.
fn optimize_component_greedy_budgeted(
    tables: &[TableStats],
    comp: &[usize],
    all_edges: &[&JoinEdge],
    budget: &mut GreedyBudget<'_>,
) -> JoinPlanNode {
    let m = comp.len();
    let mut rel_to_cluster: HashMap<usize, usize> = HashMap::with_capacity(m);
    let mut nodes: Vec<Option<JoinPlanNode>> = Vec::with_capacity(m);
    let mut min_rel: Vec<usize> = Vec::with_capacity(m);
    for (cid, &rel) in comp.iter().enumerate() {
        rel_to_cluster.insert(rel, cid);
        min_rel.push(rel);
        nodes.push(Some(JoinPlanNode::Scan {
            rel_idx: rel,
            table_name: tables[rel].name.clone(),
            estimated_rows: tables[rel].effective_rows(),
            bloom_filters_pushed: Vec::new(),
        }));
    }

    let mut pair_edges: HashMap<(usize, usize), Vec<(&JoinEdge, bool)>> = HashMap::new();
    let mut neighbors: Vec<HashSet<usize>> = vec![HashSet::new(); m];
    for &edge in all_edges {
        if let (Some(&u0), Some(&v0)) = (
            rel_to_cluster.get(&edge.left_rel),
            rel_to_cluster.get(&edge.right_rel),
        ) && u0 != v0
        {
            let (u, v, left_in_u) = if u0 < v0 {
                (u0, v0, true)
            } else {
                (v0, u0, false)
            };
            pair_edges.entry((u, v)).or_default().push((edge, left_in_u));
            neighbors[u].insert(v);
            neighbors[v].insert(u);
        }
    }

    let mut pair_evals: HashMap<(usize, usize), JoinEval> =
        HashMap::with_capacity(pair_edges.len());
    let mut init_pairs: Vec<(usize, usize)> = pair_edges.keys().copied().collect();
    init_pairs.sort_unstable();
    for (u, v) in init_pairs {
        if !budget.try_consume_eval() {
            return abandoned_plan();
        }
        let r_u = nodes[u].as_ref().expect("active cluster").estimated_rows();
        let r_v = nodes[v].as_ref().expect("active cluster").estimated_rows();
        if let Some(ev) = evaluate_join_pair(tables, r_u, r_v, &pair_edges[&(u, v)]) {
            pair_evals.insert((u, v), ev);
        }
    }

    let mut active_count = m;
    while active_count > 1 {
        if budget.poll_cancel() {
            return abandoned_plan();
        }

        let mut best: Option<((usize, usize), JoinEval)> = None;
        for (&(u, v), &ev) in &pair_evals {
            let is_better = match best {
                None => true,
                Some(((bu, bv), prev)) => {
                    ev.step_cost < prev.step_cost
                        || (ev.step_cost == prev.step_cost
                            && (ev.output_rows < prev.output_rows
                                || (ev.output_rows == prev.output_rows
                                    && (min_rel[u], min_rel[v]) < (min_rel[bu], min_rel[bv]))))
                }
            };
            if is_better {
                best = Some(((u, v), ev));
            }
        }

        let Some(((u, v), eval)) = best else {
            let active_ids: Vec<usize> = (0..m).filter(|&id| nodes[id].is_some()).collect();
            if active_ids.len() < 2 {
                break;
            }
            let u = active_ids[0];
            let v = active_ids[1];
            let node_u = nodes[u].take().expect("active u");
            let node_v = nodes[v].take().expect("active v");
            let r_u = node_u.estimated_rows();
            let r_v = node_v.estimated_rows();
            let (build, probe) = if r_u <= r_v {
                (node_u, node_v)
            } else {
                (node_v, node_u)
            };
            let b_rows = build.estimated_rows();
            let p_rows = probe.estimated_rows();
            let out_rows = (b_rows * p_rows).min(MAX_EST_ROWS);
            let step_cost = b_rows * 2.0 + p_rows * 1.0 + out_rows * 0.5;
            let total_cost = build.estimated_cost() + probe.estimated_cost() + step_cost;
            nodes[u] = Some(JoinPlanNode::HashJoin {
                build: Box::new(build),
                probe: Box::new(probe),
                join_keys: Vec::new(),
                join_type: CboJoinType::Inner,
                estimated_rows: out_rows,
                estimated_cost: total_cost,
                push_bloom_to_probe: false,
            });
            min_rel[u] = min_rel[u].min(min_rel[v]);
            active_count -= 1;
            continue;
        };

        let connecting = pair_edges.remove(&(u, v)).unwrap_or_default();
        pair_evals.remove(&(u, v));
        neighbors[u].remove(&v);
        neighbors[v].remove(&u);

        let mut join_keys = Vec::with_capacity(connecting.len());
        for &(edge, left_in_u) in &connecting {
            let left_in_build = if eval.build_is_s1 { left_in_u } else { !left_in_u };
            if left_in_build {
                join_keys.push((edge.left_col.clone(), edge.right_col.clone()));
            } else {
                join_keys.push((edge.right_col.clone(), edge.left_col.clone()));
            }
        }

        let node_u = nodes[u].take().expect("active u");
        let node_v = nodes[v].take().expect("active v");
        let (build, probe) = if eval.build_is_s1 {
            (node_u, node_v)
        } else {
            (node_v, node_u)
        };
        let total_cost = build.estimated_cost() + probe.estimated_cost() + eval.step_cost;
        let merged = JoinPlanNode::HashJoin {
            build: Box::new(build),
            probe: Box::new(probe),
            join_keys,
            join_type: eval.join_type,
            estimated_rows: eval.output_rows,
            estimated_cost: total_cost,
            push_bloom_to_probe: eval.push_bloom_to_probe,
        };
        nodes[u] = Some(merged);
        min_rel[u] = min_rel[u].min(min_rel[v]);
        active_count -= 1;

        let v_neighbors: Vec<usize> = neighbors[v].drain().collect();
        for w in v_neighbors {
            neighbors[w].remove(&v);
            let old_key = if v < w { (v, w) } else { (w, v) };
            pair_evals.remove(&old_key);
            let moved = pair_edges.remove(&old_key).unwrap_or_default();
            if w == u {
                continue;
            }
            let new_key = if u < w { (u, w) } else { (w, u) };
            let entry = pair_edges.entry(new_key).or_default();
            for (edge, left_in_old_first) in moved {
                let left_in_v = if v < w { left_in_old_first } else { !left_in_old_first };
                let left_in_new_first = if u < w { left_in_v } else { !left_in_v };
                entry.push((edge, left_in_new_first));
            }
            neighbors[u].insert(w);
            neighbors[w].insert(u);
        }

        let mut u_neighbors: Vec<usize> = neighbors[u].iter().copied().collect();
        u_neighbors.sort_unstable();
        for w in u_neighbors {
            if !budget.try_consume_eval() {
                return abandoned_plan();
            }
            let key = if u < w { (u, w) } else { (w, u) };
            let (first, second) = key;
            let r1 = nodes[first].as_ref().expect("active first").estimated_rows();
            let r2 = nodes[second].as_ref().expect("active second").estimated_rows();
            if let Some(ev) = evaluate_join_pair(tables, r1, r2, &pair_edges[&key]) {
                pair_evals.insert(key, ev);
            } else {
                pair_evals.remove(&key);
            }
        }
    }

    nodes
        .into_iter()
        .flatten()
        .next()
        .unwrap_or_else(|| JoinPlanNode::Scan {
            rel_idx: comp[0],
            table_name: tables[comp[0]].name.clone(),
            estimated_rows: tables[comp[0]].effective_rows(),
            bloom_filters_pushed: Vec::new(),
        })
}

// ── Bloom Semi-Join Filter Pushdown Pass ─────────────────────────────────────────────────────────

fn collect_rels(node: &JoinPlanNode, out: &mut HashSet<usize>) {
    match node {
        JoinPlanNode::Scan { rel_idx, .. } => {
            out.insert(*rel_idx);
        }
        JoinPlanNode::HashJoin { build, probe, .. } => {
            collect_rels(build, out);
            collect_rels(probe, out);
        }
    }
}

fn push_bloom_to_scan(node: &mut JoinPlanNode, target_rel: usize, col: &str) {
    match node {
        JoinPlanNode::Scan {
            rel_idx,
            bloom_filters_pushed,
            ..
        } => {
            if *rel_idx == target_rel && !bloom_filters_pushed.iter().any(|c| c == col) {
                bloom_filters_pushed.push(col.to_string());
            }
        }
        JoinPlanNode::HashJoin { build, probe, .. } => {
            push_bloom_to_scan(build, target_rel, col);
            push_bloom_to_scan(probe, target_rel, col);
        }
    }
}

fn attach_bloom_filters(node: &mut JoinPlanNode, edges: &[&JoinEdge]) {
    if let JoinPlanNode::HashJoin {
        build,
        probe,
        push_bloom_to_probe,
        ..
    } = node
    {
        attach_bloom_filters(build, edges);
        attach_bloom_filters(probe, edges);

        if *push_bloom_to_probe {
            let mut build_rels = HashSet::new();
            let mut probe_rels = HashSet::new();
            collect_rels(build, &mut build_rels);
            collect_rels(probe, &mut probe_rels);

            for &edge in edges {
                if build_rels.contains(&edge.left_rel) && probe_rels.contains(&edge.right_rel) {
                    push_bloom_to_scan(probe, edge.right_rel, &edge.right_col);
                } else if build_rels.contains(&edge.right_rel)
                    && probe_rels.contains(&edge.left_rel)
                {
                    push_bloom_to_scan(probe, edge.left_rel, &edge.left_col);
                }
            }
        }
    }
}

// ── CBO Hybrid / Vector / BM25 Top-K Query Planner ───────────────────────────────────────────────

/// Estimated filtered-row cutoff for single-leg plans. Hybrid RRF compares both
/// estimated costs directly and uses this cutoff only when they tie.
pub const DEFAULT_HYBRID_PREFILTER_THRESHOLD: usize = 4_096;

/// Default upper cap on adaptive candidate overfetch `M` per index leg for index-first top-K plans.
pub const DEFAULT_HYBRID_MAX_OVERFETCH: usize = 8_192;

/// Default lower floor on `WHERE` selectivity when computing adaptive overfetch `M`.
pub const DEFAULT_HYBRID_MIN_SELECTIVITY_FLOOR: f64 = 0.05;

/// Physical execution strategy selected by [`HybridSearchCostModel`] for SQL-native hybrid,
/// vector, and BM25 top-K queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HybridSearchStrategy {
    /// Evaluate selective `WHERE` via ZoneMap/Bloom/SIMD -> build `allowed_ids` -> push inline
    /// into `FullTextIndex::search_with_prefilter` + `IvfVectorIndex::search_with_prefilter`
    /// -> fuse exact RRF -> top-K.
    PrefilterFirst,
    /// Broad `WHERE` or unfiltered hybrid RRF: adaptive overfetch `M` with inline `tenant_id`
    /// pushdown into `TIV2` RaBitQ++ & `.tidx` BM25 -> verify full `WHERE` + RLS -> fuse exact
    /// RRF -> top-K (with automatic fallback expansion if `< limit` rows survive).
    IndexFirstFusedRrf,
    /// Vector-only top-K (`COSINE_DISTANCE` / `L2_DISTANCE` / `DOT_PRODUCT`) on `TIV2` RaBitQ++
    /// (inline prefilter when selective, adaptive overfetch when broad).
    VectorOnlyTopK,
    /// Lexical BM25-only top-K (`BM25_SCORE`) on `.tidx` `FullTextIndex`
    /// (inline prefilter when selective, adaptive overfetch when broad).
    Bm25OnlyTopK,
    /// Full columnar scan + exact in-memory scoring fallback when required indexes are absent.
    FullScanFallback,
}

impl HybridSearchStrategy {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrefilterFirst => "PrefilterFirst",
            Self::IndexFirstFusedRrf => "IndexFirstFusedRrf",
            Self::VectorOnlyTopK => "VectorOnlyTopK",
            Self::Bm25OnlyTopK => "Bm25OnlyTopK",
            Self::FullScanFallback => "FullScanFallback",
        }
    }
}

/// Inputs consumed by [`HybridSearchCostModel::plan`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HybridSearchInput {
    /// Total corpus rows `N`.
    pub corpus_rows: u64,
    /// Estimated `WHERE` filter selectivity `s in [0.0, 1.0]` (`1.0` = unfiltered).
    pub where_selectivity: f64,
    /// Requested SQL `LIMIT K`.
    pub limit: usize,
    /// Whether a `TIV2` RaBitQ++ vector index is available on the target table.
    pub has_tiv2_vector_index: bool,
    /// Whether a `.tidx` `FullTextIndex` BM25 index is available on the target table.
    pub has_fulltext_index: bool,
    /// Top-K ranking mode (`HybridRrf`, `Bm25Only`, or `VectorOnly`).
    pub query_kind: HybridQueryKind,
    /// Vector distance operator when `query_kind` includes a vector leg.
    pub vector_metric: Option<VectorDistanceOp>,
    /// Whether an explicit tenant filter (`project_id`/`org_id`/`workspace_id`) is present
    /// for inline `tenant_hash` pushdown inside `TIV2` RaBitQ++.
    pub has_tenant_filter: bool,
}

/// Costed physical execution plan produced by [`HybridSearchCostModel`].
#[derive(Debug, Clone, PartialEq)]
pub struct HybridSearchPlan {
    pub strategy: HybridSearchStrategy,
    pub query_kind: HybridQueryKind,
    pub vector_metric: Option<VectorDistanceOp>,
    pub corpus_rows: u64,
    pub where_selectivity: f64,
    pub estimated_filtered_rows: f64,
    pub limit: usize,
    /// Adaptive candidate overfetch `M` per index leg before post-filter verification & RRF fusion.
    pub overfetch_limit: usize,
    /// Whether `WHERE` is evaluated first to produce `allowed_ids` pushed inline into indexes.
    pub push_prefilter: bool,
    /// Whether inline `tenant_id` hash filtering is pushed into `TIV2` RaBitQ++.
    pub push_tenant_inline: bool,
    /// Whether `TIV2` RaBitQ++ vector index is used.
    pub uses_tiv2_index: bool,
    /// Whether `.tidx` fulltext BM25 index is used.
    pub uses_fulltext_index: bool,
    /// Whether index-first execution automatically expands `M` if `< limit` rows survive `WHERE` + RLS.
    pub fallback_expand_on_underfill: bool,
    /// Estimated cost of the selected physical plan.
    pub estimated_cost: f64,
    /// Estimated cost of the `PrefilterFirst` alternative (for `EXPLAIN` transparency).
    pub prefilter_cost: f64,
    /// Estimated cost of the `IndexFirst` alternative (for `EXPLAIN` transparency).
    pub index_first_cost: f64,
}

impl HybridSearchPlan {
    /// Crisp, deterministic human-readable summary for SQL `EXPLAIN` with corpus & filtered
    /// cardinality redacted (for non-admin / RLS-scoped callers to prevent cross-tenant oracles).
    pub fn explain_summary_redacted(&self) -> String {
        let metric_part = match self.vector_metric {
            Some(m) => format!(", metric={}", m.as_str()),
            None => String::new(),
        };
        format!(
            "HybridSearchPlan(strategy={}, kind={}{metric_part}, corpus_rows=redacted, selectivity={:.4}, est_filtered_rows=redacted, limit={}, overfetch={}, push_prefilter={}, push_tenant_inline={}, tiv2={}, fulltext={}, fallback_expand={}, est_cost=redacted)",
            self.strategy.as_str(),
            self.query_kind.as_str(),
            self.where_selectivity,
            self.limit,
            self.overfetch_limit,
            self.push_prefilter,
            self.push_tenant_inline,
            self.uses_tiv2_index,
            self.uses_fulltext_index,
            self.fallback_expand_on_underfill,
        )
    }

    /// Crisp, deterministic human-readable summary for SQL `EXPLAIN`.
    pub fn explain_summary(&self) -> String {
        let metric_part = match self.vector_metric {
            Some(m) => format!(", metric={}", m.as_str()),
            None => String::new(),
        };
        format!(
            "HybridSearchPlan(strategy={}, kind={}{metric_part}, corpus_rows={}, selectivity={:.4}, est_filtered_rows={:.1}, limit={}, overfetch={}, push_prefilter={}, push_tenant_inline={}, tiv2={}, fulltext={}, fallback_expand={}, est_cost={:.1})",
            self.strategy.as_str(),
            self.query_kind.as_str(),
            self.corpus_rows,
            self.where_selectivity,
            self.estimated_filtered_rows,
            self.limit,
            self.overfetch_limit,
            self.push_prefilter,
            self.push_tenant_inline,
            self.uses_tiv2_index,
            self.uses_fulltext_index,
            self.fallback_expand_on_underfill,
            self.estimated_cost,
        )
    }
}

/// Planner selecting between `PrefilterFirst`, `IndexFirstFusedRrf`, `VectorOnlyTopK`,
/// `Bm25OnlyTopK`, and `FullScanFallback` for SQL-native hybrid/vector/BM25 top-K queries.
///
/// A filtered `HybridRrf` query takes the cheaper of `PrefilterFirst` and `IndexFirstFusedRrf`
/// (`prefilter_threshold` breaks a tie); an unfiltered one is always index-first. `VectorOnly`
/// and `Bm25Only` do not compare costs: they push the prefilter when the query is filtered and
/// the estimated filtered rows are at most `prefilter_threshold`. `FullScanFallback` is taken
/// when `HybridRrf` has neither index, or a single-leg query lacks its index.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HybridSearchCostModel {
    /// Single-leg row threshold and tie-breaker for equally priced hybrid alternatives.
    pub prefilter_threshold: usize,
    /// Upper cap for adaptive overfetch `M` on broad/unfiltered index-first queries.
    pub max_overfetch: usize,
    /// Base overfetch multiplier (`limit * overfetch_multiplier`, default `4`).
    pub overfetch_multiplier: usize,
    /// Lower selectivity clamp for adaptive overfetch divisor (`s.max(0.05)` default).
    pub min_selectivity_floor: f64,
}

impl Default for HybridSearchCostModel {
    fn default() -> Self {
        Self {
            prefilter_threshold: DEFAULT_HYBRID_PREFILTER_THRESHOLD,
            max_overfetch: DEFAULT_HYBRID_MAX_OVERFETCH,
            overfetch_multiplier: 4,
            min_selectivity_floor: DEFAULT_HYBRID_MIN_SELECTIVITY_FLOOR,
        }
    }
}

impl HybridSearchCostModel {
    /// Create a cost model with custom `prefilter_threshold` and `max_overfetch` cap.
    pub fn new(prefilter_threshold: usize, max_overfetch: usize) -> Self {
        Self {
            prefilter_threshold,
            max_overfetch: max_overfetch.max(1),
            ..Self::default()
        }
    }

    /// Adaptive overfetch `M = clamp((limit * 4) / s.max(0.05), limit * 4, max_overfetch)`
    /// (panic-free even when `limit * 4 > max_overfetch`).
    #[inline]
    pub fn adaptive_overfetch(&self, limit: usize, selectivity: f64) -> usize {
        if limit == 0 {
            return 0;
        }
        let s = if selectivity.is_finite() {
            selectivity.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let floor = if self.min_selectivity_floor.is_finite() && self.min_selectivity_floor > 0.0 {
            self.min_selectivity_floor.clamp(1e-4, 1.0)
        } else {
            DEFAULT_HYBRID_MIN_SELECTIVITY_FLOOR
        };
        let base = limit.saturating_mul(self.overfetch_multiplier.max(1));
        let cap = self.max_overfetch.max(limit);
        let lo = base.min(cap);
        let raw_f = (base as f64) / s.max(floor);
        let raw = if raw_f.is_finite() && raw_f >= 0.0 {
            if raw_f >= (cap as f64) {
                cap
            } else {
                raw_f.ceil() as usize
            }
        } else {
            cap
        };
        raw.clamp(lo, cap)
    }

    /// Select the [`HybridSearchPlan`] for `input` by the rules on [`HybridSearchCostModel`].
    pub fn plan(&self, input: &HybridSearchInput) -> HybridSearchPlan {
        self.plan_with_rls(input, false)
    }

    /// Select the [`HybridSearchPlan`] for `input` by the rules on [`HybridSearchCostModel`]:
    /// the cheaper of the two costs for a filtered `HybridRrf` query, the `prefilter_threshold`
    /// row cutoff for `VectorOnly` and `Bm25Only`. Active Row-Level Security
    /// (`has_rls == true`) counts as filtered, so an index-first plan sets
    /// `fallback_expand_on_underfill` and top-K execution never starves under RLS policies.
    pub fn plan_with_rls(&self, input: &HybridSearchInput, has_rls: bool) -> HybridSearchPlan {
        let s = if input.where_selectivity.is_finite() {
            input.where_selectivity.clamp(0.0, 1.0)
        } else {
            1.0
        };
        let n_f = input.corpus_rows as f64;
        let est_filtered = s * n_f;
        let is_filtered = s < 1.0 - 1e-9 || has_rls;
        let selective_prefilter = is_filtered && est_filtered <= (self.prefilter_threshold as f64);
        let adaptive_m = self.adaptive_overfetch(input.limit, s);

        let lim_f = input.limit.max(1) as f64;
        let m_f = adaptive_m.max(1) as f64;
        let prefilter_cost = est_filtered * 1.5
            + if input.has_fulltext_index {
                est_filtered * 0.4
            } else {
                0.0
            }
            + if input.has_tiv2_vector_index {
                est_filtered * 0.8
            } else {
                0.0
            }
            + lim_f * 2.0;

        let floor = if self.min_selectivity_floor.is_finite() && self.min_selectivity_floor > 0.0 {
            self.min_selectivity_floor
        } else {
            DEFAULT_HYBRID_MIN_SELECTIVITY_FLOOR
        };
        let underfill_penalty = if is_filtered && s < floor {
            (floor / s.max(1e-4)).min(16.0)
        } else {
            1.0
        };
        let index_first_cost = (if input.has_fulltext_index {
            m_f * 1.2
        } else {
            n_f
        }) + (if input.has_tiv2_vector_index {
            n_f.sqrt() * 2.0 + m_f * 1.5
        } else {
            n_f
        }) + m_f * 2.0 * underfill_penalty;

        let (
            strategy,
            push_prefilter,
            push_tenant_inline,
            uses_tiv2_index,
            uses_fulltext_index,
            overfetch_limit,
            fallback_expand_on_underfill,
            estimated_cost,
        ) = match input.query_kind {
            HybridQueryKind::HybridRrf => {
                if !input.has_tiv2_vector_index && !input.has_fulltext_index {
                    (
                        HybridSearchStrategy::FullScanFallback,
                        false,
                        false,
                        false,
                        false,
                        input.limit,
                        false,
                        n_f * 3.0,
                    )
                } else if is_filtered
                    && (prefilter_cost < index_first_cost
                        || (prefilter_cost == index_first_cost && selective_prefilter))
                {
                    let pf_overfetch = input
                        .limit
                        .saturating_mul(self.overfetch_multiplier.max(1))
                        .min(self.max_overfetch.max(input.limit));
                    (
                        HybridSearchStrategy::PrefilterFirst,
                        true,
                        input.has_tenant_filter && input.has_tiv2_vector_index,
                        input.has_tiv2_vector_index,
                        input.has_fulltext_index,
                        pf_overfetch,
                        false,
                        prefilter_cost,
                    )
                } else {
                    (
                        HybridSearchStrategy::IndexFirstFusedRrf,
                        false,
                        input.has_tenant_filter && input.has_tiv2_vector_index,
                        input.has_tiv2_vector_index,
                        input.has_fulltext_index,
                        adaptive_m,
                        is_filtered,
                        index_first_cost,
                    )
                }
            }
            HybridQueryKind::VectorOnly => {
                if !input.has_tiv2_vector_index {
                    (
                        HybridSearchStrategy::FullScanFallback,
                        false,
                        false,
                        false,
                        false,
                        input.limit,
                        false,
                        n_f * 2.5,
                    )
                } else if selective_prefilter {
                    (
                        HybridSearchStrategy::VectorOnlyTopK,
                        true,
                        input.has_tenant_filter,
                        true,
                        false,
                        input.limit,
                        false,
                        est_filtered * 2.3 + lim_f,
                    )
                } else {
                    let vec_overfetch = if is_filtered { adaptive_m } else { input.limit };
                    (
                        HybridSearchStrategy::VectorOnlyTopK,
                        false,
                        input.has_tenant_filter,
                        true,
                        false,
                        vec_overfetch,
                        is_filtered,
                        n_f.sqrt() * 2.0 + (vec_overfetch as f64) * 1.5,
                    )
                }
            }
            HybridQueryKind::Bm25Only => {
                if !input.has_fulltext_index {
                    (
                        HybridSearchStrategy::FullScanFallback,
                        false,
                        false,
                        false,
                        false,
                        input.limit,
                        false,
                        n_f * 2.0,
                    )
                } else if selective_prefilter {
                    (
                        HybridSearchStrategy::Bm25OnlyTopK,
                        true,
                        false,
                        false,
                        true,
                        input.limit,
                        false,
                        est_filtered * 1.9 + lim_f,
                    )
                } else {
                    let bm_overfetch = if is_filtered { adaptive_m } else { input.limit };
                    (
                        HybridSearchStrategy::Bm25OnlyTopK,
                        false,
                        false,
                        false,
                        true,
                        bm_overfetch,
                        is_filtered,
                        (bm_overfetch as f64) * 1.5,
                    )
                }
            }
        };

        HybridSearchPlan {
            strategy,
            query_kind: input.query_kind,
            vector_metric: input.vector_metric,
            corpus_rows: input.corpus_rows,
            where_selectivity: s,
            estimated_filtered_rows: est_filtered,
            limit: input.limit,
            overfetch_limit,
            push_prefilter,
            push_tenant_inline,
            uses_tiv2_index,
            uses_fulltext_index,
            fallback_expand_on_underfill,
            estimated_cost,
            prefilter_cost,
            index_first_cost,
        }
    }
}

// ── Unit Tests ───────────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_rrf_uses_the_lower_cost_for_filtered_search() {
        let model = HybridSearchCostModel::default();
        let mut inversions = Vec::new();
        for corpus_rows in [1_000, 10_000, 100_000, 1_000_000, 10_000_000] {
            for where_selectivity in [0.001, 0.005, 0.01, 0.04, 0.1, 0.5] {
                let input = HybridSearchInput {
                    corpus_rows,
                    where_selectivity,
                    limit: 10,
                    has_tiv2_vector_index: true,
                    has_fulltext_index: true,
                    query_kind: HybridQueryKind::HybridRrf,
                    vector_metric: Some(crate::query::ast::VectorDistanceOp::Cosine),
                    has_tenant_filter: true,
                };
                let plan = model.plan(&input);
                if plan.estimated_cost != plan.prefilter_cost.min(plan.index_first_cost) {
                    inversions.push((
                        corpus_rows,
                        where_selectivity,
                        plan.strategy,
                        plan.prefilter_cost,
                        plan.index_first_cost,
                    ));
                }
                assert!(plan.push_tenant_inline);
                assert_eq!(
                    plan.push_prefilter,
                    plan.strategy == HybridSearchStrategy::PrefilterFirst
                );
                assert_ne!(plan.push_prefilter, plan.fallback_expand_on_underfill);
            }
        }
        assert!(inversions.is_empty(), "expensive hybrid plans: {inversions:?}");
    }

    /// Pins the single-leg rule the `HybridSearchCostModel` docs state: `VectorOnly` and
    /// `Bm25Only` push the prefilter exactly when the query is filtered and the estimated
    /// filtered rows are at most `prefilter_threshold`, whatever the two costs are.
    #[test]
    fn single_leg_plans_prefilter_by_the_row_threshold() {
        let model = HybridSearchCostModel::default();
        let threshold = DEFAULT_HYBRID_PREFILTER_THRESHOLD as f64;
        for query_kind in [HybridQueryKind::VectorOnly, HybridQueryKind::Bm25Only] {
            for corpus_rows in [1_000u64, 100_000, 10_000_000] {
                for where_selectivity in [0.0001, 0.001, 0.04, 0.5, 1.0] {
                    for has_rls in [false, true] {
                        let input = HybridSearchInput {
                            corpus_rows,
                            where_selectivity,
                            limit: 10,
                            has_tiv2_vector_index: true,
                            has_fulltext_index: true,
                            query_kind,
                            vector_metric: None,
                            has_tenant_filter: false,
                        };
                        let plan = model.plan_with_rls(&input, has_rls);
                        let filtered = where_selectivity < 1.0 || has_rls;
                        let est_rows = corpus_rows as f64 * where_selectivity;
                        assert_eq!(
                            plan.push_prefilter,
                            filtered && est_rows <= threshold,
                            "{query_kind:?} N={corpus_rows} s={where_selectivity} rls={has_rls}"
                        );
                    }
                }
            }
        }
    }

    fn mk_table(name: &str, rows: u64, ndvs: &[(&str, u64)], sel: f64) -> TableStats {
        let mut column_ndv = HashMap::new();
        for &(k, v) in ndvs {
            column_ndv.insert(k.to_string(), v);
        }
        TableStats {
            name: name.to_string(),
            row_count: rows,
            avg_row_bytes: 64,
            column_ndv,
            selectivity: sel,
        }
    }

    fn collect_scan_blooms(node: &JoinPlanNode, out: &mut HashMap<String, Vec<String>>) {
        match node {
            JoinPlanNode::Scan {
                table_name,
                bloom_filters_pushed,
                ..
            } => {
                out.insert(table_name.clone(), bloom_filters_pushed.clone());
            }
            JoinPlanNode::HashJoin { build, probe, .. } => {
                collect_scan_blooms(build, out);
                collect_scan_blooms(probe, out);
            }
        }
    }

    #[test]
    fn bloom_filter_zero_false_negatives_and_low_fpr() {
        let n = 50_000usize;
        let mut bf = BloomJoinFilter::with_expected_items(n, 0.01);
        for i in 0..n as u64 {
            bf.insert_u64(i * 7 + 13);
        }
        assert_eq!(bf.item_count(), n);
        // 0% false negatives guaranteed!
        for i in 0..n as u64 {
            assert!(
                bf.may_contain_u64(i * 7 + 13),
                "false negative at key {}",
                i * 7 + 13
            );
        }
        // Measure empirical false positive rate across 100,000 unseen keys.
        let probe_n = 100_000u64;
        let mut fps = 0usize;
        for i in 0..probe_n {
            let unseen = (n as u64 + i + 10) * 7 + 14; // disjoint mod 7
            if bf.may_contain_u64(unseen) {
                fps += 1;
            }
        }
        let fpr = fps as f64 / probe_n as f64;
        assert!(
            fpr < 0.02,
            "expected FPR < 2%, got {:.4}% ({fps}/{probe_n})",
            fpr * 100.0
        );
    }

    #[test]
    fn bloom_filter_bytes_and_batch_bitmap() {
        let mut bf = BloomJoinFilter::with_expected_items(1024, 0.01);
        for i in 0..500u64 {
            bf.insert_bytes(format!("trace-{i:06}").as_bytes());
        }
        for i in 0..500u64 {
            assert!(bf.may_contain_bytes(format!("trace-{i:06}").as_bytes()));
        }

        let mut bf_u64 = BloomJoinFilter::with_expected_items(200, 0.01);
        let mut keys = Vec::with_capacity(130);
        for i in 0..130u64 {
            if i % 3 == 0 {
                bf_u64.insert_u64(i * 101);
            }
            keys.push(i * 101);
        }
        let mut bitmap = vec![u64::MAX; 3]; // ensure stale bits get cleared
        bf_u64.filter_batch_u64(&keys, &mut bitmap);
        for (i, &k) in keys.iter().enumerate() {
            let bit = ((bitmap[i >> 6] >> (i & 63)) & 1) == 1;
            assert_eq!(bit, bf_u64.may_contain_u64(k));
            if i % 3 == 0 {
                assert!(bit, "batch filter missed inserted key at {i}");
            }
        }
        // Trailing unused bits in word 2 (bits 2..64) must be zero.
        assert_eq!(bitmap[2] >> 2, 0);
    }

    #[test]
    fn bloom_filter_memory_cap_prevents_oom() {
        let bf = BloomJoinFilter::with_expected_items(usize::MAX / 4, 1e-6);
        assert!(bf.byte_size() <= MAX_BLOOM_BYTES);
        assert!(bf.num_blocks().is_power_of_two());
    }

    #[test]
    fn cbo_three_way_join_chooses_optimal_build_and_pushes_bloom() {
        // Star join: fact (1,000,000 rows) joined to tiny dim_a (100 rows) and medium dim_b (10,000 rows).
        // Optimal plan joins fact with tiny dim_a FIRST (reducing 1M -> 10k rows via dim_a's selectivity),
        // placing dim_a on Build and pushing a Bloom filter onto fact.a_id!
        let tables = vec![
            mk_table("fact", 1_000_000, &[("a_id", 10_000), ("b_id", 10_000)], 1.0),
            mk_table("dim_a", 10_000, &[("id", 10_000)], 0.01), // 100 effective rows!
            mk_table("dim_b", 10_000, &[("id", 10_000)], 0.5),  // 5,000 effective rows
        ];
        let edges = vec![
            JoinEdge {
                left_rel: 0,
                right_rel: 1,
                left_col: "a_id".into(),
                right_col: "id".into(),
                join_type: CboJoinType::Inner,
            },
            JoinEdge {
                left_rel: 0,
                right_rel: 2,
                left_col: "b_id".into(),
                right_col: "id".into(),
                join_type: CboJoinType::Inner,
            },
        ];

        let plan = CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");
        let explain = plan.format_explain();
        assert!(explain.contains("HashJoin"));
        assert!(explain.contains("bloom_pushdown=true"));
        assert!(explain.contains("est_cost="));

        // Verify fact receives a pushed Bloom filter on `a_id`.
        let mut blooms = HashMap::new();
        collect_scan_blooms(&plan, &mut blooms);
        assert!(
            blooms.get("fact").is_some_and(|v| v.contains(&"a_id".to_string())),
            "expected Bloom pushdown onto fact.a_id, explain:\n{explain}"
        );

        // Verify every Inner HashJoin puts smaller estimated cardinality on the build side.
        fn assert_build_smaller(n: &JoinPlanNode) {
            if let JoinPlanNode::HashJoin {
                build,
                probe,
                join_type: CboJoinType::Inner,
                ..
            } = n
            {
                assert!(
                    build.estimated_rows() <= probe.estimated_rows() + 1e-6,
                    "build ({}) > probe ({})",
                    build.estimated_rows(),
                    probe.estimated_rows()
                );
                assert_build_smaller(build);
                assert_build_smaller(probe);
            }
        }
        assert_build_smaller(&plan);
    }

    #[test]
    fn cbo_five_way_chain_join_dpccp() {
        let tables = vec![
            mk_table("t0", 500_000, &[("k0", 50_000)], 1.0),
            mk_table("t1", 50_000, &[("k0", 50_000), ("k1", 5_000)], 0.1),
            mk_table("t2", 5_000, &[("k1", 5_000), ("k2", 500)], 0.2),
            mk_table("t3", 500, &[("k2", 500), ("k3", 50)], 0.1),
            mk_table("t4", 50, &[("k3", 50)], 1.0),
        ];
        let edges = vec![
            JoinEdge { left_rel: 0, right_rel: 1, left_col: "k0".into(), right_col: "k0".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 1, right_rel: 2, left_col: "k1".into(), right_col: "k1".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 2, right_rel: 3, left_col: "k2".into(), right_col: "k2".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 3, right_rel: 4, left_col: "k3".into(), right_col: "k3".into(), join_type: CboJoinType::Inner },
        ];

        let plan = CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");
        let mut rels = HashSet::new();
        collect_rels(&plan, &mut rels);
        assert_eq!(rels.len(), 5);
        assert!(plan.estimated_cost() > 0.0);
        // Joining tiny t3/t4/t2/t1 first before probing huge t0 should keep total cost well under
        // naive left-deep (t0 join t1 first costs > 500k + 10k + 50k).
        assert!(
            plan.estimated_cost() < 550_000.0,
            "DPccp should avoid expensive early t0 join; cost={}",
            plan.estimated_cost()
        );
    }

    #[test]
    fn cbo_fifteen_way_join_uses_fast_greedy_fallback() {
        let mut tables = Vec::new();
        let mut edges = Vec::new();
        for i in 0..15 {
            let rows = 100u64 * (i as u64 + 1) * (i as u64 + 1);
            tables.push(mk_table(
                &format!("rel_{i}"),
                rows,
                &[("id", rows), ("next_id", rows)],
                1.0,
            ));
            if i > 0 {
                edges.push(JoinEdge {
                    left_rel: i - 1,
                    right_rel: i,
                    left_col: "next_id".into(),
                    right_col: "id".into(),
                    join_type: CboJoinType::Inner,
                });
            }
        }
        let plan = CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");
        let mut rels = HashSet::new();
        collect_rels(&plan, &mut rels);
        assert_eq!(rels.len(), 15);
        let explain = plan.format_explain();
        assert!(explain.contains("rel_0"));
        assert!(explain.contains("rel_14"));
    }

    #[test]
    fn cbo_disconnected_graph_cross_join_fallback_no_panic() {
        let tables = vec![
            mk_table("a", 100, &[("id", 100)], 1.0),
            mk_table("b", 200, &[("id", 200)], 1.0),
            mk_table("c", 50, &[("id", 50)], 1.0),
            mk_table("d", 300, &[("id", 300)], 1.0),
        ];
        // Two disconnected components: (a, b) and (c, d).
        let edges = vec![
            JoinEdge { left_rel: 0, right_rel: 1, left_col: "id".into(), right_col: "id".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 2, right_rel: 3, left_col: "id".into(), right_col: "id".into(), join_type: CboJoinType::Inner },
        ];
        let plan = CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");
        let mut rels = HashSet::new();
        collect_rels(&plan, &mut rels);
        assert_eq!(rels.len(), 4);
        let explain = plan.format_explain();
        assert!(explain.contains("CROSS"), "expected cross-join node:\n{explain}");
    }

    #[test]
    fn cbo_left_join_preserves_outer_side_and_no_bloom_pushdown() {
        let tables = vec![
            mk_table("orders", 1_000_000, &[("cust_id", 100)], 1.0),
            mk_table("customers", 100, &[("id", 100)], 1.0),
        ];
        let edges = vec![JoinEdge {
            left_rel: 0,
            right_rel: 1,
            left_col: "cust_id".into(),
            right_col: "id".into(),
            join_type: CboJoinType::Left,
        }];
        let plan = CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");
        match &plan {
            JoinPlanNode::HashJoin {
                build,
                probe,
                join_type,
                push_bloom_to_probe,
                estimated_rows,
                ..
            } => {
                assert_eq!(*join_type, CboJoinType::Left);
                assert!(!*push_bloom_to_probe, "LEFT JOIN must not drop probe rows via Bloom filter");
                assert!(*estimated_rows >= 1_000_000.0);
                assert!(matches!(build.as_ref(), JoinPlanNode::Scan { rel_idx: 1, .. }));
                assert!(matches!(probe.as_ref(), JoinPlanNode::Scan { rel_idx: 0, .. }));
            }
            _ => panic!("expected HashJoin"),
        }
    }

    #[test]
    fn cbo_dpccp_matches_exhaustive_subset_dp_on_cyclic_6_table_graph() {
        // 6-table cyclic graph with chords (exercises non-trivial DPccp csg-cmp enumeration).
        let tables = vec![
            mk_table("t0", 120_000, &[("a", 12_000), ("f", 6_000)], 0.5),
            mk_table("t1", 40_000, &[("a", 10_000), ("b", 4_000), ("d", 8_000)], 0.25),
            mk_table("t2", 8_000, &[("b", 4_000), ("c", 800)], 0.4),
            mk_table("t3", 500, &[("c", 500), ("d", 250), ("e", 100)], 0.8),
            mk_table("t4", 3_000, &[("e", 300), ("g", 1_500)], 0.2),
            mk_table("t5", 90_000, &[("f", 9_000), ("g", 1_500)], 0.1),
        ];
        let edges = vec![
            JoinEdge { left_rel: 0, right_rel: 1, left_col: "a".into(), right_col: "a".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 1, right_rel: 2, left_col: "b".into(), right_col: "b".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 2, right_rel: 3, left_col: "c".into(), right_col: "c".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 1, right_rel: 3, left_col: "d".into(), right_col: "d".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 3, right_rel: 4, left_col: "e".into(), right_col: "e".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 4, right_rel: 5, left_col: "g".into(), right_col: "g".into(), join_type: CboJoinType::Inner },
            JoinEdge { left_rel: 5, right_rel: 0, left_col: "f".into(), right_col: "f".into(), join_type: CboJoinType::Inner },
        ];

        // Exhaustive bottom-up subset DP (DPsub) oracle over all 2^6 subsets.
        let n = tables.len();
        let mut oracle: Vec<Option<(f64, f64)>> = vec![None; 1 << n]; // (est_rows, est_cost)
        for i in 0..n {
            oracle[1 << i] = Some((tables[i].effective_rows(), 0.0));
        }
        for size in 2..=n {
            for mask in 1usize..(1 << n) {
                if mask.count_ones() as usize != size {
                    continue;
                }
                let mut s1 = (mask - 1) & mask;
                while s1 > 0 {
                    let s2 = mask ^ s1;
                    if s1 < s2
                        && let (Some((r1, c1)), Some((r2, c2))) = (oracle[s1], oracle[s2])
                    {
                        let mut conn = Vec::new();
                        for e in &edges {
                            let lb = 1usize << e.left_rel;
                            let rb = 1usize << e.right_rel;
                            if (s1 & lb) != 0 && (s2 & rb) != 0 {
                                conn.push((e, true));
                            } else if (s2 & lb) != 0 && (s1 & rb) != 0 {
                                conn.push((e, false));
                            }
                        }
                        if !conn.is_empty()
                            && let Some(ev) = evaluate_join_pair(&tables, r1, r2, &conn)
                        {
                            let cand_cost = c1 + c2 + ev.step_cost;
                            let better = oracle[mask].is_none_or(|(_, prev)| cand_cost < prev);
                            if better {
                                oracle[mask] = Some((ev.output_rows, cand_cost));
                            }
                        }
                    }
                    s1 = (s1 - 1) & mask;
                }
            }
        }
        let (_, expected_opt_cost) = oracle[(1 << n) - 1].expect("connected graph has optimal plan");
        let dpccp_plan =
            CostBasedJoinOptimizer::optimize(&tables, &edges).expect("flat join list");
        assert!(
            (dpccp_plan.estimated_cost() - expected_opt_cost).abs() <= 1e-6 * expected_opt_cost.max(1.0),
            "DPccp cost ({}) != exhaustive DPsub optimal cost ({expected_opt_cost})",
            dpccp_plan.estimated_cost()
        );
    }
}
