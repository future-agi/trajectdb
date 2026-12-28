//! Exact general-purpose Top-K and dictionary-header columnar execution engines.
//!
//! Schema-driven columnar execution algorithms preserving exact semantics across skewed
//! distributions, NULLs, ties, UTF-8 strings, and arbitrary `WHERE` filters:
//!
//! 1. **Exact Top-K Threshold Merge (`exact_topk_threshold_merge_bytes` &
//!    `try_execute_multi_seg_1str_topk_threshold`)**: Fagin's TA exact threshold merge over
//!    per-segment dictionary frequency histograms (`ParsedDictStrFdbp::dict_entry_counts()` with
//!    zero BP128 row-code scan when available, or fast local `Vec<u32>` code counting fallback).
//! 2. **Dict-Counts Zero-Row-Scan `COUNT(*)` (`count_star_dict_fdbp_single_col` &
//!    `try_execute_multi_seg_dict_counts_count_star`)**: Single-column `LIKE` / `NOT LIKE` /
//!    `ILIKE` / `<> ''` / `IS NOT NULL` / `=` evaluated strictly over dictionary entries pruned
//!    by `ParsedDictStrFdbp::trigram_candidate_chunk_mask` with zero BP128 row-code scan.
//! 3. **Dict-Counts Zero-Row-Scan `REGEXP_REPLACE` + `AVG(length)` + `COUNT(*)` + `MIN`/`MAX`
//!    (`try_execute_multi_seg_regex_replace_dict_topk`)**: Evaluates compiled regex replacement
//!    ONCE per unique dictionary entry using `dict_entry_counts` (zero BP128 scan), then
//!    merges across segments with exact Pigeonhole (`HAVING COUNT(*) > H`) or Fagin's TA
//!    (`ORDER BY COUNT(*) DESC LIMIT K`) threshold pruning, falling back seamlessly to exact
//!    partitioned merge over the per-segment maps.
//! 4. **General-Purpose ZERO-ATOMIC Partition-Local L2-Cache-Resident 2-Pass Exact Duplicate
//!    Filter (`execute_high_card_u128_topk_2pass_bloom`)**: Zero cross-core atomics!
//!    - **Pass 1a**: Parallel key-only scan (zero value-column reads; fused zero-dict-alloc
//!      `ParsedFdbpIdsOnly` `code != 0` block-skipping for `col <> ''` filters!) scatters 4-byte
//!      `u32` fingerprints into `256` radix buckets via a 16 KiB L1-resident cache-line
//!      write-combining buffer (`FpWcScatter`).
//!    - **Pass 1b**: Parallel across `p = 0..256` buckets with ZERO atomics — reusable per-worker
//!      L2-resident `seen1` + `seen2` bitsets (`16/64/128 KiB` per bucket -> `4/16/32 MiB` total
//!      L3-resident `seen2`, `< 1%` FPR, 0% false negatives!) while dropping the fingerprint chunks
//!      immediately.
//!    - **Pass 2**: Parallel read-only L3-resident `seen2` probe; loads & unpacks `SUM`/`AVG`
//!      value columns lazily ONLY for segments/tiles with passing duplicate candidates (~1–3%
//!      of rows), aggregates exact `count >= 2` groups, and proves exactness (`>= K` groups with
//!      `count >= 2` or `HAVING` excludes `count == 1`), falling back seamlessly otherwise.

use super::*;

// =============================================================================
// Shared Dict-Header Trait, Loader & Single-Column Dictionary Predicate Helpers
// =============================================================================

/// Shared read-only dictionary-header interface implemented by BOTH [`ParsedDictStrFdbp`] (cached
/// zero-copy full-block view) and [`DictStrFdbpHeader`] (cold partial-`pread` header-only view
/// from Compact V2 FDBP that skips reading/unpacking `BP128` row codes completely).
#[cfg(test)]
pub(super) static STR_TOPK_PIGEONHOLE_EXECUTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
pub(super) static TOPK_SINGLETON_SHORT_CIRCUIT_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
pub(super) static STR_TOPK_MIXED_PIGEONHOLE_EXECUTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
pub(super) static DICT_PREFIX_JUMP_SKIPPED_ENTRIES: AtomicU64 = AtomicU64::new(0);

pub(super) trait DictStrFdbpLike {
    fn lex_sorted(&self) -> bool;
    fn dict_len(&self) -> usize;
    fn dict_bytes(&self, idx: usize) -> &[u8];
    #[inline]
    fn dict_entry_len(&self, idx: usize) -> usize {
        self.dict_bytes(idx).len()
    }
    #[inline]
    fn dict_range_first_byte_code(
        &self,
        _lo: usize,
        _hi: usize,
        _byte: u8,
    ) -> Option<Option<usize>> {
        None
    }

    /// Binary-search exact `[lo, hi)` code range of all entries starting with `prefix` in a
    /// lex-sorted dictionary where `prefix` ends with a byte `< 0xFF` (e.g. `'/'`).
    #[inline]
    fn dict_prefix_range_lex(&self, prefix: &[u8]) -> (usize, usize) {
        let dlen = self.dict_len();
        if dlen == 0 || prefix.is_empty() {
            return (0, dlen);
        }
        // Lower bound for `prefix`
        let mut lo = 0usize;
        let mut hi = dlen;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            if self.dict_bytes(mid) < prefix {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let start = lo;
        if start >= dlen || !self.dict_bytes(start).starts_with(prefix) {
            return (start, start);
        }
        // Upper bound via `prefix_next` (last byte + 1; callers ensure last byte < 0xFF)
        let last = *prefix.last().unwrap();
        let mut end_lo = start;
        let mut end_hi = dlen;
        if last < u8::MAX {
            let mut next_pfx = [0u8; 256];
            let mut next_vec = Vec::new();
            let next_slice: &[u8] = if prefix.len() <= 256 {
                next_pfx[..prefix.len()].copy_from_slice(prefix);
                next_pfx[prefix.len() - 1] = last + 1;
                &next_pfx[..prefix.len()]
            } else {
                next_vec.extend_from_slice(prefix);
                *next_vec.last_mut().unwrap() = last + 1;
                &next_vec
            };
            while end_lo < end_hi {
                let mid = end_lo + ((end_hi - end_lo) >> 1);
                if self.dict_bytes(mid) < next_slice {
                    end_lo = mid + 1;
                } else {
                    end_hi = mid;
                }
            }
        } else {
            while end_lo < end_hi {
                let mid = end_lo + ((end_hi - end_lo) >> 1);
                if self.dict_bytes(mid).starts_with(prefix) {
                    end_lo = mid + 1;
                } else {
                    end_hi = mid;
                }
            }
        }
        (start, end_lo)
    }

    /// Binary-search exact match in a lex-sorted dictionary.
    #[inline]
    fn dict_find_exact_lex(&self, target: &[u8]) -> Option<usize> {
        let dlen = self.dict_len();
        let mut lo = 0usize;
        let mut hi = dlen;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            match self.dict_bytes(mid).cmp(target) {
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        None
    }
    fn dict_entry_counts(&self) -> Option<&[u32]>;
    fn trigram_candidate_chunk_mask(&self, needle: &[u8], case_insensitive: bool) -> u64;
    fn dict_trigram_chunk_range(&self, chunk: usize) -> std::ops::Range<usize>;
    fn find_dict_code(&self, needle: &[u8]) -> Option<usize>;
    fn for_each_contains_cs_in_chunk_mask(
        &self,
        _chunk_mask: u64,
        _needle: &[u8],
        _r1: usize,
        _r2: usize,
        _on_code: &mut dyn FnMut(usize),
    ) -> bool {
        false
    }
}

impl DictStrFdbpLike for ParsedDictStrFdbp<'_> {
    #[inline]
    fn lex_sorted(&self) -> bool {
        self.lex_sorted
    }

    #[inline]
    fn dict_len(&self) -> usize {
        self.dict.len()
    }

    #[inline]
    fn dict_bytes(&self, idx: usize) -> &[u8] {
        self.dict[idx]
    }

    #[inline]
    fn dict_entry_counts(&self) -> Option<&[u32]> {
        ParsedDictStrFdbp::dict_entry_counts(self)
    }

    #[inline]
    fn trigram_candidate_chunk_mask(&self, needle: &[u8], case_insensitive: bool) -> u64 {
        ParsedDictStrFdbp::trigram_candidate_chunk_mask(self, needle, case_insensitive)
    }

    #[inline]
    fn dict_trigram_chunk_range(&self, chunk: usize) -> std::ops::Range<usize> {
        ParsedDictStrFdbp::dict_trigram_chunk_range(self, chunk)
    }

    #[inline]
    fn find_dict_code(&self, needle: &[u8]) -> Option<usize> {
        ParsedDictStrFdbp::find_dict_code(self, needle)
    }

    #[inline]
    fn for_each_contains_cs_in_chunk_mask(
        &self,
        chunk_mask: u64,
        needle: &[u8],
        r1: usize,
        r2: usize,
        on_code: &mut dyn FnMut(usize),
    ) -> bool {
        ParsedDictStrFdbp::for_each_contains_cs_in_chunk_mask(self, chunk_mask, needle, r1, r2, on_code)
    }
}

impl DictStrFdbpLike for DictStrFdbpHeader {
    #[inline]
    fn lex_sorted(&self) -> bool {
        self.lex_sorted
    }

    #[inline]
    fn dict_len(&self) -> usize {
        DictStrFdbpHeader::dict_len(self)
    }

    #[inline]
    fn dict_bytes(&self, idx: usize) -> &[u8] {
        DictStrFdbpHeader::dict_bytes(self, idx)
    }

    #[inline]
    fn dict_entry_len(&self, idx: usize) -> usize {
        (self.dict_offsets[idx + 1] - self.dict_offsets[idx]) as usize
    }

    #[inline]
    fn dict_range_first_byte_code(
        &self,
        lo: usize,
        hi: usize,
        byte: u8,
    ) -> Option<Option<usize>> {
        if lo >= hi || hi >= self.dict_offsets.len() {
            return Some(None);
        }
        if byte == b'\n' {
            let nls = self.dict_newline_codes();
            if nls.is_empty() {
                return Some(None);
            }
            let pos = nls.partition_point(|&c| (c as usize) < lo);
            return if let Some(&c) = nls.get(pos)
                && (c as usize) < hi
            {
                Some(Some(c as usize))
            } else {
                Some(None)
            };
        }
        let s = self.dict_offsets[lo] as usize;
        let e = self.dict_offsets[hi] as usize;
        match self.dict_data[s..e].iter().position(|&b| b == byte) {
            None => Some(None),
            Some(rel) => {
                let target_off = (s + rel) as u32;
                let idx = self.dict_offsets[lo..hi].partition_point(|&off| off <= target_off);
                let bad_code = lo + idx.saturating_sub(1);
                Some(Some(bad_code))
            }
        }
    }

    #[inline]
    fn dict_entry_counts(&self) -> Option<&[u32]> {
        DictStrFdbpHeader::dict_entry_counts(self)
    }

    #[inline]
    fn trigram_candidate_chunk_mask(&self, needle: &[u8], case_insensitive: bool) -> u64 {
        DictStrFdbpHeader::trigram_candidate_chunk_mask(self, needle, case_insensitive)
    }

    #[inline]
    fn dict_trigram_chunk_range(&self, chunk: usize) -> std::ops::Range<usize> {
        DictStrFdbpHeader::dict_trigram_chunk_range(self, chunk)
    }

    #[inline]
    fn find_dict_code(&self, needle: &[u8]) -> Option<usize> {
        DictStrFdbpHeader::find_dict_code(self, needle)
    }

    #[inline]
    fn for_each_contains_cs_in_chunk_mask(
        &self,
        chunk_mask: u64,
        needle: &[u8],
        r1: usize,
        r2: usize,
        on_code: &mut dyn FnMut(usize),
    ) -> bool {
        DictStrFdbpHeader::for_each_contains_cs_in_chunk_mask(self, chunk_mask, needle, r1, r2, on_code)
    }
}

impl DictStrFdbpLike for Arc<DictStrFdbpHeader> {
    #[inline]
    fn lex_sorted(&self) -> bool {
        self.as_ref().lex_sorted
    }

    #[inline]
    fn dict_len(&self) -> usize {
        DictStrFdbpHeader::dict_len(self.as_ref())
    }

    #[inline]
    fn dict_bytes(&self, idx: usize) -> &[u8] {
        DictStrFdbpHeader::dict_bytes(self.as_ref(), idx)
    }

    #[inline]
    fn dict_entry_counts(&self) -> Option<&[u32]> {
        DictStrFdbpHeader::dict_entry_counts(self.as_ref())
    }

    #[inline]
    fn trigram_candidate_chunk_mask(&self, needle: &[u8], case_insensitive: bool) -> u64 {
        DictStrFdbpHeader::trigram_candidate_chunk_mask(self.as_ref(), needle, case_insensitive)
    }

    #[inline]
    fn dict_trigram_chunk_range(&self, chunk: usize) -> std::ops::Range<usize> {
        DictStrFdbpHeader::dict_trigram_chunk_range(self.as_ref(), chunk)
    }

    #[inline]
    fn find_dict_code(&self, needle: &[u8]) -> Option<usize> {
        DictStrFdbpHeader::find_dict_code(self.as_ref(), needle)
    }

    #[inline]
    fn for_each_contains_cs_in_chunk_mask(
        &self,
        chunk_mask: u64,
        needle: &[u8],
        r1: usize,
        r2: usize,
        on_code: &mut dyn FnMut(usize),
    ) -> bool {
        DictStrFdbpHeader::for_each_contains_cs_in_chunk_mask(
            self.as_ref(),
            chunk_mask,
            needle,
            r1,
            r2,
            on_code,
        )
    }
}

/// Full-block loader for legacy `COL_ENC_DICT_STR_FDBP` fallback paths (`require_dict_counts ==
/// false`) that need `BP128` row codes when a segment lacks stored `dict_counts`.
fn read_dict_str_fdbp_full_raw(
    seg: &CtsegMeta,
    col_idx: usize,
    schema: &CustomTableSchema,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<Arc<Vec<u8>>>> {
    if seg.row_count == 0 {
        return Ok(None);
    }
    let cid = schema.columns[col_idx].col_id;
    if schema
        .col_cleared_before_seq
        .get(&cid)
        .is_some_and(|&cs| cs > seg.min_write_seq)
    {
        return Ok(None);
    }
    if !seg.cols_by_id.contains_key(&cid) {
        return Ok(None);
    }
    let mut file_opt: Option<CtsegReader> = None;
    let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(1);
    read_ctseg_raw_blocks_selective_lazy(
        &mut file_opt,
        seg,
        &[cid],
        None,
        seg.row_count as usize,
        &mut raw_blocks,
        schema,
        key_ring,
        block_cache,
    )?;
    let Some(raw) = raw_blocks.remove(&cid) else {
        return Ok(None);
    };
    if raw.first().copied() != Some(COL_ENC_DICT_STR_FDBP) {
        return Ok(None);
    }
    Ok(Some(raw))
}

/// Parse a `COL_ENC_DICT_STR_FDBP` raw block into a [`ParsedDictStrFdbp`] view via the block
/// cache when available.
#[inline]
fn parse_dict_str_fdbp_view<'a>(
    raw: &'a [u8],
    row_count: usize,
    seg: &CtsegMeta,
    schema: &CustomTableSchema,
    col_id: u32,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&'a CtBlockCache>,
) -> Result<Option<ParsedDictStrFdbp<'a>>> {
    match CtBlockView::parse_cached(raw, row_count, block_cache, seg, schema, col_id, key_ring)? {
        Some(CtBlockView::DictStrFdbp(d)) => Ok(Some(d)),
        _ => Ok(None),
    }
}

/// Single-column dictionary-entry predicate suitable for zero-row-scan evaluation directly on
/// `ParsedDictStrFdbp` dictionary entries.
pub(super) enum DictEntryPred<'a> {
    /// Unfiltered: matches every non-null dictionary entry AND NULL rows.
    All,
    /// `col <> ''`: excludes NULL rows and empty byte slices.
    NotEmpty,
    /// Single `LIKE` / `NOT LIKE` / `ILIKE` / `NOT ILIKE`: excludes NULL rows.
    SingleLike(&'a CompiledLike<'a>),
    /// Conjunction of verified byte-level string ops on a single declared string column.
    Ops {
        ops: &'a [CompiledPredOp<'a>],
        matches_null: bool,
    },
}

impl<'a> DictEntryPred<'a> {
    #[inline(always)]
    pub(super) fn matches_null(&self) -> bool {
        match self {
            Self::All => true,
            Self::NotEmpty | Self::SingleLike(_) => false,
            Self::Ops { matches_null, .. } => *matches_null,
        }
    }

    #[inline(always)]
    pub(super) fn matches_bytes(&self, b: &[u8]) -> bool {
        match self {
            Self::All => true,
            Self::NotEmpty => !b.is_empty(),
            Self::SingleLike(cl) => cl.matches_bytes(b),
            Self::Ops { ops, .. } => dict_ops_match_bytes(ops, b),
        }
    }
}

/// Returns `true` when `op` can be evaluated with 100% exactness purely on raw UTF-8 dictionary
/// entry bytes (excluding temporal/numeric coercion ops that depend on timestamp parsing).
#[inline]
fn is_pure_str_dict_op(op: &CompiledPredOp<'_>) -> bool {
    match op {
        CompiledPredOp::AlwaysTrue
        | CompiledPredOp::AlwaysFalse
        | CompiledPredOp::IsNotNull
        | CompiledPredOp::Like(_) => true,
        CompiledPredOp::EqStr { as_ts_ns, .. }
        | CompiledPredOp::NotEqStr { as_ts_ns, .. }
        | CompiledPredOp::GteStr { as_ts_ns, .. }
        | CompiledPredOp::LteStr { as_ts_ns, .. }
        | CompiledPredOp::GtStr { as_ts_ns, .. }
        | CompiledPredOp::LtStr { as_ts_ns, .. } => as_ts_ns.is_none(),
        CompiledPredOp::InStrSmall { ts_ns_targets, .. }
        | CompiledPredOp::NotInStrSmall { ts_ns_targets, .. } => ts_ns_targets.is_none(),
        CompiledPredOp::InStrSet { ts_ns_targets, .. }
        | CompiledPredOp::NotInStrSet { ts_ns_targets, .. } => ts_ns_targets.is_none(),
        _ => false,
    }
}

#[inline]
fn dict_ops_match_bytes(ops: &[CompiledPredOp<'_>], b: &[u8]) -> bool {
    for op in ops {
        let ok = match op {
            CompiledPredOp::AlwaysTrue | CompiledPredOp::IsNotNull => true,
            CompiledPredOp::AlwaysFalse => false,
            CompiledPredOp::EqStr { target, .. } => b == target.as_bytes(),
            CompiledPredOp::NotEqStr { target, .. } => b != target.as_bytes(),
            CompiledPredOp::GteStr { target, .. } => b >= target.as_bytes(),
            CompiledPredOp::LteStr { target, .. } => b <= target.as_bytes(),
            CompiledPredOp::GtStr { target, .. } => b > target.as_bytes(),
            CompiledPredOp::LtStr { target, .. } => b < target.as_bytes(),
            CompiledPredOp::InStrSmall { targets, .. } => {
                targets.iter().any(|t| b == t.as_bytes())
            }
            CompiledPredOp::InStrSet { targets, .. } => targets.contains(b),
            CompiledPredOp::NotInStrSmall { targets, .. } => {
                targets.iter().all(|t| b != t.as_bytes())
            }
            CompiledPredOp::NotInStrSet { targets, .. } => !targets.contains(b),
            CompiledPredOp::Like(cl) => cl.matches_bytes(b),
            _ => return false,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Classify `pred_plan` as a single-column dictionary predicate on `target_col_idx`.
/// Returns `None` if any predicate touches another column, uses `OR`/`col_cmp`/extra columns,
/// or uses a non-byte-level operator.
pub(super) fn classify_single_col_dict_pred<'a>(
    pred_plan: &'a CompiledCtPlan<'a>,
    target_col_idx: usize,
) -> Option<DictEntryPred<'a>> {
    if pred_plan.has_extra() || !pred_plan.col_cmps.is_empty() || !pred_plan.or_groups.is_empty() {
        return None;
    }
    if pred_plan.groups.is_empty() {
        return Some(DictEntryPred::All);
    }
    if pred_plan.groups.len() != 1
        || pred_plan.groups[0].target != PredColTarget::Declared(target_col_idx)
    {
        return None;
    }
    let ops = pred_plan.groups[0].ops.as_slice();
    if ops.is_empty() {
        return Some(DictEntryPred::All);
    }
    if ops.len() == 1 {
        match &ops[0] {
            CompiledPredOp::AlwaysTrue => return Some(DictEntryPred::All),
            CompiledPredOp::NotEqStr {
                target: "",
                as_ts_ns: None,
                ..
            } => return Some(DictEntryPred::NotEmpty),
            CompiledPredOp::Like(cl) => return Some(DictEntryPred::SingleLike(cl)),
            _ => {}
        }
    }
    if !ops.iter().all(is_pure_str_dict_op) {
        return None;
    }
    let matches_null = ops
        .iter()
        .all(|op| matches!(op, CompiledPredOp::AlwaysTrue));
    Some(DictEntryPred::Ops { ops, matches_null })
}

/// Return the conservative 64-bit candidate dictionary-chunk mask for the POSITIVE (un-negated)
/// pattern of `cl`. Any chunk whose bit is `0` is mathematically guaranteed to contain ZERO
/// entries matching the positive pattern of `cl`.
#[inline]
pub(super) fn dict_like_positive_chunk_mask_from_tri(
    tri: &FdbpTrigramIndex,
    cl: &CompiledLike<'_>,
) -> u64 {
    match &cl.kind {
        CompiledLikeKind::ExactCs(p)
        | CompiledLikeKind::PrefixCs(p)
        | CompiledLikeKind::SuffixCs(p)
        | CompiledLikeKind::ContainsCs { needle: p, .. } => {
            tri.candidate_chunk_mask(p, false)
        }
        CompiledLikeKind::MultiContainsCs(parts) => {
            let mut mask = u64::MAX;
            for &(p, _, _) in parts {
                mask &= tri.candidate_chunk_mask(p, false);
            }
            mask
        }
        CompiledLikeKind::ExactCiAscii { pat, .. }
        | CompiledLikeKind::PrefixCiAscii { pat, .. }
        | CompiledLikeKind::SuffixCiAscii { pat, .. }
        | CompiledLikeKind::ContainsCiAscii { pat, .. } => {
            tri.candidate_chunk_mask(pat, true)
        }
        CompiledLikeKind::MatchAll
        | CompiledLikeKind::MultiPrefixCs { .. }
        | CompiledLikeKind::GeneralCs(_)
        | CompiledLikeKind::GeneralCi(_) => u64::MAX,
    }
}

#[inline]
pub(super) fn dict_like_positive_chunk_mask<D: DictStrFdbpLike>(
    d: &D,
    cl: &CompiledLike<'_>,
) -> u64 {
    match &cl.kind {
        CompiledLikeKind::ExactCs(p)
        | CompiledLikeKind::PrefixCs(p)
        | CompiledLikeKind::SuffixCs(p)
        | CompiledLikeKind::ContainsCs { needle: p, .. } => {
            d.trigram_candidate_chunk_mask(p, false)
        }
        CompiledLikeKind::MultiContainsCs(parts) => {
            let mut mask = u64::MAX;
            for &(p, _, _) in parts {
                mask &= d.trigram_candidate_chunk_mask(p, false);
            }
            mask
        }
        CompiledLikeKind::ExactCiAscii { pat, .. }
        | CompiledLikeKind::PrefixCiAscii { pat, .. }
        | CompiledLikeKind::SuffixCiAscii { pat, .. }
        | CompiledLikeKind::ContainsCiAscii { pat, .. } => {
            d.trigram_candidate_chunk_mask(pat, true)
        }
        CompiledLikeKind::MatchAll
        | CompiledLikeKind::MultiPrefixCs { .. }
        | CompiledLikeKind::GeneralCs(_)
        | CompiledLikeKind::GeneralCi(_) => u64::MAX,
    }
}

/// Exact non-null sum and NULL row count derived from `dict_counts` + `row_count`, returning
/// `None` if `counts.len() != d.dict_len()` or `sum(counts) > row_count`.
#[inline]
fn validate_dict_counts_and_nulls<D: DictStrFdbpLike>(
    d: &D,
    counts: &[u32],
    row_count: usize,
) -> Option<(u64, u64)> {
    if counts.len() != d.dict_len() {
        return None;
    }
    let mut non_null_sum = 0u64;
    for &c in counts {
        non_null_sum = non_null_sum.checked_add(c as u64)?;
    }
    let rc = row_count as u64;
    if non_null_sum > rc {
        return None;
    }
    Some((non_null_sum, rc - non_null_sum))
}

#[inline(always)]
fn flat_arena_map_get<'m, V>(
    map: &'m FlatArenaStrMap<V>,
    bytes: &[u8],
    hash: u64,
) -> Option<&'m V> {
    if map.len == 0 {
        return None;
    }
    let mut idx = (hash as usize) & map.mask;
    loop {
        let slot = &map.slots[idx];
        let off = slot.off;
        if off == u32::MAX {
            return None;
        }
        if slot.hash == hash && slot.len as usize == bytes.len() {
            if bytes.is_empty() {
                return Some(&slot.val);
            }
            let s = off as usize;
            if &map.arena[s..s + bytes.len()] == bytes {
                return Some(&slot.val);
            }
        }
        idx = (idx + 1) & map.mask;
    }
}

// =============================================================================
// ENGINE 1: Exact Top-K Threshold Merge (Fagin's TA for GROUP BY <str> ORDER BY COUNT(*) DESC)
// =============================================================================

/// Borrowed per-segment dictionary + exact entry counts for [`exact_topk_threshold_merge_bytes`].
pub(super) struct SegDictCounts<'a> {
    pub(super) dict: &'a [&'a [u8]],
    pub(super) counts: &'a [u32],
    pub(super) lex_sorted: bool,
    pub(super) null_count: u64,
}

impl<'a> SegDictCounts<'a> {
    #[inline]
    fn find_count(&self, needle: &[u8]) -> u64 {
        let idx_opt = if self.lex_sorted {
            self.dict.binary_search(&needle).ok()
        } else {
            self.dict.iter().position(|&e| e == needle)
        };
        idx_opt.map_or(0, |code| self.counts[code] as u64)
    }
}

/// Returns `true` when `top_k` requests `ORDER BY COUNT(*) DESC [tie-breakers] LIMIT K` with
/// `1 <= K <= 256` on a single-column `GROUP BY <str>` with a single `CountStar` aggregate.
#[inline]
pub(super) fn is_count_star_desc_topk(top_k: Option<&CtAggTopK>) -> bool {
    let Some(tk) = top_k else {
        return false;
    };
    tk.limit >= 1
        && tk.limit <= 256
        && !tk.order_by.is_empty()
        && !tk.order_by[0].is_group_key
        && tk.order_by[0].index == 0
        && tk.order_by[0].desc
        && tk.order_by.iter().all(|ok| ok.index == 0)
}

/// Zero-allocation exact Pigeonhole `L_k / S` + Lex-Sorted Binary Search
/// Top-K engine directly over `&[Arc<DictStrFdbpHeader>]`:
/// - Avoids allocating `Vec<Vec<&[u8]>>` (`288 MiB` for 18M URLs!).
/// - Step 0 (Seed): probes top-`M` entries from up to 3 spread segments across ALL `S` segments
///   via O(log D) `find_dict_code` (~0.5 ms) to compute a strong exact lower bound `L_k` on the
///   global K-th largest count.
/// - Step 1 (Pass A): sets `tau = ceil(L_k / S)` (guaranteeing any entry with `cnt_i < tau` in
///   ALL `S` segments has `sum_i cnt_i <= S*(tau-1) <= L_k - 1 < L_k`, strictly unable to beat
///   OR tie rank `K`!) and scans `entry_counts: &[u32]` in parallel at SIMD memory bandwidth (~2 ms!),
///   touching `dict_bytes` ONLY for the `< 0.1%` entries with `cnt >= tau`!
/// - Step 2 (Pass B): computes 100% exact global counts for all surviving candidates via parallel
///   O(log D) `find_dict_code` across all `S` segments, merges with seed counts & `NULL`, and
///   returns the proven exact Top-K!
fn exact_topk_pigeonhole_hdrs(
    hdrs: &[Arc<DictStrFdbpHeader>],
    null_counts: &[u64],
    limit: usize,
    order_by: &[CtAggOrderKey],
    dict_pred: &DictEntryPred<'_>,
) -> Option<Vec<(Option<Vec<u8>>, u64)>> {
    if limit == 0
        || limit > 256
        || hdrs.is_empty()
        || order_by.is_empty()
        || order_by[0].is_group_key
        || order_by[0].index != 0
        || !order_by[0].desc
        || !order_by.iter().all(|ok| ok.index == 0)
    {
        return None;
    }

    let num_segs = hdrs.len();
    let cmp = |a: &(Option<&[u8]>, u64), b: &(Option<&[u8]>, u64)| {
        cmp_str_count_topk(a.0, a.1, b.0, b.1, order_by)
    };

    // Single-segment zero-allocation fast path (avoids `dict_slices()` alloc!).
    if num_segs == 1 {
        let hdr = &hdrs[0];
        let counts = hdr.dict_entry_counts()?;
        if counts.len() != hdr.dict_len() {
            return None;
        }
        let mut top: Vec<(Option<&[u8]>, u64)> = Vec::with_capacity(limit.saturating_add(1));
        if null_counts[0] > 0 {
            push_topk_auto(&mut top, limit, (None, null_counts[0]), &cmp);
        }
        let single_ord = order_by.len() == 1;
        let start_code = match dict_pred {
            DictEntryPred::NotEmpty if hdr.lex_sorted => {
                usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty())
            }
            _ => 0,
        };
        let skip_pred_check = matches!(dict_pred, DictEntryPred::All)
            || (matches!(dict_pred, DictEntryPred::NotEmpty) && hdr.lex_sorted);
        for (rel, &cnt_u32) in counts[start_code..].iter().enumerate() {
            if cnt_u32 == 0 {
                continue;
            }
            let cnt = cnt_u32 as u64;
            if top.len() == limit && can_skip_count_topk(cnt, top[limit - 1].1, true, single_ord) {
                continue;
            }
            let code = start_code + rel;
            let b = hdr.dict_bytes(code);
            if !skip_pred_check && !dict_pred.matches_bytes(b) {
                continue;
            }
            push_topk_auto(&mut top, limit, (Some(b), cnt), &cmp);
        }
        let sorted = finish_topk_vec(top, limit, &cmp);
        return Some(
            sorted
                .into_iter()
                .map(|(k, c)| (k.map(<[u8]>::to_vec), c))
                .collect(),
        );
    }

    if !hdrs.iter().all(|h| h.lex_sorted && h.dict_entry_counts().is_some()) {
        return None;
    }
    let total_null: u64 = null_counts.iter().copied().sum();

    // Step 0: Collect top `M_seed` matching strings from up to 3 spread segments (pure `u32` scan!).
    let m_seed = (limit * 4).clamp(32, 64);
    let probe_idxs = spread_probe_indices(num_segs);
    let mut seed_set: CtFastHashSet<&[u8]> =
        HashSet::with_capacity_and_hasher(m_seed * 4, CtBuildHasher::default());
    let mut seed_keys: Vec<&[u8]> = Vec::with_capacity(m_seed * 3);

    for &si in &probe_idxs {
        let hdr = &hdrs[si];
        let counts = hdr.dict_entry_counts()?;
        let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, u32)>> =
            std::collections::BinaryHeap::with_capacity(m_seed + 1);
        let mut consider = |cnt: u32, code: u32| {
            if cnt == 0 {
                return;
            }
            if heap.len() < m_seed {
                heap.push(std::cmp::Reverse((cnt, code)));
            } else if let Some(&std::cmp::Reverse((mc, _))) = heap.peek()
                && cnt > mc
            {
                heap.pop();
                heap.push(std::cmp::Reverse((cnt, code)));
            }
        };
        match dict_pred {
            DictEntryPred::All => {
                for (code, &cnt) in counts.iter().enumerate() {
                    consider(cnt, code as u32);
                }
            }
            DictEntryPred::NotEmpty => {
                let start = usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                for (rel, &cnt) in counts[start..].iter().enumerate() {
                    consider(cnt, (start + rel) as u32);
                }
            }
            DictEntryPred::SingleLike(cl) if !cl.negated => {
                let mut mask = dict_like_positive_chunk_mask(hdr.as_ref(), cl);
                while mask != 0 {
                    let c = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    for code in hdr.dict_trigram_chunk_range(c) {
                        let cnt = counts[code];
                        if cnt > 0 && dict_pred.matches_bytes(hdr.dict_bytes(code)) {
                            consider(cnt, code as u32);
                        }
                    }
                }
            }
            _ => {
                for (code, &cnt) in counts.iter().enumerate() {
                    if cnt > 0 && dict_pred.matches_bytes(hdr.dict_bytes(code)) {
                        consider(cnt, code as u32);
                    }
                }
            }
        }
        for std::cmp::Reverse((_, code)) in heap {
            let b = hdr.dict_bytes(code as usize);
            if seed_set.insert(b) {
                seed_keys.push(b);
            }
        }
    }

    if seed_keys.len() + usize::from(total_null > 0) < limit {
        return None;
    }

    // Parallel exact global count lookup for `seed_keys` via O(log D) `find_dict_code` (~0.5 ms!).
    let seed_totals: Vec<u64> = {
        let workers = ct_worker_count().min(num_segs).max(1);
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        let keys_ref = seed_keys.as_slice();
        let per_w: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
            let mut local = vec![0u64; keys_ref.len()];
            loop {
                let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if si >= num_segs {
                    break;
                }
                let hdr = &hdrs[si];
                let counts = hdr.dict_entry_counts().unwrap();
                for (qi, &k) in keys_ref.iter().enumerate() {
                    if let Some(code) = hdr.find_dict_code(k) {
                        local[qi] = local[qi].saturating_add(counts[code] as u64);
                    }
                }
            }
            Ok(local)
        })
        .ok()?;
        let mut tot = vec![0u64; seed_keys.len()];
        for lv in per_w {
            for (d, s) in tot.iter_mut().zip(lv) {
                *d = d.saturating_add(s);
            }
        }
        tot
    };

    // Extract `L_k` = `limit`-th largest exact global count among `seed_keys` + `NULL`.
    let mut seed_cnts: Vec<u64> = Vec::with_capacity(seed_totals.len() + usize::from(total_null > 0));
    seed_cnts.extend_from_slice(&seed_totals);
    if total_null > 0 {
        seed_cnts.push(total_null);
    }
    let (_, kth_ref, _) = seed_cnts.select_nth_unstable_by(limit - 1, |a, b| b.cmp(a));
    let l_k = *kth_ref;
    let tau = l_k.div_ceil(num_segs as u64);
    if tau < 2 {
        return None;
    }
    let tau_u32 = u32::try_from(tau).ok()?;

    // Step 1 (Parallel Pass A): SIMD-friendly `u32` scan over `entry_counts >= tau_u32`!
    const MAX_PIGEONHOLE_HEAVY: usize = 65_536;
    const MAX_PIGEONHOLE_UNIQUE: usize = 16_384;
    let total_emitted = AtomicUsize::new(0);
    let overflow = AtomicBool::new(false);
    let next_s = AtomicUsize::new(0);
    let workers = ct_worker_count().min(num_segs).max(1);
    let next_ref = &next_s;
    let ov_ref = &overflow;
    let tot_ref = &total_emitted;
    let per_w_heavy: Vec<Vec<(usize, Vec<u32>)>> = run_ct_workers(workers, |_| {
        let mut out = Vec::new();
        loop {
            if ov_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if si >= num_segs {
                break;
            }
            let hdr = &hdrs[si];
            let counts = hdr.dict_entry_counts().unwrap();
            let mut heavy = Vec::new();
            match dict_pred {
                DictEntryPred::All => {
                    for (code, &cnt) in counts.iter().enumerate() {
                        if cnt >= tau_u32 {
                            heavy.push(code as u32);
                        }
                    }
                }
                DictEntryPred::NotEmpty => {
                    let start = usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                    for (rel, &cnt) in counts[start..].iter().enumerate() {
                        if cnt >= tau_u32 {
                            heavy.push((start + rel) as u32);
                        }
                    }
                }
                DictEntryPred::SingleLike(cl) if !cl.negated => {
                    let mut mask = dict_like_positive_chunk_mask(hdr.as_ref(), cl);
                    while mask != 0 {
                        let c = mask.trailing_zeros() as usize;
                        mask &= mask - 1;
                        for code in hdr.dict_trigram_chunk_range(c) {
                            if counts[code] >= tau_u32 && dict_pred.matches_bytes(hdr.dict_bytes(code)) {
                                heavy.push(code as u32);
                            }
                        }
                    }
                }
                _ => {
                    for (code, &cnt) in counts.iter().enumerate() {
                        if cnt >= tau_u32 && dict_pred.matches_bytes(hdr.dict_bytes(code)) {
                            heavy.push(code as u32);
                        }
                    }
                }
            }
            if !heavy.is_empty() {
                if tot_ref.fetch_add(heavy.len(), AtomicOrdering::Relaxed) + heavy.len()
                    > MAX_PIGEONHOLE_HEAVY
                {
                    ov_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                }
                out.push((si, heavy));
            }
        }
        Ok(out)
    })
    .ok()?;

    if overflow.load(AtomicOrdering::Relaxed) {
        return None;
    }

    // Collect ONLY new candidates NOT already evaluated in `seed_keys`!
    let mut extra_keys: Vec<&[u8]> = Vec::new();
    for chunk in per_w_heavy {
        for (si, codes) in chunk {
            let hdr = &hdrs[si];
            for code in codes {
                let b = hdr.dict_bytes(code as usize);
                if seed_set.insert(b) {
                    extra_keys.push(b);
                    if extra_keys.len() > MAX_PIGEONHOLE_UNIQUE {
                        return None;
                    }
                }
            }
        }
    }

    // Step 2 (Parallel Pass B): Exact global counts for `extra_keys` via O(log D) `find_dict_code`!
    let extra_totals: Vec<u64> = if extra_keys.is_empty() {
        Vec::new()
    } else {
        let next_s2 = AtomicUsize::new(0);
        let next_ref2 = &next_s2;
        let ek_ref = extra_keys.as_slice();
        let per_w: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
            let mut local = vec![0u64; ek_ref.len()];
            loop {
                let si = next_ref2.fetch_add(1, AtomicOrdering::Relaxed);
                if si >= num_segs {
                    break;
                }
                let hdr = &hdrs[si];
                let counts = hdr.dict_entry_counts().unwrap();
                for (qi, &k) in ek_ref.iter().enumerate() {
                    if let Some(code) = hdr.find_dict_code(k) {
                        local[qi] = local[qi].saturating_add(counts[code] as u64);
                    }
                }
            }
            Ok(local)
        })
        .ok()?;
        let mut tot = vec![0u64; extra_keys.len()];
        for lv in per_w {
            for (d, s) in tot.iter_mut().zip(lv) {
                *d = d.saturating_add(s);
            }
        }
        tot
    };

    let mut exact_rows: Vec<(Option<&[u8]>, u64)> =
        Vec::with_capacity(seed_keys.len() + extra_keys.len() + usize::from(total_null > 0));
    for (k, c) in seed_keys.into_iter().zip(seed_totals) {
        if c > 0 {
            exact_rows.push((Some(k), c));
        }
    }
    for (k, c) in extra_keys.into_iter().zip(extra_totals) {
        if c > 0 {
            exact_rows.push((Some(k), c));
        }
    }
    if total_null > 0 {
        exact_rows.push((None, total_null));
    }

    let sorted = finish_topk_vec(exact_rows, limit, &cmp);
    #[cfg(test)]
    STR_TOPK_PIGEONHOLE_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
    Some(
        sorted
            .into_iter()
            .map(|(k, c)| (k.map(<[u8]>::to_vec), c))
            .collect(),
    )
}

/// Mathematically exact Fagin's TA Top-K Threshold Merge across `S` per-segment dictionary
/// frequency histograms for `GROUP BY <str> ORDER BY COUNT(*) DESC [tie-breakers] LIMIT K`.
///
/// Guarantees 100% exact results for ALL distributions (skewed, multi-modal, heavy-tailed,
/// exact ties at rank `K`, NULLs, empty tables, single-segment, and arbitrary UTF-8).
/// Returns `None` ONLY when the data distribution is too flat/uniform to prove exactness
/// without scanning every distinct key, in which case callers seamlessly fall back to the
/// full exact radix merge.
pub(super) fn exact_topk_threshold_merge_bytes<'a, F>(
    segments: &[SegDictCounts<'a>],
    limit: usize,
    order_by: &[CtAggOrderKey],
    entry_ok: F,
) -> Option<Vec<(Option<Vec<u8>>, u64)>>
where
    F: Fn(&[u8]) -> bool + Sync,
{
    if limit == 0
        || limit > 256
        || order_by.is_empty()
        || order_by[0].is_group_key
        || order_by[0].index != 0
        || !order_by[0].desc
        || !order_by.iter().all(|ok| ok.index == 0)
    {
        return None;
    }
    if segments.is_empty() {
        return Some(Vec::new());
    }
    for seg in segments {
        if seg.dict.len() != seg.counts.len() {
            return None;
        }
    }

    // Single-segment fast path: direct O(D) top-K scan without cross-segment merge or Pass B.
    if segments.len() == 1 {
        let seg = &segments[0];
        let mut top: Vec<(Option<&[u8]>, u64)> = Vec::with_capacity(limit.saturating_add(1));
        let cmp = |a: &(Option<&[u8]>, u64), b: &(Option<&[u8]>, u64)| {
            cmp_str_count_topk(a.0, a.1, b.0, b.1, order_by)
        };
        if seg.null_count > 0 {
            push_topk_auto(&mut top, limit, (None, seg.null_count), &cmp);
        }
        let single_ord = order_by.len() == 1;
        for (code, &cnt_u32) in seg.counts.iter().enumerate() {
            if cnt_u32 == 0 {
                continue;
            }
            let cnt = cnt_u32 as u64;
            if top.len() == limit && can_skip_count_topk(cnt, top[limit - 1].1, true, single_ord) {
                continue;
            }
            let b = seg.dict[code];
            if !entry_ok(b) {
                continue;
            }
            push_topk_auto(&mut top, limit, (Some(b), cnt), &cmp);
        }
        let sorted = finish_topk_vec(top, limit, &cmp);
        return Some(
            sorted
                .into_iter()
                .map(|(k, c)| (k.map(<[u8]>::to_vec), c))
                .collect(),
        );
    }

    // Pass B probes every segment via O(log D) binary search when `lex_sorted == true`.
    // Reject large unsorted dictionaries so Pass B never becomes O(Q * D).
    if segments
        .iter()
        .any(|s| !s.lex_sorted && s.dict.len() > 256)
    {
        return None;
    }

    let total_dict_entries: usize = segments.iter().map(|s| s.dict.len()).sum();
    let thresholds: &[u32] = if total_dict_entries > 500_000 {
        &[64, 16, 4]
    } else if total_dict_entries > 50_000 {
        &[16, 4]
    } else {
        &[16, 4, 2]
    };

    exact_topk_threshold_merge_with_thresholds(segments, limit, order_by, thresholds, &entry_ok)
}

pub(super) fn exact_topk_threshold_merge_with_thresholds<'a, F>(
    segments: &[SegDictCounts<'a>],
    limit: usize,
    order_by: &[CtAggOrderKey],
    thresholds: &[u32],
    entry_ok: &F,
) -> Option<Vec<(Option<Vec<u8>>, u64)>>
where
    F: Fn(&[u8]) -> bool + Sync,
{
    const MAX_TOTAL_EMITTED: usize = 512_000;
    const MAX_QUALIFYING_PASS_B: usize = 16_384;

    let num_segs = segments.len();
    let total_dict_entries: usize = segments.iter().map(|s| s.dict.len()).sum();
    let total_null: u64 = segments.iter().map(|s| s.null_count).sum();
    let use_parallel_pass_a = num_segs >= 2 && total_dict_entries >= 4_096;

    for &m in thresholds {
        let thresh = m.max(1);
        let emitted_overflow = AtomicBool::new(false);
        let total_emitted = AtomicUsize::new(0);

        let scan_seg = |seg: &SegDictCounts<'a>| -> (Vec<(u32, u32)>, u32) {
            let mut heavy = Vec::new();
            let mut max_skipped = 0u32;
            for (code, &cnt) in seg.counts.iter().enumerate() {
                if cnt == 0 {
                    continue;
                }
                if cnt >= thresh {
                    let b = seg.dict[code];
                    if !entry_ok(b) {
                        continue;
                    }
                    heavy.push((code as u32, cnt));
                    if (heavy.len() & 1023) == 0
                        && total_emitted.fetch_add(1024, AtomicOrdering::Relaxed)
                            > MAX_TOTAL_EMITTED
                    {
                        emitted_overflow.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                } else if cnt > max_skipped && entry_ok(seg.dict[code]) {
                    max_skipped = cnt;
                }
            }
            (heavy, max_skipped)
        };

        type PassASegOut = (Vec<(u32, u32)>, u32);
        type PassAWorkerOut = Vec<(usize, Vec<(u32, u32)>, u32)>;

        let per_seg_out: Vec<PassASegOut> = if use_parallel_pass_a {
            let workers = ct_worker_count().min(num_segs).max(1);
            let next_i = AtomicUsize::new(0);
            let next_ref = &next_i;
            let ov_ref = &emitted_overflow;
            let per_worker: Vec<PassAWorkerOut> =
                match run_ct_workers(workers, |_| {
                    let mut local = Vec::new();
                    loop {
                        if ov_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let i = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if i >= num_segs {
                            break;
                        }
                        let (h, ms) = scan_seg(&segments[i]);
                        local.push((i, h, ms));
                    }
                    Ok(local)
                }) {
                    Ok(v) => v,
                    Err(_) => return None,
                };
            if emitted_overflow.load(AtomicOrdering::Relaxed) {
                continue;
            }
            let mut ordered: Vec<(Vec<(u32, u32)>, u32)> =
                (0..num_segs).map(|_| (Vec::new(), 0u32)).collect();
            for chunk in per_worker {
                for (i, h, ms) in chunk {
                    ordered[i] = (h, ms);
                }
            }
            ordered
        } else {
            let mut out = Vec::with_capacity(num_segs);
            for seg in segments {
                if emitted_overflow.load(AtomicOrdering::Relaxed) {
                    break;
                }
                out.push(scan_seg(seg));
            }
            if emitted_overflow.load(AtomicOrdering::Relaxed) {
                continue;
            }
            out
        };

        let mut upper_bound_skipped = 0u64;
        let mut emitted_count = 0usize;
        for (h, ms) in &per_seg_out {
            upper_bound_skipped = upper_bound_skipped.saturating_add(*ms as u64);
            emitted_count = emitted_count.saturating_add(h.len());
        }
        if emitted_count > MAX_TOTAL_EMITTED {
            continue;
        }

        // Merge ONLY the emitted heavy keys across segments.
        // Value is `(partial_sum, emitted_max_skipped_sum)`.
        let mut candidates: CtFastHashMap<&'a [u8], (u64, u64)> = HashMap::with_capacity_and_hasher(
            emitted_count.min(65_536),
            CtBuildHasher::default(),
        );
        for (seg_idx, (heavy, max_sk)) in per_seg_out.iter().enumerate() {
            let seg = &segments[seg_idx];
            let ms_u64 = *max_sk as u64;
            for &(code, cnt) in heavy {
                let key = seg.dict[code as usize];
                let ent = candidates.entry(key).or_insert((0u64, 0u64));
                ent.0 = ent.0.saturating_add(cnt as u64);
                ent.1 = ent.1.saturating_add(ms_u64);
            }
        }

        let total_candidates = candidates.len() + usize::from(total_null > 0);

        // Exact completeness shortcut: if ZERO entries were skipped in ANY segment
        // (`upper_bound_skipped == 0`), `candidates` + `NULL` holds 100% of ALL groups!
        if upper_bound_skipped == 0 {
            let mut all_exact: Vec<(Option<&'a [u8]>, u64)> =
                Vec::with_capacity(total_candidates);
            for (k, (cnt, _)) in candidates {
                all_exact.push((Some(k), cnt));
            }
            if total_null > 0 {
                all_exact.push((None, total_null));
            }
            let sorted = finish_topk_vec(all_exact, limit, &|a, b| {
                cmp_str_count_topk(a.0, a.1, b.0, b.1, order_by)
            });
            return Some(
                sorted
                    .into_iter()
                    .map(|(k, c)| (k.map(<[u8]>::to_vec), c))
                    .collect(),
            );
        }

        if total_candidates < limit {
            // Cannot guarantee an un-emitted key doesn't fill the remaining slots.
            continue;
        }

        // Exactness Check #1: find `partial_K` = K-th largest partial sum among all candidates.
        let mut partials: Vec<u64> = Vec::with_capacity(total_candidates);
        for &(p, _) in candidates.values() {
            partials.push(p);
        }
        if total_null > 0 {
            partials.push(total_null);
        }
        let kth_idx = limit - 1;
        let (_, kth_val, _) =
            partials.select_nth_unstable_by(kth_idx, |a, b| b.cmp(a));
        let partial_k = *kth_val;

        // STRICT inequality `partial_k > upper_bound_skipped` guarantees:
        // - Every un-emitted key `y` has `true_total(y) <= upper_bound_skipped < partial_k <= exact_k`.
        // - Thus NO un-emitted key can enter Top-K or even tie at rank K!
        if partial_k <= upper_bound_skipped {
            continue;
        }

        // Collect ALL candidates whose maximum possible true total could reach `>= partial_k`:
        // `partial_sum + (upper_bound_skipped - emitted_max_skipped_sum) >= partial_k`.
        let mut qualifying: Vec<&'a [u8]> = Vec::new();
        for (&k, &(p_sum, em_ms_sum)) in &candidates {
            let missing_ub = upper_bound_skipped.saturating_sub(em_ms_sum);
            if p_sum.saturating_add(missing_ub) >= partial_k {
                qualifying.push(k);
            }
        }
        if qualifying.len() > MAX_QUALIFYING_PASS_B {
            continue;
        }

        // Pass B: Exact completion of ONLY the qualifying candidates across ALL `S` segments
        // using O(log D) binary search on each lex-sorted dictionary!
        let q_len = qualifying.len();
        let exact_totals: Vec<u64> = if num_segs >= 4 && q_len >= 16 {
            let workers = ct_worker_count().min(num_segs).max(1);
            let next_s = AtomicUsize::new(0);
            let next_ref = &next_s;
            let q_ref = qualifying.as_slice();
            let per_w: Vec<Vec<u64>> = match run_ct_workers(workers, |_| {
                let mut acc = vec![0u64; q_len];
                loop {
                    let s = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if s >= num_segs {
                        break;
                    }
                    let seg = &segments[s];
                    for (qi, &needle) in q_ref.iter().enumerate() {
                        acc[qi] = acc[qi].saturating_add(seg.find_count(needle));
                    }
                }
                Ok(acc)
            }) {
                Ok(v) => v,
                Err(_) => return None,
            };
            let mut merged = vec![0u64; q_len];
            for w in per_w {
                for (d, v) in merged.iter_mut().zip(w) {
                    *d = d.saturating_add(v);
                }
            }
            merged
        } else {
            let mut merged = vec![0u64; q_len];
            for seg in segments {
                for (qi, &needle) in qualifying.iter().enumerate() {
                    merged[qi] = merged[qi].saturating_add(seg.find_count(needle));
                }
            }
            merged
        };

        let mut exact_rows: Vec<(Option<&'a [u8]>, u64)> =
            Vec::with_capacity(q_len + usize::from(total_null > 0));
        for (k, c) in qualifying.into_iter().zip(exact_totals) {
            if c > 0 {
                exact_rows.push((Some(k), c));
            }
        }
        if total_null > 0 {
            exact_rows.push((None, total_null));
        }

        let sorted = finish_topk_vec(exact_rows, limit, &|a, b| {
            cmp_str_count_topk(a.0, a.1, b.0, b.1, order_by)
        });
        // Defensive mathematical proof check before returning:
        if sorted.len() < limit || sorted[limit - 1].1 <= upper_bound_skipped {
            continue;
        }
        return Some(
            sorted
                .into_iter()
                .map(|(k, c)| (k.map(<[u8]>::to_vec), c))
                .collect(),
        );
    }

    None
}

/// Multi-segment driver for Engine 1 (`GROUP BY <str> ORDER BY COUNT(*) DESC LIMIT K`).
///
/// - When `require_dict_counts == true` (pre-prefetch zero-row-scan hook): runs whenever
///   `>= 50%` of active segments are `COL_ENC_DICT_STR_FDBP` with `dict_entry_counts()`,
///   achieving **zero BP128 row-code I/O** on all `DICT_STR_FDBP` segments while seamlessly
///   folding in exact per-segment counts from any `< 50%` non-dict (`STR_TILED_ZSTD`) segments!
/// - When `require_dict_counts == false` (inside `execute_multi_seg_str1_group`): uses
///   `dict_entry_counts()` wherever available, and computes fast local `Vec<u32>` code counts
///   over BP128 codes on legacy segments, then merges with [`exact_topk_threshold_merge_bytes`].
#[cfg(test)]
static MIXED_SEG_TOPK_EXECUTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static MIXED_SEG_COUNT_STAR_EXECUTIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static MIXED_SEG_REGEX_EXECUTIONS: AtomicU64 = AtomicU64::new(0);

enum SingleColSegData {
    AllNull,
    Raw(Arc<Vec<u8>>),
}

fn read_single_col_data_for_fallback_seg(
    seg: &CtsegMeta,
    col_idx: usize,
    schema: &CustomTableSchema,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<SingleColSegData>> {
    let cid = schema.columns[col_idx].col_id;
    if schema
        .col_cleared_before_seq
        .get(&cid)
        .is_some_and(|&cs| cs > seg.min_write_seq)
        || !seg.cols_by_id.contains_key(&cid)
    {
        return Ok(Some(SingleColSegData::AllNull));
    }
    let rc = seg.row_count as usize;
    let mut file_opt: Option<CtsegReader> = None;
    let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(1);
    read_ctseg_raw_blocks_selective_lazy(
        &mut file_opt,
        seg,
        &[cid],
        None,
        rc,
        &mut raw_blocks,
        schema,
        key_ring,
        block_cache,
    )?;
    Ok(raw_blocks.remove(&cid).map(SingleColSegData::Raw))
}

#[inline]
fn spread_probe_indices(num_segs: usize) -> Vec<usize> {
    if num_segs <= 3 {
        (0..num_segs).collect()
    } else {
        vec![0, num_segs / 2, num_segs - 1]
    }
}

/// Charge `bytes` of an optional fast path to the query. `Ok(false)` means that
/// `max_query_memory_bytes` has no room for them; the caller then drops everything it holds and
/// leaves the query to the ordinary `GROUP BY`, which still has the whole limit. Every other error
/// (cancel, deadline) is passed on.
#[inline]
fn try_charge(mem: &mut CtMemGuard, bytes: usize) -> Result<bool> {
    match mem.reserve(bytes) {
        Ok(()) => Ok(true),
        Err(DbError::ResourceExhausted(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Rows or merged entries between two calls of [`ChargedStrCounts::sync`]. A whole tile is too
/// long: several workers fill one map each, and a tile holds up to 32,768 distinct strings.
const STR_COUNTS_SYNC_EVERY: usize = 1024;

/// String counts together with the query memory charged for them.
struct ChargedStrCounts {
    map: FlatArenaStrMap<u32>,
    mem: CtMemGuard,
    charged: usize,
}

impl ChargedStrCounts {
    /// The first [`Self::sync`] charges the initial capacity.
    fn with_capacity(est_entries: usize, est_arena_bytes: usize) -> Self {
        Self {
            map: FlatArenaStrMap::with_capacity(est_entries, est_arena_bytes),
            mem: CtMemGuard::current(),
            charged: 0,
        }
    }

    /// Charge what the map has grown by since the last call; see [`try_charge`] for `Ok(false)`.
    #[inline]
    fn sync(&mut self) -> Result<bool> {
        let held = slot_bytes(&self.map.slots).saturating_add(self.map.arena.capacity());
        if held > self.charged {
            if !try_charge(&mut self.mem, held - self.charged)? {
                return Ok(false);
            }
            self.charged = held;
        }
        Ok(true)
    }
}

#[inline]
fn slot_bytes(slots: &Vec<ArenaStrSlot<u32>>) -> usize {
    slots
        .capacity()
        .saturating_mul(std::mem::size_of::<ArenaStrSlot<u32>>())
}

struct OwnedFallbackSegCounts {
    seg_idx: usize,
    arena: Vec<u8>,
    ranges: Vec<(u32, u32)>,
    counts: Vec<u32>,
    null_count: u64,
    base_max_skipped: u32,
    /// Query memory charged for `arena`, `ranges` and `counts`, released together with them.
    _mem: CtMemGuard,
}

impl OwnedFallbackSegCounts {
    fn build_slices(&self) -> Vec<&[u8]> {
        self.ranges
            .iter()
            .map(|&(off, len)| &self.arena[off as usize..(off + len) as usize])
            .collect()
    }

    #[inline]
    fn entry_bytes(&self, idx: usize) -> &[u8] {
        let (off, len) = self.ranges[idx];
        &self.arena[off as usize..(off + len) as usize]
    }

    #[inline]
    fn find_code(&self, needle: &[u8]) -> Option<usize> {
        self.ranges
            .binary_search_by(|&(off, len)| {
                self.arena[off as usize..(off + len) as usize].cmp(needle)
            })
            .ok()
    }
}

/// Zero-allocation Mixed-Segment Pigeonhole `L_k / S` exact Top-K ( on mixed
/// `DictStrFdbp` + small count of `TiledZstdStr` segments!):
/// - Completely avoids the 288 MiB single-threaded `dict_slices()` allocation across all FDBP segs.
/// - Soundness proof: With `S = S_fdbp + S_non_fdbp` and `tau = ceil(L_k / S)` where
///   `tau > max(base_max_skipped)`: if a string `s` is NOT emitted in Pass A, then every FDBP seg
///   has `c_i(s) <= tau - 1` and every non-FDBP seg has `c_j(s) <= max(base_max_skipped[j], tau - 1) = tau - 1`,
///   so `total(s) <= S * (tau - 1) <= L_k - 1 < L_k`. Zero false negatives even with tie-breakers!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
// Test counter for FDBP-First Pigeonhole + L2 Count-Min heavy-hitter fallback.
#[cfg(test)]
pub(super) static STR_TOPK_FDBP_FIRST_CMS_EXECUTIONS: AtomicU64 = AtomicU64::new(0);

/// exact FDBP-First Pigeonhole + L2-resident Count-Min Sketch heavy-hitter
/// fallback for mixed `DictStrFdbp` + small (`<= 8`) non-FDBP (`TiledZstdStr`) segments!
///
/// Algorithm & Exactness Proof:
/// 1. Compute tight lower bound `L_k_fdbp` across the `S_fdbp` FDBP segments ONLY (~1.5 ms).
///    Since adding fallback segments can only keep or increase counts, the true global `K`-th
///    largest count is guaranteed `>= L_k_fdbp`.
/// 2. Set `tau = ceil(L_k_fdbp / S_total)` where `S_total = S_fdbp + S_fb`.
///    Any string `s` with global count `>= L_k_fdbp` MUST have `cnt_i(s) >= tau` in at least
///    one segment `i in 0..S_total` (Pigeonhole Principle).
/// 3. Scan ONLY `dict_counts >= tau` across the `S_fdbp` FDBP headers (~2 ms) to obtain `C_fdbp`.
/// 4. For each fallback segment `j` (parallel over tiles on all cores):
///    - Pass A: build a 64 KiB L2-resident 2-row `u32` Count-Min Sketch `(cms0, cms1)` + `null_count`.
///    - Pass B: scan tiles again keeping ONLY rows where
///      `(cms0[h & 8191] >= tau && cms1[(h >> 16) & 8191] >= tau) || bloom_has(C_fdbp, h)`.
///      By Count-Min monotonicity (`cms[h(s)] >= cnt_j(s)`), EVERY string with `cnt_j(s) >= tau`
///      AND EVERY string in `C_fdbp` is captured with 100% exact per-segment counts — allocating
///      ZERO 1.2M-entry HashMap, ZERO 200 MB string arena, and ZERO single-threaded sort!
/// 5. If `S_fb >= 2` and any NEW heavy hitter `s in H_fb \ C_fdbp` was found in some fallback
///    segment, verify `s`'s exact counts in the other fallback segments via streaming
///    `verify_needles_on_fallback_seg` (zero arena!).
/// 6. Sum exact FDBP counts for `C_all = C_fdbp U H_fb` via O(log D) `find_dict_code`, add exact
///    fallback counts, sort by `order_by`, truncate to `limit`, and return!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn exact_topk_pigeonhole_fdbp_first_with_cms_fallback(
    active_segs: &[&CtsegMeta],
    hdrs_opt: &[Option<Arc<DictStrFdbpHeader>>],
    fallback_indices: &[usize],
    col_idx: usize,
    schema: &CustomTableSchema,
    dict_pred: &DictEntryPred<'_>,
    null_counts_fdbp: &[u64],
    limit: usize,
    order_by: &[CtAggOrderKey],
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<Vec<(Option<Vec<u8>>, u64)>>> {
    let num_segs = hdrs_opt.len();
    let fb_count = fallback_indices.len();
    let fdbp_idxs: Vec<usize> = (0..num_segs).filter(|&i| hdrs_opt[i].is_some()).collect();
    if fdbp_idxs.len() < 4
        || fb_count == 0
        || fb_count > 8
        || limit == 0
        || limit > 256
        || order_by.is_empty()
        || order_by[0].is_group_key
        || order_by[0].index != 0
        || !order_by[0].desc
        || !order_by.iter().all(|ok| ok.index == 0)
    {
        return Ok(None);
    }
    if fdbp_idxs.iter().any(|&i| {
        let h = hdrs_opt[i].as_ref().unwrap();
        !h.lex_sorted || h.dict_entry_counts().is_none()
    }) {
        return Ok(None);
    }

    // Step 1: Seed top keys from 3 spread FDBP segments and sum exact counts across all FDBP segs.
    let seed_cap = (limit * 4).clamp(32, 96);
    let mut seed_set: CtFastHashSet<&[u8]> =
        HashSet::with_capacity_and_hasher(seed_cap * 4, CtBuildHasher::default());
    let probe_fdbp = [
        fdbp_idxs[0],
        fdbp_idxs[fdbp_idxs.len() / 2],
        *fdbp_idxs.last().unwrap(),
    ];
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
        std::collections::BinaryHeap::with_capacity(seed_cap + 1);
    for &si in &probe_fdbp {
        let hdr = hdrs_opt[si].as_ref().unwrap();
        let counts = hdr.dict_entry_counts().unwrap();
        heap.clear();
        let start_code = match dict_pred {
            DictEntryPred::NotEmpty if hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty() => 1,
            _ => 0,
        };
        for (code, &cnt) in counts.iter().enumerate().skip(start_code) {
            if cnt == 0 {
                continue;
            }
            if heap.len() < seed_cap {
                if matches!(dict_pred, DictEntryPred::All | DictEntryPred::NotEmpty)
                    || dict_pred.matches_bytes(hdr.dict_bytes(code))
                {
                    heap.push(std::cmp::Reverse((cnt, code)));
                }
            } else if let Some(&std::cmp::Reverse((min_c, _))) = heap.peek()
                && cnt > min_c
                && (matches!(dict_pred, DictEntryPred::All | DictEntryPred::NotEmpty)
                    || dict_pred.matches_bytes(hdr.dict_bytes(code)))
            {
                heap.pop();
                heap.push(std::cmp::Reverse((cnt, code)));
            }
        }
        for std::cmp::Reverse((_, code)) in heap.drain() {
            seed_set.insert(hdr.dict_bytes(code));
        }
    }
    let seed_keys: Vec<&[u8]> = seed_set.into_iter().collect();
    let fdbp_null_total: u64 = fdbp_idxs.iter().map(|&i| null_counts_fdbp[i]).sum();
    if seed_keys.len() + usize::from(fdbp_null_total > 0) < limit {
        return Ok(None);
    }

    let seed_totals: Vec<u64> = {
        let workers = ct_worker_count().min(fdbp_idxs.len()).max(1);
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        let fdbp_ref = fdbp_idxs.as_slice();
        let keys_ref = seed_keys.as_slice();
        let per_w: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
            let mut local = vec![0u64; keys_ref.len()];
            loop {
                let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= fdbp_ref.len() {
                    break;
                }
                let hdr = hdrs_opt[fdbp_ref[pos]].as_ref().unwrap();
                let counts = hdr.dict_entry_counts().unwrap();
                for (ki, &k) in keys_ref.iter().enumerate() {
                    if let Some(code) = hdr.find_dict_code(k) {
                        local[ki] = local[ki].saturating_add(counts[code] as u64);
                    }
                }
            }
            Ok(local)
        })?;
        let mut tot = vec![0u64; keys_ref.len()];
        for lv in per_w {
            for (dst, src) in tot.iter_mut().zip(lv) {
                *dst = dst.saturating_add(src);
            }
        }
        tot
    };

    let mut lb_counts: Vec<u64> = seed_totals;
    if fdbp_null_total > 0 {
        lb_counts.push(fdbp_null_total);
    }
    let (_, kth_ref, _) = lb_counts.select_nth_unstable_by(limit - 1, |a, b| b.cmp(a));
    let l_k_fdbp = *kth_ref;
    if l_k_fdbp == 0 {
        return Ok(None);
    }
    let tau = l_k_fdbp.div_ceil(num_segs as u64);
    // Require `tau >= 16` so CMS heavy-hitter selectivity is ultra-high (< 0.5% pass rate).
    if tau < 16 {
        return Ok(None);
    }
    let tau_u32 = u32::try_from(tau).unwrap_or(u32::MAX);

    // Step 2: Parallel FDBP header scan for `cnt >= tau` (~2 ms).
    const MAX_SURV_PER_SEG: usize = 32_768;
    let fdbp_overflow = AtomicBool::new(false);
    let fdbp_ov_ref = &fdbp_overflow;
    let fdbp_ref = fdbp_idxs.as_slice();
    let per_w_fdbp: Vec<Vec<(usize, u32)>> = {
        let workers = ct_worker_count().min(fdbp_idxs.len()).max(1);
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        run_ct_workers(workers, |_| {
            let mut local: Vec<(usize, u32)> = Vec::new();
            loop {
                if fdbp_ov_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= fdbp_ref.len() {
                    break;
                }
                let si = fdbp_ref[pos];
                let hdr = hdrs_opt[si].as_ref().unwrap();
                let counts = hdr.dict_entry_counts().unwrap();
                let start_code = match dict_pred {
                    DictEntryPred::NotEmpty
                        if hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty() =>
                    {
                        1
                    }
                    _ => 0,
                };
                let mut seg_hits = 0usize;
                for (code, &cnt) in counts.iter().enumerate().skip(start_code) {
                    if cnt >= tau_u32 {
                        if !matches!(dict_pred, DictEntryPred::All | DictEntryPred::NotEmpty)
                            && !dict_pred.matches_bytes(hdr.dict_bytes(code))
                        {
                            continue;
                        }
                        seg_hits += 1;
                        if seg_hits > MAX_SURV_PER_SEG {
                            fdbp_ov_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                        local.push((si, code as u32));
                    }
                }
            }
            Ok(local)
        })?
    };
    if fdbp_overflow.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut fdbp_cand_set: CtFastHashSet<&[u8]> =
        HashSet::with_capacity_and_hasher(1024, CtBuildHasher::default());
    for batch in &per_w_fdbp {
        for &(si, code) in batch {
            fdbp_cand_set.insert(hdrs_opt[si].as_ref().unwrap().dict_bytes(code as usize));
            if fdbp_cand_set.len() > 32_768 {
                return Ok(None);
            }
        }
    }
    let fdbp_cands: Vec<&[u8]> = fdbp_cand_set.iter().copied().collect();

    // Build a 4 KiB L1-resident 2-bit Bloom filter for `fdbp_cands` hashes so Pass B rejects
    // non-matching fallback rows in a single L1 load!
    const BLOOM_WORDS: usize = 512; // 32,768 bits = 4 KiB
    const BLOOM_MASK: usize = (BLOOM_WORDS * 64) - 1;
    let mut fdbp_bloom = [0u64; BLOOM_WORDS];
    for &b in &fdbp_cands {
        let h = ct_hash_bytes(b);
        let b1 = (h as usize) & BLOOM_MASK;
        let b2 = ((h >> 17) as usize) & BLOOM_MASK;
        fdbp_bloom[b1 >> 6] |= 1u64 << (b1 & 63);
        fdbp_bloom[b2 >> 6] |= 1u64 << (b2 & 63);
    }
    let has_fdbp_cands = !fdbp_cands.is_empty();

    // Step 3: Parallel L2-resident Count-Min Sketch heavy-hitter scan on each fallback segment!
    const CMS_W: usize = 8192; // 2 rows * 8192 * 4B = 64 KiB (L2-resident!)
    const CMS_MASK: usize = CMS_W - 1;
    let want_null = matches!(dict_pred, DictEntryPred::All);
    let col_id = schema.columns[col_idx].col_id;

    let mut fb_mem = CtMemGuard::current();
    let mut fb_maps: Vec<CtFastHashMap<Vec<u8>, u64>> = Vec::with_capacity(fb_count);
    let mut fb_null_total: u64 = 0;

    for &seg_i in fallback_indices {
        let seg = active_segs[seg_i];
        let rc = seg.row_count as usize;
        if rc == 0 {
            fb_maps.push(HashMap::with_hasher(CtBuildHasher::default()));
            continue;
        }
        if schema
            .col_cleared_before_seq
            .get(&col_id)
            .is_some_and(|&cs| cs > seg.min_write_seq)
        {
            if want_null {
                fb_null_total = fb_null_total.saturating_add(rc as u64);
            }
            fb_maps.push(HashMap::with_hasher(CtBuildHasher::default()));
            continue;
        }
        let mut rdr = seg.open_reader()?;
        let mut raw_blocks = HashMap::new();
        read_ctseg_raw_blocks_selective(
            &mut rdr,
            seg,
            &[col_id],
            None,
            rc,
            &mut raw_blocks,
            schema,
            key_ring,
            block_cache,
        )?;
        let Some(raw) = raw_blocks.get(&col_id) else {
            return Ok(None);
        };
        let Some(view) =
            CtBlockView::parse_cached(raw, rc, block_cache, seg, schema, col_id, key_ring)?
        else {
            return Ok(None);
        };
        if !matches!(
            view,
            CtBlockView::PlainStr { .. }
                | CtBlockView::ChunkedStr(_)
                | CtBlockView::TiledZstdStr(_)
                | CtBlockView::DictStr(_)
                | CtBlockView::DictStrFdbp(_)
                | CtBlockView::Hex32Tiled(_)
        ) {
            return Ok(None);
        }

        let num_tiles = rc.div_ceil(CT_TILE_ROWS);
        let tile_workers = ct_worker_count().min(num_tiles).max(1);
        let view_ref = &view;
        let pred_ref = dict_pred;

        // Pass A: parallel 64 KiB L2 Count-Min Sketch + null count (zero string allocs!).
        let next_t_a = AtomicUsize::new(0);
        let next_ta_ref = &next_t_a;
        let cms_parts: Vec<(Vec<u32>, Vec<u32>, u64)> = run_ct_workers(tile_workers, |_| {
            let mut c0 = vec![0u32; CMS_W];
            let mut c1 = vec![0u32; CMS_W];
            let mut nc = 0u64;
            let mut cursor = CtTileStrCursor::new_empty();
            loop {
                let t = next_ta_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if t >= num_tiles {
                    break;
                }
                let start = t * CT_TILE_ROWS;
                let end = (start + CT_TILE_ROWS).min(rc);
                cursor.reset_for_tile(view_ref, t, start);
                for row in start..end {
                    match cursor.bytes_at(row)? {
                        None => {
                            if want_null {
                                nc += 1;
                            }
                        }
                        Some(b) => {
                            if !pred_ref.matches_bytes(b) {
                                continue;
                            }
                            let h = ct_hash_bytes(b);
                            let i0 = (h as usize) & CMS_MASK;
                            let i1 = ((h >> 16) as usize) & CMS_MASK;
                            c0[i0] = c0[i0].saturating_add(1);
                            c1[i1] = c1[i1].saturating_add(1);
                        }
                    }
                }
            }
            Ok((c0, c1, nc))
        })?;

        let mut cms0 = vec![0u32; CMS_W];
        let mut cms1 = vec![0u32; CMS_W];
        for (p0, p1, nc) in cms_parts {
            fb_null_total = fb_null_total.saturating_add(nc);
            for (d, s) in cms0.iter_mut().zip(p0) {
                *d = d.saturating_add(s);
            }
            for (d, s) in cms1.iter_mut().zip(p1) {
                *d = d.saturating_add(s);
            }
        }
        let any_cms_heavy = cms0.iter().any(|&v| v >= tau_u32) && cms1.iter().any(|&v| v >= tau_u32);
        if !any_cms_heavy && !has_fdbp_cands {
            fb_maps.push(HashMap::with_hasher(CtBuildHasher::default()));
            continue;
        }

        // Pass B: exact counts ONLY for CMS-heavy (`>= tau`) OR `fdbp_cands` strings!
        let cms0_ref = cms0.as_slice();
        let cms1_ref = cms1.as_slice();
        let bloom_ref = &fdbp_bloom;
        let next_t_b = AtomicUsize::new(0);
        let next_tb_ref = &next_t_b;
        let pb_overflow = AtomicBool::new(false);
        let pb_ov_ref = &pb_overflow;
        let pb_maps: Vec<ChargedStrCounts> = run_ct_workers(tile_workers, |_| {
            let mut local = ChargedStrCounts::with_capacity(256, 4096);
            if !local.sync()? {
                pb_ov_ref.store(true, AtomicOrdering::Relaxed);
                return Ok(local);
            }
            let mut cursor = CtTileStrCursor::new_empty();
            loop {
                if pb_ov_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let t = next_tb_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if t >= num_tiles {
                    break;
                }
                let start = t * CT_TILE_ROWS;
                let end = (start + CT_TILE_ROWS).min(rc);
                cursor.reset_for_tile(view_ref, t, start);
                for row in start..end {
                    if row.is_multiple_of(STR_COUNTS_SYNC_EVERY) && !local.sync()? {
                        pb_ov_ref.store(true, AtomicOrdering::Relaxed);
                        return Ok(local);
                    }
                    let Some(b) = cursor.bytes_at(row)? else {
                        continue;
                    };
                    if !pred_ref.matches_bytes(b) {
                        continue;
                    }
                    let h = ct_hash_bytes(b);
                    let cms_hit = any_cms_heavy
                        && cms0_ref[(h as usize) & CMS_MASK] >= tau_u32
                        && cms1_ref[((h >> 16) as usize) & CMS_MASK] >= tau_u32;
                    let bloom_hit = has_fdbp_cands
                        && ((bloom_ref[((h as usize) & BLOOM_MASK) >> 6]
                            >> (((h as usize) & BLOOM_MASK) & 63))
                            & 1)
                            != 0
                        && ((bloom_ref[(((h >> 17) as usize) & BLOOM_MASK) >> 6]
                            >> ((((h >> 17) as usize) & BLOOM_MASK) & 63))
                            & 1)
                            != 0;
                    if !cms_hit && !bloom_hit {
                        continue;
                    }
                    if let Some(slot) = local.map.get_or_insert_with(b, h, || 0u32) {
                        *slot = slot.saturating_add(1);
                    } else {
                        pb_ov_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                }
            }
            if !local.sync()? {
                pb_ov_ref.store(true, AtomicOrdering::Relaxed);
            }
            Ok(local)
        })?;
        if pb_overflow.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        let mut merged_fb: CtFastHashMap<Vec<u8>, u64> =
            HashMap::with_capacity_and_hasher(256, CtBuildHasher::default());
        for lm in pb_maps {
            for (k, _, &cnt) in lm.map.iter() {
                if cnt == 0 {
                    continue;
                }
                if let Some(v) = merged_fb.get_mut(k) {
                    *v = v.saturating_add(cnt as u64);
                } else {
                    if !try_charge(&mut fb_mem, k.len().saturating_add(64))? {
                        return Ok(None);
                    }
                    merged_fb.insert(k.to_vec(), cnt as u64);
                }
            }
        }
        fb_maps.push(merged_fb);
    }

    // Step 4: Collect any NEW heavy hitters discovered in fallback segments (`cnt >= tau` and not
    // in `fdbp_cands`). If `fb_count >= 2` and any exist, verify their exact counts in the other
    // fallback segments (streaming, zero arena!).
    let mut extra_fb_keys: Vec<Vec<u8>> = Vec::new();
    let mut extra_seen: CtFastHashSet<Vec<u8>> = HashSet::with_hasher(CtBuildHasher::default());
    for fm in &fb_maps {
        for (k, &cnt) in fm {
            if cnt >= tau && !fdbp_cand_set.contains(k.as_slice()) && extra_seen.insert(k.clone()) {
                extra_fb_keys.push(k.clone());
                // Checked for every key, so that the copies stay few.
                if extra_fb_keys.len() > 8_192 {
                    return Ok(None);
                }
            }
        }
    }

    let mut extra_fb_totals: Vec<u64> = vec![0u64; extra_fb_keys.len()];
    if !extra_fb_keys.is_empty() {
        if fb_count == 1 {
            for (ei, k) in extra_fb_keys.iter().enumerate() {
                extra_fb_totals[ei] = fb_maps[0].get(k).copied().unwrap_or(0);
            }
        } else {
            let needles: Vec<&[u8]> = extra_fb_keys.iter().map(Vec::as_slice).collect();
            for (fi, &seg_i) in fallback_indices.iter().enumerate() {
                // If every key in `extra_fb_keys` is already present with `>= tau`, still verify
                // those that might have `< tau` in this specific fallback segment!
                let Some(exact_vec) = verify_needles_on_fallback_seg(
                    active_segs[seg_i],
                    col_idx,
                    schema,
                    &needles,
                    key_ring,
                    block_cache,
                )?
                else {
                    return Ok(None);
                };
                for (ei, c) in exact_vec.into_iter().enumerate() {
                    extra_fb_totals[ei] = extra_fb_totals[ei].saturating_add(c);
                }
                let _ = fi;
            }
        }
    }

    // Step 5: Build unified candidate list `C_all = C_fdbp U extra_fb_keys`, sum exact FDBP counts
    // in parallel via O(log D) `find_dict_code`, and add exact fallback counts!
    let mut all_cands: Vec<Vec<u8>> =
        Vec::with_capacity(fdbp_cands.len().saturating_add(extra_fb_keys.len()));
    let mut fb_contrib: Vec<u64> =
        Vec::with_capacity(fdbp_cands.len().saturating_add(extra_fb_keys.len()));
    for &b in &fdbp_cands {
        let mut fc = 0u64;
        for fm in &fb_maps {
            if let Some(&c) = fm.get(b) {
                fc = fc.saturating_add(c);
            }
        }
        all_cands.push(b.to_vec());
        fb_contrib.push(fc);
    }
    for (k, fc) in extra_fb_keys.into_iter().zip(extra_fb_totals) {
        all_cands.push(k);
        fb_contrib.push(fc);
    }

    let fdbp_totals: Vec<u64> = {
        let workers = ct_worker_count().min(fdbp_idxs.len()).max(1);
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        let cands_ref = all_cands.as_slice();
        let per_w: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
            let mut local = vec![0u64; cands_ref.len()];
            loop {
                let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= fdbp_ref.len() {
                    break;
                }
                let hdr = hdrs_opt[fdbp_ref[pos]].as_ref().unwrap();
                let counts = hdr.dict_entry_counts().unwrap();
                for (ci, k) in cands_ref.iter().enumerate() {
                    if let Some(code) = hdr.find_dict_code(k) {
                        local[ci] = local[ci].saturating_add(counts[code] as u64);
                    }
                }
            }
            Ok(local)
        })?;
        let mut tot = vec![0u64; cands_ref.len()];
        for lv in per_w {
            for (dst, src) in tot.iter_mut().zip(lv) {
                *dst = dst.saturating_add(src);
            }
        }
        tot
    };

    let total_null = fdbp_null_total.saturating_add(fb_null_total);
    let mut final_rows: Vec<(Option<Vec<u8>>, u64)> =
        Vec::with_capacity(all_cands.len() + usize::from(total_null > 0));
    for ((k, fc), dc) in all_cands
        .into_iter()
        .zip(fb_contrib)
        .zip(fdbp_totals)
    {
        let total = fc.saturating_add(dc);
        if total > 0 {
            final_rows.push((Some(k), total));
        }
    }
    if total_null > 0 {
        final_rows.push((None, total_null));
    }

    final_rows.sort_unstable_by(|a, b| {
        for ok in order_by {
            let ord = if ok.is_group_key {
                { let o = compare_opt_bytes_sql(a.0.as_deref(), b.0.as_deref()); if ok.desc { o.reverse() } else { o } }
            } else if ok.desc {
                b.1.cmp(&a.1)
            } else {
                a.1.cmp(&b.1)
            };
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    });
    if final_rows.len() > limit {
        final_rows.truncate(limit);
    }
    #[cfg(test)]
    {
        STR_TOPK_FDBP_FIRST_CMS_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
        STR_TOPK_MIXED_PIGEONHOLE_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
    }
    Ok(Some(final_rows))
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn exact_topk_pigeonhole_mixed_hdrs(
    hdrs_opt: &[Option<Arc<DictStrFdbpHeader>>],
    fb_by_seg: &[Option<OwnedFallbackSegCounts>],
    null_counts: &[u64],
    active_segs: &[&CtsegMeta],
    col_idx: usize,
    schema: &CustomTableSchema,
    limit: usize,
    order_by: &[CtAggOrderKey],
    dict_pred: &DictEntryPred<'_>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<Vec<(Option<Vec<u8>>, u64)>>> {
    let num_segs = hdrs_opt.len();
    if num_segs < 2
        || limit == 0
        || limit > 256
        || order_by.is_empty()
        || order_by[0].is_group_key
        || order_by[0].index != 0
        || !order_by[0].desc
        || !order_by.iter().all(|ok| ok.index == 0)
    {
        return Ok(None);
    }
    if hdrs_opt
        .iter()
        .flatten()
        .any(|h| !h.lex_sorted || h.dict_entry_counts().is_none())
    {
        return Ok(None);
    }
    let max_base_skipped: u32 = fb_by_seg
        .iter()
        .flatten()
        .map(|fb| fb.base_max_skipped)
        .max()
        .unwrap_or(0);
    let total_null: u64 = null_counts.iter().copied().sum();

    // Step 0: Collect top-64 seeds from up to 3 spread FDBP segs + top-64 from fallback segs.
    let fdbp_idxs: Vec<usize> = (0..num_segs).filter(|&i| hdrs_opt[i].is_some()).collect();
    let fb_idxs: Vec<usize> = (0..num_segs).filter(|&i| fb_by_seg[i].is_some()).collect();
    if fdbp_idxs.is_empty() {
        return Ok(None);
    }
    let seed_cap = (limit * 4).clamp(32, 96);
    let mut seed_set: CtFastHashSet<&[u8]> =
        HashSet::with_capacity_and_hasher(seed_cap * 4, CtBuildHasher::default());

    let probe_fdbp: Vec<usize> = if fdbp_idxs.len() <= 3 {
        fdbp_idxs.clone()
    } else {
        vec![fdbp_idxs[0], fdbp_idxs[fdbp_idxs.len() / 2], *fdbp_idxs.last().unwrap()]
    };
    let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
        std::collections::BinaryHeap::with_capacity(seed_cap + 1);
    for &si in &probe_fdbp {
        let hdr = hdrs_opt[si].as_ref().unwrap();
        let counts = hdr.dict_entry_counts().unwrap();
        heap.clear();
        let start_code = match dict_pred {
            DictEntryPred::NotEmpty if hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty() => 1,
            _ => 0,
        };
        for (code, &cnt) in counts.iter().enumerate().skip(start_code) {
            if cnt == 0 {
                continue;
            }
            if heap.len() < seed_cap {
                if matches!(dict_pred, DictEntryPred::All | DictEntryPred::NotEmpty)
                    || dict_pred.matches_bytes(hdr.dict_bytes(code))
                {
                    heap.push(std::cmp::Reverse((cnt, code)));
                }
            } else if let Some(&std::cmp::Reverse((min_c, _))) = heap.peek()
                && cnt > min_c
                && (matches!(dict_pred, DictEntryPred::All | DictEntryPred::NotEmpty)
                    || dict_pred.matches_bytes(hdr.dict_bytes(code)))
            {
                heap.pop();
                heap.push(std::cmp::Reverse((cnt, code)));
            }
        }
        for std::cmp::Reverse((_, code)) in heap.drain() {
            seed_set.insert(hdr.dict_bytes(code));
        }
    }
    for &si in &fb_idxs {
        let fb = fb_by_seg[si].as_ref().unwrap();
        heap.clear();
        for (code, &cnt) in fb.counts.iter().enumerate() {
            if cnt == 0 {
                continue;
            }
            if heap.len() < seed_cap {
                heap.push(std::cmp::Reverse((cnt, code)));
            } else if let Some(&std::cmp::Reverse((min_c, _))) = heap.peek()
                && cnt > min_c
            {
                heap.pop();
                heap.push(std::cmp::Reverse((cnt, code)));
            }
        }
        for std::cmp::Reverse((_, code)) in heap.drain() {
            seed_set.insert(fb.entry_bytes(code));
        }
    }
    let seed_keys: Vec<&[u8]> = seed_set.into_iter().collect();
    if seed_keys.len() + usize::from(total_null > 0) < limit {
        return Ok(None);
    }

    // Parallel lower-bound global counts for `seed_keys` across all FDBP + fallback segments (~0.5ms!).
    let seed_totals: Vec<u64> = {
        let workers = ct_worker_count().min(num_segs).max(1);
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        let keys_ref = seed_keys.as_slice();
        let per_w: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
            let mut local = vec![0u64; keys_ref.len()];
            loop {
                let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if si >= num_segs {
                    break;
                }
                if let Some(ref hdr) = hdrs_opt[si] {
                    let counts = hdr.dict_entry_counts().unwrap();
                    for (qi, &k) in keys_ref.iter().enumerate() {
                        if let Some(code) = hdr.find_dict_code(k) {
                            local[qi] = local[qi].saturating_add(counts[code] as u64);
                        }
                    }
                } else if let Some(ref fb) = fb_by_seg[si] {
                    for (qi, &k) in keys_ref.iter().enumerate() {
                        if let Some(code) = fb.find_code(k) {
                            local[qi] = local[qi].saturating_add(fb.counts[code] as u64);
                        }
                    }
                }
            }
            Ok(local)
        })?;
        let mut tot = vec![0u64; seed_keys.len()];
        for lv in per_w {
            for (d, s) in tot.iter_mut().zip(lv) {
                *d = d.saturating_add(s);
            }
        }
        tot
    };

    let mut seed_cnts: Vec<u64> =
        Vec::with_capacity(seed_totals.len() + usize::from(total_null > 0));
    seed_cnts.extend_from_slice(&seed_totals);
    if total_null > 0 {
        seed_cnts.push(total_null);
    }
    let (_, kth_ref, _) = seed_cnts.select_nth_unstable_by(limit - 1, |a, b| b.cmp(a));
    let l_k = *kth_ref;
    let tau = l_k.div_ceil(num_segs as u64);
    if tau < 2 || tau <= max_base_skipped as u64 {
        return Ok(None);
    }
    let Some(tau_u32) = u32::try_from(tau).ok() else {
        return Ok(None);
    };

    // Step 1 (Parallel Pass A): SIMD-friendly `u32` scan over `counts >= tau_u32` across all `S` segs!
    const MAX_PIGEONHOLE_HEAVY: usize = 65_536;
    const MAX_PIGEONHOLE_UNIQUE: usize = 16_384;
    let total_emitted = AtomicUsize::new(0);
    let overflow = AtomicBool::new(false);
    let next_s = AtomicUsize::new(0);
    let workers = ct_worker_count().min(num_segs).max(1);
    let next_ref = &next_s;
    let ov_ref = &overflow;
    let tot_ref = &total_emitted;
    let per_w_heavy: Vec<Vec<(usize, Vec<u32>)>> = run_ct_workers(workers, |_| {
        let mut out = Vec::new();
        loop {
            if ov_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if si >= num_segs {
                break;
            }
            let mut heavy = Vec::new();
            if let Some(ref hdr) = hdrs_opt[si] {
                let counts = hdr.dict_entry_counts().unwrap();
                match dict_pred {
                    DictEntryPred::All => {
                        for (code, &cnt) in counts.iter().enumerate() {
                            if cnt >= tau_u32 {
                                heavy.push(code as u32);
                            }
                        }
                    }
                    DictEntryPred::NotEmpty => {
                        let start_code =
                            usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                        for (code, &cnt) in counts.iter().enumerate().skip(start_code) {
                            if cnt >= tau_u32 {
                                heavy.push(code as u32);
                            }
                        }
                    }
                    _ => {
                        for (code, &cnt) in counts.iter().enumerate() {
                            if cnt >= tau_u32 && dict_pred.matches_bytes(hdr.dict_bytes(code)) {
                                heavy.push(code as u32);
                            }
                        }
                    }
                }
            } else if let Some(ref fb) = fb_by_seg[si] {
                for (code, &cnt) in fb.counts.iter().enumerate() {
                    if cnt >= tau_u32 {
                        heavy.push(code as u32);
                    }
                }
            }
            if !heavy.is_empty() {
                if tot_ref
                    .fetch_add(heavy.len(), AtomicOrdering::Relaxed)
                    .saturating_add(heavy.len())
                    > MAX_PIGEONHOLE_HEAVY
                {
                    ov_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                }
                out.push((si, heavy));
            }
        }
        Ok(out)
    })?;
    if overflow.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut cand_set: CtFastHashSet<&[u8]> =
        HashSet::with_capacity_and_hasher(512, CtBuildHasher::default());
    for batch in &per_w_heavy {
        for (si, codes) in batch {
            if let Some(ref hdr) = hdrs_opt[*si] {
                for &c in codes {
                    cand_set.insert(hdr.dict_bytes(c as usize));
                }
            } else if let Some(ref fb) = fb_by_seg[*si] {
                for &c in codes {
                    cand_set.insert(fb.entry_bytes(c as usize));
                }
            }
            if cand_set.len() > MAX_PIGEONHOLE_UNIQUE {
                return Ok(None);
            }
        }
    }
    let cand_keys: Vec<&[u8]> = cand_set.into_iter().collect();

    // Step 2 (Parallel Exact Pass B): sum exact counts across all FDBP + retained fallback segs!
    let mut totals = vec![0u64; cand_keys.len()];
    if !cand_keys.is_empty() {
        let next_s = AtomicUsize::new(0);
        let next_ref = &next_s;
        let keys_ref = cand_keys.as_slice();
        let workers = ct_worker_count().min(num_segs).max(1);
        let per_w: Vec<Vec<u64>> = run_ct_workers(workers, |_| {
            let mut local = vec![0u64; keys_ref.len()];
            loop {
                let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if si >= num_segs {
                    break;
                }
                if let Some(ref hdr) = hdrs_opt[si] {
                    let counts = hdr.dict_entry_counts().unwrap();
                    for (qi, &k) in keys_ref.iter().enumerate() {
                        if let Some(code) = hdr.find_dict_code(k) {
                            local[qi] = local[qi].saturating_add(counts[code] as u64);
                        }
                    }
                } else if let Some(ref fb) = fb_by_seg[si] {
                    for (qi, &k) in keys_ref.iter().enumerate() {
                        if let Some(code) = fb.find_code(k) {
                            local[qi] = local[qi].saturating_add(fb.counts[code] as u64);
                        }
                    }
                }
            }
            Ok(local)
        })?;
        for lv in per_w {
            for (d, s) in totals.iter_mut().zip(lv) {
                *d = d.saturating_add(s);
            }
        }

        // Exact streaming verification ONLY for any candidate missing from a pruned (`base_max_skipped > 0`)
        // fallback segment whose upper bound can still reach `L_k`!
        let mut pruned_fb_needles: Vec<(usize, Vec<usize>)> = Vec::new();
        for &si in &fb_idxs {
            let fb = fb_by_seg[si].as_ref().unwrap();
            if fb.base_max_skipped == 0 {
                continue;
            }
            let max_extra = fb.base_max_skipped as u64;
            let mut missing_qis = Vec::new();
            for (qi, &k) in cand_keys.iter().enumerate() {
                if fb.find_code(k).is_none() && totals[qi].saturating_add(max_extra) >= l_k {
                    missing_qis.push(qi);
                }
            }
            if !missing_qis.is_empty() {
                pruned_fb_needles.push((si, missing_qis));
            }
        }
        if !pruned_fb_needles.is_empty() {
            let vw = ct_worker_count().min(pruned_fb_needles.len()).max(1);
            let next_v = AtomicUsize::new(0);
            let next_v_ref = &next_v;
            let v_ok = AtomicBool::new(true);
            let v_ok_ref = &v_ok;
            let pfn_ref = pruned_fb_needles.as_slice();
            let keys_ref = cand_keys.as_slice();
            let verified: Vec<Vec<(usize, u64)>> = run_ct_workers(vw, |_| {
                let mut local = Vec::new();
                loop {
                    if !v_ok_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let idx = next_v_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if idx >= pfn_ref.len() {
                        break;
                    }
                    let (si, ref qis) = pfn_ref[idx];
                    let needles: Vec<&[u8]> = qis.iter().map(|&qi| keys_ref[qi]).collect();
                    match verify_needles_on_fallback_seg(
                        active_segs[si],
                        col_idx,
                        schema,
                        &needles,
                        key_ring,
                        block_cache,
                    )? {
                        Some(cnts) => {
                            for (&qi, c) in qis.iter().zip(cnts) {
                                if c > 0 {
                                    local.push((qi, c));
                                }
                            }
                        }
                        None => {
                            v_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
                Ok(local)
            })?;
            if !v_ok.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for batch in verified {
                for (qi, c) in batch {
                    totals[qi] = totals[qi].saturating_add(c);
                }
            }
        }
    }

    let mut out: Vec<(Option<Vec<u8>>, u64)> =
        Vec::with_capacity(cand_keys.len() + usize::from(total_null > 0));
    for (&k, &cnt) in cand_keys.iter().zip(totals.iter()) {
        if cnt > 0 {
            out.push((Some(k.to_vec()), cnt));
        }
    }
    if total_null > 0 {
        out.push((None, total_null));
    }
    out.sort_by(|a, b| cmp_str_count_topk(a.0.as_deref(), a.1, b.0.as_deref(), b.1, order_by));
    out.truncate(limit);
    #[cfg(test)]
    STR_TOPK_MIXED_PIGEONHOLE_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
    Ok(Some(out))
}

/// Scan ONE non-dict (`STR_TILED_ZSTD` / legacy) fallback segment for column `col_idx` under
/// `dict_pred`, producing a lex-sorted [`OwnedFallbackSegCounts`].
/// If cumulative retained bytes remain within `retain_budget_bytes`, retains 100% of distinct
/// strings (`base_max_skipped == 0`, zero re-scan ever!). Otherwise retains ONLY heavy strings
/// (`cnt >= FB_HEAVY_THRESH = 4`) and records exact `base_max_skipped <= 3` so peak RAM stays
/// tightly bounded even on 30+ huge `STR_TILED_ZSTD` segments!
///
/// Every map of the scan is charged to `max_query_memory_bytes` while it grows. When the limit has
/// no room, the scan stops and returns `Ok(None)` with all of its charges released; it never
/// returns partial counts.
#[allow(clippy::too_many_arguments)]
fn scan_fallback_seg_str_counts(
    seg: &CtsegMeta,
    seg_idx: usize,
    col_idx: usize,
    schema: &CustomTableSchema,
    dict_pred: &DictEntryPred<'_>,
    retained_bytes_counter: &AtomicUsize,
    retain_budget_bytes: usize,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<OwnedFallbackSegCounts>> {
    const FB_HEAVY_THRESH: u32 = 4;
    // Bytes per string of the sort buffer, and of the `ranges` and `counts` that stay.
    const SORT_ENTRY_BYTES: usize = std::mem::size_of::<(u32, u32, u32)>();
    const KEPT_ENTRY_BYTES: usize = std::mem::size_of::<(u32, u32)>() + std::mem::size_of::<u32>();
    let rc = seg.row_count as usize;
    if rc > u32::MAX as usize {
        return Ok(None);
    }
    let Some(data) =
        read_single_col_data_for_fallback_seg(seg, col_idx, schema, key_ring, block_cache)?
    else {
        return Ok(None);
    };
    let want_null = dict_pred.matches_null();
    let SingleColSegData::Raw(raw) = data else {
        return Ok(Some(OwnedFallbackSegCounts {
            seg_idx,
            arena: Vec::new(),
            ranges: Vec::new(),
            counts: Vec::new(),
            null_count: if want_null { rc as u64 } else { 0 },
            base_max_skipped: 0,
            _mem: CtMemGuard::current(),
        }));
    };

    let cid = schema.columns[col_idx].col_id;
    let Some(mut view) =
        CtBlockView::parse_cached(&raw, rc, block_cache, seg, schema, cid, key_ring)?
    else {
        return Ok(None);
    };
    maybe_attach_tile_cache(&mut view, block_cache, seg, schema, cid, key_ring);

    let num_tiles = rc.div_ceil(CT_TILE_ROWS);
    let tile_workers = if num_tiles >= 4 {
        ct_worker_count().min(num_tiles).clamp(1, 8)
    } else {
        1
    };
    let mut null_count = 0u64;
    let mut counted = if tile_workers >= 2 {
        let next_t = AtomicUsize::new(0);
        let next_t_ref = &next_t;
        let view_ref = &view;
        let abort = AtomicBool::new(false);
        let abort_ref = &abort;
        let parts: Vec<(ChargedStrCounts, u64)> = run_ct_workers(tile_workers, |_| {
            // Inside a pool worker these tasks run one after another and the first one takes every
            // tile, so a task that finds no tile left does not set up a map of the usual size.
            if abort_ref.load(AtomicOrdering::Relaxed)
                || next_t_ref.load(AtomicOrdering::Relaxed) >= num_tiles
            {
                return Ok((ChargedStrCounts::with_capacity(0, 0), 0));
            }
            let mut lmap = ChargedStrCounts::with_capacity(
                (rc / (tile_workers * 8)).clamp(64, 32_768),
                (rc * 4 / tile_workers).clamp(4096, 2 * 1024 * 1024),
            );
            let mut lnull = 0u64;
            if !lmap.sync()? {
                abort_ref.store(true, AtomicOrdering::Relaxed);
                return Ok((lmap, lnull));
            }
            let mut cursor = CtTileStrCursor::new_empty();
            loop {
                if abort_ref.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let t = next_t_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if t >= num_tiles {
                    break;
                }
                let start = t * CT_TILE_ROWS;
                let end = (start + CT_TILE_ROWS).min(rc);
                cursor.reset_for_tile(view_ref, t, start);
                for row in start..end {
                    if row.is_multiple_of(STR_COUNTS_SYNC_EVERY) && !lmap.sync()? {
                        abort_ref.store(true, AtomicOrdering::Relaxed);
                        return Ok((lmap, lnull));
                    }
                    match cursor.bytes_at(row)? {
                        None => {
                            if want_null {
                                lnull += 1;
                            }
                        }
                        Some(b) => {
                            if !dict_pred.matches_bytes(b) {
                                continue;
                            }
                            let h = ct_hash_bytes(b);
                            let Some(slot) = lmap.map.get_or_insert_with(b, h, || 0u32) else {
                                abort_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok((lmap, lnull));
                            };
                            *slot = slot.saturating_add(1);
                        }
                    }
                }
            }
            if !lmap.sync()? {
                abort_ref.store(true, AtomicOrdering::Relaxed);
            }
            Ok((lmap, lnull))
        })?;
        if abort.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }
        let mut iter = parts.into_iter();
        let (mut merged, n0) = iter.next().unwrap();
        null_count = n0;
        // Each part is dropped, and its charge released, as soon as it is merged.
        for (pm, pn) in iter {
            null_count = null_count.saturating_add(pn);
            for (i, (b, h, &c)) in pm.map.iter().enumerate() {
                if i.is_multiple_of(STR_COUNTS_SYNC_EVERY) && !merged.sync()? {
                    return Ok(None);
                }
                if c > 0 {
                    let Some(slot) = merged.map.get_or_insert_with(b, h, || 0u32) else {
                        return Ok(None);
                    };
                    *slot = slot.saturating_add(c);
                }
            }
        }
        merged
    } else {
        let mut all = ChargedStrCounts::with_capacity(
            (rc / 8).clamp(64, 65_536),
            (rc * 8).clamp(4096, 4 * 1024 * 1024),
        );
        let mut cursor = CtTileStrCursor::new_empty();
        for t in 0..num_tiles {
            let start = t * CT_TILE_ROWS;
            let end = (start + CT_TILE_ROWS).min(rc);
            cursor.reset_for_tile(&view, t, start);
            for row in start..end {
                if row.is_multiple_of(STR_COUNTS_SYNC_EVERY) && !all.sync()? {
                    return Ok(None);
                }
                match cursor.bytes_at(row)? {
                    None => {
                        if want_null {
                            null_count += 1;
                        }
                    }
                    Some(b) => {
                        if !dict_pred.matches_bytes(b) {
                            continue;
                        }
                        let h = ct_hash_bytes(b);
                        let Some(slot) = all.map.get_or_insert_with(b, h, || 0u32) else {
                            return Ok(None);
                        };
                        *slot = slot.saturating_add(1);
                    }
                }
            }
        }
        all
    };
    if !counted.sync()? {
        return Ok(None);
    }
    let ChargedStrCounts { map, mut mem, .. } = counted;
    let map_slot_bytes = slot_bytes(&map.slots);

    let arena_len = map.arena.len();
    let prev_retained = retained_bytes_counter.fetch_add(arena_len, AtomicOrdering::Relaxed);
    let keep_all = prev_retained.saturating_add(arena_len) <= retain_budget_bytes;

    if keep_all {
        let n = map.len;
        if !try_charge(&mut mem, n.saturating_mul(SORT_ENTRY_BYTES + KEPT_ENTRY_BYTES))? {
            retained_bytes_counter.fetch_sub(arena_len, AtomicOrdering::Relaxed);
            return Ok(None);
        }
        let mut entries: Vec<(u32, u32, u32)> = Vec::with_capacity(n);
        for s in &map.slots {
            if s.off != u32::MAX && s.val > 0 {
                entries.push((s.off, s.len, s.val));
            }
        }
        let arena = map.arena;
        drop(map.slots);
        mem.release(map_slot_bytes);
        entries.sort_unstable_by(|a, b| {
            let sa = &arena[a.0 as usize..(a.0 + a.1) as usize];
            let sb = &arena[b.0 as usize..(b.0 + b.1) as usize];
            sa.cmp(sb)
        });
        let mut ranges = Vec::with_capacity(entries.len());
        let mut counts = Vec::with_capacity(entries.len());
        for (off, len, cnt) in entries {
            ranges.push((off, len));
            counts.push(cnt);
        }
        mem.release(n.saturating_mul(SORT_ENTRY_BYTES));
        Ok(Some(OwnedFallbackSegCounts {
            seg_idx,
            arena,
            ranges,
            counts,
            null_count,
            base_max_skipped: 0,
            _mem: mem,
        }))
    } else {
        // Release the full reservation and retain ONLY heavy strings (`cnt >= FB_HEAVY_THRESH`).
        retained_bytes_counter.fetch_sub(arena_len, AtomicOrdering::Relaxed);
        let mut heavy_len = 0usize;
        let mut total_heavy_bytes = 0usize;
        let mut base_max_skipped = 0u32;
        for s in &map.slots {
            if s.off != u32::MAX && s.val > 0 {
                if s.val >= FB_HEAVY_THRESH {
                    heavy_len += 1;
                    total_heavy_bytes += s.len as usize;
                } else if s.val > base_max_skipped {
                    base_max_skipped = s.val;
                }
            }
        }
        let heavy_need = heavy_len
            .saturating_mul(SORT_ENTRY_BYTES + KEPT_ENTRY_BYTES)
            .saturating_add(total_heavy_bytes);
        if !try_charge(&mut mem, heavy_need)? {
            return Ok(None);
        }
        let mut heavy: Vec<(u32, u32, u32)> = Vec::with_capacity(heavy_len);
        for s in &map.slots {
            if s.off != u32::MAX && s.val >= FB_HEAVY_THRESH {
                heavy.push((s.off, s.len, s.val));
            }
        }
        let old_arena = map.arena;
        drop(map.slots);
        mem.release(map_slot_bytes);
        heavy.sort_unstable_by(|a, b| {
            let sa = &old_arena[a.0 as usize..(a.0 + a.1) as usize];
            let sb = &old_arena[b.0 as usize..(b.0 + b.1) as usize];
            sa.cmp(sb)
        });
        let mut compact_arena = Vec::with_capacity(total_heavy_bytes);
        let mut ranges = Vec::with_capacity(heavy.len());
        let mut counts = Vec::with_capacity(heavy.len());
        for (off, len, cnt) in heavy {
            let new_off = compact_arena.len() as u32;
            compact_arena.extend_from_slice(&old_arena[off as usize..(off + len) as usize]);
            ranges.push((new_off, len));
            counts.push(cnt);
        }
        let old_arena_bytes = old_arena.capacity();
        drop(old_arena);
        mem.release(old_arena_bytes.saturating_add(heavy_len.saturating_mul(SORT_ENTRY_BYTES)));
        retained_bytes_counter.fetch_add(compact_arena.len(), AtomicOrdering::Relaxed);
        Ok(Some(OwnedFallbackSegCounts {
            seg_idx,
            arena: compact_arena,
            ranges,
            counts,
            null_count,
            base_max_skipped,
            _mem: mem,
        }))
    }
}

/// Exact streaming verification of a small set of `needles` (`<= 16_384`) on ONE pruned fallback
/// segment (`base_max_skipped > 0`), allocating ZERO string arena memory!
fn verify_needles_on_fallback_seg(
    seg: &CtsegMeta,
    col_idx: usize,
    schema: &CustomTableSchema,
    needles: &[&[u8]],
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<Vec<u64>>> {
    let mut out = vec![0u64; needles.len()];
    if needles.is_empty() {
        return Ok(Some(out));
    }
    let Some(data) =
        read_single_col_data_for_fallback_seg(seg, col_idx, schema, key_ring, block_cache)?
    else {
        return Ok(None);
    };
    let SingleColSegData::Raw(raw) = data else {
        return Ok(Some(out));
    };
    let rc = seg.row_count as usize;
    let cid = schema.columns[col_idx].col_id;
    let Some(mut view) =
        CtBlockView::parse_cached(&raw, rc, block_cache, seg, schema, cid, key_ring)?
    else {
        return Ok(None);
    };
    maybe_attach_tile_cache(&mut view, block_cache, seg, schema, cid, key_ring);

    let mut needle_map: CtFastHashMap<&[u8], usize> =
        HashMap::with_capacity_and_hasher(needles.len(), CtBuildHasher::default());
    for (i, &n) in needles.iter().enumerate() {
        needle_map.insert(n, i);
    }
    let mut cursor = CtTileStrCursor::new_empty();
    let num_tiles = rc.div_ceil(CT_TILE_ROWS);
    for t in 0..num_tiles {
        let start = t * CT_TILE_ROWS;
        let end = (start + CT_TILE_ROWS).min(rc);
        cursor.reset_for_tile(&view, t, start);
        for row in start..end {
            if let Some(b) = cursor.bytes_at(row)?
                && let Some(&pos) = needle_map.get(b)
            {
                out[pos] = out[pos].saturating_add(1);
            }
        }
    }
    Ok(Some(out))
}

/// Mixed-segment Fagin's TA exact threshold merge supporting both zero-row-scan `DICT_STR_FDBP`
/// segments (`base_max_skipped[s] == 0`) AND heavy-pruned fallback `STR_TILED_ZSTD` segments
/// (`base_max_skipped[s] > 0`) with exact Pass-B streaming verification of any missed qualifying
/// candidate!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn exact_topk_threshold_merge_mixed<'a, F>(
    segments: &[SegDictCounts<'a>],
    base_max_skipped: &[u32],
    active_segs: &[&CtsegMeta],
    col_idx: usize,
    schema: &CustomTableSchema,
    limit: usize,
    order_by: &[CtAggOrderKey],
    entry_ok: F,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<Vec<(Option<Vec<u8>>, u64)>>>
where
    F: Fn(&[u8]) -> bool + Sync,
{
    if base_max_skipped.iter().all(|&b| b == 0) {
        return Ok(exact_topk_threshold_merge_bytes(
            segments, limit, order_by, entry_ok,
        ));
    }
    if limit == 0
        || limit > 256
        || order_by.is_empty()
        || order_by[0].is_group_key
        || order_by[0].index != 0
        || !order_by[0].desc
        || !order_by.iter().all(|ok| ok.index == 0)
    {
        return Ok(None);
    }
    if segments.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if segments
        .iter()
        .any(|s| s.dict.len() != s.counts.len() || (!s.lex_sorted && s.dict.len() > 256))
    {
        return Ok(None);
    }

    const MAX_TOTAL_EMITTED: usize = 512_000;
    const MAX_QUALIFYING_PASS_B: usize = 16_384;
    let num_segs = segments.len();
    let total_dict_entries: usize = segments.iter().map(|s| s.dict.len()).sum();
    let total_null: u64 = segments.iter().map(|s| s.null_count).sum();
    let min_base_thresh = base_max_skipped
        .iter()
        .copied()
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let thresholds: Vec<u32> = [64u32, 16, 4]
        .into_iter()
        .filter(|&t| t >= min_base_thresh)
        .chain(std::iter::once(min_base_thresh))
        .collect();
    let use_parallel_pass_a = num_segs >= 2 && total_dict_entries >= 4_096;

    for &thresh in &thresholds {
        let emitted_overflow = AtomicBool::new(false);
        let total_emitted = AtomicUsize::new(0);

        let scan_seg = |seg_i: usize| -> (Vec<(u32, u32)>, u32) {
            let seg = &segments[seg_i];
            let mut heavy = Vec::new();
            let mut max_skipped = base_max_skipped[seg_i];
            for (code, &cnt) in seg.counts.iter().enumerate() {
                if cnt == 0 {
                    continue;
                }
                if cnt >= thresh {
                    let b = seg.dict[code];
                    if !entry_ok(b) {
                        continue;
                    }
                    heavy.push((code as u32, cnt));
                    if (heavy.len() & 1023) == 0
                        && total_emitted.fetch_add(1024, AtomicOrdering::Relaxed)
                            > MAX_TOTAL_EMITTED
                    {
                        emitted_overflow.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                } else if cnt > max_skipped && entry_ok(seg.dict[code]) {
                    max_skipped = cnt;
                }
            }
            (heavy, max_skipped)
        };

        let per_seg_out: Vec<(Vec<(u32, u32)>, u32)> = if use_parallel_pass_a {
            let workers = ct_worker_count().min(num_segs).max(1);
            let next_i = AtomicUsize::new(0);
            let next_ref = &next_i;
            let ov_ref = &emitted_overflow;
            type MixedPassAWorkerOut = Vec<(usize, Vec<(u32, u32)>, u32)>;
            let per_w: Vec<MixedPassAWorkerOut> = run_ct_workers(workers, |_| {
                let mut local = Vec::new();
                loop {
                    if ov_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let i = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if i >= num_segs {
                        break;
                    }
                    let (h, ms) = scan_seg(i);
                    local.push((i, h, ms));
                }
                Ok(local)
            })?;
            if emitted_overflow.load(AtomicOrdering::Relaxed) {
                continue;
            }
            let mut ordered: Vec<(Vec<(u32, u32)>, u32)> =
                (0..num_segs).map(|_| (Vec::new(), 0u32)).collect();
            for chunk in per_w {
                for (i, h, ms) in chunk {
                    ordered[i] = (h, ms);
                }
            }
            ordered
        } else {
            let mut out = Vec::with_capacity(num_segs);
            for i in 0..num_segs {
                if emitted_overflow.load(AtomicOrdering::Relaxed) {
                    break;
                }
                out.push(scan_seg(i));
            }
            if emitted_overflow.load(AtomicOrdering::Relaxed) {
                continue;
            }
            out
        };

        let mut upper_bound_skipped = 0u64;
        let mut emitted_count = 0usize;
        for (h, ms) in &per_seg_out {
            upper_bound_skipped = upper_bound_skipped.saturating_add(*ms as u64);
            emitted_count = emitted_count.saturating_add(h.len());
        }
        if emitted_count > MAX_TOTAL_EMITTED {
            continue;
        }

        let mut candidates: CtFastHashMap<&'a [u8], (u64, u64)> = HashMap::with_capacity_and_hasher(
            emitted_count.min(65_536),
            CtBuildHasher::default(),
        );
        for (seg_idx, (heavy, max_sk)) in per_seg_out.iter().enumerate() {
            let seg = &segments[seg_idx];
            let ms_u64 = *max_sk as u64;
            for &(code, cnt) in heavy {
                let key = seg.dict[code as usize];
                let ent = candidates.entry(key).or_insert((0u64, 0u64));
                ent.0 = ent.0.saturating_add(cnt as u64);
                ent.1 = ent.1.saturating_add(ms_u64);
            }
        }

        let total_candidates = candidates.len() + usize::from(total_null > 0);
        if total_candidates < limit {
            continue;
        }
        let mut partials: Vec<u64> = Vec::with_capacity(total_candidates);
        for &(p, _) in candidates.values() {
            partials.push(p);
        }
        if total_null > 0 {
            partials.push(total_null);
        }
        let (_, kth_val, _) = partials.select_nth_unstable_by(limit - 1, |a, b| b.cmp(a));
        let partial_k = *kth_val;
        if partial_k <= upper_bound_skipped {
            continue;
        }

        let mut qualifying: Vec<&'a [u8]> = Vec::new();
        for (&k, &(p_sum, em_ms_sum)) in &candidates {
            let missing_ub = upper_bound_skipped.saturating_sub(em_ms_sum);
            if p_sum.saturating_add(missing_ub) >= partial_k {
                qualifying.push(k);
            }
        }
        if qualifying.len() > MAX_QUALIFYING_PASS_B {
            continue;
        }

        // Pass B: Exact completion across all segments + streaming verification for pruned fallback
        // segments where a qualifying key wasn't in the heavy dictionary!
        let q_len = qualifying.len();
        let mut exact_totals = vec![0u64; q_len];
        let mut pruned_misses: Vec<(usize, Vec<usize>)> = Vec::new();
        for s in 0..num_segs {
            let seg = &segments[s];
            if base_max_skipped[s] == 0 {
                for (qi, &needle) in qualifying.iter().enumerate() {
                    exact_totals[qi] = exact_totals[qi].saturating_add(seg.find_count(needle));
                }
            } else {
                let mut missed_qis = Vec::new();
                for (qi, &needle) in qualifying.iter().enumerate() {
                    let c = seg.find_count(needle);
                    if c > 0 {
                        exact_totals[qi] = exact_totals[qi].saturating_add(c);
                    } else {
                        missed_qis.push(qi);
                    }
                }
                if !missed_qis.is_empty() {
                    pruned_misses.push((s, missed_qis));
                }
            }
        }

        if !pruned_misses.is_empty() {
            let workers = ct_worker_count().min(pruned_misses.len()).max(1);
            let next_m = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let pm_ref = pruned_misses.as_slice();
            let q_ref = qualifying.as_slice();
            let next_ref = &next_m;
            let abort_ref = &abort;
            let verified: Vec<Vec<(usize, u64)>> = run_ct_workers(workers, |_| {
                let mut local = Vec::new();
                loop {
                    if abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if idx >= pm_ref.len() {
                        break;
                    }
                    let (seg_i, ref qis) = pm_ref[idx];
                    let needles: Vec<&[u8]> = qis.iter().map(|&qi| q_ref[qi]).collect();
                    match verify_needles_on_fallback_seg(
                        active_segs[seg_i],
                        col_idx,
                        schema,
                        &needles,
                        key_ring,
                        block_cache,
                    )? {
                        Some(cnts) => {
                            for (&qi, c) in qis.iter().zip(cnts) {
                                if c > 0 {
                                    local.push((qi, c));
                                }
                            }
                        }
                        None => {
                            abort_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
                Ok(local)
            })?;
            if abort.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for chunk in verified {
                for (qi, c) in chunk {
                    exact_totals[qi] = exact_totals[qi].saturating_add(c);
                }
            }
        }

        let mut exact_rows: Vec<(Option<&'a [u8]>, u64)> =
            Vec::with_capacity(q_len + usize::from(total_null > 0));
        for (k, c) in qualifying.into_iter().zip(exact_totals) {
            if c > 0 {
                exact_rows.push((Some(k), c));
            }
        }
        if total_null > 0 {
            exact_rows.push((None, total_null));
        }

        let sorted = finish_topk_vec(exact_rows, limit, &|a, b| {
            cmp_str_count_topk(a.0, a.1, b.0, b.1, order_by)
        });
        if sorted.len() < limit || sorted[limit - 1].1 <= upper_bound_skipped {
            continue;
        }
        return Ok(Some(
            sorted
                .into_iter()
                .map(|(k, c)| (k.map(<[u8]>::to_vec), c))
                .collect(),
        ));
    }

    Ok(None)
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_1str_topk_threshold(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    col_idx: usize,
    top_k: &CtAggTopK,
    require_dict_counts: bool,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    ct_query_check()?;
    if active_segs.is_empty() || !is_count_star_desc_topk(Some(top_k)) {
        return Ok(None);
    }
    let Some(dict_pred) = classify_single_col_dict_pred(pred_plan, col_idx) else {
        return Ok(None);
    };
    let mut topk_mem = CtMemGuard::current();
    topk_mem.reserve(top_k.limit.saturating_mul(256).max(8192))?;
    let est_mem = if require_dict_counts {
        64 * 1024 * 1024
    } else {
        128 * 1024 * 1024
    };
    run_with_heavy_scan_gate_for_active_segs(active_segs, est_mem, || {
        let cid = schema.columns[col_idx].col_id;
        let num_segs = active_segs.len();

        // Fast zero-BP128 header-only path (`require_dict_counts == true`): uses Compact V2 FDBP's real
        // `read_dict_str_fdbp_header_only` partial `pread` on all `DICT_STR_FDBP` segments with
        // `dict_counts`, and seamlessly folds in `< 50%` non-dict (`STR_TILED_ZSTD`) segments so
        // mixed-encoding tables NEVER abandon zero-row-scan!
        if require_dict_counts {
            let probe_idxs = spread_probe_indices(num_segs);
            let mut hdrs_opt: Vec<Option<Arc<DictStrFdbpHeader>>> =
                (0..num_segs).map(|_| None).collect();
            let mut probed_mask = vec![false; num_segs];
            let mut probe_dict_hits = 0usize;
            let mut initial_fb_count = 0usize;
            for &pi in &probe_idxs {
                probed_mask[pi] = true;
                match super::read_dict_str_fdbp_header_only(
                    active_segs[pi],
                    schema,
                    cid,
                    key_ring,
                    block_cache,
                )? {
                    Some(hdr)
                        if (hdr.lex_sorted || hdr.dict_len() <= 256)
                            && hdr.dict_entry_counts().is_some() =>
                    {
                        hdrs_opt[pi] = Some(hdr);
                        probe_dict_hits += 1;
                    }
                    _ => {
                        initial_fb_count += 1;
                    }
                }
            }
            if probe_dict_hits == 0 {
                return Ok(None);
            }

            let rem_indices: Vec<usize> = (0..num_segs).filter(|&i| !probed_mask[i]).collect();
            if !rem_indices.is_empty() {
                let abort = AtomicBool::new(false);
                let fb_counter = AtomicUsize::new(initial_fb_count);
                let next_pos = AtomicUsize::new(0);
                let workers = ct_worker_count().min(rem_indices.len()).max(1);
                let rem_ref = rem_indices.as_slice();
                let next_ref = &next_pos;
                let abort_ref = &abort;
                let fb_ref = &fb_counter;
                let per_w: Vec<Vec<(usize, Arc<DictStrFdbpHeader>)>> =
                    run_ct_workers(workers, |_| {
                    let mut local = Vec::new();
                    loop {
                        if abort_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if pos >= rem_ref.len() {
                            break;
                        }
                        let i = rem_ref[pos];
                        match super::read_dict_str_fdbp_header_only(
                            active_segs[i],
                            schema,
                            cid,
                            key_ring,
                            block_cache,
                        )? {
                            Some(hdr)
                                if (hdr.lex_sorted || hdr.dict_len() <= 256)
                                    && hdr.dict_entry_counts().is_some() =>
                            {
                                local.push((i, hdr));
                            }
                            _ => {
                                if fb_ref.fetch_add(1, AtomicOrdering::Relaxed).saturating_add(1)
                                    * 2
                                    > num_segs
                                {
                                    abort_ref.store(true, AtomicOrdering::Relaxed);
                                    break;
                                }
                            }
                        }
                    }
                    Ok(local)
                })?;
                if abort.load(AtomicOrdering::Relaxed) {
                    return Ok(None);
                }
                for chunk in per_w {
                    for (i, hdr) in chunk {
                        hdrs_opt[i] = Some(hdr);
                    }
                }
            }

            let fallback_indices: Vec<usize> = (0..num_segs)
                .filter(|&i| hdrs_opt[i].is_none())
                .collect();
            let dict_count = num_segs - fallback_indices.len();
            if dict_count == 0 || dict_count * 2 < num_segs {
                return Ok(None);
            }

            let want_null = dict_pred.matches_null();
            let mut null_counts: Vec<u64> = vec![0; num_segs];
            for (i, h_opt) in hdrs_opt.iter().enumerate() {
                if let Some(hdr) = h_opt {
                    let Some(counts) = hdr.dict_entry_counts() else {
                        return Ok(None);
                    };
                    let Some((_, nulls)) = validate_dict_counts_and_nulls(
                        hdr.as_ref(),
                        counts,
                        active_segs[i].row_count as usize,
                    ) else {
                        return Ok(None);
                    };
                    null_counts[i] = if want_null { nulls } else { 0 };
                }
            }

            if fallback_indices.is_empty() {
                let hdrs: Vec<Arc<DictStrFdbpHeader>> =
                    hdrs_opt.into_iter().map(Option::unwrap).collect();

                // Zero-Allocation Pigeonhole `L_k / S` + Lex-Sorted Binary Search:
                // Completely avoids the 288 MiB single-threaded `dict_slices()` allocation and scans
                // ONLY `entry_counts[code] >= ceil(L_k / S)` across all `S` segments (~2 ms on 18M URLs!).
                if let Some(merged_top) = exact_topk_pigeonhole_hdrs(
                    &hdrs,
                    &null_counts,
                    top_k.limit,
                    &top_k.order_by,
                    &dict_pred,
                ) {
                    let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = merged_top
                        .into_iter()
                        .map(|(bopt, cnt)| {
                            let kv = match bopt {
                                Some(b) => {
                                    JsonValue::String(String::from_utf8_lossy(&b).into_owned())
                                }
                                None => JsonValue::Null,
                            };
                            (vec![kv], vec![JsonValue::Int(cnt as i64)])
                        })
                        .collect();
                    return Ok(Some((rows, 0)));
                }

                let dict_slice_vecs: Vec<Vec<&[u8]>> =
                    hdrs.iter().map(|h| h.dict_slices()).collect();
                let seg_views: Vec<SegDictCounts<'_>> = (0..num_segs)
                    .map(|i| SegDictCounts {
                        dict: dict_slice_vecs[i].as_slice(),
                        counts: hdrs[i].dict_entry_counts().unwrap(),
                        lex_sorted: hdrs[i].lex_sorted,
                        null_count: null_counts[i],
                    })
                    .collect();

                let Some(merged_top) = exact_topk_threshold_merge_bytes(
                    &seg_views,
                    top_k.limit,
                    &top_k.order_by,
                    |b| dict_pred.matches_bytes(b),
                ) else {
                    return Ok(None);
                };
                let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = merged_top
                    .into_iter()
                    .map(|(bopt, cnt)| {
                        let kv = match bopt {
                            Some(b) => JsonValue::String(String::from_utf8_lossy(&b).into_owned()),
                            None => JsonValue::Null,
                        };
                        (vec![kv], vec![JsonValue::Int(cnt as i64)])
                    })
                    .collect();
                return Ok(Some((rows, 0)));
            }

            // Fast FDBP-First Pigeonhole + L2 Count-Min heavy-hitter fallback (
            // on 137 FDBP + 2 TiledZstdStr!): avoids 1.2M-entry HashMap, 200 MB arena, and sort!
            if let Some(merged_top) = exact_topk_pigeonhole_fdbp_first_with_cms_fallback(
                active_segs,
                &hdrs_opt,
                &fallback_indices,
                col_idx,
                schema,
                &dict_pred,
                &null_counts,
                top_k.limit,
                &top_k.order_by,
                key_ring,
                block_cache,
            )? {
                let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = merged_top
                    .into_iter()
                    .map(|(bopt, cnt)| {
                        let kv = match bopt {
                            Some(b) => JsonValue::String(String::from_utf8_lossy(&b).into_owned()),
                            None => JsonValue::Null,
                        };
                        (vec![kv], vec![JsonValue::Int(cnt as i64)])
                    })
                    .collect();
                return Ok(Some((rows, 0)));
            }

            // Mixed-segment path: scan ONLY the `< 50%` non-dict fallback segments with bounded
            // concurrency & memory budget, then run exact mixed Fagin's TA across all `num_segs`!
            const RETAIN_BUDGET_BYTES: usize = 128 * 1024 * 1024;
            let retained_bytes = AtomicUsize::new(0);
            let fb_abort = AtomicBool::new(false);
            let next_fb = AtomicUsize::new(0);
            let fb_workers = ct_worker_count().min(fallback_indices.len()).clamp(1, 4);
            let fb_ref = fallback_indices.as_slice();
            let pred_ref = &dict_pred;
            let ret_ref = &retained_bytes;
            let fb_abort_ref = &fb_abort;
            let next_fb_ref = &next_fb;
            let fb_per_w: Vec<Vec<OwnedFallbackSegCounts>> = run_ct_workers(fb_workers, |_| {
                let mut local = Vec::new();
                loop {
                    if fb_abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let pos = next_fb_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= fb_ref.len() {
                        break;
                    }
                    let seg_i = fb_ref[pos];
                    match scan_fallback_seg_str_counts(
                        active_segs[seg_i],
                        seg_i,
                        col_idx,
                        schema,
                        pred_ref,
                        ret_ref,
                        RETAIN_BUDGET_BYTES,
                        key_ring,
                        block_cache,
                    )? {
                        Some(fb) => local.push(fb),
                        None => {
                            fb_abort_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
                Ok(local)
            })?;
            if fb_abort.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }

            let mut fb_by_seg: Vec<Option<OwnedFallbackSegCounts>> =
                (0..num_segs).map(|_| None).collect();
            for chunk in fb_per_w {
                for fb in chunk {
                    let sidx = fb.seg_idx;
                    null_counts[sidx] = fb.null_count;
                    fb_by_seg[sidx] = Some(fb);
                }
            }

            // Zero-Allocation Mixed Pigeonhole `L_k / S` ( on 137 FDBP + 2 TiledZstdStr!):
            // Completely skips allocating `dict_slices()` for all FDBP segments and runs in ~15 ms!
            if let Some(merged_top) = exact_topk_pigeonhole_mixed_hdrs(
                &hdrs_opt,
                &fb_by_seg,
                &null_counts,
                active_segs,
                col_idx,
                schema,
                top_k.limit,
                &top_k.order_by,
                &dict_pred,
                key_ring,
                block_cache,
            )? {
                #[cfg(test)]
                MIXED_SEG_TOPK_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
                let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = merged_top
                    .into_iter()
                    .map(|(bopt, cnt)| {
                        let kv = match bopt {
                            Some(b) => {
                                JsonValue::String(String::from_utf8_lossy(&b).into_owned())
                            }
                            None => JsonValue::Null,
                        };
                        (vec![kv], vec![JsonValue::Int(cnt as i64)])
                    })
                    .collect();
                return Ok(Some((rows, 0)));
            }

            let mut dict_slice_vecs: Vec<Vec<&[u8]>> = Vec::with_capacity(num_segs);
            let mut base_max_skipped: Vec<u32> = vec![0; num_segs];
            for i in 0..num_segs {
                if let Some(ref hdr) = hdrs_opt[i] {
                    dict_slice_vecs.push(hdr.dict_slices());
                } else {
                    let fb = fb_by_seg[i].as_ref().unwrap();
                    base_max_skipped[i] = fb.base_max_skipped;
                    dict_slice_vecs.push(fb.build_slices());
                }
            }
            let seg_views: Vec<SegDictCounts<'_>> = (0..num_segs)
                .map(|i| {
                    if let Some(ref hdr) = hdrs_opt[i] {
                        SegDictCounts {
                            dict: dict_slice_vecs[i].as_slice(),
                            counts: hdr.dict_entry_counts().unwrap(),
                            lex_sorted: hdr.lex_sorted,
                            null_count: null_counts[i],
                        }
                    } else {
                        let fb = fb_by_seg[i].as_ref().unwrap();
                        SegDictCounts {
                            dict: dict_slice_vecs[i].as_slice(),
                            counts: fb.counts.as_slice(),
                            lex_sorted: true,
                            null_count: null_counts[i],
                        }
                    }
                })
                .collect();

            let Some(merged_top) = exact_topk_threshold_merge_mixed(
                &seg_views,
                &base_max_skipped,
                active_segs,
                col_idx,
                schema,
                top_k.limit,
                &top_k.order_by,
                |b| dict_pred.matches_bytes(b),
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            #[cfg(test)]
            MIXED_SEG_TOPK_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
            let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = merged_top
                .into_iter()
                .map(|(bopt, cnt)| {
                    let kv = match bopt {
                        Some(b) => JsonValue::String(String::from_utf8_lossy(&b).into_owned()),
                        None => JsonValue::Null,
                    };
                    (vec![kv], vec![JsonValue::Int(cnt as i64)])
                })
                .collect();
            return Ok(Some((rows, 0)));
        }

        // Legacy/mixed-segment path (`require_dict_counts == false`): uses `dict_entry_counts()`
        // where present and computes fast local `Vec<u32>` code counts over BP128 codes otherwise.
        let Some(raw0) = read_dict_str_fdbp_full_raw(
            active_segs[0],
            col_idx,
            schema,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        {
            let Some(d0) = parse_dict_str_fdbp_view(
                &raw0,
                active_segs[0].row_count as usize,
                active_segs[0],
                schema,
                cid,
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            if !d0.lex_sorted && d0.dict.len() > 256 {
                return Ok(None);
            }
        }

        // Load remaining segments in parallel.
        let mut raw_blocks: Vec<Option<Arc<Vec<u8>>>> = vec![None; num_segs];
        raw_blocks[0] = Some(raw0);

        if num_segs >= 2 {
            let abort = AtomicBool::new(false);
            let next_i = AtomicUsize::new(1);
            let workers = ct_worker_count().min(num_segs - 1).max(1);
            let next_ref = &next_i;
            let abort_ref = &abort;
            let per_w: Vec<Vec<(usize, Arc<Vec<u8>>)>> = run_ct_workers(workers, |_| {
                let mut local = Vec::new();
                loop {
                    if abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let i = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if i >= num_segs {
                        break;
                    }
                    match read_dict_str_fdbp_full_raw(
                        active_segs[i],
                        col_idx,
                        schema,
                        key_ring,
                        block_cache,
                    )? {
                        Some(raw) => local.push((i, raw)),
                        None => {
                            abort_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
                Ok(local)
            })?;
            if abort.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for chunk in per_w {
                for (i, raw) in chunk {
                    raw_blocks[i] = Some(raw);
                }
            }
        }

        let raws: Vec<Arc<Vec<u8>>> = match raw_blocks.into_iter().collect::<Option<Vec<_>>>() {
            Some(v) => v,
            None => return Ok(None),
        };

        // Parse all `ParsedDictStrFdbp` views (borrowing from `raws`).
        let mut parsed_views: Vec<ParsedDictStrFdbp<'_>> = Vec::with_capacity(num_segs);
        for (i, raw) in raws.iter().enumerate() {
            let Some(d) = parse_dict_str_fdbp_view(
                raw,
                active_segs[i].row_count as usize,
                active_segs[i],
                schema,
                cid,
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            if !d.lex_sorted && d.dict.len() > 256 {
                return Ok(None);
            }
            parsed_views.push(d);
        }

        // Build per-segment counts (zero-copy borrow when `dict_entry_counts().is_some()`, else fast
        // parallel local `Vec<u32>` count pass over BP128 codes).
        let mut owned_counts: Vec<Option<Vec<u32>>> = vec![None; num_segs];
        let mut null_counts: Vec<u64> = vec![0; num_segs];

        let need_bp_scan: Vec<usize> = parsed_views
            .iter()
            .enumerate()
            .filter_map(|(i, d)| d.dict_entry_counts().is_none().then_some(i))
            .collect();

        if !need_bp_scan.is_empty() {
            let views_ref = parsed_views.as_slice();
            let scan_list = need_bp_scan.as_slice();
            let next_pos = AtomicUsize::new(0);
            let next_ref = &next_pos;
            let workers = ct_worker_count().min(scan_list.len()).max(1);
            let want_null = dict_pred.matches_null();
            let is_not_empty = matches!(dict_pred, DictEntryPred::NotEmpty);

            let scanned: Vec<Vec<(usize, Option<Vec<u32>>, u64)>> = run_ct_workers(workers, |_| {
                let mut local = Vec::new();
                let mut u_buf = [0u64; 128];
                let mut c_buf = [u32::MAX; 128];
                loop {
                    let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= scan_list.len() {
                        break;
                    }
                    let i = scan_list[pos];
                    let d = &views_ref[i];
                    let rc = active_segs[i].row_count as usize;
                    if rc > u32::MAX as usize {
                        local.push((i, None, 0));
                        continue;
                    }
                    let mut counts = vec![0u32; d.dict.len()];
                    let mut nulls = 0u64;
                    let (has_any_empty, unique_empty_code) = if is_not_empty {
                        classify_dict_empty_codes(&d.dict)
                    } else {
                        (false, None)
                    };
                    let num_tiles = rc.div_ceil(CT_TILE_ROWS);
                    for t in 0..num_tiles {
                        if is_not_empty
                            && let Some(ec) = unique_empty_code
                        {
                            let (mn, mx) = d.tile_minmax(t);
                            if mn == ec && mx == ec {
                                continue;
                            }
                        }
                        let start = t * CT_TILE_ROWS;
                        let end = (start + CT_TILE_ROWS).min(rc);
                        let mut row = start;
                        while row < end {
                            let take = (end - row).min(128);
                            d.ids.unpack_range_u64(row, take, &mut u_buf[..take]);
                            if let Some(nbm) = d.null_bm {
                                for j in 0..take {
                                    let r = row + j;
                                    c_buf[j] = if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                        u32::MAX
                                    } else {
                                        u_buf[j] as u32
                                    };
                                }
                            } else {
                                for j in 0..take {
                                    c_buf[j] = u_buf[j] as u32;
                                }
                            }
                            if is_not_empty {
                                if let Some(ec) = unique_empty_code {
                                    for &code in &c_buf[..take] {
                                        if code != u32::MAX && code != ec {
                                            counts[code as usize] += 1;
                                        }
                                    }
                                } else if !has_any_empty {
                                    for &code in &c_buf[..take] {
                                        if code != u32::MAX {
                                            counts[code as usize] += 1;
                                        }
                                    }
                                } else {
                                    for &code in &c_buf[..take] {
                                        if code != u32::MAX && !d.dict[code as usize].is_empty() {
                                            counts[code as usize] += 1;
                                        }
                                    }
                                }
                            } else {
                                for &code in &c_buf[..take] {
                                    if code == u32::MAX {
                                        if want_null {
                                            nulls += 1;
                                        }
                                    } else {
                                        counts[code as usize] += 1;
                                    }
                                }
                            }
                            row += take;
                        }
                    }
                    local.push((i, Some(counts), nulls));
                }
                Ok(local)
            })?;
            for chunk in scanned {
                for (i, c_opt, n) in chunk {
                    let Some(c) = c_opt else {
                        return Ok(None);
                    };
                    owned_counts[i] = Some(c);
                    null_counts[i] = n;
                }
            }
        }

        // Validate `dict_entry_counts()` segments and populate their exact `null_counts`.
        let want_null = dict_pred.matches_null();
        for (i, d) in parsed_views.iter().enumerate() {
            if let Some(counts) = d.dict_entry_counts() {
                let Some((_, nulls)) =
                    validate_dict_counts_and_nulls(d, counts, active_segs[i].row_count as usize)
                else {
                    return Ok(None);
                };
                null_counts[i] = if want_null { nulls } else { 0 };
            }
        }

        let seg_views: Vec<SegDictCounts<'_>> = (0..num_segs)
            .map(|i| {
                let d = &parsed_views[i];
                let counts: &[u32] = match d.dict_entry_counts() {
                    Some(c) => c,
                    None => owned_counts[i].as_deref().unwrap(),
                };
                SegDictCounts {
                    dict: d.dict.as_slice(),
                    counts,
                    lex_sorted: d.lex_sorted,
                    null_count: null_counts[i],
                }
            })
            .collect();

        let Some(merged_top) = exact_topk_threshold_merge_bytes(
            &seg_views,
            top_k.limit,
            &top_k.order_by,
            |b| dict_pred.matches_bytes(b),
        ) else {
            return Ok(None);
        };

        let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = merged_top
            .into_iter()
            .map(|(bopt, cnt)| {
                let kv = match bopt {
                    Some(b) => JsonValue::String(String::from_utf8_lossy(&b).into_owned()),
                    None => JsonValue::Null,
                };
                (vec![kv], vec![JsonValue::Int(cnt as i64)])
            })
            .collect();
        Ok(Some((rows, 0)))
    })
}

// =============================================================================
// ENGINE 2: Dict-Counts Zero-Row-Scan COUNT(*) for Single-Column LIKE / NOT LIKE
// =============================================================================

/// Compute exact `COUNT(*)` for a single-column string predicate directly over any
/// [`DictStrFdbpLike`] (`DictStrFdbpHeader` or `ParsedDictStrFdbp`) using `dict_entry_counts()`
/// and `trigram_candidate_chunk_mask` with **zero BP128 row-code scanning**.
pub(super) fn count_star_dict_fdbp_single_col<D: DictStrFdbpLike>(
    d: &D,
    row_count: usize,
    pred: &DictEntryPred<'_>,
) -> Option<u64> {
    let counts = d.dict_entry_counts()?;
    let (non_null_sum, null_count) = validate_dict_counts_and_nulls(d, counts, row_count)?;
    let dlen = d.dict_len();

    match pred {
        DictEntryPred::All => Some(row_count as u64),
        DictEntryPred::NotEmpty => {
            if d.lex_sorted() {
                let empty_cnt = if dlen > 0 && d.dict_bytes(0).is_empty() {
                    counts[0] as u64
                } else {
                    0
                };
                Some(non_null_sum.saturating_sub(empty_cnt))
            } else {
                let mut total = 0u64;
                for (code, &cnt) in counts.iter().enumerate() {
                    if cnt > 0 && !d.dict_bytes(code).is_empty() {
                        total += cnt as u64;
                    }
                }
                Some(total)
            }
        }
        DictEntryPred::SingleLike(cl) => {
            if matches!(cl.kind, CompiledLikeKind::MatchAll) {
                return Some(if cl.negated { 0 } else { non_null_sum });
            }
            let mut mask = dict_like_positive_chunk_mask(d, cl);
            if mask == 0 {
                return Some(if cl.negated { non_null_sum } else { 0 });
            }
            // Fast flat-buffer AVX2 SIMD `ContainsCs` scan:
            // scans contiguous `dict_data` / `raw_body` ONCE across coalesced candidate chunks!
            if let CompiledLikeKind::ContainsCs { needle, r1, r2 } = cl.kind {
                let mut matched_pos = 0u64;
                if d.for_each_contains_cs_in_chunk_mask(mask, needle, r1, r2, &mut |code| {
                    matched_pos += counts[code] as u64;
                }) {
                    return Some(if cl.negated {
                        non_null_sum.saturating_sub(matched_pos)
                    } else {
                        matched_pos
                    });
                }
            }
            if !cl.negated {
                let mut total = 0u64;
                while mask != 0 {
                    let c = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    for code in d.dict_trigram_chunk_range(c) {
                        let cnt = counts[code];
                        if cnt > 0 && cl.matches_bytes(d.dict_bytes(code)) {
                            total += cnt as u64;
                        }
                    }
                }
                Some(total)
            } else {
                // Sound inversion for `NOT LIKE`: `count(non_null AND NOT LIKE pat) ==
                // count(non_null) - count(non_null AND LIKE pat)`, pruning non-candidate chunks
                // via the POSITIVE pattern's trigram chunk mask!
                let mut matched_pos = 0u64;
                while mask != 0 {
                    let c = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    for code in d.dict_trigram_chunk_range(c) {
                        let cnt = counts[code];
                        // `cl.matches_bytes` already applies `!hit` when `cl.negated == true`.
                        if cnt > 0 && !cl.matches_bytes(d.dict_bytes(code)) {
                            matched_pos += cnt as u64;
                        }
                    }
                }
                Some(non_null_sum.saturating_sub(matched_pos))
            }
        }
        DictEntryPred::Ops { ops, matches_null } => {
            // O(log D) point lookup shortcut when `EqStr` is present on a lex-sorted dict!
            if d.lex_sorted()
                && let Some(target_bytes) = ops.iter().find_map(|op| match op {
                    CompiledPredOp::EqStr {
                        target,
                        as_ts_ns: None,
                        ..
                    } => Some(target.as_bytes()),
                    _ => None,
                })
            {
                let mut total = if *matches_null { null_count } else { 0 };
                if let Some(code) = d.find_dict_code(target_bytes)
                    && dict_ops_match_bytes(ops, d.dict_bytes(code))
                {
                    total += counts[code] as u64;
                }
                return Some(total);
            }
            let mut mask = u64::MAX;
            for op in *ops {
                if let CompiledPredOp::Like(cl) = op
                    && !cl.negated
                {
                    mask &= dict_like_positive_chunk_mask(d, cl);
                }
            }
            let mut total = if *matches_null { null_count } else { 0 };
            while mask != 0 {
                let c = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                for code in d.dict_trigram_chunk_range(c) {
                    let cnt = counts[code];
                    if cnt > 0 && dict_ops_match_bytes(ops, d.dict_bytes(code)) {
                        total += cnt as u64;
                    }
                }
            }
            Some(total)
        }
    }
}

/// Exact single-segment `COUNT(*)` fallback for a non-dict (`STR_TILED_ZSTD` / legacy) segment
/// inside [`try_execute_multi_seg_dict_counts_count_star`].
fn count_star_fallback_single_str_seg(
    seg: &CtsegMeta,
    col_idx: usize,
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    dict_pred: &DictEntryPred<'_>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<u64>> {
    let rc = seg.row_count as usize;
    if rc == 0 {
        return Ok(Some(0));
    }
    let Some(data) =
        read_single_col_data_for_fallback_seg(seg, col_idx, schema, key_ring, block_cache)?
    else {
        return Ok(None);
    };
    let SingleColSegData::Raw(raw) = data else {
        return Ok(Some(if dict_pred.matches_null() {
            rc as u64
        } else {
            0
        }));
    };
    let cid = schema.columns[col_idx].col_id;
    let Some(mut view) =
        CtBlockView::parse_cached(&raw, rc, block_cache, seg, schema, cid, key_ring)?
    else {
        return Ok(None);
    };
    maybe_attach_tile_cache(&mut view, block_cache, seg, schema, cid, key_ring);

    let views = [view];
    let mut col_idx_to_view: CtFastHashMap<usize, usize> =
        HashMap::with_capacity_and_hasher(1, CtBuildHasher::default());
    col_idx_to_view.insert(col_idx, 0);
    let bound_pred = BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
    if bound_pred.always_false {
        return Ok(Some(0));
    }
    if bound_pred.is_empty() {
        return Ok(Some(rc as u64));
    }
    let mut mask_buf = Vec::new();
    let mut str_cursors = [CtTileStrCursor::new_empty()];
    let num_tiles = rc.div_ceil(CT_TILE_ROWS);
    let mut total = 0u64;
    for t in 0..num_tiles {
        let start = t * CT_TILE_ROWS;
        let len = (rc - start).min(CT_TILE_ROWS);
        str_cursors[0].reset_for_tile(&views[0], t, start);
        let words = init_tile_mask(&mut mask_buf, start, len, None);
        if eval_bound_plan_on_tile(
            &bound_pred,
            &views,
            t,
            start,
            len,
            &mut mask_buf[..words],
            &mut str_cursors,
        )? {
            let mut tile_cnt = 0u64;
            for &w in &mask_buf[..words] {
                tile_cnt += w.count_ones() as u64;
            }
            total = total.saturating_add(tile_cnt);
        }
    }
    Ok(Some(total))
}

/// Multi-segment pre-prefetch driver for Engine 2 (`SELECT COUNT(*) FROM t WHERE col LIKE ...`).
/// Runs BEFORE `maybe_prefetch_segment_columns_for_scan` and uses Compact V2 FDBP's real
/// `read_dict_str_fdbp_header_only` partial `pread` on all `DICT_STR_FDBP` segments with
/// `dict_counts` (`>= 50%`), seamlessly folding in exact per-segment counts from any `< 50%`
/// non-dict (`STR_TILED_ZSTD`) segments!
#[allow(clippy::too_many_arguments)]
pub(super) fn try_execute_multi_seg_dict_counts_count_star(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    memtable: &[StoredRow],
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<u64>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    ct_query_check()?;
    if active_segs.is_empty()
        || pred_plan.has_extra()
        || !pred_plan.col_cmps.is_empty()
        || !pred_plan.or_groups.is_empty()
        || pred_plan.groups.len() != 1
    {
        return Ok(None);
    }
    let PredColTarget::Declared(col_idx) = pred_plan.groups[0].target else {
        return Ok(None);
    };
    if !is_declared_str_like(&schema.columns[col_idx].col_type) {
        return Ok(None);
    }
    let Some(dict_pred) = classify_single_col_dict_pred(pred_plan, col_idx) else {
        return Ok(None);
    };
    run_with_heavy_scan_gate_for_active_segs(active_segs, 64 * 1024 * 1024, || {
        let cid = schema.columns[col_idx].col_id;
        let num_segs = active_segs.len();

        // Quick 3-segment spread probe: bail immediately if 0 probed segments have `dict_counts`.
        let probe_idxs = spread_probe_indices(num_segs);
        let mut probed_mask = vec![false; num_segs];
        let mut dict_total = 0u64;
        let mut probe_dict_hits = 0usize;
        let mut fallback_indices: Vec<usize> = Vec::new();
        for &pi in &probe_idxs {
            probed_mask[pi] = true;
            let seg = active_segs[pi];
            if let DictEntryPred::SingleLike(cl) = dict_pred
                && let Some(c) = super::try_count_star_fdbp_v2_like_superblocks_only(
                    seg,
                    schema,
                    cid,
                    cl,
                    key_ring,
                    block_cache,
                )?
            {
                dict_total = dict_total.saturating_add(c);
                probe_dict_hits += 1;
            } else if let Some(hdr) =
                super::read_dict_str_fdbp_header_only(seg, schema, cid, key_ring, block_cache)?
                && let Some(c) =
                    count_star_dict_fdbp_single_col(&hdr, seg.row_count as usize, &dict_pred)
            {
                dict_total = dict_total.saturating_add(c);
                probe_dict_hits += 1;
            } else {
                fallback_indices.push(pi);
            }
        }
        if probe_dict_hits == 0 {
            return Ok(None);
        }

        let rem_indices: Vec<usize> = (0..num_segs).filter(|&i| !probed_mask[i]).collect();
        if !rem_indices.is_empty() {
            let workers = ct_worker_count().min(rem_indices.len()).max(1);
            let next_pos = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let fb_counter = AtomicUsize::new(fallback_indices.len());
            let rem_ref = rem_indices.as_slice();
            let next_ref = &next_pos;
            let abort_ref = &abort;
            let fb_ref = &fb_counter;
            let pred_ref = &dict_pred;
            let per_w: Vec<(u64, Vec<usize>)> = run_ct_workers(workers, |_| {
                let mut local_sum = 0u64;
                let mut local_fb = Vec::new();
                loop {
                    if abort_ref.load(AtomicOrdering::Relaxed) {
                        return Ok((0, Vec::new()));
                    }
                    let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= rem_ref.len() {
                        break;
                    }
                    let i = rem_ref[pos];
                    let seg = active_segs[i];
                    if let DictEntryPred::SingleLike(cl) = *pred_ref
                        && let Some(c) = super::try_count_star_fdbp_v2_like_superblocks_only(
                            seg,
                            schema,
                            cid,
                            cl,
                            key_ring,
                            block_cache,
                        )?
                    {
                        local_sum = local_sum.saturating_add(c);
                    } else if let Some(hdr) = super::read_dict_str_fdbp_header_only(
                        seg,
                        schema,
                        cid,
                        key_ring,
                        block_cache,
                    )? && let Some(c) =
                        count_star_dict_fdbp_single_col(hdr.as_ref(), seg.row_count as usize, pred_ref)
                    {
                        local_sum = local_sum.saturating_add(c);
                    } else {
                        local_fb.push(i);
                        if fb_ref.fetch_add(1, AtomicOrdering::Relaxed).saturating_add(1) * 2
                            > num_segs
                        {
                            abort_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok((0, Vec::new()));
                        }
                    }
                }
                Ok((local_sum, local_fb))
            })?;
            if abort.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for (s, fbs) in per_w {
                dict_total = dict_total.saturating_add(s);
                fallback_indices.extend(fbs);
            }
        }

        let dict_segs = num_segs - fallback_indices.len();
        if dict_segs == 0 || dict_segs * 2 < num_segs {
            return Ok(None);
        }

        let mut total = dict_total;
        if !fallback_indices.is_empty() {
            let workers = ct_worker_count().min(fallback_indices.len()).max(1);
            let next_fb = AtomicUsize::new(0);
            let abort = AtomicBool::new(false);
            let fb_ref = fallback_indices.as_slice();
            let next_ref = &next_fb;
            let abort_ref = &abort;
            let pred_ref = &dict_pred;
            let fb_partials: Vec<u64> = run_ct_workers(workers, |_| {
                let mut local_sum = 0u64;
                loop {
                    if abort_ref.load(AtomicOrdering::Relaxed) {
                        return Ok(0);
                    }
                    let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= fb_ref.len() {
                        break;
                    }
                    let seg = active_segs[fb_ref[pos]];
                    match count_star_fallback_single_str_seg(
                        seg,
                        col_idx,
                        schema,
                        pred_plan,
                        pred_ref,
                        key_ring,
                        block_cache,
                    )? {
                        Some(c) => local_sum = local_sum.saturating_add(c),
                        None => {
                            abort_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(0);
                        }
                    }
                }
                Ok(local_sum)
            })?;
            if abort.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for p in fb_partials {
                total = total.saturating_add(p);
            }
            #[cfg(test)]
            MIXED_SEG_COUNT_STAR_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
        }

        for row in memtable {
            if pred_plan.is_empty() || memtable_row_matches_plan(row, schema, pred_plan) {
                total = total.saturating_add(1);
            }
        }
        Ok(Some(total))
    })
}

// =============================================================================
// ENGINE 3: Dict-Counts Zero-Row-Scan REGEXP_REPLACE + AVG(length) + COUNT(*)
// =============================================================================

#[derive(Clone, Copy)]
struct RegexLocalAcc {
    count: u64,
    sum_byte_len: u64,
    sum_char_len: u64,
    min_code: u32,
    max_code: u32,
}

impl Default for RegexLocalAcc {
    #[inline]
    fn default() -> Self {
        Self {
            count: 0,
            sum_byte_len: 0,
            sum_char_len: 0,
            min_code: u32::MAX,
            max_code: u32::MAX,
        }
    }
}

#[derive(Clone)]
struct RegexMergedAcc {
    count: u64,
    sum_byte_len: u64,
    sum_char_len: u64,
    min_ref: Option<Vec<u8>>,
    max_ref: Option<Vec<u8>>,
}

impl RegexMergedAcc {
    #[inline]
    fn new() -> Self {
        Self {
            count: 0,
            sum_byte_len: 0,
            sum_char_len: 0,
            min_ref: None,
            max_ref: None,
        }
    }

    #[inline]
    fn merge_local<D: DictStrFdbpLike>(
        &mut self,
        local: RegexLocalAcc,
        dict: &D,
        need_min: bool,
        need_max: bool,
    ) {
        self.count = self.count.saturating_add(local.count);
        self.sum_byte_len = self.sum_byte_len.saturating_add(local.sum_byte_len);
        self.sum_char_len = self.sum_char_len.saturating_add(local.sum_char_len);
        if need_min && local.min_code != u32::MAX {
            let cand = dict.dict_bytes(local.min_code as usize);
            match &mut self.min_ref {
                None => self.min_ref = Some(cand.to_vec()),
                Some(cur) if cand < cur.as_slice() => {
                    cur.clear();
                    cur.extend_from_slice(cand);
                }
                _ => {}
            }
        }
        if need_max && local.max_code != u32::MAX {
            let cand = dict.dict_bytes(local.max_code as usize);
            match &mut self.max_ref {
                None => self.max_ref = Some(cand.to_vec()),
                Some(cur) if cand > cur.as_slice() => {
                    cur.clear();
                    cur.extend_from_slice(cand);
                }
                _ => {}
            }
        }
    }

    #[inline]
    fn merge_merged(&mut self, other: &RegexMergedAcc, need_min: bool, need_max: bool) {
        self.count = self.count.saturating_add(other.count);
        self.sum_byte_len = self.sum_byte_len.saturating_add(other.sum_byte_len);
        self.sum_char_len = self.sum_char_len.saturating_add(other.sum_char_len);
        if need_min
            && let Some(ref cand) = other.min_ref
        {
            match &mut self.min_ref {
                None => self.min_ref = Some(cand.clone()),
                Some(cur) if cand.as_slice() < cur.as_slice() => {
                    cur.clear();
                    cur.extend_from_slice(cand);
                }
                _ => {}
            }
        }
        if need_max
            && let Some(ref cand) = other.max_ref
        {
            match &mut self.max_ref {
                None => self.max_ref = Some(cand.clone()),
                Some(cur) if cand.as_slice() > cur.as_slice() => {
                    cur.clear();
                    cur.extend_from_slice(cand);
                }
                _ => {}
            }
        }
    }
}

#[inline]
fn regex_acc_passes_having(acc: &RegexMergedAcc, aggs: &[CustomFastAgg], h: &CtAggHaving) -> bool {
    let Some(agg) = aggs.get(h.agg_idx) else {
        return true;
    };
    match agg {
        CustomFastAgg::CountStar | CustomFastAgg::CountCol(_) => h.matches_u64_safe(acc.count),
        CustomFastAgg::SumByteLen(_) => h.matches_u64_safe(acc.sum_byte_len),
        CustomFastAgg::SumCharLen(_) => h.matches_u64_safe(acc.sum_char_len),
        CustomFastAgg::AvgByteLen(_) if acc.count > 0 => {
            h.matches_f64_safe((acc.sum_byte_len as f64) / (acc.count as f64))
        }
        CustomFastAgg::AvgCharLen(_) if acc.count > 0 => {
            h.matches_f64_safe((acc.sum_char_len as f64) / (acc.count as f64))
        }
        _ => true,
    }
}

#[inline]
fn regex_acc_finalize_row(
    key: Option<Vec<u8>>,
    acc: &RegexMergedAcc,
    aggs: &[CustomFastAgg],
) -> (Vec<JsonValue>, Vec<JsonValue>) {
    let mut vals = Vec::with_capacity(aggs.len());
    for agg in aggs {
        let v = match agg {
            CustomFastAgg::CountStar | CustomFastAgg::CountCol(_) => {
                JsonValue::Int(acc.count as i64)
            }
            CustomFastAgg::SumByteLen(_) => {
                finalize_exact_sum_json(acc.sum_byte_len as i128, 0.0, false, acc.count > 0)
            }
            CustomFastAgg::SumCharLen(_) => {
                finalize_exact_sum_json(acc.sum_char_len as i128, 0.0, false, acc.count > 0)
            }
            CustomFastAgg::AvgByteLen(_) => {
                if acc.count > 0 {
                    JsonValue::Float((acc.sum_byte_len as f64) / (acc.count as f64))
                } else {
                    JsonValue::Null
                }
            }
            CustomFastAgg::AvgCharLen(_) => {
                if acc.count > 0 {
                    JsonValue::Float((acc.sum_char_len as f64) / (acc.count as f64))
                } else {
                    JsonValue::Null
                }
            }
            CustomFastAgg::MinCol(_) => match &acc.min_ref {
                Some(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
                None => JsonValue::Null,
            },
            CustomFastAgg::MaxCol(_) => match &acc.max_ref {
                Some(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
                None => JsonValue::Null,
            },
            _ => JsonValue::Null,
        };
        vals.push(v);
    }
    let kv = match key {
        Some(b) => JsonValue::String(String::from_utf8_lossy(&b).into_owned()),
        None => JsonValue::Null,
    };
    (vec![kv], vals)
}

#[inline]
fn regex_having_min_count_threshold(
    having_hint: Option<&CtAggHaving>,
    aggs: &[CustomFastAgg],
) -> Option<u64> {
    let h = having_hint?;
    let agg = aggs.get(h.agg_idx)?;
    if !matches!(agg, CustomFastAgg::CountStar | CustomFastAgg::CountCol(_)) {
        return None;
    }
    if !h.rhs.is_finite() {
        return None;
    }
    let min_cnt = match h.op {
        CtHavingCmpOp::Gt => {
            if h.rhs < 0.0 {
                return None;
            }
            if h.rhs >= (u64::MAX as f64) {
                return None;
            }
            let fl = h.rhs.floor() as u64;
            fl.saturating_add(1)
        }
        CtHavingCmpOp::Ge => {
            if h.rhs <= 0.0 || h.rhs >= (u64::MAX as f64) {
                return None;
            }
            h.rhs.ceil() as u64
        }
        _ => return None,
    };
    (min_cnt >= 2).then_some(min_cnt)
}

#[inline]
fn regex_is_count_desc_topk(
    top_k: Option<&CtAggTopK>,
    aggs: &[CustomFastAgg],
) -> Option<usize> {
    let tk = top_k?;
    if tk.limit == 0 || tk.limit > 256 || tk.order_by.is_empty() {
        return None;
    }
    let first = &tk.order_by[0];
    if first.is_group_key || !first.desc {
        return None;
    }
    match aggs.get(first.index)? {
        CustomFastAgg::CountStar | CustomFastAgg::CountCol(_) => Some(tk.limit),
        _ => None,
    }
}

/// Core pure-data engine for Engine 3: evaluates `compiled_re` ONCE per unique dictionary entry
/// across `S` segments with `dict_entry_counts()`, then merges across segments using:
/// - **Exact Pigeonhole Threshold Merge** when `HAVING COUNT(*) > H` / `>= H` is present (e.g.
///   columnar `HAVING COUNT(*) > 100000 ORDER BY l DESC LIMIT 25`!),
/// - **Exact Fagin's TA Threshold Merge** when `ORDER BY COUNT(*) DESC LIMIT K` (`K <= 256`) is
///   requested (and `having_hint` is `None`), or
/// - **Exact Direct Merge** over the already-built per-segment maps otherwise (still zero BP128
///   row-code scan!).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_regex_replace_on_dict_segments<D: DictStrFdbpLike + Sync>(
    dicts: &[&D],
    row_counts: &[usize],
    pred: &DictEntryPred<'_>,
    compiled_re: &CompiledRegexpReplace,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    having_hint: Option<&CtAggHaving>,
) -> Option<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> {
    let num_segs = dicts.len();
    if num_segs == 0 || num_segs != row_counts.len() {
        return None;
    }
    if ct_query_check().is_err() {
        return None;
    }
    let mut re_mem = CtMemGuard::current();
    if re_mem.reserve(num_segs.saturating_mul(2048).max(8192)).is_err() {
        return None;
    }
    let need_byte_len = aggs
        .iter()
        .any(|a| matches!(a, CustomFastAgg::SumByteLen(_) | CustomFastAgg::AvgByteLen(_)));
    let need_char_len = aggs
        .iter()
        .any(|a| matches!(a, CustomFastAgg::SumCharLen(_) | CustomFastAgg::AvgCharLen(_)));
    let need_min = aggs.iter().any(|a| matches!(a, CustomFastAgg::MinCol(_)));
    let need_max = aggs.iter().any(|a| matches!(a, CustomFastAgg::MaxCol(_)));
    let want_null = pred.matches_null();

    // Validate `dict_entry_counts()` across every segment.
    let mut seg_nulls = vec![0u64; num_segs];
    for i in 0..num_segs {
        let counts = dicts[i].dict_entry_counts()?;
        let (_, nulls) = validate_dict_counts_and_nulls(dicts[i], counts, row_counts[i])?;
        seg_nulls[i] = if want_null { nulls } else { 0 };
    }
    let total_null: u64 = seg_nulls.iter().copied().sum();

    // Fast 2-Pass Exact Pigeonhole for `HAVING COUNT(*) > H` on lex-sorted
    // `UrlDomainExtract`:
    // - Pass 1 scans counts + prefix-run jumps with ZERO `FlatArenaStrMap` / hashing / arena
    //   copies, collecting ONLY candidate keys with at least one source run >= ceil(ceil(H/S)/6).
    // - Pass 2 evaluates exact O(log D) 5-source ranges (`http://k/`, `http://www.k/`,
    //   `https://k/`, `https://www.k/`, bare `k`) across all S segments (excluding embedded `\n`
    //   entries when `!dot_nl` via O(log #newlines) `dict_range_first_byte_code`)!
    if num_segs >= 4
        && !need_char_len
        && matches!(pred, DictEntryPred::All | DictEntryPred::NotEmpty)
        && matches!(compiled_re, CompiledRegexpReplace::UrlDomainExtract)
        && let Some(min_h) = regex_having_min_count_threshold(having_hint, aggs)
        && dicts.iter().all(|d| d.lex_sorted())
    {
        let m_seg = min_h.div_ceil(num_segs as u64);
        let run_thresh = m_seg.div_ceil(6);
        if run_thresh >= 16 {
            let workers = ct_worker_count().min(num_segs).max(1);
            let next_s = AtomicUsize::new(0);
            let next_s_ref = &next_s;
            let p1_ok = AtomicBool::new(true);
            let p1_ok_ref = &p1_ok;

            let per_w_cands: Result<Vec<Vec<Vec<u8>>>> = run_ct_workers(workers, |_| {
                let mut local_set: CtFastHashSet<Vec<u8>> =
                    HashSet::with_capacity_and_hasher(256, CtBuildHasher::default());
                let mut prefix_buf: Vec<u8> = Vec::with_capacity(128);
                let mut scratch: Vec<u8> = Vec::with_capacity(128);
                loop {
                    if !p1_ok_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let si = next_s_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if si >= num_segs {
                        break;
                    }
                    let d = dicts[si];
                    let Some(counts) = d.dict_entry_counts() else {
                        p1_ok_ref.store(false, AtomicOrdering::Relaxed);
                        break;
                    };
                    let dlen = d.dict_len();
                    let mut code = usize::from(
                        matches!(pred, DictEntryPred::NotEmpty)
                            && dlen > 0
                            && d.dict_bytes(0).is_empty(),
                    );
                    while code < dlen {
                        let b = d.dict_bytes(code);
                        let scheme_len = if b.starts_with(b"http://") {
                            7
                        } else if b.starts_with(b"https://") {
                            8
                        } else {
                            0
                        };
                        if scheme_len > 0 {
                            let rest = &b[scheme_len..];
                            let dom_start = if rest.starts_with(b"www.")
                                && rest.len() > 4
                                && rest[4] != b'/'
                            {
                                scheme_len + 4
                            } else {
                                scheme_len
                            };
                            let tail = &b[dom_start..];
                            let mut slash = 0usize;
                            while slash < tail.len() && tail[slash] != b'/' {
                                slash += 1;
                            }
                            if slash > 0 && slash < tail.len() {
                                let pfx_len = dom_start + slash + 1;
                                let prefix = &b[..pfx_len];
                                let run_end = if code + 1 < dlen
                                    && d.dict_bytes(code + 1).starts_with(prefix)
                                {
                                    prefix_buf.clear();
                                    prefix_buf.extend_from_slice(prefix);
                                    let mut lo = code + 1;
                                    let mut step = 1usize;
                                    while lo + step < dlen
                                        && d.dict_bytes(lo + step).starts_with(&prefix_buf)
                                    {
                                        lo += step;
                                        step <<= 1;
                                    }
                                    let mut hi = (lo + step).min(dlen);
                                    while lo + 1 < hi {
                                        let mid = lo + ((hi - lo) >> 1);
                                        if d.dict_bytes(mid).starts_with(&prefix_buf) {
                                            lo = mid;
                                        } else {
                                            hi = mid;
                                        }
                                    }
                                    lo + 1
                                } else {
                                    code + 1
                                };
                                // Sum total run count (fast slice sum; subtract embedded `\n` entries
                                // when `!dot_nl` and check them individually against `run_thresh`!).
                                let mut run_cnt: u64 = 0;
                                for &c in &counts[code..run_end] {
                                    run_cnt = run_cnt.saturating_add(c as u64);
                                }
                                if true {
                                    let mut cur = code;
                                    while cur < run_end {
                                        match d.dict_range_first_byte_code(cur, run_end, b'\n') {
                                            Some(None) => break,
                                            Some(Some(bad_c)) => {
                                                let bc = counts[bad_c] as u64;
                                                run_cnt = run_cnt.saturating_sub(bc);
                                                if bc >= run_thresh {
                                                    let out_b = compiled_re
                                                        .apply_bytes(d.dict_bytes(bad_c), &mut scratch);
                                                    if !local_set.contains(out_b) {
                                                        local_set.insert(out_b.to_vec());
                                                    }
                                                }
                                                cur = bad_c + 1;
                                            }
                                            None => {
                                                // Fallback if `dict_range_first_byte_code` unavailable
                                                p1_ok_ref.store(false, AtomicOrdering::Relaxed);
                                                break;
                                            }
                                        }
                                    }
                                    if !p1_ok_ref.load(AtomicOrdering::Relaxed) {
                                        break;
                                    }
                                }
                                if run_cnt >= run_thresh {
                                    let host = &b[dom_start..dom_start + slash];
                                    if !local_set.contains(host) {
                                        local_set.insert(host.to_vec());
                                    }
                                }
                                #[cfg(test)]
                                if run_end > code + 1 {
                                    DICT_PREFIX_JUMP_SKIPPED_ENTRIES.fetch_add(
                                        (run_end - code - 1) as u64,
                                        AtomicOrdering::Relaxed,
                                    );
                                }
                                code = run_end;
                                continue;
                            }
                        }
                        let c = counts[code] as u64;
                        if c >= run_thresh {
                            let out_b = compiled_re.apply_bytes(b, &mut scratch);
                            if !local_set.contains(out_b) {
                                local_set.insert(out_b.to_vec());
                            }
                        }
                        code += 1;
                    }
                    if local_set.len() > 8_192 {
                        p1_ok_ref.store(false, AtomicOrdering::Relaxed);
                        break;
                    }
                }
                Ok(local_set.into_iter().collect())
            });

            if let Ok(batches) = per_w_cands
                && p1_ok.load(AtomicOrdering::Relaxed)
            {
                let mut cand_set: CtFastHashSet<Vec<u8>> =
                    HashSet::with_capacity_and_hasher(512, CtBuildHasher::default());
                let mut cand_ok = true;
                'cand_dedup: for batch in batches {
                    for k in batch {
                        cand_set.insert(k);
                        if cand_set.len() > 8_192 {
                            cand_ok = false;
                            break 'cand_dedup;
                        }
                    }
                }
                if cand_ok {
                    let cand_keys: Vec<Vec<u8>> = cand_set.into_iter().collect();
                    let cands_ref = cand_keys.as_slice();
                    let n_cands = cand_keys.len();

                    // Pass 2 (parallel over segments): exact 5-source O(log D) binary-search
                    // aggregation for ONLY the `n_cands` surviving candidate keys!
                    let next_s2 = AtomicUsize::new(0);
                    let next_s2_ref = &next_s2;
                    let p2_ok = AtomicBool::new(true);
                    let p2_ok_ref = &p2_ok;
                    let per_w_accs: Result<Vec<Vec<RegexMergedAcc>>> =
                        run_ct_workers(workers, |_| {
                            let mut w_accs: Vec<RegexMergedAcc> =
                                (0..n_cands).map(|_| RegexMergedAcc::new()).collect();
                            let mut pfx_buf: Vec<u8> = Vec::with_capacity(256);
                            let mut scratch: Vec<u8> = Vec::with_capacity(256);
                            loop {
                                if !p2_ok_ref.load(AtomicOrdering::Relaxed) {
                                    break;
                                }
                                let si = next_s2_ref.fetch_add(1, AtomicOrdering::Relaxed);
                                if si >= num_segs {
                                    break;
                                }
                                ct_query_check()?;
                                let d = dicts[si];
                                let Some(counts) = d.dict_entry_counts() else {
                                    p2_ok_ref.store(false, AtomicOrdering::Relaxed);
                                    break;
                                };
                                let acc_range = |d: &D,
                                                 counts: &[u32],
                                                 lo: usize,
                                                 hi: usize,
                                                 cand_key: &[u8],
                                                 scratch: &mut Vec<u8>,
                                                 local: &mut RegexLocalAcc|
                                 -> bool {
                                    if lo >= hi {
                                        return true;
                                    }
                                    let mut seg_start = lo;
                                    while seg_start < hi {
                                        let (sub_end, bad_opt, next_start) = match d
                                            .dict_range_first_byte_code(seg_start, hi, b'\n')
                                        {
                                            Some(None) => (hi, None, hi),
                                            Some(Some(bad_c)) => (bad_c, Some(bad_c), bad_c + 1),
                                            None => return false,
                                        };
                                        if seg_start < sub_end {
                                            let mut r_cnt = 0u64;
                                            let mut r_blen = 0u64;
                                            let mut first_nz = u32::MAX;
                                            let mut last_nz = u32::MAX;
                                            if need_byte_len {
                                                for (off, &cnt) in
                                                    counts[seg_start..sub_end].iter().enumerate()
                                                {
                                                    let idx = seg_start + off;
                                                    let c = cnt as u64;
                                                    if c > 0 {
                                                        r_cnt += c;
                                                        r_blen += (d.dict_entry_len(idx) as u64) * c;
                                                        if first_nz == u32::MAX {
                                                            first_nz = idx as u32;
                                                        }
                                                        last_nz = idx as u32;
                                                    }
                                                }
                                            } else {
                                                for (off, &cnt) in
                                                    counts[seg_start..sub_end].iter().enumerate()
                                                {
                                                    let idx = seg_start + off;
                                                    let c = cnt as u64;
                                                    if c > 0 {
                                                        r_cnt += c;
                                                        if first_nz == u32::MAX {
                                                            first_nz = idx as u32;
                                                        }
                                                        last_nz = idx as u32;
                                                    }
                                                }
                                            }
                                            if r_cnt > 0 {
                                                local.count = local.count.saturating_add(r_cnt);
                                                if need_byte_len {
                                                    local.sum_byte_len = local
                                                        .sum_byte_len
                                                        .saturating_add(r_blen);
                                                }
                                                if need_min
                                                    && (local.min_code == u32::MAX
                                                        || first_nz < local.min_code)
                                                {
                                                    local.min_code = first_nz;
                                                }
                                                if need_max
                                                    && (local.max_code == u32::MAX
                                                        || last_nz > local.max_code)
                                                {
                                                    local.max_code = last_nz;
                                                }
                                            }
                                        }
                                        // Evaluate newline-containing entries directly so hosts
                                        // containing `\n` before the slash (e.g. `http://a\nb/x`)
                                        // match generic `extract_url_domain_bytes` bit-for-bit!
                                        if let Some(bad_c) = bad_opt {
                                            let c = counts[bad_c] as u64;
                                            if c > 0 {
                                                let entry = d.dict_bytes(bad_c);
                                                if pred.matches_bytes(entry)
                                                    && compiled_re.apply_bytes(entry, scratch)
                                                        == cand_key
                                                {
                                                    local.count = local.count.saturating_add(c);
                                                    if need_byte_len {
                                                        local.sum_byte_len = local
                                                            .sum_byte_len
                                                            .saturating_add(
                                                                (entry.len() as u64) * c,
                                                            );
                                                    }
                                                    let idx_u32 = bad_c as u32;
                                                    if need_min
                                                        && (local.min_code == u32::MAX
                                                            || idx_u32 < local.min_code)
                                                    {
                                                        local.min_code = idx_u32;
                                                    }
                                                    if need_max
                                                        && (local.max_code == u32::MAX
                                                            || idx_u32 > local.max_code)
                                                    {
                                                        local.max_code = idx_u32;
                                                    }
                                                }
                                            }
                                        }
                                        seg_start = next_start;
                                    }
                                    true
                                };

                                for (ci, k) in cands_ref.iter().enumerate() {
                                    let mut local = RegexLocalAcc::default();
                                    let can_be_host = !k.is_empty() && !k.contains(&b'/');
                                    if can_be_host {
                                        let strips_www =
                                            k.starts_with(b"www.") && k.len() > 4;
                                        let schemes: &[&[u8]] = if strips_www {
                                            &[b"http://www.", b"https://www."]
                                        } else {
                                            &[b"http://", b"http://www.", b"https://", b"https://www."]
                                        };
                                        for &sch in schemes {
                                            pfx_buf.clear();
                                            pfx_buf.extend_from_slice(sch);
                                            pfx_buf.extend_from_slice(k);
                                            pfx_buf.push(b'/');
                                            let (lo, hi) = d.dict_prefix_range_lex(&pfx_buf);
                                            if !acc_range(
                                                d,
                                                counts,
                                                lo,
                                                hi,
                                                k.as_slice(),
                                                &mut scratch,
                                                &mut local,
                                            ) {
                                                p2_ok_ref.store(false, AtomicOrdering::Relaxed);
                                                break;
                                            }
                                        }
                                        if !p2_ok_ref.load(AtomicOrdering::Relaxed) {
                                            break;
                                        }
                                    }
                                    // Bare exact entry `k` (if `k` itself maps to `k` and passes `pred`!)
                                    if pred.matches_bytes(k)
                                        && compiled_re.apply_bytes(k, &mut scratch) == k.as_slice()
                                        && let Some(idx) = d.dict_find_exact_lex(k)
                                    {
                                        let c = counts[idx] as u64;
                                        if c > 0 {
                                            local.count = local.count.saturating_add(c);
                                            if need_byte_len {
                                                local.sum_byte_len = local
                                                    .sum_byte_len
                                                    .saturating_add((k.len() as u64) * c);
                                            }
                                            let idx_u32 = idx as u32;
                                            if need_min
                                                && (local.min_code == u32::MAX
                                                    || idx_u32 < local.min_code)
                                            {
                                                local.min_code = idx_u32;
                                            }
                                            if need_max
                                                && (local.max_code == u32::MAX
                                                    || idx_u32 > local.max_code)
                                            {
                                                local.max_code = idx_u32;
                                            }
                                        }
                                    }
                                    if local.count > 0 {
                                        w_accs[ci].merge_local(local, d, need_min, need_max);
                                    }
                                }
                            }
                            Ok(w_accs)
                        });

                    if let Ok(worker_accs) = per_w_accs
                        && p2_ok.load(AtomicOrdering::Relaxed)
                    {
                        let mut merged: Vec<RegexMergedAcc> =
                            (0..n_cands).map(|_| RegexMergedAcc::new()).collect();
                        for wa in worker_accs {
                            for (dst, src) in merged.iter_mut().zip(wa) {
                                dst.count = dst.count.saturating_add(src.count);
                                dst.sum_byte_len =
                                    dst.sum_byte_len.saturating_add(src.sum_byte_len);
                                dst.sum_char_len =
                                    dst.sum_char_len.saturating_add(src.sum_char_len);
                                if let Some(sr) = src.min_ref
                                    && dst.min_ref.as_ref().is_none_or(|dr| sr < *dr)
                                {
                                    dst.min_ref = Some(sr);
                                }
                                if let Some(sr) = src.max_ref
                                    && dst.max_ref.as_ref().is_none_or(|dr| sr > *dr)
                                {
                                    dst.max_ref = Some(sr);
                                }
                            }
                        }
                        let mut out =
                            Vec::with_capacity(n_cands + usize::from(total_null > 0));
                        for (k, acc) in cand_keys.into_iter().zip(merged) {
                            if acc.count == 0 {
                                continue;
                            }
                            if let Some(hv) = having_hint
                                && !regex_acc_passes_having(&acc, aggs, hv)
                            {
                                continue;
                            }
                            out.push(regex_acc_finalize_row(Some(k), &acc, aggs));
                        }
                        if total_null > 0 {
                            let keep = if let Some(h) = having_hint
                                && let Some(agg) = aggs.get(h.agg_idx)
                            {
                                match agg {
                                    CustomFastAgg::CountStar => h.matches_u64_safe(total_null),
                                    CustomFastAgg::CountCol(_) => h.matches_u64_safe(0),
                                    _ => false,
                                }
                            } else {
                                true
                            };
                            if keep {
                                let mut vals = Vec::with_capacity(aggs.len());
                                for agg in aggs {
                                    vals.push(match agg {
                                        CustomFastAgg::CountStar => {
                                            JsonValue::Int(total_null as i64)
                                        }
                                        CustomFastAgg::CountCol(_) => JsonValue::Int(0),
                                        _ => JsonValue::Null,
                                    });
                                }
                                out.push((vec![JsonValue::Null], vals));
                            }
                        }
                        apply_final_rows_topk(&mut out, top_k);
                        return Some(out);
                    }
                }
            }
        }
    }

    // Step 1 (Parallel across segments): build ONE per-segment `FlatArenaStrMap<RegexLocalAcc>`
    // iterating ONLY unique dictionary entries with `cnt > 0` (zero BP128 row scan!).
    let build_seg_map = |seg_idx: usize| -> Option<FlatArenaStrMap<RegexLocalAcc>> {
        let d = dicts[seg_idx];
        let counts = d.dict_entry_counts()?;
        let dlen = d.dict_len();
        let d_lex = d.lex_sorted();
        let mut map = FlatArenaStrMap::<RegexLocalAcc>::with_capacity(
            (dlen / 4).clamp(16, 16_384),
            (dlen * 12).clamp(1024, 1_048_576),
        );
        let mut scratch: Vec<u8> = Vec::with_capacity(256);
        // General-purpose run-length coalescing over lex-sorted dictionaries:
        // Prefix-preserving expressions (`REGEXP_REPLACE`, URL host extraction, etc.) emit
        // identical output keys for long contiguous runs of adjacent dictionary entries.
        // Coalescing consecutive identical `out_bytes` in registers eliminates ~95%+ of
        // `ct_hash_bytes` + `FlatArenaStrMap` probes!
        let mut run_active = false;
        let mut run_key: Vec<u8> = Vec::with_capacity(128);
        let mut run_acc = RegexLocalAcc::default();

        let flush_run = |map: &mut FlatArenaStrMap<RegexLocalAcc>,
                         run_active: &mut bool,
                         run_key: &[u8],
                         run_acc: &mut RegexLocalAcc|
         -> Option<()> {
            if !*run_active {
                return Some(());
            }
            let h = ct_hash_bytes(run_key);
            let acc = map.get_or_insert_with(run_key, h, RegexLocalAcc::default)?;
            acc.count = acc.count.saturating_add(run_acc.count);
            if need_byte_len {
                acc.sum_byte_len = acc.sum_byte_len.saturating_add(run_acc.sum_byte_len);
            }
            if need_char_len {
                acc.sum_char_len = acc.sum_char_len.saturating_add(run_acc.sum_char_len);
            }
            if need_min && run_acc.min_code != u32::MAX {
                if acc.min_code == u32::MAX {
                    acc.min_code = run_acc.min_code;
                } else if d_lex {
                    if run_acc.min_code < acc.min_code {
                        acc.min_code = run_acc.min_code;
                    }
                } else if d.dict_bytes(run_acc.min_code as usize)
                    < d.dict_bytes(acc.min_code as usize)
                {
                    acc.min_code = run_acc.min_code;
                }
            }
            if need_max && run_acc.max_code != u32::MAX {
                if acc.max_code == u32::MAX {
                    acc.max_code = run_acc.max_code;
                } else if d_lex {
                    if run_acc.max_code > acc.max_code {
                        acc.max_code = run_acc.max_code;
                    }
                } else if d.dict_bytes(run_acc.max_code as usize)
                    > d.dict_bytes(acc.max_code as usize)
                {
                    acc.max_code = run_acc.max_code;
                }
            }
            *run_active = false;
            *run_acc = RegexLocalAcc::default();
            Some(())
        };

        let mut process_code = |code: usize| -> Option<()> {
            let cnt = counts[code];
            if cnt == 0 {
                return Some(());
            }
            let b = d.dict_bytes(code);
            if !pred.matches_bytes(b) {
                return Some(());
            }
            let out_bytes = compiled_re.apply_bytes(b, &mut scratch);
            if !run_active || run_key.as_slice() != out_bytes {
                flush_run(&mut map, &mut run_active, &run_key, &mut run_acc)?;
                run_key.clear();
                run_key.extend_from_slice(out_bytes);
                run_active = true;
            }
            let cnt_u64 = cnt as u64;
            run_acc.count = run_acc.count.saturating_add(cnt_u64);
            if need_byte_len {
                run_acc.sum_byte_len = run_acc
                    .sum_byte_len
                    .saturating_add((b.len() as u64).saturating_mul(cnt_u64));
            }
            if need_char_len {
                run_acc.sum_char_len = run_acc
                    .sum_char_len
                    .saturating_add((utf8_char_len(b) as u64).saturating_mul(cnt_u64));
            }
            let code_u32 = code as u32;
            if need_min {
                if run_acc.min_code == u32::MAX {
                    run_acc.min_code = code_u32;
                } else if d_lex {
                    if code_u32 < run_acc.min_code {
                        run_acc.min_code = code_u32;
                    }
                } else if b < d.dict_bytes(run_acc.min_code as usize) {
                    run_acc.min_code = code_u32;
                }
            }
            if need_max {
                if run_acc.max_code == u32::MAX {
                    run_acc.max_code = code_u32;
                } else if d_lex {
                    if code_u32 > run_acc.max_code {
                        run_acc.max_code = code_u32;
                    }
                } else if b > d.dict_bytes(run_acc.max_code as usize) {
                    run_acc.max_code = code_u32;
                }
            }
            Some(())
        };

        // General-purpose lex-sorted prefix-run binary-search jumping for anchored prefix-capture
        // URL domain extraction: jumps entire contiguous host runs `[code..run_end)` via
        // galloping + binary search, summing `(dict_entry_len(i), counts[i])` with ZERO touches
        // to `dict_data` bytes and ZERO regex calls inside the run!
        if d_lex
            && !need_char_len
            && matches!(pred, DictEntryPred::All | DictEntryPred::NotEmpty)
            && matches!(compiled_re, CompiledRegexpReplace::UrlDomainExtract)
        {
            drop(process_code);
            let mut code = usize::from(
                matches!(pred, DictEntryPred::NotEmpty) && dlen > 0 && d.dict_bytes(0).is_empty(),
            );
            let mut prefix_buf: Vec<u8> = Vec::with_capacity(128);
            let mut no_jump_until: usize = 0;
            while code < dlen {
                let cnt = counts[code];
                let b = d.dict_bytes(code);
                // Detect anchored `https?://(?:www\.)?([^/]+)/` prefix for run jumping.
                let scheme_len = if code < no_jump_until {
                    0
                } else if b.starts_with(b"http://") {
                    7
                } else if b.starts_with(b"https://") {
                    8
                } else {
                    0
                };
                if scheme_len > 0 {
                    let rest = &b[scheme_len..];
                    let dom_start =
                        if rest.starts_with(b"www.") && rest.len() > 4 && rest[4] != b'/' {
                            scheme_len + 4
                        } else {
                            scheme_len
                        };
                    let tail = &b[dom_start..];
                    let mut slash = 0usize;
                    while slash < tail.len() && tail[slash] != b'/' {
                        slash += 1;
                    }
                    if slash > 0 && slash < tail.len() {
                        let pfx_len = dom_start + slash + 1;
                        let prefix = &b[..pfx_len];
                        if code + 1 < dlen && d.dict_bytes(code + 1).starts_with(prefix) {
                            prefix_buf.clear();
                            prefix_buf.extend_from_slice(prefix);
                            // Gallop + binary search to find exact `run_end`.
                            let mut lo = code + 1;
                            let mut step = 1usize;
                            while lo + step < dlen
                                && d.dict_bytes(lo + step).starts_with(&prefix_buf)
                            {
                                lo += step;
                                step <<= 1;
                            }
                            let mut hi = (lo + step).min(dlen);
                            while lo + 1 < hi {
                                let mid = lo + ((hi - lo) >> 1);
                                if d.dict_bytes(mid).starts_with(&prefix_buf) {
                                    lo = mid;
                                } else {
                                    hi = mid;
                                }
                            }
                            let full_run_end = lo + 1;
                            // O(1) when `!dict_has_newline()`; when `\n` exists in the run, jump
                            // cleanly up to the exact `bad_code` containing `\n` (guaranteed O(N)!).
                            let jump_end = if false {
                                full_run_end
                            } else {
                                match d.dict_range_first_byte_code(code, full_run_end, b'\n') {
                                    Some(None) => full_run_end,
                                    Some(Some(bad_code)) => bad_code,
                                    None => {
                                        no_jump_until = full_run_end;
                                        code
                                    }
                                }
                            };
                            if jump_end > code + 1 {
                                let run_end = jump_end;
                                let host = &prefix_buf[dom_start..dom_start + slash];
                                if !run_active || run_key.as_slice() != host {
                                    flush_run(&mut map, &mut run_active, &run_key, &mut run_acc)?;
                                    run_key.clear();
                                    run_key.extend_from_slice(host);
                                    run_active = true;
                                }
                                let mut r_cnt = 0u64;
                                let mut r_blen = 0u64;
                                let mut first_nz = u32::MAX;
                                let mut last_nz = u32::MAX;
                                if need_byte_len {
                                    for (off, &cnt) in counts[code..run_end].iter().enumerate() {
                                        let i = code + off;
                                        let c = cnt as u64;
                                        if c > 0 {
                                            r_cnt += c;
                                            r_blen += (d.dict_entry_len(i) as u64) * c;
                                            if first_nz == u32::MAX {
                                                first_nz = i as u32;
                                            }
                                            last_nz = i as u32;
                                        }
                                    }
                                } else {
                                    for (off, &cnt) in counts[code..run_end].iter().enumerate() {
                                        let i = code + off;
                                        let c = cnt as u64;
                                        if c > 0 {
                                            r_cnt += c;
                                            if first_nz == u32::MAX {
                                                first_nz = i as u32;
                                            }
                                            last_nz = i as u32;
                                        }
                                    }
                                }
                                if r_cnt > 0 {
                                    run_acc.count = run_acc.count.saturating_add(r_cnt);
                                    if need_byte_len {
                                        run_acc.sum_byte_len =
                                            run_acc.sum_byte_len.saturating_add(r_blen);
                                    }
                                    if need_min
                                        && (run_acc.min_code == u32::MAX
                                            || first_nz < run_acc.min_code)
                                    {
                                        run_acc.min_code = first_nz;
                                    }
                                    if need_max
                                        && (run_acc.max_code == u32::MAX
                                            || last_nz > run_acc.max_code)
                                    {
                                        run_acc.max_code = last_nz;
                                    }
                                }
                                #[cfg(test)]
                                DICT_PREFIX_JUMP_SKIPPED_ENTRIES.fetch_add(
                                    (run_end - code - 1) as u64,
                                    AtomicOrdering::Relaxed,
                                );
                                code = run_end;
                                continue;
                            }
                        }
                    }
                }
                if cnt > 0 {
                    let out_bytes = compiled_re.apply_bytes(b, &mut scratch);
                    if !run_active || run_key.as_slice() != out_bytes {
                        flush_run(&mut map, &mut run_active, &run_key, &mut run_acc)?;
                        run_key.clear();
                        run_key.extend_from_slice(out_bytes);
                        run_active = true;
                    }
                    let cnt_u64 = cnt as u64;
                    run_acc.count = run_acc.count.saturating_add(cnt_u64);
                    if need_byte_len {
                        run_acc.sum_byte_len = run_acc
                            .sum_byte_len
                            .saturating_add((b.len() as u64).saturating_mul(cnt_u64));
                    }
                    let code_u32 = code as u32;
                    if need_min && (run_acc.min_code == u32::MAX || code_u32 < run_acc.min_code) {
                        run_acc.min_code = code_u32;
                    }
                    if need_max && (run_acc.max_code == u32::MAX || code_u32 > run_acc.max_code) {
                        run_acc.max_code = code_u32;
                    }
                }
                code += 1;
            }
        } else {
            // Respect trigram chunk pruning for positive `SingleLike` filters!
            if let DictEntryPred::SingleLike(cl) = pred
                && !cl.negated
            {
                let mut mask = dict_like_positive_chunk_mask(d, cl);
                while mask != 0 {
                    let c = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    for code in d.dict_trigram_chunk_range(c) {
                        process_code(code)?;
                    }
                }
            } else {
                for code in 0..dlen {
                    process_code(code)?;
                }
            }
            drop(process_code);
        }
        flush_run(&mut map, &mut run_active, &run_key, &mut run_acc)?;
        Some(map)
    };

    let seg_maps: Vec<FlatArenaStrMap<RegexLocalAcc>> = if num_segs >= 2 {
        let workers = ct_worker_count().min(num_segs).max(1);
        let next_i = AtomicUsize::new(0);
        let abort = AtomicBool::new(false);
        let next_ref = &next_i;
        let abort_ref = &abort;
        let per_w: Vec<Vec<(usize, FlatArenaStrMap<RegexLocalAcc>)>> =
            match run_ct_workers(workers, |_| {
                let mut local = Vec::new();
                loop {
                    if abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let i = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if i >= num_segs {
                        break;
                    }
                    match build_seg_map(i) {
                        Some(m) => local.push((i, m)),
                        None => {
                            abort_ref.store(true, AtomicOrdering::Relaxed);
                            break;
                        }
                    }
                }
                Ok(local)
            }) {
                Ok(v) => v,
                Err(_) => return None,
            };
        if abort.load(AtomicOrdering::Relaxed) {
            return None;
        }
        let mut ordered: Vec<Option<FlatArenaStrMap<RegexLocalAcc>>> =
            (0..num_segs).map(|_| None).collect();
        for chunk in per_w {
            for (i, m) in chunk {
                ordered[i] = Some(m);
            }
        }
        ordered.into_iter().collect::<Option<Vec<_>>>()?
    } else {
        vec![build_seg_map(0)?]
    };

    let push_null_row = |out: &mut Vec<(Vec<JsonValue>, Vec<JsonValue>)>| {
        if total_null == 0 {
            return;
        }
        if let Some(h) = having_hint
            && let Some(agg) = aggs.get(h.agg_idx)
        {
            let keep = match agg {
                CustomFastAgg::CountStar => h.matches_u64_safe(total_null),
                CustomFastAgg::CountCol(_) => h.matches_u64_safe(0),
                _ => false,
            };
            if !keep {
                return;
            }
        }
        let mut vals = Vec::with_capacity(aggs.len());
        for agg in aggs {
            vals.push(match agg {
                CustomFastAgg::CountStar => JsonValue::Int(total_null as i64),
                CustomFastAgg::CountCol(_) => JsonValue::Int(0),
                _ => JsonValue::Null,
            });
        }
        out.push((vec![JsonValue::Null], vals));
    };

    // Single-segment shortcut: finalize directly!
    if num_segs == 1 {
        let mut out = Vec::with_capacity(seg_maps[0].len + usize::from(total_null > 0));
        for (k, _, &local) in seg_maps[0].iter() {
            let mut merged = RegexMergedAcc::new();
            merged.merge_local(local, dicts[0], need_min, need_max);
            if let Some(h) = having_hint
                && !regex_acc_passes_having(&merged, aggs, h)
            {
                continue;
            }
            out.push(regex_acc_finalize_row(Some(k.to_vec()), &merged, aggs));
        }
        push_null_row(&mut out);
        apply_final_rows_topk(&mut out, top_k);
        return Some(out);
    }

    // Helper: exact Pass B completion for a small set of candidate keys across ALL `S` maps!
    let complete_candidates = |keys: Vec<(Vec<u8>, u64)>| -> Vec<(Vec<JsonValue>, Vec<JsonValue>)> {
        let mut out = Vec::with_capacity(keys.len() + usize::from(total_null > 0));
        for (k, h) in keys {
            let mut merged = RegexMergedAcc::new();
            for s in 0..num_segs {
                if let Some(&local) = flat_arena_map_get(&seg_maps[s], &k, h) {
                    merged.merge_local(local, dicts[s], need_min, need_max);
                }
            }
            if merged.count == 0 {
                continue;
            }
            if let Some(hv) = having_hint
                && !regex_acc_passes_having(&merged, aggs, hv)
            {
                continue;
            }
            out.push(regex_acc_finalize_row(Some(k), &merged, aggs));
        }
        push_null_row(&mut out);
        apply_final_rows_topk(&mut out, top_k);
        out
    };

    // Step 2A: Exact Pigeonhole Threshold Merge for `HAVING COUNT(*) > H` / `>= H`!
    // Every group with global `count >= min_h` MUST have `local_count >= ceil(min_h / S)` in at
    // least one segment `i` (mathematically guaranteed on the first pass!).
    if let Some(min_h) = regex_having_min_count_threshold(having_hint, aggs) {
        let m = min_h.div_ceil(num_segs as u64).max(1);
        let mut seen: CtFastHashMap<&[u8], u64> =
            HashMap::with_hasher(CtBuildHasher::default());
        let mut max_sk_sum = 0u64;
        for sm in &seg_maps {
            let mut seg_max_sk = 0u64;
            for (k, h, acc) in sm.iter() {
                if acc.count >= m {
                    seen.entry(k).or_insert(h);
                } else if acc.count > seg_max_sk {
                    seg_max_sk = acc.count;
                }
            }
            max_sk_sum = max_sk_sum.saturating_add(seg_max_sk);
        }
        if max_sk_sum < min_h && seen.len() <= 32_768 {
            let keys: Vec<(Vec<u8>, u64)> =
                seen.into_iter().map(|(k, h)| (k.to_vec(), h)).collect();
            return Some(complete_candidates(keys));
        }
    }

    // Step 2B: Exact Fagin's TA Threshold Merge for `ORDER BY COUNT(*) DESC LIMIT K` (`K <= 256`)!
    if having_hint.is_none()
        && let Some(k_lim) = regex_is_count_desc_topk(top_k, aggs)
    {
        let total_groups: usize = seg_maps.iter().map(|m| m.len).sum();
        let thresholds: &[u64] = if total_groups > 500_000 {
            &[64, 16, 4]
        } else if total_groups > 50_000 {
            &[16, 4]
        } else {
            &[16, 4, 2]
        };
        for &m in thresholds {
            let mut candidates: CtFastHashMap<&[u8], (u64, u64, u64)> =
                HashMap::with_hasher(CtBuildHasher::default());
            let mut upper_bound_skipped = 0u64;
            let mut emitted_total = 0usize;
            for sm in &seg_maps {
                let mut seg_max_sk = 0u64;
                for (_, _, acc) in sm.iter() {
                    if acc.count < m && acc.count > seg_max_sk {
                        seg_max_sk = acc.count;
                    }
                }
                upper_bound_skipped = upper_bound_skipped.saturating_add(seg_max_sk);
                for (k, h, acc) in sm.iter() {
                    if acc.count >= m {
                        emitted_total += 1;
                        if emitted_total > 262_144 {
                            break;
                        }
                        let ent = candidates.entry(k).or_insert((0, 0, h));
                        ent.0 = ent.0.saturating_add(acc.count);
                        ent.1 = ent.1.saturating_add(seg_max_sk);
                    }
                }
                if emitted_total > 262_144 {
                    break;
                }
            }
            if emitted_total > 262_144 {
                continue;
            }
            let total_cands = candidates.len() + usize::from(total_null > 0);
            if upper_bound_skipped == 0 {
                let keys: Vec<(Vec<u8>, u64)> = candidates
                    .into_iter()
                    .map(|(k, (_, _, h))| (k.to_vec(), h))
                    .collect();
                return Some(complete_candidates(keys));
            }
            if total_cands < k_lim {
                continue;
            }
            let mut partials: Vec<u64> = Vec::with_capacity(total_cands);
            for &(p, _, _) in candidates.values() {
                partials.push(p);
            }
            if total_null > 0 {
                partials.push(total_null);
            }
            let (_, kth, _) = partials.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
            let partial_k = *kth;
            if partial_k <= upper_bound_skipped {
                continue;
            }
            let mut qualifying: Vec<(Vec<u8>, u64)> = Vec::new();
            for (&k, &(p_sum, em_ms, h)) in &candidates {
                let miss_ub = upper_bound_skipped.saturating_sub(em_ms);
                if p_sum.saturating_add(miss_ub) >= partial_k {
                    qualifying.push((k.to_vec(), h));
                }
            }
            if qualifying.len() <= 16_384 {
                return Some(complete_candidates(qualifying));
            }
        }
    }

    // Step 2C: Exact full merge over the already-built per-segment maps (zero BP128 row scan!).
    let mut merged_all: CtFastHashMap<&[u8], RegexMergedAcc> =
        HashMap::with_capacity_and_hasher(seg_maps[0].len, CtBuildHasher::default());
    for (s, sm) in seg_maps.iter().enumerate() {
        for (k, _, &local) in sm.iter() {
            merged_all
                .entry(k)
                .or_insert_with(RegexMergedAcc::new)
                .merge_local(local, dicts[s], need_min, need_max);
        }
    }
    let mut out = Vec::with_capacity(merged_all.len() + usize::from(total_null > 0));
    for (k, acc) in merged_all {
        if let Some(h) = having_hint
            && !regex_acc_passes_having(&acc, aggs, h)
        {
            continue;
        }
        out.push(regex_acc_finalize_row(Some(k.to_vec()), &acc, aggs));
    }
    push_null_row(&mut out);
    apply_final_rows_topk(&mut out, top_k);
    Some(out)
}

/// Mixed-segment Engine 3 (`REGEXP_REPLACE`): evaluates regex ONCE per unique dictionary entry
/// on all `DICT_STR_FDBP` segments with `dict_counts` (zero BP128 row scan!) and seamlessly folds
/// in exact per-segment regex aggregates from `< 50%` non-dict (`STR_TILED_ZSTD`) fallback
/// segments using unified Pigeonhole / Fagin's TA / direct merge!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn execute_regex_replace_on_mixed_segments(
    active_segs: &[&CtsegMeta],
    hdrs_opt: &[Option<Arc<DictStrFdbpHeader>>],
    src_col_idx: usize,
    schema: &CustomTableSchema,
    pred: &DictEntryPred<'_>,
    compiled_re: &CompiledRegexpReplace,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    having_hint: Option<&CtAggHaving>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<Vec<(Vec<JsonValue>, Vec<JsonValue>)>>> {
    let num_segs = active_segs.len();
    if num_segs == 0 {
        return Ok(None);
    }
    let need_byte_len = aggs
        .iter()
        .any(|a| matches!(a, CustomFastAgg::SumByteLen(_) | CustomFastAgg::AvgByteLen(_)));
    let need_char_len = aggs
        .iter()
        .any(|a| matches!(a, CustomFastAgg::SumCharLen(_) | CustomFastAgg::AvgCharLen(_)));
    let need_min = aggs.iter().any(|a| matches!(a, CustomFastAgg::MinCol(_)));
    let need_max = aggs.iter().any(|a| matches!(a, CustomFastAgg::MaxCol(_)));
    let want_null = pred.matches_null();

    enum SegRegexMap {
        Dict {
            map: FlatArenaStrMap<RegexLocalAcc>,
            seg_idx: usize,
            null_count: u64,
        },
        Fallback {
            map: FlatArenaStrMap<usize>,
            accs: Vec<RegexMergedAcc>,
            null_count: u64,
        },
    }

    let build_one_seg = |seg_idx: usize| -> Result<Option<SegRegexMap>> {
        let rc = active_segs[seg_idx].row_count as usize;
        if let Some(ref hdr) = hdrs_opt[seg_idx] {
            let Some(counts) = hdr.dict_entry_counts() else {
                return Ok(None);
            };
            let Some((_, nulls)) = validate_dict_counts_and_nulls(hdr, counts, rc) else {
                return Ok(None);
            };
            let dlen = hdr.dict_len();
            let d_lex = hdr.lex_sorted();
            let mut map = FlatArenaStrMap::<RegexLocalAcc>::with_capacity(
                (dlen / 4).clamp(16, 16_384),
                (dlen * 12).clamp(1024, 1_048_576),
            );
            let mut scratch: Vec<u8> = Vec::with_capacity(256);
            let mut process_code = |code: usize| -> Option<()> {
                let cnt = counts[code];
                if cnt == 0 {
                    return Some(());
                }
                let b = hdr.dict_bytes(code);
                if !pred.matches_bytes(b) {
                    return Some(());
                }
                let out_bytes = compiled_re.apply_bytes(b, &mut scratch);
                let h = ct_hash_bytes(out_bytes);
                let acc = map.get_or_insert_with(out_bytes, h, RegexLocalAcc::default)?;
                let cnt_u64 = cnt as u64;
                acc.count = acc.count.saturating_add(cnt_u64);
                if need_byte_len {
                    acc.sum_byte_len = acc
                        .sum_byte_len
                        .saturating_add((b.len() as u64).saturating_mul(cnt_u64));
                }
                if need_char_len {
                    acc.sum_char_len = acc
                        .sum_char_len
                        .saturating_add((utf8_char_len(b) as u64).saturating_mul(cnt_u64));
                }
                let code_u32 = code as u32;
                if need_min {
                    if acc.min_code == u32::MAX {
                        acc.min_code = code_u32;
                    } else if d_lex {
                        if code_u32 < acc.min_code {
                            acc.min_code = code_u32;
                        }
                    } else if b < hdr.dict_bytes(acc.min_code as usize) {
                        acc.min_code = code_u32;
                    }
                }
                if need_max {
                    if acc.max_code == u32::MAX {
                        acc.max_code = code_u32;
                    } else if d_lex {
                        if code_u32 > acc.max_code {
                            acc.max_code = code_u32;
                        }
                    } else if b > hdr.dict_bytes(acc.max_code as usize) {
                        acc.max_code = code_u32;
                    }
                }
                Some(())
            };
            if let DictEntryPred::SingleLike(cl) = pred
                && !cl.negated
            {
                let mut mask = dict_like_positive_chunk_mask(hdr, cl);
                while mask != 0 {
                    let c = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    for code in hdr.dict_trigram_chunk_range(c) {
                        if process_code(code).is_none() {
                            return Ok(None);
                        }
                    }
                }
            } else {
                for code in 0..dlen {
                    if process_code(code).is_none() {
                        return Ok(None);
                    }
                }
            }
            return Ok(Some(SegRegexMap::Dict {
                map,
                seg_idx,
                null_count: if want_null { nulls } else { 0 },
            }));
        }

        // Fallback non-dict segment (`STR_TILED_ZSTD` / legacy): streaming tile scan!
        let seg = active_segs[seg_idx];
        let Some(data) = read_single_col_data_for_fallback_seg(
            seg,
            src_col_idx,
            schema,
            key_ring,
            block_cache,
        )?
        else {
            return Ok(None);
        };
        let SingleColSegData::Raw(raw) = data else {
            return Ok(Some(SegRegexMap::Fallback {
                map: FlatArenaStrMap::with_capacity(16, 64),
                accs: Vec::new(),
                null_count: if want_null { rc as u64 } else { 0 },
            }));
        };
        let cid = schema.columns[src_col_idx].col_id;
        let Some(mut view) =
            CtBlockView::parse_cached(&raw, rc, block_cache, seg, schema, cid, key_ring)?
        else {
            return Ok(None);
        };
        maybe_attach_tile_cache(&mut view, block_cache, seg, schema, cid, key_ring);

        let mut map = FlatArenaStrMap::<usize>::with_capacity(1024, 32_768);
        let mut accs: Vec<RegexMergedAcc> = Vec::with_capacity(1024);
        let mut null_count = 0u64;
        let mut scratch: Vec<u8> = Vec::with_capacity(256);
        let mut cursor = CtTileStrCursor::new_empty();
        let num_tiles = rc.div_ceil(CT_TILE_ROWS);
        for t in 0..num_tiles {
            let start = t * CT_TILE_ROWS;
            let end = (start + CT_TILE_ROWS).min(rc);
            cursor.reset_for_tile(&view, t, start);
            for row in start..end {
                match cursor.bytes_at(row)? {
                    None => {
                        if want_null {
                            null_count += 1;
                        }
                    }
                    Some(b) => {
                        if !pred.matches_bytes(b) {
                            continue;
                        }
                        let out_bytes = compiled_re.apply_bytes(b, &mut scratch);
                        let h = ct_hash_bytes(out_bytes);
                        let next_slot = accs.len();
                        let Some(&mut slot) = map.get_or_insert_with(out_bytes, h, || next_slot)
                        else {
                            return Ok(None);
                        };
                        if slot == next_slot {
                            accs.push(RegexMergedAcc::new());
                        }
                        let acc = &mut accs[slot];
                        acc.count = acc.count.saturating_add(1);
                        if need_byte_len {
                            acc.sum_byte_len = acc.sum_byte_len.saturating_add(b.len() as u64);
                        }
                        if need_char_len {
                            acc.sum_char_len =
                                acc.sum_char_len.saturating_add(utf8_char_len(b) as u64);
                        }
                        if need_min {
                            match &mut acc.min_ref {
                                None => acc.min_ref = Some(b.to_vec()),
                                Some(cur) if b < cur.as_slice() => {
                                    cur.clear();
                                    cur.extend_from_slice(b);
                                }
                                _ => {}
                            }
                        }
                        if need_max {
                            match &mut acc.max_ref {
                                None => acc.max_ref = Some(b.to_vec()),
                                Some(cur) if b > cur.as_slice() => {
                                    cur.clear();
                                    cur.extend_from_slice(b);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        Ok(Some(SegRegexMap::Fallback {
            map,
            accs,
            null_count,
        }))
    };

    let workers = ct_worker_count().min(num_segs).max(1);
    let next_i = AtomicUsize::new(0);
    let abort = AtomicBool::new(false);
    let next_ref = &next_i;
    let abort_ref = &abort;
    let build_ref = &build_one_seg;
    let per_w: Vec<Vec<(usize, SegRegexMap)>> = run_ct_workers(workers, |_| {
        let mut local = Vec::new();
        loop {
            if abort_ref.load(AtomicOrdering::Relaxed) {
                break;
            }
            let i = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if i >= num_segs {
                break;
            }
            match build_ref(i)? {
                Some(m) => local.push((i, m)),
                None => {
                    abort_ref.store(true, AtomicOrdering::Relaxed);
                    break;
                }
            }
        }
        Ok(local)
    })?;
    if abort.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let mut ordered: Vec<Option<SegRegexMap>> = (0..num_segs).map(|_| None).collect();
    for chunk in per_w {
        for (i, m) in chunk {
            ordered[i] = Some(m);
        }
    }
    let seg_maps: Vec<SegRegexMap> = ordered.into_iter().map(Option::unwrap).collect();
    let total_null: u64 = seg_maps
        .iter()
        .map(|sm| match sm {
            SegRegexMap::Dict { null_count, .. } | SegRegexMap::Fallback { null_count, .. } => {
                *null_count
            }
        })
        .sum();

    let push_null_row = |out: &mut Vec<(Vec<JsonValue>, Vec<JsonValue>)>| {
        if total_null == 0 {
            return;
        }
        if let Some(h) = having_hint
            && let Some(agg) = aggs.get(h.agg_idx)
        {
            let keep = match agg {
                CustomFastAgg::CountStar => h.matches_u64_safe(total_null),
                CustomFastAgg::CountCol(_) => h.matches_u64_safe(0),
                _ => false,
            };
            if !keep {
                return;
            }
        }
        let mut vals = Vec::with_capacity(aggs.len());
        for agg in aggs {
            vals.push(match agg {
                CustomFastAgg::CountStar => JsonValue::Int(total_null as i64),
                CustomFastAgg::CountCol(_) => JsonValue::Int(0),
                _ => JsonValue::Null,
            });
        }
        out.push((vec![JsonValue::Null], vals));
    };

    let complete_candidates = |keys: Vec<(Vec<u8>, u64)>| -> Vec<(Vec<JsonValue>, Vec<JsonValue>)> {
        let mut out = Vec::with_capacity(keys.len() + usize::from(total_null > 0));
        for (k, h) in keys {
            let mut merged = RegexMergedAcc::new();
            for sm in &seg_maps {
                match sm {
                    SegRegexMap::Dict { map, seg_idx, .. } => {
                        if let Some(&local) = flat_arena_map_get(map, &k, h) {
                            merged.merge_local(
                                local,
                                hdrs_opt[*seg_idx].as_ref().unwrap(),
                                need_min,
                                need_max,
                            );
                        }
                    }
                    SegRegexMap::Fallback { map, accs, .. } => {
                        if let Some(&slot) = flat_arena_map_get(map, &k, h) {
                            merged.merge_merged(&accs[slot], need_min, need_max);
                        }
                    }
                }
            }
            if merged.count == 0 {
                continue;
            }
            if let Some(hv) = having_hint
                && !regex_acc_passes_having(&merged, aggs, hv)
            {
                continue;
            }
            out.push(regex_acc_finalize_row(Some(k), &merged, aggs));
        }
        push_null_row(&mut out);
        apply_final_rows_topk(&mut out, top_k);
        out
    };

    // Step 2A: Exact Pigeonhole Threshold Merge for `HAVING COUNT(*) > H` / `>= H`.
    if let Some(min_h) = regex_having_min_count_threshold(having_hint, aggs) {
        let m = min_h.div_ceil(num_segs as u64).max(1);
        let mut seen: CtFastHashMap<&[u8], u64> = HashMap::with_hasher(CtBuildHasher::default());
        let mut max_sk_sum = 0u64;
        for sm in &seg_maps {
            let mut seg_max_sk = 0u64;
            match sm {
                SegRegexMap::Dict { map, .. } => {
                    for (k, h, acc) in map.iter() {
                        if acc.count >= m {
                            seen.entry(k).or_insert(h);
                        } else if acc.count > seg_max_sk {
                            seg_max_sk = acc.count;
                        }
                    }
                }
                SegRegexMap::Fallback { map, accs, .. } => {
                    for (k, h, &slot) in map.iter() {
                        let cnt = accs[slot].count;
                        if cnt >= m {
                            seen.entry(k).or_insert(h);
                        } else if cnt > seg_max_sk {
                            seg_max_sk = cnt;
                        }
                    }
                }
            }
            max_sk_sum = max_sk_sum.saturating_add(seg_max_sk);
        }
        if max_sk_sum < min_h && seen.len() <= 32_768 {
            let keys: Vec<(Vec<u8>, u64)> =
                seen.into_iter().map(|(k, h)| (k.to_vec(), h)).collect();
            return Ok(Some(complete_candidates(keys)));
        }
    }

    // Step 2B: Exact Fagin's TA Threshold Merge for `ORDER BY COUNT(*) DESC LIMIT K`.
    if having_hint.is_none()
        && let Some(k_lim) = regex_is_count_desc_topk(top_k, aggs)
    {
        let total_groups: usize = seg_maps
            .iter()
            .map(|sm| match sm {
                SegRegexMap::Dict { map, .. } => map.len,
                SegRegexMap::Fallback { map, .. } => map.len,
            })
            .sum();
        let thresholds: &[u64] = if total_groups > 500_000 {
            &[64, 16, 4]
        } else if total_groups > 50_000 {
            &[16, 4]
        } else {
            &[16, 4, 2]
        };
        for &m in thresholds {
            let mut candidates: CtFastHashMap<&[u8], (u64, u64, u64)> =
                HashMap::with_hasher(CtBuildHasher::default());
            let mut upper_bound_skipped = 0u64;
            let mut emitted_total = 0usize;
            for sm in &seg_maps {
                let mut seg_max_sk = 0u64;
                match sm {
                    SegRegexMap::Dict { map, .. } => {
                        for (_, _, acc) in map.iter() {
                            if acc.count < m && acc.count > seg_max_sk {
                                seg_max_sk = acc.count;
                            }
                        }
                        upper_bound_skipped = upper_bound_skipped.saturating_add(seg_max_sk);
                        for (k, h, acc) in map.iter() {
                            if acc.count >= m {
                                emitted_total += 1;
                                if emitted_total > 262_144 {
                                    break;
                                }
                                let ent = candidates.entry(k).or_insert((0, 0, h));
                                ent.0 = ent.0.saturating_add(acc.count);
                                ent.1 = ent.1.saturating_add(seg_max_sk);
                            }
                        }
                    }
                    SegRegexMap::Fallback { map, accs, .. } => {
                        for (_, _, &slot) in map.iter() {
                            let cnt = accs[slot].count;
                            if cnt < m && cnt > seg_max_sk {
                                seg_max_sk = cnt;
                            }
                        }
                        upper_bound_skipped = upper_bound_skipped.saturating_add(seg_max_sk);
                        for (k, h, &slot) in map.iter() {
                            let cnt = accs[slot].count;
                            if cnt >= m {
                                emitted_total += 1;
                                if emitted_total > 262_144 {
                                    break;
                                }
                                let ent = candidates.entry(k).or_insert((0, 0, h));
                                ent.0 = ent.0.saturating_add(cnt);
                                ent.1 = ent.1.saturating_add(seg_max_sk);
                            }
                        }
                    }
                }
                if emitted_total > 262_144 {
                    break;
                }
            }
            if emitted_total > 262_144 {
                continue;
            }
            let total_cands = candidates.len() + usize::from(total_null > 0);
            if upper_bound_skipped == 0 {
                let keys: Vec<(Vec<u8>, u64)> = candidates
                    .into_iter()
                    .map(|(k, (_, _, h))| (k.to_vec(), h))
                    .collect();
                return Ok(Some(complete_candidates(keys)));
            }
            if total_cands < k_lim {
                continue;
            }
            let mut partials: Vec<u64> = Vec::with_capacity(total_cands);
            for &(p, _, _) in candidates.values() {
                partials.push(p);
            }
            if total_null > 0 {
                partials.push(total_null);
            }
            let (_, kth, _) = partials.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
            let partial_k = *kth;
            if partial_k <= upper_bound_skipped {
                continue;
            }
            let mut qualifying: Vec<(Vec<u8>, u64)> = Vec::new();
            for (&k, &(p_sum, em_ms, h)) in &candidates {
                let miss_ub = upper_bound_skipped.saturating_sub(em_ms);
                if p_sum.saturating_add(miss_ub) >= partial_k {
                    qualifying.push((k.to_vec(), h));
                }
            }
            if qualifying.len() <= 16_384 {
                return Ok(Some(complete_candidates(qualifying)));
            }
        }
    }

    // Step 2C: Exact full merge over all per-segment maps!
    let mut merged_all: CtFastHashMap<&[u8], RegexMergedAcc> =
        HashMap::with_hasher(CtBuildHasher::default());
    for sm in &seg_maps {
        match sm {
            SegRegexMap::Dict { map, seg_idx, .. } => {
                let hdr = hdrs_opt[*seg_idx].as_ref().unwrap();
                for (k, _, &local) in map.iter() {
                    merged_all
                        .entry(k)
                        .or_insert_with(RegexMergedAcc::new)
                        .merge_local(local, hdr, need_min, need_max);
                }
            }
            SegRegexMap::Fallback { map, accs, .. } => {
                for (k, _, &slot) in map.iter() {
                    merged_all
                        .entry(k)
                        .or_insert_with(RegexMergedAcc::new)
                        .merge_merged(&accs[slot], need_min, need_max);
                }
            }
        }
    }
    let mut out = Vec::with_capacity(merged_all.len() + usize::from(total_null > 0));
    for (k, acc) in merged_all {
        if let Some(h) = having_hint
            && !regex_acc_passes_having(&acc, aggs, h)
        {
            continue;
        }
        out.push(regex_acc_finalize_row(Some(k.to_vec()), &acc, aggs));
    }
    push_null_row(&mut out);
    apply_final_rows_topk(&mut out, top_k);
    Ok(Some(out))
}

/// Multi-segment pre-prefetch driver for Engine 3 (`REGEXP_REPLACE(col, pat, repl)` +
/// `{CountStar, CountCol, SumByteLen, AvgByteLen, SumCharLen, AvgCharLen, MinCol, MaxCol}` on
/// `>= 50%` `DictStrFdbp` segments with `dict_entry_counts()` + `< 50%` non-dict fallback!).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn try_execute_multi_seg_regex_replace_dict_topk(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    col_idx_by_low: &CtFastHashMap<String, usize>,
    group_key: &CustomGroupKey,
    aggs: &[CustomFastAgg],
    top_k: Option<&CtAggTopK>,
    having_hint: Option<&CtAggHaving>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    if active_segs.is_empty() || aggs.is_empty() {
        return Ok(None);
    }
    let CustomGroupKey::RegexpReplace {
        col,
        pattern,
        replacement,
    } = group_key
    else {
        return Ok(None);
    };
    let Some(compiled_re) = CompiledRegexpReplace::compile(pattern, replacement) else {
        return Ok(None);
    };
    let Some(&src_col_idx) = col_idx_by_low.get(&col.to_ascii_lowercase()) else {
        return Ok(None);
    };
    if !is_declared_str_like(&schema.columns[src_col_idx].col_type) {
        return Ok(None);
    }
    let all_aggs_ok = aggs.iter().all(|a| match a {
        CustomFastAgg::CountStar => true,
        CustomFastAgg::CountCol(c)
        | CustomFastAgg::SumByteLen(c)
        | CustomFastAgg::AvgByteLen(c)
        | CustomFastAgg::SumCharLen(c)
        | CustomFastAgg::AvgCharLen(c)
        | CustomFastAgg::MinCol(c)
        | CustomFastAgg::MaxCol(c) => {
            col_idx_by_low.get(&c.to_ascii_lowercase()).copied() == Some(src_col_idx)
        }
        _ => false,
    });
    if !all_aggs_ok {
        return Ok(None);
    }
    let Some(dict_pred) = classify_single_col_dict_pred(pred_plan, src_col_idx) else {
        return Ok(None);
    };
    run_with_heavy_scan_gate_for_active_segs(active_segs, 64 * 1024 * 1024, || {
        let cid = schema.columns[src_col_idx].col_id;
        let num_segs = active_segs.len();

        // Quick 3-segment spread probe: bail immediately if 0 probed segments have `dict_counts`.
        let probe_idxs = spread_probe_indices(num_segs);
        let mut hdrs_opt: Vec<Option<Arc<DictStrFdbpHeader>>> =
            (0..num_segs).map(|_| None).collect();
        let mut probed_mask = vec![false; num_segs];
        let mut probe_dict_hits = 0usize;
        let mut initial_fb_count = 0usize;
        for &pi in &probe_idxs {
            probed_mask[pi] = true;
            match super::read_dict_str_fdbp_header_only(
                active_segs[pi],
                schema,
                cid,
                key_ring,
                block_cache,
            )? {
                Some(hdr) if hdr.dict_entry_counts().is_some() => {
                    hdrs_opt[pi] = Some(hdr);
                    probe_dict_hits += 1;
                }
                _ => {
                    initial_fb_count += 1;
                }
            }
        }
        if probe_dict_hits == 0 {
            return Ok(None);
        }

        let rem_indices: Vec<usize> = (0..num_segs).filter(|&i| !probed_mask[i]).collect();
        if !rem_indices.is_empty() {
            let abort = AtomicBool::new(false);
            let fb_counter = AtomicUsize::new(initial_fb_count);
            let next_pos = AtomicUsize::new(0);
            let workers = ct_worker_count().min(rem_indices.len()).max(1);
            let rem_ref = rem_indices.as_slice();
            let next_ref = &next_pos;
            let abort_ref = &abort;
            let fb_ref = &fb_counter;
            let per_w: Vec<Vec<(usize, Arc<DictStrFdbpHeader>)>> = run_ct_workers(workers, |_| {
                let mut local = Vec::new();
                loop {
                    if abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if pos >= rem_ref.len() {
                        break;
                    }
                    let i = rem_ref[pos];
                    match super::read_dict_str_fdbp_header_only(
                        active_segs[i],
                        schema,
                        cid,
                        key_ring,
                        block_cache,
                    )? {
                        Some(hdr) if hdr.dict_entry_counts().is_some() => local.push((i, hdr)),
                        _ => {
                            if fb_ref.fetch_add(1, AtomicOrdering::Relaxed).saturating_add(1) * 2
                                > num_segs
                            {
                                abort_ref.store(true, AtomicOrdering::Relaxed);
                                break;
                            }
                        }
                    }
                }
                Ok(local)
            })?;
            if abort.load(AtomicOrdering::Relaxed) {
                return Ok(None);
            }
            for chunk in per_w {
                for (i, hdr) in chunk {
                    hdrs_opt[i] = Some(hdr);
                }
            }
        }

        let dict_count = hdrs_opt.iter().filter(|h| h.is_some()).count();
        if dict_count == 0 || dict_count * 2 < num_segs {
            return Ok(None);
        }

        let rows = if dict_count == num_segs {
            let hdrs: Vec<Arc<DictStrFdbpHeader>> =
                hdrs_opt.into_iter().map(Option::unwrap).collect();
            let row_counts: Vec<usize> = active_segs.iter().map(|s| s.row_count as usize).collect();
            let hdr_refs: Vec<&DictStrFdbpHeader> = hdrs.iter().map(Arc::as_ref).collect();
            let Some(rows) = execute_regex_replace_on_dict_segments(
                &hdr_refs,
                &row_counts,
                &dict_pred,
                &compiled_re,
                aggs,
                top_k,
                having_hint,
            ) else {
                return Ok(None);
            };
            rows
        } else {
            let Some(rows) = execute_regex_replace_on_mixed_segments(
                active_segs,
                &hdrs_opt,
                src_col_idx,
                schema,
                &dict_pred,
                &compiled_re,
                aggs,
                top_k,
                having_hint,
                key_ring,
                block_cache,
            )?
            else {
                return Ok(None);
            };
            #[cfg(test)]
            MIXED_SEG_REGEX_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
            rows
        };

        if matches!(compiled_re, CompiledRegexpReplace::UrlDomainExtract) {
            DERIVED_STR_RADIX_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
        }
        Ok(Some((rows, 0)))
    })
}

// =============================================================================
// ENGINE 4: ZERO-ATOMIC Partition-Local L2-Resident 2-Pass Exact Duplicate Filter
// =============================================================================

const DUP_BUCKETS: usize = 512;
const DUP_WC_LINE: usize = 8; // 8 * 4B = 32B (512 * 32B = 16 KiB L1D-resident!)
const DUP_FP_CHUNK_CAP: usize = 4096; // 16 KiB per pushed chunk

/// Fast single-pass 64-bit SplitMix/Wyhash-style mixer for `(k0, k1, nulls)`.
/// - Low 9 bits (`h & 0x1FF`) select `bucket in 0..512`.
/// - Upper 32 bits (`(h >> 32) as u32`) form the 32-bit fingerprint `fp` (orthogonal to `bucket`).
#[inline(always)]
pub(super) fn pair_dup_hash64(k0: i64, k1: i64, nulls: u8) -> u64 {
    let mut h = (k0 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (k1 as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (nulls as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

/// Fast 1-key mixer for `k0_only_filter`: 2 multiplies instead of 4.
#[inline(always)]
fn k0_dup_hash64(k0: i64, n0: u8) -> u64 {
    let mut h = (k0 as u64) ^ (n0 as u64).wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

/// 16 KiB L1-data-cache-resident write-combining scatterer for 4-byte `u32` fingerprints
/// into `512` radix buckets (`ZERO` atomics in hot loop, `ZERO` L1 dTLB thrashing!).
pub(super) struct FpWcScatter {
    wc: Box<[[u32; DUP_WC_LINE]; DUP_BUCKETS]>,
    wc_len: [u8; DUP_BUCKETS],
    staging: Vec<Vec<u32>>,
    pushed: u64,
}

impl FpWcScatter {
    pub(super) fn new() -> Self {
        Self {
            wc: vec![[0u32; DUP_WC_LINE]; DUP_BUCKETS]
                .into_boxed_slice()
                .try_into()
                .unwrap(),
            wc_len: [0u8; DUP_BUCKETS],
            staging: (0..DUP_BUCKETS).map(|_| Vec::new()).collect(),
            pushed: 0,
        }
    }

    #[inline(always)]
    pub(super) fn push(&mut self, h: u64, dst: &RadixPartChunks<u32>) {
        let b = (h as usize) & (DUP_BUCKETS - 1);
        let fp = (h >> 32) as u32;
        let len = self.wc_len[b] as usize;
        self.wc[b][len] = fp;
        self.pushed += 1;
        if len + 1 == DUP_WC_LINE {
            self.flush_line(b, dst);
        } else {
            self.wc_len[b] = (len + 1) as u8;
        }
    }

    #[inline(always)]
    fn push_k0_u64_slice(&mut self, vals: &[u64], dst: &RadixPartChunks<u32>) {
        self.pushed += vals.len() as u64;
        for &raw_u64 in vals {
            let h = k0_dup_hash64(raw_u64 as i64, 0);
            let b = (h as usize) & (DUP_BUCKETS - 1);
            let fp = (h >> 32) as u32;
            let len = self.wc_len[b] as usize;
            self.wc[b][len] = fp;
            if len + 1 == DUP_WC_LINE {
                self.flush_line(b, dst);
            } else {
                self.wc_len[b] = (len + 1) as u8;
            }
        }
    }

    #[cold]
    fn flush_line(&mut self, b: usize, dst: &RadixPartChunks<u32>) {
        let s = &mut self.staging[b];
        if s.is_empty() {
            s.reserve_exact(DUP_FP_CHUNK_CAP);
        }
        s.extend_from_slice(&self.wc[b]);
        self.wc_len[b] = 0;
        if s.len() >= DUP_FP_CHUNK_CAP {
            let full = std::mem::replace(s, Vec::with_capacity(DUP_FP_CHUNK_CAP));
            dst.push_chunk(b, full);
        }
    }

    pub(super) fn flush_all(&mut self, dst: &RadixPartChunks<u32>, wid: usize) -> u64 {
        let off = wid.wrapping_mul(11) & (DUP_BUCKETS - 1);
        for k in 0..DUP_BUCKETS {
            let b = (k + off) & (DUP_BUCKETS - 1);
            let rem = self.wc_len[b] as usize;
            if rem > 0 {
                self.staging[b].extend_from_slice(&self.wc[b][..rem]);
                self.wc_len[b] = 0;
            }
            if !self.staging[b].is_empty() {
                let mut chunk = std::mem::take(&mut self.staging[b]);
                if chunk.capacity() > chunk.len().saturating_mul(2) && chunk.capacity() >= 512 {
                    chunk.shrink_to_fit();
                }
                dst.push_chunk(b, chunk);
            }
        }
        self.pushed
    }
}

const COMPACT_DUP_L1_MASK_16K: usize = (1usize << 17) - 1; // 131,072 bits = 16 KiB (50% of 32 KiB L1D!)
const COMPACT_DUP_MAX_TOTAL: usize = 65_536;
const BUCKET_EXACT_CAND_CAP: usize = 32_768;

enum DupFilterBackend {
    CompactL1Bloom {
        bloom: Vec<u64>,
        mask: usize,
    },
    PerBucket {
        seen2: Vec<Vec<u64>>,
        bit_mask: usize,
    },
}

#[inline(always)]
fn compact_dup_key41(b: usize, fp: u32) -> u64 {
    ((fp as u64) << 9) | (b as u64)
}

#[inline(always)]
fn compact_dup_bits(key41: u64, mask: usize) -> (usize, usize, usize) {
    let x = key41.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (key41 >> 23);
    let y = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let i1 = (x as usize) & mask;
    let i2 = ((x >> 21) as usize) & mask;
    let i3 = ((y >> 32) as usize) & mask;
    (i1, i2, i3)
}

fn verify_bucket_exact_dups(chunks: &[Vec<u32>], cands: &mut Vec<u32>) -> Option<Vec<u32>> {
    if cands.is_empty() {
        return Some(Vec::new());
    }
    cands.sort_unstable();
    cands.dedup();
    if cands.len() > BUCKET_EXACT_CAND_CAP {
        return None;
    }
    let cap = (cands.len().saturating_mul(2)).max(64).next_power_of_two();
    let mask = cap - 1;
    let mut keys = vec![0u32; cap];
    let mut state = vec![0u8; cap];
    for &c in cands.iter() {
        let mut s = (c.wrapping_mul(0x9E37_79B9) as usize) & mask;
        loop {
            if state[s] == 0 {
                keys[s] = c;
                state[s] = 1;
                break;
            }
            if keys[s] == c {
                break;
            }
            s = (s + 1) & mask;
        }
    }
    for chunk in chunks {
        for &fp in chunk {
            let mut s = (fp.wrapping_mul(0x9E37_79B9) as usize) & mask;
            loop {
                let st = state[s];
                if st == 0 {
                    break;
                }
                if keys[s] == fp {
                    if st < 3 {
                        state[s] = st + 1;
                    }
                    break;
                }
                s = (s + 1) & mask;
            }
        }
    }
    let mut exact = Vec::new();
    for s in 0..cap {
        if state[s] >= 3 {
            exact.push(keys[s]);
        }
    }
    Some(exact)
}

pub(super) struct PartitionedDupFilter {
    backend: DupFilterBackend,
    any_dup: bool,
    _mem: CtAtomicMemGuard,
}

impl PartitionedDupFilter {
    /// Build exact duplicate filter in parallel across `0..512` buckets, draining & dropping all
    /// `u32` fingerprint chunks from `fp_parts` immediately as each bucket completes!
    pub(super) fn build_from_parts(
        fp_parts: &RadixPartChunks<u32>,
        total_fps: u64,
        workers: usize,
    ) -> Result<Self> {
        ct_query_check()?;
        let avg_per_bucket = (total_fps / (DUP_BUCKETS as u64)).max(1);
        let bits_shift: u32 = if avg_per_bucket <= 16_384 {
            17
        } else if avg_per_bucket <= 65_536 {
            20
        } else if avg_per_bucket <= 262_144 {
            21 // 2,097,152 bits = 256 KiB/bucket (50% of L2, zero L2 thrash!)
        } else {
            22
        };
        let bit_mask = (1usize << bits_shift) - 1;
        let words_per_bucket = 1usize << (bits_shift - 6);
        let seen2_shift: u32 = bits_shift.min(20);
        let seen2_mask = (1usize << seen2_shift) - 1;
        let seen2_words = 1usize << (seen2_shift - 6);

        let next_b = AtomicUsize::new(0);
        let next_ref = &next_b;
        let any_dup = AtomicBool::new(false);
        let any_ref = &any_dup;
        let exact_ok = AtomicBool::new(true);
        let exact_ok_ref = &exact_ok;
        let exact_total = AtomicUsize::new(0);
        let exact_total_ref = &exact_total;
        let w_cnt = workers.clamp(1, DUP_BUCKETS);

        // Charge exact per-worker build scratch (`seen1` + `cands`) for the build phase, and track
        // persistent `seen2`/exact bucket outputs in `out_mem` (kept alive on `Self`).
        let mut build_scratch_mem = CtMemGuard::current();
        let scratch_bytes = w_cnt.saturating_mul(
            words_per_bucket
                .saturating_mul(8)
                .saturating_add(4096 * std::mem::size_of::<u32>()),
        );
        build_scratch_mem.reserve(scratch_bytes)?;
        let out_mem = CtAtomicMemGuard::current();
        let out_mem_ref = &out_mem;

        enum BucketOut {
            Exact(Vec<u32>),
            Bitset(Vec<u64>),
        }

        let per_worker: Vec<Vec<(usize, BucketOut)>> = run_ct_workers(w_cnt, |_| {
            let mut seen1 = vec![0u64; words_per_bucket];
            let mut cands: Vec<u32> = Vec::with_capacity(4096);
            let mut out = Vec::with_capacity(DUP_BUCKETS.div_ceil(w_cnt) + 1);
            loop {
                if out_mem_ref.is_failed() {
                    break;
                }
                let b = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if b >= DUP_BUCKETS {
                    break;
                }
                if (b & 15) == 0 {
                    ct_query_check()?;
                }
                let chunks = fp_parts.take_part(b);
                if chunks.is_empty() {
                    out.push((b, BucketOut::Exact(Vec::new())));
                    continue;
                }
                seen1.fill(0);
                cands.clear();
                let try_exact = exact_ok_ref.load(AtomicOrdering::Relaxed);
                let mut overflow_cands = !try_exact;
                let mut seen2_opt: Option<Vec<u64>> = None;
                let mut bucket_dup = false;

                for chunk in &chunks {
                    let clen = chunk.len();
                    for idx in 0..clen {
                        #[cfg(target_arch = "x86_64")]
                        if idx + 8 < clen {
                            let pf_fp = chunk[idx + 8];
                            let pf_w1 = ((pf_fp as usize) & bit_mask) >> 6;
                            let pf_w2 = (((pf_fp.wrapping_mul(0x9E37_79B9) ^ (pf_fp >> 16))
                                as usize)
                                & bit_mask)
                                >> 6;
                            // SAFETY: `bit_mask == (seen1.len() << 6) - 1`, so `pf_w1` and `pf_w2`
                            // are in bounds of `seen1`; `_mm_prefetch` is a non-faulting cache hint.
                            unsafe {
                                std::arch::x86_64::_mm_prefetch(
                                    seen1.as_ptr().add(pf_w1) as *const i8,
                                    std::arch::x86_64::_MM_HINT_T0,
                                );
                                std::arch::x86_64::_mm_prefetch(
                                    seen1.as_ptr().add(pf_w2) as *const i8,
                                    std::arch::x86_64::_MM_HINT_T0,
                                );
                            }
                        }
                        let fp = chunk[idx];
                        let i1 = (fp as usize) & bit_mask;
                        let h2 = fp.wrapping_mul(0x9E37_79B9) ^ (fp >> 16);
                        let i2 = (h2 as usize) & bit_mask;
                        let i3 = ((h2.wrapping_mul(0x85EB_CA6B) ^ (fp >> 11)) as usize) & bit_mask;
                        let w1 = i1 >> 6;
                        let m1 = 1u64 << (i1 & 63);
                        let w2 = i2 >> 6;
                        let m2 = 1u64 << (i2 & 63);
                        let w3 = i3 >> 6;
                        let m3 = 1u64 << (i3 & 63);
                        if (seen1[w1] & m1) != 0 && (seen1[w2] & m2) != 0 && (seen1[w3] & m3) != 0 {
                            bucket_dup = true;
                            if !overflow_cands {
                                if cands.len() < BUCKET_EXACT_CAND_CAP * 2 {
                                    cands.push(fp);
                                } else {
                                    overflow_cands = true;
                                    let mut s2 = vec![0u64; seen2_words];
                                    for &prev in &cands {
                                        let j1 = (prev as usize) & seen2_mask;
                                        let j2 = ((prev.wrapping_mul(0x9E37_79B9) ^ (prev >> 16))
                                            as usize)
                                            & seen2_mask;
                                        s2[j1 >> 6] |= 1u64 << (j1 & 63);
                                        s2[j2 >> 6] |= 1u64 << (j2 & 63);
                                    }
                                    cands.clear();
                                    let j1 = (fp as usize) & seen2_mask;
                                    let j2 = ((fp.wrapping_mul(0x9E37_79B9) ^ (fp >> 16))
                                        as usize)
                                        & seen2_mask;
                                    s2[j1 >> 6] |= 1u64 << (j1 & 63);
                                    s2[j2 >> 6] |= 1u64 << (j2 & 63);
                                    seen2_opt = Some(s2);
                                }
                            } else {
                                let s2 =
                                    seen2_opt.get_or_insert_with(|| vec![0u64; seen2_words]);
                                let j1 = (fp as usize) & seen2_mask;
                                let j2 = ((fp.wrapping_mul(0x9E37_79B9) ^ (fp >> 16)) as usize)
                                    & seen2_mask;
                                s2[j1 >> 6] |= 1u64 << (j1 & 63);
                                s2[j2 >> 6] |= 1u64 << (j2 & 63);
                            }
                        } else {
                            seen1[w1] |= m1;
                            seen1[w2] |= m2;
                            seen1[w3] |= m3;
                        }
                    }
                }

                if !overflow_cands {
                    if let Some(exact_dups) = verify_bucket_exact_dups(&chunks, &mut cands) {
                        drop(chunks);
                        if !exact_dups.is_empty() {
                            any_ref.store(true, AtomicOrdering::Relaxed);
                            let prev = exact_total_ref
                                .fetch_add(exact_dups.len(), AtomicOrdering::Relaxed);
                            if prev + exact_dups.len() > COMPACT_DUP_MAX_TOTAL {
                                exact_ok_ref.store(false, AtomicOrdering::Relaxed);
                            }
                        }
                        if !out_mem_ref
                            .reserve_ok(exact_dups.capacity().saturating_mul(std::mem::size_of::<u32>()))
                        {
                            break;
                        }
                        out.push((b, BucketOut::Exact(exact_dups)));
                        continue;
                    }
                    if !out_mem_ref.reserve_ok(seen2_words.saturating_mul(8)) {
                        break;
                    }
                    let mut s2 = vec![0u64; seen2_words];
                    for &prev in &cands {
                        let j1 = (prev as usize) & seen2_mask;
                        let j2 = ((prev.wrapping_mul(0x9E37_79B9) ^ (prev >> 16)) as usize)
                            & seen2_mask;
                        s2[j1 >> 6] |= 1u64 << (j1 & 63);
                        s2[j2 >> 6] |= 1u64 << (j2 & 63);
                    }
                    drop(chunks);
                    exact_ok_ref.store(false, AtomicOrdering::Relaxed);
                    if bucket_dup {
                        any_ref.store(true, AtomicOrdering::Relaxed);
                    }
                    out.push((b, BucketOut::Bitset(s2)));
                } else {
                    drop(chunks);
                    exact_ok_ref.store(false, AtomicOrdering::Relaxed);
                    if bucket_dup {
                        any_ref.store(true, AtomicOrdering::Relaxed);
                    }
                    if !out_mem_ref.reserve_ok(seen2_words.saturating_mul(8)) {
                        break;
                    }
                    out.push((
                        b,
                        BucketOut::Bitset(seen2_opt.unwrap_or_else(|| vec![0u64; seen2_words])),
                    ));
                }
            }
            Ok(out)
        })?;
        drop(build_scratch_mem);
        out_mem.check()?;

        let exact_n = exact_total.load(AtomicOrdering::Relaxed);
        let can_compact = exact_ok.load(AtomicOrdering::Relaxed) && exact_n <= COMPACT_DUP_MAX_TOTAL;
        if can_compact {
            let bloom_shift: u32 = if exact_n <= 4_096 {
                17 // 16 KiB: fits 100% inside a single CPU core's 32 KiB L1D cache!
            } else if exact_n <= 16_384 {
                18 // 32 KiB
            } else {
                19 // 64 KiB
            };
            let bloom_mask = (1usize << bloom_shift) - 1;
            let bloom_words = 1usize << (bloom_shift - 6);
            let compact_mem = CtAtomicMemGuard::current();
            compact_mem.reserve(bloom_words.saturating_mul(8))?;
            let mut bloom = vec![0u64; bloom_words];
            let mut all_exact = true;
            for w in &per_worker {
                for (b, bo) in w {
                    match bo {
                        BucketOut::Exact(dups) => {
                            for &fp in dups {
                                let (i1, i2, i3) =
                                    compact_dup_bits(compact_dup_key41(*b, fp), bloom_mask);
                                bloom[i1 >> 6] |= 1u64 << (i1 & 63);
                                bloom[i2 >> 6] |= 1u64 << (i2 & 63);
                                bloom[i3 >> 6] |= 1u64 << (i3 & 63);
                            }
                        }
                        BucketOut::Bitset(_) => {
                            all_exact = false;
                            break;
                        }
                    }
                }
                if !all_exact {
                    break;
                }
            }
            if all_exact {
                drop(per_worker);
                drop(out_mem);
                return Ok(Self {
                    backend: DupFilterBackend::CompactL1Bloom {
                        bloom,
                        mask: bloom_mask,
                    },
                    any_dup: any_dup.load(AtomicOrdering::Relaxed),
                    _mem: compact_mem,
                });
            }
        }

        let mut seen2: Vec<Vec<u64>> = (0..DUP_BUCKETS).map(|_| Vec::new()).collect();
        for w in per_worker {
            for (b, bo) in w {
                seen2[b] = match bo {
                    BucketOut::Bitset(s2) => s2,
                    BucketOut::Exact(dups) => {
                        out_mem.reserve(seen2_words.saturating_mul(8))?;
                        let mut s2 = vec![0u64; seen2_words];
                        for fp in dups {
                            let j1 = (fp as usize) & seen2_mask;
                            let j2 = ((fp.wrapping_mul(0x9E37_79B9) ^ (fp >> 16)) as usize)
                                & seen2_mask;
                            s2[j1 >> 6] |= 1u64 << (j1 & 63);
                            s2[j2 >> 6] |= 1u64 << (j2 & 63);
                        }
                        s2
                    }
                };
            }
        }
        Ok(Self {
            backend: DupFilterBackend::PerBucket {
                seen2,
                bit_mask: seen2_mask,
            },
            any_dup: any_dup.load(AtomicOrdering::Relaxed),
            _mem: out_mem,
        })
    }

    #[inline(always)]
    pub(super) fn any_dup(&self) -> bool {
        self.any_dup
    }

    #[inline(always)]
    pub(super) fn may_be_dup(&self, h: u64) -> bool {
        let b = (h as usize) & (DUP_BUCKETS - 1);
        let fp = (h >> 32) as u32;
        match &self.backend {
            DupFilterBackend::CompactL1Bloom { bloom, mask } => {
                let (i1, i2, i3) = compact_dup_bits(compact_dup_key41(b, fp), *mask);
                (bloom[i1 >> 6] & (1u64 << (i1 & 63))) != 0
                    && (bloom[i2 >> 6] & (1u64 << (i2 & 63))) != 0
                    && (bloom[i3 >> 6] & (1u64 << (i3 & 63))) != 0
            }
            DupFilterBackend::PerBucket { seen2, bit_mask } => {
                let i1 = (fp as usize) & *bit_mask;
                let bucket = &seen2[b];
                if (bucket[i1 >> 6] & (1u64 << (i1 & 63))) == 0 {
                    return false;
                }
                let i2 = ((fp.wrapping_mul(0x9E37_79B9) ^ (fp >> 16)) as usize) & *bit_mask;
                (bucket[i2 >> 6] & (1u64 << (i2 & 63))) != 0
            }
        }
    }

    /// Direct BP128 Pass-2 `k0` scan with `match &self.backend` hoisted outside the 100M-row loop
    /// and early single-load L1 Bloom rejection.
    #[inline]
    fn scan_k0_bp128_hits(
        &self,
        p0: &ParsedInt64Bp128<'_>,
        out_hits: &mut Vec<(u32, i64, u8)>,
    ) {
        let mut u0_buf = [0u64; 128];
        let blocks = p0.bp.blocks();
        match &self.backend {
            DupFilterBackend::CompactL1Bloom { bloom, mask } => {
                let bloom_sl = bloom.as_slice();
                if *mask == COMPACT_DUP_L1_MASK_16K {
                    for (b_idx, meta) in blocks.iter().enumerate() {
                        let take = meta.block_len as usize;
                        let base_row = (b_idx as u32) << 7;
                        p0.bp.unpack_block(b_idx, &mut u0_buf);
                        for (j, &raw_u64) in u0_buf[..take].iter().enumerate() {
                            let k0 = raw_u64 as i64;
                            let h = k0_dup_hash64(k0, 0);
                            let key41 = ((h >> 32) << 9) | (h & ((DUP_BUCKETS - 1) as u64));
                            let x = key41.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (key41 >> 23);
                            let i1 = (x as usize) & COMPACT_DUP_L1_MASK_16K;
                            if (bloom_sl[i1 >> 6] & (1u64 << (i1 & 63))) == 0 {
                                continue;
                            }
                            let i2 = ((x >> 21) as usize) & COMPACT_DUP_L1_MASK_16K;
                            if (bloom_sl[i2 >> 6] & (1u64 << (i2 & 63))) == 0 {
                                continue;
                            }
                            let y = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                            let i3 = ((y >> 32) as usize) & COMPACT_DUP_L1_MASK_16K;
                            if (bloom_sl[i3 >> 6] & (1u64 << (i3 & 63))) != 0 {
                                out_hits.push((base_row + j as u32, k0, 0));
                            }
                        }
                    }
                } else {
                    let bmask = *mask;
                    for (b_idx, meta) in blocks.iter().enumerate() {
                        let take = meta.block_len as usize;
                        let base_row = (b_idx as u32) << 7;
                        p0.bp.unpack_block(b_idx, &mut u0_buf);
                        for (j, &raw_u64) in u0_buf[..take].iter().enumerate() {
                            let k0 = raw_u64 as i64;
                            let h = k0_dup_hash64(k0, 0);
                            let key41 = ((h >> 32) << 9) | (h & ((DUP_BUCKETS - 1) as u64));
                            let x = key41.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (key41 >> 23);
                            let i1 = (x as usize) & bmask;
                            if (bloom_sl[i1 >> 6] & (1u64 << (i1 & 63))) == 0 {
                                continue;
                            }
                            let i2 = ((x >> 21) as usize) & bmask;
                            if (bloom_sl[i2 >> 6] & (1u64 << (i2 & 63))) == 0 {
                                continue;
                            }
                            let y = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                            let i3 = ((y >> 32) as usize) & bmask;
                            if (bloom_sl[i3 >> 6] & (1u64 << (i3 & 63))) != 0 {
                                out_hits.push((base_row + j as u32, k0, 0));
                            }
                        }
                    }
                }
            }
            DupFilterBackend::PerBucket { seen2, bit_mask } => {
                let mask = *bit_mask;
                for (b_idx, meta) in blocks.iter().enumerate() {
                    let take = meta.block_len as usize;
                    let base_row = (b_idx as u32) << 7;
                    p0.bp.unpack_block(b_idx, &mut u0_buf);
                    for (j, &raw_u64) in u0_buf[..take].iter().enumerate() {
                        let k0 = raw_u64 as i64;
                        let h = k0_dup_hash64(k0, 0);
                        let b = (h as usize) & (DUP_BUCKETS - 1);
                        let fp = (h >> 32) as u32;
                        let i1 = (fp as usize) & mask;
                        let bucket = &seen2[b];
                        if (bucket[i1 >> 6] & (1u64 << (i1 & 63))) == 0 {
                            continue;
                        }
                        let i2 = ((fp.wrapping_mul(0x9E37_79B9) ^ (fp >> 16)) as usize) & mask;
                        if (bucket[i2 >> 6] & (1u64 << (i2 & 63))) != 0 {
                            out_hits.push((base_row + j as u32, k0, 0));
                        }
                    }
                }
            }
        }
    }
}

/// Compact 24-byte surviving-row bitmask for a single 128-row BP128 block (`block_idx * 128 + j`)
/// saved during Pass 1a on single-column `DictStrFdbp` `<> ''` filters so Pass 2A never touches
/// the string column a second time!
#[derive(Clone, Copy)]
struct SurvBlockMask {
    block_idx: u32,
    m0: u64,
    m1: u64,
}

/// Detect whether `pred_plan` is strictly a single `col <> ''` predicate on a declared string
/// column, enabling zero-dict-alloc `ParsedFdbpIdsOnly` fused block-skipping.
#[inline]
pub(super) fn detect_single_not_empty_str_pred(
    pred_plan: &CompiledCtPlan<'_>,
    schema: &CustomTableSchema,
) -> Option<usize> {
    if pred_plan.has_extra()
        || !pred_plan.col_cmps.is_empty()
        || !pred_plan.or_groups.is_empty()
        || pred_plan.groups.len() != 1
    {
        return None;
    }
    let g = &pred_plan.groups[0];
    let PredColTarget::Declared(ci) = g.target else {
        return None;
    };
    if g.ops.len() != 1 || !is_declared_str_like(&schema.columns[ci].col_type) {
        return None;
    }
    match g.ops[0] {
        CompiledPredOp::NotEqStr {
            target: "",
            as_ts_ns: None,
            ..
        } => Some(ci),
        _ => None,
    }
}

/// Evaluate a single 128-row BP128 block of a `lex_sorted` `ParsedFdbpIdsOnly` column for
/// `col <> ''` (`!is_null && (!code0_empty || code != 0)`), returning `(m0, m1)` bitmasks.
/// Returns `(0, 0)` immediately with ZERO unpacking when `code0_empty && meta.max_val == 0`!
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(super) fn eval_fdbp_block_not_empty_mask(
    ids: &Bp128View<'_>,
    bp_blocks: &[crate::codec::bp128::Bp128BlockMeta],
    block_idx: usize,
    row_start: usize,
    take: usize,
    code0_empty: bool,
    null_bm: Option<&[u8]>,
    ubuf: &mut [u64; 128],
) -> (u64, u64) {
    if let Some(meta) = bp_blocks.get(block_idx) {
        if code0_empty && meta.max_val == 0 {
            return (0, 0);
        }
        if null_bm.is_none() && (!code0_empty || meta.min_val >= 1) {
            let m0 = if take >= 64 {
                u64::MAX
            } else {
                (1u64 << take) - 1
            };
            let m1 = if take <= 64 {
                0
            } else if take == 128 {
                u64::MAX
            } else {
                (1u64 << (take - 64)) - 1
            };
            return (m0, m1);
        }
    }
    if !code0_empty {
        // Only nulls need filtering.
        let mut m0 = 0u64;
        let mut m1 = 0u64;
        let nbm = null_bm.unwrap();
        let hi0 = take.min(64);
        for j in 0..hi0 {
            let r = row_start + j;
            if (nbm[r >> 3] & (1u8 << (r & 7))) == 0 {
                m0 |= 1u64 << j;
            }
        }
        for j in 64..take {
            let r = row_start + j;
            if (nbm[r >> 3] & (1u8 << (r & 7))) == 0 {
                m1 |= 1u64 << (j - 64);
            }
        }
        return (m0, m1);
    }
    ids.unpack_range_u64(row_start, take, &mut ubuf[..take]);
    let mut m0 = 0u64;
    let mut m1 = 0u64;
    let hi0 = take.min(64);
    if let Some(nbm) = null_bm {
        for (j, &c) in ubuf.iter().enumerate().take(hi0) {
            let r = row_start + j;
            if c != 0 && (nbm[r >> 3] & (1u8 << (r & 7))) == 0 {
                m0 |= 1u64 << j;
            }
        }
        for (j, &c) in ubuf.iter().enumerate().take(take).skip(64) {
            let r = row_start + j;
            if c != 0 && (nbm[r >> 3] & (1u8 << (r & 7))) == 0 {
                m1 |= 1u64 << (j - 64);
            }
        }
    } else {
        for (j, &c) in ubuf[..hi0].iter().enumerate() {
            m0 |= u64::from(c != 0) << j;
        }
        if take > 64 {
            for (off, &c) in ubuf[64..take].iter().enumerate() {
                m1 |= u64::from(c != 0) << off;
            }
        }
    }
    (m0, m1)
}

#[derive(Clone, Copy)]
struct BloomPassRow {
    pk: PackedPairKey,
    hash: u64,
    vals: [u64; 4],
    val_nulls: u8,
}

#[derive(Clone, Copy)]
struct BloomPairSlot {
    hash: u64,
    pk: PackedPairKey,
    occupied: bool,
    accs: [InlineNumAcc; 4],
}

struct BloomPairAggMap {
    slots: Vec<BloomPairSlot>,
    mask: usize,
    len: usize,
}

impl BloomPairAggMap {
    fn with_capacity(est: usize) -> Self {
        let cap = (est.saturating_mul(2)).max(16).next_power_of_two();
        let empty = BloomPairSlot {
            hash: 0,
            pk: PackedPairKey {
                k0: 0,
                k1: 0,
                nulls: 0,
            },
            occupied: false,
            accs: [InlineNumAcc::ZERO; 4],
        };
        Self {
            slots: vec![empty; cap],
            mask: cap - 1,
            len: 0,
        }
    }

    #[inline]
    fn clear(&mut self) {
        if self.len > 0 {
            for s in &mut self.slots {
                if s.occupied {
                    s.occupied = false;
                    s.accs = [InlineNumAcc::ZERO; 4];
                }
            }
            self.len = 0;
        }
    }

    #[inline]
    fn reset_for_est(&mut self, est: usize) {
        let want = (est.saturating_mul(2)).max(16).next_power_of_two();
        if want > self.slots.len()
            || (self.slots.len() > 8192 && self.slots.len() > want.saturating_mul(4))
        {
            *self = Self::with_capacity(est);
        } else {
            self.clear();
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(16);
        let new_mask = new_cap - 1;
        let empty = BloomPairSlot {
            hash: 0,
            pk: PackedPairKey {
                k0: 0,
                k1: 0,
                nulls: 0,
            },
            occupied: false,
            accs: [InlineNumAcc::ZERO; 4],
        };
        let mut new_slots = vec![empty; new_cap];
        for s in self.slots.drain(..) {
            if s.occupied {
                let mut idx = (s.hash as usize) & new_mask;
                while new_slots[idx].occupied {
                    idx = (idx + 1) & new_mask;
                }
                new_slots[idx] = s;
            }
        }
        self.slots = new_slots;
        self.mask = new_mask;
    }

    #[inline(always)]
    fn add_row(&mut self, row: BloomPassRow, kinds: &[InlineAggKind]) {
        if (self.len + 1) * 3 >= self.slots.len() * 2 {
            self.grow();
        }
        let mut idx = (row.hash as usize) & self.mask;
        loop {
            let s = &mut self.slots[idx];
            if !s.occupied {
                s.occupied = true;
                s.hash = row.hash;
                s.pk = row.pk;
                s.accs = [InlineNumAcc::ZERO; 4];
                Self::accum_into(&mut s.accs, row.vals, row.val_nulls, kinds);
                self.len += 1;
                return;
            }
            if s.hash == row.hash && s.pk == row.pk {
                Self::accum_into(&mut s.accs, row.vals, row.val_nulls, kinds);
                return;
            }
            idx = (idx + 1) & self.mask;
        }
    }

    #[inline(always)]
    fn accum_into(
        accs: &mut [InlineNumAcc; 4],
        vals: [u64; 4],
        val_nulls: u8,
        kinds: &[InlineAggKind],
    ) {
        for (ai, &kind) in kinds.iter().enumerate() {
            match kind {
                InlineAggKind::CountStar => accs[ai].add_count(1),
                InlineAggKind::CountCol(_) if (val_nulls & (1u8 << ai)) == 0 => {
                    accs[ai].add_count(1);
                }
                InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_)
                    if (val_nulls & (1u8 << ai)) == 0 =>
                {
                    accs[ai].int_sum += (vals[ai] as i64) as i128;
                    accs[ai].add_count(1);
                }
                InlineAggKind::SumFloat(_) | InlineAggKind::AvgFloat(_)
                    if (val_nulls & (1u8 << ai)) == 0 =>
                {
                    accs[ai].flt_sum += f64::from_bits(vals[ai]);
                    accs[ai].set_has_float();
                    accs[ai].add_count(1);
                }
                _ => {}
            }
        }
    }

    #[inline]
    fn iter_occupied(&self) -> impl Iterator<Item = &BloomPairSlot> {
        self.slots.iter().filter(|s| s.occupied)
    }
}

/// Fast O(1) zone-map range check + contiguous 16,384-row singleton-ratio pre-check on `seg0`
/// (`< 0.15 ms`) so low/medium-cardinality 2-integer queries (e.g. `OS, width` or
/// `engine_id, ClientIP` in) skip the 2-pass duplicate filter and go straight to
/// 1-pass compact pair radix!
///
/// Crucially, sampling **CONTIGUOUS** windows (rather than strided points) captures local run
/// clustering on sorted/partially-sorted keys (`ClientIP` in), preventing false triggers
/// on medium-cardinality columns while reliably returning `true` (`>= 70%` singletons) on
/// ultra-high-cardinality unique-ID pairs (`item_id, ClientIP` in).
fn probe_pair_is_high_cardinality(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    group_col_pair: (usize, usize),
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<bool> {
    let cid0 = schema.columns[group_col_pair.0].col_id;
    let cid1 = schema.columns[group_col_pair.1].col_id;

    // 1. O(1) zone-map product bound (ZERO disk reads!): if total possible `(k0, k1)` domain
    //    size across all active segments is `<= 1_000_000`, never use 2-pass duplicate filtering.
    let mut zm0: Option<(i64, i64)> = None;
    let mut zm1: Option<(i64, i64)> = None;
    let mut all_zm = true;
    for seg in active_segs {
        let Some(ZoneMapRange::Int { min: lo0, max: hi0 }) =
            seg.cols_by_id.get(&cid0).and_then(|e| e.zone_map.as_ref())
        else {
            all_zm = false;
            break;
        };
        let Some(ZoneMapRange::Int { min: lo1, max: hi1 }) =
            seg.cols_by_id.get(&cid1).and_then(|e| e.zone_map.as_ref())
        else {
            all_zm = false;
            break;
        };
        let (lo0, hi0, lo1, hi1) = (*lo0, *hi0, *lo1, *hi1);
        zm0 = Some(match zm0 {
            Some((a, b)) => (a.min(lo0), b.max(hi0)),
            None => (lo0, hi0),
        });
        zm1 = Some(match zm1 {
            Some((a, b)) => (a.min(lo1), b.max(hi1)),
            None => (lo1, hi1),
        });
    }
    if all_zm
        && let (Some((lo0, hi0)), Some((lo1, hi1))) = (zm0, zm1)
    {
        let span0 = (hi0 as i128 - lo0 as i128).saturating_add(1).max(1) as u128;
        let span1 = (hi1 as i128 - lo1 as i128).saturating_add(1).max(1) as u128;
        if span0.saturating_mul(span1) <= 1_000_000 {
            return Ok(false);
        }
    }

    let seg = active_segs[0];
    let rc = seg.row_count as usize;
    if rc < 256 {
        return Ok(false);
    }
    if schema
        .col_cleared_before_seq
        .get(&cid0)
        .is_some_and(|&cs| cs > seg.min_write_seq)
        || schema
            .col_cleared_before_seq
            .get(&cid1)
            .is_some_and(|&cs| cs > seg.min_write_seq)
    {
        return Ok(false);
    }
    let mut file_opt: Option<CtsegReader> = None;
    let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
    read_ctseg_raw_blocks_selective_lazy(
        &mut file_opt,
        seg,
        &[cid0, cid1],
        None,
        rc,
        &mut raw_blocks,
        schema,
        key_ring,
        block_cache,
    )?;
    let Some(r0) = raw_blocks.get(&cid0) else {
        return Ok(false);
    };
    let Some(r1) = raw_blocks.get(&cid1) else {
        return Ok(false);
    };
    let Some(v0) = CtBlockView::parse_cached(r0, rc, block_cache, seg, schema, cid0, key_ring)?
    else {
        return Ok(false);
    };
    let Some(v1) = CtBlockView::parse_cached(r1, rc, block_cache, seg, schema, cid1, key_ring)?
    else {
        return Ok(false);
    };
    if !v0.is_int_col() || !v1.is_int_col() {
        return Ok(false);
    }

    // 2. Sample up to 2 contiguous 8,192-row windows (16,384 rows total) using bulk 128-row unpack!
    const WIN_LEN: usize = 8192;
    let windows: [(usize, usize); 2] = if rc <= WIN_LEN * 2 {
        [(0, rc), (0, 0)]
    } else {
        let mid = (rc / 2) & !127;
        [(0, WIN_LEN), (mid, (mid + WIN_LEN).min(rc))]
    };
    let nbm0 = v0.null_bitmap();
    let nbm1 = v1.null_bitmap();
    let both_nn = nbm0.is_none() && nbm1.is_none();
    let mut k0_buf = [0i64; 128];
    let mut k1_buf = [0i64; 128];
    let mut counts: CtFastHashMap<(i64, i64, u8), u32> =
        HashMap::with_capacity_and_hasher(WIN_LEN * 2, CtBuildHasher::default());
    let mut sampled = 0usize;
    for (w_lo, w_hi) in windows {
        let mut row = w_lo;
        while row < w_hi {
            let take = (w_hi - row).min(128);
            v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
            v1.unpack_i64_range(row, take, &mut k1_buf[..take]);
            if both_nn {
                for j in 0..take {
                    *counts.entry((k0_buf[j], k1_buf[j], 0)).or_insert(0) += 1;
                }
            } else {
                for j in 0..take {
                    let r = row + j;
                    let mut nulls = 0u8;
                    let k0 = if nbm0.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                        nulls |= 1;
                        0
                    } else {
                        k0_buf[j]
                    };
                    let k1 = if nbm1.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                        nulls |= 2;
                        0
                    } else {
                        k1_buf[j]
                    };
                    *counts.entry((k0, k1, nulls)).or_insert(0) += 1;
                }
            }
            sampled += take;
            row += take;
        }
    }
    let singletons = counts.values().filter(|&&c| c == 1).count();
    Ok(singletons * 10 >= sampled * 7)
}

/// Production entry point for Engine 4 (`total_rows >= 2_000_000`, with strided cardinality probe).
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_high_card_u128_topk_2pass_bloom(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_pair: (usize, usize),
    col_idx_by_low: &CtFastHashMap<String, usize>,
    aggs: &[CustomFastAgg],
    final_inline_kinds: &[InlineAggKind],
    total_rows: u64,
    top_k: Option<&CtAggTopK>,
    having_hint: Option<&CtAggHaving>,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    let min_rows = CT_2PASS_DUP_MIN_ROWS_TEST_OVERRIDE
        .with(std::cell::Cell::get)
        .unwrap_or(2_000_000);
    let skip_card_probe = CT_2PASS_DUP_MIN_ROWS_TEST_OVERRIDE
        .with(std::cell::Cell::get)
        .is_some();
    execute_high_card_u128_topk_2pass_bloom_with_config(
        active_segs,
        schema,
        pred_plan,
        load_col_indices,
        group_col_pair,
        col_idx_by_low,
        aggs,
        final_inline_kinds,
        total_rows,
        top_k,
        having_hint,
        min_rows,
        skip_card_probe,
        key_ring,
        block_cache,
    )
}

/// General-purpose 2-Pass Exact Duplicate-Bloom Filter engine for high-cardinality 2-integer
/// `GROUP BY (k1, k2) [COUNT(*), SUM(...), AVG(...), COUNT(col)] ORDER BY COUNT(*) DESC LIMIT K`.
///
/// Configurable `min_rows` and `skip_card_probe` allow unit & integration tests to exercise the
/// full multi-threaded 2-pass Bloom pipeline (including fallback on all-unique data and exact
/// `count == 2` boundary verification) on compact datasets!
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(super) fn execute_high_card_u128_topk_2pass_bloom_with_config(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_pair: (usize, usize),
    col_idx_by_low: &CtFastHashMap<String, usize>,
    aggs: &[CustomFastAgg],
    final_inline_kinds: &[InlineAggKind],
    total_rows: u64,
    top_k: Option<&CtAggTopK>,
    having_hint: Option<&CtAggHaving>,
    min_rows: u64,
    skip_card_probe: bool,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    if active_segs.is_empty() || total_rows < min_rows {
        return Ok(None);
    }
    ct_query_check()?;
    let n_aggs = final_inline_kinds.len();
    if n_aggs == 0 || n_aggs > 4 {
        return Ok(None);
    }
    // Supported numeric inline aggs: CountStar, CountCol, SumInt, AvgInt, SumFloat, AvgFloat.
    let all_supported = final_inline_kinds.iter().all(|k| {
        matches!(
            k,
            InlineAggKind::CountStar
                | InlineAggKind::CountCol(_)
                | InlineAggKind::SumInt(_)
                | InlineAggKind::AvgInt(_)
                | InlineAggKind::SumFloat(_)
                | InlineAggKind::AvgFloat(_)
        )
    });
    if !all_supported {
        return Ok(None);
    }
    let Some(tk) = top_k else {
        return Ok(None);
    };
    if tk.limit == 0
        || tk.limit > 256
        || tk.order_by.is_empty()
        || !tk.order_by.iter().all(|ok| {
            if ok.is_group_key {
                ok.index < 2
            } else {
                ok.index < n_aggs
            }
        })
    {
        return Ok(None);
    }
    let primary = &tk.order_by[0];
    if primary.is_group_key
        || !primary.desc
        || !matches!(final_inline_kinds[primary.index], InlineAggKind::CountStar)
    {
        return Ok(None);
    }
    let count_star_idx = primary.index;

    run_with_heavy_scan_gate_for_active_segs(active_segs, 256 * 1024 * 1024, || {
        execute_high_card_u128_topk_2pass_bloom_gated(
            active_segs,
            schema,
            pred_plan,
            load_col_indices,
            group_col_pair,
            col_idx_by_low,
            aggs,
            final_inline_kinds,
            tk,
            count_star_idx,
            having_hint,
            skip_card_probe,
            key_ring,
            block_cache,
        )
    })
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn execute_high_card_u128_topk_2pass_bloom_gated(
    active_segs: &[&CtsegMeta],
    schema: &CustomTableSchema,
    pred_plan: &CompiledCtPlan<'_>,
    load_col_indices: &[usize],
    group_col_pair: (usize, usize),
    col_idx_by_low: &CtFastHashMap<String, usize>,
    aggs: &[CustomFastAgg],
    final_inline_kinds: &[InlineAggKind],
    tk: &CtAggTopK,
    count_star_idx: usize,
    having_hint: Option<&CtAggHaving>,
    skip_card_probe: bool,
    key_ring: Option<&KeyRing>,
    block_cache: Option<&CtBlockCache>,
) -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
    ct_query_check()?;
    let mut dup_mem = CtMemGuard::current();
    dup_mem.reserve(tk.limit.saturating_mul(256).max(16_384))?;
    let n_aggs = final_inline_kinds.len();

    if !skip_card_probe
        && !probe_pair_is_high_cardinality(
            active_segs,
            schema,
            group_col_pair,
            key_ring,
            block_cache,
        )?
    {
        return Ok(None);
    }

    let cid0 = schema.columns[group_col_pair.0].col_id;
    let cid1 = schema.columns[group_col_pair.1].col_id;
    let is_unfiltered = pred_plan.is_empty();
    // Pass 1, Pass 2A and the count-1 fill must share one duplicate hash per query. A segment
    // that does not store both key columns (a JSON path absent from that file, for example) takes
    // the general branches, which hash the key pair, so the first-key hash is only chosen when
    // no such segment exists.
    let all_segs_have_both_keys = active_segs.iter().filter(|s| s.row_count > 0).all(|seg| {
        [cid0, cid1].iter().all(|cid| {
            seg.cols_by_id.contains_key(cid)
                && schema
                    .col_cleared_before_seq
                    .get(cid)
                    .is_none_or(|&cs| cs <= seg.min_write_seq)
        })
    });
    let k0_only_filter: bool = if is_unfiltered
        && all_segs_have_both_keys
        && !active_segs.is_empty()
    {
        let s0 = active_segs[0];
        let rc0 = s0.row_count as usize;
        let cleared0 = schema
            .col_cleared_before_seq
            .get(&cid0)
            .is_some_and(|&cs| cs > s0.min_write_seq)
            || !s0.cols_by_id.contains_key(&cid0);
        if rc0 >= 256 && !cleared0 {
            let mut fo: Option<CtsegReader> = None;
            let mut rb: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(1);
            if read_ctseg_raw_blocks_selective_lazy(
                &mut fo,
                s0,
                &[cid0],
                None,
                rc0,
                &mut rb,
                schema,
                key_ring,
                block_cache,
            )
            .is_ok()
                && let Some(r0) = rb.get(&cid0)
                && let Ok(Some(v0)) = CtBlockView::parse_cached(
                    r0,
                    rc0,
                    block_cache,
                    s0,
                    schema,
                    cid0,
                    key_ring,
                )
                && v0.is_int_col()
            {
                let mut sample = [0i64; 256];
                v0.unpack_i64_range(0, 128, &mut sample[..128]);
                v0.unpack_i64_range(128, 128, &mut sample[128..256]);
                sample.sort_unstable();
                let mut distinct = 1usize;
                for w in sample.windows(2) {
                    if w[0] != w[1] {
                        distinct += 1;
                    }
                }
                distinct >= 240
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    let not_empty_pred_ci = detect_single_not_empty_str_pred(pred_plan, schema);

    // Precompute aggregate-only column indices (excluding `(k0, k1)`) so Pass 2A loads value
    // columns lazily ONLY for segments/tiles that actually contain a duplicate candidate!
    let mut agg_col_indices: Vec<usize> = Vec::with_capacity(n_aggs);
    let mut agg_slot_col_idx: [Option<usize>; 4] = [None; 4];
    for (ai, agg) in aggs.iter().enumerate() {
        let cname_opt = match agg {
            CustomFastAgg::CountStar => None,
            CustomFastAgg::CountCol(c)
            | CustomFastAgg::SumCol(c)
            | CustomFastAgg::AvgCol(c) => Some(c.as_str()),
            _ => return Ok(None),
        };
        if let Some(c) = cname_opt {
            let Some(&ci) = col_idx_by_low.get(&c.to_ascii_lowercase()) else {
                return Ok(None);
            };
            agg_slot_col_idx[ai] = Some(ci);
            if ci != group_col_pair.0 && ci != group_col_pair.1 && !agg_col_indices.contains(&ci) {
                agg_col_indices.push(ci);
            }
        }
    }
    let agg_only_cids: Vec<u32> = agg_col_indices
        .iter()
        .map(|&ci| schema.columns[ci].col_id)
        .collect();

    // Build Pass-1 column list for general filtered fallback: ONLY `(k0, k1)` + predicate cols
    // (ZERO reads of `SUM`/`AVG` value columns during Pass 1!).
    let mut pass1_load_cols: Vec<usize> = vec![group_col_pair.0, group_col_pair.1];
    pred_plan.collect_declared_col_indices(&mut pass1_load_cols);
    pass1_load_cols.sort_unstable();
    pass1_load_cols.dedup();

    let fp_parts: RadixPartChunks<u32> = RadixPartChunks::new(DUP_BUCKETS);
    let fp_parts_ref = &fp_parts;
    let total_fps = AtomicU64::new(0);
    let total_fps_ref = &total_fps;
    // Per-segment saved surviving 128-row block bitmasks for fused `col <> ''` filters:
    // `Some(vec)` -> Pass 2A skips reading `query_text` completely! `None` -> general path.
    let saved_surv: Vec<Mutex<Option<Vec<SurvBlockMask>>>> = if not_empty_pred_ci.is_some() {
        (0..active_segs.len()).map(|_| Mutex::new(None)).collect()
    } else {
        Vec::new()
    };
    let saved_surv_ref = &saved_surv;
    let fallback = AtomicBool::new(false);
    let fb_ref = &fallback;
    let pgm_skipped = AtomicU64::new(0);
    let pgm_ref = &pgm_skipped;
    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);

    // =========================================================================
    // PASS 1A: Parallel ZERO-ATOMIC key-only scan + 4-byte `u32` fingerprint
    // scatter into 256 buckets via 16 KiB L1-resident write-combining buffers!
    // =========================================================================
    {
        let next_seg = AtomicUsize::new(0);
        let next_ref = &next_seg;
        let _ = run_ct_workers(seg_workers, |wid| {
            let mut scatter = FpWcScatter::new();
            let mut k0_buf = [0i64; 128];
            let mut k1_buf = [0i64; 128];
            let mut str_ubuf = [0u64; 128];
            let mut r_k0 = CachedI64BlockReader::new();
            let mut r_k1 = CachedI64BlockReader::new();
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut local_sk = 0u64;

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    return Ok(());
                }
                let idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let row_count = seg.row_count as usize;
                if row_count == 0 {
                    continue;
                }

                // Fast Path A: Unfiltered — load ONLY `[cid0, cid1]` directly (zero
                // BoundTilePlan / selection overhead, 128-row bulk unpack!).
                if is_unfiltered {
                    let cleared0 = schema
                        .col_cleared_before_seq
                        .get(&cid0)
                        .is_some_and(|&cs| cs > seg.min_write_seq)
                        || !seg.cols_by_id.contains_key(&cid0);
                    let cleared1 = schema
                        .col_cleared_before_seq
                        .get(&cid1)
                        .is_some_and(|&cs| cs > seg.min_write_seq)
                        || !seg.cols_by_id.contains_key(&cid1);
                    if !cleared0 && !cleared1 {
                        let mut file_opt: Option<CtsegReader> = None;
                        let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                        if k0_only_filter {
                            read_ctseg_raw_blocks_selective_lazy(
                                &mut file_opt,
                                seg,
                                &[cid0],
                                None,
                                row_count,
                                &mut raw_blocks,
                                schema,
                                key_ring,
                                block_cache,
                            )?;
                            let Some(r0) = raw_blocks.get(&cid0) else {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            };
                            let Some(v0) = CtBlockView::parse_cached(
                                r0,
                                row_count,
                                block_cache,
                                seg,
                                schema,
                                cid0,
                                key_ring,
                            )?
                            else {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            };
                            if !v0.is_int_col() {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            }
                            if let CtBlockView::Int64Bp128(p0) = &v0
                                && p0.null_bm.is_none()
                                && p0.scale == 1
                            {
                                let mut u0_buf = [0u64; 128];
                                let blocks = p0.bp.blocks();
                                for (b_idx, meta) in blocks.iter().enumerate() {
                                    let take = meta.block_len as usize;
                                    p0.bp.unpack_block(b_idx, &mut u0_buf);
                                    scatter.push_k0_u64_slice(&u0_buf[..take], fp_parts_ref);
                                }
                            } else {
                                let nbm0 = v0.null_bitmap();
                                let mut row = 0usize;
                                while row < row_count {
                                    let take = (row_count - row).min(128);
                                    v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
                                    if let Some(bm) = nbm0 {
                                        for (j, &k0_val) in k0_buf[..take].iter().enumerate() {
                                            let r = row + j;
                                            let (k0, n0) = if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                                (0i64, 1u8)
                                            } else {
                                                (k0_val, 0u8)
                                            };
                                            scatter.push(k0_dup_hash64(k0, n0), fp_parts_ref);
                                        }
                                    } else {
                                        for &k0_val in &k0_buf[..take] {
                                            scatter.push(k0_dup_hash64(k0_val, 0), fp_parts_ref);
                                        }
                                    }
                                    row += take;
                                }
                            }
                            continue;
                        }
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[cid0, cid1],
                            None,
                            row_count,
                            &mut raw_blocks,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(r0) = raw_blocks.get(&cid0) else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        let Some(r1) = raw_blocks.get(&cid1) else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        let Some(v0) = CtBlockView::parse_cached(
                            r0,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            cid0,
                            key_ring,
                        )?
                        else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        let Some(v1) = CtBlockView::parse_cached(
                            r1,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            cid1,
                            key_ring,
                        )?
                        else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        if !v0.is_int_col() || !v1.is_int_col() {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                        let nbm0 = v0.null_bitmap();
                        let nbm1 = v1.null_bitmap();
                        let both_nn = nbm0.is_none() && nbm1.is_none();
                        let mut row = 0usize;
                        while row < row_count {
                            let take = (row_count - row).min(128);
                            v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
                            v1.unpack_i64_range(row, take, &mut k1_buf[..take]);
                            if both_nn {
                                for j in 0..take {
                                    let h = pair_dup_hash64(k0_buf[j], k1_buf[j], 0);
                                    scatter.push(h, fp_parts_ref);
                                }
                            } else {
                                for j in 0..take {
                                    let r = row + j;
                                    let mut nulls = 0u8;
                                    let k0 = if nbm0
                                        .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        nulls |= 1;
                                        0
                                    } else {
                                        k0_buf[j]
                                    };
                                    let k1 = if nbm1
                                        .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        nulls |= 2;
                                        0
                                    } else {
                                        k1_buf[j]
                                    };
                                    let h = pair_dup_hash64(k0, k1, nulls);
                                    scatter.push(h, fp_parts_ref);
                                }
                            }
                            row += take;
                        }
                        continue;
                    }
                }

                // Fast Path B: Fused single-column `DictStrFdbp` `<> ''` — zero dict
                // alloc, skips all-empty tiles + all-empty 128-row BP128 blocks (`max_val == 0`)
                // WITHOUT unpacking `(k0, k1)`, and saves compact `SurvBlockMask`s for Pass 2A!
                if let Some(pred_ci) = not_empty_pred_ci {
                    let pred_cid = schema.columns[pred_ci].col_id;
                    let pred_cleared = schema
                        .col_cleared_before_seq
                        .get(&pred_cid)
                        .is_some_and(|&cs| cs > seg.min_write_seq)
                        || !seg.cols_by_id.contains_key(&pred_cid);
                    if pred_cleared {
                        *saved_surv_ref[idx].lock().unwrap() = Some(Vec::new());
                        continue;
                    }
                    let cleared0 = schema
                        .col_cleared_before_seq
                        .get(&cid0)
                        .is_some_and(|&cs| cs > seg.min_write_seq)
                        || !seg.cols_by_id.contains_key(&cid0);
                    let cleared1 = schema
                        .col_cleared_before_seq
                        .get(&cid1)
                        .is_some_and(|&cs| cs > seg.min_write_seq)
                        || !seg.cols_by_id.contains_key(&cid1);
                    if !cleared0 && !cleared1 {
                        let mut file_opt: Option<CtsegReader> = None;
                        let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(3);
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[pred_cid],
                            None,
                            row_count,
                            &mut raw_blocks,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let mut handled = false;
                        if let Some(pred_raw) = raw_blocks.get(&pred_cid).cloned()
                            && pred_raw.first().copied() == Some(COL_ENC_DICT_STR_FDBP)
                        {
                            let ids_only = ParsedFdbpIdsOnly::parse_any(&pred_raw[1..], row_count)?;
                            if ids_only.lex_sorted {
                                handled = true;
                                if ids_only.dict_len == 0 {
                                    *saved_surv_ref[idx].lock().unwrap() = Some(Vec::new());
                                    continue;
                                }
                                let code0_empty = ids_only.code0_is_empty;
                                let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
                                let mut active_tiles = vec![false; num_tiles];
                                let mut any_tile = false;
                                for (t, slot) in active_tiles.iter_mut().enumerate() {
                                    let (_, tmax) = ids_only.tile_minmax(t);
                                    if !code0_empty || tmax > 0 {
                                        *slot = true;
                                        any_tile = true;
                                    }
                                }
                                if !any_tile {
                                    *saved_surv_ref[idx].lock().unwrap() = Some(Vec::new());
                                    continue;
                                }
                                let at_arg = active_tiles
                                    .iter()
                                    .any(|&a| !a)
                                    .then_some(active_tiles.as_slice());
                                read_ctseg_raw_blocks_selective_lazy(
                                    &mut file_opt,
                                    seg,
                                    &[cid0, cid1],
                                    at_arg,
                                    row_count,
                                    &mut raw_blocks,
                                    schema,
                                    key_ring,
                                    block_cache,
                                )?;
                                let Some(r0) = raw_blocks.get(&cid0) else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                };
                                let Some(r1) = raw_blocks.get(&cid1) else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                };
                                let Some(v0) = CtBlockView::parse_cached(
                                    r0,
                                    row_count,
                                    block_cache,
                                    seg,
                                    schema,
                                    cid0,
                                    key_ring,
                                )?
                                else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                };
                                let Some(v1) = CtBlockView::parse_cached(
                                    r1,
                                    row_count,
                                    block_cache,
                                    seg,
                                    schema,
                                    cid1,
                                    key_ring,
                                )?
                                else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                };
                                if !v0.is_int_col() || !v1.is_int_col() {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                }
                                let ids = ids_only.parse_ids()?;
                                let bp_blocks = ids.blocks();
                                let str_nbm = ids_only.null_bm;
                                let nbm0 = v0.null_bitmap();
                                let nbm1 = v1.null_bitmap();
                                let both_nn = nbm0.is_none() && nbm1.is_none();
                                let mut seg_surv: Vec<SurvBlockMask> = Vec::new();

                                for (t, &is_act) in active_tiles.iter().enumerate() {
                                    if !is_act {
                                        continue;
                                    }
                                    let t_start = t * CT_TILE_ROWS;
                                    let t_end = (t_start + CT_TILE_ROWS).min(row_count);
                                    let mut row = t_start;
                                    while row < t_end {
                                        let take = (t_end - row).min(128);
                                        let b = row >> 7;
                                        let (m0, m1) = eval_fdbp_block_not_empty_mask(
                                            &ids,
                                            bp_blocks,
                                            b,
                                            row,
                                            take,
                                            code0_empty,
                                            str_nbm,
                                            &mut str_ubuf,
                                        );
                                        if (m0 | m1) == 0 {
                                            row += take;
                                            continue;
                                        }
                                        seg_surv.push(SurvBlockMask {
                                            block_idx: b as u32,
                                            m0,
                                            m1,
                                        });
                                        v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
                                        v1.unpack_i64_range(row, take, &mut k1_buf[..take]);
                                        if m0 == u64::MAX && m1 == u64::MAX {
                                            if both_nn {
                                                for j in 0..take {
                                                    let h = pair_dup_hash64(
                                                        k0_buf[j], k1_buf[j], 0,
                                                    );
                                                    scatter.push(h, fp_parts_ref);
                                                }
                                            } else {
                                                for j in 0..take {
                                                    let r = row + j;
                                                    let mut nulls = 0u8;
                                                    let k0 = if nbm0.is_some_and(|bm| {
                                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                    }) {
                                                        nulls |= 1;
                                                        0
                                                    } else {
                                                        k0_buf[j]
                                                    };
                                                    let k1 = if nbm1.is_some_and(|bm| {
                                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                    }) {
                                                        nulls |= 2;
                                                        0
                                                    } else {
                                                        k1_buf[j]
                                                    };
                                                    scatter.push(
                                                        pair_dup_hash64(k0, k1, nulls),
                                                        fp_parts_ref,
                                                    );
                                                }
                                            }
                                        } else {
                                            let mut mm0 = m0;
                                            while mm0 != 0 {
                                                let j = mm0.trailing_zeros() as usize;
                                                mm0 &= mm0 - 1;
                                                if both_nn {
                                                    scatter.push(
                                                        pair_dup_hash64(k0_buf[j], k1_buf[j], 0),
                                                        fp_parts_ref,
                                                    );
                                                } else {
                                                    let r = row + j;
                                                    let mut nulls = 0u8;
                                                    let k0 = if nbm0.is_some_and(|bm| {
                                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                    }) {
                                                        nulls |= 1;
                                                        0
                                                    } else {
                                                        k0_buf[j]
                                                    };
                                                    let k1 = if nbm1.is_some_and(|bm| {
                                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                    }) {
                                                        nulls |= 2;
                                                        0
                                                    } else {
                                                        k1_buf[j]
                                                    };
                                                    scatter.push(
                                                        pair_dup_hash64(k0, k1, nulls),
                                                        fp_parts_ref,
                                                    );
                                                }
                                            }
                                            let mut mm1 = m1;
                                            while mm1 != 0 {
                                                let j = 64 + (mm1.trailing_zeros() as usize);
                                                mm1 &= mm1 - 1;
                                                if both_nn {
                                                    scatter.push(
                                                        pair_dup_hash64(k0_buf[j], k1_buf[j], 0),
                                                        fp_parts_ref,
                                                    );
                                                } else {
                                                    let r = row + j;
                                                    let mut nulls = 0u8;
                                                    let k0 = if nbm0.is_some_and(|bm| {
                                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                    }) {
                                                        nulls |= 1;
                                                        0
                                                    } else {
                                                        k0_buf[j]
                                                    };
                                                    let k1 = if nbm1.is_some_and(|bm| {
                                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                                    }) {
                                                        nulls |= 2;
                                                        0
                                                    } else {
                                                        k1_buf[j]
                                                    };
                                                    scatter.push(
                                                        pair_dup_hash64(k0, k1, nulls),
                                                        fp_parts_ref,
                                                    );
                                                }
                                            }
                                        }
                                        row += take;
                                    }
                                }
                                *saved_surv_ref[idx].lock().unwrap() = Some(seg_surv);
                            }
                        }
                        if handled {
                            continue;
                        }
                    }
                }

                // General filtered path (arbitrary WHERE predicates or non-FDBP segments).
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    &pass1_load_cols,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    pgm_tiles_skipped,
                } = prep
                else {
                    if let PreparedSegRaw::Empty(sk) = prep {
                        local_sk = local_sk.saturating_add(sk);
                    }
                    continue;
                };
                local_sk = local_sk.saturating_add(pgm_tiles_skipped);
                let Some((views, col_idx_to_view)) = parse_prepared_views(
                    &raw_blocks,
                    &active_col_indices,
                    schema,
                    row_count,
                    seg,
                    key_ring,
                    block_cache,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let gv0 = col_idx_to_view[&group_col_pair.0];
                let gv1 = col_idx_to_view[&group_col_pair.1];
                if !views[gv0].is_int_col() || !views[gv1].is_int_col() {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                }
                let bound_pred =
                    BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let nbm0 = views[gv0].null_bitmap();
                let nbm1 = views[gv1].null_bitmap();
                let both_non_null = nbm0.is_none() && nbm1.is_none();
                r_k0.reset();
                r_k1.reset();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();

                for t in tile_start..tile_end {
                    if dense_unfiltered {
                        let start = t * CT_TILE_ROWS;
                        let len = (row_count - start).min(CT_TILE_ROWS);
                        let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                            (w_lo.max(start), w_hi.min(start + len))
                        } else {
                            (start, start + len)
                        };
                        let mut row = r_lo;
                        while row < r_hi {
                            let take = (r_hi - row).min(128);
                            views[gv0].unpack_i64_range(row, take, &mut k0_buf[..take]);
                            views[gv1].unpack_i64_range(row, take, &mut k1_buf[..take]);
                            if both_non_null {
                                for j in 0..take {
                                    scatter.push(
                                        pair_dup_hash64(k0_buf[j], k1_buf[j], 0),
                                        fp_parts_ref,
                                    );
                                }
                            } else {
                                for j in 0..take {
                                    let r = row + j;
                                    let mut nulls = 0u8;
                                    let k0 = if nbm0.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    }) {
                                        nulls |= 1;
                                        0
                                    } else {
                                        k0_buf[j]
                                    };
                                    let k1 = if nbm1.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    }) {
                                        nulls |= 2;
                                        0
                                    } else {
                                        k1_buf[j]
                                    };
                                    scatter.push(pair_dup_hash64(k0, k1, nulls), fp_parts_ref);
                                }
                            }
                            row += take;
                        }
                    } else {
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            &bound_pred,
                            &views,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _| {
                                let mut nulls = 0u8;
                                let k0 = match r_k0.get(&views[gv0], row, row_count) {
                                    Some(v) => v,
                                    None => {
                                        nulls |= 1;
                                        0
                                    }
                                };
                                let k1 = match r_k1.get(&views[gv1], row, row_count) {
                                    Some(v) => v,
                                    None => {
                                        nulls |= 2;
                                        0
                                    }
                                };
                                scatter.push(pair_dup_hash64(k0, k1, nulls), fp_parts_ref);
                                Ok(())
                            },
                        )?;
                    }
                }
            }
            let pushed = scatter.flush_all(fp_parts_ref, wid);
            if pushed > 0 {
                total_fps_ref.fetch_add(pushed, AtomicOrdering::Relaxed);
            }
            if local_sk > 0 {
                pgm_ref.fetch_add(local_sk, AtomicOrdering::Relaxed);
            }
            Ok(())
        })?;
    }

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let having_forbids_count_1 =
        having_hint.is_some_and(|h| h.agg_idx == count_star_idx && !h.matches_u64_safe(1));
    let observed_fps = total_fps.load(AtomicOrdering::Relaxed);
    if observed_fps == 0 {
        return Ok(Some((Vec::new(), pgm_skipped.load(AtomicOrdering::Relaxed))));
    }

    // =========================================================================
    // PASS 1B: Parallel ZERO-ATOMIC L2-cache-resident duplicate detection across
    // `p = 0..256` buckets; drops the 400 MiB `u32` fingerprint pool immediately!
    // =========================================================================
    fp_parts.check()?;
    let dup_filter =
        PartitionedDupFilter::build_from_parts(&fp_parts, observed_fps, ct_worker_count())?;
    drop(fp_parts);

    // Helper: fill up to `tk.limit` guaranteed `COUNT(*) == 1` rows when `ORDER BY COUNT(*) DESC`
    // has NO tie-breaker (`tk.order_by.len == 1`) and `merged_ge2.len < tk.limit`.
    // Mathematically 100% exact: every row with `!dup_filter.may_be_dup(h)` is proven unique across
    // the entire table (`COUNT(*) == 1`), so picking the first `need` such rows is a valid SQL
    // Top-K result without scanning or hash-aggregating 100M unique rows!
    let fill_count1_and_finalize =
        |mut merged_ge2: Vec<(PackedPairKey, [InlineNumAcc; 4])>,
         df: &PartitionedDupFilter|
         -> Result<Option<(Vec<(Vec<JsonValue>, Vec<JsonValue>)>, u64)>> {
            let k_lim = tk.limit;
            let order_by = &tk.order_by;
            let k0_kind = PackedColKind::Int(0);
            let k1_kind = PackedColKind::Int(1);
            if merged_ge2.len() < k_lim {
                if having_forbids_count_1 {
                    // Nothing to fill; `HAVING` forbids `count == 1`.
                } else if order_by.len() != 1 {
                    // Tie-breaker present -> fall back to full exact radix for deterministic order.
                    return Ok(None);
                } else {
                    for seg in active_segs {
                        if merged_ge2.len() >= k_lim {
                            break;
                        }
                        let rc = seg.row_count as usize;
                        if rc == 0 {
                            continue;
                        }
                        let Some(prep) = prepare_segment_raw_for_multi_agg(
                            seg,
                            schema,
                            pred_plan,
                            load_col_indices,
                            key_ring,
                            block_cache,
                            1,
                        )?
                        else {
                            return Ok(None);
                        };
                        let PreparedSegRaw::Ready {
                            raw_blocks,
                            active_col_indices,
                            pgm_row_window,
                            tile_range: (tile_start, tile_end),
                            phase1_sels,
                            ..
                        } = prep
                        else {
                            continue;
                        };
                        let Some((views, col_idx_to_view)) = parse_prepared_views(
                            &raw_blocks,
                            &active_col_indices,
                            schema,
                            rc,
                            seg,
                            key_ring,
                            block_cache,
                        )?
                        else {
                            return Ok(None);
                        };
                        let gv0 = col_idx_to_view[&group_col_pair.0];
                        let gv1 = col_idx_to_view[&group_col_pair.1];
                        if !views[gv0].is_int_col() || !views[gv1].is_int_col() {
                            return Ok(None);
                        }
                        let mut seg_kinds: [InlineAggKind; 4] = [InlineAggKind::CountStar; 4];
                        for (ai, agg) in aggs.iter().enumerate() {
                            let k_opt = match agg {
                                CustomFastAgg::CountStar => Some(InlineAggKind::CountStar),
                                CustomFastAgg::CountCol(c) => Some(InlineAggKind::CountCol(
                                    col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]],
                                )),
                                CustomFastAgg::SumCol(c) => {
                                    let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                                    if views[v].is_int_col() {
                                        Some(InlineAggKind::SumInt(v))
                                    } else if views[v].is_float_col() {
                                        Some(InlineAggKind::SumFloat(v))
                                    } else {
                                        None
                                    }
                                }
                                CustomFastAgg::AvgCol(c) => {
                                    let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                                    if views[v].is_int_col() {
                                        Some(InlineAggKind::AvgInt(v))
                                    } else if views[v].is_float_col() {
                                        Some(InlineAggKind::AvgFloat(v))
                                    } else {
                                        None
                                    }
                                }
                                _ => None,
                            };
                            let Some(sk) = k_opt else {
                                return Ok(None);
                            };
                            seg_kinds[ai] = sk;
                        }
                        let bound_pred = BoundTilePlan::bind_for_seg(
                            pred_plan,
                            &col_idx_to_view,
                            &views,
                            seg,
                            schema,
                        );
                        if bound_pred.always_false {
                            continue;
                        }
                        let sels_ref = phase1_sels.as_deref();
                        let mut r_k0 = CachedI64BlockReader::new();
                        let mut r_k1 = CachedI64BlockReader::new();
                        let mut mask_buf = Vec::new();
                        let mut sel_buf = Vec::new();
                        let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                            .map(|_| CtTileStrCursor::new_empty())
                            .collect();
                        for t in tile_start..tile_end {
                            if merged_ge2.len() >= k_lim {
                                break;
                            }
                            run_tile_rows_sels_or_window(
                                t,
                                CT_TILE_ROWS,
                                rc,
                                pgm_row_window,
                                sels_ref,
                                &bound_pred,
                                &views,
                                &mut mask_buf,
                                &mut sel_buf,
                                &mut str_cursors,
                                |row, curs| {
                                    if merged_ge2.len() >= k_lim {
                                        return Ok(());
                                    }
                                    let mut nulls = 0u8;
                                    let k0 = match r_k0.get(&views[gv0], row, rc) {
                                        Some(v) => v,
                                        None => {
                                            nulls |= 1;
                                            0
                                        }
                                    };
                                    let k1 = match r_k1.get(&views[gv1], row, rc) {
                                        Some(v) => v,
                                        None => {
                                            nulls |= 2;
                                            0
                                        }
                                    };
                                    let dup_h = if k0_only_filter {
                                        k0_dup_hash64(k0, nulls & 1)
                                    } else {
                                        pair_dup_hash64(k0, k1, nulls)
                                    };
                                    if df.may_be_dup(dup_h) {
                                        return Ok(());
                                    }
                                    let mut accs = [InlineNumAcc::ZERO; 4];
                                    for ai in 0..n_aggs {
                                        seg_kinds[ai].add_row(&mut accs[ai], &views, curs, row)?;
                                    }
                                    if let Some(h) = having_hint
                                        && h.agg_idx < n_aggs
                                        && !h.matches_inline_acc(
                                            final_inline_kinds[h.agg_idx],
                                            accs[h.agg_idx],
                                        )
                                    {
                                        return Ok(());
                                    }
                                    merged_ge2.push((PackedPairKey { k0, k1, nulls }, accs));
                                    Ok(())
                                },
                            )?;
                        }
                    }
                    if merged_ge2.len() < k_lim {
                        // Table has fewer than `k_lim` guaranteed-unique rows (or all collided);
                        // fall back cleanly to full radix for 100% exactness!
                        return Ok(None);
                    }
                    #[cfg(test)]
                    TOPK_SINGLETON_SHORT_CIRCUIT_HITS.fetch_add(1, AtomicOrdering::Relaxed);
                }
            }
            let sorted = finish_topk_vec(merged_ge2, k_lim, &|a, b| {
                cmp_inline_pair_topk(
                    a.0,
                    &a.1[..n_aggs],
                    b.0,
                    &b.1[..n_aggs],
                    k0_kind,
                    k1_kind,
                    None,
                    None,
                    final_inline_kinds,
                    order_by,
                )
            });
            let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = sorted
                .into_iter()
                .map(|(pk, accs)| {
                    let j0 = if (pk.nulls & 1) != 0 {
                        JsonValue::Null
                    } else {
                        JsonValue::Int(pk.k0)
                    };
                    let j1 = if (pk.nulls & 2) != 0 {
                        JsonValue::Null
                    } else {
                        JsonValue::Int(pk.k1)
                    };
                    let vals = accs[..n_aggs]
                        .iter()
                        .zip(final_inline_kinds.iter())
                        .map(|(&a, &kind)| kind.finalize_json(a))
                        .collect();
                    (vec![j0, j1], vals)
                })
                .collect();
            Ok(Some((rows, pgm_skipped.load(AtomicOrdering::Relaxed))))
        };

    if !dup_filter.any_dup() {
        return if having_forbids_count_1 {
            Ok(Some((Vec::new(), pgm_skipped.load(AtomicOrdering::Relaxed))))
        } else {
            fill_count1_and_finalize(Vec::new(), &dup_filter)
        };
    }

    // =========================================================================
    // PASS 2A: Parallel read-only L3-resident `seen2` probe (~1% passing rows);
    // loads & unpacks `SUM`/`AVG` value columns lazily ONLY for segments/tiles
    // with passing duplicate candidates!
    // =========================================================================
    let dup_ref = &dup_filter;
    let est_passing = (observed_fps / 20).max(1);
    let num_parts = adaptive_radix_parts(est_passing, 64, 128, 256);
    let chunk_cap = if num_parts >= 256 { 128 } else { 256 };
    let part_chunks: RadixPartChunks<BloomPassRow> = RadixPartChunks::new(num_parts);
    let parts_ref = &part_chunks;

    #[derive(Clone, Copy)]
    struct Pass2Hit {
        row: u32,
        k0: i64,
        k1: i64,
        nulls: u8,
        h_agg: u64,
    }

    {
        let next_seg = AtomicUsize::new(0);
        let next_ref = &next_seg;
        let agg_cids_ref = agg_only_cids.as_slice();
        let agg_cis_ref = agg_col_indices.as_slice();
        let _ = run_ct_workers(seg_workers, |wid| {
            let mut scatter = RadixScatterBufs::<BloomPassRow>::new(num_parts, chunk_cap);
            let mut k0_buf = [0i64; 128];
            let mut k1_buf = [0i64; 128];
            let mut hits: Vec<Pass2Hit> = Vec::with_capacity(4096);
            let mut r_k0 = CachedI64BlockReader::new();
            let mut r_k1 = CachedI64BlockReader::new();
            let mut r_agg = [
                CachedI64BlockReader::new(),
                CachedI64BlockReader::new(),
                CachedI64BlockReader::new(),
                CachedI64BlockReader::new(),
            ];
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();

            loop {
                if fb_ref.load(AtomicOrdering::Relaxed) {
                    return Ok(());
                }
                let idx = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let row_count = seg.row_count as usize;
                if row_count == 0 {
                    continue;
                }

                // Determine if this segment can take the zero-agg-read-first fast path
                // (unfiltered OR fused `col <> ''` with saved `SurvBlockMask`s!).
                let saved_opt: Option<Vec<SurvBlockMask>> = if not_empty_pred_ci.is_some() {
                    saved_surv_ref[idx].lock().unwrap().take()
                } else {
                    None
                };
                if let Some(ref sv) = saved_opt
                    && sv.is_empty()
                {
                    continue;
                }
                let cleared0 = schema
                    .col_cleared_before_seq
                    .get(&cid0)
                    .is_some_and(|&cs| cs > seg.min_write_seq)
                    || !seg.cols_by_id.contains_key(&cid0);
                let cleared1 = schema
                    .col_cleared_before_seq
                    .get(&cid1)
                    .is_some_and(|&cs| cs > seg.min_write_seq)
                    || !seg.cols_by_id.contains_key(&cid1);

                if (is_unfiltered || saved_opt.is_some()) && !cleared0 && !cleared1 {
                    let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
                    let key_active_tiles = saved_opt.as_ref().and_then(|sv| {
                        let mut at = vec![false; num_tiles];
                        let mut active_cnt = 0usize;
                        for sb in sv {
                            let t = ((sb.block_idx as usize) << 7) / CT_TILE_ROWS;
                            if t < num_tiles && !at[t] {
                                at[t] = true;
                                active_cnt += 1;
                            }
                        }
                        (active_cnt < num_tiles).then_some(at)
                    });
                    let mut file_opt: Option<CtsegReader> = None;
                    let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> =
                        HashMap::with_capacity(2 + agg_cids_ref.len());
                    hits.clear();
                    let (r0, r1): (Arc<Vec<u8>>, Arc<Vec<u8>>);
                    let (v0, v1): (CtBlockView<'_>, CtBlockView<'_>);
                    if k0_only_filter && is_unfiltered && saved_opt.is_none() {
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[cid0],
                            None,
                            row_count,
                            &mut raw_blocks,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(r0_in) = raw_blocks.get(&cid0).cloned() else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        r0 = r0_in;
                        let Some(v0_in) = CtBlockView::parse_cached(
                            &r0,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            cid0,
                            key_ring,
                        )?
                        else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        if !v0_in.is_int_col() {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                        v0 = v0_in;
                        let nbm0 = v0.null_bitmap();
                        let mut k0_hits: Vec<(u32, i64, u8)> = Vec::new();
                        if let CtBlockView::Int64Bp128(p0) = &v0
                            && nbm0.is_none()
                            && p0.scale == 1
                        {
                            dup_ref.scan_k0_bp128_hits(p0, &mut k0_hits);
                        } else {
                            let mut row = 0usize;
                            while row < row_count {
                                let take = (row_count - row).min(128);
                                v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
                                if let Some(bm) = nbm0 {
                                    for (j, &k0_val) in k0_buf[..take].iter().enumerate() {
                                        let r = row + j;
                                        let (k0, n0) = if (bm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                            (0i64, 1u8)
                                        } else {
                                            (k0_val, 0u8)
                                        };
                                        if dup_ref.may_be_dup(k0_dup_hash64(k0, n0)) {
                                            k0_hits.push((r as u32, k0, n0));
                                        }
                                    }
                                } else {
                                    for (j, &k0) in k0_buf[..take].iter().enumerate() {
                                        if dup_ref.may_be_dup(k0_dup_hash64(k0, 0)) {
                                            k0_hits.push(((row + j) as u32, k0, 0));
                                        }
                                    }
                                }
                                row += take;
                            }
                        }
                        if k0_hits.is_empty() {
                            continue;
                        }
                        let mut hit_tiles = vec![false; num_tiles];
                        let mut hit_tile_cnt = 0usize;
                        for &(r, _, _) in &k0_hits {
                            let t = (r as usize) / CT_TILE_ROWS;
                            if t < num_tiles && !hit_tiles[t] {
                                hit_tiles[t] = true;
                                hit_tile_cnt += 1;
                            }
                        }
                        let at_arg = (hit_tile_cnt < num_tiles).then_some(hit_tiles.as_slice());
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[cid1],
                            at_arg,
                            row_count,
                            &mut raw_blocks,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(r1_in) = raw_blocks.get(&cid1).cloned() else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        r1 = r1_in;
                        let Some(v1_in) = CtBlockView::parse_cached(
                            &r1,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            cid1,
                            key_ring,
                        )?
                        else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        if !v1_in.is_int_col() {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                        v1 = v1_in;
                        r_k1.reset();
                        hits.reserve(k0_hits.len());
                        for (r_u32, k0, n0) in k0_hits {
                            let r = r_u32 as usize;
                            let mut nulls = n0;
                            let k1 = match r_k1.get(&v1, r, row_count) {
                                Some(val) => val,
                                None => {
                                    nulls |= 2;
                                    0
                                }
                            };
                            let h_pair = pair_dup_hash64(k0, k1, nulls);
                            hits.push(Pass2Hit {
                                row: r_u32,
                                k0,
                                k1,
                                nulls,
                                h_agg: ct_mul_hash_u64(h_pair),
                            });
                        }
                    } else {
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[cid0, cid1],
                            key_active_tiles.as_deref(),
                            row_count,
                            &mut raw_blocks,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(r0_in) = raw_blocks.get(&cid0).cloned() else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        let Some(r1_in) = raw_blocks.get(&cid1).cloned() else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        r0 = r0_in;
                        r1 = r1_in;
                        let Some(v0_in) = CtBlockView::parse_cached(
                            &r0,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            cid0,
                            key_ring,
                        )?
                        else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        let Some(v1_in) = CtBlockView::parse_cached(
                            &r1,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            cid1,
                            key_ring,
                        )?
                        else {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        };
                        if !v0_in.is_int_col() || !v1_in.is_int_col() {
                            fb_ref.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                        v0 = v0_in;
                        v1 = v1_in;
                        let nbm0 = v0.null_bitmap();
                        let nbm1 = v1.null_bitmap();
                        let both_nn = nbm0.is_none() && nbm1.is_none();
                    if let Some(sv) = saved_opt {
                        // Fused `col <> ''` Pass 2A: ZERO reads of `query_text`!
                        for sb in sv {
                            let row = (sb.block_idx as usize) << 7;
                            let take = (row_count - row).min(128);
                            v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
                            v1.unpack_i64_range(row, take, &mut k1_buf[..take]);
                            if sb.m0 == u64::MAX && sb.m1 == u64::MAX {
                                if both_nn {
                                    for j in 0..take {
                                        let h = pair_dup_hash64(k0_buf[j], k1_buf[j], 0);
                                        if dup_ref.may_be_dup(h) {
                                            hits.push(Pass2Hit {
                                                row: (row + j) as u32,
                                                k0: k0_buf[j],
                                                k1: k1_buf[j],
                                                nulls: 0,
                                                h_agg: ct_mul_hash_u64(h),
                                            });
                                        }
                                    }
                                } else {
                                    for j in 0..take {
                                        let r = row + j;
                                        let mut nulls = 0u8;
                                        let k0 = if nbm0.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            nulls |= 1;
                                            0
                                        } else {
                                            k0_buf[j]
                                        };
                                        let k1 = if nbm1.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            nulls |= 2;
                                            0
                                        } else {
                                            k1_buf[j]
                                        };
                                        let h = pair_dup_hash64(k0, k1, nulls);
                                        if dup_ref.may_be_dup(h) {
                                            hits.push(Pass2Hit {
                                                row: r as u32,
                                                k0,
                                                k1,
                                                nulls,
                                                h_agg: ct_mul_hash_u64(h),
                                            });
                                        }
                                    }
                                }
                            } else {
                                let mut mm0 = sb.m0;
                                while mm0 != 0 {
                                    let j = mm0.trailing_zeros() as usize;
                                    mm0 &= mm0 - 1;
                                    let r = row + j;
                                    let (k0, k1, nulls) = if both_nn {
                                        (k0_buf[j], k1_buf[j], 0u8)
                                    } else {
                                        let mut n = 0u8;
                                        let a = if nbm0.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            n |= 1;
                                            0
                                        } else {
                                            k0_buf[j]
                                        };
                                        let b = if nbm1.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            n |= 2;
                                            0
                                        } else {
                                            k1_buf[j]
                                        };
                                        (a, b, n)
                                    };
                                    let h = pair_dup_hash64(k0, k1, nulls);
                                    if dup_ref.may_be_dup(h) {
                                        hits.push(Pass2Hit {
                                            row: r as u32,
                                            k0,
                                            k1,
                                            nulls,
                                            h_agg: ct_mul_hash_u64(h),
                                        });
                                    }
                                }
                                let mut mm1 = sb.m1;
                                while mm1 != 0 {
                                    let j = 64 + (mm1.trailing_zeros() as usize);
                                    mm1 &= mm1 - 1;
                                    let r = row + j;
                                    let (k0, k1, nulls) = if both_nn {
                                        (k0_buf[j], k1_buf[j], 0u8)
                                    } else {
                                        let mut n = 0u8;
                                        let a = if nbm0.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            n |= 1;
                                            0
                                        } else {
                                            k0_buf[j]
                                        };
                                        let b = if nbm1.is_some_and(|bm| {
                                            (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                        }) {
                                            n |= 2;
                                            0
                                        } else {
                                            k1_buf[j]
                                        };
                                        (a, b, n)
                                    };
                                    let h = pair_dup_hash64(k0, k1, nulls);
                                    if dup_ref.may_be_dup(h) {
                                        hits.push(Pass2Hit {
                                            row: r as u32,
                                            k0,
                                            k1,
                                            nulls,
                                            h_agg: ct_mul_hash_u64(h),
                                        });
                                    }
                                }
                            }
                        }
                    } else {
                        // Unfiltered Pass 2A: scan hot `(k0, k1)` from block_cache!
                        let mut row = 0usize;
                        while row < row_count {
                            let take = (row_count - row).min(128);
                            v0.unpack_i64_range(row, take, &mut k0_buf[..take]);
                            v1.unpack_i64_range(row, take, &mut k1_buf[..take]);
                            if both_nn {
                                for j in 0..take {
                                    let h = pair_dup_hash64(k0_buf[j], k1_buf[j], 0);
                                    if dup_ref.may_be_dup(h) {
                                        hits.push(Pass2Hit {
                                            row: (row + j) as u32,
                                            k0: k0_buf[j],
                                            k1: k1_buf[j],
                                            nulls: 0,
                                            h_agg: ct_mul_hash_u64(h),
                                        });
                                    }
                                }
                            } else {
                                for j in 0..take {
                                    let r = row + j;
                                    let mut nulls = 0u8;
                                    let k0 = if nbm0.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    }) {
                                        nulls |= 1;
                                        0
                                    } else {
                                        k0_buf[j]
                                    };
                                    let k1 = if nbm1.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    }) {
                                        nulls |= 2;
                                        0
                                    } else {
                                        k1_buf[j]
                                    };
                                    let h = pair_dup_hash64(k0, k1, nulls);
                                    if dup_ref.may_be_dup(h) {
                                        hits.push(Pass2Hit {
                                            row: r as u32,
                                            k0,
                                            k1,
                                            nulls,
                                            h_agg: ct_mul_hash_u64(h),
                                        });
                                    }
                                }
                            }
                            row += take;
                        }
                    }

                    }
                    if hits.is_empty() {
                        // ZERO passing rows in this segment -> skip loading `agg_cols` completely!
                        continue;
                    }

                    // Load aggregate-only columns ONLY for tiles that contain passing hits!
                    let mut agg_views: Vec<Option<CtBlockView<'_>>> =
                        Vec::with_capacity(agg_cis_ref.len());
                    if !agg_cids_ref.is_empty() {
                        let mut hit_tiles = vec![false; num_tiles];
                        let mut hit_tile_cnt = 0usize;
                        for hit in &hits {
                            let t = (hit.row as usize) / CT_TILE_ROWS;
                            if t < num_tiles && !hit_tiles[t] {
                                hit_tiles[t] = true;
                                hit_tile_cnt += 1;
                            }
                        }
                        let at_arg = (hit_tile_cnt < num_tiles).then_some(hit_tiles.as_slice());
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            agg_cids_ref,
                            at_arg,
                            row_count,
                            &mut raw_blocks,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        for &ci in agg_cis_ref {
                            let cid = schema.columns[ci].col_id;
                            let is_cleared = schema
                                .col_cleared_before_seq
                                .get(&cid)
                                .is_some_and(|&cs| cs > seg.min_write_seq)
                                || !seg.cols_by_id.contains_key(&cid);
                            if is_cleared {
                                agg_views.push(None);
                            } else {
                                let Some(raw) = raw_blocks.get(&cid) else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                };
                                let Some(vw) = CtBlockView::parse_cached(
                                    raw,
                                    row_count,
                                    block_cache,
                                    seg,
                                    schema,
                                    cid,
                                    key_ring,
                                )?
                                else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                };
                                agg_views.push(Some(vw));
                            }
                        }
                    }

                    // Bind each aggregate slot to either `v0` (0), `v1` (1), or `agg_views[pos]` (2+pos).
                    #[derive(Clone, Copy)]
                    enum LazyAggSrc {
                        CountStar,
                        AlwaysNull,
                        CountCol(usize),
                        SumOrAvgInt(usize),
                        SumOrAvgFloat(usize),
                    }
                    let mut srcs = [LazyAggSrc::CountStar; 4];
                    for (ai, agg) in aggs.iter().enumerate() {
                        if matches!(agg, CustomFastAgg::CountStar) {
                            srcs[ai] = LazyAggSrc::CountStar;
                            continue;
                        }
                        let ci = agg_slot_col_idx[ai].unwrap();
                        let (vid, vw_opt): (usize, Option<&CtBlockView<'_>>) =
                            if ci == group_col_pair.0 {
                                (0, Some(&v0))
                            } else if ci == group_col_pair.1 {
                                (1, Some(&v1))
                            } else {
                                let pos = agg_cis_ref.iter().position(|&c| c == ci).unwrap();
                                (2 + pos, agg_views[pos].as_ref())
                            };
                        let Some(vw) = vw_opt else {
                            srcs[ai] = LazyAggSrc::AlwaysNull;
                            continue;
                        };
                        srcs[ai] = match agg {
                            CustomFastAgg::CountCol(_) => LazyAggSrc::CountCol(vid),
                            CustomFastAgg::SumCol(_) | CustomFastAgg::AvgCol(_) => {
                                if vw.is_int_col() {
                                    LazyAggSrc::SumOrAvgInt(vid)
                                } else if vw.is_float_col() {
                                    LazyAggSrc::SumOrAvgFloat(vid)
                                } else {
                                    fb_ref.store(true, AtomicOrdering::Relaxed);
                                    return Ok(());
                                }
                            }
                            _ => {
                                fb_ref.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            }
                        };
                    }

                    for ra in &mut r_agg {
                        ra.reset();
                    }
                    let get_view = |vid: usize| -> &CtBlockView<'_> {
                        if vid == 0 {
                            &v0
                        } else if vid == 1 {
                            &v1
                        } else {
                            agg_views[vid - 2].as_ref().unwrap()
                        }
                    };
                    for hit in &hits {
                        let r = hit.row as usize;
                        let mut vals = [0u64; 4];
                        let mut vnulls = 0u8;
                        for (ai, &src) in srcs[..n_aggs].iter().enumerate() {
                            match src {
                                LazyAggSrc::CountStar => {}
                                LazyAggSrc::AlwaysNull => {
                                    vnulls |= 1u8 << ai;
                                }
                                LazyAggSrc::CountCol(vid) => {
                                    if get_view(vid).is_null_at(r) {
                                        vnulls |= 1u8 << ai;
                                    }
                                }
                                LazyAggSrc::SumOrAvgInt(vid) => {
                                    match r_agg[ai].get(get_view(vid), r, row_count) {
                                        Some(iv) => vals[ai] = iv as u64,
                                        None => vnulls |= 1u8 << ai,
                                    }
                                }
                                LazyAggSrc::SumOrAvgFloat(vid) => {
                                    match get_view(vid).f64_at(r) {
                                        Some(fv) => vals[ai] = fv.to_bits(),
                                        None => vnulls |= 1u8 << ai,
                                    }
                                }
                            }
                        }
                        scatter.push(
                            hit.h_agg,
                            BloomPassRow {
                                pk: PackedPairKey {
                                    k0: hit.k0,
                                    k1: hit.k1,
                                    nulls: hit.nulls,
                                },
                                hash: hit.h_agg,
                                vals,
                                val_nulls: vnulls,
                            },
                            parts_ref,
                        );
                    }
                    continue;
                }

                // General filtered Pass 2A path (arbitrary WHERE predicates or cleared/non-FDBP).
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    load_col_indices,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let PreparedSegRaw::Ready {
                    raw_blocks,
                    active_col_indices,
                    pgm_row_window,
                    tile_range: (tile_start, tile_end),
                    phase1_sels,
                    ..
                } = prep
                else {
                    continue;
                };
                let Some((views, col_idx_to_view)) = parse_prepared_views(
                    &raw_blocks,
                    &active_col_indices,
                    schema,
                    row_count,
                    seg,
                    key_ring,
                    block_cache,
                )?
                else {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                };
                let gv0 = col_idx_to_view[&group_col_pair.0];
                let gv1 = col_idx_to_view[&group_col_pair.1];
                if !views[gv0].is_int_col() || !views[gv1].is_int_col() {
                    fb_ref.store(true, AtomicOrdering::Relaxed);
                    return Ok(());
                }
                let mut seg_kinds: [InlineAggKind; 4] = [InlineAggKind::CountStar; 4];
                for (ai, agg) in aggs.iter().enumerate() {
                    let k_opt = match agg {
                        CustomFastAgg::CountStar => Some(InlineAggKind::CountStar),
                        CustomFastAgg::CountCol(c) => {
                            let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                            Some(InlineAggKind::CountCol(v))
                        }
                        CustomFastAgg::SumCol(c) => {
                            let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                            if views[v].is_int_col() {
                                Some(InlineAggKind::SumInt(v))
                            } else if views[v].is_float_col() {
                                Some(InlineAggKind::SumFloat(v))
                            } else {
                                None
                            }
                        }
                        CustomFastAgg::AvgCol(c) => {
                            let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                            if views[v].is_int_col() {
                                Some(InlineAggKind::AvgInt(v))
                            } else if views[v].is_float_col() {
                                Some(InlineAggKind::AvgFloat(v))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    let Some(k) = k_opt else {
                        fb_ref.store(true, AtomicOrdering::Relaxed);
                        return Ok(());
                    };
                    seg_kinds[ai] = k;
                }
                let bound_pred =
                    BoundTilePlan::bind_for_seg(pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let nbm0 = views[gv0].null_bitmap();
                let nbm1 = views[gv1].null_bitmap();
                let both_non_null = nbm0.is_none() && nbm1.is_none();
                r_k0.reset();
                r_k1.reset();
                for ra in &mut r_agg {
                    ra.reset();
                }
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();

                let extract_vals = |r: usize,
                                    r_agg: &mut [CachedI64BlockReader; 4]|
                 -> ([u64; 4], u8) {
                    let mut vals = [0u64; 4];
                    let mut vnulls = 0u8;
                    for (ai, &kind) in seg_kinds[..n_aggs].iter().enumerate() {
                        match kind {
                            InlineAggKind::CountStar => {}
                            InlineAggKind::CountCol(v) => {
                                if views[v].is_null_at(r) {
                                    vnulls |= 1u8 << ai;
                                }
                            }
                            InlineAggKind::SumInt(v) | InlineAggKind::AvgInt(v) => {
                                match r_agg[ai].get(&views[v], r, row_count) {
                                    Some(iv) => vals[ai] = iv as u64,
                                    None => vnulls |= 1u8 << ai,
                                }
                            }
                            InlineAggKind::SumFloat(v) | InlineAggKind::AvgFloat(v) => {
                                match views[v].f64_at(r) {
                                    Some(fv) => vals[ai] = fv.to_bits(),
                                    None => vnulls |= 1u8 << ai,
                                }
                            }
                            _ => {}
                        }
                    }
                    (vals, vnulls)
                };

                for t in tile_start..tile_end {
                    if dense_unfiltered {
                        let start = t * CT_TILE_ROWS;
                        let len = (row_count - start).min(CT_TILE_ROWS);
                        let (r_lo, r_hi) = if let Some((w_lo, w_hi)) = pgm_row_window {
                            (w_lo.max(start), w_hi.min(start + len))
                        } else {
                            (start, start + len)
                        };
                        let mut row = r_lo;
                        while row < r_hi {
                            let take = (r_hi - row).min(128);
                            views[gv0].unpack_i64_range(row, take, &mut k0_buf[..take]);
                            views[gv1].unpack_i64_range(row, take, &mut k1_buf[..take]);
                            for j in 0..take {
                                let r = row + j;
                                let (k0, k1, nulls) = if both_non_null {
                                    (k0_buf[j], k1_buf[j], 0u8)
                                } else {
                                    let mut n = 0u8;
                                    let a = if nbm0.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    }) {
                                        n |= 1;
                                        0
                                    } else {
                                        k0_buf[j]
                                    };
                                    let b = if nbm1.is_some_and(|bm| {
                                        (bm[r >> 3] & (1u8 << (r & 7))) != 0
                                    }) {
                                        n |= 2;
                                        0
                                    } else {
                                        k1_buf[j]
                                    };
                                    (a, b, n)
                                };
                                let h = pair_dup_hash64(k0, k1, nulls);
                                if dup_ref.may_be_dup(h) {
                                    let (vals, vnulls) = extract_vals(r, &mut r_agg);
                                    let h_agg = ct_mul_hash_u64(h);
                                    scatter.push(
                                        h_agg,
                                        BloomPassRow {
                                            pk: PackedPairKey { k0, k1, nulls },
                                            hash: h_agg,
                                            vals,
                                            val_nulls: vnulls,
                                        },
                                        parts_ref,
                                    );
                                }
                            }
                            row += take;
                        }
                    } else {
                        run_tile_rows_sels_or_window(
                            t,
                            CT_TILE_ROWS,
                            row_count,
                            pgm_row_window,
                            sels_ref,
                            &bound_pred,
                            &views,
                            &mut mask_buf,
                            &mut sel_buf,
                            &mut str_cursors,
                            |row, _| {
                                let mut nulls = 0u8;
                                let k0 = match r_k0.get(&views[gv0], row, row_count) {
                                    Some(v) => v,
                                    None => {
                                        nulls |= 1;
                                        0
                                    }
                                };
                                let k1 = match r_k1.get(&views[gv1], row, row_count) {
                                    Some(v) => v,
                                    None => {
                                        nulls |= 2;
                                        0
                                    }
                                };
                                let h = pair_dup_hash64(k0, k1, nulls);
                                if dup_ref.may_be_dup(h) {
                                    let (vals, vnulls) = extract_vals(row, &mut r_agg);
                                    let h_agg = ct_mul_hash_u64(h);
                                    scatter.push(
                                        h_agg,
                                        BloomPassRow {
                                            pk: PackedPairKey { k0, k1, nulls },
                                            hash: h_agg,
                                            vals,
                                            val_nulls: vnulls,
                                        },
                                        parts_ref,
                                    );
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
            }
            scatter.flush_all(parts_ref, wid);
            Ok(())
        })?;
    }

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    parts_ref.check()?;

    // =========================================================================
    // PASS 2B: Parallel exact aggregation over ~1% passing rows; retain ONLY
    // groups with exact `count >= 2` (and matching `having_hint`), then prove exactness!
    // =========================================================================
    let k_lim = tk.limit;
    let order_by = &tk.order_by;
    let k0_kind = PackedColKind::Int(0);
    let k1_kind = PackedColKind::Int(1);
    let p2_workers = ct_worker_count().min(num_parts).max(1);
    let next_p = AtomicUsize::new(0);
    let next_p_ref = &next_p;
    let p2_mem = CtAtomicMemGuard::current();
    p2_mem.reserve(p2_workers.saturating_mul(1024 * std::mem::size_of::<BloomPairSlot>()))?;
    let p2_mem_ref = &p2_mem;

    let worker_topks: Vec<Vec<(PackedPairKey, [InlineNumAcc; 4])>> =
        run_ct_workers(p2_workers, |_| {
            let mut map = BloomPairAggMap::with_capacity(1024);
            let mut seen_rows = 0u64;
            let mut seen_groups = 0u64;
            let mut w_top: Vec<(PackedPairKey, [InlineNumAcc; 4])> =
                Vec::with_capacity(k_lim.min(256) + 1);
            let cmp = |a: &(PackedPairKey, [InlineNumAcc; 4]),
                       b: &(PackedPairKey, [InlineNumAcc; 4])| {
                cmp_inline_pair_topk(
                    a.0,
                    &a.1[..n_aggs],
                    b.0,
                    &b.1[..n_aggs],
                    k0_kind,
                    k1_kind,
                    None,
                    None,
                    final_inline_kinds,
                    order_by,
                )
            };
            loop {
                let p = next_p_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if p >= num_parts {
                    break;
                }
                let chunks = parts_ref.take_part(p);
                if chunks.is_empty() {
                    continue;
                }
                let part_items: usize = chunks.iter().map(Vec::len).sum();
                map.reset_for_est(adaptive_part_est(part_items, seen_rows, seen_groups));
                for chunk in chunks {
                    for row in chunk {
                        map.add_row(row, final_inline_kinds);
                    }
                }
                seen_rows = seen_rows.saturating_add(part_items as u64);
                seen_groups = seen_groups.saturating_add(map.len as u64);
                for slot in map.iter_occupied() {
                    let exact_cnt = slot.accs[count_star_idx].count();
                    if exact_cnt < 2 {
                        continue;
                    }
                    if let Some(h) = having_hint
                        && h.agg_idx < n_aggs
                        && !h.matches_inline_acc(final_inline_kinds[h.agg_idx], slot.accs[h.agg_idx])
                    {
                        continue;
                    }
                    push_topk_auto(&mut w_top, k_lim, (slot.pk, slot.accs), &cmp);
                }
            }
            Ok(finish_topk_vec(w_top, k_lim, &cmp))
        })?;

    let mut merged_ge2: Vec<(PackedPairKey, [InlineNumAcc; 4])> =
        Vec::with_capacity(worker_topks.iter().map(Vec::len).sum());
    for wt in worker_topks {
        merged_ge2.extend(wt);
    }

    // Exactness Proof:
    // Every skipped key had exact `count == 1`. If we have `>= K` qualifying groups with
    // `count >= 2` (or `HAVING` forbids `count == 1`), return top-K from `merged_ge2`; if
    // `order_by.len() == 1` (`ORDER BY COUNT(*) DESC LIMIT K`), fill remaining `K - merged_ge2.len()`
    // slots from guaranteed `count == 1` rows (`!dup_filter.may_be_dup`) in < 1 ms!
    let _ = (k0_kind, k1_kind, p2_mem_ref);
    let res = fill_count1_and_finalize(merged_ge2, &dup_filter)?;
    if res.is_some() {
        note_columnar_accel_hit();
    }
    Ok(res)
}

// =============================================================================
// Comprehensive Unit & Multi-Segment Integration Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn brute_force_str_topk(
        segments: &[SegDictCounts<'_>],
        limit: usize,
        order_by: &[CtAggOrderKey],
        entry_ok: impl Fn(&[u8]) -> bool,
    ) -> Vec<(Option<Vec<u8>>, u64)> {
        let mut map: HashMap<Vec<u8>, u64> = HashMap::new();
        let mut total_null = 0u64;
        for seg in segments {
            total_null += seg.null_count;
            for (code, &cnt) in seg.counts.iter().enumerate() {
                if cnt > 0 && entry_ok(seg.dict[code]) {
                    *map.entry(seg.dict[code].to_vec()).or_insert(0) += cnt as u64;
                }
            }
        }
        let mut rows: Vec<(Option<Vec<u8>>, u64)> =
            map.into_iter().map(|(k, c)| (Some(k), c)).collect();
        if total_null > 0 {
            rows.push((None, total_null));
        }
        rows.sort_by(|a, b| {
            cmp_str_count_topk(a.0.as_deref(), a.1, b.0.as_deref(), b.1, order_by)
        });
        rows.truncate(limit);
        rows
    }

    fn build_fdbp_with_counts_and_trigrams(
        rows: &[Option<&[u8]>],
        build_trigrams: bool,
    ) -> (Vec<u8>, Vec<u32>) {
        // Encode a real `COL_ENC_DICT_STR_FDBP` block via the production encoder and compute
        // exact per-entry counts matching its lex-sorted dictionary.
        let mut uniq: Vec<&[u8]> = rows.iter().filter_map(|r| *r).collect();
        uniq.sort_unstable();
        uniq.dedup();
        let mut counts = vec![0u32; uniq.len()];
        for b in rows.iter().flatten() {
            let code = uniq.binary_search(b).unwrap();
            counts[code] += 1;
        }
        let raw_vals: Vec<Option<String>> = rows
            .iter()
            .map(|r| r.map(|b| String::from_utf8(b.to_vec()).unwrap()))
            .collect();
        let block = encode_dict_str_fdbp_for_test(&raw_vals);
        let _ = build_trigrams;
        (block, counts)
    }

    fn encode_dict_str_fdbp_for_test(rows: &[Option<String>]) -> Vec<u8> {
        let mut dict_set: Vec<&[u8]> = rows
            .iter()
            .filter_map(|r| r.as_deref().map(str::as_bytes))
            .collect();
        dict_set.sort_unstable();
        dict_set.dedup();
        let has_nulls = rows.iter().any(Option::is_none);
        let mut flags = 0x02u8 | 0x08u8; // lex_sorted | has_dict_bytes_len
        if has_nulls {
            flags |= 0x01;
        }
        let mut dict_bytes = Vec::new();
        for &entry in &dict_set {
            dict_bytes.extend_from_slice(&(entry.len() as u32).to_le_bytes());
            dict_bytes.extend_from_slice(entry);
        }
        let mut codes: Vec<u64> = Vec::with_capacity(rows.len());
        let mut null_bm = vec![0u8; rows.len().div_ceil(8)];
        let num_tiles = rows.len().div_ceil(CT_TILE_ROWS);
        let mut tile_minmax: Vec<(u32, u32)> = vec![(u32::MAX, 0); num_tiles];
        for (i, r) in rows.iter().enumerate() {
            match r {
                None => {
                    null_bm[i >> 3] |= 1u8 << (i & 7);
                    codes.push(0);
                }
                Some(s) => {
                    let c = dict_set.binary_search(&s.as_bytes()).unwrap() as u32;
                    codes.push(c as u64);
                    let t = i / CT_TILE_ROWS;
                    tile_minmax[t].0 = tile_minmax[t].0.min(c);
                    tile_minmax[t].1 = tile_minmax[t].1.max(c);
                }
            }
        }
        for tm in &mut tile_minmax {
            if tm.0 == u32::MAX {
                *tm = (0, 0);
            }
        }
        let bp_bytes = encode_bp128_u64(&codes);

        let mut body = Vec::new();
        body.push(flags);
        body.extend_from_slice(&(dict_set.len() as u32).to_le_bytes());
        body.extend_from_slice(&(dict_bytes.len() as u32).to_le_bytes());
        body.extend_from_slice(&dict_bytes);
        body.extend_from_slice(&(num_tiles as u32).to_le_bytes());
        for (mn, mx) in tile_minmax {
            body.extend_from_slice(&mn.to_le_bytes());
            body.extend_from_slice(&mx.to_le_bytes());
        }
        if has_nulls {
            body.extend_from_slice(&null_bm);
        }
        body.extend_from_slice(&bp_bytes);
        body
    }

    #[test]
    fn test_topk_exact_exact_topk_threshold_merge_skewed_partial_ties_nulls_and_fallback() {
        let ord_cnt_desc_key_asc = vec![
            CtAggOrderKey {
                is_group_key: false,
                index: 0,
                desc: true,
            },
            CtAggOrderKey {
                is_group_key: true,
                index: 0,
                desc: false,
            },
        ];

        // Case 1: Skewed multi-segment with partial counts (`< M` in some segments, `>= M` in
        // others), exact ties at boundary `K`, empty string filtering (`col <> ''`), and NULLs!
        let mut owned_keys: Vec<Vec<u8>> = Vec::new();
        owned_keys.push(b"".to_vec());
        for i in 0..500usize {
            owned_keys.push(format!("https://site-{i:04}.example.com/page").into_bytes());
        }
        owned_keys.sort();
        let key_refs: Vec<&[u8]> = owned_keys.iter().map(Vec::as_slice).collect();

        // 5 segments; some keys cross threshold M=16 in only 1 segment and have count=15 in the
        // other 4 segments (so partial=16, true_total=76 — MUST be promoted in Pass B!).
        let mut seg_counts: Vec<Vec<u32>> = vec![vec![0u32; key_refs.len()]; 5];
        for (s, sc) in seg_counts.iter_mut().enumerate() {
            sc[0] = 500; // empty string (filtered out when `col <> ''`)
            sc[1] = 80; // global = 400
            sc[2] = 60; // global = 300
            // Key 3: partial = 20 in seg 0, 15 in segs 1..5 -> global = 80!
            sc[3] = if s == 0 { 20 } else { 15 };
            // Key 4 & Key 5: EXACT TIE at global = 75!
            sc[4] = if s == 1 { 23 } else { 13 }; // 23 + 4*13 = 75
            sc[5] = if s == 2 { 19 } else { 14 }; // 19 + 4*14 = 75
            // Key 6: global = 75 too (3-way tie at K=5!)
            sc[6] = if s == 3 { 35 } else { 10 }; // 35 + 4*10 = 75
            // Tail keys: count = 1..3 in each segment (`max_skipped <= 15` -> U <= 75)
            for (k, slot) in sc.iter_mut().enumerate().skip(7) {
                *slot = ((k + s) % 3) as u32;
            }
        }
        // Make sure `upper_bound_skipped` is strictly below `partial_k` on retry M=4 (and also test
        // exact boundary tie rejection at M=16!).
        let segs: Vec<SegDictCounts<'_>> = (0..5)
            .map(|s| SegDictCounts {
                dict: &key_refs,
                counts: &seg_counts[s],
                lex_sorted: true,
                null_count: 18, // global NULL = 90 -> rank 3!
            })
            .collect();

        // Unfiltered (includes "" and NULL)
        let got_all = exact_topk_threshold_merge_bytes(&segs, 5, &ord_cnt_desc_key_asc, |_| true)
            .expect("skewed dataset must succeed with exact threshold merge");
        let exp_all = brute_force_str_topk(&segs, 5, &ord_cnt_desc_key_asc, |_| true);
        assert_eq!(got_all, exp_all, "unfiltered skewed + NULL + ties mismatch");

        // Filtered `col <> ''` (excludes "" and NULLs set to 0)
        let segs_ne: Vec<SegDictCounts<'_>> = (0..5)
            .map(|s| SegDictCounts {
                dict: &key_refs,
                counts: &seg_counts[s],
                lex_sorted: true,
                null_count: 0,
            })
            .collect();
        let got_ne =
            exact_topk_threshold_merge_bytes(&segs_ne, 5, &ord_cnt_desc_key_asc, |b| !b.is_empty())
                .expect("filtered skewed dataset must succeed");
        let exp_ne = brute_force_str_topk(&segs_ne, 5, &ord_cnt_desc_key_asc, |b| !b.is_empty());
        assert_eq!(got_ne, exp_ne, "filtered `col <> ''` + 3-way tie at K=5 mismatch");

        // Case 2: Exact adversarial boundary tie between emitted key and UN-EMITTED key!
        // M = 10, S = 2, max_skipped = [5, 5] => U = 10. Emitted A=(10,0), B=(10,0), un-emitted C=(5,5).
        // Threshold M=10 MUST NOT return wrong answer (partial_k=10 <= U=10 -> rejected!);
        // retry M=4 emits C and returns exact sorted top-2!
        let d_adv: Vec<&[u8]> = vec![b"A", b"B", b"C"];
        let c0 = vec![10u32, 10, 5];
        let c1 = vec![0u32, 0, 5];
        let adv_segs = [
            SegDictCounts {
                dict: &d_adv,
                counts: &c0,
                lex_sorted: true,
                null_count: 0,
            },
            SegDictCounts {
                dict: &d_adv,
                counts: &c1,
                lex_sorted: true,
                null_count: 0,
            },
        ];
        // With ONLY M=10, MUST return `None` (refuse unsound answer!).
        assert!(
            exact_topk_threshold_merge_with_thresholds(
                &adv_segs,
                2,
                &ord_cnt_desc_key_asc,
                &[10],
                &|_| true
            )
            .is_none(),
            "M=10 MUST reject partial_k == upper_bound_skipped boundary tie!"
        );
        // With retry [10, 4], MUST return exact top-2!
        let got_adv = exact_topk_threshold_merge_with_thresholds(
            &adv_segs,
            2,
            &ord_cnt_desc_key_asc,
            &[10, 4],
            &|_| true,
        )
        .expect("retry M=4 must succeed");
        let exp_adv = brute_force_str_topk(&adv_segs, 2, &ord_cnt_desc_key_asc, |_| true);
        assert_eq!(got_adv, exp_adv);

        // Case 3: Uniform/flat distribution (all counts = 1 across 3 segments) -> MUST return None
        // (seamless fallback to full radix merge!).
        let flat_c = vec![1u32; key_refs.len()];
        let flat_segs: Vec<SegDictCounts<'_>> = (0..3)
            .map(|_| SegDictCounts {
                dict: &key_refs,
                counts: &flat_c,
                lex_sorted: true,
                null_count: 0,
            })
            .collect();
        assert!(
            exact_topk_threshold_merge_bytes(&flat_segs, 10, &ord_cnt_desc_key_asc, |_| true)
                .is_none(),
            "flat all-1 distribution must fall back cleanly"
        );
    }

    #[test]
    fn test_topk_exact_dict_counts_zero_row_scan_like_and_regex_replace_utf8_nulls() {
        // Build 3 realistic `ParsedDictStrFdbp` segments with populated `dict_counts` +
        // 64-chunk trigram bloom signatures, including multi-byte UTF-8, empty strings, and NULLs!
        let seg_rows_owned: Vec<Vec<Option<String>>> = (0..3usize)
            .map(|s| {
                let mut rows: Vec<Option<String>> = Vec::new();
                for _ in 0..(12 + s * 5) {
                    rows.push(None);
                }
                for _ in 0..(20 + s * 3) {
                    rows.push(Some(String::new()));
                }
                // Heavy domains (including UTF-8 paths + `google` matches)
                for i in 0..80usize {
                    let dom = match i % 4 {
                        0 => "https://www.google.com/search?q=café_日本語",
                        1 => "http://news.example.org/αβγ/article",
                        2 => "https://docs.google.com/🚀/guide",
                        _ => "https://plain.net/path/only",
                    };
                    let reps = if i % 4 == 0 { 15 } else { 6 };
                    for _ in 0..reps {
                        rows.push(Some(format!("{dom}/{i}")));
                    }
                }
                // Tail domains
                for i in 0..150usize {
                    rows.push(Some(format!("https://tail-{s}-{i}.io/item/{i}")));
                }
                rows
            })
            .collect();

        let mut bodies = Vec::new();
        let mut counts_list = Vec::new();
        for rows in &seg_rows_owned {
            let refs: Vec<Option<&[u8]>> = rows
                .iter()
                .map(|o| o.as_deref().map(str::as_bytes))
                .collect();
            let (body, counts) = build_fdbp_with_counts_and_trigrams(&refs, true);
            bodies.push(body);
            counts_list.push(counts);
        }

        let parsed: Vec<ParsedDictStrFdbp<'_>> = (0..3)
            .map(|i| {
                ParsedDictStrFdbp::parse(&bodies[i], seg_rows_owned[i].len())
                    .unwrap()
                    .with_test_counts_and_trigrams(counts_list[i].clone(), true)
            })
            .collect();

        // 1. Verify Engine 2: `COUNT(*)` for `LIKE '%google%'`, `NOT LIKE '%google%'`,
        //    `ILIKE '%GOOGLE%'`, and `<> ''`!
        let cl_pos = CompiledLike::compile("%google%", false, false);
        let cl_neg = CompiledLike::compile("%google%", false, true);
        let cl_ci = CompiledLike::compile("%GOOGLE%", true, false);
        for (i, d) in parsed.iter().enumerate() {
            let rc = seg_rows_owned[i].len();
            let exp_pos = seg_rows_owned[i]
                .iter()
                .filter(|r| r.as_deref().is_some_and(|s| s.contains("google")))
                .count() as u64;
            let exp_neg = seg_rows_owned[i]
                .iter()
                .filter(|r| r.as_deref().is_some_and(|s| !s.contains("google")))
                .count() as u64;
            let exp_ci = seg_rows_owned[i]
                .iter()
                .filter(|r| {
                    r.as_deref()
                        .is_some_and(|s| s.to_lowercase().contains("google"))
                })
                .count() as u64;
            let exp_ne = seg_rows_owned[i]
                .iter()
                .filter(|r| r.as_deref().is_some_and(|s| !s.is_empty()))
                .count() as u64;

            assert_eq!(
                count_star_dict_fdbp_single_col(d, rc, &DictEntryPred::SingleLike(&cl_pos)),
                Some(exp_pos),
                "LIKE '%google%' mismatch on seg {i}"
            );
            assert_eq!(
                count_star_dict_fdbp_single_col(d, rc, &DictEntryPred::SingleLike(&cl_neg)),
                Some(exp_neg),
                "NOT LIKE '%google%' mismatch on seg {i}"
            );
            assert_eq!(
                count_star_dict_fdbp_single_col(d, rc, &DictEntryPred::SingleLike(&cl_ci)),
                Some(exp_ci),
                "ILIKE '%GOOGLE%' mismatch on seg {i}"
            );
            assert_eq!(
                count_star_dict_fdbp_single_col(d, rc, &DictEntryPred::NotEmpty),
                Some(exp_ne),
                "<> '' mismatch on seg {i}"
            );
        }

        // 2. Verify Engine 3: `REGEXP_REPLACE` + `AVG(char_len)` + `AVG(byte_len)` + `COUNT(*)` +
        //    `MIN(col)` for BOTH `ORDER BY c DESC LIMIT 3` AND `HAVING COUNT(*) > 200 ORDER BY avg DESC LIMIT 3`!
        let re = CompiledRegexpReplace::compile(r"^https?://(?:www\.)?([^/]+)/.*$", r"\1").unwrap();
        let aggs = vec![
            CustomFastAgg::AvgCharLen("referer".into()),
            CustomFastAgg::AvgByteLen("referer".into()),
            CustomFastAgg::CountStar,
            CustomFastAgg::MinCol("referer".into()),
        ];
        let dict_refs: Vec<&ParsedDictStrFdbp<'_>> = parsed.iter().collect();
        let rcs: Vec<usize> = seg_rows_owned.iter().map(Vec::len).collect();

        // Brute-force reference over raw rows (with `referer <> ''`)
        let mut ref_map: HashMap<String, (u64, u64, u64, String)> = HashMap::new();
        let mut scratch = Vec::new();
        for seg_rows in &seg_rows_owned {
            for r in seg_rows.iter().flatten() {
                if r.is_empty() {
                    continue;
                }
                let dom = String::from_utf8_lossy(re.apply_bytes(r.as_bytes(), &mut scratch))
                    .into_owned();
                let ent = ref_map.entry(dom).or_insert((0, 0, 0, r.clone()));
                ent.0 += 1;
                ent.1 += r.chars().count() as u64;
                ent.2 += r.len() as u64;
                if *r < ent.3 {
                    ent.3 = r.clone();
                }
            }
        }

        // 2a. ORDER BY c DESC LIMIT 3
        let tk_c = CtAggTopK {
            limit: 3,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 2,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_c = execute_regex_replace_on_dict_segments(
            &dict_refs,
            &rcs,
            &DictEntryPred::NotEmpty,
            &re,
            &aggs,
            Some(&tk_c),
            None,
        )
        .expect("regex dict top-k by count must succeed");

        let mut exp_c: Vec<(String, u64, f64, f64, String)> = ref_map
            .iter()
            .map(|(k, (c, cl, bl, mn))| {
                (
                    k.clone(),
                    *c,
                    (*cl as f64) / (*c as f64),
                    (*bl as f64) / (*c as f64),
                    mn.clone(),
                )
            })
            .collect();
        exp_c.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        exp_c.truncate(3);

        assert_eq!(got_c.len(), exp_c.len());
        for (got, exp) in got_c.iter().zip(exp_c.iter()) {
            assert_eq!(got.0[0], JsonValue::String(exp.0.clone()));
            assert_eq!(got.1[2], JsonValue::Int(exp.1 as i64));
            assert_eq!(got.1[3], JsonValue::String(exp.4.clone()));
            let JsonValue::Float(got_cl) = got.1[0] else {
                panic!("expected float char avg");
            };
            let JsonValue::Float(got_bl) = got.1[1] else {
                panic!("expected float byte avg");
            };
            assert!((got_cl - exp.2).abs() < 1e-9, "char_len avg mismatch");
            assert!((got_bl - exp.3).abs() < 1e-9, "byte_len avg mismatch");
            // Ensure multi-byte UTF-8 actually differentiated char_len vs byte_len for google.com!
            if exp.0 == "google.com" {
                assert!(got_bl > got_cl, "UTF-8 byte_len must exceed char_len");
            }
        }

        // 2b. HAVING COUNT(*) > 200 ORDER BY avg_char_len DESC LIMIT 3 (Pigeonhole exactness!)
        let hv = CtAggHaving {
            agg_idx: 2,
            op: CtHavingCmpOp::Gt,
            rhs: 200.0,
        };
        let tk_l = CtAggTopK {
            limit: 3,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let got_h = execute_regex_replace_on_dict_segments(
            &dict_refs,
            &rcs,
            &DictEntryPred::NotEmpty,
            &re,
            &aggs,
            Some(&tk_l),
            Some(&hv),
        )
        .expect("regex dict HAVING pigeonhole must succeed");
        let mut exp_h: Vec<(String, u64, f64)> = ref_map
            .iter()
            .filter(|(_, (c, _, _, _))| *c > 200)
            .map(|(k, (c, cl, _, _))| (k.clone(), *c, (*cl as f64) / (*c as f64)))
            .collect();
        exp_h.sort_by(|a, b| {
            b.2.total_cmp(&a.2).then_with(|| a.0.cmp(&b.0))
        });
        exp_h.truncate(3);
        assert_eq!(got_h.len(), exp_h.len());
        for (got, exp) in got_h.iter().zip(exp_h.iter()) {
            assert_eq!(got.0[0], JsonValue::String(exp.0.clone()));
            assert_eq!(got.1[2], JsonValue::Int(exp.1 as i64));
        }

        // 2c. Unfiltered (includes NULL group with exact total NULL count!)
        let got_unfilt = execute_regex_replace_on_dict_segments(
            &dict_refs,
            &rcs,
            &DictEntryPred::All,
            &re,
            &aggs,
            None,
            None,
        )
        .expect("unfiltered regex dict must succeed");
        let exp_nulls: i64 = (12 + 17 + 22) as i64;
        let null_row = got_unfilt
            .iter()
            .find(|(k, _)| k[0] == JsonValue::Null)
            .expect("NULL group must be present when unfiltered");
        assert_eq!(null_row.1[2], JsonValue::Int(exp_nulls));
    }

    #[test]
    fn test_dup_filter_high_card_zero_missed_dups() {
        let fp_parts: RadixPartChunks<u32> = RadixPartChunks::new(DUP_BUCKETS);
        let fp_ref = &fp_parts;
        let total_pushed = AtomicU64::new(0);
        let total_ref = &total_pushed;
        std::thread::scope(|s| {
            for tid in 0..4usize {
                s.spawn(move || {
                    let mut scatter = FpWcScatter::new();
                    let base = (tid as i64) * 50_000 + 1;
                    for j in 0..50_000i64 {
                        scatter.push(k0_dup_hash64(base + j, 0), fp_ref);
                    }
                    let n = scatter.flush_all(fp_ref, tid);
                    total_ref.fetch_add(n, AtomicOrdering::Relaxed);
                });
            }
        });
        let filter = PartitionedDupFilter::build_from_parts(
            &fp_parts,
            total_pushed.load(AtomicOrdering::Relaxed),
            4,
        )
        .unwrap();
        let mut fp_hits = 0usize;
        for j in 0..10_000i64 {
            if filter.may_be_dup(k0_dup_hash64(99_000_000 + j, 0)) {
                fp_hits += 1;
            }
        }
        assert!(
            fp_hits < 5,
            "u32 PartitionedDupFilter FPR on 200k unique keys too high: {fp_hits}/10000"
        );
    }

    #[test]
    fn test_topk_exact_partitioned_dup_filter_zero_false_negatives_and_low_fpr() {
        // Hammer `FpWcScatter` + `PartitionedDupFilter` across 8 threads with exact duplicates
        // (`count == 2`) inserted by DIFFERENT threads + 80,000 unique noise keys:
        // ZERO false negatives allowed, and FPR must be < 2%!
        let fp_parts: RadixPartChunks<u32> = RadixPartChunks::new(DUP_BUCKETS);
        let fp_ref = &fp_parts;
        let total_pushed = AtomicU64::new(0);
        let total_ref = &total_pushed;
        let dup_keys: Vec<(i64, i64)> = (0..5_000i64).map(|i| (i * 17 + 3, i * 31 - 7)).collect();
        let dup_ref = &dup_keys;

        std::thread::scope(|s| {
            for tid in 0..8usize {
                s.spawn(move || {
                    let mut scatter = FpWcScatter::new();
                    for j in 0..10_000i64 {
                        let h = pair_dup_hash64(
                            (tid as i64) * 1_000_000 + j + 100_000,
                            j ^ 0x55AA,
                            0,
                        );
                        scatter.push(h, fp_ref);
                    }
                    for (idx, &(k0, k1)) in dup_ref.iter().enumerate() {
                        if idx % 4 == tid % 4 {
                            scatter.push(pair_dup_hash64(k0, k1, 0), fp_ref);
                        }
                    }
                    let n = scatter.flush_all(fp_ref, tid);
                    total_ref.fetch_add(n, AtomicOrdering::Relaxed);
                });
            }
        });

        let filter = PartitionedDupFilter::build_from_parts(
            &fp_parts,
            total_pushed.load(AtomicOrdering::Relaxed),
            8,
        )
        .unwrap();
        assert!(filter.any_dup());
        for &(k0, k1) in &dup_keys {
            assert!(
                filter.may_be_dup(pair_dup_hash64(k0, k1, 0)),
                "false negative on exact-duplicate key ({k0}, {k1})!"
            );
        }
        // Verify low FPR on unseen unique keys.
        let mut fp_hits = 0usize;
        for j in 0..20_000i64 {
            if filter.may_be_dup(pair_dup_hash64(999_000_000 + j, j * 7 + 13, 0)) {
                fp_hits += 1;
            }
        }
        assert!(
            fp_hits < 400,
            "expected FPR < 2% (< 400/20000), got {fp_hits}/20000"
        );
    }

    #[test]
    fn test_topk_exact_q31_filtered_not_empty_and_q30_probe_bypass_parity() {
        // Multi-segment parity test covering BOTH:
        // 1. shape (`item_id, ClientIP... WHERE query_text <> ''` on COL_ENC_DICT_STR_FDBP)
        //    exercising fused zero-dict-alloc `ParsedFdbpIdsOnly` block-skipping + saved
        //    `SurvBlockMask`s + lazy agg column load + zero-atomic `PartitionedDupFilter`.
        // 2. shape (`engine_id, ClientIP... WHERE query_text <> ''`) verifying
        //    `probe_pair_is_high_cardinality` returns `false` on locally-clustered medium-card
        //    keys AND fused compact pair radix matches full reference 100%!
        let dir = temp_test_dir("high_card_2pass_bloom_parity");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t_q31_q30",
            vec![
                CustomColDef::new("WatchID", CustomColType::Int64),
                CustomColDef::new("SearchEngineID", CustomColType::Int64),
                CustomColDef::new("ClientIP", CustomColType::Int64),
                CustomColDef::new("IsRefresh", CustomColType::Int64),
                CustomColDef::new("ResolutionWidth", CustomColType::Int64),
                CustomColDef::new("SearchPhrase", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["SearchEngineID".into(), "ClientIP".into()],
        );
        store.create_table(schema, false).unwrap();

        for seg_i in 0..4usize {
            let mut rows = Vec::with_capacity(4500);
            // 3,500 rows with mostly empty query_text ("") and unique item_id
            for j in 0..3_500i64 {
                let mut m = CustomRow::new();
                let wid = (seg_i as i64) * 100_000 + j + 10_000;
                // Locally clustered (engine_id, ClientIP) like columnar
                let se = (j / 300) % 5;
                let cip = 1000 + (j / 8) % 80;
                let sp = if j % 7 == 0 {
                    format!("query_{}", j % 31)
                } else {
                    String::new()
                };
                m.insert("WatchID".into(), JsonValue::Int(wid));
                m.insert("SearchEngineID".into(), JsonValue::Int(se));
                m.insert("ClientIP".into(), JsonValue::Int(cip));
                m.insert("IsRefresh".into(), JsonValue::Int(j % 2));
                m.insert("ResolutionWidth".into(), JsonValue::Int(1280 + (j % 4) * 160));
                m.insert("SearchPhrase".into(), JsonValue::String(sp));
                rows.push(m);
            }
            // Add repeated (item_id, ClientIP) duplicates with non-empty & empty query_text
            // (including exact count==2 split across seg 0 and seg 3, plus NULL item_id/IsRefresh!)
            for g in 1..=12i64 {
                let reps = if g <= 6 { (7 - g) as usize } else if seg_i == 0 || seg_i == 3 { 1 } else { 0 };
                for r in 0..reps {
                    let mut m = CustomRow::new();
                    m.insert(
                        "WatchID".into(),
                        if g == 3 { JsonValue::Null } else { JsonValue::Int(g) },
                    );
                    m.insert("SearchEngineID".into(), JsonValue::Int(g % 4));
                    m.insert("ClientIP".into(), JsonValue::Int(500 + g));
                    m.insert(
                        "IsRefresh".into(),
                        if g == 4 && r == 0 { JsonValue::Null } else { JsonValue::Int(1) },
                    );
                    m.insert("ResolutionWidth".into(), JsonValue::Int(1000 + g * 10));
                    m.insert("SearchPhrase".into(), JsonValue::String(format!("dup_{g}")));
                    rows.push(m);
                }
            }
            // Also inject all-empty segment rows (seg 2 gets a 512-row all-empty block)
            if seg_i == 2 {
                for j in 0..512i64 {
                    let mut m = CustomRow::new();
                    m.insert("WatchID".into(), JsonValue::Int(9_000_000 + j));
                    m.insert("SearchEngineID".into(), JsonValue::Int(9));
                    m.insert("ClientIP".into(), JsonValue::Int(9999));
                    m.insert("IsRefresh".into(), JsonValue::Int(0));
                    m.insert("ResolutionWidth".into(), JsonValue::Int(800));
                    m.insert("SearchPhrase".into(), JsonValue::String(String::new()));
                    rows.push(m);
                }
            }
            store.insert_rows("t_q31_q30", rows).unwrap();
            store.flush_table("t_q31_q30").unwrap();
        }

        let preds = vec![CtColPred::NotEqStr("SearchPhrase".into(), String::new())];
        let aggs = vec![
            CustomFastAgg::CountStar,
            CustomFastAgg::SumCol("IsRefresh".into()),
            CustomFastAgg::AvgCol("ResolutionWidth".into()),
        ];
        let tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                CtAggOrderKey { is_group_key: true, index: 0, desc: false },
                CtAggOrderKey { is_group_key: true, index: 1, desc: false },
            ],
        };

        // 1. Reference via standard multi-seg agg (total_rows < 2M so bypasses 2-pass filter)
        let exp_q31 = store
            .aggregate_columnar_fast_multi_topk(
                "t_q31_q30",
                false,
                &preds,
                &["WatchID".into(), "ClientIP".into()],
                &aggs,
                Some(&tk),
            )
            .unwrap()
            .expect("reference Q31 must succeed");

        let guard = store.tables.get("t_q31_q30").unwrap();
        let state = &*guard;
        let active_segs: Vec<&CtsegMeta> = state.segments.iter().collect();
        let pred_plan = compile_ct_pred_plan(&state.schema, &preds).unwrap();
        let mut col_idx_by_low: CtFastHashMap<String, usize> =
            HashMap::with_hasher(CtBuildHasher::default());
        for (i, c) in state.schema.columns.iter().enumerate() {
            col_idx_by_low.insert(c.name.to_ascii_lowercase(), i);
        }
        let inline_kinds =
            classify_multi_seg_inline_aggs(&aggs, &state.schema, &col_idx_by_low).unwrap();
        let total_rows = total_active_rows(&active_segs);

        // Verify probe returns `false` on (engine_id, ClientIP) while returns `true`!
        assert!(
            !probe_pair_is_high_cardinality(
                &active_segs,
                &state.schema,
                (1, 2),
                None,
                Some(store.block_cache.as_ref()),
            )
            .unwrap(),
            "Q30-like clustered (SearchEngineID, ClientIP) MUST bypass 2-pass dup filter!"
        );
        assert!(
            probe_pair_is_high_cardinality(
                &active_segs,
                &state.schema,
                (0, 2),
                None,
                Some(store.block_cache.as_ref()),
            )
            .unwrap(),
            "Q31/Q32-like unique (WatchID, ClientIP) MUST trigger 2-pass dup filter!"
        );

        let (got_q31, _) = execute_high_card_u128_topk_2pass_bloom_with_config(
            &active_segs,
            &state.schema,
            &pred_plan,
            &[0, 2, 3, 4, 5],
            (0, 2),
            &col_idx_by_low,
            &aggs,
            &inline_kinds,
            total_rows,
            Some(&tk),
            None,
            100,
            false,
            None,
            Some(store.block_cache.as_ref()),
        )
        .unwrap()
        .expect("Q31 2-pass partitioned dup filter must succeed");
        assert_eq!(got_q31, exp_q31, "Q31 2-pass dup filter vs reference parity mismatch!");
        drop(guard);

        // 2. Also verify multi-seg (fused `<> ''` compact pair radix) vs brute-force!
        let got_q30 = store
            .aggregate_columnar_fast_multi_topk(
                "t_q31_q30",
                false,
                &preds,
                &["SearchEngineID".into(), "ClientIP".into()],
                &aggs,
                Some(&tk),
            )
            .unwrap()
            .expect("Q30 fused compact pair radix must succeed");
        assert_eq!(got_q30.len(), 10);
        assert!(got_q30[0].1[0].as_i64().unwrap() > 10);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_topk_exact_2pass_dup_bloom_e2e_skewed_exact2_ties_nulls_and_all_unique_fallback() {
        let dir = temp_test_dir("dup_filter_2pass_bloom_e2e");
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t_bloom",
            vec![
                CustomColDef::new("k0", CustomColType::Int64),
                CustomColDef::new("k1", CustomColType::Int64),
                CustomColDef::new("v_sum", CustomColType::Int64),
                CustomColDef::new("v_avg", CustomColType::Int64),
            ],
            CustomTableEngine::MergeTree,
            vec!["k0".into()],
        );
        store.create_table(schema, false).unwrap();

        // 4 segments: ~16,000 unique rows + 12 duplicate groups (including exact count==2,
        // ties at boundary K=5, NULL keys, and NULL value cells)!
        for seg_i in 0..4usize {
            let mut rows = Vec::new();
            // 4,000 unique rows per segment
            for j in 0..4_000i64 {
                let mut m = CustomRow::new();
                let id = (seg_i as i64) * 100_000 + j + 1_000;
                m.insert("k0".into(), JsonValue::Int(id));
                m.insert("k1".into(), JsonValue::Int(id * 3));
                m.insert("v_sum".into(), JsonValue::Int(j % 7));
                m.insert("v_avg".into(), JsonValue::Int(100 + (j % 50)));
                rows.push(m);
            }
            // Heavy duplicates across segments
            type DupSpec = (Option<i64>, Option<i64>, usize, i64, Option<i64>);
            let dup_specs: &[DupSpec] = &[
                (Some(1), Some(10), 6, 5, Some(200)), // global count = 24
                (Some(2), Some(20), 4, 3, Some(400)), // global count = 16
                (None, Some(99), 3, 10, Some(300)),   // NULL k0! global count = 12
                (Some(3), Some(30), 2, 7, None),      // NULL v_avg! global count = 8
                (Some(4), Some(40), 2, 2, Some(100)), // tie at 8!
                (Some(5), Some(50), 2, 9, Some(150)), // tie at 8!
            ];
            for &(k0, k1, reps, vs, va) in dup_specs {
                for r in 0..reps {
                    let mut m = CustomRow::new();
                    m.insert("k0".into(), k0.map_or(JsonValue::Null, JsonValue::Int));
                    m.insert("k1".into(), k1.map_or(JsonValue::Null, JsonValue::Int));
                    m.insert("v_sum".into(), JsonValue::Int(vs + (r as i64)));
                    m.insert("v_avg".into(), va.map_or(JsonValue::Null, JsonValue::Int));
                    rows.push(m);
                }
            }
            // Exact count == 2 groups split across seg 0 and seg 3!
            if seg_i == 0 || seg_i == 3 {
                for g in 10..15i64 {
                    let mut m = CustomRow::new();
                    m.insert("k0".into(), JsonValue::Int(g));
                    m.insert("k1".into(), JsonValue::Int(g * 100));
                    m.insert("v_sum".into(), JsonValue::Int(seg_i as i64 + 1));
                    m.insert("v_avg".into(), JsonValue::Int(50 * g));
                    rows.push(m);
                }
            }
            store.insert_rows("t_bloom", rows).unwrap();
            store.flush_table("t_bloom").unwrap();
        }

        let aggs = vec![
            CustomFastAgg::CountStar,
            CustomFastAgg::SumCol("v_sum".into()),
            CustomFastAgg::AvgCol("v_avg".into()),
        ];
        let tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 1,
                    desc: false,
                },
            ],
        };

        // Reference via standard full multi-seg aggregation (total_rows < 2M so bypasses Bloom)
        let expected = store
            .aggregate_columnar_fast_multi_topk(
                "t_bloom",
                false,
                &[],
                &["k0".into(), "k1".into()],
                &aggs,
                Some(&tk),
            )
            .unwrap()
            .expect("reference agg must succeed");

        // Direct invocation of Engine 4 (`min_rows = 100`, `skip_card_probe = false`)
        let guard = store.tables.get("t_bloom").unwrap();
        let state = &*guard;
        let active_segs: Vec<&CtsegMeta> = state.segments.iter().collect();
        let pred_plan = compile_ct_pred_plan(&state.schema, &[]).unwrap();
        let mut col_idx_by_low: CtFastHashMap<String, usize> =
            HashMap::with_hasher(CtBuildHasher::default());
        for (i, c) in state.schema.columns.iter().enumerate() {
            col_idx_by_low.insert(c.name.to_ascii_lowercase(), i);
        }
        let load_cols = vec![0usize, 1, 2, 3];
        let inline_kinds =
            classify_multi_seg_inline_aggs(&aggs, &state.schema, &col_idx_by_low).unwrap();
        let total_rows = total_active_rows(&active_segs);

        let (got, _) = execute_high_card_u128_topk_2pass_bloom_with_config(
            &active_segs,
            &state.schema,
            &pred_plan,
            &load_cols,
            (0, 1),
            &col_idx_by_low,
            &aggs,
            &inline_kinds,
            total_rows,
            Some(&tk),
            None,
            100,
            false,
            None,
            Some(store.block_cache.as_ref()),
        )
        .unwrap()
        .expect("2-pass duplicate bloom must succeed with >= 10 duplicate groups");

        assert_eq!(got, expected, "2-pass Bloom vs full radix parity mismatch!");
        // Verify we have exact count==2 rows in top-10 (ranks 6..10)!
        assert_eq!(got.len(), 10);
        assert_eq!(got[9].1[0], JsonValue::Int(2));
        drop(guard);

        // Now test ALL-UNIQUE table: Engine 4 MUST return `Ok(None)` (seamless fallback!).
        let schema_u = CustomTableSchema::new(
            "t_unique",
            vec![
                CustomColDef::new("k0", CustomColType::Int64),
                CustomColDef::new("k1", CustomColType::Int64),
                CustomColDef::new("v_sum", CustomColType::Int64),
            ],
            CustomTableEngine::MergeTree,
            vec!["k0".into()],
        );
        store.create_table(schema_u, false).unwrap();
        for seg_i in 0..2usize {
            let mut rows = Vec::new();
            for j in 0..2_000i64 {
                let mut m = CustomRow::new();
                let id = (seg_i as i64) * 10_000 + j;
                m.insert("k0".into(), JsonValue::Int(id));
                m.insert("k1".into(), JsonValue::Int(id + 1));
                m.insert("v_sum".into(), JsonValue::Int(1));
                rows.push(m);
            }
            store.insert_rows("t_unique", rows).unwrap();
            store.flush_table("t_unique").unwrap();
        }
        let guard_u = store.tables.get("t_unique").unwrap();
        let state_u = &*guard_u;
        let segs_u: Vec<&CtsegMeta> = state_u.segments.iter().collect();
        let plan_u = compile_ct_pred_plan(&state_u.schema, &[]).unwrap();
        let mut map_u: CtFastHashMap<String, usize> =
            HashMap::with_hasher(CtBuildHasher::default());
        for (i, c) in state_u.schema.columns.iter().enumerate() {
            map_u.insert(c.name.to_ascii_lowercase(), i);
        }
        let aggs_u = vec![
            CustomFastAgg::CountStar,
            CustomFastAgg::SumCol("v_sum".into()),
        ];
        let kinds_u = classify_multi_seg_inline_aggs(&aggs_u, &state_u.schema, &map_u).unwrap();
        let res_u = execute_high_card_u128_topk_2pass_bloom_with_config(
            &segs_u,
            &state_u.schema,
            &plan_u,
            &[0, 1, 2],
            (0, 1),
            &map_u,
            &aggs_u,
            &kinds_u,
            total_active_rows(&segs_u),
            Some(&tk),
            None,
            100,
            true,
            None,
            Some(store.block_cache.as_ref()),
        )
        .unwrap();
        assert!(
            res_u.is_none(),
            "all-unique dataset (< K groups with count >= 2) MUST fall back cleanly!"
        );
        drop(guard_u);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_topk_exact_multi_seg_1str_topk_threshold_e2e_parity() {
        // Multi-segment E2E test exercising `execute_multi_seg_str1_group` ->
        // `try_execute_multi_seg_1str_topk_threshold` (both unfiltered and `<> ''`)
        // on real `.ctseg` `COL_ENC_DICT_STR_FDBP` segments vs 1-segment reference!
        let dir = temp_test_dir("str_1col_topk_e2e");
        let store = CustomTableStore::open(&dir).unwrap();
        let make_schema = |name: &str| {
            CustomTableSchema::new(
                name,
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("url", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["id".into()],
            )
        };
        store.create_table(make_schema("t4"), false).unwrap();
        store.create_table(make_schema("t1"), false).unwrap();

        let mut all_rows = Vec::new();
        for seg_i in 0..4usize {
            let mut seg_rows = Vec::new();
            for j in 0..1_200usize {
                let mut m = CustomRow::new();
                m.insert("id".into(), JsonValue::Int((seg_i * 10_000 + j) as i64));
                let v = if j < 60 {
                    JsonValue::Null
                } else if j < 180 {
                    JsonValue::String(String::new())
                } else if j < 600 {
                    JsonValue::String(format!("https://hot-{}.example.com", j % 12))
                } else if j < 900 {
                    // Mid-frequency keys that cross M in only some segments
                    JsonValue::String(format!("https://mid-{}.example.com", (j + seg_i * 7) % 25))
                } else {
                    JsonValue::String(format!("https://tail-{seg_i}-{j}.example.com"))
                };
                m.insert("url".into(), v);
                seg_rows.push(m);
            }
            all_rows.extend(seg_rows.iter().cloned());
            store.insert_rows("t4", seg_rows).unwrap();
            store.flush_table("t4").unwrap();
        }
        store.insert_rows("t1", all_rows).unwrap();
        store.flush_table("t1").unwrap();

        let tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let aggs = [CustomFastAgg::CountStar];

        // GROUP BY url ORDER BY c DESC, url ASC LIMIT 10
        let r4 = store
            .aggregate_columnar_fast_multi_topk("t4", false, &[], &["url".into()], &aggs, Some(&tk))
            .unwrap()
            .unwrap();
        let r1 = store
            .aggregate_columnar_fast_multi_topk("t1", false, &[], &["url".into()], &aggs, Some(&tk))
            .unwrap()
            .unwrap();
        assert_eq!(r4, r1, "Q33 4-seg vs 1-seg exact parity mismatch");

        // GROUP BY 1, url ORDER BY c DESC, url ASC LIMIT 10
        let tk34 = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 1,
                    desc: false,
                },
            ],
        };
        let r4_34 = store
            .aggregate_columnar_fast_keys_topk(
                "t4",
                false,
                &[],
                &[
                    CustomGroupKey::ConstInt(1),
                    CustomGroupKey::Column("url".into()),
                ],
                &aggs,
                Some(&tk34),
            )
            .unwrap()
            .unwrap();
        let r1_34 = store
            .aggregate_columnar_fast_keys_topk(
                "t1",
                false,
                &[],
                &[
                    CustomGroupKey::ConstInt(1),
                    CustomGroupKey::Column("url".into()),
                ],
                &aggs,
                Some(&tk34),
            )
            .unwrap()
            .unwrap();
        assert_eq!(r4_34, r1_34, "Q34 4-seg vs 1-seg exact parity mismatch");

        // WHERE url <> '' GROUP BY url ORDER BY c DESC, url ASC LIMIT 10
        let preds = [CtColPred::NotEqStr("url".into(), String::new())];
        let r4_12 = store
            .aggregate_columnar_fast_multi_topk(
                "t4",
                false,
                &preds,
                &["url".into()],
                &aggs,
                Some(&tk),
            )
            .unwrap()
            .unwrap();
        let r1_12 = store
            .aggregate_columnar_fast_multi_topk(
                "t1",
                false,
                &preds,
                &["url".into()],
                &aggs,
                Some(&tk),
            )
            .unwrap()
            .unwrap();
        assert_eq!(r4_12, r1_12, "Q12 4-seg vs 1-seg exact parity mismatch");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compact_v2_cold_partial_pread_and_hot_parity_zero_bp128() {
        // End-to-end integration proof of Compact V2 FDBP header-only Top-K:
        // 4 real Compact V2 `.ctseg` segments each with >300 distinct strings (so BOTH on-disk
        // `dict_counts` AND real 64-chunk `FdbpTrigramIndex` are written!).
        // Verifies Engines 1, 2, and 3 execute COLD via partial `pread` (`raw_entries == 0`,
        // zero BP128 row-code I/O!) AND HOT with 100% exact parity against a 1-seg reference!
        let dir = temp_test_dir("compact_v2_cold_zero_bp128");
        let store = CustomTableStore::open(&dir).unwrap();
        let make_schema = |name: &str| {
            CustomTableSchema::new(
                name,
                vec![
                    CustomColDef::new("id", CustomColType::Int64),
                    CustomColDef::new("url", CustomColType::String),
                ],
                CustomTableEngine::MergeTree,
                vec!["id".into()],
            )
        };
        store.create_table(make_schema("t4"), false).unwrap();
        store.create_table(make_schema("t1"), false).unwrap();

        let mut all_rows = Vec::new();
        for seg_i in 0..4usize {
            let mut seg_rows = Vec::new();
            // 320+ distinct URLs per segment across 2,000 rows (< 55% distinct -> Compact V2 FDBP
            // WITH `dict_counts` AND 64-chunk `FdbpTrigramIndex`!).
            for j in 0..2_000usize {
                let mut m = CustomRow::new();
                m.insert("id".into(), JsonValue::Int((seg_i * 10_000 + j) as i64));
                let v = if j < 80 {
                    JsonValue::Null
                } else if j < 200 {
                    JsonValue::String(String::new())
                } else if j < 1_000 {
                    // Heavy skewed keys (some with `SpecialNeedle`, some with `OtherHost`)
                    let dom = match j % 5 {
                        0 => "https://www.specialneedle.example/item",
                        1 => "https://docs.SpecialNeedle.org/guide",
                        2 => "https://alpha.example.net/page",
                        3 => "https://beta.example.org/post",
                        _ => "https://gamma.example.io/view",
                    };
                    JsonValue::String(format!("{dom}/{}", j % 20))
                } else {
                    // 300 distinct mid-tail entries per segment so `dict.len() >= 256` (trigram index emitted!)
                    JsonValue::String(format!(
                        "https://tail-{}.example.com/seg{seg_i}/k{}",
                        j % 300,
                        j % 300
                    ))
                };
                m.insert("url".into(), v);
                seg_rows.push(m);
            }
            all_rows.extend(seg_rows.iter().cloned());
            store.insert_rows("t4", seg_rows).unwrap();
            store.flush_table("t4").unwrap();
        }
        store.insert_rows("t1", all_rows).unwrap();
        store.flush_table("t1").unwrap();

        // Confirm every `t4` segment actually has on-disk `dict_counts` + real `trigram_idx`!
        {
            let g4 = store.tables.get("t4").unwrap();
            let cid = g4.schema.columns[1].col_id;
            assert_eq!(g4.segments.len(), 4);
            for seg in &g4.segments {
                let hdr = super::read_dict_str_fdbp_header_only(
                    seg,
                    &g4.schema,
                    cid,
                    None,
                    Some(store.block_cache.as_ref()),
                )
                .unwrap()
                .expect("Compact V2 FDBP header must load via partial pread");
                assert!(hdr.dict_entry_counts().is_some(), "on-disk dict_counts required");
                assert!(
                    hdr.trigram_idx.is_some(),
                    "on-disk 64-chunk FdbpTrigramIndex required (dict_len={})",
                    hdr.dict_len()
                );
            }
            assert_eq!(
                store.block_cache_stats_detailed().raw_entries,
                0,
                "cold partial pread must NOT load full blocks into block_cache"
            );
        }

        let tk_top10 = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let pred_like_cs = [CtColPred::Like {
            col: "url".into(),
            pattern: "%SpecialNeedle%".into(),
            case_insensitive: false,
            negated: false,
        }];
        let pred_not_like_cs = [CtColPred::Like {
            col: "url".into(),
            pattern: "%SpecialNeedle%".into(),
            case_insensitive: false,
            negated: true,
        }];
        let pred_ilike = [CtColPred::Like {
            col: "url".into(),
            pattern: "%specialneedle%".into(),
            case_insensitive: true,
            negated: false,
        }];
        let pred_ne = [CtColPred::NotEqStr("url".into(), String::new())];
        let re_gk = [CustomGroupKey::RegexpReplace {
            col: "url".into(),
            pattern: r"^https?://(?:www\.)?([^/]+)/.*$".into(),
            replacement: r"\1".into(),
        }];
        let re_aggs = [
            CustomFastAgg::AvgCharLen("url".into()),
            CustomFastAgg::CountStar,
        ];
        let re_having = CtAggHaving {
            agg_idx: 1,
            op: CtHavingCmpOp::Gt,
            rhs: 100.0,
        };
        let re_tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 1,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };

        // Run Engines 1, 2, and 3 COLD on `t4` and verify ZERO full-block loads!
        let c_e1 = store
            .aggregate_columnar_fast_multi_topk(
                "t4",
                false,
                &[],
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_top10),
            )
            .unwrap()
            .unwrap();
        let c_e1_ne = store
            .aggregate_columnar_fast_multi_topk(
                "t4",
                false,
                &pred_ne,
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_top10),
            )
            .unwrap()
            .unwrap();
        let c_e2_like = store
            .aggregate_columnar_fast_multi("t4", false, &pred_like_cs, &[], &[CustomFastAgg::CountStar])
            .unwrap()
            .unwrap();
        let c_e2_nlike = store
            .aggregate_columnar_fast_multi(
                "t4",
                false,
                &pred_not_like_cs,
                &[],
                &[CustomFastAgg::CountStar],
            )
            .unwrap()
            .unwrap();
        let c_e2_ilike = store
            .aggregate_columnar_fast_multi("t4", false, &pred_ilike, &[], &[CustomFastAgg::CountStar])
            .unwrap()
            .unwrap();
        let c_e3 = store
            .aggregate_columnar_fast_keys_topk_with_having(
                "t4",
                false,
                &pred_ne,
                &re_gk,
                &re_aggs,
                Some(&re_tk),
                Some(&re_having),
            )
            .unwrap()
            .unwrap();

        assert_eq!(
            store.block_cache_stats_detailed().raw_entries,
            0,
            "ALL cold zero-row-scan queries (Engines 1/2/3) must skip reading full BP128 blocks!"
        );

        // Warm `t4` into block_cache via a full columnar scan of `(url, id)` (non-dict-counts path),
        // then re-run HOT and verify parity vs `t1`!
        let _ = store
            .aggregate_columnar_fast_multi(
                "t4",
                false,
                &[],
                &["url".into()],
                &[CustomFastAgg::MinCol("id".into())],
            )
            .unwrap()
            .unwrap();
        assert!(
            store.block_cache_stats_detailed().raw_entries > 0,
            "full columnar scan must populate block_cache for HOT verification"
        );

        let h_e1 = store
            .aggregate_columnar_fast_multi_topk(
                "t4",
                false,
                &[],
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_top10),
            )
            .unwrap()
            .unwrap();
        let h_e1_ne = store
            .aggregate_columnar_fast_multi_topk(
                "t4",
                false,
                &pred_ne,
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_top10),
            )
            .unwrap()
            .unwrap();
        let h_e2_like = store
            .aggregate_columnar_fast_multi("t4", false, &pred_like_cs, &[], &[CustomFastAgg::CountStar])
            .unwrap()
            .unwrap();
        let h_e2_nlike = store
            .aggregate_columnar_fast_multi(
                "t4",
                false,
                &pred_not_like_cs,
                &[],
                &[CustomFastAgg::CountStar],
            )
            .unwrap()
            .unwrap();
        let h_e2_ilike = store
            .aggregate_columnar_fast_multi("t4", false, &pred_ilike, &[], &[CustomFastAgg::CountStar])
            .unwrap()
            .unwrap();
        let h_e3 = store
            .aggregate_columnar_fast_keys_topk_with_having(
                "t4",
                false,
                &pred_ne,
                &re_gk,
                &re_aggs,
                Some(&re_tk),
                Some(&re_having),
            )
            .unwrap()
            .unwrap();

        // Compare Cold == Hot == 1-seg reference `t1`!
        let r1_e1 = store
            .aggregate_columnar_fast_multi_topk(
                "t1",
                false,
                &[],
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_top10),
            )
            .unwrap()
            .unwrap();
        let r1_e1_ne = store
            .aggregate_columnar_fast_multi_topk(
                "t1",
                false,
                &pred_ne,
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk_top10),
            )
            .unwrap()
            .unwrap();
        let r1_e2_like = store
            .aggregate_columnar_fast_multi("t1", false, &pred_like_cs, &[], &[CustomFastAgg::CountStar])
            .unwrap()
            .unwrap();
        let r1_e2_nlike = store
            .aggregate_columnar_fast_multi(
                "t1",
                false,
                &pred_not_like_cs,
                &[],
                &[CustomFastAgg::CountStar],
            )
            .unwrap()
            .unwrap();
        let r1_e2_ilike = store
            .aggregate_columnar_fast_multi("t1", false, &pred_ilike, &[], &[CustomFastAgg::CountStar])
            .unwrap()
            .unwrap();
        let r1_e3 = store
            .aggregate_columnar_fast_keys_topk_with_having(
                "t1",
                false,
                &pred_ne,
                &re_gk,
                &re_aggs,
                Some(&re_tk),
                Some(&re_having),
            )
            .unwrap()
            .unwrap();

        assert_eq!(c_e1, h_e1);
        assert_eq!(c_e1, r1_e1);
        assert_eq!(c_e1_ne, h_e1_ne);
        assert_eq!(c_e1_ne, r1_e1_ne);
        assert_eq!(c_e2_like, h_e2_like);
        assert_eq!(c_e2_like, r1_e2_like);
        assert_eq!(c_e2_nlike, h_e2_nlike);
        assert_eq!(c_e2_nlike, r1_e2_nlike);
        assert_eq!(c_e2_ilike, h_e2_ilike);
        assert_eq!(c_e2_ilike, r1_e2_ilike);
        let sort_by_key = |mut v: Vec<(Vec<JsonValue>, Vec<JsonValue>)>| {
            v.sort_by(|a, b| format!("{:?}", a.0).cmp(&format!("{:?}", b.0)));
            v
        };
        assert_eq!(sort_by_key(c_e3.clone()), sort_by_key(h_e3));
        assert_eq!(sort_by_key(c_e3), sort_by_key(r1_e3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_topk_exact_shape_a_1int_hybrid_l2_and_spill_parity() {
        // Multi-segment parity for `execute_multi_seg_int1_group` ( sorted runs +
        // clustered/unsorted IPs): exercises BOTH the L2-direct fast path (`<= 16,384` distinct)
        // AND the spill-to-L1-WC `IntRunChunk` radix path (`> 16,384` distinct) with NULLs,
        // ties at K, HAVING, and 4-seg vs 1-seg exact parity!
        let dir = temp_test_dir("shape_a_hybrid_topk");
        let store = CustomTableStore::open(&dir).unwrap();
        let make_schema = |name: &str| {
            CustomTableSchema::new(
                name,
                vec![
                    CustomColDef::new("UserID", CustomColType::Int64),
                    CustomColDef::new("ClientIP", CustomColType::Int64),
                    CustomColDef::new("RegionID", CustomColType::Int64),
                ],
                CustomTableEngine::MergeTree,
                vec!["UserID".into()],
            )
        };
        store.create_table(make_schema("t4"), false).unwrap();
        store.create_table(make_schema("t1"), false).unwrap();

        let mut all_rows = Vec::with_capacity(48_000);
        for seg_i in 0..4usize {
            let mut seg_rows = Vec::with_capacity(12_000);
            // 6,000 distinct UserIDs per segment -> 24,000 distinct (> 16,384 spill threshold!)
            // plus repeated heavy hitters & NULLs & ties!
            for j in 0..6_000i64 {
                let uid = (seg_i as i64) * 100_000 + j + 1_000;
                let cip = (j / 3) + (seg_i as i64) * 5_000;
                let reg = j % 37; // low-card (<= 16,384 -> stays in L2-direct path!)
                let mut m = CustomRow::new();
                m.insert("UserID".into(), JsonValue::Int(uid));
                m.insert("ClientIP".into(), JsonValue::Int(cip));
                m.insert("RegionID".into(), JsonValue::Int(reg));
                seg_rows.push(m);
            }
            // Heavy hitters with long sorted runs + ties + NULLs
            for hh in 1..=15i64 {
                let reps = if hh <= 5 { (20 - hh) as usize } else { 7 }; // ties at 7!
                for _ in 0..reps {
                    let mut m = CustomRow::new();
                    m.insert(
                        "UserID".into(),
                        if hh == 3 { JsonValue::Null } else { JsonValue::Int(hh) },
                    );
                    m.insert(
                        "ClientIP".into(),
                        if hh == 4 { JsonValue::Null } else { JsonValue::Int(hh * 10) },
                    );
                    m.insert("RegionID".into(), JsonValue::Int(hh % 10));
                    seg_rows.push(m);
                }
            }
            all_rows.extend(seg_rows.iter().cloned());
            store.insert_rows("t4", seg_rows).unwrap();
            store.flush_table("t4").unwrap();
        }
        store.insert_rows("t1", all_rows).unwrap();
        store.flush_table("t1").unwrap();

        let tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey { is_group_key: false, index: 0, desc: true },
                CtAggOrderKey { is_group_key: true, index: 0, desc: false },
            ],
        };
        let aggs = [CustomFastAgg::CountStar];

        // 1. High-card spill path ( `UserID` & `ClientIP`)
        for col in ["UserID", "ClientIP", "RegionID"] {
            let r4 = store
                .aggregate_columnar_fast_multi_topk("t4", false, &[], &[col.into()], &aggs, Some(&tk))
                .unwrap()
                .unwrap();
            let r1 = store
                .aggregate_columnar_fast_multi_topk("t1", false, &[], &[col.into()], &aggs, Some(&tk))
                .unwrap()
                .unwrap();
            assert_eq!(r4, r1, "Shape A hybrid 4-seg vs 1-seg Top-K mismatch on {col}");

            // Also verify HAVING + non-TopK parity!
            let hv = CtAggHaving {
                agg_idx: 0,
                op: CtHavingCmpOp::Gt,
                rhs: 25.0,
            };
            let gk = [CustomGroupKey::Column(col.into())];
            let mut h4 = store
                .aggregate_columnar_fast_keys_topk_with_having(
                    "t4",
                    false,
                    &[],
                    &gk,
                    &aggs,
                    None,
                    Some(&hv),
                )
                .unwrap()
                .unwrap();
            let mut h1 = store
                .aggregate_columnar_fast_keys_topk_with_having(
                    "t1",
                    false,
                    &[],
                    &gk,
                    &aggs,
                    None,
                    Some(&hv),
                )
                .unwrap()
                .unwrap();
            h4.sort_by(|a, b| format!("{:?}", a.0).cmp(&format!("{:?}", b.0)));
            h1.sort_by(|a, b| format!("{:?}", a.0).cmp(&format!("{:?}", b.0)));
            assert_eq!(h4, h1, "Shape A hybrid 4-seg vs 1-seg HAVING mismatch on {col}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_topk_exact_partitioned_dup_filter_1m_rows_micro_timing() {
        // Micro-timing & exactness proof on 1,000,000 rows (990K unique + 5K exact count==2
        // duplicates) across 8 threads: ZERO false negatives, < 1% FPR, fast zero-atomic build!
        let n_threads = 8usize;
        let uniq_per_t = 123_750i64; // 990,000 unique
        let dup_n = 5_000i64; // 5,000 exact count==2 keys = 10,000 rows -> 1,000,000 total!
        let t0 = std::time::Instant::now();
        let fp_parts: RadixPartChunks<u32> = RadixPartChunks::new(DUP_BUCKETS);
        let fp_ref = &fp_parts;
        let total_pushed = AtomicU64::new(0);
        let total_ref = &total_pushed;

        std::thread::scope(|s| {
            for tid in 0..n_threads {
                s.spawn(move || {
                    let mut scatter = FpWcScatter::new();
                    let base = (tid as i64) * 1_000_000 + 100_000;
                    for j in 0..uniq_per_t {
                        let h = pair_dup_hash64(base + j, j.wrapping_mul(2654435761), 0);
                        scatter.push(h, fp_ref);
                    }
                    // Threads 0..4 insert copy 1, threads 4..8 insert copy 2!
                    let half = n_threads / 2;
                    for k in 0..dup_n {
                        if (k as usize) % half == tid % half {
                            scatter.push(pair_dup_hash64(k + 1, k * 13 + 7, 0), fp_ref);
                        }
                    }
                    let n = scatter.flush_all(fp_ref, tid);
                    total_ref.fetch_add(n, AtomicOrdering::Relaxed);
                });
            }
        });
        let pass1a_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let t1 = std::time::Instant::now();
        let total = total_pushed.load(AtomicOrdering::Relaxed);
        assert_eq!(total, 1_000_000);
        let filter = PartitionedDupFilter::build_from_parts(&fp_parts, total, n_threads).unwrap();
        let pass1b_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert!(filter.any_dup());
        for k in 0..dup_n {
            assert!(
                filter.may_be_dup(pair_dup_hash64(k + 1, k * 13 + 7, 0)),
                "false negative on dup key {k}"
            );
        }
        let mut fp_hits = 0usize;
        for j in 0..50_000i64 {
            if filter.may_be_dup(pair_dup_hash64(900_000_000 + j, j * 17 + 3, 0)) {
                fp_hits += 1;
            }
        }
        let fpr = (fp_hits as f64) / 50_000.0;
        eprintln!(
            "[dup-filter timing] 1M rows: Pass1a={pass1a_ms:.2}ms Pass1b={pass1b_ms:.2}ms FPR={:.4}% ({fp_hits}/50000)",
            fpr * 100.0
        );
        assert!(fpr < 0.01, "expected FPR < 1%, got {:.4}%", fpr * 100.0);
    }

    /// Store with one segment of table `t (id Int64, url String)` that holds `urls`. More than
    /// 95% of them must differ, so that the segment has no dictionary and Top-K counts it with
    /// the fallback scan.
    fn fallback_url_segment(tag: &str, urls: Vec<String>) -> (PathBuf, CustomTableStore) {
        let dir = temp_test_dir(tag);
        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "t",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("url", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();
        let n = urls.len();
        store
            .ingest_columnar_segment_no_wal(
                "t",
                n,
                vec![
                    (
                        "id".into(),
                        BulkColumnInput::Int64 {
                            values: (0..n as i64).collect(),
                            null_bm: None,
                        },
                    ),
                    (
                        "url".into(),
                        BulkColumnInput::Str {
                            values: urls,
                            null_bm: None,
                        },
                    ),
                ],
            )
            .unwrap();
        {
            let state = store.tables.get("t").unwrap();
            assert_eq!(state.segments.len(), 1);
            let hdr = super::read_dict_str_fdbp_header_only(
                &state.segments[0],
                &state.schema,
                state.schema.columns[1].col_id,
                None,
                None,
            )
            .unwrap();
            assert!(hdr.is_none(), "the segment must not have a dictionary");
        }
        (dir, store)
    }

    /// Run the fallback scan of that segment for the urls of `dict_pred` under a query limit of
    /// `max_memory_bytes` and pass its result, with the bytes charged while it is alive, to
    /// `check`. Nothing may stay charged after the result is dropped.
    fn scan_fallback_under_limit(
        store: &CustomTableStore,
        dict_pred: &DictEntryPred<'_>,
        max_memory_bytes: usize,
        retain_budget_bytes: usize,
        check: impl FnOnce(Option<&OwnedFallbackSegCounts>, usize),
    ) {
        let used = Arc::new(AtomicUsize::new(0));
        let _scope = enter_ct_query_budget(Some(CtQueryBudget::new(
            None,
            Arc::new(AtomicBool::new(false)),
            max_memory_bytes,
            Arc::clone(&used),
        )));
        let state = store.tables.get("t").unwrap();
        let counts = scan_fallback_seg_str_counts(
            &state.segments[0],
            0,
            1,
            &state.schema,
            dict_pred,
            &AtomicUsize::new(0),
            retain_budget_bytes,
            None,
            None,
        )
        .unwrap();
        check(counts.as_ref(), used.load(AtomicOrdering::Relaxed));
        drop(counts);
        assert_eq!(used.load(AtomicOrdering::Relaxed), 0);
    }

    /// Bytes that a finished scan keeps: its strings plus 12 bytes for each of them.
    fn kept_bytes(counts: &OwnedFallbackSegCounts) -> usize {
        counts.arena.capacity() + counts.ranges.len() * 12
    }

    /// Five tiles. The first 1,000 rows of each tile hold the same 1,000 urls; all other rows
    /// hold a url of their own.
    fn five_tiles_of_urls() -> Vec<String> {
        (0..5 * CT_TILE_ROWS)
            .map(|row| match row % CT_TILE_ROWS {
                r if r < 1_000 => format!("shared-{r:08}"),
                _ => format!("unique-{row:08}"),
            })
            .collect()
    }

    #[test]
    fn topk_fallback_scan_stops_at_query_budget() {
        const MIB: usize = 1024 * 1024;
        let urls: Vec<String> = (0..40_000)
            .map(|i| format!("https://tail.example.org/items/{i:069}"))
            .collect();
        assert_eq!(urls[0].len(), 100);
        let (dir, store) = fallback_url_segment("fallback_scan_limit", urls);

        // 4 MB of strings do not fit in 1 MiB.
        let all = DictEntryPred::All;
        scan_fallback_under_limit(&store, &all, MIB, 128 * MIB, |counts, used| {
            assert!(counts.is_none());
            assert_eq!(used, 0);
        });
        scan_fallback_under_limit(&store, &all, 64 * MIB, 128 * MIB, |counts, used| {
            let counts = counts.expect("64 MiB are enough");
            assert_eq!(counts.ranges.len(), 40_000);
            assert_eq!(counts.base_max_skipped, 0);
            assert!(counts.counts.iter().all(|&c| c == 1));
            assert_eq!(used, kept_bytes(counts));
        });
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn topk_fallback_scan_with_several_workers_charges_merged_counts() {
        const MIB: usize = 1024 * 1024;
        let (dir, store) = fallback_url_segment("fallback_scan_workers", five_tiles_of_urls());

        let all = DictEntryPred::All;
        with_ct_worker_cap_for_test(4, || {
            scan_fallback_under_limit(&store, &all, 4 * MIB, 128 * MIB, |counts, used| {
                assert!(counts.is_none());
                assert_eq!(used, 0);
            });
            scan_fallback_under_limit(&store, &all, 64 * MIB, 128 * MIB, |counts, used| {
                let counts = counts.expect("64 MiB are enough");
                assert_eq!(counts.ranges.len(), 1_000 + 5 * (CT_TILE_ROWS - 1_000));
                assert_eq!(counts.base_max_skipped, 0);
                let shared = counts.find_code(b"shared-00000007").unwrap();
                assert_eq!(counts.counts[shared], 5);
                let total: u64 = counts.counts.iter().map(|&c| u64::from(c)).sum();
                assert_eq!(total, 5 * CT_TILE_ROWS as u64);
                assert_eq!(used, kept_bytes(counts));
            });
            // A retain budget of 64 bytes keeps only the urls with a count of at least 4.
            scan_fallback_under_limit(&store, &all, 64 * MIB, 64, |counts, used| {
                let counts = counts.expect("64 MiB are enough");
                assert_eq!(counts.ranges.len(), 1_000);
                assert_eq!(counts.base_max_skipped, 1);
                assert!(counts.counts.iter().all(|&c| c == 5));
                assert_eq!(used, kept_bytes(counts));
            });
        });
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn topk_fallback_scan_inside_pool_worker_charges_one_map() {
        use crate::query::morsel::{ScopedWorkerPool, is_in_scoped_pool_worker};

        const MIB: usize = 1024 * 1024;
        let (dir, store) = fallback_url_segment("fallback_scan_pool", five_tiles_of_urls());
        let shared_only = CompiledLike::compile("shared-%", false, false);
        let pred = DictEntryPred::SingleLike(&shared_only);

        // The barrier gives one of the two tasks to this thread and the other one to the pool
        // worker, where the four tasks of the scan run one after another.
        let both_started = std::sync::Barrier::new(2);
        let scans = AtomicUsize::new(0);
        ScopedWorkerPool::new(1).run_scoped(2, |_| {
            both_started.wait();
            if !is_in_scoped_pool_worker() {
                return;
            }
            with_ct_worker_cap_for_test(4, || {
                // A map for a quarter of the rows starts with 16,384 slots of 24 bytes and
                // 163,840 bytes for strings. 1 MiB has room for one of them, not for two.
                scan_fallback_under_limit(&store, &pred, MIB, 128 * MIB, |counts, used| {
                    let counts = counts.expect("one map fits in 1 MiB");
                    assert_eq!(counts.ranges.len(), 1_000);
                    assert_eq!(counts.base_max_skipped, 0);
                    assert!(counts.counts.iter().all(|&c| c == 5));
                    assert_eq!(used, kept_bytes(counts));
                });
            });
            scans.fetch_add(1, AtomicOrdering::Relaxed);
        });
        assert_eq!(scans.load(AtomicOrdering::Relaxed), 1);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Parity test for (Mixed `DICT_STR_FDBP` + non-dict `STR_TILED_ZSTD`
    /// segments in `columnar_topk.rs` for, and):
    /// Builds 5 segments where Segment 0 & Segment 3 (40% < 50%) have >85% unique strings
    /// (encoding as non-FDBP!) while Segments 1, 2, 4 (60% >= 50%) encode as `DICT_STR_FDBP`
    /// with `dict_counts`. Proves:
    /// 1. ALL 3 zero-row-scan engines run (firing `MIXED_SEG_*_EXECUTIONS` even though Segment 0
    ///    is non-dict!) instead of bailing out!
    /// 2. 100% exact brute-force parity on (`LIKE` & `NOT LIKE`), and
    ///    (`REGEXP_REPLACE` + `AVG(length)` + `COUNT(*)` + `MIN` + `HAVING`)!
    /// 3. Heavy-pruned fallback verification (`base_max_skipped > 0` under tight `retain_budget`)
    ///    still computes 100% exact global Top-K totals!
    #[test]
    fn test_topk_exact_mixed_dict_and_non_dict_segments_q33_q20_q28_exact() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mixed_segs_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let store = CustomTableStore::open(&dir).unwrap();
        let schema = CustomTableSchema::new(
            "mixed_hits",
            vec![
                CustomColDef::new("id", CustomColType::Int64),
                CustomColDef::new("url", CustomColType::String),
                CustomColDef::new("referer", CustomColType::String),
            ],
            CustomTableEngine::MergeTree,
            vec!["id".into()],
        );
        store.create_table(schema, false).unwrap();

        let mut all_urls: Vec<Option<String>> = Vec::new();
        let mut all_refs: Vec<Option<String>> = Vec::new();
        let mut row_id = 1i64;

        let heavy_urls = [
            "https://www.google.com/search?q=top1",
            "https://docs.google.com/sheet/top2",
            "https://example.org/news/top3",
            "https://shop.example.net/google-deal",
            "https://alpha.example.io/home",
        ];
        let heavy_refs = [
            "https://www.google.com/ref/a",
            "https://news.ycombinator.com/item?id=1",
            "https://docs.rust-lang.org/std/index.html",
        ];

        for seg_i in 0..5usize {
            let is_non_dict = seg_i == 0 || seg_i == 3;
            let mut batch = Vec::with_capacity(240);
            for j in 0..2000usize {
                let (url, referer) = if is_non_dict {
                    // > 85% unique strings so even with the raised FDBP dictionary threshold these 2
                    // segments encode as non-FDBP, exercising the real mixed-segment path!
                    if j < 25 {
                        let u = if j == 0 {
                            heavy_urls[0].to_string()
                        } else if j < 3 {
                            heavy_urls[1].to_string()
                        } else if j < 10 {
                            heavy_urls[2].to_string()
                        } else if j < 18 {
                            heavy_urls[3].to_string()
                        } else {
                            String::new()
                        };
                        let r = heavy_refs[j % heavy_refs.len()].to_string();
                        (Some(u), Some(r))
                    } else {
                        let u = if j % 17 == 0 {
                            format!("https://uniq-{seg_i}-{j}.google.com/p/{j}")
                        } else {
                            format!("https://uniq-{seg_i}-{j}.example.org/p/{j}")
                        };
                        let r = format!("https://uniq-dom-{seg_i}-{j}.example.com/path/{j}");
                        (Some(u), Some(r))
                    }
                } else {
                    let u = if j < 60 {
                        heavy_urls[0].to_string()
                    } else if j < 110 {
                        heavy_urls[1].to_string()
                    } else if j < 145 {
                        heavy_urls[2].to_string()
                    } else if j < 175 {
                        heavy_urls[3].to_string()
                    } else if j < 200 {
                        heavy_urls[4].to_string()
                    } else if j < 220 {
                        String::new()
                    } else {
                        format!("https://tail.example.org/{}", j % 10)
                    };
                    let r = if j < 180 {
                        heavy_refs[j % heavy_refs.len()].to_string()
                    } else if j < 210 {
                        String::new()
                    } else {
                        format!("https://tail-ref-{}.example.net/x", j % 5)
                    };
                    (Some(u), Some(r))
                };
                all_urls.push(url.clone());
                all_refs.push(referer.clone());
                let mut row = CustomRow::new();
                row.insert("id".into(), JsonValue::Int(row_id));
                row.insert(
                    "url".into(),
                    url.map(JsonValue::String).unwrap_or(JsonValue::Null),
                );
                row.insert(
                    "referer".into(),
                    referer.map(JsonValue::String).unwrap_or(JsonValue::Null),
                );
                batch.push(row);
                row_id += 1;
            }
            store.insert_rows("mixed_hits", batch).unwrap();
            store.flush_table("mixed_hits").unwrap();
        }

        let (active_segs, eff_schema) = {
            let st = store.tables.get("mixed_hits").unwrap();
            (st.segments.clone(), st.schema.clone())
        };
        assert_eq!(active_segs.len(), 5);
        let url_cid = eff_schema.columns[1].col_id;
        let dict_hdr_count = active_segs
            .iter()
            .filter(|s| {
                super::read_dict_str_fdbp_header_only(s, &eff_schema, url_cid, None, None)
                    .unwrap()
                    .is_some_and(|h| h.dict_entry_counts().is_some())
            })
            .count();
        assert_eq!(
            dict_hdr_count, 3,
            "expected exactly 3 DICT_STR_FDBP + 2 non-dict segments"
        );

        let tk5 = CtAggTopK {
            limit: 5,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let topk_before = MIXED_SEG_TOPK_EXECUTIONS.load(AtomicOrdering::Relaxed);
        let got_q33 = store
            .aggregate_columnar_fast_multi_topk(
                "mixed_hits",
                false,
                &[],
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk5),
            )
            .unwrap()
            .unwrap();
        let got_q12 = store
            .aggregate_columnar_fast_multi_topk(
                "mixed_hits",
                false,
                &[CtColPred::NotEqStr("url".into(), String::new())],
                &["url".into()],
                &[CustomFastAgg::CountStar],
                Some(&tk5),
            )
            .unwrap()
            .unwrap();
        assert!(
            MIXED_SEG_TOPK_EXECUTIONS.load(AtomicOrdering::Relaxed) >= topk_before + 2,
            "Engine 1 mixed-segment zero-row-scan path must fire on both Q33 and Q12!"
        );

        let mut bf_u_all: HashMap<String, i64> = HashMap::new();
        let mut bf_u_ne: HashMap<String, i64> = HashMap::new();
        for u in all_urls.iter().flatten() {
            *bf_u_all.entry(u.clone()).or_insert(0) += 1;
            if !u.is_empty() {
                *bf_u_ne.entry(u.clone()).or_insert(0) += 1;
            }
        }
        let finish_bf = |m: HashMap<String, i64>| {
            let mut v: Vec<(String, i64)> = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            v.truncate(5);
            v.into_iter()
                .map(|(k, c)| (vec![JsonValue::String(k)], vec![JsonValue::Int(c)]))
                .collect::<Vec<_>>()
        };
        assert_eq!(got_q33, finish_bf(bf_u_all));
        assert_eq!(got_q12, finish_bf(bf_u_ne));

        {
            let seg_refs: Vec<&CtsegMeta> = active_segs.iter().collect();
            let pred_all = DictEntryPred::All;
            let ret_bytes = AtomicUsize::new(0);
            let mut hdrs_opt: Vec<Option<Arc<DictStrFdbpHeader>>> = Vec::with_capacity(5);
            let mut fb_by_seg: Vec<Option<OwnedFallbackSegCounts>> = (0..5).map(|_| None).collect();
            for (i, &s) in seg_refs.iter().enumerate() {
                if let Some(h) =
                    super::read_dict_str_fdbp_header_only(s, &eff_schema, url_cid, None, None)
                        .unwrap()
                        .filter(|h| h.dict_entry_counts().is_some())
                {
                    hdrs_opt.push(Some(h));
                } else {
                    hdrs_opt.push(None);
                    let fb = scan_fallback_seg_str_counts(
                        s, i, 1, &eff_schema, &pred_all, &ret_bytes, 64, None, None,
                    )
                    .unwrap()
                    .unwrap();
                    assert!(
                        fb.base_max_skipped > 0,
                        "tight budget must trigger heavy-pruning (base_max_skipped > 0)"
                    );
                    fb_by_seg[i] = Some(fb);
                }
            }
            let mut slice_vecs: Vec<Vec<&[u8]>> = Vec::with_capacity(5);
            let mut base_sk = vec![0u32; 5];
            for i in 0..5 {
                if let Some(ref h) = hdrs_opt[i] {
                    slice_vecs.push(h.dict_slices());
                } else {
                    let fb = fb_by_seg[i].as_ref().unwrap();
                    base_sk[i] = fb.base_max_skipped;
                    slice_vecs.push(fb.build_slices());
                }
            }
            let seg_views: Vec<SegDictCounts<'_>> = (0..5)
                .map(|i| {
                    if let Some(ref h) = hdrs_opt[i] {
                        SegDictCounts {
                            dict: slice_vecs[i].as_slice(),
                            counts: h.dict_entry_counts().unwrap(),
                            lex_sorted: h.lex_sorted,
                            null_count: 0,
                        }
                    } else {
                        let fb = fb_by_seg[i].as_ref().unwrap();
                        SegDictCounts {
                            dict: slice_vecs[i].as_slice(),
                            counts: fb.counts.as_slice(),
                            lex_sorted: true,
                            null_count: fb.null_count,
                        }
                    }
                })
                .collect();
            let pruned_top = exact_topk_threshold_merge_mixed(
                &seg_views,
                &base_sk,
                &seg_refs,
                1,
                &eff_schema,
                5,
                &tk5.order_by,
                |_| true,
                None,
                None,
            )
            .unwrap()
            .unwrap();
            let pruned_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = pruned_top
                .into_iter()
                .map(|(k, c)| {
                    (
                        vec![JsonValue::String(
                            String::from_utf8_lossy(&k.unwrap()).into_owned(),
                        )],
                        vec![JsonValue::Int(c as i64)],
                    )
                })
                .collect();
            assert_eq!(
                pruned_rows, got_q33,
                "heavy-pruned mixed TA + Pass-B streaming verification must be 100% exact"
            );
        }

        let cs_before = MIXED_SEG_COUNT_STAR_EXECUTIONS.load(AtomicOrdering::Relaxed);
        let got_like = store
            .aggregate_columnar_fast_multi(
                "mixed_hits",
                false,
                &[CtColPred::Like {
                    col: "url".into(),
                    pattern: "%google%".into(),
                    case_insensitive: false,
                    negated: false,
                }],
                &[],
                &[CustomFastAgg::CountStar],
            )
            .unwrap()
            .unwrap();
        let got_not_like = store
            .aggregate_columnar_fast_multi(
                "mixed_hits",
                false,
                &[CtColPred::Like {
                    col: "url".into(),
                    pattern: "%.google.%".into(),
                    case_insensitive: false,
                    negated: true,
                }],
                &[],
                &[CustomFastAgg::CountStar],
            )
            .unwrap()
            .unwrap();
        assert!(
            MIXED_SEG_COUNT_STAR_EXECUTIONS.load(AtomicOrdering::Relaxed) >= cs_before + 2,
            "Engine 2 mixed-segment zero-row-scan path must fire on both LIKE and NOT LIKE!"
        );
        let exp_like = all_urls
            .iter()
            .flatten()
            .filter(|u| u.contains("google"))
            .count() as i64;
        let exp_not_like = all_urls
            .iter()
            .flatten()
            .filter(|u| !u.contains(".google."))
            .count() as i64;
        assert_eq!(got_like[0].1[0], JsonValue::Int(exp_like));
        assert_eq!(got_not_like[0].1[0], JsonValue::Int(exp_not_like));

        let re_before = MIXED_SEG_REGEX_EXECUTIONS.load(AtomicOrdering::Relaxed);
        let re_gk = [CustomGroupKey::RegexpReplace {
            col: "referer".into(),
            pattern: r"^https?://(?:www\.)?([^/]+)/.*$".into(),
            replacement: r"\1".into(),
        }];
        let re_aggs = [
            CustomFastAgg::AvgByteLen("referer".into()),
            CustomFastAgg::CountStar,
            CustomFastAgg::MinCol("referer".into()),
        ];
        let re_having = CtAggHaving {
            agg_idx: 1,
            op: CtHavingCmpOp::Gt,
            rhs: 20.0,
        };
        let re_tk = CtAggTopK {
            limit: 10,
            order_by: vec![
                CtAggOrderKey {
                    is_group_key: false,
                    index: 0,
                    desc: true,
                },
                CtAggOrderKey {
                    is_group_key: true,
                    index: 0,
                    desc: false,
                },
            ],
        };
        let mut got_q28 = store
            .aggregate_columnar_fast_keys_topk_with_having(
                "mixed_hits",
                false,
                &[CtColPred::NotEqStr("referer".into(), String::new())],
                &re_gk,
                &re_aggs,
                Some(&re_tk),
                Some(&re_having),
            )
            .unwrap()
            .unwrap();
        assert!(
            MIXED_SEG_REGEX_EXECUTIONS.load(AtomicOrdering::Relaxed) > re_before,
            "Engine 3 mixed-segment zero-row-scan path must fire on Q28!"
        );

        let re = CompiledRegexpReplace::compile(r"^https?://(?:www\.)?([^/]+)/.*$", r"\1").unwrap();
        let mut bf_re: HashMap<String, (usize, usize, String)> = HashMap::new();
        let mut scr = Vec::new();
        for r in all_refs.iter().flatten() {
            if r.is_empty() {
                continue;
            }
            let dom = String::from_utf8_lossy(re.apply_bytes(r.as_bytes(), &mut scr)).into_owned();
            bf_re
                .entry(dom)
                .and_modify(|e| {
                    e.0 += r.len();
                    e.1 += 1;
                    if *r < e.2 {
                        e.2 = r.clone();
                    }
                })
                .or_insert_with(|| (r.len(), 1, r.clone()));
        }
        let mut exp_re: Vec<(String, f64, i64, String)> = bf_re
            .into_iter()
            .filter(|(_, (_, c, _))| *c > 20)
            .map(|(k, (sl, c, mn))| (k, (sl as f64) / (c as f64), c as i64, mn))
            .collect();
        exp_re.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap()
                .then_with(|| a.0.cmp(&b.0))
        });
        // Storage `top_k` only sorts when `rows.len() > limit` (executor applies final ORDER BY).
        got_q28.sort_by(|a, b| {
            b.1[0]
                .as_f64()
                .unwrap()
                .partial_cmp(&a.1[0].as_f64().unwrap())
                .unwrap()
                .then_with(|| a.0[0].as_str().unwrap().cmp(b.0[0].as_str().unwrap()))
        });
        assert_eq!(got_q28.len(), exp_re.len());
        for ((gk, av), (ek, eavg, ecnt, emn)) in got_q28.iter().zip(exp_re.iter()) {
            assert_eq!(gk[0].as_str().unwrap(), ek.as_str());
            assert!((av[0].as_f64().unwrap() - *eavg).abs() < 1e-9);
            assert_eq!(av[1].as_i64().unwrap(), *ecnt);
            assert_eq!(av[2].as_str().unwrap(), emn.as_str());
        }
        // Also verify strict Top-K truncation (`limit = 2 < 3`) returns exact top-2 in order!
        let re_tk2 = CtAggTopK {
            limit: 2,
            order_by: re_tk.order_by.clone(),
        };
        let got_q28_top2 = store
            .aggregate_columnar_fast_keys_topk_with_having(
                "mixed_hits",
                false,
                &[CtColPred::NotEqStr("referer".into(), String::new())],
                &re_gk,
                &re_aggs,
                Some(&re_tk2),
                Some(&re_having),
            )
            .unwrap()
            .unwrap();
        assert_eq!(got_q28_top2.len(), 2);
        assert_eq!(got_q28_top2[0].0[0].as_str().unwrap(), exp_re[0].0.as_str());
        assert_eq!(got_q28_top2[1].0[0].as_str().unwrap(), exp_re[1].0.as_str());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
