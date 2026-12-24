//! Dictionary-code trigram bitsets, cost-based predicate stage ordering, and sparse filtering.

use super::super::*;

// =============================================================================
// 0. Shared Dict-FDBP Trigram Bitset, Cost-Based Ordering & Sparse Filtering
// =============================================================================

#[inline(always)]
pub(in crate::storage::custom_tables) fn dict_bitset_test(bits: &[u64], code: usize) -> bool {
    let wi = code >> 6;
    wi < bits.len() && ((bits[wi] >> (code & 63)) & 1) != 0
}

#[inline(always)]
fn dict_bitset_set(bits: &mut [u64], code: usize) {
    bits[code >> 6] |= 1u64 << (code & 63);
}

#[inline(always)]
fn dict_bitset_clear(bits: &mut [u64], code: usize) {
    bits[code >> 6] &= !(1u64 << (code & 63));
}

/// Extract `(needle, case_insensitive, negated)` hints from a `CompiledLike` suitable for
/// `ParsedDictStrFdbp::trigram_candidate_chunk_mask`. Returns `None` if no >=3-byte literal
/// substring is available.
#[inline]
fn extract_like_trigram_needles<'a>(
    cl: &'a CompiledLike<'a>,
    out: &mut Vec<(&'a [u8], bool)>,
) -> bool {
    match &cl.kind {
        CompiledLikeKind::ExactCs(b)
        | CompiledLikeKind::PrefixCs(b)
        | CompiledLikeKind::SuffixCs(b)
        | CompiledLikeKind::ContainsCs { needle: b, .. } => {
            if b.len() >= 3 {
                out.push((b, false));
                true
            } else {
                false
            }
        }
        CompiledLikeKind::MultiContainsCs(parts) => {
            let mut any = false;
            for &(seg, _, _) in parts {
                if seg.len() >= 3 {
                    out.push((seg, false));
                    any = true;
                }
            }
            any
        }
        CompiledLikeKind::ExactCiAscii { pat, .. }
        | CompiledLikeKind::PrefixCiAscii { pat, .. }
        | CompiledLikeKind::SuffixCiAscii { pat, .. }
        | CompiledLikeKind::ContainsCiAscii { pat, .. }
            if pat.len() >= 3 && pat.is_ascii() =>
        {
            out.push((pat, true));
            true
        }
        _ => false,
    }
}

type DictBitsetBounds = (Option<(u32, u32)>, Option<(u32, u32)>, bool);
type StageActiveMasks = Vec<(usize, Vec<u64>)>;

/// Summarize a populated `Vec<u64>` dictionary bitset into `(hit_bounds, contiguous_range, always_false)`.
fn finalize_dict_bitset_bounds(bits: &[u64], dlen: usize) -> DictBitsetBounds {
    if dlen == 0 || bits.is_empty() {
        return (None, None, true);
    }
    let first_w = match bits.iter().position(|&w| w != 0) {
        Some(w) => w,
        None => return (None, None, true),
    };
    let last_w = bits.iter().rposition(|&w| w != 0).unwrap();
    let lo = (first_w << 6) + (bits[first_w].trailing_zeros() as usize);
    let hi = ((last_w << 6) + (63 - bits[last_w].leading_zeros() as usize)).min(dlen - 1);
    if lo > hi {
        return (None, None, true);
    }
    let expected_ones = (hi - lo) + 1;
    let mut actual_ones = 0usize;
    for &w in &bits[first_w..=last_w] {
        actual_ones += w.count_ones() as usize;
    }
    let lo_u32 = lo as u32;
    let hi_u32 = hi as u32;
    let contig = (actual_ones == expected_ones).then_some((lo_u32, hi_u32));
    (Some((lo_u32, hi_u32)), contig, false)
}

/// Build an L1-resident `Vec<u64>` dictionary membership bitset for a `ParsedDictStrFdbp` block.
/// - O(1)/O(log D) zero-allocation fast paths on lex-sorted dicts for `IsNotNull`, `NotEqStr("")`, `EqStr`.
/// - Uses `d.trigram_candidate_chunk_mask(needle, case_insensitive)` for BOTH positive `LIKE`/`ILIKE`
///   (scanning ONLY candidate chunks; `mask == 0` -> immediate `always_false = true` with 0 scans!)
///   AND single negated `NOT LIKE`/`NOT ILIKE` (marking non-candidate chunks all-true in O(1) and
///   scanning ONLY candidate chunks to clear matching codes!).
pub(in crate::storage::custom_tables) fn dict_fdbp_match_bitset(
    d: &ParsedDictStrFdbp<'_>,
    ops: &[CompiledPredOp<'_>],
    all_is_not_null: bool,
) -> super::DictMatchBitset {
    let dlen = d.dict.len();
    if dlen == 0 {
        return (None, None, None, true);
    }
    if d.lex_sorted {
        if all_is_not_null {
            let r = (0u32, (dlen - 1) as u32);
            return (None, Some(r), Some(r), false);
        }
        if ops.len() == 1 {
            match ops[0] {
                CompiledPredOp::NotEqStr {
                    target: "",
                    as_ts_ns: None,
                    ..
                } => {
                    let lo = if d.dict.first().is_some_and(|b| b.is_empty()) {
                        d.dict.partition_point(|&b| b.is_empty())
                    } else {
                        0
                    };
                    return if lo >= dlen {
                        (None, None, None, true)
                    } else {
                        let r = (lo as u32, (dlen - 1) as u32);
                        (None, Some(r), Some(r), false)
                    };
                }
                CompiledPredOp::EqStr {
                    target,
                    as_ts_ns: None,
                    ..
                } => {
                    let tb = target.as_bytes();
                    let lo = d.dict.partition_point(|&b| b < tb);
                    let hi = d.dict.partition_point(|&b| b <= tb);
                    return if lo < hi {
                        let r = (lo as u32, (hi - 1) as u32);
                        (None, Some(r), Some(r), false)
                    } else {
                        (None, None, None, true)
                    };
                }
                _ => {}
            }
        }
    }

    let n_words = dlen.div_ceil(64);
    if all_is_not_null {
        let r = (0u32, (dlen - 1) as u32);
        return (None, Some(r), Some(r), false);
    }

    let chunk_size = dlen.div_ceil(64).max(1);

    // Fast path 1: At least one positive `LIKE`/`ILIKE` with >= 3-byte needle -> intersect
    // candidate chunk masks from `trigram_candidate_chunk_mask`!
    let mut pos_chunk_mask = u64::MAX;
    let mut has_pos_trigram = false;
    let mut needles_buf: Vec<(&[u8], bool)> = Vec::new();
    for op in ops {
        if let CompiledPredOp::Like(cl) = op
            && !cl.negated
        {
            needles_buf.clear();
            if extract_like_trigram_needles(cl, &mut needles_buf) {
                for &(needle, ci) in &needles_buf {
                    pos_chunk_mask &= d.trigram_candidate_chunk_mask(needle, ci);
                    has_pos_trigram = true;
                }
            }
        }
    }
    if has_pos_trigram {
        if pos_chunk_mask == 0 {
            return (None, None, None, true);
        }
        let mut bits = vec![0u64; n_words];
        // Ultra-fast flat-buffer AVX2 SIMD `ContainsCs` scan (`Q21`/`Q22`/`Q23`!):
        // scans contiguous `d.raw_body` ONCE across coalesced candidate chunks instead of
        // per-entry function calls over 18M dictionary strings!
        let simd_cs_opt = ops.iter().enumerate().find_map(|(oi, op)| match op {
            CompiledPredOp::Like(cl)
                if !cl.negated =>
            {
                match cl.kind {
                    CompiledLikeKind::ContainsCs { needle, r1, r2 } => Some((oi, needle, r1, r2)),
                    _ => None,
                }
            }
            _ => None,
        });
        let used_simd = if let Some((cs_oi, needle, r1, r2)) = simd_cs_opt {
            if ops.len() == 1 {
                d.for_each_contains_cs_in_chunk_mask(pos_chunk_mask, needle, r1, r2, |code| {
                    dict_bitset_set(&mut bits, code);
                })
            } else {
                d.for_each_contains_cs_in_chunk_mask(pos_chunk_mask, needle, r1, r2, |code| {
                    let b = d.dict[code];
                    if ops
                        .iter()
                        .enumerate()
                        .all(|(oi, op)| oi == cs_oi || op.matches_str_bytes(b))
                    {
                        dict_bitset_set(&mut bits, code);
                    }
                })
            }
        } else {
            false
        };
        if !used_simd {
            if pos_chunk_mask == u64::MAX {
                for (i, b) in d.dict.iter().enumerate() {
                    if ops.iter().all(|op| op.matches_str_bytes(b)) {
                        dict_bitset_set(&mut bits, i);
                    }
                }
            } else {
                let mut m = pos_chunk_mask;
                while m != 0 {
                    let c = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let start = c.saturating_mul(chunk_size);
                    if start >= dlen {
                        break;
                    }
                    let end = start.saturating_add(chunk_size).min(dlen);
                    for (off, b) in d.dict[start..end].iter().enumerate() {
                        if ops.iter().all(|op| op.matches_str_bytes(b)) {
                            dict_bitset_set(&mut bits, start + off);
                        }
                    }
                }
            }
        }
        let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
        return if empty {
            (None, None, None, true)
        } else {
            (Some(bits), bounds, contig, false)
        };
    }

    // Fast path 2: Single negated `NOT LIKE` / `NOT ILIKE` -> start with all-1s bitset and
    // scan ONLY candidate chunks from `trigram_candidate_chunk_mask` to clear matching codes!
    if ops.len() == 1
        && let CompiledPredOp::Like(cl) = &ops[0]
        && cl.negated
    {
        needles_buf.clear();
        let has_tri = extract_like_trigram_needles(cl, &mut needles_buf);
        if has_tri || matches!(cl.kind, CompiledLikeKind::ContainsCs { .. }) {
            let mut cand_mask = u64::MAX;
            if has_tri {
                for &(needle, ci) in &needles_buf {
                    cand_mask &= d.trigram_candidate_chunk_mask(needle, ci);
                }
            }
            if cand_mask == 0 {
                let r = (0u32, (dlen - 1) as u32);
                return (None, Some(r), Some(r), false);
            }
            let mut bits = vec![u64::MAX; n_words];
            let rem = dlen & 63;
            if rem != 0 {
                bits[n_words - 1] = (1u64 << rem) - 1;
            }
            let used_simd_neg = if let CompiledLikeKind::ContainsCs { needle, r1, r2 } = cl.kind {
                d.for_each_contains_cs_in_chunk_mask(cand_mask, needle, r1, r2, |code| {
                    dict_bitset_clear(&mut bits, code);
                })
            } else {
                false
            };
            if !used_simd_neg {
                if cand_mask == u64::MAX {
                    for (i, b) in d.dict.iter().enumerate() {
                        if !cl.matches_bytes(b) {
                            dict_bitset_clear(&mut bits, i);
                        }
                    }
                } else {
                    let mut m = cand_mask;
                    while m != 0 {
                        let c = m.trailing_zeros() as usize;
                        m &= m - 1;
                        let start = c.saturating_mul(chunk_size);
                        if start >= dlen {
                            break;
                        }
                        let end = start.saturating_add(chunk_size).min(dlen);
                        for (off, b) in d.dict[start..end].iter().enumerate() {
                            if !cl.matches_bytes(b) {
                                dict_bitset_clear(&mut bits, start + off);
                            }
                        }
                    }
                }
            }
            let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
            return if empty {
                (None, None, None, true)
            } else {
                (Some(bits), bounds, contig, false)
            };
        }
    }

    // General dictionary bitset scan.
    let mut bits = vec![0u64; n_words];
    for (i, b) in d.dict.iter().enumerate() {
        if ops.iter().all(|op| op.matches_str_bytes(b)) {
            dict_bitset_set(&mut bits, i);
        }
    }
    let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
    if empty {
        (None, None, None, true)
    } else {
        (Some(bits), bounds, contig, false)
    }
}

/// Build an L1-resident `Vec<u64>` dictionary membership bitset for plain `DictStr` blocks.
pub(in crate::storage::custom_tables) fn dict_str_match_bitset(
    dict: &[&[u8]],
    ops: &[CompiledPredOp<'_>],
    all_is_not_null: bool,
) -> super::DictMatchBitset {
    let dlen = dict.len();
    if dlen == 0 {
        return (None, None, None, true);
    }
    if all_is_not_null {
        let r = (0u32, (dlen - 1) as u32);
        return (None, Some(r), Some(r), false);
    }
    let mut bits = vec![0u64; dlen.div_ceil(64)];
    for (i, b) in dict.iter().enumerate() {
        if ops.iter().all(|op| op.matches_str_bytes(b)) {
            dict_bitset_set(&mut bits, i);
        }
    }
    let (bounds, contig, empty) = finalize_dict_bitset_bounds(&bits, dlen);
    if empty {
        (None, None, None, true)
    } else {
        (Some(bits), bounds, contig, false)
    }
}

/// Exact matched row count for a single-column predicate group on a `ParsedDictStrFdbp` block
/// when `dict_entry_counts()` is available (Compact V2 FDBP format). Returns `None` when counts are absent.
pub(in crate::storage::custom_tables) fn dict_fdbp_exact_matched_rows(
    d: &ParsedDictStrFdbp<'_>,
    ops: &[CompiledPredOp<'_>],
) -> Option<u64> {
    let counts = d.dict_entry_counts()?;
    if counts.len() != d.dict.len() {
        return None;
    }
    let all_nn = ops.iter().all(|o| matches!(o, CompiledPredOp::IsNotNull));
    let (bits_opt, _bounds, contig_opt, empty) = dict_fdbp_match_bitset(d, ops, all_nn);
    if empty {
        return Some(0);
    }
    if let Some((lo, hi)) = contig_opt {
        let lo_u = lo as usize;
        let hi_u = (hi as usize).min(counts.len().saturating_sub(1));
        let mut sum = 0u64;
        for &c in &counts[lo_u..=hi_u] {
            sum += c as u64;
        }
        return Some(sum);
    }
    if let Some(bits) = bits_opt {
        let mut sum = 0u64;
        for (wi, &w_init) in bits.iter().enumerate() {
            let mut w = w_init;
            let base = wi << 6;
            while w != 0 {
                let bit = w.trailing_zeros() as usize;
                w &= w - 1;
                let code = base + bit;
                if code < counts.len() {
                    sum += counts[code] as u64;
                }
            }
        }
        return Some(sum);
    }
    None
}

/// Check if a single-column predicate plan group for `target_ci` is strictly `NotEqStr("")`
/// (with no timestamp conversion), enabling zero-dict-alloc `ParsedFdbpIdsOnly` evaluation.
#[inline]
pub(in crate::storage::custom_tables) fn plan_col_is_only_not_empty_str(
    pred_plan: &CompiledCtPlan<'_>,
    target_ci: usize,
) -> bool {
    let mut found = false;
    for g in &pred_plan.groups {
        if g.target != PredColTarget::Declared(target_ci) {
            continue;
        }
        if g.ops.len() != 1 {
            return false;
        }
        match g.ops[0] {
            CompiledPredOp::NotEqStr {
                target: "",
                as_ts_ns: None,
                ..
            } => found = true,
            _ => return false,
        }
    }
    found
}

/// Zero-dictionary-allocation `code != 0` evaluation for `WHERE col <> ''` on a raw
/// `COL_ENC_DICT_STR_FDBP` block (e.g., `SearchPhrase <> ''` in `Q30`, `Q31`, `Q24`).
/// Skips parsing `Vec<&[u8]>` dictionary entries completely, skips all-empty tiles via
/// `tile_minmax` and all-empty 128-row BP128 blocks via `ids.blocks()[b].max_val == 0`!
pub(in crate::storage::custom_tables) fn eval_dict_fdbp_ids_only_not_empty_stage(
    raw: &[u8],
    row_count: usize,
    tile_range: (usize, usize),
    pgm_row_window: Option<(usize, usize)>,
    active_masks: Option<&[(usize, Vec<u64>)]>,
    workers: usize,
) -> Result<Option<StageActiveMasks>> {
    if raw.first().copied() != Some(COL_ENC_DICT_STR_FDBP) {
        return Ok(None);
    }
    let ids_only = ParsedFdbpIdsOnly::parse_any(&raw[1..], row_count)?;
    if !ids_only.lex_sorted {
        return Ok(None);
    }
    if ids_only.dict_len == 0 {
        return Ok(Some(Vec::new()));
    }
    let tile_rows = CT_TILE_ROWS;
    let (tile_start, tile_end) = tile_range;
    let ids = ids_only.parse_ids()?;
    let code0_empty = ids_only.code0_is_empty;
    let null_bm = ids_only.null_bm;

    let eval_one_tile = |t: usize, mask_buf: &mut [u64]| -> bool {
        let start = t * tile_rows;
        let len = (row_count - start).min(tile_rows);
        let words = len.div_ceil(64);
        let (tmin, tmax) = ids_only.tile_minmax(t);
        if code0_empty && tmax == 0 {
            return false;
        }
        if null_bm.is_none() && (!code0_empty || (tmin >= 1 && tmin <= tmax)) {
            return mask_buf[..words].iter().any(|&w| w != 0);
        }
        if !code0_empty {
            // Only nulls need clearing.
            let nbm = null_bm.unwrap();
            let mut any = false;
            for (w, mslot) in mask_buf.iter_mut().enumerate().take(words) {
                let mut m = *mslot;
                if m == 0 {
                    continue;
                }
                let base = start + (w << 6);
                let mut keep = 0u64;
                while m != 0 {
                    let bit = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let r = base + bit;
                    if (nbm[r >> 3] & (1u8 << (r & 7))) == 0 {
                        keep |= 1u64 << bit;
                    }
                }
                *mslot = keep;
                any |= keep != 0;
            }
            return any;
        }

        // `code0_empty == true`: keep rows with `!is_null(r) && code != 0`.
        let dense_words = mask_buf[..words].iter().filter(|&&w| w != 0).count();
        if dense_words == 0 {
            return false;
        }
        if null_bm.is_none() && dense_words.saturating_mul(8) >= words {
            let mut tmp = [0u64; CT_TILE_ROWS / 64];
            ids.eval_between_mask_range(start, len, 1, u64::MAX, &mut tmp[..words]);
            let mut any = false;
            for w in 0..words {
                mask_buf[w] &= tmp[w];
                any |= mask_buf[w] != 0;
            }
            return any;
        }

        let bp_blocks = ids.blocks();
        let mut ubuf = [0u64; 128];
        let mut any = false;
        let mut w = 0usize;
        while w < words {
            let w_end = (w + 2).min(words);
            let m0 = mask_buf[w];
            let m1 = if w + 1 < w_end { mask_buf[w + 1] } else { 0 };
            if (m0 | m1) == 0 {
                w = w_end;
                continue;
            }
            let chunk_rel = w << 6;
            let chunk_start = start + chunk_rel;
            let chunk_len = (len - chunk_rel).min(128);
            if chunk_start.is_multiple_of(128) {
                let b = chunk_start >> 7;
                if let Some(meta) = bp_blocks.get(b) {
                    if meta.max_val == 0 {
                        mask_buf[w] = 0;
                        if w + 1 < w_end {
                            mask_buf[w + 1] = 0;
                        }
                        w = w_end;
                        continue;
                    }
                    if meta.min_val >= 1 && null_bm.is_none() {
                        any = true;
                        w = w_end;
                        continue;
                    }
                }
            }
            let live_cnt = m0.count_ones() + m1.count_ones();
            if live_cnt <= 8 {
                for (cw, mslot) in mask_buf.iter_mut().enumerate().take(w_end).skip(w) {
                    let mut m = *mslot;
                    if m == 0 {
                        continue;
                    }
                    let base = start + (cw << 6);
                    let mut keep = 0u64;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        m &= m - 1;
                        let r = base + bit;
                        if null_bm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                            continue;
                        }
                        if ids.get_u64(r).unwrap_or(0) != 0 {
                            keep |= 1u64 << bit;
                        }
                    }
                    *mslot = keep;
                    any |= keep != 0;
                }
            } else {
                ids.unpack_range_u64(chunk_start, chunk_len, &mut ubuf[..chunk_len]);
                for (cw, mslot) in mask_buf.iter_mut().enumerate().take(w_end).skip(w) {
                    let mut m = *mslot;
                    if m == 0 {
                        continue;
                    }
                    let local_base = (cw - w) << 6;
                    let base = start + (cw << 6);
                    let mut keep = 0u64;
                    if let Some(nbm) = null_bm {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            m &= m - 1;
                            let r = base + bit;
                            if (nbm[r >> 3] & (1u8 << (r & 7))) == 0
                                && ubuf[local_base + bit] != 0
                            {
                                keep |= 1u64 << bit;
                            }
                        }
                    } else if m == u64::MAX {
                        for bit in 0..64 {
                            keep |= u64::from(ubuf[local_base + bit] != 0) << bit;
                        }
                    } else {
                        while m != 0 {
                            let bit = m.trailing_zeros() as usize;
                            m &= m - 1;
                            if ubuf[local_base + bit] != 0 {
                                keep |= 1u64 << bit;
                            }
                        }
                    }
                    *mslot = keep;
                    any |= keep != 0;
                }
            }
            w = w_end;
        }
        any
    };

    match active_masks {
        None => {
            let tile_count = tile_end.saturating_sub(tile_start);
            if tile_count == 0 {
                return Ok(Some(Vec::new()));
            }
            if workers >= 2 && tile_count >= 2 {
                let w_cnt = workers.min(tile_count);
                let results = run_scoped_map(w_cnt, tile_count, |rel| -> Option<(usize, Vec<u64>)> {
                    let t = tile_start + rel;
                    let start = t * tile_rows;
                    let len = (row_count - start).min(tile_rows);
                    let mut mask_buf = Vec::new();
                    let words = init_tile_mask(&mut mask_buf, start, len, pgm_row_window);
                    if !mask_buf[..words].iter().any(|&w| w != 0) {
                        return None;
                    }
                    if eval_one_tile(t, &mut mask_buf[..words]) {
                        mask_buf.truncate(words);
                        Some((t, mask_buf))
                    } else {
                        None
                    }
                });
                Ok(Some(results.into_iter().flatten().collect()))
            } else {
                let mut out = Vec::new();
                let mut mask_buf = Vec::new();
                for t in tile_start..tile_end {
                    let start = t * tile_rows;
                    let len = (row_count - start).min(tile_rows);
                    let words = init_tile_mask(&mut mask_buf, start, len, pgm_row_window);
                    if !mask_buf[..words].iter().any(|&w| w != 0) {
                        continue;
                    }
                    if eval_one_tile(t, &mut mask_buf[..words]) {
                        out.push((t, mask_buf[..words].to_vec()));
                    }
                }
                Ok(Some(out))
            }
        }
        Some(prev) => {
            let mut out = Vec::with_capacity(prev.len());
            for (t, prev_mask) in prev {
                let mut m = prev_mask.clone();
                if eval_one_tile(*t, &mut m) {
                    out.push((*t, m));
                }
            }
            Ok(Some(out))
        }
    }
}

/// Sparse late-stage evaluation of ANY predicate group on a `ParsedDictStrFdbp` column when
/// earlier stages already narrowed `active_masks` to a small set of surviving rows (`Q21`/`Q22`!).
/// Evaluates `ops` lazily ONLY on the distinct dictionary codes actually touched by surviving rows
/// (memoized in a tiny local cache), completely skipping full dictionary scans (`200k` entries)
/// AND full BP128 unpacking!
pub(in crate::storage::custom_tables) fn eval_dict_fdbp_sparse_late_stage(
    d: &ParsedDictStrFdbp<'_>,
    ops: &[CompiledPredOp<'_>],
    cur_active: Vec<(usize, Vec<u64>)>,
    tile_rows: usize,
) -> Vec<(usize, Vec<u64>)> {
    let all_is_not_null = ops.iter().all(|o| matches!(o, CompiledPredOp::IsNotNull));
    let mut memo: CtFastHashMap<u32, bool> =
        HashMap::with_capacity_and_hasher(64, CtBuildHasher::default());
    let mut next_active = Vec::with_capacity(cur_active.len());
    for (t, mut mask_buf) in cur_active {
        let start = t * tile_rows;
        let mut any = false;
        for (w, mslot) in mask_buf.iter_mut().enumerate() {
            let mut m = *mslot;
            if m == 0 {
                continue;
            }
            let base = start + (w << 6);
            let mut keep = 0u64;
            while m != 0 {
                let bit = m.trailing_zeros() as usize;
                m &= m - 1;
                let row = base + bit;
                if d.is_null(row) {
                    continue;
                }
                if all_is_not_null {
                    keep |= 1u64 << bit;
                    continue;
                }
                let code = d.ids.get_u64(row).unwrap_or(0) as u32;
                let ok = *memo.entry(code).or_insert_with(|| {
                    d.dict
                        .get(code as usize)
                        .is_some_and(|b| ops.iter().all(|op| op.matches_str_bytes(b)))
                });
                if ok {
                    keep |= 1u64 << bit;
                }
            }
            *mslot = keep;
            any |= keep != 0;
        }
        if any {
            next_active.push((t, mask_buf));
        }
    }
    next_active
}

/// Cost-based predicate column ordering enhancement: when 2+ string columns in `ordered_cols`
/// are already cached or cheap `DictStrFdbp` blocks exposing `dict_entry_counts()`, reorder
/// them by exact matched row count ASC (and return `true` if ANY predicate has 0 exact matches,
/// pruning the segment immediately!).
pub(in crate::storage::custom_tables) fn refine_stage_order_with_dict_counts(
    ordered_cols: &mut [usize],
    pred_plan: &CompiledCtPlan<'_>,
    ctx: &super::DictStageOrderCtx<'_>,
) -> Result<bool> {
    let super::DictStageOrderCtx {
        seg,
        schema,
        row_count,
        raw_blocks,
        key_ring,
        block_cache,
    } = *ctx;
    if ordered_cols.len() < 2 {
        return Ok(false);
    }
    let mut est_costs: Vec<(usize, u64)> = Vec::with_capacity(ordered_cols.len());
    let mut any_exact = false;
    for (orig_pos, &ci) in ordered_cols.iter().enumerate() {
        let cid = schema.columns[ci].col_id;
        let raw_opt = raw_blocks.get(&cid).cloned().or_else(|| {
            block_cache.and_then(|bc| bc.get(&schema.name, seg.seg_id, cid))
        });
        let mut exact_est = None;
        if let Some(raw) = raw_opt
            && raw.first().copied() == Some(COL_ENC_DICT_STR_FDBP)
            && let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                &raw,
                row_count,
                block_cache,
                seg,
                schema,
                cid,
                key_ring,
            )?
            && d.dict_entry_counts().is_some()
        {
            let mut min_cnt = u64::MAX;
            for g in &pred_plan.groups {
                if g.target == PredColTarget::Declared(ci) {
                    // Never scan large LIKE / NOT LIKE dictionaries twice (once here and again in
                    // stage execution / sparse late stage!). Only evaluate O(1)/O(log D) ops here
                    // so cheap predicates (`col <> ''`, `=`, range) always run first!
                    let has_expensive_like = d.dict.len() > 4_096
                        && g.ops.iter().any(|op| matches!(op, CompiledPredOp::Like(_)));
                    if has_expensive_like {
                        continue;
                    }
                    if let Some(cnt) = dict_fdbp_exact_matched_rows(&d, &g.ops) {
                        min_cnt = min_cnt.min(cnt);
                    }
                }
            }
            if min_cnt == 0 {
                return Ok(true);
            }
            if min_cnt != u64::MAX {
                exact_est = Some(min_cnt);
                any_exact = true;
            }
        }
        // Keep unmeasured columns in their existing heuristic order after exact-measured columns
        // unless their heuristic tier already placed them earlier as cheap non-string cols.
        let fallback_cost = if !is_declared_str_like(&schema.columns[ci].col_type) {
            (orig_pos as u64).saturating_mul(16)
        } else {
            (u64::MAX / 2).saturating_add(orig_pos as u64)
        };
        est_costs.push((ci, exact_est.unwrap_or(fallback_cost)));
    }
    if any_exact {
        est_costs.sort_by_key(|&(_, cost)| cost);
        for (dst, (ci, _)) in ordered_cols.iter_mut().zip(est_costs) {
            *dst = ci;
        }
    }
    Ok(false)
}
