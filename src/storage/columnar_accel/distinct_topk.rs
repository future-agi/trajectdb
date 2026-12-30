//! Exact upper-bound `COUNT(DISTINCT int)` Top-K pruning.

use super::cmp_final_agg_rows;
use super::super::*;

// =============================================================================
// 1. Exact Upper-Bound `COUNT(DISTINCT int_col)` Top-K Pruning
// =============================================================================

/// Tiny L1-resident open-addressed `i64 -> u16` lookup table for `<= 2048` candidate groups.
#[allow(dead_code)]
struct CandIntLookup {
    keys: Vec<i64>,
    gids: Vec<u16>,
    mask: usize,
    min_key: i64,
    max_key: i64,
    #[allow(dead_code)]
    null_gid: Option<u16>,
}

#[allow(dead_code)]
impl CandIntLookup {
    fn build(cands: &[Option<i64>]) -> Self {
        let cap = (cands.len().saturating_mul(4)).max(16).next_power_of_two();
        let mask = cap - 1;
        let mut keys = vec![0i64; cap];
        let mut gids = vec![u16::MAX; cap];
        let mut min_key = i64::MAX;
        let mut max_key = i64::MIN;
        let mut null_gid = None;
        for (gid, &k_opt) in cands.iter().enumerate() {
            match k_opt {
                None => null_gid = Some(gid as u16),
                Some(k) => {
                    min_key = min_key.min(k);
                    max_key = max_key.max(k);
                    let mut idx = (ct_mul_hash_u64(k as u64) as usize) & mask;
                    while gids[idx] != u16::MAX {
                        idx = (idx + 1) & mask;
                    }
                    keys[idx] = k;
                    gids[idx] = gid as u16;
                }
            }
        }
        Self {
            keys,
            gids,
            mask,
            min_key,
            max_key,
            null_gid,
        }
    }

    #[inline(always)]
    fn get(&self, k: i64) -> Option<u16> {
        if k < self.min_key || k > self.max_key {
            return None;
        }
        let mut idx = (ct_mul_hash_u64(k as u64) as usize) & self.mask;
        loop {
            let g = self.gids[idx];
            if g == u16::MAX {
                return None;
            }
            if self.keys[idx] == k {
                return Some(g);
            }
            idx = (idx + 1) & self.mask;
        }
    }
}

#[inline]
fn is_distinct_desc_topk(top_k: Option<&CtAggTopK>, dist_agg_idx: usize, n_aggs: usize) -> Option<&CtAggTopK> {
    let tk = top_k?;
    if tk.limit == 0 || tk.limit > 256 || tk.order_by.is_empty() {
        return None;
    }
    let primary = &tk.order_by[0];
    if primary.is_group_key || primary.index != dist_agg_idx || !primary.desc {
        return None;
    }
    if !tk.order_by.iter().all(|ok| {
        if ok.is_group_key {
            ok.index == 0
        } else {
            ok.index < n_aggs
        }
    }) {
        return None;
    }
    Some(tk)
}

/// Exact Upper-Bound `COUNT(DISTINCT int_col)` Top-K Pruning for 1-Int `GROUP BY`.
///
/// Mathematical theorem: for every group `g`, `COUNT(DISTINCT v) <= COUNT(*)` (total rows of `g`).
/// - Step 1: 1 fast parallel pass over `g` + other non-distinct aggs (**NEVER loads `dist_col`**)
///   computing exact `row_count` and exact non-distinct aggregates per `g`.
/// - Step 2: Iteratively evaluate exact `COUNT(DISTINCT v)` ONLY for candidate groups in descending
///   `row_count` order, tracking `(last_gid, last_v)` in registers and skipping 128-row `v` blocks
///   with zero candidate rows, stopping ONLY when `evaluated.len() >= K` AND
///   `max_unevaluated_row_count < B_K` (exact!).
#[cfg(test)]
#[allow(dead_code)]
pub(in crate::storage::custom_tables) fn try_execute_multi_seg_1int_count_distinct_int_upper_bound(
    plan: &super::MultiSegIntDistinctTopKPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(plan.active_segs, 128 * 1024 * 1024, || {
        if let Some(res) = try_execute_multi_seg_1int_count_distinct_int_upper_bound_inner(plan)? {
            note_columnar_accel_hit();
            Ok(Some(res))
        } else {
            Ok(None)
        }
    })
}

#[cfg(test)]
#[allow(dead_code)]
fn try_execute_multi_seg_1int_count_distinct_int_upper_bound_inner(
    plan: &super::MultiSegIntDistinctTopKPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    let super::MultiSegIntDistinctTopKPlan {
        active_segs,
        schema,
        pred_plan,
        load_col_indices,
        group_col_idx,
        dist_col_idx,
        dist_agg_idx,
        col_idx_by_low,
        aggs,
        final_other_kinds,
        top_k,
        key_ring,
        block_cache,
    } = *plan;
    let Some(tk) = is_distinct_desc_topk(top_k, dist_agg_idx, aggs.len()) else {
        return Ok(None);
    };
    ct_query_check()?;
    let k_lim = tk.limit;
    let other_n = final_other_kinds.len();
    const MAX_STEP1_GROUPS: usize = 524_288;
    const MAX_EVAL_CANDIDATES: usize = 2048;
    let mut mem = CtMemGuard::current();
    mem.reserve(k_lim.saturating_mul(256).max(4096))?;

    // Step 1 load columns: all needed columns EXCEPT `dist_col_idx` (unless also referenced by a
    // predicate or another aggregate)!
    let mut step1_load_cols: Vec<usize> = Vec::with_capacity(load_col_indices.len());
    step1_load_cols.push(group_col_idx);
    pred_plan.collect_declared_col_indices(&mut step1_load_cols);
    for (ai, agg) in aggs.iter().enumerate() {
        if ai == dist_agg_idx {
            continue;
        }
        if let Some(cn) = agg.column_name()
            && let Some(&ci) = col_idx_by_low.get(&cn.to_ascii_lowercase())
        {
            step1_load_cols.push(ci);
        }
    }
    step1_load_cols.sort_unstable();
    step1_load_cols.dedup();

    // Slot layout inside `FlatIntInlineMap`: `0..other_n` = other aggs, slot `other_n` = exact `row_count`.
    let map_n_aggs = other_n + 1;
    let count_slot = other_n;

    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);
    let step1_mem = CtAtomicMemGuard::current();
    let entry_bytes = 16usize.saturating_add(map_n_aggs.saturating_mul(std::mem::size_of::<InlineNumAcc>()));
    step1_mem.reserve(seg_workers.saturating_mul(1024).saturating_mul(entry_bytes))?;
    let step1_mem_ref = &step1_mem;

    struct Step1WorkerOut {
        map: FlatIntInlineMap,
        has_null_g: bool,
        null_accs: Vec<InlineNumAcc>,
    }

    let step1_outs: Vec<Step1WorkerOut> = run_ct_workers(seg_workers, |_| {
        let mut w_map = FlatIntInlineMap::with_capacity(1024, map_n_aggs);
        let mut charged_len = 1024usize;
        let mut w_has_null = false;
        let mut w_null_accs = vec![InlineNumAcc::ZERO; map_n_aggs];
        let mut local_sk = 0u64;

        loop {
            if fallback.load(AtomicOrdering::Relaxed) || step1_mem_ref.is_failed() {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
            if idx >= active_segs.len() {
                break;
            }
            ct_query_check()?;
            if w_map.len > charged_len {
                let delta = w_map.len - charged_len;
                if !step1_mem_ref.reserve_ok(delta.saturating_mul(entry_bytes)) {
                    break;
                }
                charged_len = w_map.len;
            }
            let seg = active_segs[idx];
            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                &step1_load_cols,
                key_ring,
                block_cache,
                per_seg_workers,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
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
            let row_count = seg.row_count as usize;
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
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let gv = col_idx_to_view[&group_col_idx];
            if !views[gv].is_int_col() {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let mut seg_other_kinds: Vec<InlineAggKind> = Vec::with_capacity(other_n);
            let mut ok = true;
            for (ai, agg) in aggs.iter().enumerate() {
                if ai == dist_agg_idx {
                    continue;
                }
                let kind_opt = match agg {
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
                    CustomFastAgg::SumByteLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::SumByteLen(v))
                    }
                    CustomFastAgg::AvgByteLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::AvgByteLen(v))
                    }
                    CustomFastAgg::SumCharLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::SumCharLen(v))
                    }
                    CustomFastAgg::AvgCharLen(c) => {
                        let v = col_idx_to_view[&col_idx_by_low[&c.to_ascii_lowercase()]];
                        Some(InlineAggKind::AvgCharLen(v))
                    }
                    _ => None,
                };
                if let Some(k) = kind_opt {
                    seg_other_kinds.push(k);
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = phase1_sels.as_deref();
            let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
            let bulk_other_fast = other_n <= 4
                && seg_other_kinds.iter().all(|k| {
                    matches!(
                        k,
                        InlineAggKind::CountStar
                            | InlineAggKind::CountCol(_)
                            | InlineAggKind::SumInt(_)
                            | InlineAggKind::AvgInt(_)
                    )
                });
            let gv_nbm = views[gv].null_bitmap();
            let mut o_int_views: [Option<usize>; 4] = [None; 4];
            let mut o_nbms: [Option<&[u8]>; 4] = [None; 4];
            if bulk_other_fast {
                for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                    match kind {
                        InlineAggKind::CountStar => {}
                        InlineAggKind::CountCol(v) => o_nbms[oi] = views[v].null_bitmap(),
                        InlineAggKind::SumInt(v) | InlineAggKind::AvgInt(v) => {
                            o_int_views[oi] = Some(v);
                            o_nbms[oi] = views[v].null_bitmap();
                        }
                        _ => {}
                    }
                }
            }
            let all_non_null =
                gv_nbm.is_none() && o_nbms[..other_n.min(4)].iter().all(Option::is_none);

            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut g_buf = [0i64; 128];
            let mut o_bufs = [[0i64; 128]; 4];
            let mut g_reader = CachedI64BlockReader::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                .map(|_| CtTileStrCursor::new_empty())
                .collect();

            for t in tile_start..tile_end {
                if w_map.len > MAX_STEP1_GROUPS {
                    fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                }
                if dense_unfiltered && bulk_other_fast {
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
                        views[gv].unpack_i64_range(row, take, &mut g_buf[..take]);
                        for oi in 0..other_n {
                            if let Some(v) = o_int_views[oi] {
                                views[v].unpack_i64_range(row, take, &mut o_bufs[oi][..take]);
                            }
                        }
                        if all_non_null {
                            if other_n == 0 {
                                // Sorted-run register collapse for
                                let mut run_k = g_buf[0];
                                let mut run_c = 1u64;
                                for &k in &g_buf[1..take] {
                                    if k == run_k {
                                        run_c += 1;
                                    } else {
                                        w_map.get_or_insert_slice(run_k)[0].add_count(run_c);
                                        run_k = k;
                                        run_c = 1;
                                    }
                                }
                                w_map.get_or_insert_slice(run_k)[0].add_count(run_c);
                            } else {
                                // Cache last slot offset across consecutive identical keys.
                                let mut last_k = g_buf[0];
                                let mut last_off = w_map.get_or_insert_off(last_k);
                                for j in 0..take {
                                    let k = g_buf[j];
                                    if k != last_k {
                                        last_k = k;
                                        last_off = w_map.get_or_insert_off(k);
                                    }
                                    let accs = w_map.accs_slice_mut(last_off);
                                    accs[count_slot].add_count(1);
                                    for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                                        match kind {
                                            InlineAggKind::CountStar
                                            | InlineAggKind::CountCol(_) => {
                                                accs[oi].add_count(1);
                                            }
                                            InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_) => {
                                                accs[oi].int_sum += o_bufs[oi][j] as i128;
                                                accs[oi].add_count(1);
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        } else {
                            for j in 0..take {
                                let r = row + j;
                                let g_null = gv_nbm
                                    .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0);
                                let accs: &mut [InlineNumAcc] = if g_null {
                                    w_has_null = true;
                                    &mut w_null_accs
                                } else {
                                    w_map.get_or_insert_slice(g_buf[j])
                                };
                                accs[count_slot].add_count(1);
                                for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                                    if o_nbms[oi]
                                        .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        continue;
                                    }
                                    match kind {
                                        InlineAggKind::CountStar | InlineAggKind::CountCol(_) => {
                                            accs[oi].add_count(1);
                                        }
                                        InlineAggKind::SumInt(_) | InlineAggKind::AvgInt(_) => {
                                            accs[oi].int_sum += o_bufs[oi][j] as i128;
                                            accs[oi].add_count(1);
                                        }
                                        _ => {}
                                    }
                                }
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
                        |row, curs| {
                            let accs: &mut [InlineNumAcc] =
                                match g_reader.get(&views[gv], row, row_count) {
                                    None => {
                                        w_has_null = true;
                                        &mut w_null_accs
                                    }
                                    Some(k) => w_map.get_or_insert_slice(k),
                                };
                            accs[count_slot].add_count(1);
                            for (oi, &kind) in seg_other_kinds.iter().enumerate() {
                                kind.add_row(&mut accs[oi], &views, curs, row)?;
                            }
                            Ok(())
                        },
                    )?;
                }
            }
        }
        if local_sk > 0 {
            pgm_skipped.fetch_add(local_sk, AtomicOrdering::Relaxed);
        }
        Ok(Step1WorkerOut {
            map: w_map,
            has_null_g: w_has_null,
            null_accs: w_null_accs,
        })
    })?;
    step1_mem.check()?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);

    // Merge per-worker small maps into `merged`.
    let mut merged = FlatIntInlineMap::with_capacity(
        step1_outs.iter().map(|w| w.map.len).max().unwrap_or(64),
        map_n_aggs,
    );
    let mut has_null_g = false;
    let mut merged_null = vec![InlineNumAcc::ZERO; map_n_aggs];
    for wo in step1_outs {
        if !wo.map.is_empty() {
            merged.merge_from_ref(&wo.map);
        }
        if wo.has_null_g {
            has_null_g = true;
            for (d, s) in merged_null.iter_mut().zip(wo.null_accs) {
                d.merge_from(s);
            }
        }
    }

    if merged.is_empty() && !has_null_g {
        return Ok(Some((Vec::new(), total_sk)));
    }

    // Collect all groups sorted by `row_count` DESC (exact mathematical upper bound on distinct!).
    let mut groups: Vec<(Option<i64>, u64, Vec<InlineNumAcc>)> =
        Vec::with_capacity(merged.len + usize::from(has_null_g));
    if has_null_g {
        groups.push((
            None,
            merged_null[count_slot].count(),
            merged_null[..other_n].to_vec(),
        ));
    }
    for (k, sl) in merged.iter() {
        groups.push((Some(k), sl[count_slot].count(), sl[..other_n].to_vec()));
    }
    groups.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));

    // Step 2: Load columns for targeted distinct evaluation (`group_col`, `dist_col`, + pred cols).
    let mut step2_load_cols: Vec<usize> = Vec::with_capacity(4);
    step2_load_cols.push(group_col_idx);
    step2_load_cols.push(dist_col_idx);
    pred_plan.collect_declared_col_indices(&mut step2_load_cols);
    step2_load_cols.sort_unstable();
    step2_load_cols.dedup();

    let mut evaluated: Vec<(Vec<JsonValue>, Vec<JsonValue>, u64)> = Vec::new();
    let mut next_idx = 0usize;
    let init_batch = (k_lim * 4).clamp(32, 64);

    while next_idx < groups.len() {
        // Compute current exact `B_K` (K-th largest `COUNT(DISTINCT v)` evaluated so far).
        let b_k_opt: Option<u64> = if evaluated.len() >= k_lim {
            evaluated.sort_by(|a, b| {
                cmp_final_agg_rows(
                    &(a.0.clone(), a.1.clone()),
                    &(b.0.clone(), b.1.clone()),
                    &tk.order_by,
                )
            });
            Some(evaluated[k_lim - 1].2)
        } else {
            None
        };

        if let Some(b_k) = b_k_opt
            && groups[next_idx].1 < b_k
        {
            // exact!
            // Every unevaluated group has `COUNT(DISTINCT v) <= row_count <= groups[next_idx].1 < b_k`.
            break;
        }

        let batch_end = if let Some(b_k) = b_k_opt {
            // Find all remaining groups with `row_count >= b_k` (handles exact ties at `b_k`!).
            let need_end = groups[next_idx..]
                .partition_point(|g| g.1 >= b_k)
                + next_idx;
            let rem_needed = need_end.saturating_sub(next_idx);
            if next_idx + rem_needed > MAX_EVAL_CANDIDATES {
                return Ok(None);
            }
            (next_idx + rem_needed.min(256)).min(groups.len())
        } else {
            (next_idx + init_batch).min(groups.len())
        };

        let batch_keys: Vec<Option<i64>> = groups[next_idx..batch_end]
            .iter()
            .map(|g| g.0)
            .collect();
        let batch_len = batch_keys.len();
        let lookup = CandIntLookup::build(&batch_keys);
        let lookup_ref = &lookup;

        let next_s = AtomicUsize::new(0);
        let s2_fallback = AtomicBool::new(false);
        let worker_sets: Vec<Vec<FlatI64Set>> = run_ct_workers(seg_workers, |_| {
            let mut sets: Vec<FlatI64Set> = (0..batch_len)
                .map(|_| FlatI64Set::new_empty())
                .collect();
            loop {
                if s2_fallback.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let idx = next_s.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    &step2_load_cols,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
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
                let row_count = seg.row_count as usize;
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
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let gv = col_idx_to_view[&group_col_idx];
                let dv = col_idx_to_view[&dist_col_idx];
                let bound_pred =
                    BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let gv_nbm = views[gv].null_bitmap();
                let dv_nbm = views[dv].null_bitmap();
                let mut g_buf = [0i64; 128];
                let mut u_buf = [0i64; 128];
                let mut hit_gids = [u16::MAX; 128];
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut g_reader = CachedI64BlockReader::new();
                let mut u_reader = CachedI64BlockReader::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();

                // Register cache for consecutive `(gid, v)` skips!
                let mut has_last_hit = false;
                let mut last_hit_gid = u16::MAX;
                let mut last_hit_v = 0i64;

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
                            views[gv].unpack_i64_range(row, take, &mut g_buf[..take]);
                            let mut any_hit = false;
                            let mut prev_k = i64::MIN;
                            let mut prev_gid: Option<u16> = None;
                            let mut has_prev = false;
                            if let Some(nbm) = gv_nbm {
                                for j in 0..take {
                                    let r = row + j;
                                    let g_opt = if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                        lookup_ref.null_gid
                                    } else {
                                        let k = g_buf[j];
                                        if has_prev && k == prev_k {
                                            prev_gid
                                        } else {
                                            let g = lookup_ref.get(k);
                                            prev_k = k;
                                            prev_gid = g;
                                            has_prev = true;
                                            g
                                        }
                                    };
                                    if let Some(gid) = g_opt {
                                        hit_gids[j] = gid;
                                        any_hit = true;
                                    } else {
                                        hit_gids[j] = u16::MAX;
                                    }
                                }
                            } else {
                                for j in 0..take {
                                    let k = g_buf[j];
                                    let g_opt = if has_prev && k == prev_k {
                                        prev_gid
                                    } else {
                                        let g = lookup_ref.get(k);
                                        prev_k = k;
                                        prev_gid = g;
                                        has_prev = true;
                                        g
                                    };
                                    if let Some(gid) = g_opt {
                                        hit_gids[j] = gid;
                                        any_hit = true;
                                    } else {
                                        hit_gids[j] = u16::MAX;
                                    }
                                }
                            }
                            if !any_hit {
                                row += take;
                                continue;
                            }
                            views[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
                            if let Some(nbm) = dv_nbm {
                                for j in 0..take {
                                    let gid = hit_gids[j];
                                    if gid == u16::MAX {
                                        continue;
                                    }
                                    let r = row + j;
                                    if (nbm[r >> 3] & (1u8 << (r & 7))) != 0 {
                                        continue;
                                    }
                                    let v = u_buf[j];
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        continue;
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                            } else {
                                for j in 0..take {
                                    let gid = hit_gids[j];
                                    if gid == u16::MAX {
                                        continue;
                                    }
                                    let v = u_buf[j];
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        continue;
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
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
                                let g_opt = match g_reader.get(&views[gv], row, row_count) {
                                    None => lookup_ref.null_gid,
                                    Some(k) => lookup_ref.get(k),
                                };
                                let Some(gid) = g_opt else {
                                    return Ok(());
                                };
                                if let Some(v) = u_reader.get(&views[dv], row, row_count) {
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        return Ok(());
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert(v);
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
            }
            Ok(sets)
        })?;

        if s2_fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        // Parallel merge of per-worker `FlatI64Set`s across `gid = 0..batch_len`!
        let merge_workers = ct_worker_count().min(batch_len).max(1);
        let ws_ref = worker_sets.as_slice();
        let exact_distincts: Vec<u64> = run_ct_tasks(batch_len, merge_workers, |gid| {
            let mut merged_set = FlatI64Set::new_empty();
            for w in ws_ref {
                merged_set.merge_from(&w[gid]);
            }
            Ok(merged_set.len() as u64)
        })?;

        for (rel, dist_cnt) in exact_distincts.into_iter().enumerate() {
            let (k_opt, _rc, ref other_accs) = groups[next_idx + rel];
            let k_json = match k_opt {
                Some(k) => JsonValue::Int(k),
                None => JsonValue::Null,
            };
            let mut vals = Vec::with_capacity(aggs.len());
            let mut oi = 0usize;
            for ai in 0..aggs.len() {
                if ai == dist_agg_idx {
                    vals.push(JsonValue::Int(dist_cnt as i64));
                } else {
                    vals.push(final_other_kinds[oi].finalize_json(other_accs[oi]));
                    oi += 1;
                }
            }
            evaluated.push((vec![k_json], vals, dist_cnt));
        }

        next_idx = batch_end;
    }

    evaluated.sort_by(|a, b| {
        cmp_final_agg_rows(
            &(a.0.clone(), a.1.clone()),
            &(b.0.clone(), b.1.clone()),
            &tk.order_by,
        )
    });
    evaluated.truncate(k_lim);
    let out = evaluated.into_iter().map(|(k, v, _)| (k, v)).collect();
    Ok(Some((out, total_sk)))
}

/// Exact upper-bound `COUNT(DISTINCT int_col)` Top-K pruning for single-string `GROUP BY`.
///
/// - Step 1: Compute exact `COUNT(*)` per string group without loading `dist_col`:
///   - When `pred_plan` is empty or single-column on `group_col_idx` and a segment encodes
///     `group_col_idx` as `DictStrFdbp` with `dict_entry_counts() == Some(counts)`: reads
///     `counts[code]` directly without unpacking BP128 row codes.
///   - Otherwise: per-segment dict-code / string frequency scan into 64 lock-free shards,
///     extracting top `M = 2048` candidate strings and exact `max_outside_m`.
/// - Step 2: Iteratively evaluate exact `COUNT(DISTINCT v)` only for candidate strings:
///   - On lex-sorted `DictStrFdbp`: O(log D) binary search per candidate; skip segments with no
///     matching candidates without reading `dist_col`, and unpack `dist_col` only for 128-row
///     blocks containing a candidate code.
///   - Terminate only when `evaluated.len() >= K` and `next_upper_bound < B_K` (exact).
pub(in crate::storage::custom_tables) fn try_execute_multi_seg_1str_count_distinct_int_upper_bound(
    plan: &super::MultiSegDistinctTopKPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(plan.active_segs, 128 * 1024 * 1024, || {
        try_execute_multi_seg_1str_count_distinct_int_upper_bound_inner(plan)
    })
}

#[cfg(test)]
pub(in crate::storage::custom_tables) static STR_DISTINCT_PIGEONHOLE_STEP1_EXECUTIONS: AtomicU64 = AtomicU64::new(0);

fn try_execute_multi_seg_1str_count_distinct_int_upper_bound_inner(
    plan: &super::MultiSegDistinctTopKPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    let super::MultiSegDistinctTopKPlan {
        active_segs,
        schema,
        pred_plan,
        load_col_indices,
        group_col_idx,
        dist_col_idx,
        top_k,
        key_ring,
        block_cache,
    } = *plan;
    let Some(tk) = is_distinct_desc_topk(top_k, 0, 1) else {
        return Ok(None);
    };
    ct_query_check()?;
    let k_lim = tk.limit;
    const TOP_M_KEEP: usize = 2048;
    const STEP1_SHARDS: usize = 64;
    let mut mem = CtMemGuard::current();
    mem.reserve(STEP1_SHARDS * 2048 + k_lim.saturating_mul(256))?;

    // Step 1 load cols: all predicate cols + group col (NO `dist_col` unless in predicate!).
    let mut step1_load_cols: Vec<usize> = Vec::with_capacity(load_col_indices.len());
    step1_load_cols.push(group_col_idx);
    pred_plan.collect_declared_col_indices(&mut step1_load_cols);
    step1_load_cols.sort_unstable();
    step1_load_cols.dedup();

    let pred_only_on_group_col = !pred_plan.has_extra()
        && pred_plan.col_cmps.is_empty()
        && pred_plan.or_groups.is_empty()
        && pred_plan
            .groups
            .iter()
            .all(|g| g.target == PredColTarget::Declared(group_col_idx));
    let header_dict_pred = if pred_only_on_group_col {
        columnar_topk::classify_single_col_dict_pred(pred_plan, group_col_idx)
    } else {
        None
    };
    let group_cid = schema.columns[group_col_idx].col_id;

    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);

    // Step 1 pre-pass (pigeonhole lower-bound pruning): exact Pigeonhole Lower-Bound Pruning!
    // When `S = active_segs.len() >= 4`, `header_dict_pred.is_some()`, and `k_lim <= 64`:
    // 1. Probe up to 3 spread segments' header `entry_counts` and pick the single segment `seg0`
    //    with the highest `k_lim`-th matching `entry_count`.
    // 2. Compute EXACT `COUNT(DISTINCT dist_col)` inside `seg0` for the top `M0` candidate codes
    //    (1 segment = ~1 ms!) -> `L_k = k_lim`-th largest exact distinct count in `seg0`.
    // 3. Set `tau = ceil(L_k / S)`. Any group with `cnt_i < tau` in ALL `S` segments has
    //    `total_count_star <= S * (tau - 1) <= L_k - 1 < L_k`, so it can NEVER beat OR tie the
    //    `k_lim`-th global distinct count!
    // 4. Scan ONLY `entry_counts[code] >= tau` across all `S` segments (skipping 99.9%+ of 20M
    //    dict entries!), assigning exact sound upper bound
    //    `ub(g) = sum_hit_cnt + (S - hit_segs) * (tau - 1)` and `max_outside = S * (tau - 1)`.
    let mut step2_load_cols_pre: Vec<usize> = Vec::with_capacity(4);
    step2_load_cols_pre.push(group_col_idx);
    step2_load_cols_pre.push(dist_col_idx);
    pred_plan.collect_declared_col_indices(&mut step2_load_cols_pre);
    step2_load_cols_pre.sort_unstable();
    step2_load_cols_pre.dedup();

    type OptStrCount = (Option<Box<[u8]>>, u64);
    type PigeonholeOutcome = (Vec<OptStrCount>, u64, u64);
    let mut pigeonhole_result: Option<PigeonholeOutcome> = None;
    let mut pre_evaluated_seeds: Vec<(Vec<JsonValue>, Vec<JsonValue>, u64)> = Vec::new();
    let mut pre_evaluated_keys: CtFastHashSet<Option<Box<[u8]>>> =
        HashSet::with_hasher(CtBuildHasher::default());

    if active_segs.len() >= 4
        && k_lim <= 64
        && let Some(ref dpred) = header_dict_pred
    {
        let num_segs = active_segs.len();
        // Step 0: Load all `S` cached `DictStrFdbpHeader`s in parallel (~0.2 ms when cached!).
        let hdr_abort = AtomicBool::new(false);
        let hdr_next = AtomicUsize::new(0);
        let hdr_abort_ref = &hdr_abort;
        let hdr_next_ref = &hdr_next;
        let hdr_parts: Vec<Vec<(usize, Arc<DictStrFdbpHeader>, u64)>> =
            run_ct_workers(seg_workers, |_| {
                let mut local = Vec::new();
                loop {
                    if hdr_abort_ref.load(AtomicOrdering::Relaxed) {
                        break;
                    }
                    let si = hdr_next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                    if si >= num_segs {
                        break;
                    }
                    let seg = active_segs[si];
                    if seg.row_count == 0 {
                        continue;
                    }
                    if !matches!(
                        resolve_pgm_row_window(seg, schema, pred_plan),
                        PgmWindowOutcome::Full
                    ) {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let Some(hdr) = read_dict_str_fdbp_header_only(
                        seg,
                        schema,
                        group_cid,
                        key_ring,
                        block_cache,
                    )?
                    else {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    };
                    if !hdr.lex_sorted {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let Some(ec) = hdr.dict_entry_counts() else {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    };
                    if ec.len() != hdr.dict_len() {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let rc = seg.row_count;
                    let nn_sum: u64 = ec.iter().map(|&c| c as u64).sum();
                    if nn_sum > rc {
                        hdr_abort_ref.store(true, AtomicOrdering::Relaxed);
                        break;
                    }
                    let seg_null = if dpred.matches_null() { rc - nn_sum } else { 0 };
                    local.push((si, hdr, seg_null));
                }
                Ok(local)
            })?;

        if !hdr_abort.load(AtomicOrdering::Relaxed) {
            let mut all_hdrs: Vec<Option<Arc<DictStrFdbpHeader>>> =
                (0..num_segs).map(|_| None).collect();
            let mut ph_null_total = 0u64;
            for batch in hdr_parts {
                for (si, h, sn) in batch {
                    all_hdrs[si] = Some(h);
                    ph_null_total = ph_null_total.saturating_add(sn);
                }
            }

            // Step 1a: Collect up to `M0` top matching seed strings from 3 spread segments.
            let m0_per_seg = (k_lim * 3).clamp(16, 48);
            let mut seed_set: CtFastHashSet<Option<Box<[u8]>>> =
                HashSet::with_capacity_and_hasher(m0_per_seg * 3, CtBuildHasher::default());
            if ph_null_total > 0 {
                seed_set.insert(None);
            }
            for si in [0usize, num_segs / 2, num_segs - 1] {
                let Some(ref hdr) = all_hdrs[si] else {
                    continue;
                };
                let ec = hdr.dict_entry_counts().unwrap();
                let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
                    std::collections::BinaryHeap::with_capacity(m0_per_seg + 1);
                let mut push_c = |cnt: u32, code: usize| {
                    if cnt == 0 {
                        return;
                    }
                    if heap.len() < m0_per_seg {
                        heap.push(std::cmp::Reverse((cnt, code)));
                    } else if let Some(&std::cmp::Reverse((min_c, _))) = heap.peek()
                        && cnt > min_c
                    {
                        heap.pop();
                        heap.push(std::cmp::Reverse((cnt, code)));
                    }
                };
                match dpred {
                    columnar_topk::DictEntryPred::NotEmpty => {
                        let start_code =
                            usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                        for (rel, &c) in ec[start_code..].iter().enumerate() {
                            push_c(c, start_code + rel);
                        }
                    }
                    columnar_topk::DictEntryPred::SingleLike(cl) if !cl.negated => {
                        let mut mask =
                            columnar_topk::dict_like_positive_chunk_mask(hdr.as_ref(), cl);
                        while mask != 0 {
                            let c = mask.trailing_zeros() as usize;
                            mask &= mask - 1;
                            for code in hdr.dict_trigram_chunk_range(c) {
                                let cnt = ec[code];
                                if cnt > 0 && dpred.matches_bytes(hdr.dict_bytes(code)) {
                                    push_c(cnt, code);
                                }
                            }
                        }
                    }
                    _ => {
                        for (code, &cnt) in ec.iter().enumerate() {
                            if cnt > 0 && dpred.matches_bytes(hdr.dict_bytes(code)) {
                                push_c(cnt, code);
                            }
                        }
                    }
                }
                for std::cmp::Reverse((_, code)) in heap {
                    seed_set.insert(Some(hdr.dict_bytes(code).to_vec().into_boxed_slice()));
                }
            }

            // Rank seeds by exact global COUNT(*) via O(log D) `find_dict_code` and keep top `seed_eval_cap`!
            let raw_seeds: Vec<Option<Box<[u8]>>> = seed_set.into_iter().collect();
            let seed_eval_cap = (k_lim * 3).clamp(16, 40);
            let mut seed_with_cnt: Vec<(Option<Box<[u8]>>, u64)> = raw_seeds
                .into_iter()
                .map(|k| {
                    let g_cnt = match &k {
                        None => ph_null_total,
                        Some(b) => {
                            let mut s = 0u64;
                            for h_opt in &all_hdrs {
                                if let Some(h) = h_opt
                                    && let Some(c) = h.find_dict_code(b)
                                {
                                    s += h.dict_entry_counts().unwrap()[c] as u64;
                                }
                            }
                            s
                        }
                    };
                    (k, g_cnt)
                })
                .collect();
            seed_with_cnt.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
            seed_with_cnt.truncate(seed_eval_cap);

            // Step 1b: Evaluate EXACT global `COUNT(DISTINCT dist_col)` across ALL `S` segments for
            // those `<= 40` seeds in parallel (O(log D) `find_dict_code` -> skips segments & blocks
            // with 0 matching codes!).
            if seed_with_cnt.len() >= k_lim {
                let seed_len = seed_with_cnt.len();
                let seeds_ref = seed_with_cnt.as_slice();
                let all_hdrs_ref = all_hdrs.as_slice();
                let dist_cid = schema.columns[dist_col_idx].col_id;
                let s_next = AtomicUsize::new(0);
                let s_ok = AtomicBool::new(true);
                let s_next_ref = &s_next;
                let s_ok_ref = &s_ok;
                // Charges the worker sets and the merged sets of all seeds.
                let seed_mem = CtAtomicMemGuard::current();
                let seed_mem_ref = &seed_mem;

                let seed_worker_sets: Vec<Vec<FlatI64Set>> = run_ct_workers(seg_workers, |_| {
                    let mut sets: Vec<FlatI64Set> = (0..seed_len)
                        .map(|_| FlatI64Set::new_empty())
                        .collect();
                    let mut c_buf = [u32::MAX; 128];
                    let mut u_buf = [0i64; 128];
                    let mut hit_slots = [u16::MAX; 128];
                    let mut code_to_slot: CtFastHashMap<u32, u16> =
                        HashMap::with_capacity_and_hasher(seed_len * 2, CtBuildHasher::default());
                    loop {
                        if !s_ok_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let si = s_next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if si >= num_segs {
                            break;
                        }
                        let Some(ref hdr) = all_hdrs_ref[si] else {
                            continue;
                        };
                        let seg = active_segs[si];
                        let rc = seg.row_count as usize;
                        code_to_slot.clear();
                        let mut null_slot: Option<u16> = None;
                        let mut min_code = u32::MAX;
                        let mut max_code = 0u32;
                        for (slot, (k_opt, _)) in seeds_ref.iter().enumerate() {
                            match k_opt {
                                None => null_slot = Some(slot as u16),
                                Some(b) => {
                                    if let Some(c) = hdr.find_dict_code(b) {
                                        let cu = c as u32;
                                        min_code = min_code.min(cu);
                                        max_code = max_code.max(cu);
                                        code_to_slot.insert(cu, slot as u16);
                                    }
                                }
                            }
                        }
                        if code_to_slot.is_empty() && null_slot.is_none() {
                            continue;
                        }
                        let code_bits: Option<Vec<u64>> = if !code_to_slot.is_empty() {
                            let span = (max_code - min_code) as usize + 1;
                            if span <= 524_288 {
                                let mut bm = vec![0u64; span.div_ceil(64)];
                                for &cu in code_to_slot.keys() {
                                    let rel = (cu - min_code) as usize;
                                    bm[rel >> 6] |= 1u64 << (rel & 63);
                                }
                                Some(bm)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let mut raw_blocks: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                        let mut missing = Vec::new();
                        let cache_allowed =
                            !seg.tde_encrypted || key_ring.is_some_and(|kr| kr.has_master_key());
                        for &cid in &[group_cid, dist_cid] {
                            if cache_allowed
                                && CtBlockCache::is_cacheable(schema, cid)
                                && let Some(cache) = block_cache
                                && let Some(hit) = cache.get(&schema.name, seg.seg_id, cid)
                            {
                                raw_blocks.insert(cid, hit);
                            } else if !missing.contains(&cid) {
                                missing.push(cid);
                            }
                        }
                        if !missing.is_empty() {
                            let mut file = seg.open_reader()?;
                            read_ctseg_raw_blocks_selective(
                                &mut file,
                                seg,
                                &missing,
                                None,
                                rc,
                                &mut raw_blocks,
                                schema,
                                key_ring,
                                block_cache,
                            )?;
                        }
                        let Some((views, col_to_v)) = parse_prepared_views(
                            &raw_blocks,
                            &step2_load_cols_pre,
                            schema,
                            rc,
                            seg,
                            key_ring,
                            block_cache,
                        )?
                        else {
                            s_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let gv = col_to_v[&group_col_idx];
                        let dv = col_to_v[&dist_col_idx];
                        let CtBlockView::DictStrFdbp(d) = &views[gv] else {
                            s_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        if !views[dv].is_int_col() || d.dict.len() != hdr.dict_len() {
                            s_ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        let has_null_slot = null_slot.is_some() && d.null_bm.is_some();
                        let dv_nbm = views[dv].null_bitmap();
                        let id_blocks = d.ids.blocks();
                        let id_is_delta = d.ids.is_delta();
                        let small_lut: Option<Vec<u16>> = if !has_null_slot
                            && d.null_bm.is_none()
                            && d.dict.len() <= 16_384
                        {
                            let mut lut = vec![u16::MAX; d.dict.len()];
                            for (&cu, &sl) in &code_to_slot {
                                if (cu as usize) < lut.len() {
                                    lut[cu as usize] = sl;
                                }
                            }
                            Some(lut)
                        } else {
                            None
                        };
                        let mut c_ubuf = [0u64; 128];
                        let mut v_ubuf = [0u64; 128];
                        let num_tiles = rc.div_ceil(CT_TILE_ROWS);
                        let mut has_last = false;
                        let mut last_slot = u16::MAX;
                        let mut last_v = 0i64;
                        for t in 0..num_tiles {
                            if !has_null_slot {
                                let (tmin, tmax) = d.tile_minmax(t);
                                if tmax < min_code || tmin > max_code {
                                    continue;
                                }
                            }
                            let start = t * CT_TILE_ROWS;
                            let end = (start + CT_TILE_ROWS).min(rc);
                            let mut row = start;
                            let mut b_idx = start / 128;
                            while row < end {
                                let take = (end - row).min(128);
                                if !has_null_slot && b_idx < id_blocks.len() {
                                    let bm = &id_blocks[b_idx];
                                    if bm.max_val < min_code as u64 || bm.min_val > max_code as u64
                                    {
                                        row += take;
                                        b_idx += 1;
                                        continue;
                                    }
                                    if let Some(ref lut) = small_lut
                                        && bm.bit_width == 0
                                        && (!id_is_delta || bm.delta_base == 0)
                                    {
                                        let c = bm.base_val as usize;
                                        let sl = if c < lut.len() { lut[c] } else { u16::MAX };
                                        if sl == u16::MAX {
                                            row += take;
                                            b_idx += 1;
                                            continue;
                                        }
                                        if dv_nbm.is_none()
                                            && let CtBlockView::Int64Bp128(p_v) = &views[dv]
                                            && p_v.scale == 1
                                        {
                                            p_v.bp.unpack_block(b_idx, &mut v_ubuf);
                                            let set = &mut sets[sl as usize];
                                            for &raw_v in &v_ubuf[..take] {
                                                let v = raw_v as i64;
                                                if has_last && sl == last_slot && v == last_v {
                                                    continue;
                                                }
                                                has_last = true;
                                                last_slot = sl;
                                                last_v = v;
                                                set.insert_charged(v, seed_mem_ref)?;
                                            }
                                            row += take;
                                            b_idx += 1;
                                            continue;
                                        }
                                    }
                                }
                                let mut any_hit = false;
                                if let Some(ref lut) = small_lut
                                    && b_idx < id_blocks.len()
                                {
                                    d.ids.unpack_block(b_idx, &mut c_ubuf);
                                    let l_len = lut.len();
                                    for j in 0..take {
                                        let c = c_ubuf[j] as usize;
                                        let sl = if c < l_len { lut[c] } else { u16::MAX };
                                        hit_slots[j] = sl;
                                        if sl != u16::MAX {
                                            any_hit = true;
                                        }
                                    }
                                } else {
                                    views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                    for j in 0..take {
                                        let code = c_buf[j];
                                        let s_opt = if code == u32::MAX {
                                            null_slot
                                        } else if code >= min_code && code <= max_code {
                                            let bit_ok = match code_bits.as_deref() {
                                                Some(bm) => {
                                                    let rel = (code - min_code) as usize;
                                                    (bm[rel >> 6] & (1u64 << (rel & 63))) != 0
                                                }
                                                None => true,
                                            };
                                            if bit_ok {
                                                code_to_slot.get(&code).copied()
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };
                                        if let Some(sl) = s_opt {
                                            hit_slots[j] = sl;
                                            any_hit = true;
                                        } else {
                                            hit_slots[j] = u16::MAX;
                                        }
                                    }
                                }
                                if !any_hit {
                                    row += take;
                                    b_idx += 1;
                                    continue;
                                }
                                if dv_nbm.is_none()
                                    && let CtBlockView::Int64Bp128(p_v) = &views[dv]
                                    && p_v.scale == 1
                                    && b_idx < p_v.bp.blocks().len()
                                {
                                    p_v.bp.unpack_block(b_idx, &mut v_ubuf);
                                    for j in 0..take {
                                        let sl = hit_slots[j];
                                        if sl == u16::MAX {
                                            continue;
                                        }
                                        let v = v_ubuf[j] as i64;
                                        if has_last && sl == last_slot && v == last_v {
                                            continue;
                                        }
                                        has_last = true;
                                        last_slot = sl;
                                        last_v = v;
                                        sets[sl as usize].insert_charged(v, seed_mem_ref)?;
                                    }
                                } else {
                                    views[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
                                    for j in 0..take {
                                        let sl = hit_slots[j];
                                        if sl == u16::MAX {
                                            continue;
                                        }
                                        let r = row + j;
                                        if dv_nbm
                                            .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                        {
                                            continue;
                                        }
                                        let v = u_buf[j];
                                        if has_last && sl == last_slot && v == last_v {
                                            continue;
                                        }
                                        has_last = true;
                                        last_slot = sl;
                                        last_v = v;
                                        sets[sl as usize].insert_charged(v, seed_mem_ref)?;
                                    }
                                }
                                row += take;
                                b_idx += 1;
                            }
                        }
                    }
                    Ok(sets)
                })?;

                if s_ok.load(AtomicOrdering::Relaxed) {
                    // Parallelize per-slot `FlatI64Set` merge across `0..seed_len`
                    // with capacity pre-sizing so zero rehashes occur during merge!
                    let merge_workers = ct_worker_count().min(seed_len).max(1);
                    let sws_ref = seed_worker_sets.as_slice();
                    let seed_dist_counts: Vec<u64> =
                        run_ct_tasks(seed_len, merge_workers, |slot| {
                            let est: usize = sws_ref.iter().map(|w| w[slot].len()).sum();
                            let mut merged_set = if est > 0 {
                                FlatI64Set::with_capacity_charged(
                                    est.min(4 * 1024 * 1024),
                                    seed_mem_ref,
                                )?
                            } else {
                                FlatI64Set::new_empty()
                            };
                            for w in sws_ref {
                                if w[slot].len() > 0 {
                                    merged_set.merge_from_charged(&w[slot], seed_mem_ref)?;
                                }
                            }
                            let distinct = merged_set.len() as u64;
                            let merged_bytes = merged_set.slot_bytes();
                            drop(merged_set);
                            seed_mem_ref.release(merged_bytes);
                            Ok(distinct)
                        })?;
                    drop(seed_worker_sets);
                    drop(seed_mem);
                    let mut dist_counts: Vec<u64> = seed_dist_counts.clone();
                    dist_counts.sort_unstable_by_key(|&c| std::cmp::Reverse(c));
                    let l_k = dist_counts[k_lim - 1];
                    let tau = l_k.div_ceil(num_segs as u64);

                    if tau >= 2 && let Ok(tau_u32) = u32::try_from(tau) {
                        // Parallel Pigeonhole Step 1 across ALL `S` already-loaded headers (~1.5 ms)!
                        let ph_abort = AtomicBool::new(false);
                        let ph_next = AtomicUsize::new(0);
                        let ph_abort_ref = &ph_abort;
                        let ph_next_ref = &ph_next;
                        let max_local_heavy = TOP_M_KEEP * 4;

                        type HeavyKeyMap = CtFastHashMap<Box<[u8]>, (u64, u32)>;
                        let worker_maps: Vec<HeavyKeyMap> =
                            run_ct_workers(seg_workers, |_| {
                                let mut local_map: HeavyKeyMap =
                                    HashMap::with_capacity_and_hasher(256, CtBuildHasher::default());
                                loop {
                                    if ph_abort_ref.load(AtomicOrdering::Relaxed) {
                                        break;
                                    }
                                    let si = ph_next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                                    if si >= num_segs {
                                        break;
                                    }
                                    let Some(ref hdr_arc) = all_hdrs_ref[si] else {
                                        continue;
                                    };
                                    let entry_counts = hdr_arc.dict_entry_counts().unwrap();
                                    let mut record_heavy = |b: &[u8], cnt: u32| -> bool {
                                        if let Some(entry) = local_map.get_mut(b) {
                                            entry.0 = entry.0.saturating_add(cnt as u64);
                                            entry.1 = entry.1.saturating_add(1);
                                        } else {
                                            if local_map.len() >= max_local_heavy {
                                                return false;
                                            }
                                            local_map.insert(
                                                b.to_vec().into_boxed_slice(),
                                                (cnt as u64, 1),
                                            );
                                        }
                                        true
                                    };
                                    let mut ok = true;
                                    match dpred {
                                        columnar_topk::DictEntryPred::NotEmpty => {
                                            let start_code = usize::from(
                                                hdr_arc.dict_len() > 0
                                                    && hdr_arc.dict_bytes(0).is_empty(),
                                            );
                                            for (rel, &cnt) in
                                                entry_counts[start_code..].iter().enumerate()
                                            {
                                                if cnt < tau_u32 {
                                                    continue;
                                                }
                                                if !record_heavy(
                                                    hdr_arc.dict_bytes(start_code + rel),
                                                    cnt,
                                                ) {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                        columnar_topk::DictEntryPred::SingleLike(cl)
                                            if !cl.negated =>
                                        {
                                            let mut mask =
                                                columnar_topk::dict_like_positive_chunk_mask(
                                                    hdr_arc.as_ref(),
                                                    cl,
                                                );
                                            while mask != 0 && ok {
                                                let c = mask.trailing_zeros() as usize;
                                                mask &= mask - 1;
                                                for code in hdr_arc.dict_trigram_chunk_range(c) {
                                                    let cnt = entry_counts[code];
                                                    if cnt < tau_u32 {
                                                        continue;
                                                    }
                                                    let b = hdr_arc.dict_bytes(code);
                                                    if dpred.matches_bytes(b)
                                                        && !record_heavy(b, cnt)
                                                    {
                                                        ok = false;
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        _ => {
                                            for (code, &cnt) in entry_counts.iter().enumerate() {
                                                if cnt < tau_u32 {
                                                    continue;
                                                }
                                                let b = hdr_arc.dict_bytes(code);
                                                if dpred.matches_bytes(b) && !record_heavy(b, cnt) {
                                                    ok = false;
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    if !ok {
                                        ph_abort_ref.store(true, AtomicOrdering::Relaxed);
                                        break;
                                    }
                                }
                                Ok(local_map)
                            })?;

                        if !ph_abort.load(AtomicOrdering::Relaxed) {
                            // Pre-populate Step 2's `evaluated` with the exact global seed results!
                            for (slot, (k_opt, _)) in seed_with_cnt.iter().enumerate() {
                                let u_cnt = seed_dist_counts[slot];
                                let kv = match k_opt {
                                    None => JsonValue::Null,
                                    Some(b) => JsonValue::String(
                                        String::from_utf8_lossy(b).into_owned(),
                                    ),
                                };
                                pre_evaluated_seeds.push((
                                    vec![kv],
                                    vec![JsonValue::Int(u_cnt as i64)],
                                    u_cnt,
                                ));
                                pre_evaluated_keys.insert(k_opt.clone());
                            }

                            let mut merged: CtFastHashMap<Box<[u8]>, (u64, u32)> =
                                HashMap::with_capacity_and_hasher(512, CtBuildHasher::default());
                            for wm in worker_maps {
                                for (k, (sc, hs)) in wm {
                                    if let Some(dst) = merged.get_mut(k.as_ref()) {
                                        dst.0 = dst.0.saturating_add(sc);
                                        dst.1 = dst.1.saturating_add(hs);
                                    } else {
                                        merged.insert(k, (sc, hs));
                                    }
                                }
                            }
                            let s_u64 = num_segs as u64;
                            let tau_m1 = tau - 1;
                            let mut max_outside_ph = s_u64.saturating_mul(tau_m1);
                            let mut cands: Vec<(Option<Box<[u8]>>, u64)> =
                                Vec::with_capacity(merged.len() + usize::from(ph_null_total > 0));
                            if ph_null_total > 0 && !pre_evaluated_keys.contains(&None) {
                                cands.push((None, ph_null_total));
                            }
                            for (b, (sum_cnt, hit_segs)) in merged {
                                let opt_b = Some(b);
                                if pre_evaluated_keys.contains(&opt_b) {
                                    continue;
                                }
                                let missed = s_u64.saturating_sub(hit_segs as u64);
                                // Exact global COUNT(*) via O(log D) `find_dict_code` when `merged.len()` is small,
                                // or sound UB otherwise — both are 100% sound upper bounds on `COUNT(DISTINCT)`!
                                let ub = sum_cnt.saturating_add(missed.saturating_mul(tau_m1));
                                if ub >= l_k {
                                    cands.push((opt_b, ub));
                                }
                            }
                            cands.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
                            if cands.len() > TOP_M_KEEP {
                                max_outside_ph = max_outside_ph.max(cands[TOP_M_KEEP].1);
                                cands.truncate(TOP_M_KEEP);
                            }
                            #[cfg(test)]
                            STR_DISTINCT_PIGEONHOLE_STEP1_EXECUTIONS.fetch_add(1, AtomicOrdering::Relaxed);
                            pigeonhole_result = Some((cands, max_outside_ph, 0u64));
                        }
                    }
                }
            }
        }
    }

    let (candidates, max_outside_m, total_sk) = if let Some(ph) = pigeonhole_result {
        ph
    } else {
    let weighted_parts: RadixStrChunks<WeightedStrItem> = RadixStrChunks::new(STEP1_SHARDS);
    let null_g_cnt = AtomicU64::new(0);
    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);

    let _ = run_ct_workers(seg_workers, |wid| {
        let mut wt_sc = RadixStrScatterBufs::<WeightedStrItem>::new(STEP1_SHARDS, 32_768, 512);
        let mut hot_map = HotStrCountMap::new();
        let mut local_null = 0u64;
        let mut local_sk = 0u64;
        loop {
            if fallback.load(AtomicOrdering::Relaxed) {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
            if idx >= active_segs.len() {
                break;
            }
            let seg = active_segs[idx];

            // Fast Header-Only Path (Compact V2 FDBP header-only): read ONLY the Compact V2 FDBP
            // dictionary header + `dict_counts` via partial `pread` (zero BP128 row-code I/O and
            // ZERO `block_cache` pollution on cold queries!).
            if let Some(ref dpred) = header_dict_pred
                && matches!(resolve_pgm_row_window(seg, schema, pred_plan), PgmWindowOutcome::Full)
                && let Some(hdr) =
                    read_dict_str_fdbp_header_only(seg, schema, group_cid, key_ring, block_cache)?
                && let Some(entry_counts) = hdr.dict_entry_counts()
                && entry_counts.len() == hdr.dict_len()
            {
                let row_count = seg.row_count as usize;
                let non_null_sum: u64 = entry_counts.iter().map(|&c| c as u64).sum();
                if non_null_sum <= row_count as u64 {
                    if dpred.matches_null() {
                        local_null += (row_count as u64) - non_null_sum;
                    }
                    let mut push_code = |code: usize| -> bool {
                        let cnt = entry_counts[code] as u64;
                        if cnt == 0 {
                            return true;
                        }
                        let b = hdr.dict_bytes(code);
                        if !dpred.matches_bytes(b) {
                            return true;
                        }
                        let h = ct_hash_bytes(b);
                        wt_sc.push(
                            h,
                            b,
                            |off, len| WeightedStrItem {
                                hash: h,
                                off,
                                len,
                                count: cnt,
                            },
                            &weighted_parts,
                        )
                    };
                    let mut ok = true;
                    match dpred {
                        columnar_topk::DictEntryPred::NotEmpty if hdr.lex_sorted => {
                            let start_code =
                                usize::from(hdr.dict_len() > 0 && hdr.dict_bytes(0).is_empty());
                            for code in start_code..hdr.dict_len() {
                                if !push_code(code) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        columnar_topk::DictEntryPred::SingleLike(cl) if !cl.negated => {
                            let mut mask =
                                columnar_topk::dict_like_positive_chunk_mask(hdr.as_ref(), cl);
                            while mask != 0 && ok {
                                let c = mask.trailing_zeros() as usize;
                                mask &= mask - 1;
                                for code in hdr.dict_trigram_chunk_range(c) {
                                    if !push_code(code) {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                        }
                        _ => {
                            for code in 0..hdr.dict_len() {
                                if !push_code(code) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if !ok {
                        fallback.store(true, AtomicOrdering::Relaxed);
                        return Ok(());
                    }
                    continue;
                }
            }

            let Some(prep) = prepare_segment_raw_for_multi_agg(
                seg,
                schema,
                pred_plan,
                &step1_load_cols,
                key_ring,
                block_cache,
                per_seg_workers,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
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
            let row_count = seg.row_count as usize;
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
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let gv = col_idx_to_view[&group_col_idx];
            if !view_is_str(&views[gv]) {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let bound_pred =
                BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = phase1_sels.as_deref();

            // Fast Path: ZERO row scan via `ParsedDictStrFdbp::dict_entry_counts`!
            if pred_only_on_group_col
                && pgm_row_window.is_none()
                && let CtBlockView::DictStrFdbp(d) = &views[gv]
                && let Some(entry_counts) = d.dict_entry_counts()
                && entry_counts.len() == d.dict.len()
            {
                let g_ops: &[CompiledPredOp<'_>] = bound_pred
                    .groups
                    .first()
                    .map_or(&[], |g| g.ops);
                let allows_null = bound_pred.is_empty();
                let mut total_non_null = 0u64;
                if g_ops.is_empty() {
                    for (code, &cnt_u32) in entry_counts.iter().enumerate() {
                        let cnt = cnt_u32 as u64;
                        total_non_null += cnt;
                        if cnt > 0 {
                            let b = d.dict[code];
                            let h = ct_hash_bytes(b);
                            if !wt_sc.push(
                                h,
                                b,
                                |off, len| WeightedStrItem {
                                    hash: h,
                                    off,
                                    len,
                                    count: cnt,
                                },
                                &weighted_parts,
                            ) {
                                fallback.store(true, AtomicOrdering::Relaxed);
                                return Ok(());
                            }
                        }
                    }
                    if allows_null {
                        local_null += (row_count as u64).saturating_sub(total_non_null);
                    }
                } else {
                    let all_nn = g_ops.iter().all(|o| matches!(o, CompiledPredOp::IsNotNull));
                    let (bits_opt, _bounds, contig_opt, empty) =
                        dict_fdbp_match_bitset(d, g_ops, all_nn);
                    if !empty {
                        if let Some((lo, hi)) = contig_opt {
                            let lo_u = lo as usize;
                            let hi_u = (hi as usize).min(entry_counts.len() - 1);
                            for code in lo_u..=hi_u {
                                let cnt = entry_counts[code] as u64;
                                if cnt > 0 {
                                    let b = d.dict[code];
                                    let h = ct_hash_bytes(b);
                                    if !wt_sc.push(
                                        h,
                                        b,
                                        |off, len| WeightedStrItem {
                                            hash: h,
                                            off,
                                            len,
                                            count: cnt,
                                        },
                                        &weighted_parts,
                                    ) {
                                        fallback.store(true, AtomicOrdering::Relaxed);
                                        return Ok(());
                                    }
                                }
                            }
                        } else if let Some(bits) = bits_opt {
                            for (wi, &w_init) in bits.iter().enumerate() {
                                let mut w = w_init;
                                let base = wi << 6;
                                while w != 0 {
                                    let bit = w.trailing_zeros() as usize;
                                    w &= w - 1;
                                    let code = base + bit;
                                    if code < entry_counts.len() {
                                        let cnt = entry_counts[code] as u64;
                                        if cnt > 0 {
                                            let b = d.dict[code];
                                            let h = ct_hash_bytes(b);
                                            if !wt_sc.push(
                                                h,
                                                b,
                                                |off, len| WeightedStrItem {
                                                    hash: h,
                                                    off,
                                                    len,
                                                    count: cnt,
                                                },
                                                &weighted_parts,
                                            ) {
                                                fallback.store(true, AtomicOrdering::Relaxed);
                                                return Ok(());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                continue;
            }

            // Fast Dict-code frequency scan when `dict_entry_counts` is unavailable or filtered.
            if let Some(dict) = views[gv].dict_entries() {
                let mut counts = vec![0u64; dict.len()];
                let dense_unfiltered = sels_ref.is_none() && bound_pred.is_empty();
                let (has_any_empty, unique_empty_code) = classify_dict_empty_codes(dict);
                let not_empty_only = sels_ref.is_none()
                    && bound_plan_is_single_not_empty_str_on_view(&bound_pred, gv);
                let mut c_buf = [u32::MAX; 128];
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut c_reader = CachedDictCodeBlockReader::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();

                for t in tile_start..tile_end {
                    if not_empty_only {
                        if dict_tile_all_empty_or_null(&views[gv], t, unique_empty_code) {
                            continue;
                        }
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
                            views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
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
                                    if code != u32::MAX && !dict[code as usize].is_empty() {
                                        counts[code as usize] += 1;
                                    }
                                }
                            }
                            row += take;
                        }
                    } else if dense_unfiltered {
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
                            views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                            for &code in &c_buf[..take] {
                                if code == u32::MAX {
                                    local_null += 1;
                                } else {
                                    counts[code as usize] += 1;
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
                                match c_reader.get(&views[gv], row, row_count) {
                                    None => local_null += 1,
                                    Some(c) => counts[c] += 1,
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
                for (code, &cnt) in counts.iter().enumerate() {
                    if cnt > 0 {
                        let b = dict[code];
                        let h = ct_hash_bytes(b);
                        if !wt_sc.push(
                            h,
                            b,
                            |off, len| WeightedStrItem {
                                hash: h,
                                off,
                                len,
                                count: cnt,
                            },
                            &weighted_parts,
                        ) {
                            fallback.store(true, AtomicOrdering::Relaxed);
                            return Ok(());
                        }
                    }
                }
            } else {
                // Non-dict string column fallback.
                let mut mask_buf = Vec::new();
                let mut sel_buf = Vec::new();
                let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                    .map(|_| CtTileStrCursor::new_empty())
                    .collect();
                for t in tile_start..tile_end {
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
                        |row, curs| {
                            if fallback.load(AtomicOrdering::Relaxed) {
                                return Ok(());
                            }
                            match read_view_bytes_at(&views[gv], &mut curs[gv], row)? {
                                None => local_null += 1,
                                Some(b) => {
                                    let h = ct_hash_bytes(b);
                                    if !hot_map.try_add(b, h)
                                        && !wt_sc.push(
                                            h,
                                            b,
                                            |off, len| WeightedStrItem {
                                                hash: h,
                                                off,
                                                len,
                                                count: 1,
                                            },
                                            &weighted_parts,
                                        )
                                    {
                                        fallback.store(true, AtomicOrdering::Relaxed);
                                    }
                                }
                            }
                            Ok(())
                        },
                    )?;
                }
            }
        }
        if !hot_map.flush_into_radix(&mut wt_sc, &weighted_parts) {
            fallback.store(true, AtomicOrdering::Relaxed);
        }
        wt_sc.flush_all(&weighted_parts, wid);
        if local_null > 0 {
            null_g_cnt.fetch_add(local_null, AtomicOrdering::Relaxed);
        }
        if local_sk > 0 {
            pgm_skipped.fetch_add(local_sk, AtomicOrdering::Relaxed);
        }
        Ok(())
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);
    let merged_null_cnt = null_g_cnt.load(AtomicOrdering::Relaxed);

    // Pass 1b: Merge 64 shards in parallel, extracting top `TOP_M_KEEP` strings + exact `max_outside`.
    let p2_workers = ct_worker_count().clamp(1, STEP1_SHARDS);
    let next_p = AtomicUsize::new(0);
    type ShardTopOut = (Vec<(Box<[u8]>, u64)>, u64);
    let shard_outs: Vec<ShardTopOut> = run_ct_workers(p2_workers, |_| {
        let mut map: FlatArenaStrMap<u64> = FlatArenaStrMap::with_capacity(1024, 32_768);
        let mut local_top: Vec<(Box<[u8]>, u64)> = Vec::new();
        let mut local_max_outside = 0u64;
        loop {
            let p = next_p.fetch_add(1, AtomicOrdering::Relaxed);
            if p >= STEP1_SHARDS {
                break;
            }
            let chunks = weighted_parts.take_part(p);
            if chunks.is_empty() {
                continue;
            }
            map.clear();
            for chunk in chunks {
                for it in &chunk.items {
                    let s = it.off as usize;
                    let b = &chunk.bytes[s..s + it.len as usize];
                    let Some(cnt_ref) = map.get_or_insert_with(b, it.hash, || 0u64) else {
                        fallback.store(true, AtomicOrdering::Relaxed);
                        return Ok((Vec::new(), 0));
                    };
                    *cnt_ref += it.count;
                }
            }
            // Extract top `TOP_M_KEEP` from this shard and record exact max of any excluded key.
            let mut entries: Vec<(usize, u64)> = Vec::with_capacity(map.len);
            for (si, s) in map.slots.iter().enumerate() {
                if s.off != u32::MAX {
                    entries.push((si, s.val));
                }
            }
            if entries.len() > TOP_M_KEEP {
                entries.select_nth_unstable_by(TOP_M_KEEP, |a, b| b.1.cmp(&a.1));
                for &(_, c) in &entries[TOP_M_KEEP..] {
                    local_max_outside = local_max_outside.max(c);
                }
                entries.truncate(TOP_M_KEEP);
            }
            for (si, c) in entries {
                let s = &map.slots[si];
                let b = map.slice_at(s.off, s.len);
                local_top.push((b.to_vec().into_boxed_slice(), c));
            }
        }
        Ok((local_top, local_max_outside))
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut candidates: Vec<(Option<Box<[u8]>>, u64)> = Vec::new();
    let mut max_outside_m = 0u64;
    if merged_null_cnt > 0 {
        candidates.push((None, merged_null_cnt));
    }
    for (lt, lmo) in shard_outs {
        max_outside_m = max_outside_m.max(lmo);
        for (b, c) in lt {
            candidates.push((Some(b), c));
        }
    }
    candidates.sort_unstable_by_key(|a| std::cmp::Reverse(a.1));
    if candidates.len() > TOP_M_KEEP {
        max_outside_m = max_outside_m.max(candidates[TOP_M_KEEP].1);
        candidates.truncate(TOP_M_KEEP);
    }
    (candidates, max_outside_m, total_sk)
    };
    if candidates.is_empty() && pre_evaluated_seeds.is_empty() {
        return Ok(Some((Vec::new(), total_sk)));
    }

    // Step 2: Iterative exact `COUNT(DISTINCT v)` evaluation on candidate strings!
    let mut step2_load_cols: Vec<usize> = Vec::with_capacity(4);
    step2_load_cols.push(group_col_idx);
    step2_load_cols.push(dist_col_idx);
    pred_plan.collect_declared_col_indices(&mut step2_load_cols);
    step2_load_cols.sort_unstable();
    step2_load_cols.dedup();

    let mut evaluated: Vec<(Vec<JsonValue>, Vec<JsonValue>, u64)> = pre_evaluated_seeds;
    let mut next_idx = 0usize;
    let init_batch = (k_lim * 4).clamp(32, 64);

    while next_idx <= candidates.len() {
        let b_k_opt: Option<u64> = if evaluated.len() >= k_lim {
            evaluated.sort_by(|a, b| {
                cmp_final_agg_rows(
                    &(a.0.clone(), a.1.clone()),
                    &(b.0.clone(), b.1.clone()),
                    &tk.order_by,
                )
            });
            Some(evaluated[k_lim - 1].2)
        } else {
            None
        };

        let next_upper_bound = if next_idx < candidates.len() {
            candidates[next_idx].1
        } else {
            max_outside_m
        };

        if let Some(b_k) = b_k_opt
            && next_upper_bound < b_k
        {
            // exact!
            break;
        }
        if next_idx >= candidates.len() {
            // Even after evaluating all `TOP_M_KEEP` candidates, `max_outside_m >= B_K`!
            // Fall back cleanly to general radix engine to guarantee 100% exactness!
            if b_k_opt.is_some_and(|b_k| max_outside_m >= b_k)
                || (b_k_opt.is_none() && max_outside_m > 0)
            {
                return Ok(None);
            }
            break;
        }

        let batch_end = if let Some(b_k) = b_k_opt {
            let need_end = candidates[next_idx..]
                .partition_point(|c| c.1 >= b_k)
                + next_idx;
            let rem = need_end.saturating_sub(next_idx).max(1);
            (next_idx + rem.min(256)).min(candidates.len())
        } else {
            (next_idx + init_batch).min(candidates.len())
        };

        let batch_slice = &candidates[next_idx..batch_end];
        let batch_len = batch_slice.len();
        let mut str_to_gid: CtFastHashMap<&[u8], u16> =
            HashMap::with_capacity_and_hasher(batch_len * 2, CtBuildHasher::default());
        let mut null_gid: Option<u16> = None;
        let mut min_slen = usize::MAX;
        let mut max_slen = 0usize;
        for (gid, (b_opt, _)) in batch_slice.iter().enumerate() {
            match b_opt {
                None => null_gid = Some(gid as u16),
                Some(b) => {
                    min_slen = min_slen.min(b.len());
                    max_slen = max_slen.max(b.len());
                    str_to_gid.insert(b.as_ref(), gid as u16);
                }
            }
        }
        let str_to_gid_ref = &str_to_gid;

        let next_s = AtomicUsize::new(0);
        let s2_fallback = AtomicBool::new(false);
        // Charges the worker sets and the merged sets of this batch.
        let set_mem = CtAtomicMemGuard::current();
        let set_mem_ref = &set_mem;
        let worker_sets: Vec<Vec<FlatI64Set>> = run_ct_workers(seg_workers, |_| {
            let mut sets: Vec<FlatI64Set> = (0..batch_len)
                .map(|_| FlatI64Set::new_empty())
                .collect();
            loop {
                if s2_fallback.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let idx = next_s.fetch_add(1, AtomicOrdering::Relaxed);
                if idx >= active_segs.len() {
                    break;
                }
                let seg = active_segs[idx];
                let Some(prep) = prepare_segment_raw_for_multi_agg(
                    seg,
                    schema,
                    pred_plan,
                    &step2_load_cols,
                    key_ring,
                    block_cache,
                    per_seg_workers,
                )?
                else {
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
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
                let row_count = seg.row_count as usize;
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
                    s2_fallback.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let gv = col_idx_to_view[&group_col_idx];
                let dv = col_idx_to_view[&dist_col_idx];
                let bound_pred =
                    BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
                if bound_pred.always_false {
                    continue;
                }
                let sels_ref = phase1_sels.as_deref();
                let dv_nbm = views[dv].null_bitmap();

                let mut has_last_hit = false;
                let mut last_hit_gid = u16::MAX;
                let mut last_hit_v = 0i64;

                // Fast Dict Path: O(log D) binary search per candidate on lex-sorted `DictStrFdbp`!
                if let Some(dict) = views[gv].dict_entries() {
                    let is_lex_sorted = matches!(&views[gv], CtBlockView::DictStrFdbp(d) if d.lex_sorted);
                    let mut code_to_gid: Vec<(u32, u16)> = Vec::new();
                    if is_lex_sorted {
                        for (gid, (b_opt, _)) in batch_slice.iter().enumerate() {
                            if let Some(b) = b_opt {
                                let target = b.as_ref();
                                let lo = dict.partition_point(|&entry| entry < target);
                                let hi = dict.partition_point(|&entry| entry <= target);
                                for code in lo..hi {
                                    code_to_gid.push((code as u32, gid as u16));
                                }
                            }
                        }
                    } else {
                        for (code, &entry) in dict.iter().enumerate() {
                            if entry.len() >= min_slen
                                && entry.len() <= max_slen
                                && let Some(&gid) = str_to_gid_ref.get(entry)
                            {
                                code_to_gid.push((code as u32, gid));
                            }
                        }
                    }
                    let seg_has_nulls = null_gid.is_some() && views[gv].null_bitmap().is_some();
                    if code_to_gid.is_empty() && !seg_has_nulls {
                        // ZERO candidates exist in this segment -> skip completely!
                        continue;
                    }
                    let mut min_code = u32::MAX;
                    let mut max_code = 0u32;
                    let mut code_map: CtFastHashMap<u32, u16> =
                        HashMap::with_capacity_and_hasher(code_to_gid.len() * 2, CtBuildHasher::default());
                    for &(c, gid) in &code_to_gid {
                        min_code = min_code.min(c);
                        max_code = max_code.max(c);
                        code_map.insert(c, gid);
                    }
                    let dense_or_not_empty = sels_ref.is_none()
                        && (bound_pred.is_empty()
                            || bound_plan_is_single_not_empty_str_on_view(&bound_pred, gv));
                    let mut c_buf = [u32::MAX; 128];
                    let mut u_buf = [0i64; 128];
                    let mut hit_gids = [u16::MAX; 128];
                    let mut mask_buf = Vec::new();
                    let mut sel_buf = Vec::new();
                    let mut c_reader = CachedDictCodeBlockReader::new();
                    let mut u_reader = CachedI64BlockReader::new();
                    let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                        .map(|_| CtTileStrCursor::new_empty())
                        .collect();

                    for t in tile_start..tile_end {
                        // O(1) per-tile `(min_rank, max_rank)` skip when no nulls match!
                        if !seg_has_nulls
                            && let CtBlockView::DictStrFdbp(d) = &views[gv]
                        {
                            let (tmin, tmax) = d.tile_minmax(t);
                            if tmax < min_code || tmin > max_code {
                                continue;
                            }
                        }
                        if dense_or_not_empty {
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
                                views[gv].unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                let mut any_hit = false;
                                for j in 0..take {
                                    let code = c_buf[j];
                                    let gid_opt = if code == u32::MAX {
                                        null_gid
                                    } else if code >= min_code && code <= max_code {
                                        code_map.get(&code).copied()
                                    } else {
                                        None
                                    };
                                    if let Some(gid) = gid_opt {
                                        hit_gids[j] = gid;
                                        any_hit = true;
                                    } else {
                                        hit_gids[j] = u16::MAX;
                                    }
                                }
                                if !any_hit {
                                    row += take;
                                    continue;
                                }
                                // Unpack `dist_col` ONLY for blocks that have >= 1 candidate hit!
                                views[dv].unpack_i64_range(row, take, &mut u_buf[..take]);
                                for j in 0..take {
                                    let gid = hit_gids[j];
                                    if gid == u16::MAX {
                                        continue;
                                    }
                                    let r = row + j;
                                    if dv_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        continue;
                                    }
                                    let v = u_buf[j];
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        continue;
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert_charged(v, set_mem_ref)?;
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
                                    let gid_opt = match c_reader.get(&views[gv], row, row_count) {
                                        None => null_gid,
                                        Some(ci) => {
                                            let c = ci as u32;
                                            if c >= min_code && c <= max_code {
                                                code_map.get(&c).copied()
                                            } else {
                                                None
                                            }
                                        }
                                    };
                                    let Some(gid) = gid_opt else {
                                        return Ok(());
                                    };
                                    if let Some(v) = u_reader.get(&views[dv], row, row_count) {
                                        if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                            return Ok(());
                                        }
                                        has_last_hit = true;
                                        last_hit_gid = gid;
                                        last_hit_v = v;
                                        sets[gid as usize].insert_charged(v, set_mem_ref)?;
                                    }
                                    Ok(())
                                },
                            )?;
                        }
                    }
                } else {
                    // Non-dict string column path.
                    let mut mask_buf = Vec::new();
                    let mut sel_buf = Vec::new();
                    let mut u_reader = CachedI64BlockReader::new();
                    let mut str_cursors: Vec<CtTileStrCursor<'_>> = (0..views.len())
                        .map(|_| CtTileStrCursor::new_empty())
                        .collect();
                    for t in tile_start..tile_end {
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
                            |row, curs| {
                                let gid_opt = match read_view_bytes_at(&views[gv], &mut curs[gv], row)? {
                                    None => null_gid,
                                    Some(b) => {
                                        if b.len() >= min_slen && b.len() <= max_slen {
                                            str_to_gid_ref.get(b).copied()
                                        } else {
                                            None
                                        }
                                    }
                                };
                                let Some(gid) = gid_opt else {
                                    return Ok(());
                                };
                                if let Some(v) = u_reader.get(&views[dv], row, row_count) {
                                    if has_last_hit && last_hit_gid == gid && last_hit_v == v {
                                        return Ok(());
                                    }
                                    has_last_hit = true;
                                    last_hit_gid = gid;
                                    last_hit_v = v;
                                    sets[gid as usize].insert_charged(v, set_mem_ref)?;
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
            }
            Ok(sets)
        })?;

        if s2_fallback.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        let merge_workers = ct_worker_count().min(batch_len).max(1);
        let ws_ref = worker_sets.as_slice();
        let exact_distincts: Vec<u64> = run_ct_tasks(batch_len, merge_workers, |gid| {
            let mut merged_set = FlatI64Set::new_empty();
            for w in ws_ref {
                merged_set.merge_from_charged(&w[gid], set_mem_ref)?;
            }
            let distinct = merged_set.len() as u64;
            let merged_bytes = merged_set.slot_bytes();
            drop(merged_set);
            set_mem_ref.release(merged_bytes);
            Ok(distinct)
        })?;

        for (rel, dist_cnt) in exact_distincts.into_iter().enumerate() {
            let k_json = match &candidates[next_idx + rel].0 {
                Some(b) => JsonValue::String(String::from_utf8_lossy(b).into_owned()),
                None => JsonValue::Null,
            };
            evaluated.push((vec![k_json], vec![JsonValue::Int(dist_cnt as i64)], dist_cnt));
        }

        next_idx = batch_end;
    }

    evaluated.sort_by(|a, b| {
        cmp_final_agg_rows(
            &(a.0.clone(), a.1.clone()),
            &(b.0.clone(), b.1.clone()),
            &tk.order_by,
        )
    });
    evaluated.truncate(k_lim);
    let out = evaluated.into_iter().map(|(k, v, _)| (k, v)).collect();
    Ok(Some((out, total_sk)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phrase with the most distinct users in the table that [`write_hits`] creates.
    const TOP_PHRASE_SQL: &str = "SELECT phrase, count(DISTINCT uid) FROM hits GROUP BY phrase \
                                  ORDER BY count(DISTINCT uid) DESC LIMIT 1";

    /// Create table `hits` with `segments` segments. Together they hold 100,000 rows of the
    /// phrase `hot`, each with its own `uid`, and 100 rows of ten other phrases per segment.
    fn write_hits(segments: i64) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tdb_str_distinct_topk_{segments}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db = crate::TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE hits (phrase String, uid Int64) ENGINE = MergeTree ORDER BY uid")
            .unwrap();
        let hot_rows = 100_000 / segments;
        for seg in 0..segments {
            let mut phrases = vec!["hot".to_string(); hot_rows as usize];
            let mut uids: Vec<i64> = (0..hot_rows).map(|r| seg * hot_rows + r).collect();
            for r in 0..100 {
                phrases.push(format!("other {}", r % 10));
                uids.push(1_000_000 + seg * 100 + r);
            }
            db.custom_tables()
                .ingest_columnar_segment_no_wal(
                    "hits",
                    phrases.len(),
                    vec![
                        (
                            "phrase".into(),
                            BulkColumnInput::Str {
                                values: phrases,
                                null_bm: None,
                            },
                        ),
                        (
                            "uid".into(),
                            BulkColumnInput::Int64 {
                                values: uids,
                                null_bm: None,
                            },
                        ),
                    ],
                )
                .unwrap();
        }
        assert_eq!(
            db.custom_tables().tables.get("hits").unwrap().segments.len() as i64,
            segments
        );
        dir
    }

    /// Open the data again without the result cache and with a query memory limit.
    fn reopen_with_query_memory(dir: &Path, bytes: usize) -> crate::TrajectDb {
        let mut cfg = crate::DbConfig::new(dir);
        cfg.max_query_memory_bytes = bytes;
        cfg.enable_query_cache = false;
        crate::TrajectDb::open(cfg).unwrap()
    }

    #[test]
    fn str_group_count_distinct_topk_respects_query_memory_limit() {
        // Two segments use the candidate pass, four segments the seed pre-pass. The set of `hot`
        // needs 1 MiB for its table when it passes 43,690 values, which the limit does not allow.
        for segments in [2, 4] {
            let dir = write_hits(segments);
            let db = reopen_with_query_memory(&dir, 1024 * 1024);
            let res = with_ct_worker_cap_for_test(1, || db.query(TOP_PHRASE_SQL));
            assert!(
                matches!(res, Err(DbError::ResourceExhausted(_))),
                "{segments} segments: {:?}",
                res.map(|r| r.rows)
            );

            drop(db);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn str_group_count_distinct_topk_result_with_enough_memory() {
        for segments in [2, 4] {
            let dir = write_hits(segments);
            let db = reopen_with_query_memory(&dir, 64 * 1024 * 1024);
            let hits_before = columnar_accel_hits();
            let seed_runs =
                || STR_DISTINCT_PIGEONHOLE_STEP1_EXECUTIONS.load(AtomicOrdering::Relaxed);
            let seed_runs_before = seed_runs();
            let rows = db.query(TOP_PHRASE_SQL).unwrap().rows;
            assert_eq!(
                rows,
                [vec![JsonValue::String("hot".into()), JsonValue::Int(100_000)]],
                "{segments} segments"
            );
            assert!(
                columnar_accel_hits() > hits_before,
                "{segments} segments must use the columnar Top-K path"
            );
            if segments == 4 {
                assert!(
                    seed_runs() > seed_runs_before,
                    "four segments must use the seed pre-pass"
                );
            }

            drop(db);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// The charge equals the bytes of the live slot table, except while a set grows: then the old
    /// and the new table both count.
    #[test]
    fn charged_int_set_accounts_for_its_slot_table() {
        let used = Arc::new(AtomicUsize::new(0));
        let budget = CtQueryBudget::new(
            None,
            Arc::new(AtomicBool::new(false)),
            1024,
            Arc::clone(&used),
        );
        let _scope = enter_ct_query_budget(Some(budget));
        let mem = CtAtomicMemGuard::current();
        let used_bytes = || used.load(AtomicOrdering::Relaxed);

        let mut set = FlatI64Set::new_empty();
        set.insert_charged(i64::MIN, &mem).unwrap();
        assert_eq!(used_bytes(), 0, "the smallest value needs no slot");

        // 16 slots of 8 bytes hold 10 values, 32 slots hold 21.
        let mut values = 0i64..;
        for (count, bytes) in [(10, 128), (1, 256), (10, 256), (1, 512)] {
            for v in values.by_ref().take(count) {
                set.insert_charged(v, &mem).unwrap();
            }
            assert_eq!(used_bytes(), bytes, "after {} values", set.len());
        }

        // 64 slots hold 42 values. The next table takes 1024 bytes while 512 are still in use.
        let err = values
            .find_map(|v| set.insert_charged(v, &mem).err())
            .expect("the set must stop growing");
        assert!(matches!(err, DbError::ResourceExhausted(_)), "{err:?}");
        assert_eq!(set.len(), 42 + 1);
        assert_eq!(used_bytes(), 512);

        drop(set);
        drop(mem);
        assert_eq!(used_bytes(), 0);
    }
}
