//! Late-materialized filtered `(Int, DictStr)` Top-K and parallel tiled dict-code `GROUP BY`.

use super::cmp_final_agg_rows;
use super::super::*;

// =============================================================================
// 4. `code != 0` Late-Materialized Filtered `(Int, DictStr) + COUNT(*)` Top-K (`Q14`, `Q16`)
// =============================================================================

/// Exact `code != 0` block-skipping + late `int_col` materialization + per-segment pre-aggregation
/// + exact upper-bound threshold merge for `GROUP BY (int_col, str_col) WHERE str_col <> ''
/// ORDER BY COUNT(*) DESC LIMIT K` (`Q14` `SearchEngineID, SearchPhrase` & `Q16` `UserID, SearchPhrase`!).
#[cfg(test)]
pub(in crate::storage::custom_tables) static INT_STR_HEADER_PIGEONHOLE_HITS: AtomicU64 =
    AtomicU64::new(0);

pub(in crate::storage::custom_tables) fn try_execute_multi_seg_1int_1str_not_empty_topk(
    plan: &super::FilteredIntStrTopKPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(plan.active_segs, 128 * 1024 * 1024, || {
        try_execute_multi_seg_1int_1str_not_empty_topk_inner(plan)
    })
}

fn try_execute_multi_seg_1int_1str_not_empty_topk_inner(
    plan: &super::FilteredIntStrTopKPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    let super::FilteredIntStrTopKPlan {
        active_segs,
        schema,
        pred_plan,
        group_keys,
        col_idx_by_low,
        key_order,
        top_k,
        key_ring,
        block_cache,
    } = *plan;
    if active_segs.len() < 2 || group_keys.len() != 2 || key_order.len() != 2 {
        return Ok(None);
    }
    ct_query_check()?;
    let Some(tk) = top_k else {
        return Ok(None);
    };
    let mut mem = CtMemGuard::current();
    mem.reserve(tk.limit.saturating_mul(256).max(4096))?;
    if tk.limit == 0
        || tk.limit > 256
        || tk.order_by.is_empty()
        || tk.order_by[0].is_group_key
        || tk.order_by[0].index != 0
        || !tk.order_by[0].desc
    {
        return Ok(None);
    }

    // Identify `(int_col_idx, str_col_idx, str_first)` where both keys are bare declared columns.
    let (int_pos, str_pos) = match (key_order[0].0, key_order[1].0) {
        (false, true) => (0usize, 1usize),
        (true, false) => (1usize, 0usize),
        _ => return Ok(None),
    };
    let (CustomGroupKey::Column(int_name), CustomGroupKey::Column(str_name)) =
        (&group_keys[int_pos], &group_keys[str_pos])
    else {
        return Ok(None);
    };
    let Some(&int_col_idx) = col_idx_by_low.get(&int_name.to_ascii_lowercase()) else {
        return Ok(None);
    };
    let Some(&str_col_idx) = col_idx_by_low.get(&str_name.to_ascii_lowercase()) else {
        return Ok(None);
    };
    if !is_declared_int_non_temporal(&schema.columns[int_col_idx].col_type)
        || !is_declared_str_like(&schema.columns[str_col_idx].col_type)
    {
        return Ok(None);
    }

    // Require single `str_col <> ''` predicate (no extra/col_cmps/or_groups).
    if pred_plan.has_extra()
        || !pred_plan.col_cmps.is_empty()
        || !pred_plan.or_groups.is_empty()
        || pred_plan.groups.len() != 1
        || pred_plan.groups[0].target != PredColTarget::Declared(str_col_idx)
        || !plan_col_is_only_not_empty_str(pred_plan, str_col_idx)
    {
        return Ok(None);
    }

    let k_lim = tk.limit;
    let keep_m = (k_lim * 16).clamp(256, 2048);
    let str_cid = schema.columns[str_col_idx].col_id;
    let int_cid = schema.columns[int_col_idx].col_id;

    // 100% mathematically exact Header-Pigeonhole fast path (`Q14`!):
    // For any `(int_val, str_val)` group, `COUNT(int_val, str_val) <= global_count(str_val)`.
    // 1. Seed top `<= 32` heavy non-empty strings from 3 spread FDBP headers (~1 ms).
    // 2. Evaluate exact `(Option<i64>, seed_str)` counts across all S segments using O(1)
    //    `[min_code..=max_code]` tile & 128-row BP128 block skips (~6 ms) -> tight exact `L_k`!
    // 3. Set `tau = ceil(L_k / S)`, scan `dict_counts >= tau` with exact partial-sum upper-bound
    //    pruning `p_sum + (S - seen_segs) * (tau - 1) >= L_k`, verify exact `global_count(s) >= L_k`.
    // 4. Evaluate ONLY the tiny remaining non-seed survivors (typically 0..10 strings!), merge,
    //    sort by `tk.order_by`, truncate to `k_lim`, and return!
    if active_segs.len() >= 4 && k_lim <= 64 {
        let s_count = active_segs.len();
        let all_clear_ok = active_segs.iter().all(|seg| {
            seg.row_count > 0
                && !schema
                    .col_cleared_before_seq
                    .get(&str_cid)
                    .is_some_and(|&c| c > seg.min_write_seq)
                && !schema
                    .col_cleared_before_seq
                    .get(&int_cid)
                    .is_some_and(|&c| c > seg.min_write_seq)
        });
        let mut hdrs_opt: Option<Vec<Arc<DictStrFdbpHeader>>> = None;
        if all_clear_ok {
            let mut hdrs: Vec<Arc<DictStrFdbpHeader>> = Vec::with_capacity(s_count);
            let mut ok = true;
            for seg in active_segs {
                if let Some(h) = read_dict_str_fdbp_header_only(
                    seg,
                    schema,
                    str_cid,
                    key_ring,
                    block_cache,
                )?
                    && h.lex_sorted
                    && h.dict_entry_counts().is_some()
                {
                    hdrs.push(h);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && hdrs.len() == s_count {
                let hdr_mem_bytes: usize = hdrs
                    .iter()
                    .map(|h| h.dict_len().saturating_mul(16))
                    .sum();
                mem.reserve(hdr_mem_bytes.min(64 * 1024 * 1024))?;
                hdrs_opt = Some(hdrs);
            }
        }

        if let Some(hdrs) = hdrs_opt {
            let hdrs_ref = hdrs.as_slice();
            let seed_cap = (k_lim * 5).clamp(24, 64);
            let probe_idxs = [0usize, s_count / 2, s_count - 1];
            let mut seed_set: CtFastHashSet<&[u8]> =
                HashSet::with_capacity_and_hasher(seed_cap * 3, CtBuildHasher::default());
            let mut heap: std::collections::BinaryHeap<std::cmp::Reverse<(u32, usize)>> =
                std::collections::BinaryHeap::with_capacity(seed_cap + 1);
            for &si in &probe_idxs {
                let h = &hdrs_ref[si];
                let counts = h.dict_entry_counts().unwrap();
                let start_code = usize::from(h.dict_len() > 0 && h.dict_bytes(0).is_empty());
                heap.clear();
                for (code, &cnt) in counts.iter().enumerate().skip(start_code) {
                    if cnt == 0 {
                        continue;
                    }
                    if heap.len() < seed_cap {
                        heap.push(std::cmp::Reverse((cnt, code)));
                    } else if let Some(&std::cmp::Reverse((mc, _))) = heap.peek()
                        && cnt > mc
                    {
                        heap.pop();
                        heap.push(std::cmp::Reverse((cnt, code)));
                    }
                }
                for std::cmp::Reverse((_, code)) in heap.drain() {
                    let b = h.dict_bytes(code);
                    if !b.is_empty() {
                        seed_set.insert(b);
                    }
                }
            }
            let raw_seeds: Vec<&[u8]> = seed_set.into_iter().collect();
            let seed_totals: Vec<u64> = {
                let sw = ct_worker_count().min(s_count).max(1);
                let next_s = AtomicUsize::new(0);
                let next_ref = &next_s;
                let rs_ref = raw_seeds.as_slice();
                let per_w: Vec<Vec<u64>> = run_ct_workers(sw, |_| {
                    let mut local = vec![0u64; rs_ref.len()];
                    loop {
                        let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if si >= s_count {
                            break;
                        }
                        let h = &hdrs_ref[si];
                        let counts = h.dict_entry_counts().unwrap();
                        for (ri, &b) in rs_ref.iter().enumerate() {
                            if let Some(c) = h.find_dict_code(b) {
                                local[ri] = local[ri].saturating_add(counts[c] as u64);
                            }
                        }
                    }
                    Ok(local)
                })?;
                let mut tot = vec![0u64; rs_ref.len()];
                for lv in per_w {
                    for (d, s) in tot.iter_mut().zip(lv) {
                        *d = d.saturating_add(s);
                    }
                }
                tot
            };
            let mut ranked_seeds: Vec<(u64, &[u8])> = seed_totals
                .into_iter()
                .zip(raw_seeds)
                .collect();
            ranked_seeds.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
            ranked_seeds.truncate(48);
            let seed_strs: Vec<&[u8]> = ranked_seeds.into_iter().map(|(_, b)| b).collect();

            // Helper: evaluate exact `(Option<i64>, target_idx)` counts across ALL S segments for
            // a small target string set `targets` (`<= 2048`), skipping non-overlapping tiles &
            // 128-row BP128 blocks in O(1) BEFORE unpacking `int_col`!
            type TargetCountMap = CtFastHashMap<(Option<i64>, usize), u64>;
            let eval_targets = |targets: &[&[u8]]| -> Result<Option<TargetCountMap>> {
                if targets.is_empty() {
                    return Ok(Some(HashMap::with_hasher(CtBuildHasher::default())));
                }
                let ok_flag = AtomicBool::new(true);
                let ok_ref = &ok_flag;
                let next_s = AtomicUsize::new(0);
                let next_ref = &next_s;
                let (sw, _) = multi_seg_worker_plan(active_segs);
                let per_w: Vec<CtFastHashMap<(Option<i64>, usize), u64>> = run_ct_workers(sw, |_| {
                    let mut w_map: CtFastHashMap<(Option<i64>, usize), u64> =
                        HashMap::with_capacity_and_hasher(256, CtBuildHasher::default());
                    let mut c_buf = [0u32; 128];
                    let mut i_buf = [0i64; 128];
                    let mut hit_t = [u16::MAX; 128];
                    let mut code_to_t: CtFastHashMap<u32, u16> =
                        HashMap::with_capacity_and_hasher(targets.len() * 2, CtBuildHasher::default());
                    loop {
                        if !ok_ref.load(AtomicOrdering::Relaxed) {
                            break;
                        }
                        let si = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if si >= s_count {
                            break;
                        }
                        let h = &hdrs_ref[si];
                        code_to_t.clear();
                        let mut min_c = u32::MAX;
                        let mut max_c = 0u32;
                        for (ti, &tbytes) in targets.iter().enumerate() {
                            if let Some(code) = h.find_dict_code(tbytes) {
                                let cu = code as u32;
                                code_to_t.insert(cu, ti as u16);
                                if cu < min_c {
                                    min_c = cu;
                                }
                                if cu > max_c {
                                    max_c = cu;
                                }
                            }
                        }
                        if code_to_t.is_empty() {
                            continue;
                        }
                        let code_bits: Option<Vec<u64>> = {
                            let span = (max_c - min_c) as usize + 1;
                            if span <= 524_288 {
                                let mut bm = vec![0u64; span.div_ceil(64)];
                                for &cu in code_to_t.keys() {
                                    let rel = (cu - min_c) as usize;
                                    bm[rel >> 6] |= 1u64 << (rel & 63);
                                }
                                Some(bm)
                            } else {
                                None
                            }
                        };
                        let seg = active_segs[si];
                        let rc = seg.row_count as usize;
                        let mut file_opt: Option<CtsegReader> = None;
                        let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[str_cid, int_cid],
                            None,
                            rc,
                            &mut raw_cache,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let (Some(str_raw), Some(int_raw)) =
                            (raw_cache.get(&str_cid), raw_cache.get(&int_cid))
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                            str_raw,
                            rc,
                            block_cache,
                            seg,
                            schema,
                            str_cid,
                            key_ring,
                        )?
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        let Some(int_view) = CtBlockView::parse_cached(
                            int_raw,
                            rc,
                            block_cache,
                            seg,
                            schema,
                            int_cid,
                            key_ring,
                        )?
                        else {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        };
                        if !int_view.is_int_col() || d.dict.len() != h.dict_len() {
                            ok_ref.store(false, AtomicOrdering::Relaxed);
                            break;
                        }
                        let str_view = CtBlockView::DictStrFdbp(d);
                        let CtBlockView::DictStrFdbp(ref d_ref) = str_view else {
                            unreachable!();
                        };
                        let id_blocks = d_ref.ids.blocks();
                        let int_nbm = int_view.null_bitmap();
                        let num_tiles = rc.div_ceil(CT_TILE_ROWS);
                        for t in 0..num_tiles {
                            let (tmin, tmax) = d_ref.tile_minmax(t);
                            if tmax < min_c || tmin > max_c {
                                continue;
                            }
                            let start = t * CT_TILE_ROWS;
                            let end = (start + CT_TILE_ROWS).min(rc);
                            let mut row = start;
                            let mut b_idx = start / 128;
                            while row < end {
                                let take = (end - row).min(128);
                                if b_idx < id_blocks.len() {
                                    let bm = &id_blocks[b_idx];
                                    if bm.max_val < min_c as u64 || bm.min_val > max_c as u64 {
                                        row += take;
                                        b_idx += 1;
                                        continue;
                                    }
                                }
                                str_view.unpack_dict_codes_range(row, take, &mut c_buf[..take]);
                                let mut any_hit = false;
                                if let Some(bm) = code_bits.as_deref() {
                                    for j in 0..take {
                                        let c = c_buf[j];
                                        let sl = if c >= min_c && c <= max_c {
                                            let rel = (c - min_c) as usize;
                                            if (bm[rel >> 6] & (1u64 << (rel & 63))) != 0 {
                                                code_to_t.get(&c).copied().unwrap_or(u16::MAX)
                                            } else {
                                                u16::MAX
                                            }
                                        } else {
                                            u16::MAX
                                        };
                                        hit_t[j] = sl;
                                        if sl != u16::MAX {
                                            any_hit = true;
                                        }
                                    }
                                } else {
                                    for j in 0..take {
                                        let c = c_buf[j];
                                        let sl = if c != u32::MAX && c >= min_c && c <= max_c {
                                            code_to_t.get(&c).copied().unwrap_or(u16::MAX)
                                        } else {
                                            u16::MAX
                                        };
                                        hit_t[j] = sl;
                                        if sl != u16::MAX {
                                            any_hit = true;
                                        }
                                    }
                                }
                                if !any_hit {
                                    row += take;
                                    b_idx += 1;
                                    continue;
                                }
                                int_view.unpack_i64_range(row, take, &mut i_buf[..take]);
                                for j in 0..take {
                                    let sl = hit_t[j];
                                    if sl == u16::MAX {
                                        continue;
                                    }
                                    let r = row + j;
                                    let ik = if int_nbm
                                        .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                    {
                                        None
                                    } else {
                                        Some(i_buf[j])
                                    };
                                    *w_map.entry((ik, sl as usize)).or_insert(0) += 1;
                                }
                                row += take;
                                b_idx += 1;
                            }
                        }
                    }
                    Ok(w_map)
                })?;
                if !ok_flag.load(AtomicOrdering::Relaxed) {
                    return Ok(None);
                }
                let mut merged: CtFastHashMap<(Option<i64>, usize), u64> =
                    HashMap::with_capacity_and_hasher(512, CtBuildHasher::default());
                for wm in per_w {
                    for (k, v) in wm {
                        *merged.entry(k).or_insert(0) += v;
                    }
                }
                Ok(Some(merged))
            };

            if let Some(seed_counts) = eval_targets(&seed_strs)?
                && seed_counts.len() >= k_lim
            {
                let mut vals_desc: Vec<u64> = seed_counts.values().copied().collect();
                let (_, kth_ref, _) =
                    vals_desc.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
                let l_k = *kth_ref;
                let tau = l_k.div_ceil(s_count as u64);
                if l_k >= 2 && tau >= 2 {
                    let tau_u32 = u32::try_from(tau).unwrap_or(u32::MAX);
                    let scan_ok = AtomicBool::new(true);
                    let scan_ok_ref = &scan_ok;
                    let next_s = AtomicUsize::new(0);
                    let next_s_ref = &next_s;
                    let sw = ct_worker_count().min(s_count).max(1);
                    let per_w_cands: Vec<Vec<(usize, u32, u32)>> = run_ct_workers(sw, |_| {
                        let mut local = Vec::new();
                        loop {
                            if !scan_ok_ref.load(AtomicOrdering::Relaxed) {
                                break;
                            }
                            let si = next_s_ref.fetch_add(1, AtomicOrdering::Relaxed);
                            if si >= s_count {
                                break;
                            }
                            let h = &hdrs_ref[si];
                            let counts = h.dict_entry_counts().unwrap();
                            let start_code =
                                usize::from(h.dict_len() > 0 && h.dict_bytes(0).is_empty());
                            let mut seg_hits = 0usize;
                            for (ci, &cnt) in counts.iter().enumerate().skip(start_code) {
                                if cnt >= tau_u32 {
                                    seg_hits += 1;
                                    if seg_hits > 65_536 {
                                        scan_ok_ref.store(false, AtomicOrdering::Relaxed);
                                        break;
                                    }
                                    local.push((si, ci as u32, cnt));
                                }
                            }
                        }
                        Ok(local)
                    })?;

                    if scan_ok.load(AtomicOrdering::Relaxed) {
                        let seed_lookup: CtFastHashSet<&[u8]> =
                            seed_strs.iter().copied().collect();
                        let mut cand_partial: CtFastHashMap<&[u8], (u64, u32)> =
                            HashMap::with_capacity_and_hasher(2048, CtBuildHasher::default());
                        let mut partial_ok = true;
                        'outer: for batch in &per_w_cands {
                            for &(si, ci, cnt) in batch {
                                let b = hdrs_ref[si].dict_bytes(ci as usize);
                                if b.is_empty() || seed_lookup.contains(b) {
                                    continue;
                                }
                                if let Some(ent) = cand_partial.get_mut(b) {
                                    ent.0 = ent.0.saturating_add(cnt as u64);
                                    ent.1 = ent.1.saturating_add(1);
                                } else {
                                    if cand_partial.len() >= 262_144 {
                                        partial_ok = false;
                                        break 'outer;
                                    }
                                    cand_partial.insert(b, (cnt as u64, 1));
                                }
                            }
                        }

                        if partial_ok {
                            let tau_m1 = tau.saturating_sub(1);
                            let mut ub_cands: Vec<&[u8]> = Vec::new();
                            for (b, (p_sum, seen_segs)) in cand_partial {
                                let rem_segs = (s_count as u64).saturating_sub(seen_segs as u64);
                                let ub = p_sum.saturating_add(rem_segs.saturating_mul(tau_m1));
                                if ub >= l_k {
                                    ub_cands.push(b);
                                }
                            }

                            if ub_cands.len() <= 32_768 {
                                let rem_strs: Vec<&[u8]> = if ub_cands.len() >= 32 {
                                    let ub_ref = ub_cands.as_slice();
                                    let next_u = AtomicUsize::new(0);
                                    let next_u_ref = &next_u;
                                    let vw = ct_worker_count().min(ub_cands.len().div_ceil(8)).max(1);
                                    let parts: Vec<Vec<usize>> = run_ct_workers(vw, |_| {
                                        let mut kept = Vec::new();
                                        loop {
                                            let ui = next_u_ref.fetch_add(1, AtomicOrdering::Relaxed);
                                            if ui >= ub_ref.len() {
                                                break;
                                            }
                                            let b = ub_ref[ui];
                                            let mut sum = 0u64;
                                            for h in hdrs_ref {
                                                if let Some(c) = h.find_dict_code(b) {
                                                    sum = sum.saturating_add(
                                                        h.dict_entry_counts().unwrap()[c] as u64,
                                                    );
                                                }
                                            }
                                            if sum >= l_k {
                                                kept.push(ui);
                                            }
                                        }
                                        Ok(kept)
                                    })?;
                                    let mut out = Vec::new();
                                    for batch in parts {
                                        for ui in batch {
                                            out.push(ub_cands[ui]);
                                        }
                                    }
                                    out
                                } else {
                                    let mut out = Vec::new();
                                    for &b in &ub_cands {
                                        let mut sum = 0u64;
                                        for h in hdrs_ref {
                                            if let Some(c) = h.find_dict_code(b) {
                                                sum = sum.saturating_add(
                                                    h.dict_entry_counts().unwrap()[c] as u64,
                                                );
                                            }
                                        }
                                        if sum >= l_k {
                                            out.push(b);
                                        }
                                    }
                                    out
                                };

                                if rem_strs.len() <= 2_048
                                    && let Some(rem_counts) = eval_targets(&rem_strs)?
                                {
                                    let mut all_groups: Vec<(Option<i64>, Vec<u8>, u64)> =
                                        Vec::with_capacity(seed_counts.len() + rem_counts.len());
                                    for ((ik, si), cnt) in seed_counts {
                                        if cnt > 0 {
                                            all_groups.push((ik, seed_strs[si].to_vec(), cnt));
                                        }
                                    }
                                    for ((ik, ri), cnt) in rem_counts {
                                        if cnt > 0 {
                                            all_groups.push((ik, rem_strs[ri].to_vec(), cnt));
                                        }
                                    }
                                    all_groups.sort_unstable_by(|a, b| {
                                        for ok in &tk.order_by {
                                            let ord = if !ok.is_group_key {
                                                a.2.cmp(&b.2)
                                            } else if ok.index == int_pos {
                                                match (a.0, b.0) {
                                                    (None, None) => Ordering::Equal,
                                                    (None, Some(_)) => Ordering::Less,
                                                    (Some(_), None) => Ordering::Greater,
                                                    (Some(x), Some(y)) => x.cmp(&y),
                                                }
                                            } else {
                                                a.1.cmp(&b.1)
                                            };
                                            let ord = if ok.desc { ord.reverse() } else { ord };
                                            if ord != Ordering::Equal {
                                                return ord;
                                            }
                                        }
                                        Ordering::Equal
                                    });
                                    all_groups.truncate(k_lim);
                                    let mut rows = Vec::with_capacity(all_groups.len());
                                    for (ik, sb, cnt) in all_groups {
                                        let iv = match ik {
                                            Some(v) => JsonValue::Int(v),
                                            None => JsonValue::Null,
                                        };
                                        let sv = JsonValue::String(
                                            String::from_utf8_lossy(&sb).into_owned(),
                                        );
                                        let ks = if int_pos == 0 {
                                            vec![iv, sv]
                                        } else {
                                            vec![sv, iv]
                                        };
                                        rows.push((ks, vec![JsonValue::Int(cnt as i64)]));
                                    }
                                    #[cfg(test)]
                                    INT_STR_HEADER_PIGEONHOLE_HITS
                                        .fetch_add(1, AtomicOrdering::Relaxed);
                                    return Ok(Some((rows, 0)));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    struct SegTopIntStr {
        seg_idx: usize,
        top: Vec<(Option<i64>, Box<[u8]>, u64)>,
        max_skipped: u64,
    }

    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, _) = multi_seg_worker_plan(active_segs);

    let worker_segs: Vec<Vec<SegTopIntStr>> = run_ct_workers(seg_workers, |_| {
        let mut local_counts: CtFastHashMap<(Option<i64>, u32), u64> =
            HashMap::with_capacity_and_hasher(4096, CtBuildHasher::default());
        let mut out = Vec::new();
        loop {
            if fallback.load(AtomicOrdering::Relaxed) {
                break;
            }
            let idx = next_seg.fetch_add(1, AtomicOrdering::Relaxed);
            if idx >= active_segs.len() {
                break;
            }
            let seg = active_segs[idx];
            let row_count = seg.row_count as usize;
            if row_count == 0 {
                continue;
            }
            if schema
                .col_cleared_before_seq
                .get(&str_cid)
                .is_some_and(|&c| c > seg.min_write_seq)
                || schema
                    .col_cleared_before_seq
                    .get(&int_cid)
                    .is_some_and(|&c| c > seg.min_write_seq)
            {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let mut file_opt: Option<CtsegReader> = None;
            let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
            // Step 1a: Load ONLY `str_col` first!
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[str_cid],
                None,
                row_count,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(str_raw) = raw_cache.get(&str_cid).cloned() else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if str_raw.first().copied() != Some(COL_ENC_DICT_STR_FDBP) {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                &str_raw,
                row_count,
                block_cache,
                seg,
                schema,
                str_cid,
                key_ring,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if !d.lex_sorted {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }
            let code0_empty = d.dict.first().is_some_and(|b| b.is_empty());
            if d.dict.is_empty() || (code0_empty && d.dict.len() == 1) {
                continue;
            }

            // Determine active tiles (tiles where `tile_minmax.max > 0` when `code0_empty`)!
            let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
            let mut active_tiles = vec![false; num_tiles];
            let mut any_tile = false;
            for (t, slot) in active_tiles.iter_mut().enumerate() {
                let (_, tmax) = d.tile_minmax(t);
                if !code0_empty || tmax > 0 {
                    *slot = true;
                    any_tile = true;
                }
            }
            if !any_tile {
                continue;
            }

            // Step 1b: Load `int_col` ONLY for active tiles!
            let at_arg = active_tiles.iter().any(|&a| !a).then_some(active_tiles.as_slice());
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[int_cid],
                at_arg,
                row_count,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(int_raw) = raw_cache.get(&int_cid) else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let Some(int_view) = CtBlockView::parse_cached(
                int_raw,
                row_count,
                block_cache,
                seg,
                schema,
                int_cid,
                key_ring,
            )?
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if !int_view.is_int_col() {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }

            local_counts.clear();
            let int_nbm = int_view.null_bitmap();
            let bp_blocks = d.ids.blocks();
            let mut c_buf = [0u64; 128];
            let mut i_buf = [0i64; 128];

            for (t, &is_act) in active_tiles.iter().enumerate() {
                if !is_act {
                    continue;
                }
                let t_start = t * CT_TILE_ROWS;
                let t_end = (t_start + CT_TILE_ROWS).min(row_count);
                let mut row = t_start;
                while row < t_end {
                    let take = (t_end - row).min(128);
                    // O(1) 128-row BP128 block skip when all 128 codes are 0 (`""`)!
                    if code0_empty
                        && row.is_multiple_of(128)
                        && let Some(meta) = bp_blocks.get(row >> 7)
                        && meta.max_val == 0
                    {
                        row += take;
                        continue;
                    }
                    d.ids.unpack_range_u64(row, take, &mut c_buf[..take]);
                    let mut any_live = false;
                    for (j, &c_u64) in c_buf[..take].iter().enumerate() {
                        if !d.is_null(row + j) && (!code0_empty || c_u64 != 0) {
                            any_live = true;
                            break;
                        }
                    }
                    if !any_live {
                        row += take;
                        continue;
                    }
                    // Unpack `int_col` ONLY for blocks with >= 1 non-empty string row!
                    int_view.unpack_i64_range(row, take, &mut i_buf[..take]);
                    let mut has_run = false;
                    let mut run_k: (Option<i64>, u32) = (None, 0);
                    let mut run_len = 0u64;
                    for j in 0..take {
                        let r = row + j;
                        if d.is_null(r) {
                            continue;
                        }
                        let c = c_buf[j] as u32;
                        if code0_empty && c == 0 {
                            continue;
                        }
                        let iv = if int_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                            None
                        } else {
                            Some(i_buf[j])
                        };
                        let key = (iv, c);
                        if has_run && key == run_k {
                            run_len += 1;
                        } else {
                            if has_run {
                                *local_counts.entry(run_k).or_insert(0) += run_len;
                            }
                            has_run = true;
                            run_k = key;
                            run_len = 1;
                        }
                    }
                    if has_run {
                        *local_counts.entry(run_k).or_insert(0) += run_len;
                    }
                    row += take;
                }
            }

            let mut entries: Vec<((Option<i64>, u32), u64)> = local_counts.drain().collect();
            let mut max_skipped = 0u64;
            if entries.len() > keep_m {
                entries.select_nth_unstable_by(keep_m, |a, b| b.1.cmp(&a.1));
                for &(_, c) in &entries[keep_m..] {
                    max_skipped = max_skipped.max(c);
                }
                entries.truncate(keep_m);
            }
            let top: Vec<(Option<i64>, Box<[u8]>, u64)> = entries
                .into_iter()
                .map(|((iv, code), cnt)| {
                    (iv, d.dict[code as usize].to_vec().into_boxed_slice(), cnt)
                })
                .collect();
            out.push(SegTopIntStr {
                seg_idx: idx,
                top,
                max_skipped,
            });
        }
        Ok(out)
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }

    let mut seg_tops: Vec<SegTopIntStr> = Vec::with_capacity(active_segs.len());
    for ws in worker_segs {
        seg_tops.extend(ws);
    }

    type IntStrBoundsMap = CtFastHashMap<(Option<i64>, Box<[u8]>), (u64, u64)>;
    type IntStrFinalist = (Option<i64>, Box<[u8]>, u64, u64);
    let u_unseen: u64 = seg_tops.iter().map(|s| s.max_skipped).sum();
    let mut global_lb: IntStrBoundsMap =
        HashMap::with_capacity_and_hasher(keep_m * 4, CtBuildHasher::default());
    for st in &seg_tops {
        let ms = st.max_skipped;
        for (iv, sbytes, cnt) in &st.top {
            let e = global_lb
                .entry((*iv, sbytes.clone()))
                .or_insert((0, 0));
            e.0 += *cnt;
            e.1 += ms;
        }
    }
    if global_lb.is_empty() {
        return Ok(Some((Vec::new(), 0)));
    }

    let mut lb_vals: Vec<u64> = global_lb.values().map(|&(lb, _)| lb).collect();
    let b_k = if lb_vals.len() >= k_lim {
        lb_vals.select_nth_unstable_by(k_lim - 1, |a, b| b.cmp(a));
        lb_vals[k_lim - 1]
    } else {
        0
    };
    if (b_k == 0 || u_unseen >= b_k) && u_unseen > 0 {
        return Ok(None);
    }

    let mut finalists: Vec<IntStrFinalist> = Vec::new();
    for ((iv, sb), (lb, pres_sk)) in global_lb {
        let ub = lb.saturating_add(u_unseen.saturating_sub(pres_sk));
        if ub >= b_k {
            finalists.push((iv, sb, lb, pres_sk));
        }
    }
    if finalists.len() > 1024 {
        return Ok(None);
    }

    let need_refine = finalists.iter().any(|f| f.3 < u_unseen);
    let mut final_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> =
        Vec::with_capacity(finalists.len());

    if !need_refine {
        for (iv, sb, lb, _) in finalists {
            let iv_j = iv.map_or(JsonValue::Null, JsonValue::Int);
            let s_j = JsonValue::String(String::from_utf8_lossy(&sb).into_owned());
            let keys = if str_pos == 0 {
                vec![s_j, iv_j]
            } else {
                vec![iv_j, s_j]
            };
            final_rows.push((keys, vec![JsonValue::Int(lb as i64)]));
        }
    } else {
        // Refine missing `(seg_idx, finalist)` counts using O(log D) binary search on `d.dict`!
        let f_len = finalists.len();
        let mut f_map: CtFastHashMap<(Option<i64>, &[u8]), usize> =
            HashMap::with_capacity_and_hasher(f_len * 2, CtBuildHasher::default());
        for (fi, (iv, sb, _, _)) in finalists.iter().enumerate() {
            f_map.insert((*iv, sb.as_ref()), fi);
        }

        let mut seg_missing: Vec<(usize, Vec<usize>)> = Vec::new();
        let mut present = vec![false; f_len];
        for st in &seg_tops {
            if st.max_skipped == 0 {
                continue;
            }
            present.fill(false);
            for (iv, sb, _) in &st.top {
                if let Some(&fi) = f_map.get(&(*iv, sb.as_ref())) {
                    present[fi] = true;
                }
            }
            let missing: Vec<usize> = (0..f_len).filter(|&fi| !present[fi]).collect();
            if !missing.is_empty() {
                seg_missing.push((st.seg_idx, missing));
            }
        }

        let sm_ref = seg_missing.as_slice();
        let fin_ref = finalists.as_slice();
        let r_workers = ct_worker_count().min(sm_ref.len()).max(1);
        let refine_fb = AtomicBool::new(false);
        let next_sm = AtomicUsize::new(0);
        let partial_adds: Vec<Vec<u64>> = run_ct_workers(r_workers, |_| {
            let mut adds = vec![0u64; f_len];
            loop {
                if refine_fb.load(AtomicOrdering::Relaxed) {
                    break;
                }
                let pos = next_sm.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= sm_ref.len() {
                    break;
                }
                let (seg_idx, ref missing_fis) = sm_ref[pos];
                let seg = active_segs[seg_idx];
                let row_count = seg.row_count as usize;
                let mut file_opt: Option<CtsegReader> = None;
                let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::with_capacity(2);
                read_ctseg_raw_blocks_selective_lazy(
                    &mut file_opt,
                    seg,
                    &[str_cid],
                    None,
                    row_count,
                    &mut raw_cache,
                    schema,
                    key_ring,
                    block_cache,
                )?;
                let Some(str_raw) = raw_cache.get(&str_cid).cloned() else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                    &str_raw,
                    row_count,
                    block_cache,
                    seg,
                    schema,
                    str_cid,
                    key_ring,
                )?
                else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                // Binary search ONLY the missing finalist strings in `d.dict`!
                let mut code_targets: CtFastHashMap<u32, Vec<(Option<i64>, usize)>> =
                    HashMap::with_capacity_and_hasher(missing_fis.len(), CtBuildHasher::default());
                let mut min_code = u32::MAX;
                let mut max_code = 0u32;
                for &fi in missing_fis {
                    let target = fin_ref[fi].1.as_ref();
                    let lo = d.dict.partition_point(|&b| b < target);
                    let hi = d.dict.partition_point(|&b| b <= target);
                    for code in lo..hi {
                        let cu = code as u32;
                        min_code = min_code.min(cu);
                        max_code = max_code.max(cu);
                        code_targets.entry(cu).or_default().push((fin_ref[fi].0, fi));
                    }
                }
                if code_targets.is_empty() {
                    continue;
                }
                read_ctseg_raw_blocks_selective_lazy(
                    &mut file_opt,
                    seg,
                    &[int_cid],
                    None,
                    row_count,
                    &mut raw_cache,
                    schema,
                    key_ring,
                    block_cache,
                )?;
                let Some(int_raw) = raw_cache.get(&int_cid) else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let Some(int_view) = CtBlockView::parse_cached(
                    int_raw,
                    row_count,
                    block_cache,
                    seg,
                    schema,
                    int_cid,
                    key_ring,
                )?
                else {
                    refine_fb.store(true, AtomicOrdering::Relaxed);
                    break;
                };
                let int_nbm = int_view.null_bitmap();
                let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
                let mut c_buf = [0u64; 128];
                let mut i_buf = [0i64; 128];
                for t in 0..num_tiles {
                    let (tmin, tmax) = d.tile_minmax(t);
                    if tmax < min_code || tmin > max_code {
                        continue;
                    }
                    let t_start = t * CT_TILE_ROWS;
                    let t_end = (t_start + CT_TILE_ROWS).min(row_count);
                    let mut row = t_start;
                    while row < t_end {
                        let take = (t_end - row).min(128);
                        d.ids.unpack_range_u64(row, take, &mut c_buf[..take]);
                        let mut any = false;
                        for &c_u64 in &c_buf[..take] {
                            let c = c_u64 as u32;
                            if c >= min_code && c <= max_code && code_targets.contains_key(&c) {
                                any = true;
                                break;
                            }
                        }
                        if !any {
                            row += take;
                            continue;
                        }
                        int_view.unpack_i64_range(row, take, &mut i_buf[..take]);
                        for j in 0..take {
                            let r = row + j;
                            if d.is_null(r) {
                                continue;
                            }
                            let c = c_buf[j] as u32;
                            if c >= min_code
                                && c <= max_code
                                && let Some(targets) = code_targets.get(&c)
                            {
                                let iv = if int_nbm
                                    .is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0)
                                {
                                    None
                                } else {
                                    Some(i_buf[j])
                                };
                                for &(want_iv, fi) in targets {
                                    if want_iv == iv {
                                        adds[fi] += 1;
                                    }
                                }
                            }
                        }
                        row += take;
                    }
                }
            }
            Ok(adds)
        })?;

        if refine_fb.load(AtomicOrdering::Relaxed) {
            return Ok(None);
        }

        let mut exact_adds = vec![0u64; f_len];
        for pa in partial_adds {
            for (d, s) in exact_adds.iter_mut().zip(pa) {
                *d += s;
            }
        }
        for (fi, (iv, sb, lb, _)) in finalists.into_iter().enumerate() {
            let iv_j = iv.map_or(JsonValue::Null, JsonValue::Int);
            let s_j = JsonValue::String(String::from_utf8_lossy(&sb).into_owned());
            let keys = if str_pos == 0 {
                vec![s_j, iv_j]
            } else {
                vec![iv_j, s_j]
            };
            final_rows.push((keys, vec![JsonValue::Int((lb + exact_adds[fi]) as i64)]));
        }
    }

    final_rows.sort_by(|a, b| cmp_final_agg_rows(a, b, &tk.order_by));
    final_rows.truncate(k_lim);
    Ok(Some((final_rows, 0)))
}

// =============================================================================
// 5. Parallel Tiled Zero-Alloc Dict-Code Pre-Aggregation for Multi-Key `GROUP BY` (`Q39`!)
// =============================================================================

/// Borrowed view of an already-prepared & parsed segment for
/// [`try_execute_dict_code_group_by_on_parsed_segs`], allowing `execute_multi_seg_multi_int_str`
/// to fall back cleanly to `FlatMultiIntStrCountMap` on non-dict (`STR_TILED_ZSTD`) segments with
/// ZERO duplicate I/O, ZERO duplicate Phase-1 predicate evaluation, and ZERO duplicate dict parsing!
pub(in crate::storage::custom_tables) struct DictCodeGroupSegRef<'a, 'b> {
    pub(in crate::storage::custom_tables) row_count: usize,
    pub(in crate::storage::custom_tables) views: &'b [CtBlockView<'a>],
    pub(in crate::storage::custom_tables) bound_keys: &'b [BoundGroupKey<'b>],
    pub(in crate::storage::custom_tables) int_idxs: &'b [usize],
    pub(in crate::storage::custom_tables) str_idxs: &'b [usize],
    pub(in crate::storage::custom_tables) bound_pred: &'b BoundTilePlan<'a>,
    pub(in crate::storage::custom_tables) pgm_row_window: Option<(usize, usize)>,
    pub(in crate::storage::custom_tables) tile_range: (usize, usize),
    pub(in crate::storage::custom_tables) phase1_sels: Option<&'b [Vec<u16>]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct DictCodeTupleKey {
    ints: [i64; 3],
    codes: [u32; 2],
    int_nulls: u8,
}

#[inline(always)]
fn hash_dict_code_tuple(k: &DictCodeTupleKey) -> u64 {
    let mut h = (k.ints[0] as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (k.ints[1] as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (k.ints[2] as u64).wrapping_mul(0x94D0_49BB_1331_11EB)
        ^ (((k.codes[0] as u64) << 32) | (k.codes[1] as u64))
            .wrapping_mul(0xD6E8_FEB8_6659_FD93)
        ^ ((k.int_nulls as u64).wrapping_mul(0xA076_1D64_78BD_642F));
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94D0_49BB_1331_11EB);
    h ^ (h >> 31)
}

#[inline(always)]
fn hash_borrowed_group_key(
    ints: [i64; 3],
    int_nulls: u8,
    s0: Option<&[u8]>,
    s1: Option<&[u8]>,
) -> u64 {
    let h0 = match s0 {
        Some(b) => ct_hash_bytes(b),
        None => 0x517C_C1B7_2722_0A95,
    };
    let h1 = match s1 {
        Some(b) => ct_hash_bytes(b),
        None => 0x9E37_79B9_7F4A_7C15,
    };
    let mut h = (ints[0] as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ (ints[1] as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ (ints[2] as u64).wrapping_mul(0x94D0_49BB_1331_11EB)
        ^ h0.wrapping_mul(0xD6E8_FEB8_6659_FD93)
        ^ h1.rotate_left(17).wrapping_mul(0xA076_1D64_78BD_642F)
        ^ (int_nulls as u64);
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^= h >> 27;
    h ^ (h >> 31)
}

#[inline]
fn dict_code_count_desc_topk(top_k: Option<&CtAggTopK>) -> Option<(usize, bool)> {
    let tk = top_k?;
    if tk.limit == 0 || tk.limit > 65_536 || tk.order_by.is_empty() {
        return None;
    }
    let first = &tk.order_by[0];
    if first.is_group_key || first.index != 0 || !first.desc {
        return None;
    }
    Some((tk.limit, tk.order_by.len() == 1))
}

type DictCodeResolvedRow<'a> = ([i64; 3], u8, Option<&'a [u8]>, Option<&'a [u8]>, u64);

#[inline]
fn cmp_dict_code_resolved_row(
    a: &DictCodeResolvedRow<'_>,
    b: &DictCodeResolvedRow<'_>,
    key_order: &[(bool, u8)],
    order_by: &[CtAggOrderKey],
) -> std::cmp::Ordering {
    for ok in order_by {
        let ord = if !ok.is_group_key {
            a.4.cmp(&b.4)
        } else {
            let (is_str, slot) = key_order[ok.index];
            if is_str {
                let sa = if slot == 0 { a.2 } else { a.3 };
                let sb = if slot == 0 { b.2 } else { b.3 };
                match (sa, sb) {
                    (Some(x), Some(y)) => x.cmp(y),
                    (None, None) => std::cmp::Ordering::Equal,
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                }
            } else {
                let si = slot as usize;
                let na = (a.1 & (1u8 << si)) != 0;
                let nb = (b.1 & (1u8 << si)) != 0;
                match (na, nb) {
                    (false, false) => a.0[si].cmp(&b.0[si]),
                    (true, true) => std::cmp::Ordering::Equal,
                    (false, true) => std::cmp::Ordering::Less,
                    (true, false) => std::cmp::Ordering::Greater,
                }
            }
        };
        let ord = if ok.desc { ord.reverse() } else { ord };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    std::cmp::Ordering::Equal
}

#[inline]
fn materialize_dict_code_row(
    ints: [i64; 3],
    int_nulls: u8,
    s0: Option<&[u8]>,
    s1: Option<&[u8]>,
    cnt: u64,
    key_order: &[(bool, u8)],
) -> (Vec<JsonValue>, Vec<JsonValue>) {
    let mut gkey = Vec::with_capacity(key_order.len());
    for &(is_str, slot) in key_order {
        if is_str {
            let b_opt = if slot == 0 { s0 } else { s1 };
            match b_opt {
                Some(b) => gkey.push(JsonValue::String(String::from_utf8_lossy(b).into_owned())),
                None => gkey.push(JsonValue::Null),
            }
        } else {
            let si = slot as usize;
            if (int_nulls & (1u8 << si)) != 0 {
                gkey.push(JsonValue::Null);
            } else {
                gkey.push(JsonValue::Int(ints[si]));
            }
        }
    }
    (gkey, vec![JsonValue::Int(cnt as i64)])
}

/// 16-Core Parallel Tiled Zero-Allocation Dict-Code Engine on already-prepared & parsed segments
/// (`Q39`: `TraficSourceID, SearchEngineID, AdvEngineID, CASE WHEN ... THEN Referer ELSE '' END,
/// URL` + `COUNT(*)`):
/// - Parallelizes tile scanning across ALL CPU cores (`flat_tiles`) even on 1–2 active segments!
/// - Maps `CaseWhenIntEqAnd` `else_bytes` to its exact dictionary code when present in `dict`.
/// - When only 1 segment matches (`segs.len() == 1`): merges 32 lock-free shards in parallel and
///   extracts Top-K (`LIMIT K`) directly over `u32` dict codes — ZERO `Box<[u8]>`, ZERO string
///   hashing, resolving `dict[code]` ONLY for the final `<= K` winning rows!
/// - When `>= 2` segments match: merges per-segment `DictTupleKey` maps in parallel, then merges
///   across segments using zero-copy borrowed `&[u8]` slices into 32 parallel shards and extracts
///   Top-K BEFORE allocating any `String` / `JsonValue`!
pub(in crate::storage::custom_tables) fn try_execute_dict_code_group_by_on_parsed_segs<'a, 'b>(
    segs: &[DictCodeGroupSegRef<'a, 'b>],
    plan: &super::DictCodeGroupPlan<'_>,
) -> Result<Option<Vec<super::GroupAggRow>>> {
    let super::DictCodeGroupPlan {
        n_ints,
        n_strs,
        key_order,
        top_k,
    } = *plan;
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    if !(1..=3).contains(&n_ints) || !(1..=2).contains(&n_strs) {
        return Ok(None);
    }
    if segs.is_empty() {
        return Ok(Some(Vec::new()));
    }

    const ELSE_SENTINEL_CODE: u32 = u32::MAX - 1;
    const NULL_SENTINEL_CODE: u32 = u32::MAX;
    const SHARDS: usize = 32;
    const SHARD_MASK: usize = SHARDS - 1;

    enum DictStrSpec<'b> {
        Bare(usize),
        CaseWhen {
            conds: &'b [(usize, i64)],
            then_view: usize,
            else_bytes: &'b [u8],
            else_code: u32,
        },
    }

    struct SegDictExecSpec<'b> {
        int_views: [usize; 3],
        str_specs: Vec<DictStrSpec<'b>>,
    }

    let mut seg_specs: Vec<SegDictExecSpec<'b>> = Vec::with_capacity(segs.len());
    let mut flat_tiles: Vec<(usize, usize)> = Vec::new();
    let mut flat_work_rows = 0usize;
    let mut all_else_exact = true;

    for (seg_pos, s) in segs.iter().enumerate() {
        let mut int_views = [0usize; 3];
        for (ii, &gi) in s.int_idxs.iter().enumerate() {
            if let BoundGroupKey::Column(v) = s.bound_keys[gi]
                && s.views[v].is_int_col()
            {
                int_views[ii] = v;
            } else {
                return Ok(None);
            }
        }
        let mut str_specs: Vec<DictStrSpec<'b>> = Vec::with_capacity(s.str_idxs.len());
        for &gi in s.str_idxs {
            match &s.bound_keys[gi] {
                BoundGroupKey::Column(sv) if s.views[*sv].dict_entries().is_some() => {
                    str_specs.push(DictStrSpec::Bare(*sv));
                }
                BoundGroupKey::CaseWhenIntEqAnd {
                    conds,
                    then_view,
                    else_bytes,
                } if s.views[*then_view].dict_entries().is_some()
                    && conds.iter().all(|&(cv, _)| s.views[cv].is_int_col()) =>
                {
                    let (else_code, else_exact) = match &s.views[*then_view] {
                        CtBlockView::DictStrFdbp(d) if d.lex_sorted => (
                            d.find_dict_code(else_bytes)
                                .map(|c| c as u32)
                                .unwrap_or(ELSE_SENTINEL_CODE),
                            true,
                        ),
                        v => {
                            let dict = v.dict_entries().unwrap();
                            if dict.len() <= 256 {
                                (
                                    dict.iter()
                                        .position(|&b| b == else_bytes.as_slice())
                                        .map(|c| c as u32)
                                        .unwrap_or(ELSE_SENTINEL_CODE),
                                    true,
                                )
                            } else {
                                (ELSE_SENTINEL_CODE, false)
                            }
                        }
                    };
                    if !else_exact {
                        all_else_exact = false;
                    }
                    str_specs.push(DictStrSpec::CaseWhen {
                        conds: conds.as_slice(),
                        then_view: *then_view,
                        else_bytes: else_bytes.as_slice(),
                        else_code,
                    });
                }
                _ => return Ok(None),
            }
        }
        let (ts, te) = s.tile_range;
        for t in ts..te {
            let rows_in_t = if let Some(sels) = s.phase1_sels {
                sels[t].len()
            } else {
                (s.row_count - t * CT_TILE_ROWS).min(CT_TILE_ROWS)
            };
            if rows_in_t > 0 {
                flat_tiles.push((seg_pos, t));
                flat_work_rows = flat_work_rows.saturating_add(rows_in_t);
            }
        }
        seg_specs.push(SegDictExecSpec {
            int_views,
            str_specs,
        });
    }

    if flat_tiles.is_empty() {
        return Ok(Some(Vec::new()));
    }

    let num_segs = segs.len();
    let workers = ct_worker_count()
        .min(flat_tiles.len())
        .min(flat_work_rows.div_ceil(2048).max(1))
        .max(1);
    let next_ft = AtomicUsize::new(0);
    let ft_ref = flat_tiles.as_slice();
    let specs_ref = seg_specs.as_slice();
    let next_ref = &next_ft;

    // Phase 1: Parallel tiled work-stealing into per-worker `[seg_pos][shard]` maps of `DictTupleKey`.
    let mut worker_seg_shards: Vec<Vec<Vec<CtFastHashMap<DictCodeTupleKey, u64>>>> =
        run_ct_workers(workers, |_| {
            let mut local: Vec<Vec<CtFastHashMap<DictCodeTupleKey, u64>>> = (0..num_segs)
                .map(|_| {
                    (0..SHARDS)
                        .map(|_| HashMap::with_hasher(CtBuildHasher::default()))
                        .collect()
                })
                .collect();
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut i64_readers: Vec<CachedI64BlockReader> = Vec::new();
            let mut code_readers: Vec<CachedDictCodeBlockReader> = Vec::new();
            let mut str_cursors: Vec<CtTileStrCursor<'_>> = Vec::new();
            let mut last_seg: Option<usize> = None;

            loop {
                let pos = next_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if pos >= ft_ref.len() {
                    break;
                }
                let (seg_pos, t) = ft_ref[pos];
                let s = &segs[seg_pos];
                let spec = &specs_ref[seg_pos];
                if last_seg != Some(seg_pos) {
                    i64_readers.clear();
                    i64_readers.resize_with(s.views.len(), CachedI64BlockReader::new);
                    code_readers.clear();
                    code_readers.resize_with(s.views.len(), CachedDictCodeBlockReader::new);
                    str_cursors.clear();
                    str_cursors.resize_with(s.views.len(), CtTileStrCursor::new_empty);
                    last_seg = Some(seg_pos);
                }
                let views = s.views;
                let row_count = s.row_count;
                let int_views = spec.int_views;
                let str_specs = spec.str_specs.as_slice();
                let seg_shards = &mut local[seg_pos];

                run_tile_rows_sels_or_window(
                    t,
                    CT_TILE_ROWS,
                    row_count,
                    s.pgm_row_window,
                    s.phase1_sels,
                    s.bound_pred,
                    views,
                    &mut mask_buf,
                    &mut sel_buf,
                    &mut str_cursors,
                    |row, _| {
                        let mut ints = [0i64; 3];
                        let mut int_nulls = 0u8;
                        for ii in 0..(n_ints as usize) {
                            let v = int_views[ii];
                            match i64_readers[v].get(&views[v], row, row_count) {
                                Some(iv) => ints[ii] = iv,
                                None => int_nulls |= 1u8 << ii,
                            }
                        }
                        let mut codes = [NULL_SENTINEL_CODE; 2];
                        for (si, sp) in str_specs.iter().enumerate() {
                            codes[si] = match *sp {
                                DictStrSpec::Bare(sv) => {
                                    match code_readers[sv].get(&views[sv], row, row_count) {
                                        Some(c) => c as u32,
                                        None => NULL_SENTINEL_CODE,
                                    }
                                }
                                DictStrSpec::CaseWhen {
                                    conds,
                                    then_view,
                                    else_code,
                                    ..
                                } => {
                                    let mut cond_ok = true;
                                    for &(cv, target) in conds {
                                        if i64_readers[cv].get(&views[cv], row, row_count)
                                            != Some(target)
                                        {
                                            cond_ok = false;
                                            break;
                                        }
                                    }
                                    if cond_ok {
                                        match code_readers[then_view]
                                            .get(&views[then_view], row, row_count)
                                        {
                                            Some(c) => c as u32,
                                            None => NULL_SENTINEL_CODE,
                                        }
                                    } else {
                                        else_code
                                    }
                                }
                            };
                        }
                        let key = DictCodeTupleKey {
                            ints,
                            codes,
                            int_nulls,
                        };
                        let sh = ((hash_dict_code_tuple(&key) >> 56) as usize) & SHARD_MASK;
                        *seg_shards[sh].entry(key).or_insert(0) += 1;
                        Ok(())
                    },
                )?;
            }
            Ok(local)
        })?;

    // Helper: borrow `&[u8]` directly from `views[sv].dict_entries()` (ZERO heap alloc!).
    let resolve_code_borrowed =
        |seg_pos: usize, si: usize, code: u32| -> Option<&'b [u8]> {
            match code {
                NULL_SENTINEL_CODE => None,
                ELSE_SENTINEL_CODE => match specs_ref[seg_pos].str_specs[si] {
                    DictStrSpec::CaseWhen { else_bytes, .. } => Some(else_bytes),
                    DictStrSpec::Bare(_) => None,
                },
                c => {
                    let sv = match specs_ref[seg_pos].str_specs[si] {
                        DictStrSpec::Bare(v) | DictStrSpec::CaseWhen { then_view: v, .. } => v,
                    };
                    let dict = segs[seg_pos].views[sv].dict_entries().unwrap();
                    Some(dict[c as usize])
                }
            }
        };

    // Fast Path A: Single active segment with exact dict-code bijectivity -> ZERO string hashing,
    // ZERO `Box<[u8]>`, resolve `dict[code]` ONLY for the final `<= K` winners!
    if num_segs == 1 && all_else_exact {
        let mut by_shard: Vec<Vec<CtFastHashMap<DictCodeTupleKey, u64>>> =
            (0..SHARDS).map(|_| Vec::with_capacity(workers)).collect();
        for mut w in worker_seg_shards {
            let mut seg0 = w.pop().unwrap();
            for (sh, m) in seg0.drain(..).enumerate() {
                if !m.is_empty() {
                    by_shard[sh].push(m);
                }
            }
        }

        if let Some((k_lim, single_count_ord)) = dict_code_count_desc_topk(top_k) {
            let order_by = &top_k.unwrap().order_by;
            let merge_w = ct_worker_count().clamp(1, SHARDS);
            let next_sh = AtomicUsize::new(0);
            let next_sh_ref = &next_sh;
            let by_shard_ref: Vec<Mutex<Vec<CtFastHashMap<DictCodeTupleKey, u64>>>> =
                by_shard.into_iter().map(Mutex::new).collect();
            let bs_ref = by_shard_ref.as_slice();
            let worker_tops: Vec<Vec<(DictCodeTupleKey, u64)>> =
                run_ct_workers(merge_w, |_| {
                    let mut top: Vec<(DictCodeTupleKey, u64)> =
                        Vec::with_capacity(k_lim.min(2048).saturating_mul(2));
                    let cmp = |a: &(DictCodeTupleKey, u64), b: &(DictCodeTupleKey, u64)| {
                        if single_count_ord {
                            b.1.cmp(&a.1)
                        } else {
                            let ra = (
                                a.0.ints,
                                a.0.int_nulls,
                                resolve_code_borrowed(0, 0, a.0.codes[0]),
                                if n_strs == 2 {
                                    resolve_code_borrowed(0, 1, a.0.codes[1])
                                } else {
                                    None
                                },
                                a.1,
                            );
                            let rb = (
                                b.0.ints,
                                b.0.int_nulls,
                                resolve_code_borrowed(0, 0, b.0.codes[0]),
                                if n_strs == 2 {
                                    resolve_code_borrowed(0, 1, b.0.codes[1])
                                } else {
                                    None
                                },
                                b.1,
                            );
                            cmp_dict_code_resolved_row(&ra, &rb, key_order, order_by)
                        }
                    };
                    loop {
                        let sh = next_sh_ref.fetch_add(1, AtomicOrdering::Relaxed);
                        if sh >= SHARDS {
                            break;
                        }
                        let mut maps = std::mem::take(&mut *bs_ref[sh].lock().unwrap());
                        if maps.is_empty() {
                            continue;
                        }
                        let best_idx = maps
                            .iter()
                            .enumerate()
                            .max_by_key(|(_, m)| m.len())
                            .map(|(i, _)| i)
                            .unwrap_or(0);
                        let mut merged = maps.swap_remove(best_idx);
                        for m in maps {
                            for (k, c) in m {
                                *merged.entry(k).or_insert(0) += c;
                            }
                        }
                        for (k, c) in merged {
                            if top.len() == k_lim
                                && can_skip_count_topk(c, top[k_lim - 1].1, true, single_count_ord)
                            {
                                continue;
                            }
                            push_topk_auto(&mut top, k_lim, (k, c), &cmp);
                        }
                    }
                    Ok(finish_topk_vec(top, k_lim, &cmp))
                })?;

            let mut all_top: Vec<(DictCodeTupleKey, u64)> =
                Vec::with_capacity(worker_tops.iter().map(Vec::len).sum());
            for wt in worker_tops {
                all_top.extend(wt);
            }
            let cmp = |a: &(DictCodeTupleKey, u64), b: &(DictCodeTupleKey, u64)| {
                if single_count_ord {
                    b.1.cmp(&a.1)
                } else {
                    let ra = (
                        a.0.ints,
                        a.0.int_nulls,
                        resolve_code_borrowed(0, 0, a.0.codes[0]),
                        if n_strs == 2 {
                            resolve_code_borrowed(0, 1, a.0.codes[1])
                        } else {
                            None
                        },
                        a.1,
                    );
                    let rb = (
                        b.0.ints,
                        b.0.int_nulls,
                        resolve_code_borrowed(0, 0, b.0.codes[0]),
                        if n_strs == 2 {
                            resolve_code_borrowed(0, 1, b.0.codes[1])
                        } else {
                            None
                        },
                        b.1,
                    );
                    cmp_dict_code_resolved_row(&ra, &rb, key_order, order_by)
                }
            };
            let winners = finish_topk_vec(all_top, k_lim, &cmp);
            let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = winners
                .into_iter()
                .map(|(tk, cnt)| {
                    let s0 = resolve_code_borrowed(0, 0, tk.codes[0]);
                    let s1 = if n_strs == 2 {
                        resolve_code_borrowed(0, 1, tk.codes[1])
                    } else {
                        None
                    };
                    materialize_dict_code_row(tk.ints, tk.int_nulls, s0, s1, cnt, key_order)
                })
                .collect();
            return Ok(Some(rows));
        }

        // General single-segment finalization (no count-DESC top-K): merge shards and materialize.
        let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        for mut maps in by_shard {
            if maps.is_empty() {
                continue;
            }
            let best_idx = maps
                .iter()
                .enumerate()
                .max_by_key(|(_, m)| m.len())
                .map(|(i, _)| i)
                .unwrap_or(0);
            let mut merged = maps.swap_remove(best_idx);
            for m in maps {
                for (k, c) in m {
                    *merged.entry(k).or_insert(0) += c;
                }
            }
            rows.reserve(merged.len());
            for (tk, cnt) in merged {
                let s0 = resolve_code_borrowed(0, 0, tk.codes[0]);
                let s1 = if n_strs == 2 {
                    resolve_code_borrowed(0, 1, tk.codes[1])
                } else {
                    None
                };
                rows.push(materialize_dict_code_row(
                    tk.ints,
                    tk.int_nulls,
                    s0,
                    s1,
                    cnt,
                    key_order,
                ));
            }
        }
        apply_final_rows_topk(&mut rows, top_k);
        return Ok(Some(rows));
    }

    // Fast Path B: Multi-segment (or non-exact-else single segment) zero-`Box<[u8]>` merge!
    // Step 1: Merge per-`(seg_pos, shard)` worker maps in parallel and scatter into `SHARDS`
    // zero-copy borrowed `&[u8]` cross-segment buckets!
    type BorrowedKey<'x> = ([i64; 3], u8, Option<&'x [u8]>, Option<&'x [u8]>);
    let total_tasks = num_segs * SHARDS;
    let mut task_maps: Vec<Mutex<Vec<CtFastHashMap<DictCodeTupleKey, u64>>>> = (0..total_tasks)
        .map(|_| Mutex::new(Vec::with_capacity(workers)))
        .collect();
    for w in worker_seg_shards.iter_mut() {
        for (seg_pos, seg_vec) in w.iter_mut().enumerate() {
            for (sh, m) in seg_vec.iter_mut().enumerate() {
                if !m.is_empty() {
                    task_maps[seg_pos * SHARDS + sh]
                        .get_mut()
                        .unwrap()
                        .push(std::mem::take(m));
                }
            }
        }
    }

    let merge_w = ct_worker_count().min(total_tasks).max(1);
    let next_task = AtomicUsize::new(0);
    let next_task_ref = &next_task;
    let tm_ref = task_maps.as_slice();
    let global_scatter: Vec<Vec<Vec<(BorrowedKey<'b>, u64)>>> = run_ct_workers(merge_w, |_| {
        let mut g_buckets: Vec<Vec<(BorrowedKey<'b>, u64)>> =
            (0..SHARDS).map(|_| Vec::new()).collect();
        loop {
            let tid = next_task_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if tid >= total_tasks {
                break;
            }
            let seg_pos = tid / SHARDS;
            let mut maps = std::mem::take(&mut *tm_ref[tid].lock().unwrap());
            if maps.is_empty() {
                continue;
            }
            let best_idx = maps
                .iter()
                .enumerate()
                .max_by_key(|(_, m)| m.len())
                .map(|(i, _)| i)
                .unwrap_or(0);
            let mut seg_merged = maps.swap_remove(best_idx);
            for m in maps {
                for (k, c) in m {
                    *seg_merged.entry(k).or_insert(0) += c;
                }
            }
            for (tk, cnt) in seg_merged {
                let s0 = resolve_code_borrowed(seg_pos, 0, tk.codes[0]);
                let s1 = if n_strs == 2 {
                    resolve_code_borrowed(seg_pos, 1, tk.codes[1])
                } else {
                    None
                };
                let gh = hash_borrowed_group_key(tk.ints, tk.int_nulls, s0, s1);
                let gsh = ((gh >> 56) as usize) & SHARD_MASK;
                g_buckets[gsh].push(((tk.ints, tk.int_nulls, s0, s1), cnt));
            }
        }
        Ok(g_buckets)
    })?;

    type BorrowedShardChunk<'c> = Vec<(BorrowedKey<'c>, u64)>;
    let mut by_gshard: Vec<Mutex<Vec<BorrowedShardChunk<'b>>>> =
        (0..SHARDS).map(|_| Mutex::new(Vec::with_capacity(merge_w))).collect();
    for mut wb in global_scatter {
        for (gsh, v) in wb.drain(..).enumerate() {
            if !v.is_empty() {
                by_gshard[gsh].get_mut().unwrap().push(v);
            }
        }
    }

    // Step 2: Parallel cross-segment merge per global shard + pre-`JsonValue` Top-K extraction!
    let g_workers = ct_worker_count().clamp(1, SHARDS);
    let next_gsh = AtomicUsize::new(0);
    let next_gsh_ref = &next_gsh;
    let gsh_ref = by_gshard.as_slice();

    if let Some((k_lim, single_count_ord)) = dict_code_count_desc_topk(top_k) {
        let order_by = &top_k.unwrap().order_by;
        type TopCand<'x> = ([i64; 3], u8, Option<&'x [u8]>, Option<&'x [u8]>, u64);
        let worker_tops: Vec<Vec<TopCand<'b>>> = run_ct_workers(g_workers, |_| {
            let mut top: Vec<TopCand<'b>> = Vec::with_capacity(k_lim.min(2048).saturating_mul(2));
            let cmp = |a: &TopCand<'b>, b: &TopCand<'b>| {
                if single_count_ord {
                    b.4.cmp(&a.4)
                } else {
                    cmp_dict_code_resolved_row(a, b, key_order, order_by)
                }
            };
            loop {
                let gsh = next_gsh_ref.fetch_add(1, AtomicOrdering::Relaxed);
                if gsh >= SHARDS {
                    break;
                }
                let chunks = std::mem::take(&mut *gsh_ref[gsh].lock().unwrap());
                if chunks.is_empty() {
                    continue;
                }
                let est: usize = chunks.iter().map(Vec::len).sum();
                let mut map: CtFastHashMap<BorrowedKey<'b>, u64> =
                    HashMap::with_capacity_and_hasher(est.min(65_536), CtBuildHasher::default());
                for chunk in chunks {
                    for (k, c) in chunk {
                        *map.entry(k).or_insert(0) += c;
                    }
                }
                for ((ints, int_nulls, s0, s1), cnt) in map {
                    if top.len() == k_lim
                        && can_skip_count_topk(cnt, top[k_lim - 1].4, true, single_count_ord)
                    {
                        continue;
                    }
                    push_topk_auto(&mut top, k_lim, (ints, int_nulls, s0, s1, cnt), &cmp);
                }
            }
            Ok(finish_topk_vec(top, k_lim, &cmp))
        })?;

        let mut all_top: Vec<TopCand<'b>> =
            Vec::with_capacity(worker_tops.iter().map(Vec::len).sum());
        for wt in worker_tops {
            all_top.extend(wt);
        }
        let cmp = |a: &TopCand<'b>, b: &TopCand<'b>| {
            if single_count_ord {
                b.4.cmp(&a.4)
            } else {
                cmp_dict_code_resolved_row(a, b, key_order, order_by)
            }
        };
        let winners = finish_topk_vec(all_top, k_lim, &cmp);
        let rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = winners
            .into_iter()
            .map(|(ints, int_nulls, s0, s1, cnt)| {
                materialize_dict_code_row(ints, int_nulls, s0, s1, cnt, key_order)
            })
            .collect();
        return Ok(Some(rows));
    }

    let per_w_rows: Vec<Vec<(Vec<JsonValue>, Vec<JsonValue>)>> = run_ct_workers(g_workers, |_| {
        let mut local_rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();
        loop {
            let gsh = next_gsh_ref.fetch_add(1, AtomicOrdering::Relaxed);
            if gsh >= SHARDS {
                break;
            }
            let chunks = std::mem::take(&mut *gsh_ref[gsh].lock().unwrap());
            if chunks.is_empty() {
                continue;
            }
            let est: usize = chunks.iter().map(Vec::len).sum();
            let mut map: CtFastHashMap<BorrowedKey<'b>, u64> =
                HashMap::with_capacity_and_hasher(est.min(65_536), CtBuildHasher::default());
            for chunk in chunks {
                for (k, c) in chunk {
                    *map.entry(k).or_insert(0) += c;
                }
            }
            local_rows.reserve(map.len());
            for ((ints, int_nulls, s0, s1), cnt) in map {
                local_rows.push(materialize_dict_code_row(
                    ints, int_nulls, s0, s1, cnt, key_order,
                ));
            }
        }
        Ok(local_rows)
    })?;

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> =
        Vec::with_capacity(per_w_rows.iter().map(Vec::len).sum());
    for wr in per_w_rows {
        rows.extend(wr);
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some(rows))
}

/// Multi-segment dict-code pre-aggregation for wide `active_segs.len() >= ct_worker_count()`
/// Shape D queries (`1..=3 Ints + 1..=2 DictStr/DictStrFdbp + COUNT(*)`).
/// Probes segment 0 first so mixed/non-dict tables bail in `< 1 ms` without scanning all segments!
pub(in crate::storage::custom_tables) fn try_execute_multi_seg_dict_code_group_by(
    plan: &super::MultiSegDictCodeGroupPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    if ct_int_expr_legacy() {
        return Ok(None);
    }
    run_with_heavy_scan_gate_for_active_segs(plan.active_segs, 128 * 1024 * 1024, || {
        try_execute_multi_seg_dict_code_group_by_inner(plan)
    })
}

fn try_execute_multi_seg_dict_code_group_by_inner(
    plan: &super::MultiSegDictCodeGroupPlan<'_>,
) -> Result<Option<super::MultiSegAggResult>> {
    let super::MultiSegDictCodeGroupPlan {
        active_segs,
        schema,
        pred_plan,
        load_col_indices,
        group_keys,
        col_idx_by_low,
        group:
            super::DictCodeGroupPlan {
                n_ints,
                n_strs,
                key_order,
                top_k,
            },
        key_ring,
        block_cache,
    } = *plan;
    if !(1..=3).contains(&n_ints) || !(1..=2).contains(&n_strs) || active_segs.is_empty() {
        return Ok(None);
    }
    ct_query_check()?;
    let mut mem = CtMemGuard::current();
    mem.reserve(active_segs.len().saturating_mul(1024).max(4096))?;
    for gk in group_keys {
        if !matches!(
            gk,
            CustomGroupKey::Column(_) | CustomGroupKey::CaseWhenIntEqAnd { .. }
        ) {
            return Ok(None);
        }
    }

    const ELSE_SENTINEL_CODE: u32 = u32::MAX - 1;
    const NULL_SENTINEL_CODE: u32 = u32::MAX;

    let pgm_skipped = AtomicU64::new(0);
    let fallback = AtomicBool::new(false);
    let next_seg = AtomicUsize::new(0);
    let (seg_workers, per_seg_workers) = multi_seg_worker_plan(active_segs);

    type GlobalGroupKey = ([i64; 3], u8, Option<Box<[u8]>>, Option<Box<[u8]>>);
    let worker_maps: Vec<CtFastHashMap<GlobalGroupKey, u64>> = run_ct_workers(seg_workers, |_| {
        let mut global_local: CtFastHashMap<GlobalGroupKey, u64> =
            HashMap::with_capacity_and_hasher(1024, CtBuildHasher::default());
        let mut seg_map: CtFastHashMap<DictCodeTupleKey, u64> =
            HashMap::with_capacity_and_hasher(1024, CtBuildHasher::default());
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
            let Some(bound_keys) = bind_custom_group_keys_on_views(
                group_keys,
                schema,
                col_idx_by_low,
                &col_idx_to_view,
                &views,
            ) else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            let Some((int_idxs, str_idxs, seg_order)) =
                classify_multi_int_str_bound_keys(&bound_keys, &views)
            else {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            };
            if seg_order != key_order {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }

            let mut int_views = [0usize; 3];
            let mut all_ok = true;
            for (ii, &gi) in int_idxs.iter().enumerate() {
                if let BoundGroupKey::Column(v) = bound_keys[gi]
                    && views[v].is_int_col()
                {
                    int_views[ii] = v;
                } else {
                    all_ok = false;
                    break;
                }
            }
            enum DictStrSpec<'b> {
                Bare(usize),
                CaseWhen {
                    conds: &'b [(usize, i64)],
                    then_view: usize,
                    else_bytes: &'b [u8],
                },
            }
            let mut str_specs: Vec<DictStrSpec<'_>> = Vec::with_capacity(str_idxs.len());
            if all_ok {
                for &gi in &str_idxs {
                    match &bound_keys[gi] {
                        BoundGroupKey::Column(sv) if views[*sv].dict_entries().is_some() => {
                            str_specs.push(DictStrSpec::Bare(*sv));
                        }
                        BoundGroupKey::CaseWhenIntEqAnd {
                            conds,
                            then_view,
                            else_bytes,
                        } if views[*then_view].dict_entries().is_some()
                            && conds.iter().all(|&(cv, _)| views[cv].is_int_col()) =>
                        {
                            str_specs.push(DictStrSpec::CaseWhen {
                                conds: conds.as_slice(),
                                then_view: *then_view,
                                else_bytes: else_bytes.as_slice(),
                            });
                        }
                        _ => {
                            all_ok = false;
                            break;
                        }
                    }
                }
            }
            if !all_ok {
                fallback.store(true, AtomicOrdering::Relaxed);
                break;
            }

            let bound_pred =
                BoundTilePlan::bind_for_seg_if_needed(phase1_sels.is_none(), pred_plan, &col_idx_to_view, &views, seg, schema);
            if bound_pred.always_false {
                continue;
            }
            let sels_ref = phase1_sels.as_deref();

            seg_map.clear();
            let mut mask_buf = Vec::new();
            let mut sel_buf = Vec::new();
            let mut i64_readers: Vec<CachedI64BlockReader> = (0..views.len())
                .map(|_| CachedI64BlockReader::new())
                .collect();
            let mut code_readers: Vec<CachedDictCodeBlockReader> = (0..views.len())
                .map(|_| CachedDictCodeBlockReader::new())
                .collect();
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
                    |row, _| {
                        let mut ints = [0i64; 3];
                        let mut int_nulls = 0u8;
                        for ii in 0..(n_ints as usize) {
                            let v = int_views[ii];
                            match i64_readers[v].get(&views[v], row, row_count) {
                                Some(iv) => ints[ii] = iv,
                                None => int_nulls |= 1u8 << ii,
                            }
                        }
                        let mut codes = [NULL_SENTINEL_CODE; 2];
                        for (si, spec) in str_specs.iter().enumerate() {
                            codes[si] = match *spec {
                                DictStrSpec::Bare(sv) => {
                                    match code_readers[sv].get(&views[sv], row, row_count) {
                                        Some(c) => c as u32,
                                        None => NULL_SENTINEL_CODE,
                                    }
                                }
                                DictStrSpec::CaseWhen {
                                    conds, then_view, ..
                                } => {
                                    let mut cond_ok = true;
                                    for &(cv, target) in conds {
                                        if i64_readers[cv].get(&views[cv], row, row_count)
                                            != Some(target)
                                        {
                                            cond_ok = false;
                                            break;
                                        }
                                    }
                                    if cond_ok {
                                        match code_readers[then_view]
                                            .get(&views[then_view], row, row_count)
                                        {
                                            Some(c) => c as u32,
                                            None => NULL_SENTINEL_CODE,
                                        }
                                    } else {
                                        ELSE_SENTINEL_CODE
                                    }
                                }
                            };
                        }
                        let key = DictCodeTupleKey {
                            ints,
                            codes,
                            int_nulls,
                        };
                        *seg_map.entry(key).or_insert(0) += 1;
                        Ok(())
                    },
                )?;
            }

            let resolve_code = |spec: &DictStrSpec<'_>, code: u32| -> Option<Box<[u8]>> {
                match code {
                    NULL_SENTINEL_CODE => None,
                    ELSE_SENTINEL_CODE => match *spec {
                        DictStrSpec::CaseWhen { else_bytes, .. } => {
                            Some(else_bytes.to_vec().into_boxed_slice())
                        }
                        DictStrSpec::Bare(_) => None,
                    },
                    c => {
                        let sv = match *spec {
                            DictStrSpec::Bare(v) | DictStrSpec::CaseWhen { then_view: v, .. } => v,
                        };
                        let dict = views[sv].dict_entries().unwrap();
                        Some(dict[c as usize].to_vec().into_boxed_slice())
                    }
                }
            };

            for (tk, cnt) in seg_map.drain() {
                let s0 = resolve_code(&str_specs[0], tk.codes[0]);
                let s1 = if n_strs == 2 {
                    resolve_code(&str_specs[1], tk.codes[1])
                } else {
                    None
                };
                *global_local
                    .entry((tk.ints, tk.int_nulls, s0, s1))
                    .or_insert(0) += cnt;
            }
        }

        if local_sk > 0 {
            pgm_skipped.fetch_add(local_sk, AtomicOrdering::Relaxed);
        }
        Ok(global_local)
    })?;

    if fallback.load(AtomicOrdering::Relaxed) {
        return Ok(None);
    }
    let total_sk = pgm_skipped.load(AtomicOrdering::Relaxed);

    let mut iter = worker_maps.into_iter();
    let mut merged = iter
        .next()
        .unwrap_or_else(|| HashMap::with_hasher(CtBuildHasher::default()));
    for wm in iter {
        for (k, c) in wm {
            *merged.entry(k).or_insert(0) += c;
        }
    }

    if let Some((k_lim, single_count_ord)) = dict_code_count_desc_topk(top_k) {
        let order_by = &top_k.unwrap().order_by;
        let mut top: Vec<(GlobalGroupKey, u64)> =
            Vec::with_capacity(k_lim.min(2048).saturating_mul(2));
        let cmp = |a: &(GlobalGroupKey, u64), b: &(GlobalGroupKey, u64)| {
            if single_count_ord {
                b.1.cmp(&a.1)
            } else {
                let ra = (a.0.0, a.0.1, a.0.2.as_deref(), a.0.3.as_deref(), a.1);
                let rb = (b.0.0, b.0.1, b.0.2.as_deref(), b.0.3.as_deref(), b.1);
                cmp_dict_code_resolved_row(&ra, &rb, key_order, order_by)
            }
        };
        for (k, cnt) in merged {
            if top.len() == k_lim
                && can_skip_count_topk(cnt, top[k_lim - 1].1, true, single_count_ord)
            {
                continue;
            }
            push_topk_auto(&mut top, k_lim, (k, cnt), &cmp);
        }
        let winners = finish_topk_vec(top, k_lim, &cmp);
        let rows = winners
            .into_iter()
            .map(|((ints, int_nulls, s0, s1), cnt)| {
                materialize_dict_code_row(
                    ints,
                    int_nulls,
                    s0.as_deref(),
                    s1.as_deref(),
                    cnt,
                    key_order,
                )
            })
            .collect();
        return Ok(Some((rows, total_sk)));
    }

    let mut rows: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::with_capacity(merged.len());
    for ((ints, int_nulls, s0, s1), cnt) in merged {
        rows.push(materialize_dict_code_row(
            ints,
            int_nulls,
            s0.as_deref(),
            s1.as_deref(),
            cnt,
            key_order,
        ));
    }
    apply_final_rows_topk(&mut rows, top_k);
    Ok(Some((rows, total_sk)))
}
