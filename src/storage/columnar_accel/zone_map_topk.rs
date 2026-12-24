//! Zone-map-sorted bounded-wave Top-K execution with dictionary-trigram filtering.

use super::super::*;

// =============================================================================
// 2. Zone-Map-Sorted Bounded-Wave Top-K with Dict-Trigram `LIKE` (`Q23`, `Q24`, `Q25`, `Q26`)
// =============================================================================

/// Zone-map-sorted bounded-wave Top-K engine for multi-segment filtered
/// `ORDER BY <int|temporal> [ASC|DESC] LIMIT K`:
/// - `candidate_segs` is ALREADY sorted by `order_col` zone map (`min` ASC / `max` DESC).
/// - Processes segments in bounded parallel waves (wave 0 = 4, wave 1+ = 8), NEVER reading all 139
///   segments upfront!
/// - Between waves AND before opening each segment inside a wave, checks `seg.zone_map` against the
///   global Top-K cutoff and prunes all remaining segments immediately with ZERO disk reads!
/// - Inside each active segment:
///   - When a tight cutoff is already established: loads ONLY `order_col` first, prunes 128-row
///     BP128 blocks against `cutoff` (if 0 blocks survive -> skips segment WITHOUT loading filter
///     columns!), and evaluates sparse surviving rows directly with a persistent per-segment cache.
///   - When a positive `LIKE` targets a `DictStrFdbp` column: uses `trigram_candidate_chunk_mask` +
///     L1 bitset to skip 0-match segments completely (ZERO BP128 unpack, ZERO `order_col` read!),
///     or collects tiny `matching_row_ids` and reads `order_col` ONLY for matching tiles/rows!
///   - Otherwise: sorts the segment's 128-row `order_col` blocks best-first and evaluates in batches
///     with a PERSISTENT per-segment `raw_cache` (eliminating the `Q23`/`Q24` cache-drop regression!).
pub(in crate::storage::custom_tables) fn try_zone_map_wave_topk(
    req: &super::ZoneMapWaveTopKPlan<'_>,
    heap: &mut BinaryHeap<TopKHeapItem>,
    saved_ord_blocks: &mut HashMap<usize, Arc<Vec<u8>>>,
    pruned_segs_out: &mut u64,
) -> Result<bool> {
    let super::ZoneMapWaveTopKPlan {
        segs_slice,
        candidate_segs,
        schema,
        ord_def,
        order_is_temporal,
        desc,
        limit,
        preds,
        plan,
        key_ring,
        block_cache,
    } = *req;
    if ct_int_expr_legacy()
        || candidate_segs.len() < 2
        || limit == 0
        || limit > 1024
        || plan.is_empty()
        || plan.has_extra()
        || !is_declared_int_or_datetime(&ord_def.col_type)
    {
        return Ok(false);
    }
    ct_query_check()?;
    let order_tkind = CtTemporalKind::from_col_type(&ord_def.col_type);
    let order_temporal_v2 = order_is_temporal && !legacy_ct_temporal_apply();
    let mut mem = CtMemGuard::current();
    mem.reserve(limit.saturating_mul(128).max(4096))?;

    let mut pred_col_indices: Vec<usize> = Vec::new();
    plan.collect_declared_col_indices(&mut pred_col_indices);
    pred_col_indices.sort_unstable();
    pred_col_indices.dedup();

    let null_beats_non_null = !desc;
    let mut any_seg_has_nulls = false;
    for &(seg_idx, _, all_non_null) in candidate_segs {
        let seg = &segs_slice[seg_idx];
        if seg.is_remote() || !seg.text_indexes.is_empty() {
            return Ok(false);
        }
        if schema
            .col_cleared_before_seq
            .get(&ord_def.col_id)
            .is_some_and(|&c| c > seg.min_write_seq)
        {
            return Ok(false);
        }
        let Some(entry) = seg.cols_by_id.get(&ord_def.col_id) else {
            return Ok(false);
        };
        if entry.col_type != ord_def.col_type {
            return Ok(false);
        }
        if !all_non_null {
            if null_beats_non_null {
                return Ok(false);
            }
            any_seg_has_nulls = true;
        }
        if order_is_temporal {
            let Some(zm) = entry.zone_map.as_ref() else {
                return Ok(false);
            };
            let ok_scale = if order_temporal_v2 {
                match zm {
                    ZoneMapRange::Int { min, max } => temporal_int_ns_bounds_signed_for_mode(
                        *min,
                        *max,
                        order_tkind,
                        entry.temporal_zm_mode,
                    )
                    .is_some(),
                    _ => false,
                }
            } else {
                match zm {
                    ZoneMapRange::Int { min, max } => temporal_int_ns_bounds(*min, *max).is_some(),
                    ZoneMapRange::UInt { min, max } => {
                        temporal_uint_ns_bounds(*min, *max).is_some()
                    }
                    _ => false,
                }
            };
            if !ok_scale {
                return Ok(false);
            }
        }
        for &ci in &pred_col_indices {
            let cdef = &schema.columns[ci];
            if schema
                .col_cleared_before_seq
                .get(&cdef.col_id)
                .is_some_and(|&c| c > seg.min_write_seq)
            {
                return Ok(false);
            }
            if !seg
                .cols_by_id
                .get(&cdef.col_id)
                .is_some_and(|e| e.col_type == cdef.col_type)
            {
                return Ok(false);
            }
        }
    }

    if !desc
        && !any_seg_has_nulls
        && heap.len() >= limit
        && matches!(heap.peek().unwrap().key, TopKKey::Null)
    {
        *pruned_segs_out += candidate_segs.len() as u64;
        return Ok(true);
    }

    #[inline(always)]
    fn i64_to_ord_u64(
        v: i64,
        is_temporal: bool,
        temporal_v2: bool,
        tkind: CtTemporalKind,
    ) -> Option<u64> {
        if temporal_v2 {
            tkind.i64_to_ns_signed(v).map(|ns| (ns as u64) ^ (1u64 << 63))
        } else if is_temporal {
            epoch_i64_to_ns(v)
        } else {
            Some((v as u64) ^ (1u64 << 63))
        }
    }

    #[inline(always)]
    fn key_to_ord_u64(k: &TopKKey, is_temporal: bool, temporal_v2: bool) -> Option<u64> {
        match *k {
            TopKKey::Int(v) if !is_temporal => Some((v as u64) ^ (1u64 << 63)),
            TopKKey::Temporal(Some(ns), _) if temporal_v2 => Some((ns as u64) ^ (1u64 << 63)),
            TopKKey::TsNs(ns) if is_temporal && !temporal_v2 => Some(ns),
            _ => None,
        }
    }

    #[inline(always)]
    fn make_i64_topk_key(
        v: i64,
        is_temporal: bool,
        temporal_v2: bool,
        tkind: CtTemporalKind,
    ) -> TopKKey {
        if temporal_v2 {
            TopKKey::Temporal(tkind.i64_to_ns_signed(v), Some(TemporalRawTie::Int(v)))
        } else if is_temporal {
            match epoch_i64_to_ns(v) {
                Some(ns) => TopKKey::TsNs(ns),
                None => TopKKey::Int(v),
            }
        } else {
            TopKKey::Int(v)
        }
    }

    // Identify primary positive `LIKE` column (if pure conjunctive plan has one) for dict-trigram path.
    let primary_like_col_idx: Option<usize> = if plan.col_cmps.is_empty() && plan.or_groups.is_empty()
    {
        plan.groups.iter().find_map(|g| {
            let PredColTarget::Declared(ci) = g.target else {
                return None;
            };
            let has_pos_like = g.ops.iter().any(|op| {
                matches!(
                    op,
                    CompiledPredOp::Like(cl)
                        if !cl.negated && !matches!(cl.kind, CompiledLikeKind::MatchAll)
                )
            });
            has_pos_like.then_some(ci)
        })
    } else {
        None
    };

    let mut work_heap = heap.clone();
    let shared_cutoff = AtomicU64::new(if desc { 0u64 } else { u64::MAX });
    let cutoff_valid = AtomicBool::new(false);

    let sync_cutoff_from_heap = |h: &BinaryHeap<TopKHeapItem>| {
        if h.len() >= limit
            && let Some(co) =
                key_to_ord_u64(&h.peek().unwrap().key, order_is_temporal, order_temporal_v2)
        {
            if desc {
                shared_cutoff.fetch_max(co, AtomicOrdering::Relaxed);
            } else {
                shared_cutoff.fetch_min(co, AtomicOrdering::Relaxed);
            }
            cutoff_valid.store(true, AtomicOrdering::Release);
        }
    };
    sync_cutoff_from_heap(&work_heap);

    let can_beat = |h: &BinaryHeap<TopKHeapItem>, key: &TopKKey, loc: TopKLoc| -> bool {
        if h.len() < limit {
            return true;
        }
        let worst = h.peek().unwrap();
        let key_cmp = if desc {
            worst.key.cmp(key)
        } else {
            key.cmp(&worst.key)
        };
        key_cmp.then_with(|| loc.cmp(&worst.loc)) == Ordering::Less
    };
    let push_cand = |h: &mut BinaryHeap<TopKHeapItem>, key: TopKKey, loc: TopKLoc| {
        let item = TopKHeapItem { key, loc, desc };
        if h.len() < limit {
            h.push(item);
        } else if let Some(worst) = h.peek()
            && item < *worst
        {
            h.pop();
            h.push(item);
        }
    };

    let all_cands_non_null = candidate_segs.iter().all(|&(_, _, nn)| nn);
    let mut wave_start = 0usize;
    let mut wave_idx = 0usize;
    let mut bail_fallback = false;
    let mut wave_saved_ord: HashMap<usize, Arc<Vec<u8>>> = HashMap::new();
    let max_workers = ct_worker_count();

    while wave_start < candidate_segs.len() {
        // Between-wave exact zone-map pruning!
        if work_heap.len() >= limit
            && let Some(ref seg_bound) = candidate_segs[wave_start].1
        {
            let worst = &work_heap.peek().unwrap().key;
            if desc && *seg_bound < *worst {
                *pruned_segs_out += (candidate_segs.len() - wave_start) as u64;
                break;
            }
            if !desc && all_cands_non_null && *seg_bound > *worst {
                *pruned_segs_out += (candidate_segs.len() - wave_start) as u64;
                break;
            }
        }

        let target_wave_sz = if wave_idx == 0 {
            4usize
        } else {
            8usize
        }
        .min(max_workers.max(1));
        let wave_end = (wave_start + target_wave_sz).min(candidate_segs.len());
        let wave_slice = &candidate_segs[wave_start..wave_end];
        let wave_workers = wave_slice.len().min(max_workers).max(1);

        struct WaveSegOut {
            seg_idx: usize,
            hits: Vec<(usize, TopKKey)>,
            ord_raw: Option<Arc<Vec<u8>>>,
            pruned: bool,
            ok: bool,
        }

        let shared_co_ref = &shared_cutoff;
        let co_valid_ref = &cutoff_valid;

        let wave_res: Vec<WaveSegOut> = run_ct_tasks(wave_slice.len(), wave_workers, |wi| {
            let (seg_idx, ref bound_opt, all_non_null) = wave_slice[wi];
            let seg = &segs_slice[seg_idx];

            // Pre-segment zone-map pruning against live `shared_cutoff` (ZERO disk I/O!).
            if co_valid_ref.load(AtomicOrdering::Acquire)
                && let Some(sb_key) = bound_opt
                && let Some(sb) =
                    key_to_ord_u64(sb_key, order_is_temporal, order_temporal_v2)
            {
                let cur = shared_co_ref.load(AtomicOrdering::Relaxed);
                if (desc && sb < cur) || (!desc && all_non_null && sb > cur) {
                    return Ok(WaveSegOut {
                        seg_idx,
                        hits: Vec::new(),
                        ord_raw: None,
                        pruned: true,
                        ok: true,
                    });
                }
            }

            let row_count = seg.row_count as usize;
            let (win_lo, win_hi) = match resolve_pgm_row_window(seg, schema, plan) {
                PgmWindowOutcome::Empty => {
                    return Ok(WaveSegOut {
                        seg_idx,
                        hits: Vec::new(),
                        ord_raw: None,
                        pruned: false,
                        ok: true,
                    });
                }
                PgmWindowOutcome::Full => (0usize, row_count),
                PgmWindowOutcome::Window(lo, hi) => (lo, hi.min(row_count)),
            };
            if win_lo >= win_hi {
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: true,
                });
            }

            // Drop segment-universal tautologies before evaluating predicates.
            let kept_preds_owned: Option<Vec<CtColPred>>;
            let kept_plan_owned: Option<CompiledCtPlan<'_>>;
            let mut all_tautology = false;
            let eff_plan: &CompiledCtPlan<'_> = if preds
                .iter()
                .any(|p| segment_satisfies_pred_universally(seg, schema, p))
            {
                let kept: Vec<CtColPred> = preds
                    .iter()
                    .filter(|p| !segment_satisfies_pred_universally(seg, schema, p))
                    .cloned()
                    .collect();
                if kept.is_empty() {
                    all_tautology = true;
                    plan
                } else {
                    kept_preds_owned = Some(kept);
                    let Some(ep) =
                        compile_ct_pred_plan(schema, kept_preds_owned.as_deref().unwrap())
                    else {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: true,
                        });
                    };
                    kept_plan_owned = Some(ep);
                    kept_plan_owned.as_ref().unwrap()
                }
            } else {
                plan
            };

            let mut file_opt: Option<CtsegReader> = None;
            let mut raw_cache: HashMap<u32, Arc<Vec<u8>>> = HashMap::new();
            let mut local_heap: BinaryHeap<TopKHeapItem> = BinaryHeap::with_capacity(limit + 1);

            let live_cutoff = |h: &BinaryHeap<TopKHeapItem>| -> Option<u64> {
                let mut co = if co_valid_ref.load(AtomicOrdering::Acquire) {
                    Some(shared_co_ref.load(AtomicOrdering::Relaxed))
                } else {
                    None
                };
                if h.len() >= limit
                    && let Some(lco) =
                        key_to_ord_u64(&h.peek().unwrap().key, order_is_temporal, order_temporal_v2)
                {
                    co = Some(match co {
                        None => lco,
                        Some(g) => if desc { g.max(lco) } else { g.min(lco) },
                    });
                }
                co
            };

            let publish_local = |h: &BinaryHeap<TopKHeapItem>| {
                if h.len() >= limit
                    && let Some(lco) =
                        key_to_ord_u64(&h.peek().unwrap().key, order_is_temporal, order_temporal_v2)
                {
                    if desc {
                        shared_co_ref.fetch_max(lco, AtomicOrdering::Relaxed);
                    } else {
                        shared_co_ref.fetch_min(lco, AtomicOrdering::Relaxed);
                    }
                    co_valid_ref.store(true, AtomicOrdering::Release);
                }
            };

            // Fast Mode B (Dict-Trigram `LIKE` first when no tight cutoff yet!):
            // If `primary_like_col_idx` is `COL_ENC_DICT_STR_FDBP` and cutoff isn't tight yet,
            // load ONLY the LIKE column first, prune via `trigram_candidate_chunk_mask`, skip
            // 0-match segments with ZERO BP128 unpack and ZERO `order_col` read!
            let try_like_first = !all_tautology
                && !co_valid_ref.load(AtomicOrdering::Acquire)
                && primary_like_col_idx.is_some();
            if try_like_first
                && let Some(like_ci) = primary_like_col_idx
            {
                let like_cid = schema.columns[like_ci].col_id;
                let num_tiles = row_count.div_ceil(CT_TILE_ROWS);
                let like_ops: &[CompiledPredOp<'_>] = eff_plan
                    .groups
                    .iter()
                    .find(|g| g.target == PredColTarget::Declared(like_ci))
                    .map_or(&[], |g| g.ops.as_slice());

                // Cold `V2_SUPERBLOCKS` partial-superblock LIKE path (`Q23`!): skips reading &
                // decompressing non-matching superblocks (and skips BP128 completely on 0 matches!).
                let sb_rows_opt: Option<Vec<u32>> = if like_ops.len() == 1
                    && !raw_cache.contains_key(&like_cid)
                    && let CompiledPredOp::Like(cl) = &like_ops[0]
                    && !cl.negated
                    && !matches!(cl.kind, CompiledLikeKind::MatchAll)
                {
                    try_eval_fdbp_v2_like_superblocks_matching_rows(
                        seg,
                        schema,
                        like_cid,
                        cl,
                        win_lo,
                        win_hi,
                        key_ring,
                        block_cache,
                    )?
                } else {
                    None
                };

                let mode_b_rows: Option<Vec<u32>> = if let Some(rows) = sb_rows_opt {
                    Some(rows)
                } else {
                    let pgm_at = if win_lo > 0 || win_hi < row_count {
                        let mut at = vec![false; num_tiles];
                        let ts = win_lo / CT_TILE_ROWS;
                        let te = win_hi.div_ceil(CT_TILE_ROWS).min(num_tiles);
                        at[ts..te].fill(true);
                        Some(at)
                    } else {
                        None
                    };
                    read_ctseg_raw_blocks_selective_lazy(
                        &mut file_opt,
                        seg,
                        &[like_cid],
                        pgm_at.as_deref(),
                        row_count,
                        &mut raw_cache,
                        schema,
                        key_ring,
                        block_cache,
                    )?;
                    if !like_ops.is_empty()
                        && let Some(like_raw) = raw_cache.get(&like_cid).cloned()
                        && like_raw.first().copied() == Some(COL_ENC_DICT_STR_FDBP)
                        && let Some(CtBlockView::DictStrFdbp(d)) = CtBlockView::parse_cached(
                            &like_raw,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            like_cid,
                            key_ring,
                        )?
                    {
                        let (bits_opt, bounds_opt, contig_opt, empty) =
                            dict_fdbp_match_bitset(&d, like_ops, false);
                        if empty {
                            Some(Vec::new())
                        } else {
                            let mut matching_rows: Vec<u32> = Vec::new();
                            let ts = win_lo / CT_TILE_ROWS;
                            let te = win_hi.div_ceil(CT_TILE_ROWS).min(num_tiles);
                            let mut ubuf = [0u64; 128];
                            for t in ts..te {
                                let (tmin, tmax) = d.tile_minmax(t);
                                if let Some((bmin, bmax)) = bounds_opt
                                    && (tmax < bmin || tmin > bmax)
                                {
                                    continue;
                                }
                                let t_start = (t * CT_TILE_ROWS).max(win_lo);
                                let t_end = ((t + 1) * CT_TILE_ROWS).min(win_hi);
                                let mut row = t_start;
                                while row < t_end {
                                    let take = (t_end - row).min(128);
                                    d.ids.unpack_range_u64(row, take, &mut ubuf[..take]);
                                    for (j, &c_u64) in ubuf[..take].iter().enumerate() {
                                        let r = row + j;
                                        if d.is_null(r) {
                                            continue;
                                        }
                                        let c = c_u64 as usize;
                                        let matched = if let Some((lo, hi)) = contig_opt {
                                            c >= lo as usize && c <= hi as usize
                                        } else if let Some(ref bits) = bits_opt {
                                            dict_bitset_test(bits, c)
                                        } else {
                                            false
                                        };
                                        if matched {
                                            matching_rows.push(r as u32);
                                        }
                                    }
                                    row += take;
                                }
                            }
                            Some(matching_rows)
                        }
                    } else {
                        None
                    }
                };
                if let Some(matching_rows) = mode_b_rows {
                    {
                        if matching_rows.is_empty() {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: true,
                            });
                        }
                        // Evaluate any remaining predicate columns ONLY on `matching_rows`!
                        let has_other_preds = eff_plan
                            .groups
                            .iter()
                            .any(|g| g.target != PredColTarget::Declared(like_ci));
                        let final_rows: Vec<u32> = if has_other_preds {
                            let Some(sels) = filter_doc_ids_to_tile_sels_with_residual_ex(
                                &mut file_opt,
                                seg,
                                schema,
                                eff_plan,
                                &matching_rows,
                                None,
                                &mut raw_cache,
                                None,
                                false,
                                key_ring,
                                block_cache,
                            )?
                            else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            let mut out = Vec::new();
                            for (t, sel) in sels.iter().enumerate() {
                                let base = t * CT_TILE_ROWS;
                                for &off in sel {
                                    out.push((base + off as usize) as u32);
                                }
                            }
                            out
                        } else {
                            matching_rows
                        };
                        if final_rows.is_empty() {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: true,
                            });
                        }
                        // Load `order_col` ONLY for tiles containing `final_rows`!
                        let ord_at = if num_tiles >= 2 && final_rows.len() < row_count {
                            let mut at = vec![false; num_tiles];
                            for &r in &final_rows {
                                at[(r as usize) / CT_TILE_ROWS] = true;
                            }
                            at.iter().any(|&a| !a).then_some(at)
                        } else {
                            None
                        };
                        read_ctseg_raw_blocks_selective_lazy(
                            &mut file_opt,
                            seg,
                            &[ord_def.col_id],
                            ord_at.as_deref(),
                            row_count,
                            &mut raw_cache,
                            schema,
                            key_ring,
                            block_cache,
                        )?;
                        let Some(ord_raw) = raw_cache.get(&ord_def.col_id).cloned() else {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: false,
                            });
                        };
                        let Some(ord_view) = CtBlockView::parse_cached(
                            &ord_raw,
                            row_count,
                            block_cache,
                            seg,
                            schema,
                            ord_def.col_id,
                            key_ring,
                        )?
                        else {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: false,
                            });
                        };
                        let mut i64_reader = CachedI64BlockReader::new();
                        for &r_u32 in &final_rows {
                            let r = r_u32 as usize;
                            let Some(v) = i64_reader.get(&ord_view, r, row_count) else {
                                continue;
                            };
                            let Some(vk) = i64_to_ord_u64(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            if let Some(co) = live_cutoff(&local_heap)
                                && ((!desc && vk > co) || (desc && vk < co))
                            {
                                continue;
                            }
                            let key = make_i64_topk_key(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            );
                            let loc = TopKLoc::Segment(seg_idx, r);
                            if can_beat(&local_heap, &key, loc) {
                                push_cand(&mut local_heap, key, loc);
                                publish_local(&local_heap);
                            }
                        }
                        let hits: Vec<(usize, TopKKey)> = local_heap
                            .into_iter()
                            .filter_map(|item| match item.loc {
                                TopKLoc::Segment(_, r) => Some((r, item.key)),
                                _ => None,
                            })
                            .collect();
                        let saved = (!hits.is_empty()).then_some(ord_raw);
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits,
                            ord_raw: saved,
                            pruned: false,
                            ok: true,
                        });
                    }
                }
            }

            // Mode A / Mode C: Load `order_col` first, extract 128-row block bounds, prune against
            // live `cutoff`, and evaluate surviving blocks in best-bound order with persistent cache!
            read_ctseg_raw_blocks_selective_lazy(
                &mut file_opt,
                seg,
                &[ord_def.col_id],
                None,
                row_count,
                &mut raw_cache,
                schema,
                key_ring,
                block_cache,
            )?;
            let Some(ord_raw) = raw_cache.get(&ord_def.col_id).cloned() else {
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: false,
                });
            };
            let Some(ord_view) = CtBlockView::parse_cached(
                &ord_raw,
                row_count,
                block_cache,
                seg,
                schema,
                ord_def.col_id,
                key_ring,
            )?
            else {
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: false,
                });
            };

            #[derive(Clone, Copy)]
            struct SegBlk {
                bound: u64,
                other_bound: u64,
                block_idx: u32,
            }
            let init_co = live_cutoff(&local_heap);
            let mut seg_blocks: Vec<SegBlk> = Vec::new();
            match &ord_view {
                CtBlockView::Int64Bp128(p) => {
                    if p.null_bm.is_some() && null_beats_non_null {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: false,
                        });
                    }
                    let bp_blocks = p.bp.blocks();
                    let is_signed = p.bp.is_signed();
                    let b_start = win_lo / 128;
                    let b_end = win_hi.div_ceil(128).min(bp_blocks.len());
                    seg_blocks.reserve(b_end.saturating_sub(b_start));
                    for (rel, meta) in bp_blocks[b_start..b_end].iter().enumerate() {
                        if !is_signed
                            && meta.max_val > i64::MAX as u64
                            && meta.min_val <= i64::MAX as u64
                        {
                            return Ok(WaveSegOut {
                                seg_idx,
                                hits: Vec::new(),
                                ord_raw: None,
                                pruned: false,
                                ok: false,
                            });
                        }
                        let (bmin_i, bmax_i) = if p.scale == 1 {
                            (meta.min_val as i64, meta.max_val as i64)
                        } else {
                            let Some((mn, mx)) = p.block_signed_minmax(b_start + rel) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            (mn, mx)
                        };
                        let (bmin_k, bmax_k) = if order_temporal_v2 {
                            let zm_mode = seg
                                .cols_by_id
                                .get(&ord_def.col_id)
                                .map_or(TemporalZmMode::Legacy, |e| e.temporal_zm_mode);
                            let Some((lo, hi)) = temporal_int_ns_bounds_signed_for_mode(
                                bmin_i,
                                bmax_i,
                                order_tkind,
                                zm_mode,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            ((lo as u64) ^ (1u64 << 63), (hi as u64) ^ (1u64 << 63))
                        } else if order_is_temporal {
                            let Some((lo, hi)) = temporal_int_ns_bounds(bmin_i, bmax_i) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            (lo, hi)
                        } else {
                            (
                                (bmin_i as u64) ^ (1u64 << 63),
                                (bmax_i as u64) ^ (1u64 << 63),
                            )
                        };
                        let (bound, other_bound) = if desc {
                            (bmax_k, bmin_k)
                        } else {
                            (bmin_k, bmax_k)
                        };
                        if let Some(co) = init_co
                            && ((!desc && bound > co) || (desc && bound < co))
                        {
                            continue;
                        }
                        seg_blocks.push(SegBlk {
                            bound,
                            other_bound,
                            block_idx: (b_start + rel) as u32,
                        });
                    }
                }
                CtBlockView::Int64 { null_bm, data } => {
                    if null_bm.is_some() && null_beats_non_null {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: false,
                        });
                    }
                    let n_blks = row_count.div_ceil(128);
                    let b_start = win_lo / 128;
                    let b_end = win_hi.div_ceil(128).min(n_blks);
                    seg_blocks.reserve(b_end.saturating_sub(b_start));
                    for b in b_start..b_end {
                        let r_lo = (b * 128).max(win_lo);
                        let r_hi = ((b + 1) * 128).min(win_hi);
                        let mut mn = i64::MAX;
                        let mut mx = i64::MIN;
                        let mut any_nn = false;
                        for r in r_lo..r_hi {
                            if let Some(bm) = null_bm
                                && (bm[r >> 3] & (1u8 << (r & 7))) != 0
                            {
                                continue;
                            }
                            let off = r * 8;
                            let v = i64::from_le_bytes(data[off..off + 8].try_into().unwrap());
                            mn = mn.min(v);
                            mx = mx.max(v);
                            any_nn = true;
                        }
                        if !any_nn {
                            continue;
                        }
                        let (bmin_k, bmax_k) = if order_temporal_v2 {
                            let zm_mode = seg
                                .cols_by_id
                                .get(&ord_def.col_id)
                                .map_or(TemporalZmMode::Legacy, |e| e.temporal_zm_mode);
                            let Some((lo, hi)) = temporal_int_ns_bounds_signed_for_mode(
                                mn,
                                mx,
                                order_tkind,
                                zm_mode,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            ((lo as u64) ^ (1u64 << 63), (hi as u64) ^ (1u64 << 63))
                        } else if order_is_temporal {
                            let Some((lo, hi)) = temporal_int_ns_bounds(mn, mx) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            (lo, hi)
                        } else {
                            ((mn as u64) ^ (1u64 << 63), (mx as u64) ^ (1u64 << 63))
                        };
                        let (bound, other_bound) = if desc {
                            (bmax_k, bmin_k)
                        } else {
                            (bmin_k, bmax_k)
                        };
                        if let Some(co) = init_co
                            && ((!desc && bound > co) || (desc && bound < co))
                        {
                            continue;
                        }
                        seg_blocks.push(SegBlk {
                            bound,
                            other_bound,
                            block_idx: b as u32,
                        });
                    }
                }
                _ => {
                    return Ok(WaveSegOut {
                        seg_idx,
                        hits: Vec::new(),
                        ord_raw: None,
                        pruned: false,
                        ok: false,
                    });
                }
            }

            if seg_blocks.is_empty() {
                // ZERO blocks survive `cutoff` -> SKIP SEGMENT WITHOUT READING ANY FILTER COLUMN!
                return Ok(WaveSegOut {
                    seg_idx,
                    hits: Vec::new(),
                    ord_raw: None,
                    pruned: false,
                    ok: true,
                });
            }

            // Sort this segment's surviving blocks in best-bound order!
            if desc {
                seg_blocks.sort_unstable_by(|a, b| {
                    b.bound
                        .cmp(&a.bound)
                        .then_with(|| a.block_idx.cmp(&b.block_idx))
                });
            } else {
                seg_blocks.sort_unstable_by(|a, b| {
                    a.bound
                        .cmp(&b.bound)
                        .then_with(|| a.block_idx.cmp(&b.block_idx))
                });
            }

            // Evaluate blocks in growing batches while RETAINING `raw_cache` across batches
            // (eliminating the `Q23`/`Q24` repeated-decode regression!).
            let ord_nbm = ord_view.null_bitmap();
            let mut blk_i64 = [0i64; 128];
            let mut i64_reader = CachedI64BlockReader::new();
            let mut cursor = 0usize;
            let mut batch_sz = limit.clamp(16, 64);

            while cursor < seg_blocks.len() {
                let cur_co = live_cutoff(&local_heap);
                if let Some(co) = cur_co
                    && ((!desc && seg_blocks[cursor].bound > co)
                        || (desc && seg_blocks[cursor].bound < co))
                {
                    break;
                }
                let take = batch_sz.min(seg_blocks.len() - cursor);
                let mut batch_blks: Vec<SegBlk> = seg_blocks[cursor..cursor + take]
                    .iter()
                    .copied()
                    .filter(|gb| match cur_co {
                        None => true,
                        Some(co) => (!desc && gb.bound <= co) || (desc && gb.bound >= co),
                    })
                    .collect();
                cursor += take;
                if batch_blks.is_empty() {
                    break;
                }
                batch_blks.sort_unstable_by_key(|b| b.block_idx);

                let mut batch_docs: Vec<u32> = Vec::with_capacity(batch_blks.len() * 128);
                for gb in batch_blks {
                    let b = gb.block_idx as usize;
                    let r_lo = (b * 128).max(win_lo);
                    let r_hi = (b * 128 + 128).min(win_hi);
                    if r_lo >= r_hi {
                        continue;
                    }
                    let whole_ok = match cur_co {
                        None => true,
                        Some(co) => {
                            (!desc && gb.other_bound <= co) || (desc && gb.other_bound >= co)
                        }
                    };
                    if whole_ok {
                        if let Some(bm) = ord_nbm {
                            for r in r_lo..r_hi {
                                if (bm[r >> 3] & (1u8 << (r & 7))) == 0 {
                                    batch_docs.push(r as u32);
                                }
                            }
                        } else {
                            for r in r_lo..r_hi {
                                batch_docs.push(r as u32);
                            }
                        }
                    } else {
                        let co = cur_co.unwrap();
                        let n = r_hi - r_lo;
                        ord_view.unpack_i64_range(r_lo, n, &mut blk_i64[..n]);
                        for (j, &v) in blk_i64[..n].iter().enumerate() {
                            let r = r_lo + j;
                            if ord_nbm.is_some_and(|bm| (bm[r >> 3] & (1u8 << (r & 7))) != 0) {
                                continue;
                            }
                            let Some(vk) = i64_to_ord_u64(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            ) else {
                                return Ok(WaveSegOut {
                                    seg_idx,
                                    hits: Vec::new(),
                                    ord_raw: None,
                                    pruned: false,
                                    ok: false,
                                });
                            };
                            if (!desc && vk <= co) || (desc && vk >= co) {
                                batch_docs.push(r as u32);
                            }
                        }
                    }
                }
                if batch_docs.is_empty() {
                    continue;
                }

                if all_tautology {
                    for &d_u32 in &batch_docs {
                        let r = d_u32 as usize;
                        if let Some(v) = i64_reader.get(&ord_view, r, row_count) {
                            let key = make_i64_topk_key(
                                v,
                                order_is_temporal,
                                order_temporal_v2,
                                order_tkind,
                            );
                            let loc = TopKLoc::Segment(seg_idx, r);
                            if can_beat(&local_heap, &key, loc) {
                                push_cand(&mut local_heap, key, loc);
                                publish_local(&local_heap);
                            }
                        }
                    }
                } else {
                    // Keep predicate blocks cached in `raw_cache` across batches in this segment!
                    let keep_set: HashSet<u32> = pred_col_indices
                        .iter()
                        .map(|&ci| schema.columns[ci].col_id)
                        .collect();
                    let Some(sels) = filter_doc_ids_to_tile_sels_with_residual_ex(
                        &mut file_opt,
                        seg,
                        schema,
                        eff_plan,
                        &batch_docs,
                        Some(&keep_set),
                        &mut raw_cache,
                        None,
                        false,
                        key_ring,
                        block_cache,
                    )?
                    else {
                        return Ok(WaveSegOut {
                            seg_idx,
                            hits: Vec::new(),
                            ord_raw: None,
                            pruned: false,
                            ok: false,
                        });
                    };
                    for (t, sel) in sels.iter().enumerate() {
                        if sel.is_empty() {
                            continue;
                        }
                        let t_start = t * CT_TILE_ROWS;
                        for &off in sel {
                            let r = t_start + off as usize;
                            if let Some(v) = i64_reader.get(&ord_view, r, row_count) {
                                let key = make_i64_topk_key(
                                    v,
                                    order_is_temporal,
                                    order_temporal_v2,
                                    order_tkind,
                                );
                                let loc = TopKLoc::Segment(seg_idx, r);
                                if can_beat(&local_heap, &key, loc) {
                                    push_cand(&mut local_heap, key, loc);
                                    publish_local(&local_heap);
                                }
                            }
                        }
                    }
                }

                if local_heap.len() < limit {
                    batch_sz = (batch_sz * 2).min(512);
                }
            }

            let hits: Vec<(usize, TopKKey)> = local_heap
                .into_iter()
                .filter_map(|item| match item.loc {
                    TopKLoc::Segment(_, r) => Some((r, item.key)),
                    _ => None,
                })
                .collect();
            let saved = (!hits.is_empty()).then_some(ord_raw);
            Ok(WaveSegOut {
                seg_idx,
                hits,
                ord_raw: saved,
                pruned: false,
                ok: true,
            })
        })?;

        for out in wave_res {
            if !out.ok {
                bail_fallback = true;
                break;
            }
            if out.pruned {
                *pruned_segs_out += 1;
                continue;
            }
            for (r, key) in out.hits {
                let loc = TopKLoc::Segment(out.seg_idx, r);
                if can_beat(&work_heap, &key, loc) {
                    push_cand(&mut work_heap, key, loc);
                }
            }
            if let Some(raw) = out.ord_raw {
                wave_saved_ord.insert(out.seg_idx, raw);
            }
        }
        if bail_fallback {
            return Ok(false);
        }

        sync_cutoff_from_heap(&work_heap);
        wave_start = wave_end;
        wave_idx += 1;
    }

    if any_seg_has_nulls && work_heap.len() < limit {
        return Ok(false);
    }

    for item in &work_heap {
        if let TopKLoc::Segment(s, _) = item.loc
            && let Some(raw) = wave_saved_ord.remove(&s)
        {
            saved_ord_blocks.insert(s, raw);
        }
    }
    *heap = work_heap;
    Ok(true)
}
