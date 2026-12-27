//! Optimistic local compaction. Plans own immutable input snapshots and
//! reserved segment IDs. Only manifest publication mutates the active catalog.
use super::*;
use crate::storage::fst_index::max_tidx_file_bytes;
use std::collections::{HashMap, HashSet};

const MAX_SPANS_PER_COMPACTED_SEG: usize = 131_072;

fn seg_tidx_disk_bytes(seg: &ColumnarSegment) -> u64 {
    fs::metadata(tidx_path_for_segment(&seg.path))
        .map(|m| m.len())
        .unwrap_or(0)
}

pub(crate) struct HotMergePlan {
    pub report: HotCompactionReport,
    dir: PathBuf,
    key_ring: Option<KeyRing>,
    merkle: Option<crate::storage::merkle_dag::MerkleReadHandle>,
    segments: Vec<Arc<ColumnarSegment>>,
    batches: Vec<Vec<usize>>,
    reclaim: Vec<usize>,
    first_id: u64,
    reserved_ids: u64,
    mmap_cap: usize,
    compression_profile: CompressionProfile,
    write_order: bool,
    lww_read_dedup_needed: bool,
    lww_tombstones: Option<(
        crate::engine::LwwTombstoneSnapshot,
        Option<KeyRing>,
        LwwTombstoneMergePolicy,
    )>,
}

pub(crate) struct HotMergeOutput {
    pub inputs: Vec<Arc<ColumnarSegment>>,
    pub segments: Vec<ColumnarSegment>,
    pub reclaimed_from: HashMap<u64, u64>,
    pub superseded_refs: Vec<crate::model::ids::Hash256>,
    row_sources: Vec<Vec<(u64, u32)>>,
    pub dropped_tombstones: usize,
    pub lww_tombstone_lookup_failed: bool,
    pub lww_tombstone_kept_marked_rows: bool,
    pub dropped_by_lww_tombstone_marks: usize,
    pub lww_tombstone_kept_late_count: usize,
    pub lww_tombstone_kept_late_sample: Vec<String>,
}

struct MergedRow {
    merger: crate::model::span::SpanLwwMerger,
    source: (u64, u32),
}

impl Drop for HotMergeOutput {
    fn drop(&mut self) {
        // On abort, including changed deletion vectors, discard staged files.
        for seg in &self.segments {
            seg.mark_unlink_on_drop();
        }
    }
}

impl ColumnarStore {
    pub(crate) fn plan_hot_merge(
        &mut self,
        reclaim_deletes: bool,
        allow_reconcile: bool,
        pinned: impl Fn(u64) -> bool,
    ) -> Result<HotMergePlan> {
        self.plan_hot_merge_with_barriers(reclaim_deletes, allow_reconcile, true, pinned, &[])
    }

    pub(crate) fn plan_hot_merge_with_barriers(
        &mut self,
        reclaim_deletes: bool,
        allow_reconcile: bool,
        lww_read_dedup_needed: bool,
        pinned: impl Fn(u64) -> bool,
        watermark_barriers: &[u64],
    ) -> Result<HotMergePlan> {
        const MAX_SPANS_PER_COMPACTION_BATCH: usize = 262_144;
        const MAX_DISK_BYTES_PER_COMPACTED_SEG: u64 = 96 * 1024 * 1024;
        // Leave headroom below the shared `.tidx` reader cap so merged FST dictionaries and
        // optional TIXE envelopes stay safely inside the limit without wasted merge passes.
        let tidx_batch_budget = (max_tidx_file_bytes() / 4).saturating_mul(3).max(1);
        let write_order = self.stores_in_write_order();
        let (active_batches, merging, reclaim) = if !write_order {
            let mut by_bucket: std::collections::BTreeMap<usize, Vec<usize>> =
                std::collections::BTreeMap::new();
            for (idx, s) in self.segments.iter().enumerate() {
                if !s.is_cold_remote()
                    && !pinned(s.zonemap.segment_id)
                    && (s.zonemap.row_count as usize) < MAX_SPANS_PER_COMPACTED_SEG
                    && s.file_size_bytes < MAX_DISK_BYTES_PER_COMPACTED_SEG
                    && seg_tidx_disk_bytes(s) < tidx_batch_budget
                    && let Some(bucket) = segment_watermark_bucket(
                        s.zonemap.min_lsn,
                        s.zonemap.max_lsn,
                        watermark_barriers,
                    )
                {
                    by_bucket.entry(bucket).or_default().push(idx);
                }
            }
            let mut batches: Vec<Vec<usize>> = Vec::new();
            for (_, small_hot_indices) in by_bucket {
                let mut curr_batch: Vec<usize> = Vec::new();
                let mut curr_rows = 0usize;
                let mut curr_bytes = 0u64;
                let mut curr_tidx_bytes = 0u64;
                for idx in small_hot_indices {
                    let rc = self.segments[idx].zonemap.row_count as usize;
                    let sz = self.segments[idx].file_size_bytes;
                    let tidx_sz = seg_tidx_disk_bytes(&self.segments[idx]);
                    if !curr_batch.is_empty()
                        && (curr_rows + rc > MAX_SPANS_PER_COMPACTION_BATCH
                            || curr_bytes.saturating_add(sz) > MAX_DISK_BYTES_PER_COMPACTED_SEG
                            || curr_tidx_bytes.saturating_add(tidx_sz) > tidx_batch_budget)
                    {
                        batches.push(std::mem::take(&mut curr_batch));
                        curr_rows = 0;
                        curr_bytes = 0;
                        curr_tidx_bytes = 0;
                    }
                    curr_batch.push(idx);
                    curr_rows += rc;
                    curr_bytes = curr_bytes.saturating_add(sz);
                    curr_tidx_bytes = curr_tidx_bytes.saturating_add(tidx_sz);
                }
                if !curr_batch.is_empty() {
                    batches.push(curr_batch);
                }
            }
            let active_batches: Vec<Vec<usize>> =
                batches.into_iter().filter(|b| b.len() >= 2).collect();
            let merging: HashSet<usize> = active_batches.iter().flatten().copied().collect();
            let reclaim: Vec<usize> = self
                .segments
                .iter()
                .enumerate()
                .filter_map(|(idx, s)| {
                    (reclaim_deletes
                        && !merging.contains(&idx)
                        && !s.is_cold_remote()
                        && s.deleted_row_count() != 0
                        && !pinned(s.zonemap.segment_id))
                    .then_some(idx)
                })
                .collect();
            (active_batches, merging, reclaim)
        } else if lww_read_dedup_needed && !self.pending_cold.is_empty() {
            eprintln!(
                "[trajectdb] compaction (hot_merge): merging waits until the cold store is attached ({} pending cold segment(s))",
                self.pending_cold.len()
            );
            let active_batches: Vec<Vec<usize>> = Vec::new();
            let merging: HashSet<usize> = HashSet::new();
            let reclaim: Vec<usize> = self
                .segments
                .iter()
                .enumerate()
                .filter_map(|(idx, s)| {
                    (reclaim_deletes
                        && !s.is_cold_remote()
                        && s.deleted_row_count() != 0
                        && s.live_row_count() == 0
                        && !pinned(s.zonemap.segment_id))
                    .then_some(idx)
                })
                .collect();
            (active_batches, merging, reclaim)
        } else {
            let (all_sorted, runs, run_issues) = write_order_runs(
                &self.segments,
                |s| (s.zonemap.min_lsn, segment_write_order_key(s)),
                |s| {
                    if !s.is_cold_remote()
                        && !pinned(s.zonemap.segment_id)
                        && (s.zonemap.row_count as usize) < MAX_SPANS_PER_COMPACTED_SEG
                        && s.file_size_bytes < MAX_DISK_BYTES_PER_COMPACTED_SEG
                        && seg_tidx_disk_bytes(s) < tidx_batch_budget
                    {
                        segment_watermark_bucket(
                            s.zonemap.min_lsn,
                            s.zonemap.max_lsn,
                            watermark_barriers,
                        )
                    } else {
                        None
                    }
                },
            );
            run_issues.log_if_overlap_stopped_merge("hot_merge");

            let active_batches = plan_bounded_write_order_batches(
                &self.segments,
                &all_sorted,
                &runs,
                2,
                MAX_SPANS_PER_COMPACTION_BATCH,
                MAX_DISK_BYTES_PER_COMPACTED_SEG,
                tidx_batch_budget,
                seg_tidx_disk_bytes,
            );
            let merging: HashSet<usize> = active_batches.iter().flatten().copied().collect();
            let reclaim: Vec<usize> = self
                .segments
                .iter()
                .enumerate()
                .filter_map(|(idx, s)| {
                    (reclaim_deletes
                        && !merging.contains(&idx)
                        && !s.is_cold_remote()
                        && s.deleted_row_count() != 0
                        && !pinned(s.zonemap.segment_id))
                    .then_some(idx)
                })
                .collect();
            (active_batches, merging, reclaim)
        };
        let fully_reconciled = allow_reconcile
            && active_batches.len() == 1
            && active_batches[0].len() == self.segments.len()
            && self.pending_cold.is_empty();

        // Reserve extra segment IDs so adaptive `.tidx`-cap chunk splitting never runs out of IDs.
        let compacted = merging.len() + reclaim.len();
        let reserved_ids = if compacted == 0 {
            0
        } else {
            (compacted as u64).saturating_mul(16).max(64)
        };
        let first_id = self.next_segment_id;
        self.next_segment_id = first_id
            .checked_add(reserved_ids)
            .ok_or_else(|| DbError::Storage("segment ID space exhausted".into()))?;
        Ok(HotMergePlan {
            report: HotCompactionReport {
                compacted,
                fully_reconciled,
            },
            dir: self.dir.clone(),
            key_ring: self.key_ring.clone(),
            merkle: self.merkle_handle.clone(),
            segments: self.snapshot_segments(),
            batches: active_batches,
            reclaim,
            first_id,
            reserved_ids,
            mmap_cap: self.max_mmap_segments,
            compression_profile: self.compression_profile,
            write_order,
            lww_read_dedup_needed,
            lww_tombstones: None,
        })
    }
}

impl HotMergePlan {
    pub(crate) fn set_lww_tombstones(
        &mut self,
        snapshot: crate::engine::LwwTombstoneSnapshot,
        key_ring: Option<KeyRing>,
        policy: LwwTombstoneMergePolicy,
    ) {
        self.lww_tombstones = Some((snapshot, key_ring, policy));
    }

    pub(crate) fn has_barrier_conflict(&self, watermark_barriers: &[u64]) -> bool {
        if watermark_barriers.is_empty() {
            return false;
        }
        self.batches.iter().any(|batch| {
            let Some(&first_idx) = batch.first() else {
                return false;
            };
            let first = segment_watermark_bucket(
                self.segments[first_idx].zonemap.min_lsn,
                self.segments[first_idx].zonemap.max_lsn,
                watermark_barriers,
            );
            first.is_none()
                || batch.iter().any(|&idx| {
                    segment_watermark_bucket(
                        self.segments[idx].zonemap.min_lsn,
                        self.segments[idx].zonemap.max_lsn,
                        watermark_barriers,
                    ) != first
                })
        })
    }

    pub fn build(&self) -> Result<HotMergeOutput> {
        self.build_cancellable(None)
    }

    pub fn build_cancellable(
        &self,
        shutdown_cancel: Option<&std::sync::atomic::AtomicBool>,
    ) -> Result<HotMergeOutput> {
        let check_shutdown = || -> Result<()> {
            if shutdown_cancel.is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire)) {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            Ok(())
        };
        check_shutdown()?;
        let effective_reclaim: Vec<usize> =
            if !self.write_order || !self.lww_read_dedup_needed || self.reclaim.is_empty() {
                self.reclaim.clone()
            } else {
                let merging_set: HashSet<usize> =
                    self.batches.iter().flatten().copied().collect();
                let reclaim_set: HashSet<usize> = self.reclaim.iter().copied().collect();
                let mut all_sorted: Vec<usize> = (0..self.segments.len()).collect();
                all_sorted.sort_by_key(|&idx| segment_write_order_key(&self.segments[idx]));

                let mut id_mask = ColMask::default();
                id_mask.add(ColMask::TRACE_ID);
                id_mask.add(ColMask::SPAN_ID);

                let mut keep_reclaim: Vec<usize> = Vec::with_capacity(self.reclaim.len());
                let mut g_start = 0usize;
                while g_start < all_sorted.len() {
                    let grp_lsn = self.segments[all_sorted[g_start]].zonemap.max_lsn;
                    let mut g_end = g_start + 1;
                    while g_end < all_sorted.len()
                        && self.segments[all_sorted[g_end]].zonemap.max_lsn == grp_lsn
                    {
                        g_end += 1;
                    }
                    // Walk each equal-max_lsn group from its LAST file to its FIRST.
                    // Track later files that stay (neither rewritten in this pass nor in a batch).
                    let mut staying: Vec<usize> = Vec::new();
                    for &idx in all_sorted[g_start..g_end].iter().rev() {
                        if merging_set.contains(&idx) {
                            continue;
                        }
                        let seg = &self.segments[idx];
                        if !reclaim_set.contains(&idx) {
                            if seg.live_row_count() > 0 {
                                staying.push(idx);
                            }
                            continue;
                        }
                        if seg.live_row_count() == 0 {
                            keep_reclaim.push(idx);
                            continue;
                        }
                        if staying.is_empty() {
                            keep_reclaim.push(idx);
                            continue;
                        }
                        check_shutdown()?;
                        let has_conflict = (|| -> Result<bool> {
                            let Ok(proj) = seg.read_projected_columns(id_mask) else {
                                return Ok(true);
                            };
                            let (Some(tids), Some(sids)) =
                                (proj.trace_ids.as_ref(), proj.span_ids.as_ref())
                            else {
                                return Ok(true);
                            };
                            let lim = tids.len().min(sids.len());
                            let mut live_pairs: HashSet<(TraceId, SpanId)> = HashSet::new();
                            for r in 0..lim {
                                if !seg.is_row_deleted(r) {
                                    live_pairs.insert((tids[r], sids[r]));
                                }
                            }
                            if live_pairs.is_empty() {
                                return Ok(false);
                            }
                            for &stay_idx in &staying {
                                check_shutdown()?;
                                let later = &self.segments[stay_idx];
                                if later.live_row_count() == 0 {
                                    continue;
                                }
                                if later.verify_legacy_crc_before_prune().is_err() {
                                    return Ok(true);
                                }
                                let bloom_hit = live_pairs.iter().any(|(tid, sid)| {
                                    later.zonemap.may_match_trace(tid)
                                        && later.zonemap.may_match_span(sid)
                                });
                                if !bloom_hit {
                                    continue;
                                }
                                // Off-lock: cold files are really read here rather than failing
                                // open on a Bloom hit. Any read error counts as a conflict.
                                match later.read_projected_columns(id_mask) {
                                    Ok(lproj) => {
                                        let (Some(ltids), Some(lsids)) =
                                            (lproj.trace_ids.as_ref(), lproj.span_ids.as_ref())
                                        else {
                                            return Ok(true);
                                        };
                                        let llim = ltids.len().min(lsids.len());
                                        for r in 0..llim {
                                            if !later.is_row_deleted(r)
                                                && live_pairs.contains(&(ltids[r], lsids[r]))
                                            {
                                                return Ok(true);
                                            }
                                        }
                                    }
                                    Err(_) => return Ok(true),
                                }
                            }
                            Ok(false)
                        })()?;
                        if has_conflict {
                            eprintln!(
                                "[trajectdb] vacuum: skipping delete reclaim on seg {} (max_lsn={}) because a later staying segment in the same max_lsn group may hold a living copy of the same span",
                                seg.zonemap.segment_id, seg.zonemap.max_lsn,
                            );
                            staying.push(idx);
                        } else {
                            keep_reclaim.push(idx);
                        }
                    }
                    g_start = g_end;
                }
                keep_reclaim
            };

        let mut output = HotMergeOutput {
            inputs: self
                .batches
                .iter()
                .flatten()
                .chain(effective_reclaim.iter())
                .map(|&idx| self.segments[idx].clone())
                .collect(),
            segments: Vec::new(),
            reclaimed_from: HashMap::new(),
            superseded_refs: Vec::new(),
            row_sources: Vec::new(),
            dropped_tombstones: 0,
            lww_tombstone_lookup_failed: false,
            lww_tombstone_kept_marked_rows: false,
            dropped_by_lww_tombstone_marks: 0,
            lww_tombstone_kept_late_count: 0,
            lww_tombstone_kept_late_sample: Vec::new(),
        };
        let mut lww_tomb_state = LwwTombstonePassState::default();
        let mut next_offset = 0u64;
        let write_bounded = |out: &mut HotMergeOutput,
                             next_off: &mut u64,
                             spans: &[Span],
                             sources: Vec<(u64, u32)>,
                             min_lsn: u64,
                             max_lsn: u64,
                             replaces_segment_id: Option<u64>|
         -> Result<Vec<u64>> {
            debug_assert_eq!(spans.len(), sources.len());
            check_shutdown()?;
            let mut emitted = out.segments.len();
            let pairs = ColumnarSegment::write_bounded_segments_returning_order(
                &self.dir,
                spans,
                super::BoundedSegmentWriteOptions {
                    min_lsn,
                    max_lsn,
                    key_ring: self.key_ring.clone(),
                    merkle_handle: self.merkle.as_ref(),
                    profile: self.compression_profile,
                    replaces_segment_id,
                },
                || {
                    if *next_off >= self.reserved_ids {
                        return Ok(None);
                    }
                    let id = self.first_id + *next_off;
                    let allow_mmap = emitted < self.mmap_cap;
                    *next_off += 1;
                    emitted += 1;
                    Ok(Some((id, allow_mmap)))
                },
            )?;
            let mut ids = Vec::with_capacity(pairs.len());
            for (seg, order) in pairs {
                let aligned_sources: Vec<(u64, u32)> =
                    order.into_iter().map(|i| sources[i]).collect();
                ids.push(seg.zonemap.segment_id);
                out.segments.push(seg);
                out.row_sources.push(aligned_sources);
            }
            Ok(ids)
        };
        enum HotMergeStep {
            Batch(usize),
            Reclaim(usize),
        }
        let mut steps: Vec<HotMergeStep> =
            Vec::with_capacity(self.batches.len() + effective_reclaim.len());
        for bi in 0..self.batches.len() {
            steps.push(HotMergeStep::Batch(bi));
        }
        for &idx in &effective_reclaim {
            steps.push(HotMergeStep::Reclaim(idx));
        }
        if self.write_order {
            steps.sort_by_key(|step| match *step {
                HotMergeStep::Batch(bi) => self.batches[bi]
                    .iter()
                    .map(|&idx| segment_write_order_key(&self.segments[idx]))
                    .min()
                    .unwrap_or((0, 0, 0)),
                HotMergeStep::Reclaim(idx) => segment_write_order_key(&self.segments[idx]),
            });
        }
        for step in steps {
            match step {
                HotMergeStep::Batch(bi) => {
            let batch = &self.batches[bi];
            check_shutdown()?;
            let mut ordered_batch = batch.clone();
            if self.write_order {
                ordered_batch.sort_by_key(|&idx| segment_write_order_key(&self.segments[idx]));
            } else {
                ordered_batch.sort_by_key(|&idx| self.segments[idx].zonemap.segment_id);
            }

            let retain_tombstones = !self.report.fully_reconciled;
            let mut merged: HashMap<SpanLwwKey, MergedRow> = HashMap::new();
            let mut min_lsn = u64::MAX;
            let mut max_lsn = 0u64;
            let mut next_rank = 0usize;
            for &idx in &ordered_batch {
                check_shutdown()?;
                let seg = &self.segments[idx];
                let seg_id = seg.zonemap.segment_id;
                min_lsn = min_lsn.min(seg.zonemap.min_lsn);
                max_lsn = max_lsn.max(seg.zonemap.max_lsn);
                seg.visit_live_span_bytes(|row_idx, row_bytes| {
                    if next_rank & 1023 == 0 {
                        check_shutdown()?;
                    }
                    let row_u32 = u32::try_from(row_idx).map_err(|_| {
                        DbError::Corruption("row index exceeds u32 in columnar segment".into())
                    })?;
                    let sp = Span::decode_bin(row_bytes)?;
                    let key = sp.lww_key();
                    let ver = sp.lww_version();
                    let del = sp.is_lww_deleted();
                    let rank = next_rank;
                    next_rank += 1;
                    let src = (seg_id, row_u32);
                    match merged.entry(key) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(MergedRow {
                                merger: crate::model::span::SpanLwwMerger::new(
                                    ver,
                                    del,
                                    rank as u128,
                                    sp,
                                ),
                                source: src,
                            });
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            let cur = o.get_mut();
                            if cur.merger.push_tracking_refs(
                                ver,
                                del,
                                rank as u128,
                                sp,
                                &mut output.superseded_refs,
                            ) {
                                cur.source = src;
                            }
                        }
                    }
                    Ok(())
                })?;
            }
            if merged.is_empty() {
                continue;
            }
            let mut entries: Vec<(Span, (u64, u32))> = Vec::with_capacity(merged.len());
            if let Some((ref tombs, ref tomb_kr, policy)) = self.lww_tombstones
                && !tombs.is_empty()
            {
                let effective_policy = if retain_tombstones {
                    LwwTombstoneMergePolicy::PartialBackfillBarrierOnly
                } else {
                    policy
                };
                let mut rows: Vec<(SpanLwwKey, MergedRow)> = merged.into_iter().collect();
                reconcile_lww_tombstone_marks(
                    &mut rows,
                    "hot_merge",
                    |r| &r.merger,
                    |r| &mut r.merger,
                    tombs,
                    tomb_kr.as_ref(),
                    effective_policy,
                    &mut output.superseded_refs,
                    &mut lww_tomb_state,
                    check_shutdown,
                )?;
                if lww_tomb_state.lookup_failed {
                    for seg in output.segments.drain(..) {
                        seg.mark_unlink_on_drop();
                    }
                    output.row_sources.clear();
                    output.reclaimed_from.clear();
                    output.superseded_refs.clear();
                    output.dropped_tombstones = 0;
                    break;
                }
                for (_, row) in rows {
                    let (_, del, _, sp) = row
                        .merger
                        .finalize_with_superseded_refs(&mut output.superseded_refs);
                    if del {
                        if retain_tombstones {
                            entries.push((sp.compact_tombstone_copy(), row.source));
                        } else {
                            output.dropped_tombstones += 1;
                        }
                    } else {
                        entries.push((sp, row.source));
                    }
                }
            } else {
                for row in merged.into_values() {
                    let (_, del, _, sp) = row
                        .merger
                        .finalize_with_superseded_refs(&mut output.superseded_refs);
                    if del {
                        if retain_tombstones {
                            entries.push((sp.compact_tombstone_copy(), row.source));
                        } else {
                            output.dropped_tombstones += 1;
                        }
                    } else {
                        entries.push((sp, row.source));
                    }
                }
            }
            if entries.is_empty() {
                continue;
            }
            // Cluster compacted segments by (trace_primary_project, trace_id, start_ns, span_id)
            // so multi-tenant `project_bloom` prunes 90%+ of segments just like ClickHouse/Langfuse
            // `ORDER BY (project_id, ...)` while keeping every trace 100% contiguous!
            fn compact_proj_key(s: &Span) -> &str {
                s.attributes
                    .get("project_id")
                    .or_else(|| s.attributes.get("org_id"))
                    .or_else(|| s.attributes.get("workspace_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            }
            let mut trace_proj: HashMap<TraceId, String> =
                HashMap::with_capacity(entries.len() / 4 + 1);
            for (s, _) in &entries {
                let pk = compact_proj_key(s);
                if !pk.is_empty() {
                    trace_proj
                        .entry(s.trace_id)
                        .or_insert_with(|| pk.to_string());
                }
            }
            entries.sort_by(|(a, _), (b, _)| {
                let pa = trace_proj
                    .get(&a.trace_id)
                    .map(|s| s.as_str())
                    .unwrap_or("");
                let pb = trace_proj
                    .get(&b.trace_id)
                    .map(|s| s.as_str())
                    .unwrap_or("");
                pa.cmp(pb)
                    .then_with(|| a.trace_id.cmp(&b.trace_id))
                    .then_with(|| a.start_ns.cmp(&b.start_ns))
                    .then_with(|| a.span_id.cmp(&b.span_id))
            });
            let mut iter = entries.into_iter();
            loop {
                check_shutdown()?;
                let cap = MAX_SPANS_PER_COMPACTED_SEG.min(iter.len());
                let mut chunk_spans = Vec::with_capacity(cap);
                let mut chunk_sources = Vec::with_capacity(cap);
                for (sp, src) in iter.by_ref().take(MAX_SPANS_PER_COMPACTED_SEG) {
                    chunk_spans.push(sp);
                    chunk_sources.push(src);
                }
                if chunk_spans.is_empty() {
                    break;
                }
                write_bounded(
                    &mut output,
                    &mut next_offset,
                    &chunk_spans,
                    chunk_sources,
                    min_lsn,
                    max_lsn,
                    None,
                )?;
            }
                }
                HotMergeStep::Reclaim(idx) => {
                    check_shutdown()?;
                    let seg = &self.segments[idx];
                    let seg_id = seg.zonemap.segment_id;
                    let mut live = Vec::new();
                    let mut sources = Vec::new();
                    seg.visit_live_span_bytes(|row_idx, row_bytes| {
                        let row_u32 = u32::try_from(row_idx).map_err(|_| {
                            DbError::Corruption("row index exceeds u32 in columnar segment".into())
                        })?;
                        live.push(Span::decode_bin(row_bytes)?);
                        sources.push((seg_id, row_u32));
                        Ok(())
                    })?;
                    if !live.is_empty() {
                        let replaces_segment_id = self
                            .write_order
                            .then(|| seg.zonemap.replaces_segment_id.unwrap_or(seg_id));
                        let ids = write_bounded(
                            &mut output,
                            &mut next_offset,
                            &live,
                            sources,
                            seg.zonemap.min_lsn,
                            seg.zonemap.max_lsn,
                            replaces_segment_id,
                        )?;
                        for id in ids {
                            output.reclaimed_from.insert(id, seg_id);
                        }
                    }
                }
            }
        }
        output.lww_tombstone_lookup_failed = lww_tomb_state.lookup_failed;
        output.lww_tombstone_kept_marked_rows = lww_tomb_state.kept_marked_rows;
        output.dropped_by_lww_tombstone_marks = lww_tomb_state.dropped_by_mark;
        output.lww_tombstone_kept_late_count = lww_tomb_state.kept_late_count;
        output.lww_tombstone_kept_late_sample = lww_tomb_state.kept_late_sample;
        Ok(output)
    }
}

impl HotMergeOutput {
    /// Validate inputs under the catalog write lock and carry forward any concurrent
    /// LWW-superseded `.tdv` deletions onto staged output segments before commit.
    ///
    /// Returns `Ok(None)` when any input segment was retired, replaced, pinned, moved to
    /// cold storage, or mutated by a non-LWW delete (SQL DELETE, GDPR erasure, etc.).
    /// Returns `Ok(Some(had_delta_tdv))` when all inputs remain valid and any LWW delta
    /// `.tdv` masks have been persisted onto the staged outputs (dropping any output
    /// segment whose rows were all superseded).
    pub fn prepare_commit(
        &mut self,
        store: &ColumnarStore,
        pinned: impl Fn(u64) -> bool,
    ) -> Result<Option<bool>> {
        let current: HashMap<(u64, &Path), &Arc<ColumnarSegment>> = store
            .segments
            .iter()
            .map(|s| ((s.zonemap.segment_id, s.path.as_path()), s))
            .collect();
        let mut lww_mutated: HashMap<u64, &ColumnarSegment> = HashMap::new();
        for old in &self.inputs {
            let id = old.zonemap.segment_id;
            if pinned(id) {
                return Ok(None);
            }
            let Some(&cur) = current.get(&(id, old.path.as_path())) else {
                return Ok(None);
            };
            if Arc::ptr_eq(old, cur) {
                continue;
            }
            if cur.is_cold_remote()
                || cur.remote_key != old.remote_key
                || cur.path != old.path
                || cur.zonemap.row_count != old.zonemap.row_count
                || cur.non_lww_tdv_revision() != old.non_lww_tdv_revision()
                || cur.deleted_row_count() < old.deleted_row_count()
            {
                return Ok(None);
            }
            if cur.deleted_row_count() > old.deleted_row_count() {
                lww_mutated.insert(id, cur.as_ref());
            }
        }
        if lww_mutated.is_empty() {
            return Ok(Some(false));
        }

        let mut delta_per_out: Vec<Vec<u32>> = Vec::with_capacity(self.segments.len());
        let mut any_delta = false;
        for sources in &self.row_sources {
            let mut rows = Vec::new();
            for (out_row, &(src_seg_id, src_row)) in sources.iter().enumerate() {
                if let Some(cur_seg) = lww_mutated.get(&src_seg_id)
                    && cur_seg.is_row_deleted(src_row as usize)
                {
                    rows.push(out_row as u32);
                }
            }
            if !rows.is_empty() {
                any_delta = true;
            }
            delta_per_out.push(rows);
        }
        if !any_delta {
            return Ok(Some(true));
        }

        let old_segments = std::mem::take(&mut self.segments);
        let old_sources = std::mem::take(&mut self.row_sources);
        let mut kept_segments = Vec::with_capacity(old_segments.len());
        let mut kept_sources = Vec::with_capacity(old_sources.len());
        let mut dropped_segments = Vec::new();
        let mut apply_err: Option<DbError> = None;

        for ((mut seg, sources), delta_rows) in old_segments
            .into_iter()
            .zip(old_sources)
            .zip(delta_per_out)
        {
            if apply_err.is_some() {
                seg.mark_unlink_on_drop();
                dropped_segments.push(seg);
                continue;
            }
            if delta_rows.is_empty() {
                kept_segments.push(seg);
                kept_sources.push(sources);
            } else if delta_rows.len() as u64 >= seg.zonemap.row_count as u64 {
                self.reclaimed_from.remove(&seg.zonemap.segment_id);
                seg.mark_unlink_on_drop();
                dropped_segments.push(seg);
            } else {
                match seg.stage_lww_superseded_rows(&delta_rows) {
                    Ok(_) => {
                        kept_segments.push(seg);
                        kept_sources.push(sources);
                    }
                    Err(e) => {
                        seg.mark_unlink_on_drop();
                        dropped_segments.push(seg);
                        apply_err = Some(e);
                    }
                }
            }
        }

        self.segments = kept_segments;
        self.row_sources = kept_sources;
        drop(dropped_segments);
        if let Some(e) = apply_err {
            return Err(e);
        }
        Ok(Some(true))
    }

    pub fn commit(&mut self, store: &mut ColumnarStore) -> Result<()> {
        if self.inputs.is_empty() {
            return Ok(());
        }
        // Match inputs by `(segment_id, path)` rather than `Arc::ptr_eq` or numeric ID alone:
        // a concurrent LWW update during the merge clones the local segment's `Arc` (accepted by
        // `prepare_commit`), while a remote bucket segment can share the same numeric `segment_id`
        // under a different path and must stay mounted.
        let targets: HashSet<(u64, &Path)> = self
            .inputs
            .iter()
            .map(|s| (s.zonemap.segment_id, s.path.as_path()))
            .collect();
        let staged = std::mem::take(&mut self.segments);
        let paths: Vec<_> = staged.iter().map(|s| s.path.clone()).collect();
        if let Err(e) = store.swap_segments_matching(
            staged,
            |seg| targets.contains(&(seg.zonemap.segment_id, seg.path.as_path())),
            store.flushed_lsn,
        ) {
            for path in paths {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(tidx_path_for_segment(&path));
                let _ = fs::remove_file(tdv_path_for_segment(&path));
                let _ = fs::remove_file(staged_tdv_path_for_segment(&path));
            }
            return Err(e);
        }
        Ok(())
    }
}
