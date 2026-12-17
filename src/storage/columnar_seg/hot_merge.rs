//! Optimistic local compaction. Plans own immutable input snapshots and
//! reserved segment IDs. Only manifest publication mutates the active catalog.
use super::*;
use std::collections::{HashMap, HashSet};

const MAX_SPANS_PER_COMPACTED_SEG: usize = 131_072;

pub(crate) struct HotMergePlan {
    pub report: HotCompactionReport,
    dir: PathBuf,
    key_ring: Option<KeyRing>,
    merkle: Option<crate::storage::merkle_dag::MerkleReadHandle>,
    segments: Vec<Arc<ColumnarSegment>>,
    batches: Vec<Vec<usize>>,
    reclaim: Vec<usize>,
    first_id: u64,
    mmap_cap: usize,
}

pub(crate) struct HotMergeOutput {
    pub inputs: Vec<Arc<ColumnarSegment>>,
    pub segments: Vec<ColumnarSegment>,
    pub reclaimed_from: HashMap<u64, u64>,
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
        self.plan_hot_merge_with_barriers(reclaim_deletes, allow_reconcile, pinned, &[])
    }

    pub(crate) fn plan_hot_merge_with_barriers(
        &mut self,
        reclaim_deletes: bool,
        allow_reconcile: bool,
        pinned: impl Fn(u64) -> bool,
        watermark_barriers: &[u64],
    ) -> Result<HotMergePlan> {
        const MAX_SPANS_PER_COMPACTION_BATCH: usize = 262_144;
        const MAX_DISK_BYTES_PER_COMPACTED_SEG: u64 = 96 * 1024 * 1024;
        let mut by_bucket: std::collections::BTreeMap<usize, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (idx, s) in self.segments.iter().enumerate() {
            if !s.is_cold_remote()
                    && !pinned(s.zonemap.segment_id)
                    && (s.zonemap.row_count as usize) < MAX_SPANS_PER_COMPACTED_SEG
                    && s.file_size_bytes < MAX_DISK_BYTES_PER_COMPACTED_SEG
                && let Some(bucket) = segment_watermark_bucket(
                    s.zonemap.min_lsn,
                    s.zonemap.max_lsn,
                    watermark_barriers,
                )
            {
                by_bucket.entry(bucket).or_default().push(idx);
            }
        }
        // Partition small hot segments within each watermark bucket into bounded batches
        // (each batch <= 256k spans AND <= 96 MiB disk), never mixing across active watermarks.
        let mut batches: Vec<Vec<usize>> = Vec::new();
        for (_, small_hot_indices) in by_bucket {
        let mut curr_batch: Vec<usize> = Vec::new();
        let mut curr_rows = 0usize;
        let mut curr_bytes = 0u64;
        for idx in small_hot_indices {
            let rc = self.segments[idx].zonemap.row_count as usize;
            let sz = self.segments[idx].file_size_bytes;
            if !curr_batch.is_empty()
                && (curr_rows + rc > MAX_SPANS_PER_COMPACTION_BATCH
                    || curr_bytes.saturating_add(sz) > MAX_DISK_BYTES_PER_COMPACTED_SEG)
            {
                batches.push(std::mem::take(&mut curr_batch));
                curr_rows = 0;
                curr_bytes = 0;
            }
            curr_batch.push(idx);
            curr_rows += rc;
            curr_bytes = curr_bytes.saturating_add(sz);
        }
        if !curr_batch.is_empty() {
            batches.push(curr_batch);
        }
        }
        // Only compact batches with >= 2 segments
        let active_batches: Vec<Vec<usize>> =
            batches.into_iter().filter(|b| b.len() >= 2).collect();

        let merging: HashSet<_> = active_batches.iter().flatten().copied().collect();
        let reclaim: Vec<_> = self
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
        let fully_reconciled = allow_reconcile
            && active_batches.len() == 1
            && active_batches[0].len() == self.segments.len()
            && self.pending_cold.is_empty();

        // Every selected segment is smaller than an output segment. Reserving
        // one ID per input covers the worst case, including single .tdv rewrites.
        let compacted = merging.len() + reclaim.len();
        let first_id = self.next_segment_id;
        self.next_segment_id = first_id
            .checked_add(compacted as u64)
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
            mmap_cap: self.max_mmap_segments,
        })
    }
}

impl HotMergePlan {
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
        let mut output = HotMergeOutput {
            inputs: self
                .batches
                .iter()
                .flatten()
                .chain(self.reclaim.iter())
                .map(|&idx| self.segments[idx].clone())
                .collect(),
            segments: Vec::new(),
            reclaimed_from: HashMap::new(),
        };
        let write = |out: &mut HotMergeOutput, spans: &[Span], min_lsn, max_lsn| -> Result<u64> {
            let id = self.first_id + out.segments.len() as u64;
            let seg = ColumnarSegment::write_with_options_handle(
                &self.dir,
                id,
                min_lsn,
                max_lsn,
                spans,
                self.key_ring.clone(),
                self.merkle.as_ref(),
                out.segments.len() < self.mmap_cap,
            )?;
            out.segments.push(seg);
            Ok(id)
        };
        for batch in &self.batches {
            // Sort batch indices by `segment_id ASC` so monotonic `rank` matches exact write order.
            let mut ordered_batch = batch.clone();
            ordered_batch.sort_by_key(|&idx| self.segments[idx].zonemap.segment_id);

            let retain_tombstones = !self.report.fully_reconciled;
            let mut merged: HashMap<SpanLwwKey, (u64, bool, usize, Span)> = HashMap::new();
            let mut min_lsn = u64::MAX;
            let mut max_lsn = 0u64;
            let mut next_rank = 0usize;
            for &idx in &ordered_batch {
                let seg = &self.segments[idx];
                min_lsn = min_lsn.min(seg.zonemap.min_lsn);
                max_lsn = max_lsn.max(seg.zonemap.max_lsn);
                for sp in seg.read_all_spans()? {
                    let key = sp.lww_key();
                    let ver = sp.lww_version();
                    let del = sp.is_lww_deleted();
                    let rank = next_rank;
                    next_rank += 1;
                    match merged.entry(key) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert((ver, del, rank, sp));
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            let (cur_ver, cur_del, cur_rank, cur_sp) = o.get_mut();
                            if lww_winner_replaces(*cur_ver, *cur_del, *cur_rank, ver, del, rank) {
                                // A newer partial update keeps the fields it leaves unset.
                                let mut sp = sp;
                                if !del && !*cur_del {
                                    sp.merge_partial_from(cur_sp);
                                }
                                *cur_ver = ver;
                                *cur_del = del;
                                *cur_rank = rank;
                                *cur_sp = sp;
                            } else if !*cur_del && !del {
                                cur_sp.merge_partial_from(&sp);
                            }
                        }
                    }
                }
            }
            if merged.is_empty() {
                continue;
            }
            let mut spans: Vec<Span> = merged
                .into_values()
                .filter_map(|(_, del, _, sp)| {
                    if del {
                        if retain_tombstones {
                            Some(sp.compact_tombstone_copy())
                        } else {
                            None
                        }
                    } else {
                        Some(sp)
                    }
                })
                .collect();
            if spans.is_empty() {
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
                HashMap::with_capacity(spans.len() / 4 + 1);
            for s in &spans {
                let pk = compact_proj_key(s);
                if !pk.is_empty() {
                    trace_proj
                        .entry(s.trace_id)
                        .or_insert_with(|| pk.to_string());
                }
            }
            spans.sort_by(|a, b| {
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
            for chunk in spans.chunks(MAX_SPANS_PER_COMPACTED_SEG) {
                write(&mut output, chunk, min_lsn, max_lsn)?;
            }
        }
        for &idx in &self.reclaim {
            let seg = &self.segments[idx];
            let live = seg.read_all_spans()?;
            if !live.is_empty() {
                let id = write(&mut output, &live, seg.zonemap.min_lsn, seg.zonemap.max_lsn)?;
                output.reclaimed_from.insert(id, seg.zonemap.segment_id);
            }
        }
        Ok(output)
    }
}

impl HotMergeOutput {
    pub fn inputs_current(&self, store: &ColumnarStore, pinned: impl Fn(u64) -> bool) -> bool {
        let current: HashMap<_, _> = store
            .segments
            .iter()
            .map(|s| (s.zonemap.segment_id, s))
            .collect();
        self.inputs.iter().all(|old| {
            let id = old.zonemap.segment_id;
            // Deletion-vector and cold-tier changes use Arc::make_mut. The
            // plan's Arc forces a new allocation even if the ID stays equal.
            !pinned(id) && current.get(&id).is_some_and(|s| Arc::ptr_eq(old, s))
        })
    }

    pub fn commit(&mut self, store: &mut ColumnarStore) -> Result<()> {
        if self.inputs.is_empty() {
            return Ok(());
        }
        let ids: Vec<_> = self.inputs.iter().map(|s| s.zonemap.segment_id).collect();
        let staged = std::mem::take(&mut self.segments);
        let paths: Vec<_> = staged.iter().map(|s| s.path.clone()).collect();
        if let Err(e) = store.swap_segments(staged, &ids, store.flushed_lsn) {
            for path in paths {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(tidx_path_for_segment(&path));
            }
            return Err(e);
        }
        Ok(())
    }
}
