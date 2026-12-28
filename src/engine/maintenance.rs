//! Routine local maintenance. Only acquisition of the snapshot and publication
//! of a validated replacement take the flush gate. FINAL stays exclusive.
use super::*;

const MAX_ATTEMPTS: usize = 4;

impl TrajectDb {
    /// Policy for reconciling active LWW delete marks during full segment compaction.
    ///
    /// Keeps matched live rows on disk and leaves `lww_read_dedup_needed` enabled whenever a WAN
    /// replication mesh is attached or the data directory holds WAN state written by `serve`
    /// (`<data>/cluster/wan_outbound` or `<data>/cluster/wan_checkpoint.twnc`), so offline or
    /// pre-attach compaction on a region's data directory does not remove rows that may still be
    /// visible in another region.
    pub(super) fn lww_tombstone_merge_policy(
        &self,
    ) -> crate::storage::columnar_seg::LwwTombstoneMergePolicy {
        let cluster_dir = self.storage_root.join("cluster");
        let is_wan_region = self.attached_wan_mesh().is_some()
            || cluster_dir
                .join("wan_outbound")
                .try_exists()
                .unwrap_or(true)
            || cluster_dir
                .join("wan_checkpoint.twnc")
                .try_exists()
                .unwrap_or(true);
        if is_wan_region {
            crate::storage::columnar_seg::LwwTombstoneMergePolicy::KeepMatchedAndLeaveUnreconciled
        } else {
            crate::storage::columnar_seg::LwwTombstoneMergePolicy::DropMatched
        }
    }

    pub(super) fn merge_hot_segments(&self) -> Result<usize> {
        // Reserved IDs must be encoded under the same TDE epoch as publication.
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut allow_reconcile = true;
        let mut last_failure_was_tombstone_lookup = false;
        for _ in 0..MAX_ATTEMPTS {
            if self.is_shutting_down() {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let (plan, generation) = {
                let (_gate, mut db) = self.lock_for_lww_clear_decision()?;
                if self.merges_paused() || db.has_unfinished_span_deletes() {
                    return Ok(0);
                }
                let pins = self.branches.pinned_segment_refcounts();
                let barriers = self.active_iceberg_watermark_barriers();
                allow_reconcile &=
                    barriers.is_empty() && db.span_memtable.is_empty() && pins.is_empty();
                let lww_dedup_needed = db.lww_read_dedup_needed.load(Ordering::Acquire);
                let mut plan = db.columnar.plan_hot_merge_with_barriers(
                    true,
                    allow_reconcile,
                    lww_dedup_needed,
                    |id| pins.contains_key(&id),
                    &barriers,
                )?;
                let lww_tombstones = if plan.report.fully_reconciled {
                    self.full_merge_lww_tombstones(&db, lww_dedup_needed)
                } else {
                    self.partial_merge_lww_tombstones(&db, lww_dedup_needed)
                };
                if let Some((snap, kr, policy)) = lww_tombstones {
                    plan.set_lww_tombstones(snap, kr, policy);
                }
                (plan, db.data_generation.load(Ordering::Acquire))
            };
            let report = plan.report;
            if report.compacted == 0 {
                return Ok(0);
            }
            #[cfg(test)]
            self.pause_maintenance("merge");
            let mut output = plan.build_cancellable(Some(&self.shutdown_cancel))?;
            if output.lww_tombstone_lookup_failed {
                // Retry with a fresh mark snapshot without clearing `allow_reconcile` so a full
                // merge still receives marks on the next attempt; if every attempt fails, publish
                // nothing and return `Ok(0)` below.
                last_failure_was_tombstone_lookup = true;
                continue;
            }
            last_failure_was_tombstone_lookup = false;
            if output.inputs.is_empty() {
                return Ok(0);
            }
            let compacted = output.inputs.len();
            // Staged outputs now sit in segments/ without being in the catalog.
            #[cfg(test)]
            self.pause_maintenance("merge_built");

            // An in-flight S3 publication can move the underlying files out
            // of the hot set. Serialize publication, not the merge itself.
            let _publish = self
                .s3_publish_lock
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let (_gate, mut db) = self.lock_for_lww_clear_decision()?;
            if self.merges_paused() || db.has_unfinished_span_deletes() {
                return Ok(0);
            }
            let pins = self.branches.pinned_segment_refcounts();
            let current_barriers = self.active_iceberg_watermark_barriers();
            let barriers_conflict = plan.has_barrier_conflict(&current_barriers);
            let full_still_valid = current_barriers.is_empty()
                && pins.is_empty()
                && output.inputs.len() == db.columnar.segments.len()
                && !db.columnar.has_pending_cold()
                && db.span_memtable.is_empty()
                && db.flushing_span_memtable.is_empty()
                && generation == db.data_generation.load(Ordering::Acquire);
            if barriers_conflict
                || (report.fully_reconciled && output.dropped_tombstones > 0 && !full_still_valid)
            {
                // Either an Iceberg watermark barrier now splits a batch, or this
                // candidate dropped a winning tombstone while concurrent writes or
                // flushes landed. Retry with tombstone retention on.
                allow_reconcile = false;
                continue;
            }
            let Some(had_delta_tdv) =
                output.prepare_commit(&db.columnar, |id| pins.contains_key(&id))?
            else {
                // An input segment was retired, pinned, offloaded, or mutated by
                // a non-LWW delete. Retry on the fresh catalog snapshot.
                allow_reconcile = false;
                continue;
            };
            let kept_late_rows = output.lww_tombstone_kept_late_count > 0;
            let kept_marked_rows = output.lww_tombstone_kept_marked_rows;
            let reconciled = report.fully_reconciled
                && full_still_valid
                && !had_delta_tdv
                && !output.lww_tombstone_lookup_failed
                && !kept_marked_rows;

            let tier_updates: Vec<_> = output
                .segments
                .iter()
                .map(|s| {
                    let z = &s.zonemap;
                    let tier = output
                        .reclaimed_from
                        .get(&z.segment_id)
                        .and_then(|id| db.tier_manager.records.get(id))
                        .map(|rec| rec.tier);
                    (
                        z.segment_id,
                        s.path.file_name().unwrap().to_string_lossy().into_owned(),
                        z.min_start_ns,
                        z.max_start_ns,
                        s.file_size_bytes,
                        z.row_count,
                        tier,
                    )
                })
                .collect();
            let retired_ids: Vec<u64> = output
                .inputs
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            let new_ids: Vec<u64> = output
                .segments
                .iter()
                .map(|s| s.zonemap.segment_id)
                .collect();
            let dropped_by_lww_marks = output.dropped_by_lww_tombstone_marks;
            let superseded_refs = std::mem::take(&mut output.superseded_refs);
            output.commit(&mut db.columnar)?;
            if kept_late_rows {
                crate::storage::columnar_seg::log_kept_lww_tombstone_rows(
                    "hot_merge",
                    output.lww_tombstone_kept_late_count,
                    &output.lww_tombstone_kept_late_sample,
                );
            }
            if dropped_by_lww_marks > 0 {
                eprintln!(
                    "[trajectdb] compaction (hot_merge): dropped {dropped_by_lww_marks} span row(s) superseded by active LWW delete marks"
                );
            }
            if !superseded_refs.is_empty()
                && let Err(e) = db.merkle.queue_reclaim_hashes(superseded_refs)
            {
                eprintln!("[trajectdb] non-fatal LWW reclaim queue error: {e}");
            }
            propagate_ivf_coverage_across_compaction(&db, &retired_ids, &new_ids);
            for seg in &output.inputs {
                let seg_id = seg.zonemap.segment_id;
                if !db
                    .columnar
                    .segments
                    .iter()
                    .any(|s| s.zonemap.segment_id == seg_id)
                {
                    db.tier_manager.records.remove(&seg_id);
                }
            }
            for (id, name, min, max, bytes, rows, tier) in tier_updates {
                db.tier_manager
                    .register_hot_segment(id, name, min, max, bytes, rows);
                if let Some(tier) = tier
                    && let Some(rec) = db.tier_manager.records.get_mut(&id)
                {
                    rec.tier = tier;
                }
            }
            let had_unreconciled_lww = db.lww_read_dedup_needed.load(Ordering::Acquire);
            if kept_marked_rows {
                set_lww_dedup_needed_durable(&db);
            } else {
                clear_lww_dedup_if_fully_reconciled(&db, reconciled);
            }
            let cleared_unreconciled_lww =
                had_unreconciled_lww && !db.lww_read_dedup_needed.load(Ordering::Acquire);
            db.data_generation.fetch_add(1, Ordering::Release);
            db.tier_manager.save()?;
            drop(db);
            drop(_gate);
            // If compaction reconciled unreconciled LWW rows (from direct `ingest_spans`, WAL
            // shipping, PITR, or crash replay), a count-only MV coverage check can no longer prove
            // value equality against the compacted base rows.
            if cleared_unreconciled_lww && self.mv_catalog.has_spans_mvs() {
                self.mv_catalog.invalidate_span_coverage();
            }
            return Ok(compacted);
        }
        if last_failure_was_tombstone_lookup {
            return Ok(0);
        }
        Err(DbError::Storage(
            "compaction inputs kept changing; retry maintenance".into(),
        ))
    }

    pub(super) fn merge_eval_ssts(&self, all: bool, respect_pause: bool) -> Result<usize> {
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for _ in 0..MAX_ATTEMPTS {
            if self.is_shutting_down() {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let mut plan = {
                let mut db = self
                    .inner
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if respect_pause && self.merges_paused() {
                    return Ok(0);
                }
                if all {
                    db.eval_lsm.flush_inner(false)?;
                }
                let Some(plan) = db.eval_lsm.plan_compaction(all) else {
                    return Ok(0);
                };
                plan
            };
            #[cfg(test)]
            self.pause_maintenance("eval");
            let built = plan.build_cancellable(Some(&self.shutdown_cancel));
            let _publish = self
                .s3_publish_lock
                .lock()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut db = self
                .inner
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if respect_pause && self.merges_paused() {
                return Ok(0);
            }
            // An intervening L0 flush or remote publication can also have
            // retired the files a local reader was in the middle of opening.
            if !plan.current(&db.eval_lsm) {
                continue;
            }
            built?;
            if self.is_shutting_down() {
                return Err(DbError::unavailable(
                    "server_shutdown",
                    1_000,
                    false,
                    "statement cancelled: server is shutting down",
                ));
            }
            let count = plan.commit(&mut db.eval_lsm)?;
            db.data_generation.fetch_add(1, Ordering::Release);
            return Ok(count);
        }
        Err(DbError::Storage(
            "evaluation SSTs kept changing; retry maintenance".into(),
        ))
    }
}

/// Files here are private until the source generation has been checked under
/// the gate. A stale build must never replace persisted indexes on reopen.
struct Staging(PathBuf);
impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

enum IvfUpdate {
    Keep,
    Replace(Box<IvfVectorIndex>),
    Remove,
    Detach,
}

pub(super) enum VacuumIndexOutcome {
    Replaced,
    KeptBucket,
    Deferred,
}

fn finish_vacuum_bucket_indexes_locked(db: &mut DbInner) -> Result<VacuumIndexOutcome> {
    let keys = db.config.resolved_key_ring();
    if db.use_durable_lww_tombstones() {
        db.lww_tombstones.checkpoint(keys.as_ref(), true)?;
    }
    db.indexer.sync_barrier();
    let ivf_present = db
        .indexes
        .read()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?
        .ivf_vector
        .is_some();
    let mut marked_lww_ids = HashSet::new();
    if ivf_present {
        db.for_each_active_lww_tombstone_key(keys.as_ref(), |key, _| {
            marked_lww_ids.insert(pack_ivf_id(key.trace_id, key.span_id));
        })?;
    }
    let mut indexes = db
        .indexes
        .write()
        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
    indexes.fulltext_complete = false;
    if !marked_lww_ids.is_empty() && indexes.ivf_vector.is_some() {
        let ivf_ref = indexes.ivf_vector.clone();
        let profile = indexes.compression_profile;
        let prev_overflowed = indexes.ivf_delta_overflowed;
        let prev_delta_len = indexes.ivf_delta.len();
        let SecondaryIndexes {
            ref mut vector,
            ref mut vector_partitions,
            ref mut vector_partition_dims,
            ref mut ivf_delta,
            ref mut ivf_delta_tenants,
            ref mut ivf_delta_overflowed,
            ..
        } = *indexes;
        restore_marked_ivf_delta(
            db,
            &marked_lww_ids,
            keys.as_ref(),
            ivf_ref.as_deref(),
            vector,
            vector_partitions,
            vector_partition_dims,
            profile,
            ivf_delta,
            ivf_delta_tenants,
            ivf_delta_overflowed,
            true,
        );
        if indexes.ivf_delta.len() != prev_delta_len || indexes.ivf_delta_overflowed != prev_overflowed {
            indexes.ivf_delta_dirty = true;
            indexes.dirty = true;
        }
    }
    Ok(VacuumIndexOutcome::KeptBucket)
}

impl TrajectDb {
    pub(super) fn rebuild_vacuum_indexes(&self) -> Result<VacuumIndexOutcome> {
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for _ in 0..MAX_ATTEMPTS {
            struct RebuildInputs {
                generation: u64,
                sources: secondary_rebuild::Sources,
                linked: crate::storage::eval_lsm::LinkedTextSnapshot,
                ctx: QueryExecutionContext,
                root: PathBuf,
                keys: Option<KeyRing>,
                ivf: Option<Arc<IvfVectorIndex>>,
                tombstones: HashSet<[u8; 24]>,
                watermark: u64,
            }
            enum FirstLockPlan {
                Rebuild(Box<RebuildInputs>),
                BucketDone(VacuumIndexOutcome),
                SweepLeftovers {
                    hnsw_ids: HashSet<(TraceId, SpanId)>,
                    scan_segs: Vec<Arc<crate::storage::columnar_seg::ColumnarSegment>>,
                    mem_spans: Vec<Arc<Span>>,
                    repaired_missing_synth_stamp: bool,
                },
            }

            let plan = {
                let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
                let (mut multimodal_synth_ids_current, persisted_idx_watermark) = {
                    let idx = db
                        .indexes
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    (idx.multimodal_synth_ids_current, idx.persisted_watermark_lsn)
                };
                let repaired_missing_synth_stamp = if !multimodal_synth_ids_current
                    && self.should_preserve_bucket_vectors_on_rebuild(&db, false)
                {
                    db.indexer.sync_barrier();
                    rebuild_secondary_indexes_inner_with_options(
                        &mut db,
                        &HashSet::new(),
                        &HashSet::new(),
                        &[],
                        true,
                    )?;
                    multimodal_synth_ids_current = db
                        .indexes
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                        .multimodal_synth_ids_current;
                    true
                } else {
                    false
                };
                let use_bucket_preserve = (multimodal_synth_ids_current
                    || repaired_missing_synth_stamp)
                    && self.index_cleanup_by_id_active()
                    && has_bucket_or_pending_cold(&db);
                if use_bucket_preserve {
                    let has_pending_cold = db.columnar.has_pending_cold();
                    let hnsw_ids: HashSet<(TraceId, SpanId)> = {
                        let idx = db
                            .indexes
                            .read()
                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                        let mut ids: HashSet<(TraceId, SpanId)> = idx.vector.live_ids().collect();
                        for part in idx.vector_partitions.values() {
                            ids.extend(part.live_ids());
                        }
                        ids
                    };
                    if has_pending_cold {
                        eprintln!(
                            "[trajectdb] warning: VACUUM skipping leftover HNSW sweep because detached cold segments are not mounted"
                        );
                        FirstLockPlan::BucketDone(finish_vacuum_bucket_indexes_locked(&mut db)?)
                    } else if hnsw_ids.is_empty() {
                        FirstLockPlan::BucketDone(finish_vacuum_bucket_indexes_locked(&mut db)?)
                    } else {
                        FirstLockPlan::SweepLeftovers {
                            hnsw_ids,
                            scan_segs: db.columnar.snapshot_segments(),
                            mem_spans: db.span_memtable.snapshot_all(),
                            repaired_missing_synth_stamp,
                        }
                    }
                } else {
                    let ctx =
                        QueryExecutionContext::new(None, db.config.max_query_memory_bytes, None);
                let ivf = db
                    .indexes
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                    .ivf_vector
                    .clone();
                let tombstones = if ivf.is_some() {
                    let mut set = HashSet::new();
                    let kr = db.config.resolved_key_ring();
                    db.for_each_active_lww_tombstone_key(kr.as_ref(), |key, _| {
                        set.insert(pack_ivf_id(key.trace_id, key.span_id));
                    })?;
                    set
                } else {
                    HashSet::new()
                };
                    FirstLockPlan::Rebuild(Box::new(RebuildInputs {
                        generation: db.data_generation.load(Ordering::Acquire),
                        sources: secondary_rebuild::Sources::capture(&db),
                        linked: db.eval_lsm.linked_text_snapshot(&ctx)?,
                        ctx,
                        root: self.storage_root.clone(),
                        keys: db.config.resolved_key_ring(),
                        ivf,
                        tombstones,
                        watermark: db.columnar.flushed_lsn.max(persisted_idx_watermark),
                    }))
                }
            };
            let (generation, sources, linked, ctx, root, keys, ivf, tombstones, watermark) =
                match plan {
                    FirstLockPlan::BucketDone(outcome) => return Ok(outcome),
                    FirstLockPlan::SweepLeftovers {
                        hnsw_ids,
                        scan_segs,
                        mem_spans,
                        repaired_missing_synth_stamp,
                    } => {
                        let mut missing_ids = hnsw_ids;
                        for sp in &mem_spans {
                            if !sp.is_lww_deleted() {
                                missing_ids.remove(&(sp.trace_id, sp.span_id));
                            }
                        }
                        let mut id_mask = crate::storage::columnar_seg::ColMask::default();
                        id_mask.add(crate::storage::columnar_seg::ColMask::TRACE_ID);
                        id_mask.add(crate::storage::columnar_seg::ColMask::SPAN_ID);
                        let mut scan_aborted = false;
                        for seg in &scan_segs {
                            if missing_ids.is_empty() {
                                break;
                            }
                            let n = seg.zonemap.row_count as usize;
                            if n == 0 || seg.live_row_count() == 0 {
                                continue;
                            }
                            let proj = match seg.read_projected_columns(id_mask) {
                                Ok(proj) => proj,
                                Err(e) => {
                                    let loc = seg
                                        .remote_key
                                        .as_deref()
                                        .map(str::to_string)
                                        .unwrap_or_else(|| seg.path.display().to_string());
                                    eprintln!(
                                        "[trajectdb] warning: VACUUM skipping leftover HNSW sweep because segment '{loc}' could not be read: {e}"
                                    );
                                    scan_aborted = true;
                                    break;
                                }
                            };
                            let (Some(tids), Some(sids)) =
                                (proj.trace_ids.as_ref(), proj.span_ids.as_ref())
                            else {
                                let loc = seg
                                    .remote_key
                                    .as_deref()
                                    .map(str::to_string)
                                    .unwrap_or_else(|| seg.path.display().to_string());
                                eprintln!(
                                    "[trajectdb] warning: VACUUM skipping leftover HNSW sweep because segment '{loc}' is missing ID columns"
                                );
                                scan_aborted = true;
                                break;
                            };
                            let limit = n.min(tids.len()).min(sids.len());
                            for i in 0..limit {
                                if !seg.is_row_deleted(i) {
                                    missing_ids.remove(&(tids[i], sids[i]));
                                }
                            }
                        }

                        #[cfg(test)]
                        self.pause_maintenance("vacuum_leftovers_before_lock");

                        let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
                        let still_bucket_preserve = (repaired_missing_synth_stamp
                            || db
                                .indexes
                                .read()
                                .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                                .multimodal_synth_ids_current)
                            && self.index_cleanup_by_id_active()
                            && has_bucket_or_pending_cold(&db)
                            && (!repaired_missing_synth_stamp
                                || !db.columnar.has_deferred_gdpr_purges());
                        if !still_bucket_preserve {
                            continue;
                        }
                        if !scan_aborted
                            && !missing_ids.is_empty()
                            && !db.columnar.has_pending_cold()
                        {
                            let affected_traces: HashSet<TraceId> =
                                missing_ids.iter().map(|(tid, _)| *tid).collect();
                            let mut surviving_voices = Vec::new();
                            match db.eval_lsm.multimodal_records_for_traces(&affected_traces) {
                                Ok((media, actions, voices, chunks)) => {
                                    for a in &media {
                                        if a.span_id.is_none() {
                                            missing_ids.remove(&(
                                                a.trace_id,
                                                synthetic_multimodal_span_id("media", &a.asset_id),
                                            ));
                                        }
                                    }
                                    for act in &actions {
                                        if act.span_id.is_none() {
                                            missing_ids.remove(&(
                                                act.trace_id,
                                                synthetic_multimodal_span_id(
                                                    "action",
                                                    &act.action_id,
                                                ),
                                            ));
                                        }
                                    }
                                    for vt in &voices {
                                        if vt.span_id.is_none() {
                                            missing_ids.remove(&(
                                                vt.trace_id,
                                                synthetic_multimodal_span_id("voice", &vt.turn_id),
                                            ));
                                        }
                                    }
                                    for (tid, track_id, chunk) in &chunks {
                                        missing_ids.remove(&(
                                            *tid,
                                            synthetic_multimodal_span_id(
                                                "chunk",
                                                &format!("{track_id}:{}", chunk.chunk_index),
                                            ),
                                        ));
                                    }
                                    surviving_voices = voices;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[trajectdb] warning: VACUUM skipping leftover HNSW sweep because multimodal records could not be read: {e}"
                                    );
                                    missing_ids.clear();
                                }
                            }
                            if !missing_ids.is_empty() {
                                db.indexer.sync_barrier();
                                let active_kr = db.config.resolved_key_ring();
                                let tomb_snap = db.active_lww_tombstone_snapshot();
                                let scan_segs = db.columnar.in_write_order_or_id();
                                let mem_spans = db.span_memtable.snapshot_all();
                                let lookup = living_rows_for_ids(
                                    &missing_ids,
                                    &scan_segs,
                                    &mem_spans,
                                    &tomb_snap,
                                    active_kr.as_ref(),
                                    true,
                                );
                                for (_, sp) in &lookup.living {
                                    missing_ids.remove(&(sp.trace_id, sp.span_id));
                                }
                                if !missing_ids.is_empty() {
                                    let dead_pairs_vec: Vec<(TraceId, SpanId)> =
                                        missing_ids.iter().copied().collect();
                                    let empty_traces: HashSet<TraceId> = HashSet::new();
                                    let auto_sketch = db.config.auto_sketch_embeddings;
                                    let mut mm_res = Ok(());
                                    {
                                        let mut idx = db
                                            .indexes
                                            .write()
                                            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                                        let prev_delta_len = idx.ivf_delta.len();
                                        apply_remove_index_ids(&mut idx, &dead_pairs_vec, false);
                                        let profile = idx.compression_profile;
                                        let SecondaryIndexes {
                                            ref mut fulltext,
                                            ref mut vector,
                                            ref mut vector_partitions,
                                            ref mut vector_partition_dims,
                                            ..
                                        } = *idx;
                                        if let Err(e) =
                                            reindex_surviving_multimodal_for_pruned_secondary(
                                                &db.eval_lsm,
                                                &empty_traces,
                                                &missing_ids,
                                                fulltext,
                                                vector,
                                                vector_partitions,
                                                vector_partition_dims,
                                                profile,
                                                auto_sketch,
                                            )
                                        {
                                            idx.fulltext_complete = false;
                                            mm_res = Err(e);
                                        } else {
                                            for vt in &surviving_voices {
                                                let sid = vt.span_id.unwrap_or_else(|| {
                                                    synthetic_multimodal_span_id(
                                                        "voice",
                                                        &vt.turn_id,
                                                    )
                                                });
                                                if missing_ids.contains(&(vt.trace_id, sid)) {
                                                    let tags = extract_multimodal_tenant_tags(
                                                        &vt.attributes,
                                                    );
                                                    if !tags.is_empty() {
                                                        idx.multimodal_vector_tenants
                                                            .insert((vt.trace_id, sid), tags);
                                                    }
                                                }
                                            }
                                        }
                                        let remote_dim = idx.remote_ivf_dim;
                                        let carried_delta = std::mem::take(&mut idx.ivf_delta);
                                        let mut carried_tenants =
                                            std::mem::take(&mut idx.ivf_delta_tenants);
                                        let kept_delta = super::ivf_delta::retain_with_partitions(
                                            carried_delta,
                                            idx.ivf_vector.as_deref(),
                                            remote_dim,
                                            &idx.vector,
                                            &idx.vector_partitions,
                                            false,
                                        );
                                        super::ivf_delta::prune_tenants(
                                            &mut carried_tenants,
                                            &kept_delta,
                                        );
                                        idx.ivf_delta = kept_delta;
                                        idx.ivf_delta_tenants = carried_tenants;
                                        if idx.ivf_delta.len() != prev_delta_len {
                                            idx.ivf_delta_dirty = true;
                                        }
                                        idx.dirty = true;
                                        db.indexer.fulltext_full.store(
                                            idx.fulltext.is_at_capacity(MAX_INMEM_FULLTEXT_DOCS),
                                            Ordering::Relaxed,
                                        );
                                        db.indexer.vector_full.store(
                                            idx.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                                            Ordering::Relaxed,
                                        );
                                    }
                                    mm_res?;
                                }
                            }
                        }
                        return finish_vacuum_bucket_indexes_locked(&mut db);
                    }
                    FirstLockPlan::Rebuild(inputs) => {
                        let RebuildInputs {
                            generation,
                            sources,
                            linked,
                            ctx,
                            root,
                            keys,
                            ivf,
                            tombstones,
                            watermark,
                        } = *inputs;
                        (
                            generation, sources, linked, ctx, root, keys, ivf, tombstones,
                            watermark,
                        )
                    }
                };
            #[cfg(test)]
            self.pause_maintenance("index");
            let mut rebuilt = sources.build()?;
            let linked_result = sources.add_linked_text(&mut rebuilt, &linked, &ctx);
            if generation != self.data_generation.load(Ordering::Acquire) {
                continue;
            }
            linked_result?;
            let dir = root.join("indexes");
            fs::create_dir_all(&dir)?;
            let path = dir.join(format!(".vacuum-{}", TraceId::new_random().to_hex()));
            fs::create_dir(&path)?;
            let stage = Staging(path);
            save_secondary_fulltext_index(
                &rebuilt.fulltext,
                &stage.0.join("fulltext.tidx"),
                keys.as_ref(),
            )?;
            let primary_saved = save_secondary_vector_index(
                &rebuilt.vector,
                &stage.0.join("vectors.thnsw"),
                keys.as_ref(),
            )?;
            let mut parts_saved = true;
            let mut staged_partition_files: Vec<String> = Vec::with_capacity(rebuilt.vector_partitions.len());
            for (&dim, part) in &rebuilt.vector_partitions {
                if !part.is_empty() {
                    let fname = vector_partition_filename(dim);
                    parts_saved &=
                        save_secondary_vector_index(part, &stage.0.join(&fname), keys.as_ref())?;
                    staged_partition_files.push(fname);
                }
            }
            // The rebuilt sketches follow the current sketch input rule.
            fs::write(
                stage.0.join(SKETCH_INPUT_STAMP_FILE),
                sketch_input_stamp(&stage.0.join("vectors.thnsw"))?,
            )?;
            fs::write(
                stage.0.join(MULTIMODAL_SYNTH_ID_STAMP_FILE),
                multimodal_synth_id_stamp(
                    &stage.0.join("fulltext.tidx"),
                    &stage.0.join("vectors.thnsw"),
                )?,
            )?;
            fs::write(stage.0.join(VECTOR_PARTITIONS_MARKER_FILE), "1\n")?;
            fs::write(stage.0.join("watermark.lsn"), format!("{watermark}\n"))?;

            // Spans whose winning row is a delete, before the tombstones and the journal (which
            // also lists updated spans) are merged in. Their IDs leave the update delta below.
            let erased = if ivf.is_some() {
                rebuilt.excluded.clone()
            } else {
                HashSet::new()
            };
            rebuilt.excluded.extend(tombstones.iter().copied());
            let current_path = dir.join("vectors.tivf");
            let before = IvfVectorIndex::file_fingerprint(&current_path).ok();
            let mut traces = HashSet::new();
            let mut update = IvfUpdate::Keep;
            if let Some(prev) = &ivf {
                let journal = load_ivf_exclusions(&root, keys.as_ref())?;
                if journal.applied_fp.is_none() || journal.applied_fp != before {
                    rebuilt.excluded.extend(journal.excluded_ids);
                    traces.extend(journal.excluded_traces);
                }
                // A remote `.tivf` cannot be compacted locally. With exclusions it is detached
                // fail-closed (`Detach`), after the excluded IDs are masked and journaled under
                // the write lock below so that attaching it again masks them. As in
                // `reconcile_ivf_index_excluding`, it is detached also when that journal write
                // fails; the failure is logged with the detach warning.
                if prev.summary().is_remote {
                    if !rebuilt.excluded.is_empty() || !traces.is_empty() {
                        update = IvfUpdate::Detach;
                    }
                } else {
                    update = match prev.compact_excluding_ids_and_traces(
                        &rebuilt.excluded,
                        &traces,
                        &stage.0.join("vectors.tivf"),
                    )? {
                        Some(None) => IvfUpdate::Keep,
                        Some(Some(index)) => IvfUpdate::Replace(Box::new(index)),
                        None => IvfUpdate::Remove,
                    };
                }
            }
            let (_gate, mut db) = self.quiesce_bg_flush_and_lock_write()?;
            if generation != db.data_generation.load(Ordering::Acquire)
                || before != IvfVectorIndex::file_fingerprint(&current_path).ok()
            {
                continue;
            }
            if db.use_durable_lww_tombstones() {
                db.lww_tombstones.checkpoint(keys.as_ref(), true)?;
            }
            db.indexer.sync_barrier();
            let mut indexes = db
                .indexes
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            // `Some` once the IDs excluded from a remote index were journaled (or that failed).
            let mut journaled = None;
            // `Keep` means the local file was scanned and holds none of these ids or traces (or
            // there were none), so masking them would hide nothing and only inflate
            // `masked_vectors` and `needs_rebuild`.
            if let Some(prev) = &ivf
                && !matches!(update, IvfUpdate::Keep)
            {
                prev.mark_deleted_packed(&rebuilt.excluded);
                prev.mark_deleted_traces(&traces);
                if prev.summary().is_remote && !self.read_only {
                    journaled = Some(journal_remote_ivf_exclusions(
                        &root,
                        &rebuilt.excluded,
                        &traces,
                        keys.as_ref(),
                    ));
                }
            }
            let next_ivf = match update {
                IvfUpdate::Keep => ivf,
                IvfUpdate::Detach => {
                    // A remote file cannot be compacted here. Vector search reports why it
                    // answers from HNSW, and `require_index` refuses instead. The detach happens
                    // also when the journal write failed (fail-closed).
                    note_ivf_dropped(&db.config.data_dir, IVF_REASON_REMOTE_DETACHED);
                    // Only a journal written here makes attaching the object again safe.
                    let reattach = if matches!(journaled, Some(Ok(()))) {
                        "The excluded IDs are journaled in ivf_exclusions_remote.bin, so \
                         attaching this object again masks them; if that journal was lost or \
                         deletes ran on an earlier release, build a new index instead"
                    } else {
                        "Do not attach the detached object again: it still holds the deleted \
                         vectors and can serve them"
                    };
                    eprintln!(
                        "[trajectdb] warning: VACUUM detached the remote IVF vector index because \
                         deletes or updates must exclude vectors from it; vector search answers \
                         from HNSW until a new IVF index is built, or an index built after these \
                         deletes is attached. {reattach}"
                    );
                    if let Some(Err(e)) = &journaled {
                        eprintln!(
                            "[trajectdb] warning: could not journal the vectors excluded from the \
                             remote IVF vector index VACUUM detached ({e}); attaching that object \
                             again can serve them"
                        );
                    }
                    None
                }
                IvfUpdate::Remove => {
                    fs::remove_file(&current_path)?;
                    let _ = clear_ivf_exclusions(&root);
                    let _ = clear_ivf_coverage(&root);
                    let _ = clear_ivf_centroids_stale(&root);
                    None
                }
                IvfUpdate::Replace(mut index) => {
                    index.publish_staged(&current_path)?;
                    Some(Arc::new(*index))
                }
            };
            let mut coverage = std::mem::take(&mut indexes.ivf_covered_segments);
            let mut stale_res = Ok(());
            if next_ivf.as_ref().is_none_or(|v| v.summary().is_remote) {
                coverage.clear();
            } else if let Ok(fp) = IvfVectorIndex::file_fingerprint(&current_path) {
                let _ = mark_ivf_exclusions_applied(&root, fp, keys.as_ref());
                let _ = save_ivf_coverage(&root, fp, &coverage);
                if next_ivf.as_ref().is_some_and(|v| v.has_stale_centroids()) {
                    stale_res = save_ivf_centroids_stale(&root, fp);
                } else {
                    let _ = clear_ivf_centroids_stale(&root);
                }
            }
            db.indexer.fulltext_full.store(
                rebuilt.fulltext.is_at_capacity(MAX_INMEM_FULLTEXT_DOCS),
                Ordering::Relaxed,
            );
            db.indexer.vector_full.store(
                rebuilt.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                Ordering::Relaxed,
            );
            // Updated spans whose vector the IVF index cannot return stay scored from HNSW or the
            // matching per-dimension HNSW partition, also after compaction removes their old
            // vector from the file. Erased spans are dropped first, since a linked record can keep
            // a vector under their ID in HNSW.
            let carried_delta = std::mem::take(&mut indexes.ivf_delta);
            let mut ivf_delta_tenants = std::mem::take(&mut indexes.ivf_delta_tenants);
            let carried_overflowed = indexes.ivf_delta_overflowed;
            let remote_dim = load_remote_ivf_descriptor_dim(&root, keys.as_ref());
            let mut ivf_delta = super::ivf_delta::retain_after_rebuild_with_partitions(
                carried_delta,
                &erased,
                &traces,
                next_ivf.as_deref(),
                remote_dim,
                &rebuilt.vector,
                &rebuilt.vector_partitions,
                false,
            );
            super::ivf_delta::prune_tenants(&mut ivf_delta_tenants, &ivf_delta);
            let mut ivf_delta_overflowed =
                carried_overflowed && (next_ivf.is_some() || remote_dim.is_some());
            restore_marked_ivf_delta(
                &db,
                &tombstones,
                keys.as_ref(),
                next_ivf.as_deref(),
                &mut rebuilt.vector,
                &mut rebuilt.vector_partitions,
                &mut rebuilt.vector_partition_dims,
                db.config.compression_profile,
                &mut ivf_delta,
                &mut ivf_delta_tenants,
                &mut ivf_delta_overflowed,
                false,
            );
            let linked_vector_ids = std::mem::take(&mut indexes.linked_vector_ids);
            let multimodal_vector_tenants = rebuilt.multimodal_vector_tenants;
            let remote_excluded_ids = std::mem::take(&mut indexes.remote_excluded_ids);
            let remote_excluded_traces = std::mem::take(&mut indexes.remote_excluded_traces);
            let prev_persisted_wm = indexes.persisted_watermark_lsn;
            let old = std::mem::replace(
                &mut *indexes,
                SecondaryIndexes {
                    fulltext: rebuilt.fulltext,
                    fulltext_complete: rebuilt.complete,
                    vector: rebuilt.vector,
                    vector_partitions: rebuilt.vector_partitions,
                    vector_partition_dims: rebuilt.vector_partition_dims,
                    multimodal_vector_tenants,
                    skipped_explicit_dims: rebuilt.skipped_explicit_dims,
                    linked_vector_ids,
                    compression_profile: db.config.compression_profile,
                    remote_ivf_dim: remote_dim,
                    remote_excluded_ids,
                    remote_excluded_traces,
                    ivf_vector: next_ivf,
                    ivf_covered_segments: coverage,
                    sketches_current: true,
                    multimodal_synth_ids_current: true,
                    ivf_delta,
                    ivf_delta_tenants,
                    ivf_delta_overflowed,
                    ivf_delta_dirty: false,
                    dirty: true,
                    has_unpersisted_erasure: false,
                    persisted_watermark_lsn: watermark.max(prev_persisted_wm),
                },
            );
            db.data_generation.fetch_add(1, Ordering::Release);
            // Publish staged partition files and remove any stale ones before updating watermark.
            for fname in &staged_partition_files {
                fs::rename(stage.0.join(fname), dir.join(fname))?;
            }
            prune_stale_vector_partition_files(&dir, &indexes.vector_partitions);
            let _ = save_skipped_explicit_dims(
                &dir,
                &indexes.skipped_explicit_dims,
                keys.as_ref(),
            );
            let _ = save_ivf_delta_for_indexes(
                &root,
                &indexes,
                watermark,
                keys.as_ref(),
            );
            // The watermark must never advance ahead of either backing file.
            for file in [
                "fulltext.tidx",
                "vectors.thnsw",
                SKETCH_INPUT_STAMP_FILE,
                MULTIMODAL_SYNTH_ID_STAMP_FILE,
                VECTOR_PARTITIONS_MARKER_FILE,
                "watermark.lsn",
            ] {
                fs::rename(stage.0.join(file), dir.join(file))?;
            }
            let _ = fs::remove_file(osp_secondary_exclusions_path(&root));
            crate::storage::kernel_io::sync_dir(dir)?;
            if primary_saved && parts_saved {
                indexes.dirty = false;
            }
            indexes.ivf_delta_dirty = false;
            drop(indexes);
            drop(db);
            drop(_gate);
            drop(old);
            stale_res?;
            return Ok(VacuumIndexOutcome::Replaced);
        }
        // Continuous writes have priority. Keep the live indexes (including
        // every newly indexed row) and accurately report the deferred rebuild.
        Ok(VacuumIndexOutcome::Deferred)
    }
}

#[cfg(test)]
impl TrajectDb {
    // Also the barrier for the Merkle reclaim scan in `merkle_purge` and for
    // the local integrity scrub in `verify_integrity_cancellable`.
    pub(super) fn pause_maintenance(&self, phase: &'static str) {
        tests::pause(self.instance_id, phase);
    }

    pub(super) fn maintenance_hook(
        &self,
        phase: &'static str,
    ) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        tests::hook(self, phase)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(super) fn pause_auto_eval(instance_id: u64) {
    tests::pause(instance_id, "auto_eval");
}

#[cfg(test)]
pub(super) fn observe_rollup_read(db: &TrajectDb) -> Result<()> {
    tests::observe_rollup_read(db)
}
