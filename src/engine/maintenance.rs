//! Routine local maintenance. Only acquisition of the snapshot and publication
//! of a validated replacement take the flush gate. FINAL stays exclusive.
use super::*;

const MAX_ATTEMPTS: usize = 4;

impl TrajectDb {
    pub(super) fn merge_hot_segments(&self) -> Result<usize> {
        // Reserved IDs must be encoded under the same TDE epoch as publication.
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut allow_reconcile = true;
        for _ in 0..MAX_ATTEMPTS {
            let (plan, generation) = {
                let (_gate, mut db) = self.lock_for_lww_clear_decision()?;
                if self.merges_paused() {
                    return Ok(0);
                }
                let pins = self.branches.pinned_segment_refcounts();
                let barriers = self.active_iceberg_watermark_barriers();
                allow_reconcile &=
                    barriers.is_empty() && db.span_memtable.is_empty() && pins.is_empty();
                let plan = db.columnar.plan_hot_merge_with_barriers(
                    true,
                    allow_reconcile,
                    |id| pins.contains_key(&id),
                    &barriers,
                )?;
                (plan, db.data_generation.load(Ordering::Acquire))
            };
            let report = plan.report;
            if report.compacted == 0 {
                return Ok(0);
            }
            #[cfg(test)]
            self.pause_maintenance("merge");
            let mut output = plan.build()?;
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
            if self.merges_paused() {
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
                || !output.inputs_current(&db.columnar, |id| pins.contains_key(&id))
                || (report.fully_reconciled && !full_still_valid)
            {
                // This candidate may have dropped a winning tombstone. A
                // retry always retains it, even if a concurrent write flushed.
                allow_reconcile = false;
                continue;
            }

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
            output.commit(&mut db.columnar)?;
            propagate_ivf_coverage_across_compaction(&db, &retired_ids, &new_ids);
            for seg in &output.inputs {
                db.tier_manager.records.remove(&seg.zonemap.segment_id);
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
            clear_lww_dedup_if_fully_reconciled(&db, report.fully_reconciled && full_still_valid);
            db.data_generation.fetch_add(1, Ordering::Release);
            db.tier_manager.save()?;
            return Ok(report.compacted);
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
            let built = plan.build();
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

impl TrajectDb {
    pub(super) fn rebuild_vacuum_indexes(&self) -> Result<bool> {
        let _tde = self
            .tde_transition_lock
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        for _ in 0..MAX_ATTEMPTS {
            let (generation, sources, linked, ctx, root, keys, ivf, tombstones, watermark) = {
                let (_gate, db) = self.quiesce_bg_flush_and_lock_write()?;
                let ctx = QueryExecutionContext::new(None, db.config.max_query_memory_bytes, None);
                let ivf = db
                    .indexes
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?
                    .ivf_vector
                    .clone();
                let tombstones = if ivf.is_some() {
                    db.lww_tombstones
                        .keys()
                        .map(|key| pack_ivf_id(key.trace_id, key.span_id))
                        .collect()
                } else {
                    HashSet::new()
                };
                (
                    db.data_generation.load(Ordering::Acquire),
                    secondary_rebuild::Sources::capture(&db),
                    db.eval_lsm.linked_text_snapshot(&ctx)?,
                    ctx,
                    self.storage_root.clone(),
                    db.config.resolved_key_ring(),
                    ivf,
                    tombstones,
                    db.columnar.flushed_lsn,
                )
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
            save_secondary_vector_index(
                &rebuilt.vector,
                &stage.0.join("vectors.thnsw"),
                keys.as_ref(),
            )?;
            fs::write(stage.0.join("watermark.lsn"), format!("{watermark}\n"))?;

            rebuilt.excluded.extend(tombstones);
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
            let (_gate, db) = self.quiesce_bg_flush_and_lock_write()?;
            if generation != db.data_generation.load(Ordering::Acquire)
                || before != IvfVectorIndex::file_fingerprint(&current_path).ok()
            {
                continue;
            }
            db.indexer.sync_barrier();
            let mut indexes = db
                .indexes
                .write()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some(prev) = &ivf {
                prev.mark_deleted_packed(&rebuilt.excluded);
                prev.mark_deleted_traces(&traces);
            }
            let next_ivf = match update {
                IvfUpdate::Keep => ivf,
                IvfUpdate::Detach => None,
                IvfUpdate::Remove => {
                    fs::remove_file(&current_path)?;
                    let _ = clear_ivf_exclusions(&root);
                    let _ = clear_ivf_coverage(&root);
                    None
                }
                IvfUpdate::Replace(mut index) => {
                    index.publish_staged(&current_path)?;
                    Some(Arc::new(*index))
                }
            };
            let mut coverage = std::mem::take(&mut indexes.ivf_covered_segments);
            if next_ivf.as_ref().is_none_or(|v| v.summary().is_remote) {
                coverage.clear();
            } else if let Ok(fp) = IvfVectorIndex::file_fingerprint(&current_path) {
                let _ = mark_ivf_exclusions_applied(&root, fp, keys.as_ref());
                let _ = save_ivf_coverage(&root, fp, &coverage);
            }
            db.indexer.fulltext_full.store(
                rebuilt.fulltext.doc_count() >= MAX_INMEM_FULLTEXT_DOCS,
                Ordering::Relaxed,
            );
            db.indexer.vector_full.store(
                rebuilt.vector.len() >= MAX_AUTO_SKETCH_HNSW_NODES,
                Ordering::Relaxed,
            );
            let old = std::mem::replace(
                &mut *indexes,
                SecondaryIndexes {
                    fulltext: rebuilt.fulltext,
                    fulltext_complete: rebuilt.complete,
                    vector: rebuilt.vector,
                    ivf_vector: next_ivf,
                    ivf_covered_segments: coverage,
                    dirty: true,
                },
            );
            db.data_generation.fetch_add(1, Ordering::Release);
            // The watermark must never advance ahead of either backing file.
            for file in ["fulltext.tidx", "vectors.thnsw", "watermark.lsn"] {
                fs::rename(stage.0.join(file), dir.join(file))?;
            }
            crate::storage::kernel_io::sync_dir(dir)?;
            indexes.dirty = false;
            drop(indexes);
            drop(db);
            drop(_gate);
            drop(old);
            return Ok(true);
        }
        // Continuous writes have priority. Keep the live indexes (including
        // every newly indexed row) and accurately report the deferred rebuild.
        Ok(false)
    }
}

#[cfg(test)]
impl TrajectDb {
    // Also the barrier for the Merkle reclaim scan in `merkle_purge` and for
    // the local integrity scrub in `verify_integrity_cancellable`.
    pub(super) fn pause_maintenance(&self, phase: &'static str) {
        tests::pause(self.instance_id, phase);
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
