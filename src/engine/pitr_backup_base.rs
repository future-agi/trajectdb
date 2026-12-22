//! Point-in-time recovery that starts from a retained backup. A full replay needs the main WAL
//! from LSN 1, and the local `pitr_base/` copy is replaced at every pruning flush, so after the
//! WAL archive prunes, a target before the latest base is lost. Starting from a verified backup
//! instead makes the recoverable range reach back to the oldest retained backup whose later WAL
//! is still available, which is the base-backup-plus-archived-WAL model of PostgreSQL and
//! pgBackRest. Backups live wherever the operator keeps them, not in the data directory, so an
//! erasure on the live node does not have to rewrite them; their retention is the operator's.
use super::*;

/// How many of the backup's last WAL LSNs are compared with the WAL source.
const LINEAGE_LSNS: u64 = 64;

/// `(base LSN, highest WAL LSN)` of `backup_dir`. The base LSN is the LSN a copy restored from
/// the backup continues after: the highest of its WAL records (flush markers included) and the
/// `flushed_lsn` of its `segments/MANIFEST`.
fn backup_base_lsn(backup_dir: &Path) -> Result<(u64, u64)> {
    let mut wal_max = 0u64;
    for sub in ["wal", "wal_archive"] {
        let dir = backup_dir.join(sub);
        if dir.try_exists()? {
            for (_, path) in crate::storage::wal::list_wal_segments(&dir)? {
                wal_max = wal_max.max(crate::storage::wal::scan_segment_max_lsn(&path));
            }
        }
    }
    let mut base = wal_max;
    let manifest = backup_dir.join("segments").join("MANIFEST");
    if manifest.is_file() {
        for line in fs::read_to_string(&manifest)?.lines() {
            if let Some(rest) = line.trim().strip_prefix("flushed_lsn=") {
                base = base.max(rest.trim().parse::<u64>().unwrap_or(0));
            }
        }
    }
    Ok((base, wal_max))
}

/// The records of `data_dir`'s main WAL with an LSN in `(floor, ceiling]`, flush markers
/// included, keyed by LSN. Read one segment at a time; only the records in range are kept.
fn wal_records_between(
    data_dir: &Path,
    floor: u64,
    ceiling: u64,
    key_ring: Option<&KeyRing>,
) -> Result<BTreeMap<u64, (WalRecordType, Vec<u8>)>> {
    let mut out = BTreeMap::new();
    // The records are only compared, never applied, so a segment written before at-rest
    // encryption was enabled is read too.
    crate::storage::wal::visit_wal_segments_above(data_dir, floor, u64::MAX, key_ring, |entries| {
        for entry in entries {
            if entry.lsn > floor && entry.lsn <= ceiling {
                out.entry(entry.lsn)
                    .or_insert((entry.record_type, entry.payload));
            }
        }
        Ok(())
    })?;
    Ok(out)
}

/// Refuse a backup and a WAL source that are not the same database history. Every one of the
/// backup's last `LINEAGE_LSNS` WAL LSNs that both hold must carry the same record, and at
/// least one of them must be a data record. A flush marker does not count towards that: its
/// payload is only the flushed LSN, so any database that flushed at the same LSN wrote the same
/// marker, and a source that starts at the backup's active segment shares nothing else with it.
/// This is a consistency check, not a proof of identity.
fn check_backup_lineage(
    backup_dir: &Path,
    source_dir: &Path,
    wal_max: u64,
    key_ring: Option<&KeyRing>,
) -> Result<()> {
    let floor = wal_max.saturating_sub(LINEAGE_LSNS);
    let backup = wal_records_between(backup_dir, floor, wal_max, key_ring)?;
    let source = wal_records_between(source_dir, floor, wal_max, key_ring)?;
    let mut shared_data = 0usize;
    for (lsn, record) in &backup {
        if let Some(other) = source.get(lsn) {
            if other != record {
                return Err(DbError::InvalidArgument(format!(
                    "base backup '{}' and WAL source '{}' hold different records at LSN {lsn}, so they are not the same database history",
                    backup_dir.display(),
                    source_dir.display()
                )));
            }
            if record.0 != WalRecordType::FlushMarker {
                shared_data += 1;
            }
        }
    }
    if shared_data == 0 {
        return Err(DbError::InvalidArgument(format!(
            "WAL source '{}' holds none of the last WAL data records of base backup '{}' (LSNs {} to {wal_max}), so it cannot be shown to continue that backup; a flush marker alone does not count, because another database that flushed at the same LSN wrote the same one. Use a source whose wal/ or wal_archive/ still holds the segment with the backup's last data records",
            source_dir.display(),
            backup_dir.display(),
            floor + 1
        )));
    }
    Ok(())
}

/// `true` when a string anywhere in `value` starts with `prefix`.
fn json_mentions_prefix(value: &JsonValue, prefix: &str) -> bool {
    match value {
        JsonValue::String(s) => s.starts_with(prefix),
        JsonValue::Array(items) => items.iter().any(|v| json_mentions_prefix(v, prefix)),
        JsonValue::Object(fields) => fields.values().any(|v| json_mentions_prefix(v, prefix)),
        _ => false,
    }
}

impl TrajectDb {
    /// Main-WAL point-in-time recovery that starts from a retained backup instead of the WAL
    /// from LSN 1 or the local `pitr_base/` copy. Returns `(wal_replayed, base_lsn)`.
    ///
    /// `backup_dir` is a backup written by [`Self::backup_to`] (`BACKUP TO`) from the database
    /// whose data directory, or a copy of it, is `source_dir`. Its LSN, the highest of its WAL
    /// records and its columnar `flushed_lsn`, must be at or before `target_lsn`, and the main
    /// WAL of `source_dir` (`wal/` and `wal_archive/`) must hold every record after it through
    /// `target_lsn`. `source_dir` can be a directory assembled from WAL segments kept off the
    /// machine, starting with the segment that holds the backup's last data records. Before
    /// anything is staged, the call refuses a source that holds a different record at one of
    /// the backup's last 64 WAL LSNs, or no data record among them; a flush marker alone does
    /// not count.
    ///
    /// The backup is restored into a hidden staging directory next to `target_dir`, with every
    /// file checked against the backup manifest as `restore_from_backup` checks it. Its
    /// `chunks/` and `kms/` are replaced with the source's top-level files, as
    /// [`Self::restore_point_in_time_with_keyring`] copies them, so payloads and key envelopes
    /// written after the backup are available. Missing chunks and DAG nodes from the backup are
    /// merged back into the staged store ONLY when `src` has run a routine LWW sweep
    /// (`lww_reclaim.repacked`), `src` has no pending GDPR purge (`chunks/purge.pending`),
    /// `src`'s fixed-size `lww_reclaim.epoch` is sealed to `src/chunks` via `lww_reclaim.seal`
    /// (checked on both Unix and Windows via OS file identity, `chunks/repacked` consistency,
    /// and pack/DAG prefix fingerprints), `src/lww_reclaim.erased` passes CRC validation, and
    /// either `backup/lww_reclaim.epoch` matches `src/lww_reclaim.epoch` (excluding every hash
    /// recorded in `src/lww_reclaim.erased`—the hashes physically reclaimed by GDPR sweeps in
    /// this epoch and not subsequently re-created by durable chunk or DAG writes) or the backup
    /// predates this release and neither side has ever run a GDPR repack (`chunks/repacked`
    /// absent on both, and `backup/chunks/purge.pending` absent). Any GDPR erasure beyond the
    /// bounded exclusion journal cap rotates `lww_reclaim.epoch` (and an in-place rollback
    /// replacement of `chunks/` invalidates `lww_reclaim.seal`), so unreferenced GDPR-reclaimed
    /// payloads are never merged back (dangling references without actual bytes never prune
    /// `lww_reclaim.erased`) while content-shared or durably re-created payloads remain
    /// recoverable; a routine LWW `VACUUM` of payloads outside the local retention roots (`wal/`,
    /// `wal_archive/`, `pitr_base/`, local `backups/`) can also make an assembled-source restore
    /// fail closed when the needed payload is absent from both the backup and the source. The
    /// staged copy is opened, the source's WAL records after the backup's LSN are replayed
    /// through `target_lsn`, every span and media payload is read back, and only then is the
    /// staging directory renamed to `target_dir`, which must be new or empty.
    ///
    /// Unlike the other PITR paths, custom MergeTree tables are restored as they are in the
    /// backup; their later changes have separate logs and are not replayed. A backup whose tier
    /// manifest records archived tapes is refused, because the restored tape paths would point
    /// into the staging directory. Erasures run after `target_lsn` are not applied, so re-run
    /// them on the restored copy before serving it.
    pub fn restore_point_in_time_from_backup_with_keyring(
        source_dir: impl AsRef<Path>,
        backup_dir: impl AsRef<Path>,
        target_dir: impl AsRef<Path>,
        target_lsn: u64,
        key_ring: Option<KeyRing>,
    ) -> Result<(usize, u64)> {
        let (src, dst) = validate_pitr_paths(source_dir.as_ref(), target_dir.as_ref())?;
        if key_ring.as_ref().is_some_and(|kr| !kr.has_master_key()) {
            return Err(DbError::PermissionDenied(
                "PITR requires an unlocked master key".into(),
            ));
        }
        let backup = fs::canonicalize(backup_dir.as_ref())?;
        let canon_src = canonicalize_best_effort(&src);
        let canon_dst = canonicalize_best_effort(&dst);
        if backup.starts_with(&canon_dst) || canon_dst.starts_with(&backup) {
            return Err(DbError::InvalidArgument(format!(
                "refusing PITR base backup '{}' that overlaps target '{}'",
                backup.display(),
                dst.display()
            )));
        }
        if backup == canon_src {
            return Err(DbError::InvalidArgument(
                "the PITR base backup and the WAL source must be different directories".into(),
            ));
        }
        let (base_lsn, wal_max) = backup_base_lsn(&backup)?;
        if wal_max == 0 {
            return Err(DbError::InvalidArgument(format!(
                "base backup '{}' holds no WAL records, so it cannot be matched with the WAL source; use RESTORE PITR without a base backup",
                backup.display()
            )));
        }
        if base_lsn > target_lsn {
            return Err(DbError::InvalidArgument(format!(
                "PITR target LSN {target_lsn} precedes base backup '{}' at LSN {base_lsn}; choose an older backup",
                backup.display()
            )));
        }
        check_backup_lineage(&backup, &src, wal_max, key_ring.as_ref())?;
        let entries = read_pitr_history_from(&src, base_lsn, target_lsn, key_ring.as_ref())?;
        validate_empty_pitr_target(&dst)?;
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let stage = parent.join(format!(".pitr-{}", SpanId::new_random().to_hex()));
        let backup_chunks = parent.join(format!(".pitr-bchunks-{}", SpanId::new_random().to_hex()));
        fs::create_dir(&stage)?;
        let result = (|| -> Result<usize> {
            crate::storage::backup::restore_backup(&backup, &stage)?;
            let stage_canon = fs::canonicalize(&stage)?;
            let tier_manifest = stage.join("TIER_MANIFEST.json");
            if tier_manifest.is_file() {
                let doc = crate::codec::json::parse(&fs::read_to_string(&tier_manifest)?)?;
                if json_mentions_prefix(&doc, &stage_canon.to_string_lossy()) {
                    return Err(DbError::InvalidArgument(format!(
                        "base backup '{}' records archived tapes, which cannot be relocated into a PITR target; restore it with RESTORE or restore_from_backup instead",
                        backup.display()
                    )));
                }
            }
            // Stash the backup's own `chunks/` before replacing with the source's current
            // `chunks/` when `src` and `stage` (the verified backup) share a sealed GDPR-clean
            // epoch across routine LWW sweeps (`can_merge_base_backup_chunks`).
            let can_merge_backup_chunks =
                crate::storage::merkle_dag::MerkleDagStore::can_merge_base_backup_chunks(
                    &src, &stage,
                )?;
            let stashed_backup_chunks = can_merge_backup_chunks && stage.join("chunks").is_dir();
            if stashed_backup_chunks {
                fs::rename(stage.join("chunks"), &backup_chunks)?;
            }
            // Payloads and key envelopes come from the source as they are now, as in the
            // other PITR paths. Subdirectories such as the Merkle index are rebuilt on open.
            for subdir in ["chunks", "kms"] {
                let staged = stage.join(subdir);
                if staged.try_exists()? {
                    fs::remove_dir_all(&staged)?;
                }
                let src_sub = src.join(subdir);
                if src_sub.try_exists()? {
                    fs::create_dir(&staged)?;
                    for entry in fs::read_dir(src_sub)? {
                        let entry = entry?;
                        if entry.file_type()?.is_file() {
                            fs::copy(entry.path(), staged.join(entry.file_name()))?;
                        }
                    }
                }
            }
            if stashed_backup_chunks {
                let erased_exclusions =
                    crate::storage::merkle_dag::MerkleDagStore::read_lww_erased_exclusions(&src)?;
                let mut staged_merkle =
                    crate::storage::merkle_dag::MerkleDagStore::open_with_keyring(
                        stage.join("chunks"),
                        key_ring.clone(),
                    )?;
                staged_merkle.merge_missing_from_excluding(&backup_chunks, &erased_exclusions)?;
                drop(staged_merkle);
                let _ = fs::remove_dir_all(&backup_chunks);
            }
            // Sync edge-sync chunk owners and routine LWW / legacy-upload journals from `src`
            // (re-sealing `lww_reclaim.epoch` for `stage/chunks`, or dropping it if unsealed).
            stage_pitr_edge_chunk_owners(&src, &stage)?;
            crate::storage::merkle_dag::MerkleDagStore::stage_lww_reclaim_journals(&src, &stage)?;
            let mut cfg = DbConfig::new(&stage);
            cfg.key_ring = key_ring;
            let restored_db = Self::open(cfg)?;
            let expected = entries.len();
            let replayed = if entries.is_empty() {
                0
            } else {
                restored_db.apply_replicated_wal_entries(entries)?
            };
            if replayed != expected {
                return Err(DbError::Corruption(format!(
                    "PITR applied only {replayed} of {expected} WAL records after the base backup"
                )));
            }
            restored_db.flush()?;
            // Read back every surviving span and media payload before publishing.
            {
                let db = restored_db
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let merkle = db.merkle.read_handle();
                for seg in &db.columnar.segments {
                    seg.for_each_row_group_filtered(
                        |_| true,
                        |batch| {
                            for mut sp in batch {
                                hydrate_span_with_handle(&mut sp, &merkle)?;
                            }
                            Ok(true)
                        },
                    )?;
                }
                for asset in db.eval_lsm.all_media_assets()? {
                    merkle.read_blob(asset.blob_hash)?;
                }
            }
            drop(restored_db);
            crate::storage::kernel_io::sync_dir(&stage)?;
            // A directory rename cannot overwrite a non-empty destination, even if another
            // process populated it after validation.
            fs::rename(&stage, &dst)?;
            crate::storage::kernel_io::sync_dir(parent)?;
            Ok(replayed)
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&stage);
        }
        let _ = fs::remove_dir_all(&backup_chunks);
        result.map(|replayed| (replayed, base_lsn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::wal::{SyncMode, WriteAheadLog, list_wal_segments};

    fn open_wal(data_dir: &Path) -> WriteAheadLog {
        WriteAheadLog::open(data_dir.join("wal"), 1024 * 1024, SyncMode::Always)
            .unwrap()
            .0
    }

    /// A WAL source that starts at the backup's active segment shares only the flush marker
    /// with the backup, and another database that flushed at the same LSN wrote the same
    /// marker. Such a source is refused for a backup of either database. Once the source also
    /// holds the segment with the backup's last data record, the backup taken from it is
    /// accepted and the other database's backup is refused on that record.
    #[test]
    fn backup_lineage_needs_a_shared_data_record_not_only_the_flush_marker() {
        let root = std::env::temp_dir().join(SpanId::new_random().to_hex());
        let source = root.join("source");
        let own = root.join("own-backup");
        let foreign = root.join("foreign-backup");

        // As FLUSH does, the checkpoint rotates, writes the flush marker at the start of the
        // new segment and archives the previous one. The backup is taken right after it.
        let mut wal = open_wal(&source);
        assert_eq!(wal.append(WalRecordType::Span, b"source record").unwrap(), 1);
        wal.checkpoint_and_prune(1).unwrap();
        let marker = wal.last_lsn();
        for sub in ["wal", "wal_archive"] {
            fs::create_dir_all(own.join(sub)).unwrap();
            for (_, path) in list_wal_segments(&source.join(sub)).unwrap() {
                fs::copy(&path, own.join(sub).join(path.file_name().unwrap())).unwrap();
            }
        }
        wal.append(WalRecordType::Span, b"later source record").unwrap();
        drop(wal);

        // Another database with the same operations ends with the same marker.
        let mut other = open_wal(&foreign);
        other.append(WalRecordType::Span, b"other record").unwrap();
        other.checkpoint_and_prune(1).unwrap();
        assert_eq!(other.last_lsn(), marker);
        drop(other);

        // Keep only the source's segments from the backups' active segment onward.
        let archived = source.join("wal_archive").join("wal_00000001.log");
        let set_aside = root.join("set-aside.log");
        fs::rename(&archived, &set_aside).unwrap();
        for backup in [&own, &foreign] {
            let err = check_backup_lineage(backup, &source, marker, None).unwrap_err();
            assert!(
                err.to_string().contains("none of the last WAL data records"),
                "{err}"
            );
        }

        // With the segment that holds the backup's last data record.
        fs::rename(&set_aside, &archived).unwrap();
        check_backup_lineage(&own, &source, marker, None).unwrap();
        let err = check_backup_lineage(&foreign, &source, marker, None).unwrap_err();
        assert!(err.to_string().contains("not the same database history"), "{err}");
        fs::remove_dir_all(root).unwrap();
    }
}
