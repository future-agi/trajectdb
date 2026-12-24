//! Historical short WAL headers left by interrupted rotations must not block recovery.
use std::fs;
use std::path::PathBuf;
use trajectdb::storage::wal::{
    SyncMode, WalRecordType, WriteAheadLog, list_wal_segments, read_wal_history_up_to_with_keyring,
};
use trajectdb::{DbError, SpanId};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn interrupted_rotation(prefix: &[u8]) -> Scratch {
    let dir =
        Scratch(std::env::temp_dir().join(format!("tra241-{}", SpanId::new_random().to_hex())));
    let wal = dir.0.join("wal");
    let (mut db, _, _) = WriteAheadLog::open(&wal, 65536, SyncMode::Always).unwrap();
    db.append(WalRecordType::Span, &vec![9; 65536]).unwrap();
    db.append(WalRecordType::Span, b"last").unwrap();
    drop(db);
    let missing = wal.join("wal_00000002.log");
    fs::rename(&missing, wal.join("wal_00000003.log")).unwrap();
    fs::write(missing, prefix).unwrap();
    dir
}

#[test]
fn recover_and_prune_short_historical_headers_without_losing_frames() -> trajectdb::Result<()> {
    for prefix in [&b""[..], b"T", b"TWAL", b"TWAL\x01\x00\x00"] {
        let dir = interrupted_rotation(prefix);
        let root = dir.0.join("wal");
        let (mut wal, recovered, _) =
            WriteAheadLog::open_with_keyring(&root, 65536, SyncMode::Always, None)?;
        for rows in [
            recovered,
            wal.read_entries_since(0, 10)?,
            read_wal_history_up_to_with_keyring(&dir.0, 2, None)?,
        ] {
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].lsn, 1);
            assert_eq!(rows[0].payload, vec![9; 65536]);
            assert_eq!(rows[1].lsn, 2);
            assert_eq!(rows[1].payload, b"last");
        }
        wal.checkpoint_and_prune(2)?;
        for d in [&root, &dir.0.join("wal_archive")] {
            assert!(!d.join("wal_00000002.log").exists());
        }
        assert_eq!(wal.read_entries_since(0, 10)?.len(), 2);
        assert_eq!(
            read_wal_history_up_to_with_keyring(&dir.0, 2, None)?.len(),
            2
        );
        let segments = list_wal_segments(&root)?;
        for _ in 0..5 {
            wal.checkpoint_and_prune(wal.last_lsn())?;
        }
        assert_eq!(list_wal_segments(&root)?, segments);
    }
    Ok(())
}

#[test]
fn full_length_invalid_historical_headers_and_partial_frames_still_fail() {
    for bad in [&b"BAD!\x01\x00\x00\x00"[..], b"TWAL\x01\x00\x00\x00\x12"] {
        let dir = interrupted_rotation(bad);
        assert!(matches!(
            WriteAheadLog::open(dir.0.join("wal"), 65536, SyncMode::Always),
            Err(DbError::Corruption(_))
        ));
        assert!(matches!(
            read_wal_history_up_to_with_keyring(&dir.0, 2, None),
            Err(DbError::Corruption(_))
        ));
    }
}

#[test]
fn short_last_segment_is_repaired_and_accepts_new_writes() -> trajectdb::Result<()> {
    let dir = interrupted_rotation(b"TWAL");
    let root = dir.0.join("wal");
    fs::remove_file(root.join("wal_00000003.log"))?;
    let (mut db, rows, report) = WriteAheadLog::open(&root, 65536, SyncMode::Always)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(report.truncated_corrupt_tail_bytes, 4);
    assert_eq!(fs::metadata(root.join("wal_00000002.log"))?.len(), 8);
    assert_eq!(db.append(WalRecordType::Span, b"again")?, 2);
    drop(db);
    assert_eq!(
        WriteAheadLog::open(root, 65536, SyncMode::Always)?.1.len(),
        2
    );
    Ok(())
}

#[test]
fn first_encryption_checkpoint_requires_snapshot_for_lagging_followers() -> trajectdb::Result<()> {
    use trajectdb::{DbConfig, Span, TraceId, TrajectDb};
    let dir = Scratch(std::env::temp_dir().join(format!("tde_gap_{}", SpanId::new_random())));
    let db = TrajectDb::open_path(&dir.0)?;
    let row = |name: &str| Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        ..Span::default()
    };
    db.ingest_span(row("before"))?;
    let cutoff = db.wal_last_lsn();
    assert_eq!(db.wal_entries_since(0, 100)?.len(), 1);
    let key = [0x42; 32];
    db.rotate_encryption_key(1, key)?;
    db.ingest_span(row("after"))?;
    let check = |db: &TrajectDb| -> trajectdb::Result<()> {
        let err = db.wal_entries_since(0, 100).unwrap_err();
        assert!(err.to_string().contains("full snapshot required"), "{err}");
        let tail = db.wal_entries_since(cutoff, 100)?;
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].record_type, WalRecordType::Span);
        assert_eq!(tail[0].lsn, cutoff + 2); // One encrypted checkpoint marker.
        Ok(())
    };
    check(&db)?;
    db.flush()?;
    drop(db);
    let mut cfg = DbConfig::new(&dir.0);
    cfg.encryption_key = Some(key);
    check(&TrajectDb::open(cfg)?)?;
    Ok(())
}

#[test]
fn first_encryption_checkpoint_reserves_watermark_before_switching_keys() -> trajectdb::Result<()> {
    use trajectdb::{Span, TraceId, TrajectDb};
    let dir = Scratch(std::env::temp_dir().join(format!("tde_reserve_{}", SpanId::new_random())));
    let db = TrajectDb::open_path(&dir.0)?;
    let span = || Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        ..Span::default()
    };
    db.ingest_span(span())?;
    let segments = list_wal_segments(&dir.0.join("wal"))?;
    let archive = dir.0.join("wal_archive");
    fs::create_dir_all(&archive)?;
    let marker = archive.join("ARCHIVE_PRUNED_LSN");
    let tmp = archive.join("ARCHIVE_PRUNED_LSN.tmp");
    let key = [0x45; 32];
    fs::write(&marker, b"corrupt")?;
    assert!(matches!(
        db.wal_entries_since(0, 100),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        db.rotate_encryption_key(1, key),
        Err(DbError::Corruption(_))
    ));
    assert!(!db.has_key_ring());
    assert_eq!(list_wal_segments(&dir.0.join("wal"))?, segments);
    fs::remove_file(&marker)?;
    fs::create_dir(&tmp)?;
    assert!(db.rotate_encryption_key(1, key).is_err());
    assert!(!db.has_key_ring());
    assert_eq!(list_wal_segments(&dir.0.join("wal"))?, segments);
    fs::remove_dir(tmp)?;
    db.ingest_span(span())?;
    drop(db);
    let db = TrajectDb::open_path(&dir.0)?;
    assert_eq!(db.wal_entries_since(0, 100)?.len(), 2);
    db.rotate_encryption_key(1, key)?;
    assert_eq!(fs::read_to_string(marker)?.trim(), "2");
    Ok(())
}
