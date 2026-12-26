//! Verify physical tape contents independently of the destination's deletion vectors.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::crypto::aead::{envelope_key_id, KeyRing};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::columnar_seg::{ColumnarSegment, ColumnarStore};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::{read_and_verify_tape_archive, write_tape_archive};
use trajectdb::storage::wal::{list_wal_segments, read_wal_segment_entries, WalRecordType};

struct Fixture {
    root: PathBuf,
    spans: Vec<Span>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Fixture {
    fn new() -> Result<Self> {
        let root = std::env::temp_dir().join(format!("tape_erasure_{}", SpanId::new_random().to_hex()));
        fs::create_dir(&root)?;
        let alice = TraceId::new_random();
        let spans = ["alice", "bob", "alice", "bob", "carol"]
            .into_iter()
            .enumerate()
            .map(|(i, user)| Span {
                trace_id: if user == "alice" { alice } else { TraceId::new_random() },
                span_id: SpanId::new_random(),
                name: format!("operation_{i}"),
                user_id: user.into(),
                start_ns: 1_700_000_000_000_000_000 + i as u64,
                end_ns: 1_700_000_000_000_000_100 + i as u64,
                ..Span::default()
            })
            .collect();
        Ok(Self { root, spans })
    }

    fn open(&self) -> Result<TrajectDb> {
        let mut cfg = DbConfig::new(self.root.join("data"));
        cfg.copy_allowed_dir = Some(self.root.clone());
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg)
    }

    fn seed(&self) -> Result<TrajectDb> {
        let db = self.open()?;
        db.ingest_spans(self.spans[..4].to_vec())?;
        db.query("FLUSH")?;
        Ok(db)
    }

    fn check_tape(&self, path: &Path) -> Result<()> {
        let (_, entries) = read_and_verify_tape_archive(path)?;
        let mut rows = Vec::new();
        for (i, (name, bytes)) in entries.into_iter().enumerate() {
            if name.starts_with("segments/") && name.ends_with(".tseg") {
                let scratch = self.root.join(format!("isolated_{i}.tseg"));
                fs::write(&scratch, bytes)?;
                let seg = ColumnarSegment::open(scratch)?;
                assert_eq!(seg.deleted_row_count(), 0);
                rows.extend(seg.read_all_spans()?);
            }
        }
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|s| s.user_id != "alice"));
        for expected in self.spans.iter().filter(|s| s.user_id != "alice") {
            assert!(rows.iter().any(|s| {
                s.trace_id == expected.trace_id && s.span_id == expected.span_id
                    && s.name == expected.name && s.user_id == expected.user_id
            }));
        }
        Ok(())
    }
}

fn check_live(db: &TrajectDb, expected: &[Span]) -> Result<()> {
    let count = db.query("SELECT count(*) FROM spans WHERE user_id = 'alice'")?;
    let alice = expected.iter().filter(|s| s.user_id == "alice").count();
    assert_eq!(count.rows[0][0].as_i64(), Some(alice as i64));
    let result = db.query("SELECT span_id, user_id, name FROM spans")?;
    assert_eq!(result.rows.len(), expected.len());
    for span in expected {
        let id = span.span_id.to_hex();
        assert!(result.rows.iter().any(|row| {
            row[0].as_str() == Some(id.as_str())
                && row[1].as_str() == Some(span.user_id.as_str())
                && row[2].as_str() == Some(span.name.as_str())
        }), "missing span {id}");
    }
    Ok(())
}

#[test]
fn manual_archive_strips_deleted_rows_with_and_without_offload() -> Result<()> {
    for offload in [false, true] {
        for kind in ["user", "trace", "sql", "predicate"] {
            let f = Fixture::new()?;
            let db = f.seed()?;
            let sql = match kind {
                "user" => "DELETE USER 'alice'".into(),
                "trace" => format!("PURGE TRACE '{}'", f.spans[0].trace_id.to_hex()),
                "sql" => "DELETE FROM spans WHERE user_id = 'alice'".into(),
                _ => "DELETE FROM spans WHERE name IN ('operation_0', 'operation_2')".into(),
            };
            db.query(&sql)?;
            db.ingest_spans(f.spans[4..].to_vec())?;
            db.query("FLUSH")?;
            let live: Vec<_> = f.spans.iter().filter(|s| s.user_id != "alice").cloned().collect();
            check_live(&db, &live)?;
            let tape = f.root.join("q.ttape");
            let suffix = if offload { " OFFLOAD" } else { "" };
            db.query(&format!("ARCHIVE TO TAPE '{}'{}", tape.display(), suffix))?;
            f.check_tape(&tape)?;
            if offload {
                check_live(&db, &[])?;
            }
            db.query(&format!("RESTORE FROM TAPE '{}'", tape.display()))?;
            check_live(&db, &live)?;
            drop(db);
            check_live(&f.open()?, &live)?;
        }
    }
    Ok(())
}

#[test]
fn pinned_deletions_fail_before_writing_tape() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let branch = db.create_branch("pin", None, "default", "pin shared segment")?;
    assert_eq!(branch.base_segment_ids.len(), 1);
    db.query("DELETE USER 'alice'")?;
    // A segment outside BEFORE must neither block the archive nor be copied.
    let excluded = f.root.join("excluded.ttape");
    db.archive_to_tape(&excluded, Some(f.spans[0].start_ns), false)?;
    let (_, entries) = read_and_verify_tape_archive(excluded)?;
    assert!(!entries.iter().any(|(name, _)| name.ends_with(".tseg")));
    let tape = f.root.join("pinned.ttape");
    assert!(db.archive_to_tape(&tape, None, true).err().is_some_and(|e| {
        e.to_string().contains("release any branch pins first")
    }));
    assert!(!tape.exists());
    db.drop_branch("pin", "default")?;
    db.ingest_spans(f.spans[4..].to_vec())?;
    db.archive_to_tape(&tape, None, false)?;
    f.check_tape(&tape)
}

#[test]
fn cold_deletions_fail_without_suggesting_a_branch_pin() -> Result<()> {
    let f = Fixture::new()?;
    let cold: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(f.root.join("cold"))?);
    let mut local = ColumnarStore::open(f.root.join("data/segments"))?;
    let seg = local.flush_spans(&f.spans, 1, 5)?;
    let id = seg.zonemap.segment_id;
    let key = "cold/segment.tseg";
    cold.put(key, &fs::read(&seg.path)?)?;
    assert!(local.mark_segment_cold(id, key.into(), cold.clone())?);
    assert_eq!(local.soft_delete_rows_in_segment(id, &[0])?, 1);
    drop(local);

    let mut cfg = DbConfig::new(f.root.join("data"));
    cfg.copy_allowed_dir = Some(f.root.clone());
    cfg.cold_store = Some(cold);
    let db = TrajectDb::open(cfg)?;
    let tape = f.root.join("cold.ttape");
    let Err(err) = db.archive_to_tape(&tape, None, false) else {
        panic!("a cold segment with deletions must not be archived");
    };
    let message = err.to_string();
    assert!(message.contains("cold remote") && !message.contains("branch"), "{message}");
    assert!(!tape.exists());
    Ok(())
}

#[test]
fn offloaded_rows_obey_later_purges_across_restarts() -> Result<()> {
    for kind in ["user", "trace", "sql", "sql_trace", "none"] {
        let f = Fixture::new()?;
        let db = f.seed()?;
        let tape = f.root.join("old.ttape");
        db.archive_to_tape(&tape, None, true)?;
        check_live(&db, &[])?;
        match kind {
            "user" => {
                db.query("DELETE USER 'alice'")?;
            }
            "trace" => {
                db.query(&format!("PURGE TRACE '{}'", f.spans[0].trace_id.to_hex()))?;
            }
            "sql" => {
                db.query("DELETE FROM spans WHERE user_id = 'alice'")?;
            }
            "sql_trace" => {
                db.query(&format!(
                    "DELETE FROM spans WHERE trace_id = '{}'",
                    f.spans[0].trace_id.to_hex()
                ))?;
            }
            _ => {}
        }
        db.ingest_spans(f.spans[4..].to_vec())?;
        db.flush()?;
        let db = if kind == "user" {
            db // Restore on the same live handle that received the purge.
        } else {
            drop(db);
            // The ledger must work independently of the bounded WAL archive.
            fs::rename(f.root.join("data/wal_archive"), f.root.join("retired_wal"))?;
            f.open()?
        };
        db.restore_from_tape(&tape)?;
        let live: Vec<_> = f.spans.iter()
            .filter(|s| kind == "none" || s.user_id != "alice").cloned().collect();
        check_live(&db, &live)?;
        drop(db);
        check_live(&f.open()?, &live)?;
    }
    Ok(())
}

#[test]
fn replicated_purges_cover_a_followers_offloaded_rows() -> Result<()> {
    let f = Fixture::new()?;
    let follower = f.seed()?;
    let tape = f.root.join("replica.ttape");
    follower.archive_to_tape(&tape, None, true)?;
    let source = Fixture::new()?;
    let leader = source.open()?;
    leader.delete_user_data("alice")?;
    leader.purge_trace(&f.spans[1].trace_id)?;
    let entries = leader.wal_entries_since(0, 100)?;
    assert!(follower.apply_replicated_wal_entries(entries)? >= 2);
    follower.restore_from_tape(tape)?;
    check_live(&follower, &f.spans[3..4])
}

#[test]
fn restore_preserves_destination_metadata_and_live_segment_bytes() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("good.ttape");
    db.archive_to_tape(&tape, None, false)?;
    let (_, entries) = read_and_verify_tape_archive(&tape)?;
    let Some((segment, _)) = entries.iter().find(|(name, _)| name.ends_with(".tseg")) else {
        panic!("expected a live segment on the tape");
    };
    let different = f.root.join("different.ttape");
    for name in [segment.as_str(), "segments/tape_purges.ledger", "segments/MANIFEST"] {
        let path = f.root.join("data").join(name);
        let before = fs::read(&path)?;
        write_tape_archive(&different, &[(name.into(), b"different".to_vec())])?;
        assert!(db.restore_from_tape(&different).is_err());
        assert_eq!(fs::read(path)?, before);
    }
    db.restore_from_tape(tape)?;
    check_live(&db, &f.spans[..4])
}

#[test]
fn encrypted_tape_purges_survive_reopen() -> Result<()> {
    let f = Fixture::new()?;
    let mut cfg = DbConfig::new(f.root.join("data"));
    cfg.encryption_key = Some([0x5a; 32]);
    cfg.copy_allowed_dir = Some(f.root.clone());
    let db = TrajectDb::open(cfg.clone())?;
    db.ingest_spans(f.spans.clone())?;
    let tape = f.root.join("encrypted.ttape");
    db.archive_to_tape(&tape, None, true)?;
    db.delete_user_data("alice")?;
    db.purge_trace(&f.spans[1].trace_id)?;
    db.flush()?;
    drop(db);
    let ledger = fs::read(f.root.join("data/segments/tape_purges.ledger"))?;
    // Each appended record, not just the initial snapshot, must be independently sealed.
    assert!(ledger.starts_with(b"TPURG001"));
    let mut frames = &ledger[8..];
    for _ in 0..2 {
        let mut len = [0; 4];
        let mut crc = [0; 4];
        frames.read_exact(&mut len)?;
        frames.read_exact(&mut crc)?;
        let (record, rest) = frames.split_at(u32::from_le_bytes(len) as usize);
        assert_eq!(trajectdb::crypto::crc32c::crc32c(record), u32::from_le_bytes(crc));
        assert!(trajectdb::crypto::aead::is_aead_envelope(record));
        frames = rest;
    }
    assert!(frames.is_empty());
    let path = f.root.join("data/segments/tape_purges.ledger");
    // A corrupt first length pointing past EOF must not hide the next sealed frame.
    let mut damaged = ledger.clone();
    damaged[8..12].copy_from_slice(&512u32.to_le_bytes());
    fs::write(&path, &damaged)?;
    assert!(TrajectDb::open(cfg.clone()).is_err());
    assert_eq!(fs::read(&path)?, damaged);
    // A copy of a committed frame's first bytes after the last frame. Both purge records are
    // already in the ledger, so no retained WAL record the ledger lacks covers the damaged
    // frame: the open refuses and leaves the bytes as found.
    let mut copied = ledger.clone();
    copied.extend_from_slice(&ledger[8..64]);
    fs::write(&path, &copied)?;
    let Err(err) = TrajectDb::open(cfg.clone()) else {
        panic!("an encrypted damaged tail that no retained WAL record covers must fail closed");
    };
    assert!(err.to_string().contains("not covered by retained WAL"), "{err}");
    assert_eq!(fs::read(&path)?, copied, "a refused open must not modify the ledger");
    // A real torn append: a third purge, not flushed, whose sealed frame lost its last byte.
    // Its record is still in wal/, so the open rebuilds the frame and keeps every erasure.
    fs::write(&path, &ledger)?;
    let db = TrajectDb::open(cfg.clone())?;
    db.purge_trace(&f.spans[3].trace_id)?;
    drop(db);
    let three = fs::read(&path)?;
    assert!(three.starts_with(&ledger) && three.len() > ledger.len());
    fs::write(&path, &three[..three.len() - 1])?;
    let db = TrajectDb::open(cfg)?;
    // The rewrite seals fresh nonces, so compare the length, not the bytes.
    assert_eq!(fs::metadata(&path)?.len(), three.len() as u64);
    db.restore_from_tape(tape)?;
    check_live(&db, &f.spans[4..])
}

#[test]
fn live_purges_append_fixed_size_records_without_raw_ids() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("appends.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let path = f.root.join("data/segments/tape_purges.ledger");
    let header = fs::read(&path)?;
    db.delete_user_data("alice")?;
    let first = fs::read(&path)?;
    let record_len = first.len() - header.len();
    assert!(record_len > 0 && first.starts_with(&header));
    assert!(!first.windows(5).any(|w| w == b"alice"));
    let trace = f.spans[1].trace_id;
    db.purge_trace(&trace)?;
    let second = fs::read(&path)?;
    assert!(second.starts_with(&first));
    assert_eq!(second.len(), first.len() + record_len);
    assert!(!second.windows(16).any(|w| w == trace.0.as_slice()));
    db.delete_user_data("alice")?;
    let third = fs::read(&path)?;
    assert!(third.starts_with(&second));
    assert_eq!(third.len(), second.len() + record_len);
    drop(db);

    // Mid-file corruption and invalid header magic must still fail closed.
    let mut mid_corrupt = third.clone();
    mid_corrupt[header.len() + 10] ^= 0xff;
    fs::write(&path, &mid_corrupt)?;
    assert!(f.open().is_err());

    let mut bad_magic = third.clone();
    bad_magic[0] ^= 0xff;
    fs::write(&path, &bad_magic)?;
    assert!(f.open().is_err());

    // A torn FINAL frame at EOF (crash mid-append) repairs cleanly to the last valid
    // frame boundary and WAL replay restores the interrupted purge record.
    fs::write(&path, &third[..third.len() - 1])?;
    let db = f.open()?;
    db.restore_from_tape(tape)?;
    check_live(&db, &f.spans[3..4])
}

// A damaged tail after a committed SQL erasure whose own record (still in wal/) the ledger
// already holds: no retained WAL record the ledger lacks covers it, so nothing shows it was a
// torn append that the open can rebuild. A read-only open and a writable open both refuse it and
// leave the bytes as found. A torn append whose record is still in wal/ is rebuilt instead.
#[test]
fn incomplete_tape_append_without_wal_record_fails_closed_and_with_record_recovers() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("tail.ttape");
    db.archive_to_tape(&tape, None, true)?;
    db.query("DELETE FROM spans WHERE user_id = 'alice'")?;
    drop(db);
    let path = f.root.join("data/segments/tape_purges.ledger");
    let committed = fs::read(&path)?;
    let frame = &committed[8..];
    assert!(frame.len() > 8);
    for tail in [&frame[..3], &frame[..7], &frame[..frame.len() - 1], &[0; 128][..]] {
        let mut torn = committed.clone();
        torn.extend_from_slice(tail);
        fs::write(&path, &torn)?;
        let cfg = DbConfig::new(f.root.join("data")).with_read_only(true);
        assert_ledger_refused(TrajectDb::open(cfg), "read-only open of a torn ledger tail");
        assert_eq!(fs::read(&path)?, torn);
        let Err(err) = f.open() else {
            panic!("a damaged tail that no retained WAL record covers must fail closed");
        };
        let message = err.to_string();
        if tail.len() > frame.len() {
            // Longer than one frame: refused by the shape rules before any WAL check.
            assert!(message.contains("tape purge ledger"), "{message}");
        } else {
            assert!(message.contains("not covered by retained WAL"), "{message}");
        }
        assert_eq!(fs::read(&path)?, torn, "a refused open must not modify the ledger");
    }

    // A covered torn append: a trace purge whose record is still in wal/, cut to its header and
    // 3 body bytes. The open rebuilds the frame and keeps both erasures.
    fs::write(&path, &committed)?;
    let db = f.open()?;
    db.purge_trace(&f.spans[1].trace_id)?;
    drop(db);
    assert!(wal_dir_has_record(&f.root.join("data/wal"), WalRecordType::GdprPurgeTrace)?);
    let with_trace = fs::read(&path)?;
    assert!(with_trace.starts_with(&committed) && with_trace.len() == committed.len() + frame.len());
    fs::write(&path, &with_trace[..committed.len() + 8 + 3])?;
    let db = f.open()?;
    // Plaintext, one record per kind: the snapshot rewrite reproduces the appended bytes.
    assert_eq!(fs::read(&path)?, with_trace);
    db.restore_from_tape(tape)?;
    check_live(&db, &f.spans[3..4])
}

#[test]
fn upgrade_does_not_commit_incomplete_history_on_archive_error() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("legacy.ttape");
    db.archive_to_tape(&tape, None, true)?;
    db.delete_user_data("alice")?;
    db.ingest_spans(f.spans[4..].to_vec())?;
    db.flush()?;
    drop(db);
    let ledger = f.root.join("data/segments/tape_purges.ledger");
    fs::remove_file(&ledger)?;
    let broken = f.root.join("data/wal_archive/wal_99999999.log");
    fs::write(&broken, b"torn")?;
    assert!(f.open().err().is_some_and(|e| e.to_string().contains("tape purge ledger")));
    assert!(!ledger.try_exists()?);
    fs::remove_file(broken)?;
    let db = f.open()?;
    db.restore_from_tape(tape)?;
    check_live(&db, &[f.spans[1].clone(), f.spans[3].clone(), f.spans[4].clone()])
}

#[test]
fn upgrade_imports_archived_purges_but_keeps_post_purge_rows() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let old = f.root.join("old.ttape");
    db.archive_to_tape(&old, None, true)?;
    db.delete_user_data("alice")?;
    let mut later = f.spans[0].clone();
    later.span_id = SpanId::new_random();
    later.name = "later".into();
    db.ingest_spans(vec![later.clone()])?;
    db.flush()?;
    let new = f.root.join("new.ttape");
    db.archive_to_tape(&new, None, true)?;
    drop(db);
    // Simulate a data directory from before the tape ledger existed.
    let ledger = f.root.join("data/segments/tape_purges.ledger");
    if ledger.try_exists()? {
        fs::remove_file(ledger)?;
    }
    let db = f.open()?;
    db.restore_from_tape(old)?;
    db.restore_from_tape(new)?;
    check_live(&db, &[f.spans[1].clone(), f.spans[3].clone(), later])
}

fn wal_dir_has_record(dir: &Path, record_type: WalRecordType) -> Result<bool> {
    for (_, path) in list_wal_segments(dir)? {
        if read_wal_segment_entries(&path)?
            .iter()
            .any(|e| e.record_type == record_type)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn wal_dir_has_span_delete(dir: &Path) -> Result<bool> {
    wal_dir_has_record(dir, WalRecordType::SpanDelete)
}

/// Simulate `wal_archive/` pruning: remove the archived WAL segments that hold a `record_type`
/// record, or every archived segment when `all` (sealed segments cannot be read without the
/// key). Returns the number removed. Never sets the process-wide `TRAJECTDB_WAL_ARCHIVE_MAX_*`
/// variables, which other tests in the same process would see.
fn prune_archived_wal(data: &Path, record_type: WalRecordType, all: bool) -> Result<usize> {
    let mut removed = 0;
    for (_, path) in list_wal_segments(&data.join("wal_archive"))? {
        if all
            || read_wal_segment_entries(&path)?
                .iter()
                .any(|e| e.record_type == record_type)
        {
            fs::remove_file(path)?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// A refused open must name the tape purge ledger, so an unrelated open failure cannot pass.
fn assert_ledger_refused(open: Result<TrajectDb>, what: &str) {
    match open {
        Ok(_) => panic!("{what}: the open must fail"),
        Err(e) => assert!(
            e.to_string().contains("tape purge ledger"),
            "{what}: the error must name the tape purge ledger, got: {e}"
        ),
    }
}

#[test]
fn existing_ledger_backfills_archived_sql_span_deletes_once() -> Result<()> {
    for kind in ["sql", "sql_trace"] {
        let f = Fixture::new()?;
        let db = f.seed()?;
        let tape = f.root.join("backfill.ttape");
        db.archive_to_tape(&tape, None, true)?;
        let ledger = f.root.join("data/segments/tape_purges.ledger");
        let marker = f.root.join("data/segments/tape_purges.span_delete_backfilled");
        assert!(marker.try_exists()?, "a new ledger must record its archive import");
        let stale = fs::read(&ledger)?;
        let sql = if kind == "sql" {
            "DELETE FROM spans WHERE user_id = 'alice'".to_string()
        } else {
            format!("DELETE FROM spans WHERE trace_id = '{}'", f.spans[0].trace_id.to_hex())
        };
        db.query(&sql)?;
        db.ingest_spans(f.spans[4..].to_vec())?;
        db.flush()?;
        drop(db);
        // Precondition: the delete is only in wal_archive/, so active-WAL replay cannot re-note it.
        assert!(!wal_dir_has_span_delete(&f.root.join("data/wal"))?, "{kind}: delete still in active WAL");
        assert!(wal_dir_has_span_delete(&f.root.join("data/wal_archive"))?, "{kind}: delete not archived");
        // A ledger written by an earlier build: no frame for this delete (as on a follower
        // that applied it before followers appended ledger frames) and no import marker.
        fs::write(&ledger, &stale)?;
        fs::remove_file(&marker)?;

        // A damaged archive blocks the backfill instead of marking it complete.
        let broken = f.root.join("data/wal_archive/wal_99999999.log");
        fs::write(&broken, b"torn")?;
        assert!(f.open().err().is_some_and(|e| e.to_string().contains("tape purge ledger")));
        assert!(!marker.try_exists()?);
        assert_eq!(fs::read(&ledger)?, stale);
        fs::remove_file(broken)?;

        let db = f.open()?;
        assert!(marker.try_exists()?, "{kind}: backfill must record completion");
        assert!(fs::read(ledger)?.len() > stale.len(), "{kind}: archived delete not backfilled");
        db.restore_from_tape(tape)?;
        let live: Vec<_> = f.spans.iter().filter(|s| s.user_id != "alice").cloned().collect();
        check_live(&db, &live)?;
        drop(db);
        check_live(&f.open()?, &live)?;
    }
    Ok(())
}

#[test]
fn upgrade_tde_with_pre_tde_plaintext_wal_archive_succeeds_and_enforces_downgrade_boundary() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    // Archive a pre-TDE plaintext WAL segment containing a GDPR user purge.
    db.delete_user_data("alice")?;
    db.ingest_spans(f.spans[4..].to_vec())?;
    db.flush()?;
    let archive_dir = f.root.join("data/wal_archive");
    let pre_tde_segs = trajectdb::storage::wal::list_wal_segments(&archive_dir)?;
    assert!(
        !pre_tde_segs.is_empty(),
        "expected plaintext segments in wal_archive before enabling TDE"
    );
    let sample_plaintext_seg = fs::read(&pre_tde_segs[0].1)?;

    // Enable whole-DB TDE via key rotation, then archive an encrypted purge segment too.
    let key = [0x5a; 32];
    db.rotate_encryption_key(1, key)?;
    let post_tde_tape = f.root.join("post_tde.ttape");
    db.archive_to_tape(&post_tde_tape, None, true)?;
    db.purge_trace(&f.spans[1].trace_id)?;
    db.flush()?;
    drop(db);

    // Simulate upgrade from a build without tape_purges.ledger while pre-TDE plaintext
    // segments remain in wal_archive alongside post-TDE encrypted segments.
    let ledger_path = f.root.join("data/segments/tape_purges.ledger");
    fs::remove_file(&ledger_path)?;
    let mut cfg = DbConfig::new(f.root.join("data"));
    cfg.encryption_key = Some(key);
    cfg.copy_allowed_dir = Some(f.root.clone());
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;

    let db = TrajectDb::open(cfg.clone())?;
    // Both the pre-TDE plaintext archived purge ("alice") and post-TDE encrypted
    // archived purge (spans[1].trace_id) must be imported and sealed into the ledger.
    let ledger = fs::read(&ledger_path)?;
    assert!(ledger.starts_with(b"TPURG001"));
    let mut frames = &ledger[8..];
    let mut frame_count = 0usize;
    while !frames.is_empty() {
        let mut len = [0; 4];
        let mut crc = [0; 4];
        frames.read_exact(&mut len)?;
        frames.read_exact(&mut crc)?;
        let (record, rest) = frames.split_at(u32::from_le_bytes(len) as usize);
        assert_eq!(trajectdb::crypto::crc32c::crc32c(record), u32::from_le_bytes(crc));
        assert!(trajectdb::crypto::aead::is_aead_envelope(record));
        frames = rest;
        frame_count += 1;
    }
    assert_eq!(frame_count, 2, "expected both pre-TDE and post-TDE archived purges");
    db.restore_from_tape(&post_tde_tape)?;
    check_live(&db, &[f.spans[3].clone(), f.spans[4].clone()])?;
    drop(db);

    // Downgrade protection: a plaintext archived segment placed AFTER the TDE boundary
    // must still be rejected and must not commit a partial ledger.
    fs::remove_file(&ledger_path)?;
    let forged_post_tde = archive_dir.join("wal_99999999.log");
    fs::write(&forged_post_tde, &sample_plaintext_seg)?;
    let err = TrajectDb::open(cfg).err().expect("post-TDE plaintext archive must fail");
    assert!(
        err.to_string().contains("downgrade protection"),
        "expected downgrade protection error, got: {err}"
    );
    assert!(!ledger_path.try_exists()?);
    Ok(())
}

#[test]
fn torn_tail_ledger_recovers_span_delete_and_user_purge_while_rejecting_mid_file_corruption() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("crash_tail.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let ledger_path = f.root.join("data/segments/tape_purges.ledger");

    // 1. DELETE USER followed by SQL SpanDelete on trace_id (both written to WAL + ledger).
    db.query("DELETE USER 'alice'")?;
    let after_user = fs::read(&ledger_path)?;
    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        f.spans[1].trace_id.to_hex()
    ))?;
    let after_trace_sql = fs::read(&ledger_path)?;
    assert!(after_trace_sql.len() > after_user.len());
    drop(db);

    // Simulate power loss mid-append on the final SpanDelete frame (truncated bytes at EOF).
    fs::write(&ledger_path, &after_trace_sql[..after_user.len() + 5])?;
    let db = f.open()?;
    db.restore_from_tape(&tape)?;
    check_live(&db, &f.spans[3..4])?;
    drop(db);

    // 2. A full-length final frame with a flipped byte (media corruption, NOT a short-EOF crash
    //    truncation) MUST fail closed even if its WAL record is archived or active, AND a read-only
    //    open must also refuse a torn ledger without mutating disk.
    let f2 = Fixture::new()?;
    let db2 = f2.seed()?;
    let tape2 = f2.root.join("crash_sql_user.ttape");
    db2.archive_to_tape(&tape2, None, true)?;
    let ledger2 = f2.root.join("data/segments/tape_purges.ledger");
    db2.query("DELETE FROM spans WHERE user_id = 'alice'")?;
    db2.flush()?;
    let bytes2 = fs::read(&ledger2)?;
    drop(db2);
    // 2a. Flipped byte in full-length archived final frame must fail closed (never drop erasure).
    let mut bit_flipped = bytes2.clone();
    let last_idx = bit_flipped.len() - 1;
    bit_flipped[last_idx] ^= 0x55;
    fs::write(&ledger2, &bit_flipped)?;
    assert_ledger_refused(f2.open(), "full-length final frame CRC corruption must fail closed");
    assert_eq!(fs::read(&ledger2)?, bit_flipped, "a refused open must not modify the ledger");
    // 2b. True crash-truncated partial tail must be refused on read-only open, then recovered on
    //     writable open (even when the WAL record was already archived into wal_archive).
    let torn_tail = &bytes2[..bytes2.len() - 5];
    fs::write(&ledger2, torn_tail)?;
    let ro_cfg = DbConfig::new(f2.root.join("data")).with_read_only(true);
    assert_ledger_refused(
        TrajectDb::open(ro_cfg),
        "read-only open must refuse torn tape_purges.ledger without mutating disk",
    );
    assert_eq!(fs::read(&ledger2)?, torn_tail);
    // Precondition: the flush above checkpointed the delete into wal_archive/, so only the
    // archive backfill, not active-WAL replay, can rebuild the cut frame.
    assert!(!wal_dir_has_span_delete(&f2.root.join("data/wal"))?, "2b: delete still in active WAL");
    assert!(wal_dir_has_span_delete(&f2.root.join("data/wal_archive"))?, "2b: delete not archived");
    let db2 = f2.open()?;
    db2.restore_from_tape(&tape2)?;
    check_live(&db2, &[f2.spans[1].clone(), f2.spans[3].clone()])?;
    drop(db2);

    // 2c. Existing pre-upgrade ledger missing archived SQL SpanDelete target is backfilled once
    //     on writable open when the backfill marker is absent.
    let f3 = Fixture::new()?;
    let db3 = f3.seed()?;
    let tape3 = f3.root.join("backfill_sql.ttape");
    db3.archive_to_tape(&tape3, None, true)?;
    let ledger3 = f3.root.join("data/segments/tape_purges.ledger");
    let before_sql_delete_ledger = fs::read(&ledger3)?;
    db3.query("DELETE FROM spans WHERE user_id = 'alice'")?;
    db3.flush()?;
    drop(db3);
    // Simulate a pre-fix follower whose existing ledger missed the SQL SpanDelete and had no marker.
    fs::write(&ledger3, &before_sql_delete_ledger)?;
    let _ = fs::remove_file(f3.root.join("data/segments/tape_purges.span_delete_backfilled"));
    let db3 = f3.open()?;
    db3.restore_from_tape(&tape3)?;
    check_live(&db3, &[f3.spans[1].clone(), f3.spans[3].clone()])?;
    drop(db3);

    // 3. Mid-file corruption (non-EOF frame CRC corruption AND corrupted length before a valid
    //    frame) plus invalid header magic must ALWAYS fail closed.
    let mut mid_crc = after_trace_sql.clone();
    mid_crc[8 + 12] ^= 0xff;
    fs::write(&ledger_path, &mid_crc)?;
    assert_ledger_refused(f.open(), "mid-file CRC corruption must fail closed");

    let mut mid_len = after_trace_sql.clone();
    mid_len[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    fs::write(&ledger_path, &mid_len)?;
    assert_ledger_refused(f.open(), "mid-file length corruption before valid frame must fail closed");

    fs::write(&ledger_path, b"BADMAGIC")?;
    assert_ledger_refused(f.open(), "invalid header magic must fail closed");

    fs::write(&ledger_path, b"TPUR")?;
    assert_ledger_refused(f.open(), "truncated header magic must fail closed");

    Ok(())
}

// A full-length final frame with a bad CRC that does not end in a zero run (a flipped byte) or
// a corrupt length is media damage, not a torn append. So is a plaintext final frame whose
// length was raised to another in-range value: every plaintext record has the same length.
// These fail closed even while the purge record is in wal_archive, and the ledger stays
// byte-for-byte unchanged, or a later tape restore could bring the erased rows back. A torn
// body (header, first body bytes, zeros up to the frame length) is a torn append instead; see
// torn_body_with_archived_wal_record_recovers.
#[test]
fn damaged_final_frame_with_archived_wal_record_fails_closed() -> Result<()> {
    for damage in ["crc", "length", "length_in_range"] {
        let f = Fixture::new()?;
        let db = f.seed()?;
        let tape = f.root.join("archived_wal.ttape");
        db.archive_to_tape(&tape, None, true)?;
        let ledger = f.root.join("data/segments/tape_purges.ledger");
        let before = fs::read(&ledger)?;
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{}'",
            f.spans[1].trace_id.to_hex()
        ))?;
        db.query("DELETE FROM spans WHERE user_id = 'alice'")?;
        // This flush checkpoints both purge records into wal_archive.
        db.ingest_spans(f.spans[4..].to_vec())?;
        db.flush()?;
        drop(db);
        let intact = fs::read(&ledger)?;
        assert!(intact.starts_with(&before) && intact.len() > before.len());
        let frame = (intact.len() - before.len()) / 2;
        let last = intact.len() - frame;
        let mut damaged = intact.clone();
        if damage == "crc" {
            damaged[intact.len() - 1] ^= 0x55;
        } else if damage == "length" {
            damaged[last..last + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        } else {
            // Still within the 64 KiB frame limit, so the old rule cut it as a crash tail.
            let body = u32::from_le_bytes(damaged[last..last + 4].try_into().unwrap());
            damaged[last..last + 4].copy_from_slice(&(body + 256).to_le_bytes());
        }
        fs::write(&ledger, &damaged)?;
        let err = f
            .open()
            .err()
            .expect("a damaged full-length final frame must fail closed");
        assert!(err.to_string().contains("tape purge ledger"), "{damage}: {err}");
        assert_eq!(fs::read(&ledger)?, damaged, "{damage}: a failed open must not modify the ledger");

        // The intact ledger still opens and keeps both erasures for tape restore.
        fs::write(&ledger, &intact)?;
        let db = f.open()?;
        db.restore_from_tape(&tape)?;
        check_live(&db, &[f.spans[3].clone(), f.spans[4].clone()])?;
    }
    Ok(())
}

// A crash after the final frame's header and first 10 body bytes reached disk, with zeros up to
// the frame's length: the header is not zero and the CRC32C fails, but the frame ends in a zero
// run reaching EOF, so it is a torn append. Its purge record is in wal_archive on a database
// that already finished its archive import, and the surviving bytes match it, so a writable open
// rebuilds the frame and keeps both erasures. A read-only open still refuses it.
#[test]
fn torn_body_with_archived_wal_record_recovers() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("archived_torn_body.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let ledger = f.root.join("data/segments/tape_purges.ledger");
    let before = fs::read(&ledger)?;
    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        f.spans[1].trace_id.to_hex()
    ))?;
    db.query("DELETE FROM spans WHERE user_id = 'alice'")?;
    // This flush checkpoints both purge records into wal_archive.
    db.ingest_spans(f.spans[4..].to_vec())?;
    db.flush()?;
    drop(db);
    assert!(!wal_dir_has_span_delete(&f.root.join("data/wal"))?, "delete still in active WAL");
    assert!(wal_dir_has_span_delete(&f.root.join("data/wal_archive"))?, "delete not archived");
    let intact = fs::read(&ledger)?;
    assert!(intact.starts_with(&before) && intact.len() > before.len());
    let frame = (intact.len() - before.len()) / 2;
    let last = intact.len() - frame;
    let mut damaged = intact.clone();
    damaged[last + 8 + 10..].fill(0);
    fs::write(&ledger, &damaged)?;
    let ro = DbConfig::new(f.root.join("data")).with_read_only(true);
    assert_ledger_refused(TrajectDb::open(ro), "read-only open of a torn body");
    assert_eq!(fs::read(&ledger)?, damaged);
    let db = f.open()?;
    // Rebuilt as a snapshot (frames in kind order), so compare the length, not the bytes.
    assert_eq!(fs::read(&ledger)?.len(), intact.len());
    db.restore_from_tape(&tape)?;
    let live = [f.spans[3].clone(), f.spans[4].clone()];
    check_live(&db, &live)?;
    drop(db);
    check_live(&f.open()?, &live)
}

// The filed scenario: DELETE USER, then a crash after the ledger frame's header and first 10 body
// bytes reached disk, the rest of the frame zero. The purge record is still in wal/, so a
// writable open rebuilds the frame and the erasure survives a tape restore.
#[test]
fn torn_body_crash_with_record_in_wal_recovers() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("torn_body.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let ledger = f.root.join("data/segments/tape_purges.ledger");
    let before = fs::read(&ledger)?;
    db.query("DELETE USER 'alice'")?;
    drop(db);
    assert!(wal_dir_has_record(&f.root.join("data/wal"), WalRecordType::GdprPurgeUser)?);
    let intact = fs::read(&ledger)?;
    assert!(intact.starts_with(&before) && intact.len() > before.len());
    let last = before.len();
    let mut damaged = intact.clone();
    damaged[last + 8 + 10..].fill(0);
    fs::write(&ledger, &damaged)?;
    let db = f.open()?;
    // Plaintext, one record: the snapshot rewrite reproduces the full frame.
    assert_eq!(fs::read(&ledger)?, intact);
    db.restore_from_tape(&tape)?;
    check_live(&db, &[f.spans[1].clone(), f.spans[3].clone()])
}

// Rule (d): on a plaintext ledger the torn frame's surviving bytes must match a target that
// retained WAL notes and the ledger lacks. Here alice's purge record is still in wal/ and the
// ledger lacks it, but the torn frame names another digest, a frame for an identifier that was
// never purged. The open refuses and leaves the bytes as found.
#[test]
fn torn_body_matching_no_missing_target_fails_closed() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.seed()?;
    let tape = f.root.join("mismatch.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let ledger = f.root.join("data/segments/tape_purges.ledger");
    let before = fs::read(&ledger)?;
    db.query("DELETE USER 'alice'")?;
    drop(db);
    let intact = fs::read(&ledger)?;
    assert!(intact.starts_with(&before) && intact.len() > before.len());
    let last = before.len();
    let mut damaged = intact.clone();
    // The first digest byte of the record, then zeros after the first 10 body bytes.
    damaged[last + 8 + 1] ^= 0xff;
    damaged[last + 8 + 10..].fill(0);
    fs::write(&ledger, &damaged)?;
    let Err(err) = f.open() else {
        panic!("a torn frame that matches no missing target must fail closed");
    };
    assert!(err.to_string().contains("not covered by retained WAL"), "{err}");
    assert_eq!(fs::read(&ledger)?, damaged, "a refused open must not modify the ledger");
    // Positive control: the intact ledger opens and keeps alice erased.
    fs::write(&ledger, &intact)?;
    let db = f.open()?;
    db.restore_from_tape(&tape)?;
    check_live(&db, &[f.spans[1].clone(), f.spans[3].clone()])
}

// Once wal_archive pruning has removed a purge record, nothing shows that a damaged final frame
// was that record's torn append rather than lost data. Every damaged shape then fails the
// writable open with an error naming the missing WAL coverage and the ledger as found, instead
// of cutting the frame and silently dropping the erasure. A read-only open refuses too, and the
// intact ledger still opens and keeps the erasure.
#[test]
fn pruned_wal_damaged_final_frame_fails_closed() -> Result<()> {
    for encrypted in [false, true] {
        let shapes: &[&str] = if encrypted {
            &["zero_frame", "past_eof"]
        } else {
            &["zero_frame", "short_header", "past_eof", "torn_body"]
        };
        for &damage in shapes {
            let f = Fixture::new()?;
            let data = f.root.join("data");
            let mut cfg = DbConfig::new(&data);
            cfg.copy_allowed_dir = Some(f.root.clone());
            cfg.auto_sketch_embeddings = false;
            cfg.async_secondary_indexing = false;
            if encrypted {
                cfg.encryption_key = Some([0x5a; 32]);
            }
            let db = TrajectDb::open(cfg.clone())?;
            db.ingest_spans(f.spans[..4].to_vec())?;
            db.query("FLUSH")?;
            let tape = f.root.join("pruned.ttape");
            db.archive_to_tape(&tape, None, true)?;
            let ledger = data.join("segments/tape_purges.ledger");
            let before = fs::read(&ledger)?;
            db.query("DELETE USER 'alice'")?;
            db.ingest_spans(f.spans[4..].to_vec())?;
            // This flush checkpoints the purge record into wal_archive.
            db.flush()?;
            drop(db);
            if !encrypted {
                assert!(
                    !wal_dir_has_record(&data.join("wal"), WalRecordType::GdprPurgeUser)?,
                    "{damage}: purge still in active WAL"
                );
            }
            // Sealed archive segments cannot be read here, so the encrypted run removes them
            // all; the refusal below then shows the record is gone.
            assert!(
                prune_archived_wal(&data, WalRecordType::GdprPurgeUser, encrypted)? > 0,
                "{damage}: purge not archived"
            );
            assert!(data.join("segments/tape_purges.span_delete_backfilled").try_exists()?);
            let intact = fs::read(&ledger)?;
            assert!(intact.starts_with(&before) && intact.len() > before.len());
            let last = before.len();
            let mut damaged = intact.clone();
            match damage {
                "zero_frame" => damaged[last..].fill(0),
                "short_header" => damaged.truncate(last + 5),
                "past_eof" => damaged.truncate(intact.len() - 5),
                _ => damaged[last + 8 + 10..].fill(0),
            }
            fs::write(&ledger, &damaged)?;
            let Err(err) = TrajectDb::open(cfg.clone()) else {
                panic!("{damage} (encrypted={encrypted}): an uncovered damaged frame must fail closed");
            };
            assert!(
                err.to_string().contains("not covered by retained WAL"),
                "{damage} (encrypted={encrypted}): {err}"
            );
            assert_eq!(fs::read(&ledger)?, damaged, "{damage}: a refused open must not modify the ledger");
            assert_ledger_refused(
                TrajectDb::open(cfg.clone().with_read_only(true)),
                "read-only open of a damaged final frame",
            );
            assert_eq!(fs::read(&ledger)?, damaged);

            // Positive control: the intact ledger opens and keeps alice erased for tape restore.
            fs::write(&ledger, &intact)?;
            let db = TrajectDb::open(cfg)?;
            db.restore_from_tape(&tape)?;
            check_live(&db, &[f.spans[1].clone(), f.spans[3].clone(), f.spans[4].clone()])?;
        }
    }
    Ok(())
}

// With database encryption every sealed frame of a ledger has one length, so an encrypted final
// frame whose length was raised to another in-range value is damage too. Cutting it would drop
// the erasure once wal_archive pruned its record, so the open must fail and leave the ledger
// byte-for-byte unchanged. A torn append keeps its true sealed length and is still cut
// (encrypted_tape_purges_survive_reopen).
#[test]
fn encrypted_final_frame_with_raised_in_range_length_fails_closed() -> Result<()> {
    let f = Fixture::new()?;
    let mut cfg = DbConfig::new(f.root.join("data"));
    cfg.copy_allowed_dir = Some(f.root.clone());
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    cfg.encryption_key = Some([0x5a; 32]);
    let db = TrajectDb::open(cfg.clone())?;
    db.ingest_spans(f.spans[..4].to_vec())?;
    db.query("FLUSH")?;
    let tape = f.root.join("encrypted_archived_wal.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let ledger = f.root.join("data/segments/tape_purges.ledger");
    let before = fs::read(&ledger)?;
    db.query(&format!(
        "DELETE FROM spans WHERE trace_id = '{}'",
        f.spans[1].trace_id.to_hex()
    ))?;
    db.query("DELETE FROM spans WHERE user_id = 'alice'")?;
    // This flush checkpoints both purge records into wal_archive.
    db.ingest_spans(f.spans[4..].to_vec())?;
    db.flush()?;
    drop(db);
    let intact = fs::read(&ledger)?;
    assert!(intact.starts_with(&before) && intact.len() > before.len());
    let frame = (intact.len() - before.len()) / 2;
    let last = intact.len() - frame;
    let body = u32::from_le_bytes(intact[last..last + 4].try_into().unwrap());
    assert_eq!(body as usize + 8, frame, "both appended frames have one sealed length");
    assert!(trajectdb::crypto::aead::is_aead_envelope(&intact[last + 8..]));
    let mut damaged = intact.clone();
    damaged[last..last + 4].copy_from_slice(&(body + 256).to_le_bytes());
    fs::write(&ledger, &damaged)?;
    let err = TrajectDb::open(cfg.clone())
        .err()
        .expect("an encrypted final frame with a raised in-range length must fail closed");
    assert!(err.to_string().contains("tape purge ledger"), "{err}");
    assert_eq!(fs::read(&ledger)?, damaged, "a failed open must not modify the ledger");

    // The intact ledger still opens and keeps both erasures for tape restore.
    fs::write(&ledger, &intact)?;
    let db = TrajectDb::open(cfg)?;
    db.restore_from_tape(&tape)?;
    check_live(&db, &[f.spans[3].clone(), f.spans[4].clone()])
}

/// Key ID of the first sealed record in a tape purge ledger image (8-byte magic, then a
/// 4-byte length and a 4-byte CRC32C before the envelope).
fn first_ledger_key_id(ledger: &[u8]) -> Option<u32> {
    envelope_key_id(ledger.get(16..)?)
}

// Sealing the tape ledger under the new key is staged before the key is activated, so a
// failed snapshot write leaves the previous key active and the database writable.
#[test]
fn tape_snapshot_write_failure_precedes_key_activation() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.open()?;
    db.delete_user_data("alice")?;
    let path = f.root.join("data/segments/tape_purges.ledger");
    let before = fs::read(&path)?;
    // A directory at the staging path makes the sealed snapshot write fail.
    let blocker = path.with_extension("ledger.tmp");
    fs::create_dir(&blocker)?;
    let key = [0x54; 32];
    assert!(db.rotate_encryption_key(1, key).is_err());
    assert!(!db.has_key_ring());
    assert_eq!(fs::read(&path)?, before);
    // Not latched read-only: the failure came before any key or store changed.
    db.flush()?;
    fs::remove_dir(&blocker)?;
    db.rotate_encryption_key(1, key)?;
    assert_eq!(first_ledger_key_id(&fs::read(&path)?), Some(1));
    drop(db);

    let ring = KeyRing::new(1, key);
    let mut cfg = DbConfig::new(f.root.join("data"));
    cfg.key_ring = Some(ring.clone());
    let db = TrajectDb::open(cfg.clone())?;
    fs::create_dir(&blocker)?;
    let next = [0x55; 32];
    assert!(db.rotate_encryption_key(2, next).is_err());
    assert_eq!(ring.active_kid()?, 1);
    assert_eq!(first_ledger_key_id(&fs::read(&path)?), Some(1));
    db.delete_user_data("bob")?;
    fs::remove_dir(&blocker)?;
    db.rotate_encryption_key(2, next)?;
    assert_eq!(ring.active_kid()?, 2);
    assert_eq!(first_ledger_key_id(&fs::read(&path)?), Some(2));
    assert!(!blocker.exists());
    drop(db);
    drop(TrajectDb::open(cfg)?);
    Ok(())
}

// Once the new key is active, a failed ledger publication cannot be rolled back across stores
// that were already sealed under it, so the database stops accepting writes until reopened.
#[test]
fn failed_snapshot_publication_blocks_writes_after_key_activation() -> Result<()> {
    let f = Fixture::new()?;
    let mut cfg = DbConfig::new(f.root.join("data"));
    let ring = KeyRing::new(1, [0x62; 32]);
    cfg.key_ring = Some(ring.clone());
    let db = TrajectDb::open(cfg.clone())?;
    db.delete_user_data("alice")?;
    let path = f.root.join("data/segments/tape_purges.ledger");
    let original = f.root.join("original.ledger");
    fs::rename(&path, &original)?;
    // Staging succeeds, but the final rename cannot replace a directory.
    fs::create_dir(&path)?;
    assert!(db.rotate_encryption_key(2, [0x63; 32]).is_err());
    assert_eq!(ring.active_kid()?, 2);
    assert!(!path.with_extension("ledger.tmp").exists(), "the unpublished snapshot must be removed");
    fs::remove_dir(&path)?;
    fs::rename(&original, &path)?;
    let lsn = db.wal_last_lsn();
    assert!(db.flush().is_err());
    assert!(db.delete_user_data("bob").is_err());
    assert_eq!(db.wal_last_lsn(), lsn);
    drop(db);
    let db = TrajectDb::open(cfg)?;
    db.delete_user_data("bob")?;
    Ok(())
}

#[test]
fn backup_keeps_tape_inventory_without_copying_unpublished_merkle_files() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.open()?;
    let mut bob = f.spans[1].clone();
    bob.output_text = "shared archive bytes".into();
    db.ingest_span(bob.clone())?;
    let tape = f.root.join("offloaded.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let sid = db.tier_records()?[0].segment_id;
    let inventory = format!("tape_{sid}.refs");
    let digest = format!("tape_{sid}.digest");
    // A retired repack generation can still hold erased payloads.
    let retired = f.root.join("data/.chunks-repack/old");
    fs::create_dir_all(&retired)?;
    fs::write(retired.join("pack_000001.pak"), b"private retired generation")?;
    let backup = f.root.join("backup");
    db.backup_to(&backup)?;
    assert!(!backup.join(".chunks-repack").exists());
    assert!(backup.join(&inventory).is_file());
    // The digest that binds the inventory to its segment travels with it.
    let bound = fs::read(backup.join(&digest))?;
    assert_eq!(bound.len(), 32);
    assert_eq!(bound, fs::read(f.root.join("data").join(&digest))?);
    let target = f.root.join("restored");
    TrajectDb::restore_from_backup(&backup, &target)?;
    assert_eq!(fs::read(target.join(&digest))?, bound);
    let mut cfg = DbConfig::new(&target);
    cfg.copy_allowed_dir = Some(f.root.clone());
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let copy = TrajectDb::open(cfg)?;
    // The restored inventory must keep the offloaded payload through a sweep.
    let mut alice = f.spans[0].clone();
    alice.output_text.clone_from(&bob.output_text);
    copy.ingest_span(alice)?;
    copy.delete_user_data("alice")?;
    assert_eq!(copy.vacuum()?.get("merkle_reclaim").and_then(|v| v.as_str()), Some("reclaimed_local"));
    copy.restore_from_tape(&tape)?;
    assert_eq!(copy.get_trace_spans_hydrated(&bob.trace_id)?[0].output_text, bob.output_text);
    assert!(!target.join(inventory).exists());
    assert!(!target.join(digest).exists());
    Ok(())
}

#[test]
fn mismatched_inventory_stops_repack_and_leaves_tape_recoverable() -> Result<()> {
    let f = Fixture::new()?;
    let db = f.open()?;
    let mut bob = f.spans[1].clone();
    bob.output_text = "shared".into();
    let mut carol = f.spans[4].clone();
    carol.output_text = "different".into();
    db.ingest_span(bob.clone())?;
    db.flush()?;
    db.ingest_span(carol.clone())?;
    db.flush()?;
    let tape = f.root.join("offline.ttape");
    db.archive_to_tape(&tape, None, true)?;
    let data = f.root.join("data");
    let records = db.tier_records()?;
    assert_eq!(records.len(), 2);
    let path = |n: usize, ext: &str| data.join(format!("tape_{}.{ext}", records[n].segment_id));
    let mut alice = f.spans[0].clone();
    alice.output_text.clone_from(&bob.output_text);
    db.ingest_span(alice)?;
    db.delete_user_data("alice")?;
    let refused = |db: &TrajectDb| {
        let err = db.vacuum().unwrap_err();
        assert!(matches!(err, trajectdb::DbError::Corruption(_)), "{err}");
        assert!(data.join("chunks/purge.pending").exists());
    };
    // Both inventories are well formed, but each is bound to its own segment
    // by its digest file. Swapping an inventory together with its digest fails.
    let saved = [fs::read(path(0, "refs"))?, fs::read(path(0, "digest"))?];
    for ext in ["refs", "digest"] {
        fs::copy(path(1, ext), path(0, ext))?;
    }
    refused(&db);
    // So does a digest file that names another segment.
    fs::write(path(0, "refs"), &saved[0])?;
    refused(&db);
    fs::write(path(0, "digest"), &saved[1])?;
    assert_eq!(db.vacuum()?.get("merkle_reclaim").and_then(|v| v.as_str()), Some("reclaimed_local"));
    db.restore_from_tape(tape)?;
    drop(db);
    let db = f.open()?;
    for sp in [bob, carol] {
        assert_eq!(db.get_trace_spans_hydrated(&sp.trace_id)?[0].output_text, sp.output_text);
    }
    Ok(())
}

#[test]
fn unbound_inventory_from_earlier_builds_still_pins_offloaded_payloads() -> Result<()> {
    // Earlier builds wrote no digest file. Before the digest moved to its own
    // file, this build stored it at the start of the inventory instead.
    for inline in [false, true] {
        let f = Fixture::new()?;
        let db = f.open()?;
        let mut bob = f.spans[1].clone();
        bob.output_text = "shared legacy bytes".into();
        db.ingest_span(bob.clone())?;
        let tape = f.root.join("legacy_inventory.ttape");
        db.archive_to_tape(&tape, None, true)?;
        let sid = db.tier_records()?[0].segment_id;
        let inventory = f.root.join(format!("data/tape_{sid}.refs"));
        let digest = f.root.join(format!("data/tape_{sid}.digest"));
        // The inventory keeps the record count and hashes that earlier
        // builds read, so a rollback can still use it.
        let refs = fs::read(&inventory)?;
        let count = u64::from_le_bytes(refs[..8].try_into().unwrap());
        assert!(count > 0);
        assert_eq!(refs.len() as u64, 8 + 36 * count);
        let bound = fs::read(&digest)?;
        assert_eq!(bound.len(), 32);
        fs::remove_file(&digest)?;
        let mut alice = f.spans[0].clone();
        alice.output_text.clone_from(&bob.output_text);
        db.ingest_span(alice)?;
        db.delete_user_data("alice")?;
        if inline {
            // An inline digest is still checked.
            let mut other = bound.clone();
            other[0] ^= 1;
            fs::write(&inventory, [other, refs.clone()].concat())?;
            let err = db.vacuum().unwrap_err();
            assert!(matches!(err, trajectdb::DbError::Corruption(_)), "{err}");
            fs::write(&inventory, [bound, refs].concat())?;
        }
        assert_eq!(db.vacuum()?.get("merkle_reclaim").and_then(|v| v.as_str()), Some("reclaimed_local"));
        db.restore_from_tape(&tape)?;
        assert_eq!(db.get_trace_spans_hydrated(&bob.trace_id)?[0].output_text, bob.output_text);
        assert!(!inventory.exists());
        assert!(!digest.exists());
    }
    Ok(())
}


#[test]
fn archive_to_tape_reuse_puts_old_tape_aside_and_handles_edge_names() -> Result<()> {
    let f = Fixture::new()?;
    let backups_dir = f.root.join("data/backups");
    fs::create_dir_all(&backups_dir)?;

    let open_default_backups = || -> Result<TrajectDb> {
        let mut cfg = DbConfig::new(f.root.join("data"));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        TrajectDb::open(cfg)
    };

    // 1. Basic reuse: OFFLOAD span1, ingest span2, OFFLOAD to same name.
    {
        let db = open_default_backups()?;
        let mut s1 = f.spans[1].clone();
        s1.output_text = "first offloaded span".into();
        let mut s2 = f.spans[3].clone();
        s2.output_text = "second offloaded span".into();
        db.ingest_span(s1.clone())?;
        db.query("FLUSH")?;
        let first_res = db.query("ARCHIVE TO TAPE 'reuse.ttape' OFFLOAD")?;
        assert!(
            first_res
                .columns
                .iter()
                .position(|c| c == "previous_tape_path")
                .and_then(|i| first_res.rows[0].get(i))
                .and_then(|v| v.as_str())
                .is_none(),
            "first archive must not report a put-aside file"
        );

        db.ingest_span(s2.clone())?;
        db.query("FLUSH")?;
        let second_res = db.query("ARCHIVE TO TAPE 'reuse.ttape' OFFLOAD")?;
        let prev_col = second_res
            .columns
            .iter()
            .position(|c| c == "previous_tape_path")
            .expect("ARCHIVE TO TAPE answer must include previous_tape_path column");
        let prev_name = second_res.rows[0][prev_col]
            .as_str()
            .expect("reused offloaded tape must return put-aside name in answer")
            .to_string();
        assert!(
            !Path::new(&prev_name).is_absolute(),
            "put-aside name must be spelled as the statement spelled it, not absolute: {prev_name}"
        );
        assert!(
            prev_name.starts_with("reuse.before-") && prev_name.ends_with(".ttape"),
            "unexpected put-aside name: {prev_name}"
        );
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(0));

        // Reused name gives only s2 (exact v1.13.2 content).
        db.query("RESTORE FROM TAPE 'reuse.ttape'")?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(1));
        assert_eq!(
            db.get_trace_spans_hydrated(&s2.trace_id)?[0].output_text,
            s2.output_text
        );
        assert!(db.get_trace_spans_hydrated(&s1.trace_id)?.is_empty());

        // Name from the answer gives the old span s1.
        db.query(&format!("RESTORE FROM TAPE '{prev_name}'"))?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(2));
        assert_eq!(
            db.get_trace_spans_hydrated(&s1.trace_id)?[0].output_text,
            s1.output_text
        );
    }

    // 2. Damaged old tape: never read, put aside untouched byte-for-byte, new tape is healthy.
    {
        let f2 = Fixture::new()?;
        let db = f2.open()?;
        let tape = f2.root.join("damaged_old.ttape");
        let mut s1 = f2.spans[1].clone();
        s1.output_text = "damaged old first".into();
        let mut s2 = f2.spans[3].clone();
        s2.output_text = "damaged old second".into();
        db.ingest_span(s1)?;
        db.archive_to_tape(&tape, None, true)?;
        let mut corrupt = fs::read(&tape)?;
        corrupt[0] ^= 0xff;
        let mid = corrupt.len() / 2;
        corrupt[mid] ^= 0x55;
        fs::write(&tape, &corrupt)?;

        db.ingest_span(s2.clone())?;
        let res = db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", tape.display()))?;
        let prev_col = res
            .columns
            .iter()
            .position(|c| c == "previous_tape_path")
            .expect("previous_tape_path column");
        let prev_path = res.rows[0][prev_col]
            .as_str()
            .expect("damaged old tape must be put aside");
        assert_eq!(fs::read(prev_path)?, corrupt);
        read_and_verify_tape_archive(&tape)?;
        db.restore_from_tape(&tape)?;
        assert_eq!(
            db.get_trace_spans_hydrated(&s2.trace_id)?[0].output_text,
            s2.output_text
        );
    }

    // 3. 249-byte tape name: put-aside stem shortened so filename stays <= 255 bytes.
    {
        let f3 = Fixture::new()?;
        let db = f3.open()?;
        let long_name = format!("{}.ttape", "a".repeat(243));
        assert_eq!(long_name.len(), 249);
        let tape = f3.root.join(&long_name);
        let mut s1 = f3.spans[1].clone();
        s1.output_text = "long name first".into();
        let mut s2 = f3.spans[3].clone();
        s2.output_text = "long name second".into();
        db.ingest_span(s1.clone())?;
        db.archive_to_tape(&tape, None, true)?;
        db.ingest_span(s2.clone())?;
        let res = db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", tape.display()))?;
        let prev_col = res
            .columns
            .iter()
            .position(|c| c == "previous_tape_path")
            .expect("previous_tape_path column");
        let prev_path = PathBuf::from(
            res.rows[0][prev_col]
                .as_str()
                .expect("249-byte tape must be put aside"),
        );
        let prev_fname = prev_path.file_name().unwrap().to_str().unwrap();
        assert!(
            prev_fname.len() <= 255,
            "put-aside filename exceeded 255 bytes: {}",
            prev_fname.len()
        );
        assert!(prev_fname.ends_with(".ttape"));
        db.restore_from_tape(&tape)?;
        db.restore_from_tape(&prev_path)?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(2));
    }

    // 4. No extension: no trailing dot on put-aside filename.
    {
        let f4 = Fixture::new()?;
        let db = f4.open()?;
        let tape = f4.root.join("archive_no_ext");
        let mut s1 = f4.spans[1].clone();
        s1.output_text = "no ext first".into();
        let mut s2 = f4.spans[3].clone();
        s2.output_text = "no ext second".into();
        db.ingest_span(s1.clone())?;
        db.archive_to_tape(&tape, None, true)?;
        db.ingest_span(s2.clone())?;
        let res = db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", tape.display()))?;
        let prev_col = res
            .columns
            .iter()
            .position(|c| c == "previous_tape_path")
            .expect("previous_tape_path column");
        let prev_str = res.rows[0][prev_col]
            .as_str()
            .expect("no-extension tape must be put aside");
        assert!(
            !prev_str.ends_with('.'),
            "put-aside name without extension must have no trailing dot: {prev_str}"
        );
        db.restore_from_tape(&tape)?;
        db.restore_from_tape(prev_str)?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(2));
    }

    // 5. Another spelling (sub/alt.ttape vs sub/./alt.ttape): matches via canonical path and preserves spelling.
    {
        let f5 = Fixture::new()?;
        let backups = f5.root.join("data/backups/sub");
        fs::create_dir_all(&backups)?;
        let mut cfg = DbConfig::new(f5.root.join("data"));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg)?;
        let mut s1 = f5.spans[1].clone();
        s1.output_text = "alt spell first".into();
        let mut s2 = f5.spans[3].clone();
        s2.output_text = "alt spell second".into();
        db.ingest_span(s1.clone())?;
        db.query("ARCHIVE TO TAPE 'sub/alt.ttape' OFFLOAD")?;
        db.ingest_span(s2.clone())?;
        let res = db.query("ARCHIVE TO TAPE 'sub/./alt.ttape' OFFLOAD")?;
        let prev_col = res
            .columns
            .iter()
            .position(|c| c == "previous_tape_path")
            .expect("previous_tape_path column");
        let prev_spelled = res.rows[0][prev_col]
            .as_str()
            .expect("alternate spelling must match and put old tape aside");
        assert!(
            prev_spelled.starts_with("sub/./alt.before-") && !Path::new(prev_spelled).is_absolute(),
            "unexpected alternate-spelling put-aside path: {prev_spelled}"
        );
        db.query("RESTORE FROM TAPE 'sub/alt.ttape'")?;
        db.query(&format!("RESTORE FROM TAPE '{prev_spelled}'"))?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(2));
    }

    // 6. Nothing offloaded: damaged tape or plain text file is replaced cleanly without put-aside.
    {
        let f6 = Fixture::new()?;
        let db = f6.open()?;
        let mut s1 = f6.spans[1].clone();
        s1.output_text = "nothing offloaded span".into();
        db.ingest_span(s1.clone())?;
        let plain = f6.root.join("plain.ttape");
        fs::write(&plain, b"not a tape archive")?;
        let res = db.query(&format!("ARCHIVE TO TAPE '{}'", plain.display()))?;
        let prev_col = res
            .columns
            .iter()
            .position(|c| c == "previous_tape_path")
            .expect("previous_tape_path column");
        assert!(res.rows[0][prev_col].as_str().is_none());
        read_and_verify_tape_archive(&plain)?;

        let mut corrupt = fs::read(&plain)?;
        corrupt[0] ^= 0x01;
        fs::write(&plain, &corrupt)?;
        let res2 = db.query(&format!("ARCHIVE TO TAPE '{}' OFFLOAD", plain.display()))?;
        assert!(res2.rows[0][prev_col].as_str().is_none());
        read_and_verify_tape_archive(&plain)?;
        db.restore_from_tape(&plain)?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(1));
    }

    Ok(())
}

#[test]
fn archive_to_tape_two_folders_offline_nov_reused_dec_backup_and_rearchive_nov() -> Result<()> {
    let f = Fixture::new()?;
    let data_dir = f.root.join("data");
    let backups_dir = data_dir.join("backups");
    fs::create_dir_all(backups_dir.join("nov"))?;
    fs::create_dir_all(backups_dir.join("dec"))?;

    let mut cfg = DbConfig::new(&data_dir);
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg)?;

    let make_span = |idx: usize, label: &str| {
        let mut s = f.spans[idx % f.spans.len()].clone();
        s.trace_id = TraceId::new_random();
        s.span_id = SpanId::new_random();
        s.name = label.to_string();
        s.output_text = format!("payload-{label}");
        s
    };

    let s_nov1 = make_span(0, "nov1");
    let s_dec1 = make_span(1, "dec1");
    let s_dec2 = make_span(2, "dec2");
    let s_nov2 = make_span(3, "nov2");

    // 1. Archive & offload to nov/spans.ttape, then take nov/spans.ttape offline.
    db.ingest_span(s_nov1.clone())?;
    db.query("ARCHIVE TO TAPE 'nov/spans.ttape' OFFLOAD")?;
    let nov_tape = backups_dir.join("nov/spans.ttape");
    let offline_nov = f.root.join("offline_nov_spans.ttape");
    fs::rename(&nov_tape, &offline_nov)?;
    assert!(!nov_tape.exists());

    // 2. Archive & offload to dec/spans.ttape twice.
    db.ingest_span(s_dec1.clone())?;
    db.query("ARCHIVE TO TAPE 'dec/spans.ttape' OFFLOAD")?;
    db.ingest_span(s_dec2.clone())?;
    let dec2_res = db.query("ARCHIVE TO TAPE 'dec/spans.ttape' OFFLOAD")?;
    let prev_col = dec2_res
        .columns
        .iter()
        .position(|c| c == "previous_tape_path")
        .expect("previous_tape_path column");
    let dec_prev = dec2_res.rows[0][prev_col]
        .as_str()
        .expect("dec/spans.ttape reuse must put aside dec/spans.ttape")
        .to_string();
    assert!(dec_prev.starts_with("dec/spans.before-"), "{dec_prev}");

    // 3. Bring nov/spans.ttape back and run BACKUP TO: must hold all three tapes.
    fs::rename(&offline_nov, &nov_tape)?;
    db.query("BACKUP TO 'snap_all_three'")?;
    let snap_dir = backups_dir.join("snap_all_three");
    trajectdb::storage::backup::verify_backup(&snap_dir)?;
    assert!(snap_dir.join("backups/nov/spans.ttape").is_file());
    assert!(snap_dir.join("backups/dec/spans.ttape").is_file());
    assert!(snap_dir.join("backups").join(&dec_prev).is_file());

    // 4. New archive to nov/spans.ttape must still put nov/spans.ttape aside!
    db.ingest_span(s_nov2.clone())?;
    let nov2_res = db.query("ARCHIVE TO TAPE 'nov/spans.ttape' OFFLOAD")?;
    let nov_prev = nov2_res.rows[0][prev_col]
        .as_str()
        .expect("re-archiving to nov/spans.ttape must put original nov/spans.ttape aside")
        .to_string();
    assert!(nov_prev.starts_with("nov/spans.before-"), "{nov_prev}");

    // Restoring all four tapes recovers all four distinct spans.
    for p in [&nov_prev, "nov/spans.ttape", &dec_prev, "dec/spans.ttape"] {
        db.query(&format!("RESTORE FROM TAPE '{p}'"))?;
    }
    assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(4));
    for s in [&s_nov1, &s_dec1, &s_dec2, &s_nov2] {
        assert_eq!(db.get_trace_spans_hydrated(&s.trace_id)?[0].output_text, s.output_text);
    }
    Ok(())
}

#[test]
fn apply_retention_same_timestamp_and_concurrent_keeps_both_tapes() -> Result<()> {
    use std::sync::Barrier;
    use trajectdb::storage::tiering::RetentionPolicy;

    let policy = RetentionPolicy {
        policy_id: "tape_only".into(),
        warm_after_secs: Some(1),
        cold_after_secs: Some(1),
        tape_after_secs: Some(2),
        expire_after_secs: Some(100_000),
        keep_eval_scores_forever: true,
        created_ns: 0,
        rules: Vec::new(),
    };
    let old_ts = 1_700_000_000_000_000_000u64;
    let ret_now = old_ts + 10_000_000_000;

    // 1. Sequential APPLY RETENTION twice with the same timestamp and another old span in between.
    {
        let f = Fixture::new()?;
        let db = f.open()?;
        db.set_retention_policy(policy.clone())?;
        let tape_dir = f.root.join("ret_tapes");
        fs::create_dir_all(&tape_dir)?;

        let mut s1 = f.spans[1].clone();
        s1.start_ns = old_ts;
        s1.end_ns = old_ts + 10;
        s1.output_text = "ret old one".into();
        db.ingest_span(s1.clone())?;
        db.flush()?;
        db.apply_retention(None, Some(&tape_dir), Some(ret_now))?;

        let mut s2 = f.spans[3].clone();
        s2.start_ns = old_ts + 1;
        s2.end_ns = old_ts + 11;
        s2.output_text = "ret old two".into();
        db.ingest_span(s2.clone())?;
        db.flush()?;
        db.apply_retention(None, Some(&tape_dir), Some(ret_now))?;

        let t0 = tape_dir.join(format!("retention_{ret_now}.ttape"));
        let t1 = tape_dir.join(format!("retention_{ret_now}.1.ttape"));
        assert!(t0.is_file(), "first retention tape must stay");
        assert!(t1.is_file(), "second retention tape must take .1.ttape");
        read_and_verify_tape_archive(&t0)?;
        read_and_verify_tape_archive(&t1)?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(0));
        db.restore_from_tape(&t0)?;
        db.restore_from_tape(&t1)?;
        assert_eq!(db.query("SELECT count(*) FROM spans")?.rows[0][0].as_i64(), Some(2));
        assert_eq!(db.get_trace_spans_hydrated(&s1.trace_id)?[0].output_text, s1.output_text);
        assert_eq!(db.get_trace_spans_hydrated(&s2.trace_id)?[0].output_text, s2.output_text);
    }

    // 2. Concurrent APPLY RETENTION at the exact same moment into the same tape directory.
    {
        let f_a = Fixture::new()?;
        let f_b = Fixture::new()?;
        let shared_tapes = f_a.root.join("shared_ret_tapes");
        fs::create_dir_all(&shared_tapes)?;

        let db_a = Arc::new(f_a.open()?);
        let db_b = Arc::new(f_b.open()?);
        db_a.set_retention_policy(policy.clone())?;
        db_b.set_retention_policy(policy)?;

        let mut sa = f_a.spans[1].clone();
        sa.start_ns = old_ts;
        sa.end_ns = old_ts + 10;
        sa.output_text = "concurrent ret a".into();
        db_a.ingest_span(sa)?;
        db_a.flush()?;

        let mut sb = f_b.spans[3].clone();
        sb.start_ns = old_ts;
        sb.end_ns = old_ts + 10;
        sb.output_text = "concurrent ret b".into();
        db_b.ingest_span(sb)?;
        db_b.flush()?;

        let barrier = Arc::new(Barrier::new(2));
        let b1 = Arc::clone(&barrier);
        let b2 = Arc::clone(&barrier);
        let d1 = shared_tapes.clone();
        let d2 = shared_tapes.clone();
        let dba = Arc::clone(&db_a);
        let dbb = Arc::clone(&db_b);
        let h1 = std::thread::spawn(move || {
            b1.wait();
            dba.apply_retention(None, Some(&d1), Some(ret_now))
        });
        let h2 = std::thread::spawn(move || {
            b2.wait();
            dbb.apply_retention(None, Some(&d2), Some(ret_now))
        });
        h1.join().unwrap()?;
        h2.join().unwrap()?;

        let t0 = shared_tapes.join(format!("retention_{ret_now}.ttape"));
        let t1 = shared_tapes.join(format!("retention_{ret_now}.1.ttape"));
        assert!(t0.is_file(), "first concurrent retention tape must stay");
        assert!(t1.is_file(), "second concurrent retention tape must stay");
        read_and_verify_tape_archive(&t0)?;
        read_and_verify_tape_archive(&t1)?;
    }

    Ok(())
}
