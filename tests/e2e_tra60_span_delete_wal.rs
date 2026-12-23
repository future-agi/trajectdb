//! TRA-60 regressions for span `DELETE` WAL records (`WalRecordType::SpanDelete`) and
//! main-WAL point-in-time recovery, complementing `e2e_tra60_restore_pitr.rs`:
//! - range reads return LSN order even when archived segment IDs disagree with it;
//! - a PITR whose replay applies fewer records than it read never publishes the target;
//! - a bulk predicate `DELETE` ships bounded 8,192-row frames in LSN order, and a
//!   replication page stops at the 8 MiB `SpanDelete` budget;
//! - a follower that received hydrated spans keeps the leader's row bytes, so a later
//!   predicate `DELETE` matches its rows;
//! - startup replay refuses a span `DELETE` while cold segments are detached;
//! - predicate and trace deletes replay in LSN order on restart, on a follower and in PITR;
//! - a span `DELETE` at a reused low LSN fails closed at open (`TRA-17`);
//! - live, follower and startup span deletes keep the IVF exclusion journal sealed;
//! - PITR succeeds again once a missing prefix is put back, even with the pruning marker;
//! - a wrong key, or a TDE server given a plaintext source, fails before publishing.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{KeyRing, is_aead_envelope};
use trajectdb::crypto::blake3::hash;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::storage::wal::{
    SyncMode, WalRecordType, WriteAheadLog, read_available_wal_history_up_to_with_keyring,
    read_wal_history_up_to,
};
use trajectdb::{DbConfig, QueryResult, Result, TrajectDb};

fn test_dir() -> PathBuf {
    std::env::temp_dir().join(format!("trajectdb_tra60_wal_{}", SpanId::new_random().to_hex()))
}

fn span(name: &str, user: &str) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        user_id: user.into(),
        start_ns: 1_780_400_000_000_000_000,
        end_ns: 1_780_400_000_000_001_000,
        ..Span::default()
    }
}

/// SQL `RESTORE PITR` resolves both paths inside `copy_allowed_dir`
/// (by default `<data_dir>/backups`), so every test root is the copy root.
fn open_under(dir: &Path, root: &Path) -> Result<TrajectDb> {
    let mut cfg = DbConfig::new(dir);
    cfg.copy_allowed_dir = Some(root.to_path_buf());
    TrajectDb::open(cfg)
}

fn restore(db: &TrajectDb, src: &Path, dst: &Path, lsn: u64) -> Result<QueryResult> {
    db.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {lsn}",
        src.display(),
        dst.display()
    ))
}

fn names(db: &TrajectDb) -> Result<Vec<String>> {
    let mut names: Vec<_> = db
        .query("SELECT name FROM spans")?
        .rows
        .iter()
        .map(|row| row[0].as_str().expect("span name").to_owned())
        .collect();
    names.sort();
    Ok(names)
}

#[test]
fn wal_range_reads_return_lsn_order_when_segment_ids_disagree() -> Result<()> {
    let root = test_dir();
    let (mut wal, _, _) = WriteAheadLog::open(root.join("wal"), 1024 * 1024, SyncMode::Always)?;
    let first = wal.append(WalRecordType::Span, b"first")?;
    wal.checkpoint_and_prune(first)?;
    let last = wal.append(WalRecordType::Span, b"last")?;
    drop(wal);
    // The archived first segment now sorts after the active one by file name.
    let archive = root.join("wal_archive");
    fs::rename(archive.join("wal_00000001.log"), archive.join("wal_00000003.log"))?;
    let entries = read_wal_history_up_to(&root, last)?;
    assert_eq!(entries.len(), 2);
    assert_eq!([entries[0].lsn, entries[1].lsn], [first, last]);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn sql_pitr_never_publishes_partial_replay() -> Result<()> {
    let root = test_dir();
    let db = open_under(&root.join("admin"), &root)?;
    let src = root.join("source");
    let dst = root.join("restored");
    let (mut wal, _, _) = WriteAheadLog::open(src.join("wal"), 1024 * 1024, SyncMode::Always)?;
    let good = wal.append(WalRecordType::Span, &span("valid", "u1").encode_bin())?;
    // The frame and CRC are valid, but the record cannot be applied.
    let bad = wal.append(WalRecordType::Span, b"invalid span")?;
    drop(wal);
    let err = restore(&db, &src, &dst, bad).expect_err("a partial replay must not be published");
    assert!(err.to_string().contains("PITR applied only"), "{err}");
    assert!(!dst.exists());
    assert_eq!(fs::read_dir(&root)?.count(), 2, "staging directory leaked");
    restore(&db, &src, &dst, good)?;
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, ["valid"]);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn bulk_predicate_delete_ships_bounded_frames_in_lsn_order() -> Result<()> {
    let root = test_dir();
    let leader = TrajectDb::open_path(root.join("leader"))?;
    let follower = TrajectDb::open_path(root.join("follower"))?;
    let old = span("old", "u1");
    let mut rows: Vec<_> = (1u64..=8193)
        .map(|i| Span { span_id: SpanId(i.to_be_bytes()), ..old.clone() })
        .collect();
    let mut recent = span("recent", "u1");
    recent.start_ns += 10_000;
    recent.end_ns += 10_000;
    let cutoff = recent.start_ns;
    rows.push(recent);
    // Seed identical segments on both nodes (the rows are encoded identically) without an
    // individual follower apply per span.
    leader.ingest_spans(rows.clone())?;
    follower.ingest_spans(rows)?;
    leader.flush()?;
    follower.flush()?;
    let before = leader.wal_last_lsn();
    leader.query(&format!("DELETE FROM spans WHERE start_ns < {cutoff}"))?;
    assert_eq!(names(&leader)?, ["recent"]);
    let frames = leader.wal_entries_since(before, 100)?;
    assert_eq!(frames.len(), 2);
    assert!(frames.iter().all(|e| e.record_type == WalRecordType::SpanDelete));
    // One tag byte, then (24-byte packed ID, 32-byte row digest) per row, 8,192 rows per record.
    assert_eq!(frames[0].payload.len(), 1 + 8192 * 56);
    assert_eq!(frames[1].payload.len(), 1 + 56);
    assert_eq!(frames[1].lsn, frames[0].lsn + 1);

    // Exercise the byte budget independently of the record-count limit without
    // ingesting another 150k rows. The next page must start at the omitted LSN.
    let (mut wal, _, _) =
        WriteAheadLog::open(root.join("pages/wal"), 1024 * 1024, SyncMode::EveryN(100))?;
    for _ in 0..19 {
        wal.append(frames[0].record_type, &frames[0].payload)?;
    }
    wal.sync()?;
    let page = wal.read_entries_since(0, 100)?;
    assert_eq!(page.len(), 18);
    let next = wal.read_entries_since(page[17].lsn, 100)?;
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].lsn, 19);
    drop(wal);

    let first = leader.wal_entries_since(before, 1)?;
    assert_eq!(follower.apply_replicated_wal_entries(first)?, 1);
    assert_eq!(names(&follower)?, ["old", "recent"]);
    // Retry the first page together with the final record.
    assert_eq!(follower.apply_replicated_wal_entries(frames)?, 1);
    assert_eq!(names(&follower)?, ["recent"]);
    drop(follower);
    drop(leader);
    assert_eq!(names(&TrajectDb::open_path(root.join("follower"))?)?, ["recent"]);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn hydrated_follower_retains_row_identity_for_predicate_delete() -> Result<()> {
    let root = test_dir();
    let dst = root.join("follower");
    let leader = TrajectDb::open_path(root.join("leader"))?;
    let follower = TrajectDb::open_path(&dst)?;
    let mut rich = span("remove", "u1");
    rich.input_messages = vec![ChatMessage::new("user", "question")];
    rich.output_text = "answer".into();
    rich.attributes.insert("large".into(), JsonValue::String("x".repeat(8192)));
    // Rebuilding a span from internal JSON can normalize fields; the row must keep them.
    rich.session_id = "  session  ".into();
    let tid = rich.trace_id;
    leader.ingest_spans(vec![rich, span("keep", "u1")])?;
    leader.flush()?;
    let before = leader.wal_last_lsn();
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100)?)?;
    follower.flush()?;
    let hydrated = follower.get_trace_spans_hydrated(&tid)?;
    assert_eq!(hydrated.len(), 1);
    assert_eq!(hydrated[0].input_messages[0].content, "question");
    assert_eq!(hydrated[0].output_text, "answer");
    assert_eq!(hydrated[0].attributes["large"], JsonValue::String("x".repeat(8192)));
    assert_eq!(hydrated[0].session_id, "  session  ");
    leader.query("DELETE FROM spans WHERE name = 'remove'")?;
    assert_eq!(names(&leader)?, ["keep"]);
    follower.apply_replicated_wal_entries(leader.wal_entries_since(before, 100)?)?;
    assert_eq!(names(&follower)?, ["keep"]);
    drop(follower);
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, ["keep"]);
    drop(leader);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn detached_cold_delete_requires_store_at_recovery() -> Result<()> {
    let root = test_dir();
    let dir = root.join("data");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(root.join("cold"))?);
    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(Arc::clone(&store));
    let db = TrajectDb::open(cfg)?;
    let rows = vec![span("victim", "u1"), span("survivor", "u2")];
    let start = rows[0].start_ns;
    db.ingest_spans(rows.clone())?;
    db.flush()?;
    db.set_retention_policy(RetentionPolicy {
        policy_id: "cold".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: start,
    })?;
    let moved = db.apply_retention(None, None, Some(start + 7_200_000_000_000))?;
    assert_eq!(moved.get("moved_cold").and_then(JsonValue::as_i64), Some(1));
    drop(db);

    // Simulate a crash just after the WAL sync but before the cold segment replacement:
    // the same rows on another node produce the identical delete record.
    let leader = TrajectDb::open_path(root.join("leader"))?;
    leader.ingest_spans(rows)?;
    leader.flush()?;
    let before = leader.wal_last_lsn();
    leader.query("DELETE FROM spans WHERE name = 'victim'")?;
    let deletes = leader.wal_entries_since(before, 100)?;
    assert_eq!(deletes.len(), 1);
    let (mut wal, _, _) = WriteAheadLog::open(dir.join("wal"), 1024 * 1024, SyncMode::Always)?;
    wal.append(deletes[0].record_type, &deletes[0].payload)?;
    drop(wal);
    drop(leader);
    // Replay must not skip the detached segment and then advance past the record.
    match TrajectDb::open_path(&dir) {
        Ok(_) => panic!("a span DELETE must not replay while cold segments are detached"),
        Err(err) => assert!(err.to_string().contains("cannot replay span DELETE"), "{err}"),
    }
    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(store);
    let recovered = TrajectDb::open(cfg)?;
    assert_eq!(names(&recovered)?, ["survivor"]);
    recovered.query("DELETE FROM spans")?;
    assert!(names(&recovered)?.is_empty());
    drop(recovered);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn predicate_and_trace_deletes_replay_in_order_on_restart_and_follower() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let db = open_under(&src, &root)?;
    let follower = TrajectDb::open_path(root.join("follower"))?;
    let reinserted = span("again", "u1");
    let tid = reinserted.trace_id.to_hex();
    db.ingest_spans(vec![span("remove", "u2"), span("keep", "u2"), reinserted.clone()])?;
    db.query("FLUSH")?;
    let initial = db.wal_last_lsn();
    follower.apply_replicated_wal_entries(db.wal_entries_since(0, 100)?)?;
    follower.flush()?;
    db.query("DELETE FROM spans WHERE name = 'remove' AND user_id = 'u2'")?;
    db.query(&format!("ALTER TABLE spans DELETE WHERE trace_id = '{tid}'"))?;
    // The same IDs written after the trace delete must survive every replay.
    db.ingest_span(reinserted)?;
    let end = db.wal_last_lsn();
    let expected = ["again", "keep"];
    assert_eq!(names(&db)?, expected);
    follower.apply_replicated_wal_entries(db.wal_entries_since(initial, 100)?)?;
    assert_eq!(names(&follower)?, expected);

    // Rebuild only the active log, simulating a crash before any segment or TDV writes.
    let recovery = root.join("recovery");
    let (mut wal, _, _) =
        WriteAheadLog::open(recovery.join("wal"), 1024 * 1024, SyncMode::Always)?;
    for entry in read_wal_history_up_to(&src, end)? {
        wal.append(entry.record_type, &entry.payload)?;
    }
    drop(wal);
    assert_eq!(names(&TrajectDb::open_path(recovery)?)?, expected);
    db.query("DELETE FROM spans")?;
    let empty = root.join("empty");
    restore(&db, &src, &empty, db.wal_last_lsn())?;
    assert!(names(&TrajectDb::open_path(empty)?)?.is_empty());
    drop(follower);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn reused_low_lsn_span_delete_fails_closed_at_open() -> Result<()> {
    let root = test_dir();
    let segments = root.join("segments");
    let wal_dir = root.join("wal");
    fs::create_dir_all(&segments)?;
    // Segments already cover LSN 500, as after losing the newer WAL.
    fs::write(segments.join("MANIFEST"), "flushed_lsn=500\nnext_seg=3\n")?;
    for floor in [0, 500] {
        let _ = fs::remove_dir_all(&wal_dir);
        let (mut wal, _, _) = WriteAheadLog::open(&wal_dir, 1024 * 1024, SyncMode::Always)?;
        wal.fast_forward_lsn(floor);
        // A one-byte payload is the unfiltered `DELETE FROM spans` selector.
        assert_eq!(wal.append(WalRecordType::SpanDelete, &[0])?, floor + 1);
        drop(wal);
        match TrajectDb::open_path(&root) {
            // Replay skips records at or below the watermark, so this delete would be lost.
            Err(err) if floor == 0 => {
                let msg = err.to_string();
                assert!(msg.contains("WAL LSN reuse detected"), "{msg}");
                assert!(msg.contains("SpanDelete"), "{msg}");
            }
            // Control: the same record above the watermark replays normally.
            Ok(db) if floor == 500 => assert!(names(&db)?.is_empty()),
            Ok(_) => panic!("a reused-LSN span DELETE must fail closed"),
            Err(err) => return Err(err),
        }
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn encrypted_span_delete_keeps_ivf_exclusions_sealed() -> Result<()> {
    let root = test_dir();
    let ring = || KeyRing::new(1, [0x5A; 32]);
    let open = |name: &str| {
        let mut cfg = DbConfig::new(root.join(name));
        cfg.key_ring = Some(ring());
        TrajectDb::open(cfg)
    };
    let mut rows = vec![span("victim", "u1")];
    rows.extend((0..17).map(|_| span("keep", "u1")));
    let items: Vec<_> = rows
        .iter()
        .zip(0u8..)
        .map(|(sp, i)| IvfVectorItem {
            trace_id: sp.trace_id,
            span_id: sp.span_id,
            tenant_id: String::new(),
            vector: vec![1.0, f32::from(i), 0.0, 0.0],
        })
        .collect();
    let ivf = IvfBuildConfig { dim: 4, nlist: 4, ..IvfBuildConfig::default() };
    let leader = open("leader")?;
    leader.ingest_spans(rows)?;
    leader.flush()?;
    leader.build_ivf_vector_index(&items, &ivf)?;
    let seeded = leader.wal_entries_since(0, 100)?;
    // Replicated rows keep their stored bytes, so the row digests match.
    let replica = |name: &str| -> Result<TrajectDb> {
        let db = open(name)?;
        db.apply_replicated_wal_entries(seeded.clone())?;
        db.flush()?;
        db.build_ivf_vector_index(&items, &ivf)?;
        Ok(db)
    };
    let follower = replica("follower")?;
    let recovered = replica("recovered")?;
    for db in [&follower, &recovered] {
        assert!(names(db)?.iter().any(|name| name == "victim"));
    }
    drop(recovered);

    let before = leader.wal_last_lsn();
    leader.query("DELETE FROM spans WHERE name = 'victim'")?;
    let deletes = leader.wal_entries_since(before, 100)?;
    assert_eq!(deletes.len(), 1);
    assert_eq!(follower.apply_replicated_wal_entries(deletes.clone())?, 1);
    // Crash after the WAL sync but before any segment change: startup replays the record.
    let (mut wal, _, _) = WriteAheadLog::open_with_keyring(
        root.join("recovered").join("wal"),
        1024 * 1024,
        SyncMode::Always,
        Some(ring()),
    )?;
    wal.append(deletes[0].record_type, &deletes[0].payload)?;
    drop(wal);

    let expected = ["keep"; 17];
    for db in [leader, follower] {
        assert_eq!(names(&db)?, expected);
    }
    // Live DELETE, follower apply and startup replay all write the exclusion
    // journal. Under a master key a plaintext journal is rejected on reopen.
    for name in ["leader", "follower", "recovered"] {
        assert_eq!(names(&open(name)?)?, expected);
        let journal = fs::read(root.join(name).join("ivf_exclusions.bin"))?;
        assert!(is_aead_envelope(&journal), "{name}: plaintext IVF exclusion journal");
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn sql_pitr_succeeds_once_the_missing_prefix_is_reinstated() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("existing");
    let db = open_under(&src, &root)?;
    db.ingest_span(span("kept", "u1"))?;
    db.query("FLUSH")?;
    let lsn = db.wal_last_lsn();
    db.ingest_span(span("tail", "u2"))?;
    let tail = db.wal_last_lsn();
    // Simulate pruning: the archived first segment is gone and the marker says so.
    let archive = src.join("wal_archive");
    let first = archive.join("wal_00000001.log");
    let saved = root.join("saved");
    fs::rename(&first, &saved)?;
    fs::write(archive.join("ARCHIVE_PRUNED_LSN"), "1\n")?;
    fs::create_dir(&dst)?;
    let keep = dst.join("keep");
    fs::write(&keep, b"untouched\x00\xff")?;
    let before = hash(&fs::read(&keep)?);
    let err = restore(&db, &src, &dst, lsn).expect_err("PITR without LSN 1 must fail");
    assert!(err.to_string().contains("expected LSN 1"), "{err}");
    assert_eq!(hash(&fs::read(&keep)?), before);
    assert_eq!(fs::read_dir(&dst)?.count(), 1);

    // Range inspection still returns the surviving tail; it is not a PITR base.
    assert!(read_available_wal_history_up_to_with_keyring(&src, lsn, None)?.is_empty());
    let retained = read_available_wal_history_up_to_with_keyring(&src, u64::MAX, None)?;
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].lsn, tail);
    let fresh = root.join("fresh");
    assert!(restore(&db, &src, &fresh, tail).is_err());
    assert!(restore(&db, &src, &fresh, lsn).is_err());
    assert!(!fresh.exists());

    // Reinstating the missing prefix, not removing the marker, makes PITR possible again.
    fs::rename(&saved, &first)?;
    assert!(archive.join("ARCHIVE_PRUNED_LSN").exists());
    let err = restore(&db, &src, &dst, lsn).expect_err("a non-empty target must be refused");
    assert!(err.to_string().contains("new or empty directory"), "{err}");
    assert_eq!(hash(&fs::read(&keep)?), before);
    let err = restore(&db, &src, &fresh, tail + 1).expect_err("a future target must fail");
    assert!(err.to_string().contains("exceeds available WAL"), "{err}");
    assert!(!fresh.exists());
    restore(&db, &src, &fresh, lsn)?;
    assert_eq!(names(&TrajectDb::open_path(fresh)?)?, ["kept"]);
    let full = root.join("full");
    restore(&db, &src, &full, tail)?;
    assert_eq!(names(&TrajectDb::open_path(full)?)?, ["kept", "tail"]);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn encrypted_pitr_preflights_keys_and_refuses_a_plaintext_source() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("restored");
    let mut cfg = DbConfig::new(&src);
    cfg.encryption_key = Some([7; 32]);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = TrajectDb::open(cfg)?;
    db.ingest_span(span("encrypted", "u1"))?;
    db.query("FLUSH")?;
    let lsn = db.wal_last_lsn();
    let wrong = KeyRing::new(1, [8; 32]);
    assert!(TrajectDb::restore_point_in_time_with_keyring(&src, &dst, lsn, Some(wrong)).is_err());
    assert!(!dst.exists());
    // On Unix the publish rename may replace a pre-created empty directory.
    #[cfg(unix)]
    fs::create_dir(&dst)?;
    restore(&db, &src, &dst, lsn)?;
    let mut cfg = DbConfig::new(&dst);
    cfg.encryption_key = Some([7; 32]);
    assert_eq!(names(&TrajectDb::open(cfg)?)?, ["encrypted"]);

    // A TDE server must not silently read a source without its key ring. An explicit
    // plaintext restore remains available for plaintext sources.
    let plain = root.join("plain");
    let plain_dst = root.join("plain-restored");
    let source = TrajectDb::open_path(&plain)?;
    source.ingest_span(span("plaintext", "u2"))?;
    let target = source.wal_last_lsn();
    let err = restore(&db, &plain, &plain_dst, target)
        .expect_err("a TDE server must refuse a plaintext WAL source");
    assert!(err.to_string().contains("plaintext WAL frame"), "{err}");
    assert!(!plain_dst.exists());
    TrajectDb::restore_pitr(&plain, &plain_dst, target)?;
    assert_eq!(names(&TrajectDb::open_path(plain_dst)?)?, ["plaintext"]);
    drop(source);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn span_delete_predicate_does_not_block_other_tenant_ingest_and_queries() -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let root = test_dir();
    let mut cfg = DbConfig::new(&root);
    cfg.auto_sketch_embeddings = false;
    cfg.disable_inmem_secondary_indexes = true;
    let db = Arc::new(TrajectDb::open(cfg)?);

    // Seed 24 flushed segments with ~120 spans each carrying 16 KiB Merkle outputs (~46 MiB total)
    // so a payload-hydrated DELETE scan takes meaningful time to scan across segments.
    let pad = "Z".repeat(16 * 1024);
    let mut expected_deleted = 0usize;
    for seg_i in 0..24u64 {
        let mut batch = Vec::with_capacity(120);
        for j in 0..120u64 {
            let is_victim = j == 0;
            if is_victim {
                expected_deleted += 1;
            }
            let out = if is_victim {
                format!("MARKER_DROP_ME_{seg_i}_{pad}")
            } else {
                format!("KEEP_ME_{seg_i}_{j}_{pad}")
            };
            let mut sp = span(if is_victim { "victim" } else { "survivor" }, "tenant_a");
            sp.output_text = out;
            sp.start_ns = 1_700_000_000_000_000_000 + seg_i * 1_000_000 + j * 1_000;
            sp.end_ns = sp.start_ns + 500;
            batch.push(sp);
        }
        db.ingest_spans(batch)?;
        db.flush()?;
    }

    // Start a concurrent tenant_b worker doing writes AND reads continuously while DELETE runs.
    let delete_started = Arc::new(AtomicBool::new(false));
    let delete_done = Arc::new(AtomicBool::new(false));
    let reads_during_delete = Arc::new(AtomicUsize::new(0));
    let writes_during_delete = Arc::new(AtomicUsize::new(0));

    let db_worker = Arc::clone(&db);
    let started_w = Arc::clone(&delete_started);
    let done_w = Arc::clone(&delete_done);
    let reads_w = Arc::clone(&reads_during_delete);
    let writes_w = Arc::clone(&writes_during_delete);

    let worker = std::thread::spawn(move || {
        while !started_w.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }
        // Let DELETE enter its scan phase.
        std::thread::sleep(Duration::from_millis(20));
        let mut seq = 0u64;
        while !done_w.load(Ordering::Acquire) {
            seq += 1;
            let mut sp = span("concurrent_other_tenant", "tenant_b");
            sp.start_ns = 1_700_000_000_900_000_000 + seq;
            sp.end_ns = sp.start_ns + 10;
            if db_worker.ingest_span(sp).is_ok() && !done_w.load(Ordering::Acquire) {
                writes_w.fetch_add(1, Ordering::Relaxed);
            }
            if db_worker
                .query("SELECT COUNT(*) FROM spans WHERE user_id = 'tenant_b'")
                .is_ok()
                && !done_w.load(Ordering::Acquire)
            {
                reads_w.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    delete_started.store(true, Ordering::Release);
    let t0 = Instant::now();
    let del_res = db.query("DELETE FROM spans WHERE output_text LIKE 'MARKER_DROP_ME_%'")?;
    let del_ms = t0.elapsed().as_millis();
    delete_done.store(true, Ordering::Release);
    worker.join().unwrap();

    // Positive control: every matching row was deleted and zero non-matching rows were lost.
    let deleted_cnt = del_res.rows[0]
        .iter()
        .find_map(JsonValue::as_i64)
        .unwrap_or(-1) as usize;
    assert_eq!(
        deleted_cnt, expected_deleted,
        "unexpected delete count (rows={:?})",
        del_res.rows
    );
    let remaining_victims = db
        .query("SELECT COUNT(*) FROM spans WHERE name = 'victim'")?
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(remaining_victims, 0, "all victim spans must be gone after DELETE");
    let remaining_survivors = db
        .query("SELECT COUNT(*) FROM spans WHERE name = 'survivor'")?
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(remaining_survivors as usize, 24 * 119);

    let concurrent_writes = writes_during_delete.load(Ordering::Relaxed);
    let concurrent_reads = reads_during_delete.load(Ordering::Relaxed);
    assert!(
        concurrent_writes > 0 && concurrent_reads > 0,
        "other tenant's ingest and queries must NOT be paused for the entire DELETE scan \
         (delete_ms={del_ms}, writes_during_delete={concurrent_writes}, reads_during_delete={concurrent_reads})"
    );

    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}
