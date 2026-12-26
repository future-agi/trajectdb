//! TRA-60: exact main-WAL point-in-time recovery and replay of logged span deletions.
//!
//! Covers the continuous WAL prefix that full replay requires (and the `pitr_base` fallback
//! for later targets once the archive prunes), target safety and staged publication, key
//! preflight, and the span DELETE selectors that local execution, startup replay, followers
//! and PITR share.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{KeyRing, is_aead_envelope};
use trajectdb::crypto::blake3::hash;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorItem};
use trajectdb::storage::object_store::LocalFsObjectStore;
use trajectdb::storage::wal::{
    SyncMode, WalRecordType, WriteAheadLog, list_wal_segments,
    read_available_wal_history_up_to_with_keyring, read_wal_history_up_to,
};
use trajectdb::{DbConfig, QueryResult, Result, RetentionPolicy, TrajectDb};

fn test_dir() -> PathBuf {
    std::env::temp_dir().join(format!("trajectdb_pitr_{}", SpanId::new_random().to_hex()))
}

// Each SQL fixture owns one temporary tree. Its WAL source and staged
// destinations are siblings, outside the server's default backups directory.
fn pitr_config(root: &Path, data: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(data);
    cfg.copy_allowed_dir = Some(root.to_path_buf());
    cfg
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

const ARCHIVE_CAP: &str = "TRAJECTDB_WAL_ARCHIVE_MAX_SEGMENTS";

// The archive caps are process-wide, so isolate them from concurrent tests in a child
// process. A stale --exact filter also exits successfully, so require the child to report a
// passing test. The suite harness prefixes each test name with this module's path.
fn run_with_archive_cap(test: &str, cap: &str) -> Result<()> {
    let name = match module_path!().split_once("::") {
        Some((_, module)) => format!("{module}::{test}"),
        None => test.to_owned(),
    };
    let output = std::process::Command::new(std::env::current_exe()?)
        .env(ARCHIVE_CAP, cap)
        .env_remove("TRAJECTDB_WAL_ARCHIVE_MAX_BYTES")
        .args(["--exact", name.as_str(), "--color", "never"])
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "child test {name}: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn sql_pitr_preserves_exact_prefix_across_fifty_flushes() -> Result<()> {
    if !std::env::var(ARCHIVE_CAP).is_ok_and(|value| value == "4096") {
        return run_with_archive_cap("sql_pitr_preserves_exact_prefix_across_fifty_flushes", "4096");
    }
    let root = test_dir();
    let src = root.join("source");
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    let mut targets = Vec::new();
    for cycle in 1..=50 {
        db.ingest_span(span(&format!("cycle-{cycle:02}"), "u1"))?;
        db.query("FLUSH")?;
        if matches!(cycle, 10 | 25 | 40) {
            targets.push((cycle, db.wal_last_lsn()));
        }
    }
    assert_eq!(names(&db)?.len(), 50);
    for (cycle, lsn) in targets {
        let dst = root.join(format!("at-{cycle}"));
        restore(&db, &src, &dst, lsn)?;
        let expected: Vec<_> = (1..=cycle).map(|n| format!("cycle-{n:02}")).collect();
        assert_eq!(names(&TrajectDb::open_path(dst)?)?, expected);
    }
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

/// Once the archive prunes, a target before the latest `pitr_base` needs the pruned prefix,
/// while a later target starts from the base. Putting the original segment back (not
/// clearing the marker) makes full replay possible again.
#[test]
fn sql_pitr_small_cap_needs_the_pruned_prefix_before_the_base() -> Result<()> {
    if !std::env::var(ARCHIVE_CAP).is_ok_and(|value| value == "16") {
        return run_with_archive_cap(
            "sql_pitr_small_cap_needs_the_pruned_prefix_before_the_base",
            "16",
        );
    }
    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("restored");
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    for cycle in 1..=16 {
        db.ingest_span(span(&format!("cycle-{cycle:02}"), "u1"))?;
        db.query("FLUSH")?;
    }
    let before = db.wal_last_lsn();
    restore(&db, &src, &root.join("at-cap"), before)?;
    let archive = src.join("wal_archive");
    let first = archive.join("wal_00000001.log");
    let saved = root.join("saved");
    fs::copy(&first, &saved)?;
    db.ingest_span(span("cycle-17", "u1"))?;
    db.query("FLUSH")?;
    let after = db.wal_last_lsn();
    let expected = names(&db)?;
    drop(db);

    assert_eq!(expected.len(), 17);
    assert_eq!(list_wal_segments(&archive)?.len(), 16);
    assert!(!first.exists());
    assert!(archive.join("ARCHIVE_PRUNED_LSN").exists());
    // The pruning flush took the base after the 16th flush and no later than its own marker.
    let base: u64 = fs::read_to_string(src.join("pitr_base").join("base.lsn"))?
        .trim()
        .parse()
        .expect("pitr_base/base.lsn holds an LSN");
    assert!(before < base && base <= after, "base {base} outside ({before}, {after}]");

    let admin = TrajectDb::open(pitr_config(&root, &root.join("admin")))?;
    let err = restore(&admin, &src, &dst, before).unwrap_err();
    assert!(err.to_string().contains("expected LSN 1,"), "{err}");
    assert!(!dst.exists());
    let from_base = root.join("from-base");
    restore(&admin, &src, &from_base, after)?;
    assert_eq!(names(&TrajectDb::open_path(from_base)?)?, expected);
    // The marker remains, but the offline source now has the full prefix again.
    fs::rename(saved, first)?;
    restore(&admin, &src, &dst, before)?;
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, expected[..16].to_vec());
    drop(admin);
    fs::remove_dir_all(root)?;
    Ok(())
}

/// Copy the regular files directly under `from` into `to`, skipping names already there.
/// With `segments_only`, copy only WAL segment files (`wal_*.log`).
fn copy_files(from: &Path, to: &Path, segments_only: bool) -> Result<()> {
    fs::create_dir_all(to)?;
    if !from.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_segment = name.starts_with("wal_") && name.ends_with(".log");
        let dest = to.join(&name);
        if entry.file_type()?.is_file() && (is_segment || !segments_only) && !dest.exists() {
            fs::copy(entry.path(), dest)?;
        }
    }
    Ok(())
}

fn restore_from_backup(
    db: &TrajectDb,
    src: &Path,
    dst: &Path,
    lsn: u64,
    backup: &Path,
) -> Result<QueryResult> {
    db.query(&format!(
        "RESTORE PITR '{}' TO '{}' LSN {lsn} BASE '{}'",
        src.display(),
        dst.display(),
        backup.display()
    ))
}

/// Once the archive prunes, full replay and the latest `pitr_base` cannot reach an earlier
/// target, but a retained backup plus the WAL segments copied off the machine after it can.
/// A target before the backup, and a backup of another database, are refused without
/// creating the target.
#[test]
fn sql_pitr_from_a_retained_backup_reaches_targets_before_the_latest_base() -> Result<()> {
    if !std::env::var(ARCHIVE_CAP).is_ok_and(|value| value == "4") {
        return run_with_archive_cap(
            "sql_pitr_from_a_retained_backup_reaches_targets_before_the_latest_base",
            "4",
        );
    }
    let root = test_dir();
    let src = root.join("source");
    let shipped = root.join("shipped").join("wal_archive");
    let backup = root.join("backup");
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    // lsns[n] is the last LSN after cycle n.
    let mut lsns = vec![0u64];
    for cycle in 1..=12 {
        db.ingest_span(span(&format!("cycle-{cycle:02}"), "u1"))?;
        db.query("FLUSH")?;
        lsns.push(db.wal_last_lsn());
        copy_files(&src.join("wal_archive"), &shipped, true)?;
        if cycle == 2 {
            db.backup_to(&backup)?;
            copy_files(&src.join("wal_archive"), &shipped, true)?;
        }
    }
    drop(db);
    let base: u64 = fs::read_to_string(src.join("pitr_base").join("base.lsn"))?
        .trim()
        .parse()
        .expect("pitr_base/base.lsn holds an LSN");
    assert!(lsns[6] < base, "cycle 6 (LSN {}) must precede the latest base {base}", lsns[6]);
    assert!(!src.join("wal_archive").join("wal_00000001.log").exists());

    // The WAL source an operator assembles from the shipped segments and the live node.
    let assembled = root.join("assembled");
    copy_files(&shipped, &assembled.join("wal_archive"), true)?;
    copy_files(&src.join("wal"), &assembled.join("wal"), true)?;
    copy_files(&src.join("chunks"), &assembled.join("chunks"), false)?;
    copy_files(&src.join("kms"), &assembled.join("kms"), false)?;

    let admin = TrajectDb::open(pitr_config(&root, &root.join("admin")))?;
    let err = restore(&admin, &src, &root.join("without-base"), lsns[6]).unwrap_err();
    assert!(err.to_string().contains("PITR unavailable"), "{err}");
    for cycle in [6usize, 12] {
        let dst = root.join(format!("from-backup-{cycle}"));
        let result = restore_from_backup(&admin, &assembled, &dst, lsns[cycle], &backup)?;
        let notes = result.rows[0][3].as_str().unwrap_or_default().to_owned();
        assert!(notes.contains("base backup at LSN"), "{notes}");
        let expected: Vec<_> = (1..=cycle).map(|n| format!("cycle-{n:02}")).collect();
        assert_eq!(names(&TrajectDb::open_path(&dst)?)?, expected);
    }

    let early = root.join("too-early");
    let err = restore_from_backup(&admin, &assembled, &early, lsns[1], &backup).unwrap_err();
    assert!(err.to_string().contains("precedes base backup"), "{err}");
    assert!(!early.exists());

    let other_backup = root.join("other-backup");
    {
        let other = TrajectDb::open(pitr_config(&root, &root.join("other")))?;
        for n in 1..=3 {
            other.ingest_span(span(&format!("other-{n}"), "u2"))?;
            other.query("FLUSH")?;
        }
        other.backup_to(&other_backup)?;
    }
    let foreign = root.join("foreign");
    let err =
        restore_from_backup(&admin, &assembled, &foreign, lsns[12], &other_backup).unwrap_err();
    assert!(err.to_string().contains("not the same database history"), "{err}");
    assert!(!foreign.exists());
    drop(admin);
    fs::remove_dir_all(root)?;
    Ok(())
}

/// The retention window over a long run: with an archive cap small enough to prune, backups
/// taken during 50 flush cycles plus every WAL segment shipped off the data directory restore
/// cycles 10, 25 and 40 exactly, each from the newest backup at or before it. Without `BASE`,
/// the latest LSN still restores from `pitr_base`, and a target before it is refused with the
/// target directory unchanged.
#[test]
fn sql_pitr_from_backups_taken_during_fifty_cycles_after_the_archive_prunes() -> Result<()> {
    if !std::env::var(ARCHIVE_CAP).is_ok_and(|value| value == "16") {
        return run_with_archive_cap(
            "sql_pitr_from_backups_taken_during_fifty_cycles_after_the_archive_prunes",
            "16",
        );
    }
    let root = test_dir();
    let src = root.join("source");
    let shipped = root.join("shipped").join("wal_archive");
    let backup = |cycle: usize| root.join(format!("backup-{cycle:02}"));
    // One backup before cycle 10, one between 10 and 25 and one between 25 and 40, none at a
    // target: `BACKUP TO` flushes first, which can put its LSN after the cycle's last LSN.
    let backup_cycles = [5usize, 18, 32];
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    // lsns[n] is the last LSN after cycle n.
    let mut lsns = vec![0u64];
    for cycle in 1..=50usize {
        db.ingest_span(span(&format!("cycle-{cycle:02}"), "u1"))?;
        db.query("FLUSH")?;
        lsns.push(db.wal_last_lsn());
        copy_files(&src.join("wal_archive"), &shipped, true)?;
        if backup_cycles.contains(&cycle) {
            db.backup_to(backup(cycle))?;
            copy_files(&src.join("wal_archive"), &shipped, true)?;
        }
    }
    let expected = names(&db)?;
    drop(db);
    assert_eq!(expected.len(), 50);

    // The archive pruned, and the latest base comes after cycle 40.
    let archive = src.join("wal_archive");
    let pruned: u64 = fs::read_to_string(archive.join("ARCHIVE_PRUNED_LSN"))?
        .trim()
        .parse()
        .expect("ARCHIVE_PRUNED_LSN holds an LSN");
    assert!(pruned > 0, "a 16-segment archive cap must prune within 50 flushes");
    assert!(!archive.join("wal_00000001.log").exists());
    let base: u64 = fs::read_to_string(src.join("pitr_base").join("base.lsn"))?
        .trim()
        .parse()
        .expect("pitr_base/base.lsn holds an LSN");
    assert!(lsns[40] < base, "cycle 40 (LSN {}) must precede the latest base {base}", lsns[40]);
    assert!(base <= lsns[50], "base {base} after the last LSN {}", lsns[50]);
    assert!(list_wal_segments(&shipped)?.len() > list_wal_segments(&archive)?.len());

    // The WAL source an operator assembles from the shipped segments and the live node.
    let assembled = root.join("assembled");
    copy_files(&shipped, &assembled.join("wal_archive"), true)?;
    copy_files(&src.join("wal"), &assembled.join("wal"), true)?;
    copy_files(&src.join("chunks"), &assembled.join("chunks"), false)?;
    copy_files(&src.join("kms"), &assembled.join("kms"), false)?;

    let admin = TrajectDb::open(pitr_config(&root, &root.join("admin")))?;
    for (cycle, backup_cycle) in [(10usize, 5usize), (25, 18), (40, 32)] {
        let dst = root.join(format!("from-backup-{cycle}"));
        let base_dir = backup(backup_cycle);
        let result = restore_from_backup(&admin, &assembled, &dst, lsns[cycle], &base_dir)
            .unwrap_or_else(|e| {
                panic!(
                    "BASE restore to cycle {cycle} (LSN {}) from the cycle {backup_cycle} backup failed: {e}",
                    lsns[cycle]
                )
            });
        let notes = result.rows[0][3].as_str().unwrap_or_default().to_owned();
        assert!(notes.contains("base backup at LSN"), "{notes}");
        assert_eq!(names(&TrajectDb::open_path(dst)?)?, expected[..cycle].to_vec());
    }

    // Without BASE: the latest LSN restores from `pitr_base` plus the WAL after it.
    let latest = root.join("latest");
    restore(&admin, &src, &latest, lsns[50])?;
    assert_eq!(names(&TrajectDb::open_path(latest)?)?, expected);

    // A target before the latest base is refused, and the target directory is unchanged.
    let refused = root.join("before-base");
    fs::create_dir(&refused)?;
    let keep = refused.join("keep");
    fs::write(&keep, b"untouched\x00\xff")?;
    let before = hash(&fs::read(&keep)?);
    for cycle in [10usize, 25, 40] {
        let err = restore(&admin, &src, &refused, lsns[cycle]).unwrap_err();
        assert!(err.to_string().contains("PITR unavailable"), "cycle {cycle}: {err}");
        assert_eq!(hash(&fs::read(&keep)?), before);
        assert_eq!(fs::read_dir(&refused)?.count(), 1);
    }
    drop(admin);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn wal_range_reads_return_lsn_order_when_segment_ids_disagree() -> Result<()> {
    let root = test_dir();
    let (mut wal, _, _) = WriteAheadLog::open(root.join("wal"), 1024 * 1024, SyncMode::Always)?;
    let first = wal.append(WalRecordType::Span, b"first")?;
    wal.checkpoint_and_prune(first)?;
    let last = wal.append(WalRecordType::Span, b"last")?;
    drop(wal);
    let archive = root.join("wal_archive");
    fs::rename(
        archive.join("wal_00000001.log"),
        archive.join("wal_00000003.log"),
    )?;
    let entries = read_wal_history_up_to(&root, last)?;
    assert_eq!(entries.len(), 2);
    assert_eq!([entries[0].lsn, entries[1].lsn], [first, last]);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn sql_pitr_refuses_nonempty_target_and_requires_unbroken_history() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("existing");
    assert!(read_wal_history_up_to(&src, u64::MAX)?.is_empty());
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    db.ingest_span(span("kept", "u1"))?;
    db.query("FLUSH")?;
    let lsn = db.wal_last_lsn();
    db.ingest_span(span("tail", "u2"))?;
    let tail = db.wal_last_lsn();
    let archive = src.join("wal_archive");
    let first = archive.join("wal_00000001.log");
    let saved = root.join("saved");
    fs::rename(&first, &saved)?;
    fs::write(archive.join("ARCHIVE_PRUNED_LSN"), "1\n")?;
    fs::create_dir(&dst)?;
    let keep = dst.join("keep");
    fs::write(&keep, b"untouched\x00\xff")?;
    let before = hash(&fs::read(&keep)?);
    assert!(restore(&db, &src, &dst, lsn).is_err());
    assert_eq!(hash(&fs::read(&keep)?), before);
    assert_eq!(fs::read_dir(&dst)?.count(), 1);

    let fresh = root.join("fresh");
    // The complete-history reader refuses the marker. Explicit inspection still returns the
    // surviving tail; it is not a PITR base.
    let err = read_wal_history_up_to(&src, u64::MAX).unwrap_err();
    assert!(err.to_string().contains("pruned"), "{err}");
    assert!(read_available_wal_history_up_to_with_keyring(&src, lsn, None)?.is_empty());
    let retained = read_available_wal_history_up_to_with_keyring(&src, u64::MAX, None)?;
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].lsn, tail);
    assert!(restore(&db, &src, &fresh, tail).is_err());
    assert!(restore(&db, &src, &fresh, lsn).is_err());
    assert!(!fresh.exists());
    // Reinstating the missing prefix, not removing the marker, makes PITR safe.
    fs::rename(saved, first)?;
    assert!(restore(&db, &src, &dst, lsn).is_err());
    assert_eq!(hash(&fs::read(keep)?), before);
    assert!(restore(&db, &src, &fresh, tail + 1).is_err());
    assert!(!fresh.exists());
    restore(&db, &src, &fresh, lsn)?;
    assert_eq!(names(&TrajectDb::open_path(fresh)?)?, ["kept"]);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn sql_pitr_brackets_span_delete_and_reports_mergetree_exclusion() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    db.query("CREATE TABLE t (id UInt64) ENGINE = MergeTree ORDER BY id")?;
    db.query("INSERT INTO t VALUES (1)")?;
    assert_eq!(db.query("SELECT id FROM t")?.rows.len(), 1);
    db.ingest_spans(vec![span("removed", "u1"), span("kept", "u2")])?;
    db.query("FLUSH")?;
    let before = db.wal_last_lsn();
    db.query("DELETE FROM spans WHERE user_id = 'u1'")?;
    db.ingest_span(span("later", "u3"))?;
    let after = db.wal_last_lsn();
    for (lsn, expected, u1) in [
        (before, ["kept", "removed"], 1),
        (after, ["kept", "later"], 0),
    ] {
        let dst = root.join(format!("at-{lsn}"));
        let report = restore(&db, &src, &dst, lsn)?;
        let restored = TrajectDb::open_path(dst)?;
        assert_eq!(names(&restored)?, expected);
        let count = restored.query("SELECT count(*) FROM spans WHERE user_id = 'u1'")?;
        assert_eq!(count.rows[0][0].as_i64(), Some(u1));
        if lsn == after {
            assert!(report.columns.iter().any(|c| c == "excluded"));
            assert_eq!(
                report.rows[0][4].as_str(),
                Some("custom tables (MergeTree)")
            );
        }
    }
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn sql_pitr_never_publishes_partial_replay() -> Result<()> {
    let root = test_dir();
    let db = TrajectDb::open(pitr_config(&root, &root.join("admin")))?;
    let src = root.join("source");
    let dst = root.join("restored");
    let (mut wal, _, _) = WriteAheadLog::open(src.join("wal"), 1024 * 1024, SyncMode::Always)?;
    let good = wal.append(WalRecordType::Span, &span("valid", "u1").encode_bin())?;
    // The frame and CRC are valid, but the record cannot be applied.
    let bad = wal.append(WalRecordType::Span, b"invalid span")?;
    drop(wal);
    assert!(restore(&db, &src, &dst, bad).is_err());
    assert!(!dst.exists());
    assert_eq!(fs::read_dir(&root)?.count(), 2, "staging directory leaked");
    restore(&db, &src, &dst, good)?;
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, ["valid"]);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn encrypted_pitr_preflights_keys_before_publishing() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("restored");
    let mut cfg = pitr_config(&root, &src);
    cfg.encryption_key = Some([7; 32]);
    let db = TrajectDb::open(cfg)?;
    db.ingest_span(span("encrypted", "u1"))?;
    db.query("FLUSH")?;
    let lsn = db.wal_last_lsn();
    let wrong = KeyRing::new(1, [8; 32]);
    assert!(TrajectDb::restore_point_in_time_with_keyring(&src, &dst, lsn, Some(wrong)).is_err());
    assert!(!dst.exists());
    fs::create_dir(&dst)?;
    restore(&db, &src, &dst, lsn)?;
    let mut cfg = DbConfig::new(&dst);
    cfg.encryption_key = Some([7; 32]);
    assert_eq!(names(&TrajectDb::open(cfg)?)?, ["encrypted"]);

    // A TDE server must not silently retry without its key ring. An explicit
    // plaintext restore remains available for plaintext sources.
    let plain = root.join("plain");
    let plain_dst = root.join("plain-restored");
    let source = TrajectDb::open_path(&plain)?;
    source.ingest_span(span("plaintext", "u2"))?;
    let target = source.wal_last_lsn();
    assert!(restore(&db, &plain, &plain_dst, target).is_err());
    assert!(!plain_dst.exists());
    TrajectDb::restore_pitr(&plain, &plain_dst, target)?;
    assert_eq!(names(&TrajectDb::open_path(plain_dst)?)?, ["plaintext"]);
    drop(source);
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
        .map(|i| Span {
            span_id: SpanId(i.to_be_bytes()),
            ..old.clone()
        })
        .collect();
    let mut recent = span("recent", "u1");
    recent.start_ns += 10_000;
    recent.end_ns += 10_000;
    let cutoff = recent.start_ns;
    rows.push(recent);
    // Seed identical segments without an individual follower fsync per span.
    leader.ingest_spans(rows.clone())?;
    follower.ingest_spans(rows)?;
    leader.flush()?;
    follower.flush()?;
    let before = leader.wal_last_lsn();
    leader.query(&format!("DELETE FROM spans WHERE start_ns < {cutoff}"))?;
    assert_eq!(names(&leader)?, ["recent"]);
    let frames = leader.wal_entries_since(before, 100)?;
    assert_eq!(frames.len(), 2);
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
    assert_eq!(
        names(&TrajectDb::open_path(root.join("follower"))?)?,
        ["recent"]
    );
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
    rich.attributes
        .insert("large".into(), JsonValue::String("x".repeat(8192)));
    // Internal JSON ingest trims some identifiers; they must not be rewritten.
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
    assert_eq!(
        hydrated[0].attributes["large"],
        JsonValue::String("x".repeat(8192))
    );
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
    let store = Arc::new(LocalFsObjectStore::new(root.join("cold"))?);
    let mut cfg = DbConfig::new(&dir);
    cfg.cold_store = Some(store.clone());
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

    // Simulate a crash just after WAL sync but before the cold manifest swap.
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
    assert!(TrajectDb::open_path(&dir).is_err());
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
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    let follower = TrajectDb::open_path(root.join("follower"))?;
    let reinserted = span("again", "u1");
    let tid = reinserted.trace_id.to_hex();
    db.ingest_spans(vec![
        span("remove", "u2"),
        span("keep", "u2"),
        reinserted.clone(),
    ])?;
    db.query("FLUSH")?;
    let initial = db.wal_last_lsn();
    follower.apply_replicated_wal_entries(db.wal_entries_since(0, 100)?)?;
    follower.flush()?;
    db.query("DELETE FROM spans WHERE name = 'remove' AND user_id = 'u2'")?;
    db.query(&format!(
        "ALTER TABLE spans DELETE WHERE trace_id = '{tid}'"
    ))?;
    db.ingest_span(reinserted)?;
    let end = db.wal_last_lsn();
    let expected = ["again", "keep"];
    assert_eq!(names(&db)?, expected);
    follower.apply_replicated_wal_entries(db.wal_entries_since(initial, 100)?)?;
    assert_eq!(names(&follower)?, expected);

    // Rebuild only the active log, simulating a crash before any segment/TDV writes.
    let recovery = root.join("recovery");
    let (mut wal, _, _) = WriteAheadLog::open(recovery.join("wal"), 1024 * 1024, SyncMode::Always)?;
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
    let ivf = IvfBuildConfig {
        dim: 4,
        nlist: 4,
        ..IvfBuildConfig::default()
    };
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
        assert!(
            is_aead_envelope(&journal),
            "{name}: plaintext IVF exclusion journal"
        );
    }
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn pitr_ignores_later_corruption_but_requires_the_requested_lsn() -> Result<()> {
    use std::io::Write;
    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("restored");
    let mut db = WriteAheadLog::open(src.join("wal"), 1024 * 1024, SyncMode::Always)?.0;
    let first = db.append(WalRecordType::Span, &span("first", "a").encode_bin())?;
    db.fast_forward_lsn(first + 1);
    let third = db.append(WalRecordType::Span, &span("third", "b").encode_bin())?;
    drop(db);
    let err = TrajectDb::restore_pitr(&src, &dst, third).unwrap_err();
    assert!(err.to_string().contains("expected LSN 2, found 3"), "{err}");
    assert!(!dst.exists());
    let wal = src.join("wal/wal_00000001.log");
    fs::OpenOptions::new()
        .append(true)
        .open(&wal)?
        .write_all(b"torn")?;
    let before = hash(&fs::read(&wal)?);
    assert_eq!(TrajectDb::restore_pitr(&src, &dst, first)?, 1);
    assert_eq!(hash(&fs::read(&wal)?), before);
    assert_eq!(names(&TrajectDb::open_path(&dst)?)?, ["first"]);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn legacy_packed_ids_and_numeric_column_only_delete_replay() -> Result<()> {
    use trajectdb::storage::wal::WalEntry;
    let root = test_dir();
    let dst = root.join("restored");
    let leader = TrajectDb::open_path(root.join("source"))?;
    let follower = TrajectDb::open_path(root.join("follower"))?;
    let mut old = span("old", "other");
    old.trace_id = TraceId([3; 16]); // First byte collides with the row tag.
    let mut retained = span("retained", "");
    retained
        .attributes
        .insert("user.id".into(), JsonValue::Int(42));
    let padded = "u".repeat(23);
    leader.ingest_spans(vec![
        old.clone(),
        span("decimal", "42"),
        retained,
        span("long", &padded),
    ])?;
    leader.flush()?;
    leader.query("DELETE FROM spans WHERE user_id='42'")?;
    leader.query(&format!("DELETE FROM spans WHERE user_id='{padded}'"))?;
    let entries = leader.wal_entries_since(0, 100)?;
    follower.apply_replicated_wal_entries(entries)?;
    assert_eq!(names(&follower)?, ["old", "retained"]);
    let mut ids = old.trace_id.0.to_vec();
    ids.extend_from_slice(&old.span_id.0);
    follower.apply_replicated_wal_entries(vec![WalEntry {
        lsn: leader.wal_last_lsn() + 1,
        record_type: WalRecordType::SpanDelete,
        payload: ids,
    }])?;
    assert_eq!(names(&follower)?, ["retained"]);
    let end = follower.wal_last_lsn();
    TrajectDb::restore_pitr(root.join("follower"), &dst, end)?;
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, ["retained"]);
    drop(leader);
    drop(follower);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn predicate_delete_preserves_same_ids_in_another_tenant() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let leader = TrajectDb::open(pitr_config(&root, &src))?;
    let follower = TrajectDb::open_path(root.join("follower"))?;
    let mut a = span("victim", "one");
    a.input_messages = vec![ChatMessage::new("user", "private")];
    let mut b = a.clone();
    a.attributes
        .insert("project_id".into(), JsonValue::String("project-a".into()));
    b.attributes
        .insert("project_id".into(), JsonValue::String("project-b".into()));
    b.name = "kept".into();
    b.input_messages = vec![ChatMessage::new("user", "surviving")];
    leader.ingest_spans(vec![a, b])?;
    leader.flush()?;
    assert_eq!(names(&leader)?, ["kept", "victim"]);
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100)?)?;
    follower.flush()?;
    let before = leader.wal_last_lsn();
    leader.query("DELETE FROM spans WHERE name = 'victim'")?;
    follower.apply_replicated_wal_entries(leader.wal_entries_since(before, 100)?)?;
    assert_eq!(names(&leader)?, ["kept"]);
    assert_eq!(names(&follower)?, ["kept"]);
    drop(follower);
    assert_eq!(
        names(&TrajectDb::open_path(root.join("follower"))?)?,
        ["kept"]
    );
    let dst = root.join("after");
    restore(&leader, &src, &dst, leader.wal_last_lsn())?;
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, ["kept"]);
    drop(leader);
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn pitr_does_not_publish_missing_erased_payloads() -> Result<()> {
    let root = test_dir();
    let src = root.join("source");
    let db = TrajectDb::open(pitr_config(&root, &src))?;
    let mut private = span("private", "alice");
    private.output_text = "erased output".into();
    db.ingest_spans(vec![private, span("public", "bob")])?;
    db.flush()?;
    let before = db.wal_last_lsn();
    db.delete_user_data("alice")?;
    db.vacuum()?;
    let dst = root.join("restored");
    assert!(restore(&db, &src, &dst, before).is_err());
    assert!(!dst.exists());
    restore(&db, &src, &dst, db.wal_last_lsn())?;
    assert_eq!(names(&TrajectDb::open_path(dst)?)?, ["public"]);
    drop(db);
    fs::remove_dir_all(root)?;
    Ok(())
}

/// The shipped server follows the same rules over HTTP: the default copy root rejects a
/// sibling target, PITR on either side of a span DELETE restores the exact rows, and a
/// nonempty destination or a target beyond the WAL fails without writing.
#[test]
fn http_pitr_brackets_delete_and_refuses_unsafe_targets() {
    let output = std::process::Command::new("python3")
        .args(["tests/support/pitr_exact.py", env!("CARGO_BIN_EXE_trajectdb")])
        .output()
        .expect("run the HTTP PITR fixture");
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}


fn unit_vec_128(dim_idx: usize) -> Vec<f32> {
    let mut v = vec![0.0f32; 128];
    v[dim_idx] = 1.0;
    v
}

fn post_vectors_search_k10(db: &TrajectDb, v: &[f32]) -> (u16, String, JsonValue) {
    use std::collections::HashMap;
    use trajectdb::codec::json;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let nums: Vec<String> = v.iter().map(|x| format!("{x:.1}")).collect();
    let body = format!(r#"{{"vector":[{}],"k":10}}"#, nums.join(","));
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/vectors/search".into(),
        query: String::new(),
        headers,
        body: body.into_bytes(),
    };
    let resp = handle_request(db, &req);
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    let parsed = json::parse(&text).unwrap_or(JsonValue::Null);
    (resp.status, text, parsed)
}

struct PitrVoiceProbe<'a> {
    vec: &'a [f32],
    trace_id: TraceId,
    span_id: SpanId,
    token: &'a str,
}

fn assert_pitr_voice_erasure_state(
    target_dir: &Path,
    alice: &PitrVoiceProbe<'_>,
    bob: &PitrVoiceProbe<'_>,
    phase: &str,
) -> Result<()> {
    use trajectdb::storage::fulltext::FullTextIndex;

    let db = TrajectDb::open_path(target_dir)?;
    let alice_sid_hex = alice.span_id.to_hex();
    let bob_sid_hex = bob.span_id.to_hex();

    let raw_a = db.search_vector_raw(alice.vec, 10)?;
    assert!(
        !raw_a
            .iter()
            .any(|h| h.trace_id == alice.trace_id || h.span_id == alice.span_id),
        "{phase}: raw vector search for A must not contain Alice's erased turn: {raw_a:?}"
    );
    let raw_b = db.search_vector_raw(bob.vec, 10)?;
    let first_b = raw_b
        .first()
        .unwrap_or_else(|| panic!("{phase}: raw vector search for B returned no hits"));
    assert_eq!(first_b.trace_id, bob.trace_id, "{phase}: {raw_b:?}");
    assert_eq!(first_b.span_id, bob.span_id, "{phase}: {raw_b:?}");

    let (st_a, txt_a, j_a) = post_vectors_search_k10(&db, alice.vec);
    assert_eq!(st_a, 200, "{phase}: HTTP search A failed: {txt_a}");
    let hits_a = j_a
        .get("hits")
        .and_then(|v| v.as_array())
        .unwrap_or(&[]);
    assert!(
        !hits_a.iter().any(|h| {
            h.get("trace_id").and_then(|s| s.as_str()) == Some(alice.trace_id.to_hex().as_str())
                || h.get("span_id").and_then(|s| s.as_str()) == Some(alice_sid_hex.as_str())
        }),
        "{phase}: HTTP search for A must not return Alice's erased turn: {txt_a}"
    );

    let (st_b, txt_b, j_b) = post_vectors_search_k10(&db, bob.vec);
    assert_eq!(st_b, 200, "{phase}: HTTP search B failed: {txt_b}");
    let first_http_b = j_b
        .get("hits")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .unwrap_or_else(|| panic!("{phase}: HTTP search for B returned no hits: {txt_b}"));
    assert_eq!(
        first_http_b.get("trace_id").and_then(|s| s.as_str()),
        Some(bob.trace_id.to_hex().as_str()),
        "{phase}: HTTP search for B must return Bob's trace first: {txt_b}"
    );
    assert_eq!(
        first_http_b.get("span_id").and_then(|s| s.as_str()),
        Some(bob_sid_hex.as_str()),
        "{phase}: HTTP search for B must return Bob's turn first: {txt_b}"
    );

    assert!(
        !db.fulltext_has_scoped_document_for_test("", alice.trace_id, alice.span_id),
        "{phase}: in-memory fulltext index must not retain Alice's erased turn"
    );
    assert!(
        db.fulltext_has_scoped_document_for_test("", bob.trace_id, bob.span_id),
        "{phase}: in-memory fulltext index must contain Bob's live turn"
    );
    let ft_a = db.search_fulltext(alice.token, 10)?;
    assert!(
        ft_a.is_empty(),
        "{phase}: fulltext search must not return Alice's erased turn: {ft_a:?}"
    );
    let ft_b = db.search_fulltext(bob.token, 10)?;
    assert!(
        ft_b.iter().any(|h| h.doc_ref.trace_id == bob.trace_id),
        "{phase}: fulltext search must return Bob's turn: {ft_b:?}"
    );

    let disk_ft = FullTextIndex::load(target_dir.join("indexes").join("fulltext.tidx"))?;
    assert!(
        !disk_ft.has_scoped_document("", alice.trace_id, alice.span_id),
        "{phase}: persisted fulltext.tidx must not contain Alice's erased turn"
    );
    assert!(
        disk_ft.has_scoped_document("", bob.trace_id, bob.span_id),
        "{phase}: persisted fulltext.tidx must contain Bob's live turn"
    );
    Ok(())
}

#[test]
fn pitr_plain_restore_excludes_erased_voice_turn_from_indexes() -> Result<()> {
    use trajectdb::multimodal::VoiceTurn;

    let root = test_dir();
    let src = root.join("source");
    let dst = root.join("restored_plain");
    let db = TrajectDb::open(pitr_config(&root, &src))?;

    let trace_a = TraceId::new_random();
    let trace_b = TraceId::new_random();
    let vec_a = unit_vec_128(12);
    let vec_b = unit_vec_128(13);
    let alice_tok = "alicepitrplainvoice128";
    let bob_tok = "bobpitrplainvoice128";

    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_alice_pitr_plain".into(),
        trace_id: trace_a,
        span_id: None,
        user_id: "alice".into(),
        turn_index: 0,
        speech_start_ns: 1_000,
        speech_end_ns: 2_000,
        spoken_text: alice_tok.into(),
        embedding: Some(vec_a.clone()),
        ..VoiceTurn::default()
    })?;
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_bob_pitr_plain".into(),
        trace_id: trace_b,
        span_id: None,
        user_id: "bob".into(),
        turn_index: 0,
        speech_start_ns: 1_100,
        speech_end_ns: 2_100,
        spoken_text: bob_tok.into(),
        embedding: Some(vec_b.clone()),
        ..VoiceTurn::default()
    })?;

    let alice_sid = db
        .search_vector_raw(&vec_a, 1)?
        .into_iter()
        .next()
        .expect("Alice turn indexed before DELETE USER")
        .span_id;
    let bob_sid = db
        .search_vector_raw(&vec_b, 1)?
        .into_iter()
        .next()
        .expect("Bob turn indexed before DELETE USER")
        .span_id;

    db.query("DELETE USER 'alice'")?;
    let last_lsn = db.wal_last_lsn();
    restore(&db, &src, &dst, last_lsn)?;
    drop(db);

    assert_pitr_voice_erasure_state(
        &dst,
        &PitrVoiceProbe {
            vec: &vec_a,
            trace_id: trace_a,
            span_id: alice_sid,
            token: alice_tok,
        },
        &PitrVoiceProbe {
            vec: &vec_b,
            trace_id: trace_b,
            span_id: bob_sid,
            token: bob_tok,
        },
        "plain RESTORE PITR after DELETE USER",
    )?;
    fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn pitr_base_backup_restore_excludes_erased_voice_turn_from_indexes() -> Result<()> {
    use trajectdb::multimodal::VoiceTurn;

    let root = test_dir();
    let src = root.join("source");
    let backup = root.join("backup_before_erasure");
    let dst = root.join("restored_base");
    let db = TrajectDb::open(pitr_config(&root, &src))?;

    let trace_a = TraceId::new_random();
    let trace_b = TraceId::new_random();
    let vec_a = unit_vec_128(14);
    let vec_b = unit_vec_128(15);
    let alice_tok = "alicepitrbasevoice128";
    let bob_tok = "bobpitrbasevoice128";

    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_alice_pitr_base".into(),
        trace_id: trace_a,
        span_id: None,
        user_id: "alice".into(),
        turn_index: 0,
        speech_start_ns: 1_000,
        speech_end_ns: 2_000,
        spoken_text: alice_tok.into(),
        embedding: Some(vec_a.clone()),
        ..VoiceTurn::default()
    })?;
    db.put_voice_turn(VoiceTurn {
        turn_id: "vt_bob_pitr_base".into(),
        trace_id: trace_b,
        span_id: None,
        user_id: "bob".into(),
        turn_index: 0,
        speech_start_ns: 1_100,
        speech_end_ns: 2_100,
        spoken_text: bob_tok.into(),
        embedding: Some(vec_b.clone()),
        ..VoiceTurn::default()
    })?;

    let alice_sid = db
        .search_vector_raw(&vec_a, 1)?
        .into_iter()
        .next()
        .expect("Alice turn indexed before backup")
        .span_id;
    let bob_sid = db
        .search_vector_raw(&vec_b, 1)?
        .into_iter()
        .next()
        .expect("Bob turn indexed before backup")
        .span_id;

    db.flush()?;
    db.backup_to(&backup)?;

    db.query("DELETE USER 'alice'")?;
    let last_lsn = db.wal_last_lsn();
    restore_from_backup(&db, &src, &dst, last_lsn, &backup)?;
    drop(db);

    assert_pitr_voice_erasure_state(
        &dst,
        &PitrVoiceProbe {
            vec: &vec_a,
            trace_id: trace_a,
            span_id: alice_sid,
            token: alice_tok,
        },
        &PitrVoiceProbe {
            vec: &vec_b,
            trace_id: trace_b,
            span_id: bob_sid,
            token: bob_tok,
        },
        "RESTORE PITR BASE from pre-erasure backup",
    )?;
    fs::remove_dir_all(root)?;
    Ok(())
}
