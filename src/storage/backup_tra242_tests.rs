//! TRA-242 acceptance checks 1-4 and 6. While an online `BACKUP TO` is copying (its first file
//! is published under the destination and `BACKUP_MANIFEST.json` does not exist yet),
//! span ingest, a score write, a custom-table `INSERT` and a custom-table `SELECT` all
//! return. The copy holds no engine, custom-table or materialized-view lock. Ordering is
//! asserted against the manifest; the timeouts only turn a regression into a failure
//! instead of a hang. A copy that fails after capture publishes no manifest, removes
//! its `.backup-pins-*` directory, and leaves a retry into a fresh directory working.
use super::*;
use crate::model::eval::EvalScore;
use crate::model::ids::{SpanId, TraceId};
use crate::{Span, TrajectDb};
use std::sync::mpsc;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(60);

fn count(db: &TrajectDb, sql: &str) -> Option<i64> {
    db.query(sql).unwrap().rows[0][0].as_i64()
}

fn span() -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "tra242".into(),
        ..Span::default()
    }
}

/// Online-backup pin directories present in the data directory.
fn pin_dirs(data: &Path) -> usize {
    fs::read_dir(data)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".backup-pins-"))
        .count()
}

#[test]
fn tra242_writes_and_reads_return_while_the_online_copy_is_in_progress() {
    let root =
        std::env::temp_dir().join(format!("tra242-pause-{}", SpanId::new_random().to_hex()));
    let data = root.join("db");
    let backup = root.join("backup");
    let manifest = backup.join("BACKUP_MANIFEST.json");
    let db = TrajectDb::open_path(&data).unwrap();
    db.ingest_spans(vec![span(), span()]).unwrap();
    db.flush().unwrap();
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1)").unwrap();
    db.custom_tables().flush_table("t").unwrap();
    assert_eq!(count(&db, "SELECT count() FROM spans"), Some(2));

    // Pause the copy loop on the backup thread after its first published file.
    let (paused_tx, paused) = mpsc::channel::<()>();
    let (resume, resume_rx) = mpsc::channel::<()>();
    let worker = db.clone();
    let dst = backup.clone();
    let backup_thread = std::thread::spawn(move || {
        COPY_PAUSE.set(Some(Box::new(move || {
            paused_tx.send(()).unwrap();
            // A dropped sender (a failed test) also resumes the copy.
            let _ = resume_rx.recv_timeout(WAIT);
        })));
        worker.backup_to(&dst)
    });
    paused
        .recv_timeout(WAIT)
        .expect("the copy loop never published its first file");
    assert!(!manifest.exists(), "the copy must pause before the manifest");
    let mut published = Vec::new();
    collect_files_recursive(&backup, &backup, None, &mut published).unwrap();
    assert!(
        published.iter().any(|rel| !rel.starts_with("BACKUP_MANIFEST")),
        "the first copied file must exist under the destination: {published:?}"
    );

    // Checks 1-4 run on their own thread. If any store lock were still held across the
    // copy they would block; the timeout then fails the test after resuming the copy.
    let (done_tx, done) = mpsc::channel();
    let client = db.clone();
    let calls = std::thread::spawn(move || {
        client.ingest_spans(vec![span()]).unwrap();
        let score = EvalScore::from_json(
            &json::parse(r#"{"trace_id":"run","name":"result","value_num":0.75}"#).unwrap(),
        )
        .unwrap();
        client.put_score(score).unwrap();
        client.query("INSERT INTO t VALUES (2)").unwrap();
        done_tx.send(count(&client, "SELECT count() FROM t")).unwrap();
    });
    let finished = done.recv_timeout(WAIT);
    let manifest_when_finished = manifest.exists();
    let _ = resume.send(());
    let report = backup_thread.join().unwrap().unwrap();
    calls.join().unwrap();
    assert_eq!(
        finished.expect("span ingest, score write, INSERT and SELECT must return during the copy"),
        Some(2)
    );
    assert!(
        !manifest_when_finished,
        "checks 1-4 must return before BACKUP_MANIFEST.json exists"
    );
    assert!(manifest.exists());
    assert!(report.files_copied > 0);

    // The backup is the snapshot captured before the pause; the live node keeps
    // every write made during the copy.
    verify_backup(&backup).unwrap();
    let restored = root.join("restored");
    restore_backup(&backup, &restored).unwrap();
    let copy = TrajectDb::open_path(&restored).unwrap();
    assert_eq!(count(&copy, "SELECT count() FROM t"), Some(1));
    assert_eq!(count(&copy, "SELECT count() FROM spans"), Some(2));
    assert_eq!(count(&db, "SELECT count() FROM t"), Some(2));
    assert_eq!(count(&db, "SELECT count() FROM spans"), Some(3));
    assert_eq!(count(&db, "SELECT count() FROM scores"), Some(1));
    drop(copy);
    drop(db);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn tra242_failed_copy_releases_pins() {
    let root =
        std::env::temp_dir().join(format!("tra242-failed-{}", SpanId::new_random().to_hex()));
    let data = root.join("db");
    let backup = root.join("backup");
    let db = TrajectDb::open_path(&data).unwrap();
    db.ingest_spans(vec![span(), span()]).unwrap();
    db.flush().unwrap();
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1)").unwrap();
    db.custom_tables().flush_table("t").unwrap();
    // No catalog lists the data root, so this part is captured and pinned. It
    // sorts after every store directory and is the last file the copy publishes.
    fs::write(data.join("zzz.tseg"), b"final part").unwrap();
    assert_eq!(pin_dirs(&data), 0);

    // The hook runs after the first file is published: capture has succeeded and
    // the snapshot is pinned. A directory at the last file's destination makes
    // publishing that file fail.
    let blocker = backup.join("zzz.tseg");
    let (pinned_tx, pinned) = mpsc::channel();
    let (hook_data, hook_blocker) = (data.clone(), blocker.clone());
    COPY_PAUSE.set(Some(Box::new(move || {
        pinned_tx.send(pin_dirs(&hook_data)).unwrap();
        fs::create_dir(&hook_blocker).unwrap();
    })));
    let err = db
        .backup_to(&backup)
        .expect_err("publishing the last file over a directory must fail the copy");
    assert!(matches!(&err, DbError::Io(_)), "{err}");
    assert_eq!(
        pinned.try_recv(),
        Ok(1),
        "the copy must run from one pin directory"
    );
    assert!(blocker.is_dir(), "the failure must come from the blocked file");
    assert!(
        !fs::read_dir(&backup)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".restore.tmp")),
        "failed copy must not leave any .restore.tmp staging file behind"
    );

    // Nothing is published and the pins are released.
    assert!(!backup.join("BACKUP_MANIFEST.json").exists());
    assert!(!backup.join("BACKUP_MANIFEST.json.tmp").exists());
    assert!(verify_backup(&backup).is_err());
    assert_eq!(pin_dirs(&data), 0, "a failed copy must remove its pins");

    // A retry into a fresh directory captures the same files and verifies.
    let retry = root.join("retry");
    let report = db.backup_to(&retry).unwrap();
    assert!(report.files_copied > 0);
    assert!(retry.join("zzz.tseg").is_file());
    verify_backup(&retry).unwrap();
    assert_eq!(pin_dirs(&data), 0);
    drop(db);
    let _ = fs::remove_dir_all(root);
}

/// Check 6: custom-table INSERT, `flush_table`, `OPTIMIZE TABLE t FINAL` and span
/// ingest all finish while the copy is paused, so they overlap the copy. The backup
/// still verifies, restores a point-in-time prefix inside the live count window, and
/// the live node keeps every write made during the copy.
#[test]
fn tra242_flush_and_optimize_during_the_paused_copy_restore_a_consistent_prefix() {
    const ROUNDS: i64 = 4;
    let root =
        std::env::temp_dir().join(format!("tra242-load-{}", SpanId::new_random().to_hex()));
    let data = root.join("db");
    let backup = root.join("backup");
    let manifest = backup.join("BACKUP_MANIFEST.json");
    let db = TrajectDb::open_path(&data).unwrap();
    db.ingest_spans(vec![span(), span()]).unwrap();
    db.flush().unwrap();
    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    // Several flushed parts, so OPTIMIZE during the copy merges captured parts away.
    for id in 0..3 {
        db.query(&format!("INSERT INTO t VALUES ({id})")).unwrap();
        db.custom_tables().flush_table("t").unwrap();
    }
    let before_t = count(&db, "SELECT count() FROM t").unwrap();
    let before_spans = count(&db, "SELECT count() FROM spans").unwrap();
    assert_eq!((before_t, before_spans), (3, 2));

    // Pause the copy loop on the backup thread after its first published file.
    let (paused_tx, paused) = mpsc::channel::<()>();
    let (resume, resume_rx) = mpsc::channel::<()>();
    let worker = db.clone();
    let dst = backup.clone();
    let backup_thread = std::thread::spawn(move || {
        COPY_PAUSE.set(Some(Box::new(move || {
            paused_tx.send(()).unwrap();
            // A dropped sender (a failed test) also resumes the copy.
            let _ = resume_rx.recv_timeout(WAIT);
        })));
        worker.backup_to(&dst)
    });
    paused
        .recv_timeout(WAIT)
        .expect("the copy loop never published its first file");
    assert!(!manifest.exists(), "the copy must pause before the manifest");

    let (done_tx, done) = mpsc::channel();
    let client = db.clone();
    let load = std::thread::spawn(move || {
        for id in before_t..before_t + ROUNDS {
            client.query(&format!("INSERT INTO t VALUES ({id})")).unwrap();
            client.custom_tables().flush_table("t").unwrap();
            client.query("OPTIMIZE TABLE t FINAL").unwrap();
            client.ingest_spans(vec![span()]).unwrap();
        }
        done_tx.send(()).unwrap();
    });
    let finished = done.recv_timeout(WAIT);
    let manifest_when_finished = manifest.exists();
    let _ = resume.send(());
    let report = backup_thread.join().unwrap().unwrap();
    load.join().unwrap();
    finished.expect("INSERT, flush, OPTIMIZE and span ingest must finish during the copy");
    assert!(
        !manifest_when_finished,
        "the writes must overlap the copy and finish before BACKUP_MANIFEST.json exists"
    );
    assert!(manifest.exists());
    assert!(report.files_copied > 0);

    // The live node keeps every write made during the copy.
    let after_t = count(&db, "SELECT count() FROM t").unwrap();
    let after_spans = count(&db, "SELECT count() FROM spans").unwrap();
    assert_eq!((after_t, after_spans), (before_t + ROUNDS, before_spans + ROUNDS));

    verify_backup(&backup).unwrap();
    let restored = root.join("restored");
    restore_backup(&backup, &restored).unwrap();
    let copy = TrajectDb::open_path(&restored).unwrap();
    let r_t = count(&copy, "SELECT count() FROM t").unwrap();
    let r_spans = count(&copy, "SELECT count() FROM spans").unwrap();
    assert!(
        (before_t..=after_t).contains(&r_t),
        "restored t count {r_t} must lie in [{before_t}, {after_t}]"
    );
    assert!(
        (before_spans..=after_spans).contains(&r_spans),
        "restored spans count {r_spans} must lie in [{before_spans}, {after_spans}]"
    );
    // A point-in-time prefix: ids 0..r_t with no gaps or duplicates.
    let prefix = copy.query("SELECT COUNT(*), MIN(id), MAX(id) FROM t").unwrap();
    let row = &prefix.rows[0];
    assert_eq!(
        (row[0].as_i64(), row[1].as_i64(), row[2].as_i64()),
        (Some(r_t), Some(0), Some(r_t - 1)),
        "restored t must be a point-in-time prefix: {row:?}"
    );
    drop(copy);
    drop(db);
    let _ = fs::remove_dir_all(root);
}
