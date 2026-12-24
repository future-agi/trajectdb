//! Online backup snapshot pinning, stale pin cleanup fail-closed startup behavior,
//! append-only log prefix safety, and restore verification.
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn open_removes_stale_pins_fails_closed_when_unremovable_and_skips_readonly() {
    let root = unique_dir("stale_pins");
    let data = root.join("db");
    {
        let db = TrajectDb::open_path(&data).unwrap();
        db.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "seed".into(),
            ..Default::default()
        }])
        .unwrap();
        db.flush().unwrap();
    }

    // 1. Read-only open must NEVER touch or fail on a stale `.backup-pins-*.tmp` directory.
    let stale_dir = data.join(".backup-pins-0123456789abcdef.tmp");
    fs::create_dir(&stale_dir).unwrap();
    fs::write(stale_dir.join("0"), b"leftover-pin").unwrap();
    {
        let ro = TrajectDb::open(DbConfig::new(&data).with_read_only(true))
            .expect("read-only open must succeed with stale backup pins present");
        assert_eq!(
            ro.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
        assert!(
            stale_dir.exists(),
            "read-only open must not mutate stale backup pin directory"
        );
    }

    // 2. Normal writable open must sweep the stale pin directory cleanly.
    {
        let rw = TrajectDb::open_path(&data).expect("writable open should sweep stale pins");
        assert!(
            !stale_dir.exists(),
            "writable open must remove stale .backup-pins-*.tmp directory"
        );
        assert_eq!(
            rw.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
    }

    // 3. Writable open must fail closed when stale pin cleanup fails (non-root Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Skip permission-denial assertion only if running as root (UID 0 circumvention mode bits).
        let is_root = fs::metadata("/").is_ok()
            && std::process::Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .is_some_and(|s| s.trim() == "0");
        if !is_root {
            let locked_stale = data.join(".backup-pins-fedcba9876543210.tmp");
            fs::create_dir(&locked_stale).unwrap();
            let nested = locked_stale.join("sub");
            fs::create_dir(&nested).unwrap();
            fs::write(nested.join("pinned"), b"secret").unwrap();
            fs::set_permissions(&locked_stale, fs::Permissions::from_mode(0o555)).unwrap();

            // Read-only open stays unaffected even if stale pins are unremovable.
            let ro = TrajectDb::open(DbConfig::new(&data).with_read_only(true))
                .expect("read-only open must remain unaffected by unremovable stale pins");
            drop(ro);

            // Writable open MUST fail closed!
            let open_res = TrajectDb::open_path(&data);
            fs::set_permissions(&locked_stale, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(
                open_res.is_err(),
                "writable open must fail closed when stale backup pin cleanup fails"
            );

            // Once permissions are restored, writable open cleans up and succeeds!
            let rw = TrajectDb::open_path(&data)
                .expect("writable open must succeed after stale pin becomes removable");
            assert!(!locked_stale.exists());
            drop(rw);
        }
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn online_backup_streams_off_lock_with_concurrent_writes_audit_and_restore() {
    let root = unique_dir("concurrent_online");
    let data = root.join("db");
    let bkp = root.join("bkp");
    let restored_dir = root.join("restored");

    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    db.query("CREATE TABLE metrics (k String, v Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO metrics VALUES ('k0', 10), ('k1', 20)")
        .unwrap();
    db.ingest_spans(vec![Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "initial".into(),
        ..Default::default()
    }])
    .unwrap();
    db.flush().unwrap();

    // Seed the authenticated SIEM audit log and append concurrently while online backup runs.
    db.audit_logger()
        .log_event("backup-test", "admin", "default", "backup.seed", "db", "allow")
        .unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let db_w = db.clone();
    let b_w = barrier.clone();
    let writer = thread::spawn(move || {
        b_w.wait();
        for i in 0..20u64 {
            let _ = db_w.ingest_spans(vec![Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("concurrent-{i}"),
                ..Default::default()
            }]);
            let _ = db_w.audit_logger().log_event(
                "backup-test",
                "admin",
                "default",
                "backup.concurrent",
                format!("span-{i}"),
                "allow",
            );
        }
    });

    barrier.wait();
    let report = db.backup_to(&bkp).expect("online backup under concurrent appends must succeed");
    writer.join().unwrap();

    assert!(report.files_copied > 0);
    TrajectDb::verify_backup(&bkp).expect("online backup manifest and hashes must verify cleanly");
    TrajectDb::restore_from_backup(&bkp, &restored_dir)
        .expect("restore from online backup must succeed");

    let restored = TrajectDb::open_path(&restored_dir).unwrap();
    let audit_report = restored.audit_logger().verify_chain().unwrap();
    assert!(
        audit_report.valid && audit_report.total_entries >= 1,
        "restored online backup must carry a valid authenticated audit chain: {audit_report:?}"
    );
    assert!(
        restored
            .query("SELECT COUNT(*) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap()
            >= 1
    );
    assert_eq!(
        restored
            .query("SELECT COUNT(*), SUM(v) FROM metrics")
            .unwrap()
            .rows[0],
        vec![
            trajectdb::codec::json::JsonValue::Int(2),
            trajectdb::codec::json::JsonValue::Int(30),
        ]
    );
    // Subsequent DDL on restored DB must also succeed cleanly.
    restored
        .query("ALTER TABLE metrics ADD COLUMN tag String DEFAULT 'ok'")
        .unwrap();
    assert_eq!(
        restored
            .query("SELECT COUNT(*) FROM metrics WHERE tag = 'ok'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );

    drop(restored);
    drop(db);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn backup_under_custom_table_and_span_load_restores_consistent_prefix() {
    fn count(db: &TrajectDb, sql: &str) -> i64 {
        db.query(sql).unwrap().rows[0][0].as_i64().unwrap()
    }

    let root = unique_dir("prefix_under_load");
    let data = root.join("db");
    let bkp = root.join("bkp");
    let restored_dir = root.join("restored");

    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (0)").unwrap();
    db.ingest_spans(vec![Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "initial".into(),
        ..Default::default()
    }])
    .unwrap();
    db.flush().unwrap();
    db.custom_tables().flush_table("t").unwrap();

    let before_t = count(&db, "SELECT COUNT(*) FROM t");
    let before_spans = count(&db, "SELECT COUNT(*) FROM spans");
    assert_eq!(before_t, 1);
    assert_eq!(before_spans, 1);

    let stop = Arc::new(AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(2));
    let db_w = db.clone();
    let b_w = barrier.clone();
    let stop_w = stop.clone();
    let writer = thread::spawn(move || {
        b_w.wait();
        let mut i: i64 = 0;
        while !stop_w.load(Ordering::Acquire) {
            i += 1;
            db_w.query(&format!("INSERT INTO t VALUES ({i})")).unwrap();
            db_w.ingest_spans(vec![Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("load-{i}"),
                ..Default::default()
            }])
            .unwrap();
            if i % 4 == 0 {
                db_w.custom_tables().flush_table("t").unwrap();
                db_w.query("OPTIMIZE TABLE t FINAL").unwrap();
            }
        }
        i
    });

    barrier.wait();
    db.backup_to(&bkp).unwrap();
    stop.store(true, Ordering::Release);
    let written = writer.join().unwrap();

    db.flush().unwrap();
    let after_t = count(&db, "SELECT COUNT(*) FROM t");
    let after_spans = count(&db, "SELECT COUNT(*) FROM spans");
    assert_eq!(after_t, before_t + written, "live node must keep every custom-table row");
    assert_eq!(after_spans, before_spans + written, "live node must keep every span");

    TrajectDb::verify_backup(&bkp).unwrap();
    TrajectDb::restore_from_backup(&bkp, &restored_dir).unwrap();
    let restored = TrajectDb::open_path(&restored_dir).unwrap();

    let r_t = count(&restored, "SELECT COUNT(*) FROM t");
    let r_spans = count(&restored, "SELECT COUNT(*) FROM spans");
    assert!(
        before_t <= r_t && r_t <= after_t,
        "restored t count {r_t} must lie in [{before_t}, {after_t}]"
    );
    assert!(
        before_spans <= r_spans && r_spans <= after_spans,
        "restored spans count {r_spans} must lie in [{before_spans}, {after_spans}]"
    );

    // Point-in-time prefix: ids 0..r_t with no gaps or duplicates.
    let prefix = restored
        .query("SELECT COUNT(*), MIN(id), MAX(id) FROM t")
        .unwrap();
    let row = &prefix.rows[0];
    assert_eq!(
        (row[0].as_i64(), row[1].as_i64(), row[2].as_i64()),
        (Some(r_t), Some(0), Some(r_t - 1)),
        "restored t must be a point-in-time prefix: {row:?}"
    );

    drop(restored);
    drop(db);
    let _ = fs::remove_dir_all(&root);
}
