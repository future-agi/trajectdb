//! Online backup snapshot pinning, stale pin cleanup fail-closed startup behavior,
//! append-only log prefix safety, and restore verification (TRA-242).
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tra242_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn tra242_open_removes_stale_pins_fails_closed_when_unremovable_and_skips_readonly() {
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
        // Skip permission-denial assertion only if running as root (UID 0 bypasses mode bits).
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
fn tra242_online_backup_streams_off_lock_with_concurrent_writes_audit_and_restore() {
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
fn tra242_backup_under_custom_table_and_span_load_restores_consistent_prefix() {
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

#[test]
fn online_backup_lock_order_concurrent_writes_flush_and_rollup_ddl() {
    use std::collections::BTreeMap;
    use std::sync::mpsc;
    use std::time::Duration;
    use trajectdb::codec::json::JsonValue;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

    const BASE_NS: u64 = 1_760_000_100_000_000_000;

    fn make_span(i: u64, version: i64, start_ns: u64) -> Span {
        let mut trace = [0u8; 16];
        trace[..8].copy_from_slice(&(i + 1).to_be_bytes());
        let mut attributes = BTreeMap::new();
        attributes.insert("_version".into(), JsonValue::Int(version));
        Span {
            trace_id: TraceId(trace),
            span_id: SpanId((i + 1).to_be_bytes()),
            name: "llm".into(),
            model: "gpt-x".into(),
            start_ns,
            end_ns: start_ns + 10_000,
            cost_usd: 1.5,
            attributes,
            ..Default::default()
        }
    }

    fn rows_by_key(db: &TrajectDb, sql: &str) -> Vec<(String, i64, i64)> {
        let res = db.query(sql).unwrap();
        let mut out: Vec<(String, i64, i64)> = res
            .rows
            .iter()
            .map(|r| {
                let k = r[0]
                    .as_str()
                    .unwrap_or_else(|| panic!("{sql}: expected string key in {res:?}"))
                    .to_string();
                let c = r[1]
                    .as_i64()
                    .unwrap_or_else(|| panic!("{sql}: expected i64 count in {res:?}"));
                let s = r[2]
                    .as_i64()
                    .or_else(|| r[2].as_f64().map(|v| v.round() as i64))
                    .unwrap_or_else(|| panic!("{sql}: expected numeric sum in {res:?}"));
                (k, c, s)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    let root = unique_dir("backup_rollup_lock_order");
    let data = root.join("db");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("backup-lock-order", root.join("s3_cache"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let mut cfg = DbConfig::new(&data).with_stateless_s3(Arc::clone(&store), s3_cfg);
    cfg.copy_allowed_dir = Some(root.clone());
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    db.query(
        "CREATE ROLLUP VIEW v_steady BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)",
    )
    .unwrap();
    db.ingest_spans_lww(
        (0..16)
            .map(|i| make_span(i, 1, BASE_NS + 1_000))
            .collect(),
    )
    .unwrap();
    db.query("CREATE TABLE events (k String, v Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW mv_events ENGINE = AggregatingMergeTree ORDER BY k \
         AS SELECT k, count() AS n, sum(v) AS total FROM events GROUP BY k",
    )
    .unwrap();
    db.query("INSERT INTO events (k, v) VALUES ('a', 1), ('b', 2)")
        .unwrap();
    db.flush().unwrap();

    let (done_tx, done_rx) = mpsc::channel();
    let db_run = Arc::clone(&db);
    let bkp_root = root.clone();
    let runner = thread::spawn(move || {
        let stop = Arc::new(AtomicBool::new(false));
        // 4 backup workers + 1 span writer + 1 custom-table writer + 1 flusher + 1 rollup DDL worker = 8 threads.
        let barrier = Arc::new(Barrier::new(8));

        let db_w = Arc::clone(&db_run);
        let stop_w = Arc::clone(&stop);
        let b_w = Arc::clone(&barrier);
        let writer = thread::spawn(move || {
            b_w.wait();
            let mut seq = 0u64;
            while !stop_w.load(Ordering::Acquire) {
                let id = seq % 32;
                let ver = (seq / 32) as i64 + 2;
                let start_ns = if ver % 2 == 0 {
                    BASE_NS - 60_000_000_000 + 1_000
                } else {
                    BASE_NS + 1_000
                };
                db_w.ingest_spans_lww(vec![make_span(id, ver, start_ns)])
                    .expect("concurrent span write must succeed");
                seq = seq.wrapping_add(1);
            }
        });

        let db_ct = Arc::clone(&db_run);
        let stop_ct = Arc::clone(&stop);
        let b_ct = Arc::clone(&barrier);
        let custom_writer = thread::spawn(move || {
            b_ct.wait();
            let mut seq = 0u64;
            while !stop_ct.load(Ordering::Acquire) {
                let k = if seq.is_multiple_of(2) { "a" } else { "b" };
                let v = (seq % 5) as i64 + 1;
                db_ct
                    .query(&format!("INSERT INTO events (k, v) VALUES ('{k}', {v})"))
                    .expect("concurrent custom-table insert must succeed");
                seq = seq.wrapping_add(1);
            }
        });

        let db_f = Arc::clone(&db_run);
        let stop_f = Arc::clone(&stop);
        let b_f = Arc::clone(&barrier);
        let flusher = thread::spawn(move || {
            b_f.wait();
            while !stop_f.load(Ordering::Acquire) {
                db_f.flush().expect("concurrent FLUSH must succeed");
            }
        });

        let db_ddl = Arc::clone(&db_run);
        let stop_ddl = Arc::clone(&stop);
        let b_ddl = Arc::clone(&barrier);
        let ddl = thread::spawn(move || {
            b_ddl.wait();
            let mut created = false;
            while !stop_ddl.load(Ordering::Acquire) {
                if !created {
                    db_ddl
                        .query(
                            "CREATE ROLLUP VIEW v_churn BUCKET 60s GROUP BY model \
                             METRICS COUNT, SUM(cost_usd)",
                        )
                        .expect("CREATE ROLLUP VIEW must succeed");
                    created = true;
                } else {
                    db_ddl
                        .query("DROP ROLLUP VIEW v_churn")
                        .expect("DROP ROLLUP VIEW must succeed");
                    created = false;
                }
            }
        });

        let mut backup_threads = Vec::with_capacity(4);
        for tid in 0..4usize {
            let db_b = Arc::clone(&db_run);
            let b_b = Arc::clone(&barrier);
            let dir_b = bkp_root.clone();
            backup_threads.push(thread::spawn(move || {
                b_b.wait();
                for k in 0..5usize {
                    let out = dir_b.join(format!("bkp_{tid}_{k}"));
                    db_b.backup_to(&out)
                        .expect("concurrent backup_to must succeed without deadlock");
                    TrajectDb::verify_backup(&out)
                        .expect("concurrent backup must verify cleanly");
                }
            }));
        }

        for h in backup_threads {
            h.join().expect("backup worker panicked");
        }
        stop.store(true, Ordering::Release);
        writer.join().expect("writer worker panicked");
        custom_writer.join().expect("custom-table writer panicked");
        flusher.join().expect("flusher worker panicked");
        ddl.join().expect("rollup DDL worker panicked");
        let _ = done_tx.send(());
    });

    done_rx
        .recv_timeout(Duration::from_secs(60))
        .expect(
            "20 concurrent backups on stateless-s3 beside span writes, custom-table inserts, \
             FLUSH, and CREATE/DROP ROLLUP VIEW must finish within 60s",
        );
    runner.join().expect("lock-order runner panicked");

    let restored_dir = root.join("restored_last");
    TrajectDb::restore_from_backup(root.join("bkp_0_4"), &restored_dir).unwrap();
    let restored = TrajectDb::open_path(&restored_dir).unwrap();

    // Compare the restored materialized view against its base custom table.
    let table_rows = rows_by_key(
        &restored,
        "SELECT k, COUNT(*), SUM(v) FROM events GROUP BY k ORDER BY k",
    );
    let view_rows = rows_by_key(&restored, "SELECT k, n, total FROM mv_events ORDER BY k");
    assert_eq!(
        view_rows, table_rows,
        "restored mv_events must match custom table events"
    );
    let total_events: i64 = table_rows.iter().map(|(_, c, _)| *c).sum();
    assert!(
        total_events >= 2,
        "restored events table must contain at least the 2 seeded rows, got {total_events}"
    );

    // Verify the restored rollup view snapshot is readable and internally consistent.
    let rollup_res = restored
        .query_rollup_view("v_steady", "", None, None)
        .expect("restored rollup view v_steady must be readable");
    let c_idx = rollup_res
        .columns
        .iter()
        .position(|c| c == "count")
        .unwrap();
    let s_idx = rollup_res
        .columns
        .iter()
        .position(|c| c == "sum_cost_usd")
        .unwrap();
    let r_count: u64 = rollup_res
        .rows
        .iter()
        .filter_map(|r| r[c_idx].as_u64())
        .sum();
    let r_sum: f64 = rollup_res
        .rows
        .iter()
        .filter_map(|r| r[s_idx].as_f64())
        .sum();
    assert!(
        (16..=32).contains(&r_count),
        "restored v_steady count must lie in 16..=32, got {r_count}"
    );
    assert!(
        (r_sum - r_count as f64 * 1.5).abs() < 1e-9,
        "restored v_steady sum must equal count * 1.5 (count={r_count}, sum={r_sum})"
    );

    drop(restored);
    drop(db);
    let _ = fs::remove_dir_all(&root);
}
