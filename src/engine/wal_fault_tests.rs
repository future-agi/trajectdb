//! A failed WAL fsync in the local group commit: every writer gets the same retryable,
//! ambiguous class, the node latches read-only and reports not ready, later writes are refused
//! without touching the WAL, and a restart recovers every acknowledged span.
use super::*;

struct Directory(PathBuf);

impl Directory {
    fn new(tag: &str) -> Self {
        Self(std::env::temp_dir().join(format!(
            "tdb_wal_fault_{tag}_{}",
            SpanId::new_random().to_hex()
        )))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn span(name: &str) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_010_000_000,
        ..Default::default()
    }
}

fn count(db: &TrajectDb, name: &str) -> i64 {
    db.query(&format!("SELECT count(*) FROM spans WHERE name = '{name}'"))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap()
}

fn wal_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir.join("wal"))
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

#[test]
fn wal_fsync_failure_latches_and_every_writer_gets_a_retryable_class() {
    let dir = Directory::new("group");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.ingest_spans(vec![span("acked")]).unwrap();
    assert!(db.write_fault().is_none());

    db.inner.write().unwrap().wal.fail_next_sync_for_test();
    let barrier = std::sync::Barrier::new(3);
    let results: Vec<Result<Vec<(TraceId, SpanId)>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..3)
            .map(|i| {
                let (db, barrier) = (db.clone(), &barrier);
                s.spawn(move || {
                    barrier.wait();
                    db.ingest_spans(vec![span(&format!("during_{i}"))])
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    // Writers in the failing group get the ambiguous fsync error; writers that arrive after
    // the latch are refused before the WAL. All of them get a retryable 503 class.
    let mut ambiguous = 0;
    for result in &results {
        let err = result.as_ref().expect_err("no write may succeed once fsync failed");
        assert_eq!(err.error_code(), "ERR_UNAVAILABLE", "{err}");
        assert_eq!(err.http_status(), 503, "{err}");
        assert!(err.is_retryable(), "{err}");
        ambiguous += usize::from(err.is_ambiguous());
    }
    assert!(ambiguous >= 1, "the writer whose fsync failed must be told the outcome is unknown");
    assert!(db.write_fault().is_some(), "/readyz must report the latch");
    let readyz = crate::server::routes::handle_request(
        &db,
        &crate::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(readyz.status, 503);
    assert!(db.inner.read().unwrap().wal_errors_total.load(Ordering::Relaxed) >= 1);

    let before = wal_bytes(&dir.0);
    let err = db.ingest_spans(vec![span("later")]).unwrap_err();
    assert_eq!(err.error_code(), "ERR_UNAVAILABLE", "{err}");
    assert!(!err.is_ambiguous(), "a refused write never reached the WAL: {err}");
    assert_eq!(err.retry_after_ms(), Some(NODE_LATCH_RETRY_MS));
    assert_eq!(wal_bytes(&dir.0), before, "a latched node must not write the WAL");
    drop(db);

    // Restart: WAL recovery runs and the span acknowledged before the fault is still there.
    let db = TrajectDb::open(cfg).unwrap();
    assert!(db.write_fault().is_none());
    assert_eq!(count(&db, "acked"), 1);
    db.ingest_spans(vec![span("after_restart")]).unwrap();
    assert_eq!(count(&db, "after_restart"), 1);
}

/// Everything that fails inside the shared commit is a node fault, so every writer gets a
/// retryable class. A locked KMS key ring surfaces as `Corruption` and must not become a
/// permanent OTLP 13 that makes exporters drop the batch.
#[test]
fn group_commit_errors_stay_retryable_node_faults() {
    let ambiguous = DbError::unavailable("wal_sync_failed", 10_000, true, "fsync failed");
    let ambiguous = group_commit_error_for_caller(ambiguous);
    assert!(ambiguous.is_ambiguous());
    assert_eq!(ambiguous.retry_after_ms(), Some(10_000));
    let io = group_commit_error_for_caller(DbError::Io(std::io::ErrorKind::StorageFull.into()));
    assert_eq!(io.error_code(), "ERR_IO");
    for err in [
        DbError::Corruption("active KMS key missing or locked".into()),
        DbError::Codec("bad block".into()),
        DbError::PermissionDenied("read-only replica: writes are not permitted".into()),
    ] {
        let mapped = group_commit_error_for_caller(err);
        assert_eq!(mapped.error_code(), "ERR_STORAGE", "{mapped}");
        assert_eq!(mapped.retry_class(), crate::error::RetryClass::NodeUnavailable);
    }
}

fn readyz(db: &TrajectDb) -> crate::server::http::HttpResponse {
    crate::server::routes::handle_request(
        db,
        &crate::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    )
}

fn has_header(resp: &crate::server::http::HttpResponse, name: &str, value: &str) -> bool {
    resp.extra_headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case(name) && v == value)
}

/// Writers that share one failing group commit all get the same ambiguous class. The test
/// holds the group-commit leader slot while three writers queue, so all of them, plus the
/// leader that then drains the queue, are committed in one batch whose fsync fails.
#[test]
fn every_writer_in_a_failing_group_gets_the_same_ambiguous_class() {
    let dir = Directory::new("one_group");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans(vec![span("acked")]).unwrap();
    db.inner.write().unwrap().wal.fail_next_sync_for_test();

    // Stand in for an active leader so the three writers queue as followers.
    db.group_commit.state.lock().unwrap().leader_active = true;
    let pending = || db.group_commit.state.lock().unwrap().pending.len();
    let (queued, results) = std::thread::scope(|s| {
        let handles: Vec<_> = (0..3)
            .map(|i| {
                let db = db.clone();
                s.spawn(move || db.ingest_spans(vec![span(&format!("follower_{i}"))]))
            })
            .collect();
        let deadline = Instant::now() + std::time::Duration::from_secs(30);
        while pending() < 3 && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let queued = pending();
        // Release the slot and lead: this writer drains every queued request into one batch.
        // It runs even when fewer writers queued, so no follower waits forever.
        db.group_commit.state.lock().unwrap().leader_active = false;
        let mut results = vec![db.ingest_spans(vec![span("leader")])];
        results.extend(handles.into_iter().map(|h| h.join().unwrap()));
        (queued, results)
    });
    assert_eq!(queued, 3, "all three writers must queue behind the held leader slot");
    for result in &results {
        let err = result.as_ref().expect_err("no writer in the failing group may succeed");
        let DbError::Unavailable { reason, retry_after_ms, ambiguous, .. } = err else {
            panic!("every writer must get the WAL fault's class: {err:?}");
        };
        assert_eq!(*reason, "wal_sync_failed", "{err}");
        assert!(*ambiguous, "every writer in the failing group must be told the outcome is unknown: {err}");
        assert_eq!(*retry_after_ms, crate::storage::wal::WAL_SYNC_FAULT_RETRY_MS);
        assert_eq!(err.http_status(), 503);
    }
    assert_eq!(readyz(&db).status, 503);
}

/// A node latched read-only after a failed tape restore or key rotation refuses writes with a
/// retryable `Unavailable` error (HTTP 503 with `Retry-After`, OTLP/gRPC 14 with a 10 s retry
/// delay), and `/readyz` answers 503 with the fixed reason only.
#[test]
fn forced_read_only_latch_is_a_retryable_node_fault_and_not_ready() {
    let dir = Directory::new("forced_latch");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.ingest_spans(vec![span("before")]).unwrap();
    assert_eq!(readyz(&db).status, 200);
    assert_eq!(db.write_fault_reason(), None);

    // Stand-in for a failed tape-restore index reopen.
    db.forced_read_only.store(true, Ordering::Release);
    let err = db.ingest_spans(vec![span("latched")]).unwrap_err();
    let DbError::Unavailable { reason, retry_after_ms, ambiguous, .. } = &err else {
        panic!("a latched node must refuse writes with a retryable Unavailable error: {err:?}");
    };
    assert_eq!(*reason, "read_only_latched");
    assert_eq!(*retry_after_ms, 10_000);
    assert!(!ambiguous, "a refused write never reached the WAL");
    assert_eq!(err.error_code(), "ERR_UNAVAILABLE");
    assert_eq!(err.http_status(), 503);
    assert!(err.is_retryable());
    let resp = crate::server::routes::query_error_response(&err);
    assert_eq!(resp.status, 503);
    assert!(has_header(&resp, "Retry-After", "10"), "{resp:?}");

    assert_eq!(db.write_fault_reason(), Some("read_only_latched"));
    let resp = readyz(&db);
    assert_eq!(resp.status, 503);
    assert!(has_header(&resp, "Retry-After", "10"), "{resp:?}");
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    assert!(body.contains("writes refused: read_only_latched"), "{body}");
    assert!(
        !body.contains("tape-restore"),
        "the unauthenticated probe must not carry the detailed fault text: {body}"
    );
    assert_eq!(count(&db, "before"), 1);
}

/// In stateless mode a corrupt object-store manifest makes ingest answer a retryable 503,
/// `/readyz` answer 503 with the fixed reason (never the object-store key in the decoder's
/// message), and `trajectdb_ingest_latched` read 1.
#[test]
fn corrupt_stateless_manifest_reports_not_ready_and_the_latch_metric() {
    use crate::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use crate::storage::stateless_ingest::{StatelessS3Config, stateless_manifest_key};

    let dir = Directory::new("manifest");
    let store = Arc::new(InMemoryObjectStore::new());
    let prefix = "engine-manifest-fault";
    let db = TrajectDb::open_stateless_s3(
        store.clone(),
        StatelessS3Config::new(prefix, &dir.0),
        None,
    )
    .unwrap();
    let latched = |db: &TrajectDb| {
        db.prometheus_metrics()
            .unwrap()
            .lines()
            .find_map(|l| l.trim().strip_prefix("trajectdb_ingest_latched ").map(str::to_owned))
    };
    assert_eq!(latched(&db).as_deref(), Some("0"));
    assert_eq!(readyz(&db).status, 200);

    // Every manifest version the next commit could load is undecodable.
    for version in [1, 2] {
        store
            .put(&stateless_manifest_key(prefix, version), &[0xff, 0xfe, 0x00])
            .unwrap();
    }
    let err = db.ingest_spans(vec![span("corrupt")]).unwrap_err();
    let DbError::Unavailable { reason, .. } = &err else {
        panic!("a corrupt manifest must refuse ingest with a retryable Unavailable error: {err:?}");
    };
    assert_eq!(*reason, "manifest_corrupt");
    assert_eq!(err.error_code(), "ERR_UNAVAILABLE");
    assert_eq!(err.http_status(), 503);
    assert!(err.is_retryable());

    assert_eq!(db.write_fault_reason(), Some("manifest_corrupt"));
    let resp = readyz(&db);
    assert_eq!(resp.status, 503);
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    assert!(body.contains("writes refused: manifest_corrupt"), "{body}");
    assert!(!body.contains(prefix), "/readyz must not name object-store keys: {body}");
    assert_eq!(latched(&db).as_deref(), Some("1"));
}

/// `UPDATE` and `DELETE FROM` on a custom table rewrite its segments without passing the main
/// WAL, so they have to look at the latch themselves, as `INSERT` and `ALTER TABLE` do.
#[test]
fn custom_table_update_and_delete_are_refused_after_a_wal_fault() {
    let dir = Directory::new("custom_dml");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.query("CREATE TABLE t (id Int64, v String) ENGINE=MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1, 'a'), (2, 'b')").unwrap();

    db.inner.write().unwrap().wal.fail_next_sync_for_test();
    db.ingest_spans(vec![span("lost")]).unwrap_err();
    assert_eq!(db.write_fault_reason(), Some("wal_sync_failed"));

    for sql in [
        "INSERT INTO t VALUES (3, 'c')",
        "ALTER TABLE t DELETE WHERE id = 1",
        "DELETE FROM t WHERE id = 1",
        "UPDATE t SET v = 'x' WHERE id = 2",
    ] {
        let err = db.query(sql).unwrap_err();
        assert!(matches!(err, DbError::Unavailable { .. }), "{sql}: {err:?}");
    }
    let rows = |db: &TrajectDb| db.query("SELECT id, v FROM t ORDER BY id").unwrap().rows;
    let before = rows(&db);
    assert_eq!(before.len(), 2);
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(rows(&db), before);
    db.query("DELETE FROM t WHERE id = 1").unwrap();
    assert_eq!(rows(&db).len(), 1);
}

/// A committed log entry is applied whatever the latch of this node says. At apply levels 1 to 3
/// `UPDATE` and `DELETE FROM` give the rows they gave before the latch was looked at, while the
/// same statements sent to the node directly are refused.
#[test]
fn committed_custom_table_update_and_delete_apply_after_a_wal_fault() {
    use crate::cluster::apply_level::ApplyLevelScope;

    let dir = Directory::new("custom_dml_entry");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    db.query("CREATE TABLE t (id Int64, v String) ENGINE=MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'c'), (4, 'd'), (9, 'z')")
        .unwrap();
    db.inner.write().unwrap().wal.fail_next_sync_for_test();
    db.ingest_spans(vec![span("lost")]).unwrap_err();
    assert_eq!(db.write_fault_reason(), Some("wal_sync_failed"));

    let rows = |db: &TrajectDb| -> Vec<(i64, String)> {
        db.query("SELECT id, v FROM t ORDER BY id")
            .unwrap()
            .rows
            .iter()
            .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
            .collect()
    };
    let refused = |id: i64| {
        let before = rows(&db);
        for sql in [
            "UPDATE t SET v = 'direct' WHERE id = 9".to_string(),
            format!("DELETE FROM t WHERE id = {id}"),
        ] {
            let err = db.query(&sql).unwrap_err();
            assert!(matches!(err, DbError::Unavailable { .. }), "{sql}: {err:?}");
        }
        assert_eq!(rows(&db), before);
    };
    let apply = |id: i64| {
        for (sql, message) in [
            (format!("UPDATE t SET v = 'entry {id}' WHERE id = 9"), "UPDATE"),
            (format!("DELETE FROM t WHERE id = {id}"), "DELETE"),
        ] {
            db.query(&sql).unwrap_or_else(|e| panic!("{message} of entry {id}: {e}"));
        }
        let now = rows(&db);
        assert!(now.iter().all(|r| r.0 != id), "{now:?}");
        assert_eq!(now.last(), Some(&(9, format!("entry {id}"))));
    };
    for level in 1..=3u32 {
        refused(i64::from(level));
        let _scope = ApplyLevelScope::enter(level);
        // A level scope alone is not a replicated entry. The latch still refuses direct DML.
        refused(i64::from(level));
    }
    refused(4);
    {
        // The entry point of replicated apply that carries no level.
        let _entry = ReplicatedApplyGuard::enter(0);
        apply(4);
    }
    refused(9);

    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(rows(&db), [(1, "a".to_string()), (2, "b".to_string()), (3, "c".to_string()), (9, "entry 4".to_string())]);
}
