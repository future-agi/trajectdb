//! Live writable `object_store_primary` manifest refresh after external compaction and GC.
//!
//! Verifies that a live `--object-store-primary` shard automatically polls and remounts newer
//! committed object-store manifests so full `SELECT` and `WHERE trace_id = ...` queries continue
//! succeeding after `StatelessCompactor::compact_once` + `gc_retired_segments` delete retired
//! segments, with no restart, while preserving acked memtable rows, locally flushed unpublished
//! `.tseg` segments, and unpublished local custom-table writes.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::Span;
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::deletion_vec::tdv_path_for_segment;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "trajectdb_primary_manifest_refresh_{tag}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp test dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TogglePutFailStore {
    inner: InMemoryObjectStore,
    fail_puts: AtomicBool,
    deleted_tseg_count: AtomicU64,
}

impl TogglePutFailStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            fail_puts: AtomicBool::new(false),
            deleted_tseg_count: AtomicU64::new(0),
        }
    }

    fn set_fail_puts(&self, fail: bool) {
        self.fail_puts.store(fail, Ordering::SeqCst);
    }

    fn deleted_tseg_count(&self) -> u64 {
        self.deleted_tseg_count.load(Ordering::Relaxed)
    }
}

impl ObjectStore for TogglePutFailStore {
    fn uri_root(&self) -> trajectdb::Result<Option<String>> {
        self.inner.uri_root()
    }
    fn put(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<()> {
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(DbError::Storage("injected object-store PUT failure".into()));
        }
        self.inner.put(key, bytes)
    }
    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<bool> {
        if self.fail_puts.load(Ordering::SeqCst) {
            return Err(DbError::Storage("injected object-store CAS failure".into()));
        }
        self.inner.put_if_none_match(key, bytes)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end: u64) -> trajectdb::Result<Vec<u8>> {
        self.inner.get_range(key, start, end)
    }
    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        if key.ends_with(".tseg") && self.inner.exists(key).unwrap_or(false) {
            self.deleted_tseg_count.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn make_spans(batch: u64, count: u64, base_ns: u64) -> Vec<Span> {
    (0..count)
        .map(|i| {
            let tid = batch * 1_000 + i + 1;
            Span {
                trace_id: TraceId::parse_flexible(&format!("{tid:032x}")).expect("trace id"),
                span_id: SpanId::parse_flexible(&format!("{tid:016x}")).expect("span id"),
                name: format!("b{batch}-s{i}"),
                start_ns: base_ns + (batch * 100 + i) * 1_000_000,
                end_ns: base_ns + (batch * 100 + i) * 1_000_000 + 500_000,
                ..Default::default()
            }
        })
        .collect()
}

fn count_rows(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).expect("query failed");
    match res.rows.first().and_then(|row| row.first()) {
        Some(JsonValue::Int(n)) => *n,
        Some(JsonValue::Float(f)) => *f as i64,
        other => panic!("unexpected COUNT(*) cell for '{sql}': {other:?}"),
    }
}

fn trace_hex(batch: u64, idx: u64) -> String {
    format!("{:032x}", batch * 1_000 + idx + 1)
}

#[test]
fn live_object_store_primary_refreshes_after_compaction_and_gc() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "primary-refresh/shard-0";
    let writer_dir = TempDir::new("writer");
    let comp_dir = TempDir::new("comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(40);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(cfg).expect("open object_store_primary writer");

    // Publish 3 separate segments.
    for batch in 1..=3 {
        writer
            .ingest_spans(make_spans(batch, 3, base_ns))
            .expect("ingest batch");
        writer.flush().expect("flush batch");
    }
    let epoch_before_compact = writer.reader_manifest_epoch();
    assert!(epoch_before_compact >= 3);

    // Acked unflushed rows in memtable + unpublished local custom-table rows.
    writer
        .ingest_spans(make_spans(4, 2, base_ns))
        .expect("ingest unflushed memtable batch");
    writer
        .query("CREATE TABLE local_notes (id Int64, note String) ENGINE = MergeTree ORDER BY id")
        .expect("create custom table");
    writer
        .query("INSERT INTO local_notes VALUES (1, 'alpha'), (2, 'beta')")
        .expect("insert custom table rows");

    let before_full = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("pre-compaction full select");
    assert_eq!(before_full.rows.len(), 11);

    // Run external compactor and immediately GC retired segments.
    let compactor = StatelessCompactor::new(
        "compactor-live-refresh",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep = compactor
        .compact_once(8, 100_000)
        .expect("compact published segments");
    assert!(rep.committed, "compaction must commit a new manifest");
    assert_eq!(
        rep.retired_keys.len(),
        3,
        "all 3 published segments must be retired"
    );
    let gc_deleted = compactor
        .gc_retired_segments(0)
        .expect("gc retired segments");
    assert_eq!(
        gc_deleted.len(),
        3,
        "all 3 retired segments must be deleted from object store"
    );
    for key in &rep.retired_keys {
        assert!(
            !store.exists(key).expect("check retired key deleted"),
            "retired segment '{key}' must be deleted before query verification"
        );
    }

    let target_epoch = ManifestCatalog::new(Arc::clone(&store), prefix)
        .load_latest()
        .expect("load latest manifest")
        .expect("manifest exists")
        .epoch;
    assert!(target_epoch > epoch_before_compact);

    // Wait for the live shard's background manifest tailer to remount the compacted manifest
    // without any manual refresh call or restart.
    let deadline = Instant::now() + Duration::from_secs(10);
    while writer.reader_manifest_epoch() < target_epoch && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        writer.reader_manifest_epoch() >= target_epoch,
        "live object_store_primary shard must refresh to epoch {target_epoch} (stuck at {})",
        writer.reader_manifest_epoch()
    );

    // Full SELECT and WHERE trace_id = ... must succeed with zero 404s and no lost rows.
    let after_full = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("post-gc full select must succeed without restart");
    assert_eq!(
        after_full.rows.len(),
        11,
        "all published and unflushed spans must remain visible"
    );
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM spans"), 11);

    for (batch, idx) in [(1, 0), (2, 1), (3, 2), (4, 1)] {
        let tid = trace_hex(batch, idx);
        let q = format!("SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{tid}'");
        let res = writer
            .query(&q)
            .expect("post-gc trace_id query must succeed without restart");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}' after gc");
    }

    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM local_notes"),
        2,
        "unpublished local custom-table rows must survive remote manifest refresh"
    );

    // Subsequent flush must publish cleanly without segment-ID collision.
    writer.flush().expect("post-refresh flush");
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM spans"), 11);

    // Drop must promptly stop and join the background tailer thread.
    let drop_start = Instant::now();
    drop(writer);
    assert!(
        drop_start.elapsed() < Duration::from_secs(5),
        "dropping writer took too long: {:?}",
        drop_start.elapsed()
    );
}

#[test]
fn live_object_store_primary_refresh_preserves_unpublished_local_segments() {
    let inner_store = Arc::new(TogglePutFailStore::new());
    let store: Arc<dyn ObjectStore> = inner_store.clone();
    let prefix = "primary-refresh/local-hot";
    let writer_dir = TempDir::new("local-hot-writer");
    let comp_dir = TempDir::new("local-hot-comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(40);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(cfg).expect("open writer");

    for batch in 1..=2 {
        writer
            .ingest_spans(make_spans(batch, 2, base_ns))
            .expect("ingest published batch");
        writer.flush().expect("flush published batch");
    }
    let epoch_before_compact = writer.reader_manifest_epoch();

    // Force a local flush whose S3 upload fails so a local unpublished `.tseg` segment
    // (`remote_key: None`) exists in the shard alongside the published remote segments.
    writer
        .ingest_spans(make_spans(3, 2, base_ns))
        .expect("ingest local-only batch");
    inner_store.set_fail_puts(true);
    let failed_flush = writer.flush();
    assert!(
        failed_flush.is_err(),
        "flush must fail when object-store PUT fails"
    );
    inner_store.set_fail_puts(false);

    let compactor = StatelessCompactor::new(
        "compactor-local-hot",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep = compactor
        .compact_once(8, 100_000)
        .expect("compact published segments");
    assert!(rep.committed);
    assert_eq!(rep.retired_keys.len(), 2);
    let deleted = compactor.gc_retired_segments(0).expect("gc retired");
    assert_eq!(deleted.len(), 2);

    let target_epoch = ManifestCatalog::new(Arc::clone(&store), prefix)
        .load_latest()
        .expect("load manifest")
        .expect("manifest exists")
        .epoch;
    assert!(target_epoch > epoch_before_compact);

    let deadline = Instant::now() + Duration::from_secs(10);
    while writer.reader_manifest_epoch() < target_epoch && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        writer.reader_manifest_epoch() >= target_epoch,
        "live shard must refresh compacted manifest while holding unpublished local segment"
    );

    let full = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("full select after compaction + gc");
    assert_eq!(
        full.rows.len(),
        6,
        "all compacted remote rows and unpublished local segment rows must be visible"
    );
    for (batch, idx) in [(1, 0), (2, 1), (3, 0), (3, 1)] {
        let tid = trace_hex(batch, idx);
        let q = format!("SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{tid}'");
        let res = writer.query(&q).expect("trace_id select after gc");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}'");
    }

    // Retry flush now that object store accepts PUTs; local segment must publish cleanly once.
    writer.flush().expect("publish previously failed local segment");
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM spans"), 6);
}

#[test]
fn writer_flush_reconciles_compactor_epoch_without_waiting_for_tailer() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "primary-refresh/flush-overtake";
    let writer_dir = TempDir::new("overtake-writer");
    let comp_dir = TempDir::new("overtake-comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    // Very long poll interval so the background tailer cannot fire during this test;
    // the writer flush itself must reconcile external compaction commits.
    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(cfg).expect("open writer");

    for batch in 1..=3 {
        writer
            .ingest_spans(make_spans(batch, 3, base_ns))
            .expect("ingest initial batch");
        writer.flush().expect("flush initial batch");
    }

    let compactor = StatelessCompactor::new(
        "compactor-overtake",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep1 = compactor
        .compact_once(8, 100_000)
        .expect("compact_once 1");
    assert!(rep1.committed);
    assert_eq!(rep1.retired_keys.len(), 3);

    // Writer ingests and flushes BEFORE the tailer ticks, overtaking the compactor's epoch.
    writer
        .ingest_spans(make_spans(4, 2, base_ns))
        .expect("ingest batch 4");
    writer.flush().expect("flush batch 4 overtaking compactor");

    // Immediately GC retired segments; writer must already have swapped them out.
    let deleted1 = compactor.gc_retired_segments(0).expect("gc retired 1");
    assert_eq!(deleted1.len(), 3);
    for key in &rep1.retired_keys {
        assert!(!store.exists(key).expect("check deleted key"));
    }

    let full1 = writer
        .query("SELECT span_id, trace_id, name FROM spans")
        .expect("post-gc select after flush overtake must not 404");
    assert_eq!(full1.rows.len(), 11);
    for (batch, idx) in [(1, 0), (2, 1), (3, 2), (4, 1)] {
        let tid = trace_hex(batch, idx);
        let q = format!("SELECT span_id, trace_id, name FROM spans WHERE trace_id = '{tid}'");
        let res = writer.query(&q).expect("trace_id lookup after flush overtake");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}'");
    }

    // Sibling path: custom-table-only flush (`needs_ct_publish = true`, no new span segments)
    // overtaking a compactor commit must also reconcile remote segments.
    writer
        .query("CREATE TABLE flush_ct (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .expect("create custom table");
    writer
        .query("INSERT INTO flush_ct VALUES (1, 'first')")
        .expect("insert ct row 1");
    writer
        .ingest_spans(make_spans(5, 2, base_ns))
        .expect("ingest batch 5");
    writer.flush().expect("flush batch 5 with custom table");

    let rep2 = compactor
        .compact_once(8, 100_000)
        .expect("compact_once 2");
    assert!(rep2.committed);
    assert!(rep2.retired_keys.len() >= 2);

    // Only modify the custom table (zero new spans) and flush so Phase 2d CAS overtakes compaction.
    writer
        .query("INSERT INTO flush_ct VALUES (2, 'second')")
        .expect("insert ct row 2");
    writer
        .flush()
        .expect("custom-table flush overtaking compactor");

    let deleted2 = compactor.gc_retired_segments(0).expect("gc retired 2");
    assert_eq!(deleted2.len(), rep2.retired_keys.len());
    for key in &rep2.retired_keys {
        assert!(!store.exists(key).expect("check deleted key round 2"));
    }

    let full2 = writer
        .query("SELECT span_id, trace_id, name FROM spans")
        .expect("post-gc select after custom-table flush overtake must not 404");
    assert_eq!(full2.rows.len(), 13);
    for (batch, idx) in [(1, 0), (4, 0), (5, 1)] {
        let tid = trace_hex(batch, idx);
        let q = format!("SELECT span_id, trace_id, name FROM spans WHERE trace_id = '{tid}'");
        let res = writer.query(&q).expect("trace_id lookup round 2");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}' round 2");
    }
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM flush_ct"), 2);
}

#[test]
fn compactor_daemon_continuous_ingest_two_grace_periods_zero_404() {
    let counted_store = Arc::new(TogglePutFailStore::new());
    let store: Arc<dyn ObjectStore> = counted_store.clone();
    let prefix = "primary-refresh/daemon-continuous";
    let writer_dir = TempDir::new("daemon-writer");
    let comp_dir = TempDir::new("daemon-comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(80);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(cfg).expect("open writer");

    let compactor = Arc::new(
        StatelessCompactor::new(
            "compactor-daemon",
            Arc::clone(&store),
            prefix,
            comp_dir.path(),
            None,
        )
        .expect("create compactor"),
    );
    let grace_period = Duration::from_millis(250);
    let daemon = compactor.spawn_daemon(
        Duration::from_millis(40),
        grace_period.as_nanos() as u64,
        8,
        8,
        100_000,
    );

    let started = Instant::now();
    let min_duration = grace_period * 3;
    let max_duration = Duration::from_secs(10);
    let mut batch: u64 = 0;
    let mut expected_rows: usize = 0;

    while (started.elapsed() < min_duration || counted_store.deleted_tseg_count() < 2)
        && started.elapsed() < max_duration
    {
        batch += 1;
        writer
            .ingest_spans(make_spans(batch, 2, base_ns))
            .expect("continuous ingest");
        expected_rows += 2;
        writer.flush().expect("continuous flush");

        let full = writer
            .query("SELECT span_id, trace_id, name FROM spans")
            .expect("full select during continuous ingest and daemon gc");
        assert_eq!(
            full.rows.len(),
            expected_rows,
            "row count mismatch at batch {batch}"
        );

        // Verify both earliest and most recent traces remain point-queryable.
        for (check_batch, idx) in [(1, 0), (batch, 1)] {
            let tid = trace_hex(check_batch, idx);
            let q = format!("SELECT span_id, trace_id, name FROM spans WHERE trace_id = '{tid}'");
            let res = writer
                .query(&q)
                .expect("trace_id select during continuous ingest and daemon gc");
            assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}' at batch {batch}");
        }
        std::thread::sleep(Duration::from_millis(35));
    }

    assert!(
        started.elapsed() >= grace_period * 2,
        "continuous ingest loop must span at least two grace periods"
    );
    assert!(
        counted_store.deleted_tseg_count() >= 2,
        "compactor daemon must GC retired .tseg objects during continuous ingest (deleted={})",
        counted_store.deleted_tseg_count()
    );

    daemon.join();

    // Post-daemon verification across early, middle, and final batches.
    let final_full = writer
        .query("SELECT span_id, trace_id, name FROM spans")
        .expect("final post-daemon full select");
    assert_eq!(final_full.rows.len(), expected_rows);
    for check_batch in [1, (batch / 2).max(1), batch] {
        let tid = trace_hex(check_batch, 0);
        let q = format!("SELECT span_id, trace_id, name FROM spans WHERE trace_id = '{tid}'");
        let res = writer.query(&q).expect("final post-daemon trace_id select");
        assert_eq!(res.rows.len(), 1, "missing final trace_id '{tid}'");
    }
}

#[test]
fn writable_refresh_object_store_manifest_unmounts_retired_eval_ssts_after_tailer_tick() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "primary-refresh/writable-eval-unmount";
    let writer_dir = TempDir::new("eval-writer");
    let reader_dir = TempDir::new("eval-reader");

    let mut wcfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(500);
    wcfg.cold_store = Some(Arc::clone(&store));
    wcfg.object_store_primary = true;
    wcfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(wcfg).expect("open writer");

    let now = now_unix_nanos();
    writer
        .put_score(EvalScore {
            score_id: "sc-unmount-1".to_string(),
            trace_id: TraceId::new_random(),
            span_id: None,
            name: "accuracy".to_string(),
            value_num: Some(0.95),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".to_string(),
            rationale: "refresh-test".to_string(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        })
        .expect("put_score");
    writer.flush().expect("flush score");

    // Open a writable primary handle with a fast background tailer poll interval so the tailer
    // advances `reader_manifest_epoch` before the explicit `refresh_object_store_manifest()` call.
    let mut rcfg = DbConfig::new(reader_dir.path()).with_manifest_poll_interval_ms(20);
    rcfg.cold_store = Some(Arc::clone(&store));
    rcfg.object_store_primary = true;
    rcfg.object_store_prefix = prefix.to_string();
    let reader = TrajectDb::open(rcfg).expect("open writable reader");
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM scores"), 1);

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let mut latest = catalog
        .load_latest()
        .expect("load latest")
        .expect("manifest exists");
    latest.epoch += 1;
    latest.eval_ssts.clear();
    assert!(catalog.try_commit(&latest).expect("commit cleared eval_ssts"));

    let deadline = Instant::now() + Duration::from_secs(5);
    while reader.reader_manifest_epoch() < latest.epoch && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        reader.reader_manifest_epoch() >= latest.epoch,
        "primary tailer should advance reader_manifest_epoch"
    );

    // Explicit public refresh must still synchronize eval_ssts on writable nodes even after the
    // background tailer already mounted the epoch's columnar segments.
    reader
        .refresh_object_store_manifest()
        .expect("refresh_object_store_manifest");
    assert_eq!(
        count_rows(&reader, "SELECT COUNT(*) FROM scores"),
        0,
        "refresh_object_store_manifest must unmount retired remote eval SSTs on writable nodes"
    );
    assert!(
        !reader
            .refresh_object_store_manifest_nonblocking()
            .expect("idempotent refresh"),
        "subsequent refresh at same epoch must be a no-op"
    );
}

#[test]
fn encrypted_live_primary_refresh_handles_colliding_local_filename() {
    let inner_store = Arc::new(TogglePutFailStore::new());
    let store: Arc<dyn ObjectStore> = inner_store.clone();
    let prefix = "primary-refresh/encrypted-collision";
    let writer_dir = TempDir::new("enc-writer");
    let comp_dir = TempDir::new("enc-comp");
    let master_key = [0x5Au8; 32];
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.encryption_key = Some(master_key);
    let writer = TrajectDb::open(cfg).expect("open encrypted writer");

    for batch in 1..=2 {
        writer
            .ingest_spans(make_spans(batch, 2, base_ns))
            .expect("ingest encrypted batch");
        writer.flush().expect("flush encrypted batch");
    }

    // Create a local unpublished encrypted segment at the same numeric segment_id the compactor
    // will allocate next.
    writer
        .ingest_spans(make_spans(3, 2, base_ns))
        .expect("ingest local encrypted batch");
    inner_store.set_fail_puts(true);
    assert!(writer.flush().is_err());
    inner_store.set_fail_puts(false);

    let compactor = StatelessCompactor::new(
        "compactor-enc",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        Some(master_key),
    )
    .expect("create encrypted compactor");
    let rep = compactor
        .compact_once(8, 100_000)
        .expect("compact encrypted segments");
    assert!(rep.committed);
    let output_key = rep.output_key.clone().expect("compactor output_key");
    let deleted = compactor.gc_retired_segments(0).expect("gc retired");
    assert_eq!(deleted.len(), 2);

    // Pre-create a colliding file at the remote key's basename in `segments/` so
    // `remote_placeholder_path` must take its hashed fallback while preserving the `seg_<id>_`
    // prefix for AEAD segment-ID AAD inference.
    let key_base = output_key
        .rsplit('/')
        .next()
        .expect("remote output basename");
    fs::write(writer_dir.path().join("segments").join(key_base), b"occupant")
        .expect("create colliding placeholder file");

    writer
        .refresh_object_store_manifest()
        .expect("refresh encrypted manifest with placeholder collision");

    let full = writer
        .query("SELECT span_id, trace_id, name FROM spans")
        .expect("query encrypted compacted and local spans");
    assert_eq!(full.rows.len(), 6);
    for (batch, idx) in [(1, 0), (2, 1), (3, 0), (3, 1)] {
        let tid = trace_hex(batch, idx);
        let q = format!("SELECT span_id, trace_id, name FROM spans WHERE trace_id = '{tid}'");
        let res = writer.query(&q).expect("encrypted trace_id query");
        assert_eq!(res.rows.len(), 1, "missing encrypted trace_id '{tid}'");
    }
}

enum PauseTrigger {
    Inactive,
    ExactKey(String),
    NewTsegOutside(HashSet<String>),
}

struct PauseGateState {
    trigger: PauseTrigger,
    paused: bool,
    released: bool,
    matched_key: Option<String>,
}

struct BlockingGetObjectStore {
    inner: InMemoryObjectStore,
    gate: (Mutex<PauseGateState>, Condvar),
}

impl BlockingGetObjectStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            gate: (
                Mutex::new(PauseGateState {
                    trigger: PauseTrigger::Inactive,
                    paused: false,
                    released: false,
                    matched_key: None,
                }),
                Condvar::new(),
            ),
        }
    }

    fn arm_exact_key(&self, key: String) {
        let mut st = self.gate.0.lock().expect("lock pause gate");
        st.trigger = PauseTrigger::ExactKey(key);
        st.paused = false;
        st.released = false;
        st.matched_key = None;
    }

    fn arm_new_tseg_outside(&self, existing_keys: HashSet<String>) {
        let mut st = self.gate.0.lock().expect("lock pause gate");
        st.trigger = PauseTrigger::NewTsegOutside(existing_keys);
        st.paused = false;
        st.released = false;
        st.matched_key = None;
    }

    fn wait_paused(&self, timeout: Duration) -> String {
        let (lock, cvar) = &self.gate;
        let guard = lock.lock().expect("lock pause gate");
        let (guard, _) = cvar
            .wait_timeout_while(guard, timeout, |st| !st.paused)
            .expect("wait pause gate");
        assert!(
            guard.paused,
            "timed out waiting for off-lock manifest open to reach pause gate"
        );
        guard
            .matched_key
            .clone()
            .expect("matched key set when paused")
    }

    fn release(&self) {
        let (lock, cvar) = &self.gate;
        let mut st = lock.lock().expect("lock pause gate");
        st.released = true;
        cvar.notify_all();
    }

    fn maybe_pause_on_key(&self, key: &str) {
        let (lock, cvar) = &self.gate;
        let mut st = lock.lock().expect("lock pause gate");
        let should_pause = match &st.trigger {
            PauseTrigger::Inactive => false,
            PauseTrigger::ExactKey(target) => key == target,
            PauseTrigger::NewTsegOutside(existing) => {
                key.ends_with(".tseg") && !existing.contains(key)
            }
        };
        if !should_pause {
            return;
        }
        // Disarm immediately so only the first matching remote open blocks.
        st.trigger = PauseTrigger::Inactive;
        st.paused = true;
        st.matched_key = Some(key.to_string());
        cvar.notify_all();
        let _ = cvar
            .wait_timeout_while(st, Duration::from_secs(30), |s| !s.released)
            .expect("wait for release");
    }
}

struct ReleaseGateGuard(Arc<BlockingGetObjectStore>);

impl Drop for ReleaseGateGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct JoinOnDrop(Option<std::thread::JoinHandle<()>>);

impl JoinOnDrop {
    fn join_now(&mut self) {
        if let Some(h) = self.0.take() {
            h.join().expect("background thread joined cleanly");
        }
    }
}

impl Drop for JoinOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            let _ = h.join();
        }
    }
}

impl ObjectStore for BlockingGetObjectStore {
    fn uri_root(&self) -> trajectdb::Result<Option<String>> {
        self.inner.uri_root()
    }
    fn put(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<()> {
        self.inner.put(key, bytes)
    }
    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<bool> {
        self.inner.put_if_none_match(key, bytes)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end: u64) -> trajectdb::Result<Vec<u8>> {
        self.maybe_pause_on_key(key);
        self.inner.get_range(key, start, end)
    }
    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn make_lww_span(batch: u64, idx: u64, base_ns: u64, version: u64, deleted: bool) -> Span {
    let tid = batch * 1_000 + idx + 1;
    let mut attrs = BTreeMap::new();
    attrs.insert("_version".to_string(), JsonValue::Int(version as i64));
    if deleted {
        attrs.insert("is_deleted".to_string(), JsonValue::Int(1));
    }
    Span {
        trace_id: TraceId::parse_flexible(&format!("{tid:032x}")).expect("trace id"),
        span_id: SpanId::parse_flexible(&format!("{tid:016x}")).expect("span id"),
        name: format!("b{batch}-s{idx}-v{version}"),
        start_ns: base_ns + (batch * 100 + idx) * 1_000_000,
        end_ns: base_ns + (batch * 100 + idx) * 1_000_000 + 500_000,
        attributes: attrs,
        ..Default::default()
    }
}

#[test]
fn concurrent_lww_soft_delete_survives_flush_reconcile() {
    let blocking_store = Arc::new(BlockingGetObjectStore::new());
    let store: Arc<dyn ObjectStore> = blocking_store.clone();
    let prefix = "primary-refresh/lww-flush-reconcile";
    let writer_dir = TempDir::new("lww-flush-writer");
    let comp_dir = TempDir::new("lww-flush-comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = Arc::new(TrajectDb::open(cfg).expect("open writer"));

    // Publish 3 segments: batches 1 and 2 will be compacted; batch 3 stays in the manifest
    // so flush reconcile reuses it while a concurrent LWW tombstone soft-deletes one of its rows.
    for batch in 1..=2 {
        writer
            .ingest_spans(make_spans(batch, 2, base_ns))
            .expect("ingest batch");
        writer.flush().expect("flush batch");
    }
    writer
        .ingest_spans_lww(vec![
            make_lww_span(3, 0, base_ns, 1, false),
            make_lww_span(3, 1, base_ns, 1, false),
        ])
        .expect("ingest batch 3 lww spans");
    writer.flush().expect("flush batch 3");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let pre_manifest = catalog
        .load_latest()
        .expect("load manifest")
        .expect("manifest exists");
    let pre_segs = pre_manifest.all_segments(store.as_ref()).expect("all_segments");
    assert_eq!(pre_segs.len(), 3);
    let kept_entry = pre_segs
        .iter()
        .max_by_key(|s| s.min_start_ns)
        .expect("batch 3 entry")
        .clone();

    // Materialize the surviving remote segment's local `.tseg` file so LWW ingest takes the
    // in-place `soft_delete_rows_in_segment` / `.tdv` deletion-vector mutation path while the
    // segment remains remote-backed (`remote_key.is_some()`).
    let kept_local_path = writer_dir.path().join("segments").join(&kept_entry.filename);
    let kept_bytes = store.get(&kept_entry.object_key).expect("read kept remote bytes");
    fs::write(&kept_local_path, kept_bytes).expect("materialize local hybrid segment");

    let compactor = StatelessCompactor::new(
        "compactor-lww-flush",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep = compactor.compact_once(2, 100_000).expect("compact 2 segments");
    assert!(rep.committed);
    assert_eq!(rep.retired_keys.len(), 2);
    assert!(
        !rep.retired_keys.contains(&kept_entry.object_key),
        "batch 3 segment must survive compaction untouched"
    );
    let comp_output_key = rep.output_key.clone().expect("compacted output key");

    // Pause flush reconcile right after Phase 2e snapshots `existing_remote_keys` and while it
    // opens `comp_output_key` off-lock, before Phase 3 calls `swap_remote_segments`.
    blocking_store.arm_exact_key(comp_output_key.clone());

    let writer_bg = Arc::clone(&writer);
    let mut flush_thread = JoinOnDrop(Some(std::thread::spawn(move || {
        writer_bg
            .ingest_spans(make_spans(4, 2, base_ns))
            .expect("ingest batch 4");
        writer_bg.flush().expect("flush batch 4 with reconcile");
    })));
    // Declared strictly AFTER `writer` and `flush_thread` so any panic unwind releases the gate
    // FIRST, then joins `flush_thread`, then drops `writer` and temp dirs cleanly.
    let _release_guard = ReleaseGateGuard(Arc::clone(&blocking_store));

    let matched = blocking_store.wait_paused(Duration::from_secs(10));
    assert_eq!(matched, comp_output_key);

    // Concurrent LWW tombstone on row 0 of the surviving remote segment while flush reconcile is
    // mid-off-lock. Because 1 of 2 rows survives, this runs `soft_delete_rows_in_segment`.
    writer
        .ingest_spans_lww(vec![make_lww_span(3, 0, base_ns, 2, true)])
        .expect("concurrent lww soft-delete");
    let tdv_path = tdv_path_for_segment(&kept_local_path);
    assert!(
        tdv_path.exists(),
        "expected .tdv sidecar from soft_delete_rows_in_segment at {}",
        tdv_path.display()
    );

    blocking_store.release();
    flush_thread.join_now();

    let deleted = compactor.gc_retired_segments(0).expect("gc retired");
    assert_eq!(deleted.len(), 2);

    // The deleted LWW row must stay hidden (not resurrected by a stale pre-delete Arc) and all
    // surviving rows across compacted, kept, and newly flushed segments must remain queryable.
    let deleted_tid = trace_hex(3, 0);
    let res_deleted = writer
        .query(&format!(
            "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{deleted_tid}'"
        ))
        .expect("query deleted trace");
    assert_eq!(
        res_deleted.rows.len(),
        0,
        "concurrent LWW deletion vector must survive flush reconcile"
    );

    let kept_tid = trace_hex(3, 1);
    let res_kept = writer
        .query(&format!(
            "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{kept_tid}'"
        ))
        .expect("query surviving trace");
    assert_eq!(res_kept.rows.len(), 1);

    let full = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("full select after flush reconcile + gc");
    assert_eq!(full.rows.len(), 7);
    for (batch, idx) in [(1, 0), (2, 1), (3, 1), (4, 0)] {
        let tid = trace_hex(batch, idx);
        let res = writer
            .query(&format!(
                "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{tid}'"
            ))
            .expect("trace_id select after gc");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}'");
    }
}

#[test]
fn concurrent_lww_soft_delete_survives_writable_tailer_refresh() {
    let blocking_store = Arc::new(BlockingGetObjectStore::new());
    let store: Arc<dyn ObjectStore> = blocking_store.clone();
    let prefix = "primary-refresh/lww-tailer-refresh";
    let writer_dir = TempDir::new("lww-tailer-writer");
    let comp_dir = TempDir::new("lww-tailer-comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(20);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(cfg).expect("open writer");
    // Declared strictly AFTER `writer` so any panic unwind releases the gate BEFORE `writer`'s
    // `Drop` joins the background tailer thread.
    let _release_guard = ReleaseGateGuard(Arc::clone(&blocking_store));

    for batch in 1..=2 {
        writer
            .ingest_spans(make_spans(batch, 2, base_ns))
            .expect("ingest batch");
        writer.flush().expect("flush batch");
    }
    writer
        .ingest_spans_lww(vec![
            make_lww_span(3, 0, base_ns, 1, false),
            make_lww_span(3, 1, base_ns, 1, false),
        ])
        .expect("ingest batch 3 lww spans");
    writer.flush().expect("flush batch 3");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let pre_manifest = catalog
        .load_latest()
        .expect("load manifest")
        .expect("manifest exists");
    let pre_segs = pre_manifest.all_segments(store.as_ref()).expect("all_segments");
    assert_eq!(pre_segs.len(), 3);
    let pre_keys: HashSet<String> = pre_segs.iter().map(|s| s.object_key.clone()).collect();
    let kept_entry = pre_segs
        .iter()
        .max_by_key(|s| s.min_start_ns)
        .expect("batch 3 entry")
        .clone();

    let kept_local_path = writer_dir.path().join("segments").join(&kept_entry.filename);
    let kept_bytes = store.get(&kept_entry.object_key).expect("read kept remote bytes");
    fs::write(&kept_local_path, kept_bytes).expect("materialize local hybrid segment");

    // Arm the pause gate BEFORE compaction commits so the fast background tailer cannot complete
    // its refresh before hitting the deterministic barrier.
    blocking_store.arm_new_tseg_outside(pre_keys);

    let compactor = StatelessCompactor::new(
        "compactor-lww-tailer",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep = compactor.compact_once(2, 100_000).expect("compact 2 segments");
    assert!(rep.committed);
    assert_eq!(rep.retired_keys.len(), 2);
    let comp_output_key = rep.output_key.clone().expect("compacted output key");
    let target_epoch = rep.new_epoch.expect("new epoch");

    let matched = blocking_store.wait_paused(Duration::from_secs(10));
    assert_eq!(matched, comp_output_key);

    // Concurrent LWW tombstone on row 0 of batch 3 while writable tailer is paused off-lock.
    writer
        .ingest_spans_lww(vec![make_lww_span(3, 0, base_ns, 2, true)])
        .expect("concurrent lww soft-delete during tailer refresh");
    let tdv_path = tdv_path_for_segment(&kept_local_path);
    assert!(
        tdv_path.exists(),
        "expected .tdv sidecar from soft_delete_rows_in_segment at {}",
        tdv_path.display()
    );

    blocking_store.release();

    let deadline = Instant::now() + Duration::from_secs(10);
    while writer.reader_manifest_epoch() < target_epoch && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        writer.reader_manifest_epoch() >= target_epoch,
        "writable tailer must finish mounting compacted epoch {target_epoch}"
    );

    let deleted = compactor.gc_retired_segments(0).expect("gc retired");
    assert_eq!(deleted.len(), 2);

    let deleted_tid = trace_hex(3, 0);
    let res_deleted = writer
        .query(&format!(
            "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{deleted_tid}'"
        ))
        .expect("query deleted trace after tailer refresh");
    assert_eq!(
        res_deleted.rows.len(),
        0,
        "concurrent LWW deletion vector must survive writable tailer refresh"
    );

    let full = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("full select after tailer refresh + gc");
    assert_eq!(full.rows.len(), 5);
    for (batch, idx) in [(1, 0), (2, 1), (3, 1)] {
        let tid = trace_hex(batch, idx);
        let res = writer
            .query(&format!(
                "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{tid}'"
            ))
            .expect("trace_id select after tailer refresh + gc");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}'");
    }
}

#[test]
fn concurrent_cold_lww_purge_not_overwritten_by_flush_reconcile() {
    let blocking_store = Arc::new(BlockingGetObjectStore::new());
    let store: Arc<dyn ObjectStore> = blocking_store.clone();
    let prefix = "primary-refresh/lww-cold-purge-reconcile";
    let writer_dir = TempDir::new("lww-cold-writer");
    let comp_dir = TempDir::new("lww-cold-comp");
    let base_ns = now_unix_nanos().saturating_sub(10_000_000_000);

    let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let writer = Arc::new(TrajectDb::open(cfg).expect("open writer"));

    for batch in 1..=2 {
        writer
            .ingest_spans(make_spans(batch, 2, base_ns))
            .expect("ingest batch");
        writer.flush().expect("flush batch");
    }
    writer
        .ingest_spans_lww(vec![
            make_lww_span(3, 0, base_ns, 1, false),
            make_lww_span(3, 1, base_ns, 1, false),
        ])
        .expect("ingest batch 3 lww spans");
    writer.flush().expect("flush batch 3");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let pre_manifest = catalog
        .load_latest()
        .expect("load manifest")
        .expect("manifest exists");
    let pre_segs = pre_manifest.all_segments(store.as_ref()).expect("all_segments");
    let kept_entry = pre_segs
        .iter()
        .max_by_key(|s| s.min_start_ns)
        .expect("batch 3 entry")
        .clone();

    let compactor = StatelessCompactor::new(
        "compactor-lww-cold",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep = compactor.compact_once(2, 100_000).expect("compact 2 segments");
    assert!(rep.committed);
    assert_eq!(rep.retired_keys.len(), 2);
    let comp_output_key = rep.output_key.clone().expect("compacted output key");

    blocking_store.arm_exact_key(comp_output_key.clone());

    let writer_bg = Arc::clone(&writer);
    let mut flush_thread = JoinOnDrop(Some(std::thread::spawn(move || {
        writer_bg
            .ingest_spans(make_spans(4, 2, base_ns))
            .expect("ingest batch 4");
        writer_bg.flush().expect("flush batch 4 with reconcile");
    })));
    let _release_guard = ReleaseGateGuard(Arc::clone(&blocking_store));

    let matched = blocking_store.wait_paused(Duration::from_secs(10));
    assert_eq!(matched, comp_output_key);

    // Pure cold-remote batch 3 segment: LWW tombstone triggers `purge_matching_pruned`, which
    // uploads a purged replacement segment, CAS-commits a newer manifest, and deletes the old key.
    writer
        .ingest_spans_lww(vec![make_lww_span(3, 0, base_ns, 2, true)])
        .expect("concurrent cold lww purge");
    assert!(
        !store
            .exists(&kept_entry.object_key)
            .expect("check purged remote key deleted"),
        "cold LWW purge must retire and delete the original remote segment"
    );

    blocking_store.release();
    flush_thread.join_now();

    // Flush reconcile must detect the concurrent remote segment mutation and leave the purged
    // replacement mounted rather than reinstalling the deleted pre-purge Arc.
    let res_before_refresh = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("select immediately after deferred reconcile must not 404");
    assert_eq!(res_before_refresh.rows.len(), 7);

    // Explicit refresh then converges cleanly onto the latest manifest (compacted + purged + batch 4).
    writer
        .refresh_object_store_manifest()
        .expect("refresh after concurrent cold purge");
    let deleted = compactor.gc_retired_segments(0).expect("gc retired");
    assert!(deleted.len() >= 2);
    for key in &rep.retired_keys {
        assert!(
            !store.exists(key).expect("check retired key deleted"),
            "retired key '{key}' must be deleted after gc"
        );
    }

    let deleted_tid = trace_hex(3, 0);
    let res_deleted = writer
        .query(&format!(
            "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{deleted_tid}'"
        ))
        .expect("query deleted trace after refresh + gc");
    assert_eq!(res_deleted.rows.len(), 0);

    let full = writer
        .query("SELECT trace_id, span_id, name FROM spans")
        .expect("full select after refresh + gc");
    assert_eq!(full.rows.len(), 7);
    for (batch, idx) in [(1, 0), (2, 1), (3, 1), (4, 0)] {
        let tid = trace_hex(batch, idx);
        let res = writer
            .query(&format!(
                "SELECT trace_id, span_id, name FROM spans WHERE trace_id = '{tid}'"
            ))
            .expect("trace_id select after refresh + gc");
        assert_eq!(res.rows.len(), 1, "missing trace_id '{tid}'");
    }
}


#[test]
fn apply_retention_compacted_duplicate_segment_id_expiry_by_file_across_apply_levels() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::storage::tiering::RetentionPolicy;

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level-{lvl}"),
        };
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = format!("primary-retention-dup-id/{label}");
        let writer_dir = TempDir::new(&format!("ret-dup-writer-{label}"));
        let comp_dir = TempDir::new(&format!("ret-dup-comp-{label}"));

        let mut cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
        cfg.cold_store = Some(Arc::clone(&store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.clone();
        let writer = TrajectDb::open(cfg).expect("open object_store_primary writer");

        // Flush two old segments (segment_id = 1 and 2).
        writer
            .ingest_spans(make_spans(1, 1, old_ns))
            .expect("ingest old batch 1");
        writer.flush().expect("flush old batch 1");
        writer
            .ingest_spans(make_spans(2, 1, old_ns))
            .expect("ingest old batch 2");
        writer.flush().expect("flush old batch 2");

        // External compaction merges them into a new compacted segment with segment_id = 3.
        let compactor = StatelessCompactor::new(
            format!("compactor-dup-ret-{label}"),
            Arc::clone(&store),
            &prefix,
            comp_dir.path(),
            None,
        )
        .expect("create compactor");
        let comp_rep = compactor
            .compact_once(2, 100_000)
            .expect("compact two old segments");
        assert!(comp_rep.committed, "{label}: compaction must commit");

        // Flush a fresh span before the writer refreshes its manifest so the new segment also
        // receives numeric segment_id = 3 while carrying a distinct remote key / local path.
        writer
            .ingest_spans(make_spans(3, 1, fresh_ns))
            .expect("ingest fresh batch 3");
        writer.flush().expect("flush fresh batch 3");

        let catalog = ManifestCatalog::new(Arc::clone(&store), &prefix);
        let manifest = catalog
            .load_latest()
            .expect("load latest manifest")
            .expect("manifest exists");
        let segs = manifest
            .all_segments(store.as_ref())
            .expect("list manifest segments");
        assert_eq!(segs.len(), 2, "{label}: expected 2 mounted manifest segments");
        assert_eq!(
            segs[0].segment_id, segs[1].segment_id,
            "{label}: compacted old segment and newly flushed segment must share segment_id"
        );
        assert_ne!(
            segs[0].object_key, segs[1].object_key,
            "{label}: duplicate-ID segments must have distinct object keys"
        );

        writer
            .set_retention_policy(RetentionPolicy {
                policy_id: "expire_1d".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: now,
            })
            .expect("set retention policy");

        let rep = {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            writer
                .apply_retention(None, None, Some(now))
                .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"))
        };

        let old_comp_key = comp_rep
            .output_key
            .clone()
            .expect("compacted output key");
        if matches!(apply_level, None | Some(3)) {
            assert_eq!(
                rep.get("expired").and_then(JsonValue::as_i64),
                Some(1),
                "{label}: expected expired=1: {rep:?}"
            );
            assert_eq!(
                rep.get("expired_spans").and_then(JsonValue::as_i64),
                Some(2),
                "{label}: level 3 must expire only the 2 old spans: {rep:?}"
            );
            assert_eq!(
                count_rows(&writer, "SELECT COUNT(*) FROM spans"),
                1,
                "{label}: only the fresh span must remain"
            );
            assert!(
                !store.exists(&old_comp_key).expect("check old compacted key"),
                "{label}: expired compacted object must be deleted"
            );
            let fresh_tid = trace_hex(3, 0);
            assert_eq!(
                count_rows(
                    &writer,
                    &format!("SELECT COUNT(*) FROM spans WHERE trace_id = '{fresh_tid}'")
                ),
                1,
                "{label}: fresh span trace must survive retention"
            );
            drop(writer);

            let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
            assert_eq!(
                count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
                1,
                "{label}: reopened store must keep only the fresh span"
            );
            assert_eq!(
                count_rows(
                    &reopened,
                    &format!("SELECT COUNT(*) FROM spans WHERE trace_id = '{fresh_tid}'")
                ),
                1,
                "{label}: reopened store must retain fresh trace"
            );

            let reader_dir = TempDir::new(&format!("ret-dup-reader-{label}"));
            let reader = open_primary_reader(reader_dir.path(), &store, &prefix);
            assert_eq!(
                count_rows(&reader, "SELECT COUNT(*) FROM spans"),
                1,
                "{label}: reader must see only the fresh span"
            );
        } else {
            assert_eq!(
                rep.get("expired_spans").and_then(JsonValue::as_i64),
                Some(3),
                "{label}: below level 3 numeric segment_id logs all 3 spans across both files: {rep:?}"
            );
            drop(writer);

            let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
            assert_eq!(
                count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
                0,
                "{label}: below level 3 replay removes all 3 logged spans without startup error"
            );
        }
    }
}


fn make_user_spans(batch: u64, count: u64, base_ns: u64, user_id: &str) -> Vec<Span> {
    let mut spans = make_spans(batch, count, base_ns);
    for sp in &mut spans {
        sp.user_id = user_id.to_string();
    }
    spans
}

fn open_primary_writer(
    dir: &Path,
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    primary: bool,
) -> TrajectDb {
    let mut cfg = DbConfig::new(dir).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(store));
    cfg.object_store_primary = primary;
    cfg.object_store_prefix = prefix.to_string();
    TrajectDb::open(cfg).expect("open writer")
}

fn open_primary_reader(dir: &Path, store: &Arc<dyn ObjectStore>, prefix: &str) -> TrajectDb {
    let mut cfg = DbConfig::new(dir).with_manifest_poll_interval_ms(60_000);
    cfg.read_only = true;
    cfg.cold_store = Some(Arc::clone(store));
    cfg.object_store_prefix = prefix.to_string();
    TrajectDb::open(cfg).expect("open reader")
}

#[test]
fn apply_retention_object_store_primary_retires_expired_manifest_segments() {
    use trajectdb::storage::tiering::RetentionPolicy;

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let fresh_ns = now.saturating_sub(60 * 1_000_000_000);

    let cases = [
        ("basic", "primary-retention/basic", false, false),
        ("empty_prefix", "", false, false),
        ("local_copy_restored", "primary-retention/local-copy", true, false),
        ("primary_off_during_run", "primary-retention/primary-off", false, true),
    ];

    for (label, prefix, restore_local_copy, primary_off_during_run) in cases {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let writer_dir = TempDir::new(&format!("ret-osp-1-writer-{label}"));
        let reader_dir = TempDir::new(&format!("ret-osp-1-reader-{label}"));

        let mut writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        writer
            .ingest_spans(make_spans(1, 1, old_ns))
            .expect("ingest old span");
        writer.flush().expect("flush old span");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let first_segs = catalog
            .load_latest()
            .expect("load manifest after first flush")
            .expect("manifest exists")
            .all_segments(store.as_ref())
            .expect("all_segments after first flush");
        assert_eq!(first_segs.len(), 1, "{label}: expected 1 initial segment");
        let old_entry = first_segs[0].clone();

        writer
            .ingest_spans(make_spans(2, 1, fresh_ns))
            .expect("ingest fresh span");
        writer.flush().expect("flush fresh span");

        let local_copy_path = writer_dir
            .path()
            .join("segments")
            .join(&old_entry.filename);
        if restore_local_copy {
            let old_bytes = store
                .get(&old_entry.object_key)
                .expect("read old segment bytes for local copy");
            fs::write(&local_copy_path, old_bytes).expect("restore local segment copy");
            assert!(local_copy_path.exists(), "{label}: local copy must exist");
        }

        if primary_off_during_run {
            drop(writer);
            writer = open_primary_writer(writer_dir.path(), &store, prefix, false);
        }

        writer
            .set_retention_policy(RetentionPolicy {
                policy_id: "expire_1d".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: now,
            })
            .expect("set retention policy");

        let rep = writer
            .apply_retention(None, None, Some(now))
            .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"));
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "{label}: expected expired=1: {rep:?}"
        );
        assert_eq!(
            rep.get("expired_spans").and_then(JsonValue::as_i64),
            Some(1),
            "{label}: expected expired_spans=1: {rep:?}"
        );
        assert!(
            !store
                .exists(&old_entry.object_key)
                .expect("check expired object deleted"),
            "{label}: expired remote object must be deleted"
        );
        if restore_local_copy {
            assert!(
                !local_copy_path.exists(),
                "{label}: restored local segment copy must be unlinked"
            );
        }

        let after_segs = catalog
            .load_latest()
            .expect("load latest manifest after retention")
            .expect("manifest exists after retention")
            .all_segments(store.as_ref())
            .expect("all_segments after retention");
        assert_eq!(
            after_segs.len(),
            1,
            "{label}: remote manifest must list only the surviving segment"
        );
        assert!(
            after_segs.iter().all(|s| s.object_key != old_entry.object_key),
            "{label}: remote manifest must retire the expired segment"
        );
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
            1,
            "{label}: reopened writer must see 1 surviving row"
        );
        let fresh_tid = trace_hex(2, 0);
        assert_eq!(
            count_rows(
                &reopened,
                &format!("SELECT COUNT(*) FROM spans WHERE trace_id = '{fresh_tid}'")
            ),
            1,
            "{label}: reopened writer must retain fresh trace"
        );

        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans"),
            1,
            "{label}: reader must see 1 surviving row"
        );
    }
}

#[test]
fn apply_retention_object_store_primary_mixed_segment_rewrites_manifest_across_levels() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    for apply_level in [None, Some(1u32), Some(2u32), Some(3u32)] {
        let label = match apply_level {
            None => "direct".to_string(),
            Some(lvl) => format!("level-{lvl}"),
        };
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = format!("primary-retention-mixed/{label}");
        let writer_dir = TempDir::new(&format!("ret-osp-2-writer-{label}"));
        let reader_dir = TempDir::new(&format!("ret-osp-2-reader-{label}"));

        let writer = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        let mut mixed = make_user_spans(1, 5, old_ns, "keep");
        mixed.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(mixed).expect("ingest mixed spans");
        writer.flush().expect("flush mixed segment");

        let catalog = ManifestCatalog::new(Arc::clone(&store), &prefix);
        let old_segs = catalog
            .load_latest()
            .expect("load initial manifest")
            .expect("manifest exists")
            .all_segments(store.as_ref())
            .expect("all_segments");
        assert_eq!(old_segs.len(), 1, "{label}: expected 1 initial segment");
        let old_key = old_segs[0].object_key.clone();

        writer
            .set_retention_policy(RetentionPolicy {
                policy_id: "expire_1d_keep".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: vec![RetentionRule {
                    rule_id: "keep_user".into(),
                    match_field: "user_id".into(),
                    match_value: Some("keep".into()),
                    warm_after_secs: None,
                    cold_after_secs: None,
                    tape_after_secs: None,
                    expire_after_secs: None,
                    never_expire: true,
                }],
                created_ns: now,
            })
            .expect("set retention policy");

        {
            let _scope = apply_level.map(ApplyLevelScope::enter);
            writer
                .apply_retention(None, None, Some(now))
                .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"));
        }
        writer
            .flush()
            .unwrap_or_else(|e| panic!("{label}: post-retention flush failed: {e}"));

        assert!(
            !store.exists(&old_key).expect("check old mixed object deleted"),
            "{label}: replaced mixed object must be deleted"
        );
        let after_segs = catalog
            .load_latest()
            .expect("load post-retention manifest")
            .expect("manifest exists")
            .all_segments(store.as_ref())
            .expect("all_segments");
        assert_eq!(after_segs.len(), 1, "{label}: expected 1 replacement segment");
        assert_ne!(
            after_segs[0].object_key, old_key,
            "{label}: manifest must reference replacement segment"
        );

        let reader = open_primary_reader(reader_dir.path(), &store, &prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5,
            "{label}: reader must see 5 kept spans"
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0,
            "{label}: reader must see 0 expired spans"
        );
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5,
            "{label}: reopened writer must see 5 kept spans"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0,
            "{label}: reopened writer must see 0 expired spans"
        );
    }
}

#[test]
fn apply_retention_object_store_primary_put_failure_returns_storage_and_retries() {
    use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    for with_mixed in [true, false] {
        let label = if with_mixed {
            "mixed_and_full"
        } else {
            "full_only"
        };
        let toggle = Arc::new(TogglePutFailStore::new());
        let store: Arc<dyn ObjectStore> = toggle.clone();
        let prefix = format!("primary-retention-put-fail/{label}");
        let writer_dir = TempDir::new(&format!("ret-osp-3-writer-{label}"));
        let reader_dir = TempDir::new(&format!("ret-osp-3-reader-{label}"));

        let writer = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        if with_mixed {
            let mut mixed = make_user_spans(1, 5, old_ns, "keep");
            mixed.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
            writer.ingest_spans(mixed).expect("ingest mixed spans");
            writer.flush().expect("flush mixed segment");
        }
        writer
            .ingest_spans(make_user_spans(3, 2, old_ns + 20_000, "old"))
            .expect("ingest fully expired spans");
        writer.flush().expect("flush fully expired segment");

        let catalog = ManifestCatalog::new(Arc::clone(&store), &prefix);
        let before_manifest = catalog
            .load_latest()
            .expect("load manifest before failure")
            .expect("manifest exists");
        let before_keys: Vec<String> = before_manifest
            .all_segments(store.as_ref())
            .expect("all_segments before failure")
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        let expected_before_rows = if with_mixed { 12 } else { 2 };

        writer
            .set_retention_policy(RetentionPolicy {
                policy_id: "expire_1d_fail_put".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(86_400),
                keep_eval_scores_forever: true,
                rules: vec![RetentionRule {
                    rule_id: "keep_user".into(),
                    match_field: "user_id".into(),
                    match_value: Some("keep".into()),
                    warm_after_secs: None,
                    cold_after_secs: None,
                    tape_after_secs: None,
                    expire_after_secs: None,
                    never_expire: true,
                }],
                created_ns: now,
            })
            .expect("set retention policy");

        toggle.set_fail_puts(true);
        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("retention must fail when object-store PUTs fail");
        assert!(
            matches!(err, DbError::Storage(_)),
            "{label}: expected DbError::Storage, got {err:?}"
        );

        let after_fail_manifest = catalog
            .load_latest()
            .expect("load manifest after failed retention")
            .expect("manifest exists");
        assert_eq!(
            after_fail_manifest.epoch, before_manifest.epoch,
            "{label}: failed retention must not advance manifest epoch"
        );
        for key in &before_keys {
            assert!(
                store.exists(key).expect("check original object exists"),
                "{label}: original object '{key}' must remain after failed retention"
            );
        }
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans"),
            expected_before_rows,
            "{label}: failed retention must leave rows unchanged"
        );

        toggle.set_fail_puts(false);
        writer
            .apply_retention(None, None, Some(now))
            .unwrap_or_else(|e| panic!("{label}: retry after restoring PUTs failed: {e}"));
        writer.flush().expect("post-retry flush");

        for key in &before_keys {
            assert!(
                !store.exists(key).expect("check expired object deleted after retry"),
                "{label}: old object '{key}' must be deleted after retry"
            );
        }

        let expected_keep = if with_mixed { 5 } else { 0 };
        let reader = open_primary_reader(reader_dir.path(), &store, &prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            expected_keep,
            "{label}: reader keep count mismatch"
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0,
            "{label}: reader old count mismatch"
        );
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            expected_keep,
            "{label}: reopened keep count mismatch"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0,
            "{label}: reopened old count mismatch"
        );
    }
}

#[test]
fn apply_retention_object_store_primary_branch_pinned_then_dropped_removes_all_artifacts() {
    use trajectdb::storage::tiering::RetentionPolicy;

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "primary-retention-branch/pin-drop";
    let writer_dir = TempDir::new("ret-osp-5-writer");
    let reader_dir = TempDir::new("ret-osp-5-reader");

    let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
    let mut old_spans = make_spans(1, 1, old_ns);
    old_spans[0]
        .attributes
        .insert("tenant_id".into(), JsonValue::String("t-pin".into()));
    writer.ingest_spans(old_spans).expect("ingest old span");
    writer.flush().expect("flush old span");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let segs_before = catalog
        .load_latest()
        .expect("load initial manifest")
        .expect("manifest exists")
        .all_segments(store.as_ref())
        .expect("all_segments");
    assert_eq!(segs_before.len(), 1);
    let old_entry = segs_before[0].clone();
    let seg_placeholder = writer_dir
        .path()
        .join("segments")
        .join(&old_entry.filename);
    let tdv_path = tdv_path_for_segment(&seg_placeholder);

    writer
        .create_branch("pin_old", None, "t-pin", "pin expired segment")
        .expect("create branch");
    writer
        .set_retention_policy(RetentionPolicy {
            policy_id: "expire_1d_branch".into(),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: Some(86_400),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .expect("set retention policy");

    writer
        .apply_retention(None, None, Some(now))
        .expect("first retention while branch pinned");
    assert!(
        tdv_path.exists(),
        "branch-pinned retention must create .tdv at {}",
        tdv_path.display()
    );
    assert!(
        store.exists(&old_entry.object_key).expect("check pinned object"),
        "branch-pinned segment remote object must stay present"
    );
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM spans"), 0);

    writer
        .drop_branch("pin_old", "t-pin")
        .expect("drop branch");

    let rep2 = writer
        .apply_retention(None, None, Some(now))
        .expect("second retention after branch drop");
    assert_eq!(
        rep2.get("expired").and_then(JsonValue::as_i64),
        Some(0),
        "reclaiming zero-live segment must not double-count expired: {rep2:?}"
    );
    assert_eq!(
        rep2.get("expired_spans").and_then(JsonValue::as_i64),
        Some(0),
        "reclaiming zero-live segment must not log expired spans again: {rep2:?}"
    );

    let segs_after = catalog
        .load_latest()
        .expect("load manifest after second retention")
        .expect("manifest exists")
        .all_segments(store.as_ref())
        .expect("all_segments after second retention");
    assert!(
        segs_after.iter().all(|s| s.object_key != old_entry.object_key),
        "manifest must retire the zero-live segment after branch drop"
    );
    assert!(
        !store
            .exists(&old_entry.object_key)
            .expect("check remote object deleted"),
        "remote object must be deleted after branch drop"
    );
    assert!(
        !tdv_path.exists(),
        ".tdv sidecar must be unlinked after branch drop at {}",
        tdv_path.display()
    );
    drop(writer);

    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans"), 0);

    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans"), 0);
}

struct FailManifestReadsStore {
    inner: InMemoryObjectStore,
}

impl FailManifestReadsStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
        }
    }

    fn reject_if_manifest(key: &str) -> trajectdb::Result<()> {
        if key.contains("/manifests/") {
            return Err(DbError::Storage(format!(
                "unexpected manifest access on plain cold tier: {key}"
            )));
        }
        Ok(())
    }
}

impl ObjectStore for FailManifestReadsStore {
    fn uri_root(&self) -> trajectdb::Result<Option<String>> {
        self.inner.uri_root()
    }
    fn put(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<()> {
        Self::reject_if_manifest(key)?;
        self.inner.put(key, bytes)
    }
    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<bool> {
        Self::reject_if_manifest(key)?;
        self.inner.put_if_none_match(key, bytes)
    }
    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        Self::reject_if_manifest(key)?;
        self.inner.get(key)
    }
    fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        Self::reject_if_manifest(key)?;
        self.inner.head_size(key)
    }
    fn last_modified_secs(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        Self::reject_if_manifest(key)?;
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end: u64) -> trajectdb::Result<Vec<u8>> {
        Self::reject_if_manifest(key)?;
        self.inner.get_range(key, start, end)
    }
    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        Self::reject_if_manifest(key)?;
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        Self::reject_if_manifest(key)?;
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        Self::reject_if_manifest(prefix)?;
        self.inner.list(prefix)
    }
}

#[test]
fn apply_retention_plain_cold_tier_succeeds_when_manifest_reads_fail() {
    use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let store: Arc<dyn ObjectStore> = Arc::new(FailManifestReadsStore::new());
    let dir = TempDir::new("ret-plain-cold-guard");

    let mut cfg = DbConfig::new(dir.path()).with_manifest_poll_interval_ms(60_000);
    cfg.cold_store = Some(Arc::clone(&store));
    cfg.object_store_primary = false;
    let db = TrajectDb::open(cfg.clone()).expect("open plain cold tier db");

    let mut mixed = make_user_spans(1, 5, old_ns, "keep");
    mixed.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
    db.ingest_spans(mixed).expect("ingest mixed cold spans");
    db.flush().expect("flush mixed segment");
    db.ingest_spans(make_user_spans(3, 2, old_ns + 20_000, "old"))
        .expect("ingest expired cold spans");
    db.flush().expect("flush expired segment");

    db.set_retention_policy(RetentionPolicy {
        policy_id: "to_cold".into(),
        warm_after_secs: None,
        cold_after_secs: Some(60),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    })
    .expect("set cold tier policy");
    db.apply_retention(None, None, Some(now))
        .expect("offload segments to plain cold tier");
    assert_eq!(
        store.list("cold/").expect("list cold objects").len(),
        2,
        "expected 2 offloaded plain cold objects"
    );

    db.set_retention_policy(RetentionPolicy {
        policy_id: "expire_plain_cold".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(86_400),
        keep_eval_scores_forever: true,
        rules: vec![RetentionRule {
            rule_id: "keep_user".into(),
            match_field: "user_id".into(),
            match_value: Some("keep".into()),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: None,
            never_expire: true,
        }],
        created_ns: now,
    })
    .expect("set expiry policy");

    db.apply_retention(None, None, Some(now))
        .expect("plain cold tier retention must succeed without touching /manifests/");
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
    assert!(
        store.list("cold/").expect("list cold objects after expiry").is_empty(),
        "plain cold objects must be removed after expiry"
    );
    drop(db);

    let reopened = TrajectDb::open(cfg).expect("reopen plain cold tier db");
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
}

fn retention_keep_policy_1d(now: u64) -> trajectdb::storage::tiering::RetentionPolicy {
    use trajectdb::storage::tiering::{RetentionPolicy, RetentionRule};
    RetentionPolicy {
        policy_id: "expire_1d_keep".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(86_400),
        keep_eval_scores_forever: true,
        rules: vec![RetentionRule {
            rule_id: "keep_user".into(),
            match_field: "user_id".into(),
            match_value: Some("keep".into()),
            warm_after_secs: None,
            cold_after_secs: None,
            tape_after_secs: None,
            expire_after_secs: None,
            never_expire: true,
        }],
        created_ns: now,
    }
}

fn retention_expire_only_policy_1d(now: u64) -> trajectdb::storage::tiering::RetentionPolicy {
    use trajectdb::storage::tiering::RetentionPolicy;
    RetentionPolicy {
        policy_id: "expire_1d".into(),
        warm_after_secs: None,
        cold_after_secs: None,
        tape_after_secs: None,
        expire_after_secs: Some(86_400),
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now,
    }
}

type KeyHook = Arc<dyn Fn(&str) + Send + Sync>;

struct RetentionHookStore {
    inner: Arc<InMemoryObjectStore>,
    on_before_manifest_cas: Mutex<Option<KeyHook>>,
    on_after_manifest_cas_ok: Mutex<Option<KeyHook>>,
    on_failing_manifest_get: Mutex<Option<KeyHook>>,
    on_get_range: Mutex<Option<KeyHook>>,
    fail_delete_perm: AtomicBool,
    fail_put_io: AtomicBool,
    fail_get_io: AtomicBool,
    /// When set, the next `put_if_none_match` on a manifest key writes to `inner`,
    /// arms `fail_next_manifest_get_once`, and returns either `Err(Io)` (`mode = 1`)
    /// or `Ok(false)` (`mode = 2`).
    ambiguous_manifest_cas_mode: AtomicU64,
    fail_next_manifest_get_once: AtomicBool,
    fail_manifest_get_forever_key: Mutex<Option<String>>,
    fail_all_manifest_gets: AtomicBool,
    /// Mode-2 slow PUT simulation: stashes round 1's manifest PUT without writing yet, returns
    /// `Ok(false)`, and materializes it only after round 2 has looked (`delayed_put_seen_gets >= 2`).
    delay_next_manifest_put_mode2: AtomicBool,
    pending_delayed_manifest_put: Mutex<Option<(String, Vec<u8>)>>,
    delayed_put_seen_gets: AtomicU64,
    delayed_put_landed: AtomicBool,
    deleted_keys: Mutex<Vec<String>>,
}

impl RetentionHookStore {
    fn new(inner: Arc<InMemoryObjectStore>) -> Self {
        Self {
            inner,
            on_before_manifest_cas: Mutex::new(None),
            on_after_manifest_cas_ok: Mutex::new(None),
            on_failing_manifest_get: Mutex::new(None),
            on_get_range: Mutex::new(None),
            fail_delete_perm: AtomicBool::new(false),
            fail_put_io: AtomicBool::new(false),
            fail_get_io: AtomicBool::new(false),
            ambiguous_manifest_cas_mode: AtomicU64::new(0),
            fail_next_manifest_get_once: AtomicBool::new(false),
            fail_manifest_get_forever_key: Mutex::new(None),
            fail_all_manifest_gets: AtomicBool::new(false),
            delay_next_manifest_put_mode2: AtomicBool::new(false),
            pending_delayed_manifest_put: Mutex::new(None),
            delayed_put_seen_gets: AtomicU64::new(0),
            delayed_put_landed: AtomicBool::new(false),
            deleted_keys: Mutex::new(Vec::new()),
        }
    }

    fn is_manifest_version_key(key: &str) -> bool {
        key.contains("/manifests/v") && key.ends_with(".json")
    }
}

impl ObjectStore for RetentionHookStore {
    fn uri_root(&self) -> trajectdb::Result<Option<String>> {
        self.inner.uri_root()
    }

    fn put(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<()> {
        if self.fail_put_io.load(Ordering::Acquire) {
            return Err(DbError::Io(std::io::Error::other("simulated put io error")));
        }
        self.inner.put(key, bytes)
    }

    fn put_if_none_match(&self, key: &str, bytes: &[u8]) -> trajectdb::Result<bool> {
        if self.fail_put_io.load(Ordering::Acquire) {
            return Err(DbError::Io(std::io::Error::other("simulated cas io error")));
        }
        if Self::is_manifest_version_key(key) {
            let hook = self.on_before_manifest_cas.lock().unwrap().clone();
            if let Some(h) = hook {
                h(key);
            }
            if self.delayed_put_seen_gets.load(Ordering::Acquire) >= 2 {
                let pending = self.pending_delayed_manifest_put.lock().unwrap().take();
                if let Some((stashed_key, stashed_bytes)) = pending {
                    let _ = self.inner.put_if_none_match(&stashed_key, &stashed_bytes)?;
                    self.delayed_put_landed.store(true, Ordering::Release);
                }
            }
            if self
                .delay_next_manifest_put_mode2
                .swap(false, Ordering::AcqRel)
            {
                *self.pending_delayed_manifest_put.lock().unwrap() =
                    Some((key.to_string(), bytes.to_vec()));
                self.delayed_put_seen_gets.store(0, Ordering::Release);
                self.delayed_put_landed.store(false, Ordering::Release);
                return Ok(false);
            }
            let mode = self.ambiguous_manifest_cas_mode.swap(0, Ordering::AcqRel);
            if mode == 1 {
                let _ = self.inner.put_if_none_match(key, bytes)?;
                self.fail_next_manifest_get_once
                    .store(true, Ordering::Release);
                return Err(DbError::Io(std::io::Error::other(
                    "simulated ambiguous manifest write error",
                )));
            }
            if mode == 2 {
                let _ = self.inner.put_if_none_match(key, bytes)?;
                self.fail_next_manifest_get_once
                    .store(true, Ordering::Release);
                return Ok(false);
            }
        }
        let ok = self.inner.put_if_none_match(key, bytes)?;
        if ok && Self::is_manifest_version_key(key) {
            let hook = self.on_after_manifest_cas_ok.lock().unwrap().clone();
            if let Some(h) = hook {
                h(key);
            }
        }
        Ok(ok)
    }

    fn get(&self, key: &str) -> trajectdb::Result<Vec<u8>> {
        if self.fail_get_io.load(Ordering::Acquire) {
            return Err(DbError::Io(std::io::Error::other("simulated get io error")));
        }
        if Self::is_manifest_version_key(key) {
            let matches_pending = self
                .pending_delayed_manifest_put
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|(k, _)| k == key);
            if matches_pending {
                self.delayed_put_seen_gets.fetch_add(1, Ordering::AcqRel);
            }
            let fail_once = self
                .fail_next_manifest_get_once
                .swap(false, Ordering::AcqRel);
            let fail_forever = self.fail_all_manifest_gets.load(Ordering::Acquire)
                || self
                    .fail_manifest_get_forever_key
                    .lock()
                    .unwrap()
                    .as_deref()
                    == Some(key);
            if fail_once || fail_forever {
                let hook = self.on_failing_manifest_get.lock().unwrap().clone();
                if let Some(h) = hook {
                    h(key);
                }
                return Err(DbError::Io(std::io::Error::other(
                    "simulated manifest readback error",
                )));
            }
        }
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> trajectdb::Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn get_range(&self, key: &str, start: u64, end: u64) -> trajectdb::Result<Vec<u8>> {
        if self.fail_get_io.load(Ordering::Acquire) {
            return Err(DbError::Io(std::io::Error::other(
                "simulated get_range io error",
            )));
        }
        let hook = self.on_get_range.lock().unwrap().clone();
        if let Some(h) = hook {
            h(key);
        }
        self.inner.get_range(key, start, end)
    }

    fn exists(&self, key: &str) -> trajectdb::Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> trajectdb::Result<()> {
        if self.fail_delete_perm.load(Ordering::Acquire) {
            return Err(DbError::PermissionDenied(format!(
                "simulated 403 delete refusal for {key}"
            )));
        }
        self.deleted_keys.lock().unwrap().push(key.to_string());
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> trajectdb::Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn apply_retention_compacted_stale_manifest_refreshes_and_retries() {
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    for (label, with_rules, hook_during_run) in [
        ("with_rules_before", true, false),
        ("without_rules_before", false, false),
        ("with_rules_hook_before_cas", true, true),
        ("without_rules_hook_before_cas", false, true),
    ] {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = format!("ret-stale-compact/{label}");
        let writer_dir = TempDir::new(&format!("ret-stale-w-{label}"));
        let reader_dir = TempDir::new(&format!("ret-stale-r-{label}"));
        let comp_dir = TempDir::new(&format!("ret-stale-c-{label}"));

        let writer = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        let mut spans_a = make_user_spans(1, 5, old_ns, "keep");
        spans_a.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans_a).expect("ingest file A");
        writer.flush().expect("flush file A");

        // Small file B in the same hour as A.
        writer
            .ingest_spans(make_user_spans(3, 1, old_ns + 20_000, "old"))
            .expect("ingest file B");
        writer.flush().expect("flush file B");

        let compactor_store: Arc<dyn ObjectStore> = Arc::clone(&mem) as Arc<dyn ObjectStore>;
        let compactor = Arc::new(
            StatelessCompactor::new(
                format!("comp-{label}"),
                compactor_store,
                &prefix,
                comp_dir.path(),
                None,
            )
            .expect("create compactor"),
        );

        let hook_fired = Arc::new(AtomicBool::new(false));
        if hook_during_run {
            let fired = Arc::clone(&hook_fired);
            let comp = Arc::clone(&compactor);
            *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
                if !fired.swap(true, Ordering::AcqRel) {
                    let rep = comp
                        .compact_once(2, 100_000)
                        .expect("hook compact_once between lock and manifest CAS");
                    assert!(rep.committed, "hook compact_once must commit");
                }
            }));
        } else {
            let rep = compactor
                .compact_once(2, 100_000)
                .expect("compact A + B before retention");
            assert!(rep.committed, "{label}: pre-run compact_once must commit");
            // Do NOT flush after compaction so writer holds stale mounted A + B.
        }

        let policy = if with_rules {
            retention_keep_policy_1d(now)
        } else {
            retention_expire_only_policy_1d(now)
        };
        writer.set_retention_policy(policy).expect("set policy");
        writer
            .apply_retention(None, None, Some(now))
            .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"));

        if hook_during_run {
            assert!(
                hook_fired.load(Ordering::Acquire),
                "{label}: store hook must have fired before manifest CAS"
            );
        }

        let expected_keep = if with_rules { 5 } else { 0 };
        let check_counts = |db: &TrajectDb, stage: &str| {
            assert_eq!(
                count_rows(db, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
                expected_keep,
                "{label} ({stage}): keep row count mismatch"
            );
            assert_eq!(
                count_rows(db, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
                0,
                "{label} ({stage}): old row count must be 0"
            );
            assert_eq!(
                count_rows(
                    db,
                    "SELECT COUNT(DISTINCT span_id) FROM spans WHERE user_id = 'keep'"
                ),
                expected_keep,
                "{label} ({stage}): each keep span must appear once"
            );
            assert_eq!(
                count_rows(db, "SELECT COUNT(*) FROM spans"),
                expected_keep,
                "{label} ({stage}): total span count mismatch"
            );
        };

        check_counts(&writer, "writer");
        let reader = open_primary_reader(reader_dir.path(), &store, &prefix);
        check_counts(&reader, "reader");
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        check_counts(&reopened, "reopen");

        // Ensure no unreferenced replacement object uploaded by the aborted attempt was left behind.
        let catalog = ManifestCatalog::new(Arc::clone(&store), &prefix);
        let latest = catalog
            .load_latest()
            .expect("load latest")
            .expect("manifest exists");
        let listed_keys: std::collections::HashSet<String> = latest
            .all_segments(store.as_ref())
            .expect("all_segments")
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        if with_rules {
            assert_eq!(
                listed_keys.len(),
                1,
                "{label}: expected 1 active segment on manifest, got {listed_keys:?}"
            );
        } else {
            assert!(
                listed_keys.is_empty(),
                "{label}: expected 0 active segments on manifest, got {listed_keys:?}"
            );
        }
        let bucket_tseg_keys: Vec<String> = mem
            .list(&format!("{prefix}/segments/"))
            .expect("list bucket segments")
            .into_iter()
            .filter(|k| k.ends_with(".tseg"))
            .collect();
        let retired_keys: std::collections::HashSet<String> = latest
            .retired_segments
            .iter()
            .map(|r| r.object_key.clone())
            .collect();
        for key in &bucket_tseg_keys {
            assert!(
                listed_keys.contains(key) || retired_keys.contains(key),
                "{label}: orphan unreferenced segment '{key}' leaked in bucket"
            );
        }
    }
}

#[test]
fn apply_retention_ambiguous_manifest_commit_and_local_manifest_retry() {
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    // Case A: store writes manifest, answers with an error, and fails next read once;
    // immediate retry sees 5 and 0 and one replacement on the list.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-ambig/err-then-retry";
        let writer_dir = TempDir::new("ret-ambig-err-w");
        let reader_dir = TempDir::new("ret-ambig-err-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");

        hook_store
            .ambiguous_manifest_cas_mode
            .store(1, Ordering::Release);
        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("ambiguous manifest write error must fail first run");
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected Storage error, got {err:?}"
        );

        // Run again at once.
        writer
            .apply_retention(None, None, Some(now))
            .expect("immediate retry must succeed");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let latest = catalog.load_latest().unwrap().unwrap();
        let segs = latest.all_segments(store.as_ref()).unwrap();
        assert_eq!(segs.len(), 1, "expected exactly 1 replacement on the list");
        assert!(store.exists(&segs[0].object_key).unwrap());

        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
    }

    // Case B: store writes manifest, answers Ok(false) ("not written"), and fails next read once;
    // replacement object still exists and reopen works.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-ambig/ok-false";
        let writer_dir = TempDir::new("ret-ambig-false-w");
        let reader_dir = TempDir::new("ret-ambig-false-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");

        hook_store
            .ambiguous_manifest_cas_mode
            .store(2, Ordering::Release);
        writer
            .apply_retention(None, None, Some(now))
            .expect("Ok(false) after own write must resolve cleanly");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let latest = catalog.load_latest().unwrap().unwrap();
        let segs = latest.all_segments(store.as_ref()).unwrap();
        assert_eq!(segs.len(), 1, "expected 1 replacement on the list");
        assert!(
            store.exists(&segs[0].object_key).unwrap(),
            "replacement object must still exist in bucket"
        );

        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
    }

    // Case C: local MANIFEST cannot be written once right after remote manifest commit;
    // run again at once: 5 and 0, one replacement on the list, reopen works.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-ambig/local-manifest-fail";
        let writer_dir = TempDir::new("ret-ambig-local-w");
        let reader_dir = TempDir::new("ret-ambig-local-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");

        let manifest_tmp_blocker = writer_dir.path().join("segments").join("MANIFEST.tmp");
        let blocker_path = manifest_tmp_blocker.clone();
        let armed = Arc::new(AtomicBool::new(true));
        *hook_store.on_after_manifest_cas_ok.lock().unwrap() = Some(Arc::new(move |_| {
            if armed.swap(false, Ordering::AcqRel) {
                let _ = fs::remove_file(&blocker_path);
                fs::create_dir_all(&blocker_path).expect("block local MANIFEST.tmp with dir");
            }
        }));

        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("unwritable local MANIFEST must fail first run");
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected Storage error on local MANIFEST failure, got {err:?}"
        );
        fs::remove_dir_all(&manifest_tmp_blocker).expect("unblock local MANIFEST.tmp");

        writer
            .apply_retention(None, None, Some(now))
            .expect("immediate retry after local MANIFEST unblock must succeed");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let latest = catalog.load_latest().unwrap().unwrap();
        let segs = latest.all_segments(store.as_ref()).unwrap();
        assert_eq!(segs.len(), 1, "expected exactly 1 replacement on the list");
        assert!(store.exists(&segs[0].object_key).unwrap());

        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
    }
}

#[test]
fn apply_retention_manifest_refresh_preserves_in_flight_custom_table_row() {
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "ret-custom-table-preserve";
    let writer_dir = TempDir::new("ret-ct-w");
    let comp_dir = TempDir::new("ret-ct-c");

    let writer = Arc::new(open_primary_writer(writer_dir.path(), &store, prefix, true));
    writer
        .query("CREATE TABLE ret_notes (id Int64, body String) ENGINE = MergeTree ORDER BY id")
        .expect("create custom table");
    writer
        .query("INSERT INTO ret_notes VALUES (1, 'published')")
        .expect("insert initial custom row");

    let mut spans_a = make_user_spans(1, 5, old_ns, "keep");
    spans_a.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
    writer.ingest_spans(spans_a).expect("ingest A");
    writer.flush().expect("flush A");
    writer
        .ingest_spans(make_user_spans(3, 1, old_ns + 20_000, "old"))
        .expect("ingest B");
    writer.flush().expect("flush B");

    // Compact A + B from the store hook between Phase 3 lock acquisition and the manifest CAS
    // (strictly AFTER `apply_retention_once`'s initial `flush()` has finished) so the retry path
    // MUST invoke `refresh_primary_manifest_if_newer_with_mode` and load the compacted segment.
    let compactor = Arc::new(
        StatelessCompactor::new(
            "comp-ct-preserve",
            Arc::clone(&mem) as Arc<dyn ObjectStore>,
            prefix,
            comp_dir.path(),
            None,
        )
        .expect("create compactor"),
    );
    let comp_key_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let compacted_once = Arc::new(AtomicBool::new(false));
    {
        let comp = Arc::clone(&compactor);
        let key_slot = Arc::clone(&comp_key_slot);
        let flag = Arc::clone(&compacted_once);
        *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
            if !flag.swap(true, Ordering::AcqRel) {
                let comp_rep = comp.compact_once(2, 100_000).expect("hook compact A + B");
                assert!(comp_rep.committed);
                *key_slot.lock().unwrap() = comp_rep.output_key;
            }
        }));
    }

    let inserted_during_run = Arc::new(AtomicBool::new(false));
    let weak_writer = Arc::downgrade(&writer);
    let inserted_flag = Arc::clone(&inserted_during_run);
    let target_key_slot = Arc::clone(&comp_key_slot);
    *hook_store.on_get_range.lock().unwrap() = Some(Arc::new(move |key| {
        let matches_compacted = target_key_slot
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|tk| tk == key);
        if matches_compacted
            && !inserted_flag.swap(true, Ordering::AcqRel)
            && let Some(db) = weak_writer.upgrade()
        {
            db.query("INSERT INTO ret_notes VALUES (2, 'during_retention')")
                .expect("insert custom table row during retention manifest refresh");
        }
    }));

    writer
        .set_retention_policy(retention_keep_policy_1d(now))
        .expect("set policy");
    writer
        .apply_retention(None, None, Some(now))
        .expect("apply_retention with in-flight custom table insert");

    assert!(
        inserted_during_run.load(Ordering::Acquire),
        "store hook must have inserted the custom-table row during refresh"
    );
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM ret_notes WHERE id = 2"),
        1,
        "custom-table row inserted during retention run must survive refresh"
    );
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM ret_notes"), 2);

    writer.flush().expect("next flush after retention");
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM ret_notes WHERE id = 2"),
        1,
        "custom-table row must survive next flush"
    );
    assert_eq!(count_rows(&writer, "SELECT COUNT(*) FROM ret_notes"), 2);
    drop(writer);

    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM ret_notes WHERE id = 2"),
        1,
        "custom-table row must survive reopen"
    );
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM ret_notes"), 2);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
}

#[test]
fn apply_retention_primary_off_compacted_segment_preserves_plain_cold_file() {
    use trajectdb::storage::tiering::RetentionPolicy;

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let cold_d_ns = now.saturating_sub(120 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let store: Arc<dyn ObjectStore> = Arc::clone(&mem) as Arc<dyn ObjectStore>;
    let prefix = "ret-primary-off-plain-cold";
    let writer_dir = TempDir::new("ret-poff-w");
    let comp_dir = TempDir::new("ret-poff-c");

    // Step 1: Publish A (5 keep, 5 old) and small file B in primary mode.
    {
        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans_a = make_user_spans(1, 5, old_ns, "keep");
        spans_a.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans_a).expect("ingest A");
        writer.flush().expect("flush A");
        writer
            .ingest_spans(make_user_spans(3, 1, old_ns + 20_000, "old"))
            .expect("ingest B");
        writer.flush().expect("flush B");
    }

    // Step 2: Reopen with primary mode OFF and add a plain cold file D.
    let writer = open_primary_writer(writer_dir.path(), &store, prefix, false);
    writer
        .ingest_spans(make_user_spans(4, 3, cold_d_ns, "cold_d"))
        .expect("ingest plain cold file D");
    writer.flush().expect("flush D");
    writer
        .set_retention_policy(RetentionPolicy {
            policy_id: "tier_d_cold".into(),
            warm_after_secs: None,
            cold_after_secs: Some(60),
            tape_after_secs: None,
            expire_after_secs: None,
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .expect("set cold tier policy");
    let cold_rep = writer
        .apply_retention(None, None, Some(now))
        .expect("offload D to plain cold tier");
    assert_eq!(
        cold_rep.get("moved_cold").and_then(JsonValue::as_i64),
        Some(1),
        "expected D to move to plain cold tier: {cold_rep:?}"
    );
    assert_eq!(
        mem.list("cold/").expect("list cold/").len(),
        1,
        "expected 1 plain cold object for D"
    );

    // Step 3: Compact A + B on the shared manifest while primary mode is OFF.
    let compactor = StatelessCompactor::new(
        "comp-primary-off",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let comp_rep = compactor.compact_once(2, 100_000).expect("compact A + B");
    assert!(comp_rep.committed);

    // Step 4: Run retention with primary mode OFF: 5 keep, 0 old, and all 3 rows of D survive.
    writer
        .set_retention_policy(retention_keep_policy_1d(now))
        .expect("set 1-day expiry policy");
    writer
        .apply_retention(None, None, Some(now))
        .expect("apply_retention with primary mode off");

    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'cold_d'"),
        3
    );
    drop(writer);

    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, false);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
    assert_eq!(
        count_rows(
            &reopened,
            "SELECT COUNT(*) FROM spans WHERE user_id = 'cold_d'"
        ),
        3
    );
}

#[test]
fn apply_retention_phase0_empty_manifest_sibling_across_apply_levels_and_tape() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::storage::tiering::RetentionPolicy;

    let now = now_unix_nanos();
    let very_old_ns = now.saturating_sub(5 * 86_400 * 1_000_000_000);
    let two_days_old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    let setup_e_and_b = |label: &str, b_spans: Vec<Span>| {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let prefix = format!("ret-phase0-empty/{label}");
        let writer_dir = TempDir::new(&format!("ret-p0-w-{label}"));
        let comp_dir = TempDir::new(&format!("ret-p0-c-{label}"));
        let writer = open_primary_writer(writer_dir.path(), &store, &prefix, true);

        // Create two 5-day-old segments (sid 1 and 2) and compact them into E (sid 3).
        writer
            .ingest_spans(make_user_spans(1, 1, very_old_ns, "e_old"))
            .expect("ingest e1");
        writer.flush().expect("flush e1");
        writer
            .ingest_spans(make_user_spans(2, 1, very_old_ns + 1_000, "e_old"))
            .expect("ingest e2");
        writer.flush().expect("flush e2");

        let compactor = StatelessCompactor::new(
            format!("comp-p0-{label}"),
            Arc::clone(&store),
            &prefix,
            comp_dir.path(),
            None,
        )
        .expect("create compactor");
        let comp_rep = compactor.compact_once(2, 100_000).expect("compact into E");
        assert!(comp_rep.committed);
        let e_key = comp_rep.output_key.expect("E object key");

        // Flush B (2 days old) before writer refreshes so B gets the SAME numeric segment_id = 3,
        // with E mounted FIRST and B mounted SECOND.
        writer.ingest_spans(b_spans).expect("ingest B");
        writer.flush().expect("flush B");

        let catalog = ManifestCatalog::new(Arc::clone(&store), &prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(store.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 2, "{label}: expected E and B");
        assert_eq!(segs[0].object_key, e_key, "{label}: E must be mounted first");
        assert_eq!(
            segs[0].segment_id, segs[1].segment_id,
            "{label}: E and B must share numeric segment_id"
        );
        let b_entry = segs[1].clone();

        // Pin segment_id with a branch and empty E via a direct retention run (3-day expiry).
        writer
            .query("CREATE BRANCH pin_empty_e")
            .expect("create branch pinning E and B");
        writer
            .set_retention_policy(RetentionPolicy {
                policy_id: "expire_3d_for_e".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: None,
                expire_after_secs: Some(3 * 86_400),
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: now,
            })
            .expect("set 3d policy");
        let direct_rep = writer
            .apply_retention(None, None, Some(now))
            .expect("direct retention run to empty E under branch");
        assert_eq!(
            direct_rep.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "{label}: expected E soft-deleted in direct run: {direct_rep:?}"
        );
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'e_old'"),
            0,
            "{label}: E must have 0 live rows"
        );
        writer
            .query("DROP BRANCH pin_empty_e")
            .expect("drop branch");

        (store, prefix, writer_dir, writer, e_key, b_entry)
    };

    // Subcase A: B fully expired (5 rows), levels 1, 2, 3, without a flush before reopen.
    for lvl in [1u32, 2u32, 3u32] {
        let label = format!("full-l{lvl}");
        let b_spans = make_user_spans(10, 5, two_days_old_ns, "old");
        let (store, prefix, writer_dir, writer, _e_key, _b_entry) = setup_e_and_b(&label, b_spans);

        writer
            .set_retention_policy(retention_expire_only_policy_1d(now))
            .expect("set 1d policy");
        let rep = {
            let _scope = ApplyLevelScope::enter(lvl);
            writer
                .apply_retention(None, None, Some(now))
                .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"))
        };
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "{label}: expected expired=1: {rep:?}"
        );
        assert_eq!(
            rep.get("expired_spans").and_then(JsonValue::as_i64),
            Some(5),
            "{label}: expected expired_spans=5: {rep:?}"
        );
        if lvl == 1 {
            assert_eq!(
                count_rows(&writer, "SELECT COUNT(*) FROM spans"),
                5,
                "{label}: at level 1 B stays mounted so 5 rows remain visible before reopen"
            );
        } else {
            assert_eq!(
                count_rows(&writer, "SELECT COUNT(*) FROM spans"),
                0,
                "{label}: at levels 2 and 3 E goes in phase 0 and B expires so 0 rows remain"
            );
        }
        // Reopen WITHOUT a flush before reopen.
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
            0,
            "{label}: 0 rows after reopen"
        );
    }

    // Subcase B: B mixed (5 keep + 5 old), levels 1, 2, 3, without a flush before reopen.
    for lvl in [1u32, 2u32, 3u32] {
        let label = format!("mixed-l{lvl}");
        let mut b_spans = make_user_spans(11, 5, two_days_old_ns, "keep");
        b_spans.extend(make_user_spans(12, 5, two_days_old_ns + 10_000, "old"));
        let (store, prefix, writer_dir, writer, _e_key, _b_entry) = setup_e_and_b(&label, b_spans);

        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set 1d keep policy");
        let rep = {
            let _scope = ApplyLevelScope::enter(lvl);
            writer
                .apply_retention(None, None, Some(now))
                .unwrap_or_else(|e| panic!("{label}: apply_retention failed: {e}"))
        };
        assert_eq!(
            rep.get("expired").and_then(JsonValue::as_i64),
            Some(1),
            "{label}: expected expired=1: {rep:?}"
        );
        if lvl == 1 {
            assert_eq!(
                rep.get("expired_spans").and_then(JsonValue::as_i64),
                Some(10),
                "{label}: at level 1 all 10 spans of B are logged: {rep:?}"
            );
            drop(writer);
            let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
            assert_eq!(
                count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
                0,
                "{label}: at level 1 0 rows survive after reopen"
            );
        } else {
            assert_eq!(
                count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
                5,
                "{label}: 5 keep rows must remain"
            );
            assert_eq!(
                count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
                0,
                "{label}: 0 old rows must remain"
            );
            drop(writer);
            let reopened = open_primary_writer(writer_dir.path(), &store, &prefix, true);
            assert_eq!(
                count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
                5,
                "{label}: 5 keep rows must remain after reopen"
            );
            assert_eq!(
                count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
                0,
                "{label}: 0 old rows must remain after reopen"
            );
        }
    }

    // Subcase C: B with a local copy next to E goes to tape in the same run.
    {
        let label = "tape-local-copy";
        let b_spans = make_user_spans(13, 3, two_days_old_ns, "tape_b");
        let (store, prefix, writer_dir, writer, e_key, b_entry) = setup_e_and_b(label, b_spans);
        let tape_dir = TempDir::new("ret-p0-tape-out");

        // Restore B's local .tseg copy on disk next to empty remote E.
        let b_local_path = writer_dir
            .path()
            .join("segments")
            .join(&b_entry.filename);
        let b_bytes = store.get(&b_entry.object_key).expect("read B bytes");
        fs::write(&b_local_path, b_bytes).expect("write local copy of B");

        writer
            .set_retention_policy(RetentionPolicy {
                policy_id: "tape_1d".into(),
                warm_after_secs: None,
                cold_after_secs: None,
                tape_after_secs: Some(86_400),
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                rules: Vec::new(),
                created_ns: now,
            })
            .expect("set tape policy");
        let rep = writer
            .apply_retention(None, Some(tape_dir.path()), Some(now))
            .expect("apply_retention with B local copy next to empty E");
        assert_eq!(
            rep.get("moved_tape").and_then(JsonValue::as_i64),
            Some(1),
            "{label}: B must move to tape in the same run once Phase 0 removes E: {rep:?}"
        );
        let catalog = ManifestCatalog::new(Arc::clone(&store), &prefix);
        let latest = catalog.load_latest().unwrap().unwrap();
        let active_keys: Vec<String> = latest
            .all_segments(store.as_ref())
            .unwrap()
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        assert!(
            !active_keys.contains(&e_key),
            "{label}: empty E must be removed from the shared manifest in Phase 0"
        );
    }
}

#[test]
fn apply_retention_delete_refusal_io_error_and_tier_save_failure() {
    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    // Subcase A: Store refuses DELETE -> retention run succeeds (GC cleans up retired objects).
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-err/refuse-delete";
        let writer_dir = TempDir::new("ret-del-refuse-w");
        let reader_dir = TempDir::new("ret-del-refuse-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");

        hook_store.fail_delete_perm.store(true, Ordering::Release);
        let rep = writer
            .apply_retention(None, None, Some(now))
            .expect("refused DELETE of retired shared-manifest object must only log and succeed");
        assert_eq!(rep.get("expired").and_then(JsonValue::as_i64), Some(1));
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
    }

    // Subcase B: Store fails with Io -> apply_retention still returns DbError::Storage.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-err/io-becomes-storage";
        let writer_dir = TempDir::new("ret-io-err-w");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");

        hook_store.fail_put_io.store(true, Ordering::Release);
        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("Io error from store must fail retention");
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected DbError::Storage on store Io failure, got {err:?}"
        );
    }

    // Subcase B2: Store fails with Io during ListChanged manifest refresh -> still DbError::Storage.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-err/refresh-io-becomes-storage";
        let writer_dir = TempDir::new("ret-refresh-io-w");
        let comp_dir = TempDir::new("ret-refresh-io-c");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest A");
        writer.flush().expect("flush A");
        writer
            .ingest_spans(make_user_spans(3, 1, old_ns + 20_000, "old"))
            .expect("ingest B");
        writer.flush().expect("flush B");

        let compactor = Arc::new(
            StatelessCompactor::new(
                "comp-refresh-io",
                Arc::clone(&mem) as Arc<dyn ObjectStore>,
                prefix,
                comp_dir.path(),
                None,
            )
            .expect("create compactor"),
        );
        let comp_key_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let compacted = Arc::new(AtomicBool::new(false));
        {
            let comp = Arc::clone(&compactor);
            let slot = Arc::clone(&comp_key_slot);
            let flag = Arc::clone(&compacted);
            let hs = Arc::clone(&hook_store);
            *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
                if !flag.swap(true, Ordering::AcqRel) {
                    let rep = comp.compact_once(2, 100_000).expect("compact A + B");
                    assert!(rep.committed);
                    *slot.lock().unwrap() = rep.output_key;
                    // Arm get_range Io failure once refresh attempts to open the compacted segment.
                    let target_slot = Arc::clone(&slot);
                    let hs2 = Arc::clone(&hs);
                    *hs.on_get_range.lock().unwrap() = Some(Arc::new(move |key| {
                        if target_slot.lock().unwrap().as_deref() == Some(key) {
                            hs2.fail_get_io.store(true, Ordering::Release);
                        }
                    }));
                }
            }));
        }

        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");
        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("Io error during ListChanged manifest refresh must fail retention");
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected DbError::Storage on refresh Io failure, got {err:?}"
        );
    }

    // Subcase C: Tier record save fails after manifest commit -> returns error, old key is gone
    // from manifest and bucket, and server, reader, and reopen show 5 and 0.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "ret-err/tier-save-fail";
        let writer_dir = TempDir::new("ret-tier-fail-w");
        let reader_dir = TempDir::new("ret-tier-fail-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let initial_segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(store.as_ref())
            .unwrap();
        assert_eq!(initial_segs.len(), 1);
        let old_key = initial_segs[0].object_key.clone();

        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set policy");

        let tier_tmp_blocker = writer_dir.path().join("TIER_MANIFEST.json.tmp");
        let blocker_path = tier_tmp_blocker.clone();
        let armed = Arc::new(AtomicBool::new(true));
        *hook_store.on_after_manifest_cas_ok.lock().unwrap() = Some(Arc::new(move |_| {
            if armed.swap(false, Ordering::AcqRel) {
                let _ = fs::remove_file(&blocker_path);
                fs::create_dir_all(&blocker_path).expect("block TIER_MANIFEST.json.tmp with dir");
            }
        }));

        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("tier_manager.save() failure must return an error");
        let _ = err;

        // Old key must be gone from both the shared manifest and the bucket.
        let latest = catalog.load_latest().unwrap().unwrap();
        let active_keys: Vec<String> = latest
            .all_segments(store.as_ref())
            .unwrap()
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        assert!(
            !active_keys.contains(&old_key),
            "old key must be absent from manifest after tier save failure"
        );
        assert!(
            !mem.exists(&old_key).unwrap(),
            "old key must be deleted from bucket after tier save failure"
        );

        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);

        fs::remove_dir_all(&tier_tmp_blocker).expect("unblock TIER_MANIFEST.json.tmp");
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
    }
}

#[test]
fn apply_retention_list_changed_cleans_attempt_cold_and_tape_and_caps_retries() {
    use trajectdb::storage::tiering::RetentionPolicy;

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(3 * 86_400 * 1_000_000_000);
    let tape_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);
    let cold_ns = now.saturating_sub(3_600 * 1_000_000_000);

    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "ret-list-changed-cleanup";
    let writer_dir = TempDir::new("ret-lc-clean-w");
    let comp_dir = TempDir::new("ret-lc-clean-c");
    let tape_dir = TempDir::new("ret-lc-clean-tape");
    let ext_cold = InMemoryObjectStore::new();

    let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
    // Two 3-day-old segments (will be expired and compacted by hook on attempt 1).
    let mut spans_a = make_user_spans(1, 5, old_ns, "keep");
    spans_a.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
    writer.ingest_spans(spans_a).expect("ingest A");
    writer.flush().expect("flush A");
    writer
        .ingest_spans(make_user_spans(3, 1, old_ns + 20_000, "old"))
        .expect("ingest B");
    writer.flush().expect("flush B");

    // A 2-day-old segment with local copy (eligible for tape) and a 1-hour-old segment with local
    // copy (eligible for cold offload) so attempt 1 creates BOTH a clean tape file and a clean
    // cold object before Phase 3 hits ListChanged.
    writer
        .ingest_spans(make_user_spans(4, 2, tape_ns, "tape_user"))
        .expect("ingest tape seg");
    writer.flush().expect("flush tape seg");
    writer
        .ingest_spans(make_user_spans(5, 2, cold_ns, "cold_user"))
        .expect("ingest cold seg");
    writer.flush().expect("flush cold seg");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let segs = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(store.as_ref())
        .unwrap();
    assert_eq!(segs.len(), 4);
    for seg in &segs[2..4] {
        let local_path = writer_dir.path().join("segments").join(&seg.filename);
        let bytes = store.get(&seg.object_key).expect("read seg bytes");
        fs::write(&local_path, bytes).expect("restore local copy");
    }

    let compactor = Arc::new(
        StatelessCompactor::new(
            "comp-lc-clean",
            Arc::clone(&mem) as Arc<dyn ObjectStore>,
            prefix,
            comp_dir.path(),
            None,
        )
        .expect("create compactor"),
    );

    // Compact A + B on the first manifest CAS attempt so attempt 1 hits ListChanged after creating
    // clean tape and cold artifacts; attempt 2 then succeeds cleanly.
    let hook_calls = Arc::new(AtomicU64::new(0));
    {
        let comp = Arc::clone(&compactor);
        let calls = Arc::clone(&hook_calls);
        let tdir = tape_dir.path().to_path_buf();
        *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
            if calls.fetch_add(1, Ordering::AcqRel) == 0 {
                // Attempt 1 must have written the retention tape file before Phase 3 CAS.
                assert!(
                    tdir.join(format!("retention_{now}.ttape")).exists(),
                    "attempt 1 must have created tape archive before Phase 3"
                );
                let rep = comp.compact_once(2, 100_000).expect("compact A + B");
                assert!(rep.committed);
            }
        }));
    }

    let mut policy = retention_keep_policy_1d(now);
    policy.cold_after_secs = Some(1_800);
    policy.tape_after_secs = Some(36 * 3_600);
    policy.expire_after_secs = Some(5 * 86_400 / 2); // 2.5 days
    writer.set_retention_policy(policy).expect("set policy");

    let rep = writer
        .apply_retention(Some(&ext_cold), Some(tape_dir.path()), Some(now))
        .expect("retry after ListChanged must succeed cleanly");
    assert_eq!(hook_calls.load(Ordering::Acquire), 2);
    assert_eq!(rep.get("moved_cold").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(rep.get("moved_tape").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        5
    );
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );

    // Now verify the 3-attempt cap: if every attempt observes ListChanged (3 times total),
    // apply_retention returns DbError::Storage and leaves zero cold/tape artifacts from the run.
    let cap_mem = Arc::new(InMemoryObjectStore::new());
    let cap_hook = Arc::new(RetentionHookStore::new(Arc::clone(&cap_mem)));
    let cap_store: Arc<dyn ObjectStore> = Arc::clone(&cap_hook) as Arc<dyn ObjectStore>;
    let cap_prefix = "ret-retry-cap";
    let cap_wdir = TempDir::new("ret-cap-w");
    let cap_tdir = TempDir::new("ret-cap-tape");
    let cap_cold = InMemoryObjectStore::new();

    let cap_writer = open_primary_writer(cap_wdir.path(), &cap_store, cap_prefix, true);
    // Flush 1 old segment and 1 tape-eligible local segment and 1 cold-eligible local segment.
    cap_writer
        .ingest_spans(make_user_spans(10, 2, old_ns, "old"))
        .expect("ingest old");
    cap_writer.flush().expect("flush old");
    cap_writer
        .ingest_spans(make_user_spans(11, 2, tape_ns, "tape_u"))
        .expect("ingest tape");
    cap_writer.flush().expect("flush tape");
    cap_writer
        .ingest_spans(make_user_spans(12, 2, cold_ns, "cold_u"))
        .expect("ingest cold");
    cap_writer.flush().expect("flush cold");

    let cap_cat = ManifestCatalog::new(Arc::clone(&cap_mem) as Arc<dyn ObjectStore>, cap_prefix);
    let cap_segs = cap_cat
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(cap_mem.as_ref())
        .unwrap();
    for seg in &cap_segs[1..3] {
        let lp = cap_wdir.path().join("segments").join(&seg.filename);
        fs::write(&lp, cap_mem.get(&seg.object_key).unwrap()).unwrap();
    }

    // On every manifest CAS attempt, externally replace the currently listed old segment with a
    // brand-new key carrying the same old spans so every attempt hits ListChanged!
    let cas_attempts = Arc::new(AtomicU64::new(0));
    {
        let attempts = Arc::clone(&cas_attempts);
        let mem_ref = Arc::clone(&cap_mem);
        let pfx = cap_prefix.to_string();
        *cap_hook.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
            let n = attempts.fetch_add(1, Ordering::AcqRel);
            let cat = ManifestCatalog::new(Arc::clone(&mem_ref) as Arc<dyn ObjectStore>, &pfx);
            let latest = cat.load_latest().unwrap().unwrap();
            let all = latest.all_segments(mem_ref.as_ref()).unwrap();
            let old_seg = all
                .iter()
                .min_by_key(|s| s.max_start_ns)
                .expect("oldest segment")
                .clone();
            let raw = mem_ref.get(&old_seg.object_key).unwrap();
            let mut replacement = old_seg.clone();
            replacement.object_key = format!("{pfx}/segments/seg_{:08}_ext_{n}.tseg", old_seg.segment_id);
            mem_ref.put(&replacement.object_key, &raw).unwrap();
            let _ = cat
                .replace_segments_cas(
                    None,
                    std::slice::from_ref(&old_seg.object_key),
                    std::slice::from_ref(&replacement),
                    latest.flushed_lsn,
                    4,
                )
                .unwrap();
        }));
    }

    cap_writer
        .set_retention_policy(RetentionPolicy {
            policy_id: "cap_policy".into(),
            warm_after_secs: None,
            cold_after_secs: Some(1_800),
            tape_after_secs: Some(36 * 3_600),
            expire_after_secs: Some(5 * 86_400 / 2),
            keep_eval_scores_forever: true,
            rules: Vec::new(),
            created_ns: now,
        })
        .expect("set cap policy");

    let cap_err = cap_writer
        .apply_retention(Some(&cap_cold), Some(cap_tdir.path()), Some(now))
        .expect_err("3 consecutive ListChanged attempts must return Storage error");
    assert!(
        matches!(cap_err, DbError::Storage(_)),
        "expected DbError::Storage after 3 attempts, got {cap_err:?}"
    );
    assert_eq!(
        cas_attempts.load(Ordering::Acquire),
        3,
        "apply_retention must attempt at most 3 times"
    );
    assert!(
        cap_cold.list("cold/").unwrap().is_empty(),
        "clean cold files uploaded by aborted ListChanged attempts must be deleted"
    );
    assert!(
        !cap_tdir.path().join(format!("retention_{now}.ttape")).exists(),
        "tape file written by aborted ListChanged attempts must be deleted"
    );
}

#[test]
fn compactor_preserves_listed_segments_after_ambiguous_manifest_commit() {
    use trajectdb::storage::catalog_v3::{CatalogV3, DEFAULT_MAX_CACHED_LEAVES};

    let now = now_unix_nanos();
    let base_ns = now.saturating_sub(3_600 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "manifest-cas/compact-ambig-already-exists";
    let writer_dir = TempDir::new("compact-ambig-w");
    let reader_dir = TempDir::new("compact-ambig-r");
    let comp_dir = TempDir::new("compact-ambig-c");

    let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
    writer
        .ingest_spans(make_spans(1, 5, base_ns))
        .expect("ingest batch 1");
    writer.flush().expect("flush batch 1");
    writer
        .ingest_spans(make_spans(2, 5, base_ns + 10_000))
        .expect("ingest batch 2");
    writer.flush().expect("flush batch 2");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let before = catalog
        .load_latest()
        .expect("load manifest before compaction")
        .expect("manifest must exist");
    assert_eq!(
        before
            .all_segments(store.as_ref())
            .expect("all_segments")
            .len(),
        2,
        "expected 2 segments before compaction"
    );

    // Mode 2: bucket writes the new manifest, answers Ok(false) ("already exists"),
    // and fails the next manifest readback once.
    hook_store
        .ambiguous_manifest_cas_mode
        .store(2, Ordering::Release);
    let compactor = StatelessCompactor::new(
        "compactor-ambig-mode2",
        Arc::clone(&store),
        prefix,
        comp_dir.path(),
        None,
    )
    .expect("create compactor");
    let rep = compactor
        .compact_once(8, 100_000)
        .expect("compact_once must not fail on ambiguous Ok(false)");
    assert!(
        rep.cas_conflict && !rep.committed,
        "ambiguous Ok(false) with failed readback should report cas_conflict without deleting artifacts"
    );
    assert_eq!(
        hook_store.ambiguous_manifest_cas_mode.load(Ordering::Acquire),
        0,
        "mode 2 hook must have fired"
    );
    assert!(
        !hook_store.fail_next_manifest_get_once.load(Ordering::Acquire),
        "single failed manifest readback must have fired"
    );

    let gc_deleted = compactor
        .gc_retired_segments(0)
        .expect("gc_retired_segments(0)");
    assert_eq!(
        gc_deleted.len(),
        2,
        "both replaced input segments should be retired and deleted by GC"
    );

    let latest = catalog
        .load_latest()
        .expect("load manifest after GC")
        .expect("manifest must exist after GC");
    let live_segs = latest
        .all_segments(store.as_ref())
        .expect("load live segments");
    assert_eq!(live_segs.len(), 1, "expected 1 compacted live segment");
    assert!(
        store
            .exists(&live_segs[0].object_key)
            .expect("exists live segment"),
        "compacted segment listed on manifest must not be deleted"
    );
    let cat_root = latest
        .catalog_v3_root_key
        .as_deref()
        .expect("compacted manifest must reference catalog_v3 root");
    CatalogV3::open(Arc::clone(&store), cat_root, None, DEFAULT_MAX_CACHED_LEAVES)
        .expect("catalog_v3 root listed on manifest must remain intact");

    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(
        count_rows(&reader, "SELECT COUNT(*) FROM spans"),
        10,
        "reader must see all 10 compacted spans"
    );
    drop(reader);
    drop(writer);

    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
        10,
        "restarted writer must see all 10 compacted spans"
    );
    drop(reopened);
}

#[test]
fn flush_preserves_catalog_after_ambiguous_manifest_commit() {
    use trajectdb::storage::catalog_v3::{CatalogV3, DEFAULT_MAX_CACHED_LEAVES};

    let now = now_unix_nanos();
    let base_ns = now.saturating_sub(3_600 * 1_000_000_000);

    // Subcase A: 5 spans, mode 2 on first flush, two flushes, restart -> 5 spans, no error.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/flush-ambig-initial";
        let writer_dir = TempDir::new("flush-ambig-a-w");
        let reader_dir = TempDir::new("flush-ambig-a-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        writer
            .ingest_spans(make_spans(1, 5, base_ns))
            .expect("ingest 5 spans");

        hook_store
            .ambiguous_manifest_cas_mode
            .store(2, Ordering::Release);
        writer
            .flush()
            .expect("first flush under mode 2 must preserve catalog_v3 and succeed");
        assert_eq!(
            hook_store.ambiguous_manifest_cas_mode.load(Ordering::Acquire),
            0,
            "mode 2 hook must have fired"
        );
        assert!(
            !hook_store.fail_next_manifest_get_once.load(Ordering::Acquire),
            "single failed manifest readback must have fired"
        );
        writer
            .flush()
            .expect("second flush after mode 2 must succeed");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let latest = catalog
            .load_latest()
            .expect("load latest")
            .expect("manifest exists");
        let cat_root = latest
            .catalog_v3_root_key
            .as_deref()
            .expect("manifest must reference catalog_v3 root");
        CatalogV3::open(Arc::clone(&store), cat_root, None, DEFAULT_MAX_CACHED_LEAVES)
            .expect("catalog_v3 root must open cleanly");

        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans"),
            5,
            "reader must see 5 spans"
        );
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
            5,
            "restarted writer must see 5 spans"
        );
        drop(reopened);
    }

    // Subcase B: incremental CatalogV3 update (2 spans + 3 spans across two flushes with mode 2),
    // followed by restart -> 5 spans, no error.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/flush-ambig-incremental";
        let writer_dir = TempDir::new("flush-ambig-b-w");
        let reader_dir = TempDir::new("flush-ambig-b-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        writer
            .ingest_spans(make_spans(1, 2, base_ns))
            .expect("ingest 2 spans");
        writer.flush().expect("seed flush");

        writer
            .ingest_spans(make_spans(2, 3, base_ns + 10_000))
            .expect("ingest 3 spans");
        hook_store
            .ambiguous_manifest_cas_mode
            .store(2, Ordering::Release);
        writer
            .flush()
            .expect("incremental flush under mode 2 must preserve catalog_v3 and succeed");
        assert_eq!(
            hook_store.ambiguous_manifest_cas_mode.load(Ordering::Acquire),
            0,
            "mode 2 hook must have fired"
        );
        assert!(
            !hook_store.fail_next_manifest_get_once.load(Ordering::Acquire),
            "single failed manifest readback must have fired"
        );

        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans"),
            5,
            "reader must see all 5 spans"
        );
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
            5,
            "restarted writer must see all 5 spans"
        );
        reopened
            .flush()
            .expect("post-restart flush must also succeed");
        drop(reopened);
    }
}

#[test]
fn flush_retries_when_manifest_race_and_readback_fails_once() {
    let now = now_unix_nanos();
    let base_ns = now.saturating_sub(3_600 * 1_000_000_000);
    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "manifest-cas/flush-race-readback-fail";
    let writer_dir = TempDir::new("flush-race-w");
    let reader_dir = TempDir::new("flush-race-r");

    let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
    writer
        .ingest_spans(make_spans(1, 5, base_ns))
        .expect("ingest seed batch");
    writer.flush().expect("seed flush");

    writer
        .ingest_spans(make_spans(2, 5, base_ns + 10_000))
        .expect("ingest second batch");

    let raced = Arc::new(AtomicBool::new(false));
    {
        let raced_ref = Arc::clone(&raced);
        let mem_ref = Arc::clone(&mem);
        let hook_ref = Arc::clone(&hook_store);
        let pfx = prefix.to_string();
        *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_key| {
            if raced_ref.swap(true, Ordering::AcqRel) {
                return;
            }
            let raw_store: Arc<dyn ObjectStore> = Arc::clone(&mem_ref) as Arc<dyn ObjectStore>;
            let cat = ManifestCatalog::new(raw_store, &pfx);
            let mut competing = cat
                .load_latest()
                .expect("load latest in race hook")
                .expect("seed manifest must exist");
            let next_ep = competing.epoch + 1;
            competing.parent_epoch = competing.epoch;
            competing.epoch = next_ep;
            competing.writer_id = "other-writer".to_string();
            competing.commit_nonce = "other-writer-nonce".to_string();
            let wrote = mem_ref
                .put_if_none_match(&cat.manifest_key(next_ep), &competing.to_json_bytes())
                .expect("other writer takes epoch");
            assert!(wrote, "competing writer must take the next epoch");
            hook_ref
                .fail_next_manifest_get_once
                .store(true, Ordering::Release);
        }));
    }

    writer
        .flush()
        .expect("flush must retry and succeed after lost race with single failed readback");
    *hook_store.on_before_manifest_cas.lock().unwrap() = None;
    assert!(raced.load(Ordering::Acquire), "race hook must have fired");
    assert!(
        !hook_store.fail_next_manifest_get_once.load(Ordering::Acquire),
        "single failed readback must have been consumed"
    );

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let latest = catalog
        .load_latest()
        .expect("load latest")
        .expect("manifest exists");
    assert!(
        latest.epoch >= 3,
        "expected manifest epoch >= 3 after competing epoch 2, got {}",
        latest.epoch
    );

    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(
        count_rows(&reader, "SELECT COUNT(*) FROM spans"),
        10,
        "reader must see all 10 spans"
    );
    drop(reader);
    drop(writer);

    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
        10,
        "restarted writer must see all 10 spans"
    );
    drop(reopened);
}

#[test]
fn retention_preserves_listed_files_when_compactor_runs_during_ambiguous_check_read() {
    use trajectdb::storage::catalog_v3::{CatalogV3, DEFAULT_MAX_CACHED_LEAVES};

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    // Align into two distinct hour buckets older than the 1-day default TTL.
    let hour1_ns =
        ((now.saturating_sub(2 * 86_400 * 1_000_000_000)) / hour_ns) * hour_ns + 1_000_000;
    let hour2_ns = hour1_ns + hour_ns;

    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "manifest-cas/ret-ambig-compact-in-check";
    let writer_dir = TempDir::new("ret-ambig-comp-w");
    let reader_dir = TempDir::new("ret-ambig-comp-r");
    let comp_dir = TempDir::new("ret-ambig-comp-c");

    let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);

    // File 1 (hour 1): mixed keep + old (rewritten by retention -> S1').
    let mut s1 = make_user_spans(1, 5, hour1_ns, "keep");
    s1.extend(make_user_spans(2, 5, hour1_ns + 10_000, "old"));
    writer.ingest_spans(s1).expect("ingest file 1");
    writer.flush().expect("flush file 1");

    // File 2 (hour 2): mixed keep + old (rewritten by retention -> S2').
    let mut s2 = make_user_spans(3, 5, hour2_ns, "keep");
    s2.extend(make_user_spans(4, 5, hour2_ns + 10_000, "old"));
    writer.ingest_spans(s2).expect("ingest file 2");
    writer.flush().expect("flush file 2");

    // File 3 (hour 1): small keep-only file in the same hour as file 1 (untouched by retention).
    let s3 = make_user_spans(5, 3, hour1_ns + 60_000_000_000, "keep");
    writer.ingest_spans(s3).expect("ingest file 3");
    writer.flush().expect("flush file 3");

    writer
        .set_retention_policy(retention_keep_policy_1d(now))
        .expect("set retention policy");

    // Mode 2 on retention's manifest CAS, and invoke `compact_once` from inside the failing
    // check read so S1' + S3 (hour 1) merge into S_merged while S2' (hour 2) remains listed on v5.
    let compacted_epoch = Arc::new(AtomicU64::new(0));
    let compacted_retired = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let mem_ref = Arc::clone(&mem);
        let pfx = prefix.to_string();
        let cdir = comp_dir.path().to_path_buf();
        let ep_ref = Arc::clone(&compacted_epoch);
        let ret_ref = Arc::clone(&compacted_retired);
        *hook_store.on_failing_manifest_get.lock().unwrap() = Some(Arc::new(move |_key| {
            if ep_ref.load(Ordering::Acquire) != 0 {
                return;
            }
            let raw_store: Arc<dyn ObjectStore> = Arc::clone(&mem_ref) as Arc<dyn ObjectStore>;
            let compactor = StatelessCompactor::new(
                "compactor-in-ret-check",
                raw_store,
                &pfx,
                &cdir,
                None,
            )
            .expect("create compactor");
            let rep = compactor
                .compact_once(8, 100_000)
                .expect("compact_once inside failing check read");
            assert!(
                rep.committed,
                "compactor must merge S1' and S3 inside failing check read: {rep:?}"
            );
            assert_eq!(
                rep.input_segments, 2,
                "expected compactor to merge exactly the 2 hour-1 files (S1' and S3)"
            );
            ep_ref.store(rep.new_epoch.expect("new_epoch"), Ordering::Release);
            *ret_ref.lock().unwrap() = rep.retired_keys;
        }));
    }
    hook_store
        .ambiguous_manifest_cas_mode
        .store(2, Ordering::Release);

    writer
        .apply_retention(None, None, Some(now))
        .expect("retention must recognize its landed manifest and preserve S2'");
    *hook_store.on_failing_manifest_get.lock().unwrap() = None;

    let comp_ep = compacted_epoch.load(Ordering::Acquire);
    assert!(
        comp_ep >= 5,
        "compactor should have committed epoch >= 5 inside failing check read, got {comp_ep}"
    );
    assert_eq!(
        compacted_retired.lock().unwrap().len(),
        2,
        "compactor should have retired S1' and S3"
    );

    // Every file of the newest manifest exists, and neither hint regressed behind comp_ep.
    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let latest = catalog
        .load_latest()
        .expect("load latest manifest")
        .expect("manifest must exist");
    assert_eq!(
        latest.epoch, comp_ep,
        "newest list must remain at the compactor epoch without extra commits"
    );
    let latest_segs = latest.all_segments(store.as_ref()).expect("all_segments");
    assert_eq!(
        latest_segs.len(),
        2,
        "newest list should contain merged hour-1 file and kept hour-2 replacement S2'"
    );
    for seg in &latest_segs {
        assert!(
            mem.exists(&seg.object_key).expect("exists"),
            "listed segment '{}' must exist in bucket",
            seg.object_key
        );
    }
    let root_key = latest
        .catalog_v3_root_key
        .as_deref()
        .expect("newest manifest catalog_v3 root");
    let cat_v3 = CatalogV3::open(Arc::clone(&store), root_key, None, DEFAULT_MAX_CACHED_LEAVES)
        .expect("newest CatalogV3 must open cleanly");
    assert_eq!(cat_v3.root().total_segments, 2);
    let latest_hint: u64 = std::str::from_utf8(&mem.get(&catalog.latest_hint_key()).unwrap())
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        latest_hint >= comp_ep,
        "_latest hint must never go back (got {latest_hint}, comp_ep {comp_ep})"
    );
    let cat_hint_raw = std::str::from_utf8(&mem.get(&CatalogV3::latest_hint_key(prefix)).unwrap())
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(
        CatalogV3::parse_root_epoch_from_key(&cat_hint_raw),
        Some(comp_ep),
        "catalog_v3/_latest hint must never go back (got {cat_hint_raw})"
    );

    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(
        count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        13
    );
    assert_eq!(
        count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
    drop(reader);
    drop(writer);

    // Restart must mount the newest list cleanly and show all 13 kept spans.
    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
        13
    );
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
        0
    );
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans"), 13);
    drop(reopened);
}

#[test]
fn flush_does_not_duplicate_spans_when_compactor_runs_during_ambiguous_check_read() {
    use trajectdb::storage::catalog_v3::{CatalogV3, DEFAULT_MAX_CACHED_LEAVES};

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let base_ns = ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000;

    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "manifest-cas/flush-ambig-compact-in-check";
    let writer_dir = TempDir::new("flush-ambig-comp-w");
    let reader_dir = TempDir::new("flush-ambig-comp-r");
    let comp_dir = TempDir::new("flush-ambig-comp-c");

    let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
    writer
        .ingest_spans(make_spans(1, 5, base_ns))
        .expect("ingest batch 1");
    writer.flush().expect("flush batch 1");

    let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let m1 = catalog.load_latest().unwrap().unwrap();
    let s1_key = m1.all_segments(store.as_ref()).unwrap()[0]
        .object_key
        .clone();

    writer
        .ingest_spans(make_spans(2, 5, base_ns + 10_000))
        .expect("ingest batch 2");

    let compacted_epoch = Arc::new(AtomicU64::new(0));
    let merged_input_keys = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let mem_ref = Arc::clone(&mem);
        let pfx = prefix.to_string();
        let cdir = comp_dir.path().to_path_buf();
        let ep_ref = Arc::clone(&compacted_epoch);
        let keys_ref = Arc::clone(&merged_input_keys);
        *hook_store.on_failing_manifest_get.lock().unwrap() = Some(Arc::new(move |_key| {
            if ep_ref.load(Ordering::Acquire) != 0 {
                return;
            }
            let raw_store: Arc<dyn ObjectStore> = Arc::clone(&mem_ref) as Arc<dyn ObjectStore>;
            let compactor = StatelessCompactor::new(
                "compactor-in-flush-check",
                raw_store,
                &pfx,
                &cdir,
                None,
            )
            .expect("create compactor");
            let rep = compactor
                .compact_once(8, 100_000)
                .expect("compact_once inside failing check read");
            assert!(rep.committed, "compactor must commit merged segment: {rep:?}");
            assert_eq!(rep.input_segments, 2);
            ep_ref.store(rep.new_epoch.expect("new_epoch"), Ordering::Release);
            *keys_ref.lock().unwrap() = rep.retired_keys;
        }));
    }
    hook_store
        .ambiguous_manifest_cas_mode
        .store(2, Ordering::Release);

    writer
        .flush()
        .expect("flush must recognize landed manifest instead of duplicating merged file");
    *hook_store.on_failing_manifest_get.lock().unwrap() = None;

    let comp_ep = compacted_epoch.load(Ordering::Acquire);
    assert_eq!(comp_ep, 3, "compactor should commit epoch 3");
    assert!(
        !mem.exists(&catalog.manifest_key(4)).unwrap(),
        "no redundant epoch 4 manifest should be created"
    );

    let retired = merged_input_keys.lock().unwrap().clone();
    assert_eq!(retired.len(), 2);
    let flushed_merged_key = retired
        .iter()
        .find(|k| **k != s1_key)
        .expect("second flush segment key must be among compacted inputs")
        .clone();

    let latest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(latest.epoch, 3);
    let listed_keys: Vec<String> = latest
        .all_segments(store.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert_eq!(listed_keys.len(), 1, "only the merged file should be listed");
    assert!(
        !listed_keys.contains(&flushed_merged_key),
        "merged flush file '{flushed_merged_key}' must not be listed on newest manifest"
    );
    assert!(
        mem.exists(&listed_keys[0]).unwrap(),
        "merged segment must exist in bucket"
    );
    let root3 = latest.catalog_v3_root_key.as_deref().expect("v3 root");
    let cat_v3 = CatalogV3::open(Arc::clone(&store), root3, None, DEFAULT_MAX_CACHED_LEAVES)
        .expect("v3 CatalogV3 must open cleanly");
    assert_eq!(cat_v3.root().total_segments, 1);

    // count() on writer, reader, and after restart must equal total rows sent (10).
    assert_eq!(
        count_rows(&writer, "SELECT COUNT(*) FROM spans"),
        10,
        "writer count must equal rows sent"
    );
    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(
        count_rows(&reader, "SELECT COUNT(*) FROM spans"),
        10,
        "reader count must equal rows sent"
    );
    drop(reader);
    drop(writer);

    let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
    assert_eq!(
        count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
        10,
        "restarted writer count must equal rows sent"
    );
    drop(reopened);
}

#[test]
fn slow_manifest_put_from_round1_lands_after_round2_check_produces_single_list() {
    use trajectdb::storage::catalog_v3::{CatalogV3, DEFAULT_MAX_CACHED_LEAVES};

    let now = now_unix_nanos();
    let old_ns = now.saturating_sub(2 * 86_400 * 1_000_000_000);

    // Subcase 1: Flush (append) where round 1's slow PUT lands only after round 2 has looked.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/slow-put-flush";
        let writer_dir = TempDir::new("slow-put-flush-w");
        let reader_dir = TempDir::new("slow-put-flush-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        writer
            .ingest_spans(make_spans(1, 5, old_ns))
            .expect("ingest batch 1");
        writer.flush().expect("flush batch 1");

        writer
            .ingest_spans(make_spans(2, 5, old_ns + 10_000))
            .expect("ingest batch 2");
        hook_store
            .delay_next_manifest_put_mode2
            .store(true, Ordering::Release);

        writer
            .flush()
            .expect("flush must converge on round 1's delayed PUT");
        assert!(
            hook_store.delayed_put_landed.load(Ordering::Acquire),
            "delayed round 1 PUT must have materialized"
        );
        assert!(
            hook_store.delayed_put_seen_gets.load(Ordering::Acquire) >= 2,
            "round 2 must have checked v2.json while still NotFound before slow PUT landed"
        );

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let latest = catalog.load_latest().unwrap().unwrap();
        assert_eq!(latest.epoch, 2, "must produce strictly one new list (v2)");
        assert!(
            !mem.exists(&catalog.manifest_key(3)).unwrap(),
            "must not write a second list v3"
        );
        for seg in latest.all_segments(store.as_ref()).unwrap() {
            assert!(
                mem.exists(&seg.object_key).unwrap(),
                "listed segment '{}' must exist",
                seg.object_key
            );
        }
        let root2 = latest.catalog_v3_root_key.as_deref().expect("v2 catv3 root");
        assert!(mem.exists(root2).unwrap(), "round 1 catalog_v3 root must exist");
        let cat_v3 = CatalogV3::open(Arc::clone(&store), root2, None, DEFAULT_MAX_CACHED_LEAVES)
            .expect("round 1 CatalogV3 must open cleanly");
        assert_eq!(cat_v3.root().total_segments, 2);
        // Round 2's own epoch-2 CatalogV3 root must have been deleted on Taken, leaving only round 1's.
        let epoch2_roots: Vec<String> = mem
            .list(&format!("{prefix}/catalog_v3/"))
            .unwrap()
            .into_iter()
            .filter(|k| CatalogV3::parse_root_epoch_from_key(k) == Some(2))
            .collect();
        assert_eq!(
            epoch2_roots,
            vec![root2.to_string()],
            "round 2 must delete only its own epoch-2 catalog root, keeping round 1's"
        );
        let latest_hint = std::str::from_utf8(&mem.get(&catalog.latest_hint_key()).unwrap())
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(latest_hint, "2");
        let cat_hint = std::str::from_utf8(&mem.get(&CatalogV3::latest_hint_key(prefix)).unwrap())
            .unwrap()
            .trim()
            .to_string();
        assert_eq!(cat_hint, root2);

        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans"), 10);
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans"), 10);
        drop(reopened);
    }

    // Subcase 2: Retention (replace) where round 1's slow PUT lands only after round 2 has looked.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/slow-put-retention";
        let writer_dir = TempDir::new("slow-put-ret-w");
        let reader_dir = TempDir::new("slow-put-ret-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, old_ns, "keep");
        spans.extend(make_user_spans(2, 5, old_ns + 10_000, "old"));
        writer.ingest_spans(spans).expect("ingest");
        writer.flush().expect("flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set retention policy");

        hook_store
            .delay_next_manifest_put_mode2
            .store(true, Ordering::Release);
        writer
            .apply_retention(None, None, Some(now))
            .expect("retention must converge on round 1's delayed PUT");
        assert!(hook_store.delayed_put_landed.load(Ordering::Acquire));
        assert!(hook_store.delayed_put_seen_gets.load(Ordering::Acquire) >= 2);

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let latest = catalog.load_latest().unwrap().unwrap();
        assert_eq!(latest.epoch, 2, "retention must produce strictly one new list (v2)");
        assert!(
            !mem.exists(&catalog.manifest_key(3)).unwrap(),
            "retention must not write a second list v3"
        );
        let segs = latest.all_segments(store.as_ref()).unwrap();
        assert_eq!(segs.len(), 1);
        assert!(mem.exists(&segs[0].object_key).unwrap());
        let root2 = latest.catalog_v3_root_key.as_deref().expect("v2 catv3 root");
        CatalogV3::open(Arc::clone(&store), root2, None, DEFAULT_MAX_CACHED_LEAVES)
            .expect("round 1 CatalogV3 must open cleanly");
        let epoch2_roots: Vec<String> = mem
            .list(&format!("{prefix}/catalog_v3/"))
            .unwrap()
            .into_iter()
            .filter(|k| CatalogV3::parse_root_epoch_from_key(k) == Some(2))
            .collect();
        assert_eq!(epoch2_roots, vec![root2.to_string()]);

        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);

        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reopened);
    }
}

#[test]
fn ambiguous_check_read_fails_forever_returns_error_and_deletes_nothing() {
    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let hour1_ns =
        ((now.saturating_sub(2 * 86_400 * 1_000_000_000)) / hour_ns) * hour_ns + 1_000_000;
    let hour2_ns = hour1_ns + hour_ns;

    // Subcase A: Retention with 2 hour-separated files + 3rd small file + mode 2 + compactor
    // during check read, where v4.json check read fails FOREVER -> must return Storage error
    // (never ListChanged!) and delete NOTHING.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/check-read-forever-ret-compact";
        let writer_dir = TempDir::new("forever-ret-comp-w");
        let reader_dir = TempDir::new("forever-ret-comp-r");
        let comp_dir = TempDir::new("forever-ret-comp-c");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut s1 = make_user_spans(1, 5, hour1_ns, "keep");
        s1.extend(make_user_spans(2, 5, hour1_ns + 10_000, "old"));
        writer.ingest_spans(s1).expect("ingest file 1");
        writer.flush().expect("flush file 1");

        let mut s2 = make_user_spans(3, 5, hour2_ns, "keep");
        s2.extend(make_user_spans(4, 5, hour2_ns + 10_000, "old"));
        writer.ingest_spans(s2).expect("ingest file 2");
        writer.flush().expect("flush file 2");

        let s3 = make_user_spans(5, 3, hour1_ns + 60_000_000_000, "keep");
        writer.ingest_spans(s3).expect("ingest file 3");
        writer.flush().expect("flush file 3");

        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set retention policy");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        let target_v4 = catalog.manifest_key(4);
        let compacted = Arc::new(AtomicBool::new(false));
        {
            let mem_ref = Arc::clone(&mem);
            let pfx = prefix.to_string();
            let cdir = comp_dir.path().to_path_buf();
            let comp_ref = Arc::clone(&compacted);
            *hook_store.on_failing_manifest_get.lock().unwrap() = Some(Arc::new(move |_key| {
                if comp_ref.swap(true, Ordering::AcqRel) {
                    return;
                }
                let raw_store: Arc<dyn ObjectStore> = Arc::clone(&mem_ref) as Arc<dyn ObjectStore>;
                let compactor = StatelessCompactor::new(
                    "compactor-forever-err",
                    raw_store,
                    &pfx,
                    &cdir,
                    None,
                )
                .expect("create compactor");
                let rep = compactor
                    .compact_once(8, 100_000)
                    .expect("compact_once on v4");
                assert!(rep.committed, "compactor must advance list to v5");
            }));
        }
        hook_store.deleted_keys.lock().unwrap().clear();
        hook_store
            .ambiguous_manifest_cas_mode
            .store(2, Ordering::Release);
        *hook_store.fail_manifest_get_forever_key.lock().unwrap() = Some(target_v4);

        let err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("persistent check-read failure must return an error");
        *hook_store.on_failing_manifest_get.lock().unwrap() = None;
        *hook_store.fail_manifest_get_forever_key.lock().unwrap() = None;

        assert!(compacted.load(Ordering::Acquire));
        assert!(
            matches!(err, DbError::Storage(_)),
            "expected Storage error, got {err:?}"
        );
        assert!(
            hook_store.deleted_keys.lock().unwrap().is_empty(),
            "nothing may be deleted when check read fails forever: {:?}",
            hook_store.deleted_keys.lock().unwrap()
        );

        // Newest list (v5) is completely intact and readable once read failure clears.
        let latest = catalog.load_latest().unwrap().unwrap();
        assert_eq!(latest.epoch, 5);
        for seg in latest.all_segments(store.as_ref()).unwrap() {
            assert!(
                mem.exists(&seg.object_key).unwrap(),
                "listed segment '{}' must still exist",
                seg.object_key
            );
        }
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            13
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            13
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reopened);
    }

    // Subcase B: Persistent check-read failure across all manifest reads (no compactor) for both
    // flush and retention -> returns error and deletes NOTHING in the bucket.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/check-read-forever-flush-and-ret";
        let writer_dir = TempDir::new("forever-basic-w");
        let reader_dir = TempDir::new("forever-basic-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut s1 = make_user_spans(1, 5, hour1_ns, "keep");
        s1.extend(make_user_spans(2, 5, hour1_ns + 10_000, "old"));
        writer.ingest_spans(s1).expect("ingest seed");
        writer.flush().expect("seed flush");

        // Flush with mode 2 + check reads failing forever.
        writer
            .ingest_spans(make_user_spans(3, 4, hour1_ns + 20_000, "keep"))
            .expect("ingest second batch");
        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        hook_store.deleted_keys.lock().unwrap().clear();
        hook_store
            .ambiguous_manifest_cas_mode
            .store(2, Ordering::Release);
        *hook_store.fail_manifest_get_forever_key.lock().unwrap() = Some(catalog.manifest_key(2));

        let flush_err = writer
            .flush()
            .expect_err("flush with check read failing forever must return error");
        *hook_store.fail_manifest_get_forever_key.lock().unwrap() = None;
        let _ = flush_err;
        assert!(
            hook_store.deleted_keys.lock().unwrap().is_empty(),
            "flush must delete nothing when check read fails forever: {:?}",
            hook_store.deleted_keys.lock().unwrap()
        );

        // Verify v2 and every listed segment + CatalogV3 remain intact and readable.
        let m2 = catalog.load_latest().unwrap().unwrap();
        assert_eq!(m2.epoch, 2);
        for seg in m2.all_segments(store.as_ref()).unwrap() {
            assert!(mem.exists(&seg.object_key).unwrap());
        }
        let flush_reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&flush_reader, "SELECT COUNT(*) FROM spans"),
            14,
            "reader must see all 14 spans from landed v2 after persistent flush check-read error"
        );
        drop(flush_reader);
        drop(writer);
    }

    // Subcase C: Retention with check read failing forever (no compactor) -> returns Storage error
    // and deletes NOTHING in the bucket; once check reads recover, reader and restart see kept spans.
    {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = "manifest-cas/check-read-forever-ret-only";
        let writer_dir = TempDir::new("forever-ret-only-w");
        let reader_dir = TempDir::new("forever-ret-only-r");

        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut s1 = make_user_spans(1, 5, hour1_ns, "keep");
        s1.extend(make_user_spans(2, 5, hour1_ns + 10_000, "old"));
        writer.ingest_spans(s1).expect("ingest seed");
        writer.flush().expect("seed flush");
        writer
            .set_retention_policy(retention_keep_policy_1d(now))
            .expect("set retention policy");

        let catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
        hook_store.deleted_keys.lock().unwrap().clear();
        hook_store
            .ambiguous_manifest_cas_mode
            .store(2, Ordering::Release);
        *hook_store.fail_manifest_get_forever_key.lock().unwrap() = Some(catalog.manifest_key(2));

        let ret_err = writer
            .apply_retention(None, None, Some(now))
            .expect_err("retention with check read failing forever must return error");
        *hook_store.fail_manifest_get_forever_key.lock().unwrap() = None;
        assert!(
            matches!(ret_err, DbError::Storage(_)),
            "expected Storage error from retention, got {ret_err:?}"
        );
        assert!(
            hook_store.deleted_keys.lock().unwrap().is_empty(),
            "retention must delete nothing when check read fails forever: {:?}",
            hook_store.deleted_keys.lock().unwrap()
        );

        let m2 = catalog.load_latest().unwrap().unwrap();
        assert_eq!(m2.epoch, 2);
        for seg in m2.all_segments(store.as_ref()).unwrap() {
            assert!(mem.exists(&seg.object_key).unwrap());
        }
        let reader = open_primary_reader(reader_dir.path(), &store, prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reader);
        drop(writer);
        let reopened = open_primary_writer(writer_dir.path(), &store, prefix, true);
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'keep'"),
            5
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'old'"),
            0
        );
        drop(reopened);
    }
}


fn encode_waiting_gdpr_user_payload(ver: u64, user_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 8 + user_id.len());
    out.extend_from_slice(b"V2\0");
    out.extend_from_slice(&ver.to_le_bytes());
    out.extend_from_slice(user_id.as_bytes());
    out
}

/// Test 4 of lost-answer-deletes-listed-files.md on an `--object-store-primary` start:
/// mode 1 (manifest written, write returns error, next readback fails once) must delete nothing
/// in the bucket, preserve the replacement file with `b`'s 5 spans, and on the next start yield
/// `a` = 0, `b` = 5 with the retired old file (and its `.tidx`) deleted.
#[test]
fn waiting_erasure_osp_mode1_preserves_uploaded_file_and_recovers() {
    use trajectdb::storage::fst_index::tidx_key_for_segment_key;
    use trajectdb::storage::wal::{WalEntry, WalRecordType};

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let base_ns = ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000;

    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "waiting-erasure-osp/test4-mode1";
    let writer_dir = TempDir::new("we-osp-t4-w");
    let reader_dir = TempDir::new("we-osp-t4-r");

    // 1. One file holds 5 spans of `a` and 5 spans of `b`.
    let old_key = {
        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut spans = make_user_spans(1, 5, base_ns, "a");
        spans.extend(make_user_spans(2, 5, base_ns + 10_000, "b"));
        writer.ingest_spans(spans).expect("ingest a + b");
        writer.flush().expect("flush initial segment");
        let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(mem.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 1);
        segs[0].object_key.clone()
    };

    // 2. Detached open notes the waiting erasure of `a` (as in e2e_v110_gdpr_cold_attach_lww:388).
    {
        let mut dcfg = DbConfig::new(writer_dir.path());
        dcfg.auto_sketch_embeddings = false;
        dcfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(dcfg).expect("open detached");
        detached
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: 50,
                record_type: WalRecordType::GdprPurgeUser,
                payload: encode_waiting_gdpr_user_payload(base_ns + 50_000, "a"),
            }])
            .expect("record waiting erasure note");
        assert!(
            writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists()
        );
        drop(detached);
    }

    // 3. Start with --object-store-primary under mode 1 (written, error, one failed check):
    //    returns Err, deletes NOTHING in the bucket, keeps the uploaded file with `b` and note.
    hook_store.deleted_keys.lock().unwrap().clear();
    hook_store
        .ambiguous_manifest_cas_mode
        .store(1, Ordering::Release);
    let mut primary_cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    primary_cfg.cold_store = Some(Arc::clone(&store));
    primary_cfg.object_store_primary = true;
    primary_cfg.object_store_prefix = prefix.to_string();
    primary_cfg.auto_sketch_embeddings = false;
    primary_cfg.auto_tenant_compaction.enabled = false;

    let first_err = TrajectDb::open(primary_cfg.clone())
        .err()
        .expect("mode 1 start must return an error");
    assert!(
        matches!(first_err, DbError::Io(_) | DbError::Storage(_)),
        "expected Io/Storage error on mode 1, got {first_err:?}"
    );
    assert!(
        hook_store.deleted_keys.lock().unwrap().is_empty(),
        "mode 1 list-write error must delete nothing in the bucket: {:?}",
        hook_store.deleted_keys.lock().unwrap()
    );
    assert!(
        writer_dir
            .path()
            .join("segments")
            .join("deferred_gdpr_purges.ledger")
            .exists(),
        "note must remain after mode 1 error"
    );

    // 4. Start again cleanly: recovers with `a` = 0, `b` = 5, old file gone, note gone!
    let reopened = TrajectDb::open(primary_cfg.clone()).expect("second start must succeed");
    assert!(
        !writer_dir
            .path()
            .join("segments")
            .join("deferred_gdpr_purges.ledger")
            .exists(),
        "note must be removed after recovery"
    );
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans"), 5);
    assert!(
        !mem.exists(&old_key).unwrap(),
        "retired old file '{old_key}' must be deleted before removing the note"
    );
    assert!(
        !mem.exists(&tidx_key_for_segment_key(&old_key)).unwrap(),
        "retired old .tidx must be deleted"
    );

    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    drop(reader);
    drop(reopened);

    let third = TrajectDb::open(primary_cfg).expect("third start must stay clean");
    assert_eq!(count_rows(&third, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&third, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    drop(third);
}

/// Test 5 of lost-answer-deletes-listed-files.md on an `--object-store-primary` start:
/// when a hook runs `compact_once` before the list write, `apply_waiting_erasures` retries
/// `ListChanged` cleanly with NO error, leaving `a` = 0 and `b` = 5 (each once) with old files gone.
#[test]
fn waiting_erasure_osp_compactor_before_list_write_succeeds() {
    use trajectdb::storage::fst_index::tidx_key_for_segment_key;
    use trajectdb::storage::wal::{WalEntry, WalRecordType};

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let base_ns = ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000;

    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "waiting-erasure-osp/test5-compact-hook";
    let writer_dir = TempDir::new("we-osp-t5-w");
    let reader_dir = TempDir::new("we-osp-t5-r");
    let comp_dir = TempDir::new("we-osp-t5-c");

    // Seed two files in the same hour totaling 5 spans of `a` and 5 spans of `b`.
    let old_keys = {
        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut batch1 = make_user_spans(1, 3, base_ns, "a");
        batch1.extend(make_user_spans(2, 3, base_ns + 10_000, "b"));
        writer.ingest_spans(batch1).expect("ingest batch 1");
        writer.flush().expect("flush batch 1");

        let mut batch2 = make_user_spans(3, 2, base_ns + 20_000, "a");
        batch2.extend(make_user_spans(4, 2, base_ns + 30_000, "b"));
        writer.ingest_spans(batch2).expect("ingest batch 2");
        writer.flush().expect("flush batch 2");

        let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
        let segs = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(mem.as_ref())
            .unwrap();
        assert_eq!(segs.len(), 2);
        segs.into_iter().map(|s| s.object_key).collect::<Vec<_>>()
    };

    // Detached open notes the waiting erasure of `a`.
    {
        let mut dcfg = DbConfig::new(writer_dir.path());
        dcfg.auto_sketch_embeddings = false;
        dcfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(dcfg).expect("open detached");
        detached
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: 50,
                record_type: WalRecordType::GdprPurgeUser,
                payload: encode_waiting_gdpr_user_payload(base_ns + 50_000, "a"),
            }])
            .expect("record waiting erasure note");
        drop(detached);
    }

    // Hook runs `compact_once` before the first list write.
    let hook_fired = Arc::new(AtomicBool::new(false));
    {
        let fired = Arc::clone(&hook_fired);
        let mem_ref = Arc::clone(&mem);
        let pfx = prefix.to_string();
        let cdir = comp_dir.path().to_path_buf();
        *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
            if !fired.swap(true, Ordering::AcqRel) {
                let raw: Arc<dyn ObjectStore> = Arc::clone(&mem_ref) as Arc<dyn ObjectStore>;
                let comp =
                    StatelessCompactor::new("comp-t5", raw, &pfx, &cdir, None).expect("compactor");
                let rep = comp
                    .compact_once(8, 250_000)
                    .expect("compact_once before list write");
                assert!(rep.committed, "compactor merge must commit");
            }
        }));
    }

    let mut primary_cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    primary_cfg.cold_store = Some(Arc::clone(&store));
    primary_cfg.object_store_primary = true;
    primary_cfg.object_store_prefix = prefix.to_string();
    primary_cfg.auto_sketch_embeddings = false;
    primary_cfg.auto_tenant_compaction.enabled = false;

    // On `--object-store-primary`, the merge by the compactor gives NO error!
    let db = TrajectDb::open(primary_cfg.clone())
        .expect("compactor merge before list write must succeed without error");
    *hook_store.on_before_manifest_cas.lock().unwrap() = None;
    assert!(hook_fired.load(Ordering::Acquire), "compact_once hook must have fired");
    assert!(
        !writer_dir
            .path()
            .join("segments")
            .join("deferred_gdpr_purges.ledger")
            .exists()
    );
    assert_eq!(count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    assert_eq!(
        count_rows(&db, "SELECT COUNT(DISTINCT span_id) FROM spans WHERE user_id = 'b'"),
        5
    );
    assert_eq!(count_rows(&db, "SELECT COUNT(*) FROM spans"), 5);
    for old_k in &old_keys {
        assert!(!mem.exists(old_k).unwrap(), "old retired key '{old_k}' must be deleted");
        assert!(
            !mem.exists(&tidx_key_for_segment_key(old_k)).unwrap(),
            "old retired .tidx for '{old_k}' must be deleted"
        );
    }

    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    drop(reader);
    drop(db);

    let reopened = TrajectDb::open(primary_cfg).expect("reopen must stay clean");
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    drop(reopened);
}

/// Test 6 of lost-answer-deletes-listed-files.md:
/// compactor merges the old files (leaving old files in `retired_segments` without GC), and a
/// detached start without the bucket notes the waiting erasure and flushes a span so the WAL
/// purge record is skipped; starting with `--object-store-primary` yields `a` = 0, `b` = 5
/// (plus the flushed span), and deletes both the merged file and the retired old files.
#[test]
fn waiting_erasure_osp_compacted_and_detached_flush_skips_wal_record() {
    use trajectdb::storage::fst_index::tidx_key_for_segment_key;

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let base_ns = ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000;

    let mem = Arc::new(InMemoryObjectStore::new());
    let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
    let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
    let prefix = "waiting-erasure-osp/test6-compacted-skip-wal";
    let writer_dir = TempDir::new("we-osp-t6-w");
    let reader_dir = TempDir::new("we-osp-t6-r");
    let comp_dir = TempDir::new("we-osp-t6-c");

    // 1. Flush two files totaling 5 spans of `a` and 5 spans of `b`, then fail reads and run
    //    `delete_user_data("a")` so the purge is logged in WAL before failing.
    let old_keys = {
        let writer = open_primary_writer(writer_dir.path(), &store, prefix, true);
        let mut batch1 = make_user_spans(1, 3, base_ns, "a");
        batch1.extend(make_user_spans(2, 3, base_ns + 10_000, "b"));
        writer.ingest_spans(batch1).expect("ingest batch 1");
        writer.flush().expect("flush batch 1");

        let mut batch2 = make_user_spans(3, 2, base_ns + 20_000, "a");
        batch2.extend(make_user_spans(4, 2, base_ns + 30_000, "b"));
        writer.ingest_spans(batch2).expect("ingest batch 2");
        writer.flush().expect("flush batch 2");

        let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
        let keys: Vec<String> = catalog
            .load_latest()
            .unwrap()
            .unwrap()
            .all_segments(mem.as_ref())
            .unwrap()
            .into_iter()
            .map(|s| s.object_key)
            .collect();
        assert_eq!(keys.len(), 2);

        hook_store.fail_get_io.store(true, Ordering::Release);
        assert!(
            writer.delete_user_data("a").is_err(),
            "delete_user_data must fail when cold reads fail"
        );
        keys
    };

    // 2. Start without the bucket: persists waiting erasure note and flushes a span so
    //    local MANIFEST flushed_lsn moves past the WAL purge record (skipping it on next replay).
    {
        let mut dcfg = DbConfig::new(writer_dir.path());
        dcfg.auto_sketch_embeddings = false;
        dcfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(dcfg).expect("open detached");
        assert!(
            writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists()
        );
        detached
            .ingest_spans(make_user_spans(9, 1, base_ns + 90_000, "c"))
            .expect("ingest post-purge span");
        detached.flush().expect("flush post-purge span");
        drop(detached);
    }

    // 3. Compactor merges the two old files into M (without GC, so old files stay in bucket
    //    and are named in `retired_segments`).
    hook_store.fail_get_io.store(false, Ordering::Release);
    let raw_comp_store: Arc<dyn ObjectStore> = Arc::clone(&mem) as Arc<dyn ObjectStore>;
    let comp = StatelessCompactor::new("comp-t6", raw_comp_store, prefix, comp_dir.path(), None)
        .expect("compactor");
    let rep = comp.compact_once(8, 250_000).expect("compact_once");
    assert!(rep.committed, "compactor must commit merged file");
    let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
    let merged_key = catalog
        .load_latest()
        .unwrap()
        .unwrap()
        .all_segments(mem.as_ref())
        .unwrap()[0]
        .object_key
        .clone();
    for k in &old_keys {
        assert!(mem.exists(k).unwrap(), "old retired key '{k}' still exists before start");
    }

    // 4. Start with --object-store-primary: cleans M, deletes M AND the retired old files!
    let mut primary_cfg = DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
    primary_cfg.cold_store = Some(Arc::clone(&store));
    primary_cfg.object_store_primary = true;
    primary_cfg.object_store_prefix = prefix.to_string();
    primary_cfg.auto_sketch_embeddings = false;
    primary_cfg.auto_tenant_compaction.enabled = false;

    let db = TrajectDb::open(primary_cfg.clone()).expect("primary open must succeed");
    assert!(
        !writer_dir
            .path()
            .join("segments")
            .join("deferred_gdpr_purges.ledger")
            .exists()
    );
    assert_eq!(count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    assert_eq!(count_rows(&db, "SELECT COUNT(*) FROM spans WHERE user_id = 'c'"), 1);
    assert!(
        !mem.exists(&merged_key).unwrap(),
        "unpurged merged file '{merged_key}' must be deleted"
    );
    for old_k in &old_keys {
        assert!(
            !mem.exists(old_k).unwrap(),
            "old retired file '{old_k}' must be deleted before removing the note"
        );
        assert!(
            !mem.exists(&tidx_key_for_segment_key(old_k)).unwrap(),
            "old retired .tidx for '{old_k}' must be deleted"
        );
    }

    db.flush().expect("publish post-purge span");
    let reader = open_primary_reader(reader_dir.path(), &store, prefix);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    assert_eq!(count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'c'"), 1);
    drop(reader);
    drop(db);

    let reopened = TrajectDb::open(primary_cfg).expect("second start must stay clean");
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"), 0);
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"), 5);
    assert_eq!(count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'c'"), 1);
    drop(reopened);
}

/// Non-primary cold-store attach (both startup with `--object-store` without
/// `--object-store-primary` and runtime `attach_cold_object_store`) under an ambiguous
/// manifest commit error (mode 1: manifest written, write returns error, next readback fails
/// once) must preserve uploaded bucket objects and clean up only local staging files, so the
/// subsequent `--object-store-primary` start recovers cleanly with `a` = 0 and `b` = 5.
#[test]
fn cold_attach_mode1_preserves_uploaded_file_and_recovers_on_primary_start() {
    use trajectdb::storage::fst_index::tidx_key_for_segment_key;
    use trajectdb::storage::wal::{WalEntry, WalRecordType};

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let base_ns = ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000;

    for (label, use_runtime_attach) in [
        ("open_cold_store", false),
        ("attach_cold_object_store", true),
    ] {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = format!("cold-attach-lost-answer/test4-{label}");
        let writer_dir = TempDir::new(&format!("ca-t4-w-{label}"));
        let reader_dir = TempDir::new(&format!("ca-t4-r-{label}"));

        // 1. One file holds 5 spans of `a` and 5 spans of `b`.
        let old_key = {
            let writer = open_primary_writer(writer_dir.path(), &store, &prefix, true);
            let mut spans = make_user_spans(1, 5, base_ns, "a");
            spans.extend(make_user_spans(2, 5, base_ns + 10_000, "b"));
            writer.ingest_spans(spans).expect("ingest a + b");
            writer.flush().expect("flush initial segment");
            let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, &prefix);
            let segs = catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(mem.as_ref())
                .unwrap();
            assert_eq!(segs.len(), 1);
            segs[0].object_key.clone()
        };

        // 2. Detached open records the waiting erasure of `a`.
        let mut dcfg = DbConfig::new(writer_dir.path());
        dcfg.auto_sketch_embeddings = false;
        dcfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(dcfg).expect("open detached");
        detached
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: 50,
                record_type: WalRecordType::GdprPurgeUser,
                payload: encode_waiting_gdpr_user_payload(base_ns + 50_000, "a"),
            }])
            .expect("record waiting erasure note");
        assert!(
            writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists()
        );

        // 3. First attach/start WITHOUT `--object-store-primary` under mode 1 (manifest written,
        //    write returns error, next readback fails once): returns Err, deletes NOTHING in the
        //    bucket, removes local temp staging files, and preserves the uploaded file with `b`.
        hook_store.deleted_keys.lock().unwrap().clear();
        hook_store
            .ambiguous_manifest_cas_mode
            .store(1, Ordering::Release);
        let first_err = if use_runtime_attach {
            let err = detached
                .attach_cold_object_store(Arc::clone(&store))
                .expect_err("mode 1 attach_cold_object_store must return an error");
            drop(detached);
            err
        } else {
            drop(detached);
            let mut cold_cfg = DbConfig::new(writer_dir.path());
            cold_cfg.cold_store = Some(Arc::clone(&store));
            cold_cfg.object_store_primary = false;
            cold_cfg.auto_sketch_embeddings = false;
            cold_cfg.auto_tenant_compaction.enabled = false;
            TrajectDb::open(cold_cfg)
                .err()
                .expect("mode 1 cold-store start must return an error")
        };

        assert!(
            matches!(first_err, DbError::Io(_) | DbError::Storage(_)),
            "{label}: expected Io/Storage error on mode 1, got {first_err:?}"
        );
        assert!(
            hook_store.deleted_keys.lock().unwrap().is_empty(),
            "{label}: mode 1 manifest commit error must delete nothing in bucket: {:?}",
            hook_store.deleted_keys.lock().unwrap()
        );
        assert!(
            writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{label}: waiting erasure ledger must remain after mode 1 error"
        );
        let stray_local_tseg: Vec<_> = std::fs::read_dir(writer_dir.path().join("segments"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tseg"))
            .collect();
        assert!(
            stray_local_tseg.is_empty(),
            "{label}: local staging .tseg files must be removed on mode 1 error: {stray_local_tseg:?}"
        );

        let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, &prefix);
        let m2 = catalog
            .load_latest()
            .unwrap()
            .expect("v2 manifest must have landed in bucket");
        assert_eq!(m2.epoch, 2, "{label}: mode 1 write must have landed at epoch 2");
        let m2_segs = m2.all_segments(mem.as_ref()).unwrap();
        assert_eq!(m2_segs.len(), 1);
        let new_key = &m2_segs[0].object_key;
        assert_ne!(new_key, &old_key);
        assert!(
            mem.exists(new_key).unwrap(),
            "{label}: listed replacement '{new_key}' must remain in bucket"
        );
        assert!(
            mem.exists(&tidx_key_for_segment_key(new_key)).unwrap(),
            "{label}: listed replacement .tidx must remain in bucket"
        );

        // 4. Second start WITH `--object-store-primary`: recovers with `a` = 0, `b` = 5,
        //    no NotFound error, old retired file deleted, and ledger removed.
        let mut primary_cfg =
            DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
        primary_cfg.cold_store = Some(Arc::clone(&store));
        primary_cfg.object_store_primary = true;
        primary_cfg.object_store_prefix = prefix.clone();
        primary_cfg.auto_sketch_embeddings = false;
        primary_cfg.auto_tenant_compaction.enabled = false;

        let reopened = TrajectDb::open(primary_cfg.clone())
            .expect("second start with --object-store-primary must succeed");
        assert!(
            !writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{label}: waiting erasure ledger must be removed after primary recovery"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"),
            0,
            "{label}: user a must have 0 spans"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"),
            5,
            "{label}: user b must have 5 spans"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
            5,
            "{label}: total spans must be 5"
        );
        assert!(
            !mem.exists(&old_key).unwrap(),
            "{label}: retired old file '{old_key}' must be deleted"
        );
        assert!(
            !mem.exists(&tidx_key_for_segment_key(&old_key)).unwrap(),
            "{label}: retired old .tidx must be deleted"
        );

        let reader = open_primary_reader(reader_dir.path(), &store, &prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"),
            0
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"),
            5
        );
        drop(reader);
        drop(reopened);

        let third = TrajectDb::open(primary_cfg).expect("third start must stay clean");
        assert_eq!(
            count_rows(&third, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"),
            0
        );
        assert_eq!(
            count_rows(&third, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"),
            5
        );
        drop(third);
    }
}

/// Non-primary cold-store attach (both startup with `--object-store` without
/// `--object-store-primary` and runtime `attach_cold_object_store`) when a concurrent
/// `compact_once` replaces the segment before the manifest CAS write must see `ListChanged`
/// (`require_listed = true`), delete its own unreferenced uploads, and return an error without
/// double-counting `b`; the subsequent `--object-store-primary` start finishes with `a` = 0 and
/// `b` = 5.
#[test]
fn cold_attach_compactor_before_list_write_cleans_upload_and_recovers_on_primary_start() {
    use trajectdb::storage::fst_index::tidx_key_for_segment_key;
    use trajectdb::storage::wal::{WalEntry, WalRecordType};

    let now = now_unix_nanos();
    let hour_ns: u64 = 3_600 * 1_000_000_000;
    let base_ns = ((now.saturating_sub(2 * hour_ns)) / hour_ns) * hour_ns + 1_000_000;

    for (label, use_runtime_attach) in [
        ("open_cold_store", false),
        ("attach_cold_object_store", true),
    ] {
        let mem = Arc::new(InMemoryObjectStore::new());
        let hook_store = Arc::new(RetentionHookStore::new(Arc::clone(&mem)));
        let store: Arc<dyn ObjectStore> = Arc::clone(&hook_store) as Arc<dyn ObjectStore>;
        let prefix = format!("cold-attach-lost-answer/test5-{label}");
        let writer_dir = TempDir::new(&format!("ca-t5-w-{label}"));
        let reader_dir = TempDir::new(&format!("ca-t5-r-{label}"));
        let comp_dir = TempDir::new(&format!("ca-t5-c-{label}"));

        // 1. Seed two files in the same hour totaling 5 spans of `a` and 5 spans of `b`.
        let old_keys = {
            let writer = open_primary_writer(writer_dir.path(), &store, &prefix, true);
            let mut batch1 = make_user_spans(1, 3, base_ns, "a");
            batch1.extend(make_user_spans(2, 3, base_ns + 10_000, "b"));
            writer.ingest_spans(batch1).expect("ingest batch 1");
            writer.flush().expect("flush batch 1");

            let mut batch2 = make_user_spans(3, 2, base_ns + 20_000, "a");
            batch2.extend(make_user_spans(4, 2, base_ns + 30_000, "b"));
            writer.ingest_spans(batch2).expect("ingest batch 2");
            writer.flush().expect("flush batch 2");

            let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, &prefix);
            let segs = catalog
                .load_latest()
                .unwrap()
                .unwrap()
                .all_segments(mem.as_ref())
                .unwrap();
            assert_eq!(segs.len(), 2);
            segs.into_iter().map(|s| s.object_key).collect::<Vec<_>>()
        };

        // 2. Detached open records the waiting erasure of `a`.
        let mut dcfg = DbConfig::new(writer_dir.path());
        dcfg.auto_sketch_embeddings = false;
        dcfg.auto_tenant_compaction.enabled = false;
        let detached = TrajectDb::open(dcfg).expect("open detached");
        detached
            .apply_replicated_wal_entries(vec![WalEntry {
                lsn: 50,
                record_type: WalRecordType::GdprPurgeUser,
                payload: encode_waiting_gdpr_user_payload(base_ns + 50_000, "a"),
            }])
            .expect("record waiting erasure note");
        assert!(
            writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists()
        );

        // 3. Hook runs `compact_once` before the first manifest CAS write.
        let hook_fired = Arc::new(AtomicBool::new(false));
        {
            let fired = Arc::clone(&hook_fired);
            let mem_ref = Arc::clone(&mem);
            let pfx = prefix.clone();
            let cdir = comp_dir.path().to_path_buf();
            *hook_store.on_before_manifest_cas.lock().unwrap() = Some(Arc::new(move |_| {
                if !fired.swap(true, Ordering::AcqRel) {
                    let raw: Arc<dyn ObjectStore> = Arc::clone(&mem_ref) as Arc<dyn ObjectStore>;
                    let comp = StatelessCompactor::new("comp-ca-t5", raw, &pfx, &cdir, None)
                        .expect("compactor");
                    let rep = comp
                        .compact_once(8, 250_000)
                        .expect("compact_once before list write");
                    assert!(rep.committed, "compactor merge must commit");
                }
            }));
        }
        hook_store.deleted_keys.lock().unwrap().clear();

        // 4. First attach/start WITHOUT `--object-store-primary`: must detect ListChanged,
        //    delete its own unreferenced uploads, and return an error.
        let first_err = if use_runtime_attach {
            let err = detached
                .attach_cold_object_store(Arc::clone(&store))
                .expect_err("list-changed attach_cold_object_store must return an error");
            drop(detached);
            err
        } else {
            drop(detached);
            let mut cold_cfg = DbConfig::new(writer_dir.path());
            cold_cfg.cold_store = Some(Arc::clone(&store));
            cold_cfg.object_store_primary = false;
            cold_cfg.auto_sketch_embeddings = false;
            cold_cfg.auto_tenant_compaction.enabled = false;
            TrajectDb::open(cold_cfg)
                .err()
                .expect("list-changed cold-store start must return an error")
        };
        *hook_store.on_before_manifest_cas.lock().unwrap() = None;

        assert!(
            hook_fired.load(Ordering::Acquire),
            "{label}: compact_once hook must have fired"
        );
        assert!(
            matches!(first_err, DbError::Storage(_)),
            "{label}: expected Storage error on list change, got {first_err:?}"
        );
        assert!(
            writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists(),
            "{label}: waiting erasure ledger must remain after list-changed error"
        );
        let stray_local_tseg: Vec<_> = std::fs::read_dir(writer_dir.path().join("segments"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tseg"))
            .collect();
        assert!(
            stray_local_tseg.is_empty(),
            "{label}: local staging .tseg files must be removed on list change: {stray_local_tseg:?}"
        );

        let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, &prefix);
        let m3 = catalog
            .load_latest()
            .unwrap()
            .expect("compactor manifest v3 must exist");
        assert_eq!(
            m3.epoch, 3,
            "{label}: failed cold attach must not commit a fourth manifest epoch"
        );
        let m3_segs = m3.all_segments(mem.as_ref()).unwrap();
        assert_eq!(m3_segs.len(), 1);
        let merged_key = m3_segs[0].object_key.clone();

        // Confirm the failed attempt deleted its own uploaded `.tseg` and `.tidx` on ListChanged
        // and left no orphaned uploads under `{prefix}/segments/`.
        let seg_prefix = format!("{prefix}/segments/");
        let deleted_snapshot = hook_store.deleted_keys.lock().unwrap().clone();
        let deleted_attempt_tsegs: Vec<&String> = deleted_snapshot
            .iter()
            .filter(|k| {
                k.starts_with(&seg_prefix)
                    && k.ends_with(".tseg")
                    && !old_keys.contains(k)
                    && *k != &merged_key
            })
            .collect();
        assert_eq!(
            deleted_attempt_tsegs.len(),
            1,
            "{label}: expected exactly one unreferenced upload .tseg deleted on ListChanged, deleted={deleted_snapshot:?}"
        );
        let deleted_tseg = deleted_attempt_tsegs[0];
        let deleted_tidx = tidx_key_for_segment_key(deleted_tseg);
        assert!(
            deleted_snapshot.contains(&deleted_tidx),
            "{label}: expected matching upload .tidx '{deleted_tidx}' deleted on ListChanged, deleted={deleted_snapshot:?}"
        );
        assert!(!mem.exists(deleted_tseg).unwrap());
        assert!(!mem.exists(&deleted_tidx).unwrap());
        let remaining_tsegs: Vec<String> = mem
            .list(&seg_prefix)
            .unwrap()
            .into_iter()
            .filter(|k| k.ends_with(".tseg"))
            .collect();
        assert_eq!(
            remaining_tsegs.len(),
            3,
            "{label}: only old_keys (2) + merged_key (1) should remain under {seg_prefix}: {remaining_tsegs:?}"
        );

        // 5. Second start WITH `--object-store-primary`: cleans the compacted segment with
        //    `a` = 0 and `b` = 5 (each once, no double count), and deletes old/merged files.
        let mut primary_cfg =
            DbConfig::new(writer_dir.path()).with_manifest_poll_interval_ms(60_000);
        primary_cfg.cold_store = Some(Arc::clone(&store));
        primary_cfg.object_store_primary = true;
        primary_cfg.object_store_prefix = prefix.clone();
        primary_cfg.auto_sketch_embeddings = false;
        primary_cfg.auto_tenant_compaction.enabled = false;

        let reopened = TrajectDb::open(primary_cfg.clone())
            .expect("second start with --object-store-primary must succeed");
        assert!(
            !writer_dir
                .path()
                .join("segments")
                .join("deferred_gdpr_purges.ledger")
                .exists()
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"),
            0,
            "{label}: user a must have 0 spans"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"),
            5,
            "{label}: user b must have 5 spans"
        );
        assert_eq!(
            count_rows(
                &reopened,
                "SELECT COUNT(DISTINCT span_id) FROM spans WHERE user_id = 'b'"
            ),
            5,
            "{label}: user b must have 5 distinct spans"
        );
        assert_eq!(
            count_rows(&reopened, "SELECT COUNT(*) FROM spans"),
            5,
            "{label}: total spans must be 5"
        );
        assert!(
            !mem.exists(&merged_key).unwrap(),
            "{label}: unpurged merged file '{merged_key}' must be deleted"
        );
        for old_k in &old_keys {
            assert!(
                !mem.exists(old_k).unwrap(),
                "{label}: retired old file '{old_k}' must be deleted"
            );
            assert!(
                !mem.exists(&tidx_key_for_segment_key(old_k)).unwrap(),
                "{label}: retired old .tidx for '{old_k}' must be deleted"
            );
        }

        let reader = open_primary_reader(reader_dir.path(), &store, &prefix);
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"),
            0
        );
        assert_eq!(
            count_rows(&reader, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"),
            5
        );
        drop(reader);
        drop(reopened);

        let third = TrajectDb::open(primary_cfg).expect("third start must stay clean");
        assert_eq!(
            count_rows(&third, "SELECT COUNT(*) FROM spans WHERE user_id = 'a'"),
            0
        );
        assert_eq!(
            count_rows(&third, "SELECT COUNT(*) FROM spans WHERE user_id = 'b'"),
            5
        );
        drop(third);
    }
}
