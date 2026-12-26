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
