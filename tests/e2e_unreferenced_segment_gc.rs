//! End-to-end tests verifying that manifest CAS writers refuse to commit segment
//! entries that are already queued in `retired_segments` or missing from the object
//! store, re-check on every CAS attempt, bound existence checks to 8 concurrent probes,
//! and allocate a fresh segment object key on the subsequent flush or `DELETE USER` retry.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::error::{DbError, Result};
use trajectdb::model::span::{ChatMessage, Span};
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::compactor::{
    ManifestCatalog, ManifestSegmentEntry, ObjectStoreManifest, RetiredSegmentEntry,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_unref_seg_gc_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn make_user_span(user_id: &str, name: &str, seq: u64) -> Span {
    let start_ns = 1_765_800_000_000_000_000u64 + seq * 1_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: user_id.into(),
        name: name.into(),
        start_ns,
        end_ns: start_ns + 500,
        input_messages: vec![ChatMessage::new("user", format!("prompt for {user_id} {name}"))],
        output_text: format!("response for {user_id} {name}"),
        ..Span::default()
    }
}

fn dummy_entry(segment_id: u64, object_key: String) -> ManifestSegmentEntry {
    ManifestSegmentEntry {
        segment_id,
        filename: format!("seg_{segment_id:08}.tseg"),
        object_key,
        file_size_bytes: 128,
        row_count: 1,
        min_start_ns: 1_000 + segment_id * 10,
        max_start_ns: 1_005 + segment_id * 10,
        min_lsn: segment_id,
        max_lsn: segment_id,
    }
}

fn commit_retired_key(inner: &Arc<InMemoryObjectStore>, prefix: &str, key: &str) -> Result<u64> {
    let cat = ManifestCatalog::new(Arc::clone(inner) as Arc<dyn ObjectStore>, prefix);
    let base = cat
        .load_latest()?
        .unwrap_or_else(|| ObjectStoreManifest::empty("gc-sweeper"));
    let next_epoch = base.epoch + 1;
    let mut retired = base.retired_segments;
    retired.push(RetiredSegmentEntry {
        object_key: key.to_string(),
        retired_at_ns: now_ns(),
        retired_at_epoch: next_epoch,
    });
    let next = ObjectStoreManifest {
        epoch: next_epoch,
        parent_epoch: base.epoch,
        raft_checkpoint: base.raft_checkpoint,
        flushed_lsn: base.flushed_lsn,
        next_segment_id: base.next_segment_id,
        created_ns: now_ns(),
        writer_id: base.writer_id,
        owner_id: base.owner_id,
        commit_nonce: SpanId::new_random().to_hex(),
        segments: base.segments,
        segment_list_refs: base.segment_list_refs,
        eval_ssts: base.eval_ssts,
        retired_segments: retired,
        catalog_v3_root_key: base.catalog_v3_root_key,
        custom_tables_manifest_key: base.custom_tables_manifest_key,
        span_dedup_needed: base.span_dedup_needed,
    };
    let committed = cat.try_commit(&next)?;
    assert!(committed, "rival retirement commit at epoch {next_epoch} must succeed");
    Ok(next_epoch)
}

#[derive(Clone)]
enum SegPutAction {
    QueueRetired { prefix: String },
    DeleteUploaded,
}

#[derive(Clone)]
enum CasConflictAction {
    QueueRetiredAndWin { prefix: String, target_key: String },
    DeleteAndWin { prefix: String, target_key: String },
}

struct InterceptingObjectStore {
    inner: Arc<InMemoryObjectStore>,
    on_seg_put: Mutex<Option<SegPutAction>>,
    on_manifest_cas: Mutex<Option<CasConflictAction>>,
    intercepted_keys: Mutex<Vec<String>>,
    exists_delay: Mutex<Option<Duration>>,
    exists_in_flight: AtomicUsize,
    exists_max_in_flight: AtomicUsize,
    exists_checked_keys: Mutex<Vec<String>>,
}

impl InterceptingObjectStore {
    fn new(inner: Arc<InMemoryObjectStore>) -> Self {
        Self {
            inner,
            on_seg_put: Mutex::new(None),
            on_manifest_cas: Mutex::new(None),
            intercepted_keys: Mutex::new(Vec::new()),
            exists_delay: Mutex::new(None),
            exists_in_flight: AtomicUsize::new(0),
            exists_max_in_flight: AtomicUsize::new(0),
            exists_checked_keys: Mutex::new(Vec::new()),
        }
    }

    fn arm_seg_put(&self, action: SegPutAction) {
        *self.on_seg_put.lock().unwrap() = Some(action);
    }

    fn arm_manifest_cas(&self, action: CasConflictAction) {
        *self.on_manifest_cas.lock().unwrap() = Some(action);
    }

    fn take_intercepted_keys(&self) -> Vec<String> {
        std::mem::take(&mut *self.intercepted_keys.lock().unwrap())
    }

    fn set_exists_delay(&self, delay: Option<Duration>) {
        *self.exists_delay.lock().unwrap() = delay;
    }

    fn reset_exists_stats(&self) {
        self.exists_in_flight.store(0, Ordering::SeqCst);
        self.exists_max_in_flight.store(0, Ordering::SeqCst);
        self.exists_checked_keys.lock().unwrap().clear();
    }
}

impl ObjectStore for InterceptingObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)?;
        if key.ends_with(".tseg") {
            let action = self.on_seg_put.lock().unwrap().take();
            if let Some(action) = action {
                self.intercepted_keys.lock().unwrap().push(key.to_string());
                match action {
                    SegPutAction::QueueRetired { prefix } => {
                        commit_retired_key(&self.inner, &prefix, key)?;
                    }
                    SegPutAction::DeleteUploaded => {
                        self.inner.delete(key)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if key.contains("/manifests/v") && key.ends_with(".json") {
            let action = self.on_manifest_cas.lock().unwrap().take();
            if let Some(action) = action {
                match action {
                    CasConflictAction::QueueRetiredAndWin { prefix, target_key } => {
                        commit_retired_key(&self.inner, &prefix, &target_key)?;
                    }
                    CasConflictAction::DeleteAndWin { prefix, target_key } => {
                        self.inner.delete(&target_key)?;
                        let cat = ManifestCatalog::new(
                            Arc::clone(&self.inner) as Arc<dyn ObjectStore>,
                            &prefix,
                        );
                        let base = cat
                            .load_latest()?
                            .unwrap_or_else(|| ObjectStoreManifest::empty("rival-writer"));
                        let next_epoch = base.epoch + 1;
                        let next = ObjectStoreManifest {
                            epoch: next_epoch,
                            parent_epoch: base.epoch,
                            raft_checkpoint: base.raft_checkpoint,
                            flushed_lsn: base.flushed_lsn,
                            next_segment_id: base.next_segment_id,
                            created_ns: now_ns(),
                            writer_id: "rival-writer".into(),
                            owner_id: base.owner_id,
                            commit_nonce: SpanId::new_random().to_hex(),
                            segments: base.segments,
                            segment_list_refs: base.segment_list_refs,
                            eval_ssts: base.eval_ssts,
                            retired_segments: base.retired_segments,
                            catalog_v3_root_key: base.catalog_v3_root_key,
                            custom_tables_manifest_key: base.custom_tables_manifest_key,
                            span_dedup_needed: base.span_dedup_needed,
                        };
                        assert!(cat.try_commit(&next)?, "rival commit must take contested epoch");
                    }
                }
                return Ok(false);
            }
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.inner.last_modified_secs(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        let cur = self.exists_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let mut prev = self.exists_max_in_flight.load(Ordering::SeqCst);
        while cur > prev {
            match self.exists_max_in_flight.compare_exchange_weak(
                prev,
                cur,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => prev = actual,
            }
        }
        self.exists_checked_keys
            .lock()
            .unwrap()
            .push(key.to_string());
        if let Some(d) = *self.exists_delay.lock().unwrap() {
            std::thread::sleep(d);
        }
        let res = self.inner.exists(key);
        self.exists_in_flight.fetch_sub(1, Ordering::SeqCst);
        res
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn read_all_remote_users(
    store: Arc<dyn ObjectStore>,
    prefix: &str,
    tmp_dir: &std::path::Path,
) -> Vec<String> {
    let mut reader = ColumnarStore::open(tmp_dir).expect("open reader columnar store");
    reader
        .mount_object_store_manifest(store, prefix)
        .expect("mount remote manifest");
    let mut users = Vec::new();
    for seg in &reader.segments {
        for span in seg.read_all_spans().expect("read remote spans") {
            users.push(span.user_id);
        }
    }
    users.sort();
    users
}

#[test]
fn flush_refuses_commit_when_segment_queued_retired_and_next_flush_uses_new_name() {
    let tmp = TempDir::new("flush_retired");
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InterceptingObjectStore::new(Arc::clone(&mem)));
    let prefix = "flush_retired_prefix";

    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open db");

    db.ingest_span(make_user_span("u-init", "init", 1)).unwrap();
    db.flush().expect("initial flush must succeed");

    let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
    let m1 = catalog.load_latest().unwrap().expect("epoch 1 manifest");
    let init_keys: HashSet<String> = m1
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert_eq!(init_keys.len(), 1);

    // Queue the newly uploaded segment onto retired_segments before manifest CAS runs.
    db.ingest_span(make_user_span("u-42", "second", 2)).unwrap();
    store.arm_seg_put(SegPutAction::QueueRetired {
        prefix: prefix.to_string(),
    });
    let err = db
        .flush()
        .expect_err("flush commit must be refused when uploaded segment is in retired_segments");
    assert!(
        matches!(err, DbError::Storage(_)),
        "expected DbError::Storage, got: {err:?}"
    );

    let intercepted = store.take_intercepted_keys();
    assert_eq!(intercepted.len(), 1);
    let refused_key = &intercepted[0];

    let after_refusal = catalog.load_latest().unwrap().expect("manifest after refusal");
    let active_after_refusal: HashSet<String> = after_refusal
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert!(
        !active_after_refusal.contains(refused_key),
        "refused segment {refused_key} must not be committed into active manifest segments"
    );
    assert!(
        after_refusal
            .retired_segments
            .iter()
            .any(|r| r.object_key == *refused_key),
        "retired_segments must still record {refused_key}"
    );

    // Next flush must allocate a brand-new segment name and commit cleanly.
    db.flush().expect("retry flush after refusal must succeed");
    let final_m = catalog.load_latest().unwrap().expect("final manifest");
    let final_keys: HashSet<String> = final_m
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert_eq!(final_keys.len(), 2);
    assert!(
        !final_keys.contains(refused_key),
        "retry flush must not reuse refused segment name {refused_key}"
    );
    let new_keys: Vec<&String> = final_keys.difference(&init_keys).collect();
    assert_eq!(new_keys.len(), 1);
    assert_ne!(new_keys[0], refused_key);
    assert!(mem.exists(new_keys[0]).unwrap());

    let users = read_all_remote_users(
        Arc::clone(&mem) as Arc<dyn ObjectStore>,
        prefix,
        &tmp.0.join("reader"),
    );
    assert_eq!(users, vec!["u-42".to_string(), "u-init".to_string()]);
}

#[test]
fn flush_refuses_commit_when_uploaded_segment_deleted_and_next_flush_uses_new_name() {
    let tmp = TempDir::new("flush_deleted");
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InterceptingObjectStore::new(Arc::clone(&mem)));
    let prefix = "flush_deleted_prefix";

    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open db");

    db.ingest_span(make_user_span("u-init", "init", 1)).unwrap();
    db.flush().expect("initial flush must succeed");

    let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
    let m1 = catalog.load_latest().unwrap().expect("epoch 1 manifest");
    let init_epoch = m1.epoch;
    let init_keys: HashSet<String> = m1
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();

    // Delete the uploaded segment object before manifest CAS runs.
    db.ingest_span(make_user_span("u-42", "second", 2)).unwrap();
    store.arm_seg_put(SegPutAction::DeleteUploaded);
    let err = db
        .flush()
        .expect_err("flush commit must be refused when uploaded segment is missing");
    assert!(
        matches!(err, DbError::Storage(_)),
        "expected DbError::Storage, got: {err:?}"
    );

    let intercepted = store.take_intercepted_keys();
    assert_eq!(intercepted.len(), 1);
    let refused_key = &intercepted[0];
    assert!(!mem.exists(refused_key).unwrap());

    let after_refusal = catalog.load_latest().unwrap().expect("manifest after refusal");
    assert_eq!(
        after_refusal.epoch, init_epoch,
        "manifest epoch must not advance on refused commit"
    );
    let active_after_refusal: HashSet<String> = after_refusal
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert!(!active_after_refusal.contains(refused_key));

    // Next flush must upload under a fresh segment name and commit cleanly.
    db.flush().expect("retry flush after deletion refusal must succeed");
    let final_m = catalog.load_latest().unwrap().expect("final manifest");
    assert!(final_m.epoch > init_epoch);
    let final_keys: HashSet<String> = final_m
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert_eq!(final_keys.len(), 2);
    assert!(!final_keys.contains(refused_key));
    let new_keys: Vec<&String> = final_keys.difference(&init_keys).collect();
    assert_eq!(new_keys.len(), 1);
    assert_ne!(new_keys[0], refused_key);
    assert!(mem.exists(new_keys[0]).unwrap());

    let users = read_all_remote_users(
        Arc::clone(&mem) as Arc<dyn ObjectStore>,
        prefix,
        &tmp.0.join("reader"),
    );
    assert_eq!(users, vec!["u-42".to_string(), "u-init".to_string()]);
}

#[test]
fn delete_user_refuses_commit_when_replacement_queued_retired_and_retry_succeeds() {
    let tmp = TempDir::new("delete_user_retired");
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InterceptingObjectStore::new(Arc::clone(&mem)));
    let prefix = "del_user_retired";

    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open db");

    // Put both u-42 and u-keep in the same remote segment so DELETE USER must upload a replacement.
    db.ingest_span(make_user_span("u-42", "erase_me", 1)).unwrap();
    db.ingest_span(make_user_span("u-keep", "keep_me", 2)).unwrap();
    db.flush().expect("flush mixed-user segment");

    let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
    let m1 = catalog.load_latest().unwrap().expect("epoch 1 manifest");
    let orig_segs = m1.all_segments(mem.as_ref()).unwrap();
    assert_eq!(orig_segs.len(), 1);
    let orig_key = orig_segs[0].object_key.clone();

    // Queue the rewritten replacement segment onto retired_segments before replace_segments_cas runs.
    store.arm_seg_put(SegPutAction::QueueRetired {
        prefix: prefix.to_string(),
    });
    let err = db
        .query("DELETE USER 'u-42'")
        .expect_err("DELETE USER must fail when replacement segment is queued in retired_segments");
    assert!(
        matches!(err, DbError::Storage(_)),
        "expected DbError::Storage, got: {err:?}"
    );

    let intercepted = store.take_intercepted_keys();
    assert_eq!(intercepted.len(), 1);
    let refused_key = &intercepted[0];
    assert_ne!(refused_key, &orig_key);

    let after_refusal = catalog.load_latest().unwrap().expect("manifest after refusal");
    let active_after_refusal: HashSet<String> = after_refusal
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert!(
        active_after_refusal.contains(&orig_key),
        "original segment must remain active when replacement commit is refused"
    );
    assert!(
        !active_after_refusal.contains(refused_key),
        "refused replacement segment {refused_key} must not be committed"
    );

    // Retry DELETE USER: must upload under a fresh segment name and commit cleanly.
    db.query("DELETE USER 'u-42'")
        .expect("retry DELETE USER after refusal must succeed");

    let final_m = catalog.load_latest().unwrap().expect("final manifest");
    let final_keys: HashSet<String> = final_m
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert_eq!(final_keys.len(), 1);
    let committed_key = final_keys.iter().next().unwrap();
    assert_ne!(committed_key, &orig_key);
    assert_ne!(committed_key, refused_key);
    assert!(mem.exists(committed_key).unwrap());
    assert!(
        final_m
            .retired_segments
            .iter()
            .any(|r| r.object_key == orig_key),
        "original segment must be retired after successful DELETE USER"
    );

    let users = read_all_remote_users(
        Arc::clone(&mem) as Arc<dyn ObjectStore>,
        prefix,
        &tmp.0.join("reader"),
    );
    assert_eq!(users, vec!["u-keep".to_string()]);
}

#[test]
fn delete_user_refuses_commit_when_replacement_deleted_and_retry_succeeds() {
    let tmp = TempDir::new("delete_user_deleted");
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InterceptingObjectStore::new(Arc::clone(&mem)));
    let prefix = "del_user_deleted";

    let mut cfg = DbConfig::new(tmp.0.join("db"));
    cfg.cold_store = Some(Arc::clone(&store) as Arc<dyn ObjectStore>);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).expect("open db");

    db.ingest_span(make_user_span("u-42", "erase_me", 1)).unwrap();
    db.ingest_span(make_user_span("u-keep", "keep_me", 2)).unwrap();
    db.flush().expect("flush mixed-user segment");

    let catalog = ManifestCatalog::new(Arc::clone(&mem) as Arc<dyn ObjectStore>, prefix);
    let m1 = catalog.load_latest().unwrap().expect("epoch 1 manifest");
    let init_epoch = m1.epoch;
    let orig_key = m1.all_segments(mem.as_ref()).unwrap()[0].object_key.clone();

    // Delete the uploaded replacement segment before replace_segments_cas runs.
    store.arm_seg_put(SegPutAction::DeleteUploaded);
    let err = db
        .query("DELETE USER 'u-42'")
        .expect_err("DELETE USER must fail when replacement segment is deleted before commit");
    assert!(
        matches!(err, DbError::Storage(_)),
        "expected DbError::Storage, got: {err:?}"
    );

    let intercepted = store.take_intercepted_keys();
    assert_eq!(intercepted.len(), 1);
    let refused_key = &intercepted[0];
    assert!(!mem.exists(refused_key).unwrap());

    let after_refusal = catalog.load_latest().unwrap().expect("manifest after refusal");
    assert_eq!(after_refusal.epoch, init_epoch);
    let active_after_refusal: HashSet<String> = after_refusal
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert!(active_after_refusal.contains(&orig_key));
    assert!(!active_after_refusal.contains(refused_key));

    // Retry DELETE USER: must upload under a fresh segment name and commit cleanly.
    db.query("DELETE USER 'u-42'")
        .expect("retry DELETE USER after deletion refusal must succeed");

    let final_m = catalog.load_latest().unwrap().expect("final manifest");
    assert!(final_m.epoch > init_epoch);
    let final_keys: HashSet<String> = final_m
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert_eq!(final_keys.len(), 1);
    let committed_key = final_keys.iter().next().unwrap();
    assert_ne!(committed_key, &orig_key);
    assert_ne!(committed_key, refused_key);
    assert!(mem.exists(committed_key).unwrap());

    let users = read_all_remote_users(
        Arc::clone(&mem) as Arc<dyn ObjectStore>,
        prefix,
        &tmp.0.join("reader"),
    );
    assert_eq!(users, vec!["u-keep".to_string()]);
}

#[test]
fn cas_retry_rechecks_retired_and_missing_segments_on_every_attempt() {
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InterceptingObjectStore::new(Arc::clone(&mem)));
    let prefix = "retry_recheck";
    let catalog = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);

    // Seed epoch 1 with an existing segment.
    let seg1_key = catalog.segment_key(1);
    mem.put(&seg1_key, b"seg1").unwrap();
    let seg1 = dummy_entry(1, seg1_key.clone());
    let m1 = catalog
        .append_segments_cas("w1", std::slice::from_ref(&seg1), 1, 4)
        .expect("seed epoch 1");
    assert_eq!(m1.epoch, 1);

    // 1. append_entries_cas_with_catalog_v3: passes attempt 0 validation, loses CAS to a rival
    //    commit that queues seg2 on retired_segments -> attempt 1 must refuse!
    let seg2_key = catalog.segment_key(2);
    mem.put(&seg2_key, b"seg2").unwrap();
    let seg2 = dummy_entry(2, seg2_key.clone());
    store.arm_manifest_cas(CasConflictAction::QueueRetiredAndWin {
        prefix: prefix.to_string(),
        target_key: seg2_key.clone(),
    });
    let err = catalog
        .append_entries_cas("w1", std::slice::from_ref(&seg2), &[], 2, 4)
        .expect_err("attempt 1 must refuse segment retired during CAS conflict");
    assert!(matches!(err, DbError::Storage(_)), "got: {err:?}");
    let after_append_ret = catalog.load_latest().unwrap().unwrap();
    assert!(
        !after_append_ret
            .all_segments(mem.as_ref())
            .unwrap()
            .iter()
            .any(|s| s.object_key == seg2_key)
    );

    // 2. append_entries_cas_with_catalog_v3: passes attempt 0 validation, loses CAS while seg3
    //    is deleted from the object store -> attempt 1 must refuse!
    let seg3_key = catalog.segment_key(3);
    mem.put(&seg3_key, b"seg3").unwrap();
    let seg3 = dummy_entry(3, seg3_key.clone());
    store.arm_manifest_cas(CasConflictAction::DeleteAndWin {
        prefix: prefix.to_string(),
        target_key: seg3_key.clone(),
    });
    let err = catalog
        .append_segments_cas("w1", std::slice::from_ref(&seg3), 3, 4)
        .expect_err("attempt 1 must refuse segment deleted during CAS conflict");
    assert!(matches!(err, DbError::Storage(_)), "got: {err:?}");
    let after_append_del = catalog.load_latest().unwrap().unwrap();
    assert!(
        !after_append_del
            .all_segments(mem.as_ref())
            .unwrap()
            .iter()
            .any(|s| s.object_key == seg3_key)
    );

    // 3. replace_segments_cas: passes attempt 0 validation, loses CAS to a rival commit that
    //    queues seg4 on retired_segments -> attempt 1 must refuse!
    let seg4_key = catalog.segment_key(4);
    mem.put(&seg4_key, b"seg4").unwrap();
    let seg4 = dummy_entry(4, seg4_key.clone());
    store.arm_manifest_cas(CasConflictAction::QueueRetiredAndWin {
        prefix: prefix.to_string(),
        target_key: seg4_key.clone(),
    });
    let err = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&seg1_key),
            std::slice::from_ref(&seg4),
            4,
            4,
        )
        .expect_err("replace attempt 1 must refuse segment retired during CAS conflict");
    assert!(matches!(err, DbError::Storage(_)), "got: {err:?}");
    let after_rep_ret = catalog.load_latest().unwrap().unwrap();
    let active_keys: HashSet<String> = after_rep_ret
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert!(active_keys.contains(&seg1_key));
    assert!(!active_keys.contains(&seg4_key));

    // 4. replace_segments_cas: passes attempt 0 validation, loses CAS while seg5 is deleted ->
    //    attempt 1 must refuse!
    let seg5_key = catalog.segment_key(5);
    mem.put(&seg5_key, b"seg5").unwrap();
    let seg5 = dummy_entry(5, seg5_key.clone());
    store.arm_manifest_cas(CasConflictAction::DeleteAndWin {
        prefix: prefix.to_string(),
        target_key: seg5_key.clone(),
    });
    let err = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&seg1_key),
            std::slice::from_ref(&seg5),
            5,
            4,
        )
        .expect_err("replace attempt 1 must refuse segment deleted during CAS conflict");
    assert!(matches!(err, DbError::Storage(_)), "got: {err:?}");
    let after_rep_del = catalog.load_latest().unwrap().unwrap();
    let active_keys: HashSet<String> = after_rep_del
        .all_segments(mem.as_ref())
        .unwrap()
        .into_iter()
        .map(|s| s.object_key)
        .collect();
    assert!(active_keys.contains(&seg1_key));
    assert!(!active_keys.contains(&seg5_key));
}

#[test]
fn exists_checks_batch_at_most_eight_concurrent_probes_and_refuse_partial_missing() {
    let mem = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InterceptingObjectStore::new(Arc::clone(&mem)));
    let prefix = "batch_exists";
    let catalog = ManifestCatalog::new(Arc::clone(&store) as Arc<dyn ObjectStore>, prefix);

    let mut entries = Vec::new();
    for id in 1..=24u64 {
        let key = catalog.segment_key(id);
        mem.put(&key, format!("payload-{id}").as_bytes()).unwrap();
        entries.push(dummy_entry(id, key));
    }

    store.set_exists_delay(Some(Duration::from_millis(2)));
    store.reset_exists_stats();
    let m1 = catalog
        .append_entries_cas_with_catalog_v3("w1", &entries, &[], &[], 24, None, 4)
        .expect("all 24 uploaded segments must commit cleanly");
    assert_eq!(m1.epoch, 1);

    let max_in_flight = store.exists_max_in_flight.load(Ordering::SeqCst);
    assert!(
        (1..=8).contains(&max_in_flight),
        "expected bounded 1..=8 concurrent exists probes, observed {max_in_flight}"
    );
    let checked_seg_keys: HashSet<String> = store
        .exists_checked_keys
        .lock()
        .unwrap()
        .iter()
        .filter(|k| k.ends_with(".tseg"))
        .cloned()
        .collect();
    assert_eq!(checked_seg_keys.len(), 24, "every unique new segment must be probed");

    // Now prepare a 24-segment batch where segment #17 is missing from the object store.
    store.set_exists_delay(None);
    let mut batch2 = Vec::new();
    for id in 25..=48u64 {
        let key = catalog.segment_key(id);
        if id != 41 {
            mem.put(&key, format!("payload-{id}").as_bytes()).unwrap();
        }
        batch2.push(dummy_entry(id, key));
    }

    let err_append = catalog
        .append_entries_cas_with_catalog_v3("w1", &batch2, &[], &[], 48, None, 4)
        .expect_err("append must refuse batch when one segment is missing");
    assert!(matches!(err_append, DbError::Storage(_)), "got: {err_append:?}");

    let err_replace = catalog
        .replace_segments_cas(
            None,
            std::slice::from_ref(&entries[0].object_key),
            &batch2,
            48,
            4,
        )
        .expect_err("replace must refuse batch when one segment is missing");
    assert!(matches!(err_replace, DbError::Storage(_)), "got: {err_replace:?}");

    let latest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(latest.epoch, 1, "manifest epoch must stay at 1 after refused commits");
}
