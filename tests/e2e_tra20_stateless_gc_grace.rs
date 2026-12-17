//! TRA-20 standalone regression suite:
//! 1. Deterministic `BlockingCasStore` race: SQL `VACUUM` while writer is paused between segment
//!    upload and manifest CAS must preserve uploaded `.tseg`/`.tidx`, keep every object across the
//!    entire active `last_full_version..=latest` delta chain live, and make the acked span readable.
//! 2. Check 3 (stalled CAS past grace + mismatched-grace variant `writer=3600s / vacuum=60s`):
//!    when GC deletes `seg_key` while `put_if_absent` is stalled, the writer MUST NOT ACK, MUST
//!    publish a compensating Full snapshot retiring the reclaimed segment, and EVERY key from
//!    `last_full_version..=latest` MUST exist with zero dangling pointers.
//! 3. Pre-CAS deadline abort, zero `stateless_leases/` clutter, and legacy un-timestamped orphan
//!    reclamation via `ObjectStore::last_modified_secs` (`LocalFsObjectStore` mtime).
//! 4. Real 2-independent-writer-engine + continuous SQL `VACUUM` + injected CAS-latency soak
//!    asserting zero ingest failures, 100% `exists()` across `last_full_version..=latest`, and
//!    exact span-ID parity.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    ManifestFormat, StatelessDurability, StatelessManifestEntry, StatelessS3Config,
    StatelessS3ServerEngine, gc_orphan_segments, load_latest_stateless_manifest_incremental,
    stateless_manifest_key, stateless_segment_key,
};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra20_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_span(name: &str, ts_offset: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        start_ns: 1_700_000_000_000_000_000 + ts_offset,
        end_ns: 1_700_000_000_000_000_001 + ts_offset,
        ..Span::default()
    }
}

/// Assert EVERY segment & tidx key referenced anywhere from `last_full_version..=latest` exists!
fn assert_full_delta_chain_objects_exist(store: &dyn ObjectStore, prefix: &str) {
    let resolved = load_latest_stateless_manifest_incremental(store, prefix, None, 0)
        .expect("load latest manifest")
        .expect("manifest must exist");
    let chain_start = resolved.last_full_version.max(1);
    assert!(
        chain_start <= resolved.manifest.version,
        "invalid delta chain {chain_start}..={}",
        resolved.manifest.version
    );
    for ver in chain_start..=resolved.manifest.version {
        let mkey = stateless_manifest_key(prefix, ver);
        let raw = store
            .get(&mkey)
            .unwrap_or_else(|e| panic!("missing manifest entry v{ver} ({mkey}): {e}"));
        let entry = StatelessManifestEntry::from_json_bytes(&raw)
            .unwrap_or_else(|e| panic!("corrupt manifest entry v{ver}: {e}"));
        let segs = match entry.format {
            ManifestFormat::Full { segments } => segments,
            ManifestFormat::Delta { added_segments, .. } => added_segments,
        };
        for seg in segs {
            assert!(
                store.exists(&seg.object_key).unwrap(),
                "dangling segment key '{}' in manifest v{ver} (chain {chain_start}..={})",
                seg.object_key,
                resolved.manifest.version
            );
            if let Some(ref tk) = seg.tidx_object_key {
                assert!(
                    store.exists(tk).unwrap(),
                    "dangling tidx key '{tk}' in manifest v{ver}"
                );
            }
        }
    }
    for seg in &resolved.manifest.segments {
        assert!(
            store.exists(&seg.object_key).unwrap(),
            "dangling active segment '{}'",
            seg.object_key
        );
        if let Some(ref tk) = seg.tidx_object_key {
            assert!(store.exists(tk).unwrap(), "dangling active tidx '{tk}'");
        }
    }
}

/// Every segment and tidx key referenced by the latest manifest or anywhere in its
/// `last_full_version..=latest` chain that does not exist in `store`.
fn missing_chain_keys(store: &dyn ObjectStore, prefix: &str) -> HashSet<String> {
    let resolved = load_latest_stateless_manifest_incremental(store, prefix, None, 0)
        .expect("load latest manifest")
        .expect("manifest must exist");
    let mut segs = resolved.manifest.segments.clone();
    for ver in resolved.last_full_version.max(1)..=resolved.manifest.version {
        let mkey = stateless_manifest_key(prefix, ver);
        let raw = store
            .get(&mkey)
            .unwrap_or_else(|e| panic!("missing manifest entry v{ver} ({mkey}): {e}"));
        let entry = StatelessManifestEntry::from_json_bytes(&raw)
            .unwrap_or_else(|e| panic!("corrupt manifest entry v{ver}: {e}"));
        segs.extend(match entry.format {
            ManifestFormat::Full { segments } => segments,
            ManifestFormat::Delta { added_segments, .. } => added_segments,
        });
    }
    let mut missing = HashSet::new();
    for seg in segs {
        if !store.exists(&seg.object_key).unwrap() {
            missing.insert(seg.object_key);
        }
        if let Some(tk) = seg.tidx_object_key
            && !store.exists(&tk).unwrap()
        {
            missing.insert(tk);
        }
    }
    missing
}

/// `ObjectStore` wrapper that deterministically pauses a chosen manifest CAS `put_if_none_match`
/// call using two barriers (`reached` -> test runs VACUUM -> `release`).
struct BlockingCasStore {
    inner: Arc<dyn ObjectStore>,
    target_manifest_key: String,
    armed: AtomicBool,
    reached: Arc<Barrier>,
    release: Arc<Barrier>,
    override_mtime: Mutex<Option<(String, u64)>>,
}

impl ObjectStore for BlockingCasStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if key == self.target_manifest_key && self.armed.swap(false, Ordering::SeqCst) {
            self.reached.wait();
            self.release.wait();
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
        if let Some((ref target, ts)) = *self.override_mtime.lock().unwrap()
            && key.contains(target.as_str())
        {
            return Ok(Some(ts));
        }
        self.inner.last_modified_secs(key)
    }
    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }
    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn tra20_deterministic_vacuum_during_cas_preserves_segment_and_delta_chain() {
    let dir = TempDirGuard::new("det_race");
    let prefix = "tra20/det";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    // Seed v1 (Full) + v2 (Delta), then pause on v3 (Delta) to exercise delta chain checks!
    let target_v3 = stateless_manifest_key(prefix, 3);
    let store = Arc::new(BlockingCasStore {
        inner: Arc::clone(&backing),
        target_manifest_key: target_v3,
        armed: AtomicBool::new(true),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
        override_mtime: Mutex::new(None),
    });

    let writer_cfg = StatelessS3Config::new(prefix, dir.0.join("cache_w"))
        .with_durability(StatelessDurability::Sync)
        .with_snapshot_every(8)
        .with_manifest_poll_ttl_ms(0);
    let writer = Arc::new(
        StatelessS3ServerEngine::new(store.clone() as Arc<dyn ObjectStore>, writer_cfg, None)
            .unwrap(),
    );
    writer.ingest_sync(vec![make_span("seed1", 1)]).unwrap();
    writer.ingest_sync(vec![make_span("seed2", 2)]).unwrap();

    // Separate VACUUM pod sharing the same store
    let vac_cfg = StatelessS3Config::new(prefix, dir.0.join("cache_v"))
        .with_durability(StatelessDurability::Sync)
        .with_manifest_poll_ttl_ms(0);
    let vac_db = TrajectDb::open(
        DbConfig::new(dir.0.join("vac_db"))
            .with_stateless_s3(Arc::clone(&backing), vac_cfg),
    )
    .unwrap();

    let target_span = make_span("in_flight_v3", 3);
    let target_sid = target_span.span_id;
    let w_clone = Arc::clone(&writer);
    let writer_thread = std::thread::spawn(move || w_clone.ingest_sync(vec![target_span]));

    reached.wait();
    // Writer uploaded v3 .tseg/.tidx and is now paused before v3 CAS lands -> run SQL VACUUM!
    vac_db.query("VACUUM").expect("SQL VACUUM");
    release.wait();

    let receipt = writer_thread
        .join()
        .unwrap()
        .expect("in-flight ingest must succeed cleanly");
    let seg_key = receipt.segment_key.expect("segment_key");
    assert!(backing.exists(&seg_key).unwrap(), "VACUUM deleted in-flight seg '{seg_key}'");
    if let Some(ref tk) = receipt.tidx_key {
        assert!(backing.exists(tk).unwrap(), "VACUUM deleted in-flight tidx '{tk}'");
    }

    // Verify zero stateless_leases/ objects were ever created!
    assert!(
        backing.list(&format!("{prefix}/stateless_leases/")).unwrap().is_empty(),
        "no useless lease objects should be written on flush"
    );

    // Check EVERY object from last_full_version..=latest AND verify fresh reader returns target_sid!
    assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);
    let reader = StatelessS3ServerEngine::new(
        Arc::clone(&backing),
        StatelessS3Config::new(prefix, dir.0.join("cache_r"))
            .with_durability(StatelessDurability::Sync)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let all = reader.read_all_spans(None, None).unwrap();
    assert!(all.iter().any(|s| s.span_id == target_sid));
    assert_eq!(all.len(), 3);
}

#[test]
fn tra20_check3_stalled_cas_past_grace_rolls_back_and_never_acks() {
    for (case_name, writer_grace, vac_grace) in [
        ("same_grace_60", 60u64, 60u64),
        ("mismatched_writer3600_vac60", 3600u64, 60u64),
    ] {
        let dir = TempDirGuard::new(case_name);
        let prefix = format!("tra20/{case_name}");
        let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let reached = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let target_v2 = stateless_manifest_key(&prefix, 2);
        let store = Arc::new(BlockingCasStore {
            inner: Arc::clone(&backing),
            target_manifest_key: target_v2,
            armed: AtomicBool::new(true),
            reached: Arc::clone(&reached),
            release: Arc::clone(&release),
            override_mtime: Mutex::new(None),
        });

        let writer_cfg = StatelessS3Config::new(&prefix, dir.0.join("cache_w"))
            .with_durability(StatelessDurability::Sync)
            .with_gc_grace_secs(writer_grace)
            .with_manifest_poll_ttl_ms(0);
        let writer = Arc::new(
            StatelessS3ServerEngine::new(store.clone() as Arc<dyn ObjectStore>, writer_cfg, None)
                .unwrap(),
        );
        let seed_span = make_span("seed_ok", 1);
        let seed_sid = seed_span.span_id;
        writer.ingest_sync(vec![seed_span]).unwrap();

        let vac_cfg = StatelessS3Config::new(&prefix, dir.0.join("cache_v"))
            .with_durability(StatelessDurability::Sync)
            .with_gc_grace_secs(vac_grace)
            .with_manifest_poll_ttl_ms(0);
        let vac_eng = StatelessS3ServerEngine::new(Arc::clone(&backing), vac_cfg, None).unwrap();

        let doomed_span = make_span("stalled_past_grace", 2);
        let doomed_sid = doomed_span.span_id;
        let w_clone = Arc::clone(&writer);
        let writer_thread = std::thread::spawn(move || w_clone.ingest_sync(vec![doomed_span]));

        // Wait until writer has uploaded seg_v2 and is paused INSIDE `put_if_none_match` for v2!
        reached.wait();

        // Find the newly uploaded unreferenced segment key
        let segs_before: Vec<String> = backing
            .list(&format!("{prefix}/stateless_segments/"))
            .unwrap()
            .into_iter()
            .filter(|k| k.ends_with(".tseg"))
            .collect();
        assert_eq!(segs_before.len(), 2, "{case_name}: expected seed + in-flight segment");
        let seed_key = writer.list_active_segments().unwrap()[0].object_key.clone();
        let in_flight_key = segs_before
            .into_iter()
            .find(|k| k != &seed_key)
            .expect("in-flight segment key");

        // Simulate 62 seconds elapsing while writer's CAS is stalled, then VACUUM reaps it!
        let future_now = now_secs().saturating_add(vac_grace + 5);
        let gc_stats = vac_eng
            .gc_orphans_with_last_modified(vac_grace, future_now, |_| None)
            .unwrap();
        assert!(
            gc_stats.orphans_deleted >= 1,
            "{case_name}: expected VACUUM past grace to delete stalled orphan"
        );
        assert!(
            !backing.exists(&in_flight_key).unwrap(),
            "{case_name}: expected stalled segment '{in_flight_key}' to be deleted before CAS resumes"
        );

        // Release stalled CAS -> v2 lands pointing to the deleted segment!
        // Post-CAS check MUST detect deletion, commit compensating Full snapshot v3, and return Err!
        release.wait();
        let res = writer_thread.join().unwrap();
        assert!(
            res.is_err(),
            "{case_name}: writer MUST NEVER ACK a segment reclaimed during stalled CAS! got: {res:?}"
        );

        // Verify compensating Full snapshot retired the deleted key: EVERY key in
        // `last_full_version..=latest` exists, and fresh reader reads cleanly without 404!
        assert_full_delta_chain_objects_exist(backing.as_ref(), &prefix);
        let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), &prefix, None, 0)
            .unwrap()
            .unwrap();
        assert!(
            resolved.manifest.version >= 3,
            "{case_name}: expected compensating Full snapshot v3+, got v{}",
            resolved.manifest.version
        );
        assert_eq!(
            resolved.last_full_version, resolved.manifest.version,
            "{case_name}: compensating rollback must be a Full snapshot so delta chain drops dangling v2"
        );
        assert!(
            !resolved
                .manifest
                .segments
                .iter()
                .any(|s| s.object_key == in_flight_key),
            "{case_name}: active manifest still references deleted segment!"
        );

        let fresh_reader = StatelessS3ServerEngine::new(
            Arc::clone(&backing),
            StatelessS3Config::new(&prefix, dir.0.join("cache_r"))
                .with_durability(StatelessDurability::Sync)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap();
        let spans = fresh_reader
            .read_all_spans(None, None)
            .expect("fresh reader must read cleanly without 404 after compensating rollback");
        let ids: HashSet<SpanId> = spans.iter().map(|s| s.span_id).collect();
        assert!(ids.contains(&seed_sid), "{case_name}: seed span missing");
        assert!(
            !ids.contains(&doomed_sid),
            "{case_name}: un-acked reclaimed span must not be present"
        );
    }
}

#[test]
fn tra20_pre_cas_deadline_abort_and_legacy_untimestamped_orphan_reclaim() {
    let dir = TempDirGuard::new("deadline_and_legacy");
    let prefix = "tra20/legacy";

    // 1. Pre-CAS deadline abort: simulated server `last_modified_secs` already older than
    //    `commit_deadline_secs` (= 30s for grace = 60s) -> aborts BEFORE writing manifest v1!
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let old_ts = now_secs().saturating_sub(45);
    let store = Arc::new(BlockingCasStore {
        inner: Arc::clone(&backing),
        target_manifest_key: "unused".into(),
        armed: AtomicBool::new(false),
        reached: Arc::new(Barrier::new(1)),
        release: Arc::new(Barrier::new(1)),
        override_mtime: Mutex::new(Some((".tseg".into(), old_ts))),
    });
    let writer = StatelessS3ServerEngine::new(
        store,
        StatelessS3Config::new(prefix, dir.0.join("cache_dl"))
            .with_durability(StatelessDurability::Sync)
            .with_gc_grace_secs(60)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let err = writer
        .ingest_sync(vec![make_span("expired_before_cas", 1)])
        .expect_err("segment older than commit_deadline_secs must abort before CAS");
    assert!(
        err.to_string().contains("exceeded commit deadline"),
        "unexpected error: {err}"
    );
    assert!(
        !backing.exists(&stateless_manifest_key(prefix, 1)).unwrap(),
        "pre-CAS deadline abort must NOT write manifest v1"
    );

    // 2. Legacy un-timestamped orphan key in LocalFsObjectStore -> reclaimed via real FS mtime!
    let fs_store = LocalFsObjectStore::new(dir.0.join("local_obj")).unwrap();
    let legacy_key = stateless_segment_key(prefix, 0x0000_0000_0000_9999);
    let legacy_tidx = legacy_key.replace(".tseg", ".tidx");
    fs_store.put(&legacy_key, b"legacy-orphan-tseg").unwrap();
    fs_store.put(&legacy_tidx, b"legacy-orphan-tidx").unwrap();
    assert!(
        fs_store.last_modified_secs(&legacy_key).unwrap().is_some(),
        "LocalFsObjectStore::last_modified_secs must report real FS mtime"
    );
    // Backdate file mtime by 120s using std::fs::File::set_modified
    let old_sys = SystemTime::now() - Duration::from_secs(120);
    for rel in [&legacy_key, &legacy_tidx] {
        let p = dir.0.join("local_obj").join(rel);
        fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(old_sys)
            .unwrap();
    }
    let stats = gc_orphan_segments(&fs_store, prefix, 60).unwrap();
    assert_eq!(stats.orphans_deleted, 2, "legacy un-timestamped orphans must be reclaimed via mtime");
    assert!(!fs_store.exists(&legacy_key).unwrap());
    assert!(!fs_store.exists(&legacy_tidx).unwrap());
}

struct LatencyCasStore {
    inner: Arc<dyn ObjectStore>,
    cas_delay_ms: u64,
    cas_calls: AtomicUsize,
}

impl ObjectStore for LatencyCasStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }
    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if key.contains("/stateless_manifests/v") {
            let n = self.cas_calls.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis((n as u64 % 4 + 1) * self.cas_delay_ms));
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
        self.inner.exists(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

#[test]
fn tra20_two_independent_writer_engines_and_continuous_vacuum_soak() {
    let dir = TempDirGuard::new("multi_writer_soak");
    let prefix = "tra20/soak";
    let backing: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.0.join("obj_store")).unwrap());
    let delayed_store = Arc::new(LatencyCasStore {
        inner: Arc::clone(&backing),
        cas_delay_ms: 5,
        cas_calls: AtomicUsize::new(0),
    });

    // Two distinct writer engines (independent pod caches & manifest state) + 3rd VACUUM pod
    let w1 = Arc::new(
        StatelessS3ServerEngine::new(
            delayed_store.clone() as Arc<dyn ObjectStore>,
            StatelessS3Config::new(prefix, dir.0.join("cache_w1"))
                .with_durability(StatelessDurability::Sync)
                .with_snapshot_every(4)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap(),
    );
    let w2 = Arc::new(
        StatelessS3ServerEngine::new(
            delayed_store.clone() as Arc<dyn ObjectStore>,
            StatelessS3Config::new(prefix, dir.0.join("cache_w2"))
                .with_durability(StatelessDurability::Sync)
                .with_snapshot_every(4)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap(),
    );
    let vac_db = TrajectDb::open(
        DbConfig::new(dir.0.join("vac_db")).with_stateless_s3(
            Arc::clone(&backing),
            StatelessS3Config::new(prefix, dir.0.join("cache_v"))
                .with_durability(StatelessDurability::Sync)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
        ),
    )
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let acked: Arc<Mutex<HashSet<SpanId>>> = Arc::new(Mutex::new(HashSet::new()));
    let vac_runs = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for (wi, eng) in [(0usize, w1), (1usize, w2)] {
        let ak = Arc::clone(&acked);
        handles.push(std::thread::spawn(move || {
            for seq in 0..25u64 {
                let sp = make_span(&format!("soak_w{wi}_{seq}"), wi as u64 * 1000 + seq);
                let sid = sp.span_id;
                eng.ingest_sync(vec![sp]).unwrap_or_else(|e| {
                    panic!("writer {wi} seq {seq} failed unexpectedly under concurrent VACUUM: {e}")
                });
                ak.lock().unwrap().insert(sid);
            }
        }));
    }

    let st_v = Arc::clone(&stop);
    let vr_v = Arc::clone(&vac_runs);
    let vac_thread = std::thread::spawn(move || {
        while !st_v.load(Ordering::Relaxed) {
            vac_db.query("VACUUM").expect("SQL VACUUM during soak");
            vr_v.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(15));
        }
    });

    for h in handles {
        h.join().unwrap();
    }
    stop.store(true, Ordering::Relaxed);
    vac_thread.join().unwrap();

    assert!(vac_runs.load(Ordering::Relaxed) >= 5, "expected continuous VACUUMs during soak");
    assert_eq!(acked.lock().unwrap().len(), 50, "all 50 spans across 2 writers must be acked");
    assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);

    let fresh_reader = StatelessS3ServerEngine::new(
        Arc::clone(&backing),
        StatelessS3Config::new(prefix, dir.0.join("cache_r"))
            .with_durability(StatelessDurability::Sync)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let final_ids: HashSet<SpanId> = fresh_reader
        .read_all_spans(None, None)
        .unwrap()
        .into_iter()
        .map(|s| s.span_id)
        .collect();
    assert_eq!(
        final_ids,
        *acked.lock().unwrap(),
        "100% span-ID parity required between acked spans and fresh reader SELECT"
    );
}

#[test]
fn tra20_post_cas_real_deadline_and_reversed_grace_mismatch_never_false_acks() {
    // Part A (verdict item 3): grace=60s -> writer deadline=30s; hold v2 CAS for a REAL 31s while
    // the segment still exists -> post-CAS monotonic deadline check MUST return Err("exceeded commit deadline")
    // and publish a compensating Full snapshot without the segment.
    {
        let dir = TempDirGuard::new("post_cas_31s");
        let prefix = "tra20/post_cas_31s";
        let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let reached = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let target_v2 = stateless_manifest_key(prefix, 2);
        let store = Arc::new(BlockingCasStore {
            inner: Arc::clone(&backing),
            target_manifest_key: target_v2,
            armed: AtomicBool::new(true),
            reached: Arc::clone(&reached),
            release: Arc::clone(&release),
            override_mtime: Mutex::new(None),
        });
        let writer = Arc::new(
            StatelessS3ServerEngine::new(
                store.clone() as Arc<dyn ObjectStore>,
                StatelessS3Config::new(prefix, dir.0.join("cache_w"))
                    .with_durability(StatelessDurability::Sync)
                    .with_gc_grace_secs(60)
                    .with_manifest_poll_ttl_ms(0),
                None,
            )
            .unwrap(),
        );
        let seed = make_span("seed_31s", 1);
        let seed_sid = seed.span_id;
        writer.ingest_sync(vec![seed]).unwrap();

        let w_c = Arc::clone(&writer);
        let stalled_sp = make_span("stalled_31s", 2);
        let t = std::thread::spawn(move || w_c.ingest_sync(vec![stalled_sp]));
        reached.wait();
        // Hold CAS for a real 31 seconds (> 30s commit deadline) without deleting the segment
        std::thread::sleep(Duration::from_secs(31));
        release.wait();

        let err = t
            .join()
            .unwrap()
            .expect_err("post-CAS 31s stall MUST fail with exceeded commit deadline");
        assert!(
            err.to_string().contains("exceeded commit deadline"),
            "expected 'exceeded commit deadline' error, got: {err}"
        );
        let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
            .unwrap()
            .unwrap();
        assert!(resolved.manifest.version >= 3);
        assert_eq!(
            resolved.last_full_version, resolved.manifest.version,
            "compensating rollback after post-CAS deadline must be a Full snapshot"
        );
        assert_eq!(resolved.manifest.segments.len(), 1, "stalled segment must be rolled back");
        assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);
        let reader = StatelessS3ServerEngine::new(
            Arc::clone(&backing),
            StatelessS3Config::new(prefix, dir.0.join("cache_r"))
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap();
        let all = reader.read_all_spans(None, None).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].span_id, seed_sid);
    }

    // Part B (verdict item 4 — reversed grace mismatch: writer=3600s, VACUUM=60s, GC delete held
    // until AFTER ingest_sync finishes): because writer derives its deadline conservatively from
    // the 60s floor (30s), a segment aged 35s at post-CAS fails closed and rolls back BEFORE GC
    // deletes it — zero false ACK!
    {
        let dir = TempDirGuard::new("rev_mismatch");
        let prefix = "tra20/rev_mismatch";
        let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let reached = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let target_v2 = stateless_manifest_key(prefix, 2);
        let store = Arc::new(BlockingCasStore {
            inner: Arc::clone(&backing),
            target_manifest_key: target_v2,
            armed: AtomicBool::new(true),
            reached: Arc::clone(&reached),
            release: Arc::clone(&release),
            override_mtime: Mutex::new(None),
        });
        let writer = Arc::new(
            StatelessS3ServerEngine::new(
                store.clone() as Arc<dyn ObjectStore>,
                StatelessS3Config::new(prefix, dir.0.join("cache_w"))
                    .with_durability(StatelessDurability::Sync)
                    .with_gc_grace_secs(3600)
                    .with_manifest_poll_ttl_ms(0),
                None,
            )
            .unwrap(),
        );
        assert_eq!(writer.config().commit_deadline_secs(), 30);
        writer.ingest_sync(vec![make_span("seed_rev", 1)]).unwrap();

        let w_c = Arc::clone(&writer);
        let sp = make_span("rev_mismatch_span", 2);
        let t = std::thread::spawn(move || w_c.ingest_sync(vec![sp]));
        reached.wait();

        // Find the in-flight segment key and simulate 35s elapsed BEFORE GC deletes it
        let seed_key = writer.list_active_segments().unwrap()[0].object_key.clone();
        let in_flight_key = backing
            .list(&format!("{prefix}/stateless_segments/"))
            .unwrap()
            .into_iter()
            .find(|k| k.ends_with(".tseg") && k != &seed_key)
            .expect("in-flight seg");
        *store.override_mtime.lock().unwrap() =
            Some((in_flight_key.clone(), now_secs().saturating_sub(35)));
        // Note: segment STILL EXISTS on S3 when writer resumes (GC hasn't deleted it yet)!
        assert!(backing.exists(&in_flight_key).unwrap());
        release.wait();

        let err = t
            .join()
            .unwrap()
            .expect_err("reversed mismatch (writer=3600, GC=60) MUST reject >30s post-CAS commit");
        assert!(
            err.to_string().contains("exceeded commit deadline"),
            "expected commit deadline rollback error, got: {err}"
        );
        // Now GC deletes the unreferenced segment after 60s -> manifest stays 100% consistent!
        let vac_eng = StatelessS3ServerEngine::new(
            Arc::clone(&backing),
            StatelessS3Config::new(prefix, dir.0.join("cache_v"))
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap();
        let stats = vac_eng
            .gc_orphans_with_last_modified(60, now_secs() + 70, |_| None)
            .unwrap();
        assert!(stats.orphans_deleted >= 1);
        assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);
    }
}

#[test]
fn tra20_compaction_post_cas_rollback_restores_retired_inputs() {
    let dir = TempDirGuard::new("compact_rb");
    let prefix = "tra20/compact_rb";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    // v1 = seg1, v2 = seg2, v3 = compaction commit (retires seg1+seg2, adds seg_out)
    let target_v3 = stateless_manifest_key(prefix, 3);
    let store = Arc::new(BlockingCasStore {
        inner: Arc::clone(&backing),
        target_manifest_key: target_v3,
        armed: AtomicBool::new(true),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
        override_mtime: Mutex::new(None),
    });
    let eng = Arc::new(
        StatelessS3ServerEngine::new(
            store.clone() as Arc<dyn ObjectStore>,
            StatelessS3Config::new(prefix, dir.0.join("cache_c"))
                .with_durability(StatelessDurability::Sync)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap(),
    );
    let s1 = make_span("c_input_1", 1);
    let s2 = make_span("c_input_2", 2);
    let sid1 = s1.span_id;
    let sid2 = s2.span_id;
    let r1 = eng.ingest_sync(vec![s1]).unwrap();
    let r2 = eng.ingest_sync(vec![s2]).unwrap();
    let k1 = r1.segment_key.unwrap();
    let k2 = r2.segment_key.unwrap();

    let eng_c = Arc::clone(&eng);
    let t = std::thread::spawn(move || eng_c.compact_segments(2));
    reached.wait();

    // Delete the newly uploaded compaction output segment while compaction CAS v3 is paused!
    let out_key = backing
        .list(&format!("{prefix}/stateless_segments/"))
        .unwrap()
        .into_iter()
        .find(|k| k.ends_with(".tseg") && k != &k1 && k != &k2)
        .expect("compacted output segment");
    backing.delete(&out_key).unwrap();
    release.wait();

    let err = t
        .join()
        .unwrap()
        .expect_err("compaction whose output disappeared before post-CAS check MUST fail");
    assert!(
        err.to_string().contains("no longer exists") && err.to_string().contains("rolled back"),
        "expected compaction rollback error, got: {err}"
    );

    // CRITICAL: compensating rollback MUST have restored BOTH retired inputs (k1 & k2) and
    // retired the missing output segment, so ZERO data is lost and subsequent GC keeps k1 & k2!
    assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);
    let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.last_full_version, resolved.manifest.version);
    let active_keys: HashSet<String> = resolved
        .manifest
        .segments
        .iter()
        .map(|s| s.object_key.clone())
        .collect();
    assert!(active_keys.contains(&k1), "compaction rollback must restore retired input k1");
    assert!(active_keys.contains(&k2), "compaction rollback must restore retired input k2");
    assert!(!active_keys.contains(&out_key), "compaction rollback must remove deleted output");

    // Verify fresh reader still sees both original spans intact!
    let reader = StatelessS3ServerEngine::new(
        Arc::clone(&backing),
        StatelessS3Config::new(prefix, dir.0.join("cache_r"))
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let ids: HashSet<SpanId> = reader
        .read_all_spans(None, None)
        .unwrap()
        .into_iter()
        .map(|s| s.span_id)
        .collect();
    assert!(ids.contains(&sid1) && ids.contains(&sid2));
}

#[test]
fn tra20_gc_head_error_fails_closed_and_post_commit_head_error_rolls_back() {
    struct HeadFailStore {
        inner: Arc<dyn ObjectStore>,
        fail_last_modified: AtomicBool,
        fail_exists_after_manifest: Mutex<Option<String>>,
        manifest_committed: AtomicBool,
    }
    impl ObjectStore for HeadFailStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            let res = self.inner.put_if_none_match(key, data)?;
            if res
                && self
                    .fail_exists_after_manifest
                    .lock()
                    .unwrap()
                    .as_deref()
                    == Some(key)
            {
                self.manifest_committed.store(true, Ordering::SeqCst);
            }
            Ok(res)
        }
        fn get(&self, key: &str) -> Result<Vec<u8>> {
            self.inner.get(key)
        }
        fn head_size(&self, key: &str) -> Result<Option<u64>> {
            self.inner.head_size(key)
        }
        fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
            if self.fail_last_modified.load(Ordering::SeqCst) {
                return Err(trajectdb::error::DbError::Storage("simulated HEAD 503".into()));
            }
            self.inner.last_modified_secs(key)
        }
        fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, start, end_inclusive)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            if self.manifest_committed.swap(false, Ordering::SeqCst) && key.ends_with(".tseg") {
                return Err(trajectdb::error::DbError::Storage("simulated post-CAS HEAD 503".into()));
            }
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, prefix: &str) -> Result<Vec<String>> {
            self.inner.list(prefix)
        }
    }

    let dir = TempDirGuard::new("head_fail");
    let prefix = "tra20/head_fail";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let target_v2 = stateless_manifest_key(prefix, 2);
    let store = Arc::new(HeadFailStore {
        inner: Arc::clone(&backing),
        fail_last_modified: AtomicBool::new(true),
        fail_exists_after_manifest: Mutex::new(Some(target_v2)),
        manifest_committed: AtomicBool::new(false),
    });

    // Part A: old pre-PUT key timestamp (now - 120s) + HEAD failure MUST NOT delete the object!
    let old_key = format!(
        "{prefix}/stateless_segments/seg_{:012}_{:016x}.tseg",
        now_secs().saturating_sub(120),
        0xCAFEu64
    );
    backing.put(&old_key, b"slow-upload-bytes").unwrap();
    let gc_stats = gc_orphan_segments(store.as_ref(), prefix, 60).unwrap();
    assert_eq!(gc_stats.orphans_deleted, 0, "HEAD error must fail closed and skip deletion");
    assert!(backing.exists(&old_key).unwrap());

    // Part B: post-commit HEAD error MUST trigger compensating rollback (no unrolled-back duplicate!)
    store.fail_last_modified.store(false, Ordering::SeqCst);
    let eng = StatelessS3ServerEngine::new(
        store.clone() as Arc<dyn ObjectStore>,
        StatelessS3Config::new(prefix, dir.0.join("cache_h"))
            .with_durability(StatelessDurability::Sync)
            .with_gc_grace_secs(60)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    eng.ingest_sync(vec![make_span("head_seed", 1)]).unwrap();
    let err = eng
        .ingest_sync(vec![make_span("head_post_err", 2)])
        .expect_err("post-CAS HEAD error must fail and trigger rollback");
    assert!(
        err.to_string().contains("post-commit HEAD/existence check failed")
            && err.to_string().contains("rolled back"),
        "expected post-commit HEAD rollback error, got: {err}"
    );
    let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.manifest.segments.len(), 1, "post-CAS HEAD error must roll back v2");
}

#[test]
fn tra20_ambiguous_retry_past_deadline_rolls_back_and_skips_missing_compaction_inputs() {
    // Part A: Compaction whose output exceeds deadline while an old retired input was already
    // deleted by GC must NOT restore the missing input into the manifest!
    {
        let dir = TempDirGuard::new("compact_missing_inp");
        let prefix = "tra20/compact_missing_inp";
        let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let reached = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let target_v3 = stateless_manifest_key(prefix, 3);
        let store = Arc::new(BlockingCasStore {
            inner: Arc::clone(&backing),
            target_manifest_key: target_v3,
            armed: AtomicBool::new(true),
            reached: Arc::clone(&reached),
            release: Arc::clone(&release),
            override_mtime: Mutex::new(None),
        });
        let eng = Arc::new(
            StatelessS3ServerEngine::new(
                store.clone() as Arc<dyn ObjectStore>,
                StatelessS3Config::new(prefix, dir.0.join("cache"))
                    .with_durability(StatelessDurability::Sync)
                    .with_gc_grace_secs(60)
                    .with_manifest_poll_ttl_ms(0),
                None,
            )
            .unwrap(),
        );
        let r1 = eng.ingest_sync(vec![make_span("ci1", 1)]).unwrap();
        let r2 = eng.ingest_sync(vec![make_span("ci2", 2)]).unwrap();
        let k1 = r1.segment_key.unwrap();
        let k2 = r2.segment_key.unwrap();

        let eng_c = Arc::clone(&eng);
        let t = std::thread::spawn(move || eng_c.compact_segments(2));
        reached.wait();

        // Simulate GC deleting retired input k1 while output segment still exists but aged >30s!
        let out_key = backing
            .list(&format!("{prefix}/stateless_segments/"))
            .unwrap()
            .into_iter()
            .find(|k| k.ends_with(".tseg") && k != &k1 && k != &k2)
            .expect("compacted output segment");
        backing.delete(&k1).unwrap();
        *store.override_mtime.lock().unwrap() =
            Some((out_key.clone(), now_secs().saturating_sub(35)));
        release.wait();

        let err = t
            .join()
            .unwrap()
            .expect_err("compaction past deadline must fail without ACK");
        // The output still exists, so this takes the output-present skip, not the
        // missing-input one (covered by `tra20_compaction_rollback_skipped_when_output_and_input_are_gone`).
        assert!(
            err.to_string().contains("skipped compensating rollback")
                && err.to_string().contains("committed compaction output")
                && err.to_string().contains("is still present"),
            "expected the output-present rollback skip, got: {err}"
        );
        // Manifest MUST still point to live `out_key` and MUST NOT point to deleted `k1`!
        let resolved =
            load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
                .unwrap()
                .unwrap();
        let keys: HashSet<String> = resolved
            .manifest
            .segments
            .iter()
            .map(|s| s.object_key.clone())
            .collect();
        assert!(keys.contains(&out_key));
        assert!(!keys.contains(&k1));
        assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);
    }

    // Part B: Ambiguous CAS where write landed on S3, response returned false (conflict) with
    // stale read-back once, then on retry wall-age > 30s -> MUST reach already-present branch
    // and roll back instead of exiting early at pre-CAS check!
    {
        struct AmbiguousOnceStore {
            inner: Arc<dyn ObjectStore>,
            target_manifest_key: String,
            ambiguous_once: AtomicBool,
            last_tseg_put: Mutex<Option<String>>,
            override_mtime: Mutex<Option<(String, u64)>>,
        }
        impl ObjectStore for AmbiguousOnceStore {
            fn put(&self, key: &str, data: &[u8]) -> Result<()> {
                if key.ends_with(".tseg") {
                    *self.last_tseg_put.lock().unwrap() = Some(key.to_string());
                }
                self.inner.put(key, data)
            }
            fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
                if key.ends_with(".tseg") {
                    *self.last_tseg_put.lock().unwrap() = Some(key.to_string());
                }
                let res = self.inner.put_if_none_match(key, data)?;
                if key == self.target_manifest_key
                    && self.ambiguous_once.swap(false, Ordering::SeqCst)
                {
                    // Write landed, but simulate a lost response + stale read so attempt 0 retries!
                    return Ok(false);
                }
                Ok(res)
            }
            fn get(&self, key: &str) -> Result<Vec<u8>> {
                if key == self.target_manifest_key && !self.ambiguous_once.load(Ordering::SeqCst) {
                    // On attempt 0's nonce read-back immediately after Ok(false), simulate transient error
                    // ONLY when override_mtime hasn't been armed yet, then arm aged mtime for attempt 1!
                    let mut guard = self.override_mtime.lock().unwrap();
                    if guard.is_none() {
                        let seg_key = self
                            .last_tseg_put
                            .lock()
                            .unwrap()
                            .clone()
                            .expect("retry segment must have been uploaded before manifest CAS");
                        *guard = Some((seg_key, now_secs().saturating_sub(35)));
                        return Err(trajectdb::error::DbError::Storage(
                            "simulated stale read-back".into(),
                        ));
                    }
                }
                self.inner.get(key)
            }
            fn head_size(&self, key: &str) -> Result<Option<u64>> {
                self.inner.head_size(key)
            }
            fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
                if let Some((ref k, ts)) = *self.override_mtime.lock().unwrap()
                    && k == key
                {
                    return Ok(Some(ts));
                }
                self.inner.last_modified_secs(key)
            }
            fn get_range(&self, key: &str, s: u64, e: u64) -> Result<Vec<u8>> {
                self.inner.get_range(key, s, e)
            }
            fn exists(&self, key: &str) -> Result<bool> {
                self.inner.exists(key)
            }
            fn delete(&self, key: &str) -> Result<()> {
                self.inner.delete(key)
            }
            fn list(&self, p: &str) -> Result<Vec<String>> {
                self.inner.list(p)
            }
        }

        let dir = TempDirGuard::new("ambig_retry");
        let prefix = "tra20/ambig_retry";
        let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let store = Arc::new(AmbiguousOnceStore {
            inner: Arc::clone(&backing),
            target_manifest_key: stateless_manifest_key(prefix, 2),
            ambiguous_once: AtomicBool::new(true),
            last_tseg_put: Mutex::new(None),
            override_mtime: Mutex::new(None),
        });
        let eng = StatelessS3ServerEngine::new(
            store as Arc<dyn ObjectStore>,
            StatelessS3Config::new(prefix, dir.0.join("cache"))
                .with_durability(StatelessDurability::Sync)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap();
        eng.ingest_sync(vec![make_span("ambig_seed", 1)]).unwrap();
        let err = eng
            .ingest_sync(vec![make_span("ambig_retry_span", 2)])
            .expect_err("ambiguous retry past deadline must roll back already-present manifest");
        assert!(
            err.to_string().contains("already-present manifest v2")
                && err.to_string().contains("rolled back"),
            "expected already-present rollback, got: {err}"
        );
        let resolved =
            load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
                .unwrap()
                .unwrap();
        assert_eq!(
            resolved.manifest.segments.len(),
            1,
            "already-present segment must be rolled back out of manifest"
        );
    }
}

#[test]
fn tra20_compaction_rollback_rechecks_inputs_inside_cas_loop() {
    struct DeleteInputOnRollbackStore {
        inner: Arc<dyn ObjectStore>,
        v3_key: String,
        v4_key: String,
        input_to_delete: Mutex<Option<String>>,
        output_to_delete: Mutex<Option<String>>,
        armed_v3: AtomicBool,
        armed_v4: AtomicBool,
    }
    impl ObjectStore for DeleteInputOnRollbackStore {
        fn put(&self, key: &str, data: &[u8]) -> Result<()> {
            if key.ends_with(".tseg") && self.armed_v3.load(Ordering::SeqCst) {
                *self.output_to_delete.lock().unwrap() = Some(key.to_string());
            }
            self.inner.put(key, data)
        }
        fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
            if key.ends_with(".tseg") && self.armed_v3.load(Ordering::SeqCst) {
                *self.output_to_delete.lock().unwrap() = Some(key.to_string());
            }
            if key == self.v3_key && self.armed_v3.swap(false, Ordering::SeqCst) {
                let ok = self.inner.put_if_none_match(key, data)?;
                // Delete the compaction output right after v3 lands so post-CAS check MUST try rollback!
                if let Some(ref out_k) = *self.output_to_delete.lock().unwrap() {
                    let _ = self.inner.delete(out_k);
                }
                return Ok(ok);
            }
            if key == self.v4_key && self.armed_v4.swap(false, Ordering::SeqCst) {
                // Force one CAS conflict on rollback attempt 0 and simultaneously delete retired input k1!
                if let Some(ref inp_k) = *self.input_to_delete.lock().unwrap() {
                    let _ = self.inner.delete(inp_k);
                }
                return Ok(false);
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
        fn get_range(&self, key: &str, s: u64, e: u64) -> Result<Vec<u8>> {
            self.inner.get_range(key, s, e)
        }
        fn exists(&self, key: &str) -> Result<bool> {
            self.inner.exists(key)
        }
        fn delete(&self, key: &str) -> Result<()> {
            self.inner.delete(key)
        }
        fn list(&self, p: &str) -> Result<Vec<String>> {
            self.inner.list(p)
        }
    }

    let dir = TempDirGuard::new("compact_rb_cas_race");
    let prefix = "tra20/compact_rb_cas_race";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(DeleteInputOnRollbackStore {
        inner: Arc::clone(&backing),
        v3_key: stateless_manifest_key(prefix, 3),
        v4_key: stateless_manifest_key(prefix, 4),
        input_to_delete: Mutex::new(None),
        output_to_delete: Mutex::new(None),
        armed_v3: AtomicBool::new(false),
        armed_v4: AtomicBool::new(false),
    });
    let eng = StatelessS3ServerEngine::new(
        store.clone() as Arc<dyn ObjectStore>,
        StatelessS3Config::new(prefix, dir.0.join("cache"))
            .with_durability(StatelessDurability::Sync)
            .with_gc_grace_secs(60)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let r1 = eng.ingest_sync(vec![make_span("race_1", 1)]).unwrap();
    let r2 = eng.ingest_sync(vec![make_span("race_2", 2)]).unwrap();
    let k1 = r1.segment_key.unwrap();
    let k2 = r2.segment_key.unwrap();
    *store.input_to_delete.lock().unwrap() = Some(k1.clone());
    store.armed_v3.store(true, Ordering::SeqCst);
    store.armed_v4.store(true, Ordering::SeqCst);

    let err = eng
        .compact_segments(2)
        .expect_err("compaction whose output vanished and retired input disappeared during rollback CAS must fail");
    assert!(
        err.to_string().contains("disappeared before rollback CAS"),
        "expected per-attempt rollback CAS input check to abort cleanly, got: {err}"
    );
    let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
        .unwrap()
        .unwrap();
    assert!(
        !resolved
            .manifest
            .segments
            .iter()
            .any(|s| s.object_key == k1),
        "aborted rollback must never write a manifest referencing deleted input {k1} (other input {k2})"
    );
    // The aborted rollback wrote no manifest: the compaction (v3) is still the latest.
    assert_eq!(resolved.manifest.version, 3, "an aborted rollback must write no manifest");
    assert!(!backing.exists(&stateless_manifest_key(prefix, 4)).unwrap());
    // Check the whole chain. Its only dangling reference is the compaction output deleted after
    // v3 landed: the window documented in maintenance-and-compaction.md that no rollback can
    // repair once an input is gone too. Nothing else may dangle.
    let out_key = store
        .output_to_delete
        .lock()
        .unwrap()
        .clone()
        .expect("compaction output key");
    assert_eq!(
        missing_chain_keys(backing.as_ref(), prefix),
        HashSet::from([out_key]),
        "only the deleted compaction output may be missing from the manifest chain"
    );
}

/// When the compaction output is gone after its commit landed and a retired input is gone too,
/// the writer must not restore the missing input and must write no manifest. It returns the
/// missing-input error without ACK (the branch after the output-present skip).
#[test]
fn tra20_compaction_rollback_skipped_when_output_and_input_are_gone() {
    let dir = TempDirGuard::new("compact_out_inp_gone");
    let prefix = "tra20/compact_out_inp_gone";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let store = Arc::new(BlockingCasStore {
        inner: Arc::clone(&backing),
        target_manifest_key: stateless_manifest_key(prefix, 3),
        armed: AtomicBool::new(true),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
        override_mtime: Mutex::new(None),
    });
    let eng = Arc::new(
        StatelessS3ServerEngine::new(
            store.clone() as Arc<dyn ObjectStore>,
            StatelessS3Config::new(prefix, dir.0.join("cache"))
                .with_durability(StatelessDurability::Sync)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap(),
    );
    let k1 = eng
        .ingest_sync(vec![make_span("gone_1", 1)])
        .unwrap()
        .segment_key
        .unwrap();
    let k2 = eng
        .ingest_sync(vec![make_span("gone_2", 2)])
        .unwrap()
        .segment_key
        .unwrap();

    let eng_c = Arc::clone(&eng);
    let t = std::thread::spawn(move || eng_c.compact_segments(2));
    reached.wait();
    let out_key = backing
        .list(&format!("{prefix}/stateless_segments/"))
        .unwrap()
        .into_iter()
        .find(|k| k.ends_with(".tseg") && k != &k1 && k != &k2)
        .expect("compacted output segment");
    // Both objects vanish while the compaction manifest CAS (v3) is in flight.
    backing.delete(&out_key).unwrap();
    backing.delete(&k1).unwrap();
    release.wait();

    let err = t
        .join()
        .unwrap()
        .expect_err("a compaction whose output vanished must fail without ACK");
    let msg = err.to_string();
    assert!(
        msg.contains(&format!("stateless segment '{out_key}' no longer exists")),
        "the post-commit check must report the vanished output, got: {msg}"
    );
    assert!(
        msg.contains("skipped compensating rollback")
            && msg.contains(&format!("retired input '{k1}' is no longer present")),
        "expected the missing-input rollback skip, got: {msg}"
    );
    assert!(
        !msg.contains("is still present"),
        "the output-present skip must not be taken, got: {msg}"
    );
    // Nothing was written after the compaction commit, and the gone input was not restored.
    assert!(!backing.exists(&stateless_manifest_key(prefix, 4)).unwrap());
    let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.manifest.version, 3);
    assert!(
        !resolved.manifest.segments.iter().any(|s| s.object_key == k1),
        "a skipped rollback must never reference the deleted input {k1}"
    );
}

/// A GC pass on another pod that read the manifest before a late compaction commit landed sees
/// the compaction output as an orphan. While the output is younger than the GC grace (60 s floor)
/// that pass keeps it, so after the writer skips the rollback the committed output, the whole
/// manifest chain and every compacted row survive. An output already older than the grace is not
/// protected; that window is documented in maintenance-and-compaction.md and stays open.
#[test]
fn tra20_pre_commit_gc_keeps_young_output_after_rollback_skip() {
    let dir = TempDirGuard::new("pre_commit_gc");
    let prefix = "tra20/pre_commit_gc";
    let backing: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let reached = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let store = Arc::new(BlockingCasStore {
        inner: Arc::clone(&backing),
        target_manifest_key: stateless_manifest_key(prefix, 3),
        armed: AtomicBool::new(true),
        reached: Arc::clone(&reached),
        release: Arc::clone(&release),
        override_mtime: Mutex::new(None),
    });
    let eng = Arc::new(
        StatelessS3ServerEngine::new(
            store.clone() as Arc<dyn ObjectStore>,
            StatelessS3Config::new(prefix, dir.0.join("cache"))
                .with_durability(StatelessDurability::Sync)
                .with_gc_grace_secs(60)
                .with_manifest_poll_ttl_ms(0),
            None,
        )
        .unwrap(),
    );
    let s1 = make_span("young_1", 1);
    let s2 = make_span("young_2", 2);
    let (sid1, sid2) = (s1.span_id, s2.span_id);
    let k1 = eng.ingest_sync(vec![s1]).unwrap().segment_key.unwrap();
    let k2 = eng.ingest_sync(vec![s2]).unwrap().segment_key.unwrap();

    let eng_c = Arc::clone(&eng);
    let t = std::thread::spawn(move || eng_c.compact_segments(2));
    reached.wait();
    let out_key = backing
        .list(&format!("{prefix}/stateless_segments/"))
        .unwrap()
        .into_iter()
        .find(|k| k.ends_with(".tseg") && k != &k1 && k != &k2)
        .expect("compacted output segment");
    // The commit is about to land late: the output (its `.tseg` and `.tidx` alike) is 35 s old,
    // past the 30 s commit deadline but inside the 60 s GC grace.
    let out_stem = out_key
        .strip_suffix(".tseg")
        .expect("segment key ends with .tseg")
        .to_string();
    *store.override_mtime.lock().unwrap() = Some((out_stem, now_secs().saturating_sub(35)));
    // Another pod's GC pass runs now, against the manifest from before the commit.
    let stats = gc_orphan_segments(store.as_ref(), prefix, 60).unwrap();
    assert_eq!(
        stats.manifest_version, 2,
        "the GC pass must have read the pre-commit manifest: {stats:?}"
    );
    assert_eq!(
        stats.orphans_deleted, 0,
        "an output younger than the grace must survive a pre-commit GC pass: {stats:?}"
    );
    release.wait();

    let err = t
        .join()
        .unwrap()
        .expect_err("a late compaction commit must fail without ACK");
    assert!(
        err.to_string().contains("committed compaction output")
            && err.to_string().contains("is still present"),
        "expected the output-present rollback skip, got: {err}"
    );
    let resolved = load_latest_stateless_manifest_incremental(backing.as_ref(), prefix, None, 0)
        .unwrap()
        .unwrap();
    assert_eq!(resolved.manifest.version, 3);
    assert!(resolved.manifest.segments.iter().any(|s| s.object_key == out_key));
    assert_full_delta_chain_objects_exist(backing.as_ref(), prefix);

    // A fresh reader sees both compacted rows through the kept output.
    let reader = StatelessS3ServerEngine::new(
        Arc::clone(&backing),
        StatelessS3Config::new(prefix, dir.0.join("cache_r")).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let ids: HashSet<SpanId> = reader
        .read_all_spans(None, None)
        .unwrap()
        .into_iter()
        .map(|s| s.span_id)
        .collect();
    assert!(ids.contains(&sid1) && ids.contains(&sid2));
}
