use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::base64_decode;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::fst_index::TIXE_MAGIC;
use trajectdb::storage::object_store::{InMemoryObjectStore, LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{
    stateless_current_key, stateless_manifest_key, stateless_segment_key_with_ts,
    stateless_tidx_key_with_ts, ManifestFormat, StatelessDurability, StatelessManifest,
    StatelessManifestEntry, StatelessS3Config, StatelessS3Ingestor, StatelessS3Reader,
    StatelessS3ServerEngine,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v09_stateless_{label}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fault-injecting & call-counting `ObjectStore` decorator for proving Sync fail-closed behavior,
/// incremental delta manifest GET reduction, zone-map pruning, and RAM LRU cache hits.
struct InstrumentedObjectStore {
    inner: Arc<dyn ObjectStore>,
    fail_segment_puts: AtomicBool,
    fail_manifest_cas: AtomicBool,
    delete_calls: AtomicUsize,
    get_keys: Mutex<Vec<String>>,
    get_range_keys: Mutex<Vec<String>>,
}

impl InstrumentedObjectStore {
    fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            fail_segment_puts: AtomicBool::new(false),
            fail_manifest_cas: AtomicBool::new(false),
            delete_calls: AtomicUsize::new(0),
            get_keys: Mutex::new(Vec::new()),
            get_range_keys: Mutex::new(Vec::new()),
        }
    }

    fn reset_logs(&self) {
        if let Ok(mut g) = self.get_keys.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.get_range_keys.lock() {
            g.clear();
        }
    }

    fn manifest_get_keys(&self) -> Vec<String> {
        self.get_keys
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|k| k.contains("stateless_manifests/v") && k.ends_with(".json"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn tseg_range_keys(&self) -> Vec<String> {
        self.get_range_keys
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|k| k.ends_with(".tseg"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn tidx_range_keys(&self) -> Vec<String> {
        self.get_range_keys
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|k| k.ends_with(".tidx"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl ObjectStore for InstrumentedObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.fail_segment_puts.load(Ordering::SeqCst)
            && (key.ends_with(".tseg") || key.ends_with(".tidx"))
        {
            return Err(DbError::Storage("simulated S3 PUT failure".into()));
        }
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.fail_manifest_cas.load(Ordering::SeqCst) && key.contains("stateless_manifests/v") {
            return Err(DbError::Http("simulated S3 CAS manifest commit failure".into()));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if let Ok(mut g) = self.get_keys.lock() {
            g.push(key.to_string());
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        if let Ok(mut g) = self.get_range_keys.lock() {
            g.push(key.to_string());
        }
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn make_span(start_ns: u64, model: &str, output: &str, tag_key: &str, tag_val: &str) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert(tag_key.into(), JsonValue::String(tag_val.into()));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("llm.call.{tag_val}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        status_message: format!("status:{output}"),
        provider: "anthropic".into(),
        model: model.into(),
        agent_name: "stateless-v09-agent".into(),
        user_id: format!("user-{tag_val}"),
        output_text: output.into(),
        start_ns,
        end_ns: start_ns + 25_000_000,
        input_tokens: 100,
        output_tokens: 50,
        cost_usd: 0.001,
        attributes,
        ..Span::default()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Test 1 — Sync Durability (Default) vs Failure Semantics (ZERO False ACKs):
/// Verifies `StatelessDurability::Sync` is the default, returns `Ok` ONLY after `.tseg` + `.tidx`
/// PUT and optimistic-CAS manifest commit land durably on S3, and fails closed on both S3 PUT
/// failures and manifest CAS failures without leaking rejected spans into RAM or deleting
/// ambiguous-CAS segments.
#[test]
fn test_e2e_v09_sync_durability_commits_before_ack_and_fails_closed() {
    let bucket_dir = TempDirGuard::new("sync_bucket");
    let scratch_dir = TempDirGuard::new("sync_scratch");

    let raw_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let store = Arc::new(InstrumentedObjectStore::new(Arc::clone(&raw_store)));
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let prefix = "prod/sync-durability";

    // Default config MUST be Sync durability!
    let cfg = StatelessS3Config::new(prefix, scratch_dir.path()).with_manifest_poll_ttl_ms(0);
    assert_eq!(cfg.durability, StatelessDurability::Sync);

    let engine = StatelessS3ServerEngine::new(Arc::clone(&dyn_store), cfg, None).unwrap();

    // 1. Healthy Sync ingest: single span (far below max_batch_spans=4096) MUST commit durably to S3
    //    BEFORE `ingest()` / `ingest_sync()` returns `Ok`!
    let sp1 = make_span(
        1_710_000_000_000_000_000,
        "claude-sonnet-4",
        "durable commit one",
        "batch",
        "b1",
    );
    let sp1_id = sp1.span_id;
    let receipt1 = engine.ingest_sync(vec![sp1]).expect("sync commit v1");
    assert!(receipt1.flushed);
    assert_eq!(receipt1.spans_accepted, 1);
    assert_eq!(receipt1.spans_flushed, 1);
    assert_eq!(receipt1.manifest_version, 1);
    let seg1_key = receipt1.segment_key.expect("segment key committed");
    let tidx1_key = receipt1.tidx_key.expect("tidx key committed");

    // Verify S3 ALREADY has `.tseg`, `.tidx`, `v1.json`, and `CURRENT` immediately upon Ok return!
    assert!(raw_store.exists(&seg1_key).unwrap());
    assert!(raw_store.exists(&tidx1_key).unwrap());
    assert!(raw_store.exists(&stateless_manifest_key(prefix, 1)).unwrap());
    assert!(raw_store.exists(&stateless_current_key(prefix)).unwrap());
    assert_eq!(engine.ingestor().stats().spans_buffered, 0);
    assert_eq!(engine.ingestor().stats().spans_ingested_total, 1);

    // 2. Simulated S3 PUT outage: MUST return Err (never false-ACK!), keep manifest at v1,
    //    and NOT silently buffer the rejected write in RAM!
    store.fail_segment_puts.store(true, Ordering::SeqCst);
    let sp_fail_put = make_span(
        1_710_000_001_000_000_000,
        "claude-sonnet-4",
        "must not be acked on put failure",
        "batch",
        "fail-put",
    );
    let err_put = engine
        .ingest(vec![sp_fail_put])
        .expect_err("sync ingest must fail closed on S3 PUT outage");
    assert!(matches!(err_put, DbError::Storage(_)));
    assert_eq!(engine.ingestor().stats().spans_buffered, 0);
    assert_eq!(engine.ingestor().stats().spans_ingested_total, 1);
    assert!(!raw_store.exists(&stateless_manifest_key(prefix, 2)).unwrap());
    store.fail_segment_puts.store(false, Ordering::SeqCst);

    // 3. Simulated S3 manifest CAS failure: `.tseg` uploads, CAS fails -> MUST return Err
    //    (never false-ACK!), MUST NOT delete uploaded `.tseg` (deferred to grace-period GC)!
    store.fail_manifest_cas.store(true, Ordering::SeqCst);
    let sp_fail_cas = make_span(
        1_710_000_002_000_000_000,
        "claude-sonnet-4",
        "must not be acked on cas failure",
        "batch",
        "fail-cas",
    );
    let err_cas = engine
        .ingest(vec![sp_fail_cas])
        .expect_err("sync ingest must fail closed on CAS manifest failure");
    assert!(matches!(err_cas, DbError::Http(_)));
    assert_eq!(store.delete_calls.load(Ordering::SeqCst), 0);
    assert_eq!(engine.ingestor().stats().spans_buffered, 0);
    assert_eq!(engine.ingestor().stats().spans_ingested_total, 1);
    assert!(!raw_store.exists(&stateless_manifest_key(prefix, 2)).unwrap());
    store.fail_manifest_cas.store(false, Ordering::SeqCst);

    // 4. Recovery: next Sync `ingest()` commits v2 cleanly; reader sees ONLY sp1 + sp2 (never failed writes!).
    let sp2 = make_span(
        1_710_000_003_000_000_000,
        "claude-sonnet-4",
        "durable commit two",
        "batch",
        "b2",
    );
    let sp2_id = sp2.span_id;
    let accepted = engine.ingest(vec![sp2]).expect("sync commit v2 after recovery");
    assert_eq!(accepted, 1);
    assert!(raw_store.exists(&stateless_manifest_key(prefix, 2)).unwrap());

    let visible = engine.read_all_spans(None, None).unwrap();
    let visible_ids: HashSet<SpanId> = visible.iter().map(|s| s.span_id).collect();
    assert_eq!(visible_ids, HashSet::from([sp1_id, sp2_id]));

    let stats = engine.stats();
    assert_eq!(stats.durability, StatelessDurability::Sync);
    assert_eq!(stats.active_manifest_version, 2);
    assert_eq!(stats.active_segments, 2);
    assert_eq!(stats.ingest.spans_ingested_total, 2);
}

/// Test 2 — Incremental Delta Manifests + Periodic Full Snapshot Compaction + Cold-Start & Warm
/// Incremental Reader Hydration + v0.8.0 Legacy Full Manifest Backward Compatibility:
/// Commits 16 versions with `snapshot_every = 4`, inspects every manifest JSON on S3 proving
/// checkpoints at v1, v4, v8, v12, v16 and compact deltas in between, verifies cold-start hydration
/// reads at most `snapshot_every` files and warm incremental polls read ONLY the new delta(s)!
#[test]
fn test_e2e_v09_delta_manifests_compaction_and_incremental_hydration() {
    let raw_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InstrumentedObjectStore::new(Arc::clone(&raw_store)));
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let prefix = "prod/delta-manifests";

    let writer_cfg = StatelessS3Config::new(prefix, PathBuf::new())
        .with_durability(StatelessDurability::Sync)
        .with_snapshot_every(4)
        .with_manifest_poll_ttl_ms(0);
    let writer = StatelessS3Ingestor::new(Arc::clone(&dyn_store), writer_cfg.clone());

    let mut expected_ids = HashSet::new();
    const TOTAL_COMMITS: u64 = 16;

    for v in 1..=TOTAL_COMMITS {
        let mut batch = Vec::new();
        for i in 0..3u64 {
            let ts = 1_720_000_000_000_000_000 + v * 1_000_000_000 + i * 1_000;
            let sp = make_span(
                ts,
                "gpt-4o",
                &format!("delta-commit-v{v}-row-{i}"),
                "commit",
                &format!("v{v}"),
            );
            expected_ids.insert(sp.span_id);
            batch.push(sp);
        }
        let receipt = writer.ingest_spans(batch).expect("sync delta commit");
        assert!(receipt.flushed);
        assert_eq!(receipt.manifest_version, v);
    }

    let w_stats = writer.stats();
    assert_eq!(w_stats.cas_commits, TOTAL_COMMITS);
    // Full checkpoints at v1, v4, v8, v12, v16 => 5 full snapshots, 11 compact delta commits!
    assert_eq!(w_stats.full_snapshot_commits, 5);
    assert_eq!(w_stats.delta_commits, 11);

    // Inspect raw JSON payloads on S3 for all 16 versions!
    let v16_bytes = raw_store.get(&stateless_manifest_key(prefix, 16)).unwrap();
    let v15_bytes = raw_store.get(&stateless_manifest_key(prefix, 15)).unwrap();
    assert!(
        v15_bytes.len() * 3 < v16_bytes.len(),
        "compact delta v15 ({}B) should be >3x smaller than full snapshot v16 ({}B)",
        v15_bytes.len(),
        v16_bytes.len()
    );

    for v in 1..=TOTAL_COMMITS {
        let bytes = raw_store.get(&stateless_manifest_key(prefix, v)).unwrap();
        let entry = StatelessManifestEntry::from_json_bytes(&bytes).unwrap();
        assert_eq!(entry.version, v);
        if v == 1 || v % 4 == 0 {
            match entry.format {
                ManifestFormat::Full { segments } => {
                    assert_eq!(
                        segments.len(),
                        v as usize,
                        "Full checkpoint v{v} must contain all {v} segments"
                    );
                }
                ManifestFormat::Delta { .. } => {
                    panic!("Expected Full checkpoint at v{v}, found Delta");
                }
            }
        } else {
            let expected_base = if v < 4 { 1 } else { (v / 4) * 4 };
            match entry.format {
                ManifestFormat::Delta {
                    base_version,
                    added_segments,
                    retired_segment_ids,
                } => {
                    assert_eq!(base_version, expected_base, "Delta v{v} base_version mismatch");
                    assert_eq!(added_segments.len(), 1);
                    assert!(retired_segment_ids.is_empty());
                }
                ManifestFormat::Full { .. } => {
                    panic!("Expected Delta manifest at v{v}, found Full");
                }
            }
        }
    }

    // Commit v17 and v18 (deltas on top of Full v16) to test cold-start delta replay AND warm
    // incremental polling!
    let sp17 = make_span(1_720_000_020_000_000_000, "gpt-4o", "row-v17", "commit", "v17");
    expected_ids.insert(sp17.span_id);
    assert_eq!(writer.ingest_spans(vec![sp17]).unwrap().manifest_version, 17);

    let sp18 = make_span(1_720_000_021_000_000_000, "gpt-4o", "row-v18", "commit", "v18");
    expected_ids.insert(sp18.span_id);
    assert_eq!(writer.ingest_spans(vec![sp18]).unwrap().manifest_version, 18);

    // Cold-start reader hydration at v18: MUST fetch ONLY v18 (delta), v16 (Full base), v17 (delta)
    // = 3 manifest GETs (NEVER touching v1..v15)!
    let cold_reader = StatelessS3Reader::new(
        Arc::clone(&dyn_store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
    )
    .unwrap();
    store.reset_logs();
    let m18 = cold_reader
        .refresh_manifest()
        .unwrap()
        .expect("cold start hydrated v18");
    assert_eq!(m18.version, 18);
    assert_eq!(m18.segments.len(), 18);
    assert_eq!(cold_reader.last_full_snapshot_version(), 16);

    let cold_gets = store.manifest_get_keys();
    assert_eq!(
        cold_gets.len(),
        3,
        "cold-start at v18 (base=16) must fetch ONLY v18, v16, v17; got {cold_gets:?}"
    );
    assert!(
        cold_gets
            .iter()
            .all(|k| k.ends_with("v0000000016.json")
                || k.ends_with("v0000000017.json")
                || k.ends_with("v0000000018.json")),
        "unexpected older manifest fetched on cold start: {cold_gets:?}"
    );

    // Now commit v19 (delta on base=16): warm reader MUST fetch ONLY v19 (1 manifest GET — zero
    // re-fetch of v16/v17/v18)!
    let sp19 = make_span(1_720_000_022_000_000_000, "gpt-4o", "row-v19", "commit", "v19");
    expected_ids.insert(sp19.span_id);
    assert_eq!(writer.ingest_spans(vec![sp19]).unwrap().manifest_version, 19);

    store.reset_logs();
    let m19 = cold_reader
        .refresh_manifest()
        .unwrap()
        .expect("incremental poll v19");
    assert_eq!(m19.version, 19);
    assert_eq!(m19.segments.len(), 19);
    let warm_gets = store.manifest_get_keys();
    assert_eq!(
        warm_gets,
        vec![stateless_manifest_key(prefix, 19)],
        "warm incremental poll from v18 -> v19 must fetch ONLY v19 delta"
    );

    // Verify all 19 segments hydrate cleanly with ZERO lost spans!
    let all_spans = cold_reader.read_all_spans_remote(None, None).unwrap();
    let got_ids: HashSet<SpanId> = all_spans.iter().map(|s| s.span_id).collect();
    assert_eq!(got_ids, expected_ids);

    // Backward compatibility check: legacy v0.8.0 full manifest (NO `"format"` field) followed by
    // a v0.9.0 Delta commit!
    let legacy_prefix = "prod/legacy-v08-compat";
    let v1_seed_engine = StatelessS3ServerEngine::new(
        Arc::clone(&raw_store),
        StatelessS3Config::new(legacy_prefix, PathBuf::new())
            .with_snapshot_every(4)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let legacy_sp1 = make_span(1_720_100_000_000_000_000, "gpt-4o", "legacy-v08-span", "v", "1");
    let legacy_sp1_id = legacy_sp1.span_id;
    v1_seed_engine.ingest(vec![legacy_sp1]).unwrap();

    // Rewrite v1 using `StatelessManifest::to_json_bytes()` (which has NO `"format"` field, exact v0.8.0 wire format!).
    let resolved_v1 = v1_seed_engine.refresh_manifest().unwrap().unwrap();
    let legacy_v08_json = StatelessManifest {
        version: resolved_v1.version,
        parent_version: resolved_v1.parent_version,
        created_ns: resolved_v1.created_ns,
        writer_pod_id: resolved_v1.writer_pod_id,
        commit_nonce: resolved_v1.commit_nonce,
        segments: resolved_v1.segments,
    }
    .to_json_bytes();
    assert!(
        !std::str::from_utf8(&legacy_v08_json)
            .unwrap()
            .contains("\"format\""),
        "legacy v0.8.0 manifest fixture must omit format field"
    );
    raw_store
        .put(&stateless_manifest_key(legacy_prefix, 1), &legacy_v08_json)
        .unwrap();

    // Fresh v0.9.0 engine writes v2 (Delta) on top of legacy v1 and reads BOTH back!
    let v09_engine = StatelessS3ServerEngine::new(
        Arc::clone(&raw_store),
        StatelessS3Config::new(legacy_prefix, PathBuf::new())
            .with_snapshot_every(4)
            .with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let legacy_sp2 = make_span(1_720_100_001_000_000_000, "gpt-4o", "v09-delta-span", "v", "2");
    let legacy_sp2_id = legacy_sp2.span_id;
    let r2 = v09_engine.ingest_sync(vec![legacy_sp2]).unwrap();
    assert_eq!(r2.manifest_version, 2);

    let v2_entry = StatelessManifestEntry::from_json_bytes(
        &raw_store
            .get(&stateless_manifest_key(legacy_prefix, 2))
            .unwrap(),
    )
    .unwrap();
    assert!(v2_entry.is_delta());

    let cold_v09 = StatelessS3ServerEngine::new(
        Arc::clone(&raw_store),
        StatelessS3Config::new(legacy_prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let combined = cold_v09.read_all_spans(None, None).unwrap();
    let combined_ids: HashSet<SpanId> = combined.iter().map(|s| s.span_id).collect();
    assert_eq!(combined_ids, HashSet::from([legacy_sp1_id, legacy_sp2_id]));
}

/// Test 3 — Multi-Pod Stateless Isolation + KMS-Encrypted `.tseg` & `.tidx` (`TIXE`) + Zero Local
/// Disk Query Pod (`Engine A` writer -> `Engine B` independent reader sharing ONLY `ObjectStore`):
/// Proves end-to-end KMS encryption (`TIXE` ciphertext on S3, fail-closed without key), `.tidx`
/// `search_text_candidates` pruning, coalesced S3 range GET + RAM LRU cache `read_spans`,
/// zone-map pruned `read_all_spans`, and ZERO local disk files on `Engine B`!
#[test]
fn test_e2e_v09_multipod_kms_tixe_zero_disk_isolation_and_search_text() {
    let bucket_dir = TempDirGuard::new("kms_bucket");
    let writer_scratch = TempDirGuard::new("kms_writer_scratch");
    // Reader pod points at a NON-EXISTENT directory path; we assert it is NEVER created!
    let reader_nonexistent_dir = std::env::temp_dir().join(format!(
        "trajectdb_v09_must_not_exist_{}",
        SpanId::new_random().to_hex()
    ));
    assert!(!reader_nonexistent_dir.exists());

    let raw_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let store = Arc::new(InstrumentedObjectStore::new(Arc::clone(&raw_store)));
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let prefix = "prod/kms-multipod";

    // Shared KMS KeyRing (kid=1, then rotated to kid=2 between commits to prove multi-key KMS!).
    let key1 = [0x42u8; 32];
    let key2 = [0x99u8; 32];
    let writer_kr = Arc::new(KeyRing::new(1, key1));

    let writer_cfg = StatelessS3Config::new(prefix, writer_scratch.path())
        .with_durability(StatelessDurability::Sync)
        .with_snapshot_every(4)
        .with_manifest_poll_ttl_ms(0);
    let engine_a =
        StatelessS3ServerEngine::new(Arc::clone(&dyn_store), writer_cfg, Some(Arc::clone(&writer_kr)))
            .unwrap();

    const BASE_NS: u64 = 1_730_000_000_000_000_000;
    const HOUR_NS: u64 = 3_600_000_000_000;

    // Segment 1 (hour 0, kid=1): contains unique secret needle "quantum_flux_err_99" on row 2
    let mut seg1_spans = Vec::new();
    let mut target_span_id = SpanId::default();
    for i in 0..5u64 {
        let output = if i == 2 {
            "fatal crash: quantum_flux_err_99 in reactor core"
        } else {
            "routine heartbeat ok"
        };
        let sp = make_span(BASE_NS + i * 1_000_000, "claude-opus-4", output, "env", "h0");
        if i == 2 {
            target_span_id = sp.span_id;
        }
        seg1_spans.push(sp);
    }
    let r1 = engine_a.ingest_sync(seg1_spans).unwrap();
    let tidx1_key = r1.tidx_key.expect("tidx1 uploaded");

    // Rotate KMS key from kid=1 -> kid=2 on writer!
    writer_kr.rotate(2, key2).unwrap();

    // Segment 2 (hour 1, kid=2): NO matching needle
    let seg2_spans: Vec<Span> = (0..5u64)
        .map(|i| {
            make_span(
                BASE_NS + HOUR_NS + i * 1_000_000,
                "claude-sonnet-4",
                "all green nominal telemetry",
                "env",
                "h1",
            )
        })
        .collect();
    engine_a.ingest_sync(seg2_spans).unwrap();

    // Segment 3 (hour 2, kid=2): different unique phrase "hyperdrive_stall_42"
    let seg3_spans: Vec<Span> = (0..5u64)
        .map(|i| {
            let output = if i == 4 {
                "alert: hyperdrive_stall_42 detected"
            } else {
                "normal navigation log"
            };
            make_span(
                BASE_NS + 2 * HOUR_NS + i * 1_000_000,
                "gpt-4o",
                output,
                "env",
                "h2",
            )
        })
        .collect();
    let r3 = engine_a.ingest_sync(seg3_spans).unwrap();
    let seg3_key = r3.segment_key.expect("seg3 uploaded");

    // Verify raw `.tidx` on S3 is KMS AEAD-encrypted (`TIXE` magic, NO plaintext needle leakage!).
    let raw_tidx1 = raw_store.get(&tidx1_key).unwrap();
    assert_eq!(
        &raw_tidx1[..4],
        TIXE_MAGIC,
        "KMS-enabled stateless .tidx MUST be wrapped in TIXE AEAD envelope"
    );
    assert!(
        !raw_tidx1
            .windows(b"quantum".len())
            .any(|w| w == b"quantum"),
        "KMS-encrypted TIXE .tidx must NOT leak plaintext tokens on S3"
    );

    // Unauthenticated reader (NO KeyRing) MUST fail closed on KMS-encrypted `.tidx` & `.tseg`!
    let unauth_engine = StatelessS3ServerEngine::new(
        Arc::clone(&dyn_store),
        StatelessS3Config::new(prefix, &reader_nonexistent_dir).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    assert!(
        unauth_engine
            .search_text_candidates(&["quantum_flux_err_99"])
            .is_err(),
        "reader without KeyRing must fail closed on TIXE .tidx"
    );
    let active_for_unauth = unauth_engine.list_active_segments().unwrap();
    assert_eq!(active_for_unauth.len(), 3);
    assert!(
        unauth_engine.read_spans(&active_for_unauth[0], None).is_err(),
        "reader without KeyRing must fail closed on KMS-encrypted .tseg"
    );

    // Wrong-key reader MUST also fail closed!
    let wrong_kr = Arc::new(KeyRing::new(1, [0xEEu8; 32]));
    let wrong_engine = StatelessS3ServerEngine::new(
        Arc::clone(&dyn_store),
        StatelessS3Config::new(prefix, &reader_nonexistent_dir).with_manifest_poll_ttl_ms(0),
        Some(wrong_kr),
    )
    .unwrap();
    assert!(
        wrong_engine
            .search_text_candidates(&["quantum_flux_err_99"])
            .is_err(),
        "reader with wrong KeyRing must fail closed on TIXE .tidx"
    );

    // Independent Reader Pod `Engine B` (shares ONLY `ObjectStore` + matching rotated `KeyRing`,
    // ZERO local disk state!).
    let reader_kr = Arc::new(KeyRing::new(1, key1));
    reader_kr.rotate(2, key2).unwrap();
    let reader_cfg = StatelessS3Config::new(prefix, &reader_nonexistent_dir)
        .with_manifest_poll_ttl_ms(0);
    let engine_b =
        StatelessS3ServerEngine::new(Arc::clone(&dyn_store), reader_cfg, Some(reader_kr)).unwrap();

    // 1. Discover all 3 segments from S3 manifest.
    let active_segs = engine_b.list_active_segments().unwrap();
    assert_eq!(active_segs.len(), 3);

    // 2. `.tidx` `SEARCH_TEXT` on Engine B: MUST prune seg2 and seg3 with ZERO `.tseg` reads!
    store.reset_logs();
    let hits = engine_b
        .search_text_candidates(&["quantum_flux_err_99"])
        .expect("KMS TIXE FST search on Engine B");
    assert_eq!(hits.len(), 1, "only segment 1 should match quantum_flux_err_99");
    assert_eq!(hits[0].1.len(), 1, "exactly 1 candidate row_id expected");
    assert!(
        store.tseg_range_keys().is_empty(),
        "search_text_candidates must ONLY touch .tidx, never .tseg"
    );
    assert!(
        !store.tidx_range_keys().is_empty(),
        "search_text_candidates must use .tidx range GETs"
    );

    // 3. Hydrate matching span via `read_spans(seg, Some(&row_ids))`!
    let (ref matched_seg, ref matched_rows) = hits[0];
    let hydrated = engine_b
        .read_spans(matched_seg, Some(matched_rows))
        .expect("read matching candidate rows from encrypted S3 .tseg");
    assert_eq!(hydrated.len(), 1);
    assert_eq!(hydrated[0].span_id, target_span_id);
    assert!(hydrated[0].status_message.contains("quantum_flux_err_99"));

    // Repeat `read_spans` on Engine B -> MUST hit in-RAM LRU cache with ZERO new `.tseg` S3 GETs!
    store.reset_logs();
    let hydrated_again = engine_b.read_spans(matched_seg, Some(matched_rows)).unwrap();
    assert_eq!(hydrated_again.len(), 1);
    assert_eq!(hydrated_again[0].span_id, target_span_id);
    assert!(
        store.tseg_range_keys().is_empty(),
        "repeat read_spans should be served 100% from RAM LRU cache"
    );
    assert!(engine_b.stats().ram_cache.hits >= 1);

    // 4. Zone-map pruned `read_all_spans(time_min, time_max)` for Hour 2 ONLY -> MUST skip seg1 &
    //    seg2 at manifest level (0 S3 `.tseg` GETs for seg1/seg2, ONLY seg3 touched)!
    store.reset_logs();
    let h2_start = (BASE_NS + 2 * HOUR_NS) as i64;
    let h2_end = (BASE_NS + 3 * HOUR_NS) as i64;
    let h2_spans = engine_b
        .read_all_spans(Some(h2_start), Some(h2_end))
        .expect("zone-map pruned read_all_spans");
    assert_eq!(h2_spans.len(), 5);
    assert!(h2_spans.iter().all(|s| s.model == "gpt-4o"));
    let fetched_tsegs: HashSet<String> = store.tseg_range_keys().into_iter().collect();
    assert_eq!(
        fetched_tsegs,
        HashSet::from([seg3_key]),
        "zone-map pruning must fetch ONLY hour-2 segment"
    );

    // 5. CRITICAL ISOLATION INVARIANT: ZERO local disk files (not even a cache dir!) on Engine B!
    assert!(
        !reader_nonexistent_dir.exists(),
        "stateless query pod Engine B must NEVER create local disk segment files or cache dirs"
    );
    assert!(engine_b.stats().kms_enabled);
}

/// Test 4 — Safe Grace-Period Orphan Segment GC:
/// Leaves fresh unreferenced `.tseg`/`.tidx` orphans untouched within `grace_period_secs`, reaps
/// expired orphans, NEVER deletes manifest-referenced segments (even if older than grace period!),
/// and NEVER touches `compactor.rs`'s `<prefix>/segments/` namespace!
#[test]
fn test_e2e_v09_grace_period_orphan_gc() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "prod/gc-safety";

    let cfg = StatelessS3Config::new(prefix, PathBuf::new())
        .with_durability(StatelessDurability::Sync)
        .with_snapshot_every(4)
        .with_manifest_poll_ttl_ms(0);
    let engine = StatelessS3ServerEngine::new(Arc::clone(&store), cfg, None).unwrap();

    // 1. Commit 2 live segments via engine (manifest v1 Full, v2 Delta).
    let live_sp1 = make_span(1_740_000_000_000_000_000, "gpt-4o", "live-one", "k", "1");
    let live_sp2 = make_span(1_740_000_001_000_000_000, "gpt-4o", "live-two", "k", "2");
    let r1 = engine.ingest_sync(vec![live_sp1]).unwrap();
    let r2 = engine.ingest_sync(vec![live_sp2]).unwrap();
    let live1_tseg = r1.segment_key.unwrap();
    let live1_tidx = r1.tidx_key.unwrap();
    let live2_tseg = r2.segment_key.unwrap();
    let live2_tidx = r2.tidx_key.unwrap();

    // 2. Also plant a 24-hour-old segment that IS referenced by manifest v3 (proves age alone NEVER
    //    causes deletion of a referenced segment!).
    let now = now_secs();
    let old_ref_ts = now.saturating_sub(86_400);
    let old_ref_tseg = stateless_segment_key_with_ts(prefix, old_ref_ts, 0x0000_0000_0000_aaaa);
    let old_ref_tidx = stateless_tidx_key_with_ts(prefix, old_ref_ts, 0x0000_0000_0000_aaaa);
    store.put(&old_ref_tseg, b"referenced-old-tseg").unwrap();
    store.put(&old_ref_tidx, b"referenced-old-tidx").unwrap();

    let v2_manifest = engine.refresh_manifest().unwrap().unwrap();
    let mut old_ref_meta = v2_manifest.segments[0].clone();
    old_ref_meta.segment_id = 0x0000_0000_0000_aaaa;
    old_ref_meta.object_key = old_ref_tseg.clone();
    old_ref_meta.tidx_object_key = Some(old_ref_tidx.clone());
    let v3_delta = StatelessManifestEntry {
        version: 3,
        parent_version: 2,
        created_ns: now * 1_000_000_000,
        writer_pod_id: "pod-gc-test".into(),
        commit_nonce: "gc-test-v3".into(),
        format: ManifestFormat::Delta {
            base_version: 1,
            added_segments: vec![old_ref_meta],
            retired_segment_ids: Vec::new(),
        },
    };
    store
        .put(&stateless_manifest_key(prefix, 3), &v3_delta.to_json_bytes())
        .unwrap();
    store
        .put(&stateless_current_key(prefix), b"3")
        .unwrap();

    // 3. Plant fresh unreferenced orphans (created NOW -> within grace_period_secs = 3600).
    let fresh_orphan_tseg = stateless_segment_key_with_ts(prefix, now, 0x0000_0000_0000_bbbb);
    let fresh_orphan_tidx = stateless_tidx_key_with_ts(prefix, now, 0x0000_0000_0000_bbbb);
    store.put(&fresh_orphan_tseg, b"fresh-orphan-tseg").unwrap();
    store.put(&fresh_orphan_tidx, b"fresh-orphan-tidx").unwrap();

    // 4. Plant expired unreferenced orphans (created 2 hours ago -> older than grace_period_secs = 3600).
    let expired_ts = now.saturating_sub(7_200);
    let expired_orphan_tseg =
        stateless_segment_key_with_ts(prefix, expired_ts, 0x0000_0000_0000_cccc);
    let expired_orphan_tidx =
        stateless_tidx_key_with_ts(prefix, expired_ts, 0x0000_0000_0000_cccc);
    store
        .put(&expired_orphan_tseg, b"expired-orphan-tseg")
        .unwrap();
    store
        .put(&expired_orphan_tidx, b"expired-orphan-tidx")
        .unwrap();

    // 5. Plant an unrelated `compactor.rs` segment in `<prefix>/segments/` -> MUST NEVER be touched!
    let compactor_seg = format!("{prefix}/segments/seg_00000001_deadbeef.tseg");
    store.put(&compactor_seg, b"compactor-segment").unwrap();

    // Run GC with 1-hour grace period (3600s).
    let gc1 = engine.gc_orphans(3600).expect("gc_orphans(3600)");
    assert_eq!(gc1.manifest_version, 3);
    assert_eq!(gc1.objects_scanned, 10);
    assert_eq!(gc1.referenced_kept, 6);
    assert_eq!(gc1.skipped_within_grace, 2);
    assert_eq!(gc1.orphans_deleted, 2);
    assert_eq!(gc1.tseg_deleted, 1);
    assert_eq!(gc1.tidx_deleted, 1);

    // Expired orphans are GONE:
    assert!(!store.exists(&expired_orphan_tseg).unwrap());
    assert!(!store.exists(&expired_orphan_tidx).unwrap());

    // Fresh orphans are STILL PRESENT (protected by grace period!):
    assert!(store.exists(&fresh_orphan_tseg).unwrap());
    assert!(store.exists(&fresh_orphan_tidx).unwrap());

    // ALL manifest-referenced segments (including 24h-old referenced segment!) are STILL PRESENT:
    assert!(store.exists(&live1_tseg).unwrap());
    assert!(store.exists(&live1_tidx).unwrap());
    assert!(store.exists(&live2_tseg).unwrap());
    assert!(store.exists(&live2_tidx).unwrap());
    assert!(store.exists(&old_ref_tseg).unwrap());
    assert!(store.exists(&old_ref_tidx).unwrap());

    // Compactor namespace is UNTOUCHED:
    assert!(store.exists(&compactor_seg).unwrap());

    // Passing grace_period_secs = 0 MUST be clamped to the non-zero safety floor so
    // fresh orphans are NEVER prematurely deleted. Advancing wall clock past `MIN_STATELESS_GC_GRACE_SECS`
    // reaps the expired orphans cleanly while STILL preserving every manifest-referenced segment!
    let gc_clamped = engine.gc_orphans(0).expect("gc_orphans(0) clamped");
    assert_eq!(gc_clamped.orphans_deleted, 0);
    assert_eq!(gc_clamped.skipped_within_grace, 2);
    assert!(store.exists(&fresh_orphan_tseg).unwrap());
    assert!(store.exists(&fresh_orphan_tidx).unwrap());

    let grace = trajectdb::storage::stateless_ingest::MIN_STATELESS_GC_GRACE_SECS;
    let future_now = now_secs().saturating_add(grace + 10);
    let gc2 = engine
        .gc_orphans_with_last_modified(grace, future_now, |_| None)
        .expect("gc_orphans past grace");
    assert_eq!(gc2.referenced_kept, 6);
    assert_eq!(gc2.skipped_within_grace, 0);
    assert_eq!(gc2.orphans_deleted, 2);
    assert!(!store.exists(&fresh_orphan_tseg).unwrap());
    assert!(!store.exists(&fresh_orphan_tidx).unwrap());
    assert!(store.exists(&live1_tseg).unwrap());
    assert!(store.exists(&live2_tseg).unwrap());
    assert!(store.exists(&old_ref_tseg).unwrap());
    assert!(store.exists(&compactor_seg).unwrap());

    let stats = engine.stats();
    assert_eq!(stats.gc_runs, 3);
    assert_eq!(stats.gc_orphans_deleted_total, 4);
}

/// Test 5 — S3 State Object Persistence (`put_state_object` / `get_state_object` / `list_state_objects`):
/// Verifies control-plane blobs (`envelopes.json`, `roles.json`, catalog snapshots) persist across
/// independent stateless pods and rejects path-traversal object names fail-closed.
#[test]
fn test_e2e_v09_state_object_persistence_across_stateless_pods() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "prod/state-blobs";

    let engine_a = StatelessS3ServerEngine::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();
    let engine_b = StatelessS3ServerEngine::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();

    assert_eq!(engine_b.get_state_object("envelopes.json").unwrap(), None);

    let envelopes = br#"{"active_kid":1,"envelopes":["abc"]}"#;
    let roles = br#"[{"role":"admin","hash":"deadbeef"}]"#;
    let mv_cat = br#"{"views":["futureagi_per_session_rollup"]}"#;

    engine_a.put_state_object("envelopes.json", envelopes).unwrap();
    engine_a.put_state_object("roles.json", roles).unwrap();
    engine_a
        .put_state_object("catalog/mv_catalog.json", mv_cat)
        .unwrap();

    assert_eq!(
        engine_b.get_state_object("envelopes.json").unwrap().as_deref(),
        Some(envelopes.as_slice())
    );
    assert_eq!(
        engine_b.get_state_object("roles.json").unwrap().as_deref(),
        Some(roles.as_slice())
    );
    assert_eq!(
        engine_b
            .get_state_object("catalog/mv_catalog.json")
            .unwrap()
            .as_deref(),
        Some(mv_cat.as_slice())
    );

    let listed = engine_b.list_state_objects("").unwrap();
    assert_eq!(listed.len(), 3);
    assert_eq!(
        engine_b.list_state_objects("catalog/").unwrap(),
        vec!["catalog/mv_catalog.json".to_string()]
    );

    // Path traversal names MUST be rejected fail-closed!
    for bad in ["", "../escape", "/leading", "trailing/", "a/../b", "win\\sep"] {
        assert!(
            matches!(
                engine_a.put_state_object(bad, b"x"),
                Err(DbError::InvalidArgument(_))
            ),
            "expected InvalidArgument for bad state name '{bad}'"
        );
        assert!(
            matches!(
                engine_b.get_state_object(bad),
                Err(DbError::InvalidArgument(_))
            ),
            "expected InvalidArgument on get for bad state name '{bad}'"
        );
    }

    // Delete is idempotent.
    engine_a.delete_state_object("roles.json").unwrap();
    engine_a.delete_state_object("roles.json").unwrap();
    assert_eq!(engine_b.get_state_object("roles.json").unwrap(), None);
}

/// Test 6 — P0 #3 Stateless S3 Deletes (Tombstone Persistence + Cross-Segment Tenant-Isolated LWW):
/// Verifies `is_deleted` / `_peerdb_is_deleted` tombstones persist directly into `.tseg` micro-segments
/// and suppress older live spans across ALL independent pods, including shifted-timestamp time-window
/// queries, single-trace lookups, bounded reads, and tenant isolation!
#[test]
fn test_e2e_v09_stateless_deletes_tombstones_and_cross_segment_lww() {
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let prefix = "prod/stateless-lww-deletes";

    let engine_a = StatelessS3ServerEngine::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();

    const BASE_NS: u64 = 1_750_000_000_000_000_000;
    const HOUR_NS: u64 = 3_600_000_000_000;

    // Segment 1 (hour 0): S1 (tenant-a), S2 (tenant-a), S3 (tenant-a), S1_tenant_b (same TraceId+SpanId in tenant-b!)
    let mut s1 = make_span(BASE_NS + 1_000, "gpt-4o", "s1-live-v1", "project_id", "tenant-a");
    s1.attributes.insert("_version".into(), JsonValue::Int(1));

    let mut s2_v1 = make_span(BASE_NS + 2_000, "gpt-4o", "s2-live-v1", "project_id", "tenant-a");
    s2_v1.attributes.insert("_version".into(), JsonValue::Int(1));

    let mut s3 = make_span(BASE_NS + 3_000, "gpt-4o", "s3-live-v1", "project_id", "tenant-a");
    s3.attributes
        .insert("_peerdb_version".into(), JsonValue::Int(5));

    // Same (trace_id, span_id) as S1, but owned by tenant-b -> MUST NOT be deleted by tenant-a!
    let mut s1_tenant_b = s1.clone();
    s1_tenant_b
        .attributes
        .insert("project_id".into(), JsonValue::String("tenant-b".into()));
    s1_tenant_b.status_message = "tenant-b-must-survive".into();

    engine_a
        .ingest_sync(vec![s1.clone(), s2_v1.clone(), s3.clone(), s1_tenant_b.clone()])
        .unwrap();

    // Segment 2 (hour 1): LWW update of S2 (`_version = 2`)
    let mut s2_v2 = s2_v1.clone();
    s2_v2.start_ns = BASE_NS + HOUR_NS + 2_000;
    s2_v2.status_message = "s2-updated-v2".into();
    s2_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    engine_a.ingest_sync(vec![s2_v2.clone()]).unwrap();

    // Segment 3 (hour 5 — DIFFERENT time window!):
    // - Tombstone for S1 (`_version = 2, is_deleted = true`)
    // - Equal-version PeerDB tombstone for S3 (`_peerdb_version = 5, _peerdb_is_deleted = 1` -> delete wins!)
    let mut s1_tomb = s1.clone();
    s1_tomb.start_ns = BASE_NS + 5 * HOUR_NS;
    s1_tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    s1_tomb
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));

    let mut s3_tomb = s3.clone();
    s3_tomb.start_ns = BASE_NS + 5 * HOUR_NS + 100;
    s3_tomb
        .attributes
        .insert("_peerdb_version".into(), JsonValue::Int(5));
    s3_tomb
        .attributes
        .insert("_peerdb_is_deleted".into(), JsonValue::Int(1));

    engine_a.ingest_sync(vec![s1_tomb, s3_tomb]).unwrap();

    // Verify independent pod `Engine B` sees deletes & LWW updates across ALL query APIs!
    let engine_b = StatelessS3ServerEngine::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();

    let segs = engine_b.list_active_segments().unwrap();
    assert_eq!(segs.len(), 3);
    assert!(!segs[0].has_tombstones);
    assert!(!segs[1].has_tombstones);
    assert!(segs[2].has_tombstones);

    // 1. Full read: ONLY s2_v2 and s1_tenant_b survive!
    let all = engine_b.read_all_spans(None, None).unwrap();
    assert_eq!(all.len(), 2, "expected 2 live spans after tombstones+LWW, got {}", all.len());
    assert!(all.iter().any(|s| s.span_id == s2_v2.span_id && s.status_message == "s2-updated-v2"));
    assert!(all.iter().any(|s| s.span_id == s1_tenant_b.span_id && s.status_message == "tenant-b-must-survive"));

    // 2. Time-windowed read covering ONLY hour 0 (excluding hour 5 where tombstones live!):
    //    `S1` (tenant-a) and `S3` MUST STILL be suppressed, while `s1_tenant_b` survives!
    let hour0 = engine_b
        .read_all_spans(Some(BASE_NS as i64), Some((BASE_NS + HOUR_NS / 2) as i64))
        .unwrap();
    assert_eq!(hour0.len(), 1);
    assert_eq!(hour0[0].status_message, "tenant-b-must-survive");

    // 3. Single-trace lookup on deleted S3 trace -> empty!
    assert!(engine_b.read_trace_spans(s3.trace_id).unwrap().is_empty());

    // 4. Single-trace lookup on S1's shared trace_id -> ONLY tenant-b's span survives!
    let s1_trace = engine_b.read_trace_spans(s1.trace_id).unwrap();
    assert_eq!(s1_trace.len(), 1);
    assert_eq!(s1_trace[0].status_message, "tenant-b-must-survive");

    // 5. Bounded read -> respects tombstones and returns ONLY live winners!
    let bounded = engine_b.read_spans_bounded(None, None, 10).unwrap();
    assert_eq!(bounded.len(), 2);
}

/// Test 7 — P0 #4 Inline TraceId Bloom Filter Zero-GET Single-Trace Lookup & Bounded Reads:
/// Commits 10 independent segments with distinct traces; proves `read_trace_spans(trace_id)` skips
/// 9/10 segments in RAM (ZERO S3 `.tseg` GETs for non-matching segments!) and `read_spans_bounded`
/// stops early after collecting `max_rows` newest spans!
#[test]
fn test_e2e_v09_trace_bloom_zero_get_pruning_and_bounded_reads() {
    let raw_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InstrumentedObjectStore::new(Arc::clone(&raw_store)));
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let prefix = "prod/trace-bloom-bounded";

    let writer = StatelessS3ServerEngine::new(
        Arc::clone(&dyn_store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();

    const BASE_NS: u64 = 1_760_000_000_000_000_000;
    const HOUR_NS: u64 = 3_600_000_000_000;

    let mut target_trace_id = TraceId::default();
    let mut target_seg_key = String::new();
    let mut newest_seg_key = String::new();

    for seg_i in 0..10u64 {
        let trace_id = TraceId::new_random();
        let mut batch = Vec::new();
        for j in 0..5u64 {
            let mut sp = make_span(
                BASE_NS + seg_i * HOUR_NS + j * 1_000_000,
                "claude-opus-4",
                &format!("seg-{seg_i}-row-{j}"),
                "seg",
                &format!("s{seg_i}"),
            );
            sp.trace_id = trace_id;
            batch.push(sp);
        }
        let receipt = writer.ingest_sync(batch).unwrap();
        if seg_i == 4 {
            target_trace_id = trace_id;
            target_seg_key = receipt.segment_key.clone().unwrap();
        }
        if seg_i == 9 {
            newest_seg_key = receipt.segment_key.clone().unwrap();
        }
    }

    let reader = StatelessS3ServerEngine::new(
        Arc::clone(&dyn_store),
        StatelessS3Config::new(prefix, PathBuf::new()).with_manifest_poll_ttl_ms(0),
        None,
    )
    .unwrap();

    // Verify every segment carries a compact inline TraceId Bloom filter (<= 2 KiB raw!).
    let active = reader.list_active_segments().unwrap();
    assert_eq!(active.len(), 10);
    for seg in &active {
        let b64 = seg
            .trace_bloom_b64
            .as_ref()
            .expect("inline trace_bloom_b64 must be populated");
        let raw = base64_decode(b64).expect("valid base64 bloom");
        assert!(
            raw.len() <= 2_200,
            "inline trace bloom should stay <= ~2 KiB, got {}B",
            raw.len()
        );
    }

    // 1. Single-trace lookup: MUST fetch ONLY segment 4 (skipping the other 9 segments in RAM!).
    store.reset_logs();
    let trace_spans = reader.read_trace_spans(target_trace_id).unwrap();
    assert_eq!(trace_spans.len(), 5);
    assert!(trace_spans.iter().all(|s| s.trace_id == target_trace_id));
    let touched_for_trace: HashSet<String> = store.tseg_range_keys().into_iter().collect();
    assert_eq!(
        touched_for_trace,
        HashSet::from([target_seg_key]),
        "TraceId Bloom pruning must touch ONLY the 1 matching segment, got {touched_for_trace:?}"
    );

    // 2. Bounded scan (`max_rows = 3`): MUST early-stop on the single newest segment (seg 9)!
    store.reset_logs();
    let bounded = reader.read_spans_bounded(None, None, 3).unwrap();
    assert_eq!(bounded.len(), 3);
    assert!(bounded.iter().all(|s| s.start_ns >= BASE_NS + 9 * HOUR_NS));
    let touched_for_bounded: HashSet<String> = store.tseg_range_keys().into_iter().collect();
    assert_eq!(
        touched_for_bounded,
        HashSet::from([newest_seg_key]),
        "bounded read max_rows=3 must early-stop on newest segment only, got {touched_for_bounded:?}"
    );
}

/// Test 8 — Stateless P1 Hardening (Async Background Timer Flush + `max_retry_bytes == 0` Safety +
/// `compact_segments()` LWW/KMS Compaction + Server-Side `LastModified` GC Preference):
#[test]
fn test_e2e_v09_async_bg_flush_zero_retry_compaction_and_server_mtime_gc() {
    let raw_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let store = Arc::new(InstrumentedObjectStore::new(Arc::clone(&raw_store)));
    let dyn_store: Arc<dyn ObjectStore> = store.clone();

    // 1. Async background timer flush thread drains quiet micro-batches automatically on `flush_interval_ms`!
    let bg_prefix = "prod/async-bg-timer";
    {
        let bg_cfg = StatelessS3Config {
            max_batch_spans: 100,
            max_batch_bytes: 4 * 1024 * 1024,
            flush_interval_ms: 60,
            local_cache_dir: PathBuf::new(),
            prefix: bg_prefix.into(),
            durability: StatelessDurability::Async,
            ..StatelessS3Config::default()
        };
        let bg_ingestor = StatelessS3Ingestor::new(Arc::clone(&dyn_store), bg_cfg);
        let r = bg_ingestor
            .ingest_spans(vec![
                make_span(1_770_000_000_000_000_000, "gpt-4o", "bg-1", "k", "1"),
                make_span(1_770_000_001_000_000_000, "gpt-4o", "bg-2", "k", "2"),
            ])
            .unwrap();
        assert!(!r.flushed, "should buffer initially below max_batch_spans");
        assert_eq!(bg_ingestor.stats().spans_buffered, 2);

        // Wait up to 2s for the background timer flush thread to commit v1 automatically!
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while bg_ingestor.stats().segments_flushed == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(bg_ingestor.stats().segments_flushed, 1);
        assert_eq!(bg_ingestor.stats().spans_buffered, 0);
        assert_eq!(bg_ingestor.current_manifest_version().unwrap(), 1);
    } // Drop stops & joins background thread cleanly!

    // 2. `max_retry_bytes == 0` in Async mode: NEVER buffers & drops ACKed batches!
    let z_prefix = "prod/zero-retry-safe";
    let z_cfg = StatelessS3Config::new(z_prefix, PathBuf::new())
        .with_durability(StatelessDurability::Async)
        .with_max_retry_bytes(0);
    let z_ingestor = StatelessS3Ingestor::new(Arc::clone(&dyn_store), z_cfg);
    // Healthy S3 -> flushes immediately so caller is only ACKed once durable!
    let zr = z_ingestor
        .ingest_spans(vec![make_span(
            1_770_100_000_000_000_000,
            "gpt-4o",
            "zero-retry-ok",
            "k",
            "1",
        )])
        .unwrap();
    assert!(zr.flushed);
    // Outage -> fails closed with ResourceExhausted without retaining any RAM!
    store.fail_segment_puts.store(true, Ordering::SeqCst);
    let z_err = z_ingestor
        .ingest_spans(vec![make_span(
            1_770_100_001_000_000_000,
            "gpt-4o",
            "zero-retry-fail",
            "k",
            "2",
        )])
        .expect_err("max_retry_bytes=0 must fail closed during outage");
    assert!(matches!(z_err, DbError::ResourceExhausted(_)));
    assert_eq!(z_ingestor.stats().spans_buffered, 0);
    store.fail_segment_puts.store(false, Ordering::SeqCst);

    // 3. `compact_segments()` with KMS encryption + LWW dedup + tombstone drop + orphan GC!
    let c_prefix = "prod/compaction-kms";
    let kr = Arc::new(KeyRing::new(1, [0x77u8; 32]));
    let c_cfg = StatelessS3Config::new(c_prefix, PathBuf::new())
        .with_durability(StatelessDurability::Sync)
        .with_snapshot_every(16)
        .with_manifest_poll_ttl_ms(0);
    let engine = StatelessS3ServerEngine::new(Arc::clone(&raw_store), c_cfg, Some(Arc::clone(&kr)))
        .unwrap();

    let mut sp_del = make_span(1_770_200_000_000_000_000, "gpt-4o", "will-delete", "k", "del");
    sp_del.attributes.insert("_version".into(), JsonValue::Int(1));
    let mut sp_upd = make_span(1_770_200_001_000_000_000, "gpt-4o", "upd-v1", "k", "upd");
    sp_upd.attributes.insert("_version".into(), JsonValue::Int(1));
    engine.ingest_sync(vec![sp_del.clone(), sp_upd.clone()]).unwrap();

    for i in 0..3u64 {
        engine
            .ingest_sync(vec![make_span(
                1_770_200_010_000_000_000 + i * 1_000_000,
                "gpt-4o",
                &format!("keep-{i}"),
                "k",
                "keep",
            )])
            .unwrap();
    }

    let mut sp_upd_v2 = sp_upd.clone();
    sp_upd_v2.status_message = "upd-v2-winner".into();
    sp_upd_v2.attributes.insert("_version".into(), JsonValue::Int(2));
    let mut sp_tomb = sp_del.clone();
    sp_tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    sp_tomb.attributes.insert("is_deleted".into(), JsonValue::Bool(true));
    engine.ingest_sync(vec![sp_upd_v2.clone(), sp_tomb]).unwrap();

    assert_eq!(engine.list_active_segments().unwrap().len(), 5);
    let c_stats = engine
        .compact_segments(2)
        .unwrap()
        .expect("compaction should run across 5 segments");
    assert_eq!(c_stats.input_segments, 5);
    assert_eq!(c_stats.input_rows, 7);
    // 3 keep + 1 upd_v2 = 4 live rows (sp_del tombstone dropped on full compaction!)
    assert_eq!(c_stats.output_rows, 4);
    assert_eq!(c_stats.tombstones_retained, 0);
    assert_eq!(c_stats.retired_segment_ids.len(), 5);
    assert_eq!(engine.list_active_segments().unwrap().len(), 1);

    // Compacted segment decrypts cleanly and returns all 4 live spans!
    let after_compact = engine.read_all_spans(None, None).unwrap();
    assert_eq!(after_compact.len(), 4);
    assert!(
        after_compact
            .iter()
            .any(|s| s.span_id == sp_upd_v2.span_id && s.status_message == "upd-v2-winner")
    );
    assert!(!after_compact.iter().any(|s| s.span_id == sp_del.span_id));

    // GC reaps all 5 retired input segments once past the non-zero grace period (5 .tseg + 5 .tidx = 10 objects), keeping compacted seg!
    let grace = trajectdb::storage::stateless_ingest::MIN_STATELESS_GC_GRACE_SECS;
    let gc_after = engine
        .gc_orphans_with_last_modified(grace, now_secs().saturating_add(grace + 10), |_| None)
        .unwrap();
    assert_eq!(gc_after.orphans_deleted, 10);
    assert_eq!(gc_after.referenced_kept, 2);
    assert_eq!(engine.read_all_spans(None, None).unwrap().len(), 4);

    // 4. Server-side `LastModified` preference in `gc_orphans_with_last_modified`:
    //    Client-embedded key timestamp is 2h old, BUT authoritative server LastModified is 10s ago
    //    -> MUST be protected within grace_period_secs = 3600!
    let now = now_secs();
    let skewed_orphan = stateless_segment_key_with_ts(c_prefix, now.saturating_sub(7_200), 0xface);
    raw_store.put(&skewed_orphan, b"skewed-client-clock-orphan").unwrap();

    let gc_protected = engine
        .gc_orphans_with_last_modified(3600, now, |k| {
            if k == skewed_orphan {
                Some(now.saturating_sub(10))
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(gc_protected.skipped_within_grace, 1);
    assert_eq!(gc_protected.orphans_deleted, 0);
    assert!(raw_store.exists(&skewed_orphan).unwrap());

    // Once server LastModified ages past 3600s -> safely reaped!
    let gc_reaped = engine
        .gc_orphans_with_last_modified(3600, now, |k| {
            if k == skewed_orphan {
                Some(now.saturating_sub(4_000))
            } else {
                None
            }
        })
        .unwrap();
    assert_eq!(gc_reaped.orphans_deleted, 1);
    assert!(!raw_store.exists(&skewed_orphan).unwrap());
}
