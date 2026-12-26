use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use trajectdb::codec::json::JsonValue;
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::compactor::{ManifestCatalog, ObjectStoreManifest};
use trajectdb::storage::object_store::{
    ByteRange, InMemoryObjectStore, LocalFsObjectStore, ObjectStore,
    DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};
use trajectdb::storage::stateless_ingest::{
    load_latest_stateless_manifest, stateless_current_key, stateless_manifest_key,
    StatelessDurability, StatelessS3Config, StatelessS3Ingestor, StatelessS3Reader,
    StatelessScanFilter,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v08_{label}_{}",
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

/// Instrumented `ObjectStore` decorator recording exact `get` and `get_range` call counts
/// and fetched keys to independently prove early-stop and range-coalescing reductions.
struct CountingObjectStore {
    inner: Arc<dyn ObjectStore>,
    get_calls: AtomicUsize,
    get_range_calls: AtomicUsize,
    fetched_keys: Mutex<Vec<String>>,
}

impl CountingObjectStore {
    fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            get_calls: AtomicUsize::new(0),
            get_range_calls: AtomicUsize::new(0),
            fetched_keys: Mutex::new(Vec::new()),
        }
    }

    fn reset_counters(&self) {
        self.get_calls.store(0, Ordering::SeqCst);
        self.get_range_calls.store(0, Ordering::SeqCst);
        if let Ok(mut g) = self.fetched_keys.lock() {
            g.clear();
        }
    }

    fn get_range_calls(&self) -> usize {
        self.get_range_calls.load(Ordering::SeqCst)
    }

    fn fetched_segment_keys(&self) -> Vec<String> {
        self.fetched_keys
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|k| k.ends_with(".tseg"))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl ObjectStore for CountingObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut g) = self.fetched_keys.lock() {
            g.push(key.to_string());
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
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

fn make_test_span(
    start_ns: u64,
    model: &str,
    tag_key: &str,
    tag_val: &str,
    payload_bytes: usize,
) -> Span {
    let span_id = SpanId::new_random();
    let output_text = if payload_bytes > 0 {
        // Pseudo-random non-trivial text so LZ4 leaves realistic multi-KB segment sizes.
        let mut text = String::with_capacity(payload_bytes);
        let mut x = start_ns ^ u64::from_be_bytes(span_id.0);
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789_- :/.,";
        while text.len() < payload_bytes {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let ch = alphabet[((x >> 32) as usize) % alphabet.len()] as char;
            text.push(ch);
        }
        text
    } else {
        String::new()
    };
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert(tag_key.into(), JsonValue::String(tag_val.into()));
    if !output_text.is_empty() {
        attributes.insert("payload".into(), JsonValue::String(output_text.clone()));
    }

    Span {
        trace_id: TraceId::new_random(),
        span_id,
        name: format!("llm.generate.{tag_val}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        status_message: output_text,
        provider: "openai".into(),
        model: model.into(),
        agent_name: "stateless-agent".into(),
        user_id: format!("user-{tag_val}"),
        start_ns,
        end_ns: start_ns + 50_000_000,
        input_tokens: 128,
        output_tokens: 64,
        cost_usd: 0.0025,
        attributes,
        ..Span::default()
    }
}

fn dir_disk_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += dir_disk_bytes(&p);
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

/// Test 1 — Concurrent Multi-Pod Stateless S3 Ingest (Zero Postgres Metastore, Zero Lost Writes):
/// 4 concurrent `StatelessS3Ingestor` pods race against the same shared `ObjectStore` prefix,
/// each flushing 5 batches (20 concurrent CAS manifest commits); verifies deterministic manifest
/// convergence (`version == 20`), ZERO lost spans across all 4 pods, and a separate stateless
/// `StatelessS3Reader` pod sees 100% of spans immediately!
#[test]
fn test_e2e_concurrent_multipod_stateless_s3_ingest_zero_lost_writes() {
    let bucket_dir = TempDirGuard::new("t1_s3_bucket");
    let pods_dir = TempDirGuard::new("t1_pods_scratch");
    let reader_cache_dir = TempDirGuard::new("t1_reader_cache");

    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).expect("local fs object store"));
    let prefix = "prod/cluster-alpha";

    const NUM_PODS: usize = 4;
    const BATCHES_PER_POD: usize = 5;
    const SPANS_PER_BATCH: usize = 12;
    const TOTAL_EXPECTED_SPANS: usize = NUM_PODS * BATCHES_PER_POD * SPANS_PER_BATCH;

    let barrier = Arc::new(Barrier::new(NUM_PODS));
    let expected_ids: Arc<Mutex<HashMap<SpanId, String>>> = Arc::new(Mutex::new(HashMap::new()));
    let mut handles = Vec::with_capacity(NUM_PODS);

    for pod_idx in 0..NUM_PODS {
        let store_c = Arc::clone(&store);
        let barrier_c = Arc::clone(&barrier);
        let expected_c = Arc::clone(&expected_ids);
        let scratch = pods_dir.path().join(format!("pod-{pod_idx}"));

        handles.push(thread::spawn(move || {
            let cfg = StatelessS3Config {
                max_batch_spans: SPANS_PER_BATCH,
                max_batch_bytes: 4 * 1024 * 1024,
                flush_interval_ms: 60_000,
                local_cache_dir: scratch.clone(),
                max_cache_bytes: 16 * 1024 * 1024,
                prefix: prefix.into(),
                durability: StatelessDurability::Async,
                ..StatelessS3Config::default()
            };
            let ingestor = StatelessS3Ingestor::with_pod_id(
                store_c,
                cfg,
                format!("k8s-ingest-pod-{pod_idx}"),
            );

            // Synchronize all 4 pods so their first CAS commits collide head-on!
            barrier_c.wait();

            for batch_idx in 0..BATCHES_PER_POD {
                let mut batch = Vec::with_capacity(SPANS_PER_BATCH);
                for seq in 0..SPANS_PER_BATCH {
                    let ts = 1_700_000_000_000_000_000u64
                        + (pod_idx as u64) * 10_000_000
                        + (batch_idx as u64) * 1_000_000
                        + (seq as u64) * 1_000;
                    let origin = format!("pod{pod_idx}-b{batch_idx}-s{seq}");
                    let span = make_test_span(ts, "gpt-4o", "origin", &origin, 64);
                    expected_c.lock().unwrap().insert(span.span_id, origin);
                    batch.push(span);
                }

                // Mix threshold-triggered `ingest_spans` flush AND buffered + `flush_now`!
                let receipt = if batch_idx % 2 == 0 {
                    ingestor
                        .ingest_spans(batch)
                        .expect("threshold auto-flush must succeed")
                } else {
                    // Push half (buffered), push remainder minus 1 (still buffered), then `flush_now`!
                    let split = batch.split_off(SPANS_PER_BATCH / 2);
                    let r_buf = ingestor.ingest_spans(batch).expect("buffer first half");
                    assert!(!r_buf.flushed, "first half should remain buffered");
                    let r_last = ingestor.ingest_spans(split).expect("second half flushes");
                    if r_last.flushed {
                        r_last
                    } else {
                        ingestor
                            .flush_now()
                            .expect("explicit flush_now")
                            .expect("buffered spans flushed")
                    }
                };
                assert!(receipt.flushed);
                assert_eq!(receipt.spans_flushed, SPANS_PER_BATCH);
                assert!(receipt.manifest_version >= 1);
                assert!(receipt.segment_key.is_some());
            }

            let stats = ingestor.stats();
            assert_eq!(stats.spans_buffered, 0);
            assert_eq!(
                stats.spans_flushed_total,
                (BATCHES_PER_POD * SPANS_PER_BATCH) as u64
            );
            assert_eq!(stats.segments_flushed, BATCHES_PER_POD as u64);
            assert_eq!(stats.cas_commits, BATCHES_PER_POD as u64);

            // Verify zero persistent local segment state left behind on stateless ingest pod!
            assert_eq!(
                dir_disk_bytes(&scratch),
                0,
                "stateless ingest pod must unlink all scratch segment files after S3 PUT"
            );
        }));
    }

    for h in handles {
        h.join().expect("ingest pod thread panicked");
    }

    // Verify immutable versioned snapshots v1..=v20 + CURRENT exist in S3!
    let expected_commits = (NUM_PODS * BATCHES_PER_POD) as u64;
    for ver in 1..=expected_commits {
        let key = stateless_manifest_key(prefix, ver);
        assert!(
            store.exists(&key).unwrap(),
            "missing immutable manifest snapshot {key}"
        );
    }
    assert!(store.exists(&stateless_current_key(prefix)).unwrap());

    // Boot a completely separate, zero-local-state `StatelessS3Reader` query pod!
    let reader_cfg = StatelessS3Config {
        max_batch_spans: 100,
        max_batch_bytes: 1024 * 1024,
        flush_interval_ms: 5_000,
        local_cache_dir: reader_cache_dir.path().to_path_buf(),
        max_cache_bytes: 32 * 1024 * 1024,
        prefix: prefix.into(),
        ..StatelessS3Config::default()
    };
    let reader = StatelessS3Reader::new(Arc::clone(&store), reader_cfg).expect("reader init");
    let manifest = reader
        .refresh_manifest()
        .expect("refresh manifest")
        .expect("manifest must exist");

    assert_eq!(manifest.version, expected_commits);
    assert_eq!(manifest.segments.len(), expected_commits as usize);

    let all_spans = reader.scan_all().expect("scan all spans");
    assert_eq!(
        all_spans.len(),
        TOTAL_EXPECTED_SPANS,
        "ZERO lost writes and ZERO duplicates across 20 concurrent multi-pod CAS commits"
    );

    let expected_map = expected_ids.lock().unwrap();
    let mut seen_ids = HashSet::with_capacity(TOTAL_EXPECTED_SPANS);
    for sp in &all_spans {
        assert!(seen_ids.insert(sp.span_id), "duplicate span_id detected");
        let expected_origin = expected_map
            .get(&sp.span_id)
            .expect("unexpected unknown span_id");
        let actual_origin = sp
            .attributes
            .get("origin")
            .and_then(|v| v.as_str())
            .expect("origin attribute missing");
        assert_eq!(actual_origin, expected_origin);
    }
    assert_eq!(seen_ids.len(), TOTAL_EXPECTED_SPANS);

    // Verify incremental `refresh_manifest` picks up subsequent writes immediately!
    let late_cfg = StatelessS3Config::new(prefix, pods_dir.path().join("pod-late"));
    let late_pod = StatelessS3Ingestor::with_pod_id(Arc::clone(&store), late_cfg, "pod-late");
    let late_span = make_test_span(1_800_000_000_000_000_000, "claude-opus-4", "origin", "late", 32);
    let late_id = late_span.span_id;
    let r_late = late_pod.ingest_and_flush(vec![late_span]).unwrap();
    assert_eq!(r_late.manifest_version, expected_commits + 1);

    let updated = reader.refresh_manifest().unwrap().unwrap();
    assert_eq!(updated.version, expected_commits + 1);
    let top1 = reader.scan_progressive_newest_first(1, |_| true).unwrap();
    assert_eq!(top1.spans.len(), 1);
    assert_eq!(top1.spans[0].span_id, late_id);
}

/// Test 2 — Progressive Backward-in-Time Early-Stop Scanning:
/// Flushes 12 time-ordered segments across 12 hours; queries newest `LIMIT 10` via
/// `scan_progressive_newest_first` and proves ONLY 1–2 newest segments are fetched from S3
/// (`segments_skipped_early_stop >= 10`)!
#[test]
fn test_e2e_progressive_backward_in_time_early_stop_scanning() {
    let bucket_dir = TempDirGuard::new("t2_s3_bucket");
    let ingest_scratch = TempDirGuard::new("t2_ingest_scratch");
    let reader_cache_a = TempDirGuard::new("t2_reader_cache_a");
    let reader_cache_b = TempDirGuard::new("t2_reader_cache_b");

    let raw_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let counting = Arc::new(CountingObjectStore::new(raw_store));
    let store: Arc<dyn ObjectStore> = counting.clone();
    let prefix = "progressive-scan";

    let ingest_cfg = StatelessS3Config {
        max_batch_spans: 15,
        max_batch_bytes: 4 * 1024 * 1024,
        flush_interval_ms: 60_000,
        local_cache_dir: ingest_scratch.path().to_path_buf(),
        max_cache_bytes: 16 * 1024 * 1024,
        prefix: prefix.into(),
        ..StatelessS3Config::default()
    };
    let ingestor = StatelessS3Ingestor::new(Arc::clone(&store), ingest_cfg);

    const HOUR_NS: u64 = 3_600_000_000_000;
    const BASE_NS: u64 = 1_700_000_000_000_000_000;

    let mut all_expected_ts: Vec<u64> = Vec::new();
    for hour in 0..12u64 {
        let model = if hour % 2 == 0 {
            "gpt-4o"
        } else {
            "claude-sonnet-4"
        };
        let mut batch = Vec::with_capacity(15);
        for i in 0..15u64 {
            let ts = BASE_NS + hour * HOUR_NS + i * 1_000_000_000;
            all_expected_ts.push(ts);
            batch.push(make_test_span(ts, model, "hour", &format!("h{hour:02}"), 64));
        }
        let receipt = ingestor.ingest_spans(batch).unwrap();
        assert!(receipt.flushed);
        assert_eq!(receipt.manifest_version, hour + 1);
    }
    all_expected_ts.sort_unstable_by(|a, b| b.cmp(a));

    // Query A: LIMIT 10 -> strictly satisfied by the single newest segment (hour 11 has 15 spans)!
    let reader_a = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, reader_cache_a.path()),
    )
    .unwrap();
    reader_a.refresh_manifest().unwrap();
    counting.reset_counters();

    let res_10 = reader_a
        .scan_progressive_newest_first(10, |_| true)
        .expect("progressive scan LIMIT 10");

    assert_eq!(res_10.manifest_version, 12);
    assert_eq!(res_10.segments_total, 12);
    assert_eq!(res_10.segments_scanned, 1);
    assert_eq!(res_10.segments_skipped_early_stop, 11);
    assert!(res_10.segments_skipped_early_stop >= 10);
    assert_eq!(res_10.spans.len(), 10);

    let got_ts_10: Vec<u64> = res_10.spans.iter().map(|s| s.start_ns).collect();
    assert_eq!(got_ts_10, all_expected_ts[..10]);
    assert_eq!(
        counting.fetched_segment_keys().len(),
        1,
        "S3 must only serve the single newest .tseg segment for LIMIT 10"
    );

    // Query B: LIMIT 20 -> spans hour 11 (15 spans) + hour 10 (15 spans), still skips 10 older segments!
    let reader_b = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, reader_cache_b.path()),
    )
    .unwrap();
    reader_b.refresh_manifest().unwrap();
    counting.reset_counters();

    let res_20 = reader_b
        .scan_progressive_newest_first(20, |_| true)
        .expect("progressive scan LIMIT 20");
    assert_eq!(res_20.segments_total, 12);
    assert_eq!(res_20.segments_scanned, 2);
    assert_eq!(res_20.segments_skipped_early_stop, 10);
    assert_eq!(res_20.spans.len(), 20);
    let got_ts_20: Vec<u64> = res_20.spans.iter().map(|s| s.start_ns).collect();
    assert_eq!(got_ts_20, all_expected_ts[..20]);
    assert_eq!(
        counting.fetched_segment_keys().len(),
        2,
        "S3 must only fetch 2 newest .tseg segments for LIMIT 20"
    );

    // Query C: Filtered progressive scan (model = "gpt-4o" -> skips odd-hour segments via inline zonemap!)
    counting.reset_counters();
    let filter = StatelessScanFilter {
        model: Some("gpt-4o".into()),
        ..Default::default()
    };
    let res_gpt = reader_a
        .scan_progressive_newest_first_filtered(10, &filter, |_| true)
        .unwrap();
    assert_eq!(res_gpt.spans.len(), 10);
    assert!(res_gpt.spans.iter().all(|s| s.model == "gpt-4o"));
    // Hour 11 is audit-sonnet-4 (pruned via inline manifest zonemap with 0 GETs!),
    // Hour 10 is gpt-4o (15 spans -> satisfies LIMIT 10!), Hours 0..=9 skipped via early-stop!
    assert_eq!(res_gpt.segments_pruned_zonemap, 1);
    assert_eq!(res_gpt.segments_scanned, 1);
    assert_eq!(res_gpt.segments_skipped_early_stop, 10);
    assert_eq!(counting.fetched_segment_keys().len(), 1);

    // Query D: Remote Bloom-pruning check (`user_id = "user-h03"` only exists in hour 3):
    // Fresh reader inspects remote footer+zonemap Blooms via range GETs and downloads ONLY hour 3!
    let reader_cache_d = TempDirGuard::new("t2_reader_cache_d");
    let reader_d = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, reader_cache_d.path()),
    )
    .unwrap();
    reader_d.refresh_manifest().unwrap();
    counting.reset_counters();

    let bloom_filter = StatelessScanFilter {
        user_id: Some("user-h03".into()),
        ..Default::default()
    };
    let res_bloom = reader_d
        .scan_progressive_newest_first_filtered(100, &bloom_filter, |_| true)
        .unwrap();
    assert_eq!(res_bloom.spans.len(), 15);
    assert!(res_bloom.spans.iter().all(|s| s.user_id == "user-h03"));
    assert_eq!(res_bloom.segments_scanned, 1);
    assert_eq!(res_bloom.segments_pruned_zonemap, 11);
    assert_eq!(
        counting.fetched_segment_keys().len(),
        1,
        "remote Bloom pruning must avoid downloading non-matching segments"
    );
}

/// Test 3 — Coalesced Multi-Range Object-Store GET:
/// Issues 10 nearby byte-range reads against a single object via `get_ranges_coalesced_with_stats`,
/// proving byte-exact payloads AND `coalesced_get_calls <= 2` (5×+ reduction in S3 GETs)!
#[test]
fn test_e2e_coalesced_multi_range_object_store_get() {
    let bucket_dir = TempDirGuard::new("t3_coalesced");
    let fs_inner: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let counting_fs = CountingObjectStore::new(fs_inner);
    let mem_inner: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let counting_mem = CountingObjectStore::new(mem_inner);

    // Build a 512 KiB object with deterministic non-repeating bytes.
    let payload: Vec<u8> = (0..512 * 1024usize)
        .map(|i| ((i.wrapping_mul(131) ^ (i >> 7) ^ 0xA5) & 0xFF) as u8)
        .collect();
    let key = "segments/seg_coalesce_test.tseg";
    counting_fs.put(key, &payload).unwrap();
    counting_mem.put(key, &payload).unwrap();

    // 10 scattered byte-range requests in unsorted order across 2 locality clusters separated by > 64 KiB:
    // Cluster A: offsets within [1_000..19_000]
    // Cluster B: offsets within [300_000..324_000]
    let ranges = vec![
        ByteRange::new(308_000, 512),
        ByteRange::new(1_000, 256),
        ByteRange::new(300_000, 1024),
        ByteRange::new(4_200, 128),
        ByteRange::new(320_000, 4096),
        ByteRange::new(10_500, 768),
        ByteRange::new(300_512, 300), // overlaps with 300_000..301_024
        ByteRange::new(18_000, 1024),
        ByteRange::new(315_000, 2048),
        ByteRange::new(2_000, 640),
    ];

    for (label, store) in [("LocalFsObjectStore", &counting_fs), ("InMemoryObjectStore", &counting_mem)] {
        store.reset_counters();
        let (chunks, stats) = store
            .get_ranges_coalesced_with_stats(
                key,
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .expect("coalesced multi-range get");

        assert_eq!(chunks.len(), ranges.len(), "{label}: chunk count");
        assert_eq!(stats.original_range_requests, 10, "{label}: original count");
        assert!(
            stats.coalesced_get_calls <= 2,
            "{label}: expected <= 2 coalesced GETs (5x+ reduction), got {}",
            stats.coalesced_get_calls
        );
        assert_eq!(
            store.get_range_calls(),
            stats.coalesced_get_calls,
            "{label}: instrumented get_range call count must match stats"
        );

        for (i, r) in ranges.iter().enumerate() {
            let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
            assert_eq!(
                chunks[i].as_slice(),
                expected,
                "{label}: range #{i} ({}..{}) payload mismatch",
                r.offset,
                r.offset + r.len
            );
        }

        // Also verify convenience `get_ranges_coalesced` matches byte-for-byte.
        let direct = store
            .get_ranges_coalesced(
                key,
                &ranges,
                DEFAULT_COALESCE_MAX_GAP_BYTES,
                DEFAULT_COALESCE_MAX_MERGED_BYTES,
            )
            .unwrap();
        assert_eq!(direct, chunks);
    }

    // Verify `max_merged_bytes` cap splits a cluster cleanly when configured small (8 KiB).
    counting_fs.reset_counters();
    let (capped_chunks, capped_stats) = counting_fs
        .get_ranges_coalesced_with_stats(key, &ranges, DEFAULT_COALESCE_MAX_GAP_BYTES, 8 * 1024)
        .unwrap();
    assert!(capped_stats.coalesced_get_calls > 2);
    assert!(capped_stats.coalesced_get_calls < ranges.len());
    for (i, r) in ranges.iter().enumerate() {
        assert_eq!(
            capped_chunks[i].as_slice(),
            &payload[r.offset as usize..(r.offset + r.len) as usize]
        );
    }
}

/// Test 4 — Bounded Read-Through Cache Eviction:
/// Runs `StatelessS3Reader` with a tight `max_cache_bytes` over multiple segments and verifies
/// the CLOCK-LRU local read-through cache stays strictly bounded (both in accounting and on disk!)
/// while returning 100% exact spans!
#[test]
fn test_e2e_bounded_read_through_cache_eviction() {
    let bucket_dir = TempDirGuard::new("t4_s3_bucket");
    let ingest_scratch = TempDirGuard::new("t4_ingest_scratch");
    let tight_cache_dir = TempDirGuard::new("t4_tight_cache");
    let tiny_cache_dir = TempDirGuard::new("t4_tiny_cache");

    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let prefix = "cache-eviction";

    let ingestor = StatelessS3Ingestor::new(
        Arc::clone(&store),
        StatelessS3Config {
            max_batch_spans: 10,
            max_batch_bytes: 4 * 1024 * 1024,
            flush_interval_ms: 60_000,
            local_cache_dir: ingest_scratch.path().to_path_buf(),
            max_cache_bytes: 16 * 1024 * 1024,
            prefix: prefix.into(),
            ..StatelessS3Config::default()
        },
    );

    const NUM_SEGMENTS: usize = 8;
    const SPANS_PER_SEG: usize = 10;
    const TOTAL_SPANS: usize = NUM_SEGMENTS * SPANS_PER_SEG;

    let mut expected: HashMap<SpanId, String> = HashMap::with_capacity(TOTAL_SPANS);
    let mut max_single_seg_bytes = 0u64;

    for seg_i in 0..NUM_SEGMENTS {
        let mut batch = Vec::with_capacity(SPANS_PER_SEG);
        for j in 0..SPANS_PER_SEG {
            let ts = 1_700_100_000_000_000_000u64 + (seg_i as u64) * 10_000_000 + (j as u64) * 10_000;
            // ~800 bytes of pseudo-random status_message/payload per span -> multi-KB compressed .tseg
            let sp = make_test_span(ts, "gpt-4o", "seg", &format!("s{seg_i}"), 800);
            expected.insert(sp.span_id, sp.status_message.clone());
            batch.push(sp);
        }
        let receipt = ingestor.ingest_spans(batch).unwrap();
        assert!(receipt.flushed);
        max_single_seg_bytes = max_single_seg_bytes.max(receipt.segment_bytes);
    }

    // Tight cache budget: room for at most ~2 segments out of 8!
    let tight_budget = (max_single_seg_bytes as usize) * 2 + 256;
    let reader = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config {
            max_batch_spans: 10,
            max_batch_bytes: 1024 * 1024,
            flush_interval_ms: 5_000,
            local_cache_dir: tight_cache_dir.path().to_path_buf(),
            max_cache_bytes: tight_budget,
            prefix: prefix.into(),
            ..StatelessS3Config::default()
        },
    )
    .unwrap();
    reader.refresh_manifest().unwrap();

    let scanned = reader.scan_all().expect("scan all with tight CLOCK-LRU cache");
    assert_eq!(scanned.len(), TOTAL_SPANS);
    for sp in &scanned {
        let exp_text = expected.get(&sp.span_id).expect("exact span_id");
        assert_eq!(&sp.status_message, exp_text, "exact payload text");
    }

    let stats_after_full = reader.cache_stats();
    assert!(
        stats_after_full.current_bytes <= tight_budget,
        "CLOCK-LRU current_bytes ({}) must stay <= max_cache_bytes ({tight_budget})",
        stats_after_full.current_bytes
    );
    assert!(
        stats_after_full.evictions >= 5,
        "expected >= 5 CLOCK-LRU evictions across 8 segments with 2-segment budget, got {}",
        stats_after_full.evictions
    );
    assert!(stats_after_full.entries <= 2);

    let on_disk = dir_disk_bytes(tight_cache_dir.path()) as usize;
    assert!(
        on_disk <= tight_budget,
        "actual local_cache_dir disk usage ({on_disk}B) must stay <= max_cache_bytes ({tight_budget}B)"
    );

    // Re-scan newest segment -> hits warm cache without blowing budget!
    let top5 = reader.scan_progressive_newest_first(5, |_| true).unwrap();
    assert_eq!(top5.spans.len(), 5);
    assert!(reader.cache_stats().hits >= 1, "expected CLOCK-LRU cache hit on hot segment");
    assert!(reader.cache_stats().current_bytes <= tight_budget);
    assert!((dir_disk_bytes(tight_cache_dir.path()) as usize) <= tight_budget);

    // Ultra-tight cache budget (512 bytes, smaller than even a single segment):
    // must gracefully stream via ephemeral unlinked files and STILL return 100% exact spans!
    let tiny_reader = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config {
            max_batch_spans: 10,
            max_batch_bytes: 1024 * 1024,
            flush_interval_ms: 5_000,
            local_cache_dir: tiny_cache_dir.path().to_path_buf(),
            max_cache_bytes: 512,
            prefix: prefix.into(),
            ..StatelessS3Config::default()
        },
    )
    .unwrap();
    let tiny_scanned = tiny_reader.scan_all().unwrap();
    assert_eq!(tiny_scanned.len(), TOTAL_SPANS);
    for sp in &tiny_scanned {
        assert_eq!(expected.get(&sp.span_id), Some(&sp.status_message));
    }
    let tiny_stats = tiny_reader.cache_stats();
    assert_eq!(tiny_stats.current_bytes, 0);
    assert_eq!(tiny_stats.bypassed_oversized, NUM_SEGMENTS as u64);
    assert_eq!(
        dir_disk_bytes(tiny_cache_dir.path()),
        0,
        "ephemeral oversized bypass files must be unlinked immediately on drop"
    );
}

/// Fault-injecting `ObjectStore` simulating an ambiguous S3 CAS commit: the conditional PUT actually
/// lands on S3 (`v1` is committed pointing at the uploaded `.tseg`), then both the PUT response and
/// the immediate read-back GET fail transiently with HTTP 503/reset.
struct AmbiguousCasObjectStore {
    inner: Arc<dyn ObjectStore>,
    inject_ambiguous_cas: AtomicBool,
    delete_calls: AtomicUsize,
}

impl AmbiguousCasObjectStore {
    fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            inject_ambiguous_cas: AtomicBool::new(true),
            delete_calls: AtomicUsize::new(0),
        }
    }
}

impl ObjectStore for AmbiguousCasObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.inject_ambiguous_cas.load(Ordering::SeqCst)
            && key.contains("stateless_manifests/v")
        {
            // Commit succeeds on S3, then connection resets before client receives HTTP 200!
            let _ = self.inner.put_if_none_match(key, data)?;
            return Err(DbError::Http("simulated connection reset after S3 CAS commit".into()));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if self.inject_ambiguous_cas.load(Ordering::SeqCst)
            && key.contains("stateless_manifests/v")
        {
            return Err(DbError::Http("simulated transient 503 during CAS read-back".into()));
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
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

/// Test 5 — P1 Ambiguous CAS Safety:
/// When conditional manifest PUT actually lands on S3 but both the PUT response and read-back GET
/// fail transiently (ambiguous CAS outcome), the ingestor MUST NEVER delete the uploaded `.tseg`
/// (or `.tidx`) object — leaving cleanup to deferred GC so a committed manifest can NEVER dangle!
#[test]
fn test_e2e_p1_ambiguous_cas_never_deletes_uploaded_segment() {
    let bucket_dir = TempDirGuard::new("t5_s3_bucket");
    let ingest_scratch = TempDirGuard::new("t5_ingest_scratch");
    let reader_cache = TempDirGuard::new("t5_reader_cache");

    let raw_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let faulty = Arc::new(AmbiguousCasObjectStore::new(Arc::clone(&raw_store)));
    let store: Arc<dyn ObjectStore> = faulty.clone();
    let prefix = "ambiguous-cas";

    let ingestor = StatelessS3Ingestor::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, ingest_scratch.path()),
    );

    let batch: Vec<Span> = (0..8u64)
        .map(|i| make_test_span(1_700_200_000_000_000_000 + i * 1_000, "gpt-4o", "k", "ambig", 64))
        .collect();
    let expected_ids: HashSet<SpanId> = batch.iter().map(|s| s.span_id).collect();

    // Flush returns Err due to ambiguous network failure after S3 committed v1.
    let err = ingestor
        .ingest_and_flush(batch)
        .expect_err("ambiguous CAS must return Err to caller");
    assert!(matches!(err, DbError::Http(_)));

    // CRITICAL INVARIANT: ZERO deletes issued against S3!
    assert_eq!(
        faulty.delete_calls.load(Ordering::SeqCst),
        0,
        "ingestor must NEVER delete uploaded segments when CAS outcome is ambiguous"
    );

    // Network recovers: a fresh stateless reader MUST read v1 and ALL 8 spans with ZERO NotFound!
    faulty.inject_ambiguous_cas.store(false, Ordering::SeqCst);
    let reader = StatelessS3Reader::new(
        Arc::clone(&raw_store),
        StatelessS3Config::new(prefix, reader_cache.path()),
    )
    .unwrap();
    let manifest = reader
        .refresh_manifest()
        .unwrap()
        .expect("committed v1 manifest must be discoverable after recovery");
    assert_eq!(manifest.version, 1);
    assert_eq!(manifest.segments.len(), 1);
    assert!(
        raw_store.exists(&manifest.segments[0].object_key).unwrap(),
        "segment referenced by committed v1 manifest must still exist in S3"
    );
    if let Some(ref tk) = manifest.segments[0].tidx_object_key {
        assert!(
            raw_store.exists(tk).unwrap(),
            "tidx sidecar referenced by committed v1 manifest must still exist in S3"
        );
    }

    let spans = reader.scan_all().expect("committed v1 segment must scan cleanly");
    let got_ids: HashSet<SpanId> = spans.iter().map(|s| s.span_id).collect();
    assert_eq!(got_ids, expected_ids);
}

/// Test 6 — P1 Manifest Namespace Isolation:
/// Verifies stateless manifests live strictly under `<prefix>/stateless_manifests/v{version:010}.json`
/// and `<prefix>/stateless_manifests/CURRENT`, NEVER colliding with `compactor.rs`'s `<prefix>/manifests/`
/// namespace even when both share the exact same bucket and prefix (including cold-start LIST fallback)!
#[test]
fn test_e2e_p1_manifest_namespace_isolated_from_compactor() {
    let bucket_dir = TempDirGuard::new("t6_shared_bucket");
    let ingest_scratch = TempDirGuard::new("t6_ingest_scratch");
    let reader_cache = TempDirGuard::new("t6_reader_cache");

    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let prefix = "shared-prod/tenant-a";

    // Assert exact isolated key paths.
    assert_eq!(
        stateless_manifest_key(prefix, 1),
        "shared-prod/tenant-a/stateless_manifests/v0000000001.json"
    );
    assert_eq!(
        stateless_current_key(prefix),
        "shared-prod/tenant-a/stateless_manifests/CURRENT"
    );

    // 1. Commit compactor manifests at epoch 1 and epoch 2 under `<prefix>/manifests/`.
    let compactor_catalog = ManifestCatalog::new(Arc::clone(&store), prefix);
    let mut cm1 = ObjectStoreManifest::empty("compactor-1");
    cm1.epoch = 1;
    assert!(compactor_catalog.try_commit(&cm1).unwrap());
    let mut cm2 = ObjectStoreManifest::empty("compactor-1");
    cm2.epoch = 2;
    cm2.parent_epoch = 1;
    assert!(compactor_catalog.try_commit(&cm2).unwrap());

    // 2. Commit 3 stateless micro-segments under the EXACT same `prefix`.
    let ingestor = StatelessS3Ingestor::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, ingest_scratch.path()),
    );
    for i in 0..3u64 {
        let sp = make_test_span(1_700_300_000_000_000_000 + i * 10_000, "gpt-4o", "ns", "iso", 32);
        let r = ingestor.ingest_and_flush(vec![sp]).unwrap();
        assert_eq!(r.manifest_version, i + 1);
    }

    // 3. Compactor catalog still reads epoch 2 cleanly, completely unaffected by stateless v1..v3!
    let latest_compactor = compactor_catalog.load_latest().unwrap().unwrap();
    assert_eq!(latest_compactor.epoch, 2);
    assert_eq!(latest_compactor.writer_id, "compactor-1");

    // 4. Delete `stateless_manifests/CURRENT` AND verify cold-start LIST discovery STILL finds
    //    stateless version 3 without ever touching `manifests/v0000000000000002.json`!
    store.delete(&stateless_current_key(prefix)).unwrap();
    let discovered = load_latest_stateless_manifest(store.as_ref(), prefix, 0)
        .unwrap()
        .expect("stateless manifest must be discovered via stateless_manifests/ LIST");
    assert_eq!(discovered.version, 3);
    assert_eq!(discovered.segments.len(), 3);

    let reader = StatelessS3Reader::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, reader_cache.path()),
    )
    .unwrap();
    assert_eq!(reader.scan_all().unwrap().len(), 3);
}

/// Toggleable S3 outage decorator for testing bounded retry buffer backpressure.
struct OutageObjectStore {
    inner: Arc<dyn ObjectStore>,
    outage: AtomicBool,
}

impl OutageObjectStore {
    fn new(inner: Arc<dyn ObjectStore>) -> Self {
        Self {
            inner,
            outage: AtomicBool::new(false),
        }
    }
}

impl ObjectStore for OutageObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.outage.load(Ordering::SeqCst) {
            return Err(DbError::Storage("simulated S3 outage on PUT".into()));
        }
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        if self.outage.load(Ordering::SeqCst) {
            return Err(DbError::Storage("simulated S3 outage on CAS".into()));
        }
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        if self.outage.load(Ordering::SeqCst) {
            return Err(DbError::Storage("simulated S3 outage on GET".into()));
        }
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        if self.outage.load(Ordering::SeqCst) {
            return Err(DbError::Storage("simulated S3 outage on EXISTS".into()));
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

/// Test 7 — P1 Bounded Retry Buffer Backpressure:
/// Verifies `max_retry_bytes` strictly bounds RAM retained in the ingest/retry buffer during
/// prolonged S3 outages, failing closed with `DbError::ResourceExhausted` (HTTP 429 retryable
/// backpressure) instead of growing RAM unboundedly, and drains cleanly once S3 recovers!
#[test]
fn test_e2e_p1_bounded_retry_buffer_backpressure() {
    let bucket_dir = TempDirGuard::new("t7_s3_bucket");
    let ingest_scratch = TempDirGuard::new("t7_ingest_scratch");
    let reader_cache = TempDirGuard::new("t7_reader_cache");

    let raw_store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(bucket_dir.path()).unwrap());
    let outage_store = Arc::new(OutageObjectStore::new(Arc::clone(&raw_store)));
    let store: Arc<dyn ObjectStore> = outage_store.clone();
    let prefix = "bounded-retry";

    // Each batch of 4 spans (~500B payload each) is ~5-6 KiB estimated; set cap to 8 KiB
    // so 1 failed batch fits in the retry buffer, while a 2nd batch MUST fail closed!
    let cap_bytes = 8 * 1024;
    let cfg = StatelessS3Config {
        max_batch_spans: 4,
        max_batch_bytes: 1024 * 1024,
        max_retry_bytes: cap_bytes,
        flush_interval_ms: 60_000,
        local_cache_dir: ingest_scratch.path().to_path_buf(),
        max_cache_bytes: 4 * 1024 * 1024,
        prefix: prefix.into(),
        durability: StatelessDurability::Async,
        ..StatelessS3Config::default()
    };
    let ingestor = StatelessS3Ingestor::new(Arc::clone(&store), cfg);
    assert_eq!(ingestor.max_retry_bytes(), cap_bytes);

    let batch1: Vec<Span> = (0..4u64)
        .map(|i| make_test_span(1_700_400_000_000_000_000 + i * 1_000, "gpt-4o", "b", "b1", 500))
        .collect();
    let batch2: Vec<Span> = (0..4u64)
        .map(|i| make_test_span(1_700_400_001_000_000_000 + i * 1_000, "gpt-4o", "b", "b2", 500))
        .collect();
    let expected_ids: HashSet<SpanId> = batch1
        .iter()
        .chain(batch2.iter())
        .map(|s| s.span_id)
        .collect();

    // Simulate S3 outage: batch1 fits within max_retry_bytes so it is retained in the bounded
    // retry buffer and acknowledged (`Ok`, `flushed=false`) to avoid duplicate OTLP retries.
    outage_store.outage.store(true, Ordering::SeqCst);
    let r1_retained = ingestor
        .ingest_spans(batch1)
        .expect("batch1 fits within max_retry_bytes and is retained for retry without duplicate error");
    assert!(!r1_retained.flushed);
    assert_eq!(r1_retained.spans_accepted, 4);
    assert_eq!(r1_retained.spans_flushed, 0);
    let st1 = ingestor.stats();
    assert_eq!(st1.spans_buffered, 4);
    assert!(st1.bytes_buffered > 0 && st1.bytes_buffered <= cap_bytes);

    // 20 consecutive writes during outage MUST fail closed with ResourceExhausted (HTTP 429),
    // and buffered RAM MUST remain strictly bounded <= cap_bytes!
    for _ in 0..20 {
        let bp_err = ingestor
            .ingest_spans(batch2.clone())
            .expect_err("must fail closed with backpressure once max_retry_bytes is full");
        assert!(
            matches!(bp_err, DbError::ResourceExhausted(_)),
            "expected DbError::ResourceExhausted, got {bp_err:?}"
        );
        assert_eq!(bp_err.http_status(), 429);
        assert!(bp_err.is_retryable());
        let st = ingestor.stats();
        assert_eq!(st.spans_buffered, 4);
        assert!(st.bytes_buffered <= cap_bytes);
    }
    assert_eq!(ingestor.stats().backpressure_rejections, 20);

    // S3 recovers: buffered batch1 flushes cleanly via `flush_now`, freeing retry buffer,
    // and batch2 now ingests cleanly with ZERO lost spans!
    outage_store.outage.store(false, Ordering::SeqCst);
    let r1 = ingestor.flush_now().unwrap().expect("batch1 must flush on recovery");
    assert_eq!(r1.manifest_version, 1);
    assert_eq!(r1.spans_flushed, 4);
    assert_eq!(ingestor.stats().bytes_buffered, 0);

    let r2 = ingestor.ingest_spans(batch2).unwrap();
    assert!(r2.flushed);
    assert_eq!(r2.manifest_version, 2);

    let reader = StatelessS3Reader::new(
        Arc::clone(&raw_store),
        StatelessS3Config::new(prefix, reader_cache.path()),
    )
    .unwrap();
    let got_ids: HashSet<SpanId> = reader.scan_all().unwrap().into_iter().map(|s| s.span_id).collect();
    assert_eq!(got_ids, expected_ids);

    // Also verify `max_retry_bytes == 0` fails closed on flush error without retaining ANY RAM!
    outage_store.outage.store(true, Ordering::SeqCst);
    let zero_retry_ingestor = StatelessS3Ingestor::new(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, ingest_scratch.path()),
    )
    .with_max_retry_bytes(0);
    let zero_err = zero_retry_ingestor
        .ingest_and_flush(vec![make_test_span(
            1_700_400_002_000_000_000,
            "gpt-4o",
            "b",
            "z",
            256,
        )])
        .expect_err("max_retry_bytes=0 must fail closed on outage");
    assert!(matches!(zero_err, DbError::ResourceExhausted(_)));
    assert_eq!(zero_retry_ingestor.stats().spans_buffered, 0);
    assert_eq!(zero_retry_ingestor.stats().bytes_buffered, 0);
}
