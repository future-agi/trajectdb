//! End-to-End Test Suite for TrajectDB v1.11.0:
//! Library-API Shard Split (`ShardSplitController`) / Epoch-Fenced Online Rebalancer & K8s Operational Readiness.
//!
//! `ShardSplitController`, `SkewDetector` and the `TRBL01` journal are library types that these tests
//! construct directly. By default `trajectdb coordinator` offers only the manual
//! `POST /api/v1/cluster/rebalance` endpoint; it builds them only in the opt-in
//! `--auto-split-target` mode covered by `e2e_automatic_span_split.rs`.
//!
//! Covers:
//! 1. `SkewDetector` accuracy (hot shard skew > 1.6x, capacity caps, min-bytes guard, oscillation cooldown, balanced cluster).
//! 2. Live multi-shard concurrent zero-downtime split against real `TrajectDb` shards (BOTH in-process AND real HTTP!)
//!    under continuous concurrent writers and concurrent readers (`SELECT COUNT(*)` + trace lookups):
//!    ZERO write errors, ZERO read errors, ZERO lost spans, ZERO duplicate spans, 100% BLAKE3 digest match.
//! 3. Fault-input validation abort (mid-backfill target import failure AND verify digest mismatch) -> fail-closed `Aborted`
//!    clean rollback (original ring intact, target wiped, zero data loss) -> subsequent retry succeeds.
//! 4. Crash recovery of KMS-encrypted `TRBL01` + CRC32C journal (`0600` perms, zero plaintext, fail-closed tamper/wrong-key,
//!    clean resume from checkpoints AND clean post-crash rollback).
//! 5. Helm templates (`pdb.yaml`, `hpa-readers.yaml`, `prometheusrule.yaml`, `backup-verify-cronjob.yaml`, `values.yaml`)
//!    + Grafana `trajectdb-cluster-ops-dashboard.json` validation (plus `helm lint --strict` & `helm template` when installed).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::cluster::rebalancer::{
    ExportedSpanBatch, HttpShardSplitTransport, InProcessTrajectDbTransport, JournalSnapshot,
    MigrationCheckpoint, MigrationRecord, PartitionDigest, RebalanceJournal, RebalancePhase,
    ShardLoadSample, ShardSplitConfig, ShardSplitController, ShardSplitTransport, SkewDetector,
    SkewDetectorConfig, SplitReason, TRBL_JOURNAL_MAGIC, span_routing_key,
};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId, now_unix_nanos};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::QueryResult;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v111_t4_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn make_span(tid: TraceId, sid: SpanId, tag: &str, idx: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: format!("user_{}", idx % 7),
        conversation_id: format!("conv_{}", idx % 13),
        agent_name: "AutonomousSplitAgent".to_string(),
        name: format!("step_{tag}_{idx}"),
        kind: if idx.is_multiple_of(2) {
            SpanKind::Llm
        } else {
            SpanKind::Tool
        },
        model: "claude-4-sonnet".to_string(),
        tool_name: if idx % 2 == 1 {
            "vector_search".to_string()
        } else {
            String::new()
        },
        start_ns: 1_735_000_000_000_000_000 + idx * 1_000_000,
        end_ns: 1_735_000_000_000_000_000 + idx * 1_000_000 + 25_000_000,
        status: SpanStatus::Ok,
        input_tokens: 120 + (idx % 50),
        output_tokens: 60 + (idx % 25),
        cost_usd: 0.0025,
        output_text: format!("output-payload-{tag}-{idx}"),
        ..Span::default()
    }
}

fn collect_all_span_keys(db: &TrajectDb) -> Vec<(TraceId, SpanId)> {
    let mut keys = Vec::new();
    let mut offset = 0usize;
    let eid = format!("audit-{}", SpanId::new_random().to_hex());
    loop {
        let page = db
            .export_hydrated_spans_page_for_key(&eid, offset, 500)
            .expect("export spans for audit");
        let n = page.len();
        for sp in page {
            keys.push((sp.trace_id, sp.span_id));
        }
        offset += n;
        if n < 500 {
            break;
        }
    }
    db.release_export_snapshot(&eid);
    keys
}

// ── Test 1: SkewDetector Accuracy, Min-Bytes Guard, Hard Caps & Cooldown ──────────────────────────

#[test]
fn test_skew_detector_accuracy_min_bytes_capacity_and_cooldown() {
    let mut det = SkewDetector::new(SkewDetectorConfig {
        skew_ratio_threshold: 1.6,
        max_shard_bytes: 10 * 1024 * 1024 * 1024, // 10 GiB
        max_shard_spans: 10_000_000,
        min_shard_bytes: 32 * 1024 * 1024, // 32 MiB
        min_cluster_spans: 5_000,
        min_hot_p99_latency_ms: 80.0,
        cooldown_secs: 300,
    });

    let t0 = 1_735_000_000_000_000_000u64;

    // 1. Balanced 3-shard cluster -> MUST NOT trigger false positive.
    let balanced = vec![
        ShardLoadSample::new(0, 100_000, 200 * 1024 * 1024, 410.0, 14.0),
        ShardLoadSample::new(1, 104_000, 206 * 1024 * 1024, 395.0, 15.0),
        ShardLoadSample::new(2, 96_000, 194 * 1024 * 1024, 405.0, 13.5),
    ];
    let rep_bal = det.evaluate(&balanced, t0);
    assert_eq!(rep_bal.shard_count, 3);
    assert!(rep_bal.effective_skew_ratio < 1.1);
    assert!(
        rep_bal.recommended_plan.is_none(),
        "balanced cluster must not recommend split"
    );

    // 2. Tiny skewed cluster below min_shard_bytes -> MUST suppress split.
    let tiny = vec![
        ShardLoadSample::new(0, 50, 256 * 1024, 1.0, 3.0),
        ShardLoadSample::new(1, 50, 256 * 1024, 1.0, 3.0),
        ShardLoadSample::new(2, 4_000, 4 * 1024 * 1024, 50.0, 12.0),
    ];
    assert!(
        det.recommend_split_at(&tiny, t0).is_none(),
        "skew below min_shard_bytes must be suppressed"
    );

    // 3. Hot shard exceeds 1.6x skew above mean & meets min_shard_bytes -> deterministic SplitPlan!
    let hot = vec![
        ShardLoadSample::new(0, 40_000, 80 * 1024 * 1024, 250.0, 12.0),
        ShardLoadSample::new(1, 40_000, 80 * 1024 * 1024, 250.0, 12.0),
        ShardLoadSample::new(2, 220_000, 440 * 1024 * 1024, 1_500.0, 95.0),
    ];
    let plan = det
        .recommend_split_at(&hot, t0)
        .expect("hot shard should produce SplitPlan");
    assert_eq!(plan.source_shard_id, 2);
    assert_eq!(plan.new_shard_id, 3);
    assert!(plan.migrating_key_count_est > 0);
    assert!(plan.skew_ratio > 2.0);
    assert!(matches!(plan.reason, SplitReason::SkewRatioExceeded { .. }));

    // 4. Cooldown guard against split oscillation immediately after a split.
    det.record_split_completed(2, t0);
    let rep_cool = det.evaluate(&hot, t0 + 100 * 1_000_000_000);
    assert!(rep_cool.cooldown_active);
    assert_eq!(rep_cool.cooldown_remaining_secs, 200);
    assert!(rep_cool.recommended_plan.is_none());

    // 5. After cooldown expires, hard capacity trigger (max_shard_bytes) fires even on 1-shard cluster!
    let t_after = t0 + 301 * 1_000_000_000;
    let single_over_bytes = vec![ShardLoadSample::new(
        0,
        1_000_000,
        12 * 1024 * 1024 * 1024,
        800.0,
        45.0,
    )];
    let cap_plan = det
        .recommend_split_at(&single_over_bytes, t_after)
        .expect("max_shard_bytes should trigger split");
    assert_eq!(cap_plan.source_shard_id, 0);
    assert_eq!(cap_plan.new_shard_id, 1);
    assert!(matches!(
        cap_plan.reason,
        SplitReason::MaxShardBytesExceeded { .. }
    ));

    // 6. Hard capacity trigger for max_shard_spans!
    let single_over_spans = vec![ShardLoadSample::new(
        0,
        12_000_000,
        2 * 1024 * 1024 * 1024,
        800.0,
        45.0,
    )];
    let span_plan = det
        .recommend_split_at(&single_over_spans, t_after)
        .expect("max_shard_spans should trigger split");
    assert!(matches!(
        span_plan.reason,
        SplitReason::MaxShardSpansExceeded { .. }
    ));
}

// ── Test 2A: Live Multi-Shard Concurrent Zero-Downtime Split (Real In-Process TrajectDb) ──────────

#[test]
fn test_live_concurrent_zero_downtime_shard_split_in_process() {
    let dir = unique_temp_dir("live_split_inproc");
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_0"))).expect("open shard 0"));
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_1"))).expect("open shard 1"));
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_2"))).expect("open shard 2"));

    let transport = Arc::new(InProcessTrajectDbTransport::new());
    transport.register_shard(0, Arc::clone(&db0)).unwrap();
    transport.register_shard(1, Arc::clone(&db1)).unwrap();
    transport.register_shard(2, Arc::clone(&db2)).unwrap();

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["inproc://shard-0".into()]);
    ring.add_shard(1, vec!["inproc://shard-1".into()]);

    let kr = KeyRing::new(1, [0xA5u8; 32]);
    let journal_path = dir.join("controller_journal.trbl");
    let cfg = ShardSplitConfig {
        batch_size: 25,
        max_spans_per_sec: 4_000,
        quiescence_timeout: Duration::from_secs(15),
        prune_source: true,
        prune_scores: false,
        prune_retries: 3,
        skew: SkewDetectorConfig::default(),
    };
    let ctrl = Arc::new(
        ShardSplitController::open(ring, Arc::clone(&transport), cfg, &journal_path, Some(kr))
            .expect("open ShardSplitController"),
    );

    let mut all_expected: BTreeSet<(TraceId, SpanId)> = BTreeSet::new();
    let mut preloaded_tids: Vec<TraceId> = Vec::new();
    for tr in 0..90u64 {
        let tid = TraceId::new_random();
        preloaded_tids.push(tid);
        let mut batch = Vec::new();
        for s in 0..3u64 {
            let sid = SpanId::new_random();
            all_expected.insert((tid, sid));
            batch.push(make_span(tid, sid, "preload", tr * 3 + s));
        }
        let n = ctrl.route_ingest(batch).expect("preload ingest");
        assert_eq!(n, 3);
    }
    db0.flush().expect("flush shard 0");
    db1.flush().expect("flush shard 1");
    assert_eq!(
        ctrl.route_scatter_count_spans().expect("preload count"),
        270
    );

    let stop = Arc::new(AtomicBool::new(false));
    let write_errors = Arc::new(AtomicUsize::new(0));
    let read_errors = Arc::new(AtomicUsize::new(0));
    let reads_completed = Arc::new(AtomicUsize::new(0));
    let concurrent_expected: Arc<Mutex<Vec<(TraceId, SpanId)>>> = Arc::new(Mutex::new(Vec::new()));

    let mut writer_handles = Vec::new();
    for w_id in 0..4usize {
        let ctrl_w = Arc::clone(&ctrl);
        let stop_w = Arc::clone(&stop);
        let errs_w = Arc::clone(&write_errors);
        let exp_w = Arc::clone(&concurrent_expected);
        writer_handles.push(thread::spawn(move || {
            let mut local_ids = Vec::new();
            let mut seq = 0u64;
            while !stop_w.load(Ordering::Acquire) || seq < 20 {
                let tid = TraceId::new_random();
                let mut batch = Vec::with_capacity(2);
                for j in 0..2u64 {
                    let sid = SpanId::new_random();
                    local_ids.push((tid, sid));
                    batch.push(make_span(
                        tid,
                        sid,
                        &format!("w{w_id}"),
                        10_000 + (w_id as u64) * 100_000 + seq * 2 + j,
                    ));
                }
                match ctrl_w.route_ingest(batch) {
                    Ok(2) => {}
                    _ => {
                        errs_w.fetch_add(1, Ordering::Relaxed);
                    }
                }
                seq += 1;
                if seq >= 80 && stop_w.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
            exp_w.lock().unwrap().extend(local_ids);
        }));
    }

    let preloaded_tids_arc = Arc::new(preloaded_tids);
    let mut reader_handles = Vec::new();
    for r_id in 0..3usize {
        let ctrl_r = Arc::clone(&ctrl);
        let stop_r = Arc::clone(&stop);
        let errs_r = Arc::clone(&read_errors);
        let ok_r = Arc::clone(&reads_completed);
        let tids_r = Arc::clone(&preloaded_tids_arc);
        reader_handles.push(thread::spawn(move || {
            let mut iter = 0usize;
            let mut prev_count = 0u64;
            while !stop_r.load(Ordering::Acquire) || iter < 15 {
                match ctrl_r.route_scatter_count_spans() {
                    Ok(cnt) => {
                        if cnt < 270 || cnt < prev_count {
                            errs_r.fetch_add(1, Ordering::Relaxed);
                        }
                        prev_count = cnt;
                        ok_r.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        errs_r.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let tid = tids_r[(r_id * 17 + iter) % tids_r.len()];
                match ctrl_r.route_get_trace_spans(&tid.to_hex()) {
                    Ok(spans) if spans.len() == 3 => {
                        ok_r.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        errs_r.fetch_add(1, Ordering::Relaxed);
                    }
                }
                iter += 1;
                thread::sleep(Duration::from_millis(2));
            }
        }));
    }

    thread::sleep(Duration::from_millis(25));
    let report = ctrl
        .execute_split(
            2,
            vec!["inproc://shard-2".into()],
            Some("hot-shard skew exceeded 1.6x".into()),
        )
        .expect("execute live zero-downtime split");

    thread::sleep(Duration::from_millis(30));
    stop.store(true, Ordering::Release);

    for h in writer_handles {
        h.join().expect("writer thread joined");
    }
    for h in reader_handles {
        h.join().expect("reader thread joined");
    }

    assert_eq!(write_errors.load(Ordering::Relaxed), 0);
    assert_eq!(read_errors.load(Ordering::Relaxed), 0);
    assert!(reads_completed.load(Ordering::Relaxed) >= 30);

    assert_eq!(report.phase, RebalancePhase::Committed);
    assert_eq!(report.ring_epoch, 1);
    assert_eq!(report.rebalance_epoch, 1);
    assert!(!ctrl.is_dual_write_active());
    assert_eq!(ctrl.active_ring().shard_count(), 3);
    assert!(report.spans_migrated > 0);
    assert!(report.traces_migrated > 0);
    assert_eq!(report.source_traces_pruned, report.traces_migrated);
    let sd = report.source_digest.as_ref().expect("source digest");
    let td = report.target_digest.as_ref().expect("target digest");
    assert!(sd.matches(td));

    all_expected.extend(concurrent_expected.lock().unwrap().iter().copied());
    let expected_total = all_expected.len() as u64;

    let keys0 = collect_all_span_keys(&db0);
    let keys1 = collect_all_span_keys(&db1);
    let keys2 = collect_all_span_keys(&db2);
    assert!(!keys2.is_empty());

    let raw_sum = (keys0.len() + keys1.len() + keys2.len()) as u64;
    assert_eq!(raw_sum, expected_total);

    let mut actual_set: BTreeSet<(TraceId, SpanId)> = BTreeSet::new();
    let final_ring = ctrl.active_ring();
    for (sid, shard_keys) in [(0u32, &keys0), (1u32, &keys1), (2u32, &keys2)] {
        for &(tid, spid) in shard_keys {
            assert!(actual_set.insert((tid, spid)));
            let owner = final_ring.route(&tid.to_hex()).unwrap().shard_id;
            assert_eq!(owner, sid);
        }
    }
    assert_eq!(actual_set, all_expected);
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), expected_total);

    let metrics = ctrl.prometheus_metrics();
    assert!(metrics.contains("trajectdb_rebalancer_active_shards 3"));
    assert!(metrics.contains("trajectdb_rebalancer_splits_committed_total 1"));

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 2B: Live Multi-Shard Split Over Real HTTP/1.1 Sockets (`HttpShardSplitTransport`) ────────

#[test]
fn test_live_http_shard_split_end_to_end() {
    let dir = unique_temp_dir("live_split_http");
    let db0 = TrajectDb::open(DbConfig::new(dir.join("shard_0"))).expect("open shard 0");
    let db1 = TrajectDb::open(DbConfig::new(dir.join("shard_1"))).expect("open shard 1");
    let db2 = TrajectDb::open(DbConfig::new(dir.join("shard_2"))).expect("open shard 2");

    let h0 = spawn_server(db0, "127.0.0.1:0", 4).expect("spawn http shard 0");
    let h1 = spawn_server(db1, "127.0.0.1:0", 4).expect("spawn http shard 1");
    let h2 = spawn_server(db2, "127.0.0.1:0", 4).expect("spawn http shard 2");

    let ep0 = format!("http://{}", h0.addr);
    let ep1 = format!("http://{}", h1.addr);
    let ep2 = format!("http://{}", h2.addr);

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![ep0.clone()]);
    ring.add_shard(1, vec![ep1.clone()]);

    let transport = Arc::new(HttpShardSplitTransport::new());
    let cfg = ShardSplitConfig {
        batch_size: 20,
        ..ShardSplitConfig::default()
    };
    let ctrl = ShardSplitController::new(ring, transport, cfg, None).expect("http controller");

    let mut sample_tids = Vec::new();
    for tr in 0..45u64 {
        let tid = TraceId::new_random();
        sample_tids.push(tid);
        let spans = vec![
            make_span(tid, SpanId::new_random(), "http", tr * 2),
            make_span(tid, SpanId::new_random(), "http", tr * 2 + 1),
        ];
        ctrl.route_ingest(spans).expect("http ingest");
    }
    assert_eq!(ctrl.route_scatter_count_spans().expect("pre count"), 90);

    let report = ctrl
        .execute_split(2, vec![ep2.clone()], Some("http scale-out".into()))
        .expect("http execute_split");

    assert_eq!(report.phase, RebalancePhase::Committed);
    assert!(report.spans_migrated > 0);
    assert_eq!(report.source_traces_pruned, report.traces_migrated);
    assert!(
        report
            .source_digest
            .as_ref()
            .unwrap()
            .matches(report.target_digest.as_ref().unwrap())
    );
    assert_eq!(ctrl.route_scatter_count_spans().expect("post count"), 90);

    for tid in &sample_tids {
        let spans = ctrl
            .route_get_trace_spans(&tid.to_hex())
            .expect("http trace lookup");
        assert_eq!(spans.len(), 2);
    }

    h0.stop();
    h1.stop();
    h2.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 3: Fault-Injection Abort, Clean Rollback & Subsequent Retry ──────────────────────────────

struct FaultInjectingTransport {
    inner: Arc<InProcessTrajectDbTransport>,
    fail_import_after_batches: AtomicUsize,
    import_calls: AtomicUsize,
    corrupt_target_digest: AtomicBool,
}

impl FaultInjectingTransport {
    fn new(inner: Arc<InProcessTrajectDbTransport>) -> Self {
        Self {
            inner,
            fail_import_after_batches: AtomicUsize::new(usize::MAX),
            import_calls: AtomicUsize::new(0),
            corrupt_target_digest: AtomicBool::new(false),
        }
    }
}

impl ShardSplitTransport for FaultInjectingTransport {
    fn health_check(&self, shard_id: u32, endpoints: &[String]) -> Result<()> {
        self.inner.health_check(shard_id, endpoints)
    }

    fn ingest_spans(&self, shard_id: u32, endpoints: &[String], spans: Vec<Span>) -> Result<usize> {
        self.inner.ingest_spans(shard_id, endpoints, spans)
    }

    fn import_spans_verified(
        &self,
        shard_id: u32,
        endpoints: &[String],
        spans: Vec<Span>,
        expected_batch_blake3: &[u8; 32],
    ) -> Result<usize> {
        let call_idx = self.import_calls.fetch_add(1, Ordering::AcqRel);
        let limit = self.fail_import_after_batches.load(Ordering::Acquire);
        if shard_id == 2 && call_idx >= limit {
            return Err(DbError::Http(
                "injected target shard write fault mid-backfill".into(),
            ));
        }
        self.inner
            .import_spans_verified(shard_id, endpoints, spans, expected_batch_blake3)
    }

    fn export_spans_page(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        offset: usize,
        limit: usize,
    ) -> Result<ExportedSpanBatch> {
        self.inner
            .export_spans_page(shard_id, endpoints, export_id, offset, limit)
    }

    fn release_export_snapshot(&self, shard_id: u32, endpoints: &[String], export_id: &str) {
        self.inner
            .release_export_snapshot(shard_id, endpoints, export_id);
    }

    fn flush_shard(&self, shard_id: u32, endpoints: &[String]) -> Result<()> {
        self.inner.flush_shard(shard_id, endpoints)
    }

    fn prune_traces(
        &self,
        shard_id: u32,
        endpoints: &[String],
        trace_ids: &[String],
        prune_scores: bool,
    ) -> Result<u64> {
        self.inner
            .prune_traces(shard_id, endpoints, trace_ids, prune_scores)
    }

    fn query_sql(&self, shard_id: u32, endpoints: &[String], sql: &str) -> Result<QueryResult> {
        self.inner.query_sql(shard_id, endpoints, sql)
    }

    fn get_trace_spans(
        &self,
        shard_id: u32,
        endpoints: &[String],
        trace_id: &str,
    ) -> Result<Vec<Span>> {
        self.inner.get_trace_spans(shard_id, endpoints, trace_id)
    }

    fn compute_migrating_digest_with_options(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        target_ring: &ConsistentHashRing,
        target_shard_id: u32,
        page_size: usize,
        max_attempts: u32,
        redact_pii: bool,
    ) -> Result<PartitionDigest> {
        let mut d = self.inner.compute_migrating_digest_with_options(
            shard_id,
            endpoints,
            export_id,
            target_ring,
            target_shard_id,
            page_size,
            max_attempts,
            redact_pii,
        )?;
        if shard_id == 2
            && (export_id.contains("-vtgt-") || export_id.contains("-vm-tgt-"))
            && self.corrupt_target_digest.load(Ordering::Acquire)
        {
            d.blake3_digest[0] ^= 0xFF;
            d.blake3_hex = format!("deadbeef{}", &d.blake3_hex[8..]);
        }
        Ok(d)
    }
}

#[test]
fn test_fault_injection_abort_rollback_and_retry() {
    let dir = unique_temp_dir("fault_abort_rollback");
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_0"))).unwrap());
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_1"))).unwrap());
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_2"))).unwrap());

    let inner = Arc::new(InProcessTrajectDbTransport::new());
    inner.register_shard(0, Arc::clone(&db0)).unwrap();
    inner.register_shard(1, Arc::clone(&db1)).unwrap();
    inner.register_shard(2, Arc::clone(&db2)).unwrap();

    let faulty = Arc::new(FaultInjectingTransport::new(Arc::clone(&inner)));

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["inproc://shard-0".into()]);
    ring.add_shard(1, vec!["inproc://shard-1".into()]);

    let cfg = ShardSplitConfig {
        batch_size: 10,
        ..ShardSplitConfig::default()
    };
    let ctrl = ShardSplitController::new(ring, Arc::clone(&faulty), cfg, None).unwrap();

    for tr in 0..60u64 {
        let tid = TraceId::new_random();
        let spans = vec![
            make_span(tid, SpanId::new_random(), "fault", tr * 2),
            make_span(tid, SpanId::new_random(), "fault", tr * 2 + 1),
        ];
        ctrl.route_ingest(spans).unwrap();
    }
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);

    // Fault A: Fail target write mid-backfill (after 1st batch succeeds)
    faulty.fail_import_after_batches.store(1, Ordering::Release);
    let rep_a = ctrl
        .execute_split(2, vec!["inproc://shard-2".into()], Some("fault-a".into()))
        .expect("abort returns clean report");
    assert!(
        matches!(rep_a.phase, RebalancePhase::Aborted(ref r) if r.contains("injected target shard write fault"))
    );
    assert!(!ctrl.is_dual_write_active());
    assert_eq!(ctrl.active_ring().shard_count(), 2);
    assert_eq!(ctrl.ring_epoch(), 0);
    assert_eq!(collect_all_span_keys(&db2).len(), 0);
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);

    // Fault B: Verification digest mismatch -> FAIL CLOSED into Aborted rollback!
    faulty
        .fail_import_after_batches
        .store(usize::MAX, Ordering::Release);
    faulty.corrupt_target_digest.store(true, Ordering::Release);
    let rep_b = ctrl
        .execute_split(2, vec!["inproc://shard-2".into()], Some("fault-b".into()))
        .expect("verify mismatch returns clean Aborted report");
    assert!(
        matches!(rep_b.phase, RebalancePhase::Aborted(ref r) if r.contains("verification mismatch"))
    );
    assert!(!ctrl.is_dual_write_active());
    assert_eq!(ctrl.active_ring().shard_count(), 2);
    assert_eq!(ctrl.ring_epoch(), 0);
    assert_eq!(collect_all_span_keys(&db2).len(), 0);
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);

    // Clear faults -> retry succeeds cleanly!
    faulty.corrupt_target_digest.store(false, Ordering::Release);
    let rep_ok = ctrl
        .execute_split(2, vec!["inproc://shard-2".into()], Some("retry-ok".into()))
        .expect("retry split succeeds");
    assert_eq!(rep_ok.phase, RebalancePhase::Committed);
    assert_eq!(ctrl.active_ring().shard_count(), 3);
    assert_eq!(ctrl.ring_epoch(), 1);
    assert!(rep_ok.spans_migrated > 0);
    assert!(
        rep_ok
            .source_digest
            .as_ref()
            .unwrap()
            .matches(rep_ok.target_digest.as_ref().unwrap())
    );
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);
    assert_eq!(
        collect_all_span_keys(&db0).len()
            + collect_all_span_keys(&db1).len()
            + collect_all_span_keys(&db2).len(),
        120
    );

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 4: Crash Recovery of KMS-Encrypted TRBL01 Journal & Zero-Plaintext Verification ──────────

#[test]
fn test_kms_trbl01_journal_crash_recovery_resume_and_rollback() {
    let dir = unique_temp_dir("kms_journal_recovery");
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_0"))).unwrap());
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_1"))).unwrap());
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_2"))).unwrap());

    let transport = Arc::new(InProcessTrajectDbTransport::new());
    transport.register_shard(0, Arc::clone(&db0)).unwrap();
    transport.register_shard(1, Arc::clone(&db1)).unwrap();
    transport.register_shard(2, Arc::clone(&db2)).unwrap();

    let mut source_ring = ConsistentHashRing::new(128);
    source_ring.add_shard(0, vec!["https://kms-secret-shard-0.prod.internal:4318".into()]);
    source_ring.add_shard(1, vec!["https://kms-secret-shard-1.prod.internal:4318".into()]);

    let mut target_ring = source_ring.clone();
    target_ring.add_shard(2, vec!["https://kms-secret-shard-2.prod.internal:4318".into()]);

    let mut partial_traces_on_target = Vec::new();
    for tr in 0..40u64 {
        let tid = TraceId::new_random();
        let spans = vec![
            make_span(tid, SpanId::new_random(), "crash", tr * 2),
            make_span(tid, SpanId::new_random(), "crash", tr * 2 + 1),
        ];
        let key = span_routing_key(&spans[0]);
        let src_owner = source_ring.route(&key).unwrap().shard_id;
        transport.ingest_spans(src_owner, &[], spans.clone()).unwrap();
        if target_ring.route(&key).unwrap().shard_id == 2 && partial_traces_on_target.len() < 3 {
            transport.ingest_spans(2, &[], spans).unwrap();
            partial_traces_on_target.push(tid.to_hex());
        }
    }
    assert!(!partial_traces_on_target.is_empty());

    let kr = KeyRing::new(1, [0x7Bu8; 32]);
    let journal_path = dir.join("rebalancer_journal.trbl");
    let journal = RebalanceJournal::open(&journal_path, Some(kr.clone()));

    let mut checkpoints = BTreeMap::new();
    checkpoints.insert(
        0,
        MigrationCheckpoint {
            source_shard_id: 0,
            next_offset: 0,
            spans_exported: 0,
            batches_transferred: 0,
            last_batch_blake3_hex: String::new(),
            completed: false,
        },
    );
    checkpoints.insert(
        1,
        MigrationCheckpoint {
            source_shard_id: 1,
            next_offset: 0,
            spans_exported: 0,
            batches_transferred: 0,
            last_batch_blake3_hex: String::new(),
            completed: false,
        },
    );
    let now = now_unix_nanos();
    let in_flight = MigrationRecord {
        migration_id: "rebal-crash-secret-migration-id".into(),
        rebalance_epoch: 5,
        ring_epoch_before: 2,
        ring_epoch_after: None,
        source_shard_ids: vec![0, 1],
        new_shard_id: 2,
        new_endpoints: vec!["https://kms-secret-shard-2.prod.internal:4318".into()],
        source_ring: source_ring.clone(),
        target_ring: target_ring.clone(),
        dual_write_active: true,
        phase: RebalancePhase::Backfilling,
        prune_completed: false,
        checkpoints,
        spans_migrated: (partial_traces_on_target.len() * 2) as u64,
        traces_migrated: partial_traces_on_target.len() as u64,
        source_traces_pruned: 0,
        migrated_traces_by_source: BTreeMap::new(),
        verification_digest_hex: None,
        verification_span_count: 0,
        verification_trace_count: 0,
        reason: Some("secret-tenant-skew-trigger".into()),
        started_ns: now,
        updated_ns: now,
        completed_ns: None,
    };
    let snap = JournalSnapshot {
        rebalance_epoch: 5,
        ring_epoch: 2,
        active_ring: source_ring.clone(),
        records: vec![in_flight],
    };
    journal.save(&snap).expect("save KMS TRBL01 journal");

    let raw = fs::read(&journal_path).expect("read raw journal");
    assert_eq!(&raw[0..6], TRBL_JOURNAL_MAGIC);
    let raw_lossy = String::from_utf8_lossy(&raw);
    for secret in [
        "kms-secret-shard-0.prod.internal",
        "kms-secret-shard-2.prod.internal",
        "rebal-crash-secret-migration-id",
        "secret-tenant-skew-trigger",
    ] {
        assert!(!raw_lossy.contains(secret));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&journal_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert!(RebalanceJournal::open(&journal_path, None).load().is_err());
    assert!(
        RebalanceJournal::open(&journal_path, Some(KeyRing::new(1, [0x11u8; 32])))
            .load()
            .is_err()
    );
    let tamper_path = dir.join("tampered.trbl");
    let mut tampered = raw.clone();
    tampered[24] ^= 0x80;
    fs::write(&tamper_path, &tampered).unwrap();
    assert!(
        RebalanceJournal::open(&tamper_path, Some(kr.clone()))
            .load()
            .is_err()
    );

    let rollback_journal_path = dir.join("rollback_journal.trbl");
    fs::write(&rollback_journal_path, &raw).unwrap();
    let ctrl_rb = ShardSplitController::open(
        ConsistentHashRing::new(128),
        Arc::clone(&transport),
        ShardSplitConfig::default(),
        &rollback_journal_path,
        Some(kr.clone()),
    )
    .expect("recover controller for rollback");
    assert_eq!(ctrl_rb.rebalance_epoch(), 5);
    assert_eq!(ctrl_rb.ring_epoch(), 2);
    assert!(ctrl_rb.in_flight_record().is_some());
    let aborted = ctrl_rb
        .rollback_in_flight("operator aborted after coordinator restart")
        .expect("rollback_in_flight")
        .expect("aborted record");
    assert!(matches!(aborted.phase, RebalancePhase::Aborted(_)));
    assert_eq!(ctrl_rb.active_ring().shard_count(), 2);
    assert_eq!(collect_all_span_keys(&db2).len(), 0);
    assert_eq!(ctrl_rb.route_scatter_count_spans().unwrap(), 80);

    let ctrl_resume = ShardSplitController::open(
        ConsistentHashRing::new(128),
        Arc::clone(&transport),
        ShardSplitConfig {
            batch_size: 16,
            ..ShardSplitConfig::default()
        },
        &journal_path,
        Some(kr.clone()),
    )
    .expect("recover controller for resume");
    let detected = ctrl_resume.in_flight_record().expect("in-flight record");
    assert_eq!(detected.phase, RebalancePhase::Backfilling);
    assert_eq!(detected.migration_id, "rebal-crash-secret-migration-id");

    let resumed_report = ctrl_resume
        .resume_in_flight()
        .expect("resume_in_flight")
        .expect("resumed report");
    assert_eq!(resumed_report.phase, RebalancePhase::Committed);
    assert_eq!(ctrl_resume.ring_epoch(), 3);
    assert_eq!(ctrl_resume.active_ring().shard_count(), 3);
    assert!(ctrl_resume.in_flight_record().is_none());
    assert!(
        resumed_report
            .source_digest
            .as_ref()
            .unwrap()
            .matches(resumed_report.target_digest.as_ref().unwrap())
    );
    assert_eq!(ctrl_resume.route_scatter_count_spans().unwrap(), 80);
    assert_eq!(
        collect_all_span_keys(&db0).len()
            + collect_all_span_keys(&db1).len()
            + collect_all_span_keys(&db2).len(),
        80
    );

    let ctrl_restarted = ShardSplitController::open(
        ConsistentHashRing::new(128),
        Arc::clone(&transport),
        ShardSplitConfig::default(),
        &journal_path,
        Some(kr),
    )
    .expect("reload post-commit controller");
    assert_eq!(ctrl_restarted.active_ring().shard_count(), 3);
    assert_eq!(ctrl_restarted.ring_epoch(), 3);
    assert!(ctrl_restarted.in_flight_record().is_none());

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 5: Helm Templates & Grafana Cluster Ops Dashboard Validation ─────────────────────────────

#[test]
fn test_helm_templates_and_grafana_cluster_ops_dashboard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let chart_dir = root.join("deploy/helm/trajectdb");
    let values_path = chart_dir.join("values.yaml");
    let pdb_path = chart_dir.join("templates/pdb.yaml");
    let hpa_path = chart_dir.join("templates/hpa-readers.yaml");
    let prom_path = chart_dir.join("templates/prometheusrule.yaml");
    let cron_path = chart_dir.join("templates/backup-verify-cronjob.yaml");
    let grafana_path = root.join("deploy/grafana/trajectdb-cluster-ops-dashboard.json");

    let values_yaml = fs::read_to_string(&values_path).expect("read values.yaml");
    for key in [
        "pdb:",
        "readers:",
        "monitoring:",
        "prometheusRule:",
        "backupVerify:",
        "shardSkewRatio: 1.8",
    ] {
        assert!(values_yaml.contains(key));
    }

    let pdb_yaml = fs::read_to_string(&pdb_path).expect("read pdb.yaml");
    assert!(pdb_yaml.contains("kind: PodDisruptionBudget"));
    assert!(pdb_yaml.contains("minAvailable:"));
    assert!(pdb_yaml.contains("maxUnavailable:"));
    assert!(pdb_yaml.contains("-shard-pdb"));
    assert!(pdb_yaml.contains("-coordinator-pdb"));

    let hpa_yaml = fs::read_to_string(&hpa_path).expect("read hpa-readers.yaml");
    assert!(hpa_yaml.contains("apiVersion: autoscaling/v2"));
    assert!(hpa_yaml.contains("kind: HorizontalPodAutoscaler"));
    assert!(hpa_yaml.contains("name: cpu"));
    assert!(hpa_yaml.contains("name: memory"));
    assert!(hpa_yaml.contains("type: Pods"));

    let prom_yaml = fs::read_to_string(&prom_path).expect("read prometheusrule.yaml");
    assert!(prom_yaml.contains("apiVersion: monitoring.coreos.com/v1"));
    assert!(prom_yaml.contains("kind: PrometheusRule"));
    assert!(prom_yaml.contains(".Values.monitoring.prometheusRule.enabled"));
    for required_alert in [
        "TrajectDbRaftQuorumDegraded",
        "TrajectDbComponentNotReady",
        "TrajectDbWalOrFlushErrors",
        "TrajectDbIngestLatched",
        "TrajectDbObjectStoreErrors",
        "TrajectDbBitRotCorruptionDetected",
        "TrajectDbShardSkewHigh",
        "TrajectDbColumnCacheHitRatioLow",
        "TrajectDbQueryGovernorRejections",
        "TrajectDbShardEndpointsEjected",
        "TrajectDbRebalancerSplitsAborted",
        "TrajectDbBackupVerifyJobFailed",
    ] {
        assert!(prom_yaml.contains(required_alert));
    }
    // the coordinator bumps the splits-aborted counter only when a manual
    // `POST /api/v1/cluster/rebalance` fails before cutover or an operator aborts it. The
    // alert text must say so, not describe a library-driven split or a rebalancer journal
    // that the server never writes.
    let aborted_rule = {
        let start = prom_yaml
            .find("- alert: TrajectDbRebalancerSplitsAborted")
            .expect("TrajectDbRebalancerSplitsAborted rule");
        let rest = &prom_yaml[start + 1..];
        let end = ["- alert:", "- name:"]
            .into_iter()
            .filter_map(|marker| rest.find(marker))
            .min()
            .unwrap_or(rest.len());
        &rest[..end]
    };
    let aborted_rule_lower = aborted_rule.to_ascii_lowercase();
    for stale in ["library-driven", "journal", "autonomous"] {
        assert!(
            !aborted_rule_lower.contains(stale),
            "TrajectDbRebalancerSplitsAborted must not mention '{stale}': {aborted_rule}"
        );
    }
    assert!(
        aborted_rule.contains("POST /api/v1/cluster/rebalance"),
        "TrajectDbRebalancerSplitsAborted must name the manual rebalance endpoint: {aborted_rule}"
    );

    let cron_yaml = fs::read_to_string(&cron_path).expect("read backup-verify-cronjob.yaml");
    assert!(cron_yaml.contains("apiVersion: batch/v1"));
    assert!(cron_yaml.contains("kind: CronJob"));
    assert!(cron_yaml.contains("trajectdb backup"));
    assert!(cron_yaml.contains("trajectdb verify-backup"));

    let grafana_raw = fs::read_to_string(&grafana_path).expect("read cluster-ops dashboard json");
    let grafana_val = json::parse(&grafana_raw).expect("valid Grafana dashboard JSON");
    assert_eq!(
        grafana_val.get("uid").and_then(|v| v.as_str()),
        Some("trajectdb-cluster-ops-v111")
    );
    assert!(
        !grafana_raw.to_ascii_lowercase().contains("autonomous"),
        "cluster-ops dashboard must not advertise an autonomous rebalancer"
    );
    let panels = grafana_val
        .get("panels")
        .and_then(|v| v.as_array())
        .expect("Grafana dashboard must have panels array");
    assert!(panels.len() >= 15);
    let mut panel_ids = BTreeSet::new();
    let mut data_panels = 0usize;
    for p in panels {
        let id = p.get("id").and_then(|v| v.as_u64()).expect("panel id");
        assert!(panel_ids.insert(id));
        if p.get("type").and_then(|v| v.as_str()) != Some("row") {
            data_panels += 1;
            let targets = p.get("targets").and_then(|v| v.as_array()).expect("targets");
            assert!(!targets.is_empty());
        }
    }
    assert!(data_panels >= 12);
    let lower = grafana_raw.to_ascii_lowercase();
    for kw in [
        "slo summary",
        "ingest",
        "cold",
        "warm",
        "p50",
        "p95",
        "multi-raft",
        "skew",
        "rebalance",
        "nvme",
        "compression",
        "gdpr",
        "kms",
    ] {
        assert!(lower.contains(kw));
    }

    if Command::new("helm").arg("version").output().is_ok_and(|o| o.status.success()) {
        let lint = Command::new("helm")
            .args([
                "lint",
                chart_dir.to_str().unwrap(),
                "--strict",
                "--set",
                "monitoring.prometheusRule.enabled=true",
            ])
            .output()
            .expect("run helm lint");
        assert!(
            lint.status.success(),
            "helm lint --strict failed:\n{}\n{}",
            String::from_utf8_lossy(&lint.stdout),
            String::from_utf8_lossy(&lint.stderr)
        );

        let tmpl = Command::new("helm")
            .args([
                "template",
                "trajectdb",
                chart_dir.to_str().unwrap(),
                "--set",
                "monitoring.prometheusRule.enabled=true",
                "--set",
                "pdb.shards.maxUnavailable=1",
                "--set",
                "readers.hpa.enabled=true",
                "--set",
                "backupVerify.enabled=true",
                "--set",
                "backupVerify.sharedBackupClaimName=trajectdb-pitr-rwx",
            ])
            .output()
            .expect("run helm template");
        assert!(
            tmpl.status.success(),
            "helm template failed:\n{}",
            String::from_utf8_lossy(&tmpl.stderr)
        );
        let rendered = String::from_utf8_lossy(&tmpl.stdout);
        for expected in [
            "kind: PodDisruptionBudget",
            "maxUnavailable: 1",
            "kind: HorizontalPodAutoscaler",
            "trajectdb-readers-hpa",
            "kind: PrometheusRule",
            "TrajectDbRaftQuorumDegraded",
            "kind: CronJob",
            "trajectdb-backup-verify",
            "claimName: \"trajectdb-pitr-rwx\"",
        ] {
            assert!(rendered.contains(expected));
        }
    } else {
        crate::require::require_or_skip(
            crate::require::Capability::Helm,
            "helm is not on PATH, so helm lint and helm template did not run",
        );
    }
}
