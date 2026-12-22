//! Red-Team Fixer Swarm 2 Adversarial Regression Suite (TrajectDB v1.11.0 Tracks 2 & 4).
//!
//! Permanently guards ALL 14 verified Red Team 2 findings (`7 P0 + 7 P1`):
//! - `[RT2-P0-1]` `ShardSplitConfig::default()` has `prune_scores: false`, `ShardSplitController`
//!   fails closed on `prune_scores: true`, and EvalScores survive online shard splits intact.
//! - `[RT2-P0-2]` Live Coordinator shuffle wires `.with_spill_key_ring(...)`, honors
//!   `coordinator_memory_limit_bytes`, avoids double `.spill/.spill`, and enforces `0700` on
//!   fallback temp spill directories.
//! - `[RT2-P0-3]` `cmp_json_total` / `cmp_json_spill` satisfy mathematical strict weak ordering
//!   (no 53-bit `i64 as f64` rounding cycles, no `to_canonical_string` `-Inf -> "null"` cycles,
//!   no `slice::sort_by` panics) AND skewed `ExternalSpillGroupBy` `COUNT(DISTINCT)` never
//!   overcounts mixed `Int`/`Float` values across spill runs.
//! - `[RT2-P0-4]` `ShardSplitController` rejects overlapping canonicalized `new_endpoints`
//!   (self-pruning), rejects new splits while an in-flight/unpruned record exists, persists
//!   `Preparing` & `Committed` journal snapshots BEFORE in-memory mutation, and deduplicates /
//!   excludes unpruned source shard traces in `route_scatter_count_spans` & `route_scatter_query`.
//! - `[RT2-P0-5]` `HttpShardSplitTransport` rejects path traversal, CRLF/header injection,
//!   schemeless endpoints, plaintext `http://` when TLS is configured, fixes bracketed IPv6 port
//!   parsing, and bounds response header lines (`16 KiB`), header count (`128`), and body size
//!   (`64 MiB` incremental reads, never upfront `resize`).
//! - `[RT2-P0-6]` `BroadcastJoinExecutor` & `ShuffleShardServer` reject invalid `(join_kind,
//!   broadcast_side)` pairs and empty `key_pairs` (HTTP 400 over TCP), unify/remap differing
//!   per-shard schemas by column name, and enforce cumulative `max_rows` & `max_fanin_bytes`.
//! - `[RT2-P0-7]` Helm `backupVerify.enabled: false` by default, requires `sharedBackupClaimName`
//!   when enabled, mounts the shared PVC at `/scratch` on BOTH `shards.yaml` and
//!   `backup-verify-cronjob.yaml`, removes unused `kms` mount, and opens shard NetPol port `4318`
//!   for `backup-verify` pods.
//! - `[RT2-P1-1]` Skewed `CountDistinct` accumulators chunk cleanly below `MAX_SPILL_FRAME_BYTES / 2`
//!   and `neumaier_add` short-circuits non-finite `±Inf` so `SUM`/`AVG` never turn `±Inf` into `NaN`.
//! - `[RT2-P1-2]` `BroadcastJoinExecutor::from_rows_bounded` respects caller caps, Grace shuffle
//!   join unions schemas across all shards (never dropping later-shard columns), streams TCP IPC
//!   with cumulative bounds and `memory_limit_bytes` enforcement, and creates `0700` fallback
//!   spill dirs when `spill_dir` is `None`.
//! - `[RT2-P1-3]` `ShuffleShardServer` bounds concurrency (`503` on saturation), bounds headers
//!   (`431`) and incremental body reads, supports optional Bearer auth (`401`), and `tcp_post_raw`
//!   rejects CRLF injection, bounds response headers, and decodes `Transfer-Encoding: chunked`.
//! - `[RT2-P1-4]` Heavy delta catch-up & initial verification run OUTSIDE `route_epoch.write()`,
//!   `HttpShardSplitTransport` fails over on HTTP 5xx for idempotent reads, `release_export_snapshot`
//!   releases remote snapshots cleanly, and Coordinator `/api/v1/cluster/rebalance` engages skew
//!   cooldown via `record_shard_split_completed`.
//! - `[RT2-P1-5]` Helm `pdb.yaml` preserves integer `0` (`maxUnavailable: 0` / `minAvailable: 0`),
//!   rejects setting both simultaneously, and emits zero duplicate PDB manifests.
//! - `[RT2-P1-6]` Helm `prometheusrule.yaml` references strictly real emitted `trajectdb_*`
//!   metrics (zero dead names) and guards `TrajectDbColumnCacheHitRatioLow` with `> 0` instead of
//!   `clamp_min(..., 1)`.
//! - `[RT2-P1-7]` Helm `readers.hpa.enabled: false` and `customQpsMetric.enabled: false` by
//!   default so default installs never reference non-existent reader Deployments or custom metrics.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::rebalancer::{
    ExportedSpanBatch, HttpShardSplitTransport, InProcessTrajectDbTransport, PartitionDigest,
    RebalanceJournal, RebalancePhase, ShardLoadSample, ShardSplitConfig, ShardSplitController,
    ShardSplitTransport, SkewDetectorConfig,
};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::cluster::shuffle::{
    encode_rows_to_arrow_ipc, execute_repartitioned_grace_shuffle_join, BroadcastJoinExecutor,
    BroadcastSide, DistributedAggSpec, DistributedJoinExecutor, DistributedJoinPlannerConfig,
    DistributedJoinStrategy, DistributedSpillAggregator, DistributedSpillAggregatorConfig,
    ShuffleJoinKind, ShuffleShardServer, ShuffleShardTable,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::tls::TlsClientConfig;
use trajectdb::error::{DbError, Result};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::QueryResult;
use trajectdb::query::spill::{
    cmp_json_spill, cmp_json_total, AggInput, CanonicalValue, ExternalMergeSort,
    ExternalSpillGroupBy, SortSpec, SpillGroupAcc, SpillSortSpec,
};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "tdb_rt2_fix_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    TempDirGuard(dir)
}

fn make_span(tid: TraceId, sid: SpanId, name: &str, idx: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: format!("user_{}", idx % 5),
        conversation_id: format!("conv_{}", idx % 7),
        agent_name: "RedTeamAgent".into(),
        name: format!("{name}_{idx}"),
        kind: SpanKind::Llm,
        model: "claude-4-sonnet".into(),
        start_ns: 1_736_000_000_000_000_000 + idx * 1_000_000,
        end_ns: 1_736_000_000_000_000_000 + idx * 1_000_000 + 5_000_000,
        status: SpanStatus::Ok,
        input_tokens: 100 + idx,
        output_tokens: 50 + idx,
        cost_usd: 0.001,
        output_text: format!("secret_payload_{name}_{idx}"),
        ..Span::default()
    }
}

fn raw_http_request(addr: &str, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect raw http");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let txt = String::from_utf8_lossy(&buf).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, txt)
}

// ============================================================================
// [RT2-P0-1] ShardSplitConfig default prune_scores=false & fail-closed rejection
// ============================================================================

#[test]
fn test_rt2_p0_1_shard_split_preserves_eval_scores_and_rejects_prune_scores_true() {
    assert!(
        !ShardSplitConfig::default().prune_scores,
        "ShardSplitConfig::default().prune_scores MUST be false"
    );

    let tmp = make_temp_dir("p0_1");
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s0"))).unwrap());
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s1"))).unwrap());
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s2"))).unwrap());

    let transport = Arc::new(InProcessTrajectDbTransport::new());
    transport.register_shard(0, Arc::clone(&db0)).unwrap();
    transport.register_shard(1, Arc::clone(&db1)).unwrap();
    transport.register_shard(2, Arc::clone(&db2)).unwrap();

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["inproc://shard-0".into()]);
    ring.add_shard(1, vec!["inproc://shard-1".into()]);

    // Must fail closed when `prune_scores: true` is passed!
    let bad_cfg = ShardSplitConfig {
        prune_scores: true,
        ..ShardSplitConfig::default()
    };
    let bad_res = ShardSplitController::new(ring.clone(), Arc::clone(&transport), bad_cfg, None);
    assert!(
        matches!(bad_res, Err(DbError::InvalidArgument(_))),
        "ShardSplitController must reject prune_scores=true with InvalidArgument"
    );

    // Safe default (`prune_scores: false`) migrates spans cleanly while preserving ALL EvalScores!
    let ctrl = ShardSplitController::new(
        ring.clone(),
        Arc::clone(&transport),
        ShardSplitConfig::default(),
        None,
    )
    .unwrap();

    let mut score_total = 0usize;
    for i in 0..40u64 {
        let tid = TraceId::new_random();
        let sp = make_span(tid, SpanId::new_random(), "scored", i);
        ctrl.route_ingest(vec![sp]).unwrap();
        let owner = ring.route(&tid.to_hex()).unwrap().shard_id;
        let owner_db = if owner == 0 { &db0 } else { &db1 };
        let score = EvalScore {
            score_id: format!("sc_{i}"),
            trace_id: tid,
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(0.95),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: "exact".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now_unix_nanos(),
            version_ns: now_unix_nanos(),
        };
        owner_db.put_score(score).unwrap();
        score_total += 1;
    }

    let rep = ctrl
        .execute_split(2, vec!["inproc://shard-2".into()], Some("p0-1".into()))
        .unwrap();
    assert_eq!(rep.phase, RebalancePhase::Committed);
    assert!(rep.spans_migrated > 0);
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 40);

    // Every EvalScore must still exist across the cluster (0 lost scores!).
    let mut surviving_scores = 0u64;
    for db in [&db0, &db1, &db2] {
        let qr = db.query("SELECT COUNT(*) FROM scores").unwrap();
        surviving_scores += qr.rows[0][0].as_u64().unwrap_or(0);
    }
    assert_eq!(
        surviving_scores, score_total as u64,
        "EvalScores must NEVER be pruned/lost during shard split"
    );
}

// ============================================================================
// [RT2-P0-2] Live Coordinator shuffle KMS spill key ring, memory limit, no double `.spill`, 0700
// ============================================================================

#[test]
fn test_rt2_p0_2_coordinator_live_shuffle_kms_spill_budget_no_double_spill_and_0700() {
    let tmp = make_temp_dir("p0_2");
    let db0 = TrajectDb::open(DbConfig::new(tmp.0.join("shard0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(tmp.0.join("shard1"))).unwrap();

    for i in 0..30u64 {
        let tid = TraceId::new_random();
        let sp = make_span(tid, SpanId::new_random(), "coord_spill", i);
        if i % 2 == 0 {
            db0.ingest_spans(vec![sp]).unwrap();
        } else {
            db1.ingest_spans(vec![sp]).unwrap();
        }
    }

    let h0 = spawn_server(db0, "127.0.0.1:0", 2).unwrap();
    let h1 = spawn_server(db1, "127.0.0.1:0", 2).unwrap();

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);

    let state_dir = tmp.0.join("coord_state");
    let kr = KeyRing::new(1, [0xABu8; 32]);
    let cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_state_dir(&state_dir)
        .with_coordinator_memory_limit_bytes(32 * 1024)
        .with_spill_key_ring(kr);

    let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();

    // 1. No double `.spill` in `distributed_join_planner_config()` or `new_spill_aggregator()`!
    let planner_cfg = coord.distributed_join_planner_config();
    assert_eq!(planner_cfg.spill_dir.as_deref(), Some(state_dir.as_path()));
    assert_eq!(planner_cfg.memory_limit_bytes, 32 * 1024);
    assert!(planner_cfg.spill_key_ring.is_some());

    let agg = coord
        .new_spill_aggregator(
            vec![0],
            vec!["k".into()],
            vec![DistributedAggSpec::count_star("cnt")],
            vec![],
            None,
            0,
        )
        .unwrap();
    let agg_path = agg.spill_dir_path().to_string_lossy().to_string();
    assert!(
        !agg_path.contains(".spill/.spill") && !agg_path.contains(".spill\\.spill"),
        "spill_dir must NOT double-append .spill, got {agg_path}"
    );
    drop(agg);

    // 2. Live cross-shard entity shuffle query (`FROM users`) executes through Coordinator HTTP!
    let query_body = r#"{"query":"SELECT user_id, span_count FROM users ORDER BY user_id"}"#;
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{query_body}",
        coord.addr,
        query_body.len()
    );
    let (status, raw_resp) = raw_http_request(&coord.addr, &req);
    assert_eq!(status, 200, "live coordinator shuffle failed: {raw_resp}");
    assert!(
        !state_dir.join(".spill").join(".spill").exists(),
        "live coordinator shuffle must NEVER create double .spill/.spill directory"
    );

    // 3. Coordinator without `state_dir` creates private `0700` fallback temp spill directory!
    let coord_no_dir = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_coordinator_memory_limit_bytes(64 * 1024),
    )
    .unwrap();
    let fallback_dir = coord_no_dir
        .distributed_join_planner_config()
        .spill_dir
        .expect("fallback spill dir");
    assert!(fallback_dir.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&fallback_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "fallback temp spill dir must be 0700");
    }

    coord_no_dir.stop();
    coord.stop();
    h0.stop();
    h1.stop();
}

// ============================================================================
// [RT2-P0-3] Strict weak ordering (no sort panic) & exact mixed Int/Float COUNT(DISTINCT)
// ============================================================================

#[test]
fn test_rt2_p0_3_strict_weak_order_no_sort_panic_and_exact_mixed_int_float_count_distinct() {
    let mut obj1 = BTreeMap::new();
    obj1.insert("a".into(), JsonValue::Int(1));
    let mut obj2 = BTreeMap::new();
    obj2.insert("a".into(), JsonValue::Float(1.5));

    let universe: Vec<JsonValue> = vec![
        JsonValue::Null,
        JsonValue::Bool(false),
        JsonValue::Bool(true),
        JsonValue::Float(f64::NEG_INFINITY),
        JsonValue::Int(i64::MIN),
        JsonValue::Float(-9_223_372_036_854_775_808.0), // -2^63 exact
        JsonValue::Float(-5.5),
        JsonValue::Int(-5),
        JsonValue::Float(-0.0),
        JsonValue::Int(0),
        JsonValue::Float(0.0),
        JsonValue::Int(1),
        JsonValue::Float(1.0),
        JsonValue::Float(1.5),
        JsonValue::Int((1i64 << 53) - 1),
        JsonValue::Int(1i64 << 53),
        JsonValue::Float((1i64 << 53) as f64),
        JsonValue::Int((1i64 << 53) + 1), // MUST sort strictly > Float(2^53)!
        JsonValue::Int((1i64 << 53) + 2),
        JsonValue::Int(i64::MAX),
        JsonValue::Float(9_223_372_036_854_775_808.0), // 2^63 exact > i64::MAX
        JsonValue::Float(f64::INFINITY),
        JsonValue::Float(f64::NAN),
        JsonValue::String("".into()),
        JsonValue::String("a".into()),
        JsonValue::String("null".into()),
        JsonValue::Array(vec![JsonValue::Int(1)]),
        JsonValue::Array(vec![JsonValue::Float(1.5)]),
        JsonValue::Object(obj1),
        JsonValue::Object(obj2),
    ];

    // Exact precision checks (no lossy `i64 as f64` rounding!)
    assert_eq!(
        cmp_json_total(
            &JsonValue::Int((1i64 << 53) + 1),
            &JsonValue::Float((1i64 << 53) as f64)
        ),
        Ordering::Greater
    );
    assert_eq!(
        cmp_json_total(&JsonValue::Int(i64::MAX), &JsonValue::Float(9_223_372_036_854_775_808.0)),
        Ordering::Less
    );
    assert_eq!(
        cmp_json_total(&JsonValue::Float(f64::NEG_INFINITY), &JsonValue::String("a".into())),
        Ordering::Less
    );

    // Exhaustive strict-weak-order check across ALL (a, b, c) triples for cmp_json_total & cmp_json_spill!
    let specs = [
        SpillSortSpec { desc: false, nulls_first: true },
        SpillSortSpec { desc: false, nulls_first: false },
        SpillSortSpec { desc: true, nulls_first: true },
        SpillSortSpec { desc: true, nulls_first: false },
    ];
    for a in &universe {
        assert_eq!(cmp_json_total(a, a), Ordering::Equal);
        for b in &universe {
            let ab = cmp_json_total(a, b);
            let ba = cmp_json_total(b, a);
            assert_eq!(ab, ba.reverse(), "antisymmetry failed for {a:?} vs {b:?}");
            for c in &universe {
                let bc = cmp_json_total(b, c);
                let ac = cmp_json_total(a, c);
                if ab == Ordering::Less && bc == Ordering::Less {
                    assert_eq!(ac, Ordering::Less, "transitivity(<) failed: {a:?}, {b:?}, {c:?}");
                }
                if ab == Ordering::Equal && bc == Ordering::Equal {
                    assert_eq!(ac, Ordering::Equal, "transitivity(==) failed: {a:?}, {b:?}, {c:?}");
                }
            }
        }
    }
    for spec in specs {
        let mut items: Vec<JsonValue> = universe.iter().cycle().take(universe.len() * 12).cloned().collect();
        // Rust's sort_by panics if strict weak ordering is violated!
        items.sort_by(|a, b| cmp_json_spill(a, b, spec));
        for w in items.windows(2) {
            assert_ne!(
                cmp_json_spill(&w[0], &w[1], spec),
                Ordering::Greater,
                "sorted output violated order for {spec:?}"
            );
        }
    }

    // ExternalMergeSort multi-run spill with adversarial mixed values (no panic!)
    let tmp = make_temp_dir("p0_3");
    let mut sorter = ExternalMergeSort::new(&tmp.0, vec![SortSpec::asc(0)], 16 * 1024);
    for idx in 0..4_000usize {
        let v = universe[(idx * 7 + 3) % universe.len()].clone();
        sorter.push(vec![v]).unwrap();
    }
    let (sorted_rows, st) = sorter.finish().unwrap();
    assert!(st.spilled_runs > 0);
    assert_eq!(sorted_rows.len(), 4_000);

    // Skewed ExternalSpillGroupBy COUNT(DISTINCT) with mixed Int(k) & Float(k as f64) across runs!
    // Must NEVER interleave or overcount when ExternalMergeSort distinct fallback engages!
    let mut gb = ExternalSpillGroupBy::with_partitions(&tmp.0, 16 * 1024, 4);
    let mut truth: HashSet<CanonicalValue> = HashSet::new();
    for round in 0..8i64 {
        for k in 0..600i64 {
            let vi = JsonValue::Int(k);
            let vf = JsonValue::Float(k as f64);
            truth.insert(CanonicalValue::from_json(&vi));
            truth.insert(CanonicalValue::from_json(&vf));
            // Alternate Int & Float in different orders across rounds so spill runs contain both!
            let (first, second) = if round % 2 == 0 { (vi, vf) } else { (vf, vi) };
            gb.push(
                vec![JsonValue::String("hot_group".into())],
                vec![AggInput::CountDistinct(first)],
            )
            .unwrap();
            gb.push(
                vec![JsonValue::String("hot_group".into())],
                vec![AggInput::CountDistinct(second)],
            )
            .unwrap();
        }
    }
    let (groups, gb_stats) = gb.finish().unwrap();
    assert!(gb_stats.spilled_runs > 0);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].1[0],
        JsonValue::Int(truth.len() as i64),
        "skewed COUNT(DISTINCT) overcounted mixed Int/Float values!"
    );
}

// ============================================================================
// [RT2-P0-4] Overlap self-pruning, in-flight guard, atomic journal & unpruned dedup
// ============================================================================

struct PruneFaultTransport {
    inner: Arc<InProcessTrajectDbTransport>,
    fail_prune: AtomicBool,
}

impl ShardSplitTransport for PruneFaultTransport {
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
        if self.fail_prune.load(AtomicOrdering::Acquire) {
            return Err(DbError::Http("injected post-cutover source prune failure".into()));
        }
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
}

#[test]
fn test_rt2_p0_4_shard_split_overlap_inflight_atomic_journal_and_unpruned_dedup() {
    let tmp = make_temp_dir("p0_4");
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s0"))).unwrap());
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s1"))).unwrap());
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s2"))).unwrap());
    let db3 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s3"))).unwrap());

    let inner = Arc::new(InProcessTrajectDbTransport::new());
    inner.register_shard(0, Arc::clone(&db0)).unwrap();
    inner.register_shard(1, Arc::clone(&db1)).unwrap();
    inner.register_shard(2, Arc::clone(&db2)).unwrap();
    inner.register_shard(3, Arc::clone(&db3)).unwrap();

    let transport = Arc::new(PruneFaultTransport {
        inner: Arc::clone(&inner),
        fail_prune: AtomicBool::new(false),
    });

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["http://127.0.0.1:4318".into()]);
    ring.add_shard(1, vec!["http://127.0.0.1:4319".into()]);

    // 1. Journal persistence failure during Preparing must NOT enable dual_write or mutate epoch!
    let blocker_file = tmp.0.join("not_a_dir");
    fs::write(&blocker_file, b"x").unwrap();
    let bad_journal_path = blocker_file.join("journal.trbl");
    let ctrl_bad_j = ShardSplitController::open(
        ring.clone(),
        Arc::clone(&transport),
        ShardSplitConfig::default(),
        &bad_journal_path,
        None,
    )
    .unwrap();
    let prep_err = ctrl_bad_j.execute_split(2, vec!["http://127.0.0.1:4320".into()], None);
    assert!(prep_err.is_err(), "unwritable journal must fail Preparing");
    assert!(!ctrl_bad_j.is_dual_write_active(), "dual_write must NOT be left active on journal error");
    assert_eq!(ctrl_bad_j.rebalance_epoch(), 0, "rebalance_epoch must NOT bump on journal error");
    assert!(ctrl_bad_j.in_flight_record().is_none());

    // 2. Canonicalized overlapping endpoint rejection (prevents self-pruning!)
    let journal_path = tmp.0.join("split.trbl");
    let ctrl = ShardSplitController::open(
        ring.clone(),
        Arc::clone(&transport),
        ShardSplitConfig {
            prune_retries: 1,
            ..ShardSplitConfig::default()
        },
        &journal_path,
        None,
    )
    .unwrap();

    let overlap_err = ctrl.execute_split(2, vec!["HTTP://127.0.0.1:4318/".into()], None);
    assert!(
        matches!(overlap_err, Err(DbError::InvalidArgument(_))),
        "canonicalized overlapping endpoint must be rejected: {overlap_err:?}"
    );

    // Populate 60 traces (120 spans) across shards 0 & 1.
    for i in 0..60u64 {
        let tid = TraceId::new_random();
        let batch = vec![
            make_span(tid, SpanId::new_random(), "dedup", i * 2),
            make_span(tid, SpanId::new_random(), "dedup", i * 2 + 1),
        ];
        ctrl.route_ingest(batch).unwrap();
    }
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);

    // 3. Post-cutover source prune failure:
    //    - Ring commits durably with `prune_completed = false`
    //    - `in_flight_record()` blocks any new `execute_split`
    //    - `route_scatter_count_spans()` and `route_scatter_query()` DO NOT double-count!
    transport.fail_prune.store(true, AtomicOrdering::Release);
    let prune_err = ctrl.execute_split(2, vec!["http://127.0.0.1:4320".into()], None);
    assert!(prune_err.is_err(), "injected source prune failure must surface error");
    assert_eq!(ctrl.active_ring().shard_count(), 3);
    assert_eq!(ctrl.ring_epoch(), 1);
    let inflight = ctrl.in_flight_record().expect("unpruned committed split must remain in_flight");
    assert_eq!(inflight.phase, RebalancePhase::Committed);
    assert!(!inflight.prune_completed);

    // Verify journal persisted `Committed` + `prune_completed = false` + 3-shard ring!
    let snap = RebalanceJournal::open(&journal_path, None)
        .load()
        .unwrap()
        .expect("saved journal");
    assert_eq!(snap.active_ring.shard_count(), 3);
    assert_eq!(snap.ring_epoch, 1);
    assert!(!snap.records.last().unwrap().prune_completed);

    // New split MUST be blocked while unpruned split is in flight!
    let blocked = ctrl.execute_split(3, vec!["http://127.0.0.1:4321".into()], None);
    assert!(
        matches!(blocked, Err(DbError::InvalidArgument(_))),
        "new execute_split must be blocked while in_flight_record exists: {blocked:?}"
    );

    // Scatter count and scatter SQL query MUST deduplicate/exclude unpruned source traces!
    assert_eq!(
        ctrl.route_scatter_count_spans().unwrap(),
        120,
        "route_scatter_count_spans must NOT double-count unpruned source traces"
    );
    let scatter_rows: usize = ctrl
        .route_scatter_query("SELECT trace_id, name FROM spans")
        .unwrap()
        .into_iter()
        .map(|(_, qr)| qr.rows.len())
        .sum();
    assert_eq!(
        scatter_rows, 120,
        "route_scatter_query must NOT return duplicate rows from unpruned source shards"
    );

    // Clear prune fault -> `resume_in_flight()` finishes prune and unblocks future splits!
    transport.fail_prune.store(false, AtomicOrdering::Release);
    let resumed = ctrl.resume_in_flight().unwrap().expect("resumed prune report");
    assert_eq!(resumed.phase, RebalancePhase::Committed);
    assert!(resumed.record.prune_completed);
    assert!(ctrl.in_flight_record().is_none());
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);

    // Now a subsequent split to shard 3 succeeds!
    let split3 = ctrl
        .execute_split(3, vec!["http://127.0.0.1:4321".into()], None)
        .unwrap();
    assert_eq!(split3.phase, RebalancePhase::Committed);
    assert_eq!(ctrl.active_ring().shard_count(), 4);
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 120);
}

// ============================================================================
// [RT2-P0-5] HttpShardSplitTransport smuggling, TLS enforcement, IPv6 & bounded reads
// ============================================================================

fn spawn_one_shot_tcp_server(response: Vec<u8>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let h = thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut req_buf = [0u8; 4096];
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = stream.read(&mut req_buf);
            let _ = stream.write_all(&response);
            let _ = stream.flush();
        }
    });
    (addr, h)
}

#[test]
fn test_rt2_p0_5_http_shard_split_transport_smuggling_tls_ipv6_and_bounded_response() {
    let http = HttpShardSplitTransport::new().with_timeouts(
        Duration::from_secs(2),
        Duration::from_secs(2),
    );
    let dummy_ep = vec!["http://127.0.0.1:1".to_string()];

    // 1. Path traversal / CRLF / query smuggling rejected in `trace_id` & `export_id`!
    for bad_id in [
        "../admin/flush",
        "abc/def",
        "abc?foo=1",
        "abc#frag",
        "abc\r\nX-Injected: 1",
        "abc def",
        "",
    ] {
        assert!(
            matches!(
                http.get_trace_spans(0, &dummy_ep, bad_id),
                Err(DbError::InvalidArgument(_))
            ),
            "trace_id '{bad_id}' must be rejected"
        );
        assert!(
            matches!(
                http.export_spans_page(0, &dummy_ep, bad_id, 0, 10),
                Err(DbError::InvalidArgument(_))
            ),
            "export_id '{bad_id}' must be rejected"
        );
    }

    // 2. CRLF in `api_key` rejected!
    let bad_key_http = HttpShardSplitTransport::new().with_api_key("good\r\nX-Smuggled: evil");
    assert!(matches!(
        bad_key_http.get_trace_spans(0, &dummy_ep, "abcdef1234567890"),
        Err(DbError::InvalidArgument(_))
    ));

    // 3. Schemeless endpoint & malformed IPv6 rejected; plaintext `http://` rejected when TLS configured!
    for bad_ep in [
        "127.0.0.1:4318",
        "http://127.0.0.1:4318/extra/path",
        "http://user@127.0.0.1:4318",
        "http://127.0.0.1:4318\r\nHost: evil",
        "http://[::1",
        "http://::1:4318",
    ] {
        assert!(
            matches!(
                http.health_check(0, &[bad_ep.to_string()]),
                Err(DbError::InvalidArgument(_))
            ),
            "endpoint '{bad_ep}' must be rejected"
        );
    }

    let ca = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let tls_cfg = TlsClientConfig::from_pem_bytes(ca.cert.pem().as_bytes(), None).unwrap();
    let tls_http = HttpShardSplitTransport::new().with_tls(tls_cfg);
    assert!(
        matches!(
            tls_http.health_check(0, &["http://127.0.0.1:4318".to_string()]),
            Err(DbError::InvalidArgument(_))
        ),
        "plaintext http:// must be rejected when TLS is configured"
    );

    // 4. Oversized header line (> 16 KiB) rejected!
    let huge_hdr = format!("HTTP/1.1 200 OK\r\nX-Big: {}\r\n\r\n", "A".repeat(20 * 1024));
    let (addr1, h1) = spawn_one_shot_tcp_server(huge_hdr.into_bytes());
    let err1 = http.health_check(0, &[format!("http://{addr1}")]);
    let _ = h1.join();
    assert!(err1.is_err(), "header line > 16 KiB must be rejected");

    // 5. Too many headers (> 128) rejected!
    let mut many_hdrs = String::from("HTTP/1.1 200 OK\r\n");
    for i in 0..140 {
        many_hdrs.push_str(&format!("X-H-{i}: v\r\n"));
    }
    many_hdrs.push_str("\r\n");
    let (addr2, h2) = spawn_one_shot_tcp_server(many_hdrs.into_bytes());
    let err2 = http.health_check(0, &[format!("http://{addr2}")]);
    let _ = h2.join();
    assert!(err2.is_err(), "> 128 response headers must be rejected");

    // 6. Content-Length > 64 MiB rejected immediately without allocating 100 MiB!
    let huge_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\n\r\nshort".to_vec();
    let (addr3, h3) = spawn_one_shot_tcp_server(huge_cl);
    let err3 = http.health_check(0, &[format!("http://{addr3}")]);
    let _ = h3.join();
    assert!(err3.is_err(), "Content-Length > 64 MiB must be rejected");

    // 7. Truncated large Content-Length (50 MiB advertised, 4 bytes sent) fails fast cleanly!
    let trunc_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 52428800\r\n\r\nabcd".to_vec();
    let (addr4, h4) = spawn_one_shot_tcp_server(trunc_cl);
    let err4 = http.health_check(0, &[format!("http://{addr4}")]);
    let _ = h4.join();
    assert!(err4.is_err(), "truncated 50 MiB response must fail fast without OOM");
}

// ============================================================================
// [RT2-P0-6] BroadcastJoinExecutor & ShuffleShardServer validation, remap & cumulative limits
// ============================================================================

#[test]
fn test_rt2_p0_6_broadcast_join_validation_schema_remap_and_cumulative_limits() {
    let b_cols = vec!["bk".to_string(), "bval".to_string()];
    let b_rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("one".into())],
        vec![JsonValue::Int(2), JsonValue::String("two".into())],
    ];
    let b_ipc = encode_rows_to_arrow_ipc(&b_cols, &b_rows).unwrap();
    let kp = vec![("k".to_string(), "bk".to_string())];

    // 1. Reject unsupported (join_kind, broadcast_side) & empty key_pairs in from_rows & from_ipc!
    let invalid_combos = [
        (ShuffleJoinKind::Left, BroadcastSide::Left),
        (ShuffleJoinKind::Right, BroadcastSide::Right),
        (ShuffleJoinKind::Right, BroadcastSide::Left),
        (ShuffleJoinKind::Full, BroadcastSide::Right),
        (ShuffleJoinKind::Full, BroadcastSide::Left),
        (ShuffleJoinKind::Semi, BroadcastSide::Left),
        (ShuffleJoinKind::Anti, BroadcastSide::Left),
        (ShuffleJoinKind::Cross, BroadcastSide::Right),
    ];
    for (jk, bs) in invalid_combos {
        assert!(
            matches!(
                BroadcastJoinExecutor::from_rows(&b_cols, &b_rows, bs, jk, kp.clone(), true),
                Err(DbError::InvalidArgument(_))
            ),
            "from_rows must reject ({jk:?}, {bs:?})"
        );
        assert!(
            matches!(
                BroadcastJoinExecutor::from_ipc(b_ipc.clone(), bs, jk, kp.clone(), true),
                Err(DbError::InvalidArgument(_))
            ),
            "from_ipc must reject ({jk:?}, {bs:?})"
        );
    }
    assert!(matches!(
        BroadcastJoinExecutor::from_ipc(
            b_ipc.clone(),
            BroadcastSide::Right,
            ShuffleJoinKind::Inner,
            vec![],
            true
        ),
        Err(DbError::InvalidArgument(_))
    ));

    // 2. ShuffleShardServer returns HTTP 400 on invalid (join_kind, broadcast_side) or empty key_pairs!
    let mut t0 = HashMap::new();
    t0.insert(
        "t".into(),
        ShuffleShardTable {
            columns: vec!["k".into(), "a".into()],
            rows: vec![vec![JsonValue::Int(1), JsonValue::String("s0_a".into())]],
        },
    );
    let mut t1 = HashMap::new();
    // Shard 1 has REORDERED columns + an EXTRA column `extra_s1`!
    t1.insert(
        "t".into(),
        ShuffleShardTable {
            columns: vec!["a".into(), "k".into(), "extra_s1".into()],
            rows: vec![vec![
                JsonValue::String("s1_a".into()),
                JsonValue::Int(2),
                JsonValue::String("bonus".into()),
            ]],
        },
    );
    let srv0 = ShuffleShardServer::spawn(t0).unwrap();
    let srv1 = ShuffleShardServer::spawn(t1).unwrap();

    // Send raw invalid broadcast_join (`join_kind: "right"`, `broadcast_side: "right"`) -> HTTP 400!
    let bad_hdr = br#"{"table":"t","broadcast_side":"right","join_kind":"right","use_bloom_pushdown":true,"key_pairs":[["k","bk"]]}"#;
    let mut raw_body = Vec::new();
    raw_body.extend_from_slice(&(bad_hdr.len() as u32).to_le_bytes());
    raw_body.extend_from_slice(bad_hdr);
    raw_body.extend_from_slice(&b_ipc);
    let mut sock = TcpStream::connect(srv0.addr()).unwrap();
    let req_head = format!(
        "POST /api/v1/internal/shuffle/broadcast_join HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        srv0.addr(),
        raw_body.len()
    );
    sock.write_all(req_head.as_bytes()).unwrap();
    sock.write_all(&raw_body).unwrap();
    let mut resp_bytes = Vec::new();
    let _ = sock.read_to_end(&mut resp_bytes);
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("HTTP/1.1 400 "),
        "ShuffleShardServer must return HTTP 400 on invalid broadcast join, got: {resp_str}"
    );

    // 3. Schema remapping across shards in BOTH `execute_parallel_shards` AND `execute_over_tcp_shards`!
    let exec = BroadcastJoinExecutor::from_rows(
        &b_cols,
        &b_rows,
        BroadcastSide::Right,
        ShuffleJoinKind::Inner,
        kp.clone(),
        true,
    )
    .unwrap();
    let shards_inproc = vec![
        (
            vec!["k".into(), "a".into()],
            vec![vec![JsonValue::Int(1), JsonValue::String("s0_a".into())]],
        ),
        (
            vec!["a".into(), "k".into(), "extra_s1".into()],
            vec![vec![
                JsonValue::String("s1_a".into()),
                JsonValue::Int(2),
                JsonValue::String("bonus".into()),
            ]],
        ),
    ];
    let (p_cols, p_rows, _) = exec.execute_parallel_shards(&shards_inproc).unwrap();
    let (t_cols, t_rows, _) = exec
        .execute_over_tcp_shards(&[srv0.addr().into(), srv1.addr().into()], "t")
        .unwrap();
    assert_eq!(p_cols, t_cols);
    assert_eq!(p_cols, vec!["k", "a", "bk", "bval", "extra_s1"]);
    assert_eq!(p_rows.len(), 2);
    assert_eq!(t_rows.len(), 2);
    for rows in [&p_rows, &t_rows] {
        let r0 = rows.iter().find(|r| r[0] == JsonValue::Int(1)).unwrap();
        assert_eq!(r0[1], JsonValue::String("s0_a".into()));
        assert_eq!(r0[3], JsonValue::String("one".into()));
        assert_eq!(r0[4], JsonValue::Null);
        let r1 = rows.iter().find(|r| r[0] == JsonValue::Int(2)).unwrap();
        assert_eq!(r1[1], JsonValue::String("s1_a".into()));
        assert_eq!(r1[3], JsonValue::String("two".into()));
        assert_eq!(r1[4], JsonValue::String("bonus".into()));
    }

    // 4. Cumulative `max_rows` limit across shards (each shard returns 1 row <= limit=1, sum=2 > 1 -> FAIL!)
    let exec_tight = BroadcastJoinExecutor::from_rows_bounded(
        &b_cols,
        &b_rows,
        BroadcastSide::Right,
        ShuffleJoinKind::Inner,
        kp,
        true,
        10,
        1024 * 1024,
    )
    .unwrap()
    .with_limits(1, 1024 * 1024);
    assert!(
        exec_tight.execute_parallel_shards(&shards_inproc).is_err(),
        "cumulative max_rows across shards must be enforced in execute_parallel_shards"
    );
    assert!(
        exec_tight
            .execute_over_tcp_shards(&[srv0.addr().into(), srv1.addr().into()], "t")
            .is_err(),
        "cumulative max_rows across shards must be enforced in execute_over_tcp_shards"
    );
}

// ============================================================================
// [RT2-P1-1] Skewed CountDistinct chunking & Neumaier non-finite ±Inf handling
// ============================================================================

#[test]
fn test_rt2_p1_1_skewed_count_distinct_chunking_and_neumaier_inf() {
    let tmp = make_temp_dir("p1_1");

    // 1. Neumaier SUM / AVG with +Inf and -Inf MUST preserve ±Inf (NEVER turn into NaN!)
    for inf_val in [f64::INFINITY, f64::NEG_INFINITY] {
        let mut gb = ExternalSpillGroupBy::with_partitions(&tmp.0, 16 * 1024, 4);
        for i in 0..400i64 {
            let v = if i == 50 {
                JsonValue::Float(inf_val)
            } else {
                JsonValue::Float((i as f64) + 0.5)
            };
            gb.push(
                vec![JsonValue::String("inf_grp".into())],
                vec![AggInput::Sum(v.clone()), AggInput::Avg(v)],
            )
            .unwrap();
        }
        // Push padding groups to force disk spills & cross-run merges!
        for g in 0..800i64 {
            gb.push(
                vec![JsonValue::String(format!("pad_group_{g:04}"))],
                vec![
                    AggInput::Sum(JsonValue::Float(1.0)),
                    AggInput::Avg(JsonValue::Float(1.0)),
                ],
            )
            .unwrap();
        }
        let (rows, st) = gb.finish().unwrap();
        assert!(st.spilled_runs > 0);
        let (_, aggs) = rows
            .into_iter()
            .find(|(k, _)| k[0] == JsonValue::String("inf_grp".into()))
            .unwrap();
        assert_eq!(
            aggs[0],
            JsonValue::Float(inf_val),
            "SUM with {inf_val} must stay {inf_val}, not NaN"
        );
        assert_eq!(
            aggs[1],
            JsonValue::Float(inf_val),
            "AVG with {inf_val} must stay {inf_val}, not NaN"
        );
    }

    // 2. Oversized skewed CountDistinct pushed via `push_partial` chunks cleanly across multiple
    //    TSGB01 entries/frames without exceeding frame limits and computes exact distinct count!
    let mut gb = ExternalSpillGroupBy::with_partitions(&tmp.0, 64 * 1024, 4);
    let big_pad = "Z".repeat(512);
    let mut big_set = HashSet::new();
    for i in 0..600usize {
        big_set.insert(CanonicalValue::Str(format!("distinct_{i:04}_{big_pad}")));
    }
    gb.push_partial(
        vec![JsonValue::String("skew_key".into())],
        vec![
            SpillGroupAcc::Count(600),
            SpillGroupAcc::CountDistinct(big_set),
        ],
    )
    .unwrap();
    // Push a second overlapping partial chunk for the same key!
    let mut big_set2 = HashSet::new();
    for i in 300..900usize {
        big_set2.insert(CanonicalValue::Str(format!("distinct_{i:04}_{big_pad}")));
    }
    gb.push_partial(
        vec![JsonValue::String("skew_key".into())],
        vec![
            SpillGroupAcc::Count(600),
            SpillGroupAcc::CountDistinct(big_set2),
        ],
    )
    .unwrap();
    let (groups, stats) = gb.finish().unwrap();
    assert!(stats.spilled_runs > 0);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].1[0], JsonValue::Int(1200));
    assert_eq!(groups[0].1[1], JsonValue::Int(900));
}

// ============================================================================
// [RT2-P1-2] Bounded from_rows, Grace union schema, streaming TCP & 0700 spill fallback
// ============================================================================

#[test]
fn test_rt2_p1_2_bounded_from_rows_grace_union_schema_streaming_and_0700_spill() {
    let tmp = make_temp_dir("p1_2");

    // 1. Grace shuffle join MUST union schemas across shards (never drop later-shard columns!)
    let l0_ipc = encode_rows_to_arrow_ipc(
        &["k".into(), "la".into()],
        &[vec![JsonValue::Int(1), JsonValue::String("l0".into())]],
    )
    .unwrap();
    let l1_ipc = encode_rows_to_arrow_ipc(
        &["k".into(), "la".into(), "l_extra".into()],
        &[vec![
            JsonValue::Int(2),
            JsonValue::String("l1".into()),
            JsonValue::String("lextra_val".into()),
        ]],
    )
    .unwrap();
    let r0_ipc = encode_rows_to_arrow_ipc(
        &["rk".into(), "ra".into()],
        &[vec![JsonValue::Int(1), JsonValue::String("r0".into())]],
    )
    .unwrap();
    let r1_ipc = encode_rows_to_arrow_ipc(
        &["rk".into(), "ra".into(), "r_extra".into()],
        &[vec![
            JsonValue::Int(2),
            JsonValue::String("r1".into()),
            JsonValue::String("rextra_val".into()),
        ]],
    )
    .unwrap();

    // `spill_dir: None` must create private `0700` fallback dir!
    let cfg_no_dir = DistributedJoinPlannerConfig {
        memory_limit_bytes: 16 * 1024,
        spill_dir: None,
        ..DistributedJoinPlannerConfig::default()
    };
    let (cols, rows, _) = execute_repartitioned_grace_shuffle_join(
        &[l0_ipc, l1_ipc],
        &[r0_ipc, r1_ipc],
        &[("k".into(), "rk".into())],
        ShuffleJoinKind::Inner,
        &cfg_no_dir,
    )
    .unwrap();
    assert_eq!(cols, vec!["k", "la", "l_extra", "rk", "ra", "r_extra"]);
    assert_eq!(rows.len(), 2);
    let r1 = rows.iter().find(|r| r[0] == JsonValue::Int(1)).unwrap();
    assert_eq!(r1[2], JsonValue::Null);
    assert_eq!(r1[5], JsonValue::Null);
    let r2 = rows.iter().find(|r| r[0] == JsonValue::Int(2)).unwrap();
    assert_eq!(r2[2], JsonValue::String("lextra_val".into()));
    assert_eq!(r2[5], JsonValue::String("rextra_val".into()));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fallback =
            std::env::temp_dir().join(format!("trajectdb-shuffle-spill-{}", std::process::id()));
        assert!(fallback.exists());
        let mode = fs::metadata(&fallback).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "shuffle fallback spill dir must be 0700");
    }

    // 2. Streaming TCP RepartitionedGraceShuffleJoin ALSO unions schemas across shards AND
    //    `BroadcastJoin` honors caller `cfg.max_rows` via `from_rows_bounded`!
    let mut s0_tbls = HashMap::new();
    s0_tbls.insert(
        "left_t".into(),
        ShuffleShardTable {
            columns: vec!["k".into(), "la".into()],
            rows: vec![vec![JsonValue::Int(10), JsonValue::String("l0".into())]],
        },
    );
    s0_tbls.insert(
        "right_t".into(),
        ShuffleShardTable {
            columns: vec!["rk".into(), "ra".into()],
            rows: vec![vec![JsonValue::Int(10), JsonValue::String("r0".into())]],
        },
    );
    let mut s1_tbls = HashMap::new();
    s1_tbls.insert(
        "left_t".into(),
        ShuffleShardTable {
            columns: vec!["k".into(), "la".into(), "l_extra".into()],
            rows: vec![vec![
                JsonValue::Int(20),
                JsonValue::String("l1".into()),
                JsonValue::String("lx".into()),
            ]],
        },
    );
    s1_tbls.insert(
        "right_t".into(),
        ShuffleShardTable {
            columns: vec!["rk".into(), "ra".into(), "r_extra".into()],
            rows: vec![vec![
                JsonValue::Int(20),
                JsonValue::String("r1".into()),
                JsonValue::String("rx".into()),
            ]],
        },
    );
    let srv0 = ShuffleShardServer::spawn(s0_tbls).unwrap();
    let srv1 = ShuffleShardServer::spawn(s1_tbls).unwrap();
    let addrs = vec![srv0.addr().to_string(), srv1.addr().to_string()];

    let exec_grace = DistributedJoinExecutor::new(
        addrs.clone(),
        DistributedJoinPlannerConfig {
            spill_dir: Some(tmp.0.clone()),
            memory_limit_bytes: 16 * 1024,
            ..DistributedJoinPlannerConfig::default()
        },
    );
    let (gcols, grows, _) = exec_grace
        .execute_join_with_strategy(
            "left_t",
            "right_t",
            &[("k".into(), "rk".into())],
            ShuffleJoinKind::Inner,
            DistributedJoinStrategy::RepartitionedGraceShuffleJoin {
                num_partitions: 4,
                will_spill: false,
            },
        )
        .unwrap();
    assert_eq!(gcols, vec!["k", "la", "l_extra", "rk", "ra", "r_extra"]);
    assert_eq!(grows.len(), 2);

    // Caller `max_rows = 1` must reject 2-row broadcast build table via `from_rows_bounded`!
    let exec_tight = DistributedJoinExecutor::new(
        addrs.clone(),
        DistributedJoinPlannerConfig {
            max_rows: 1,
            ..DistributedJoinPlannerConfig::default()
        },
    );
    assert!(
        exec_tight
            .execute_join_with_strategy(
                "left_t",
                "right_t",
                &[("k".into(), "rk".into())],
                ShuffleJoinKind::Inner,
                DistributedJoinStrategy::BroadcastJoin {
                    broadcast_side: BroadcastSide::Right,
                    use_bloom_pushdown: true,
                },
            )
            .is_err(),
        "BroadcastJoin must enforce caller max_rows cap"
    );

    // 3. DistributedSpillAggregator cumulative `max_rows` enforcement across TCP shards!
    let mut agg_cfg = DistributedSpillAggregatorConfig::new(
        &tmp.0,
        64 * 1024,
        vec![0],
        vec!["k".into()],
        vec![DistributedAggSpec::count_star("cnt")],
    );
    agg_cfg.max_rows = 1; // 2 shards x 1 row = 2 > 1 -> must fail!
    let mut agg = DistributedSpillAggregator::new(agg_cfg);
    assert!(
        agg.ingest_from_tcp_shards(&addrs, "left_t").is_err(),
        "DistributedSpillAggregator must enforce cumulative max_rows across shards"
    );
}

// ============================================================================
// [RT2-P1-3] ShuffleShardServer concurrency, auth, header bounds & tcp_post chunked/CRLF
// ============================================================================

#[test]
fn test_rt2_p1_3_shuffle_shard_server_concurrency_auth_and_tcp_post_hardening() {
    let tmp = make_temp_dir("p1_3");
    let mut tbls = HashMap::new();
    tbls.insert(
        "items".into(),
        ShuffleShardTable {
            columns: vec!["k".into(), "v".into()],
            rows: vec![vec![JsonValue::Int(7), JsonValue::String("ok".into())]],
        },
    );
    let srv = ShuffleShardServer::spawn_with_options(tbls, 2, Some("s3cr3t-tok".into())).unwrap();

    // 1. Missing / wrong Bearer auth -> HTTP 401!
    let (st_no_auth, _) = raw_http_request(
        srv.addr(),
        "POST /api/v1/internal/shuffle/stats HTTP/1.1\r\nHost: x\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"table\":\"items\"}",
    );
    assert_eq!(st_no_auth, 401);

    let (st_bad_auth, _) = raw_http_request(
        srv.addr(),
        "POST /api/v1/internal/shuffle/stats HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\nContent-Length: 17\r\nConnection: close\r\n\r\n{\"table\":\"items\"}",
    );
    assert_eq!(st_bad_auth, 401);

    // 2. Correct Bearer auth succeeds via DistributedJoinExecutor & DistributedSpillAggregator!
    let exec_authed = DistributedJoinExecutor::new(
        vec![srv.addr().to_string()],
        DistributedJoinPlannerConfig {
            auth_token: Some("s3cr3t-tok".into()),
            ..DistributedJoinPlannerConfig::default()
        },
    );
    let st = exec_authed.fetch_table_stats("items").unwrap();
    assert_eq!(st.row_count, 1);

    let mut agg_cfg = DistributedSpillAggregatorConfig::new(
        &tmp.0,
        64 * 1024,
        vec![0],
        vec!["k".into()],
        vec![DistributedAggSpec::count_star("cnt")],
    );
    agg_cfg.auth_token = Some("s3cr3t-tok".into());
    let mut agg = DistributedSpillAggregator::new(agg_cfg);
    assert_eq!(
        agg.ingest_from_tcp_shards(&[srv.addr().to_string()], "items")
            .unwrap(),
        1
    );

    // 3. Oversized request header line (> 16 KiB) -> HTTP 431!
    // Prior worker threads release their concurrency permit slightly after the client sees EOF;
    // retry only the exact saturation 503 until a permit opens, then assert 431.
    let huge_req = format!(
        "POST /api/v1/internal/shuffle/stats HTTP/1.1\r\nHost: x\r\nX-Big: {}\r\n\r\n",
        "B".repeat(20 * 1024)
    );
    let huge_deadline = Instant::now() + Duration::from_secs(2);
    let (st_431, body_431) = loop {
        let (st, txt) = raw_http_request(srv.addr(), &huge_req);
        if st == 503
            && txt.contains("too many concurrent shuffle connections")
            && Instant::now() < huge_deadline
        {
            thread::sleep(Duration::from_millis(20));
            continue;
        }
        break (st, txt);
    };
    assert_eq!(st_431, 431, "oversized header must return 431, got: {body_431}");

    // 4. Concurrency cap (`max_conns = 2`): hold 2 idle connections open -> 3rd gets HTTP 503!
    // Wait until both held sockets are provably accepted (blocked waiting for `\r\n` rather than
    // prematurely rejected with 503 while the prior `st_431` worker thread releases its permit).
    let open_held_conn = |addr: &str| -> TcpStream {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(b"POST /api/v1/internal/shuffle/stats").unwrap();
            s.flush().unwrap();
            s.set_read_timeout(Some(Duration::from_millis(40))).unwrap();
            let mut probe = [0u8; 16];
            match s.read(&mut probe) {
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    let _ = s.set_read_timeout(None);
                    return s;
                }
                _ => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for previous ShuffleShardServer permit to release"
                    );
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    };
    let hold1 = open_held_conn(srv.addr());
    let hold2 = open_held_conn(srv.addr());
    let (st_503, _) = raw_http_request(
        srv.addr(),
        "POST /api/v1/internal/shuffle/stats HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(st_503, 503, "saturated ShuffleShardServer must return 503");
    drop(hold1);
    drop(hold2);

    // 5. `tcp_post_raw` rejects CRLF injection in shard addr!
    let exec_crlf = DistributedJoinExecutor::new(
        vec!["127.0.0.1:4318\r\nX-Injected: evil".into()],
        DistributedJoinPlannerConfig::default(),
    );
    assert!(matches!(
        exec_crlf.fetch_table_stats("items"),
        Err(DbError::InvalidArgument(_))
    ));

    // 6. `tcp_post_raw` handles `Transfer-Encoding: chunked` responses cleanly!
    let chunked_body = b"11\r\n{\"row_count\":42,\"\r\n15\r\nestimated_bytes\":512}\r\n0\r\n\r\n";
    let mut chunked_resp =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
            .to_vec();
    chunked_resp.extend_from_slice(chunked_body);
    let (caddr, ch) = spawn_one_shot_tcp_server(chunked_resp);
    let exec_chunked =
        DistributedJoinExecutor::new(vec![caddr], DistributedJoinPlannerConfig::default());
    let cst = exec_chunked.fetch_table_stats("items").unwrap();
    let _ = ch.join();
    assert_eq!(cst.row_count, 42);
    assert_eq!(cst.estimated_bytes, 512);
}

// ============================================================================
// [RT2-P1-4] Non-blocking cutover, HTTP 5xx failover, release_export_snapshot & coord cooldown
// ============================================================================

struct SlowDeltaGateTransport {
    inner: Arc<InProcessTrajectDbTransport>,
    gate: Arc<(Mutex<(bool, bool)>, Condvar)>, // (entered_delta_or_verify, released)
}

impl ShardSplitTransport for SlowDeltaGateTransport {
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
        if export_id.contains("-delta-") {
            let (lock, cv) = &*self.gate;
            let mut st = lock.lock().unwrap();
            st.0 = true;
            cv.notify_all();
            while !st.1 {
                st = cv.wait(st).unwrap();
            }
        }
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
    fn compute_migrating_digest(
        &self,
        shard_id: u32,
        endpoints: &[String],
        export_id: &str,
        target_ring: &ConsistentHashRing,
        target_shard_id: u32,
        page_size: usize,
    ) -> Result<PartitionDigest> {
        self.inner.compute_migrating_digest(
            shard_id,
            endpoints,
            export_id,
            target_ring,
            target_shard_id,
            page_size,
        )
    }
}

#[test]
fn test_rt2_p1_4_nonblocking_cutover_http_5xx_failover_snapshot_release_and_coord_cooldown() {
    let tmp = make_temp_dir("p1_4");

    // 1. Heavy delta catch-up runs OUTSIDE `route_epoch.write()` -> readers proceed unblocked!
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s0"))).unwrap());
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s1"))).unwrap());
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(tmp.0.join("s2"))).unwrap());
    let inner = Arc::new(InProcessTrajectDbTransport::new());
    inner.register_shard(0, Arc::clone(&db0)).unwrap();
    inner.register_shard(1, Arc::clone(&db1)).unwrap();
    inner.register_shard(2, Arc::clone(&db2)).unwrap();

    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gated = Arc::new(SlowDeltaGateTransport {
        inner: Arc::clone(&inner),
        gate: Arc::clone(&gate),
    });
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["inproc://s0".into()]);
    ring.add_shard(1, vec!["inproc://s1".into()]);

    let ctrl = Arc::new(
        ShardSplitController::new(ring, gated, ShardSplitConfig::default(), None).unwrap(),
    );
    let sample_tid = TraceId::new_random();
    ctrl.route_ingest(vec![make_span(sample_tid, SpanId::new_random(), "nb", 1)])
        .unwrap();

    let ctrl_bg = Arc::clone(&ctrl);
    let split_h = thread::spawn(move || {
        ctrl_bg
            .execute_split(2, vec!["inproc://s2".into()], None)
            .unwrap()
    });

    // Wait until split enters heavy delta catch-up, then verify reads do NOT deadlock/block!
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        while !st.0 {
            st = cv.wait(st).unwrap();
        }
    }
    assert_eq!(ctrl.route_scatter_count_spans().unwrap(), 1);
    assert_eq!(
        ctrl.route_get_trace_spans(&sample_tid.to_hex())
            .unwrap()
            .len(),
        1
    );
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cv.notify_all();
    }
    let rep = split_h.join().unwrap();
    assert_eq!(rep.phase, RebalancePhase::Committed);

    // 2. HttpShardSplitTransport HTTP 5xx failover for idempotent reads + release_export_snapshot!
    let live_db = TrajectDb::open(DbConfig::new(tmp.0.join("http_live"))).unwrap();
    let mut t0 = TraceId::new_random();
    for i in 0..8u64 {
        let tid = TraceId::new_random();
        if i == 0 {
            t0 = tid;
        }
        live_db
            .ingest_spans(vec![make_span(tid, SpanId::new_random(), "failover", i)])
            .unwrap();
    }
    let live_srv = spawn_server(live_db, "127.0.0.1:0", 2).unwrap();

    // Spawn a mock server that ALWAYS returns HTTP 503 Service Unavailable!
    let fail_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let fail_addr = fail_listener.local_addr().unwrap().to_string();
    let stop_fail = Arc::new(AtomicBool::new(false));
    let stop_fail_bg = Arc::clone(&stop_fail);
    let fail_hits = Arc::new(AtomicUsize::new(0));
    let fail_hits_bg = Arc::clone(&fail_hits);
    let fail_h = thread::spawn(move || {
        for s in fail_listener.incoming() {
            if stop_fail_bg.load(AtomicOrdering::Acquire) {
                break;
            }
            if let Ok(mut stream) = s {
                let mut tmp_b = [0u8; 2048];
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let _ = stream.read(&mut tmp_b);
                fail_hits_bg.fetch_add(1, AtomicOrdering::AcqRel);
                let _ = stream.write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
                );
                let _ = stream.flush();
            }
        }
    });

    let http_tr = HttpShardSplitTransport::new();
    let eps = vec![format!("http://{fail_addr}"), format!("http://{}", live_srv.addr)];
    http_tr.health_check(0, &eps).expect("health_check must failover from 503");
    assert_eq!(
        http_tr
            .get_trace_spans(0, &eps, &t0.to_hex())
            .expect("get_trace_spans must failover from 503")
            .len(),
        1
    );
    let page = http_tr
        .export_spans_page(0, &eps, "rel_snap_test_1", 0, 2)
        .expect("export_spans_page must failover from 503");
    assert_eq!(page.spans.len(), 2);
    assert!(!page.eof);
    // Explicitly release pinned export snapshot over HTTP!
    http_tr.release_export_snapshot(0, &[format!("http://{}", live_srv.addr)], "rel_snap_test_1");
    assert!(fail_hits.load(AtomicOrdering::Acquire) >= 3);

    stop_fail.store(true, AtomicOrdering::Release);
    let _ = TcpStream::connect(&fail_addr);
    let _ = fail_h.join();
    live_srv.stop();

    // 3. Coordinator `/api/v1/cluster/rebalance` commit triggers `record_shard_split_completed`!
    let cdb0 = TrajectDb::open(DbConfig::new(tmp.0.join("cs0"))).unwrap();
    let cdb1 = TrajectDb::open(DbConfig::new(tmp.0.join("cs1"))).unwrap();
    let cdb2 = TrajectDb::open(DbConfig::new(tmp.0.join("cs2"))).unwrap();
    let ch0 = spawn_server(cdb0, "127.0.0.1:0", 2).unwrap();
    let ch1 = spawn_server(cdb1, "127.0.0.1:0", 2).unwrap();
    let ch2 = spawn_server(cdb2, "127.0.0.1:0", 2).unwrap();

    let mut cring = ConsistentHashRing::new(64);
    cring.add_shard(0, vec![format!("http://{}", ch0.addr)]);
    cring.add_shard(1, vec![format!("http://{}", ch1.addr)]);

    let ccfg = CoordinatorConfig::new("127.0.0.1:0").with_skew_detector_config(SkewDetectorConfig {
        cooldown_secs: 300,
        ..SkewDetectorConfig::default()
    });
    let coord = spawn_coordinator_with_config(cring, ccfg).unwrap();

    let hot_samples = vec![
        ShardLoadSample::new(0, 10_000, 64 * 1024 * 1024, 100.0, 10.0),
        ShardLoadSample::new(1, 200_000, 512 * 1024 * 1024, 2000.0, 90.0),
    ];
    assert!(!coord.evaluate_shard_skew(&hot_samples).cooldown_active);

    let rebal_body = format!(
        r#"{{"shard_id":2,"endpoints":["http://{}"],"prune_source":true}}"#,
        ch2.addr
    );
    let req = format!(
        "POST /api/v1/cluster/rebalance HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rebal_body}",
        coord.addr,
        rebal_body.len()
    );
    let (code, resp) = raw_http_request(&coord.addr, &req);
    assert_eq!(code, 200, "rebalance failed: {resp}");
    let skew_after = coord.evaluate_shard_skew(&hot_samples);
    assert!(
        skew_after.cooldown_active,
        "handle_cluster_rebalance commit MUST engage SkewDetector cooldown!"
    );
    assert!(skew_after.recommended_plan.is_none());

    coord.stop();
    ch0.stop();
    ch1.stop();
    ch2.stop();
}

// ============================================================================
// [RT2-P0-7, RT2-P1-5, RT2-P1-6, RT2-P1-7] Helm Chart Hardening & Live `helm` Verification
// ============================================================================

fn collect_real_emitted_metrics(root: &Path) -> BTreeSet<String> {
    let mut metrics = BTreeSet::new();
    let files = [
        root.join("src/engine.rs"),
        root.join("src/server/mod.rs"),
        root.join("src/cluster/coordinator.rs"),
        root.join("src/cluster/rebalancer.rs"),
        root.join("src/streaming/pg_cdc.rs"),
        root.join("src/bin/trajectdb.rs"),
    ];
    for f in files {
        let txt = fs::read_to_string(&f).expect("read metric source file");
        for line in txt.lines() {
            if let Some(pos) = line.find("# TYPE ") {
                let after = &line[pos + 7..];
                if let Some(name) = after.split_whitespace().next()
                    && name.starts_with("trajectdb_")
                {
                    metrics.insert(name.to_string());
                }
            }
        }
    }
    metrics
}

fn extract_trajectdb_metric_tokens(yaml: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let bytes = yaml.as_bytes();
    let needle = b"trajectdb_";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < bytes.len()
                && (bytes[j].is_ascii_lowercase() || bytes[j].is_ascii_digit() || bytes[j] == b'_')
            {
                j += 1;
            }
            found.insert(yaml[i..j].to_string());
            i = j;
        } else {
            i += 1;
        }
    }
    found
}

#[test]
fn test_rt2_helm_p0_7_p1_5_p1_6_p1_7_all_hardening_invariants() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let chart_dir = root.join("deploy/helm/trajectdb");

    // Static template invariants (always enforced even in minimal environments without `helm`).
    let real_metrics = collect_real_emitted_metrics(root);
    let prom_tpl =
        fs::read_to_string(chart_dir.join("templates/prometheusrule.yaml")).expect("read prom tpl");
    let prom_tpl_metrics = extract_trajectdb_metric_tokens(&prom_tpl);
    assert!(!prom_tpl_metrics.is_empty());
    for m in &prom_tpl_metrics {
        assert!(
            real_metrics.contains(m),
            "prometheusrule.yaml template references dead/unemitted metric '{m}'! Real metrics: {real_metrics:?}"
        );
    }
    assert!(
        !prom_tpl.contains("clamp_min("),
        "prometheusrule.yaml must NOT use clamp_min(..., 1) denominator"
    );
    let cron_tpl = fs::read_to_string(chart_dir.join("templates/backup-verify-cronjob.yaml"))
        .expect("read backup-verify tpl");
    assert!(
        !cron_tpl.contains("/etc/trajectdb/kms") && !cron_tpl.contains("name: kms"),
        "backup-verify-cronjob.yaml must NOT mount unused kms secret"
    );
    assert!(
        cron_tpl.contains("sharedBackupClaimName"),
        "backup-verify-cronjob.yaml must require sharedBackupClaimName"
    );

}

#[test]
#[ignore = "requires helm CLI"]
fn test_rt2_helm_live_cli_lint_and_template() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let chart_dir = root.join("deploy/helm/trajectdb");
    let chart = chart_dir.to_str().unwrap();
    let real_metrics = collect_real_emitted_metrics(root);
    let helm_ok = Command::new("helm")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(helm_ok, "helm binary must be in PATH when running ignored helm test");

    // 1. Default `helm lint --strict` & default `helm template`!
    let lint_default = Command::new("helm")
        .args(["lint", chart, "--strict"])
        .output()
        .unwrap();
    assert!(
        lint_default.status.success(),
        "default helm lint failed:\n{}\n{}",
        String::from_utf8_lossy(&lint_default.stdout),
        String::from_utf8_lossy(&lint_default.stderr)
    );

    let tmpl_default = Command::new("helm")
        .args(["template", "tdb", chart])
        .output()
        .unwrap();
    assert!(
        tmpl_default.status.success(),
        "default helm template failed:\n{}",
        String::from_utf8_lossy(&tmpl_default.stderr)
    );
    let default_yaml = String::from_utf8_lossy(&tmpl_default.stdout);

    // [RT2-P0-7] Default install must NOT render backup-verify CronJob!
    assert!(!default_yaml.contains("-backup-verify"));
    // [RT2-P1-7] Default install must NOT render readers HPA targeting non-existent Deployment!
    assert!(!default_yaml.contains("readers-hpa"));

    // Zero duplicate manifests (`kind + metadata.name`)!
    let mut seen_manifests: BTreeSet<(String, String)> = BTreeSet::new();
    for doc in default_yaml.split("\n---") {
        let mut kind = String::new();
        let mut name = String::new();
        let mut in_meta = false;
        for line in doc.lines() {
            if let Some(v) = line.strip_prefix("kind:") {
                kind = v.trim().to_string();
                in_meta = false;
            } else if line.trim() == "metadata:" {
                in_meta = true;
            } else if in_meta && let Some(v) = line.strip_prefix("  name:") {
                name = v.trim().to_string();
                in_meta = false;
            }
        }
        if !kind.is_empty() && !name.is_empty() {
            assert!(
                seen_manifests.insert((kind.clone(), name.clone())),
                "duplicate manifest emitted: {kind}/{name}"
            );
        }
    }

    // 2. [RT2-P0-7] `backupVerify.enabled=true` WITHOUT `sharedBackupClaimName` MUST fail!
    let bv_missing_pvc = Command::new("helm")
        .args(["template", "tdb", chart, "--set", "backupVerify.enabled=true"])
        .output()
        .unwrap();
    assert!(
        !bv_missing_pvc.status.success(),
        "backupVerify.enabled=true without sharedBackupClaimName must fail Helm required guard"
    );

    // `backupVerify.enabled=true` WITH `sharedBackupClaimName=shared-pitr-rwx`:
    //   - CronJob has NO unused kms volume/volumeMount
    //   - BOTH shards StatefulSet AND backup-verify CronJob mount `shared-pitr-rwx` at `/scratch`
    //   - NetworkPolicy opens port 4318 for `backup-verify` pods
    let bv_enabled = Command::new("helm")
        .args([
            "template",
            "tdb",
            chart,
            "--set",
            "backupVerify.enabled=true",
            "--set",
            "backupVerify.sharedBackupClaimName=shared-pitr-rwx",
        ])
        .output()
        .unwrap();
    assert!(
        bv_enabled.status.success(),
        "backupVerify enabled with PVC failed:\n{}",
        String::from_utf8_lossy(&bv_enabled.stderr)
    );
    let bv_yaml = String::from_utf8_lossy(&bv_enabled.stdout);
    let pvc_mount_count = bv_yaml.matches("claimName: \"shared-pitr-rwx\"").count();
    assert_eq!(
        pvc_mount_count, 2,
        "sharedBackupClaimName PVC must be mounted on BOTH shards StatefulSet and backup-verify CronJob"
    );
    let cron_doc = bv_yaml
        .split("\n---")
        .find(|d| d.contains("kind: CronJob") && d.contains("-backup-verify"))
        .expect("backup-verify CronJob doc");
    assert!(
        !cron_doc.contains("/etc/trajectdb/kms") && !cron_doc.contains("name: kms"),
        "backup-verify CronJob must NOT mount unused kms secret"
    );
    let netpol_doc = bv_yaml
        .split("\n---")
        .find(|d| d.contains("kind: NetworkPolicy") && d.contains("shards-netpol"))
        .expect("shards NetworkPolicy doc");
    assert!(
        netpol_doc.contains("-backup-verify"),
        "shards NetworkPolicy must permit backup-verify -> 4318 when backupVerify.enabled=true"
    );

    // 3. [RT2-P1-5] PDB integer `0` preserved (`maxUnavailable: 0` & `minAvailable: 0`)!
    let pdb_zero = Command::new("helm")
        .args([
            "template",
            "tdb",
            chart,
            "--set",
            "pdb.shards.maxUnavailable=0",
            "--set",
            "pdb.coordinator.minAvailable=0",
            "--set",
            "pdb.raft.maxUnavailable=0",
        ])
        .output()
        .unwrap();
    assert!(
        pdb_zero.status.success(),
        "pdb with integer 0 failed:\n{}",
        String::from_utf8_lossy(&pdb_zero.stderr)
    );
    let pdb_yaml = String::from_utf8_lossy(&pdb_zero.stdout);
    let shard_pdb = pdb_yaml
        .split("\n---")
        .find(|d| d.contains("kind: PodDisruptionBudget") && d.contains("-shard-pdb"))
        .expect("shard pdb");
    assert!(
        shard_pdb.contains("maxUnavailable: 0"),
        "shard PDB dropped maxUnavailable=0:\n{shard_pdb}"
    );
    let coord_pdb = pdb_yaml
        .split("\n---")
        .find(|d| d.contains("kind: PodDisruptionBudget") && d.contains("-coordinator-pdb"))
        .expect("coordinator pdb");
    assert!(
        coord_pdb.contains("minAvailable: 0"),
        "coordinator PDB dropped minAvailable=0:\n{coord_pdb}"
    );
    let raft_pdb = pdb_yaml
        .split("\n---")
        .find(|d| d.contains("kind: PodDisruptionBudget") && d.contains("-raft-pdb"))
        .expect("raft pdb");
    assert!(
        raft_pdb.contains("maxUnavailable: 0"),
        "raft PDB dropped maxUnavailable=0:\n{raft_pdb}"
    );

    // Setting BOTH minAvailable and maxUnavailable must fail closed!
    let pdb_both = Command::new("helm")
        .args([
            "template",
            "tdb",
            chart,
            "--set",
            "pdb.shards.minAvailable=1",
            "--set",
            "pdb.shards.maxUnavailable=1",
        ])
        .output()
        .unwrap();
    assert!(
        !pdb_both.status.success(),
        "setting both minAvailable and maxUnavailable on same PDB must fail"
    );

    // 4. [RT2-P1-6] PrometheusRule references ONLY real emitted `trajectdb_*` metrics & guards cache ratio!
    let prom_out = Command::new("helm")
        .args([
            "template",
            "tdb",
            chart,
            "--set",
            "monitoring.prometheusRule.enabled=true",
        ])
        .output()
        .unwrap();
    assert!(prom_out.status.success());
    let prom_yaml = String::from_utf8_lossy(&prom_out.stdout);
    let prom_doc = prom_yaml
        .split("\n---")
        .find(|d| d.contains("kind: PrometheusRule"))
        .expect("PrometheusRule doc");
    let referenced_metrics = extract_trajectdb_metric_tokens(prom_doc);
    assert!(!referenced_metrics.is_empty());
    for m in &referenced_metrics {
        assert!(
            real_metrics.contains(m),
            "PrometheusRule references dead/unemitted metric '{m}'! Real metrics: {real_metrics:?}"
        );
    }
    assert!(
        !prom_doc.contains("clamp_min("),
        "PrometheusRule must NOT use clamp_min(..., 1) denominator which causes idle-pod false alerts"
    );

    // 5. [RT2-P1-7] Readers HPA opt-in without custom QPS metric by default; custom QPS opt-in works!
    let hpa_cpu_only = Command::new("helm")
        .args(["template", "tdb", chart, "--set", "readers.hpa.enabled=true"])
        .output()
        .unwrap();
    assert!(hpa_cpu_only.status.success());
    let hpa_cpu_yaml = String::from_utf8_lossy(&hpa_cpu_only.stdout);
    let hpa_doc = hpa_cpu_yaml
        .split("\n---")
        .find(|d| d.contains("readers-hpa"))
        .expect("readers-hpa doc");
    assert!(hpa_doc.contains("name: cpu"));
    assert!(hpa_doc.contains("name: memory"));
    assert!(
        !hpa_doc.contains("trajectdb_queries_per_second") && !hpa_doc.contains("      pods:"),
        "customQpsMetric must default to disabled when readers.hpa.enabled=true:\n{hpa_doc}"
    );

    let hpa_with_qps = Command::new("helm")
        .args([
            "template",
            "tdb",
            chart,
            "--set",
            "readers.hpa.enabled=true",
            "--set",
            "readers.hpa.customQpsMetric.enabled=true",
        ])
        .output()
        .unwrap();
    assert!(hpa_with_qps.status.success());
    let hpa_qps_yaml = String::from_utf8_lossy(&hpa_with_qps.stdout);
    let hpa_qps_doc = hpa_qps_yaml
        .split("\n---")
        .find(|d| d.contains("readers-hpa"))
        .expect("readers-hpa with QPS doc");
    assert!(hpa_qps_doc.contains("type: Pods"));
    assert!(hpa_qps_doc.contains("trajectdb_queries_per_second"));

    // Final strict lint with ALL optional features enabled + zero PDB!
    let lint_all = Command::new("helm")
        .args([
            "lint",
            chart,
            "--strict",
            "--set",
            "monitoring.prometheusRule.enabled=true",
            "--set",
            "readers.hpa.enabled=true",
            "--set",
            "backupVerify.enabled=true",
            "--set",
            "backupVerify.sharedBackupClaimName=pitr-rwx",
            "--set",
            "pdb.shards.maxUnavailable=0",
        ])
        .output()
        .unwrap();
    assert!(
        lint_all.status.success(),
        "full opt-in helm lint --strict failed:\n{}\n{}",
        String::from_utf8_lossy(&lint_all.stdout),
        String::from_utf8_lossy(&lint_all.stderr)
    );
}
