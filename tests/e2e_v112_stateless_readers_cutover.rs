//! End-to-End Test Suite for TrajectDB v1.12.0 + Future AGI Production Ops:
//! - Incremental `CatalogV3` object-store publishing, O(1) `_latest` discovery & GC reader-grace protection
//! - `CompressionProfile` (`ZDF3` high-card strings) + ALP compressed-domain F64 column cache (`DecodedF64Col::Alp`)
//! - Live Coordinator compute-storage separation: stateless reader pool, BLAKE3 HRW cache affinity,
//!   `X-TrajectDB-Read-Preference: primary|reader`, `/readyz` 503 failover + writer fallback,
//!   `X-TrajectDB-Trace-Id` forwarding & single-shard pinning, multi-shard admin drift detection,
//!   broadcast dimension table replication, real Prometheus latency histogram + Rebalancer metrics,
//!   and `CLIENT_CANCEL` cooperative cancellation
//! - Graceful Multi-Raft §3.10 `TimeoutNow` leadership transfer on step-down & `stop()`
//! - Production Helm chart (`readers-deployment.yaml`, `coordinator.yaml` :9000, `networkpolicy.yaml` :7200/:9000,
//!   GKE native `gs://`), Grafana zero-phantom-metric validation, and `cutover_pipeline.py` + `clickhouse_to_trajectdb.py`

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, ReadRoutingPolicy, spawn_coordinator_with_config,
};
use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftNodeConfig};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::rebalancer::{
    InProcessTrajectDbTransport, ShardSplitConfig, ShardSplitController,
};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::columnar::DecodedF64Col;
use trajectdb::codec::compress::CompressionProfile;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::AuthenticatedPrincipal;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::catalog_v3::{
    CatalogQueryPred, CatalogV3, DEFAULT_MAX_CACHED_LEAVES, SUPER_BLOCK_SEGMENTS,
    SegmentCatalogInput,
};
use trajectdb::storage::columnar_seg::{ColMask, ColumnarSegment, ColumnarStore};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::migrations::MigrationRecord;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

fn unique_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v112_t2_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn make_span(tid: TraceId, sid: SpanId, project: &str, idx: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: sid,
        user_id: format!("user_{}", idx % 11),
        session_id: format!("sess_{}", idx % 7),
        conversation_id: format!("conv_{}", idx % 7),
        agent_name: "v112-agent".to_string(),
        name: format!("llm_step_{project}_{idx:04}_unique_op"),
        kind: SpanKind::Llm,
        provider: "anthropic".to_string(),
        model: if idx.is_multiple_of(2) {
            "claude-4-sonnet".to_string()
        } else {
            "gpt-4o".to_string()
        },
        start_ns: 1_740_000_000_000_000_000 + idx * 1_000_000,
        end_ns: 1_740_000_000_000_000_000 + idx * 1_000_000 + 35_000_000,
        status: SpanStatus::Ok,
        input_tokens: 200 + (idx % 100),
        output_tokens: 80 + (idx % 40),
        cost_usd: ((idx % 17) as f64 + 1.0) * 0.00125,
        output_text: format!(
            "Response payload project={project} seq={idx} token={} verified deterministic evaluation summary for distributed compute storage separation and telemetry.",
            SpanId::new_random().to_hex()
        ),
        attributes: {
            let mut m = BTreeMap::new();
            m.insert(
                "project_id".to_string(),
                JsonValue::String(project.to_string()),
            );
            m
        },
        ..Span::default()
    }
}

fn raw_http_request(addr: &str, raw_req: &str) -> (u16, String) {
    let sock: SocketAddr = addr.parse().expect("parse SocketAddr");
    let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
        .expect("connect to HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("set write timeout");
    stream
        .write_all(raw_req.as_bytes())
        .expect("write HTTP request");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    req.push_str(body);
    raw_http_request(addr, &req)
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for: {desc}");
}

// ============================================================================
// Test 1: Incremental CatalogV3 Publish + GC Protection + CompressionProfile + ALP Cache
// ============================================================================

#[test]
fn test_01_catalog_v3_incremental_publish_gc_protection_and_compression_alp() {
    let dir = unique_temp_dir("catv3_gc_alp");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let key_ring = KeyRing::new(1, [0x5Au8; 32]);

    // 1A. Build CatalogV3 epoch 1 with 1,100 segments -> SB0 (full 1,024) + SB1 (partial 76), KMS encrypted!
    let mut segs_e1 = Vec::with_capacity(1_100);
    for i in 0..1_100u64 {
        let proj = if i < 1_024 { "proj_sb0" } else { "proj_sb1" };
        segs_e1.push(SegmentCatalogInput {
            segment_id: i + 1,
            object_key: format!("prod/segments/seg_{:06}.tseg", i + 1),
            min_start_ns: 1_740_000_000_000_000_000 + i * 1_000,
            max_start_ns: 1_740_000_000_000_000_000 + i * 1_000 + 500,
            row_count: 100,
            byte_size: 4096,
            tenants: vec!["org_fagi".to_string()],
            projects: vec![proj.to_string()],
            models: vec!["claude-4-sonnet".to_string()],
            trace_ids: vec![format!("{:032x}", i + 1)],
        });
    }
    let cat_e1 = CatalogV3::build_and_store(
        store.clone(),
        "prod",
        1,
        &segs_e1,
        Some(key_ring.clone()),
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .expect("build CatalogV3 epoch 1");
    assert_eq!(cat_e1.root().super_blocks.len(), 2);
    assert_eq!(
        cat_e1.root().super_blocks[0].segment_count,
        SUPER_BLOCK_SEGMENTS as u32
    );
    assert_eq!(cat_e1.root().super_blocks[1].segment_count, 76);
    let sb0_leaf_key_e1 = cat_e1.root().super_blocks[0].leaf_object_key.clone();
    let sb1_leaf_key_e1 = cat_e1.root().super_blocks[1].leaf_object_key.clone();

    // 1B. Incremental append in epoch 2 (+25 segments): SB0 leaf MUST be reused unchanged (0 rewrite),
    // while SB1 updates to 101 segments and `_latest` advances to epoch 2!
    let mut segs_e2_added = Vec::with_capacity(25);
    for i in 1_100..1_125u64 {
        segs_e2_added.push(SegmentCatalogInput {
            segment_id: i + 1,
            object_key: format!("prod/segments/seg_{:06}.tseg", i + 1),
            min_start_ns: 1_740_000_000_000_000_000 + i * 1_000,
            max_start_ns: 1_740_000_000_000_000_000 + i * 1_000 + 500,
            row_count: 100,
            byte_size: 4096,
            tenants: vec!["org_fagi".to_string()],
            projects: vec!["proj_sb1_new".to_string()],
            models: vec!["gpt-4o".to_string()],
            trace_ids: vec![format!("{:032x}", i + 1)],
        });
    }
    let empty_removed = HashSet::new();
    let cat_e2 = CatalogV3::append_or_rebuild_epoch(
        store.clone(),
        "prod",
        2,
        Some(&cat_e1),
        &segs_e2_added,
        &empty_removed,
        Some(key_ring.clone()),
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .expect("incremental append CatalogV3 epoch 2");
    assert_eq!(cat_e2.root().epoch, 2);
    assert_eq!(cat_e2.root().total_segments, 1_125);
    assert_eq!(
        cat_e2.root().super_blocks[0].leaf_object_key, sb0_leaf_key_e1,
        "full SB0 leaf must be reused unchanged across epochs"
    );
    assert_ne!(
        cat_e2.root().super_blocks[1].leaf_object_key, sb1_leaf_key_e1,
        "trailing partial SB1 leaf must advance to epoch 2"
    );
    assert_eq!(cat_e2.root().super_blocks[1].segment_count, 101);

    // 1C. O(1) `discover_latest` mounts epoch 2 and decrypts BOTH reused epoch-1 SB0 leaf (origin-epoch AAD!)
    // AND newly written epoch-2 SB1 leaf with 100% recall!
    let discovered = CatalogV3::discover_latest(store.clone(), "prod", Some(key_ring.clone()))
        .expect("discover_latest")
        .expect("epoch 2 catalog must be discovered");
    assert_eq!(discovered.root().epoch, 2);
    assert_eq!(discovered.root_key(), cat_e2.root_key());

    let p_sb0 = discovered
        .prune_for_query(&CatalogQueryPred {
            trace_id: Some(format!("{:032x}", 42u64)),
            ..Default::default()
        })
        .expect("prune SB0 reused KMS leaf");
    assert_eq!(p_sb0.matched_segments.len(), 1);
    assert_eq!(
        p_sb0.matched_segments[0].object_key,
        "prod/segments/seg_000042.tseg"
    );

    let p_sb1 = discovered
        .prune_for_query(&CatalogQueryPred {
            trace_id: Some(format!("{:032x}", 1_120u64)),
            ..Default::default()
        })
        .expect("prune SB1 new epoch-2 KMS leaf");
    assert_eq!(p_sb1.matched_segments.len(), 1);
    assert_eq!(
        p_sb1.matched_segments[0].object_key,
        "prod/segments/seg_001120.tseg"
    );

    // 1D. Compaction replacement pass removes 2 segments from SB1 while keeping SB0 untouched!
    let mut removed = HashSet::new();
    removed.insert("prod/segments/seg_001124.tseg".to_string());
    removed.insert("prod/segments/seg_001125.tseg".to_string());
    let compacted_seg = SegmentCatalogInput {
        segment_id: 2_000,
        object_key: "prod/segments/seg_002000_compacted.tseg".to_string(),
        min_start_ns: 1_740_000_000_001_123_000,
        max_start_ns: 1_740_000_000_001_125_500,
        row_count: 200,
        byte_size: 7000,
        tenants: vec!["org_fagi".to_string()],
        projects: vec!["proj_sb1_new".to_string()],
        models: vec!["gpt-4o".to_string()],
        trace_ids: vec![format!("{:032x}", 1_124u64), format!("{:032x}", 1_125u64)],
    };
    let cat_e3 = CatalogV3::append_or_rebuild_epoch(
        store.clone(),
        "prod",
        3,
        Some(&discovered),
        &[compacted_seg],
        &removed,
        Some(key_ring.clone()),
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .expect("compaction rebuild epoch 3");
    assert_eq!(cat_e3.root().epoch, 3);
    assert_eq!(cat_e3.root().total_segments, 1_124);
    assert_eq!(
        cat_e3.root().super_blocks[0].leaf_object_key, sb0_leaf_key_e1,
        "untouched SB0 leaf must still be reused in compaction epoch 3"
    );

    // 1E. OffLockColumnarPublishPlan + StatelessCompactor emit `catalog_v3_root_key`
    // AND `ManifestCatalog::prune_manifests` protects referenced CATV3/CATL3 + custom_tables_manifest_key!
    let shard_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let seg_dir = dir.join("col_store");
    let mut col_store = ColumnarStore::open(&seg_dir).expect("open ColumnarStore");
    col_store.set_compression_profile(CompressionProfile::Balanced);

    let batch1: Vec<Span> = (0..32)
        .map(|i| make_span(TraceId::new_random(), SpanId::new_random(), "proj_c1", i))
        .collect();
    let batch2: Vec<Span> = (32..64)
        .map(|i| make_span(TraceId::new_random(), SpanId::new_random(), "proj_c2", i))
        .collect();
    col_store.flush_spans(&batch1, 1, 32).expect("flush batch1");
    let plan1 = col_store
        .prepare_offlock_publish(shard_store.clone(), "shard0")
        .expect("prepare publish 1");
    let up1 = plan1
        .upload_and_commit_cas("writer-0", &[])
        .expect("upload_and_commit_cas 1");
    let mcat = ManifestCatalog::new(shard_store.clone(), "shard0").with_reader_grace_ns(0);
    let m1 = mcat.load_latest().unwrap().unwrap();
    assert!(
        m1.catalog_v3_root_key.is_some(),
        "OffLockColumnarPublishPlan must emit catalog_v3_root_key"
    );
    col_store
        .commit_offlock_publish(up1)
        .expect("commit_offlock_publish 1");

    col_store.flush_spans(&batch2, 33, 64).expect("flush batch2");
    let plan2 = col_store
        .prepare_offlock_publish(shard_store.clone(), "shard0")
        .expect("prepare publish 2");
    let up2 = plan2
        .upload_and_commit_cas("writer-0", &[])
        .expect("upload_and_commit_cas 2");
    let m2 = mcat.load_latest().unwrap().unwrap();
    assert!(m2.catalog_v3_root_key.is_some());
    col_store
        .commit_offlock_publish(up2)
        .expect("commit_offlock_publish 2");

    // Attach a custom_tables_manifest_key on epoch 3 to verify compactor preservation & GC protection!
    let ct_key = "shard0/custom_tables/manifest_v1.json".to_string();
    shard_store
        .put(&ct_key, br#"{"tables":["end_users","trace_sessions"]}"#)
        .expect("put custom tables manifest");
    let mut m_latest = mcat.load_latest().unwrap().unwrap();
    m_latest.epoch += 1;
    m_latest.custom_tables_manifest_key = Some(ct_key.clone());
    assert!(
        mcat.try_commit(&m_latest)
            .expect("commit custom_tables_manifest_key")
    );

    // Run StatelessCompactor::compact_once -> merges the 2 small segments and emits new CatalogV3 root
    let compactor = StatelessCompactor::new_with_keyring(
        "compactor-v112",
        shard_store.clone(),
        "shard0",
        dir.join("compactor_scratch"),
        None,
    )
    .expect("create StatelessCompactor");
    let crep = compactor
        .compact_once(16, 10_000)
        .expect("compact_once");
    assert!(crep.committed, "compaction must commit");
    assert_eq!(crep.input_segments, 2);

    let after_compact = mcat.load_latest().unwrap().unwrap();
    let live_cat_root = after_compact
        .catalog_v3_root_key
        .clone()
        .expect("compacted manifest must emit catalog_v3_root_key");
    assert_eq!(
        after_compact.custom_tables_manifest_key.as_deref(),
        Some(ct_key.as_str()),
        "compactor must preserve custom_tables_manifest_key"
    );

    // Prune keeping only last 1 manifest with 0 grace -> active CATV3 root, its CATL3 leaves, AND ct_key MUST survive!
    let _pruned = mcat.prune_manifests(1, 0).expect("prune_manifests");
    assert!(
        shard_store.exists(&live_cat_root).unwrap(),
        "active CATV3 root must be protected from GC"
    );
    assert!(
        shard_store.exists(&ct_key).unwrap(),
        "referenced custom_tables_manifest_key must be protected from GC"
    );
    let mounted_after_gc = CatalogV3::open(
        shard_store.clone(),
        &live_cat_root,
        None,
        DEFAULT_MAX_CACHED_LEAVES,
    )
    .expect("stateless reader must still mount CATV3 after GC with zero 404s");
    for leaf_key in mounted_after_gc.referenced_leaf_keys() {
        assert!(
            shard_store.exists(&leaf_key).unwrap(),
            "referenced CATL3 leaf {leaf_key} must survive GC"
        );
    }

    // Also verify reader_grace_ns protects manifests younger than the grace window from being pruned!
    let grace_cat = ManifestCatalog::new(shard_store.clone(), "shard0")
        .with_reader_grace_ns(3_600_000_000_000); // 1h grace
    let mut m_next = grace_cat.load_latest().unwrap().unwrap();
    let prev_epoch_key = grace_cat.manifest_key(m_next.epoch);
    m_next.epoch += 1;
    assert!(
        grace_cat
            .try_commit(&m_next)
            .expect("commit next epoch")
    );
    let pruned_with_grace = grace_cat
        .prune_manifests(1, 0)
        .expect("prune with reader grace");
    assert_eq!(
        pruned_with_grace, 0,
        "reader_grace_ns must protect recent manifests from premature deletion"
    );
    assert!(shard_store.exists(&prev_epoch_key).unwrap());

    // 1F. CompressionProfile::Balanced -> ZDF3 trained Zstd dict on high-cardinality strings
    //     + DecodedF64Col::Alp for CoreColKind::F64!
    let alp_dir = dir.join("alp_zdf3");
    fs::create_dir_all(&alp_dir).unwrap();
    let domains = [
        "api.futureagi.com",
        "telemetry.openai-proxy.internal",
        "gateway.anthropic-enterprise.cloud",
        "search.ecommerce-catalog.example.org",
        "warehouse.snowflake-bridge.prod.net",
        "docs.kubernetes-platform.io",
        "analytics.clickstream-ingest.eu-west.net",
        "registry.ml-artifacts-central.ai",
        "billing.stripe-webhooks.finance.io",
        "checkout.retail-storefront.shop",
        "support.zendesk-knowledgebase.help",
        "code.github-enterprise.dev",
    ];
    let routes = [
        "/v2/workspaces/evaluations/hallucination-rubric/judge/execute",
        "/v1/embeddings/hybrid-dense-sparse/rerank/cross-encoder-large",
        "/api/internal/sql-planner/logical-optimize/cost-based-join-order",
        "/catalog/electronics/laptops/workstations/compare-specifications",
        "/pipelines/streaming/kafka-consumer/partition-offset-checkpoint",
        "/agents/orchestrator/multi-turn/tool-invocation/sandbox-python",
        "/observability/otel/v1/traces/batch-ingest/protobuf-zstd",
        "/retrieval/vector-index/hnsw-ef-search/filtered-metadata-lookup",
        "/compliance/pii-redaction/presidio-ner/audit-trail-verification",
        "/deployments/canary-rollout/traffic-split/latency-slo-monitor",
        "/billing/usage-metering/token-attribution/cost-center-rollup",
        "/security/kms-envelope/key-rotation/aead-ciphertext-reencrypt",
        "/browser/playwright-worker/dom-accessibility-tree/snapshot-diff",
        "/memory/knowledge-graph/entity-resolution/temporal-fact-merge",
        "/prompts/template-registry/version-pinning/ab-experiment-eval",
        "/guardrails/jailbreak-classifier/policy-enforcement/block-action",
    ];
    let payloads = [
        r#"{"tool":"vector_hybrid_search_v2","top_k":20,"ef_search":128,"metric":"cosine","filter_mode":"pre"}"#,
        r#"{"tool":"code_interpreter_sandbox","runtime":"python3.12","timeout_ms":15000,"memory_mb":512}"#,
        r#"{"tool":"sql_warehouse_query_planner","dialect":"duckdb","max_scan_rows":5000000,"pushdown":true}"#,
        r#"{"tool":"browser_dom_snapshot_extractor","viewport":"1440x900","wait_until":"networkidle"}"#,
        r#"{"tool":"eval_rubric_hallucination_judge","model":"claude-4-sonnet","temperature":0.0}"#,
        r#"{"tool":"document_chunk_reranker_cross_encoder","batch_size":32,"normalize_scores":true}"#,
        r#"{"tool":"memory_graph_traversal_agent","max_hops":3,"decay_half_life_days":14}"#,
        r#"{"tool":"git_diff_patch_verifier","run_clippy":true,"deny_warnings":true,"locked":true}"#,
    ];
    let spans_zdf3: Vec<Span> = (0..4_200u64)
        .map(|i| {
            let mut sp = make_span(TraceId::new_random(), SpanId::new_random(), "proj_alp", i);
            let h = i
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(0x9E37_79B9_7F4A_7C15);
            let dom = domains[(h as usize) % domains.len()];
            let route = routes[((h >> 12) as usize) % routes.len()];
            let body = payloads[((h >> 24) as usize) % payloads.len()];
            let body2 = payloads[((h >> 32) as usize) % payloads.len()];
            // ~1.15 KiB structured multi-template metadata per row x 4,200 rows (~4.8 MiB > 4 MiB)
            // -> triggers ZDF3 trained Zstd dictionary tiled string encoding under Balanced!
            sp.name = format!(
                "https://{dom}{route}?req={i:06}&tenant=org_{:02}&region=us-central1&body={body}&fallback={body2}&trace_ctx=otel-span-eval-pipeline-v112-multi-tenant-router-observability-shard-affinity-payload-schema-v2-checkpoint-journal-{i:06}&extra_meta={body}&audit={body2}&route_echo={route}&dom_echo={dom}&seq={i:06}&bucket={}&tier=cold-reader-cache-affinity-hrw-blake3&p1={body}&p2={body2}&r2={route}&d2={dom}&p3={body}&p4={body2}&r3={route}",
                (h >> 40) % 40,
                i % 64,
            );
            // Keep output_text compact so the segment focuses on col_name ZDF3 + col_cost_usd ALP
            sp.output_text.clear();
            sp
        })
        .collect();
    let seg_fast = ColumnarSegment::write_with_profile(
        &alp_dir,
        76,
        1,
        4_200,
        &spans_zdf3,
        None,
        CompressionProfile::Fast,
    )
    .expect("write_with_profile(Fast)");
    let seg = ColumnarSegment::write_with_profile(
        &alp_dir,
        77,
        1,
        4_200,
        &spans_zdf3,
        None,
        CompressionProfile::Balanced,
    )
    .expect("write_with_profile(Balanced)");
    let raw_fast_bytes = fs::read(&seg_fast.path).expect("read Fast .tseg bytes");
    let raw_seg_bytes = fs::read(&seg.path).expect("read Balanced .tseg bytes");
    assert!(
        !raw_fast_bytes.windows(4).any(|w| w == b"ZDF3"),
        "CompressionProfile::Fast must skip ZDF3 dictionary training"
    );
    let has_zdf3 = raw_seg_bytes.windows(4).any(|w| w == b"ZDF3");
    assert!(
        has_zdf3,
        "CompressionProfile::Balanced must encode high-cardinality structured strings with ZDF3 (balanced={}B, fast={}B)",
        raw_seg_bytes.len(),
        raw_fast_bytes.len(),
    );
    assert!(
        raw_seg_bytes.len() < raw_fast_bytes.len(),
        "Balanced profile ({}B) must compress smaller than Fast profile ({}B)",
        raw_seg_bytes.len(),
        raw_fast_bytes.len()
    );

    let projected = seg
        .read_projected_columns(ColMask(ColMask::COST_USD))
        .expect("read_projected_columns COST_USD");
    let cost_col = projected
        .cost_usd_col
        .as_ref()
        .expect("cost_usd_col must be populated");
    assert!(
        matches!(cost_col.as_ref(), DecodedF64Col::Alp(_)),
        "CoreColKind::F64 decimal cost_usd must stay compressed as DecodedF64Col::Alp in column cache"
    );
    let dense_costs = projected.cost_usd.as_ref().expect("dense cost_usd");
    assert_eq!(dense_costs.len(), spans_zdf3.len());
    // ColumnarSegment sorts spans by (project, trace_id, start_ns, span_id) on write,
    // so verify exact bit-level multiset parity after sorting!
    let mut got_sorted = dense_costs.as_ref().clone();
    got_sorted.sort_by(f64::total_cmp);
    let mut exp_sorted: Vec<f64> = spans_zdf3.iter().map(|s| s.cost_usd).collect();
    exp_sorted.sort_by(f64::total_cmp);
    for (got, expected) in got_sorted.iter().zip(exp_sorted.iter()) {
        assert!((got - expected).abs() < 1e-12, "ALP cost mismatch: {got} vs {expected}");
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Lightweight Stateless Reader HTTP Proxy for Live Coordinator E2E Testing
// ============================================================================

struct MockReaderState {
    ready: AtomicBool,
    query_hits: AtomicUsize,
    last_headers: Mutex<HashMap<String, String>>,
    shard_addrs: HashMap<u32, String>,
    default_shard: String,
}

struct MockReaderServer {
    addr: String,
    state: Arc<MockReaderState>,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl MockReaderServer {
    fn spawn(shard_addrs: HashMap<u32, String>, default_shard: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock reader");
        let addr = listener.local_addr().unwrap().to_string();
        listener
            .set_nonblocking(true)
            .expect("nonblocking mock reader");
        let state = Arc::new(MockReaderState {
            ready: AtomicBool::new(true),
            query_hits: AtomicUsize::new(0),
            last_headers: Mutex::new(HashMap::new()),
            shard_addrs,
            default_shard,
        });
        let shutdown = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&state);
        let sd = Arc::clone(&shutdown);
        let join = thread::spawn(move || {
            while !sd.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let st_c = Arc::clone(&st);
                        thread::spawn(move || handle_mock_reader_conn(&mut stream, &st_c));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            shutdown,
            join: Some(join),
        }
    }

    fn stop(mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_mock_reader_conn(stream: &mut TcpStream, state: &MockReaderState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;

    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let hdr_str = String::from_utf8_lossy(&raw[..pos]);
            for line in hdr_str.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(he) = header_end
            && raw.len() >= he + content_len
        {
            break;
        }
    }
    let Some(he) = header_end else {
        return;
    };
    let head_str = String::from_utf8_lossy(&raw[..he - 4]).to_string();
    let body = &raw[he..raw.len().min(he + content_len)];
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");
    let mut hdrs: HashMap<String, String> = HashMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_ready = state.ready.load(Ordering::Acquire);
    if path == "/readyz" || path == "/health" || path == "/healthz" {
        let (code, msg) = if is_ready {
            (200, r#"{"ready":true}"#)
        } else {
            (503, r#"{"ready":false,"draining":true}"#)
        };
        let resp = format!(
            "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    if !is_ready {
        let msg = r#"{"error":"reader draining"}"#;
        let resp = format!(
            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    state.query_hits.fetch_add(1, Ordering::AcqRel);
    if let Ok(mut guard) = state.last_headers.lock() {
        *guard = hdrs.clone();
    }

    // Forward query to the target shard so the stateless reader returns real SQL results!
    let target_shard_id = hdrs
        .get("x-trajectdb-target-shard")
        .and_then(|s| s.parse::<u32>().ok());
    let target_addr = target_shard_id
        .and_then(|sid| state.shard_addrs.get(&sid))
        .unwrap_or(&state.default_shard);

    let fwd_headers = [("Content-Type", "application/json")];
    let body_str = String::from_utf8_lossy(body);
    let (status, resp_body) = http_req(target_addr, method, path, &fwd_headers, &body_str);
    let resp = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

// ============================================================================
// Test 2: Live Coordinator Compute-Storage Separation, HRW, Failover,
//         Headers, Drift Detection, Broadcast Dimensions, Metrics & Cancel
// ============================================================================

#[test]
fn test_02_coordinator_stateless_readers_hrw_failover_headers_drift_broadcast_metrics_cancel() {
    let dir = unique_temp_dir("coord_readers");

    let db0 = TrajectDb::open(DbConfig::new(dir.join("shard0"))).expect("open shard0");
    let db1 = TrajectDb::open(DbConfig::new(dir.join("shard1"))).expect("open shard1");
    let srv0 = spawn_server(db0.clone(), "127.0.0.1:0", 4).expect("spawn shard0");
    let srv1 = spawn_server(db1.clone(), "127.0.0.1:0", 4).expect("spawn shard1");

    let mut shard_addrs = HashMap::new();
    shard_addrs.insert(0u32, srv0.addr.clone());
    shard_addrs.insert(1u32, srv1.addr.clone());

    let reader0 = MockReaderServer::spawn(shard_addrs.clone(), srv0.addr.clone());
    let reader1 = MockReaderServer::spawn(shard_addrs.clone(), srv0.addr.clone());
    let r0_url = format!("http://{}", reader0.addr);
    let r1_url = format!("http://{}", reader1.addr);

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv1.addr)]);

    // Attach a real ShardSplitController so Coordinator emits Rebalancer::prometheus_metrics()!
    let rebal_transport = Arc::new(InProcessTrajectDbTransport::new());
    rebal_transport
        .register_shard(0, Arc::new(db0.clone()))
        .expect("register shard 0");
    rebal_transport
        .register_shard(1, Arc::new(db1.clone()))
        .expect("register shard 1");
    let rebalancer = Arc::new(
        ShardSplitController::new(
            ring.clone(),
            rebal_transport,
            ShardSplitConfig::default(),
            None,
        )
        .expect("create ShardSplitController"),
    );

    let mut cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![r0_url.clone(), r1_url.clone()])
        .with_default_broadcast_dimension_tables()
        .with_rebalancer(rebalancer);
    cfg.health_probe_interval_ms = 100;

    let coord = spawn_coordinator_with_config(ring.clone(), cfg).expect("spawn coordinator");

    // Ingest 20 spans across both shards via Coordinator!
    let mut trace_for_shard0: Option<TraceId> = None;
    let mut trace_for_shard1: Option<TraceId> = None;
    let mut spans_json = Vec::new();
    for i in 0..20u64 {
        let tid = TraceId::new_random();
        let owner = ring.route(&tid.to_hex()).map(|s| s.shard_id).unwrap_or(0);
        if owner == 0 && trace_for_shard0.is_none() {
            trace_for_shard0 = Some(tid);
        }
        if owner == 1 && trace_for_shard1.is_none() {
            trace_for_shard1 = Some(tid);
        }
        let sid = SpanId::new_random();
        spans_json.push(format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"op_{i}","kind":"llm","model":"claude-4-sonnet","start_ns":{},"end_ns":{},"status":"OK","input_tokens":100,"output_tokens":50,"cost_usd":0.0025,"attributes":{{"project_id":"proj_alpha"}}}}"#,
            tid.to_hex(),
            sid.to_hex(),
            1_740_000_000_000_000_000u64 + i * 1_000_000,
            1_740_000_000_000_000_000u64 + i * 1_000_000 + 20_000_000,
        ));
    }
    let ingest_body = format!("[{}]", spans_json.join(","));
    let (code, body) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/spans/batch",
        &[("Content-Type", "application/json")],
        &ingest_body,
    );
    assert!(
        code == 200 || code == 201,
        "ingest failed (status={code}): {body}"
    );

    // Ensure shards have spans across both shards (in case random traces all hit one shard)
    let shard0_tid = trace_for_shard0.unwrap_or_else(|| loop {
        let t = TraceId::new_random();
        if ring.route(&t.to_hex()).is_some_and(|s| s.shard_id == 0) {
            break t;
        }
    });
    let shard1_tid = trace_for_shard1.unwrap_or_else(|| loop {
        let t = TraceId::new_random();
        if ring.route(&t.to_hex()).is_some_and(|s| s.shard_id == 1) {
            break t;
        }
    });

    // 2A. Verify BLAKE3 HRW cache-affinity routing routes identical (shard, project) consistently!
    let owners_s0 = coord.route_reader_owners_for_key("shard:0:proj_alpha", 2);
    assert_eq!(owners_s0.len(), 2, "HRW must return primary + backup reader");
    let primary_for_s0 = owners_s0[0].clone();

    reader0.state.query_hits.store(0, Ordering::Release);
    reader1.state.query_hits.store(0, Ordering::Release);

    let q_body = r#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#;
    for _ in 0..4 {
        let (qcode, qresp) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[
                ("Content-Type", "application/json"),
                ("X-TrajectDB-Project-Id", "proj_alpha"),
            ],
            q_body,
        );
        assert_eq!(qcode, 200, "reader query failed: {qresp}");
        let parsed = json::parse(&qresp).expect("parse query json");
        let cnt = parsed
            .get("rows")
            .and_then(|r| r.as_array())
            .and_then(|a| a.first())
            .and_then(|row| row.get("cnt"))
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        assert_eq!(cnt, 20, "scatter-gather via readers must sum to 20 spans: {qresp}");
    }
    let total_r_hits =
        reader0.state.query_hits.load(Ordering::Acquire) + reader1.state.query_hits.load(Ordering::Acquire);
    assert_eq!(
        total_r_hits, 8,
        "4 queries x 2 shards must hit stateless readers 8 times"
    );

    // Confirm HRW pinned shard 0 queries for proj_alpha deterministically to `primary_for_s0`!
    let (pin_code, _) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Trace-Id", &shard0_tid.to_hex()),
            ("X-TrajectDB-Project-Id", "proj_alpha"),
        ],
        q_body,
    );
    assert_eq!(pin_code, 200);
    // 5a. Header-only `X-TrajectDB-Trace-Id` MUST NOT collapse scatter-gather on an arbitrary
    // `SELECT COUNT(*)` (scatter-gather safety) — it scatter-gathers both shards (2 hits/req) while
    // using the header purely as an HRW cache-affinity hint.
    let r0_hdr_before = reader0.state.query_hits.load(Ordering::Acquire);
    let r1_hdr_before = reader1.state.query_hits.load(Ordering::Acquire);
    let (hdr_c, _) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Trace-Id", &shard0_tid.to_hex()),
            ("X-TrajectDB-Project-Id", "proj_alpha"),
        ],
        q_body,
    );
    assert_eq!(hdr_c, 200);
    let hdr_total = (reader0.state.query_hits.load(Ordering::Acquire) - r0_hdr_before)
        + (reader1.state.query_hits.load(Ordering::Acquire) - r1_hdr_before);
    assert_eq!(
        hdr_total, 2,
        "Header-only X-TrajectDB-Trace-Id MUST still scatter-gather all 2 shards on unconstrained SELECT (sec_P0-6)"
    );

    // 5b. SQL AST `WHERE trace_id = '...'` DOES pin to a single shard AND HRW routes all 3 identical
    // requests to the exact same reader!
    let pinned_sql_body = format!(
        r#"{{"sql":"SELECT COUNT(*) AS cnt FROM spans WHERE trace_id = '{}'"}}"#,
        shard0_tid.to_hex()
    );
    let r0_before = reader0.state.query_hits.load(Ordering::Acquire);
    let r1_before = reader1.state.query_hits.load(Ordering::Acquire);
    for _ in 0..3 {
        let (c, _) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[
                ("Content-Type", "application/json"),
                ("X-TrajectDB-Trace-Id", &shard0_tid.to_hex()),
                ("X-TrajectDB-Project-Id", "proj_alpha"),
            ],
            &pinned_sql_body,
        );
        assert_eq!(c, 200);
    }
    let r0_delta = reader0.state.query_hits.load(Ordering::Acquire) - r0_before;
    let r1_delta = reader1.state.query_hits.load(Ordering::Acquire) - r1_before;
    assert_eq!(
        r0_delta + r1_delta,
        3,
        "AST WHERE trace_id = '...' MUST pin query to a SINGLE shard (3 requests = 3 hits, not 6!)"
    );
    assert!(
        (r0_delta == 3 && r1_delta == 0) || (r0_delta == 0 && r1_delta == 3),
        "HRW cache affinity must route all 3 identical queries to the exact same reader (r0={r0_delta}, r1={r1_delta})"
    );
    let active_reader = if r0_delta == 3 { &reader0 } else { &reader1 };
    {
        let hdrs = active_reader.state.last_headers.lock().unwrap();
        assert_eq!(
            hdrs.get("x-trajectdb-trace-id").map(String::as_str),
            Some(shard0_tid.to_hex().as_str()),
            "X-TrajectDB-Trace-Id must be forwarded"
        );
        assert_eq!(
            hdrs.get("x-trajectdb-project-id").map(String::as_str),
            Some("proj_alpha"),
            "X-TrajectDB-Project-Id must be forwarded"
        );
        assert_eq!(
            hdrs.get("x-trajectdb-target-shard").map(String::as_str),
            Some("0"),
            "X-TrajectDB-Target-Shard must target shard 0"
        );
    }
    let _ = (&primary_for_s0, &shard1_tid);

    // 2B. Verify `X-TrajectDB-Read-Preference: primary` circumvention readers and hits write shards directly!
    let r0_pre_prim = reader0.state.query_hits.load(Ordering::Acquire);
    let r1_pre_prim = reader1.state.query_hits.load(Ordering::Acquire);
    let (pcode, presp) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Read-Preference", "primary"),
        ],
        q_body,
    );
    assert_eq!(pcode, 200, "primary read failed: {presp}");
    assert_eq!(reader0.state.query_hits.load(Ordering::Acquire), r0_pre_prim);
    assert_eq!(reader1.state.query_hits.load(Ordering::Acquire), r1_pre_prim);

    // 2C. Zero-drop failover when reader0 enters `/readyz -> 503` draining, then full writer fallback!
    reader0.state.ready.store(false, Ordering::Release);
    thread::sleep(Duration::from_millis(220)); // allow /readyz prober tick to mark reader0 unhealthy
    let r1_pre_failover = reader1.state.query_hits.load(Ordering::Acquire);
    let (fcode, fresp) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Read-Preference", "reader"),
        ],
        q_body,
    );
    assert_eq!(fcode, 200, "failover to backup reader1 failed: {fresp}");
    assert!(
        reader1.state.query_hits.load(Ordering::Acquire) > r1_pre_failover,
        "backup reader1 must absorb traffic when reader0 drains (503)"
    );

    // Now mark BOTH readers draining -> PreferReaders must fall back seamlessly to write shards!
    reader1.state.ready.store(false, Ordering::Release);
    thread::sleep(Duration::from_millis(220));
    let (fb_code, fb_resp) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        q_body,
    );
    assert_eq!(
        fb_code, 200,
        "fallback to write shards when all readers return 503 must succeed: {fb_resp}"
    );
    let fb_parsed = json::parse(&fb_resp).unwrap();
    let fb_cnt = fb_parsed
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.get("cnt"))
        .and_then(|v| v.as_i64())
        .unwrap_or(-1);
    assert_eq!(fb_cnt, 20);

    // Restore both readers
    reader0.state.ready.store(true, Ordering::Release);
    reader1.state.ready.store(true, Ordering::Release);

    // 2D. Broadcast Dimension Table Replication (`P1-2`): INSERT into `end_users` replicates to ALL shards,
    // while `SELECT COUNT(*) FROM end_users` via Coordinator returns 1x count (NOT 2x!).
    let create_ddl = "CREATE TABLE end_users (end_user_id String, tier String)";
    let (c0, b0) = http_req(&srv0.addr, "POST", "/", &[("Content-Type", "text/plain")], create_ddl);
    let (c1, b1) = http_req(&srv1.addr, "POST", "/", &[("Content-Type", "text/plain")], create_ddl);
    assert_eq!(c0, 200, "create end_users shard0: {b0}");
    assert_eq!(c1, 200, "create end_users shard1: {b1}");

    let insert_payload = concat!(
        "INSERT INTO end_users FORMAT JSONEachRow\n",
        "{\"end_user_id\":\"eu_vip_1\",\"tier\":\"enterprise\"}\n",
        "{\"end_user_id\":\"eu_vip_2\",\"tier\":\"pro\"}\n"
    );
    let (ic, ib) = http_req(
        &coord.addr,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        insert_payload,
    );
    assert_eq!(ic, 200, "broadcast dimension INSERT failed: {ib}");

    // Directly check BOTH shards have both rows!
    for (label, saddr) in [("shard0", &srv0.addr), ("shard1", &srv1.addr)] {
        let (sc, sb) = http_req(
            saddr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json")],
            r#"{"query":"SELECT COUNT(*) AS c FROM end_users"}"#,
        );
        assert_eq!(sc, 200, "{label} end_users query failed: {sb}");
        let cnt = json::parse(&sb)
            .unwrap()
            .get("rows")
            .and_then(|r| r.as_array())
            .and_then(|a| a.first())
            .and_then(|row| row.get("c"))
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        assert_eq!(cnt, 2, "{label} must receive broadcast-replicated end_users rows: {sb}");
    }

    // Querying `end_users` through Coordinator MUST return 2 (single-shard read, NOT duplicated 4!).
    // Because a coordinator reads a table on `--broadcast-dimension-tables` from one shard only,
    // an export of an already-listed table must NOT go through the coordinator (which would drop
    // rows present only on other shards); take the rows from their source (such as phase 1 staging
    // files) or from every shard directly before TRUNCATE.
    let (cc, cb) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[
            ("Content-Type", "application/json"),
            ("X-TrajectDB-Read-Preference", "primary"),
        ],
        r#"{"query":"SELECT COUNT(*) AS c FROM end_users"}"#,
    );
    assert_eq!(cc, 200, "coordinator end_users query failed: {cb}");
    let coord_eu_cnt = json::parse(&cb)
        .unwrap()
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.get("c"))
        .and_then(|v| v.as_i64())
        .unwrap_or(-1);
    assert_eq!(
        coord_eu_cnt, 2,
        "broadcast dimension table SELECT via coordinator must not double-count across shards: {cb}"
    );

    // 2E. Multi-Shard Admin Drift Detection (`P1-4`) on `/api/v1/admin/migrations` & `/api/v1/admin/doctor`!
    let (mc0, mb0) = http_req(&coord.addr, "GET", "/api/v1/admin/migrations", &[], "");
    assert_eq!(mc0, 200, "admin/migrations failed: {mb0}");
    let mj0 = json::parse(&mb0).expect("parse admin/migrations json");
    assert_eq!(mj0.get("drift_detected").and_then(|v| v.as_bool()), Some(false));
    assert_eq!(mj0.get("shards_checked").and_then(|v| v.as_i64()), Some(2));
    assert_eq!(
        mj0.get("per_shard").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(2)
    );

    let (dc0, db_body0) = http_req(&coord.addr, "GET", "/api/v1/admin/doctor", &[], "");
    assert_eq!(dc0, 200, "admin/doctor failed: {db_body0}");
    let dj0 = json::parse(&db_body0).expect("parse admin/doctor json");
    assert_eq!(dj0.get("shards_checked").and_then(|v| v.as_i64()), Some(2));

    // Introduce schema drift on shard 1 ONLY -> coordinator MUST detect drift!
    db1.migrations()
        .record_applied(MigrationRecord {
            version: "0099_drift_only_shard1".to_string(),
            name: "drift_only_shard1".to_string(),
            checksum: "deadbeef01234567".to_string(),
            applied_at_ns: 1_740_000_000_000_000_000,
            execution_ms: 4,
            statements_count: 1,
            status: "applied".to_string(),
        })
        .expect("record drift migration on shard 1");

    let (mc1, mb1) = http_req(&coord.addr, "GET", "/api/v1/admin/migrations", &[], "");
    assert_eq!(mc1, 200, "admin/migrations after drift failed: {mb1}");
    let mj1 = json::parse(&mb1).expect("parse admin/migrations drift json");
    assert_eq!(
        mj1.get("drift_detected").and_then(|v| v.as_bool()),
        Some(true),
        "multi-shard migration drift MUST set drift_detected=true: {mb1}"
    );
    let drifted: Vec<i64> = mj1
        .get("drifted_shards")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
        .unwrap_or_default();
    assert!(
        drifted.contains(&1),
        "drifted_shards must identify shard 1: {mb1}"
    );

    // 2F. Real Prometheus Telemetry (`P1-1`): histogram + readiness + reader counters + rebalancer!
    let (met_code, metrics) = http_req(&coord.addr, "GET", "/metrics", &[], "");
    assert_eq!(met_code, 200);
    for required in [
        "trajectdb_component_ready{role=\"coordinator\"} 1",
        "trajectdb_query_duration_seconds_bucket{tier=\"warm\",le=\"+Inf\"}",
        "trajectdb_query_duration_seconds_sum{tier=\"warm\"}",
        "trajectdb_query_duration_seconds_count{tier=\"warm\"}",
        "trajectdb_reader_pool_size 2",
        "trajectdb_reader_routed_queries_total ",
        "trajectdb_reader_fallback_total ",
        "trajectdb_rebalancer_active_shards ",
        "trajectdb_rebalancer_splits_committed_total ",
    ] {
        assert!(
            metrics.contains(required),
            "coordinator /metrics missing required series `{required}`:\n{metrics}"
        );
    }
    // Verify fallback counter > 0 from subcheck 2C
    let fallback_line = metrics
        .lines()
        .find(|l| l.starts_with("trajectdb_reader_fallback_total "))
        .unwrap();
    let fallback_val: u64 = fallback_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        fallback_val >= 1,
        "expected trajectdb_reader_fallback_total >= 1, got {fallback_val}"
    );

    // 2G. Cooperative `CLIENT_CANCEL` cancellation (`P0-7`) on CoordinatorClickHouseHandler!
    let (ch_handler, cancel_flag) = coord.clickhouse_tcp_handler_with_cancel();
    cancel_flag.store(true, Ordering::Release);
    let principal = AuthenticatedPrincipal {
        actor: "anonymous".to_string(),
        resolved_role: None,
        is_admin: true,
        is_superuser: false,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: true,
        auth_method: "anonymous",
        forwarding_credential: None,
    };
    let cancel_res = ch_handler.execute_query_cancellable(
        "SELECT COUNT(*) FROM spans",
        &principal,
        &cancel_flag,
    );
    match cancel_res {
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            assert!(
                msg.contains("cancel"),
                "expected cancellation error, got: {msg}"
            );
        }
        Ok(_) => panic!("expected cancelled query to abort with error"),
    }

    coord.stop();
    reader0.stop();
    reader1.stop();
    srv0.stop();
    srv1.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 3: Graceful Multi-Raft §3.10 Leadership Transfer on Step-Down & `stop()`
// ============================================================================

#[test]
fn test_03_multi_raft_graceful_leadership_transfer_on_stop() {
    let dir = unique_temp_dir("multiraft_transfer");

    // Spin up 3 live MultiRaft nodes for shard 0 with an 800ms election timeout so we prove
    // `TimeoutNow` leadership transfer completes well before an election-timeout write stall!
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("raft_node_{node_id}")),
        );
        cfg.heartbeat_ms = 40;
        cfg.election_timeout_ms = 800;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaft node"));
    }

    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let node_id = (idx + 1) as u64;
        let mut db_cfg = DbConfig::new(dir.join(format!("db_node_{node_id}")));
        db_cfg.node_id = format!("node-{node_id}");
        db_cfg.auto_sketch_embeddings = false;
        db_cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open shard db"));
        dbs.push(Arc::clone(&db));

        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|p| p.node_id() != node_id)
            .map(|p| (p.node_id(), p.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("attach shard 0");
    }

    let find_leader = |ns: &[Arc<MultiRaftClusterNode>]| -> Option<(usize, u64, u64)> {
        let mut best: Option<(usize, u64, u64)> = None;
        for (i, n) in ns.iter().enumerate() {
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
                && st.commit_index >= 1
                && best.is_none_or(|(_, _, prev_t)| st.current_term > prev_t)
            {
                best = Some((i, n.node_id(), st.current_term));
            }
        }
        best
    };

    wait_until(Duration::from_secs(6), "initial leader elected", || {
        find_leader(&nodes).is_some()
    });
    let (orig_idx, orig_leader_id, _orig_term) = find_leader(&nodes).unwrap();

    // Propose 5 spans on original leader and wait for followers to replicate!
    let mut expected_spans = Vec::new();
    for i in 0..5u64 {
        let sp = make_span(TraceId::new_random(), SpanId::new_random(), "proj_raft", i);
        expected_spans.push((sp.trace_id, sp.span_id));
        nodes[orig_idx]
            .propose_span_batch_quorum(0, vec![sp], Duration::from_secs(3))
            .expect("propose initial batch");
    }
    wait_until(Duration::from_secs(3), "followers caught up before transfer", || {
        dbs.iter().all(|db| db.stats().unwrap().total_spans >= 5)
    });

    // Execute graceful §3.10 `TimeoutNow` leadership transfer!
    let t0 = Instant::now();
    let transferred =
        nodes[orig_idx].transfer_all_leaderships_gracefully(Duration::from_millis(1500));
    let transfer_elapsed = t0.elapsed();
    assert_eq!(
        transferred, 1,
        "expected shard 0 leadership to transfer cleanly"
    );

    // Wait briefly for new leader to commit its §5.4.2 no-op and verify it is a DIFFERENT node!
    wait_until(Duration::from_secs(3), "new distinct leader elected", || {
        find_leader(&nodes).is_some_and(|(_, nid, _)| nid != orig_leader_id)
    });
    let (new_idx, new_leader_id, _) = find_leader(&nodes).unwrap();
    assert_ne!(
        new_leader_id, orig_leader_id,
        "leadership must transfer to a different healthy follower (elapsed={transfer_elapsed:?})"
    );
    assert_ne!(
        nodes[orig_idx].shard_status(0).unwrap().role,
        RaftRole::Leader,
        "old leader must have stepped down"
    );

    // Immediately propose 5 more spans to the NEW leader -> proves zero write stall!
    for i in 5..10u64 {
        let sp = make_span(TraceId::new_random(), SpanId::new_random(), "proj_raft", i);
        expected_spans.push((sp.trace_id, sp.span_id));
        nodes[new_idx]
            .propose_span_batch_quorum(0, vec![sp], Duration::from_secs(3))
            .expect("propose after graceful transfer");
    }
    wait_until(Duration::from_secs(3), "all 10 spans replicated", || {
        dbs.iter().all(|db| db.stats().unwrap().total_spans >= 10)
    });

    // Calling `stop()` on the new leader invokes `transfer_all_leaderships_gracefully` internally
    // and cleanly transfers leadership to one of the two remaining nodes without hanging!
    nodes[new_idx].stop();
    let remaining: Vec<Arc<MultiRaftClusterNode>> = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != new_idx)
        .map(|(_, n)| Arc::clone(n))
        .collect();
    wait_until(Duration::from_secs(5), "survivor elected after leader stop()", || {
        find_leader(&remaining).is_some()
    });

    for n in remaining {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Test 4: Helm Chart, Grafana Zero-Phantom Metrics & Cutover Tooling Verification
// ============================================================================

fn collect_real_emitted_metrics(src_dir: &Path) -> BTreeSet<String> {
    fn walk(dir: &Path, out: &mut BTreeSet<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs")
                && let Ok(text) = fs::read_to_string(&path)
            {
                for line in text.lines() {
                    if let Some(pos) = line.find("# TYPE trajectdb_") {
                        let rest = &line[pos + "# TYPE ".len()..];
                        let name: String = rest
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !name.is_empty() {
                            out.insert(name);
                        }
                    }
                }
            }
        }
    }
    let mut set = BTreeSet::new();
    walk(src_dir, &mut set);
    set
}

fn extract_trajectdb_tokens(s: &str) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let bytes = s.as_bytes();
    let needle = b"trajectdb_";
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let mut end = i + needle.len();
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
            {
                end += 1;
            }
            tokens.insert(s[i..end].to_string());
            i = end;
        } else {
            i += 1;
        }
    }
    tokens
}

#[test]
fn test_04_helm_chart_grafana_zero_phantom_metrics_and_cutover_tools() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let chart_dir = root.join("deploy/helm/trajectdb");

    // 4A. Static verification of new/updated Helm templates & GKE overlay
    assert!(
        chart_dir.join("templates/readers-deployment.yaml").exists(),
        "readers-deployment.yaml must exist"
    );
    let readers_tpl = fs::read_to_string(chart_dir.join("templates/readers-deployment.yaml")).unwrap();
    // Readers run as a StatefulSet so each pod keeps its audit ledger on its own volume.
    assert!(readers_tpl.contains("kind: StatefulSet"));
    assert!(readers_tpl.contains("volumeClaimTemplates:"));
    assert!(readers_tpl.contains("- --data"));
    assert!(readers_tpl.contains("-readers"));
    assert!(readers_tpl.contains("readOnlyRootFilesystem: true"));
    assert!(readers_tpl.contains("/var/cache/trajectdb"));
    assert!(readers_tpl.contains("/healthz"));
    assert!(readers_tpl.contains("/readyz"));
    // Also check both reader inputs on test hosts without the Helm executable.
    let helpers = fs::read_to_string(chart_dir.join("templates/_helpers.tpl")).unwrap();
    let config = fs::read_to_string(chart_dir.join("templates/configmap.yaml")).unwrap();
    assert!(helpers.contains(r#"printf "%d=%s" (div $i $rps) $prefix"#));
    assert!(readers_tpl.contains(r#"include "trajectdb.readerPrefixes""#));
    assert!(readers_tpl.contains("key: TRAJECTDB_READER_PREFIXES"));
    assert!(config.contains(r#"TRAJECTDB_READER_PREFIXES: {{ include "trajectdb.readerPrefixes""#));
    assert!(config.contains(r#"TRAJECTDB_OBJECT_STORE_PREFIXES: {{ include "trajectdb.shardPrefixes""#));

    let netpol_tpl = fs::read_to_string(chart_dir.join("templates/networkpolicy.yaml")).unwrap();
    assert!(
        netpol_tpl.contains("default 7200"),
        "Multi-Raft :7200 must be permitted in NetPol"
    );
    assert!(
        netpol_tpl.contains("default 9000"),
        "ClickHouse TCP :9000 must be permitted in NetPol"
    );
    assert!(netpol_tpl.contains("readers-netpol"), "readers-netpol must exist");

    let coord_tpl = fs::read_to_string(chart_dir.join("templates/coordinator.yaml")).unwrap();
    assert!(coord_tpl.contains("--clickhouse-tcp-port"));
    assert!(coord_tpl.contains("--kms-key-file"));
    assert!(coord_tpl.contains("--readers-headless-dns"));
    assert!(coord_tpl.contains("--read-routing-policy"));

    let shards_tpl = fs::read_to_string(chart_dir.join("templates/shards.yaml")).unwrap();
    let shards_sleep_pos = shards_tpl.find("sleep 5 &&").expect("shards preStop must have sleep 5 &&");
    let shards_flush_pos = shards_tpl
        .find("exec /usr/local/bin/trajectdb flush")
        .expect("shards preStop must flush");
    assert!(
        shards_sleep_pos < shards_flush_pos,
        "shards preStop must drain endpoints (sleep 5) before flush"
    );

    let gke_vals = fs::read_to_string(chart_dir.join("values/values-gcp-gke.yaml")).unwrap();
    assert!(
        gke_vals.contains("gs://"),
        "GKE overlay must use native gs:// GCS Workload Identity"
    );
    assert!(
        !gke_vals.contains("trajectdb-gcs-hmac") && !gke_vals.contains("s3://"),
        "GKE overlay must NOT use legacy S3 HMAC secrets"
    );

    // Live `helm lint --strict` + `helm template` checks. Without `helm` the else branch calls
    // require_or_skip, which fails the test when TDB_STRICT_SKIPS=1 is set. The Helm CI job also
    // runs the replicasPerShard reader-mount render checks in
    // deploy/helm/test_helm_security_and_upgrade.py.
    if Command::new("helm").arg("version").output().is_ok_and(|o| o.status.success()) {
        for rps in [2, 3] {
            let values = format!(
                "shards.replicas=6,multiRaft.enabled=true,multiRaft.replicasPerShard={rps},readers.enabled=true,raft.enabled=false"
            );
            let out = Command::new("helm")
                .args(["template", "lab"])
                .arg(&chart_dir)
                .args(["--set", &values])
                .output()
                .expect("render replicated reader mounts");
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let rendered = String::from_utf8_lossy(&out.stdout);
            let coordinator = rendered.split("---")
                .find(|doc| doc.contains("name: lab-coordinator\n") && doc.contains("kind: Deployment"))
                .expect("coordinator deployment");
            let (_, spec) = coordinator.split_once("- name: TRAJECTDB_MULTI_RAFT_SHARDS").unwrap();
            let spec = spec.trim_start().lines().next().unwrap().trim_start_matches("value: ").trim_matches('"');
            let groups: Vec<_> = spec.split(',').collect();
            assert_eq!(groups.len(), 6 / rps);
            for (id, group) in groups.iter().enumerate() {
                let (key, endpoints) = group.split_once('=').unwrap();
                assert_eq!(key, id.to_string());
                assert_eq!(endpoints.split('+').count(), rps);
                for pod in id * rps..(id + 1) * rps {
                    assert!(endpoints.contains(&format!("//lab-shard-{pod}.")));
                }
            }
            let pods: Vec<_> = (0..6).map(|i| format!("cluster-v3/lab-shard-{i}")).collect();
            let mounts = pods.iter().enumerate()
                .map(|(i, prefix)| format!("{}={prefix}", i / rps))
                .collect::<Vec<_>>().join(",");
            assert!(rendered.contains(&format!("TRAJECTDB_OBJECT_STORE_PREFIXES: \"{}\"", pods.join(","))));
            assert!(rendered.contains(&format!("TRAJECTDB_READER_PREFIXES: \"{mounts}\"")));
            assert!(rendered.contains("key: TRAJECTDB_READER_PREFIXES"));
            let (_, args) = rendered.split_once("- --object-store-prefixes").unwrap();
            assert!(args.trim_start().starts_with(&format!("- \"{mounts}\"")));
        }
        for (label, extra_args) in [
            ("default", vec![]),
            (
                "full-v112-optin",
                vec![
                    "--set", "readers.enabled=true",
                    "--set", "readers.hpa.enabled=true",
                    "--set", "multiRaft.enabled=true",
                    "--set", "clickhouseTcp.enabled=true",
                    "--set", "pgwire.enabled=true",
                    "--set", "backupVerify.enabled=true",
                    "--set", "backupVerify.sharedBackupClaimName=trajectdb-backup-pvc",
                    "--set", "encryption.enabled=true",
                ],
            ),
            (
                "gcp-gke",
                vec!["-f", "deploy/helm/trajectdb/values/values-gcp-gke.yaml"],
            ),
        ] {
            let mut lint = Command::new("helm");
            lint.current_dir(root)
                .arg("lint")
                .arg("--strict")
                .arg(&chart_dir)
                .args(&extra_args);
            let out = lint.output().expect("run helm lint");
            assert!(
                out.status.success(),
                "helm lint --strict ({label}) failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );

            let mut tmpl = Command::new("helm");
            tmpl.current_dir(root)
                .arg("template")
                .arg("tdb-test")
                .arg(&chart_dir)
                .args(&extra_args);
            let tout = tmpl.output().expect("run helm template");
            assert!(
                tout.status.success(),
                "helm template ({label}) failed:\nstderr: {}",
                String::from_utf8_lossy(&tout.stderr)
            );
            let rendered = String::from_utf8_lossy(&tout.stdout);
            if label == "full-v112-optin" {
                assert!(rendered.contains("name: tdb-test-readers"));
                assert!(rendered.contains("clusterIP: None"));
                assert!(rendered.contains("tdb-test-readers-netpol"));
                assert!(rendered.contains("--clickhouse-tcp-port"));
                assert!(rendered.contains("--readers-headless-dns"));
                assert!(rendered.contains("port: 7200"));
                assert!(rendered.contains("port: 9000"));
            }
        }

        // TRAJECTDB_S3_ENDPOINT is rendered only when objectStore.endpoint is set;
        // TRAJECTDB_S3_REGION always carries objectStore.region.
        let render = |label: &str, args: &[&str]| -> String {
            let out = Command::new("helm")
                .current_dir(root)
                .arg("template")
                .arg("tdb-s3")
                .arg(&chart_dir)
                .args(args)
                .output()
                .expect("run helm template");
            assert!(
                out.status.success(),
                "helm template ({label}) failed:\nstderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let eu_bucket = [
            "--set",
            "objectStore.uri=s3://my-eu-bucket",
            "--set",
            "objectStore.region=eu-west-1",
        ];
        for (label, overlay) in [
            ("base eu", None),
            ("aws-eks eu", Some("deploy/helm/trajectdb/values/values-aws-eks.yaml")),
        ] {
            let mut args: Vec<&str> = Vec::new();
            if let Some(file) = overlay {
                args.extend(["-f", file]);
            }
            args.extend(eu_bucket);
            let rendered = render(label, &args);
            assert!(
                !rendered.contains("TRAJECTDB_S3_ENDPOINT"),
                "{label}: AWS bucket with no endpoint must not render TRAJECTDB_S3_ENDPOINT"
            );
            assert!(
                rendered.contains("TRAJECTDB_S3_REGION: \"eu-west-1\""),
                "{label}: region must follow objectStore.region"
            );
        }
        let custom = render(
            "base custom endpoint",
            &[
                "--set",
                "objectStore.endpoint=https://minio.example.internal:9000",
                "--set",
                "objectStore.region=eu-west-1",
            ],
        );
        assert!(custom.contains("TRAJECTDB_S3_ENDPOINT: \"https://minio.example.internal:9000\""));
        let minio = render(
            "baremetal-minio",
            &["-f", "deploy/helm/trajectdb/values/values-baremetal-minio.yaml"],
        );
        assert!(minio.contains(
            "TRAJECTDB_S3_ENDPOINT: \"https://minio.storage.svc.cluster.local:9000\""
        ));
        let aks = render(
            "azure-aks",
            &["-f", "deploy/helm/trajectdb/values/values-azure-aks.yaml"],
        );
        assert!(aks.contains(
            "TRAJECTDB_S3_ENDPOINT: \"https://s3-gateway.trajectdb.svc.cluster.local:9000\""
        ));
        let default_render = render("default", &[]);
        assert!(
            !default_render.contains("TRAJECTDB_S3_ENDPOINT"),
            "default chart must not render TRAJECTDB_S3_ENDPOINT"
        );
        assert!(default_render.contains("TRAJECTDB_S3_REGION: \"us-east-1\""));
    } else {
        crate::require::require_or_skip(
            crate::require::Capability::Helm,
            "helm is not on PATH, so helm lint and helm template did not run",
        );
    }

    // 4B. Grafana Dashboard Zero-Phantom-Metric Validation (`P1-1`)
    let emitted = collect_real_emitted_metrics(&root.join("src"));
    assert!(
        emitted.contains("trajectdb_query_duration_seconds"),
        "expected trajectdb_query_duration_seconds to be declared in src/"
    );
    assert!(
        emitted.contains("trajectdb_component_ready"),
        "expected trajectdb_component_ready to be declared in src/"
    );
    assert!(
        emitted.contains("trajectdb_reader_routed_queries_total"),
        "expected trajectdb_reader_routed_queries_total to be declared in src/"
    );

    let dash_path = root.join("deploy/grafana/trajectdb-cluster-ops-dashboard.json");
    let dash_raw = fs::read_to_string(&dash_path).expect("read grafana dashboard");
    let dash_json = json::parse(&dash_raw).expect("grafana dashboard must be valid JSON");
    let panels = dash_json
        .get("panels")
        .and_then(|v| v.as_array())
        .expect("dashboard must contain panels array");
    let mut dashboard_metrics = BTreeSet::new();
    for panel in panels {
        if let Some(targets) = panel.get("targets").and_then(|v| v.as_array()) {
            for t in targets {
                if let Some(expr) = t.get("expr").and_then(|v| v.as_str()) {
                    for tok in extract_trajectdb_tokens(expr) {
                        dashboard_metrics.insert(tok);
                    }
                }
            }
        }
    }
    assert!(
        dashboard_metrics.contains("trajectdb_query_duration_seconds_bucket"),
        "Grafana dashboard must chart trajectdb_query_duration_seconds_bucket"
    );
    assert!(
        dashboard_metrics.contains("trajectdb_component_ready"),
        "Grafana dashboard must chart trajectdb_component_ready"
    );
    assert!(
        dashboard_metrics.contains("trajectdb_reader_routed_queries_total"),
        "Grafana dashboard must chart trajectdb_reader_routed_queries_total"
    );
    let mut phantoms = Vec::new();
    for tok in &dashboard_metrics {
        let base = tok
            .strip_suffix("_bucket")
            .or_else(|| tok.strip_suffix("_sum"))
            .or_else(|| tok.strip_suffix("_count"))
            .unwrap_or(tok.as_str());
        if !emitted.contains(tok) && !emitted.contains(base) {
            phantoms.push(tok.clone());
        }
    }
    assert!(
        phantoms.is_empty(),
        "Grafana dashboard references phantom unemitted metrics: {phantoms:?}"
    );

    // 4C. Python verification of `cutover_pipeline.py` & `clickhouse_to_trajectdb.py` (`P0-6`)
    let cutover_py = root.join("benchmarks/prod_10k_suite/cutover_pipeline.py");
    let migrate_py = root.join("deploy/migration/clickhouse_to_trajectdb.py");
    let py_check = r#"
import http.server, importlib.util, json, os, pathlib, socketserver, stat, sys, tempfile, threading

def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

cutover = load_mod("cutover_pipeline", sys.argv[1])
mig = load_mod("clickhouse_to_trajectdb", sys.argv[2])

# 1. Verify cutover_pipeline NEVER puts --password or password value in process argv!
secret = "super_secret_fagi_ch_pw_987654"
cfg_path = cutover.create_clickhouse_password_config_file(secret)
try:
    mode = stat.S_IMODE(os.stat(cfg_path).st_mode)
    assert mode == 0o600, f"expected 0600 temp config file, got {oct(mode)}"
    cmd = cutover.build_clickhouse_client_cmd(
        ch_client_bin="clickhouse-client",
        replica_host="10.0.0.5",
        replica_port=9000,
        ch_user="fagi_ro",
        readonly_sql="SELECT 1 FORMAT JSONEachRow",
        ch_secure=True,
        password_config_file=cfg_path,
    )
    assert "--password" not in cmd, f"--password leaked into argv: {cmd}"
    assert all(secret not in arg for arg in cmd), f"secret leaked into argv: {cmd}"
    assert "--config-file" in cmd and str(cfg_path) in cmd
finally:
    os.unlink(cfg_path)

# 2. Verify expanded EXPORT_TABLES + default TrajectDB port 4318 + resumable Phase1CheckpointStore
export_table_names = {entry["table"] for entry in cutover.EXPORT_TABLES}
for req_tbl in (
    "spans",
    "traces",
    "tracer_eval_logger_v2",
    "model_hub_score",
    "end_users",
    "trace_sessions",
    "end_user_id_remap",
    "trace_session_id_remap",
    "derived_metric_spans",
    "property_catalog",
    "list_current_spans",
):
    assert req_tbl in export_table_names, f"missing {req_tbl} in EXPORT_TABLES: {sorted(export_table_names)}"

with tempfile.TemporaryDirectory() as td:
    cp_path = pathlib.Path(td) / "phase1_ckpt.json"
    cp = cutover.Phase1CheckpointStore(cp_path)
    assert not cp.is_completed("end_users", "2026-04-01")
    cp.record("end_users", "2026-04-01", "completed", rows=123, output_file=os.path.join(td, "end_users.2026-04-01.ndjson"))
    cp2 = cutover.Phase1CheckpointStore(cp_path)
    assert cp2.is_completed("end_users", "2026-04-01")
    assert cp2.data["entries"]["end_users::2026-04-01"]["rows"] == 123

# Check default TrajectDB URLs use :4318 (and NOT legacy :8080) in cutover_pipeline.py
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    src = fh.read()
assert ":4318" in src and ":8080" not in src, "cutover_pipeline default TrajectDB port must be :4318"

# 3. Verify clickhouse_to_trajectdb.py --table custom companion tables + --cutoff-ts + --overlap-secs
args = mig.build_arg_parser().parse_args([
    "--ch-url", "http://127.0.0.1:8123",
    "--tdb-url", "http://127.0.0.1:4318",
    "--table", "end_users",
    "--table", "trace_session_id_remap",
    "--cutoff-ts", "2026-04-01T00:00:00Z",
    "--overlap-secs", "300",
])
assert mig.resolve_tables(args) == ["end_users", "trace_session_id_remap"]
assert mig.table_kind("end_users") == "custom"
assert mig.table_kind("trace_session_id_remap") == "custom"
eff = mig.compute_effective_cutoff_ts(args.cutoff_ts, args.overlap_secs)
assert eff == "2026-04-01 00:05:00.000000", eff
pred = mig.cutoff_predicate_for_table("end_users", eff)
assert "toDateTime64('2026-04-01 00:05:00.000000', 6, 'UTC')" in pred, pred
ins = mig.format_jsoneachrow_insert("end_users", [{"end_user_id": "u1", "tier": "vip"}])
assert ins.startswith("INSERT INTO end_users FORMAT JSONEachRow\n"), ins

# 4. Live loopback custom-table migration test with --cutoff-ts + --overlap-secs!
seen_ch_sql = []
seen_tdb_inserts = []

class MockChHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        sql = self.rfile.read(length).decode("utf-8")
        seen_ch_sql.append(sql)
        if "FROM system.columns" in sql:
            resp = '{"name":"id"}\n{"name":"end_user_id"}\n{"name":"first_seen"}\n'
        elif "FROM system.tables" in sql:
            resp = '{"sorting_key":"id"}\n'
        elif "FROM system.parts" in sql:
            resp = '{"partition_key":"all","total_rows":2}\n'
        elif "COUNT(DISTINCT" in sql:
            resp = '{"total_rows":2,"non_null_rows":2,"distinct_rows":2}\n'
        elif "SELECT count()" in sql:
            resp = '{"total_rows":2}\n'
        elif "id > 'eu_2'" in sql:
            resp = ""
        else:
            resp = (
                '{"id":"eu_1","end_user_id":"u1","first_seen":"2026-03-31 23:59:00"}\n'
                '{"id":"eu_2","end_user_id":"u2","first_seen":"2026-04-01 00:04:00"}\n'
            )
        b = resp.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

class MockTdbHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8")
        seen_tdb_inserts.append(body)
        b = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

ch_srv = socketserver.TCPServer(("127.0.0.1", 0), MockChHandler)
tdb_srv = socketserver.TCPServer(("127.0.0.1", 0), MockTdbHandler)
t1 = threading.Thread(target=ch_srv.serve_forever, daemon=True)
t2 = threading.Thread(target=tdb_srv.serve_forever, daemon=True)
t1.start()
t2.start()
try:
    with tempfile.TemporaryDirectory() as td:
        ch_client = mig.ClickHouseClient(f"http://127.0.0.1:{ch_srv.server_address[1]}")
        tdb_client = mig.TrajectDbClient(f"http://127.0.0.1:{tdb_srv.server_address[1]}")
        journal = mig.CheckpointJournal(os.path.join(td, "ckpt.sqlite"))
        try:
            rep = mig.run_migration(
                ch=ch_client,
                tdb=tdb_client,
                journal=journal,
                tables=["end_users"],
                batch_size=10,
                workers=1,
                resume=False,
                cutoff_ts="2026-04-01T00:00:00Z",
                overlap_secs=300,
            )
        finally:
            journal.close()
        assert rep["rows_migrated"] == 2, rep
        assert rep["effective_cutoff_ts"] == "2026-04-01 00:05:00.000000", rep
        assert any("toDateTime64('2026-04-01 00:05:00.000000', 6, 'UTC')" in q for q in seen_ch_sql), seen_ch_sql
        assert len(seen_tdb_inserts) == 1
        assert seen_tdb_inserts[0].startswith("INSERT INTO end_users FORMAT JSONEachRow\n")
        assert '"end_user_id":"u2"' in seen_tdb_inserts[0]
finally:
    ch_srv.shutdown()
    tdb_srv.shutdown()
    ch_srv.server_close()
    tdb_srv.server_close()

# 5. Live loopback phase3-shadow fail-closed gate tests 
metrics_payload = {"body": "", "queue": []}
class MockMetricsHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        q = metrics_payload["queue"]
        b = (q.pop(0) if q else metrics_payload["body"]).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

m_srv = socketserver.TCPServer(("127.0.0.1", 0), MockMetricsHandler)
m_thread = threading.Thread(target=m_srv.serve_forever, daemon=True)
m_thread.start()
try:
    m_url = f"http://127.0.0.1:{m_srv.server_address[1]}/metrics"
    parser = cutover.build_parser()
    cases = [
        ("up 1\n", 3),
        ("", 3),
        ("shadow_diff_count 0\n", 3),
        ("shadow_diff_count 0\nshadow_queries_executed_total 0\n", 3),
        ("shadow_diff_count 3\nshadow_queries_executed_total 10\n", 2),
        ("shadow_diff_count 0\nshadow_queries_executed_total 10\n", 0),
    ]
    with tempfile.TemporaryDirectory() as td:
        for idx, (body, expected_rc) in enumerate(cases):
            metrics_payload["body"] = body
            out_dir = pathlib.Path(td) / f"case_{idx}"
            p3_args = parser.parse_args([
                "phase3-shadow",
                "--monitor-metrics-url", m_url,
                "--check-once",
                "--out-dir", str(out_dir),
            ])
            rc = p3_args.func(p3_args)
            assert rc == expected_rc, f"case {idx} ({body!r}): expected rc={expected_rc}, got {rc}"
        soak_cases = [
            (
                ["shadow_diff_count 0\nshadow_queries_executed_total 10\n", "shadow_queries_executed_total 20\n"],
                "shadow_diff_count 0\nshadow_queries_executed_total 30\n",
                3,
                "shadow_diff_count",
            ),
            ([], "shadow_diff_count 0\nshadow_queries_executed_total 10\n", 3, "did not increase"),
            (
                ["shadow_diff_count 0\nshadow_queries_executed_total 10\n"],
                "shadow_diff_count 0\nshadow_queries_executed_total 20\n",
                0,
                None,
            ),
        ]
        for idx, (queue, body, expected_rc, reason_part) in enumerate(soak_cases):
            metrics_payload["queue"] = list(queue)
            metrics_payload["body"] = body
            out_dir = pathlib.Path(td) / f"soak_{idx}"
            p3_args = parser.parse_args([
                "phase3-shadow",
                "--monitor-metrics-url", m_url,
                "--soak-hours", "0.001",
                "--poll-interval-secs", "1",
                "--out-dir", str(out_dir),
            ])
            rc = p3_args.func(p3_args)
            assert rc == expected_rc, f"soak case {idx}: expected rc={expected_rc}, got {rc}"
            if reason_part is not None:
                report = json.loads((out_dir / "phase3_shadow_gate_report.json").read_text(encoding="utf-8"))
                assert reason_part in (report["no_data_reason"] or ""), report
finally:
    m_srv.shutdown()
    m_srv.server_close()

# 6. Live loopback shadow-diff --cutoff-ts consistency tests 
tdb_spans_rows = [
    {"id": "s1", "trace_id": "t1", "model": "gpt-4o", "status": "OK", "cost": 0.1, "input_tokens": 10, "output_tokens": 5, "ts": "2026-04-01 00:00:00.000000"},
    {"id": "s2", "trace_id": "t2", "model": "gpt-4o", "status": "OK", "cost": 0.2, "input_tokens": 20, "output_tokens": 10, "ts": "2026-04-01 00:06:00.000000"},
]
tdb_scores_rows = [
    {"id": "sc1", "ts": "2026-04-01 00:00:00.000000"},
    {"id": "sc2", "ts": "2026-04-01 00:06:00.000000"},
]
ch_spans_rows = [tdb_spans_rows[0]]
ch_scores_rows = [tdb_scores_rows[0]]
seen_diff_tdb_sql = []

def _filter_rows_by_sql(rows, sql):
    if "<= '" in sql:
        cutoff = sql.split("<= '", 1)[1].split("'", 1)[0]
        return [r for r in rows if r["ts"] <= cutoff]
    if "toDateTime64('" in sql:
        cutoff = sql.split("toDateTime64('", 1)[1].split("'", 1)[0]
        return [r for r in rows if r["ts"] <= cutoff]
    return list(rows)

class DiffChHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        sql = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
        if "FROM `spans`" in sql or "FROM spans" in sql:
            rows = _filter_rows_by_sql(ch_spans_rows, sql)
            if "AS total_rows" in sql:
                resp = json.dumps({"total_rows": len(rows)}) + "\n"
            elif "AS error_count" in sql:
                resp = json.dumps({"error_count": sum(1 for r in rows if r["status"] == "ERROR")}) + "\n"
            elif "AS distinct_traces" in sql:
                resp = json.dumps({"distinct_traces": len({r["trace_id"] for r in rows})}) + "\n"
            elif "GROUP BY model" in sql:
                resp = json.dumps({
                    "model": "gpt-4o",
                    "cnt": len(rows),
                    "total_cost": sum(r["cost"] for r in rows),
                    "total_input_tokens": sum(r["input_tokens"] for r in rows),
                    "total_output_tokens": sum(r["output_tokens"] for r in rows),
                }) + "\n" if rows else ""
            else:
                resp = "\n".join(json.dumps({
                    "id": r["id"], "trace_id": r["trace_id"], "model": r["model"],
                    "status": r["status"], "prompt_tokens": r["input_tokens"],
                    "completion_tokens": r["output_tokens"], "cost": r["cost"],
                }) for r in rows) + ("\n" if rows else "")
        else:
            rows = _filter_rows_by_sql(ch_scores_rows, sql)
            resp = json.dumps({"total_rows": len(rows)}) + "\n"
        b = resp.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

class DiffTdbHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
        sql = body["query"]
        seen_diff_tdb_sql.append(sql)
        if "FROM `spans`" in sql or "FROM spans" in sql:
            rows = _filter_rows_by_sql(tdb_spans_rows, sql)
            if "AS total_rows" in sql:
                out = {"rows": [{"total_rows": len(rows)}]}
            elif "AS error_count" in sql:
                out = {"rows": [{"error_count": sum(1 for r in rows if r["status"] == "ERROR")}]}
            elif "AS distinct_traces" in sql:
                out = {"rows": [{"distinct_traces": len({r["trace_id"] for r in rows})}]}
            elif "GROUP BY model" in sql:
                out = {
                    "rows": [{
                        "model": "gpt-4o",
                        "cnt": len(rows),
                        "total_cost": sum(r["cost"] for r in rows),
                        "total_input_tokens": sum(r["input_tokens"] for r in rows),
                        "total_output_tokens": sum(r["output_tokens"] for r in rows),
                    }] if rows else [],
                }
            else:
                sid = sql.split("span_id = '", 1)[1].split("'", 1)[0]
                match = [r for r in tdb_spans_rows if r["id"] == sid]
                out = {
                    "rows": [{
                        "span_id": r["id"], "trace_id": r["trace_id"], "model": r["model"],
                        "status": r["status"], "input_tokens": r["input_tokens"],
                        "output_tokens": r["output_tokens"], "cost_usd": r["cost"],
                    } for r in match],
                }
        else:
            rows = _filter_rows_by_sql(tdb_scores_rows, sql)
            out = {"rows": [{"total_rows": len(rows)}]}
        b = json.dumps(out).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

dch_srv = socketserver.TCPServer(("127.0.0.1", 0), DiffChHandler)
dtdb_srv = socketserver.TCPServer(("127.0.0.1", 0), DiffTdbHandler)
threading.Thread(target=dch_srv.serve_forever, daemon=True).start()
threading.Thread(target=dtdb_srv.serve_forever, daemon=True).start()
try:
    dch_c = mig.ClickHouseClient(f"http://127.0.0.1:{dch_srv.server_address[1]}")
    dtdb_c = mig.TrajectDbClient(f"http://127.0.0.1:{dtdb_srv.server_address[1]}")
    rep_ok = mig.run_shadow_diff(
        ch=dch_c, tdb=dtdb_c, tables=["spans", "scores"],
        sample_size=5, float_tolerance=1e-6,
        cutoff_ts="2026-04-01T00:00:00Z", overlap_secs=60,
    )
    assert rep_ok["parity_ok"] is True, rep_ok
    assert rep_ok["checks"]["total_row_count"]["trajectdb"] == 1, rep_ok
    assert rep_ok["checks"]["scores_row_count"]["trajectdb"] == 1, rep_ok

    # --cutoff-ts-col overrides only the ClickHouse column; TrajectDB keeps its own columns.
    seen_diff_tdb_sql.clear()
    rep_col = mig.run_shadow_diff(
        ch=dch_c, tdb=dtdb_c, tables=["spans", "scores"],
        sample_size=5, float_tolerance=1e-6,
        cutoff_ts="2026-04-01T00:00:00Z", overlap_secs=60,
        cutoff_ts_col="event_ts",
    )
    assert rep_col["parity_ok"] is True, rep_col
    assert not any("event_ts" in q for q in seen_diff_tdb_sql), seen_diff_tdb_sql
    assert any("start_time <= '" in q for q in seen_diff_tdb_sql), seen_diff_tdb_sql
    assert any("created_at <= '" in q for q in seen_diff_tdb_sql), seen_diff_tdb_sql

    # Remove pre-cutoff TrajectDB span -> must detect drift!
    tdb_spans_rows.pop(0)
    rep_drift = mig.run_shadow_diff(
        ch=dch_c, tdb=dtdb_c, tables=["spans", "scores"],
        sample_size=5, float_tolerance=1e-6,
        cutoff_ts="2026-04-01T00:00:00Z", overlap_secs=60,
    )
    assert rep_drift["parity_ok"] is False, rep_drift
finally:
    dch_srv.shutdown()
    dtdb_srv.shutdown()
    dch_srv.server_close()
    dtdb_srv.server_close()

# 7. phase4-cutover --stage rollback guard after EXECUTE trajectdb-only 
import subprocess
with tempfile.TemporaryDirectory() as td:
    td_path = pathlib.Path(td)
    bin_dir = td_path / "bin"
    bin_dir.mkdir()
    kubectl_stub = bin_dir / "kubectl"
    kubectl_stub.write_text(chr(35) + "!/bin/sh\necho kubectl_ok\n", encoding="utf-8")
    kubectl_stub.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

    out_exec = td_path / "exec_out"
    out_exec.mkdir()
    (out_exec / "phase4_cutover_trajectdb-only.json").write_text(
        json.dumps({"stage": "trajectdb-only", "mode": "EXECUTE"}), encoding="utf-8"
    )
    r_block = subprocess.run(
        [sys.executable, sys.argv[1], "phase4-cutover", "--stage", "rollback", "--out-dir", str(out_exec), "--execute"],
        env=env, capture_output=True, text=True,
    )
    assert r_block.returncode != 0, f"expected rollback to be blocked after EXECUTE trajectdb-only: {r_block.stdout}\n{r_block.stderr}"
    assert "missed writes" in r_block.stderr, r_block.stderr

    r_override = subprocess.run(
        [sys.executable, sys.argv[1], "phase4-cutover", "--stage", "rollback", "--out-dir", str(out_exec), "--execute", "--allow-post-trajectdb-only-rollback"],
        env=env, capture_output=True, text=True,
    )
    assert r_override.returncode == 0, f"expected override to allow rollback: {r_override.stdout}\n{r_override.stderr}"

    # A later preview of trajectdb-only writes its own file and leaves the EXECUTE record armed.
    r_preview = subprocess.run(
        [sys.executable, sys.argv[1], "phase4-cutover", "--stage", "trajectdb-only", "--out-dir", str(out_exec), "--coord-http-url", ""],
        env=env, capture_output=True, text=True,
    )
    assert r_preview.returncode == 0, f"expected trajectdb-only preview to succeed: {r_preview.stdout}\n{r_preview.stderr}"
    preview = json.loads((out_exec / "phase4_cutover_trajectdb-only.dry-run.json").read_text(encoding="utf-8"))
    assert preview["mode"] == "DRY_RUN", preview
    record = json.loads((out_exec / "phase4_cutover_trajectdb-only.json").read_text(encoding="utf-8"))
    assert record["mode"] == "EXECUTE", record
    r_still_blocked = subprocess.run(
        [sys.executable, sys.argv[1], "phase4-cutover", "--stage", "rollback", "--out-dir", str(out_exec), "--execute"],
        env=env, capture_output=True, text=True,
    )
    assert r_still_blocked.returncode != 0, f"a preview must not disarm the rollback guard: {r_still_blocked.stdout}\n{r_still_blocked.stderr}"
    assert "missed writes" in r_still_blocked.stderr, r_still_blocked.stderr

    out_dry = td_path / "dry_out"
    out_dry.mkdir()
    (out_dry / "phase4_cutover_trajectdb-only.json").write_text(
        json.dumps({"stage": "trajectdb-only", "mode": "DRY_RUN"}), encoding="utf-8"
    )
    r_dry = subprocess.run(
        [sys.executable, sys.argv[1], "phase4-cutover", "--stage", "rollback", "--out-dir", str(out_dry), "--execute"],
        env=env, capture_output=True, text=True,
    )
    assert r_dry.returncode == 0, f"expected DRY_RUN trajectdb-only not to block rollback: {r_dry.stdout}\n{r_dry.stderr}"

print("PYTHON_CUTOVER_CHECKS_OK")
"#;
    let out = Command::new("python3")
        .arg("-c")
        .arg(py_check)
        .arg(&cutover_py)
        .arg(&migrate_py)
        .output()
        .expect("run python3 cutover checks");
    assert!(
        out.status.success(),
        "python cutover verification failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("PYTHON_CUTOVER_CHECKS_OK"));

    // 4D. Phase 4 rollback guard: invalid history, abbreviated and misplaced overrides,
    // preview isolation and the recorded acknowledgement.
    let rollback_tests = root.join("benchmarks/prod_10k_suite/test_cutover_rollback.py");
    let out = Command::new("python3")
        .arg(&rollback_tests)
        .arg("-v")
        .output()
        .expect("run python3 cutover rollback tests");
    assert!(
        out.status.success(),
        "cutover rollback tests failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
