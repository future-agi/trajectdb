//! TrajectDB v1.4.0 End-to-End Integration & Security Suite
//! (Hardware SIMD, io_uring, Vectorized Expr VM, Morsel Join, DPccp CBO, NVMe Cache,
//! Online Auto-Compaction, RLVR Rollout Forest, Merkle Diff, KV/Loop Analytics & Iceberg v2 Federation).
//!
//! Verifies ALL 9 v1.4.0 pillars end-to-end through `TrajectDb`, SQL, HTTP REST, and Arrow IPC:
//! - Pillar 1 & 3: Explicit hardware SIMD (`simd_arch`) & zero-crate Linux `io_uring` batched I/O
//! - Pillar 2: Vectorized 1,024-row bytecode `expr_vm`, `ParallelMorselHashJoin`, DPccp CBO + `EXPLAIN`
//! - Pillar 4 & 5: Hedged GCS, 2-tier KMS-AEAD `NvmeDiskCache`, and online background `AutoTenantCompactor`
//! - Pillar 6: First-class SQL `ROLLOUT_FOREST(...)`, HTTP JSON & zero-copy Arrow IPC, strict RLS isolation
//! - Pillar 7: O(common_prefix) `DIFF TRAJECTORY`, `FAILURE_CLUSTER`, `MERKLE_LCA`/`DIVERGENCE_POINT`/`MERKLE_PREFIX_SHARE`, Fused Hybrid AI Planner & RLS/oracle safety
//! - Pillar 8: Real-time `ANALYZE KV_CACHE`, `DETECT AGENT_LOOPS`, HTTP analytics & strict RLS isolation
//! - Pillar 9: Live Bidirectional Apache Iceberg v2 REST Catalog (OCC + tenant ACL) & zero-copy `CREATE EXTERNAL TABLE` Parquet/Iceberg SQL + JOIN + hardening traversal/destination-host validation rejection!

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use arrow_ipc::reader::StreamReader;
use trajectdb::cluster::hll::HllSketch;
use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::simd_arch::{
    active_hw_simd_isa, simd_filter_f64_hw, simd_hll_dense_max_merge_hw, simd_sum_f64_hw,
    SimdCmpOp, SimdControlProbe16, CTRL_EMPTY,
};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::merkle_diff::{
    execute_fused_hybrid_intersection, HybridAiQueryPlan, HybridPrimitive,
};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::compactor::AutoTenantCompactorConfig;
use trajectdb::storage::iceberg::export_iceberg_v2_local;
use trajectdb::storage::io_uring_io::{io_uring_available, read_ranges_batched};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

fn make_span(trace_id: TraceId, name: impl Into<String>, kind: SpanKind) -> Span {
    let ts = now_unix_nanos();
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.into(),
        kind,
        start_ns: ts,
        end_ns: ts + 1_000_000,
        ..Default::default()
    }
}

fn make_score(trace_id: TraceId, name: &str, value_num: f64, value_bool: Option<bool>) -> EvalScore {
    let ts = now_unix_nanos();
    EvalScore {
        score_id: format!("sc_{}", SpanId::new_random().to_hex()),
        trace_id,
        span_id: None,
        name: name.into(),
        value_num: Some(value_num),
        value_bool,
        value_cat: None,
        source: ScoreSource::UnitTest,
        evaluator_version: "v1".into(),
        rationale: String::new(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        created_ns: ts,
        version_ns: ts,
    }
}

fn make_rl_signal(trace_id: TraceId, group_id: &str, reward: f64) -> RlSignal {
    RlSignal {
        trace_id,
        rollout_group_id: group_id.into(),
        generation_id: "gen-1".into(),
        policy_version: 1,
        outcome_reward: Some(reward),
        verifier_passed: Some(reward > 0.5),
        ..Default::default()
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v140_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn raw_http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let hdr_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status = hdr_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_bytes = raw[header_end + 4..].to_vec();
    (status, hdr_str, body_bytes)
}

#[test]
fn test_pillar1_and_3_hw_simd_and_io_uring_segment_parity() {
    let isa = active_hw_simd_isa();
    assert!(matches!(isa, "avx2" | "neon" | "scalar"));

    // Hardware SIMD filter + sum + NaN handling + HLL dense max-merge + SwissTable 16-way probe
    let vals: Vec<f64> = (0..1027)
        .map(|i| if i == 513 { f64::NAN } else { i as f64 * 0.5 })
        .collect();
    let mut mask = vec![0u64; vals.len().div_ceil(64)];
    simd_filter_f64_hw(&vals, SimdCmpOp::Ge, 250.0, &mut mask);
    let mut expected_cnt = 0u64;
    let mut expected_sum = 0.0f64;
    for (i, &v) in vals.iter().enumerate() {
        let bit = ((mask[i >> 6] >> (i & 63)) & 1) == 1;
        assert_eq!(bit, v >= 250.0, "SIMD filter mismatch at idx {i}");
        if bit {
            expected_cnt += 1;
            expected_sum += v;
        }
    }
    let (sum_hw, cnt_hw) = simd_sum_f64_hw(&vals, Some(&mask));
    assert_eq!(cnt_hw, expected_cnt);
    assert!((sum_hw - expected_sum).abs() < 1e-6);

    // Dense HLL max-merge
    let mut h1 = HllSketch::new();
    let mut h2 = HllSketch::new();
    for i in 0..2000u64 {
        h1.insert_str(&format!("id_{i}"));
        h2.insert_str(&format!("id_{}", i + 1000));
    }
    let mut r1 = vec![1u8; 4096];
    let r2: Vec<u8> = (0..4096).map(|i| (i % 64) as u8).collect();
    simd_hll_dense_max_merge_hw(&mut r1, &r2);
    for (i, &val) in r1.iter().enumerate() {
        assert_eq!(val, 1u8.max((i % 64) as u8));
    }
    h1.merge(&h2);
    let est = h1.estimate() as f64;
    assert!(
        (est - 3000.0).abs() < 250.0,
        "merged HLL estimate out of range: {est}"
    );

    // SwissTable 16-way SIMD control probe
    let mut ctrl = [CTRL_EMPTY; 16];
    ctrl[2] = 0x5A;
    ctrl[11] = 0x5A;
    ctrl[7] = 0x19;
    assert_eq!(SimdControlProbe16::match_byte(&ctrl, 0x5A), (1 << 2) | (1 << 11));
    assert_eq!(SimdControlProbe16::match_empty(&ctrl).count_ones(), 13);

    // Batched NVMe reader (io_uring on Linux, pread fallback elsewhere) exactness
    let dir = temp_dir("p1_p3");
    let fpath = dir.join("payload.bin");
    let payload: Vec<u8> = (0..131072u32).map(|i| (i.wrapping_mul(31) & 0xFF) as u8).collect();
    std::fs::write(&fpath, &payload).unwrap();
    let file = std::fs::File::open(&fpath).unwrap();
    let ranges = vec![(0, 128), (4096, 512), (65535, 1025), (120000, 4096)];
    let chunks = read_ranges_batched(&file, &ranges).unwrap();
    assert_eq!(chunks.len(), ranges.len());
    for ((off, len), got) in ranges.iter().zip(&chunks) {
        assert_eq!(got.as_slice(), &payload[*off as usize..(*off as usize + *len)]);
    }

    // EXPLAIN reports active HW SIMD ISA and io_uring availability
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let explain = db.query("EXPLAIN SELECT count() FROM spans").unwrap();
    let txt = explain.text_output.unwrap_or_default();
    assert!(
        txt.contains(&format!("simd={isa}")),
        "EXPLAIN missing Runtime SIMD ISA: {txt}"
    );
    assert!(
        txt.contains(&format!("io_uring={}", io_uring_available())),
        "EXPLAIN missing Runtime io_uring flag: {txt}"
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pillar2_expr_vm_morsel_join_and_cbo_sql_e2e() {
    let dir = temp_dir("p2_vm_cbo");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. Create 3 tables with sharply skewed sizes so CBO reorders & pushes Bloom filter!
    db.query(
        "CREATE TABLE fact_events (id Int64, dim_id Int64, region_id Int64, cost Nullable(Float64), tokens Int64) ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE dim_models (dim_id Int64, tier Int64) ENGINE = MergeTree() ORDER BY dim_id",
    )
    .unwrap();
    db.query(
        "CREATE TABLE dim_regions (region_id Int64, weight Float64) ENGINE = MergeTree() ORDER BY region_id",
    )
    .unwrap();

    // Insert 4,500 fact rows (> 4,096 to activate ParallelMorselHashJoin & > 256 to activate expr_vm!),
    // 1,100 dim_models rows, and 20 dim_regions rows.
    for chunk_start in (0..4500i64).step_by(500) {
        let mut vals = Vec::new();
        for i in chunk_start..(chunk_start + 500) {
            let cost = if i % 10 == 0 {
                "NULL".to_string()
            } else {
                format!("{:.2}", (i % 100) as f64 * 0.25)
            };
            let tokens = if i % 7 == 0 { 0 } else { (i % 50) + 1 };
            vals.push(format!(
                "({i}, {}, {}, {cost}, {tokens})",
                i % 1100,
                i % 20
            ));
        }
        db.query(&format!(
            "INSERT INTO fact_events (id, dim_id, region_id, cost, tokens) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
    }
    for chunk_start in (0..1100i64).step_by(550) {
        let vals: Vec<String> = (chunk_start..(chunk_start + 550))
            .map(|i| format!("({i}, {})", i % 5))
            .collect();
        db.query(&format!(
            "INSERT INTO dim_models (dim_id, tier) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
    }
    {
        let vals: Vec<String> = (0..20i64)
            .map(|i| format!("({i}, {:.1})", (i + 1) as f64 * 1.5))
            .collect();
        db.query(&format!(
            "INSERT INTO dim_regions (region_id, weight) VALUES {}",
            vals.join(",")
        ))
        .unwrap();
    }

    // 2. Compound arithmetic + CASE WHEN + COALESCE + safe div-by-zero evaluated on 1,024-row expr_vm!
    let vm_res = db
        .query(
            "SELECT count() AS cnt FROM fact_events WHERE COALESCE(cost, 0.0) * 2.0 + CASE WHEN tokens > 0 THEN cost / tokens ELSE 0.0 END > 20.0",
        )
        .unwrap();
    let vm_cnt = vm_res.rows[0][0].as_i64().unwrap();
    // Exact ground-truth verification in Rust (strict SQL 3VL + NULL-safe div-by-0):
    let mut expected_cnt = 0i64;
    for i in 0..4500i64 {
        let cost_opt = if i % 10 == 0 {
            None
        } else {
            Some((i % 100) as f64 * 0.25)
        };
        let tokens = if i % 7 == 0 { 0i64 } else { (i % 50) + 1 };
        let c0 = cost_opt.unwrap_or(0.0);
        let term2 = if tokens > 0 {
            cost_opt.map(|c| c / (tokens as f64))
        } else {
            Some(0.0)
        };
        if let Some(t2) = term2
            && (c0 * 2.0 + t2) > 20.0
        {
            expected_cnt += 1;
        }
    }
    assert_eq!(
        vm_cnt, expected_cnt,
        "expr_vm compound WHERE filter count must match exact 3VL ground truth"
    );

    // 3. EXPLAIN shows CBO JoinPlan with BloomFilter pushdown for skewed 3-way INNER JOIN!
    let exp = db
        .query(
            "EXPLAIN SELECT count() FROM fact_events f INNER JOIN dim_models m ON f.dim_id = m.dim_id INNER JOIN dim_regions r ON f.region_id = r.region_id",
        )
        .unwrap();
    let exp_txt = exp.text_output.unwrap_or_default();
    assert!(
        exp_txt.contains("CBO JoinPlan:"),
        "EXPLAIN must emit CBO JoinPlan:\n{exp_txt}"
    );
    assert!(
        exp_txt.contains("BloomFilter") || exp_txt.contains("bloom"),
        "CBO should annotate Bloom semi-join pushdown on skewed join:\n{exp_txt}"
    );

    // 4. Execute large 4,500 x 1,100 INNER JOIN (hits ParallelMorselHashJoin!) and 3-way JOIN!
    let j2 = db
        .query(
            "SELECT count() FROM fact_events f INNER JOIN dim_models m ON f.dim_id = m.dim_id",
        )
        .unwrap();
    assert_eq!(j2.rows[0][0].as_i64(), Some(4500));

    let j3 = db
        .query(
            "SELECT count() FROM fact_events f INNER JOIN dim_models m ON f.dim_id = m.dim_id INNER JOIN dim_regions r ON f.region_id = r.region_id WHERE r.weight >= 15.0 AND m.tier = 0",
        )
        .unwrap();
    let expected_j3 = (0..4500i64)
        .filter(|&i| ((i % 20) + 1) as f64 * 1.5 >= 15.0 && (i % 1100) % 5 == 0)
        .count() as i64;
    assert_eq!(j3.rows[0][0].as_i64(), Some(expected_j3));

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pillar4_and_5_nvme_cache_aead_and_online_auto_compactor_e2e() {
    let dir = temp_dir("p4_p5_cloud");
    let obj_dir = dir.join("remote_obj");
    let nvme_dir = dir.join("nvme_cache");
    let db_dir = dir.join("db_data");
    std::fs::create_dir_all(&obj_dir).unwrap();

    // 1. Test 2-tier KMS-AEAD NvmeDiskCache attached via DbConfig::with_nvme_cache
    let remote: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let kr = KeyRing::new(1, [0x42u8; 32]);
    let mut cfg = DbConfig::new(&db_dir).with_nvme_cache(&nvme_dir, 64 * 1024 * 1024);
    cfg.cold_store = Some(remote.clone());
    cfg.key_ring = Some(kr);
    cfg.span_memtable_flush_rows = 200;
    cfg.auto_tenant_compaction = AutoTenantCompactorConfig {
        enabled: true,
        check_interval: Duration::from_secs(60),
        min_mixed_segments: 2,
        tenant_split_threshold_rows: 100,
        auto_upgrade_scores_scol: true,
        max_segments_per_cycle: 16,
    };

    let db = TrajectDb::open(cfg).unwrap();
    assert!(db.nvme_cache_stats().is_some());
    assert!(db.auto_tenant_compactor_stats().is_some());

    // 2. Ingest 3 mixed-tenant flushed segments (tenant_alpha + tenant_beta interleaved in every batch)
    //    + eval scores so AutoTenantCompactor has real mixed segments and L0 scores to upgrade online!
    let mut total_alpha = 0usize;
    let mut total_beta = 0usize;
    for batch in 0..3 {
        let mut spans = Vec::new();
        for i in 0..220usize {
            let pid = if i % 2 == 0 {
                total_alpha += 1;
                "tenant_alpha"
            } else {
                total_beta += 1;
                "tenant_beta"
            };
            let tid = TraceId::new_random();
            let mut sp = make_span(tid, format!("step_{batch}_{i}"), SpanKind::Llm);
            sp.attributes
                .insert("project_id".into(), JsonValue::String(pid.into()));
            sp.input_tokens = 120;
            sp.output_tokens = 40;
            spans.push(sp);
            if i < 5 {
                db.put_score(make_score(tid, "accuracy", 0.9, Some(true)))
                    .unwrap();
            }
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
    }

    // Trigger online AutoTenantCompactor pass and wait cleanly for convergence!
    assert!(db.trigger_auto_tenant_compaction_and_wait(Duration::from_secs(15)));
    let cstats = db.auto_tenant_compactor_stats().unwrap();
    assert!(
        cstats.cycles_run >= 1 && cstats.segments_repacked >= 2,
        "expected online AutoTenantCompactor to repack mixed segments, got {cstats:?}"
    );

    // Verify 100% row preservation across both tenants + scores after online background compaction!
    let a_cnt = db
        .query("SELECT count() FROM spans WHERE project_id = 'tenant_alpha'")
        .unwrap();
    let b_cnt = db
        .query("SELECT count() FROM spans WHERE project_id = 'tenant_beta'")
        .unwrap();
    let sc_cnt = db.query("SELECT count() FROM scores").unwrap();
    assert_eq!(a_cnt.rows[0][0].as_i64(), Some(total_alpha as i64));
    assert_eq!(b_cnt.rows[0][0].as_i64(), Some(total_beta as i64));
    assert_eq!(sc_cnt.rows[0][0].as_i64(), Some(15));

    // Drop cleanly (must stop AutoTenantCompactor thread before releasing .trajectdb.lock!)
    drop(db);
    // Reopen immediately with same KMS KeyRing to prove clean unlock + AEAD persistence!
    let mut cfg2 = DbConfig::new(&db_dir);
    cfg2.key_ring = Some(KeyRing::new(1, [0x42u8; 32]));
    let db2 = TrajectDb::open(cfg2).unwrap();
    let check = db2.query("SELECT count() FROM spans").unwrap();
    assert_eq!(
        check.rows[0][0].as_i64(),
        Some((total_alpha + total_beta) as i64)
    );
    drop(db2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pillar6_rlvr_rollout_forest_sql_http_arrow_and_rls_isolation() {
    let dir = temp_dir("p6_rlvr");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_key_v140".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Create tenant-scoped role + RLS policy for tenant_a
    db.query("CREATE ROLE role_ta API_KEY 'key_ta_v140'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_ta").unwrap();
    db.query("GRANT SELECT ON scores TO role_ta").unwrap();
    db.query("GRANT SELECT ON rl_signals TO role_ta").unwrap();
    db.query("CREATE POLICY pol_ta ON spans FOR role_ta USING project_id = 'tenant_a'")
        .unwrap();

    // Ingest 4 shared-prefix rollouts for tenant_a (group 'g1', 2 win=1.0, 2 fail=0.0)
    // and 2 rollouts for tenant_b (group 'g1', reward=1.0) to test strict tenant RLS isolation!
    let shared_a = vec![
        ChatMessage::new("system", "You are a production coding agent for tenant A."),
        ChatMessage::new("user", "Fix concurrency bug in ring buffer."),
    ];
    for (i, reward) in [(0, 1.0), (1, 1.0), (2, 0.0), (3, 0.0)] {
        let tid = TraceId::new_random();
        let mut msgs = shared_a.clone();
        msgs.push(ChatMessage::new(
            "assistant",
            if reward > 0.5 {
                format!("WIN_BRANCH_A_{i}: atomic Acquire/Release fence")
            } else {
                format!("FAIL_BRANCH_A_{i}: relaxed ordering race")
            },
        ));
        let mut sp = make_span(tid, "rl_step", SpanKind::Llm);
        sp.input_messages = msgs;
        sp.rollout_group_id = "g1".into();
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant_a".into()));
        db.ingest_span(sp).unwrap();
        db.put_rl_signal(make_rl_signal(tid, "g1", reward))
            .unwrap();
    }
    for i in 0..2 {
        let tid = TraceId::new_random();
        let mut sp = make_span(tid, "rl_step", SpanKind::Llm);
        sp.input_messages = vec![
            ChatMessage::new("system", "SECRET_TENANT_B_PROMPT"),
            ChatMessage::new("assistant", format!("SECRET_TENANT_B_OUT_{i}")),
        ];
        sp.rollout_group_id = "g1".into();
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant_b".into()));
        db.ingest_span(sp).unwrap();
        db.put_rl_signal(make_rl_signal(tid, "g1", 1.0))
            .unwrap();
    }

    // 1. SQL `SELECT ... FROM ROLLOUT_FOREST(...)` across all 4 credit assignment methods!
    for method in ["grpo", "bellman", "gae", "rloo"] {
        let sql = format!(
            "SELECT node_hash, depth, rollout_count, value, delta_v, advantage, is_fork_point \
             FROM ROLLOUT_FOREST(prompt_group = 'g1', project_id = 'tenant_a', gamma = 0.99, method = '{method}') \
             ORDER BY divergence_score DESC"
        );
        let res = db.query(&sql).unwrap();
        assert!(
            res.rows.len() >= 5,
            "method={method} expected >= 5 forest nodes, got {}",
            res.rows.len()
        );
        // Verify fork point exists (shared prefix splits into win & fail branches!)
        assert!(
            res.rows.iter().any(|r| r[6] == JsonValue::Bool(true)),
            "method={method} must detect decision fork point"
        );
    }

    // 2. Hardening RLS isolation via SQL: `role_ta` requesting `project_id = 'tenant_b'` MUST get 0 rows!
    let leak_sql = db
        .query_as_role(
            "SELECT * FROM ROLLOUT_FOREST(prompt_group = 'g1', project_id = 'tenant_b', method = 'grpo')",
            Some("role_ta"),
        )
        .unwrap();
    assert_eq!(
        leak_sql.rows.len(),
        0,
        "RLS VIOLATION: tenant_a saw tenant_b rollout forest rows via SQL!"
    );

    // 3. Live HTTP `POST /api/v1/rl/rollout-forest` (JSON + zero-copy Arrow IPC + RLS!)
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let req_body = br#"{"prompt_group":"g1","project_id":"tenant_a","method":"grpo","gamma":0.99}"#;

    // Unauthenticated -> 401
    let (st_unauth, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/rl/rollout-forest",
        &[("Content-Type", "application/json")],
        req_body,
    );
    assert_eq!(st_unauth, 401);

    // Authenticated JSON response
    let (st_json, _, body_json) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/rl/rollout-forest",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "key_ta_v140"),
        ],
        req_body,
    );
    assert_eq!(st_json, 200);
    let parsed = json::parse(std::str::from_utf8(&body_json).unwrap()).unwrap();
    assert_eq!(parsed.get("rollout_count").and_then(|v| v.as_i64()), Some(4));

    // Authenticated zero-copy Arrow IPC response
    let (st_arrow, hdr_arrow, body_arrow) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/rl/rollout-forest",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/vnd.apache.arrow.stream"),
            ("X-API-Key", "key_ta_v140"),
        ],
        req_body,
    );
    assert_eq!(st_arrow, 200);
    assert!(hdr_arrow.contains("application/vnd.apache.arrow.stream"));
    let reader = StreamReader::try_new(std::io::Cursor::new(body_arrow), None).unwrap();
    let total_arrow_rows: usize = reader.map(|b| b.unwrap().num_rows()).sum();
    assert!(total_arrow_rows >= 5);

    // Tenant A requesting Tenant B via HTTP -> 0 rollouts leaked!
    let (st_cross, _, body_cross) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/rl/rollout-forest",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "key_ta_v140"),
        ],
        br#"{"prompt_group":"g1","project_id":"tenant_b","method":"grpo"}"#,
    );
    assert_eq!(st_cross, 200);
    let cross_parsed = json::parse(std::str::from_utf8(&body_cross).unwrap()).unwrap();
    assert_eq!(
        cross_parsed.get("rollout_count").and_then(|v| v.as_i64()),
        Some(0)
    );

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pillar7_merkle_branch_diff_failure_cluster_and_hybrid_ai_planner() {
    let dir = temp_dir("p7_merkle_diff");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE ROLE role_a API_KEY 'ka'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_a").unwrap();
    db.query("GRANT SELECT ON scores TO role_a").unwrap();
    db.query("CREATE POLICY pol_a ON spans FOR role_a USING project_id = 'tenant_a'")
        .unwrap();

    // Shared 4-turn prefix, diverging cleanly at turn index 4!
    let prefix = vec![
        ChatMessage::new("system", "System prompt v1"),
        ChatMessage::new("user", "Optimize database query planner"),
        ChatMessage::new("assistant", "Inspecting query plan"),
        ChatMessage::new("tool", "EXPLAIN output: HashJoin"),
    ];
    let tid_win = TraceId::new_random();
    let tid_fail = TraceId::new_random();
    let tid_other = TraceId::new_random();

    let mut msgs_win = prefix.clone();
    msgs_win.push(ChatMessage::new("assistant", "WIN_DECISION: push Bloom filter"));
    let mut sp_w = make_span(tid_win, "plan_step", SpanKind::Llm);
    sp_w.input_messages = msgs_win;
    sp_w.attributes
        .insert("project_id".into(), JsonValue::String("tenant_a".into()));
    db.ingest_span(sp_w).unwrap();
    db.put_score(make_score(tid_win, "correctness", 1.0, Some(true)))
        .unwrap();

    let mut msgs_fail = prefix.clone();
    msgs_fail.push(ChatMessage::new("assistant", "FAIL_DECISION: nested loop scan"));
    let mut sp_f = make_span(tid_fail, "plan_step", SpanKind::Llm);
    sp_f.input_messages = msgs_fail;
    sp_f.status = SpanStatus::Error;
    sp_f.attributes
        .insert("project_id".into(), JsonValue::String("tenant_a".into()));
    db.ingest_span(sp_f).unwrap();
    db.put_score(make_score(tid_fail, "correctness", 0.0, Some(false)))
        .unwrap();

    let mut sp_b = make_span(tid_other, "secret_b", SpanKind::Llm);
    sp_b.input_messages = prefix.clone();
    sp_b.attributes
        .insert("project_id".into(), JsonValue::String("tenant_b".into()));
    db.ingest_span(sp_b).unwrap();

    // 1. SQL `DIFF TRAJECTORY '<a>' AND '<b>'`
    let diff_res = db
        .query(&format!(
            "DIFF TRAJECTORY '{}' AND '{}'",
            tid_win.to_hex(),
            tid_fail.to_hex()
        ))
        .unwrap();
    assert_eq!(diff_res.rows.len(), 1);
    let extra = diff_res.extra_json.unwrap();
    assert_eq!(
        extra.get("common_prefix_depth").and_then(|v| v.as_i64()),
        Some(4)
    );
    assert_eq!(
        extra.get("divergence_step_index").and_then(|v| v.as_i64()),
        Some(4)
    );
    assert!(
        extra
            .get("chunk_reads_used")
            .and_then(|v| v.as_i64())
            .unwrap_or(99)
            <= 2
    );

    // 2. SQL scalar functions `MERKLE_LCA`, `DIVERGENCE_POINT`, `MERKLE_PREFIX_SHARE`
    let fn_res = db
        .query(&format!(
            "SELECT MERKLE_LCA('{a}', '{b}'), DIVERGENCE_POINT('{a}', '{b}'), MERKLE_PREFIX_SHARE('{a}', '{b}')",
            a = tid_win.to_hex(),
            b = tid_fail.to_hex()
        ))
        .unwrap();
    assert!(fn_res.rows[0][0].as_str().is_some_and(|s| s.len() == 64));
    assert_eq!(fn_res.rows[0][1].as_i64(), Some(4));
    assert!(fn_res.rows[0][2].as_f64().unwrap() > 0.5);

    // 3. Fleet-wide `DIFF TRAJECTORY FAILURE_CLUSTER WHERE project_id = 'tenant_a'`
    let fc_res = db
        .query("DIFF TRAJECTORY FAILURE_CLUSTER WHERE project_id = 'tenant_a'")
        .unwrap();
    assert_eq!(fc_res.rows.len(), 1);

    // 4. Hardening RLS check: tenant_a CANNOT diff against tenant_b's trace AND cannot probe raw 64-hex hashes!
    assert!(
        db.query_as_role(
            &format!(
                "DIFF TRAJECTORY '{}' AND '{}'",
                tid_win.to_hex(),
                tid_other.to_hex()
            ),
            Some("role_a"),
        )
        .is_err(),
        "RLS VIOLATION: tenant_a diffed tenant_b trace!"
    );
    let raw_lca_hex = fn_res.rows[0][0].as_str().unwrap();
    let probe_res = db
        .query_as_role(
            &format!("SELECT MERKLE_LCA('{raw_lca_hex}', '{raw_lca_hex}')"),
            Some("role_a"),
        )
        .unwrap();
    assert_eq!(
        probe_res.rows[0][0],
        JsonValue::Null,
        "tenant-scoped role must NOT probe raw Merkle hashes directly"
    );

    // 5. Fused Hybrid AI Planner selective-first ordering + short-circuit verification
    let plan = HybridAiQueryPlan::plan(
        vec![
            HybridPrimitive::TrajectoryPattern {
                pattern: "Llm -> Tool".into(),
                estimated_candidates: 5000,
            },
            HybridPrimitive::FullTextFst {
                terms: vec!["Bloom".into()],
                estimated_candidates: 200,
            },
            HybridPrimitive::VectorSearch {
                query_dim: 128,
                top_k: 25,
                metric: "cosine".into(),
                estimated_candidates: 25,
            },
        ],
        100_000,
    );
    assert!(matches!(plan.ordered_stages[0], HybridPrimitive::VectorSearch { .. }));
    assert!(plan.format_explain().contains("HybridAiQueryPlan"));
    let mut visited_stages = 0usize;
    let intersected = execute_fused_hybrid_intersection(&plan, |_stage, prev| {
        visited_stages += 1;
        if visited_stages == 1 {
            let mut s = HashSet::new();
            s.insert(tid_win);
            Ok(s)
        } else {
            assert!(prev.is_some());
            Ok(HashSet::new()) // triggers immediate short-circuit before stage 3!
        }
    })
    .unwrap();
    assert!(intersected.is_empty());
    assert_eq!(visited_stages, 2, "fused planner must short-circuit on empty intersection");

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pillar8_kv_cache_cliff_and_agent_loop_sql_http_and_rls() {
    let dir = temp_dir("p8_kv_loops");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_k8".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ROLE role_p8 API_KEY 'key_p8_a'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_p8").unwrap();
    db.query("CREATE POLICY pol_p8 ON spans FOR role_p8 USING project_id = 'tenant_a'")
        .unwrap();

    // 1. Ingest 8 traces for tenant_a with a turn-1 dynamic timestamp busting a large shared prompt!
    let big_suffix = "large_shared_repository_context_tokens ".repeat(250);
    for i in 0..8 {
        let tid = TraceId::new_random();
        let mut sp = make_span(tid, "llm_call", SpanKind::Llm);
        sp.input_messages = vec![
            ChatMessage::new("system", "Stable root system instruction"),
            ChatMessage::new("user", format!("Timestamp=2026-12-05T00:00:0{i}Z")), // cache-bust cliff!
            ChatMessage::new("user", big_suffix.clone()),
        ];
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant_a".into()));
        db.ingest_span(sp).unwrap();
    }

    // 2. Ingest a trace with Consecutive Tool Thrash (4 identical tool calls) for tenant_a
    let loop_tid = TraceId::new_random();
    for step in 0..4u32 {
        let mut sp = make_span(loop_tid, "tool_call", SpanKind::Tool);
        sp.step_index = step;
        sp.start_ns = 1_000_000 + (step as u64) * 10_000_000;
        sp.end_ns = sp.start_ns + 5_000_000;
        sp.tool_name = "search_code".into();
        sp.tool_args = r#"{"q":"same_query"}"#.into();
        sp.input_tokens = 2000;
        sp.cost_usd = 0.02;
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant_a".into()));
        db.ingest_span(sp).unwrap();
    }

    // 3. Ingest a loop trace in tenant_b to verify RLS hides it from role_p8!
    let loop_tid_b = TraceId::new_random();
    for step in 0..4u32 {
        let mut sp = make_span(loop_tid_b, "tool_call_b", SpanKind::Tool);
        sp.step_index = step;
        sp.start_ns = 1_000_000 + (step as u64) * 10_000_000;
        sp.end_ns = sp.start_ns + 5_000_000;
        sp.tool_name = "secret_b_tool".into();
        sp.tool_args = r#"{"secret":"b"}"#.into();
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant_b".into()));
        db.ingest_span(sp).unwrap();
    }

    // SQL ANALYZE KV_CACHE & DETECT AGENT_LOOPS
    let kv_sql = db
        .query("ANALYZE KV_CACHE WHERE project_id = 'tenant_a'")
        .unwrap();
    assert!(!kv_sql.rows.is_empty(), "must detect turn-1 KV-cache cliff");
    let kv_json = kv_sql.extra_json.unwrap();
    assert!(
        kv_json
            .get("wasted_miss_cost_usd")
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0)
            > 0.0
    );

    let loop_sql = db
        .query("DETECT AGENT_LOOPS WHERE project_id = 'tenant_a'")
        .unwrap();
    assert_eq!(loop_sql.rows.len(), 1);

    // HTTP `/api/v1/analytics/kv-cache` & `/api/v1/analytics/agent-loops` with strict RLS!
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let (st1, _, b1) = raw_http_request(
        &srv.addr,
        "GET",
        "/api/v1/analytics/kv-cache",
        &[("X-API-Key", "key_p8_a")],
        &[],
    );
    assert_eq!(st1, 200);
    let j1 = json::parse(std::str::from_utf8(&b1).unwrap()).unwrap();
    assert!(j1.get("cliffs").and_then(|v| v.as_array()).is_some_and(|a| !a.is_empty()));

    // Tenant A requesting tenant_b's loops MUST get 0 findings!
    let (st2, _, b2) = raw_http_request(
        &srv.addr,
        "GET",
        "/api/v1/analytics/agent-loops?project_id=tenant_b",
        &[("X-API-Key", "key_p8_a")],
        &[],
    );
    assert_eq!(st2, 200);
    let j2 = json::parse(std::str::from_utf8(&b2).unwrap()).unwrap();
    assert_eq!(j2.get("loops_detected").and_then(|v| v.as_i64()), Some(0));

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pillar9_iceberg_v2_rest_catalog_and_external_parquet_iceberg_sql_join_security() {
    let dir = temp_dir("p9_iceberg");
    let exports_dir = dir.join("exports");
    std::fs::create_dir_all(&exports_dir).unwrap();

    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["admin_p9".into()];
    cfg.copy_allowed_dir = Some(exports_dir.clone());
    let db = TrajectDb::open(cfg).unwrap();

    // Create tenant_a role with write permissions
    db.query("CREATE ROLE role_ice_a WRITE API_KEY 'key_ice_a'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_ice_a").unwrap();
    db.query("CREATE POLICY pol_ice_a ON spans FOR role_ice_a USING project_id = 'tenant_a'")
        .unwrap();

    // 1. Live HTTP Apache Iceberg v2 REST Catalog (Config, Namespaces, Tables, OCC 409, Auth & Tenant ACL!)
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();

    // Unauthenticated -> 401 fail-closed!
    let (st_unauth, _, _) = raw_http_request(&srv.addr, "GET", "/v1/namespaces", &[], &[]);
    assert_eq!(st_unauth, 401);

    // P0-1 Regression Guard: double-slash `//v1/namespaces` MUST be rejected (400), NEVER circumvention auth!
    let (st_dslash, _, _) = raw_http_request(&srv.addr, "GET", "//v1/namespaces/tenant_a/tables", &[], &[]);
    assert_eq!(st_dslash, 400);
    let (st_dslash_api, _, _) = raw_http_request(&srv.addr, "GET", "//api/v1/traces/00000000000000000000000000000001", &[], &[]);
    assert_eq!(st_dslash_api, 400);

    // GET /v1/config
    let (st_cfg, _, b_cfg) = raw_http_request(
        &srv.addr,
        "GET",
        "/v1/config",
        &[("X-API-Key", "admin_p9")],
        &[],
    );
    assert_eq!(st_cfg, 200);
    assert!(std::str::from_utf8(&b_cfg).unwrap().contains("warehouse"));

    // Create namespaces tenant_a & tenant_b
    let (st_nsa, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/v1/namespaces",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "admin_p9"),
        ],
        br#"{"namespace":["tenant_a"],"properties":{"owner":"team_a"}}"#,
    );
    assert_eq!(st_nsa, 200);
    let (st_nsb, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/v1/namespaces",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "admin_p9"),
        ],
        br#"{"namespace":["tenant_b"]}"#,
    );
    assert_eq!(st_nsb, 200);

    // Tenant A lists namespaces -> sees ONLY tenant_a (NEVER tenant_b!)
    let (st_list_a, _, b_list_a) = raw_http_request(
        &srv.addr,
        "GET",
        "/v1/namespaces",
        &[("X-API-Key", "key_ice_a")],
        &[],
    );
    assert_eq!(st_list_a, 200);
    let list_a_str = std::str::from_utf8(&b_list_a).unwrap();
    assert!(list_a_str.contains("tenant_a") && !list_a_str.contains("tenant_b"));

    // Tenant A attempting to access tenant_b namespace -> 403 Forbidden!
    let (st_forbid, _, _) = raw_http_request(
        &srv.addr,
        "GET",
        "/v1/namespaces/tenant_b/tables",
        &[("X-API-Key", "key_ice_a")],
        &[],
    );
    assert_eq!(st_forbid, 403);

    // Create table + OCC snapshot commit (200 on first commit, 409 Conflict on stale snapshot!)
    let (st_ct, _, body_ct) = raw_http_request(
        &srv.addr,
        "POST",
        "/v1/namespaces/tenant_a/tables",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "key_ice_a"),
        ],
        br#"{"name":"eval_metrics","schema":{"fields":[{"id":1,"name":"trace_id","type":"string","required":true},{"id":2,"name":"score","type":"double","required":false}]}}"#,
    );
    assert_eq!(st_ct, 200);
    let ct_json = json::parse(std::str::from_utf8(&body_ct).unwrap()).unwrap();
    let table_loc = ct_json
        .get("metadata")
        .and_then(|m| m.get("location"))
        .and_then(|v| v.as_str())
        .expect("Iceberg create_table must return metadata.location")
        .trim_end_matches('/');

    let commit_1 = format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"manifest-list":"{table_loc}/metadata/m1.avro","summary":{{"added-records":"10","added-data-files":"1"}}}}}}]}}"#
    );
    let (st_c1, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/v1/namespaces/tenant_a/tables/eval_metrics",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "key_ice_a"),
        ],
        commit_1.as_bytes(),
    );
    assert_eq!(st_c1, 200);

    // Stale OCC assertion (expects snapshot-id 999 != 101) -> 409 Conflict!
    let stale_commit = format!(
        r#"{{"requirements":[{{"type":"assert-ref-snapshot-id","snapshot-id":999}}],"updates":[{{"action":"add-snapshot","snapshot":{{"snapshot-id":102,"manifest-list":"{table_loc}/metadata/m2.avro"}}}}]}}"#
    );
    let (st_c2, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/v1/namespaces/tenant_a/tables/eval_metrics",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "key_ice_a"),
        ],
        stale_commit.as_bytes(),
    );
    assert_eq!(st_c2, 409);

    // P0-4 / P1-4 Regression Guard: malicious destination-host validation / out-of-prefix manifest-list URI rejected!
    let ssrf_commit = br#"{"requirements":[{"type":"assert-ref-snapshot-id","snapshot-id":101}],"updates":[{"action":"add-snapshot","snapshot":{"snapshot-id":103,"manifest-list":"http://169.254.169.254/latest/meta-data/"}}]}"#;
    let (st_ssrf_snap, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/v1/namespaces/tenant_a/tables/eval_metrics",
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", "key_ice_a"),
        ],
        ssrf_commit,
    );
    assert!(
        st_ssrf_snap == 400 || st_ssrf_snap == 403,
        "SSRF manifest-list must be rejected (got {st_ssrf_snap})"
    );

    // 2. Zero-Copy External Parquet & Bidirectional Apache Iceberg v2 SQL Queries + Live JOIN with `spans`!
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    for (tid, name) in [(tid1, "agent_run_1"), (tid2, "agent_run_2")] {
        let mut sp = make_span(tid, name, SpanKind::Llm);
        sp.attributes
            .insert("project_id".into(), JsonValue::String("tenant_a".into()));
        db.ingest_span(sp).unwrap();
    }

    let pq_path = exports_dir.join("external_labels.parquet");
    let cols = vec!["trace_id".to_string(), "label".to_string(), "reward".to_string()];
    let rows = vec![
        vec![
            JsonValue::String(tid1.to_hex()),
            JsonValue::String("gold".into()),
            JsonValue::Float(0.95),
        ],
        vec![
            JsonValue::String(tid2.to_hex()),
            JsonValue::String("silver".into()),
            JsonValue::Float(0.55),
        ],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

    let ice_dir = exports_dir.join("iceberg_labels");
    export_iceberg_v2_local(&ice_dir, "iceberg_labels", &cols, &rows).unwrap();

    db.query(&format!(
        "CREATE EXTERNAL TABLE ext_pq ENGINE = Parquet('{}')",
        pq_path.display()
    ))
    .unwrap();
    db.query(&format!(
        "CREATE EXTERNAL TABLE ext_ice ENGINE = Iceberg('{}')",
        ice_dir.display()
    ))
    .unwrap();

    // Direct SQL query on External Parquet & External Iceberg v2!
    let pq_res = db
        .query("SELECT label, reward FROM ext_pq ORDER BY reward DESC")
        .unwrap();
    assert_eq!(pq_res.rows.len(), 2);
    assert_eq!(pq_res.rows[0][0], JsonValue::String("gold".into()));

    let ice_res = db
        .query("SELECT label, reward FROM ext_ice ORDER BY reward DESC")
        .unwrap();
    assert_eq!(ice_res.rows.len(), 2);
    assert_eq!(ice_res.rows[0][0], JsonValue::String("gold".into()));

    // Live SQL JOIN between native `spans` and zero-copy External Parquet table!
    let joined = db
        .query(
            "SELECT s.name, p.label, p.reward FROM spans s INNER JOIN ext_pq p ON s.trace_id = p.trace_id WHERE p.reward > 0.8",
        )
        .unwrap();
    assert_eq!(joined.rows.len(), 1);
    assert_eq!(joined.rows[0][0], JsonValue::String("agent_run_1".into()));
    assert_eq!(joined.rows[0][1], JsonValue::String("gold".into()));

    // 3. Hardening Security Checks: path traversal, destination-host validation, non-admin DDL, and fail-closed external SELECT MUST ALL BE REJECTED!
    assert!(db
        .query("CREATE EXTERNAL TABLE evil_trav ENGINE = Parquet('../../etc/passwd')")
        .is_err());
    assert!(db
        .query("CREATE EXTERNAL TABLE evil_ssrf ENGINE = Parquet('http://169.254.169.254/latest/meta-data/')")
        .is_err());
    assert!(db
        .query_as_role(
            &format!(
                "CREATE EXTERNAL TABLE evil_priv ENGINE = Parquet('{}')",
                pq_path.display()
            ),
            Some("role_ice_a")
        )
        .is_err());
    // P0-4 Regression Guard: non-admin role without explicit grant on `ext_pq` is denied fail-closed!
    assert!(db
        .query_as_role("SELECT * FROM ext_pq", Some("role_ice_a"))
        .is_err());
    // Regression guard: `i64::MIN % -1` and `ABS(i64::MIN)` never panic and are exact.
    let min_mod = db
        .query("SELECT (-9223372036854775807 - 1) % -1, ABS(-9223372036854775807 - 1)")
        .unwrap();
    assert_eq!(min_mod.rows[0], vec![JsonValue::Int(0), JsonValue::Float(9_223_372_036_854_775_808.0)]);

    // Clean DROP EXTERNAL TABLE (must NOT delete underlying Parquet file!)
    db.query("DROP EXTERNAL TABLE ext_pq").unwrap();
    assert!(pq_path.exists());

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_v140_overall_latency_sanity() {
    let t0 = Instant::now();
    let dir = temp_dir("sanity");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let _ = db.query("SELECT 1 + 1").unwrap();
    assert!(t0.elapsed() < Duration::from_secs(10));
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
