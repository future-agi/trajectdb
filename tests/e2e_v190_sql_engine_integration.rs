//! End-to-End v1.9.0 SQL + `TrajectDb` Engine Unified Integration Suite.
//!
//! Covers all 7 merged v1.9.0 production tracks wired end-to-end through `TrajectDb` and SQL:
//! 1. Native AI Context-Compaction (`REHYDRATE TRAJECTORY`, `ANALYZE COMPACTION`) + tenant isolation.
//! 2. Post-Quantum `PQ_HYBRID_MLKEM768_XCHACHA20` (`TAE3` Suite 6) across `.ctseg` & `.tivf` +
//!    `SHRED ENCRYPTION KEY` + `PROVE ERASURE` + `PROVE TRACE` + `VERIFY PROOF`.
//! 3. Zero-Copy CoW Branching (`CREATE/SHOW/DIFF/MERGE/DROP BRANCH`) + GC segment pinning during `COMPACT`.
//! 4. Streaming Continuous Alerts (`CREATE/SHOW/DROP CONTINUOUS ALERT`, `SHOW ALERT HISTORY`) +
//!    live inline ingest evaluation + destination-host validation rejection + RBAC.
//! 5. Native MCAP v0 ingest + nanosecond multi-sensor `ASOF` sync + `MINE SCENARIOS` SQL +
//!    flight trigger policy deployment.
//! 6. Zero-copy DLPack v1.0 RLVR `ShmTensorRing` training export (`export_rlvr_dlpack_shm`).
//! 7. Non-superuser RBAC enforcement on `PROVE ERASURE`, `DROP BRANCH`, `CREATE/DROP CONTINUOUS ALERT`.
//! 8. Full persistence across `TrajectDb` close & reopen in both Plaintext and Whole-DB KMS TDE modes.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{CipherSuite, KeyRing};
use trajectdb::edge_flight_recorder::{TriggerCondition, TriggerPolicy, TriggerRule};
use trajectdb::ingest::mcap::{
    McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::compaction::{sha256_messages, RehydrateMode};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::dlpack_feeder::{PopResult, ShmTensorConsumer};
use trajectdb::storage::ivf_vector::{IvfBuildConfig, IvfVectorIndex, IvfVectorItem};
use trajectdb::storage::merkle_dag::CompactionEdge;
use trajectdb::{DbConfig, DbError, EvalScore, TrajectDb};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb-v190-e2e-{tag}-{}-{seq}-{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_span(
    trace_id: TraceId,
    tenant_id: &str,
    name: &str,
    step_index: u32,
    start_ns: u64,
    duration_ms: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
    attrs.insert("project_id".into(), JsonValue::String(tenant_id.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        step_index,
        start_ns,
        end_ns: start_ns + duration_ms * 1_000_000,
        input_tokens: 120,
        output_tokens: 45,
        attributes: attrs,
        ..Span::default()
    }
}

fn chat_msg(role: &str, content: &str) -> ChatMessage {
    ChatMessage {
        role: role.to_string(),
        content: content.to_string(),
        name: None,
        tool_call_id: None,
        parts: None,
        tool_calls: Vec::new(),
    }
}

fn setup_compacted_trace(
    db: &TrajectDb,
    trace_id: TraceId,
    tenant_id: &str,
) -> (Vec<ChatMessage>, ChatMessage) {
    let orig_msgs = vec![
        chat_msg("system", "You are an incident triage agent for /etc/trajectdb/prod.yaml."),
        chat_msg("user", "Investigate CVE-2026-44102 on host api-prod-01.internal (ERR_TIMEOUT)."),
        chat_msg(
            "assistant",
            "Checked /var/log/trajectdb/engine.log and isolated commit 9a1b2c3d4e5f.",
        ),
        chat_msg("user", "Confirm rollback ticket INC-88421 and validate latency."),
        chat_msg("assistant", "Rollback INC-88421 verified cleanly at p99 = 4.2ms."),
    ];
    let summary_msg = chat_msg(
        "system",
        "[COMPACTED SUMMARY] Triaged CVE-2026-44102 on api-prod-01.internal via /etc/trajectdb/prod.yaml and /var/log/trajectdb/engine.log; tracked INC-88421.",
    );

    let base_ns = now_unix_nanos();
    // Ingest turns 0..=3 incrementally so Merkle-DAG creates node hashes h0 -> h1 -> h2 -> h3
    let mut turn_heads = Vec::new();
    for i in 0..4usize {
        let mut sp = make_span(
            trace_id,
            tenant_id,
            &format!("turn_{i}"),
            i as u32,
            base_ns + (i as u64) * 10_000_000,
            25,
        );
        sp.input_messages = orig_msgs[..=i].to_vec();
        db.ingest_spans(vec![sp]).unwrap();
        let spans = db.get_trace_spans(&trace_id).unwrap();
        let head = spans
            .iter()
            .find(|s| s.step_index == i as u32)
            .and_then(|s| s.context_dag_head)
            .expect("ingested span must carry Merkle context_dag_head");
        turn_heads.push(head.0);
    }

    // Ingest summary turn root node (h_sum)
    let mut sum_sp = make_span(
        trace_id,
        tenant_id,
        "compaction_summary",
        4,
        base_ns + 40_000_000,
        15,
    );
    sum_sp.input_messages = vec![summary_msg.clone()];
    db.ingest_spans(vec![sum_sp]).unwrap();
    let summary_head = db
        .get_trace_spans(&trace_id)
        .unwrap()
        .into_iter()
        .find(|s| s.step_index == 4)
        .and_then(|s| s.context_dag_head)
        .expect("summary span must carry context_dag_head")
        .0;

    // Ingest post-compaction turn [summary_msg, orig_msgs[4]] -> h_post
    let mut post_sp = make_span(
        trace_id,
        tenant_id,
        "post_compaction_turn",
        5,
        base_ns + 50_000_000,
        30,
    );
    post_sp.input_messages = vec![summary_msg.clone(), orig_msgs[4].clone()];
    db.ingest_spans(vec![post_sp]).unwrap();
    let post_head = db
        .get_trace_spans(&trace_id)
        .unwrap()
        .into_iter()
        .find(|s| s.step_index == 5)
        .and_then(|s| s.context_dag_head)
        .expect("post-compaction span must carry context_dag_head")
        .0;

    let tid_hex = trace_id.to_hex();
    let edge = CompactionEdge::new(
        tid_hex.clone(),
        tenant_id,
        1,
        turn_heads[3],
        turn_heads.clone(),
        summary_head,
        Some(post_head),
        420,
        85,
        (base_ns + 45_000_000) as i64,
        "rolling_summary",
        BTreeMap::new(),
    );
    let edge_id = db.record_compaction_edge(edge).unwrap();
    assert_ne!(edge_id, [0u8; 32]);
    db.record_compaction_trace_head(&tid_hex, tenant_id, post_head)
        .unwrap();

    (orig_msgs, summary_msg)
}

fn build_test_mcap_bytes(
    ttc_sec: f64,
    brake_g: f64,
    disengagement: bool,
    base_ts_ns: u64,
) -> Vec<u8> {
    let mut writer = McapWriter::new(
        McapHeader {
            profile: "ros2_autonomy".into(),
            library: "trajectdb-test".into(),
        },
        McapWriteOptions {
            compression: McapCompression::Lz4,
            ..McapWriteOptions::default()
        },
    );
    let schema_id = writer.add_schema("telemetry_json", "jsonschema", b"{}").unwrap();
    let ch_planner = writer
        .add_channel(schema_id, "/planner/state", "json", BTreeMap::new())
        .unwrap();
    let ch_imu = writer
        .add_channel(schema_id, "/sensor/imu", "json", BTreeMap::new())
        .unwrap();

    for i in 0..5u64 {
        let ts = base_ts_ns + i * 100_000_000; // 10 Hz
        let imu_payload = format!(r#"{{"steering_torque_nm": {:.2}}}"#, if i == 2 { 8.5 } else { 0.4 });
        writer
            .write_message(&McapMessage {
                channel_id: ch_imu,
                sequence: i as u32,
                log_time: ts.saturating_sub(5_000_000),
                publish_time: ts.saturating_sub(5_000_000),
                data: imu_payload.into_bytes(),
            })
            .unwrap();

        let planner_payload = if i == 2 {
            format!(
                r#"{{"ttc_sec": {ttc_sec}, "brake_g": {brake_g}, "human_disengagement": {disengagement}}}"#
            )
        } else {
            r#"{"ttc_sec": 6.5, "brake_g": 0.05, "human_disengagement": false}"#.to_string()
        };
        writer
            .write_message(&McapMessage {
                channel_id: ch_planner,
                sequence: i as u32,
                log_time: ts,
                publish_time: ts,
                data: planner_payload.into_bytes(),
            })
            .unwrap();
    }
    writer.finish().unwrap()
}

// =================================================================================================
// Test 1: REHYDRATE TRAJECTORY (EXACT_LLM, FULL_LOSSLESS, AT TURN) + ANALYZE COMPACTION + RLS
// =================================================================================================

#[test]
fn test_v190_e2e_01_compaction_rehydrate_and_analyze_sql_tenant_isolation() {
    let dir = temp_dir("compaction");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Create two tenant-scoped roles with strict RLS policies
    db.create_role(RoleDef {
        role_name: "role_alpha".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_alpha".into(),
        table_name: "spans".into(),
        role_name: "role_alpha".into(),
        filter_column: "tenant_id".into(),
        filter_value: "tenant_alpha".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    db.create_role(RoleDef {
        role_name: "role_beta".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_beta".into(),
        table_name: "spans".into(),
        role_name: "role_beta".into(),
        filter_column: "tenant_id".into(),
        filter_value: "tenant_beta".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let (orig_msgs, _summary_msg) = setup_compacted_trace(&db, tid, "tenant_alpha");

    // 1. EXACT_LLM view via SQL as role_alpha (should have summary + post turn = 2 turns)
    let res_exact = db
        .query_as_role(
            &format!("REHYDRATE TRAJECTORY '{tid_hex}' EXACT_LLM"),
            Some("role_alpha"),
        )
        .unwrap();
    assert_eq!(res_exact.rows.len(), 2);
    assert_eq!(res_exact.rows[0][5], JsonValue::Bool(true)); // is_compaction_summary
    assert_eq!(res_exact.rows[1][5], JsonValue::Bool(false));

    // 2. FULL_LOSSLESS view via SQL as role_alpha (must recover all 5 original turns bit-for-bit!)
    let res_full = db
        .query_as_role(
            &format!("REHYDRATE TRAJECTORY '{tid_hex}' FULL_LOSSLESS"),
            Some("role_alpha"),
        )
        .unwrap();
    assert_eq!(res_full.rows.len(), orig_msgs.len());
    let expected_sha = trajectdb::codec::base64::hex_encode(&sha256_messages(&orig_msgs));
    let actual_sha = res_full
        .extra_json
        .as_ref()
        .and_then(|j| j.get("sha256_digest"))
        .and_then(|v| v.as_str())
        .unwrap();
    assert_eq!(actual_sha, expected_sha);

    // 3. AT TURN 2 via SQL as role_alpha (turns 0, 1, 2 = 3 turns)
    let res_at = db
        .query_as_role(
            &format!("REHYDRATE TRAJECTORY '{tid_hex}' AT TURN 2"),
            Some("role_alpha"),
        )
        .unwrap();
    assert_eq!(res_at.rows.len(), 3);
    assert_eq!(res_at.rows[2][3], JsonValue::String(orig_msgs[2].content.clone()));

    // 4. ANALYZE COMPACTION via SQL as role_alpha
    let res_analyze = db
        .query_as_role(
            &format!("ANALYZE COMPACTION '{tid_hex}'"),
            Some("role_alpha"),
        )
        .unwrap();
    assert_eq!(res_analyze.rows.len(), 1);
    assert_eq!(res_analyze.rows[0][2], JsonValue::Int(1)); // compaction_count
    assert!(res_analyze.rows[0][6].as_i64().unwrap() > 0); // cumulative_tokens_saved
    assert!(res_analyze.rows[0][7].as_f64().unwrap() > 1.0); // overall_compression_ratio

    // 5. Cross-tenant isolation: role_beta MUST be denied both REHYDRATE and ANALYZE COMPACTION!
    let err_rehydrate = db
        .query_as_role(
            &format!("REHYDRATE TRAJECTORY '{tid_hex}' FULL_LOSSLESS"),
            Some("role_beta"),
        )
        .unwrap_err();
    assert!(
        matches!(err_rehydrate, DbError::PermissionDenied(_)),
        "expected PermissionDenied for cross-tenant REHYDRATE, got {err_rehydrate:?}"
    );

    let err_analyze = db
        .query_as_role(
            &format!("ANALYZE COMPACTION '{tid_hex}'"),
            Some("role_beta"),
        )
        .unwrap_err();
    assert!(
        matches!(err_analyze, DbError::PermissionDenied(_)),
        "expected PermissionDenied for cross-tenant ANALYZE COMPACTION, got {err_analyze:?}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 2: PQ_HYBRID_MLKEM768_XCHACHA20 (.ctseg + .tivf) + SHRED + PROVE ERASURE + PROVE TRACE + VERIFY PROOF
// =================================================================================================

#[test]
fn test_v190_e2e_02_pq_hybrid_ctseg_tivf_shred_prove_erasure_and_prove_trace() {
    let dir = temp_dir("pq_proofs");
    let master_key = [0xA5u8; 32];
    let pq_ring = KeyRing::new(1, master_key)
        .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);

    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(pq_ring.clone());
    let db = TrajectDb::open(cfg).unwrap();

    // 1. CREATE ENCRYPTION KEY using post-quantum TAE3 Suite 6 via SQL
    let ck = db
        .query("CREATE ENCRYPTION KEY 'pq_k' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
        .unwrap();
    assert_eq!(ck.rows[0][3], JsonValue::String("PQ_HYBRID_MLKEM768_XCHACHA20".into()));

    let show_keys = db.query("SHOW ENCRYPTION KEYS").unwrap();
    assert!(show_keys
        .rows
        .iter()
        .any(|r| r[0] == JsonValue::String("pq_k".into())
            && r[3] == JsonValue::String("PQ_HYBRID_MLKEM768_XCHACHA20".into())));

    // 2. Encrypted .ctseg table using PQ named key 'pq_k'
    db.query(
        "CREATE TABLE pq_secrets (id Int64, secret String ENCRYPTED WITH KEY 'pq_k') ENGINE = MergeTree() ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO pq_secrets (id, secret) VALUES (1, 'quantum-safe-payload-01')")
        .unwrap();
    db.flush().unwrap();
    let sel = db.query("SELECT id, secret FROM pq_secrets").unwrap();
    assert_eq!(sel.rows.len(), 1);
    assert_eq!(
        sel.rows[0][1],
        JsonValue::String("quantum-safe-payload-01".into())
    );

    // 3. Encrypted .tivf IVF vector index using TAE3 Suite 6 PQ_HYBRID_MLKEM768_XCHACHA20!
    // (Validates our `TAE_MAX_ENVELOPE_OVERHEAD` update in `src/storage/ivf_vector.rs`.)
    let tivf_path = dir.join("pq_test.tivf");
    let items: Vec<IvfVectorItem> = (0..16u32)
        .map(|i| {
            let mut v = vec![0.0f32; 16];
            v[(i as usize) % 16] = 1.0;
            v[((i as usize) + 1) % 16] = 0.25 * (i as f32 + 1.0);
            IvfVectorItem {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                vector: v,
                tenant_id: "tenant_pq".into(),
            }
        })
        .collect();
    let ivf_cfg = IvfBuildConfig {
        dim: 16,
        nlist: 4,
        kmeans_iters: 4,
        key_ring: Some(pq_ring.clone()),
        ..IvfBuildConfig::default()
    };
    IvfVectorIndex::build_and_save(&items, &ivf_cfg, &tivf_path).unwrap();
    let reopened_ivf = IvfVectorIndex::open_with_keyring(&tivf_path, Some(pq_ring)).unwrap();
    let hits = reopened_ivf
        .search(&items[3].vector, 3, 4, Some("tenant_pq"))
        .unwrap();
    assert!(!hits.is_empty());
    assert_eq!(hits[0].span_id, items[3].span_id);

    // 4. PROVE TRACE + VERIFY PROOF with tenant isolation and tamper detection
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    let t_other = TraceId::new_random();
    let now = now_unix_nanos();
    db.ingest_spans(vec![
        make_span(t1, "tenant_pq", "llm_step_1", 0, now, 40),
        make_span(t2, "tenant_pq", "llm_step_2", 0, now + 1000, 50),
        make_span(t_other, "tenant_other", "other_step", 0, now + 2000, 60),
    ])
    .unwrap();

    let pt = db
        .query(&format!("PROVE TRACE '{}' TENANT 'tenant_pq'", t1.to_hex()))
        .unwrap();
    assert_eq!(pt.rows.len(), 1);
    let trace_proof_json = pt.rows[0][7].as_str().unwrap().to_string();

    let vp = db
        .query(&format!("VERIFY PROOF '{trace_proof_json}'"))
        .unwrap();
    assert_eq!(vp.rows[0][0], JsonValue::String("trace_inclusion".into()));
    assert_eq!(vp.rows[0][1], JsonValue::Bool(true));

    // Tamper with trace inclusion proof -> VERIFY PROOF MUST report valid = false!
    let tampered_trace = trace_proof_json.replace("\"span_count\":1", "\"span_count\":99");
    assert_ne!(tampered_trace, trace_proof_json);
    let vp_bad = db
        .query(&format!("VERIFY PROOF '{tampered_trace}'"))
        .unwrap();
    assert_eq!(vp_bad.rows[0][1], JsonValue::Bool(false));

    // Cross-tenant PROVE TRACE must fail (not found in tenant_pq)
    assert!(db
        .query(&format!(
            "PROVE TRACE '{}' TENANT 'tenant_pq'",
            t_other.to_hex()
        ))
        .is_err());

    // 5. PROVE ERASURE MUST REFUSE while key 'pq_k' is still active!
    assert!(
        db.query("PROVE ERASURE 'pq_k'").is_err(),
        "PROVE ERASURE must refuse while key is still active"
    );

    // 6. SHRED ENCRYPTION KEY 'pq_k' -> PROVE ERASURE -> VERIFY PROOF!
    let shred = db.query("SHRED ENCRYPTION KEY 'pq_k'").unwrap();
    assert_eq!(shred.rows[0][1], JsonValue::String("SHREDDED".into()));

    let pe = db.query("PROVE ERASURE 'pq_k'").unwrap();
    assert_eq!(pe.rows.len(), 1);
    assert_eq!(pe.rows[0][0], JsonValue::String("crypto_erasure".into()));
    assert_eq!(pe.rows[0][1], JsonValue::String("pq_k".into()));
    assert_eq!(
        pe.rows[0][3],
        JsonValue::String("PQ_HYBRID_MLKEM768_XCHACHA20".into())
    );
    assert_eq!(pe.rows[0][6], JsonValue::Bool(true)); // memtables_zeroized
    assert_eq!(pe.rows[0][7], JsonValue::Bool(true)); // query_cache_invalidated
    let erasure_proof_json = pe.rows[0][8].as_str().unwrap().to_string();

    let affected = pe
        .extra_json
        .as_ref()
        .and_then(|j| j.get("affected_tables"))
        .and_then(|v| v.as_array())
        .unwrap();
    assert!(affected
        .iter()
        .any(|t| t.as_str() == Some("pq_secrets")));

    let vpe = db
        .query(&format!("VERIFY PROOF '{erasure_proof_json}'"))
        .unwrap();
    assert_eq!(vpe.rows[0][0], JsonValue::String("crypto_erasure".into()));
    assert_eq!(vpe.rows[0][1], JsonValue::Bool(true));

    // Tampered erasure proof MUST fail verification
    let tampered_erasure = erasure_proof_json.replace("PQ_HYBRID_MLKEM768_XCHACHA20", "AES256_GCM");
    let vpe_bad = db
        .query(&format!("VERIFY PROOF '{tampered_erasure}'"))
        .unwrap();
    assert_eq!(vpe_bad.rows[0][1], JsonValue::Bool(false));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 3: CoW Branching SQL (CREATE/SHOW/DIFF/MERGE/DROP) + GC Segment Pin Protection on COMPACT
// =================================================================================================

#[test]
fn test_v190_e2e_03_cow_branching_sql_and_gc_segment_pin_protection() {
    let dir = temp_dir("cow_branch");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Create 3 distinct immutable .tseg segments on disk
    let now = now_unix_nanos();
    for batch in 0..3u64 {
        let sp = make_span(
            TraceId::new_random(),
            "default",
            &format!("base_batch_{batch}"),
            batch as u32,
            now + batch * 10_000_000,
            20,
        );
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }

    let segs_dir = dir.join("segments");
    let pinned_tseg_files: Vec<PathBuf> = fs::read_dir(&segs_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("tseg"))
        .collect();
    assert_eq!(pinned_tseg_files.len(), 3, "expected 3 flushed .tseg segments");

    // Create branch 'exp-a' via SQL (zero bytes copied, pins all 3 segments!)
    let cb = db
        .query("CREATE BRANCH 'exp-a' DESCRIPTION 'hyperparam sweep'")
        .unwrap();
    assert_eq!(cb.rows[0][0], JsonValue::String("exp-a".into()));
    assert_eq!(cb.rows[0][4], JsonValue::Int(3)); // pinned_segments
    assert_eq!(cb.rows[0][5], JsonValue::Int(0)); // segment_bytes_copied == 0!

    let sb = db.query("SHOW BRANCHES").unwrap();
    assert_eq!(sb.rows.len(), 1);
    assert_eq!(sb.rows[0][0], JsonValue::String("exp-a".into()));

    // Running COMPACT while 'exp-a' pins those 3 segments MUST NOT delete any of them!
    let (compacted_pinned, _) = db.compact().unwrap();
    assert_eq!(
        compacted_pinned, 0,
        "all 3 segments are pinned by 'exp-a' and must not be compacted away"
    );
    for p in &pinned_tseg_files {
        assert!(p.exists(), "pinned segment {:?} was unexpectedly unlinked!", p);
    }

    // Create 2 NEW unpinned segments -> COMPACT compacts ONLY the 2 unpinned segments,
    // leaving the 3 pinned segments intact!
    for batch in 3..5u64 {
        let sp = make_span(
            TraceId::new_random(),
            "default",
            &format!("new_batch_{batch}"),
            batch as u32,
            now + batch * 10_000_000,
            20,
        );
        db.ingest_spans(vec![sp]).unwrap();
        db.flush().unwrap();
    }
    let (compacted_unpinned, _) = db.compact().unwrap();
    assert_eq!(
        compacted_unpinned, 2,
        "only the 2 unpinned segments should be compacted"
    );
    for p in &pinned_tseg_files {
        assert!(p.exists(), "pinned segment {:?} must survive compaction of unpinned segments!", p);
    }

    // Write branch overlays, fork nested child 'exp-b' FROM 'exp-a', DIFF, MERGE (FAIL vs SOURCE_WINS)
    let shared_tid = TraceId::new_random();
    let shared_span = make_span(shared_tid, "default", "v1_shared", 0, now + 90_000_000, 15);
    db.branches
        .write_span_to_branch("exp-a", "default", shared_span.clone())
        .unwrap();

    let cb2 = db
        .query("CREATE BRANCH 'exp-b' FROM 'exp-a' DESCRIPTION 'child branch'")
        .unwrap();
    assert_eq!(cb2.rows[0][2], JsonValue::String("exp-a".into()));

    // Concurrent conflicting writes on the same span in both exp-a and exp-b
    let mut sp_a = shared_span.clone();
    sp_a.name = "exp_a_edit".into();
    db.branches
        .write_span_to_branch("exp-a", "default", sp_a)
        .unwrap();
    let mut sp_b = shared_span.clone();
    sp_b.name = "exp_b_edit".into();
    db.branches
        .write_span_to_branch("exp-b", "default", sp_b)
        .unwrap();

    let diff_res = db.query("DIFF BRANCH 'main' 'exp-a'").unwrap();
    assert_eq!(diff_res.rows[0][3], JsonValue::Int(1)); // added_spans == 1

    // 3-way merge with WITH CONFLICT FAIL MUST abort cleanly!
    assert!(
        db.query("MERGE BRANCH 'exp-b' INTO 'exp-a' WITH CONFLICT FAIL")
            .is_err(),
        "3-way conflict must fail under WITH CONFLICT FAIL"
    );

    // 3-way merge with WITH CONFLICT SOURCE_WINS MUST resolve conflict atomically!
    let merge_res = db
        .query("MERGE BRANCH 'exp-b' INTO 'exp-a' WITH CONFLICT SOURCE_WINS")
        .unwrap();
    assert_eq!(merge_res.rows[0][3], JsonValue::String("SOURCE_WINS".into()));
    assert!(merge_res.rows[0][8].as_i64().unwrap() >= 1); // conflicts_resolved

    // Drop both branches -> all 4 segments (the 3 original pinned segments + the 1 compacted
    // segment chained via `exp-b` -> `exp-a` merge) become unpinned and COMPACT merges them all!
    db.query("DROP BRANCH 'exp-b'").unwrap();
    let drop_a = db.query("DROP BRANCH 'exp-a'").unwrap();
    assert_eq!(drop_a.rows[0][5], JsonValue::String("DROPPED".into()));
    assert_eq!(drop_a.rows[0][3], JsonValue::Int(4)); // unpinned_segments == 4

    let (compacted_after_drop, _) = db.compact().unwrap();
    assert!(
        compacted_after_drop >= 3,
        "after dropping all branches, previously pinned segments should compact cleanly (got {compacted_after_drop})"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 4: Streaming Continuous Alerts + Live Inline Ingest Firing + destination-host validation Rejection
// =================================================================================================

#[test]
fn test_v190_e2e_04_streaming_alerts_inline_ingest_ssrf_and_rbac() {
    let dir = temp_dir("streaming_alerts");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Create two continuous alerts via SQL
    let ca1 = db
        .query(
            "CREATE CONTINUOUS ALERT 'high_latency' ON 'latency_ms' CONDITION 'GT' THRESHOLD 500.0 SEVERITY 'CRITICAL' COOLDOWN_MS 0",
        )
        .unwrap();
    assert_eq!(ca1.rows[0][5], JsonValue::String("CREATED".into()));

    let ca2 = db
        .query(
            "CREATE CONTINUOUS ALERT 'pii_guard' ON 'text' CONDITION 'PII_SECRET_LEAK' THRESHOLD 0.0 SEVERITY 'CRITICAL' COOLDOWN_MS 0",
        )
        .unwrap();
    assert_eq!(ca2.rows[0][5], JsonValue::String("CREATED".into()));

    // Verify SHOW CONTINUOUS ALERTS returns both
    let show_a = db.query("SHOW CONTINUOUS ALERTS").unwrap();
    assert_eq!(show_a.rows.len(), 2);

    // destination-host validation webhook rejection (AWS IMDS metadata IP + loopback IP)
    assert!(
        db.query(
            "CREATE CONTINUOUS ALERT 'bad_imds' ON 'latency_ms' CONDITION 'GT' THRESHOLD 1.0 WEBHOOK 'http://169.254.169.254/latest/meta-data/'"
        )
        .is_err(),
        "SSRF link-local IMDS webhook must be rejected"
    );
    assert!(
        db.query(
            "CREATE CONTINUOUS ALERT 'bad_loopback' ON 'latency_ms' CONDITION 'GT' THRESHOLD 1.0 WEBHOOK 'http://127.0.0.1:9000/hook'"
        )
        .is_err(),
        "SSRF loopback webhook must be rejected"
    );

    // Ingest normal low-latency span -> ZERO alerts should fire
    let now = now_unix_nanos();
    let ok_span = make_span(TraceId::new_random(), "default", "fast_call", 0, now, 40);
    db.ingest_spans(vec![ok_span]).unwrap();
    let hist0 = db.query("SHOW ALERT HISTORY LIMIT 10").unwrap();
    assert_eq!(hist0.rows.len(), 0);

    // Ingest high-latency span + span with PII/email/API key -> inline hook MUST fire both rules!
    let slow_span = make_span(TraceId::new_random(), "default", "slow_call", 0, now + 1000, 1250);
    let mut pii_span = make_span(TraceId::new_random(), "default", "pii_call", 0, now + 2000, 30);
    pii_span.output_text =
        "leaked user email alice@corp.example and key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789".into();
    db.ingest_spans(vec![slow_span, pii_span]).unwrap();

    // Also test LWW ingest path triggers inline streaming alerts!
    let lww_slow = make_span(TraceId::new_random(), "default", "lww_slow", 0, now + 3000, 900);
    db.ingest_spans_lww(vec![lww_slow]).unwrap();

    let hist = db.query("SHOW ALERT HISTORY LIMIT 20").unwrap();
    assert!(
        hist.rows.len() >= 3,
        "expected >= 3 fired alerts (2 latency + 1 PII), got {}",
        hist.rows.len()
    );
    // Verify raw secret is NEVER echoed in alert messages!
    for row in &hist.rows {
        let msg = row[9].as_str().unwrap_or("");
        assert!(!msg.contains("sk-ant-api03-abcdefghijklmnopqrstuvwxyz"));
        assert!(!msg.contains("alice@corp.example"));
    }

    // DROP CONTINUOUS ALERT via SQL
    let dropped = db.query("DROP CONTINUOUS ALERT 'high_latency'").unwrap();
    assert_eq!(dropped.rows[0][2], JsonValue::String("DROPPED".into()));
    let show_after = db.query("SHOW CONTINUOUS ALERTS").unwrap();
    assert_eq!(show_after.rows.len(), 1);
    assert_eq!(show_after.rows[0][0], JsonValue::String("pii_guard".into()));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 5: MCAP v0 Ingest + Multi-Sensor ASOF Sync + MINE SCENARIOS SQL + Flight Trigger Policy
// =================================================================================================

#[test]
fn test_v190_e2e_05_mcap_ingest_asof_sync_and_mine_scenarios_sql() {
    let dir = temp_dir("mcap_scenarios");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let base_ts = 1_700_000_000_000_000_000u64;
    let mcap_west = build_test_mcap_bytes(0.8, 0.92, true, base_ts);
    let mcap_east = build_test_mcap_bytes(0.6, 0.88, true, base_ts + 5_000_000_000);

    let rep_west = db
        .ingest_mcap_bytes(&mcap_west, "fleet_west", Some("/planner/state"), 50_000_000)
        .unwrap();
    assert_eq!(rep_west.get("emitted_frames").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(rep_west.get("complete_frames").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(rep_west.get("sensor_frames_ingested").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(rep_west.get("spans_ingested").and_then(|v| v.as_i64()), Some(5));

    let rep_east = db
        .ingest_mcap_bytes(&mcap_east, "fleet_east", Some("/planner/state"), 50_000_000)
        .unwrap();
    assert_eq!(rep_east.get("emitted_frames").and_then(|v| v.as_i64()), Some(5));

    // MINE SCENARIOS via SQL scoped strictly to fleet_west
    let mined = db
        .query(
            "MINE SCENARIOS TTC_BELOW 1.5 DISENGAGEMENT HARD_BRAKE_G 0.7 PRE_MS 2000 POST_MS 2000 LIMIT 10 TENANT 'fleet_west'",
        )
        .unwrap();
    assert_eq!(mined.rows.len(), 1);
    assert_eq!(mined.rows[0][2], JsonValue::String("fleet_west".into()));
    assert_eq!(mined.rows[0][10], JsonValue::Bool(true)); // has_disengagement
    assert!(mined.rows[0][9].as_f64().unwrap() < 1.5); // min_ttc_sec
    assert!(mined.rows[0][11].as_f64().unwrap() >= 0.7); // max_brake_g

    // Verify fleet-wide TriggerPolicy deployment & listing
    let rule = TriggerRule {
        rule_id: "hard_brake_or_ttc".into(),
        condition: TriggerCondition::TimeToCollisionBelow {
            max_ttc_s: 1.5,
            min_ego_speed_mps: 2.0,
        },
        priority: 1,
        pre_trigger_ms: 5_000,
        post_trigger_ms: 5_000,
        cooldown_ms: 1_000,
        max_clips_per_hour: 100,
    };
    let policy = TriggerPolicy::new("av_safety_v1", 1, vec![rule]).unwrap();
    let dep = db.deploy_flight_trigger_policy(policy).unwrap();
    assert_eq!(dep.get("policy_id").and_then(|v| v.as_str()), Some("av_safety_v1"));
    assert_eq!(dep.get("version").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(db.list_flight_trigger_policies().len(), 1);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 6: Zero-Copy DLPack v1.0 RLVR Shared-Memory Export (`export_rlvr_dlpack_shm`)
// =================================================================================================

#[test]
fn test_v190_e2e_06_export_rlvr_dlpack_shm_end_to_end() {
    let dir = temp_dir("dlpack_rlvr");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let now = now_unix_nanos();

    // Ingest 8 RLVR traces across 2 prompt groups for tenant 'rl_tenant' + 2 decoy traces in 'other'
    for i in 0..8usize {
        let tid = TraceId::new_random();
        let group = if i < 4 { "pg_math_1" } else { "pg_math_2" };
        let mut sp = make_span(tid, "rl_tenant", &format!("rollout_{i}"), 0, now + (i as u64) * 1000, 100);
        sp.rollout_group_id = group.into();
        sp.output_text = format!("reasoning trajectory number {i}");
        db.ingest_spans(vec![sp]).unwrap();

        let reward = [0.0, 1.0, 0.25, 0.75, 0.1, 0.9, 0.4, 0.6][i];
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_{i}"),
            trace_id: tid,
            rollout_group_id: group.into(),
            outcome_reward: Some(reward),
            token_ids: vec![101, 200 + i as u32, 300 + i as u32, 102],
            loss_mask: vec![0, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
        db.put_score(EvalScore {
            score_id: format!("sc_{i}"),
            trace_id: tid,
            span_id: None,
            name: "reward".into(),
            value_num: Some(reward),
            value_bool: None,
            value_cat: None,
            source: trajectdb::ScoreSource::Heuristic,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: now,
            version_ns: now,
        })
        .unwrap();
    }

    // Decoy traces in another tenant MUST NOT leak into rl_tenant's export!
    for j in 0..2usize {
        let tid = TraceId::new_random();
        let sp = make_span(tid, "decoy_tenant", &format!("decoy_{j}"), 0, now + 50_000 + j as u64, 10);
        db.ingest_spans(vec![sp]).unwrap();
    }

    let ring0 = dir.join("rlvr_rank0.shm");
    let ring1 = dir.join("rlvr_rank1.shm");

    let rep0 = db
        .export_rlvr_dlpack_shm(&ring0, "rl_tenant", 0, 2, 2, 1337)
        .unwrap();
    let rep1 = db
        .export_rlvr_dlpack_shm(&ring1, "rl_tenant", 1, 2, 2, 1337)
        .unwrap();
    assert_eq!(rep0.get("total_rollouts").and_then(|v| v.as_i64()), Some(8));
    assert_eq!(rep0.get("shard_rollouts").and_then(|v| v.as_i64()), Some(4));
    assert_eq!(rep1.get("shard_rollouts").and_then(|v| v.as_i64()), Some(4));
    assert_eq!(rep0.get("batches_exported").and_then(|v| v.as_i64()), Some(2));
    assert_eq!(rep1.get("batches_exported").and_then(|v| v.as_i64()), Some(2));

    // Read back zero-copy DLPack batches from BOTH ShmTensorRing files
    let mut total_rows_consumed = 0usize;
    let mut all_advs = Vec::new();
    for ring_path in [&ring0, &ring1] {
        let mut consumer = ShmTensorConsumer::open(ring_path).unwrap();
        loop {
            match consumer.try_pop_batch().unwrap() {
                PopResult::Ready(batch) => {
                    let toks = batch.get("token_ids").expect("missing token_ids tensor");
                    let mask = batch.get("attention_mask").expect("missing attention_mask tensor");
                    let rews = batch.get("rewards").expect("missing rewards tensor");
                    let advs = batch.get("advantages").expect("missing advantages tensor");
                    let grps = batch.get("prompt_group_ids").expect("missing prompt_group_ids tensor");

                    assert_eq!(toks.shape(), &[2, 4]);
                    assert_eq!(mask.shape(), &[2, 4]);
                    assert_eq!(rews.shape(), &[2]);
                    assert_eq!(advs.shape(), &[2]);
                    assert_eq!(grps.shape(), &[2]);
                    assert_eq!((toks.data_ptr() as usize) % 64, 0, "64-byte alignment required");

                    for &a in advs.as_f32_slice().unwrap() {
                        assert!(a.is_finite());
                        all_advs.push(a);
                    }
                    total_rows_consumed += toks.shape()[0] as usize;
                }
                PopResult::Closed => break,
                PopResult::Empty => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }
    assert_eq!(total_rows_consumed, 8);
    // Group-normalized GRPO advantages across all 8 rollouts sum to ~0.0!
    let adv_sum: f32 = all_advs.iter().sum();
    assert!(
        adv_sum.abs() < 1e-4,
        "expected GRPO advantages sum ~0.0, got {adv_sum}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 7: Non-Superuser RBAC Rejection on PROVE ERASURE, DROP BRANCH, CREATE/DROP CONTINUOUS ALERT
// =================================================================================================

#[test]
fn test_v190_e2e_07_non_superuser_rbac_rejection() {
    let dir = temp_dir("rbac_v190");
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(KeyRing::new(1, [0x44u8; 32]));
    let db = TrajectDb::open(cfg).unwrap();

    // Seed a shredded key, branch, and continuous alert as superuser
    db.query("CREATE ENCRYPTION KEY 'k_rbac' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
        .unwrap();
    db.query("SHRED ENCRYPTION KEY 'k_rbac'").unwrap();
    db.query("CREATE BRANCH 'b_rbac' DESCRIPTION 'rbac test'")
        .unwrap();
    db.query(
        "CREATE CONTINUOUS ALERT 'a_rbac' ON 'latency_ms' CONDITION 'GT' THRESHOLD 100.0",
    )
    .unwrap();

    // Create 3 non-superuser roles: read-only, writer (non-admin), and non-superuser can_admin
    db.create_role(RoleDef {
        role_name: "reader_only".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "writer_non_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_role(RoleDef {
        role_name: "tenant_admin_non_su".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Read-only role cannot CREATE BRANCH or MERGE BRANCH
    assert!(db
        .query_as_role("CREATE BRANCH 'r_branch'", Some("reader_only"))
        .is_err());
    assert!(db
        .query_as_role("MERGE BRANCH 'b_rbac' INTO 'main'", Some("reader_only"))
        .is_err());

    // Non-admin roles (reader_only & writer_non_admin) MUST be rejected on:
    // PROVE ERASURE, DROP BRANCH, CREATE CONTINUOUS ALERT, DROP CONTINUOUS ALERT!
    for role in ["reader_only", "writer_non_admin"] {
        assert!(
            matches!(
                db.query_as_role("PROVE ERASURE 'k_rbac'", Some(role)),
                Err(DbError::PermissionDenied(_))
            ),
            "role '{role}' must be rejected with PermissionDenied on PROVE ERASURE"
        );
        assert!(
            db.query_as_role("DROP BRANCH 'b_rbac'", Some(role))
                .is_err(),
            "role '{role}' must be rejected on DROP BRANCH"
        );
        assert!(
            db.query_as_role(
                "CREATE CONTINUOUS ALERT 'unauth' ON 'latency_ms' CONDITION 'GT' THRESHOLD 10.0",
                Some(role)
            )
            .is_err(),
            "role '{role}' must be rejected on CREATE CONTINUOUS ALERT"
        );
        assert!(
            db.query_as_role("DROP CONTINUOUS ALERT 'a_rbac'", Some(role))
                .is_err(),
            "role '{role}' must be rejected on DROP CONTINUOUS ALERT"
        );
    }

    // Even a non-superuser `can_admin` role MUST be rejected on strict superuser-only operations:
    // PROVE ERASURE and wildcard TENANT '*' continuous alerts!
    assert!(
        matches!(
            db.query_as_role("PROVE ERASURE 'k_rbac'", Some("tenant_admin_non_su")),
            Err(DbError::PermissionDenied(_))
        ),
        "non-superuser can_admin role must still be rejected on PROVE ERASURE"
    );
    assert!(
        matches!(
            db.query_as_role(
                "CREATE CONTINUOUS ALERT 'wild' ON 'latency_ms' CONDITION 'GT' THRESHOLD 10.0 TENANT '*'",
                Some("tenant_admin_non_su")
            ),
            Err(DbError::PermissionDenied(_))
        ),
        "non-superuser can_admin role must be rejected on wildcard '*' continuous alert"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 8: Full Persistence Across TrajectDb Reopen (Both Plaintext & Whole-DB KMS TDE)
// =================================================================================================

fn run_reopen_persistence_scenario(use_kms_tde: bool) {
    let tag = if use_kms_tde { "reopen_tde" } else { "reopen_plain" };
    let dir = temp_dir(tag);
    let key1 = [0x33u8; 32];
    let key2 = [0x77u8; 32];

    let make_cfg = |ring: Option<KeyRing>| {
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = ring;
        cfg
    };

    let initial_ring = if use_kms_tde {
        Some(KeyRing::new(1, key1).with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20))
    } else {
        None
    };

    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let (expected_sha, pre_trace_proof, pre_erasure_proof) = {
        let db = TrajectDb::open(make_cfg(initial_ring.clone())).unwrap();

        let (orig_msgs, _) = setup_compacted_trace(&db, tid, "default");
        let sha = trajectdb::codec::base64::hex_encode(&sha256_messages(&orig_msgs));
        db.flush().unwrap();

        // Create branch + continuous alert
        db.query("CREATE BRANCH 'persist-branch' DESCRIPTION 'survives reopen'")
            .unwrap();
        db.query(
            "CREATE CONTINUOUS ALERT 'persist_lat' ON 'latency_ms' CONDITION 'GT' THRESHOLD 250.0 SEVERITY 'CRITICAL' COOLDOWN_MS 0",
        )
        .unwrap();

        // Named encryption keys require a master KeyRing, so only exercise
        // PQ key creation/shred/erasure proofs on the KMS TDE run (and assert fail-closed on plaintext).
        let ep_json = if use_kms_tde {
            db.query("CREATE ENCRYPTION KEY 'ephem_k' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
                .unwrap();
            db.query("SHRED ENCRYPTION KEY 'ephem_k'").unwrap();
            // Exercise online master key rotation across branches, alerts, shredded_keys, attestation!
            db.rotate_encryption_key(2, key2).unwrap();
            let pe = db.query("PROVE ERASURE 'ephem_k'").unwrap();
            Some(pe.rows[0][8].as_str().unwrap().to_string())
        } else {
            assert!(
                db.query("CREATE ENCRYPTION KEY 'ephem_k' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
                    .is_err(),
                "CREATE ENCRYPTION KEY without a master KeyRing must fail closed "
            );
            None
        };

        let pt = db.query(&format!("PROVE TRACE '{tid_hex}'")).unwrap();
        let tp_json = pt.rows[0][7].as_str().unwrap().to_string();

        db.flush().unwrap();
        (sha, tp_json, ep_json)
    };

    // Under KMS TDE, opening WITHOUT the master KeyRing MUST fail closed!
    if use_kms_tde {
        assert!(
            TrajectDb::open(make_cfg(None)).is_err(),
            "opening encrypted v1.9.0 DB without master KeyRing must fail closed"
        );
    }

    // Reopen cleanly with the rotated KeyRing (kid 1 + active kid 2) or plaintext
    let reopen_ring = if use_kms_tde {
        let kr = KeyRing::new(1, key1).with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
        kr.rotate(2, key2).unwrap();
        Some(kr)
    } else {
        None
    };
    let db = TrajectDb::open(make_cfg(reopen_ring)).unwrap();

    // 1. Branch survived reopen
    let sb = db.query("SHOW BRANCHES").unwrap();
    assert_eq!(sb.rows.len(), 1);
    assert_eq!(sb.rows[0][0], JsonValue::String("persist-branch".into()));

    // 2. Continuous alert survived reopen AND still fires live on new ingest!
    let sa = db.query("SHOW CONTINUOUS ALERTS").unwrap();
    assert_eq!(sa.rows.len(), 1);
    assert_eq!(sa.rows[0][0], JsonValue::String("persist_lat".into()));

    let slow = make_span(TraceId::new_random(), "default", "post_reopen_slow", 0, now_unix_nanos(), 800);
    db.ingest_spans(vec![slow]).unwrap();
    let hist = db.query("SHOW ALERT HISTORY LIMIT 10").unwrap();
    assert_eq!(hist.rows.len(), 1);
    assert_eq!(hist.rows[0][1], JsonValue::String("persist_lat".into()));

    // 3. Compaction rehydration survived reopen with identical SHA-256 digest!
    let reh = db
        .query(&format!("REHYDRATE TRAJECTORY '{tid_hex}' FULL_LOSSLESS"))
        .unwrap();
    assert_eq!(
        reh.extra_json
            .as_ref()
            .and_then(|j| j.get("sha256_digest"))
            .and_then(|v| v.as_str()),
        Some(expected_sha.as_str())
    );
    let direct = db
        .rehydrate_trajectory(&tid_hex, "default", RehydrateMode::ExactLlmView)
        .unwrap();
    assert_eq!(direct.turns.len(), 2);

    // 4. Under KMS TDE, pre-reopen proofs survive restart (sealed in kms/attestation.tae2 &
    //    kms/attestation_pq.key). Without a KeyRing, no plaintext attestation key is persisted
    //    under `<data_dir>/kms/` so post-restart verification checks Merkle path only and does not
    //    reuse a plaintext key from disk.
    let vp1 = db
        .query(&format!("VERIFY PROOF '{pre_trace_proof}'"))
        .unwrap();
    if use_kms_tde {
        assert_eq!(vp1.rows[0][1], JsonValue::Bool(true));
    } else {
        assert!(!dir.join("kms").join("attestation.key").exists());
        assert!(!dir.join("kms").join("attestation_pq.key").exists());
        assert_eq!(vp1.rows[0][1], JsonValue::Bool(false));
        assert!(
            vp1.rows[0][2]
                .as_str()
                .is_some_and(|s| s.contains("\"merkle_path_valid\":true")),
            "merkle path must still validate: {:?}",
            vp1.rows[0][2]
        );
    }

    if let Some(ref ep_json) = pre_erasure_proof {
        let vp2 = db
            .query(&format!("VERIFY PROOF '{ep_json}'"))
            .unwrap();
        assert_eq!(vp2.rows[0][1], JsonValue::Bool(true));

        let pe_after = db.query("PROVE ERASURE 'ephem_k'").unwrap();
        assert_eq!(pe_after.rows[0][1], JsonValue::String("ephem_k".into()));
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v190_e2e_08_full_reopen_persistence_plaintext_and_kms_tde() {
    run_reopen_persistence_scenario(false);
    run_reopen_persistence_scenario(true);
}

// =================================================================================================
// Test 9: OTLP JSON Ingest Streaming Alert Hook + StatelessCompactor CoW Branch Pin Guard
// =================================================================================================

#[test]
fn test_v190_e2e_09_otlp_ingest_streaming_alerts_and_stateless_compactor_pin_guard() {
    use std::sync::Arc;
    use trajectdb::storage::compactor::{ManifestSegmentEntry, ObjectStoreManifest, StatelessCompactor};
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    let dir = temp_dir("otlp_and_stateless_pin");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // 1. Register continuous alert on latency_ms > 200ms for tenant 'otlp_tenant'
    db.query(
        "CREATE CONTINUOUS ALERT 'otlp_slow' ON 'latency_ms' CONDITION 'GT' THRESHOLD 200.0 SEVERITY 'WARNING' COOLDOWN_MS 0 TENANT 'otlp_tenant'",
    )
    .unwrap();

    let t_hex = TraceId::new_random().to_hex();
    let s_hex = SpanId::new_random().to_hex();
    let start_ns = now_unix_nanos();
    let end_ns = start_ns + 750_000_000; // 750 ms > 200 ms threshold
    let otlp_json = format!(
        r#"{{
            "resourceSpans": [{{
                "resource": {{
                    "attributes": [
                        {{"key": "tenant_id", "value": {{"stringValue": "otlp_tenant"}}}}
                    ]
                }},
                "scopeSpans": [{{
                    "spans": [{{
                        "traceId": "{t_hex}",
                        "spanId": "{s_hex}",
                        "name": "otlp_llm_call",
                        "startTimeUnixNano": "{start_ns}",
                        "endTimeUnixNano": "{end_ns}",
                        "attributes": [
                            {{"key": "tenant_id", "value": {{"stringValue": "otlp_tenant"}}}}
                        ]
                    }}]
                }}]
            }}]
        }}"#
    );
    let ingested = db.ingest_otlp_json(&otlp_json).unwrap();
    assert_eq!(ingested, 1);

    let hist = db
        .query("SHOW ALERT HISTORY LIMIT 10 TENANT 'otlp_tenant'")
        .unwrap();
    assert_eq!(hist.rows.len(), 1);
    assert_eq!(hist.rows[0][1], JsonValue::String("otlp_slow".into()));

    // 2. Verify StatelessCompactor respects CoW branch segment pin checker during compact_once & gc_retired_segments
    let obj_dir = dir.join("obj_store");
    let scratch_dir = dir.join("compactor_scratch");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let branches = Arc::clone(&db.branches);
    let compactor = StatelessCompactor::new_with_keyring(
        "worker-pin-test",
        Arc::clone(&store),
        "p",
        &scratch_dir,
        None,
    )
    .unwrap()
    .with_segment_pin_checker(Arc::new(move |seg_id| branches.is_segment_pinned(seg_id)));

    // Pin segment IDs 10 and 11 in BranchCatalog and verify retired GC refuses to delete pinned keys!
    db.branches
        .create_branch(
            "remote-pin",
            None,
            "default",
            1,
            vec![10, 11],
            [0x11u8; 32],
            "pins remote segs 10 & 11",
        )
        .unwrap();

    let pinned_key = "p/segments/seg_00000010_abc.tseg".to_string();
    let unpinned_key = "p/segments/seg_00000012_def.tseg".to_string();
    store.put(&pinned_key, b"pinned-seg-bytes").unwrap();
    store.put(&unpinned_key, b"unpinned-seg-bytes").unwrap();

    let manifest = ObjectStoreManifest {
        epoch: 1,
        parent_epoch: 0,
        raft_checkpoint: None,
        flushed_lsn: 10,
        next_segment_id: 20,
        created_ns: 1,
        writer_id: "test".into(),
        owner_id: None,
        commit_nonce: "nonce1".into(),
        segments: vec![
            ManifestSegmentEntry {
                segment_id: 11,
                filename: "seg_00000011.tseg".into(),
                object_key: "p/segments/seg_00000011_aaa.tseg".into(),
                file_size_bytes: 16,
                row_count: 1,
                min_start_ns: 1,
                max_start_ns: 2,
                min_lsn: 1,
                max_lsn: 1,
            },
            ManifestSegmentEntry {
                segment_id: 10,
                filename: "seg_00000010.tseg".into(),
                object_key: "p/segments/seg_00000010_bbb.tseg".into(),
                file_size_bytes: 16,
                row_count: 1,
                min_start_ns: 1,
                max_start_ns: 2,
                min_lsn: 2,
                max_lsn: 2,
            },
        ],
        segment_list_refs: Vec::new(),
        eval_ssts: Vec::new(),
        retired_segments: vec![
            trajectdb::storage::compactor::RetiredSegmentEntry {
                object_key: pinned_key.clone(),
                retired_at_ns: 1,
                retired_at_epoch: 1,
            },
            trajectdb::storage::compactor::RetiredSegmentEntry {
                object_key: unpinned_key.clone(),
                retired_at_ns: 1,
                retired_at_epoch: 1,
            },
        ],
        catalog_v3_root_key: None,
        custom_tables_manifest_key: None,
        span_dedup_needed: None,
    };
    assert!(compactor.catalog().try_commit(&manifest).unwrap());

    // compact_once must skip pinned segments 10 & 11 (committed == false, 0 inputs)
    let rep = compactor.compact_once(8, 1000).unwrap();
    assert!(!rep.committed);
    assert_eq!(rep.input_segments, 0);

    // gc_retired_segments(0) deletes unpinned seg 12 but MUST KEEP pinned seg 10!
    let deleted = compactor.gc_retired_segments(0).unwrap();
    assert_eq!(deleted, vec![unpinned_key.clone()]);
    assert!(store.get(&pinned_key).is_ok(), "pinned remote segment must NOT be deleted by GC!");
    assert!(store.get(&unpinned_key).is_err(), "unpinned remote segment should be deleted by GC");

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
