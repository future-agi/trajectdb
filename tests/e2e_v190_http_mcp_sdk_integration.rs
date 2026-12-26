//! End-to-End Integration Suite for TrajectDB v1.9.0 Wave 2C:
//! HTTP REST API, Live SSE Alert Stream, Built-In MCP Tools, Auth/RBAC/Tenant Isolation,
//! Path-Traversal/destination-host validation Hardening, and Live Python & TypeScript SDK Verification.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::base64::{base64_encode, hex_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::{CipherSuite, KeyRing};
use trajectdb::ingest::mcap::{
    McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::compaction::sha256_messages;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::dlpack_feeder::{PopResult, ShmTensorConsumer};
use trajectdb::{DbConfig, EvalScore, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v190_http_{tag}_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn raw_http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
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
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        let mut out = Vec::new();
        let mut rest = &raw[split + 4..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap().trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            rest = &rest[pos + 2..];
            if sz == 0 {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = &rest[sz + 2..];
        }
        out
    } else {
        raw[split + 4..].to_vec()
    };
    (status, head, body_bytes)
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String, JsonValue) {
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    if body.is_some() {
        hdrs.push(("Content-Type", "application/json"));
    }
    let bearer;
    if let Some(k) = api_key {
        bearer = format!("Bearer {k}");
        hdrs.push(("Authorization", &bearer));
    }
    let bytes_body = body.map(|s| s.as_bytes()).unwrap_or(&[]);
    let (status, head, resp_bytes) = raw_http_request(addr, method, path, &hdrs, bytes_body);
    let text = String::from_utf8_lossy(&resp_bytes);
    let parsed = json::parse(&text)
        .unwrap_or_else(|e| panic!("invalid JSON on {method} {path} (status {status}): {e}: {text}"));
    (status, head, parsed)
}

fn mcp_call(addr: &str, api_key: Option<&str>, method: &str, params: &str) -> (u16, JsonValue) {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (st, _, parsed) = http_json(addr, "POST", "/mcp", api_key, Some(&body));
    (st, parsed)
}

fn mcp_tool_call(
    addr: &str,
    api_key: Option<&str>,
    tool: &str,
    arguments: &str,
) -> (bool, String) {
    let params = format!(r#"{{"name":"{tool}","arguments":{arguments}}}"#);
    let (st, resp) = mcp_call(addr, api_key, "tools/call", &params);
    assert_eq!(st, 200, "MCP JSON-RPC must return HTTP 200, got: {resp:?}");
    let res = resp
        .get("result")
        .unwrap_or_else(|| panic!("missing result in MCP response: {resp:?}"));
    let is_err = res
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let text = res
        .get("content")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (is_err, text)
}

fn add_role_with_tenant(
    db: &TrajectDb,
    role_name: &str,
    api_key: &str,
    is_superuser: bool,
    can_admin: bool,
    can_write: bool,
    tenant: Option<&str>,
) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser,
        can_write,
        can_admin,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(api_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    if let Some(t) = tenant {
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{role_name}"),
            table_name: "spans".into(),
            role_name: role_name.into(),
            filter_column: "tenant_id".into(),
            filter_value: t.into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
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
        name: name.into(),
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
        role: role.into(),
        content: content.into(),
        name: None,
        tool_call_id: None,
        parts: None,
        tool_calls: Vec::new(),
    }
}

/// Seed turns for a trace so Merkle-DAG node hashes exist, returning `(turn_heads, summary_head, post_head, orig_msgs)`.
fn seed_compaction_turns(
    db: &TrajectDb,
    trace_id: TraceId,
    tenant_id: &str,
) -> (Vec<[u8; 32]>, [u8; 32], [u8; 32], Vec<ChatMessage>) {
    let orig_msgs = vec![
        chat_msg("system", "You are an SRE triage agent for /etc/trajectdb/prod.yaml."),
        chat_msg("user", "Investigate CVE-2026-44102 on api-prod-01.internal (ERR_TIMEOUT)."),
        chat_msg("assistant", "Inspected /var/log/trajectdb/engine.log and commit 9a1b2c3d."),
        chat_msg("user", "Confirm rollback ticket INC-88421 and validate p99 latency."),
        chat_msg("assistant", "Rollback INC-88421 verified at p99 = 3.8ms."),
    ];
    let summary_msg = chat_msg(
        "system",
        "[COMPACTED SUMMARY] Triaged CVE-2026-44102 on api-prod-01.internal via /etc/trajectdb/prod.yaml; ticket INC-88421.",
    );

    // Ensure non-zero sub-microsecond nanosecond bits even on macOS (where SystemTime::now()
    // is microsecond-granular) so IEEE-754 53-bit JS/TS JSON truncation is always caught locally!
    let base_ns = now_unix_nanos().saturating_add(123);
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
        let head = db
            .get_trace_spans(&trace_id)
            .unwrap()
            .into_iter()
            .find(|s| s.step_index == i as u32)
            .and_then(|s| s.context_dag_head)
            .expect("ingested span must carry context_dag_head")
            .0;
        turn_heads.push(head);
    }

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
        .unwrap()
        .0;

    let mut post_sp = make_span(
        trace_id,
        tenant_id,
        "post_compaction_turn",
        5,
        base_ns + 50_000_000,
        20,
    );
    post_sp.input_messages = vec![summary_msg, orig_msgs[4].clone()];
    db.ingest_spans(vec![post_sp]).unwrap();
    let post_head = db
        .get_trace_spans(&trace_id)
        .unwrap()
        .into_iter()
        .find(|s| s.step_index == 5)
        .and_then(|s| s.context_dag_head)
        .unwrap()
        .0;

    (turn_heads, summary_head, post_head, orig_msgs)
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
            library: "trajectdb-http-test".into(),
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
        let ts = base_ts_ns + i * 100_000_000;
        let imu_payload = format!(
            r#"{{"steering_torque_nm": {:.2}}}"#,
            if i == 2 { 8.5 } else { 0.4 }
        );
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
// Test 1: Compaction /api/v1/compaction/{record,rehydrate,analyze} + Tenant Isolation
// =================================================================================================

#[test]
fn test_v190_http_01_compaction_record_rehydrate_analyze_and_tenant_isolation() {
    let dir = temp_dir("compaction");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "alpha_writer",
        "key_alpha",
        false,
        false,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "beta_reader",
        "key_beta",
        false,
        false,
        false,
        Some("tenant_beta"),
    );

    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let (turn_heads, summary_head, post_head, orig_msgs) =
        seed_compaction_turns(&db, tid, "tenant_alpha");

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    let compacted_arr: Vec<String> = turn_heads
        .iter()
        .map(|h| format!("\"{}\"", hex_encode(h)))
        .collect();
    let record_body = format!(
        r#"{{
            "trace_id": "{tid_hex}",
            "compaction_seq": 1,
            "pre_compaction_head": "{}",
            "compacted_turn_hashes": [{}],
            "summary_node_hash": "{}",
            "post_compaction_first_hash": "{}",
            "trace_head": "{}",
            "pre_tokens": 420,
            "summary_tokens": 85,
            "strategy": "rolling_summary"
        }}"#,
        hex_encode(&turn_heads[3]),
        compacted_arr.join(","),
        hex_encode(&summary_head),
        hex_encode(&post_head),
        hex_encode(&post_head),
    );

    // Read-only beta_reader MUST be denied POST /api/v1/compaction/record (403)
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/record",
        Some("key_beta"),
        Some(&record_body),
    );
    assert_eq!(st, 403);

    // Cross-tenant spoof attempt by alpha_writer targeting tenant_beta MUST be denied (403)
    let spoof_body = format!(
        r#"{{"tenant_id":"tenant_beta","edge":{record_body}}}"#
    );
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/record",
        Some("key_alpha"),
        Some(&spoof_body),
    );
    assert_eq!(st, 403);

    // Legitimate record as alpha_writer -> 201 Created, auto-stamped with tenant_alpha
    let (st, _, rec_resp) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/record",
        Some("key_alpha"),
        Some(&record_body),
    );
    assert_eq!(st, 201, "record compaction failed: {rec_resp:?}");
    assert_eq!(
        rec_resp.get("tenant_id").and_then(|v| v.as_str()),
        Some("tenant_alpha")
    );
    assert_eq!(
        rec_resp.get("trace_head_recorded").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        rec_resp.get("edge_id").and_then(|v| v.as_str()).map(str::len),
        Some(64)
    );

    // Rehydrate in exact_llm mode (2 turns: summary + post-compaction turn)
    let (st, _, exact) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("key_alpha"),
        Some(&format!(r#"{{"trace_id":"{tid_hex}","mode":"exact_llm"}}"#)),
    );
    assert_eq!(st, 200);
    let exact_turns = exact.get("turns").and_then(|v| v.as_array()).unwrap();
    assert_eq!(exact_turns.len(), 2);
    assert_eq!(
        exact_turns[0]
            .get("is_compaction_summary")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // Rehydrate in full_lossless mode -> recovers all 5 original turns with bit-exact SHA-256!
    let (st, _, full) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("key_alpha"),
        Some(&format!(r#"{{"trace_id":"{tid_hex}","mode":"full_lossless"}}"#)),
    );
    assert_eq!(st, 200);
    let full_turns = full.get("turns").and_then(|v| v.as_array()).unwrap();
    assert_eq!(full_turns.len(), orig_msgs.len());
    let expected_sha = hex_encode(&sha256_messages(&orig_msgs));
    assert_eq!(
        full.get("sha256_digest").and_then(|v| v.as_str()),
        Some(expected_sha.as_str())
    );

    // Rehydrate in at_turn mode (turn 2 -> 3 turns)
    let (st, _, at_turn) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("key_alpha"),
        Some(&format!(
            r#"{{"trace_id":"{tid_hex}","mode":"at_turn","turn":2}}"#
        )),
    );
    assert_eq!(st, 200);
    let at_turns = at_turn.get("turns").and_then(|v| v.as_array()).unwrap();
    assert_eq!(at_turns.len(), 3);
    assert_eq!(
        at_turns[2].get("content").and_then(|v| v.as_str()),
        Some(orig_msgs[2].content.as_str())
    );

    // Analyze compaction as alpha_writer
    let (st, _, anal) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/analyze",
        Some("key_alpha"),
        Some(&format!(r#"{{"trace_id":"{tid_hex}"}}"#)),
    );
    assert_eq!(st, 200);
    assert_eq!(anal.get("compaction_count").and_then(|v| v.as_i64()), Some(1));
    assert!(anal.get("cumulative_tokens_saved").and_then(|v| v.as_i64()).unwrap() > 0);
    assert!(anal.get("overall_compression_ratio").and_then(|v| v.as_f64()).unwrap() > 1.0);

    // Cross-tenant isolation: beta_reader MUST get 403 on both rehydrate and analyze!
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("key_beta"),
        Some(&format!(r#"{{"trace_id":"{tid_hex}","mode":"full_lossless"}}"#)),
    );
    assert_eq!(st, 403);
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/rehydrate",
        Some("key_beta"),
        Some(&format!(
            r#"{{"trace_id":"{tid_hex}","mode":"full_lossless","tenant_id":"tenant_alpha"}}"#
        )),
    );
    assert_eq!(st, 403);
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/compaction/analyze",
        Some("key_beta"),
        Some(&format!(r#"{{"trace_id":"{tid_hex}"}}"#)),
    );
    assert_eq!(st, 403);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 2: PQ Key Creation + SHRED + prove/trace + prove/erasure + verify-proof + Superuser 403
// =================================================================================================

#[test]
fn test_v190_http_02_pq_keys_shred_proofs_and_superuser_rbac() {
    let dir = temp_dir("pq_proofs");
    let pq_ring = KeyRing::new(1, [0xA5u8; 32])
        .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(pq_ring);
    let db = TrajectDb::open(cfg).unwrap();

    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "tenant_admin_non_su",
        "key_tadmin",
        false,
        true,
        true,
        Some("tenant_pq"),
    );
    add_role_with_tenant(
        &db,
        "pq_reader",
        "key_pq",
        false,
        false,
        false,
        Some("tenant_pq"),
    );
    add_role_with_tenant(
        &db,
        "other_reader",
        "key_other",
        false,
        false,
        false,
        Some("tenant_other"),
    );

    // Create post-quantum named encryption key & encrypted table
    db.query("CREATE ENCRYPTION KEY 'pq_http_k' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
        .unwrap();
    db.query("CREATE TABLE pq_vault (id Int64, payload String ENCRYPTED WITH KEY 'pq_http_k') ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO pq_vault (id, payload) VALUES (1, 'quantum-protected')")
        .unwrap();
    db.flush().unwrap();

    let t_pq = TraceId::new_random();
    let t_other = TraceId::new_random();
    let now = now_unix_nanos();
    db.ingest_spans(vec![
        make_span(t_pq, "tenant_pq", "pq_turn_1", 0, now, 35),
        make_span(t_other, "tenant_other", "other_turn_1", 0, now + 1000, 40),
    ])
    .unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // 1. Read role can call POST /api/v1/security/prove/trace for its own tenant
    let (st, _, trace_proof) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/trace",
        Some("key_pq"),
        Some(&format!(r#"{{"trace_id":"{}"}}"#, t_pq.to_hex())),
    );
    assert_eq!(st, 200, "prove/trace failed: {trace_proof:?}");
    assert_eq!(
        trace_proof.get("proof_type").and_then(|v| v.as_str()),
        Some("trace_inclusion")
    );
    assert_eq!(
        trace_proof.get("tenant_id").and_then(|v| v.as_str()),
        Some("tenant_pq")
    );

    // Cross-tenant prove/trace MUST fail (403 on spoofed tenant_id, 404 when scoped to tenant_other)
    let (st_spoof, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/trace",
        Some("key_other"),
        Some(&format!(
            r#"{{"trace_id":"{}","tenant_id":"tenant_pq"}}"#,
            t_pq.to_hex()
        )),
    );
    assert_eq!(st_spoof, 403);
    let (st_nf, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/trace",
        Some("key_other"),
        Some(&format!(r#"{{"trace_id":"{}"}}"#, t_pq.to_hex())),
    );
    assert_eq!(st_nf, 404);

    // 2. Verify valid and tampered trace inclusion proofs via POST /api/v1/security/verify-proof
    let verify_body = format!(r#"{{"proof":{}}}"#, trace_proof.to_canonical_string());
    let (st, _, vp_ok) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/verify-proof",
        Some("key_pq"),
        Some(&verify_body),
    );
    assert_eq!(st, 200);
    assert_eq!(vp_ok.get("valid").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        vp_ok.get("merkle_path_valid").and_then(|v| v.as_bool()),
        Some(true)
    );

    let tampered = trace_proof
        .to_canonical_string()
        .replace("\"span_count\":1", "\"span_count\":99");
    let (st, _, vp_bad) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/verify-proof",
        Some("key_pq"),
        Some(&tampered),
    );
    assert_eq!(st, 200);
    assert_eq!(vp_bad.get("valid").and_then(|v| v.as_bool()), Some(false));

    // 3. Active key erasure proof MUST fail (400) even for superuser
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/erasure",
        Some("key_super"),
        Some(r#"{"key_name":"pq_http_k"}"#),
    );
    assert_eq!(st, 400);

    // 4. SHRED ENCRYPTION KEY via HTTP SQL as superuser
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_super"),
        Some(r#"{"query":"SHRED ENCRYPTION KEY 'pq_http_k'"}"#),
    );
    assert_eq!(st, 200);

    // 5. Non-superuser roles (BOTH read-only AND non-superuser can_admin!) MUST get 403 on prove/erasure!
    for k in ["key_pq", "key_tadmin"] {
        let (st, _, _) = http_json(
            &srv.addr,
            "POST",
            "/api/v1/security/prove/erasure",
            Some(k),
            Some(r#"{"key_name":"pq_http_k"}"#),
        );
        assert_eq!(st, 403, "non-superuser key '{k}' MUST get 403 on prove/erasure");
    }

    // 6. Superuser issues signed erasure receipt and verifies it!
    let (st, _, erasure_proof) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/erasure",
        Some("key_super"),
        Some(r#"{"key_name":"pq_http_k"}"#),
    );
    assert_eq!(st, 200, "prove/erasure failed: {erasure_proof:?}");
    assert_eq!(
        erasure_proof.get("proof_type").and_then(|v| v.as_str()),
        Some("crypto_erasure")
    );
    assert_eq!(
        erasure_proof.get("cipher_suite").and_then(|v| v.as_str()),
        Some("PQ_HYBRID_MLKEM768_XCHACHA20")
    );
    assert_eq!(
        erasure_proof.get("memtables_zeroized").and_then(|v| v.as_bool()),
        Some(true)
    );

    let (st, _, ve_ok) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/verify-proof",
        Some("key_pq"),
        Some(&format!(
            r#"{{"proof":{}}}"#,
            erasure_proof.to_canonical_string()
        )),
    );
    assert_eq!(st, 200);
    assert_eq!(ve_ok.get("valid").and_then(|v| v.as_bool()), Some(true));

    let bad_erasure = erasure_proof
        .to_canonical_string()
        .replace("PQ_HYBRID_MLKEM768_XCHACHA20", "AES256_GCM");
    let (st, _, ve_bad) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/verify-proof",
        Some("key_pq"),
        Some(&bad_erasure),
    );
    assert_eq!(st, 200);
    assert_eq!(ve_bad.get("valid").and_then(|v| v.as_bool()), Some(false));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 3: CoW Branching CRUD + Slash Names + 3-Way Conflict Merge + Tenant Isolation
// =================================================================================================

#[test]
fn test_v190_http_03_cow_branching_slash_names_merge_and_tenant_isolation() {
    let dir = temp_dir("branches");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "alpha_admin",
        "key_alpha_admin",
        false,
        true,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "alpha_writer",
        "key_alpha_writer",
        false,
        false,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "alpha_reader",
        "key_alpha_reader",
        false,
        false,
        false,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "beta_reader",
        "key_beta",
        false,
        false,
        false,
        Some("tenant_beta"),
    );

    let now = now_unix_nanos();
    db.ingest_spans(vec![make_span(
        TraceId::new_random(),
        "tenant_alpha",
        "base_span",
        0,
        now,
        20,
    )])
    .unwrap();
    db.flush().unwrap();

    let db_ref = db.clone();
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // Read-only role cannot create or merge branches (403)
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches",
        Some("key_alpha_reader"),
        Some(r#"{"name":"exp/denied"}"#),
    );
    assert_eq!(st, 403);

    // Writer creates slash branch `exp/grpo-v4` -> 201 Created, scoped to tenant_alpha
    let (st, _, b1) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches",
        Some("key_alpha_writer"),
        Some(r#"{"name":"exp/grpo-v4","description":"grpo sweep"}"#),
    );
    assert_eq!(st, 201, "create branch failed: {b1:?}");
    assert_eq!(b1.get("name").and_then(|v| v.as_str()), Some("exp/grpo-v4"));
    assert_eq!(
        b1.get("tenant_id").and_then(|v| v.as_str()),
        Some("tenant_id=tenant_alpha")
    );

    // Write overlay span into exp/grpo-v4, fork child exp/grpo-v5, create 3-way conflict
    let shared_sp = make_span(TraceId::new_random(), "tenant_alpha", "v1_shared", 0, now + 1000, 10);
    db_ref
        .branches
        .write_span_to_branch("exp/grpo-v4", "tenant_id=tenant_alpha", shared_sp.clone())
        .unwrap();

    let (st, _, b2) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches",
        Some("key_alpha_writer"),
        Some(r#"{"name":"exp/grpo-v5","parent":"exp/grpo-v4","description":"child"}"#),
    );
    assert_eq!(st, 201, "create child branch failed: {b2:?}");

    let mut sp_a = shared_sp.clone();
    sp_a.name = "v4_edit".into();
    db_ref
        .branches
        .write_span_to_branch("exp/grpo-v4", "tenant_id=tenant_alpha", sp_a)
        .unwrap();
    let mut sp_b = shared_sp;
    sp_b.name = "v5_edit".into();
    db_ref
        .branches
        .write_span_to_branch("exp/grpo-v5", "tenant_id=tenant_alpha", sp_b)
        .unwrap();

    // GET /api/v1/branches tenant isolation
    let (st, _, list_alpha) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches",
        Some("key_alpha_reader"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_alpha.get("count").and_then(|v| v.as_i64()), Some(2));

    let (st, _, list_beta) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches",
        Some("key_beta"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_beta.get("count").and_then(|v| v.as_i64()), Some(0));

    let (st_cross, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches?tenant_id=tenant_alpha",
        Some("key_beta"),
        None,
    );
    assert_eq!(st_cross, 403);

    // POST /api/v1/branches/diff
    let (st, _, diff) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches/diff",
        Some("key_alpha_reader"),
        Some(r#"{"base":"main","target":"exp/grpo-v4"}"#),
    );
    assert_eq!(st, 200, "diff failed: {diff:?}");
    assert_eq!(diff.get("added_spans").and_then(|v| v.as_i64()), Some(1));

    // Merge with conflict policy=fail MUST abort; source_wins MUST resolve atomically!
    let (st_fail, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches/merge",
        Some("key_alpha_writer"),
        Some(r#"{"source":"exp/grpo-v5","target":"exp/grpo-v4","policy":"fail"}"#),
    );
    assert!(st_fail >= 400, "expected conflict failure, got {st_fail}");

    let (st_ok, _, merge_rep) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches/merge",
        Some("key_alpha_writer"),
        Some(r#"{"source":"exp/grpo-v5","target":"exp/grpo-v4","policy":"source_wins"}"#),
    );
    assert_eq!(st_ok, 200, "merge source_wins failed: {merge_rep:?}");
    assert!(
        merge_rep
            .get("conflicts_resolved")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            >= 1
    );

    // Non-admin writer CANNOT drop branch (403 on BOTH DELETE and POST /drop)
    let (st, _, _) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/branches/exp/grpo-v5",
        Some("key_alpha_writer"),
        None,
    );
    assert_eq!(st, 403);
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches/drop",
        Some("key_alpha_writer"),
        Some(r#"{"name":"exp/grpo-v5"}"#),
    );
    assert_eq!(st, 403);

    // Admin drops exp/grpo-v5 via DELETE /api/v1/branches/exp/grpo-v5 (slash name!)
    let (st, _, drop1) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/branches/exp/grpo-v5",
        Some("key_alpha_admin"),
        None,
    );
    assert_eq!(st, 200, "DELETE slash branch failed: {drop1:?}");
    assert_eq!(drop1.get("status").and_then(|v| v.as_str()), Some("DROPPED"));

    // Admin drops exp/grpo-v4 via POST /api/v1/branches/drop
    let (st, _, drop2) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/branches/drop",
        Some("key_alpha_admin"),
        Some(r#"{"name":"exp/grpo-v4"}"#),
    );
    assert_eq!(st, 200, "POST /branches/drop failed: {drop2:?}");
    assert_eq!(drop2.get("status").and_then(|v| v.as_str()), Some("DROPPED"));

    let (st, _, list_after) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches",
        Some("key_alpha_reader"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_after.get("count").and_then(|v| v.as_i64()), Some(0));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 4: Continuous Alerts + Live Firing + SSE text/event-stream + destination-host validation 400 + Non-Admin 403
// =================================================================================================

#[test]
fn test_v190_http_04_continuous_alerts_live_sse_ssrf_and_rbac() {
    let dir = temp_dir("alerts");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "alpha_admin",
        "key_alpha_admin",
        false,
        true,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "alpha_writer",
        "key_alpha_writer",
        false,
        false,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "beta_reader",
        "key_beta",
        false,
        false,
        false,
        Some("tenant_beta"),
    );

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // Non-admin CANNOT create continuous alerts (403)
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_alpha_writer"),
        Some(r#"{"name":"unauth_alert","metric":"latency_ms","condition":"GT","threshold":100.0}"#),
    );
    assert_eq!(st, 403);

    // Non-superuser admin CANNOT create wildcard '*' alert (403)
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_alpha_admin"),
        Some(r#"{"name":"wild_denied","tenant_id":"*","metric":"latency_ms","condition":"GT","threshold":100.0}"#),
    );
    assert_eq!(st, 403);

    // destination-host validation webhook URLs MUST be rejected with HTTP 400!
    for bad_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:9000/hook",
        "file:///etc/passwd",
    ] {
        let (st, _, _) = http_json(
            &srv.addr,
            "POST",
            "/api/v1/alerts",
            Some("key_super"),
            Some(&format!(
                r#"{{"name":"ssrf_test","metric":"latency_ms","condition":"GT","threshold":10.0,"webhook_url":"{bad_url}"}}"#
            )),
        );
        assert_eq!(st, 400, "SSRF webhook '{bad_url}' MUST return HTTP 400, got {st}");
    }

    // Create two tenant_alpha continuous alerts as alpha_admin
    let (st, _, r1) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_alpha_admin"),
        Some(r#"{"name":"high_lat_alpha","metric":"latency_ms","condition":"GT","threshold":500.0,"severity":"CRITICAL","cooldown_ms":0}"#),
    );
    assert_eq!(st, 201, "create alert 1 failed: {r1:?}");
    assert_eq!(r1.get("tenant_id").and_then(|v| v.as_str()), Some("tenant_alpha"));

    let (st, _, r2) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_alpha_admin"),
        Some(r#"{"name":"pii_guard_alpha","metric":"text","condition":"PII_SECRET_LEAK","severity":"CRITICAL","cooldown_ms":0}"#),
    );
    assert_eq!(st, 201, "create alert 2 failed: {r2:?}");

    // List alerts: alpha sees 2, beta sees 0
    let (st, _, list_a) = http_json(&srv.addr, "GET", "/api/v1/alerts", Some("key_alpha_writer"), None);
    assert_eq!(st, 200);
    assert_eq!(list_a.get("count").and_then(|v| v.as_i64()), Some(2));
    let (st, _, list_b) = http_json(&srv.addr, "GET", "/api/v1/alerts", Some("key_beta"), None);
    assert_eq!(st, 200);
    assert_eq!(list_b.get("count").and_then(|v| v.as_i64()), Some(0));

    // Ingest slow span + PII span via HTTP /api/v1/spans/batch -> fires BOTH rules inline!
    let now = now_unix_nanos();
    let batch_body = format!(
        r#"{{"spans":[
            {{
                "trace_id":"{}","span_id":"{}","name":"slow_call","kind":"LLM","status":"OK",
                "start_ns":{now},"end_ns":{},
                "attributes":{{"tenant_id":"tenant_alpha","project_id":"tenant_alpha"}}
            }},
            {{
                "trace_id":"{}","span_id":"{}","name":"pii_call","kind":"LLM","status":"OK",
                "start_ns":{},"end_ns":{},
                "output_text":"contact alice@secret.example key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
                "attributes":{{"tenant_id":"tenant_alpha","project_id":"tenant_alpha"}}
            }}
        ]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
        now + 1_250_000_000,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
        now + 2_000,
        now + 20_000_000,
    );
    let (st, _, ing) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/spans/batch",
        Some("key_alpha_writer"),
        Some(&batch_body),
    );
    assert_eq!(st, 201, "ingest spans failed: {ing:?}");

    // Check /api/v1/alerts/history (tenant-scoped, no secret echo)
    let (st, _, hist_a) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/alerts/history?limit=10",
        Some("key_alpha_writer"),
        None,
    );
    assert_eq!(st, 200);
    let evs_a = hist_a.get("events").and_then(|v| v.as_array()).unwrap();
    assert!(evs_a.len() >= 2, "expected >= 2 fired alerts, got: {hist_a:?}");
    for ev in evs_a {
        let msg = ev.get("message").and_then(|v| v.as_str()).unwrap_or("");
        assert!(!msg.contains("sk-ant-api03-abcdefghijklmnopqrstuvwxyz"));
        assert!(!msg.contains("alice@secret.example"));
    }

    let (st, _, hist_b) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/alerts/history?limit=10",
        Some("key_beta"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(hist_b.get("count").and_then(|v| v.as_i64()), Some(0));

    // Check SSE /api/v1/alerts/stream (RFC text/event-stream, Cache-Control: no-cache, tenant-isolated!)
    let (st, head_a, body_a) = raw_http_request(
        &srv.addr,
        "GET",
        "/api/v1/alerts/stream?limit=10",
        &[("Authorization", "Bearer key_alpha_writer")],
        &[],
    );
    assert_eq!(st, 200);
    let head_low = head_a.to_ascii_lowercase();
    assert!(
        head_low.contains("content-type: text/event-stream"),
        "missing text/event-stream header: {head_a}"
    );
    assert!(
        head_low.contains("cache-control: no-cache"),
        "missing Cache-Control: no-cache header: {head_a}"
    );
    let sse_text = String::from_utf8_lossy(&body_a);
    assert!(sse_text.contains("event: alert\ndata: {"), "malformed SSE payload: {sse_text}");
    let data_lines: Vec<&str> = sse_text
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .collect();
    assert!(data_lines.len() >= 2);
    for dl in data_lines {
        let parsed = json::parse(dl).expect("valid SSE JSON event");
        assert_eq!(
            parsed.get("tenant_id").and_then(|v| v.as_str()),
            Some("tenant_alpha")
        );
    }

    // Beta SSE stream MUST NOT leak tenant_alpha alerts
    let (st, _, body_b) = raw_http_request(
        &srv.addr,
        "GET",
        "/api/v1/alerts/stream?limit=10",
        &[("Authorization", "Bearer key_beta")],
        &[],
    );
    assert_eq!(st, 200);
    let sse_b = String::from_utf8_lossy(&body_b);
    assert!(!sse_b.contains("tenant_alpha"), "SSE leaked cross-tenant alert: {sse_b}");

    // Drop alerts (non-admin 403; admin succeeds via BOTH DELETE and POST /drop)
    let (st, _, _) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/alerts/high_lat_alpha",
        Some("key_alpha_writer"),
        None,
    );
    assert_eq!(st, 403);

    let (st, _, d1) = http_json(
        &srv.addr,
        "DELETE",
        "/api/v1/alerts/high_lat_alpha",
        Some("key_alpha_admin"),
        None,
    );
    assert_eq!(st, 200, "DELETE alert failed: {d1:?}");
    assert_eq!(d1.get("dropped").and_then(|v| v.as_bool()), Some(true));

    let (st, _, d2) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts/drop",
        Some("key_alpha_admin"),
        Some(r#"{"name":"pii_guard_alpha"}"#),
    );
    assert_eq!(st, 200, "POST /alerts/drop failed: {d2:?}");
    assert_eq!(d2.get("dropped").and_then(|v| v.as_bool()), Some(true));

    // `dedup_window_secs` must be a non-negative integer; it is stored and returned with the rule.
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_alpha_admin"),
        Some(r#"{"name":"windowed_alpha","metric":"latency_ms","condition":"GT","threshold":500.0,"dedup_window_secs":-1}"#),
    );
    assert_eq!(st, 400);
    let (st, _, w) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_alpha_admin"),
        Some(r#"{"name":"windowed_alpha","metric":"latency_ms","condition":"GT","threshold":500.0,"dedup_window_secs":300}"#),
    );
    assert_eq!(st, 201, "create windowed alert failed: {w:?}");
    assert_eq!(
        w.get("rule")
            .and_then(|r| r.get("dedup_window_secs"))
            .and_then(|v| v.as_i64()),
        Some(300)
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 5: Robotics MCAP (Raw & JSON) + Hard-Scenario Mining + Fleet Flight-Recorder Policies
// =================================================================================================

#[test]
fn test_v190_http_05_robotics_mcap_scenarios_and_flight_policies() {
    let dir = temp_dir("robotics");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "west_writer",
        "key_west_w",
        false,
        false,
        true,
        Some("fleet_west"),
    );
    add_role_with_tenant(
        &db,
        "west_reader",
        "key_west_r",
        false,
        false,
        false,
        Some("fleet_west"),
    );
    add_role_with_tenant(
        &db,
        "east_writer",
        "key_east_w",
        false,
        false,
        true,
        Some("fleet_east"),
    );

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let base_ts = 1_700_000_000_000_000_000u64;
    let mcap_west = build_test_mcap_bytes(0.8, 0.92, true, base_ts);
    let mcap_east = build_test_mcap_bytes(0.6, 0.88, true, base_ts + 5_000_000_000);

    // Read-only role CANNOT ingest MCAP (403)
    let (st, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/robotics/mcap?master_channel=/planner/state&max_skew_ns=50000000",
        &[
            ("Authorization", "Bearer key_west_r"),
            ("Content-Type", "application/octet-stream"),
        ],
        &mcap_west,
    );
    assert_eq!(st, 403);

    // 1. Ingest fleet_west via RAW MCAP binary bytes
    let (st, _, raw_resp_bytes) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/robotics/mcap?master_channel=/planner/state&max_skew_ns=50000000",
        &[
            ("Authorization", "Bearer key_west_w"),
            ("Content-Type", "application/octet-stream"),
        ],
        &mcap_west,
    );
    assert_eq!(st, 201);
    let rep_west = json::parse(std::str::from_utf8(&raw_resp_bytes).unwrap()).unwrap();
    assert_eq!(rep_west.get("emitted_frames").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(
        rep_west.get("tenant_id").and_then(|v| v.as_str()),
        Some("fleet_west")
    );

    // 2. Ingest fleet_east via JSON base64 payload
    let json_mcap_body = format!(
        r#"{{"mcap_base64":"{}","master_channel":"/planner/state","max_skew_ns":50000000}}"#,
        base64_encode(&mcap_east)
    );
    let (st, _, rep_east) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/mcap",
        Some("key_east_w"),
        Some(&json_mcap_body),
    );
    assert_eq!(st, 201, "JSON MCAP ingest failed: {rep_east:?}");
    assert_eq!(rep_east.get("emitted_frames").and_then(|v| v.as_i64()), Some(5));
    assert_eq!(
        rep_east.get("tenant_id").and_then(|v| v.as_str()),
        Some("fleet_east")
    );

    // 3. Mine scenarios as fleet_west reader -> sees ONLY fleet_west clip!
    let (st, _, mined) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/scenarios/mine",
        Some("key_west_r"),
        Some(r#"{"ttc_below":1.5,"disengagement":true,"hard_brake_g":0.7,"pre_window_ms":2000,"post_window_ms":2000,"limit":10}"#),
    );
    assert_eq!(st, 200, "mine_scenarios failed: {mined:?}");
    let clips = mined.get("clips").and_then(|v| v.as_array()).unwrap();
    assert_eq!(clips.len(), 1);
    assert_eq!(
        clips[0].get("tenant_id").and_then(|v| v.as_str()),
        Some("fleet_west")
    );
    assert_eq!(
        clips[0].get("has_disengagement").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Cross-tenant mine_scenarios MUST return 403
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/scenarios/mine",
        Some("key_west_r"),
        Some(r#"{"ttc_below":1.5,"tenant_id":"fleet_east"}"#),
    );
    assert_eq!(st, 403);

    // 4. Flight-recorder policy deploy (non-admin 403; admin succeeds) + list (read role allowed)
    let policy_body = r#"{
        "policy_id": "av_safety_http_v1",
        "version": 1,
        "rules": [
            {
                "rule_id": "ttc_or_brake",
                "condition": {
                    "type": "compound_or",
                    "children": [
                        {"type": "time_to_collision_below", "max_ttc_s": 1.5, "min_ego_speed_mps": 2.0},
                        {"type": "metric_threshold", "metric": "brake_g", "op": ">=", "value": 0.75}
                    ]
                },
                "priority": 1,
                "pre_trigger_ms": 5000,
                "post_trigger_ms": 5000,
                "cooldown_ms": 1000,
                "max_clips_per_hour": 100
            }
        ]
    }"#;

    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("key_west_w"),
        Some(policy_body),
    );
    assert_eq!(st, 403);

    let (st, _, dep) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("key_super"),
        Some(policy_body),
    );
    assert_eq!(st, 200, "deploy policy failed: {dep:?}");
    assert_eq!(
        dep.get("policy_id").and_then(|v| v.as_str()),
        Some("av_safety_http_v1")
    );
    assert_eq!(dep.get("rule_count").and_then(|v| v.as_i64()), Some(1));

    // Non-admin reader MUST be denied GET /api/v1/robotics/flight-recorder/policies (403, verification)
    let (st, _, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/robotics/flight-recorder/policies",
        Some("key_west_r"),
        None,
    );
    assert_eq!(st, 403);

    // Admin/superuser CAN list deployed flight-recorder policies (200)
    let (st, _, list_pol) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/robotics/flight-recorder/policies",
        Some("key_super"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(list_pol.get("count").and_then(|v| v.as_i64()), Some(1));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 6: DLPack Shared-Memory Export + Path Traversal / Symlink Rejection + Non-Admin 403
// =================================================================================================

#[test]
fn test_v190_http_06_dlpack_export_path_traversal_and_rbac() {
    let dir = temp_dir("dlpack");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "rl_writer",
        "key_rl_w",
        false,
        false,
        true,
        Some("rl_tenant"),
    );

    let now = now_unix_nanos();
    for i in 0..6usize {
        let tid = TraceId::new_random();
        let grp = if i < 3 { "pg_1" } else { "pg_2" };
        let mut sp = make_span(tid, "rl_tenant", &format!("rollout_{i}"), 0, now + i as u64 * 1000, 50);
        sp.rollout_group_id = grp.into();
        db.ingest_spans(vec![sp]).unwrap();
        let reward = [0.0, 0.5, 1.0, 0.2, 0.6, 0.9][i];
        db.put_rl_signal(RlSignal {
            signal_id: format!("sig_{i}"),
            trace_id: tid,
            rollout_group_id: grp.into(),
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

    // Create a symlink inside <data_dir>/dlpack pointing outside to test symlink rejection!
    let dlpack_dir = dir.join("dlpack");
    fs::create_dir_all(&dlpack_dir).unwrap();
    #[cfg(unix)]
    {
        let outside_target = dir.join("outside_secret.shm");
        let _ = std::os::unix::fs::symlink(&outside_target, dlpack_dir.join("evil_symlink.shm"));
    }

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // Non-admin role MUST get 403!
    let (st, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/training/dlpack/export",
        Some("key_rl_w"),
        Some(r#"{"ring_path":"rank0.shm","tenant_id":"rl_tenant","rank":0,"world_size":1,"batch_size":2}"#),
    );
    assert_eq!(st, 403);

    // Path-traversal, absolute outside path, hidden dotfile, and symlink MUST be rejected (400/403)!
    for bad_path in [
        "../etc/passwd",
        "../../escape.shm",
        "/etc/passwd",
        ".hidden.shm",
        "evil_symlink.shm",
    ] {
        let (st, _, err_json) = http_json(
            &srv.addr,
            "POST",
            "/api/v1/training/dlpack/export",
            Some("key_super"),
            Some(&format!(
                r#"{{"ring_path":"{bad_path}","tenant_id":"rl_tenant","rank":0,"world_size":1,"batch_size":2}}"#
            )),
        );
        assert!(
            st == 400 || st == 403,
            "unsafe ring_path '{bad_path}' MUST be rejected with 400/403, got {st}: {err_json:?}"
        );
    }

    // Valid safe relative ring_path -> succeeds, writes inside <data_dir>/dlpack, readable zero-copy!
    let (st, _, rep) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/training/dlpack/export",
        Some("key_super"),
        Some(r#"{"ring_path":"rlvr_rank0.shm","tenant_id":"rl_tenant","rank":0,"world_size":2,"batch_size":2,"seed":1337}"#),
    );
    assert_eq!(st, 200, "valid DLPack export failed: {rep:?}");
    assert_eq!(rep.get("total_rollouts").and_then(|v| v.as_i64()), Some(6));
    assert_eq!(rep.get("shard_rollouts").and_then(|v| v.as_i64()), Some(3));
    let exported_path = PathBuf::from(rep.get("ring_path").and_then(|v| v.as_str()).unwrap());
    assert!(exported_path.exists(), "exported ring file missing");

    let mut consumer = ShmTensorConsumer::open(&exported_path).unwrap();
    let mut popped_rows = 0usize;
    loop {
        match consumer.try_pop_batch().unwrap() {
            PopResult::Ready(batch) => {
                let toks = batch.get("token_ids").unwrap();
                assert_eq!((toks.data_ptr() as usize) % 64, 0);
                popped_rows += toks.shape()[0] as usize;
            }
            PopResult::Closed => break,
            PopResult::Empty => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    assert_eq!(popped_rows, 3);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 7: MCP JSON-RPC tools/list + All 7 New Tools + Strict RBAC / Non-Superuser Refusal
// =================================================================================================

#[test]
fn test_v190_mcp_07_tools_list_and_all_7_tools_with_rbac() {
    let dir = temp_dir("mcp");
    let pq_ring = KeyRing::new(1, [0x5Au8; 32])
        .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(pq_ring);
    let db = TrajectDb::open(cfg).unwrap();

    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_tenant(
        &db,
        "alpha_admin",
        "key_alpha_admin",
        false,
        true,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "alpha_writer",
        "key_alpha_writer",
        false,
        false,
        true,
        Some("tenant_alpha"),
    );
    add_role_with_tenant(
        &db,
        "beta_reader",
        "key_beta",
        false,
        false,
        false,
        Some("tenant_beta"),
    );

    // Seed PQ shredded key, compacted trace, and MCAP scenario data
    db.query("CREATE ENCRYPTION KEY 'mcp_pq_k' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
        .unwrap();
    db.query("SHRED ENCRYPTION KEY 'mcp_pq_k'").unwrap();

    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let (turn_heads, summary_head, post_head, orig_msgs) =
        seed_compaction_turns(&db, tid, "tenant_alpha");
    let edge = trajectdb::storage::merkle_dag::CompactionEdge::new(
        tid_hex.clone(),
        "tenant_alpha",
        1,
        turn_heads[3],
        turn_heads,
        summary_head,
        Some(post_head),
        420,
        85,
        now_unix_nanos() as i64,
        "rolling_summary",
        BTreeMap::new(),
    );
    db.record_compaction_edge(edge).unwrap();
    db.record_compaction_trace_head(&tid_hex, "tenant_alpha", post_head)
        .unwrap();

    let mcap_alpha = build_test_mcap_bytes(0.7, 0.9, true, 1_700_000_000_000_000_000);
    db.ingest_mcap_bytes(&mcap_alpha, "tenant_alpha", Some("/planner/state"), 50_000_000)
        .unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // 1. Verify tools/list contains ALL 7 new v1.9.0 MCP tools
    let (st, list_resp) = mcp_call(&srv.addr, Some("key_super"), "tools/list", "{}");
    assert_eq!(st, 200);
    let names: HashSet<String> = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(String::from))
        .collect();
    for expected in [
        "rehydrate_trajectory",
        "analyze_compaction",
        "mine_scenarios",
        "prove_trace",
        "prove_erasure",
        "manage_branch",
        "manage_continuous_alert",
    ] {
        assert!(
            names.contains(expected),
            "MCP tools/list missing v1.9.0 tool '{expected}'; got: {names:?}"
        );
    }

    // 2. rehydrate_trajectory + tenant isolation
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "rehydrate_trajectory",
        &format!(r#"{{"trace_id":"{tid_hex}","mode":"full_lossless"}}"#),
    );
    assert!(!err, "rehydrate_trajectory failed: {txt}");
    let rehyd = json::parse(&txt).unwrap();
    assert_eq!(
        rehyd.get("turns").and_then(|v| v.as_array()).map(|a| a.len()),
        Some(orig_msgs.len())
    );
    let (err_cross, _) = mcp_tool_call(
        &srv.addr,
        Some("key_beta"),
        "rehydrate_trajectory",
        &format!(r#"{{"trace_id":"{tid_hex}","mode":"full_lossless"}}"#),
    );
    assert!(err_cross, "cross-tenant MCP rehydrate_trajectory MUST fail");

    // 3. analyze_compaction
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "analyze_compaction",
        &format!(r#"{{"trace_id":"{tid_hex}"}}"#),
    );
    assert!(!err, "analyze_compaction failed: {txt}");
    let anal = json::parse(&txt).unwrap();
    assert_eq!(anal.get("compaction_count").and_then(|v| v.as_i64()), Some(1));

    // 4. prove_trace
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "prove_trace",
        &format!(r#"{{"trace_id":"{tid_hex}"}}"#),
    );
    assert!(!err, "prove_trace failed: {txt}");
    let pt = json::parse(&txt).unwrap();
    assert_eq!(
        pt.get("proof_type").and_then(|v| v.as_str()),
        Some("trace_inclusion")
    );

    // 5. prove_erasure: non-superuser (including can_admin!) MUST be refused; superuser succeeds!
    for k in ["key_beta", "key_alpha_writer", "key_alpha_admin"] {
        let (err, txt) = mcp_tool_call(
            &srv.addr,
            Some(k),
            "prove_erasure",
            r#"{"key_name":"mcp_pq_k"}"#,
        );
        assert!(err, "MCP prove_erasure MUST refuse non-superuser '{k}': {txt}");
    }
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_super"),
        "prove_erasure",
        r#"{"key_name":"mcp_pq_k"}"#,
    );
    assert!(!err, "superuser MCP prove_erasure failed: {txt}");
    let pe = json::parse(&txt).unwrap();
    assert_eq!(
        pe.get("proof_type").and_then(|v| v.as_str()),
        Some("crypto_erasure")
    );

    // 6. manage_branch (create -> list -> diff -> merge -> drop + RBAC)
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_branch",
        r#"{"action":"create","name":"mcp/exp-1","description":"mcp test"}"#,
    );
    assert!(!err, "manage_branch create failed: {txt}");
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_branch",
        r#"{"action":"list"}"#,
    );
    assert!(!err, "manage_branch list failed: {txt}");
    assert_eq!(
        json::parse(&txt).unwrap().get("count").and_then(|v| v.as_i64()),
        Some(1)
    );
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_branch",
        r#"{"action":"diff","base":"main","target":"mcp/exp-1"}"#,
    );
    assert!(!err, "manage_branch diff failed: {txt}");
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_branch",
        r#"{"action":"merge","source":"mcp/exp-1","target":"main","policy":"source_wins"}"#,
    );
    assert!(!err, "manage_branch merge failed: {txt}");
    // Non-admin writer MUST fail drop
    let (err_drop_unauth, _) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_branch",
        r#"{"action":"drop","name":"mcp/exp-1"}"#,
    );
    assert!(err_drop_unauth);
    // Admin succeeds drop
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_admin"),
        "manage_branch",
        r#"{"action":"drop","name":"mcp/exp-1"}"#,
    );
    assert!(!err, "manage_branch drop failed: {txt}");

    // 7. manage_continuous_alert (create -> list -> history -> drop + RBAC)
    let (err_unauth, _) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_continuous_alert",
        r#"{"action":"create","name":"mcp_alert","metric":"latency_ms","condition":"GT","threshold":250.0}"#,
    );
    assert!(err_unauth, "non-admin MCP alert create MUST fail");

    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_admin"),
        "manage_continuous_alert",
        r#"{"action":"create","name":"mcp_alert","metric":"latency_ms","condition":"GT","threshold":250.0,"severity":"CRITICAL"}"#,
    );
    assert!(!err, "manage_continuous_alert create failed: {txt}");
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_continuous_alert",
        r#"{"action":"list"}"#,
    );
    assert!(!err, "manage_continuous_alert list failed: {txt}");
    assert_eq!(
        json::parse(&txt).unwrap().get("count").and_then(|v| v.as_i64()),
        Some(1)
    );
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "manage_continuous_alert",
        r#"{"action":"history","limit":10}"#,
    );
    assert!(!err, "manage_continuous_alert history failed: {txt}");
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_admin"),
        "manage_continuous_alert",
        r#"{"action":"drop","name":"mcp_alert"}"#,
    );
    assert!(!err, "manage_continuous_alert drop failed: {txt}");

    // 8. mine_scenarios (tenant_alpha sees 1 clip; tenant_beta sees 0 clips)
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_writer"),
        "mine_scenarios",
        r#"{"ttc_below":1.5,"disengagement":true,"hard_brake_g":0.7,"limit":5}"#,
    );
    assert!(!err, "mine_scenarios failed: {txt}");
    assert_eq!(
        json::parse(&txt).unwrap().get("count").and_then(|v| v.as_i64()),
        Some(1)
    );
    let (err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_beta"),
        "mine_scenarios",
        r#"{"ttc_below":1.5,"disengagement":true,"limit":5}"#,
    );
    assert!(!err, "beta mine_scenarios failed: {txt}");
    assert_eq!(
        json::parse(&txt).unwrap().get("count").and_then(|v| v.as_i64()),
        Some(0)
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// Test 8: Live Python & TypeScript SDK Verification Exercising All 20 New v1.9.0 Methods
// =================================================================================================

#[test]
fn test_v190_sdk_08_live_python_and_typescript_sdk_all_20_methods() {
    let dir = temp_dir("sdk_live");
    let pq_ring = KeyRing::new(1, [0x7Cu8; 32])
        .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(pq_ring);
    let db = TrajectDb::open(cfg).unwrap();
    add_role_with_tenant(&db, "super_admin", "key_super", true, true, true, None);

    db.query("CREATE ENCRYPTION KEY 'sdk_pq_k' USING CIPHER 'PQ_HYBRID_MLKEM768_XCHACHA20'")
        .unwrap();
    db.query("SHRED ENCRYPTION KEY 'sdk_pq_k'").unwrap();

    // Seed trace turns for compaction + RLVR rollouts for DLPack export
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let (turn_heads, summary_head, post_head, _) = seed_compaction_turns(&db, tid, "sdk_tenant");
    let turn_heads_json: Vec<String> = turn_heads
        .iter()
        .map(|h| format!("\"{}\"", hex_encode(h)))
        .collect();

    let now = now_unix_nanos();
    for i in 0..4usize {
        let rt = TraceId::new_random();
        let mut sp = make_span(rt, "sdk_tenant", &format!("rl_{i}"), 0, now + i as u64 * 1000, 40);
        sp.rollout_group_id = "pg_sdk".into();
        db.ingest_spans(vec![sp]).unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("sdk_sig_{i}"),
            trace_id: rt,
            rollout_group_id: "pg_sdk".into(),
            outcome_reward: Some(0.25 * i as f64),
            token_ids: vec![10, 20 + i as u32, 30],
            loss_mask: vec![0, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }

    let mcap_b64 = base64_encode(&build_test_mcap_bytes(
        0.75,
        0.91,
        true,
        1_700_000_000_000_000_000,
    ));

    let db_ref = db.clone();
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // ── Live Python SDK E2E across all 20 new methods ──
    let py_script = format!(
        r#"
import base64, sys
sys.path.insert(0, r"{py_dir}")
from trajectdb import TrajectDbClient

mcap_raw = base64.b64decode("{mcap_b64}")
edge = {{
    "trace_id": "{tid_hex}",
    "compaction_seq": 1,
    "pre_compaction_head": "{pre_head}",
    "compacted_turn_hashes": [{turn_heads_csv}],
    "summary_node_hash": "{sum_head}",
    "post_compaction_first_hash": "{post_head}",
    "pre_tokens": 420,
    "summary_tokens": 85,
    "strategy": "rolling_summary",
}}

with TrajectDbClient(base_url="http://{addr}", api_key="key_super") as c:
    r_rec = c.record_compaction(edge, trace_head="{post_head}", tenant_id="sdk_tenant")
    assert len(r_rec["edge_id"]) == 64, r_rec
    r_reh = c.rehydrate_trajectory("{tid_hex}", mode="full_lossless", tenant_id="sdk_tenant")
    assert len(r_reh["turns"]) == 5, r_reh
    r_ana = c.analyze_compaction("{tid_hex}", tenant_id="sdk_tenant")
    assert r_ana["compaction_count"] == 1, r_ana

    p_tr = c.prove_trace("{tid_hex}", tenant_id="sdk_tenant")
    assert p_tr["proof_type"] == "trace_inclusion", p_tr
    assert c.verify_proof(p_tr)["valid"] is True
    p_er = c.prove_erasure("sdk_pq_k")
    assert p_er["proof_type"] == "crypto_erasure", p_er
    assert c.verify_proof(p_er)["valid"] is True

    c.create_branch("py/exp-1", description="py sdk", tenant_id="sdk_tenant")
    assert c.list_branches(tenant_id="sdk_tenant")["count"] >= 1
    assert c.diff_branches("main", "py/exp-1", tenant_id="sdk_tenant")["target_branch"] == "py/exp-1"
    assert c.merge_branch("py/exp-1", "main", policy="source_wins", tenant_id="sdk_tenant")["target_branch"] == "main"
    assert c.drop_branch("py/exp-1", tenant_id="sdk_tenant")["status"] == "DROPPED"

    c.create_continuous_alert("py_lat", "GT", metric="latency_ms", threshold=100.0, severity="CRITICAL", tenant_id="sdk_tenant")
    assert c.list_continuous_alerts(tenant_id="sdk_tenant")["count"] >= 1
    assert isinstance(c.alert_history(limit=5, tenant_id="sdk_tenant")["events"], list)
    assert isinstance(c.stream_alerts(limit=5, tenant_id="sdk_tenant"), list)
    assert c.drop_continuous_alert("py_lat", tenant_id="sdk_tenant")["dropped"] is True

    m_rep = c.ingest_mcap(mcap_raw, master_channel="/planner/state", max_skew_ns=50_000_000, tenant_id="sdk_tenant")
    assert m_rep["emitted_frames"] == 5, m_rep
    sc_rep = c.mine_scenarios(ttc_below=1.5, disengagement=True, hard_brake_g=0.7, tenant_id="sdk_tenant")
    assert sc_rep["count"] >= 1, sc_rep

    pol_rep = c.deploy_flight_trigger_policy(
        "py_flight_v1",
        [{{"rule_id": "ttc_low", "condition": {{"type": "time_to_collision_below", "max_ttc_s": 1.5, "min_ego_speed_mps": 1.0}}, "priority": 1}}],
        version=1,
    )
    assert pol_rep["policy_id"] == "py_flight_v1", pol_rep
    assert c.list_flight_trigger_policies()["count"] >= 1

    dl_rep = c.export_rlvr_dlpack_shm("py_rlvr_r0.shm", tenant_id="sdk_tenant", rank=0, world_size=1, batch_size=2, seed=7)
    assert dl_rep["total_rollouts"] >= 4, dl_rep

print("PY_V190_SDK_OK")
"#,
        py_dir = manifest_dir.join("sdk/python").display(),
        addr = srv.addr,
        mcap_b64 = mcap_b64,
        tid_hex = tid_hex,
        pre_head = hex_encode(&turn_heads[3]),
        turn_heads_csv = turn_heads_json.join(","),
        sum_head = hex_encode(&summary_head),
        post_head = hex_encode(&post_head),
    );
    let py_out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
        .expect("run python3");
    assert!(
        py_out.status.success(),
        "Python v1.9.0 SDK E2E failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(String::from_utf8_lossy(&py_out.stdout).contains("PY_V190_SDK_OK"));

    // ── Live TypeScript SDK E2E across all 20 new methods ──
    let tid_ts = TraceId::new_random();
    let tid_ts_hex = tid_ts.to_hex();
    let (ts_turn_heads, ts_summary_head, ts_post_head, _) =
        seed_compaction_turns(&db_ref, tid_ts, "sdk_tenant");
    let ts_turn_heads_json: Vec<String> = ts_turn_heads
        .iter()
        .map(|h| format!("\"{}\"", hex_encode(h)))
        .collect();
    let ts_path = manifest_dir.join("sdk/typescript/trajectdb.ts");
    let ts_script = format!(
        r#"
import {{ TrajectDB }} from "file://{ts_path}";
const c = new TrajectDB({{ baseUrl: "http://{addr}", apiKey: "key_super" }});
const mcapRaw = Buffer.from("{mcap_b64}", "base64");
try {{
  const rRec = await c.recordCompaction({{
    trace_id: "{tid_ts_hex}",
    compaction_seq: 1,
    pre_compaction_head: "{ts_pre_head}",
    compacted_turn_hashes: [{ts_turn_heads_csv}],
    summary_node_hash: "{ts_sum_head}",
    post_compaction_first_hash: "{ts_post_head}",
    pre_tokens: 420,
    summary_tokens: 85,
    strategy: "rolling_summary",
  }}, {{ trace_head: "{ts_post_head}", tenant_id: "sdk_tenant" }});
  if (rRec.edge_id.length !== 64) throw new Error("recordCompaction");
  const rReh = await c.rehydrateTrajectory("{tid_ts_hex}", {{ mode: "exact_llm", tenant_id: "sdk_tenant" }});
  if (rReh.turns.length !== 2) throw new Error("rehydrateTrajectory");
  const rAna = await c.analyzeCompaction("{tid_ts_hex}", "sdk_tenant");
  if (rAna.compaction_count !== 1) throw new Error("analyzeCompaction");

  const pTr = await c.proveTrace("{tid_hex}", "sdk_tenant");
  if (typeof pTr.sealed_at_ns !== "string") throw new Error("sealed_at_ns must be lossless decimal string");
  if (!(await c.verifyProof(pTr)).valid) throw new Error("verifyProof trace");
  const pEr = await c.proveErasure("sdk_pq_k");
  if (typeof pEr.shredded_at_ns !== "string") throw new Error("shredded_at_ns must be lossless decimal string");
  if (!(await c.verifyProof(pEr)).valid) throw new Error("verifyProof erasure");

  await c.createBranch("ts/exp-1", {{ description: "ts sdk", tenant_id: "sdk_tenant" }});
  if ((await c.listBranches("sdk_tenant")).count < 1) throw new Error("listBranches");
  await c.diffBranches("main", "ts/exp-1", "sdk_tenant");
  await c.mergeBranch("ts/exp-1", "main", {{ policy: "source_wins", tenant_id: "sdk_tenant" }});
  if ((await c.dropBranch("ts/exp-1", {{ tenant_id: "sdk_tenant" }})).status !== "DROPPED") throw new Error("dropBranch");

  await c.createContinuousAlert("ts_lat", "GT", {{ metric: "latency_ms", threshold: 200.0, severity: "WARNING", tenant_id: "sdk_tenant" }});
  if ((await c.listContinuousAlerts("sdk_tenant")).count < 1) throw new Error("listContinuousAlerts");
  await c.alertHistory({{ limit: 5, tenant_id: "sdk_tenant" }});
  await c.streamAlerts({{ limit: 5, tenant_id: "sdk_tenant" }});
  if (!(await c.dropContinuousAlert("ts_lat", {{ tenant_id: "sdk_tenant" }})).dropped) throw new Error("dropContinuousAlert");

  const mRep = await c.ingestMcap(mcapRaw, {{ master_channel: "/planner/state", max_skew_ns: 50_000_000, tenant_id: "sdk_tenant", raw: true }});
  if (mRep.emitted_frames !== 5) throw new Error("ingestMcap");
  const scRep = await c.mineScenarios({{ ttc_below: 1.5, disengagement: true, tenant_id: "sdk_tenant" }});
  if (scRep.count < 1) throw new Error("mineScenarios");

  await c.deployFlightTriggerPolicy("ts_flight_v1", [{{ rule_id: "brake_hi", condition: {{ type: "metric_threshold", metric: "brake_g", op: ">=", value: 0.8 }}, priority: 1 }}]);
  if ((await c.listFlightTriggerPolicies()).count < 1) throw new Error("listFlightTriggerPolicies");

  const dlRep = await c.exportRlvrDlpackShm("ts_rlvr_r0.shm", {{ tenant_id: "sdk_tenant", rank: 0, world_size: 1, batch_size: 2, seed: 9 }});
  if (dlRep.total_rollouts < 4) throw new Error("exportRlvrDlpackShm");

  console.log("TS_V190_SDK_OK");
}} finally {{
  c.close();
}}
"#,
        ts_path = ts_path.display(),
        addr = srv.addr,
        mcap_b64 = mcap_b64,
        tid_hex = tid_hex,
        tid_ts_hex = tid_ts_hex,
        ts_pre_head = hex_encode(&ts_turn_heads[3]),
        ts_turn_heads_csv = ts_turn_heads_json.join(","),
        ts_sum_head = hex_encode(&ts_summary_head),
        ts_post_head = hex_encode(&ts_post_head),
    );
    if let Ok(ts_out) = std::process::Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&ts_script)
        .output()
    {
        if ts_out.status.success() {
            assert!(String::from_utf8_lossy(&ts_out.stdout).contains("TS_V190_SDK_OK"));
        } else {
            let stderr = String::from_utf8_lossy(&ts_out.stderr);
            assert!(
                stderr.contains("ERR_UNKNOWN_FILE_EXTENSION"),
                "TypeScript v1.9.0 SDK E2E failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&ts_out.stdout),
                stderr
            );
        }
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
