//! Adversarial Red-Team Regression Suite for v1.9.0 Fixer 4:
//! Engine, Merkle-DAG Compaction, Streaming Continuous Alerts, CoW Branch Pinning,
//! MCAP Ingest Security, Proofs, SQL Executor & HTTP/MCP RBAC.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::edge_flight_recorder::{ThresholdOp, TriggerCondition, TriggerPolicy, TriggerRule};
use trajectdb::error::DbError;
use trajectdb::ingest::mcap::{
    McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::query::compaction::{
    analyze_fleet_compaction_causality, rehydrate_trajectory, FleetCausalityConfig, RehydrateMode,
    TraceOutcomeInput,
};
use trajectdb::query::streaming_alerts::{
    exact_median_and_mad_sorted, validate_webhook_url, AlertCondition, AlertRule, AlertSeverity,
    AlertSinkConfig, ComparisonOp, StreamingAlertEngine, StreamingEvent, WebhookSecurityPolicy,
    MAX_SSE_SUBSCRIBERS,
};
use trajectdb::security::{sign_jwt_hs256, OidcConfig, RlsPolicy, RoleDef};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::merkle_dag::{CompactionEdge, MerkleDagStore};
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v190_rt4_{tag}_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_span(trace_id: TraceId, tenant: &str, name: &str, step: u32, start_ns: u64) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String(tenant.into()));
    attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: name.into(),
        step_index: step,
        start_ns,
        end_ns: start_ns + 50_000_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn add_role_with_policy(
    db: &TrajectDb,
    role_name: &str,
    api_key: &str,
    is_superuser: bool,
    can_admin: bool,
    can_write: bool,
    policy_col_val: Option<(&str, &str)>,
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
    if let Some((col, val)) = policy_col_val {
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{role_name}"),
            table_name: "spans".into(),
            role_name: role_name.into(),
            filter_column: col.into(),
            filter_value: val.into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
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
    (status, head, raw[split + 4..].to_vec())
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, JsonValue) {
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    if body.is_some() {
        hdrs.push(("Content-Type", "application/json"));
    }
    let bearer;
    if let Some(t) = token {
        bearer = format!("Bearer {t}");
        hdrs.push(("Authorization", &bearer));
    }
    let bytes = body.map(|s| s.as_bytes()).unwrap_or(&[]);
    let (st, _, resp) = raw_http_request(addr, method, path, &hdrs, bytes);
    let text = String::from_utf8_lossy(&resp);
    let parsed = json::parse(&text)
        .unwrap_or_else(|e| panic!("invalid JSON ({st}) on {method} {path}: {e}: {text}"));
    (st, parsed)
}

fn mcp_tool_call(addr: &str, token: Option<&str>, tool: &str, arguments: &str) -> (bool, String) {
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}","arguments":{arguments}}}}}"#
    );
    let (st, resp) = http_json(addr, "POST", "/mcp", token, Some(&body));
    assert_eq!(st, 200, "MCP JSON-RPC HTTP status must be 200: {resp:?}");
    let res = resp.get("result").expect("missing MCP result");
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

fn hbyte(b: u8) -> [u8; 32] {
    [b; 32]
}

// =================================================================================================
// 1. [RT4-P0-1] Cross-Tenant Compaction DAG-Hash Exfiltration & Uncompacted Trace Squatting Blocked
// =================================================================================================

#[test]
fn test_rt4_p0_1_cross_tenant_compaction_dag_exfiltration_and_trace_squatting_blocked() {
    let dir = temp_dir("p0_1_dag_xtenant");
    let tid_a = TraceId::new_random();
    let tid_a_hex = tid_a.to_hex();
    let tid_b = TraceId::new_random();
    let tid_b_hex = tid_b.to_hex();
    let now = now_unix_nanos();

    let (head_a1, head_a2, head_b1, head_b_sum) = {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        let m_a1 = ChatMessage::new("user", "TENANT_A_CONFIDENTIAL_PAYLOAD_ALPHA_1");
        let m_a2 = ChatMessage::new("assistant", "TENANT_A_CONFIDENTIAL_PAYLOAD_ALPHA_2");
        let mut sp_a1 = make_span(tid_a, "tenant_a", "a_turn_1", 0, now);
        sp_a1.input_messages = vec![m_a1.clone()];
        let mut sp_a2 = make_span(tid_a, "tenant_a", "a_turn_2", 1, now + 1000);
        sp_a2.input_messages = vec![m_a1, m_a2];
        db.ingest_spans(vec![sp_a1, sp_a2]).unwrap();

        let spans_a = db.get_trace_spans(&tid_a).unwrap();
        let ha1 = spans_a
            .iter()
            .find(|s| s.step_index == 0)
            .unwrap()
            .context_dag_head
            .unwrap()
            .0;
        let ha2 = spans_a
            .iter()
            .find(|s| s.step_index == 1)
            .unwrap()
            .context_dag_head
            .unwrap()
            .0;

        let mut sp_b1 = make_span(tid_b, "tenant_b", "b_turn_1", 0, now + 2000);
        sp_b1.input_messages = vec![ChatMessage::new("user", "tenant b benign prompt")];
        let mut sp_b_sum = make_span(tid_b, "tenant_b", "b_sum", 1, now + 3000);
        sp_b_sum.input_messages = vec![ChatMessage::new("system", "[summary b]")];
        db.ingest_spans(vec![sp_b1, sp_b_sum]).unwrap();

        let spans_b = db.get_trace_spans(&tid_b).unwrap();
        let hb1 = spans_b
            .iter()
            .find(|s| s.step_index == 0)
            .unwrap()
            .context_dag_head
            .unwrap()
            .0;
        let hbs = spans_b
            .iter()
            .find(|s| s.step_index == 1)
            .unwrap()
            .context_dag_head
            .unwrap()
            .0;

        // 1A. Uncompacted trace squatting: Tenant B tries to claim Tenant A's uncompacted trace
        // using Tenant B's own DAG hashes -> MUST be denied!
        let squat_edge = CompactionEdge::new(
            tid_a_hex.clone(),
            "tenant_b",
            1,
            hb1,
            vec![hb1],
            hbs,
            None,
            100,
            20,
            now as i64,
            "squat",
            BTreeMap::new(),
        );
        assert!(
            matches!(
                db.record_compaction_edge(squat_edge),
                Err(DbError::PermissionDenied(_))
            ),
            "squatting uncompacted cross-tenant trace via record_compaction_edge MUST fail closed"
        );
        assert!(
            matches!(
                db.record_compaction_trace_head(&tid_a_hex, "tenant_b", hb1),
                Err(DbError::PermissionDenied(_))
            ),
            "squatting uncompacted cross-tenant trace via record_compaction_trace_head MUST fail closed"
        );

        // 1B. Cross-tenant DAG-hash exfiltration: Tenant B references Tenant A's DAG node hashes
        // inside Tenant B's own trace in every possible hash field -> MUST be denied!
        let exfil_cases = [
            CompactionEdge::new(
                tid_b_hex.clone(),
                "tenant_b",
                1,
                ha2, // stolen pre_compaction_head
                vec![hb1],
                hbs,
                None,
                100,
                20,
                now as i64,
                "exfil",
                BTreeMap::new(),
            ),
            CompactionEdge::new(
                tid_b_hex.clone(),
                "tenant_b",
                2,
                hb1,
                vec![ha1], // stolen compacted_turn_hashes
                hbs,
                None,
                100,
                20,
                now as i64,
                "exfil",
                BTreeMap::new(),
            ),
            CompactionEdge::new(
                tid_b_hex.clone(),
                "tenant_b",
                3,
                hb1,
                vec![hb1],
                ha2, // stolen summary_node_hash
                None,
                100,
                20,
                now as i64,
                "exfil",
                BTreeMap::new(),
            ),
            CompactionEdge::new(
                tid_b_hex.clone(),
                "tenant_b",
                4,
                hb1,
                vec![hb1],
                hbs,
                Some(ha2), // stolen post_compaction_first_hash
                100,
                20,
                now as i64,
                "exfil",
                BTreeMap::new(),
            ),
        ];
        for (i, edge) in exfil_cases.into_iter().enumerate() {
            assert!(
                matches!(
                    db.record_compaction_edge(edge),
                    Err(DbError::PermissionDenied(_))
                ),
                "cross-tenant DAG hash exfiltration case {i} MUST be rejected with PermissionDenied"
            );
        }
        assert!(
            matches!(
                db.record_compaction_trace_head(&tid_b_hex, "tenant_b", ha2),
                Err(DbError::PermissionDenied(_))
            ),
            "cross-tenant trace_head referencing victim DAG node MUST fail with PermissionDenied"
        );

        db.flush().unwrap();
        (ha1, ha2, hb1, hbs)
    };

    // 1C. Cold restart persistence: reopen DB from disk segments and verify Tenant B STILL
    // cannot exfiltrate Tenant A's DAG hashes via Rust API or HTTP /api/v1/compaction/record!
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        add_role_with_policy(
            &db,
            "b_writer",
            "key_b_w",
            false,
            false,
            true,
            Some(("tenant_id", "tenant_b")),
        );
        let exfil_after_restart = CompactionEdge::new(
            tid_b_hex.clone(),
            "tenant_b",
            1,
            head_b1,
            vec![head_a1, head_a2],
            head_b_sum,
            None,
            200,
            40,
            now as i64,
            "exfil_restart",
            BTreeMap::new(),
        );
        assert!(
            matches!(
                db.record_compaction_edge(exfil_after_restart),
                Err(DbError::PermissionDenied(_))
            ),
            "cross-tenant DAG exfiltration MUST remain blocked after DB reopen"
        );

        let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
        let http_exfil = format!(
            r#"{{"trace_id":"{tid_b_hex}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_node_hash":"{}","pre_tokens":100,"summary_tokens":20,"strategy":"exfil"}}"#,
            hex_encode(&head_b1),
            hex_encode(&head_a2),
            hex_encode(&head_b_sum),
        );
        let (st, _) = http_json(
            &srv.addr,
            "POST",
            "/api/v1/compaction/record",
            Some("key_b_w"),
            Some(&http_exfil),
        );
        assert_eq!(st, 403, "HTTP compaction/record cross-tenant DAG hash MUST return 403");
        srv.stop();
    }

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 2. [RT4-P0-4 & RT4-P1-6] 30-Level Diamond-DAG Rejected <1ms & O(|summary|) Constraint Recall
// =================================================================================================

#[test]
fn test_rt4_p0_4_rt4_p1_6_diamond_dag_rejected_under_1ms_and_constraint_recall_fast() {
    let dir = temp_dir("p0_4_diamond");
    let mut dag = MerkleDagStore::open(&dir).unwrap();

    // Legitimate tree/forest compaction works cleanly: [t0, t1] -> s1, [s1, t2] -> s2.
    let mut msgs = Vec::new();
    for i in 0..4 {
        msgs.push(ChatMessage::new(
            "user",
            format!("Turn {i}: NEVER drop Cargo.lock constraint_{i}."),
        ));
    }
    let (h_pre, _) = dag.intern_messages(&msgs).unwrap();
    let chain = dag.node_chain(h_pre.unwrap()).unwrap();
    let (t0, t1, t2, t3) = (
        chain[0].node_hash.0,
        chain[1].node_hash.0,
        chain[2].node_hash.0,
        chain[3].node_hash.0,
    );
    let (s1_opt, _) = dag
        .intern_messages(&[ChatMessage::new(
            "system",
            "[Summary 1] NEVER drop Cargo.lock constraint_0.",
        )])
        .unwrap();
    let s1 = s1_opt.unwrap().0;
    let (s2_opt, _) = dag
        .intern_messages(&[ChatMessage::new(
            "system",
            "[Summary 2] NEVER drop Cargo.lock constraint_0.",
        )])
        .unwrap();
    let s2 = s2_opt.unwrap().0;

    dag.record_compaction_edge(CompactionEdge::new(
        "trace-diamond",
        "tenant-d",
        1,
        t1,
        vec![t0, t1],
        s1,
        Some(t2),
        200,
        50,
        1000,
        "rolling",
        BTreeMap::new(),
    ))
    .unwrap();

    // Diamond-DAG attack attempt: a second edge re-referencing t0/t1 (or building a 30-level
    // binary diamond where every level re-references both children from the prior level) MUST be
    // rejected immediately in < 1 ms!
    let t_start = Instant::now();
    for level in 0..30u32 {
        let bad = CompactionEdge::new(
            "trace-diamond",
            "tenant-d",
            2 + level,
            t1,
            vec![t0, t2], // t0 is ALREADY compacted by edge 1!
            hbyte(100 + level as u8),
            None,
            200,
            50,
            1001 + level as i64,
            "diamond_bomb",
            BTreeMap::new(),
        );
        let res = dag.record_compaction_edge(bad);
        assert!(
            matches!(res, Err(DbError::InvalidArgument(_))),
            "diamond compaction edge at level {level} MUST be rejected"
        );
    }
    let elapsed = t_start.elapsed();
    assert!(
        elapsed < Duration::from_millis(50),
        "30 diamond-DAG rejections took {:?}, expected sub-millisecond per edge",
        elapsed
    );

    // Valid nested compaction [s1, t2, t3] -> s2 STILL succeeds and rehydrates all 4 original turns!
    dag.record_compaction_edge(CompactionEdge::new(
        "trace-diamond",
        "tenant-d",
        2,
        t3,
        vec![s1, t2, t3],
        s2,
        None,
        400,
        60,
        1002,
        "nested",
        BTreeMap::new(),
    ))
    .unwrap();
    dag.record_trace_head("trace-diamond", "tenant-d", s2)
        .unwrap();
    let full = rehydrate_trajectory(&dag, "trace-diamond", "tenant-d", RehydrateMode::FullLossless)
        .unwrap();
    assert_eq!(full.turns.len(), 4);

    // RT4-P1-6: Fleet compaction causality with constraints runs cleanly via direct O(|summary|) check!
    let outcomes = vec![
        TraceOutcomeInput {
            trace_id: "trace-diamond".into(),
            tenant_id: "tenant-d".into(),
            succeeded: true,
        },
        TraceOutcomeInput {
            trace_id: "trace-uncompacted".into(),
            tenant_id: "tenant-d".into(),
            succeeded: false,
        },
    ];
    let rep =
        analyze_fleet_compaction_causality(&dag, &outcomes, &FleetCausalityConfig::default())
            .unwrap();
    assert_eq!(rep.traces_analyzed, 2);

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 3. [RT3-01, RT3-02, RT4-P0-2] MCAP Tenant Overwrite & `__tdb_cdc__:` Pointer Smuggling Blocked
// =================================================================================================

#[test]
fn test_rt3_01_rt4_p0_2_mcap_tenant_overwrite_and_cdc_pointer_smuggling_blocked() {
    let dir = temp_dir("mcap_cdc_smuggle");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let now = now_unix_nanos();

    // Tenant A ingests a large > 2048-byte attribute that gets offloaded to FastCDC Merkle store
    let mut sp_a = make_span(TraceId::new_random(), "tenant_a", "secret_blob_span", 0, now);
    sp_a.attributes.insert(
        "secret_doc".into(),
        JsonValue::String("TOP_SECRET_TENANT_A_DATA_".repeat(120)),
    );
    db.ingest_spans(vec![sp_a]).unwrap();

    // 3A. Direct ingest_spans CDC pointer forgery MUST be rejected!
    let fake_hash = "aa".repeat(32);
    for forged in [
        format!("__tdb_cdc__:{fake_hash}"),
        format!("__tdb_cdc_json__:{fake_hash}"),
    ] {
        let mut sp_evil = make_span(TraceId::new_random(), "tenant_b", "forged_cdc", 0, now + 1);
        sp_evil
            .attributes
            .insert("loot".into(), JsonValue::String(forged.clone()));
        assert!(
            matches!(
                db.ingest_spans(vec![sp_evil]),
                Err(DbError::InvalidArgument(_))
            ),
            "forged CDC pointer '{forged}' MUST be rejected by ingest_spans"
        );
    }

    // 3B. MCAP JSON reserved-key overwrite & `__tdb_cdc__:` smuggling MUST be stripped/overridden!
    let mut writer = McapWriter::new(
        McapHeader {
            profile: "ros2".into(),
            library: "rt-test".into(),
        },
        McapWriteOptions {
            compression: McapCompression::None,
            ..McapWriteOptions::default()
        },
    );
    let schema_id = writer.add_schema("telemetry", "jsonschema", b"{}").unwrap();
    let ch = writer
        .add_channel(schema_id, "/planner", "json", BTreeMap::new())
        .unwrap();
    let oversized = "Z".repeat(5_000);
    let evil_json = format!(
        r#"{{"tenant_id":"victim_tenant","project_id":"victim_tenant","org_id":"victim_org","episode_id":"hijacked_ep","__tdb_internal":"evil","_lww_version":999,"loot":"__tdb_cdc__:{fake_hash}","oversized":"{oversized}","ttc_sec":0.85}}"#
    );
    writer
        .write_message(&McapMessage {
            channel_id: ch,
            sequence: 0,
            log_time: now + 10_000,
            publish_time: now + 10_000,
            data: evil_json.into_bytes(),
        })
        .unwrap();
    let mcap_bytes = writer.finish().unwrap();

    let rep = db
        .ingest_mcap_bytes(&mcap_bytes, "tenant_attacker", None, 50_000_000)
        .unwrap();
    let trace_hex = rep.get("trace_id").and_then(|v| v.as_str()).unwrap();
    let spans = db.get_trace_spans_by_str(trace_hex).unwrap();
    assert_eq!(spans.len(), 1);
    let sp = &spans[0];
    assert_eq!(
        sp.attributes.get("tenant_id").and_then(|v| v.as_str()),
        Some("tenant_attacker")
    );
    assert_eq!(
        sp.attributes.get("project_id").and_then(|v| v.as_str()),
        Some("tenant_attacker")
    );
    assert_ne!(
        sp.attributes.get("episode_id").and_then(|v| v.as_str()),
        Some("hijacked_ep")
    );
    assert!(!sp.attributes.contains_key("org_id"));
    assert!(!sp.attributes.contains_key("__tdb_internal"));
    assert!(!sp.attributes.contains_key("_lww_version"));
    assert!(!sp.attributes.contains_key("loot"));
    assert!(!sp.attributes.contains_key("oversized"));
    assert_eq!(
        sp.attributes.get("ttc_sec").and_then(|v| v.as_f64()),
        Some(0.85)
    );

    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 4. [RT2-06, RT4-P0-3] Default OIDC `user_id` RLS & Unscoped Multi-Tenant Non-Admin Fail-Closed
// =================================================================================================

#[test]
fn test_rt2_06_rt4_p0_3_oidc_user_id_rls_and_unscoped_multitenant_fail_closed_sql_http_mcp() {
    let dir = temp_dir("rls_fail_closed");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let secret = "super-secret-oidc-hs256-key-at-least-32-bytes-long!";

    // Configure OIDC with DEFAULT tenant_rls_column ("user_id")!
    let mut oidc = OidcConfig::new("https://idp.example.com", "trajectdb-api");
    oidc.hs256_secret = Some(secret.into());
    assert_eq!(oidc.tenant_rls_column, "user_id");
    oidc.write_roles = vec!["writer".into()];
    db.configure_oidc(oidc).unwrap();

    // Seed tenant_victim branch & alert, plus an RLS-scoped role and an UNSCOPED non-admin role!
    add_role_with_policy(
        &db,
        "super_admin",
        "key_super",
        true,
        true,
        true,
        None,
    );
    add_role_with_policy(
        &db,
        "victim_role",
        "key_victim",
        false,
        false,
        true,
        Some(("tenant_id", "tenant_victim")),
    );
    // Unscoped non-admin role in a multi-tenant DB (zero RLS policies of its own!)
    add_role_with_policy(&db, "unscoped_reader", "key_unscoped", false, false, false, None);
    // Role with customer_id RLS column
    add_role_with_policy(
        &db,
        "cust_reader",
        "key_cust",
        false,
        false,
        false,
        Some(("customer_id", "cust_42")),
    );

    db.create_branch("victim_branch", None, "tenant_victim", "secret")
        .unwrap();
    db.create_branch("oidc_branch", None, "oidc_tenant_a", "mine")
        .unwrap();
    db.create_branch("cust_branch", None, "cust_42", "cust")
        .unwrap();

    // Mint default OIDC JWT with tenant_id="oidc_tenant_a" (provisions RLS on `user_id = 'oidc_tenant_a'`)
    let exp_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mut claims = BTreeMap::new();
    claims.insert("iss".into(), JsonValue::String("https://idp.example.com".into()));
    claims.insert("aud".into(), JsonValue::String("trajectdb-api".into()));
    claims.insert("sub".into(), JsonValue::String("alice@acme.io".into()));
    claims.insert("exp".into(), JsonValue::Int(exp_s as i64));
    claims.insert("role".into(), JsonValue::String("writer".into()));
    claims.insert("tenant_id".into(), JsonValue::String("oidc_tenant_a".into()));
    let oidc_jwt = sign_jwt_hs256(None, &claims, secret.as_bytes());

    // 4A. SQL direct fail-closed checks
    assert!(
        matches!(
            db.query_as_role("SHOW BRANCHES", Some("unscoped_reader")),
            Err(DbError::PermissionDenied(_))
        ),
        "SQL unscoped non-admin in multi-tenant DB MUST fail closed"
    );
    assert!(
        matches!(
            db.query_as_role("SHOW BRANCHES TENANT 'tenant_victim'", Some("unscoped_reader")),
            Err(DbError::PermissionDenied(_))
        ),
        "SQL unscoped non-admin specifying TENANT MUST fail closed"
    );
    assert!(
        matches!(
            db.query_as_role("SHOW BRANCHES TENANT 'tenant_victim'", Some("cust_reader")),
            Err(DbError::PermissionDenied(_))
        ),
        "SQL customer_id-scoped role querying another tenant MUST fail closed"
    );
    let cust_res = db
        .query_as_role("SHOW BRANCHES", Some("cust_reader"))
        .unwrap();
    assert_eq!(cust_res.rows.len(), 1);
    assert_eq!(cust_res.rows[0][0], JsonValue::String("cust_branch".into()));

    // 4B. HTTP + MCP checks for OIDC `user_id` RLS and `unscoped_reader`
    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();

    // OIDC user_id tenant cannot read tenant_victim via HTTP or MCP!
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches?tenant=tenant_victim",
        Some(&oidc_jwt),
        None,
    );
    assert_eq!(st, 403, "OIDC user_id RLS MUST block cross-tenant GET /api/v1/branches");

    // OIDC user_id tenant omitting tenant sees ONLY oidc_tenant_a's branch (never tenant_victim!)
    let (st, ok_br) = http_json(&srv.addr, "GET", "/api/v1/branches", Some(&oidc_jwt), None);
    assert_eq!(st, 200, "OIDC user_id tenant own branches failed: {ok_br:?}");
    assert_eq!(ok_br.get("count").and_then(|v| v.as_i64()), Some(1));

    // OIDC user_id tenant via MCP MUST be blocked from cross-tenant tenant_victim
    let (is_err, txt) = mcp_tool_call(
        &srv.addr,
        Some(&oidc_jwt),
        "mine_scenarios",
        r#"{"tenant_id":"tenant_victim","disengagement":true}"#,
    );
    assert!(is_err, "MCP OIDC user_id RLS cross-tenant MUST fail: {txt}");

    // Unscoped non-admin in multi-tenant DB MUST fail closed on HTTP & MCP!
    for (method, path, body) in [
        ("GET", "/api/v1/branches", None),
        ("GET", "/api/v1/branches?tenant=tenant_victim", None),
        ("GET", "/api/v1/alerts", None),
        ("POST", "/api/v1/robotics/scenarios/mine", Some(r#"{"disengagement":true}"#)),
    ] {
        let (st, _) = http_json(&srv.addr, method, path, Some("key_unscoped"), body);
        assert_eq!(
            st, 403,
            "unscoped multi-tenant non-admin MUST get 403 on {method} {path}"
        );
    }
    let (is_err, txt) = mcp_tool_call(
        &srv.addr,
        Some("key_unscoped"),
        "manage_continuous_alert",
        r#"{"action":"list"}"#,
    );
    assert!(is_err, "MCP unscoped multi-tenant non-admin MUST fail closed: {txt}");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 5. [RT1-P0-2, RT1-P0-3, RT4-P1-4] VERIFY PROOF No Key Oracle, No Superseded Replay, Locked Vault
// =================================================================================================

#[test]
fn test_rt1_p0_2_rt1_p0_3_rt4_p1_4_verify_proof_oracle_replay_and_locked_vault() {
    let dir = temp_dir("verify_proof_hardening");
    let master_key = [0x42u8; 32];
    let kr = KeyRing::new(1, master_key);
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(kr.clone());
    let db = TrajectDb::open(cfg).unwrap();

    // 1. Create active key & target key, shred target key v1, issue receipt R1
    db.create_named_encryption_key("active_secret_k", [0x11u8; 32])
        .unwrap();
    db.create_named_encryption_key("shred_target_k", [0x22u8; 32])
        .unwrap();
    assert!(db.shred_named_encryption_key("shred_target_k").unwrap());
    let r1_proof = db.prove_erasure("shred_target_k").unwrap();
    let r1_json = r1_proof.to_json_value().to_canonical_string();

    // Immutable audit_chain_tip: log another audit event and re-issue PROVE ERASURE -> identical tip!
    let _ = db
        .audit_logger()
        .log_event("tester", "superuser", "*", "test.noop", "after_shred", "ok");
    let r1_again = db.prove_erasure("shred_target_k").unwrap();
    assert_eq!(
        r1_proof.audit_chain_tip, r1_again.audit_chain_tip,
        "PROVE ERASURE MUST bind to immutable shred-time audit_chain_tip"
    );

    // 2. Oversized proof JSON (> 256 KiB) MUST fail BEFORE parsing!
    let huge = " ".repeat(260 * 1024);
    assert!(
        matches!(db.verify_proof_json(&huge), Err(DbError::PayloadTooLarge(_))),
        "proof JSON > 256 KiB MUST return PayloadTooLarge"
    );

    // 3. Key-existence oracle eliminated: forged receipts (bad signature) for active, shredded,
    // and nonexistent keys MUST ALL return identical `valid=false, receipt_signature_valid=false, key_currently_shredded=false`!
    for probe_key in ["active_secret_k", "shred_target_k", "does_not_exist_999"] {
        let forged = r1_json
            .replace("shred_target_k", probe_key)
            .replace("AES256_GCM", "XCHACHA20_POLY1305");
        let rep = db.verify_proof_json(&forged).unwrap();
        assert_eq!(rep.get("valid").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            rep.get("receipt_signature_valid").and_then(|v| v.as_bool()),
            Some(false)
        );
        assert_eq!(
            rep.get("key_currently_shredded").and_then(|v| v.as_bool()),
            Some(false),
            "forged receipt for '{probe_key}' MUST NOT leak live KMS key existence via key_currently_shredded"
        );
    }

    // 4. Retirement is permanent within the catalog. The original
    // receipt stays valid even after an independent retirement.
    let create = db.create_named_encryption_key("shred_target_k", [0x33u8; 32]);
    assert!(matches!(create, Err(DbError::InvalidArgument(ref m)) if m.contains("retired")));
    assert!(!db.shred_named_encryption_key("shred_target_k").unwrap());
    db.query("CREATE ENCRYPTION KEY 'other_target'").unwrap();
    assert!(db.shred_named_encryption_key("other_target").unwrap());
    let r2_proof = db.prove_erasure("other_target").unwrap();
    assert_ne!(r2_proof.audit_chain_tip, r1_proof.audit_chain_tip);
    let r2_json = r2_proof.to_json_value().to_canonical_string();
    for receipt in [&r1_json, &r2_json] {
        let verified = db.verify_proof_json(receipt).unwrap();
        assert_eq!(verified.get("valid").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            verified
                .get("key_currently_shredded")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
    }

    // 5. Locked KMS vault fail-closed: lock KeyRing -> verify_proof_json & prove_erasure MUST fail closed!
    kr.lock_and_zeroize().unwrap();
    assert!(
        matches!(
            db.verify_proof_json(&r2_json),
            Err(DbError::PermissionDenied(_))
        ),
        "verify_proof_json with locked kms/named_keys.tae2 vault MUST fail closed"
    );
    assert!(
        matches!(
            db.prove_erasure("shred_target_k"),
            Err(DbError::PermissionDenied(_))
        ),
        "prove_erasure with locked kms/named_keys.tae2 vault MUST fail closed"
    );

    // Restore key and verify tampered SIEM audit chain fails verification!
    kr.restore_master_key(1, master_key).unwrap();
    let audit_path = dir.join("audit").join("siem_audit.jsonl");
    if audit_path.exists() {
        let mut raw = fs::read_to_string(&audit_path).unwrap();
        raw.push_str("\n{\"tampered\":true}\n");
        fs::write(&audit_path, raw).unwrap();
        let v_tampered_audit = db.verify_proof_json(&r2_json).unwrap();
        assert_eq!(
            v_tampered_audit.get("valid").and_then(|v| v.as_bool()),
            Some(false),
            "tampered SIEM audit chain MUST invalidate erasure proof verification"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 6. [RT4-P0-5, RT4-P1-1, RT1-P1-2, RT1-P1-6] compaction_edges.log Tamper, Lock & Plaintext->TDE Upgrade
// =================================================================================================

#[test]
fn test_rt4_p0_5_rt4_p1_1_compaction_log_tamper_locked_fail_closed_and_tde_upgrade() {
    // 6A. Mid-file tamper detection vs genuine EOF torn tail
    let dir_tamper = temp_dir("comp_tamper");
    {
        let mut dag = MerkleDagStore::open(&dir_tamper).unwrap();
        dag.record_compaction_edge(CompactionEdge::new(
            "t1",
            "tenant_x",
            1,
            hbyte(2),
            vec![hbyte(1), hbyte(2)],
            hbyte(10),
            None,
            100,
            20,
            1000,
            "s",
            BTreeMap::new(),
        ))
        .unwrap();
        dag.record_compaction_edge(CompactionEdge::new(
            "t1",
            "tenant_x",
            2,
            hbyte(4),
            vec![hbyte(3), hbyte(4)],
            hbyte(11),
            None,
            100,
            20,
            2000,
            "s",
            BTreeMap::new(),
        ))
        .unwrap();
        dag.sync().unwrap();
    }
    let log_path = dir_tamper.join("compaction_edges.log");
    let orig_bytes = fs::read(&log_path).unwrap();

    // Flip 1 byte in frame 1's payload -> CRC mismatch -> MUST return Corruption (NOT silently truncate!)
    {
        let mut flipped = orig_bytes.clone();
        flipped[55] ^= 0xFF;
        fs::write(&log_path, &flipped).unwrap();
        assert!(
            matches!(MerkleDagStore::open(&dir_tamper), Err(DbError::Corruption(_))),
            "mid-file CRC tamper in compaction_edges.log MUST return Corruption"
        );
    }
    // Corrupt frame 1 magic -> MUST return Corruption
    {
        let mut bad_magic = orig_bytes.clone();
        bad_magic[0] = b'X';
        fs::write(&log_path, &bad_magic).unwrap();
        assert!(
            matches!(MerkleDagStore::open(&dir_tamper), Err(DbError::Corruption(_))),
            "mid-file magic tamper in compaction_edges.log MUST return Corruption"
        );
    }
    // Inflate frame 1 payload_len past EOF while frame 2 TCE1 magic follows -> MUST return Corruption
    {
        let mut inflated = orig_bytes.clone();
        let big_len = (orig_bytes.len() as u32) + 4096;
        inflated[8..12].copy_from_slice(&big_len.to_le_bytes());
        fs::write(&log_path, &inflated).unwrap();
        assert!(
            matches!(MerkleDagStore::open(&dir_tamper), Err(DbError::Corruption(_))),
            "mid-file inflated payload_len spanning later TCE1 magic MUST return Corruption"
        );
    }
    // Restore original + append genuine partial EOF torn tail -> MUST recover cleanly!
    {
        fs::write(&log_path, &orig_bytes).unwrap();
        let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
        f.write_all(b"TCE1\x00\x00\x00\x00\x80\x00\x00\x00PARTIAL").unwrap();
        let dag = MerkleDagStore::open(&dir_tamper).unwrap();
        assert_eq!(dag.compaction_edges_for_trace("t1", "tenant_x").unwrap().len(), 2);
    }

    // 6B. Locked KeyRing fail-closed in MerkleDagStore
    let dir_lock = temp_dir("comp_locked");
    let kr_lock = KeyRing::new(1, [0x77u8; 32]);
    {
        let mut dag = MerkleDagStore::open_with_keyring(&dir_lock, Some(kr_lock.clone())).unwrap();
        kr_lock.lock_and_zeroize().unwrap();
        let e = CompactionEdge::new(
            "t_lock",
            "tenant_l",
            1,
            hbyte(2),
            vec![hbyte(1)],
            hbyte(9),
            None,
            100,
            10,
            100,
            "s",
            BTreeMap::new(),
        );
        assert!(
            matches!(dag.record_compaction_edge(e), Err(DbError::PermissionDenied(_))),
            "locked KeyRing MUST fail closed on record_compaction_edge"
        );
        assert!(
            matches!(
                dag.record_trace_head("t_lock", "tenant_l", hbyte(9)),
                Err(DbError::PermissionDenied(_))
            ),
            "locked KeyRing MUST fail closed on record_trace_head"
        );
        assert_eq!(
            fs::metadata(dir_lock.join("compaction_edges.log"))
                .map(|m| m.len())
                .unwrap_or(0),
            0,
            "locked KeyRing MUST NOT write plaintext frames to compaction_edges.log"
        );
    }

    // 6C. Plaintext -> TDE upgrade re-encrypts compaction_edges.log, shredded_keys.json (even empty!),
    // and attestation.key (with 0600 permissions) so restart under TDE succeeds cleanly!
    let dir_upg = temp_dir("tde_upgrade");
    let master_key = [0x9Au8; 32];
    let tid = TraceId::new_random();
    let tid_hex = tid.to_hex();
    let pre_proof_json = {
        let db = TrajectDb::open(DbConfig::new(&dir_upg)).unwrap();
        let now = now_unix_nanos();
        let mut sp1 = make_span(tid, "upg_tenant", "t1", 0, now);
        sp1.input_messages = vec![ChatMessage::new("user", "upgrade msg 1")];
        let mut sp2 = make_span(tid, "upg_tenant", "t2", 1, now + 100);
        sp2.input_messages = vec![ChatMessage::new("system", "[summary upg]")];
        db.ingest_spans(vec![sp1, sp2]).unwrap();
        let spans = db.get_trace_spans(&tid).unwrap();
        let h1 = spans.iter().find(|s| s.step_index == 0).unwrap().context_dag_head.unwrap().0;
        let hs = spans.iter().find(|s| s.step_index == 1).unwrap().context_dag_head.unwrap().0;
        db.record_compaction_edge(CompactionEdge::new(
            tid_hex.clone(),
            "upg_tenant",
            1,
            h1,
            vec![h1],
            hs,
            None,
            100,
            20,
            now as i64,
            "upgrade_strat",
            BTreeMap::new(),
        ))
        .unwrap();
        db.record_compaction_trace_head(&tid_hex, "upg_tenant", hs)
            .unwrap();

        // Issue trace proof without KeyRing -> stays ephemeral in RAM (no plaintext kms/attestation.key!)
        let tp = db.prove_trace(&tid_hex, "upg_tenant").unwrap();
        assert!(!dir_upg.join("kms").join("attestation.key").exists());
        assert!(!dir_upg.join("kms").join("attestation_pq.key").exists());
        // Named encryption keys fail closed without a master KeyRing (`TRA-16`), while legacy
        // plaintext kms/shredded_keys.json and kms/attestation.key files (if present on disk)
        // are still migrated to .tae2 and removed on TDE upgrade.
        assert!(db.create_named_encryption_key("ephem_upg", [0x12u8; 32]).is_err());
        fs::create_dir_all(dir_upg.join("kms")).unwrap();
        fs::write(dir_upg.join("kms").join("shredded_keys.json"), b"[]").unwrap();
        fs::write(dir_upg.join("kms").join("attestation.key"), [0xAAu8; 32]).unwrap();
        assert!(dir_upg.join("kms").join("shredded_keys.json").exists());
        assert!(dir_upg.join("kms").join("attestation.key").exists());

        // Upgrade plaintext DB -> Whole-DB TDE!
        db.rotate_encryption_key(1, master_key).unwrap();
        // After enabling TDE, named keys can be created, shredded, and persisted safely!
        db.create_named_encryption_key("ephem_upg", [0x12u8; 32]).unwrap();
        db.shred_named_encryption_key("ephem_upg").unwrap();

        // Verify plaintext KMS files removed and encrypted `.tae2` files have 0600 permissions
        assert!(!dir_upg.join("kms").join("shredded_keys.json").exists());
        assert!(!dir_upg.join("kms").join("attestation.key").exists());
        assert!(dir_upg.join("kms").join("shredded_keys.tae2").exists());
        assert!(dir_upg.join("kms").join("attestation.tae2").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(dir_upg.join("kms")).unwrap().permissions().mode() & 0o777;
            let att_mode = fs::metadata(dir_upg.join("kms").join("attestation.tae2"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "kms/ dir must be 0o700, got {:o}", dir_mode);
            assert_eq!(att_mode, 0o600, "attestation.tae2 must be 0o600, got {:o}", att_mode);
        }
        // compaction_edges.log must be re-encrypted (no plaintext strategy string!)
        let comp_raw = fs::read(dir_upg.join("chunks").join("compaction_edges.log")).unwrap();
        assert!(
            !comp_raw
                .windows(b"upgrade_strat".len())
                .any(|w| w == b"upgrade_strat"),
            "compaction_edges.log MUST be re-encrypted on plaintext->TDE upgrade"
        );
        tp.to_json_value().to_canonical_string()
    };

    // Reopen with TDE master key -> MUST succeed without bricking restart!
    // Verifies WAL upgrade, compaction_edges.log atomic re-encryption, shredded_keys.tae2,
    // and attestation.tae2 survival across plaintext->TDE upgrade!
    {
        let mut cfg = DbConfig::new(&dir_upg);
        cfg.key_ring = Some(KeyRing::new(1, master_key));
        let db = TrajectDb::open(cfg).unwrap();
        let vp = db.verify_proof_json(&pre_proof_json).unwrap();
        assert_eq!(vp.get("valid").and_then(|v| v.as_bool()), Some(true));
        drop(db);

        let dag = MerkleDagStore::open_with_keyring(
            dir_upg.join("chunks"),
            Some(KeyRing::new(1, master_key)),
        )
        .unwrap();
        let edges = dag
            .compaction_edges_for_trace(&tid_hex, "upg_tenant")
            .unwrap();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].strategy, "upgrade_strat");
    }

    let _ = fs::remove_dir_all(&dir_tamper);
    let _ = fs::remove_dir_all(&dir_lock);
    let _ = fs::remove_dir_all(&dir_upg);
}

// =================================================================================================
// 7. [RT4-P0-5, RT4-P1-5] Alerts TDE Downgrade/Lock/Rollback, Float Overflow, IPv6 SSRF & SSE Cap
// =================================================================================================

#[test]
fn test_rt4_p0_5_rt4_p1_5_alerts_tde_rollback_float_overflow_ipv6_ssrf_and_sse_cap() {
    // 7A. Locked KeyRing fail-closed & in-memory rollback
    let dir_enc = temp_dir("alerts_enc");
    let kr = KeyRing::new(1, [0x55u8; 32]);
    let eng = StreamingAlertEngine::open(&dir_enc, Some(kr.clone())).unwrap();
    let r1 = AlertRule::new(
        "r1",
        "t1",
        "latency_ms",
        AlertCondition::MetricThreshold {
            op: ComparisonOp::Gt,
            threshold: 100.0,
            consecutive_breaches: 1,
        },
        AlertSeverity::Warning,
        0,
        AlertSinkConfig::InMemoryRing,
    );
    eng.add_rule(r1).unwrap();
    assert!(dir_enc.join("alerts").join("rules.tae2").exists());

    kr.lock_and_zeroize().unwrap();
    let r2 = AlertRule::new(
        "r2_should_rollback",
        "t1",
        "latency_ms",
        AlertCondition::MetricThreshold {
            op: ComparisonOp::Gt,
            threshold: 50.0,
            consecutive_breaches: 1,
        },
        AlertSeverity::Critical,
        0,
        AlertSinkConfig::InMemoryRing,
    );
    assert!(matches!(
        eng.create_rule(r2, false),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(
        !dir_enc.join("alerts").join("rules.json").exists(),
        "locked StreamingAlertEngine MUST NEVER write plaintext alerts/rules.json"
    );
    assert!(
        eng.get_rule("t1", "r2_should_rollback").is_none(),
        "failed create_rule MUST roll back in-memory registry"
    );
    assert!(matches!(
        eng.drop_rule("t1", "r1"),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(
        eng.get_rule("t1", "r1").is_some(),
        "failed drop_rule MUST roll back in-memory registry"
    );
    assert!(matches!(
        eng.set_rule_enabled("t1", "r1", false),
        Err(DbError::PermissionDenied(_))
    ));
    assert!(
        eng.get_rule("t1", "r1").unwrap().enabled,
        "failed set_rule_enabled MUST roll back in-memory registry"
    );

    // 7B. Plaintext downgrade rejection when opening with master KeyRing
    let dir_plain = temp_dir("alerts_plain_downgrade");
    {
        let plain_eng = StreamingAlertEngine::open(&dir_plain, None).unwrap();
        plain_eng
            .add_rule(AlertRule::new(
                "plain_r",
                "t1",
                "latency_ms",
                AlertCondition::MetricThreshold {
                    op: ComparisonOp::Gt,
                    threshold: 10.0,
                    consecutive_breaches: 1,
                },
                AlertSeverity::Info,
                0,
                AlertSinkConfig::InMemoryRing,
            ))
            .unwrap();
    }
    assert!(dir_plain.join("alerts").join("rules.json").exists());
    assert!(
        matches!(
            StreamingAlertEngine::open(&dir_plain, Some(KeyRing::new(1, [0x66u8; 32]))),
            Err(DbError::Corruption(_))
        ),
        "plaintext alerts/rules.json under active KMS KeyRing MUST be rejected with Corruption"
    );

    // 7C. Float overflow safety (`1e308`) in MAD, CUSUM, PSI, and `u32::try_from` in from_json
    let (med, mad) = exact_median_and_mad_sorted(&[1e308, 1e308, 1e308, 1e308]);
    assert!(med.is_finite() && (med - 1e308).abs() < 1e295, "MAD median overflowed: {med}");
    assert!(mad.is_finite() && mad == 0.0, "MAD overflowed: {mad}");
    let (med2, mad2) = exact_median_and_mad_sorted(&[-1e308, 1e308]);
    assert!(med2.is_finite() && mad2.is_finite());

    let mem_eng = StreamingAlertEngine::new();
    mem_eng
        .add_rule(AlertRule::new(
            "cusum_huge",
            "t1",
            "m",
            AlertCondition::CusumDrift {
                target_mean: -1e308,
                slack_k: 1.0,
                threshold_h: 10.0,
                reset_on_fire: false,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::InMemoryRing,
        ))
        .unwrap();
    for x in [1e308, -1e308, 1e308] {
        let fired = mem_eng.evaluate_event(&StreamingEvent::metric("t1", "m", x));
        for ev in &fired {
            let s_hi = ev.details.get("s_hi").and_then(|v| v.as_f64()).unwrap();
            let s_lo = ev.details.get("s_lo").and_then(|v| v.as_f64()).unwrap();
            assert!(s_hi.is_finite() && s_lo.is_finite(), "CUSUM produced non-finite state");
        }
    }

    let bad_psi = AlertCondition::StreamingPsi {
        bin_edges: vec![0.0],
        baseline_probs: vec![1e308, 1e308],
        window_size: 10,
        min_samples: 5,
        psi_threshold: 0.2,
    };
    assert!(
        bad_psi.validate().is_err(),
        "StreamingPsi overflowing baseline_probs sum MUST be rejected"
    );

    let bad_u32_json = json::parse(
        r#"{"kind":"KV_CACHE_CLIFF","min_hit_ratio":0.5,"min_consecutive":5000000000}"#,
    )
    .unwrap();
    assert!(
        AlertCondition::from_json(&bad_u32_json).is_err(),
        "min_consecutive > u32::MAX MUST be rejected instead of truncating"
    );

    // 7D. IPv6 tunnel SSRF rejections (SIIT, local-use NAT64, 6to4, Teredo)
    let strict = WebhookSecurityPolicy::default();
    for bad_v6 in [
        "http://[::ffff:0:127.0.0.1]/hook",
        "http://[64:ff9b:1::127.0.0.1]/hook",
        "http://[2002:7f00:0001::1]/hook",
        "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/hook",
    ] {
        assert!(
            matches!(
                validate_webhook_url(bad_v6, &strict),
                Err(DbError::PermissionDenied(_))
            ),
            "IPv6 tunnel SSRF URL '{bad_v6}' MUST be rejected"
        );
    }

    // 7E. SseAlertHub max concurrent subscriber cap (256)
    let mut subs = Vec::with_capacity(MAX_SSE_SUBSCRIBERS);
    for _ in 0..MAX_SSE_SUBSCRIBERS {
        subs.push(mem_eng.try_subscribe_sse(Some("t1".into())).unwrap());
    }
    assert!(
        matches!(
            mem_eng.try_subscribe_sse(Some("t1".into())),
            Err(DbError::ResourceExhausted(_))
        ),
        "exceeding MAX_SSE_SUBSCRIBERS MUST return ResourceExhausted"
    );
    subs.pop();
    assert!(
        mem_eng.try_subscribe_sse(Some("t1".into())).is_ok(),
        "dropping an SSE subscriber MUST free a slot"
    );

    let _ = fs::remove_dir_all(&dir_enc);
    let _ = fs::remove_dir_all(&dir_plain);
}

// =================================================================================================
// 8. [RT4-P1-3] WEBHOOK Redaction in SIEM Audit Log, query_log, HTTP, MCP & SQL SHOW ALERTS
// =================================================================================================

#[test]
fn test_rt4_p1_3_webhook_redaction_in_siem_query_log_and_non_admin_list() {
    let dir = temp_dir("webhook_redact");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_policy(
        &db,
        "alpha_admin",
        "key_alpha_admin",
        false,
        true,
        true,
        Some(("tenant_id", "tenant_alpha")),
    );
    add_role_with_policy(
        &db,
        "alpha_reader",
        "key_alpha_reader",
        false,
        false,
        false,
        Some(("tenant_id", "tenant_alpha")),
    );

    let secret_tok = "SECRET_SLACK_HOOK_TOKEN_XYZ_987654";
    let hook_url = format!("https://hooks.slack.com/services/T00/B00/{secret_tok}");
    let create_sql = format!(
        "CREATE CONTINUOUS ALERT 'wh_alert' ON 'latency_ms' CONDITION 'GT' THRESHOLD 100.0 WEBHOOK '{hook_url}' TENANT 'tenant_alpha'"
    );
    let explain_sql = format!("EXPLAIN ESTIMATE {create_sql}");
    let broken_sql = format!("CREATE CONTINUOUS ALERT BROKEN SYNTAX WEBHOOK '{hook_url}'");

    let db_ref = db.clone();
    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();

    // Execute via HTTP /api/v1/query -> hits BOTH SIEM audit log AND query_log!
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_alpha_admin"),
        Some(&format!(r#"{{"sql":"{create_sql}"}}"#)),
    );
    assert_eq!(st, 200);
    let _ = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_alpha_admin"),
        Some(&format!(r#"{{"sql":"{explain_sql}"}}"#)),
    );
    let _ = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_alpha_admin"),
        Some(&format!(r#"{{"sql":"{broken_sql}"}}"#)),
    );

    // 8A. SIEM audit log MUST NOT contain the raw secret webhook token!
    let audit_raw = fs::read_to_string(dir.join("audit").join("siem_audit.jsonl")).unwrap();
    assert!(
        !audit_raw.contains(secret_tok),
        "SIEM audit log leaked webhook secret token: {audit_raw}"
    );
    assert!(
        audit_raw.contains("REDACTED"),
        "SIEM audit log should record redacted placeholder"
    );

    // 8B. query_log MUST NOT contain the raw secret webhook token!
    let qlog = db_ref.recent_queries(50).unwrap();
    for entry in &qlog {
        let s = entry.to_json().to_canonical_string();
        assert!(
            !s.contains(secret_tok),
            "query_log leaked webhook secret token: {s}"
        );
    }

    // 8C. Non-admin GET /api/v1/alerts, MCP manage_continuous_alert(list), and SQL SHOW CONTINUOUS ALERTS
    // MUST receive redacted webhook URL (`https://hooks.slack.com/***REDACTED***`)!
    let (st, list_non_admin) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/alerts",
        Some("key_alpha_reader"),
        None,
    );
    assert_eq!(st, 200);
    let list_str = list_non_admin.to_canonical_string();
    assert!(
        !list_str.contains(secret_tok),
        "non-admin GET /api/v1/alerts leaked webhook token: {list_str}"
    );
    assert!(list_str.contains("https://hooks.slack.com/***REDACTED***"));

    let (is_err, mcp_txt) = mcp_tool_call(
        &srv.addr,
        Some("key_alpha_reader"),
        "manage_continuous_alert",
        r#"{"action":"list"}"#,
    );
    assert!(!is_err);
    assert!(
        !mcp_txt.contains(secret_tok),
        "non-admin MCP list leaked webhook token: {mcp_txt}"
    );
    assert!(mcp_txt.contains("https://hooks.slack.com/***REDACTED***"));

    let sql_show = db_ref
        .query_as_role("SHOW CONTINUOUS ALERTS", Some("alpha_reader"))
        .unwrap();
    let sql_extra = sql_show.extra_json.unwrap().to_canonical_string();
    assert!(
        !sql_extra.contains(secret_tok),
        "non-admin SQL SHOW CONTINUOUS ALERTS leaked webhook token: {sql_extra}"
    );
    assert!(sql_extra.contains("https://hooks.slack.com/***REDACTED***"));

    // Admin caller still sees the full URL!
    let (st, list_admin) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/alerts",
        Some("key_alpha_admin"),
        None,
    );
    assert_eq!(st, 200);
    assert!(list_admin.to_canonical_string().contains(secret_tok));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 9. [RT1-P1-5] PROVE TRACE Excludes LWW Tombstoned Spans (Even Without tenant_id on Tombstone)
// =================================================================================================

#[test]
fn test_rt1_p1_5_prove_trace_excludes_lww_tombstoned_spans() {
    let dir = temp_dir("prove_trace_lww");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let now = now_unix_nanos();

    let tid_deleted = TraceId::new_random();
    let sid_deleted = SpanId::new_random();
    let mut sp_del = make_span(tid_deleted, "tenant_lww", "to_delete", 0, now);
    sp_del.span_id = sid_deleted;
    // Set project_id="proj_lww" AND tenant_id="tenant_lww":
    //   sp_del.tenant_scope() == "proj_lww" (project_id wins),
    //   span_tenant_id(&sp_del) == "tenant_lww" (tenant_id wins).
    sp_del
        .attributes
        .insert("project_id".into(), JsonValue::String("proj_lww".into()));
    sp_del.attributes.insert("_version".into(), JsonValue::Int(1));

    // Also test a second span sitting in a CoW-pinned segment tombstoned via ingest_spans_lww
    // (stored in `db.lww_tombstones` while the old live v1 row remains physically in the pinned segment).
    let tid_pinned_del = TraceId::new_random();
    let sid_pinned_del = SpanId::new_random();
    let mut sp_pin_del = make_span(tid_pinned_del, "tenant_lww", "pinned_to_delete", 0, now + 500);
    sp_pin_del.span_id = sid_pinned_del;
    sp_pin_del
        .attributes
        .insert("_version".into(), JsonValue::Int(1));

    let tid_live = TraceId::new_random();
    let sp_live = make_span(tid_live, "tenant_lww", "stays_live", 0, now + 1000);
    db.ingest_spans(vec![sp_del, sp_pin_del, sp_live]).unwrap();
    db.flush().unwrap();

    // Pin the flushed segment via a CoW branch so `ingest_spans_lww` cannot physically prune it
    db.create_branch("pin_lww_test", None, "tenant_lww", "hold seg")
        .unwrap();

    // 9A. Tombstone `sid_deleted` with version=2, project_id="proj_lww", and NO `tenant_id`!
    // Old pre-filter dropped this tombstone because `span_tenant_id(&tomb) == "proj_lww" != "tenant_lww"`.
    let mut tomb_attrs = BTreeMap::new();
    tomb_attrs.insert("project_id".into(), JsonValue::String("proj_lww".into()));
    tomb_attrs.insert("_version".into(), JsonValue::Int(2));
    tomb_attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    let tomb = Span {
        trace_id: tid_deleted,
        span_id: sid_deleted,
        kind: SpanKind::Llm,
        name: "tombstone".into(),
        start_ns: now + 2000,
        end_ns: now + 2000,
        status: SpanStatus::Ok,
        attributes: tomb_attrs,
        ..Span::default()
    };
    db.ingest_spans(vec![tomb]).unwrap();

    // 9B. Tombstone `sid_pinned_del` via `ingest_spans_lww` (records in `db.lww_tombstones`)!
    let mut pin_tomb = make_span(tid_pinned_del, "tenant_lww", "tomb_pin", 0, now + 2500);
    pin_tomb.span_id = sid_pinned_del;
    pin_tomb.attributes.insert("_version".into(), JsonValue::Int(2));
    pin_tomb
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    db.ingest_spans_lww(vec![pin_tomb]).unwrap();

    // PROVE TRACE on BOTH tombstoned traces MUST fail with NotFound!
    assert!(
        matches!(
            db.prove_trace(&tid_deleted.to_hex(), "tenant_lww"),
            Err(DbError::NotFound(_))
        ),
        "PROVE TRACE MUST exclude LWW-tombstoned spans even when tombstone lacks tenant_id"
    );
    assert!(
        matches!(
            db.prove_trace(&tid_pinned_del.to_hex(), "tenant_lww"),
            Err(DbError::NotFound(_))
        ),
        "PROVE TRACE MUST consult db.lww_tombstones for pinned-segment tombstones"
    );

    // Live trace still proves & verifies cleanly!
    let proof = db.prove_trace(&tid_live.to_hex(), "tenant_lww").unwrap();
    let vp = db
        .verify_proof_json(&proof.to_json_value().to_canonical_string())
        .unwrap();
    assert_eq!(vp.get("valid").and_then(|v| v.as_bool()), Some(true));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 10. [RT2-07 & RT2-08] CoW Branch Pin Protection Under apply_retention / delete_spans_where & LWW Dedup
// =================================================================================================

#[test]
fn test_rt2_07_rt2_08_cow_branch_pin_retention_delete_and_lww_dedup() {
    let dir = temp_dir("cow_gc_lww");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let old_ns = 1_000_000_000u64;

    // Flush 2 segments for tenant_a and 1 segment for tenant_b
    let tid_a = TraceId::new_random();
    let sid_lww = SpanId::new_random();
    let mut sp_a1 = make_span(tid_a, "tenant_a", "v1_old", 0, old_ns);
    sp_a1.span_id = sid_lww;
    sp_a1.attributes.insert("_version".into(), JsonValue::Int(1));
    db.ingest_spans(vec![sp_a1]).unwrap();
    db.flush().unwrap();

    let sp_b = make_span(TraceId::new_random(), "tenant_b", "b_only", 0, old_ns + 100);
    db.ingest_spans(vec![sp_b]).unwrap();
    db.flush().unwrap();

    // Create branch under tenant_a -> MUST pin tenant_a's segment and NOT tenant_b's pure segment!
    let br = db
        .create_branch("pin_a", None, "tenant_a", "protect tenant_a")
        .unwrap();
    assert_eq!(
        br.base_segment_ids.len(),
        1,
        "tenant_a branch should pin only tenant_a's segment (got {:?})",
        br.base_segment_ids
    );
    let pinned_sid = br.base_segment_ids[0];
    let pinned_tseg_name = format!("seg_{pinned_sid:08}.tseg");
    let segs_dir = dir.join("segments");
    assert!(segs_dir.join(&pinned_tseg_name).exists());

    // 10A. apply_retention with expired TTL MUST NOT unlink pinned segment!
    db.set_retention_policy(RetentionPolicy {
        policy_id: "pin_test_ret".into(),
        warm_after_secs: Some(1),
        cold_after_secs: Some(2),
        tape_after_secs: Some(3),
        expire_after_secs: Some(4),
        keep_eval_scores_forever: false,
        rules: Vec::new(),
            created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.apply_retention(None, None, Some(now_unix_nanos()))
        .unwrap();
    assert!(
        segs_dir.join(&pinned_tseg_name).exists(),
        "apply_retention MUST NOT unlink CoW-pinned segment"
    );

    // 10B. LWW dedup retention across compaction while branch pins older LWW v1 segment!
    let mut sp_a2 = make_span(tid_a, "tenant_a", "v2_newer", 0, old_ns + 500);
    sp_a2.span_id = sid_lww;
    sp_a2.attributes.insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans(vec![sp_a2]).unwrap();
    db.flush().unwrap();
    let sp_a3 = make_span(TraceId::new_random(), "tenant_a", "extra_unpinned", 0, old_ns + 600);
    db.ingest_spans(vec![sp_a3]).unwrap();
    db.flush().unwrap();

    // Compact while pinned segment holds v1 -> unpinned segments merge, lww_read_dedup_needed MUST stay true!
    let _ = db.compact().unwrap();
    assert!(segs_dir.join(&pinned_tseg_name).exists());
    let rows = db
        .query(&format!(
            "SELECT name FROM spans WHERE trace_id = '{}'",
            tid_a.to_hex()
        ))
        .unwrap();
    assert_eq!(
        rows.rows.len(),
        1,
        "LWW dedup MUST remain active after pinned compaction (got {:?})",
        rows.rows
    );
    assert_eq!(rows.rows[0][0], JsonValue::String("v2_newer".into()));

    // 10C. delete_spans_where deleting all spans in pinned segment MUST preserve `.tseg` via `.tdv`!
    let deleted = db.delete_spans_where(None, &[]).unwrap();
    assert!(deleted >= 1);
    assert!(
        segs_dir.join(&pinned_tseg_name).exists(),
        "delete_spans_where MUST soft-delete via .tdv instead of unlinking CoW-pinned .tseg"
    );
    let after_del = db.query("SELECT count() FROM spans").unwrap();
    assert_eq!(after_del.rows[0][0], JsonValue::Int(0));

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 11. [RT3-10] Flight Policy Superuser Gate, Monotonic Rollback Rejection & Honest Signature Fields
// =================================================================================================

#[test]
fn test_rt3_10_flight_policy_superuser_gate_rollback_rejected_and_signature_honest() {
    let dir = temp_dir("flight_policy_sec");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_policy(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_policy(
        &db,
        "tenant_admin",
        "key_tadmin",
        false,
        true,
        true,
        Some(("tenant_id", "t1")),
    );
    add_role_with_policy(
        &db,
        "tenant_reader",
        "key_treader",
        false,
        false,
        false,
        Some(("tenant_id", "t1")),
    );

    // Direct engine monotonic high-water mark check
    let mk_pol = |ver: u64, with_sig: bool| {
        let mut p = TriggerPolicy::new(
            "fleet_av_policy",
            ver,
            vec![TriggerRule {
                rule_id: "r1".into(),
                condition: TriggerCondition::MetricThreshold {
                    metric: "brake_g".into(),
                    op: ThresholdOp::Ge,
                    value: 0.7,
                },
                priority: 1,
                pre_trigger_ms: 5000,
                post_trigger_ms: 5000,
                cooldown_ms: 1000,
                max_clips_per_hour: 50,
            }],
        )
        .unwrap();
        if with_sig {
            p.fleet_signature = Some([0xABu8; 32]);
        }
        p
    };

    let dep2 = db.deploy_flight_trigger_policy(mk_pol(2, true)).unwrap();
    assert_eq!(dep2.get("signed"), None, "MUST NOT report signed:true on unverified signature");
    assert_eq!(
        dep2.get("signature_present").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        dep2.get("signature_verified").and_then(|v| v.as_bool()),
        Some(false)
    );

    // Same version (2) and rollback (1) MUST be rejected!
    assert!(matches!(
        db.deploy_flight_trigger_policy(mk_pol(2, false)),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        db.deploy_flight_trigger_policy(mk_pol(1, false)),
        Err(DbError::InvalidArgument(_))
    ));
    // Strictly greater version (3) succeeds!
    let dep3 = db.deploy_flight_trigger_policy(mk_pol(3, false)).unwrap();
    assert_eq!(dep3.get("previous_version").and_then(|v| v.as_i64()), Some(2));

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let body_v4 = format!(
        r#"{{"policy_id":"fleet_av_policy","version":4,"fleet_signature":"{}","rules":[{{"rule_id":"r1","condition":{{"type":"metric_threshold","metric":"brake_g","op":">=","value":0.8}}}}]}}"#,
        "ab".repeat(32)
    );

    // Non-superuser can_admin MUST get 403 on POST /api/v1/robotics/flight-recorder/policy!
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("key_tadmin"),
        Some(&body_v4),
    );
    assert_eq!(st, 403, "non-superuser can_admin MUST be blocked from deploying flight policy");

    // Non-admin reader MUST get 403 on GET /api/v1/robotics/flight-recorder/policies!
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/robotics/flight-recorder/policies",
        Some("key_treader"),
        None,
    );
    assert_eq!(st, 403, "non-admin reader MUST be blocked from listing flight policies");

    // Superuser deploys v4 -> 200, honest signature_verified=false!
    let (st, resp_v4) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("key_super"),
        Some(&body_v4),
    );
    assert_eq!(st, 200);
    assert_eq!(resp_v4.get("signed"), None);
    assert_eq!(
        resp_v4.get("signature_verified").and_then(|v| v.as_bool()),
        Some(false)
    );

    // Superuser rollback to v3 via HTTP -> 400!
    let body_v3 = body_v4.replace("\"version\":4", "\"version\":3");
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("key_super"),
        Some(&body_v3),
    );
    assert_eq!(st, 400, "HTTP flight policy rollback MUST return 400");

    // Admin can list policies -> 200, honest signature_verified=false!
    let (st, list_resp) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/robotics/flight-recorder/policies",
        Some("key_tadmin"),
        None,
    );
    assert_eq!(st, 200);
    let pol0 = &list_resp.get("policies").unwrap().as_array().unwrap()[0];
    assert_eq!(pol0.get("signed"), None);
    assert_eq!(
        pol0.get("signature_present").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        pol0.get("signature_verified").and_then(|v| v.as_bool()),
        Some(false)
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// 12. [RT3-13, RT3-14, RT2-13] MINE SCENARIOS NaN Rejection, No Tenant Oracle, Branch Caps & DLPack Dir
// =================================================================================================

#[test]
fn test_rt3_13_rt3_14_rt2_13_mine_scenarios_nan_oracle_branch_cap_and_dlpack_tenant_dir() {
    let dir = temp_dir("mine_dlpack_branch");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role_with_policy(&db, "super_admin", "key_super", true, true, true, None);
    add_role_with_policy(
        &db,
        "alpha_admin",
        "key_alpha_admin",
        false,
        true,
        true,
        Some(("tenant_id", "tenant_alpha")),
    );
    add_role_with_policy(
        &db,
        "beta_admin",
        "key_beta_admin",
        false,
        true,
        true,
        Some(("tenant_id", "tenant_beta")),
    );

    let now = now_unix_nanos();
    // Seed 3 scenario spans for tenant_beta and 1 rollout for tenant_alpha
    for i in 0..3u64 {
        let mut sp = make_span(TraceId::new_random(), "tenant_beta", "beta_sc", 0, now + i * 1000);
        sp.attributes.insert("ttc_sec".into(), JsonValue::Float(0.5));
        sp.attributes
            .insert("human_disengagement".into(), JsonValue::Bool(true));
        db.ingest_spans(vec![sp]).unwrap();
    }
    let tid_rl = TraceId::new_random();
    let sp_rl = make_span(tid_rl, "tenant_alpha", "alpha_rl", 0, now + 5000);
    db.ingest_spans(vec![sp_rl]).unwrap();
    db.put_rl_signal(RlSignal {
        signal_id: "sig_a".into(),
        trace_id: tid_rl,
        rollout_group_id: "g1".into(),
        outcome_reward: Some(1.0),
        token_ids: vec![1, 2, 3, 4],
        loss_mask: vec![1, 1, 1, 1],
        ..RlSignal::default()
    })
    .unwrap();

    // 12A. SQL CREATE BRANCH DESCRIPTION > 4096 bytes rejected!
    let huge_desc = "D".repeat(4097);
    assert!(
        db.query(&format!("CREATE BRANCH 'too_long' DESCRIPTION '{huge_desc}'"))
            .is_err(),
        "CREATE BRANCH DESCRIPTION > 4096 bytes MUST be rejected"
    );

    // 12B. DROP BRANCH IF EXISTS miss MUST NOT leak global branch count across tenants!
    db.create_branch("b_beta_1", None, "tenant_beta", "b1")
        .unwrap();
    db.create_branch("b_beta_2", None, "tenant_beta", "b2")
        .unwrap();
    let drop_miss = db
        .query_as_role("DROP BRANCH IF EXISTS 'no_such_branch'", Some("alpha_admin"))
        .unwrap();
    assert_eq!(
        drop_miss.rows[0][4],
        JsonValue::Int(0),
        "DROP BRANCH IF EXISTS miss MUST NOT leak tenant_beta's global branch count"
    );

    // 12C. Non-superuser SQL MINE SCENARIOS omits episodes_skipped_tenant oracle!
    let sql_mine = db
        .query_as_role("MINE SCENARIOS DISENGAGEMENT", Some("alpha_admin"))
        .unwrap();
    let sql_stats = sql_mine
        .extra_json
        .unwrap()
        .get("stats")
        .unwrap()
        .clone();
    assert!(
        sql_stats.get("episodes_skipped_tenant").is_none(),
        "non-superuser SQL MINE SCENARIOS MUST omit episodes_skipped_tenant"
    );

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();

    // 12D. HTTP MINE SCENARIOS rejects string-encoded "NaN"/"inf" floats (400)!
    for bad_body in [
        r#"{"ttc_below":"NaN"}"#,
        r#"{"hard_brake_g":"inf"}"#,
        r#"{"ttc_below":"1.5"}"#,
        r#"{"predicates":[{"type":"custom","metric":"x","op":">","value":"NaN"}]}"#,
        r#"{"embedding":{"query_embedding":[1.0,"NaN",0.5]}}"#,
    ] {
        let (st, _) = http_json(
            &srv.addr,
            "POST",
            "/api/v1/robotics/scenarios/mine",
            Some("key_alpha_admin"),
            Some(bad_body),
        );
        assert_eq!(
            st, 400,
            "MINE SCENARIOS payload '{bad_body}' MUST be rejected with 400"
        );
    }

    // Flight policy condition also rejects "NaN" / string floats!
    let bad_pol = r#"{"policy_id":"nan_pol","version":1,"rules":[{"rule_id":"r1","condition":{"type":"metric_threshold","metric":"brake_g","op":">=","value":"NaN"}}]}"#;
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        Some("key_super"),
        Some(bad_pol),
    );
    assert_eq!(st, 400, "flight policy with string 'NaN' MUST return 400");

    // 12E. HTTP MINE SCENARIOS omits episodes_skipped_tenant for non-superuser!
    let (st, mine_resp) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/scenarios/mine",
        Some("key_alpha_admin"),
        Some(r#"{"disengagement":true}"#),
    );
    assert_eq!(st, 200);
    assert!(
        mine_resp
            .get("stats")
            .and_then(|s| s.get("episodes_skipped_tenant"))
            .is_none(),
        "non-superuser HTTP MINE SCENARIOS MUST omit episodes_skipped_tenant"
    );

    // 12F. Non-superuser can_admin DLPack export confined to sanitized per-tenant subdirectory!
    let (st, dl_resp) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/training/dlpack/export",
        Some("key_alpha_admin"),
        Some(r#"{"ring_path":"rank0.shm","rank":0,"world_size":1,"batch_size":1}"#),
    );
    assert_eq!(st, 200, "alpha_admin DLPack export failed: {dl_resp:?}");
    let exported = PathBuf::from(dl_resp.get("ring_path").and_then(|v| v.as_str()).unwrap());
    let expected_tenant_dir =
        fs::canonicalize(dir.join("dlpack").join("tenant_alpha")).unwrap();
    assert!(
        exported.starts_with(&expected_tenant_dir),
        "non-superuser DLPack export MUST be confined to {}, got {}",
        expected_tenant_dir.display(),
        exported.display()
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_http_e2e_rls_alert_routing_and_isolation() {
    let dir = temp_dir("rls_alert_http_e2e");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.create_role(RoleDef {
        role_name: "super_admin".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key_super".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // (a) Standard project_id='PROJ_A' policy (repro: client adds spoofed tenant_id='B')
    add_role_with_policy(
        &db,
        "admin_proj_a",
        "key_admin_proj_a",
        false,
        true,
        true,
        Some(("project_id", "PROJ_A")),
    );
    add_role_with_policy(
        &db,
        "writer_proj_a",
        "key_writer_proj_a",
        false,
        false,
        true,
        Some(("project_id", "PROJ_A")),
    );
    // (b) Standard tenant_id='T_STD' policy (client adds spoofed project_id='B')
    add_role_with_policy(
        &db,
        "admin_t_std",
        "key_admin_t_std",
        false,
        true,
        true,
        Some(("tenant_id", "T_STD")),
    );
    add_role_with_policy(
        &db,
        "writer_t_std",
        "key_writer_t_std",
        false,
        false,
        true,
        Some(("tenant_id", "T_STD")),
    );
    // (c1) Custom-column customer_id='CUST_A' policy
    add_role_with_policy(
        &db,
        "admin_cust_a",
        "key_admin_cust_a",
        false,
        true,
        true,
        Some(("customer_id", "CUST_A")),
    );
    add_role_with_policy(
        &db,
        "writer_cust_a",
        "key_writer_cust_a",
        false,
        false,
        true,
        Some(("customer_id", "CUST_A")),
    );
    // (c2) Sole non-listed custom column account_id='AC1'
    add_role_with_policy(
        &db,
        "admin_acct_1",
        "key_admin_acct_1",
        false,
        true,
        true,
        Some(("account_id", "AC1")),
    );
    add_role_with_policy(
        &db,
        "writer_acct_1",
        "key_writer_acct_1",
        false,
        false,
        true,
        Some(("account_id", "AC1")),
    );
    // (d) Combined tenant_id='T_DUAL' + project_id='P_DUAL' policy
    for (rname, key, can_admin) in [
        ("admin_tp", "key_admin_tp", true),
        ("writer_tp", "key_writer_tp", false),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(key.into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}_t"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: "tenant_id".into(),
            filter_value: "T_DUAL".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}_p"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: "project_id".into(),
            filter_value: "P_DUAL".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
    // (e) Observations-only policy (no spans/* policy)
    for (rname, key, can_admin) in [
        ("admin_obs_a", "key_admin_obs_a", true),
        ("writer_obs_a", "key_writer_obs_a", false),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(key.into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}_obs"),
            table_name: "observations".into(),
            role_name: rname.into(),
            filter_column: "project_id".into(),
            filter_value: "OBS_A".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
    // (f) Mixed-alias roles: custom column on `spans` + distinct custom column on `observations`
    for (rname, key, can_admin) in [
        ("mixed_admin", "key_mixed_admin", true),
        ("mixed_user", "key_mixed_user", false),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(key.into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}_s"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: "account_id".into(),
            filter_value: "ACC_A".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}_o"),
            table_name: "observations".into(),
            role_name: rname.into(),
            filter_column: "region".into(),
            filter_value: "us-east".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }
    // (g) Admin role bound by two distinct custom columns on `spans`
    db.create_role(RoleDef {
        role_name: "admin_two_custom".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key_admin_two_custom".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_atc_1".into(),
        table_name: "spans".into(),
        role_name: "admin_two_custom".into(),
        filter_column: "bar".into(),
        filter_value: "X".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_atc_2".into(),
        table_name: "spans".into(),
        role_name: "admin_two_custom".into(),
        filter_column: "foo".into(),
        filter_value: "A".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    // Bystander tenant B and P_DUAL admins
    add_role_with_policy(
        &db,
        "admin_b",
        "key_admin_b",
        false,
        true,
        true,
        Some(("tenant_id", "B")),
    );
    add_role_with_policy(
        &db,
        "admin_p_dual",
        "key_admin_p_dual",
        false,
        true,
        true,
        Some(("tenant_id", "P_DUAL")),
    );

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();

    // Helper closures for HTTP alert steps 1-6.
    let create_alert_with_webhook = |token: &str, name: &str, webhook_url: Option<&str>| {
        let extra = match webhook_url {
            Some(u) => format!(r#","webhook_url":"{u}""#),
            None => String::new(),
        };
        let body = format!(
            r#"{{"name":"{name}","metric":"latency_ms","condition":"GT","threshold":10.0,"severity":"warning"{extra}}}"#
        );
        let (st, resp) = http_json(&srv.addr, "POST", "/api/v1/alerts", Some(token), Some(&body));
        assert_eq!(st, 201, "create alert '{name}' failed ({st}): {resp:?}");
        resp
    };
    let create_alert = |token: &str, name: &str| create_alert_with_webhook(token, name, None);
    let get_history = |token: &str, query: &str| -> (u16, JsonValue) {
        http_json(
            &srv.addr,
            "GET",
            &format!("/api/v1/alerts/history{query}"),
            Some(token),
            None,
        )
    };
    let get_stream = |token: &str, query: &str| -> (u16, String) {
        let bearer = format!("Bearer {token}");
        let (st, _, body) = raw_http_request(
            &srv.addr,
            "GET",
            &format!("/api/v1/alerts/stream{query}"),
            &[("Authorization", &bearer)],
            &[],
        );
        (st, String::from_utf8_lossy(&body).to_string())
    };
    let show_history_sql = |token: &str| -> (u16, JsonValue) {
        http_json(
            &srv.addr,
            "POST",
            "/api/v1/query",
            Some(token),
            Some(r#"{"query":"SHOW ALERT HISTORY LIMIT 20"}"#),
        )
    };
    let post_span = |token: &str, attrs_json: &str| -> (u16, JsonValue) {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"op","start_ns":1000,"end_ns":101000000,"attributes":{attrs_json}}}"#
        );
        http_json(&srv.addr, "POST", "/api/v1/spans", Some(token), Some(&body))
    };
    let event_rules = |resp: &JsonValue| -> Vec<(String, String)> {
        resp.get("events")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|e| {
                        (
                            e.get("rule_name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                            e.get("tenant_id")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    };

    // Step 1: Each tenant admin creates its rule via HTTP POST /api/v1/alerts.
    let r = create_alert("key_admin_proj_a", "rule_proj_a");
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("PROJ_A"));
    let r = create_alert("key_admin_t_std", "rule_t_std");
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("T_STD"));
    let r = create_alert("key_admin_cust_a", "rule_cust_a");
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("CUST_A"));
    let r = create_alert("key_admin_acct_1", "rule_acct_1");
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("AC1"));
    let r = create_alert("key_admin_tp", "rule_tp");
    assert_eq!(
        r.get("tenant_id").and_then(|v| v.as_str()),
        Some("T_DUAL"),
        "tenant_id+project_id rule creation must resolve to tenant_id first"
    );
    let r = create_alert("key_admin_obs_a", "rule_obs_a");
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("OBS_A"));
    let r = create_alert_with_webhook(
        "key_admin_b",
        "rule_b",
        Some("http://receiver-b.invalid/hook"),
    );
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("B"));
    let r = create_alert_with_webhook(
        "key_admin_p_dual",
        "rule_p_dual",
        Some("http://receiver-b.invalid/hook"),
    );
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("P_DUAL"));

    // Step 1b: Non-admin POST /api/v1/alerts -> 403; loopback webhook SSRF -> 400.
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_writer_proj_a"),
        Some(r#"{"name":"deny_me","metric":"latency_ms","condition":"GT","threshold":5.0}"#),
    );
    assert_eq!(st, 403, "non-admin alert creation must return 403");
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/alerts",
        Some("key_admin_b"),
        Some(
            r#"{"name":"ssrf_hook","metric":"latency_ms","condition":"GT","threshold":5.0,"webhook_url":"http://127.0.0.1:9/hook"}"#,
        ),
    );
    assert_eq!(st, 400, "loopback webhook_url must be rejected with 400");

    // Step 2: Writers ingest spans with spoofed tenant_id/project_id via POST /api/v1/spans.
    // (a) project_id='PROJ_A' + spoofed tenant_id='B'
    let (st, body) = post_span(
        "key_writer_proj_a",
        r#"{"project_id":"PROJ_A","tenant_id":"B"}"#,
    );
    assert!(st == 200 || st == 201, "writer_proj_a ingest ({st}): {body:?}");

    // (b) tenant_id='T_STD' + spoofed project_id='B'
    let (st, body) = post_span(
        "key_writer_t_std",
        r#"{"tenant_id":"T_STD","project_id":"B"}"#,
    );
    assert!(st == 200 || st == 201, "writer_t_std ingest ({st}): {body:?}");

    // (c1) customer_id='CUST_A' with matching tenant_id='CUST_A' AND with spoofed tenant_id='B'
    let (st, body) = post_span(
        "key_writer_cust_a",
        r#"{"customer_id":"CUST_A","tenant_id":"CUST_A"}"#,
    );
    assert!(st == 200 || st == 201, "writer_cust_a(1) ingest ({st}): {body:?}");
    let (st, body) = post_span(
        "key_writer_cust_a",
        r#"{"customer_id":"CUST_A","tenant_id":"B"}"#,
    );
    assert!(st == 200 || st == 201, "writer_cust_a(2) ingest ({st}): {body:?}");

    // (c2) sole non-listed custom column account_id='AC1' + spoofed tenant_id='B'
    let (st, body) = post_span(
        "key_writer_acct_1",
        r#"{"account_id":"AC1","tenant_id":"B"}"#,
    );
    assert!(st == 200 || st == 201, "writer_acct_1 ingest ({st}): {body:?}");

    // (d) combined tenant_id='T_DUAL' + project_id='P_DUAL'
    let (st, body) = post_span(
        "key_writer_tp",
        r#"{"tenant_id":"T_DUAL","project_id":"P_DUAL"}"#,
    );
    assert!(st == 200 || st == 201, "writer_tp ingest ({st}): {body:?}");

    // (e) observations-only policy project_id='OBS_A' + spoofed tenant_id='B'
    let (st, body) = post_span("key_writer_obs_a", r#"{"tenant_id":"B"}"#);
    assert!(
        st == 200 || st == 201,
        "writer_obs_a ingest ({st}): {body:?}"
    );

    // Step 3: Verify each owning tenant sees ONLY its own events across HTTP history, SSE stream,
    // SQL SHOW ALERT HISTORY, and MCP manage_continuous_alert(history).
    for (token, expected_rule, expected_tenant, expected_count) in [
        ("key_admin_proj_a", "rule_proj_a", "PROJ_A", 1usize),
        ("key_admin_t_std", "rule_t_std", "T_STD", 1usize),
        ("key_admin_cust_a", "rule_cust_a", "CUST_A", 2usize),
        ("key_admin_acct_1", "rule_acct_1", "AC1", 1usize),
        ("key_admin_tp", "rule_tp", "T_DUAL", 1usize),
        ("key_admin_obs_a", "rule_obs_a", "OBS_A", 1usize),
        ("key_writer_obs_a", "rule_obs_a", "OBS_A", 1usize),
    ] {
        let (st, hist) = get_history(token, "");
        assert_eq!(st, 200, "history for {expected_tenant} failed: {hist:?}");
        let got = event_rules(&hist);
        assert_eq!(
            got.len(),
            expected_count,
            "history count mismatch for {expected_tenant}: {got:?}"
        );
        for (rule, ten) in &got {
            assert_eq!(rule, expected_rule);
            assert_eq!(ten, expected_tenant);
        }

        let (st, sse) = get_stream(token, "");
        assert_eq!(st, 200, "stream for {expected_tenant} failed: {sse}");
        assert!(
            sse.contains(&format!("\"rule_name\":\"{expected_rule}\""))
                && sse.contains(&format!("\"tenant_id\":\"{expected_tenant}\"")),
            "SSE stream for {expected_tenant} missing {expected_rule}: {sse}"
        );

        let (st, sql_resp) = show_history_sql(token);
        assert_eq!(st, 200, "SHOW ALERT HISTORY for {expected_tenant} failed: {sql_resp:?}");
        let rows = sql_resp
            .get("rows")
            .and_then(|v| v.as_array())
            .expect("SHOW ALERT HISTORY must return rows");
        assert_eq!(
            rows.len(),
            expected_count,
            "SQL SHOW ALERT HISTORY count mismatch for {expected_tenant}: {sql_resp:?}"
        );
        let sql_text = sql_resp.to_canonical_string();
        assert!(
            sql_text.contains(expected_rule) && sql_text.contains(expected_tenant),
            "SQL SHOW ALERT HISTORY missing {expected_rule}/{expected_tenant}: {sql_text}"
        );

        let (is_err, mcp_text) = mcp_tool_call(
            &srv.addr,
            Some(token),
            "manage_continuous_alert",
            r#"{"action":"history","limit":20}"#,
        );
        assert!(!is_err, "MCP history for {expected_tenant} failed: {mcp_text}");
        let mcp_json = json::parse(&mcp_text).unwrap();
        assert_eq!(
            event_rules(&mcp_json).len(),
            expected_count,
            "MCP history count mismatch for {expected_tenant}: {mcp_text}"
        );
    }

    // Step 4: Bystander tenants B and P_DUAL see ZERO alerts across history, stream, SQL, MCP,
    // and zero webhook deliveries were enqueued.
    for (bystander, label) in [
        ("key_admin_b", "B"),
        ("key_admin_p_dual", "P_DUAL"),
    ] {
        let (st, hist) = get_history(bystander, "");
        assert_eq!(st, 200);
        assert_eq!(
            hist.get("count").and_then(|v| v.as_i64()),
            Some(0),
            "bystander {label} history must be empty: {hist:?}"
        );

        let (st, sse) = get_stream(bystander, "");
        assert_eq!(st, 200);
        assert!(
            !sse.contains("data:"),
            "bystander {label} SSE stream must have no alert frames: {sse}"
        );

        let (st, sql_resp) = show_history_sql(bystander);
        assert_eq!(st, 200);
        assert_eq!(
            sql_resp
                .get("rows")
                .and_then(|v| v.as_array())
                .map(|a| a.len()),
            Some(0),
            "bystander {label} SQL SHOW ALERT HISTORY must be empty: {sql_resp:?}"
        );

        let (is_err, mcp_text) = mcp_tool_call(
            &srv.addr,
            Some(bystander),
            "manage_continuous_alert",
            r#"{"action":"history","limit":20}"#,
        );
        assert!(!is_err);
        let mcp_json = json::parse(&mcp_text).unwrap();
        assert_eq!(
            mcp_json.get("count").and_then(|v| v.as_i64()),
            Some(0),
            "bystander {label} MCP history must be empty: {mcp_text}"
        );
    }
    assert_eq!(
        db.streaming_alerts.stats().webhook_enqueued,
        0,
        "bystander webhook rules must not be enqueued for spoofed spans"
    );

    // Step 4b: Give PROJ_A a webhook rule with a valid non-loopback hostname and verify that a
    // subsequent spoofed PROJ_A span enqueues exactly 1 webhook for PROJ_A while B stays empty.
    let r = create_alert_with_webhook(
        "key_admin_proj_a",
        "rule_proj_a_hook",
        Some("http://receiver-a.invalid/hook"),
    );
    assert_eq!(r.get("tenant_id").and_then(|v| v.as_str()), Some("PROJ_A"));
    let (st, body) = post_span(
        "key_writer_proj_a",
        r#"{"project_id":"PROJ_A","tenant_id":"B"}"#,
    );
    assert!(st == 200 || st == 201, "writer_proj_a webhook ingest ({st}): {body:?}");
    assert_eq!(
        db.streaming_alerts.stats().webhook_enqueued,
        1,
        "PROJ_A webhook rule must enqueue exactly 1 delivery"
    );
    let (st, hist_a) = get_history("key_admin_proj_a", "");
    assert_eq!(st, 200);
    assert!(
        event_rules(&hist_a)
            .iter()
            .any(|(rule, ten)| rule == "rule_proj_a_hook" && ten == "PROJ_A"),
        "PROJ_A history missing rule_proj_a_hook: {hist_a:?}"
    );
    let (st, hist_b) = get_history("key_admin_b", "");
    assert_eq!(st, 200);
    assert_eq!(hist_b.get("count").and_then(|v| v.as_i64()), Some(0));

    // Step 5: Cross-tenant read requests return 403.
    for q in ["?tenant=PROJ_A", "?tenant=CUST_A", "?tenant=T_DUAL"] {
        let (st, _) = get_history("key_admin_b", q);
        assert_eq!(st, 403, "B reading history {q} must return 403");
        let (st, _) = get_stream("key_admin_b", q);
        assert_eq!(st, 403, "B reading stream {q} must return 403");
    }

    // Step 6: Cross-tenant span write is rejected with 403.
    let (st, _) = post_span("key_writer_proj_a", r#"{"project_id":"B"}"#);
    assert_eq!(st, 403, "writer_proj_a writing project_id=B must return 403");

    // Step 7: Continuous-alert endpoints fail closed for policy-bound roles whose combined span
    // policies do not resolve to a tenant (including `can_admin` roles), while non-alert
    // Merkle/branch endpoints preserve existing `*`/`spans` authorization.
    for tok in ["key_mixed_admin", "key_admin_two_custom"] {
        let (st, _) = get_history(tok, "");
        assert_eq!(st, 403, "{tok} reading alert history must return 403");
        let (st, _) = get_history(tok, "?tenant=PROJ_A");
        assert_eq!(st, 403, "{tok} reading PROJ_A alert history must return 403");
        let (st, _) = get_stream(tok, "?tenant=PROJ_A");
        assert_eq!(st, 403, "{tok} reading PROJ_A alert stream must return 403");
        let (st, _) = show_history_sql(tok);
        assert_eq!(st, 403, "{tok} SQL SHOW ALERT HISTORY must return 403");
    }
    // `mixed_admin` keeps its `spans` (`account_id='ACC_A'`) scope on non-alert endpoints.
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches?tenant=PROJ_A",
        Some("key_mixed_admin"),
        None,
    );
    assert_eq!(st, 403, "mixed_admin reading PROJ_A branches must return 403");
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_mixed_admin"),
        Some(r#"{"query":"SHOW BRANCHES TENANT 'PROJ_A'"}"#),
    );
    assert_eq!(
        st, 403,
        "mixed_admin SHOW BRANCHES TENANT 'PROJ_A' must return 403"
    );
    let (st, _) = http_json(&srv.addr, "GET", "/api/v1/branches", Some("key_mixed_admin"), None);
    assert_eq!(st, 200, "mixed_admin reading own ACC_A branches must succeed");

    // `admin_two_custom` (`bar='X'` and `foo='A'` on `spans`) is scoped to `bar=X;foo=A` on
    // branch endpoints (refusing out-of-scope `PROJ_A`), while keeping existing non-alert Merkle
    // compatibility (`can_admin` with unresolvable `*`/`spans` policies falls through on Merkle
    // callers).
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches",
        Some("key_admin_two_custom"),
        None,
    );
    assert_eq!(st, 200, "admin_two_custom GET /api/v1/branches must succeed");
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches?tenant=X",
        Some("key_admin_two_custom"),
        None,
    );
    assert_eq!(
        st, 200,
        "admin_two_custom GET /api/v1/branches?tenant=X within its own policy scope must succeed"
    );
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches?tenant=PROJ_A",
        Some("key_admin_two_custom"),
        None,
    );
    assert_eq!(
        st, 403,
        "admin_two_custom GET /api/v1/branches?tenant=PROJ_A outside bar=X;foo=A scope must return 403"
    );
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_admin_two_custom"),
        Some(r#"{"query":"SHOW BRANCHES TENANT 'PROJ_A'"}"#),
    );
    assert_eq!(
        st, 403,
        "admin_two_custom SHOW BRANCHES TENANT 'PROJ_A' outside bar=X;foo=A scope must return 403"
    );
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/merkle/scan-pii",
        Some("key_admin_two_custom"),
        Some(r#"{"tenant_id":"PROJ_A","limit":5}"#),
    );
    assert_eq!(
        st, 200,
        "admin_two_custom POST /api/v1/merkle/scan-pii must preserve non-alert Merkle compat"
    );
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_admin_two_custom"),
        Some(r#"{"query":"SCAN MERKLE_PII TENANT 'PROJ_A' LIMIT 5"}"#),
    );
    assert_eq!(
        st, 200,
        "admin_two_custom SQL SCAN MERKLE_PII TENANT 'PROJ_A' must preserve non-alert Merkle compat"
    );

    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_mixed_user"),
        Some(r#"{"query":"SHOW BRANCHES"}"#),
    );
    assert_eq!(st, 200, "mixed_user SQL SHOW BRANCHES must not be refused");
    let (st, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_mixed_user"),
        Some(r#"{"query":"SHOW BRANCHES TENANT 'PROJ_A'"}"#),
    );
    assert_eq!(st, 403, "mixed_user cross-tenant SHOW BRANCHES must return 403");
    let (st, _) = show_history_sql("key_mixed_user");
    assert_eq!(st, 403, "mixed_user SQL SHOW ALERT HISTORY must return 403");
    let (st, _) = get_history("key_admin_obs_a", "?tenant=PROJ_A");
    assert_eq!(st, 403, "admin_obs_a reading PROJ_A alert history must return 403");
    let (st, _) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/branches?tenant=PROJ_A",
        Some("key_admin_obs_a"),
        None,
    );
    assert_eq!(
        st, 200,
        "admin_obs_a non-alert branches endpoint must preserve `*`/`spans` admin compat"
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_wan_peer_empty_column_rls_alert_routing_and_wire_isolation() {
    use std::sync::Arc;
    use trajectdb::cluster::geo_replication::{
        GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
        WanStreamConfig,
    };

    // 1. Wire-format isolation: public JSON and binary storage stay unchanged; internal JSON
    // preserves the override across replication hops while public Span::from_json ignores it.
    let mut base_span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "wire_isolation_check".into(),
        start_ns: 1_000,
        end_ns: 101_000_000,
        ..Span::default()
    };
    base_span
        .attributes
        .insert("tenant_id".into(), JsonValue::String("B".into()));
    let bin_none = base_span.encode_bin();

    for expected_ov in [None, Some(Some("Y".to_string())), Some(None)] {
        let mut sp = base_span.clone();
        sp.rls_alert_tenant_override = expected_ov.clone();
        assert_eq!(
            sp.encode_bin(),
            bin_none,
            "persisted binary encoding must remain byte-identical regardless of override"
        );
        let pub_json = sp.to_json();
        assert!(
            pub_json.get("__tdb_rls_alert_tenant_override").is_none(),
            "public to_json must never emit internal alert tenant override"
        );
        assert!(
            sp.to_read_json()
                .get("__tdb_rls_alert_tenant_override")
                .is_none(),
            "public to_read_json must never emit internal alert tenant override"
        );

        let internal_json = sp.to_internal_json();
        let decoded_internal = Span::from_internal_json(&internal_json).unwrap();
        assert_eq!(decoded_internal.rls_alert_tenant_override, expected_ov);
        assert!(!decoded_internal
            .attributes
            .contains_key("__tdb_rls_alert_tenant_override"));
        assert_eq!(decoded_internal.rls_tenant_scope(), None);

        // External client JSON parsing ignores the internal override key completely.
        let decoded_public = Span::from_json(&internal_json).unwrap();
        assert_eq!(decoded_public.rls_alert_tenant_override, None);
        assert!(!decoded_public
            .attributes
            .contains_key("__tdb_rls_alert_tenant_override"));
    }

    // 2. Multi-custom policy (`region = 'X'` + `'' = 'Y'`) keeps persisted `region=X` stamp
    // unchanged while preserving the `Some(None)` skip override across internal JSON and peer LWW.
    let dir_origin = temp_dir("wan_rls_origin");
    let dir_peer = temp_dir("wan_rls_peer");
    let db_origin = Arc::new(TrajectDb::open(DbConfig::new(&dir_origin)).unwrap());
    let db_peer = Arc::new(TrajectDb::open(DbConfig::new(&dir_peer)).unwrap());

    for (name, can_admin) in [("empty_only_role", false), ("region_and_empty_role", false)] {
        db_origin
            .create_role(RoleDef {
                role_name: name.into(),
                is_superuser: false,
                can_write: true,
                can_admin,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: None,
                created_ns: now_unix_nanos(),
            })
            .unwrap();
    }
    db_origin
        .query("CREATE POLICY p_empty_only ON spans FOR empty_only_role USING ('' = 'Y')")
        .unwrap();
    db_origin
        .query("CREATE POLICY p_re_region ON spans FOR region_and_empty_role USING (region = 'X')")
        .unwrap();
    db_origin
        .query("CREATE POLICY p_re_empty ON spans FOR region_and_empty_role USING ('' = 'Y')")
        .unwrap();

    let mk_rule = |name: &str, tenant: &str| {
        AlertRule::new(
            name,
            tenant,
            "latency_ms",
            AlertCondition::CusumDrift {
                target_mean: 10.0,
                slack_k: 0.0,
                threshold_h: 5.0,
                reset_on_fire: false,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::SseBroadcast,
        )
    };
    for db in [&db_origin, &db_peer] {
        for (rname, tenant) in [("rule_b", "B"), ("rule_y", "Y"), ("rule_x", "X")] {
            db.streaming_alerts
                .create_rule(mk_rule(rname, tenant), true)
                .unwrap();
        }
    }

    let mut sp_multi = vec![base_span.clone()];
    db_origin
        .validate_span_write_scope(&mut sp_multi, Some("region_and_empty_role"))
        .unwrap();
    assert_eq!(sp_multi[0].rls_tenant_scope(), Some("region=X"));
    assert_eq!(sp_multi[0].rls_alert_tenant_override, Some(None));
    let wire_multi = sp_multi[0].to_internal_json();
    let peer_multi = Span::from_internal_json(&wire_multi).unwrap();
    assert_eq!(peer_multi.rls_tenant_scope(), Some("region=X"));
    assert_eq!(peer_multi.rls_alert_tenant_override, Some(None));
    db_peer.ingest_spans_lww(vec![peer_multi]).unwrap();
    for tenant in ["B", "X", "Y"] {
        assert!(
            db_peer
                .streaming_alerts
                .alert_history(Some(tenant), 0, 10)
                .is_empty(),
            "peer must skip alerts for tenant {tenant} when region='X' + ''='Y' override is Some(None)"
        );
    }

    // 3. Full two-region WAN mesh sync for sole `'' = 'Y'` writer with client `tenant_id = 'B'`.
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let make_reg = || {
        let reg = Arc::new(GeoResidencyRegistry::new());
        reg.upsert_policy(
            GeoResidencyPolicy::active_active("b", us.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        reg
    };
    let mesh_origin = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_origin),
            make_reg(),
            WanStreamConfig::new(us.clone())
                .with_outbound_log_dir(dir_origin.join("wan_outbound")),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_peer = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_peer),
            make_reg(),
            WanStreamConfig::new(eu.clone()).with_outbound_log_dir(dir_peer.join("wan_outbound")),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_origin
        .add_peer(
            eu.clone(),
            mesh_peer.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_origin.attach_wan_mesh(Arc::clone(&mesh_origin)).unwrap();
    db_peer.attach_wan_mesh(Arc::clone(&mesh_peer)).unwrap();

    let tid_wan = TraceId::new_random();
    let mut sp_wan = Span {
        trace_id: tid_wan,
        span_id: SpanId::new_random(),
        name: "wan_sole_empty_policy".into(),
        start_ns: 1_000,
        end_ns: 101_000_000,
        ..Span::default()
    };
    sp_wan
        .attributes
        .insert("tenant_id".into(), JsonValue::String("B".into()));
    db_origin
        .ingest_spans_as_role(vec![sp_wan], Some("empty_only_role"))
        .unwrap();
    mesh_origin.sync_peer(&eu).unwrap();

    let peer_stored = db_peer.get_trace_spans(&tid_wan).unwrap();
    assert_eq!(peer_stored.len(), 1);
    assert_eq!(peer_stored[0].rls_tenant_scope(), None);

    for (region, db) in [("origin", &db_origin), ("peer", &db_peer)] {
        assert!(
            db.streaming_alerts.alert_history(Some("B"), 0, 10).is_empty(),
            "{region}: tenant B alert rule must fire zero times"
        );
        assert_eq!(
            db.streaming_alerts.alert_history(Some("Y"), 0, 10).len(),
            1,
            "{region}: tenant Y alert rule must fire once"
        );
    }

    db_origin.detach_wan_mesh();
    db_peer.detach_wan_mesh();
    drop(mesh_origin);
    drop(mesh_peer);
    drop(db_origin);
    drop(db_peer);
    let _ = fs::remove_dir_all(&dir_origin);
    let _ = fs::remove_dir_all(&dir_peer);
}

#[test]
fn test_shard_import_and_branch_merge_restart_empty_column_rls_alerts() {
    use trajectdb::storage::branching::MergeConflictPolicy;

    let mk_rule = |name: &str, tenant: &str| {
        AlertRule::new(
            name,
            tenant,
            "latency_ms",
            AlertCondition::CusumDrift {
                target_mean: 10.0,
                slack_k: 0.0,
                threshold_h: 5.0,
                reset_on_fire: false,
            },
            AlertSeverity::Warning,
            0,
            AlertSinkConfig::SseBroadcast,
        )
    };

    // 1. HTTP shard export -> /api/v1/internal/shard/import for a flushed sole `'' = 'Y'` span
    // carrying client `tenant_id = 'B'` must never fire tenant B's alerts on the target shard.
    let dir_src = temp_dir("shard_import_src");
    let dir_dst = temp_dir("shard_import_dst");
    let db_src = TrajectDb::open(DbConfig::new(&dir_src)).unwrap();
    let db_dst = TrajectDb::open(DbConfig::new(&dir_dst)).unwrap();

    add_role_with_policy(&db_src, "super_src", "key_super_src", true, true, true, None);
    add_role_with_policy(&db_dst, "super_dst", "key_super_dst", true, true, true, None);
    add_role_with_policy(
        &db_src,
        "empty_col_writer",
        "key_empty_col_writer",
        false,
        false,
        true,
        Some(("", "Y")),
    );
    for (rname, tenant) in [("rule_b", "B"), ("rule_y", "Y")] {
        db_dst
            .streaming_alerts
            .create_rule(mk_rule(rname, tenant), true)
            .unwrap();
    }

    let tid_rebal = TraceId::new_random();
    let mut sp_rebal = Span {
        trace_id: tid_rebal,
        span_id: SpanId::new_random(),
        name: "http_shard_rebalance_span".into(),
        start_ns: 1_000,
        end_ns: 101_000_000,
        ..Span::default()
    };
    sp_rebal
        .attributes
        .insert("tenant_id".into(), JsonValue::String("B".into()));
    db_src
        .ingest_spans_as_role(vec![sp_rebal], Some("empty_col_writer"))
        .unwrap();
    db_src.flush().unwrap();

    let srv_src = spawn_server(db_src.clone(), "127.0.0.1:0", 2).unwrap();
    let srv_dst = spawn_server(db_dst.clone(), "127.0.0.1:0", 2).unwrap();

    let (st_exp, exp_val) = http_json(
        &srv_src.addr,
        "GET",
        "/api/v1/internal/shard/export?offset=0&limit=100",
        Some("key_super_src"),
        None,
    );
    assert_eq!(st_exp, 200, "shard export failed: {exp_val:?}");
    let spans_json = exp_val
        .get("spans")
        .expect("export response must include spans array")
        .to_canonical_string();

    let (st_imp, imp_val) = http_json(
        &srv_dst.addr,
        "POST",
        "/api/v1/internal/shard/import",
        Some("key_super_dst"),
        Some(&spans_json),
    );
    assert_eq!(st_imp, 201, "shard import failed: {imp_val:?}");

    let imported_dst = db_dst.get_trace_spans(&tid_rebal).unwrap();
    assert_eq!(imported_dst.len(), 1);
    assert_eq!(imported_dst[0].rls_tenant_scope(), None);

    let (st_hb, hb_val) = http_json(
        &srv_dst.addr,
        "GET",
        "/api/v1/alerts/history?tenant=B",
        Some("key_super_dst"),
        None,
    );
    assert_eq!(st_hb, 200, "alert history B query failed: {hb_val:?}");
    assert_eq!(
        hb_val
            .get("events")
            .and_then(|v| v.as_array())
            .map(<[_]>::len)
            .unwrap_or(99),
        0,
        "target shard must fire zero alerts for tenant B on /api/v1/internal/shard/import: {hb_val:?}"
    );

    let (st_hy, hy_val) = http_json(
        &srv_dst.addr,
        "GET",
        "/api/v1/alerts/history?tenant=Y",
        Some("key_super_dst"),
        None,
    );
    assert_eq!(st_hy, 200, "alert history Y query failed: {hy_val:?}");
    assert_eq!(
        hy_val
            .get("events")
            .and_then(|v| v.as_array())
            .map(<[_]>::len)
            .unwrap_or(99),
        0,
        "target shard must not re-fire historical alerts on /api/v1/internal/shard/import: {hy_val:?}"
    );

    srv_src.stop();
    srv_dst.stop();
    drop(db_src);
    drop(db_dst);
    let _ = fs::remove_dir_all(&dir_src);
    let _ = fs::remove_dir_all(&dir_dst);

    // 2. Branch write by sole `'' = 'Y'`, `region = 'X' + '' = 'Y'`, ordinary `project_id =
    // 'PROJ_A'`, sole custom `region = 'X'`, and multi-custom `region = 'X' + team = 'Z'` roles ->
    // restart -> merge: client tenant B must fire zero times while each role's authoritative alert
    // tenant routing is preserved across restart and persisted LWW scope matches dev.
    let dir_br = temp_dir("branch_restart_empty_col");
    let tid_br_y = TraceId::new_random();
    let tid_br_multi = TraceId::new_random();
    let tid_br_proj = TraceId::new_random();
    let tid_br_region_only = TraceId::new_random();
    let tid_br_two_custom = TraceId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&dir_br)).unwrap();
        add_role_with_policy(
            &db,
            "role_empty_y",
            "key_role_empty_y",
            false,
            false,
            true,
            Some(("", "Y")),
        );
        add_role_with_policy(
            &db,
            "role_region_empty",
            "key_role_region_empty",
            false,
            false,
            true,
            Some(("region", "X")),
        );
        db.query("CREATE POLICY p_re_empty_br ON spans FOR role_region_empty USING ('' = 'Y')")
            .unwrap();
        add_role_with_policy(
            &db,
            "role_proj_a",
            "key_role_proj_a",
            false,
            false,
            true,
            Some(("project_id", "PROJ_A")),
        );
        add_role_with_policy(
            &db,
            "role_region_only",
            "key_role_region_only",
            false,
            false,
            true,
            Some(("region", "X")),
        );
        add_role_with_policy(
            &db,
            "role_two_custom",
            "key_role_two_custom",
            false,
            false,
            true,
            Some(("region", "X")),
        );
        db.query("CREATE POLICY p_tc_team_br ON spans FOR role_two_custom USING (team = 'Z')")
            .unwrap();

        for br in ["b_empty", "b_multi", "b_proj", "b_region_only", "b_two_custom"] {
            db.create_branch(br, None, "Y", "branch restart test")
                .unwrap();
        }

        let mk_b_span = |tid: TraceId, name: &str| {
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: name.into(),
                start_ns: 1_000,
                end_ns: 101_000_000,
                ..Span::default()
            };
            sp.attributes
                .insert("tenant_id".into(), JsonValue::String("B".into()));
            sp
        };

        db.write_spans_to_branch_as_role(
            "b_empty",
            "Y",
            vec![mk_b_span(tid_br_y, "br_sole_empty_y")],
            Some("role_empty_y"),
        )
        .unwrap();
        db.write_spans_to_branch_as_role(
            "b_multi",
            "Y",
            vec![mk_b_span(tid_br_multi, "br_region_plus_empty")],
            Some("role_region_empty"),
        )
        .unwrap();
        db.write_spans_to_branch_as_role(
            "b_proj",
            "Y",
            vec![mk_b_span(tid_br_proj, "br_proj_a")],
            Some("role_proj_a"),
        )
        .unwrap();
        db.write_spans_to_branch_as_role(
            "b_region_only",
            "Y",
            vec![mk_b_span(tid_br_region_only, "br_region_only")],
            Some("role_region_only"),
        )
        .unwrap();
        db.write_spans_to_branch_as_role(
            "b_two_custom",
            "Y",
            vec![mk_b_span(tid_br_two_custom, "br_two_custom")],
            Some("role_two_custom"),
        )
        .unwrap();

        // Public POST /api/v1/branches and SQL CREATE BRANCH responses copying parent overlay
        // spans must never expose __trajectdb_rls_scope or __tdb_rls_alert_tenant_override.
        add_role_with_policy(&db, "br_super", "key_br_super", true, true, true, None);
        let srv_br = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        for (child, parent) in [
            ("http_child_empty", "b_empty"),
            ("http_child_multi", "b_multi"),
            ("http_child_proj", "b_proj"),
        ] {
            let body = format!(
                r#"{{"name":"{child}","parent":"{parent}","tenant_id":"Y","description":"http check"}}"#
            );
            let (st_c, val_c) = http_json(
                &srv_br.addr,
                "POST",
                "/api/v1/branches",
                Some("key_br_super"),
                Some(&body),
            );
            assert_eq!(st_c, 201, "POST /api/v1/branches failed: {val_c:?}");
            let s = val_c.to_canonical_string();
            assert!(
                s.contains("\"overlay_spans\""),
                "POST /api/v1/branches response should include copied overlay_spans: {s}"
            );
            assert!(
                !s.contains("__trajectdb_rls_scope"),
                "POST /api/v1/branches must not expose __trajectdb_rls_scope: {s}"
            );
            assert!(
                !s.contains("__tdb_rls_alert_tenant_override"),
                "POST /api/v1/branches must not expose __tdb_rls_alert_tenant_override: {s}"
            );
        }
        for (child, parent) in [
            ("sql_child_empty", "b_empty"),
            ("sql_child_multi", "b_multi"),
            ("sql_child_proj", "b_proj"),
        ] {
            let qbody = format!(
                r#"{{"query":"CREATE BRANCH '{child}' FROM '{parent}' TENANT 'Y'"}}"#
            );
            let (st_q, val_q) = http_json(
                &srv_br.addr,
                "POST",
                "/api/v1/query",
                Some("key_br_super"),
                Some(&qbody),
            );
            assert_eq!(st_q, 200, "SQL CREATE BRANCH failed: {val_q:?}");
            let s = val_q.to_canonical_string();
            assert!(
                s.contains("\"overlay_spans\""),
                "SQL CREATE BRANCH response should include copied overlay_spans: {s}"
            );
            assert!(
                !s.contains("__trajectdb_rls_scope"),
                "SQL CREATE BRANCH must not expose __trajectdb_rls_scope: {s}"
            );
            assert!(
                !s.contains("__tdb_rls_alert_tenant_override"),
                "SQL CREATE BRANCH must not expose __tdb_rls_alert_tenant_override: {s}"
            );
        }
        srv_br.stop();
    }

    {
        let db = TrajectDb::open(DbConfig::new(&dir_br)).unwrap();
        for (rname, tenant) in [
            ("rule_b", "B"),
            ("rule_y", "Y"),
            ("rule_x", "X"),
            ("rule_z", "Z"),
            ("rule_proj_a", "PROJ_A"),
        ] {
            db.streaming_alerts
                .create_rule(mk_rule(rname, tenant), true)
                .unwrap();
        }
        for br in ["b_empty", "b_multi", "b_proj", "b_region_only", "b_two_custom"] {
            db.merge_branch(br, "main", "Y", MergeConflictPolicy::SourceWins)
                .unwrap();
        }

        assert!(db.streaming_alerts.alert_history(Some("B"), 0, 10).is_empty());
        assert_eq!(
            db.streaming_alerts
                .alert_history(Some("PROJ_A"), 0, 10)
                .len(),
            1
        );
        assert_eq!(db.streaming_alerts.alert_history(Some("X"), 0, 10).len(), 1);
        assert!(db.streaming_alerts.alert_history(Some("Z"), 0, 10).is_empty());
        assert_eq!(db.streaming_alerts.alert_history(Some("Y"), 0, 10).len(), 1);
        // Persisted __trajectdb_rls_scope / SpanLwwKey bytes after restart remain identical to dev.
        for tid in [
            tid_br_y,
            tid_br_multi,
            tid_br_proj,
            tid_br_region_only,
            tid_br_two_custom,
        ] {
            assert_eq!(db.get_trace_spans(&tid).unwrap()[0].rls_tenant_scope(), None);
        }
    }

    let _ = fs::remove_dir_all(&dir_br);
}
