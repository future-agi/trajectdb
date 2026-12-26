//! End-to-End Regression Suite for v0.8 P0/P1 ingest, coordinator, Multi-Raft & compaction fixes:
//! 1. [P0-1 / P0-1b] Faithful FutureAGI `fi-collector` JSONEachRow parsing (`Span::from_json`)
//!    + `tracer_eval_logger_v2` / `model_hub_score` session-level eval parsing (`EvalScore::from_json`)
//! 2. [P0-2] Live 3-shard `Coordinator` ClickHouse `POST /?query=INSERT+INTO+...FORMAT+JSONEachRow`
//!    routing (spans + scores + HTTP 400 on unknown tables) + crash-atomic `ActiveMigration`
//!    persistence & eval score migration during online rebalance
//! 3. [P0-6] Multi-Raft shared-DB cross-shard snapshot isolation (Shard 0 snapshot install NEVER
//!    deletes Shard 1's traces/scores!) + `IngestScoreBatch` Raft quorum score replication + 4096 default interval
//! 4. [P1] Version-aware LWW compaction (`_version: 1` vs `_version: 2` vs `_version: 3, is_deleted: 1`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardLeaderRouter,
    ShardRaftConfig, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::{
    derive_session_trace_id, extract_futureagi_score_metadata, is_deleted_score_json, EvalScore,
    ScoreSource,
};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{parse_timestamp_str_to_ns, Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::compactor::{ManifestCatalog, ManifestSegmentEntry, StatelessCompactor};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v08_claude_audit_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn http_req_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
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
        .expect("HTTP response header separator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

fn http_req(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    http_req_with_headers(addr, method, path, body, &[])
}

fn wait_for_shard_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
            if n.is_partitioned() {
                continue;
            }
            if let Ok(st) = n.shard_status(shard_id)
                && st.role == RaftRole::Leader
            {
                let replace = best
                    .as_ref()
                    .is_none_or(|(_, prev)| st.current_term > prev.current_term);
                if replace {
                    best = Some((i, st));
                }
            }
        }
        if let Some((idx, st)) = best
            && st.commit_index >= 1
        {
            return (idx, st);
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for leader on shard {shard_id}");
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
    panic!("timed out waiting for condition: {desc}");
}

// ── Test 1: Faithful FutureAGI `fi-collector` Span & `tracer_eval_logger_v2` Score Parsing ───────

#[test]
fn test_01_futureagi_fi_collector_span_and_session_eval_parsing() {
    // Verify pure-Rust ISO-8601 / ClickHouse DateTime64 / epoch timestamp parser exact precision
    let expected_start_ns = 1_780_749_296_789_123_000u64; // 2026-06-06 12:34:56.789123 UTC
    let expected_end_ns = 1_780_749_301_789_123_000u64; // 2026-06-06T12:35:01.789123Z
    assert_eq!(
        parse_timestamp_str_to_ns("2026-06-06 12:34:56.789123"),
        Some(expected_start_ns)
    );
    assert_eq!(
        parse_timestamp_str_to_ns("2026-06-06T12:34:56.789Z"),
        Some(1_780_749_296_789_000_000u64)
    );
    assert_eq!(
        parse_timestamp_str_to_ns("2026-06-06T18:04:56.789123+05:30"),
        Some(expected_start_ns)
    );
    assert_eq!(
        parse_timestamp_str_to_ns("1780749296"),
        Some(1_780_749_296_000_000_000u64)
    );
    assert_eq!(
        parse_timestamp_str_to_ns("1780749296789"),
        Some(1_780_749_296_789_000_000u64)
    );

    // Real FutureAGI `fi-collector` JSONEachRow span payload (NO `start_ns` / `end_ns`!)
    let fi_span_raw = r#"{
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "id": "00f067aa0ba902b7",
        "parent_id": "0000000000000000",
        "name": "openai.chat.completions",
        "observation_type": "GENERATION",
        "provider": "openai",
        "model": "gpt-4o-mini",
        "start_time": "2026-06-06 12:34:56.789123",
        "end_time": "2026-06-06T12:35:01.789123Z",
        "end_user_id": "end_user_99",
        "trace_session_id": "sess_futureagi_01",
        "service_name": "fi-support-agent",
        "project_id": "proj_fi_alpha",
        "org_id": "org_futureagi",
        "workspace_id": "ws_prod",
        "trace_name": "checkout_flow",
        "input": "Summarize the refund policy for order #8821",
        "output": "Order #8821 is eligible for a full refund within 30 days.",
        "prompt_tokens": 412,
        "completion_tokens": 88,
        "cost": 0.0042,
        "attrs_string": {"gen_ai.system": "openai", "route": "/v1/chat"},
        "attrs_number": {"temperature": 0.2, "retry_count": 1},
        "attrs_bool": {"streaming": 1, "pii_redacted": 0, "cached": true},
        "attributes_extra": "{\"deployment_ring\":\"canary\",\"region\":\"us-east-1\"}",
        "resource_attrs": {"k8s.pod.name": "fi-collector-0"},
        "metadata": {"release": "v2.14.0"},
        "_version": 7,
        "is_deleted": 0
    }"#;
    let parsed_val = json::parse(fi_span_raw).expect("parse fi-collector JSON");
    let sp = Span::from_json(&parsed_val).expect("Span::from_json on fi-collector payload");

    assert_eq!(sp.trace_id.to_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(sp.span_id.to_hex(), "00f067aa0ba902b7");
    assert_eq!(sp.parent_span_id, None, "nil parent_id must map to None");
    assert_eq!(sp.kind, SpanKind::Llm);
    assert_eq!(sp.user_id, "end_user_99");
    assert_eq!(sp.session_id, "sess_futureagi_01");
    assert_eq!(sp.agent_name, "fi-support-agent");
    // Exact parsed timestamps — NEVER silently replaced with now()!
    assert_eq!(sp.start_ns, expected_start_ns);
    assert_eq!(sp.end_ns, expected_end_ns);
    assert_eq!(sp.duration_ns(), 5_000_000_000);
    assert_eq!(sp.input_tokens, 412);
    assert_eq!(sp.output_tokens, 88);
    assert!((sp.cost_usd - 0.0042).abs() < 1e-12);
    assert_eq!(
        sp.input_text(),
        "Summarize the refund policy for order #8821"
    );
    assert_eq!(sp.input_messages.len(), 1);
    assert_eq!(
        sp.input_messages[0].content,
        "Summarize the refund policy for order #8821"
    );
    assert_eq!(
        sp.output_text,
        "Order #8821 is eligible for a full refund within 30 days."
    );
    // Merged ClickHouse typed attribute maps + extra JSON + resource/metadata + LWW fields!
    assert_eq!(
        sp.attributes.get("gen_ai.system").and_then(|v| v.as_str()),
        Some("openai")
    );
    assert_eq!(
        sp.attributes.get("route").and_then(|v| v.as_str()),
        Some("/v1/chat")
    );
    assert_eq!(
        sp.attributes.get("temperature").and_then(|v| v.as_f64()),
        Some(0.2)
    );
    assert_eq!(
        sp.attributes.get("retry_count").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        sp.attributes.get("streaming").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        sp.attributes.get("pii_redacted").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        sp.attributes.get("cached").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        sp.attributes.get("deployment_ring").and_then(|v| v.as_str()),
        Some("canary")
    );
    assert_eq!(
        sp.attributes.get("region").and_then(|v| v.as_str()),
        Some("us-east-1")
    );
    assert_eq!(
        sp.attributes.get("k8s.pod.name").and_then(|v| v.as_str()),
        Some("fi-collector-0")
    );
    assert_eq!(
        sp.attributes.get("release").and_then(|v| v.as_str()),
        Some("v2.14.0")
    );
    assert_eq!(
        sp.attributes.get("project_id").and_then(|v| v.as_str()),
        Some("proj_fi_alpha")
    );
    assert_eq!(
        sp.attributes.get("org_id").and_then(|v| v.as_str()),
        Some("org_futureagi")
    );
    assert_eq!(
        sp.attributes.get("workspace_id").and_then(|v| v.as_str()),
        Some("ws_prod")
    );
    assert_eq!(
        sp.attributes.get("service_name").and_then(|v| v.as_str()),
        Some("fi-support-agent")
    );
    assert_eq!(
        sp.attributes.get("trace_name").and_then(|v| v.as_str()),
        Some("checkout_flow")
    );
    assert_eq!(
        sp.attributes.get("_version").and_then(|v| v.as_u64()),
        Some(7)
    );
    assert_eq!(
        sp.attributes.get("is_deleted").and_then(|v| v.as_bool()),
        Some(false)
    );

    // Also test latency_ms fallback when end_time/end_ns are omitted + is_deleted: 1
    let latency_span = Span::from_json(
        &json::parse(
            r#"{
                "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
                "id": "1122334455667788",
                "start_time": "2026-06-06T12:34:56.000Z",
                "latency_ms": 250.5,
                "_version": 9,
                "is_deleted": 1
            }"#,
        )
        .unwrap(),
    )
    .expect("parse latency fallback span");
    assert_eq!(latency_span.start_ns, 1_780_749_296_000_000_000u64);
    assert_eq!(latency_span.end_ns, 1_780_749_296_250_500_000u64);
    assert_eq!(
        latency_span.attributes.get("_version").and_then(|v| v.as_u64()),
        Some(9)
    );
    assert_eq!(
        latency_span
            .attributes
            .get("is_deleted")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // [P0-1b] FutureAGI `tracer_eval_logger_v2` session-level eval with NIL UUID `trace_id`!
    let sess_eval_raw = r#"{
        "id": "eval_sess_001",
        "trace_id": "00000000-0000-0000-0000-000000000000",
        "observation_id": "00000000-0000-0000-0000-000000000000",
        "trace_session_id": "sess_futureagi_01",
        "target_type": "SESSION",
        "custom_eval_config_id": "cfg_groundedness_v3",
        "eval_type_id": "groundedness",
        "output_float": 0.94,
        "output_bool": 1,
        "output_str": "grounded",
        "reason": "All claims match retrieved refund policy snippet.",
        "tracer_project_id": "proj_fi_alpha",
        "annotator_id": "reviewer_alice",
        "created_at": "2026-06-06T12:35:10.000Z",
        "is_deleted": 0
    }"#;
    let sess_val = json::parse(sess_eval_raw).unwrap();
    let sc = EvalScore::from_json(&sess_val)
        .expect("session-level eval with nil trace_id must deterministically derive trace_id");
    assert_eq!(sc.score_id, "eval_sess_001");
    assert_eq!(
        sc.trace_id,
        derive_session_trace_id("sess_futureagi_01"),
        "nil trace_id + trace_session_id must derive BLAKE3('session:' || session_id)[..16]"
    );
    assert!(!sc.trace_id.is_zero());
    assert_eq!(sc.span_id, None, "nil observation_id must map to None");
    assert_eq!(sc.name, "groundedness");
    assert_eq!(sc.value_num, Some(0.94));
    assert_eq!(sc.value_bool, Some(true));
    assert_eq!(sc.effective_pass(), Some(true));
    assert_eq!(sc.value_cat.as_deref(), Some("grounded"));
    assert_eq!(sc.evaluator_version, "cfg_groundedness_v3");
    assert_eq!(
        sc.display_rationale(),
        "All claims match retrieved refund policy snippet."
    );
    assert_eq!(sc.source, ScoreSource::Human);
    assert_eq!(sc.created_ns, 1_780_749_310_000_000_000u64);
    assert!(!is_deleted_score_json(&sess_val));
    let meta = extract_futureagi_score_metadata(&sess_val);
    assert_eq!(
        meta.get("session_id").and_then(|v| v.as_str()),
        Some("sess_futureagi_01")
    );
    assert_eq!(
        meta.get("target_type").and_then(|v| v.as_str()),
        Some("SESSION")
    );
    assert_eq!(
        meta.get("project_id").and_then(|v| v.as_str()),
        Some("proj_fi_alpha")
    );
}

// ── Test 2: Live 3-Shard Coordinator ClickHouse JSONEachRow Insert + Rebalancer Hardening ────────

#[test]
fn test_02_coordinator_clickhouse_jsoneachrow_routing_and_rebalancer_scores_persistence() {
    let base_dir = make_temp_dir("t2_coord_ch_insert");
    let state_dir = base_dir.join("coord_state");

    // Spawn 3 initial live HTTP shards (0, 1, 2) + a 4th shard (3) for rebalance verification!
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..4usize {
        let mut cfg = DbConfig::new(base_dir.join(format!("shard_{sid}")));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open shard db");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", shard_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    ring.add_shard(2, vec![format!("http://{}", shard_addrs[2])]);

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state_dir);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    // 1. Insert 24 FutureAGI-shaped NDJSON spans via ClickHouse `POST /?query=INSERT+INTO+spans+FORMAT+JSONEachRow`
    let expected_start_ns = 1_780_749_296_789_123_000u64;
    let mut ndjson_spans = String::new();
    let mut trace_hexes = Vec::new();
    for i in 0..24usize {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        trace_hexes.push(tid.clone());
        ndjson_spans.push_str(&format!(
            r#"{{"trace_id":"{tid}","id":"{sid}","name":"fi_step_{i}","observation_type":"GENERATION","model":"gpt-4o","start_time":"2026-06-06 12:34:56.789123","latency_ms":125,"end_user_id":"u_{i}","trace_session_id":"sess_{i}","project_id":"proj_ch","input":"prompt input #{i}","output":"model output #{i}","prompt_tokens":100,"completion_tokens":50,"cost":0.01,"attrs_string":{{"env":"prod"}},"attrs_number":{{"rank":{i}}},"attrs_bool":{{"ok":1}}}}"#
        ));
        ndjson_spans.push('\n');
    }

    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        ndjson_spans.as_bytes(),
    );
    assert_eq!(
        st, 200,
        "ClickHouse JSONEachRow span insert through Coordinator must succeed: HTTP {st} {resp}"
    );
    assert_eq!(resp, "OK 24\n");

    // 2. Also insert FutureAGI eval scores via ClickHouse `POST /` combined body (`tracer_eval_logger_v2`)
    let mut ch_scores_body =
        String::from("INSERT INTO tracer_eval_logger_v2 FORMAT JSONEachRow\n");
    for (i, tid) in trace_hexes.iter().enumerate() {
        ch_scores_body.push_str(&format!(
            r#"{{"id":"sc_ch_{i}","trace_id":"{tid}","eval_type_id":"accuracy","output_float":0.95,"output_bool":1,"reason":"verified #{i}"}}"#
        ));
        ch_scores_body.push('\n');
    }
    let (st_sc, resp_sc) = http_req(&coord_addr, "POST", "/", ch_scores_body.as_bytes());
    assert_eq!(
        st_sc, 200,
        "ClickHouse JSONEachRow score insert through Coordinator must succeed: HTTP {st_sc} {resp_sc}"
    );
    assert_eq!(resp_sc, "OK 24\n");

    // 3. Unknown table MUST fail LOUDLY with HTTP 400 (`Code: 60. DB::Exception: Table ... does not exist`)!
    let (st_bad, resp_bad) = http_req(
        &coord_addr,
        "POST",
        "/?query=INSERT+INTO+nonexistent_table+FORMAT+JSONEachRow",
        br#"{"foo":"bar"}"#,
    );
    assert_eq!(
        st_bad, 400,
        "unknown JSONEachRow table must fail loudly with HTTP 400"
    );
    assert!(
        resp_bad.contains("Code: 60") && resp_bad.contains("nonexistent_table"),
        "expected ClickHouse Code 60 table error, got: {resp_bad}"
    );

    // 4. Query through Coordinator SQL -> verify 100% of 24 spans with exact timestamps, inputs, and attrs!
    let (st_q, q_body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT trace_id, start_ns, end_ns, output_text, attributes FROM spans"}"#,
    );
    assert_eq!(st_q, 200, "coordinator query failed: {q_body}");
    let qv = json::parse(&q_body).unwrap();
    let rows = qv
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    assert_eq!(rows.len(), 24, "all 24 spans must be queryable across 3 shards");
    for r in rows {
        assert_eq!(
            r.get("start_ns").and_then(|v| v.as_u64()),
            Some(expected_start_ns),
            "exact ClickHouse DateTime64 timestamp must be preserved (NOT now())!"
        );
        assert_eq!(
            r.get("end_ns").and_then(|v| v.as_u64()),
            Some(expected_start_ns + 125_000_000),
            "latency_ms fallback must compute exact end_ns"
        );
        let attrs = r.get("attributes").and_then(|v| v.as_object()).unwrap();
        assert_eq!(attrs.get("env").and_then(|v| v.as_str()), Some("prod"));
        assert_eq!(attrs.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert!(
            attrs
                .get("input")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.starts_with("prompt input #")),
            "FutureAGI input field must be preserved and queryable"
        );
    }

    // Verify spans were distributed across at least 2 shards (proving real consistent-hash routing!)
    let mut non_empty_shards = 0usize;
    for addr in &shard_addrs[0..3] {
        let (st_s, sb) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT COUNT(*) AS c FROM spans"}"#,
        );
        assert_eq!(st_s, 200);
        let c = json::parse(&sb)
            .unwrap()
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|r| r.get("c"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        if c > 0 {
            non_empty_shards += 1;
        }
    }
    assert!(
        non_empty_shards >= 2,
        "24 random trace_ids must fan out across multiple shards, got {non_empty_shards}"
    );

    // 5. Trigger live rebalance adding Shard 3 -> verify BOTH `active_migration.json` persistence
    //    AND that eval scores belonging to migrated traces are migrated to Shard 3 (never orphaned!)
    let rebal_req = format!(
        r#"{{"shard_id":3,"endpoints":["http://{}"],"prune_source":true}}"#,
        shard_addrs[3]
    );
    let (st_r, rebal_resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        rebal_req.as_bytes(),
    );
    assert_eq!(st_r, 200, "rebalance failed HTTP {st_r}: {rebal_resp}");
    assert!(
        state_dir.join("active_migration.json").exists(),
        "ActiveMigration must be persisted atomically to <state_dir>/active_migration.json"
    );

    // Query Shard 3 directly: every span migrated to Shard 3 MUST have its matching eval score on Shard 3!
    let (st_s3_sp, s3_sp_body) = http_req(
        &shard_addrs[3],
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT trace_id FROM spans"}"#,
    );
    assert_eq!(st_s3_sp, 200);
    let s3_span_tids: HashSet<String> = json::parse(&s3_sp_body)
        .unwrap()
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|r| r.get("trace_id").and_then(|x| x.as_str()).map(String::from))
        .collect();
    assert!(
        !s3_span_tids.is_empty(),
        "Shard 3 should receive migrated traces during rebalance"
    );
    let (st_s3_sc, s3_sc_body) = http_req(
        &shard_addrs[3],
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT trace_id FROM scores"}"#,
    );
    assert_eq!(st_s3_sc, 200);
    let s3_score_tids: HashSet<String> = json::parse(&s3_sc_body)
        .unwrap()
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|r| r.get("trace_id").and_then(|x| x.as_str()).map(String::from))
        .collect();
    for tid in &s3_span_tids {
        assert!(
            s3_score_tids.contains(tid),
            "migrated trace {tid} on Shard 3 MUST have its eval score migrated too (zero orphaned scores!)"
        );
    }

    // 6. Restart Coordinator with same `state_dir` -> verify recovered `active_migration.json`!
    coord.stop();
    let mut initial_ring = ConsistentHashRing::new(128);
    initial_ring.add_shard(0, vec![format!("http://{}", shard_addrs[0])]);
    initial_ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    initial_ring.add_shard(2, vec![format!("http://{}", shard_addrs[2])]);
    let coord2 = spawn_coordinator_with_config(
        initial_ring,
        CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state_dir),
    )
    .expect("restart coordinator with state_dir");
    let (st_rec, rec_body) = http_req(&coord2.addr, "GET", "/api/v1/cluster/rebalance/status", &[]);
    assert_eq!(st_rec, 200);
    assert!(
        rec_body.contains("\"COMMITTED\"") && rec_body.contains("\"new_shard_id\":3"),
        "restarted Coordinator must recover ActiveMigration from active_migration.json: {rec_body}"
    );
    let (st_topo, topo_body) = http_req(&coord2.addr, "GET", "/api/v1/cluster/topology", &[]);
    assert_eq!(st_topo, 200);
    assert!(
        topo_body.contains("\"shard_count\":4"),
        "restarted Coordinator must restore committed cutover ring with 4 shards: {topo_body}"
    );

    coord2.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

// ── Test 3: Multi-Raft Shared-DB Cross-Shard Snapshot Isolation & Score Quorum Replication ───────

#[test]
fn test_03_multi_raft_shared_db_snapshot_isolation_and_score_quorum_replication() {
    let dir = make_temp_dir("t3_multiraft_isolation_scores");

    // Verify default snapshot interval raised from 256 -> 4_096 to avoid quadratic snapshots!
    let dummy_db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("cfg_check_db"))).unwrap());
    let default_shard_cfg =
        ShardRaftConfig::new(0, 1, "127.0.0.1:0", HashMap::new(), &dir, dummy_db);
    assert_eq!(default_shard_cfg.snapshot_threshold, 4_096);
    assert_eq!(default_shard_cfg.snapshot_interval_entries(), 4_096);
    let default_node_cfg = MultiRaftNodeConfig::new(1, "127.0.0.1:0", &dir);
    assert_eq!(default_node_cfg.snapshot_threshold, 4_096);

    // Spawn 3 Multi-Raft nodes where Shard 0 AND Shard 1 SHARE ONE `TrajectDb` per node!
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")))
                .with_snapshot_interval_entries(0);
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaft node"));
    }

    let peer_map = |nodes: &[Arc<MultiRaftClusterNode>], self_id: u64| -> HashMap<u64, String> {
        nodes
            .iter()
            .filter(|n| n.node_id() != self_id)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect()
    };

    let open_shared_db = |base: &Path, node_id: u64| -> Arc<TrajectDb> {
        let mut cfg = DbConfig::new(base.join(format!("node_{node_id}")).join("shared_db"));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        Arc::new(TrajectDb::open(cfg).expect("open shared TrajectDb"))
    };

    let mut shared_dbs = Vec::new();
    for node in &nodes {
        let db = open_shared_db(&dir, node.node_id());
        let peers = peer_map(&nodes, node.node_id());
        node.add_shard(0, peers.clone(), db.clone(), None)
            .expect("attach shard 0 on shared DB");
        node.add_shard(1, peers, db.clone(), None)
            .expect("attach shard 1 on shared DB");
        shared_dbs.push(db);
    }

    let (leader0_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let _ = wait_for_shard_leader(&nodes, 1, Duration::from_secs(6));

    let build_replicas = |shard_id: u32| -> Vec<ShardReplicaEndpoint> {
        nodes
            .iter()
            .map(|n| {
                ShardReplicaEndpoint::new(
                    n.node_id(),
                    shard_id,
                    format!("http://{}", n.addr()),
                    n.addr().to_string(),
                )
            })
            .collect()
    };
    let mut rmap = HashMap::new();
    rmap.insert(0, build_replicas(0));
    rmap.insert(1, build_replicas(1));
    let router = ShardLeaderRouter::with_replicas(rmap, None, "localhost");

    // 1. Commit spans to Shard 0 (2 traces: `s0_keep`, `s0_delete`) AND Shard 1 (`s1_keep_a`, `s1_keep_b`)
    let s0_keep = TraceId::new_random();
    let s0_delete = TraceId::new_random();
    let s1_keep_a = TraceId::new_random();
    let s1_keep_b = TraceId::new_random();

    let mk_span = |tid: TraceId, name: &str| Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        output_text: format!("payload_{name}"),
        ..Span::default()
    };

    router
        .propose_span_batch_quorum(
            0,
            vec![mk_span(s0_keep, "s0_keep"), mk_span(s0_delete, "s0_del")],
            Duration::from_secs(5),
        )
        .expect("commit shard 0 spans");
    router
        .propose_span_batch_quorum(
            1,
            vec![mk_span(s1_keep_a, "s1_a"), mk_span(s1_keep_b, "s1_b")],
            Duration::from_secs(5),
        )
        .expect("commit shard 1 spans");

    // 2. Commit scores via `MultiRaftCmd::IngestScoreBatch` (`propose_score_batch_quorum`) on BOTH shards!
    let sc0 = EvalScore::from_json(
        &json::parse(&format!(
            r#"{{"score_id":"sc_s0_1","trace_id":"{}","name":"quality","output_float":0.91,"output_bool":1,"reason":"s0 quorum score"}}"#,
            s0_keep.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    let sc1 = EvalScore::from_json(
        &json::parse(&format!(
            r#"{{"score_id":"sc_s1_1","trace_id":"{}","name":"safety","output_float":0.99,"output_bool":1,"reason":"s1 quorum score"}}"#,
            s1_keep_a.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    // Verify `MultiRaftCmd::IngestScoreBatch` wire roundtrip
    let score_cmd = MultiRaftCmd::from_scores(3, std::slice::from_ref(&sc0));
    assert_eq!(
        MultiRaftCmd::from_bytes(&score_cmd.to_bytes()).unwrap(),
        score_cmd
    );

    let sc_receipt0 = router
        .propose_score_batch_quorum(0, vec![sc0], Duration::from_secs(5))
        .expect("shard 0 score quorum commit");
    assert_eq!(sc_receipt0.shard_id, 0);
    assert_eq!(sc_receipt0.applied_spans, 1);

    let sc_receipt1 = router
        .propose_score_batch_quorum(1, vec![sc1], Duration::from_secs(5))
        .expect("shard 1 score quorum commit");
    assert_eq!(sc_receipt1.shard_id, 1);
    assert_eq!(sc_receipt1.applied_spans, 1);

    // Wait for all 3 shared DBs to replicate 4 spans + 2 scores!
    wait_until(
        Duration::from_secs(5),
        "all 3 shared-DB replicas converge to 4 spans and 2 quorum-replicated scores",
        || {
            shared_dbs.iter().all(|db| {
                let sp_cnt = db.stats().map(|s| s.total_spans).unwrap_or(0);
                let sc_cnt = db
                    .query("SELECT COUNT(*) FROM scores")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    .unwrap_or(0);
                sp_cnt == 4 && sc_cnt == 2
            })
        },
    );

    // 3. Stop a follower (non-leader for Shard 0), delete `s0_delete` on Shard 0, add one more
    //    quorum score on Shard 0, and force snapshot compaction on Shard 0!
    let lag_idx = (leader0_idx + 1) % 3;
    let lag_node_id = nodes[lag_idx].node_id();
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers = peer_map(&nodes, lag_node_id);

    nodes[lag_idx].stop();
    drop(shared_dbs.remove(lag_idx));

    router
        .propose_delete_by_filter_quorum(
            0,
            Some(s0_delete.to_hex()),
            None,
            None,
            Duration::from_secs(5),
        )
        .expect("delete s0_delete on shard 0");
    let sc0_extra = EvalScore::from_json(
        &json::parse(&format!(
            r#"{{"score_id":"sc_s0_post_stop","trace_id":"{}","name":"helpfulness","output_float":0.88}}"#,
            s0_keep.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    router
        .propose_score_batch_quorum(0, vec![sc0_extra], Duration::from_secs(5))
        .expect("commit post-stop score on shard 0");

    let active_l0 = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != lag_idx)
        .find(|(_, n)| {
            n.shard_status(0)
                .map(|s| s.role == RaftRole::Leader)
                .unwrap_or(false)
        })
        .expect("find active shard 0 leader")
        .1
        .clone();
    let snap_idx = active_l0
        .force_compact_snapshot(0)
        .expect("force compact shard 0 snapshot");
    assert!(snap_idx >= 3);

    // 4. Restart lagging node on its shared DB -> Shard 0 installs snapshot!
    //    CRITICAL ASSERTION: Shard 0 snapshot install MUST purge `s0_delete`, restore `sc_s0_post_stop`,
    //    AND NEVER DELETE Shard 1's traces (`s1_keep_a`, `s1_keep_b`) or Shard 1's score (`sc_s1_1`)!
    let mut restart_cfg =
        MultiRaftNodeConfig::new(lag_node_id, lag_addr, dir.join(format!("node_{lag_node_id}")))
            .with_snapshot_interval_entries(0);
    restart_cfg.heartbeat_ms = 35;
    restart_cfg.election_timeout_ms = 260;

    let restarted = {
        let mut spawned = None;
        for _ in 0..20 {
            match MultiRaftClusterNode::spawn(restart_cfg.clone()) {
                Ok(n) => {
                    spawned = Some(n);
                    break;
                }
                Err(_) => thread::sleep(Duration::from_millis(25)),
            }
        }
        spawned.expect("restart lagging node")
    };
    let restarted_db = open_shared_db(&dir, lag_node_id);
    restarted
        .add_shard(0, lag_peers.clone(), restarted_db.clone(), None)
        .expect("re-attach shard 0");
    restarted
        .add_shard(1, lag_peers, restarted_db.clone(), None)
        .expect("re-attach shard 1");

    wait_until(
        Duration::from_secs(12),
        "restarted node installs Shard 0 snapshot while preserving Shard 1 traces and all scores",
        || {
            let st0 = restarted
                .shard_status(0)
                .map(|s| s.snapshot_index >= snap_idx)
                .unwrap_or(false);
            let sc_cnt = restarted_db
                .query("SELECT COUNT(*) FROM scores")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                .unwrap_or(0);
            st0 && sc_cnt == 3
        },
    );

    assert!(
        restarted_db.get_trace_spans(&s0_delete).unwrap().is_empty(),
        "Shard 0's deleted trace s0_delete MUST be purged by Shard 0 snapshot install"
    );
    assert_eq!(
        restarted_db.get_trace_spans(&s0_keep).unwrap().len(),
        1,
        "Shard 0's surviving trace s0_keep MUST be present"
    );
    assert_eq!(
        restarted_db.get_trace_spans(&s1_keep_a).unwrap().len(),
        1,
        "Shard 1's trace s1_keep_a MUST NOT be purged by Shard 0 snapshot install!"
    );
    assert_eq!(
        restarted_db.get_trace_spans(&s1_keep_b).unwrap().len(),
        1,
        "Shard 1's trace s1_keep_b MUST NOT be purged by Shard 0 snapshot install!"
    );
    let score_ids: HashSet<String> = restarted_db
        .query("SELECT score_id FROM scores")
        .unwrap()
        .rows
        .into_iter()
        .filter_map(|r| r[0].as_str().map(String::from))
        .collect();
    assert!(score_ids.contains("sc_s0_1"));
    assert!(score_ids.contains("sc_s0_post_stop"));
    assert!(
        score_ids.contains("sc_s1_1"),
        "Shard 1's quorum score sc_s1_1 MUST survive Shard 0 snapshot install!"
    );

    restarted.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != lag_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 4: Version-Aware LWW Compaction (`_version` + `is_deleted` Tombstones) ────────────────

#[test]
fn test_04_version_aware_lww_compaction_and_is_deleted_drop() {
    let base_dir = make_temp_dir("t4_lww_compaction");
    let obj_dir = base_dir.join("obj");
    let seg_dir = base_dir.join("segs");
    let scratch_dir = base_dir.join("scratch");
    fs::create_dir_all(&seg_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/lww_audit";
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    let base_ns = 1_780_749_296_000_000_000u64;

    let make_ver_span = |tid: TraceId,
                         sid: SpanId,
                         start_ns: u64,
                         name: &str,
                         ver: u64,
                         deleted: Option<JsonValue>|
     -> Span {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("proj_lww".into()));
        attrs.insert("_version".into(), JsonValue::Int(ver as i64));
        if let Some(d) = deleted {
            attrs.insert("is_deleted".into(), d);
        }
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            start_ns,
            end_ns: start_ns + 5_000,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Span::default()
        }
    };

    let publish_seg = |seg_id: u64, spans: &[Span]| {
        let built =
            ColumnarSegment::write_with_keyring(&seg_dir, seg_id, seg_id, seg_id, spans, None)
                .unwrap();
        let raw = fs::read(&built.path).unwrap();
        let _ = fs::remove_file(&built.path);
        let key = catalog.segment_key(seg_id);
        store.put(&key, &raw).unwrap();
        let entry = ManifestSegmentEntry {
            segment_id: seg_id,
            filename: format!("seg_{seg_id:08}.tseg"),
            object_key: key,
            file_size_bytes: raw.len() as u64,
            row_count: built.zonemap.row_count as u64,
            min_start_ns: built.zonemap.min_start_ns,
            max_start_ns: built.zonemap.max_start_ns,
            min_lsn: built.zonemap.min_lsn,
            max_lsn: built.zonemap.max_lsn,
        };
        catalog
            .append_segments_cas("test-writer", &[entry], seg_id, 4)
            .unwrap();
    };

    let t1 = TraceId::new_random();
    let s_keep_updated = SpanId::new_random(); // v1 -> v2 (winner: v2!)
    let s_deleted_int = SpanId::new_random(); // v1 -> v2 -> v3 is_deleted=1 (physically dropped!)
    let s_deleted_bool = SpanId::new_random(); // v1 -> v4 is_deleted=true (physically dropped!)
    let s_out_of_order = SpanId::new_random(); // v5 in seg 1 vs v2 in seg 2 (winner: v5 even from older seg!)

    // Segment 1: initial v1s + high v5 for `s_out_of_order`
    publish_seg(
        1,
        &[
            make_ver_span(t1, s_keep_updated, base_ns, "keep_v1", 1, None),
            make_ver_span(t1, s_deleted_int, base_ns + 10, "del_int_v1", 1, None),
            make_ver_span(t1, s_deleted_bool, base_ns + 20, "del_bool_v1", 1, None),
            make_ver_span(t1, s_out_of_order, base_ns + 30, "ooo_v5_winner", 5, None),
        ],
    );
    // Segment 2: updated v2s + stale v2 for `s_out_of_order` (lower version in newer segment!)
    publish_seg(
        2,
        &[
            make_ver_span(
                t1,
                s_keep_updated,
                base_ns,
                "keep_v2_winner",
                2,
                Some(JsonValue::Int(0)),
            ),
            make_ver_span(t1, s_deleted_int, base_ns + 10, "del_int_v2", 2, None),
            make_ver_span(t1, s_out_of_order, base_ns + 30, "ooo_v2_stale", 2, None),
        ],
    );
    // Segment 3: v3 with `is_deleted: Int(1)` and v4 with `is_deleted: Bool(true)` (different start_ns too!)
    publish_seg(
        3,
        &[
            make_ver_span(
                t1,
                s_deleted_int,
                base_ns + 10,
                "del_int_v3_tombstone",
                3,
                Some(JsonValue::Int(1)),
            ),
            make_ver_span(
                t1,
                s_deleted_bool,
                base_ns + 999, // intentionally shifted start_ns to prove out-of-order LWW tombstone drop!
                "del_bool_v4_tombstone",
                4,
                Some(JsonValue::Bool(true)),
            ),
        ],
    );

    let compactor =
        StatelessCompactor::new("worker-lww", store.clone(), prefix, &scratch_dir, None).unwrap();
    let report = compactor.compact_once(8, 100_000).unwrap();
    assert!(report.committed, "LWW compaction must commit");
    assert_eq!(report.input_segments, 3);
    assert_eq!(
        report.compacted_rows, 2,
        "only the 2 non-deleted winning spans must survive compaction (deleted tombstones physically dropped!)"
    );

    // Read compacted output segment directly and verify exact LWW winners!
    let latest = catalog.load_latest().unwrap().expect("latest manifest");
    let active_segs = latest.all_segments(store.as_ref()).unwrap();
    assert_eq!(active_segs.len(), 1);
    let out_seg = ColumnarSegment::open_remote_with_keyring(
        scratch_dir.join(&active_segs[0].filename),
        active_segs[0].object_key.clone(),
        active_segs[0].file_size_bytes,
        store.clone(),
        None,
    )
    .unwrap();
    let surviving = out_seg.read_all_spans().unwrap();
    assert_eq!(surviving.len(), 2);

    let by_sid: HashMap<SpanId, Span> = surviving.into_iter().map(|s| (s.span_id, s)).collect();
    assert!(
        !by_sid.contains_key(&s_deleted_int),
        "_version=3 is_deleted=1 span MUST be physically dropped"
    );
    assert!(
        !by_sid.contains_key(&s_deleted_bool),
        "_version=4 is_deleted=true span MUST be physically dropped even with shifted start_ns"
    );
    let keep = by_sid
        .get(&s_keep_updated)
        .expect("s_keep_updated must survive");
    assert_eq!(keep.name, "keep_v2_winner");
    assert_eq!(keep.attributes.get("_version").and_then(|v| v.as_u64()), Some(2));

    let ooo = by_sid
        .get(&s_out_of_order)
        .expect("s_out_of_order must survive");
    assert_eq!(
        ooo.name, "ooo_v5_winner",
        "higher _version=5 must beat lower _version=2 even if _version=5 came from an older segment"
    );
    assert_eq!(ooo.attributes.get("_version").and_then(|v| v.as_u64()), Some(5));

    let _ = fs::remove_dir_all(&base_dir);
}

// ── Test 5 (P1): `_peerdb_version`/`_peerdb_is_deleted` & Compactor `.tidx` Sidecar Upload ───────

#[test]
fn test_05_peerdb_lww_and_compactor_tidx_sidecar_upload() {
    // 1. Verify `_peerdb_version` & `_peerdb_is_deleted` in Span::from_json + EvalScore::from_json
    let sp_peerdb = Span::from_json(
        &json::parse(
            r#"{
                "trace_id": "aaaa1111bbbb2222cccc3333dddd4444",
                "id": "1111222233334444",
                "name": "peerdb_deleted_span",
                "start_time": "2026-06-06T12:00:00Z",
                "_peerdb_version": 42,
                "_peerdb_is_deleted": 1
            }"#,
        )
        .unwrap(),
    )
    .expect("parse PeerDB span");
    assert_eq!(
        sp_peerdb.attributes.get("_version").and_then(|v| v.as_u64()),
        Some(42)
    );
    assert_eq!(
        sp_peerdb
            .attributes
            .get("is_deleted")
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    let sc_peerdb_val = json::parse(
        r#"{
            "id": "sc_peerdb_1",
            "trace_id": "aaaa1111bbbb2222cccc3333dddd4444",
            "eval_type_id": "factuality",
            "output_float": 0.77,
            "_peerdb_version": 99,
            "_peerdb_is_deleted": 1
        }"#,
    )
    .unwrap();
    let sc_peerdb = EvalScore::from_json(&sc_peerdb_val).expect("parse PeerDB score");
    assert_eq!(sc_peerdb.version_ns, 99);
    assert!(is_deleted_score_json(&sc_peerdb_val));
    let sc_meta = extract_futureagi_score_metadata(&sc_peerdb_val);
    assert_eq!(sc_meta.get("_version").and_then(|v| v.as_u64()), Some(99));
    assert_eq!(
        sc_meta.get("is_deleted").and_then(|v| v.as_bool()),
        Some(true)
    );

    // 2. Verify StatelessCompactor honors raw `_peerdb_version`/`_peerdb_is_deleted` AND uploads `.tidx`!
    let base_dir = make_temp_dir("t5_peerdb_tidx");
    let obj_dir = base_dir.join("obj");
    let seg_dir = base_dir.join("segs");
    let scratch_dir = base_dir.join("scratch");
    fs::create_dir_all(&seg_dir).unwrap();

    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let prefix = "trajectdb/peerdb_tidx";
    let catalog = ManifestCatalog::new(store.clone(), prefix);
    let base_ns = 1_780_749_296_000_000_000u64;

    let t1 = TraceId::new_random();
    let s_alive = SpanId::new_random();
    let s_tombstone = SpanId::new_random();

    let mk = |sid: SpanId, name: &str, pver: u64, pdel: i64| {
        let mut attrs = BTreeMap::new();
        attrs.insert("_peerdb_version".into(), JsonValue::Int(pver as i64));
        attrs.insert("_peerdb_is_deleted".into(), JsonValue::Int(pdel));
        Span {
            trace_id: t1,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            output_text: format!("searchable_needle_{name}"),
            attributes: attrs,
            ..Span::default()
        }
    };

    let publish = |seg_id: u64, spans: &[Span]| {
        let built =
            ColumnarSegment::write_with_keyring(&seg_dir, seg_id, seg_id, seg_id, spans, None)
                .unwrap();
        let raw = fs::read(&built.path).unwrap();
        let _ = fs::remove_file(&built.path);
        let key = catalog.segment_key(seg_id);
        store.put(&key, &raw).unwrap();
        let entry = ManifestSegmentEntry {
            segment_id: seg_id,
            filename: format!("seg_{seg_id:08}.tseg"),
            object_key: key,
            file_size_bytes: raw.len() as u64,
            row_count: built.zonemap.row_count as u64,
            min_start_ns: built.zonemap.min_start_ns,
            max_start_ns: built.zonemap.max_start_ns,
            min_lsn: built.zonemap.min_lsn,
            max_lsn: built.zonemap.max_lsn,
        };
        catalog
            .append_segments_cas("test-writer", &[entry], seg_id, 4)
            .unwrap();
    };

    publish(
        1,
        &[
            mk(s_alive, "peerdb_v1", 10, 0),
            mk(s_tombstone, "tomb_v1", 10, 0),
        ],
    );
    publish(
        2,
        &[
            mk(s_alive, "peerdb_v2_winner", 20, 0),
            mk(s_tombstone, "tomb_v2_del", 25, 1),
        ],
    );

    let compactor =
        StatelessCompactor::new("worker-tidx", store.clone(), prefix, &scratch_dir, None).unwrap();
    let rep = compactor.compact_once(8, 100_000).unwrap();
    assert!(rep.committed);
    assert_eq!(rep.compacted_rows, 1);
    let out_seg_key = rep.output_key.expect("compacted output key");
    let tidx_key = trajectdb::storage::fst_index::tidx_key_for_segment_key(&out_seg_key);
    assert!(
        store.exists(&tidx_key).unwrap(),
        "compactor MUST upload generated .tidx FST sidecar ({tidx_key}) alongside compacted .tseg!"
    );
    let tidx_bytes = store.get(&tidx_key).unwrap();
    assert!(
        tidx_bytes.starts_with(b"TIX2") || tidx_bytes.starts_with(b"TIX1"),
        "uploaded .tidx sidecar must be a valid TIX2/TIX1 FST index"
    );

    let _ = fs::remove_dir_all(&base_dir);
}

// ── Test 6 (P0-C + P1): Coordinator Multi-Raft RBAC/Tenant Enforcement & `?param_*` ─────────────

#[test]
fn test_06_coordinator_ch_params_default_format_and_multiraft_rbac_tenant_scope() {
    let base_dir = make_temp_dir("t6_coord_rbac_params");

    // 1. Spawn a live 3-node Multi-Raft Shard 0 cluster + HTTP server on Node 1's DB for SQL reads
    let mut mr_nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            base_dir.join(format!("mr_node_{node_id}")),
        )
        .with_snapshot_interval_entries(0);
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        mr_nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaft node"));
    }

    let mut dbs = Vec::new();
    for node in &mr_nodes {
        let mut dcfg = DbConfig::new(base_dir.join(format!("db_{}", node.node_id())));
        dcfg.auto_sketch_embeddings = false;
        dcfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(dcfg).expect("open shard db"));
        let peers: HashMap<u64, String> = mr_nodes
            .iter()
            .filter(|n| n.node_id() != node.node_id())
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db.clone(), None)
            .expect("attach shard 0");
        dbs.push(db);
    }
    let _ = wait_for_shard_leader(&mr_nodes, 0, Duration::from_secs(6));

    // Expose Node 1's DB over HTTP for Coordinator scatter-gather SQL queries
    let shard0_http = spawn_server((*dbs[0]).clone(), "127.0.0.1:0", 4).expect("spawn shard http");

    let replicas: Vec<ShardReplicaEndpoint> = mr_nodes
        .iter()
        .map(|n| {
            ShardReplicaEndpoint::new(
                n.node_id(),
                0,
                format!("http://{}", shard0_http.addr),
                n.addr().to_string(),
            )
        })
        .collect();
    let mut rmap = HashMap::new();
    rmap.insert(0, replicas);
    let router = Arc::new(ShardLeaderRouter::with_replicas(rmap, None, "localhost"));

    // 2. Write a `--api-keys-file` with admin, read-only `analyst`, and tenant-scoped `tenant_a_writer`!
    let keys_file = base_dir.join("api_keys.txt");
    fs::write(
        &keys_file,
        "admin:sk_admin_master\n\
         analyst:sk_analyst_ro\n\
         tenant_a_writer:sk_tenant_a:project_id=tenant_a\n",
    )
    .unwrap();

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", shard0_http.addr)]);
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_multi_raft_router(router)
        .with_api_keys_file(&keys_file)
        .expect("load coordinator --api-keys-file");
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    let addr = coord.addr.clone();

    // 3. Read-only `analyst` key MUST be rejected with HTTP 403 BEFORE Multi-Raft quorum (spans & scores)!
    let t_ro = TraceId::new_random().to_hex();
    let (st_ro_sp, _) = http_req_with_headers(
        &addr,
        "POST",
        "/api/v1/spans/batch",
        format!(r#"[{{"trace_id":"{t_ro}","name":"ro_attempt"}}]"#).as_bytes(),
        &[("X-API-Key", "sk_analyst_ro")],
    );
    assert_eq!(st_ro_sp, 403, "read-only analyst must be blocked before Multi-Raft span write");

    let (st_ro_ch, _) = http_req_with_headers(
        &addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        format!(r#"{{"trace_id":"{t_ro}","name":"ro_ch_attempt"}}"#).as_bytes(),
        &[("X-ClickHouse-Key", "sk_analyst_ro")],
    );
    assert_eq!(st_ro_ch, 403, "read-only analyst must be blocked on ClickHouse span INSERT");

    let (st_ro_sc, _) = http_req_with_headers(
        &addr,
        "POST",
        "/?query=INSERT+INTO+scores+FORMAT+JSONEachRow",
        format!(r#"{{"trace_id":"{t_ro}","name":"acc","output_float":1.0}}"#).as_bytes(),
        &[("X-ClickHouse-Key", "sk_analyst_ro")],
    );
    assert_eq!(st_ro_sc, 403, "read-only analyst must be blocked on ClickHouse score INSERT");

    // 4. `tenant_a_writer` attempting cross-tenant write (`project_id="tenant_b"`) MUST fail with HTTP 403!
    let t_cross = TraceId::new_random().to_hex();
    let (st_cross_sp, body_cross_sp) = http_req_with_headers(
        &addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        format!(r#"{{"trace_id":"{t_cross}","name":"spoof","project_id":"tenant_b"}}"#).as_bytes(),
        &[("X-API-Key", "sk_tenant_a")],
    );
    assert_eq!(
        st_cross_sp, 403,
        "cross-tenant span write must be rejected before Multi-Raft: {body_cross_sp}"
    );
    let (st_cross_sc, body_cross_sc) = http_req_with_headers(
        &addr,
        "POST",
        "/?query=INSERT+INTO+scores+FORMAT+JSONEachRow",
        format!(r#"{{"trace_id":"{t_cross}","name":"acc","output_float":0.5,"tracer_project_id":"tenant_b"}}"#).as_bytes(),
        &[("X-API-Key", "sk_tenant_a")],
    );
    assert_eq!(
        st_cross_sc, 403,
        "cross-tenant score write must be rejected before Multi-Raft: {body_cross_sc}"
    );
    // Confirm ZERO spans were proposed to Multi-Raft from rejected calls!
    assert_eq!(dbs[0].stats().unwrap().total_spans, 0);

    // 5. `tenant_a_writer` writing an untagged span succeeds via Multi-Raft AND auto-stamps `project_id="tenant_a"`!
    let t_ok = TraceId::new_random().to_hex();
    let (st_ok, body_ok) = http_req_with_headers(
        &addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        format!(r#"{{"trace_id":"{t_ok}","name":"scoped_ok","start_time":"2026-06-06 12:00:00","model":"gpt-4o"}}"#).as_bytes(),
        &[("X-API-Key", "sk_tenant_a")],
    );
    assert_eq!(st_ok, 200, "tenant_a write must succeed: {body_ok}");
    assert_eq!(body_ok, "OK 1\n");

    wait_until(
        Duration::from_secs(5),
        "all 3 Multi-Raft replicas apply auto-stamped tenant_a span",
        || {
            dbs.iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 1)
        },
    );
    let tid_ok = TraceId::parse_flexible(&t_ok).unwrap();
    for db in &dbs {
        let sp = &db.get_trace_spans(&tid_ok).unwrap()[0];
        assert_eq!(
            sp.attributes.get("project_id").and_then(|v| v.as_str()),
            Some("tenant_a"),
            "Coordinator must auto-stamp single-tenant scope before Multi-Raft quorum commit"
        );
    }

    // 6. Verify Coordinator ClickHouse `?param_*` substitution + URL-decoded `default_format`!
    let (st_p, body_p) = http_req_with_headers(
        &addr,
        "GET",
        "/?query=SELECT+name,+project_id+FROM+spans+WHERE+project_id+%3D+{proj:String}&param_proj=tenant_a&default_format=JSON%43ompact",
        &[],
        &[("X-API-Key", "sk_analyst_ro")],
    );
    assert_eq!(
        st_p, 200,
        "Coordinator ClickHouse ?param_* + URL-decoded default_format must succeed: HTTP {st_p} {body_p}"
    );
    let pv = json::parse(&body_p).expect("parse JSONCompact response");
    assert_eq!(pv.get("rows").and_then(|v| v.as_i64()), Some(1));
    let first_row = pv
        .get("data")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|r| r.as_array())
        .expect("JSONCompact positional row");
    assert_eq!(first_row[0].as_str(), Some("scoped_ok"));
    assert_eq!(first_row[1].as_str(), Some("tenant_a"));

    coord.stop();
    shard0_http.stop();
    for n in &mr_nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

// ── Test 7 (P0-B + P0-D): Multi-Raft LWW Updates, LZ4 Chunked Snapshots & Delta Log ────────────

#[test]
fn test_07_multiraft_lww_updates_lz4_chunked_snapshot_and_delta_owned_traces() {
    let dir = make_temp_dir("t7_mr_lww_chunked_lz4");

    // Configure tiny `snapshot_chunk_bytes = 512` to force multi-chunk `InstallSnapshot` HTTP streaming!
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")))
                .with_snapshot_interval_entries(0)
                .with_snapshot_chunk_bytes(512);
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let peer_map = |nodes: &[Arc<MultiRaftClusterNode>], self_id: u64| -> HashMap<u64, String> {
        nodes
            .iter()
            .filter(|n| n.node_id() != self_id)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect()
    };
    let open_db = |base: &Path, node_id: u64| -> Arc<TrajectDb> {
        let mut cfg = DbConfig::new(base.join(format!("node_{node_id}")).join("db"));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        Arc::new(TrajectDb::open(cfg).expect("open db"))
    };

    let mut dbs = Vec::new();
    for node in &nodes {
        let db = open_db(&dir, node.node_id());
        let peers = peer_map(&nodes, node.node_id());
        node.add_shard(0, peers, db.clone(), None)
            .expect("attach shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let mut rmap = HashMap::new();
    rmap.insert(
        0,
        nodes
            .iter()
            .map(|n| {
                ShardReplicaEndpoint::new(
                    n.node_id(),
                    0,
                    format!("http://{}", n.addr()),
                    n.addr().to_string(),
                )
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(rmap, None, "localhost");

    // 1. [P0-B] Multi-Raft LWW span updates & tombstones (`_version: 1 -> 2` and `is_deleted: true`)!
    let tid_lww = TraceId::new_random();
    let sid_upd = SpanId::new_random();
    let sid_del = SpanId::new_random();

    let mk_lww = |tid: TraceId, sid: SpanId, name: &str, ver: u64, del: bool, payload: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("_version".into(), JsonValue::Int(ver as i64));
        if del {
            attrs.insert("is_deleted".into(), JsonValue::Bool(true));
        }
        Span {
            trace_id: tid,
            span_id: sid,
            name: name.into(),
            kind: SpanKind::Llm,
            output_text: payload.into(),
            attributes: attrs,
            ..Span::default()
        }
    };

    router
        .propose_span_batch_quorum(
            0,
            vec![
                mk_lww(tid_lww, sid_upd, "initial_v1", 1, false, "v1_out"),
                mk_lww(tid_lww, sid_del, "will_delete_v1", 1, false, "del_v1"),
            ],
            Duration::from_secs(5),
        )
        .expect("commit v1 spans");

    // Update `sid_upd` to `_version=2` AND soft-delete `sid_del` with `_version=2, is_deleted=true`!
    router
        .propose_span_batch_quorum(
            0,
            vec![
                mk_lww(tid_lww, sid_upd, "updated_v2", 2, false, "v2_out"),
                mk_lww(tid_lww, sid_del, "deleted_v2", 2, true, "del_v2"),
            ],
            Duration::from_secs(5),
        )
        .expect("commit v2 LWW update + tombstone");

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas apply Multi-Raft LWW update (updated_v2) and drop tombstoned span",
        || {
            dbs.iter().all(|db| {
                let sps = db.get_trace_spans(&tid_lww).unwrap_or_default();
                sps.len() == 1 && sps[0].span_id == sid_upd && sps[0].name == "updated_v2"
            })
        },
    );

    // 2. [P0-D] Verify append-only `owned_traces.state` delta log uses `+hex` lines BEFORE snapshot!
    let leader_owned_path = dir
        .join(format!("node_{}", nodes[leader_idx].node_id()))
        .join("multi_raft")
        .join("shard_0")
        .join("owned_traces.state");
    let pre_snap_log = fs::read_to_string(&leader_owned_path).expect("read owned_traces.state");
    assert!(
        pre_snap_log.lines().any(|l| l.starts_with('+')),
        "owned_traces.state must append `+hex` delta entries before snapshot compaction: {pre_snap_log}"
    );

    // 3. Stop lagging follower, write 25 distinct traces with >1 KiB payloads each (>25 KiB raw ->
    //    LZ4-compressed >2 KiB -> forces multiple 512-byte chunked `InstallSnapshot` HTTP requests!)
    let lag_idx = (leader_idx + 1) % 3;
    let lag_node_id = nodes[lag_idx].node_id();
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers = peer_map(&nodes, lag_node_id);

    nodes[lag_idx].stop();
    drop(dbs.remove(lag_idx));

    let mut expected_traces = HashSet::new();
    expected_traces.insert(tid_lww);
    for i in 0..25usize {
        let tid = TraceId::new_random();
        expected_traces.insert(tid);
        // Mixed-entropy payload so LZ4-compressed snapshot still spans many 512-byte chunks!
        let payload = format!("chunked_snap_trace_{i:03}_{:064x}_{:064x}_{}", i * 7919, i * 104729, "abcdefgh0123456789".repeat(12));
        router
            .propose_span_batch_quorum(
                0,
                vec![mk_lww(tid, SpanId::new_random(), &format!("chunk_sp_{i}"), 1, false, &payload)],
                Duration::from_secs(5),
            )
            .expect("commit chunked-snapshot span");
    }

    let active_leader = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != lag_idx)
        .find(|(_, n)| {
            n.shard_status(0)
                .map(|s| s.role == RaftRole::Leader)
                .unwrap_or(false)
        })
        .expect("find active leader")
        .1
        .clone();
    let snap_idx = active_leader
        .force_compact_snapshot(0)
        .expect("compact LZ4 snapshot");
    assert!(snap_idx >= 26);

    // Verify `owned_traces.state` was compacted (no `+`/`-` delta markers remaining after snapshot)!
    let active_owned_path = dir
        .join(format!("node_{}", active_leader.node_id()))
        .join("multi_raft")
        .join("shard_0")
        .join("owned_traces.state");
    let post_snap_owned = fs::read_to_string(&active_owned_path).expect("read compacted owned_traces");
    assert!(
        !post_snap_owned.lines().any(|l| l.starts_with('+') || l.starts_with('-')),
        "owned_traces.state must be compacted on snapshot: {post_snap_owned}"
    );
    assert_eq!(post_snap_owned.lines().count(), expected_traces.len());

    // Restart lagging follower -> receives LZ4-compressed multi-chunk `InstallSnapshot`!
    let mut restart_cfg =
        MultiRaftNodeConfig::new(lag_node_id, lag_addr, dir.join(format!("node_{lag_node_id}")))
            .with_snapshot_interval_entries(0)
            .with_snapshot_chunk_bytes(512);
    restart_cfg.heartbeat_ms = 35;
    restart_cfg.election_timeout_ms = 260;

    let restarted = {
        let mut spawned = None;
        for _ in 0..20 {
            match MultiRaftClusterNode::spawn(restart_cfg.clone()) {
                Ok(n) => {
                    spawned = Some(n);
                    break;
                }
                Err(_) => thread::sleep(Duration::from_millis(25)),
            }
        }
        spawned.expect("restart lagging follower")
    };
    let restarted_db = open_db(&dir, lag_node_id);
    restarted
        .add_shard(0, lag_peers, restarted_db.clone(), None)
        .expect("re-attach shard 0");

    wait_until(
        Duration::from_secs(8),
        "lagging follower catches up via LZ4 multi-chunk InstallSnapshot with 26 surviving spans",
        || {
            let st_ok = restarted
                .shard_status(0)
                .map(|s| s.snapshot_index >= snap_idx)
                .unwrap_or(false);
            let cnt = restarted_db.stats().map(|s| s.total_spans).unwrap_or(0);
            st_ok && cnt == 26
        },
    );

    let lww_sps = restarted_db.get_trace_spans(&tid_lww).unwrap();
    assert_eq!(lww_sps.len(), 1);
    assert_eq!(lww_sps[0].name, "updated_v2");

    restarted.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != lag_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_09_coordinator_3shard_ch_http_preserves_large_mixed_input_and_openai_tool_calls() {
    let base_dir = make_temp_dir("t9_coord_ch_mixed_input");
    let state_dir = base_dir.join("coord_state");

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let mut cfg = DbConfig::new(base_dir.join(format!("shard_{sid}")));
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open shard db");
        // Exercise both `can_move_native == true` (shards 0,1) and `can_move_native == false`
        // (shard 2 with a renamed spans extension column, taking `Span::from_json` instead of
        // `Span::from_json_owned_fast`).
        if sid == 2 {
            db.query("ALTER TABLE spans ADD COLUMN ch_ext_orig String")
                .expect("add ext col");
            db.query("ALTER TABLE spans RENAME COLUMN ch_ext_orig TO ch_ext_renamed")
                .expect("rename ext col");
        }
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(&state_dir);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let pad_2100 = "z".repeat(2100);
    let mixed_arr = format!(
        r#"[{{"role":"user","content":"{pad_2100}"}},{{"role":"assistant","content":null,"tool_calls":[{{"id":"call_1","type":"function","function":{{"name":"get_weather","arguments":"{{\"city\":\"Paris\"}}"}}}}]}},{{"type":"function_call","call_id":"c1","name":"get_weather","arguments":"{{}}"}},{{"type":"function_call_output","call_id":"c1","output":"18C"}}]"#
    );
    assert!(mixed_arr.len() >= 2048);

    // Send 18 traces so rows scatter across all 3 shards (including shard 2 with renamed extension).
    let mut tids = Vec::new();
    let mut ndjson = String::new();
    for i in 0..18usize {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        tids.push(tid.clone());
        ndjson.push_str(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"coord_ch_{i}","input":{mixed_arr}}}"#
        ));
        ndjson.push('\n');
    }

    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/?query=INSERT+INTO+spans+FORMAT+JSONEachRow",
        ndjson.as_bytes(),
    );
    assert_eq!(st, 200, "coordinator CH HTTP JSONEachRow failed: {resp}");

    for tid in &tids {
        let (st_t, body_t) = http_req(&coord_addr, "GET", &format!("/api/v1/traces/{tid}"), &[]);
        assert_eq!(st_t, 200, "GET trace {tid} failed: {body_t}");
        let tv = json::parse(&body_t).expect("parse trace json");
        let sp = &tv.get("spans").and_then(JsonValue::as_array).expect("spans")[0];
        let raw_in = sp
            .get("attributes")
            .and_then(|a| a.get("input"))
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("trace {tid}: attributes.input missing via coordinator CH HTTP"));
        assert!(
            raw_in.contains("get_weather") && raw_in.contains("18C"),
            "trace {tid}: attributes.input lost mixed items: {raw_in}"
        );
        let msgs = sp
            .get("input_messages")
            .and_then(JsonValue::as_array)
            .expect("input_messages");
        assert_eq!(msgs.len(), 2, "trace {tid}: expected 2 messages");
        let tcs = msgs[1]
            .get("tool_calls")
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("trace {tid}: nested OpenAI tool_calls missing"));
        assert_eq!(tcs.len(), 1);
        assert_eq!(tcs[0].get("id").and_then(JsonValue::as_str), Some("call_1"));
        assert_eq!(tcs[0].get("name").and_then(JsonValue::as_str), Some("get_weather"));
        assert_eq!(
            tcs[0].get("arguments").and_then(JsonValue::as_str),
            Some(r#"{"city":"Paris"}"#)
        );
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}
