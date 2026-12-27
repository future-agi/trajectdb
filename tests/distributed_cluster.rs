//! Integration test: Distributed Sharded TrajectDB Cluster!
//! - Spawns 3 live TrajectDB HTTP shard servers + 1 live Coordinator server
//! - Proves consistent-hash routing across all 3 shards
//! - Proves automatic live replica failover when Shard 0's primary endpoint is unreachable
//! - Proves parallel scatter-gather SQL execution & two-phase COUNT(*) merging
//! - Proves /healthz, /readyz, /api/v1/cluster/topology, and Prometheus /metrics
//! - Proves persistent 3-node Raft consensus leader failover + distributed DDSketch quantile merging.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::ddsketch::DdSketch;
use trajectdb::cluster::raft::RaftClusterGroup;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

fn http_req(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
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

#[test]
fn test_distributed_3_shard_cluster_scatter_gather_and_replica_failover() {
    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_cluster_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    // Spawn 3 live TrajectDB shards on ephemeral ports
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard db");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Grab an unused closed port to simulate a dead primary replica on Shard 0!
    let dead_port = {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        tmp.local_addr().unwrap().port()
    };
    let dead_endpoint = format!("http://127.0.0.1:{dead_port}");

    // Build ConsistentHashRing: Shard 0 has [dead_primary, live_replica] -> triggers failover!
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![dead_endpoint, format!("http://{}", shard_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    ring.add_shard(2, vec![format!("http://{}", shard_addrs[2])]);

    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    // 1. Health & topology probes on Coordinator and Shard 0
    let (st, body) = http_req(&coord_addr, "GET", "/healthz", &[]);
    assert_eq!(st, 200);
    assert!(body.contains("coordinator"));
    let (st, body) = http_req(&shard_addrs[0], "GET", "/readyz", &[]);
    assert_eq!(st, 200);
    assert!(body.contains("ready"));
    let (st, topo) = http_req(&coord_addr, "GET", "/api/v1/cluster/topology", &[]);
    assert_eq!(st, 200);
    assert!(topo.contains("\"shard_count\":3"));

    // 2. Ingest 60 traces (120 spans) through the Coordinator in a single batch!
    let mut spans_json = Vec::new();
    let mut sample_tids = Vec::new();
    for tr in 0..60usize {
        let tid = TraceId::new_random();
        sample_tids.push(tid);
        let root_id = SpanId::new_random();
        for s_idx in 0..2u32 {
            let sp = Span {
                trace_id: tid,
                span_id: if s_idx == 0 { root_id } else { SpanId::new_random() },
                parent_span_id: if s_idx == 0 { None } else { Some(root_id) },
                user_id: format!("user_{}", tr % 5),
                conversation_id: format!("conv_{}", tr % 10),
                agent_name: "DistributedAgent".into(),
                name: format!("step_{s_idx}"),
                kind: if s_idx == 0 { SpanKind::Llm } else { SpanKind::Tool },
                model: "claude-4-sonnet".into(),
                tool_name: if s_idx == 1 { "search".into() } else { String::new() },
                start_ns: 1_730_000_000_000_000_000 + (tr as u64 * 2 + s_idx as u64) * 1_000_000,
                end_ns: 1_730_000_000_000_000_000
                    + (tr as u64 * 2 + s_idx as u64) * 1_000_000
                    + 50_000_000,
                status: SpanStatus::Ok,
                input_tokens: 500,
                output_tokens: 100,
                cost_usd: 0.004,
                step_index: s_idx,
                ..Span::default()
            };
            spans_json.push(sp.to_json());
        }
    }
    let batch_payload = JsonValue::Array(spans_json).to_canonical_string();
    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        batch_payload.as_bytes(),
    );
    assert_eq!(st, 201, "batch ingest failed: {resp}");
    let v = json::parse(&resp).unwrap();
    assert_eq!(v.get("ingested").and_then(|x| x.as_i64()), Some(120));
    assert_eq!(
        v.get("shards_written").and_then(|x| x.as_i64()),
        Some(3),
        "60 random traces must distribute across all 3 shards"
    );

    // 3. Broadcast flush across all 3 shards
    let (st, flush_resp) = http_req(&coord_addr, "POST", "/api/v1/admin/flush", b"{}");
    assert_eq!(st, 200);
    assert!(flush_resp.contains("\"shards_acked\":3"));

    // 4. Verify scatter-gather cluster stats sum to exact 120 spans / 60 traces & every shard got work
    let (st, stats_resp) = http_req(&coord_addr, "GET", "/api/v1/stats", &[]);
    assert_eq!(st, 200);
    let sv = json::parse(&stats_resp).unwrap();
    assert_eq!(sv.get("total_spans").and_then(|x| x.as_i64()), Some(120));
    assert_eq!(sv.get("total_traces").and_then(|x| x.as_i64()), Some(60));
    let per_shard = sv.get("shards").and_then(|x| x.as_array()).unwrap();
    assert_eq!(per_shard.len(), 3);
    for sh in per_shard {
        let cnt = sh
            .get("stats")
            .and_then(|s| s.get("total_spans"))
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        assert!(cnt > 0, "every shard must hold a balanced subset of spans");
    }

    // 5. Parallel scatter-gather SQL with two-phase COUNT(*) merge!
    let q_count = r#"{"query":"SELECT COUNT(*) FROM spans"}"#;
    let (st, q_resp) = http_req(&coord_addr, "POST", "/api/v1/query", q_count.as_bytes());
    assert_eq!(st, 200, "scatter-gather count failed: {q_resp}");
    let qv = json::parse(&q_resp).unwrap();
    assert_eq!(qv.get("shards_queried").and_then(|x| x.as_i64()), Some(3));
    let rows = qv.get("rows").and_then(|x| x.as_array()).unwrap();
    assert_eq!(rows.len(), 1, "two-phase COUNT(*) merge must produce 1 row");
    assert_eq!(rows[0].get("COUNT(*)").and_then(|x| x.as_i64()), Some(120));

    // 6. Parallel scatter-gather trace listing across all 3 shards
    let q_traces = r#"{"query":"SELECT trace_id, agent_name FROM traces"}"#;
    let (st, tr_resp) = http_req(&coord_addr, "POST", "/api/v1/query", q_traces.as_bytes());
    assert_eq!(st, 200);
    let trv = json::parse(&tr_resp).unwrap();
    assert_eq!(trv.get("row_count").and_then(|x| x.as_i64()), Some(60));

    // 7. Direct point-routed trace tree lookup through Coordinator to owning shard
    let path = format!("/api/v1/traces/{}/tree", sample_tids[0].to_hex());
    let (st, tree_resp) = http_req(&coord_addr, "GET", &path, &[]);
    assert_eq!(st, 200, "routed trace lookup failed: {tree_resp}");
    assert!(tree_resp.contains("\"span_count\":2"));

    // 8. Verify Prometheus /metrics on Coordinator (including live replica_failovers > 0!) and Shard
    let (st, coord_metrics) = http_req(&coord_addr, "GET", "/metrics", &[]);
    assert_eq!(st, 200);
    assert!(coord_metrics.contains("trajectdb_coordinator_shards 3"));
    // The coordinator listener takes its connections from the process descriptor budget.
    assert!(coord_metrics.contains("# TYPE trajectdb_process_fd_budget gauge"));
    assert!(coord_metrics.contains("# TYPE trajectdb_process_fd_in_use gauge"));
    let failovers: u64 = coord_metrics
        .lines()
        .find(|l| l.starts_with("trajectdb_coordinator_replica_failovers_total "))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    assert!(
        failovers >= 1,
        "expected automatic replica failover metric >= 1, got metrics:\n{coord_metrics}"
    );

    let (st, shard_metrics) = http_req(&shard_addrs[0], "GET", "/metrics", &[]);
    assert_eq!(st, 200);
    assert!(shard_metrics.contains("trajectdb_spans_total"));
    assert!(shard_metrics.contains("trajectdb_merkle_dedup_ratio"));

    // Clean shutdown
    coord.stop();
    for h in shard_handles {
        h.stop();
    }

    // =========================================================================
    // 9. Persistent 3-Node Raft Consensus Failover + Multi-Shard DDSketch Merge
    // =========================================================================
    let raft_dir = base_dir.join("raft_group");
    let mut group =
        RaftClusterGroup::new(&[1, 2, 3], Some(&raft_dir)).expect("create 3-node raft");
    assert!(group.elect(1).expect("elect node 1"));
    assert_eq!(group.leader_id(), Some(1));
    for i in 0..10u64 {
        let idx = group
            .propose_and_replicate(format!("shard_op_{i}").into_bytes())
            .expect("commit op");
        assert_eq!(idx, i + 1);
    }
    // Simulate hard leader crash (kill node 1), elect node 2, continue committing with quorum 2/3!
    group.kill_node(1);
    assert!(group.elect(2).expect("elect node 2 after failover"));
    assert_eq!(group.leader_id(), Some(2));
    for i in 10..20u64 {
        let idx = group
            .propose_and_replicate(format!("post_failover_op_{i}").into_bytes())
            .expect("commit post failover");
        assert_eq!(idx, i + 1);
    }
    assert_eq!(group.nodes[&2].commit_index, 20);
    assert_eq!(group.nodes[&3].commit_index, 20);
    // Revive former leader node 1 and verify log catch-up!
    group.revive_node(1);
    group.sync_leader_to_followers(2).expect("catchup node 1");
    assert_eq!(group.nodes[&1].commit_index, 20);

    // Distributed DDSketch merge across 3 shards with exact relative accuracy <= 2%
    let mut s0 = DdSketch::new(0.01);
    let mut s1 = DdSketch::new(0.01);
    let mut s2 = DdSketch::new(0.01);
    for x in 1..=3000 {
        let v = x as f64;
        match x % 3 {
            0 => s0.add(v),
            1 => s1.add(v),
            _ => s2.add(v),
        }
    }
    // Serialize over wire as JSON and merge at coordinator
    let mut merged = DdSketch::from_json(&s0.to_json());
    merged.merge(&DdSketch::from_json(&s1.to_json()));
    merged.merge(&DdSketch::from_json(&s2.to_json()));
    assert_eq!(merged.len(), 3000);
    let p50 = merged.quantile(0.50);
    let p95 = merged.quantile(0.95);
    let p99 = merged.quantile(0.99);
    assert!((p50 - 1500.0).abs() / 1500.0 < 0.02, "p50={p50}");
    assert!((p95 - 2850.0).abs() / 2850.0 < 0.02, "p95={p95}");
    assert!((p99 - 2970.0).abs() / 2970.0 < 0.02, "p99={p99}");

    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_plus_trace_id_routes_and_replays_through_four_shard_coordinator() {
    use trajectdb::cluster::sharding::canonical_shard_key;

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_plus_tid_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    let mut shard_handles = Vec::new();
    let mut ring = ConsistentHashRing::new(128);
    for sid in 0..4u32 {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}"))))
            .expect("open shard db");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", h.addr)]);
        shard_handles.push(h);
    }

    // A '+' trace id whose %2B form and literal form hash to different shards, so a
    // coordinator that hashes the raw path segment would route the replay to the wrong shard.
    let shard_of = |key: &str| ring.route(&canonical_shard_key(key)).map(|g| g.shard_id);
    let replay_suffix = (2026..2026 + 256)
        .find(|n| {
            shard_of(&format!("checkout%2Bretry-{n}")) != shard_of(&format!("checkout+retry-{n}"))
        })
        .expect("some '+' trace id must route differently from its %2B form");
    let replay_lit = format!("checkout+retry-{replay_suffix}");
    let replay_enc = format!("checkout%2Bretry-{replay_suffix}");

    let coord = spawn_coordinator(ring.clone(), "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let hex_id = "0123456789abcdef0123456789abcdef";
    let mut spans = vec![
        r#"{"trace_id":"checkout+retry-2026","span_id":"1111111111111111","name":"plus-run"}"#
            .to_string(),
        r#"{"trace_id":"checkout retry-2026","span_id":"2222222222222222","name":"space-run"}"#
            .to_string(),
        format!(r#"{{"trace_id":"{hex_id}","span_id":"4444444444444444","name":"hex-run"}}"#),
    ];
    if replay_lit != "checkout+retry-2026" {
        spans.push(format!(
            r#"{{"trace_id":"{replay_lit}","span_id":"5555555555555555","name":"replay-run"}}"#
        ));
    }
    let batch = format!("[{}]", spans.join(","));
    let (st, resp) = http_req(&coord_addr, "POST", "/api/v1/spans/batch", batch.as_bytes());
    assert_eq!(st, 201, "batch ingest failed: {resp}");

    let tree = |path: &str| -> (u16, Option<String>, Option<String>) {
        let (st, body) = http_req(&coord_addr, "GET", path, &[]);
        let v = json::parse(&body).unwrap_or(JsonValue::Null);
        let tid = v.get("trace_id").and_then(|x| x.as_str()).map(String::from);
        let root = v
            .get("roots")
            .and_then(|r| r.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("span"))
            .and_then(|s| s.get("name"))
            .and_then(|n| n.as_str())
            .map(String::from);
        (st, tid, root)
    };

    // Check 1 and 7a: literal and %2B forms reach the '+' trace.
    for path in [
        "/api/v1/traces/checkout+retry-2026/tree",
        "/api/v1/traces/checkout%2Bretry-2026/tree",
    ] {
        let (st, tid, root) = tree(path);
        assert_eq!(st, 200, "{path}");
        assert_eq!(tid.as_deref(), Some("checkout+retry-2026"), "{path}");
        assert_eq!(root.as_deref(), Some("plus-run"), "{path}");
    }
    // Check 7b: %20 reaches the space trace.
    let (st, _, root) = tree("/api/v1/traces/checkout%20retry-2026/tree");
    assert_eq!(st, 200);
    assert_eq!(root.as_deref(), Some("space-run"));
    // Check 7c: a 32-hex trace id still routes.
    let (st, _, root) = tree(&format!("/api/v1/traces/{hex_id}/tree"));
    assert_eq!(st, 200);
    assert_eq!(root.as_deref(), Some("hex-run"));
    // Check 7d: ClickHouse HTTP still answers.
    let (st, body) = http_req(&coord_addr, "GET", "/?query=SELECT+1", &[]);
    assert_eq!(st, 200, "{body}");
    assert_eq!(body.trim(), "1");

    // Replay: the %2B and literal forms reach the same shard and the same checkpoint.
    let replay = |id: &str| -> (u16, JsonValue) {
        let (st, body) = http_req(&coord_addr, "POST", &format!("/api/v1/replay/{id}/1"), &[]);
        (st, json::parse(&body).unwrap_or(JsonValue::String(body)))
    };
    let (st_enc, enc) = replay(&replay_enc);
    let (st_lit, lit) = replay(&replay_lit);
    assert_eq!(st_enc, 200, "encoded replay: {enc:?}");
    assert_eq!(st_lit, 200, "literal replay: {lit:?}");
    let checkpoint = |v: &JsonValue, key: &str| {
        v.get("checkpoint")
            .and_then(|c| c.get(key))
            .and_then(|x| x.as_str())
            .map(String::from)
    };
    assert_eq!(checkpoint(&enc, "trace_id"), checkpoint(&lit, "trace_id"));
    assert!(checkpoint(&enc, "trace_id").is_some(), "{enc:?}");
    assert_eq!(checkpoint(&enc, "span_id"), checkpoint(&lit, "span_id"));
    assert!(checkpoint(&enc, "span_id").is_some(), "{enc:?}");

    drop(coord);
    drop(shard_handles);
    let _ = fs::remove_dir_all(&base_dir);
}

/// on a single node: a literal '+' in a trace path segment names the '+' trace on every
/// trace route (GET, /spans, /cache, /tree, DELETE, replay) and is never read as a space.
#[test]
fn test_plus_trace_id_single_node_get_spans_cache_delete() {
    fn get_json(addr: &str, path: &str) -> (u16, JsonValue) {
        let (st, body) = http_req(addr, "GET", path, &[]);
        (st, json::parse(&body).unwrap_or(JsonValue::String(body)))
    }
    fn str_field(v: &JsonValue, key: &str) -> Option<String> {
        v.get(key).and_then(|x| x.as_str()).map(String::from)
    }
    fn span_names(spans: Option<&JsonValue>) -> Vec<String> {
        spans
            .and_then(|s| s.as_array())
            .map(|arr| arr.iter().filter_map(|s| str_field(s, "name")).collect())
            .unwrap_or_default()
    }
    // (status, trace_id, root span name) of GET <path>/tree.
    fn tree(addr: &str, path: &str) -> (u16, Option<String>, Option<String>) {
        let (st, v) = get_json(addr, path);
        let root = v
            .get("roots")
            .and_then(|r| r.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("span"))
            .and_then(|s| str_field(s, "name"));
        (st, str_field(&v, "trace_id"), root)
    }
    fn spawn_with(dir: &std::path::Path, spans: &[&str]) -> trajectdb::server::http::ServerHandle {
        let db = TrajectDb::open(DbConfig::new(dir)).expect("open db");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn http");
        let batch = format!("[{}]", spans.join(","));
        let (st, resp) = http_req(&h.addr, "POST", "/api/v1/spans/batch", batch.as_bytes());
        assert_eq!(st, 201, "batch ingest failed: {resp}");
        h
    }

    const PLUS_SPAN: &str =
        r#"{"trace_id":"checkout+retry-2026","span_id":"1111111111111111","name":"plus-run"}"#;
    const SPACE_SPAN: &str =
        r#"{"trace_id":"checkout retry-2026","span_id":"2222222222222222","name":"space-run"}"#;
    const PLUS: &str = "/api/v1/traces/checkout+retry-2026";
    let hex_id = "0123456789abcdef0123456789abcdef";
    let hex_span =
        format!(r#"{{"trace_id":"{hex_id}","span_id":"4444444444444444","name":"hex-run"}}"#);

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_plus_tid_single_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    // Both traces of the ticket's repro on one fresh local server.
    let server = spawn_with(&base_dir.join("both"), &[PLUS_SPAN, SPACE_SPAN, hex_span.as_str()]);
    let addr = server.addr.clone();

    // Check 1 and 7a: the literal '+' and %2B forms open the '+' trace's tree.
    for path in [format!("{PLUS}/tree"), "/api/v1/traces/checkout%2Bretry-2026/tree".into()] {
        let (st, tid, root) = tree(&addr, &path);
        assert_eq!(st, 200, "{path}");
        assert_eq!(tid.as_deref(), Some("checkout+retry-2026"), "{path}");
        assert_eq!(root.as_deref(), Some("plus-run"), "{path}");
    }
    // Check 7b and 7c: %20 opens the space trace and a 32-hex trace ID still opens.
    let (st, tid, root) = tree(&addr, "/api/v1/traces/checkout%20retry-2026/tree");
    assert_eq!(st, 200);
    assert_eq!(tid.as_deref(), Some("checkout retry-2026"));
    assert_eq!(root.as_deref(), Some("space-run"));
    let (st, _, root) = tree(&addr, &format!("/api/v1/traces/{hex_id}/tree"));
    assert_eq!(st, 200);
    assert_eq!(root.as_deref(), Some("hex-run"));

    // Check 2: GET by ID, /spans and /cache resolve the literal '+' to the '+' trace.
    let (st, v) = get_json(&addr, PLUS);
    assert_eq!(st, 200, "{v:?}");
    assert_eq!(str_field(&v, "trace_id").as_deref(), Some("checkout+retry-2026"));
    assert_eq!(v.get("span_count").and_then(|x| x.as_i64()), Some(1), "{v:?}");
    assert_eq!(span_names(v.get("spans")), ["plus-run"]);
    let (st, v) = get_json(&addr, &format!("{PLUS}/spans"));
    assert_eq!(st, 200, "{v:?}");
    assert_eq!(span_names(Some(&v)), ["plus-run"]);
    let spans = v.as_array().expect("/spans returns an array");
    assert_eq!(str_field(&spans[0], "trace_id").as_deref(), Some("checkout+retry-2026"));
    let (st, v) = get_json(&addr, &format!("{PLUS}/cache"));
    assert_eq!(st, 200, "{v:?}");
    assert!(v.get("turns_analyzed").is_some(), "{v:?}");

    // Check 4: DELETE with a literal '+' purges the '+' trace and leaves the space trace.
    let (st, body) = http_req(&addr, "DELETE", PLUS, &[]);
    assert_eq!(st, 200, "DELETE {PLUS}: {body}");
    let purged = json::parse(&body).unwrap();
    assert_eq!(purged.get("spans_purged").and_then(|x| x.as_i64()), Some(1), "{body}");
    let (st, v) = get_json(&addr, PLUS);
    assert_eq!(st, 404, "the '+' trace must be gone: {v:?}");
    let (st, v) = get_json(&addr, &format!("{PLUS}/cache"));
    assert_eq!(st, 404, "the '+' trace must be gone: {v:?}");
    let (st, v) = get_json(&addr, "/api/v1/traces/checkout%20retry-2026");
    assert_eq!(st, 200, "{v:?}");
    assert_eq!(str_field(&v, "trace_id").as_deref(), Some("checkout retry-2026"));
    assert_eq!(v.get("span_count").and_then(|x| x.as_i64()), Some(1), "{v:?}");
    assert_eq!(span_names(v.get("spans")), ["space-run"]);
    drop(server);

    // Check 3: a fresh data dir holding only the '+' trace. Reading '+' as a space would find
    // no trace and return 404 on every route.
    let server = spawn_with(&base_dir.join("plus_only"), &[PLUS_SPAN]);
    let (st, tid, root) = tree(&server.addr, &format!("{PLUS}/tree"));
    assert_eq!(st, 200);
    assert_eq!(tid.as_deref(), Some("checkout+retry-2026"));
    assert_eq!(root.as_deref(), Some("plus-run"));
    let (st, v) = get_json(&server.addr, PLUS);
    assert_eq!(st, 200, "{v:?}");
    assert_eq!(span_names(v.get("spans")), ["plus-run"]);
    for route in ["spans", "cache"] {
        let (st, v) = get_json(&server.addr, &format!("{PLUS}/{route}"));
        assert_eq!(st, 200, "{route}: {v:?}");
    }
    // Check 5: replay of the %2B and literal forms checkpoints the same span of the '+' trace.
    // With no space trace stored, reading '+' as a space would give 404 instead.
    let replay = |id: &str| -> (u16, Option<String>, Option<String>) {
        let (st, body) = http_req(&server.addr, "POST", &format!("/api/v1/replay/{id}/1"), &[]);
        let v = json::parse(&body).unwrap_or(JsonValue::String(body));
        let cp = v.get("checkpoint");
        (
            st,
            cp.and_then(|c| str_field(c, "trace_id")),
            cp.and_then(|c| str_field(c, "span_id")),
        )
    };
    let enc = replay("checkout%2Bretry-2026");
    let lit = replay("checkout+retry-2026");
    assert_eq!(enc.0, 200, "{enc:?}");
    assert!(enc.1.is_some() && enc.2.is_some(), "{enc:?}");
    assert_eq!(lit, enc);
    drop(server);

    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_live_zero_downtime_online_shard_rebalance() {
    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_rebalance_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    // 1. Spawn initial 2-shard cluster + Coordinator
    let db0 = TrajectDb::open(DbConfig::new(base_dir.join("shard_0"))).unwrap();
    let h0 = spawn_server(db0, "127.0.0.1:0", 8).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(base_dir.join("shard_1"))).unwrap();
    let h1 = spawn_server(db1, "127.0.0.1:0", 8).unwrap();

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", h0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", h1.addr)]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let coord_addr = coord.addr.clone();

    let make_trace_spans = |tr_idx: usize, count: u32| -> Vec<JsonValue> {
        let tid = TraceId::new_random();
        let root_id = SpanId::new_random();
        (0..count)
            .map(|s_idx| {
                Span {
                    trace_id: tid,
                    span_id: if s_idx == 0 {
                        root_id
                    } else {
                        SpanId::new_random()
                    },
                    parent_span_id: if s_idx == 0 { None } else { Some(root_id) },
                    user_id: format!("user_{}", tr_idx % 8),
                    conversation_id: format!("conv_{}", tr_idx % 12),
                    agent_name: "RebalanceAgent".into(),
                    name: format!("step_{s_idx}"),
                    kind: if s_idx == 0 {
                        SpanKind::Llm
                    } else {
                        SpanKind::Tool
                    },
                    model: "gpt-5.4".into(),
                    start_ns: 1_735_000_000_000_000_000 + (tr_idx as u64 * 10 + s_idx as u64) * 1_000_000,
                    end_ns: 1_735_000_000_000_000_000
                        + (tr_idx as u64 * 10 + s_idx as u64) * 1_000_000
                        + 25_000_000,
                    status: SpanStatus::Ok,
                    input_tokens: 400,
                    output_tokens: 80,
                    cost_usd: 0.002,
                    step_index: s_idx,
                    ..Span::default()
                }
                .to_json()
            })
            .collect()
    };

    // 2. Seed 40 traces x 3 spans = 120 spans on the 2-shard cluster
    let mut initial_spans = Vec::new();
    for tr in 0..40usize {
        initial_spans.extend(make_trace_spans(tr, 3));
    }
    let seed_body = JsonValue::Array(initial_spans).to_canonical_string();
    let (st, resp) = http_req(&coord_addr, "POST", "/api/v1/spans/batch", seed_body.as_bytes());
    assert_eq!(st, 201, "seed ingest failed: {resp}");
    let (st, _) = http_req(&coord_addr, "POST", "/api/v1/admin/flush", b"{}");
    assert_eq!(st, 200);

    // 3. Bring up brand-new 3rd shard (shard_id = 2)
    let db2 = TrajectDb::open(DbConfig::new(base_dir.join("shard_2"))).unwrap();
    let h2 = spawn_server(db2, "127.0.0.1:0", 8).unwrap();
    let shard2_addr = h2.addr.clone();

    // 4. Spawn continuous background writer ingesting 20 more traces x 3 spans = 60 spans
    //    concurrently WITH the live online shard rebalance!
    let writer_coord = coord_addr.clone();
    let writer = std::thread::spawn(move || -> Result<(), String> {
        for tr in 40..60usize {
            let batch = make_trace_spans(tr, 3);
            let payload = JsonValue::Array(batch).to_canonical_string();
            let (st, body) = http_req(
                &writer_coord,
                "POST",
                "/api/v1/spans/batch",
                payload.as_bytes(),
            );
            if st != 201 {
                return Err(format!("concurrent write {tr} failed HTTP {st}: {body}"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    });

    // Give background writer a tiny head start so writes overlap Preparing/Backfilling/Cutover
    std::thread::sleep(Duration::from_millis(5));

    // 5. Trigger LIVE ZERO-DOWNTIME ONLINE REBALANCE adding shard_id = 2!
    let rebal_req = format!(
        r#"{{"shard_id":2,"endpoints":["http://{shard2_addr}"],"prune_source":true}}"#
    );
    let (st, rebal_resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        rebal_req.as_bytes(),
    );
    assert_eq!(st, 200, "live rebalance failed HTTP {st}: {rebal_resp}");
    let rv = json::parse(&rebal_resp).expect("parse rebalance response");
    assert_eq!(rv.get("phase").and_then(|v| v.as_str()), Some("COMMITTED"));
    assert_eq!(
        rv.get("dual_write_active").and_then(|v| v.as_bool()),
        Some(false)
    );
    assert!(
        rv.get("traces_migrated").and_then(|v| v.as_u64()).unwrap_or(0) > 0,
        "expected >0 traces migrated to shard 2: {rebal_resp}"
    );
    assert!(
        rv.get("source_traces_pruned")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0,
        "expected >0 migrated traces pruned from source shards: {rebal_resp}"
    );

    // 6. Wait for background writer -> assert ZERO failed writes!
    writer
        .join()
        .expect("writer thread panicked")
        .expect("zero-downtime concurrent writer encountered an error");

    // 7. Flush all 3 shards & verify EXACT span count = 180 (ZERO lost spans, ZERO duplicates!)
    let (st, flush_resp) = http_req(&coord_addr, "POST", "/api/v1/admin/flush", b"{}");
    assert_eq!(st, 200);
    assert!(flush_resp.contains("\"shards_acked\":3"), "{flush_resp}");

    let q_count = br#"{"query":"SELECT COUNT(*) AS cnt FROM spans"}"#;
    let (st, q_resp) = http_req(&coord_addr, "POST", "/api/v1/query", q_count);
    assert_eq!(st, 200, "count query failed: {q_resp}");
    let qv = json::parse(&q_resp).unwrap();
    assert_eq!(qv.get("shards_queried").and_then(|x| x.as_i64()), Some(3));
    let total_cnt = qv
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.get("cnt"))
        .and_then(|x| x.as_i64());
    assert_eq!(
        total_cnt,
        Some(180),
        "expected exact 180 spans after live zero-downtime rebalance (zero loss, zero duplicates), got: {q_resp}"
    );

    // 8. Query each shard directly to confirm shard_2 owns a balanced share AND sum == 180 exact!
    let mut shard_counts = Vec::new();
    for addr in [&h0.addr, &h1.addr, &h2.addr] {
        let (st, r) = http_req(addr, "POST", "/api/v1/query", q_count);
        assert_eq!(st, 200);
        let v = json::parse(&r).unwrap();
        let c = v
            .get("rows")
            .and_then(|x| x.as_array())
            .and_then(|a| a.first())
            .and_then(|row| row.get("cnt"))
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        shard_counts.push(c);
    }
    assert_eq!(
        shard_counts.iter().sum::<i64>(),
        180,
        "sum across shards must be exact 180: {shard_counts:?}"
    );
    assert!(
        shard_counts[2] >= 15,
        "new shard 2 should own a healthy slice of spans: {shard_counts:?}"
    );

    // 9. Verify status, topology, and Prometheus metrics
    let (st, status_resp) = http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[]);
    assert_eq!(st, 200);
    assert!(status_resp.contains("\"COMMITTED\""), "{status_resp}");
    let (st, topo) = http_req(&coord_addr, "GET", "/api/v1/cluster/topology", &[]);
    assert_eq!(st, 200);
    assert!(topo.contains("\"shard_count\":3"), "{topo}");
    let (st, metrics) = http_req(&coord_addr, "GET", "/metrics", &[]);
    assert_eq!(st, 200);
    assert!(metrics.contains("trajectdb_coordinator_rebalance_active 0"));

    // Duplicate shard_id must be rejected cleanly with 409 Conflict
    let (st_dup, _) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        rebal_req.as_bytes(),
    );
    assert_eq!(st_dup, 409);

    coord.stop();
    h0.stop();
    h1.stop();
    h2.stop();
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_coordinator_reference_tables_and_lake_sources_read_single_shard() {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};
    use trajectdb::storage::external_lake::ExternalAccessPolicy;
    use trajectdb::storage::iceberg::export_iceberg_v2_local;
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_coord_ref_tables_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    // Seed shared external Parquet (2 rows) and Iceberg (2 rows) files visible to every shard.
    let pq_path = lake_root.join("evals.parquet");
    let cols = vec!["eval_id".to_string(), "label".to_string()];
    let rows = vec![
        vec![
            JsonValue::String("e1".into()),
            JsonValue::String("pass".into()),
        ],
        vec![
            JsonValue::String("e2".into()),
            JsonValue::String("fail".into()),
        ],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();
    let ice_dir = lake_root.join("ice_evals");
    export_iceberg_v2_local(&ice_dir, "ice_evals", &cols, &rows).unwrap();

    // Spawn 3 shards (all with the same local lake root) + default Coordinator (no broadcast-dimension-tables).
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let cfg = DbConfig::new(&sdir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
        let db = TrajectDb::open(cfg).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_coord_admin".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create admin role");
        db.create_role(RoleDef {
            role_name: "scoped_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into(), "ext_evals".into()]),
            api_key: Some("key_scoped_reader".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create scoped_reader role");
        db.create_policy(RlsPolicy {
            policy_name: "scoped_reader_tenant_default".into(),
            table_name: "*".into(),
            role_name: "scoped_reader".into(),
            filter_column: "user_id".into(),
            filter_value: "default".into(),
            created_ns: now_unix_nanos(),
        })
        .expect("create scoped_reader tenant RLS policy");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let http_req_key = |method: &str, path: &str, api_key: &str, body: &[u8]| -> (u16, String) {
        let mut stream = TcpStream::connect(&coord_addr).expect("connect http");
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {coord_addr}\r\nX-API-Key: {api_key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        if !body.is_empty() {
            stream.write_all(body).unwrap();
        }
        stream.flush().unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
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
    };
    let query_json_as = |sql: &str, api_key: &str| -> JsonValue {
        let payload = format!(r#"{{"query":"{}"}}"#, sql.replace('"', "\\\""));
        let (st, body) = http_req_key("POST", "/api/v1/query", api_key, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };
    let query_json = |sql: &str| -> JsonValue { query_json_as(sql, "key_coord_admin") };
    let first_int = |v: &JsonValue| -> i64 {
        let row = v
            .get("rows")
            .and_then(|r| r.as_array())
            .and_then(|rows| rows.first())
            .expect("expected at least one result row");
        if let Some(obj) = row.as_object() {
            obj.values()
                .find_map(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
                .expect("expected integer count value in row object")
        } else if let Some(arr) = row.as_array() {
            arr.first()
                .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
                .expect("expected integer count value in row array")
        } else {
            panic!("unexpected row shape: {row:?}");
        }
    };

    // Positive control: 6 sharded spans spread across 3 shards still sum to 6.
    let mut spans_json = Vec::new();
    for i in 0..6usize {
        let tid = TraceId::new_random();
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            user_id: "default".into(),
            name: format!("exp_span_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        sp.attributes
            .insert("experiment_id".into(), JsonValue::String("exp-ref-1".into()));
        sp.attributes.insert(
            "eval_id".into(),
            JsonValue::String(if i % 2 == 0 { "e1" } else { "e2" }.into()),
        );
        spans_json.push(sp.to_json());
    }
    let batch_body = JsonValue::Array(spans_json).to_canonical_string();
    let (st, body) = http_req_key(
        "POST",
        "/api/v1/spans/batch",
        "key_coord_admin",
        batch_body.as_bytes(),
    );
    assert_eq!(st, 201, "span batch failed: {body}");
    assert_eq!(first_int(&query_json("SELECT count(*) FROM spans")), 6);

    // 1. POST one experiment through coordinator -> SELECT count(*) and SELECT * must return 1 row (not 3).
    let (st, body) = http_req_key(
        "POST",
        "/api/v1/experiments",
        "key_coord_admin",
        br#"{"experiment_id":"exp-ref-1","name":"baseline-eval","model_version":"v1"}"#,
    );
    assert!(
        (200..300).contains(&st),
        "POST /api/v1/experiments failed ({st}): {body}"
    );
    assert_eq!(
        first_int(&query_json("SELECT count(*) FROM experiments")),
        1,
        "SELECT count(*) FROM experiments must return 1 across 3 shards"
    );
    let exp_rows = query_json("SELECT experiment_id FROM experiments");
    assert_eq!(
        exp_rows.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(1),
        "SELECT experiment_id FROM experiments must return 1 row (got {exp_rows:?})"
    );

    // 2. POST one RL generation through coordinator -> SELECT count(*) FROM generations must return 1.
    let (st, body) = http_req_key(
        "POST",
        "/api/v1/rl/generations",
        "key_coord_admin",
        br#"{"generation_id":"gen-ref-1","policy_version":"p1"}"#,
    );
    assert!(
        (200..300).contains(&st),
        "POST /api/v1/rl/generations failed ({st}): {body}"
    );
    assert_eq!(
        first_int(&query_json("SELECT count(*) FROM generations")),
        1,
        "SELECT count(*) FROM generations must return 1 across 3 shards"
    );

    // 3. External parquet() and iceberg() table functions must read 2 rows (not 6).
    let pq_uri = format!("file://{}", pq_path.display());
    assert_eq!(
        first_int(&query_json(&format!(
            "SELECT count(*) FROM parquet('{pq_uri}')"
        ))),
        2,
        "parquet() must return 2 rows across 3 shards"
    );
    let ice_uri = format!("file://{}", ice_dir.display());
    assert_eq!(
        first_int(&query_json(&format!(
            "SELECT count(*) FROM iceberg('{ice_uri}')"
        ))),
        2,
        "iceberg() must return 2 rows across 3 shards"
    );

    // 4. Registered lake external table must return 2 rows (not 6) for both admin AND RBAC-scoped reader.
    let reg_body = format!(
        r#"{{"name":"ext_evals","format":"parquet","location":"{pq_uri}","tenant_id":"default"}}"#
    );
    let (st, body) = http_req_key(
        "POST",
        "/api/v1/lake/external-tables",
        "key_coord_admin",
        reg_body.as_bytes(),
    );
    assert!(
        (200..300).contains(&st),
        "POST /api/v1/lake/external-tables failed ({st}): {body}"
    );
    assert_eq!(
        first_int(&query_json("SELECT count(*) FROM ext_evals")),
        2,
        "registered external lake table must return 2 rows across 3 shards"
    );
    assert_eq!(
        first_int(&query_json_as(
            "SELECT count(*) FROM ext_evals",
            "key_scoped_reader"
        )),
        2,
        "RBAC-scoped reader querying registered external lake table must still read single shard (2 rows)"
    );

    // 5. Sharded-to-reference JOINs (`spans JOIN experiments` and RBAC-scoped `spans JOIN ext_evals`).
    let join_res = query_json(
        "SELECT e.name, count(*) FROM spans s JOIN experiments e ON s.attributes['experiment_id'] = e.experiment_id GROUP BY e.name",
    );
    let join_rows = join_res
        .get("rows")
        .and_then(|r| r.as_array())
        .expect("join rows");
    assert_eq!(join_rows.len(), 1, "expected 1 grouped experiment row: {join_res:?}");
    let join_cnt = join_rows[0]
        .as_object()
        .and_then(|obj| {
            obj.iter()
                .find(|(k, _)| k.to_ascii_lowercase().contains("count"))
                .and_then(|(_, v)| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
        })
        .expect("join count");
    assert_eq!(
        join_cnt, 6,
        "spans JOIN experiments must return 6 (not 3x=18)"
    );

    let ext_join_res = query_json_as(
        "SELECT e.label, count(*) FROM spans s JOIN ext_evals e ON s.attributes['eval_id'] = e.eval_id GROUP BY e.label",
        "key_scoped_reader",
    );
    let ext_join_rows = ext_join_res
        .get("rows")
        .and_then(|r| r.as_array())
        .expect("ext join rows");
    let ext_join_sum: i64 = ext_join_rows
        .iter()
        .map(|row| {
            row.as_object()
                .and_then(|obj| {
                    obj.iter()
                        .find(|(k, _)| k.to_ascii_lowercase().contains("count"))
                        .and_then(|(_, v)| v.as_i64().or_else(|| v.as_f64().map(|f| f as i64)))
                })
                .expect("ext join count")
        })
        .sum();
    assert_eq!(
        ext_join_sum, 6,
        "RBAC-scoped spans JOIN ext_evals must sum to 6 (not 3x=18): {ext_join_res:?}"
    );

    // 6. CTE over system.* must NOT be misclassified as a reference source (stays refused with 400).
    let (st_sys_cte, _) = http_req_key(
        "POST",
        "/api/v1/query",
        "key_coord_admin",
        br#"{"query":"WITH c AS (SELECT name FROM system.tables) SELECT name FROM c"}"#,
    );
    assert_eq!(
        st_sys_cte, 400,
        "CTE over system.tables must still be refused with 400 on multi-shard coordinator"
    );

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

fn pick_trace_ids_per_shard(ring: &ConsistentHashRing, num_shards: u32, per_shard: usize) -> Vec<TraceId> {
    let mut counts = vec![0usize; num_shards as usize];
    let mut picked = Vec::with_capacity(num_shards as usize * per_shard);
    let mut nonce: u128 = 0x1000_0000_0000_0001;
    while counts.iter().any(|&c| c < per_shard) {
        let hex = format!("{nonce:032x}");
        let tid = TraceId::from_hex(&hex).expect("valid trace id hex");
        if let Some(sh) = ring.route(&tid.to_hex()) {
            let sid = sh.shard_id as usize;
            if sid < counts.len() && counts[sid] < per_shard {
                counts[sid] += 1;
                picked.push(tid);
            }
        }
        nonce += 1;
    }
    picked
}

fn http_req_headers(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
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
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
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

fn first_int_val(v: &JsonValue) -> i64 {
    let row = v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|rows| rows.first())
        .expect("expected at least one result row");
    if let Some(obj) = row.as_object() {
        obj.values()
            .find_map(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
            .expect("expected integer value in row object")
    } else if let Some(arr) = row.as_array() {
        arr.first()
            .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
            .expect("expected integer value in row array")
    } else {
        panic!("unexpected row shape: {row:?}");
    }
}

#[test]
fn test_coordinator_experiment_named_scatters_across_shards() {
    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_coord_exp_named_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard db");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let exp1_tids = pick_trace_ids_per_shard(&ring, 3, 3); // 9 traces (3 per shard)
    let exp2_tids = pick_trace_ids_per_shard(&ring, 3, 1); // 3 traces (different hexes below)
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let mut spans_json = Vec::new();
    for (i, tid) in exp1_tids.iter().enumerate() {
        let sp = Span {
            trace_id: *tid,
            span_id: SpanId::new_random(),
            name: format!("exp1_span_{i}"),
            experiment_id: "exp-1".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        spans_json.push(sp.to_json());
    }
    for (i, base_tid) in exp2_tids.iter().enumerate() {
        // Distinct trace_id for exp-2 so it cannot overlap exp-1.
        let mut bytes = base_tid.0;
        bytes[0] ^= 0xff;
        let tid2 = TraceId(bytes);
        let sp = Span {
            trace_id: tid2,
            span_id: SpanId::new_random(),
            name: format!("exp2_span_{i}"),
            experiment_id: "exp-2".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        spans_json.push(sp.to_json());
    }
    let batch_body = JsonValue::Array(spans_json).to_canonical_string();
    let (st, body) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        batch_body.as_bytes(),
    );
    assert_eq!(st, 201, "span batch failed ({st}): {body}");

    for (i, tid) in exp1_tids.iter().enumerate() {
        let sc_body = format!(
            r#"{{"score_id":"sc_exp1_{i}","trace_id":"{}","name":"accuracy","value_num":{}}}"#,
            tid.to_hex(),
            (i as f64) * 0.1
        );
        let (st, body) = http_req_headers(
            &coord_addr,
            "POST",
            "/api/v1/scores",
            &[],
            sc_body.as_bytes(),
        );
        assert!((200..300).contains(&st), "score write failed ({st}): {body}");
    }

    let query_json = |sql: &str| -> JsonValue {
        let payload = format!(r#"{{"query":{}}}"#, JsonValue::String(sql.to_string()).to_canonical_string());
        let (st, body) = http_req_headers(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &[],
            payload.as_bytes(),
        );
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };

    // 1. SELECT count(*) and SELECT trace_id FROM experiment('exp-1') must scatter across all 3 shards.
    assert_eq!(
        first_int_val(&query_json("SELECT count(*) FROM experiment('exp-1')")),
        9,
        "experiment('exp-1') must return all 9 traces across 3 shards"
    );
    let exp_rows = query_json("SELECT trace_id FROM experiment('exp-1') ORDER BY trace_id");
    assert_eq!(
        exp_rows.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(9),
        "SELECT trace_id FROM experiment('exp-1') must return all 9 rows: {exp_rows:?}"
    );

    // 2. Non-aggregated JOIN (ShuffleExchange) over experiment('exp-1') JOIN scores must fetch all 3 shards.
    let join_rows = query_json(
        "SELECT e.trace_id, s.value_num FROM experiment('exp-1') e JOIN scores s ON e.trace_id = s.trace_id ORDER BY e.trace_id",
    );
    assert_eq!(
        join_rows.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(9),
        "experiment('exp-1') JOIN scores must return all 9 rows across 3 shards: {join_rows:?}"
    );

    // 3. Aggregated trace-colocated JOIN over experiment('exp-1') JOIN scores must also return 9.
    assert_eq!(
        first_int_val(&query_json(
            "SELECT count(*) FROM experiment('exp-1') e JOIN scores s ON e.trace_id = s.trace_id"
        )),
        9,
        "aggregated experiment('exp-1') JOIN scores must return 9 across 3 shards"
    );

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_coordinator_lake_name_collision_and_non_default_db_scatters() {
    use std::collections::HashSet;
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};
    use trajectdb::storage::external_lake::ExternalAccessPolicy;

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_coord_lake_shadow_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("shared.parquet");
    let cols = vec!["id".to_string(), "label".to_string()];
    let rows = vec![
        vec![JsonValue::String("l1".into()), JsonValue::String("lake_one".into())],
        vec![JsonValue::String("l2".into()), JsonValue::String("lake_two".into())],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let cfg = DbConfig::new(&sdir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
        let db = TrajectDb::open(cfg).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "tenant_a_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_tenant_a".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_tenant_a".into(),
            table_name: "*".into(),
            role_name: "tenant_a_reader".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "tenant_b_user".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_tenant_b".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_tenant_b".into(),
            table_name: "*".into(),
            role_name: "tenant_b_user".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_b".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let tids = pick_trace_ids_per_shard(&ring, 3, 4); // 12 traces (4 per shard)
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let query_hdrs = |sql: &str, hdrs: &[(&str, &str)]| -> JsonValue {
        let payload = format!(r#"{{"query":{}}}"#, JsonValue::String(sql.to_string()).to_canonical_string());
        let (st, body) = http_req_headers(&coord_addr, "POST", "/api/v1/query", hdrs, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };
    let admin = [("X-API-Key", "key_admin")];
    let tenant_a = [("X-API-Key", "key_tenant_a")];
    let tenant_b = [("X-API-Key", "key_tenant_b")];

    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);
    for (tbl, tenant) in [
        ("events", "tenant_a"),
        ("metrics_ext", "default"),
        ("v_shadow", "default"),
        ("mv_shadow", "default"),
        ("rel_shadow", "default"),
        ("only_a_lake", "tenant_a"),
    ] {
        let reg = format!(
            r#"{{"name":"{tbl}","format":"parquet","location":"{pq_uri}","tenant_id":"{tenant}"}}"#
        );
        let (st, body) = http_req_headers(
            &coord_addr,
            "POST",
            "/api/v1/lake/external-tables",
            &admin,
            reg.as_bytes(),
        );
        assert!((200..300).contains(&st), "register lake table {tbl} failed ({st}): {body}");
    }

    // Positive control: tenant_a's unshadowed lake table still reads single-shard (2 rows, not 6).
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM only_a_lake", &tenant_a)),
        2,
        "unshadowed lake table must stay single-shard"
    );

    // Seed 12 spans (4 per shard).
    let mut spans_json = Vec::new();
    for (i, tid) in tids.iter().enumerate() {
        let sp = Span {
            trace_id: *tid,
            span_id: SpanId::new_random(),
            name: format!("lake_shadow_sp_{i}"),
            model: if i % 2 == 0 { "m_a" } else { "m_b" }.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        spans_json.push(sp.to_json());
    }
    let batch_body = JsonValue::Array(spans_json).to_canonical_string();
    let (st, body) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &admin,
        batch_body.as_bytes(),
    );
    assert_eq!(st, 201, "span batch failed ({st}): {body}");

    // 1. Custom table `events` collides with tenant_a's registered lake table `events`.
    query_hdrs(
        "CREATE TABLE events (trace_id String, tenant_id String, tag String) ENGINE = MergeTree ORDER BY trace_id",
        &admin,
    );
    let mut ev_vals = Vec::new();
    for (i, tid) in tids.iter().enumerate() {
        ev_vals.push(format!("('{}', 'tenant_b', 't_{i}')", tid.to_hex()));
    }
    query_hdrs(
        &format!("INSERT INTO events (trace_id, tenant_id, tag) VALUES {}", ev_vals.join(", ")),
        &admin,
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM events", &admin)),
        12,
        "admin SELECT count(*) on custom table `events` colliding with lake table must scatter across all 3 shards"
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM events", &tenant_b)),
        12,
        "tenant_b SELECT count(*) on custom table `events` colliding with tenant_a lake table must scatter across all 3 shards"
    );
    let ev_join = query_hdrs(
        "SELECT s.trace_id, e.tag FROM spans s JOIN events e ON s.trace_id = e.trace_id",
        &admin,
    );
    assert_eq!(
        ev_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "spans JOIN events must fetch custom table `events` from all 3 shards: {ev_join:?}"
    );

    // 2. Non-default DB custom table `analytics.metrics_ext` collides with default lake table `metrics_ext`.
    //    First confirm default lake table `metrics_ext` itself reads single-shard (2 rows).
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM metrics_ext", &admin)),
        2,
        "default lake table `metrics_ext` must read single-shard (2 rows)"
    );
    query_hdrs("CREATE DATABASE analytics", &admin);
    query_hdrs(
        "CREATE TABLE analytics.metrics_ext (trace_id String, val Int64) ENGINE = MergeTree ORDER BY trace_id",
        &admin,
    );
    let mut m_vals = Vec::new();
    for (i, tid) in tids.iter().enumerate() {
        m_vals.push(format!("('{}', {i})", tid.to_hex()));
    }
    query_hdrs(
        &format!(
            "INSERT INTO analytics.metrics_ext (trace_id, val) VALUES {}",
            m_vals.join(", ")
        ),
        &admin,
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM analytics.metrics_ext", &admin)),
        12,
        "SELECT count(*) FROM analytics.metrics_ext must scatter across all 3 shards"
    );
    let analytics_hdrs = [
        ("X-API-Key", "key_admin"),
        ("X-ClickHouse-Database", "analytics"),
    ];
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM metrics_ext", &analytics_hdrs)),
        12,
        "SELECT count(*) FROM metrics_ext with X-ClickHouse-Database: analytics must scatter across all 3 shards"
    );
    let m_join = query_hdrs(
        "SELECT s.trace_id, m.val FROM spans s JOIN analytics.metrics_ext m ON s.trace_id = m.trace_id",
        &admin,
    );
    assert_eq!(
        m_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "spans JOIN analytics.metrics_ext must scan analytics.metrics_ext from all 3 shards: {m_join:?}"
    );

    // 3. Live VIEW, incremental MATERIALIZED VIEW, and relational table colliding with lake tables.
    query_hdrs("CREATE VIEW v_shadow AS SELECT trace_id FROM spans", &admin);
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM v_shadow", &admin)),
        12,
        "VIEW colliding with lake table must scatter across all 3 shards"
    );

    query_hdrs(
        "CREATE MATERIALIZED VIEW mv_shadow POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model",
        &admin,
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT countMerge(c) FROM mv_shadow", &admin)),
        12,
        "incremental MV colliding with lake table must scatter across all 3 shards"
    );

    query_hdrs("CREATE TABLE rel_shadow (id INT, label TEXT)", &admin);
    // Insert one distinct relational row on each shard so single-shard truncation would return 1 instead of 3.
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        let ins_payload = format!(
            r#"{{"query":"INSERT INTO rel_shadow (id, label) VALUES ({sid}, 'r{sid}')"}}"#
        );
        let (st, body) = http_req_headers(
            saddr,
            "POST",
            "/api/v1/query",
            &admin,
            ins_payload.as_bytes(),
        );
        assert_eq!(st, 200, "shard {sid} relational insert failed ({st}): {body}");
    }
    let rel_rows = query_hdrs("SELECT label FROM rel_shadow ORDER BY label", &admin);
    let labels: Vec<&str> = rel_rows
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap()
        .iter()
        .filter_map(|r| {
            r.as_object()
                .and_then(|o| o.get("label"))
                .and_then(|v| v.as_str())
        })
        .collect();
    assert_eq!(
        labels,
        vec!["r0", "r1", "r2"],
        "relational table colliding with lake table must scatter across all 3 shards: {rel_rows:?}"
    );

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn test_coordinator_probe_default_customer_builtins_lake_only_role_300_views_and_failure() {
    use std::collections::HashSet;
    use std::net::TcpListener;
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};
    use trajectdb::storage::external_lake::ExternalAccessPolicy;

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_coord_probe_cases_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("probe.parquet");
    let cols = vec!["id".to_string(), "label".to_string(), "tenant_id".to_string()];
    let rows = vec![
        vec![
            JsonValue::String("l1".into()),
            JsonValue::String("lake_a".into()),
            JsonValue::String("tenant_lake_only".into()),
        ],
        vec![
            JsonValue::String("l2".into()),
            JsonValue::String("lake_b".into()),
            JsonValue::String("tenant_lake_only".into()),
        ],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let cfg = DbConfig::new(&sdir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
        let db = TrajectDb::open(cfg).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_probe_admin".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        // Role with grant ONLY on a single lake table (`lake_only_tbl`) and an RLS policy scoped
        // strictly to `lake_only_tbl` (no `*`, no `spans`, no admin, no `SHOW TABLES` privileges).
        db.create_role(RoleDef {
            role_name: "lake_only_role".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["lake_only_tbl".into()]),
            api_key: Some("key_lake_only".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_lake_only".into(),
            table_name: "lake_only_tbl".into(),
            role_name: "lake_only_role".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_lake_only".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let tids = pick_trace_ids_per_shard(&ring, 3, 4); // 12 traces (4 per shard)
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let query_hdrs = |sql: &str, hdrs: &[(&str, &str)]| -> JsonValue {
        let payload = format!(r#"{{"query":{}}}"#, JsonValue::String(sql.to_string()).to_canonical_string());
        let (st, body) = http_req_headers(&coord_addr, "POST", "/api/v1/query", hdrs, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };
    let admin = [("X-API-Key", "key_probe_admin")];
    let lake_only = [("X-API-Key", "key_lake_only")];

    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);
    for (tbl, tenant) in [
        ("lake_only_tbl", "tenant_lake_only"),
        ("v_bulk_299", "default"),
    ] {
        let reg = format!(
            r#"{{"name":"{tbl}","format":"parquet","location":"{pq_uri}","tenant_id":"{tenant}"}}"#
        );
        let (st, body) = http_req_headers(
            &coord_addr,
            "POST",
            "/api/v1/lake/external-tables",
            &admin,
            reg.as_bytes(),
        );
        assert!((200..300).contains(&st), "register lake table {tbl} failed ({st}): {body}");
    }

    // 1. Role with grant ONLY on a single lake table must resolve `lake_only_tbl` as single-shard
    //    (returning 2 rows, never 6 from 3-shard scatter!).
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM lake_only_tbl", &lake_only)),
        2,
        "role with grant ONLY on lake table must read single-shard (2 rows, not 6)"
    );

    // Seed 12 spans (4 per shard).
    let mut spans_json = Vec::new();
    for (i, tid) in tids.iter().enumerate() {
        let sp = Span {
            trace_id: *tid,
            span_id: SpanId::new_random(),
            name: format!("probe_sp_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        spans_json.push(sp.to_json());
    }
    let batch_body = JsonValue::Array(spans_json).to_canonical_string();
    let (st, body) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &admin,
        batch_body.as_bytes(),
    );
    assert_eq!(st, 201, "span batch failed ({st}): {body}");

    // 2. Customer tables named `generations`, `dataset_runs`, and `experiment` in `default` must
    //    scatter across all 3 shards for both direct SELECTs and cross-shard JOINs.
    for tbl in ["generations", "dataset_runs", "experiment"] {
        query_hdrs(
            &format!("CREATE TABLE {tbl} (trace_id String, tag String) ENGINE = MergeTree ORDER BY trace_id"),
            &admin,
        );
        let vals: Vec<String> = tids
            .iter()
            .enumerate()
            .map(|(i, tid)| format!("('{}', '{tbl}_{i}')", tid.to_hex()))
            .collect();
        query_hdrs(
            &format!("INSERT INTO {tbl} (trace_id, tag) VALUES {}", vals.join(", ")),
            &admin,
        );
        assert_eq!(
            first_int_val(&query_hdrs(&format!("SELECT count(*) FROM {tbl}"), &admin)),
            12,
            "customer table `{tbl}` in default must scatter across all 3 shards (12 rows)"
        );
        let j_res = query_hdrs(
            &format!("SELECT s.trace_id, t.tag FROM spans s JOIN {tbl} t ON s.trace_id = t.trace_id"),
            &admin,
        );
        assert_eq!(
            j_res.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
            Some(12),
            "spans JOIN default customer table `{tbl}` must return all 12 rows across 3 shards: {j_res:?}"
        );
    }

    // 3. Catalog with 300 views: create 300 views (`v_bulk_000`..`v_bulk_299`), where `v_bulk_299`
    //    shadows the registered lake table `v_bulk_299`. Per-name metadata probe must stay O(1),
    //    scatter `v_bulk_299` across all 3 shards (12 rows), and keep `lake_only_tbl` single-shard (2).
    for idx in 0..300usize {
        query_hdrs(
            &format!("CREATE VIEW v_bulk_{idx:03} AS SELECT trace_id FROM spans"),
            &admin,
        );
    }
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM v_bulk_299", &admin)),
        12,
        "view v_bulk_299 in a 300-view catalog colliding with lake table must scatter across all 3 shards"
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM lake_only_tbl", &lake_only)),
        2,
        "unshadowed lake table must remain single-shard in a 300-view catalog"
    );

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);

    // 4. On probe failure across all shards, coordinator must return a retryable HTTP 503 error
    //    and NEVER guess by falling back to scatter or single-shard execution.
    let spawn_500_mock = || -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 500 mock");
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(16) {
                let Ok(mut s) = stream else { break };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let body = r#"{"error":"simulated probe failure"}"#;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error
Content-Type: application/json
Content-Length: {}
Connection: close

{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        addr
    };
    let m0 = spawn_500_mock();
    let m1 = spawn_500_mock();
    let mut bad_ring = ConsistentHashRing::new(16);
    bad_ring.add_shard(0, vec![format!("http://{m0}")]);
    bad_ring.add_shard(1, vec![format!("http://{m1}")]);
    let bad_coord = spawn_coordinator(bad_ring, "127.0.0.1:0").expect("spawn bad coord");
    let (probe_st, probe_body) = http_req_headers(
        &bad_coord.addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT count(*) FROM events"}"#,
    );
    assert_eq!(
        probe_st, 503,
        "coordinator must return retryable HTTP 503 when table routing probe fails on all shards, got {probe_st}: {probe_body}"
    );
    bad_coord.stop();
}

#[test]
fn test_coordinator_non_default_db_generations_and_dataset_runs_scatter() {
    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_coord_app_gen_dsr_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard db");
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let tids = pick_trace_ids_per_shard(&ring, 3, 4); // 12 traces (4 per shard)
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let query_hdrs = |sql: &str, hdrs: &[(&str, &str)]| -> JsonValue {
        let payload = format!(r#"{{"query":{}}}"#, JsonValue::String(sql.to_string()).to_canonical_string());
        let (st, body) = http_req_headers(&coord_addr, "POST", "/api/v1/query", hdrs, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };

    // Seed 1 built-in generation & 1 built-in experiment to verify default-db reference routing stays 1x.
    let (st_g, body_g) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/rl/generations",
        &[],
        br#"{"generation_id":"gen-default-1","policy_version":"p1"}"#,
    );
    assert!((200..300).contains(&st_g), "POST generation failed ({st_g}): {body_g}");
    let (st_e, body_e) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/experiments",
        &[],
        br#"{"experiment_id":"exp-default-1","name":"exp-default","model_version":"v1"}"#,
    );
    assert!((200..300).contains(&st_e), "POST experiment failed ({st_e}): {body_e}");

    assert_eq!(first_int_val(&query_hdrs("SELECT count(*) FROM generations", &[])), 1);
    assert_eq!(first_int_val(&query_hdrs("SELECT count(*) FROM dataset_runs", &[])), 1);

    // Create non-default database `app` with sharded custom tables `app.generations` and `app.dataset_runs`.
    query_hdrs("CREATE DATABASE app", &[]);
    query_hdrs(
        "CREATE TABLE app.generations (trace_id String, label String) ENGINE = MergeTree ORDER BY trace_id",
        &[],
    );
    query_hdrs(
        "CREATE TABLE app.dataset_runs (trace_id String, score Float64) ENGINE = MergeTree ORDER BY trace_id",
        &[],
    );

    let mut spans_json = Vec::new();
    let mut gen_vals = Vec::new();
    let mut dsr_vals = Vec::new();
    for (i, tid) in tids.iter().enumerate() {
        let sp = Span {
            trace_id: *tid,
            span_id: SpanId::new_random(),
            name: format!("app_sp_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        };
        spans_json.push(sp.to_json());
        gen_vals.push(format!("('{}', 'g_{i}')", tid.to_hex()));
        dsr_vals.push(format!("('{}', {})", tid.to_hex(), (i as f64) + 0.5));
    }
    let batch_body = JsonValue::Array(spans_json).to_canonical_string();
    let (st, body) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        batch_body.as_bytes(),
    );
    assert_eq!(st, 201, "span batch failed ({st}): {body}");
    query_hdrs(
        &format!("INSERT INTO app.generations (trace_id, label) VALUES {}", gen_vals.join(", ")),
        &[],
    );
    query_hdrs(
        &format!("INSERT INTO app.dataset_runs (trace_id, score) VALUES {}", dsr_vals.join(", ")),
        &[],
    );

    // 1. Qualified SELECTs must scatter across all 3 shards (12 rows).
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM app.generations", &[])),
        12,
        "SELECT count(*) FROM app.generations must return all 12 rows across 3 shards"
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM app.dataset_runs", &[])),
        12,
        "SELECT count(*) FROM app.dataset_runs must return all 12 rows across 3 shards"
    );

    // 2. Unqualified SELECTs with X-ClickHouse-Database: app must scatter across all 3 shards (12 rows).
    let app_hdrs = [("X-ClickHouse-Database", "app")];
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM generations", &app_hdrs)),
        12,
        "X-ClickHouse-Database: app SELECT count(*) FROM generations must return 12 rows"
    );
    assert_eq!(
        first_int_val(&query_hdrs("SELECT count(*) FROM dataset_runs", &app_hdrs)),
        12,
        "X-ClickHouse-Database: app SELECT count(*) FROM dataset_runs must return 12 rows"
    );

    // 3. ShuffleExchange JOINs over app.generations and app.dataset_runs must scan all 3 shards.
    let g_join = query_hdrs(
        "SELECT g.trace_id, s.name FROM app.generations g JOIN spans s ON g.trace_id = s.trace_id",
        &[],
    );
    assert_eq!(
        g_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "app.generations JOIN spans must return 12 rows across 3 shards: {g_join:?}"
    );
    let d_join = query_hdrs(
        "SELECT d.trace_id, s.name FROM app.dataset_runs d JOIN spans s ON d.trace_id = s.trace_id",
        &[],
    );
    assert_eq!(
        d_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "app.dataset_runs JOIN spans must return 12 rows across 3 shards: {d_join:?}"
    );
    let app_join = query_hdrs(
        "SELECT g.trace_id, d.score FROM generations g JOIN dataset_runs d ON g.trace_id = d.trace_id",
        &app_hdrs,
    );
    assert_eq!(
        app_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "X-ClickHouse-Database: app generations JOIN dataset_runs must return 12 rows: {app_join:?}"
    );
    // Cross-database JOIN under X-ClickHouse-Database: app with explicit default.experiments must
    // scan app.generations from all 3 shards (12) and default.experiments from 1 shard (1) => 12 rows.
    let cross_db_join = query_hdrs(
        "SELECT g.trace_id, e.experiment_id FROM generations g JOIN default.experiments e ON 1 = 1",
        &app_hdrs,
    );
    assert_eq!(
        cross_db_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "app generations JOIN default.experiments must return 12 (not 4 and not 36): {cross_db_join:?}"
    );

    // 4. CTE named `generations` or `dataset_runs` under non-default active DB must succeed (HTTP 200).
    assert_eq!(
        first_int_val(&query_hdrs(
            "WITH generations AS (SELECT experiment_id FROM default.experiments) SELECT count(*) FROM generations",
            &app_hdrs,
        )),
        1,
        "WITH generations CTE under X-ClickHouse-Database: app must resolve to the CTE"
    );
    assert_eq!(
        first_int_val(&query_hdrs(
            "WITH dataset_runs AS (SELECT experiment_id FROM default.experiments) SELECT count(*) FROM dataset_runs",
            &app_hdrs,
        )),
        1,
        "WITH dataset_runs CTE under X-ClickHouse-Database: app must resolve to the CTE"
    );

    // 5. Joining `app.dataset_runs` with `default.experiments` AND with `app.experiment` must keep
    //    distinct `(database, name)` keys in shuffle (never 404 or reading the wrong table).
    query_hdrs(
        "CREATE TABLE app.experiment (trace_id String, note String) ENGINE = MergeTree ORDER BY trace_id",
        &[],
    );
    let exp_vals: Vec<String> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| format!("('{}', 'app_exp_{i}')", tid.to_hex()))
        .collect();
    query_hdrs(
        &format!("INSERT INTO app.experiment (trace_id, note) VALUES {}", exp_vals.join(", ")),
        &[],
    );
    let dsr_exp_join = query_hdrs(
        "SELECT d.trace_id, e.experiment_id FROM app.dataset_runs d JOIN default.experiments e ON 1 = 1",
        &[],
    );
    assert_eq!(
        dsr_exp_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "app.dataset_runs JOIN default.experiments must return 12 (no 404 / key collision): {dsr_exp_join:?}"
    );
    let dsr_app_exp_join = query_hdrs(
        "SELECT d.trace_id, x.note FROM app.dataset_runs d JOIN app.experiment x ON d.trace_id = x.trace_id",
        &[],
    );
    let dsr_app_rows = dsr_app_exp_join.get("rows").and_then(|r| r.as_array()).unwrap();
    assert_eq!(
        dsr_app_rows.len(),
        12,
        "app.dataset_runs JOIN app.experiment must return all 12 rows: {dsr_app_exp_join:?}"
    );
    assert!(
        dsr_app_rows.iter().all(|r| {
            r.as_object()
                .and_then(|o| o.get("note"))
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.starts_with("app_exp_"))
        }),
        "app.dataset_runs JOIN app.experiment must read app.experiment rows: {dsr_app_exp_join:?}"
    );
    let active_app_dsr_exp = query_hdrs(
        "SELECT d.trace_id, e.experiment_id FROM dataset_runs d JOIN default.experiments e ON 1 = 1",
        &app_hdrs,
    );
    assert_eq!(
        active_app_dsr_exp.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "X-ClickHouse-Database: app dataset_runs JOIN default.experiments must return 12: {active_app_dsr_exp:?}"
    );

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}


#[test]
fn test_coordinator_probe_mixed_case_prefer_readers_dataset_runs_and_legacy_v1132_fallback() {
    use std::collections::HashSet;
    use std::net::TcpListener;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, ReadRoutingPolicy,
    };
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::model::eval::Experiment;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};
    use trajectdb::storage::external_lake::ExternalAccessPolicy;

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_coord_probe_r3_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("events_lake.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["id".to_string(), "label".to_string()],
        &[
            vec![JsonValue::String("l1".into()), JsonValue::String("lake_one".into())],
            vec![JsonValue::String("l2".into()), JsonValue::String("lake_two".into())],
        ],
    )
    .unwrap();

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let cfg = DbConfig::new(&sdir)
            .with_external_access_policy(ExternalAccessPolicy::with_local_root(&lake_root));
        let db = TrajectDb::open(cfg).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "ro_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_reader".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_ro_reader".into(),
            table_name: "*".into(),
            role_name: "ro_reader".into(),
            filter_column: "tenant_id".into(),
            filter_value: "t_ro".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.put_experiment(Experiment {
            experiment_id: "exp_dsr_wire".into(),
            name: "wire_check".into(),
            dataset_name: "ds1".into(),
            dataset_version: 1,
            agent_name: "a".into(),
            agent_version: "1".into(),
            model: "m".into(),
            prompt_hash: String::new(),
            config: std::collections::BTreeMap::new(),
            created_ns: 1000,
        })
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Stateless reader node WITHOUT the registered lake table catalog!
    let reader_dir = base_dir.join("stateless_reader");
    let reader_db = TrajectDb::open(DbConfig::new(&reader_dir)).expect("open reader db");
    reader_db
        .create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    let reader_srv = spawn_server(reader_db, "127.0.0.1:0", 4).expect("spawn reader http");

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let tids = pick_trace_ids_per_shard(&ring, 3, 4); // 12 traces (4 per shard)

    let coord = spawn_coordinator(ring.clone(), "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();
    let coord_pref_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{}", reader_srv.addr)]);
    let coord_pref =
        spawn_coordinator_with_config(ring.clone(), coord_pref_cfg).expect("spawn prefer_readers coord");

    let admin = [("X-API-Key", "key_admin")];
    let query_hdrs = |addr: &str, sql: &str, hdrs: &[(&str, &str)]| -> JsonValue {
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.to_string()).to_canonical_string()
        );
        let (st, body) = http_req_headers(addr, "POST", "/api/v1/query", hdrs, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };

    // Register lake table `events` (2 rows) on all 3 writer shards (NOT on stateless reader).
    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);
    let reg = format!(
        r#"{{"name":"events","format":"parquet","location":"{pq_uri}","tenant_id":"default"}}"#
    );
    let (st, body) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/lake/external-tables",
        &admin,
        reg.as_bytes(),
    );
    assert!((200..300).contains(&st), "register lake table failed ({st}): {body}");

    // Ingest 12 spans across all 3 shards.
    let spans_json: Vec<JsonValue> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| {
            Span {
                trace_id: *tid,
                span_id: SpanId::new_random(),
                name: format!("r3_sp_{i}"),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                ..Span::default()
            }
            .to_json()
        })
        .collect();
    let batch_body = JsonValue::Array(spans_json).to_canonical_string();
    let (st, body) = http_req_headers(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &admin,
        batch_body.as_bytes(),
    );
    assert_eq!(st, 201, "span batch failed ({st}): {body}");

    // 1. PreferReaders with a reader lacking the lake catalog MUST still probe writers and return
    //    2 rows (single shard), NEVER 6 (3x scatter).
    assert_eq!(
        first_int_val(&query_hdrs(&coord_pref.addr, "SELECT count(*) FROM events", &admin)),
        2,
        "lake table under PreferReaders must probe writers and return 2 rows (not 6)"
    );

    // 2. Mixed-case `Generations` in `default` must scatter across all 3 shards (12 rows, SELECT + JOIN).
    query_hdrs(
        &coord_addr,
        "CREATE TABLE Generations (trace_id String, tenant_id String, tag String) ENGINE = MergeTree ORDER BY trace_id",
        &admin,
    );
    let gen_vals: Vec<String> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| format!("('{}', 't_ro', 'gen_{i}')", tid.to_hex()))
        .collect();
    query_hdrs(
        &coord_addr,
        &format!("INSERT INTO Generations (trace_id, tenant_id, tag) VALUES {}", gen_vals.join(", ")),
        &admin,
    );
    assert_eq!(
        first_int_val(&query_hdrs(&coord_addr, "SELECT count(*) FROM Generations", &admin)),
        12,
        "mixed-case customer table `Generations` must scatter across all 3 shards"
    );
    let gen_join = query_hdrs(
        &coord_addr,
        "SELECT s.trace_id, g.tag FROM spans s JOIN Generations g ON s.trace_id = g.trace_id",
        &admin,
    );
    assert_eq!(
        gen_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "spans JOIN mixed-case `Generations` must return 12 rows: {gen_join:?}"
    );

    // 3. Mixed-case `Events` next to lowercase lake table `events`: alone AND in a JOIN!
    query_hdrs(
        &coord_addr,
        "CREATE TABLE Events (trace_id String, tenant_id String, tag String) ENGINE = MergeTree ORDER BY trace_id",
        &admin,
    );
    let ev_vals: Vec<String> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| format!("('{}', 't_ro', 'ev_{i}')", tid.to_hex()))
        .collect();
    query_hdrs(
        &coord_addr,
        &format!("INSERT INTO Events (trace_id, tenant_id, tag) VALUES {}", ev_vals.join(", ")),
        &admin,
    );
    assert_eq!(
        first_int_val(&query_hdrs(&coord_addr, "SELECT count(*) FROM Events", &admin)),
        12,
        "mixed-case customer table `Events` must scatter across all 3 shards (12 rows)"
    );
    assert_eq!(
        first_int_val(&query_hdrs(&coord_addr, "SELECT count(*) FROM events", &admin)),
        2,
        "lowercase lake table `events` next to `Events` must stay single-shard (2 rows)"
    );
    let ev_sp_join = query_hdrs(
        &coord_addr,
        "SELECT s.trace_id, e.tag FROM spans s JOIN Events e ON s.trace_id = e.trace_id",
        &admin,
    );
    assert_eq!(
        ev_sp_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "spans JOIN mixed-case `Events` must return 12 rows: {ev_sp_join:?}"
    );
    let ev_lake_join = query_hdrs(
        &coord_addr,
        "SELECT e.trace_id, l.label FROM Events e JOIN events l ON 1 = 1",
        &admin,
    );
    assert_eq!(
        ev_lake_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(24),
        "Events (12 rows, 3 shards) JOIN events (2 rows, 1 shard) must return 24 rows: {ev_lake_join:?}"
    );

    // 4. Unshadowed `dataset_runs` in JOIN works via direct wire name `dataset_runs`.
    let dsr_join = query_hdrs(
        &coord_addr,
        "SELECT s.trace_id, d.experiment_id FROM spans s JOIN dataset_runs d ON 1 = 1",
        &admin,
    );
    assert_eq!(
        dsr_join.get("rows").and_then(|r| r.as_array()).map(|a| a.len()),
        Some(12),
        "spans JOIN unshadowed built-in `dataset_runs` must return 12 rows: {dsr_join:?}"
    );

    // 5. Rolling-upgrade fallback against fake v1.13.2 servers lacking `/api/v1/internal/resolve-tables`:
    //    - admin receives 404 "route not found" from probe -> falls back to scatter -> HTTP 200 & 12 rows
    //    - non-admin receives 403 "tenant-scoped roles must query via RLS-enforced SQL/Parquet endpoints" -> falls back to scatter -> HTTP 200 & 12 rows
    //    - real non-legacy 403 ("forbidden: ip address denied") passes through as HTTP 403!
    let spawn_legacy_v1132_proxy = |backend_addr: String| -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind legacy proxy");
        let proxy_addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut client) = stream else { break };
                let backend = backend_addr.clone();
                std::thread::spawn(move || {
                    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let Ok(n) = client.read(&mut tmp) else { return };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&req_buf[..header_end]).to_string();
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while req_buf.len() < header_end + content_len {
                        let Ok(n) = client.read(&mut tmp) else { break };
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                    }
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    if first_line.starts_with("POST /api/v1/internal/resolve-tables ") {
                        let hdr_low = hdr_str.to_ascii_lowercase();
                        let (status_line, body) = if hdr_low.contains("x-api-key: key_real_403") {
                            ("403 Forbidden", r#"{"error":"forbidden: ip address denied"}"#)
                        } else if hdr_low.contains("x-api-key: key_reader") {
                            (
                                "403 Forbidden",
                                r#"{"error":"forbidden: tenant-scoped roles must query via RLS-enforced SQL/Parquet endpoints"}"#,
                            )
                        } else {
                            (
                                "404 Not Found",
                                r#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#,
                            )
                        };
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        return;
                    }
                    if let Ok(mut upstream) = TcpStream::connect(&backend) {
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = upstream.write_all(&req_buf);
                        let mut resp_bytes = Vec::new();
                        let _ = upstream.read_to_end(&mut resp_bytes);
                        let _ = client.write_all(&resp_bytes);
                    }
                });
            }
        });
        proxy_addr
    };

    let mut legacy_ring = ConsistentHashRing::new(128);
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        let paddr = spawn_legacy_v1132_proxy(saddr.clone());
        legacy_ring.add_shard(sid as u32, vec![format!("http://{paddr}")]);
    }
    let legacy_coord = spawn_coordinator(legacy_ring, "127.0.0.1:0").expect("spawn legacy coord");

    assert_eq!(
        first_int_val(&query_hdrs(&legacy_coord.addr, "SELECT count(*) FROM Events", &admin)),
        12,
        "admin query against v1.13.2 shards lacking resolve-tables must fall back and return all 12 rows"
    );
    let reader_hdrs = [("X-API-Key", "key_reader")];
    assert_eq!(
        first_int_val(&query_hdrs(&legacy_coord.addr, "SELECT count(*) FROM Events", &reader_hdrs)),
        12,
        "non-admin query against v1.13.2 shards lacking resolve-tables must fall back and return all 12 rows"
    );
    let (real_403_st, real_403_body) = http_req_headers(
        &legacy_coord.addr,
        "POST",
        "/api/v1/query",
        &[("X-API-Key", "key_real_403")],
        br#"{"query":"SELECT count(*) FROM Events"}"#,
    );
    assert_eq!(
        real_403_st, 403,
        "real non-legacy 403 from probe must pass through as HTTP 403, got {real_403_st}: {real_403_body}"
    );

    legacy_coord.stop();
    coord_pref.stop();
    coord.stop();
    reader_srv.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// End-to-end 3-shard cluster regression test covering:
/// 1. Cross-shard non-aggregate JOINs over built-in table aliases (`spans JOIN annotations`,
///    `observations JOIN scores`, `spans JOIN dataset_runs`), including against a fake v1.13.2
///    shard proxy that lacks `/api/v1/internal/resolve-tables` and refuses unknown shuffle table
///    names (`dataset_runs`, `annotations`, `observations`, `eval_results`, `experiment`).
/// 2. Customer tables named `generations`, `dataset_runs`, and `experiment` queried by a role
///    whose RLS policy is ONLY on `spans` (reading all 3 shards via `resolve_caller_identity` and
///    never falling back to single-shard routing).
/// 3. Case-insensitive left-table qualification in cross-shard JOINs
///    (`FROM Spans JOIN memories m ON spans.user_id = m.user_id`).
/// 4. Tableless / CTE queries with ordinal `ORDER BY 1` and `GROUP BY 1` on a multi-shard cluster.
/// 5. Fast probe failover skipping a known-down shard writer and succeeding promptly via a healthy
///    shard writer.
#[test]
fn test_coordinator_alias_joins_spans_rls_case_left_ordinals_and_fast_probe() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use trajectdb::memory::{MemoryRecord, MemoryTier};
    use trajectdb::model::eval::{EvalScore, Experiment, ScoreSource};
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_r4_all_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // Pick 9 trace IDs (3 per shard) deterministically via a temporary 3-shard ring.
    let mut tmp_ring = ConsistentHashRing::new(128);
    for sid in 0..3u32 {
        tmp_ring.add_shard(sid, vec![format!("http://127.0.0.1:{}", 18000 + sid)]);
    }
    let tids = pick_trace_ids_per_shard(&tmp_ring, 3, 3); // [s0..s0, s1..s1, s2..s2]
    assert_eq!(tids.len(), 9);

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let sdir = base_dir.join(format!("shard_{sid}"));
        let db = TrajectDb::open(DbConfig::new(&sdir)).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "role_owner_a".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_owner_a".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_owner_a".into(),
            table_name: "*".into(),
            role_name: "role_owner_a".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        // Role with RLS policy ONLY on `spans` (NOT `*` and NOT `generations`/`dataset_runs`/`experiment`).
        db.create_role(RoleDef {
            role_name: "role_spans_rls".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_spans_rls".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_spans_only_a".into(),
            table_name: "spans".into(),
            role_name: "role_spans_rls".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        // Other-tenant role with RLS policy ONLY on `spans` for tenant_b.
        db.create_role(RoleDef {
            role_name: "role_spans_rls_b".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_spans_rls_b".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_spans_only_b".into(),
            table_name: "spans".into(),
            role_name: "role_spans_rls_b".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_b".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        // Broadcast built-in experiment row present identically on all 3 shards.
        db.put_experiment(Experiment {
            experiment_id: "exp_alias_1".into(),
            name: "run_alpha".into(),
            dataset_name: "ds_eval".into(),
            dataset_version: 1,
            agent_name: "agent_x".into(),
            agent_version: "1.0".into(),
            model: "gpt-join-model".into(),
            prompt_hash: String::new(),
            config: std::collections::BTreeMap::new(),
            created_ns: 1_000,
        })
        .unwrap();

        // Seed 1 span, 1 score, and 1 memory directly on each shard such that JOIN keys
        // cross shards (`shard sid`'s span matches `shard (sid + 1) % 3`'s score & memory!).
        let tid = tids[sid * 3];
        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert("tenant_id".into(), JsonValue::String("tenant_a".into()));
        let sp = Span {
            trace_id: tid,
            span_id: SpanId([0, 0, 0, 0, 0, 0, 0, (sid as u8) + 1]),
            name: format!("join_key_{sid}"),
            user_id: format!("user_{sid}"),
            model: "gpt-join-model".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            attributes: attrs,
            start_ns: 1_000 + sid as u64,
            end_ns: 2_000 + sid as u64,
            ..Span::default()
        };
        db.ingest_spans(vec![sp]).unwrap();

        // Score lives on shard `sid` under a trace owned by shard `sid`, but its `name` matches
        // the span on shard `(sid + 2) % 3` so `ON spans.name = annotations.name` MUST shuffle!
        let matched_span_shard = (sid + 2) % 3;
        let sc = EvalScore {
            score_id: format!("sc_s{sid}"),
            trace_id: tids[sid * 3 + 1],
            span_id: None,
            name: format!("join_key_{matched_span_shard}"),
            value_num: Some((sid as f64) + 1.0),
            value_bool: None,
            value_cat: Some(format!("lbl_{matched_span_shard}")),
            source: ScoreSource::Human,
            evaluator_version: "1.0".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 3_000 + sid as u64,
            version_ns: 3_000 + sid as u64,
        };
        db.put_score(sc).unwrap();

        // Memory on shard `sid` matches `user_{(sid + 1) % 3}` (cross-shard user_id join!).
        let matched_user_shard = (sid + 1) % 3;
        let mem = MemoryRecord {
            memory_id: format!("mem_s{sid}"),
            tier: MemoryTier::Semantic,
            agent_name: "agent_x".into(),
            user_id: format!("user_{matched_user_shard}"),
            conversation_id: String::new(),
            content: format!("fact_for_u{matched_user_shard}"),
            edges: Vec::new(),
            confidence: 0.9,
            salience: 0.8,
            valid_from_ns: 4_000 + sid as u64,
            valid_until_ns: None,
            recorded_ns: 4_000 + sid as u64,
            superseded_by: None,
            source_trace_id: Some(tids[sid * 3 + 2]),
            source_span_id: None,
            tags: Vec::new(),
            attributes: std::collections::BTreeMap::new(),
        };
        db.put_memory(mem).unwrap();

        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring.clone(), "127.0.0.1:0").expect("spawn coordinator");
    let coord_addr = coord.addr.clone();

    let admin = [("X-API-Key", "key_admin")];
    let spans_rls_a = [("X-API-Key", "key_spans_rls")];
    let spans_rls_b = [("X-API-Key", "key_spans_rls_b")];

    let query_hdrs = |addr: &str, sql: &str, hdrs: &[(&str, &str)]| -> JsonValue {
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.to_string()).to_canonical_string()
        );
        let (st, body) = http_req_headers(addr, "POST", "/api/v1/query", hdrs, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body).expect("parse query json")
    };
    let rows_of = |v: &JsonValue| -> Vec<Vec<JsonValue>> {
        let cols: Vec<String> = v
            .get("columns")
            .and_then(|c| c.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        v.get("rows")
            .and_then(|r| r.as_array())
            .map(|a| a.to_vec())
            .unwrap_or_default()
            .into_iter()
            .map(|r| {
                if let Some(arr) = r.as_array() {
                    arr.to_vec()
                } else if let Some(obj) = r.as_object() {
                    if !cols.is_empty() {
                        cols.iter()
                            .map(|c| obj.get(c).cloned().unwrap_or(JsonValue::Null))
                            .collect()
                    } else {
                        obj.values().cloned().collect()
                    }
                } else {
                    Vec::new()
                }
            })
            .collect()
    };
    let first_int_val = |v: &JsonValue| -> i64 {
        let Some(row) = v
            .get("rows")
            .and_then(|r| r.as_array())
            .and_then(|a| a.first())
        else {
            return -1;
        };
        if let Some(obj) = row.as_object() {
            obj.values()
                .find_map(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
                .unwrap_or(-1)
        } else if let Some(arr) = row.as_array() {
            arr.first()
                .and_then(|c| c.as_i64().or_else(|| c.as_f64().map(|f| f as i64)))
                .unwrap_or(-1)
        } else {
            -1
        }
    };

    // --- 1. Cross-shard non-aggregate JOINs over built-in aliases on modern 3-shard cluster ---
    let r_spans_ann = rows_of(&query_hdrs(
        &coord_addr,
        "SELECT s.name, a.value_cat FROM spans s JOIN annotations a ON s.name = a.name ORDER BY s.name",
        &admin,
    ));
    assert_eq!(
        r_spans_ann.len(),
        3,
        "spans JOIN annotations across 3 shards must return 3 rows: {r_spans_ann:?}"
    );

    let r_obs_scores = rows_of(&query_hdrs(
        &coord_addr,
        "SELECT o.name, sc.value_cat FROM observations o JOIN scores sc ON o.name = sc.name ORDER BY o.name",
        &admin,
    ));
    assert_eq!(
        r_obs_scores.len(),
        3,
        "observations JOIN scores across 3 shards must return 3 rows: {r_obs_scores:?}"
    );

    let r_spans_dsr = rows_of(&query_hdrs(
        &coord_addr,
        "SELECT s.name, d.name FROM spans s JOIN dataset_runs d ON s.model = d.model ORDER BY s.name",
        &admin,
    ));
    assert_eq!(
        r_spans_dsr.len(),
        3,
        "spans JOIN dataset_runs across 3 shards must return 3 rows (not 9): {r_spans_dsr:?}"
    );

    // --- 1b. Fake v1.13.2 proxy refusing `/api/v1/internal/resolve-tables` AND unknown shuffle names ---
    let rejected_unknown_tables = Arc::new(AtomicUsize::new(0));
    let spawn_strict_v1132_proxy = |backend: String, rejected: Arc<AtomicUsize>| -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind v1132 proxy");
        let proxy_addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let backend = backend.clone();
                let rejected = Arc::clone(&rejected);
                std::thread::spawn(move || {
                    let mut client = stream;
                    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end;
                    loop {
                        let Ok(n) = client.read(&mut tmp) else { return };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&req_buf[..header_end]).to_string();
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while req_buf.len() < header_end + content_len {
                        let Ok(n) = client.read(&mut tmp) else { break };
                        if n == 0 {
                            break;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                    }
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    if first_line.starts_with("POST /api/v1/internal/resolve-tables ") {
                        let body = r#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        return;
                    }
                    if first_line.starts_with("POST /api/v1/internal/shuffle ")
                        && let Ok(body_s) = std::str::from_utf8(&req_buf[header_end..])
                        && let Ok(v) = json::parse(body_s)
                        && let Some(tbl) = v.get("table").and_then(|x| x.as_str())
                        && matches!(
                            tbl.to_ascii_lowercase().as_str(),
                            "dataset_runs"
                                | "annotations"
                                | "observations"
                                | "eval_results"
                                | "tracer_observation_span"
                                | "tracer_observation_span_v2"
                                | "experiment"
                        )
                    {
                        rejected.fetch_add(1, Ordering::Relaxed);
                        let body = format!(r#"{{"error":"unknown table or materialized view '{tbl}'"}}"#);
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        return;
                    }
                    if let Ok(mut upstream) = TcpStream::connect(&backend) {
                        let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = upstream.write_all(&req_buf);
                        let mut resp_bytes = Vec::new();
                        let _ = upstream.read_to_end(&mut resp_bytes);
                        let _ = client.write_all(&resp_bytes);
                    }
                });
            }
        });
        proxy_addr
    };

    let mut legacy_ring = ConsistentHashRing::new(128);
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        let paddr = spawn_strict_v1132_proxy(saddr.clone(), Arc::clone(&rejected_unknown_tables));
        legacy_ring.add_shard(sid as u32, vec![format!("http://{paddr}")]);
    }
    let legacy_coord = spawn_coordinator(legacy_ring, "127.0.0.1:0").expect("spawn legacy coord");

    let r_legacy_dsr = rows_of(&query_hdrs(
        &legacy_coord.addr,
        "SELECT s.name, d.name FROM spans s JOIN dataset_runs d ON s.model = d.model ORDER BY s.name",
        &admin,
    ));
    assert_eq!(
        r_legacy_dsr.len(),
        3,
        "spans JOIN dataset_runs against fake v1.13.2 shards must send canonical `experiments` and deduplicate to 3 rows: {r_legacy_dsr:?}"
    );
    let r_legacy_ann = rows_of(&query_hdrs(
        &legacy_coord.addr,
        "SELECT s.name, a.value_cat FROM spans s JOIN annotations a ON s.name = a.name ORDER BY s.name",
        &admin,
    ));
    assert_eq!(r_legacy_ann.len(), 3, "{r_legacy_ann:?}");
    let r_legacy_obs = rows_of(&query_hdrs(
        &legacy_coord.addr,
        "SELECT o.name, sc.value_cat FROM observations o JOIN scores sc ON o.name = sc.name ORDER BY o.name",
        &admin,
    ));
    assert_eq!(r_legacy_obs.len(), 3, "{r_legacy_obs:?}");
    assert_eq!(
        rejected_unknown_tables.load(Ordering::Relaxed),
        0,
        "coordinator must never send non-canonical built-in aliases to v1.13.2 shuffle"
    );
    legacy_coord.stop();

    // --- 2. Case-insensitive left table name in cross-shard JOIN ---
    let r_case_left = rows_of(&query_hdrs(
        &coord_addr,
        "SELECT spans.name, m.content FROM Spans JOIN memories m ON spans.user_id = m.user_id ORDER BY spans.name",
        &admin,
    ));
    assert_eq!(
        r_case_left.len(),
        3,
        "FROM Spans JOIN memories m ON spans.user_id = m.user_id must return 3 joined rows across 3 shards: {r_case_left:?}"
    );

    // --- 3. Tableless / CTE queries with `ORDER BY 1` and `GROUP BY 1` on cluster ---
    let r_cte_ord = rows_of(&query_hdrs(
        &coord_addr,
        "WITH c AS (SELECT 1 AS x) SELECT x FROM c ORDER BY 1",
        &admin,
    ));
    assert_eq!(
        r_cte_ord,
        vec![vec![JsonValue::Int(1)]],
        "WITH c AS (SELECT 1 AS x) SELECT x FROM c ORDER BY 1 must succeed on cluster"
    );
    let r_sub_gb_ord = rows_of(&query_hdrs(
        &coord_addr,
        "SELECT x FROM (SELECT 1 AS x) s GROUP BY 1 ORDER BY 1",
        &admin,
    ));
    assert_eq!(
        r_sub_gb_ord,
        vec![vec![JsonValue::Int(1)]],
        "SELECT x FROM (SELECT 1 AS x) s GROUP BY 1 ORDER BY 1 must return [[1]] (not NULL)"
    );

    // --- 4. Customer tables `generations`, `dataset_runs`, `experiment` with spans-only RLS ---
    let cust_vals: Vec<String> = tids
        .iter()
        .enumerate()
        .map(|(i, tid)| format!("('{}', 'tenant_a', 'tag_{i}')", tid.to_hex()))
        .collect();
    for tbl in ["generations", "dataset_runs", "experiment"] {
        query_hdrs(
            &coord_addr,
            &format!(
                "CREATE TABLE {tbl} (trace_id String, tenant_id String, tag String) ENGINE = MergeTree ORDER BY trace_id"
            ),
            &spans_rls_a,
        );
        query_hdrs(
            &coord_addr,
            &format!(
                "INSERT INTO {tbl} (trace_id, tenant_id, tag) VALUES {}",
                cust_vals.join(", ")
            ),
            &spans_rls_a,
        );
        assert_eq!(
            first_int_val(&query_hdrs(
                &coord_addr,
                &format!("SELECT count(*) FROM {tbl}"),
                &spans_rls_a,
            )),
            9,
            "role with spans-only RLS must read customer table `{tbl}` across all 3 shards (9 rows)"
        );
        let j_rows = rows_of(&query_hdrs(
            &coord_addr,
            &format!(
                "SELECT s.name, c.tag FROM spans s JOIN {tbl} c ON s.trace_id = c.trace_id ORDER BY s.name"
            ),
            &spans_rls_a,
        ));
        assert_eq!(
            j_rows.len(),
            3,
            "role with spans-only RLS must join spans with customer table `{tbl}` across all 3 shards: {j_rows:?}"
        );
        // Other-tenant role must NOT silently read built-in single-shard data.
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(format!("SELECT count(*) FROM {tbl}")).to_canonical_string()
        );
        let (other_st, other_body) =
            http_req_headers(&coord_addr, "POST", "/api/v1/query", &spans_rls_b, payload.as_bytes());
        assert_eq!(
            other_st, 403,
            "other-tenant role querying customer `{tbl}` must be refused (403), got {other_st}: {other_body}"
        );
    }

    // --- 5. End-to-end probe failover when shard 0 primary endpoint is dead ---
    let dead_port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut partial_ring = ConsistentHashRing::new(128);
    partial_ring.add_shard(
        0,
        vec![format!("http://127.0.0.1:{dead_port}"), format!("http://{}", shard_addrs[0])],
    );
    partial_ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    partial_ring.add_shard(2, vec![format!("http://{}", shard_addrs[2])]);
    let partial_coord = spawn_coordinator(partial_ring, "127.0.0.1:0").expect("spawn partial coord");
    assert_eq!(
        first_int_val(&query_hdrs(
            &partial_coord.addr,
            "SELECT count(*) FROM experiments",
            &admin,
        )),
        1,
        "single-shard built-in experiments must fail over cleanly past dead primary writer"
    );

    partial_coord.stop();
    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn rebalance_from_stateless_shards_is_refused() {
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config};
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_stateless_rebalance_refused_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let open_stateless = |label: &str| -> TrajectDb {
        let mut db = TrajectDb::open(DbConfig::new(base_dir.join(label))).expect("open db");
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = StatelessS3Config::new(label, base_dir.join(format!("{label}_cache")));
        let eng = Arc::new(StatelessS3ServerEngine::new(store, cfg, None).expect("s3 engine"));
        db.attach_stateless_s3(eng);
        db
    };

    let db0 = open_stateless("stateless-s0");
    let db1 = open_stateless("stateless-s1");
    let db2 = open_stateless("stateless-s2");

    // Pre-populate the target shard with 1 span so the test verifies it is never wiped.
    let existing_tid = TraceId([0xee; 16]);
    db2.ingest_spans(vec![Span {
        trace_id: existing_tid,
        span_id: SpanId([0, 0, 0, 0, 0, 0, 0, 1]),
        name: "existing-on-new-shard".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_000_001_000,
        ..Span::default()
    }])
    .expect("ingest existing span on shard 2");

    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).expect("spawn s1");
    let srv2 = spawn_server(db2, "127.0.0.1:0", 2).expect("spawn s2");

    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr))
        .expect("parse ring");
    let state_dir = base_dir.join("coord_state");
    fs::create_dir_all(&state_dir).unwrap();
    let cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(state_dir);
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    // Ingest 200 traces across the 2 stateless shards and scores on 100 of them.
    let mut trace_ids = Vec::with_capacity(200);
    let mut span_items = Vec::with_capacity(200);
    for i in 0u64..200 {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&(i + 1).to_be_bytes());
        bytes[8..16].copy_from_slice(&0x5a5a_0000_0000_0001u64.to_be_bytes());
        let tid = TraceId(bytes).to_hex();
        span_items.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"op-{i}","kind":"INTERNAL","start_ns":{},"end_ns":{}}}"#,
            i + 1,
            1_760_000_000_000_000_000i64 + (i as i64) * 1000,
            1_760_000_000_000_000_500i64 + (i as i64) * 1000,
        ));
        trace_ids.push(tid);
    }
    for chunk in span_items.chunks(50) {
        let body = format!("[{}]", chunk.join(","));
        let (st, resp) = http_req(&coord.addr, "POST", "/api/v1/spans/batch", body.as_bytes());
        assert!((200..300).contains(&st), "span batch failed {st}: {resp}");
    }
    for (i, tid) in trace_ids.iter().take(100).enumerate() {
        let body = format!(
            r#"{{"score_id":"sc-{i}","trace_id":"{tid}","name":"quality","value_num":0.9,"source":"HUMAN"}}"#
        );
        let (st, resp) = http_req(&coord.addr, "POST", "/api/v1/scores", body.as_bytes());
        assert!((200..300).contains(&st), "score ingest failed {st}: {resp}");
    }

    let sql_count = |addr: &str| -> u64 {
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT COUNT(*) FROM spans"}"#,
        );
        assert_eq!(st, 200, "count query failed {st}: {body}");
        let v = json::parse(&body).expect("parse count");
        let rows = v.get("rows").and_then(|r| r.as_array()).expect("rows");
        let cell = if let Some(arr) = rows[0].as_array() {
            arr[0].clone()
        } else if let Some(obj) = rows[0].as_object() {
            obj.values().next().expect("count col").clone()
        } else {
            panic!("unexpected row shape: {:?}", rows[0]);
        };
        match cell {
            JsonValue::Int(n) => n as u64,
            JsonValue::UInt(n) => n,
            JsonValue::String(s) => s.parse().unwrap(),
            other => panic!("unexpected count cell: {other:?}"),
        }
    };

    for prune_source in [true, false] {
        let payload = format!(
            r#"{{"shard_id":2,"endpoints":["http://{}"],"prune_source":{prune_source}}}"#,
            srv2.addr
        );
        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/cluster/rebalance",
            payload.as_bytes(),
        );
        assert_eq!(
            st, 400,
            "rebalance (prune_source={prune_source}) must be refused with HTTP 400, got {st}: {body}"
        );
        assert!(
            body.contains("--stateless-s3") && body.contains("shard 0"),
            "refusal message must mention --stateless-s3 and source shard 0: {body}"
        );

        let (st_stat, body_stat) =
            http_req(&coord.addr, "GET", "/api/v1/cluster/rebalance/status", &[]);
        assert_eq!(st_stat, 200);
        assert!(
            body_stat.contains(r#""phase":"IDLE""#),
            "rebalance status must stay IDLE: {body_stat}"
        );

        assert_eq!(
            sql_count(&coord.addr),
            200,
            "all 200 traces must remain queryable after refusal (prune_source={prune_source})"
        );
        for tid in &trace_ids {
            let (st_t, body_t) = http_req(&coord.addr, "GET", &format!("/api/v1/traces/{tid}"), &[]);
            assert_eq!(
                st_t, 200,
                "trace {tid} must remain readable by ID after refusal: {body_t}"
            );
        }
        assert_eq!(
            sql_count(&srv2.addr),
            1,
            "target shard 2 must keep its pre-existing span (prune_source={prune_source})"
        );
    }

    coord.stop();
    srv0.stop();
    srv1.stop();
    srv2.stop();
    let _ = fs::remove_dir_all(&base_dir);
}

/// Two servers, role with a row policy on `spans`, and one experiment whose only visible span is
/// on the second server: `SELECT experiments.name FROM experiments` returns the experiment name
/// (not NULL), plain SELECT / count(*) / JOIN all see the experiment on server 2, and JOIN
/// deduplicates by `experiment_id` when both servers hold visible spans.
#[test]
fn test_coordinator_spans_rls_sees_experiment_on_second_shard_deduped() {
    run_coordinator_spans_rls_experiment_dedup("spans");
    run_coordinator_spans_rls_experiment_dedup("observations");
}

fn run_coordinator_spans_rls_experiment_dedup(policy_table: &str) {
    use std::collections::HashSet;
    use trajectdb::model::eval::Experiment;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_exp_rls_dedup_{policy_table}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut tmp_ring = ConsistentHashRing::new(128);
    tmp_ring.add_shard(0, vec!["http://127.0.0.1:18100".into()]);
    tmp_ring.add_shard(1, vec!["http://127.0.0.1:18101".into()]);
    let tids = pick_trace_ids_per_shard(&tmp_ring, 2, 1); // [s0_tid, s1_tid]
    assert_eq!(tids.len(), 2);

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    let mut dbs = Vec::new();
    for sid in 0..2usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}"))))
            .expect("open shard db");
        db.create_role(RoleDef {
            role_name: "r_spans".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_r_spans".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{policy_table}_proj_a"),
            table_name: policy_table.into(),
            role_name: "r_spans".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        // Broadcast built-in experiment exists identically on both shards.
        db.put_experiment(Experiment {
            experiment_id: "exp_remote".into(),
            name: "remote_run".into(),
            dataset_name: "ds1".into(),
            dataset_version: 1,
            agent_name: "ag".into(),
            agent_version: "1.0".into(),
            model: "gpt-4".into(),
            prompt_hash: String::new(),
            config: std::collections::BTreeMap::new(),
            created_ns: 1_000,
        })
        .unwrap();
        // Seed the ONLY visible span strictly on shard 1 (second server).
        if sid == 1 {
            db.ingest_spans(vec![Span {
                trace_id: tids[1],
                span_id: SpanId([0, 0, 0, 0, 0, 0, 0, 1]),
                name: "s1_visible".into(),
                attributes: std::collections::BTreeMap::from([(
                    "project_id".into(),
                    JsonValue::String("proj_a".into()),
                )]),
                experiment_id: "exp_remote".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                start_ns: 1_000,
                end_ns: 2_000,
                ..Span::default()
            }])
            .unwrap();
        }
        dbs.push(db.clone());
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let hdrs = [("X-API-Key", "key_r_spans")];

    let query_rows = |sql: &str| -> Vec<JsonValue> {
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.to_string()).to_canonical_string()
        );
        let (st, body) =
            http_req_headers(&coord.addr, "POST", "/api/v1/query", &hdrs, payload.as_bytes());
        assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {body}");
        json::parse(&body)
            .unwrap()
            .get("rows")
            .and_then(|r| r.as_array())
            .map(|a| a.to_vec())
            .unwrap_or_default()
    };

    // Qualified `SELECT experiments.name FROM experiments` must return the name (never NULL).
    let r_qual = query_rows("SELECT experiments.name FROM experiments");
    assert_eq!(r_qual.len(), 1, "qualified SELECT rows: {r_qual:?}");
    let qual_val = r_qual[0]
        .as_object()
        .and_then(|o| o.values().next())
        .and_then(|v| v.as_str());
    assert_eq!(
        qual_val,
        Some("remote_run"),
        "SELECT experiments.name FROM experiments must return the name, not NULL: {r_qual:?}"
    );

    // Only shard 1 has a visible span for `exp_remote`: plain SELECT, count(*), and JOIN all give 1 row.
    for tbl in ["experiments", "experiment", "dataset_runs"] {
        let r_sel = query_rows(&format!("SELECT experiment_id FROM {tbl}"));
        assert_eq!(r_sel.len(), 1, "plain SELECT on {tbl}: {r_sel:?}");
        let r_cnt = query_rows(&format!("SELECT count(*) AS c FROM {tbl}"));
        assert_eq!(r_cnt.len(), 1, "count(*) rows on {tbl}: {r_cnt:?}");
        assert_eq!(
            r_cnt[0].get("c").and_then(|v| v.as_i64()),
            Some(1),
            "count(*) value on {tbl}: {r_cnt:?}"
        );
        let r_join = query_rows(&format!(
            "SELECT e.experiment_id FROM spans s JOIN {tbl} e ON s.experiment_id = e.experiment_id"
        ));
        assert_eq!(r_join.len(), 1, "JOIN on {tbl}: {r_join:?}");
    }

    // Add a visible span for `exp_remote` on shard 0 as well: JOIN deduplicates by `experiment_id`
    // (one experiment row per matching span, not 2x from duplicate experiment rows).
    dbs[0]
        .ingest_spans(vec![Span {
            trace_id: tids[0],
            span_id: SpanId([0, 0, 0, 0, 0, 0, 0, 2]),
            name: "s0_visible".into(),
            attributes: std::collections::BTreeMap::from([(
                "project_id".into(),
                JsonValue::String("proj_a".into()),
            )]),
            experiment_id: "exp_remote".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 3_000,
            end_ns: 4_000,
            ..Span::default()
        }])
        .unwrap();

    for tbl in ["experiments", "experiment", "dataset_runs"] {
        let r_join = query_rows(&format!(
            "SELECT s.name, e.experiment_id FROM spans s JOIN {tbl} e ON s.experiment_id = e.experiment_id"
        ));
        assert_eq!(
            r_join.len(),
            2,
            "2 spans joined against 1 deduplicated experiment on {tbl} must produce 2 rows, not 4: {r_join:?}"
        );
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&base_dir);
}

/// Rolling-upgrade parity: one new shard (implementing `/api/v1/internal/resolve-tables`) and one
/// simulated v1.13.2 shard (returning 404 on `/api/v1/internal/resolve-tables` and rejecting
/// non-canonical `"dataset_runs"` on `/api/v1/internal/shuffle`). A role with a row policy on
/// `spans` running `spans JOIN dataset_runs` must receive HTTP 200 because shuffle sends canonical
/// `"experiments"` whenever the probe did not classify `dataset_runs` as `"customer"`.
#[test]
fn test_coordinator_mixed_new_and_legacy_v1132_spans_rls_join_dataset_runs_200() {
    use std::collections::HashSet;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use trajectdb::model::eval::Experiment;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_mixed_v1132_dr_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut tmp_ring = ConsistentHashRing::new(128);
    tmp_ring.add_shard(0, vec!["http://127.0.0.1:18300".into()]);
    tmp_ring.add_shard(1, vec!["http://127.0.0.1:18301".into()]);
    let tids = pick_trace_ids_per_shard(&tmp_ring, 2, 1);

    let mut shard_handles = Vec::new();
    let mut real_addrs = Vec::new();
    for (sid, &tid) in tids.iter().enumerate().take(2) {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}"))))
            .expect("open shard db");
        db.create_role(RoleDef {
            role_name: "r_spans".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_r_spans".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_spans_mixed".into(),
            table_name: "spans".into(),
            role_name: "r_spans".into(),
            filter_column: "project_id".into(),
            filter_value: "proj_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.put_experiment(Experiment {
            experiment_id: "exp_mixed_1".into(),
            name: "mixed_run".into(),
            dataset_name: "ds_m".into(),
            dataset_version: 1,
            agent_name: "ag".into(),
            agent_version: "1.0".into(),
            model: "gpt-4".into(),
            prompt_hash: String::new(),
            config: std::collections::BTreeMap::new(),
            created_ns: 1_000,
        })
        .unwrap();
        db.ingest_spans(vec![Span {
            trace_id: tid,
            span_id: SpanId([0, 0, 0, 0, 0, 0, 0, (sid as u8) + 1]),
            name: format!("mixed_sp_{sid}"),
            attributes: std::collections::BTreeMap::from([(
                "project_id".into(),
                JsonValue::String("proj_a".into()),
            )]),
            experiment_id: "exp_mixed_1".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_000 + sid as u64,
            end_ns: 2_000 + sid as u64,
            ..Span::default()
        }])
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        real_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Wrap shard 1 in a proxy simulating a v1.13.2 server:
    // - 404 on `POST /api/v1/internal/resolve-tables`
    // - 404 on `POST /api/v1/internal/shuffle` if body asks for `"table":"dataset_runs"` or `"experiment"`
    // - transparently forwards everything else (including canonical `"experiments"`) to shard 1.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind legacy proxy");
    let legacy_addr = proxy_listener.local_addr().unwrap().to_string();
    let backend_addr = real_addrs[1].clone();
    std::thread::spawn(move || {
        for mut client in proxy_listener.incoming().flatten() {
            let backend = backend_addr.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    match client.read(&mut tmp) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none()
                                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            {
                                header_end = Some(pos + 4);
                                let head = String::from_utf8_lossy(&buf[..pos]);
                                for line in head.lines() {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.trim().eq_ignore_ascii_case("content-length")
                                    {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            if let Some(he) = header_end
                                && buf.len() >= he + content_len
                            {
                                break;
                            }
                        }
                    }
                }
                let he = header_end.unwrap();
                let head_str = String::from_utf8_lossy(&buf[..he]);
                let body_str = String::from_utf8_lossy(&buf[he..he + content_len]);
                let is_resolve = head_str.starts_with("POST /api/v1/internal/resolve-tables ");
                let is_non_canon_shuffle = head_str.starts_with("POST /api/v1/internal/shuffle ")
                    && (body_str.contains(r#""table":"dataset_runs""#)
                        || body_str.contains(r#""table":"experiment""#));
                if is_resolve || is_non_canon_shuffle {
                    let msg = br#"{"error":"route or table not found on v1.13.2"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        msg.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                    let _ = client.write_all(msg);
                    return;
                }
                // Force Connection: close to backend for clean single-request relay.
                let mut fwd_head = head_str
                    .replace("Connection: keep-alive", "Connection: close")
                    .replace("connection: keep-alive", "Connection: close");
                if !fwd_head.to_ascii_lowercase().contains("connection:") {
                    fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                }
                if let Ok(mut up) = TcpStream::connect(&backend) {
                    let _ = up.write_all(fwd_head.as_bytes());
                    let _ = up.write_all(&buf[he..he + content_len]);
                    let mut resp = Vec::new();
                    let _ = up.read_to_end(&mut resp);
                    let _ = client.write_all(&resp);
                }
            });
        }
    });

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", real_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{legacy_addr}")]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");

    let hdrs = [("X-API-Key", "key_r_spans")];
    let sql = "SELECT s.name, e.experiment_id FROM spans s JOIN dataset_runs e ON s.experiment_id = e.experiment_id";
    let payload = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    let (st, body) = http_req_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &hdrs,
        payload.as_bytes(),
    );
    assert_eq!(
        st, 200,
        "mixed new + legacy v1.13.2 cluster must answer 200 for `spans JOIN dataset_runs` under spans RLS, got {st}: {body}"
    );
    let rows = json::parse(&body)
        .unwrap()
        .get("rows")
        .and_then(|r| r.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(rows, 2, "expected both spans joined with exp_mixed_1: {body}");

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

#[test]
fn rebalance_from_second_stateless_source_is_refused() {
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{
        CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
    };
    use trajectdb::storage::object_store::InMemoryObjectStore;
    use trajectdb::storage::stateless_ingest::{StatelessS3Config, StatelessS3ServerEngine};

    let base_dir = std::env::temp_dir().join(format!(
        "trajectdb_second_stateless_rebalance_refused_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // Shard 0 is local; only the second source (shard 1) runs --stateless-s3.
    let db0 = TrajectDb::open(DbConfig::new(base_dir.join("local-s0"))).expect("open local s0");
    let mut db1 = TrajectDb::open(DbConfig::new(base_dir.join("stateless-s1"))).expect("open s1");
    let store1 = Arc::new(InMemoryObjectStore::new());
    let cfg1 = StatelessS3Config::new("stateless-s1", base_dir.join("stateless-s1_cache"));
    let eng1 = Arc::new(StatelessS3ServerEngine::new(store1, cfg1, None).expect("s3 engine s1"));
    db1.attach_stateless_s3(eng1);

    let db2 = TrajectDb::open(DbConfig::new(base_dir.join("local-s2"))).expect("open target s2");
    // Pre-populate the new shard with 1 span so the test verifies it is never wiped.
    db2.ingest_spans(vec![Span {
        trace_id: TraceId([0xdd; 16]),
        span_id: SpanId([0, 0, 0, 0, 0, 0, 0, 1]),
        name: "existing-on-target-shard".into(),
        start_ns: 1_760_000_000_000_000_000,
        end_ns: 1_760_000_000_000_001_000,
        ..Span::default()
    }])
    .expect("ingest existing span on shard 2");

    let srv0 = spawn_server(db0, "127.0.0.1:0", 2).expect("spawn s0");
    let srv1 = spawn_server(db1, "127.0.0.1:0", 2).expect("spawn s1");
    let srv2 = spawn_server(db2, "127.0.0.1:0", 2).expect("spawn s2");

    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", srv0.addr, srv1.addr))
        .expect("parse ring");
    let state_dir = base_dir.join("coord_state");
    fs::create_dir_all(&state_dir).unwrap();
    let cfg = CoordinatorConfig::new("127.0.0.1:0").with_state_dir(state_dir);
    let coord = spawn_coordinator_with_config(ring, cfg).expect("spawn coordinator");

    let mut trace_ids = Vec::with_capacity(100);
    let mut span_items = Vec::with_capacity(100);
    for i in 0u64..100 {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&(i + 1).to_be_bytes());
        bytes[8..16].copy_from_slice(&0x6b6b_0000_0000_0001u64.to_be_bytes());
        let tid = TraceId(bytes).to_hex();
        span_items.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"mix-op-{i}","kind":"INTERNAL","start_ns":{},"end_ns":{}}}"#,
            i + 1,
            1_760_000_000_000_000_000i64 + (i as i64) * 1000,
            1_760_000_000_000_000_500i64 + (i as i64) * 1000,
        ));
        trace_ids.push(tid);
    }
    for chunk in span_items.chunks(50) {
        let body = format!("[{}]", chunk.join(","));
        let (st, resp) = http_req(&coord.addr, "POST", "/api/v1/spans/batch", body.as_bytes());
        assert!((200..300).contains(&st), "span batch failed {st}: {resp}");
    }
    for (i, tid) in trace_ids.iter().take(50).enumerate() {
        let body = format!(
            r#"{{"score_id":"mix-sc-{i}","trace_id":"{tid}","name":"quality","value_num":0.9,"source":"HUMAN"}}"#
        );
        let (st, resp) = http_req(&coord.addr, "POST", "/api/v1/scores", body.as_bytes());
        assert!((200..300).contains(&st), "score ingest failed {st}: {resp}");
    }

    let sql_count = |addr: &str| -> u64 {
        let (st, body) = http_req(
            addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT COUNT(*) FROM spans"}"#,
        );
        assert_eq!(st, 200, "count query failed {st}: {body}");
        let v = json::parse(&body).expect("parse count");
        let rows = v.get("rows").and_then(|r| r.as_array()).expect("rows");
        let cell = if let Some(arr) = rows[0].as_array() {
            arr[0].clone()
        } else if let Some(obj) = rows[0].as_object() {
            obj.values().next().expect("count col").clone()
        } else {
            panic!("unexpected row shape: {:?}", rows[0]);
        };
        match cell {
            JsonValue::Int(n) => n as u64,
            JsonValue::UInt(n) => n,
            JsonValue::String(s) => s.parse().unwrap(),
            other => panic!("unexpected count cell: {other:?}"),
        }
    };

    for prune_source in [true, false] {
        let payload = format!(
            r#"{{"shard_id":2,"endpoints":["http://{}"],"prune_source":{prune_source}}}"#,
            srv2.addr
        );
        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/cluster/rebalance",
            payload.as_bytes(),
        );
        assert_eq!(
            st, 400,
            "rebalance with stateless second source (prune_source={prune_source}) must be refused with HTTP 400, got {st}: {body}"
        );
        assert!(
            body.contains("--stateless-s3") && body.contains("shard 1"),
            "refusal message must name shard 1 and --stateless-s3: {body}"
        );

        let (st_stat, body_stat) =
            http_req(&coord.addr, "GET", "/api/v1/cluster/rebalance/status", &[]);
        assert_eq!(st_stat, 200);
        assert!(
            body_stat.contains(r#""phase":"IDLE""#),
            "rebalance status must stay IDLE: {body_stat}"
        );
        assert_eq!(sql_count(&coord.addr), 100);
        for tid in &trace_ids {
            let (st_t, body_t) = http_req(&coord.addr, "GET", &format!("/api/v1/traces/{tid}"), &[]);
            assert_eq!(
                st_t, 200,
                "trace {tid} must remain readable after refusal: {body_t}"
            );
        }
        assert_eq!(
            sql_count(&srv2.addr),
            1,
            "new shard 2 must keep its pre-existing span (prune_source={prune_source})"
        );
    }

    coord.stop();
    srv0.stop();
    srv1.stop();
    srv2.stop();
    let _ = fs::remove_dir_all(&base_dir);
}
