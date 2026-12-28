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
    http_req_headers_timeout(addr, method, path, extra_headers, body, Duration::from_secs(15))
}

fn http_req_headers_timeout(
    addr: &str,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    timeout: Duration,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(timeout)).unwrap();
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

    // 4. Rule 1: HTTP 500 on the routing probe counts as `busy` (never falls back to all shards;
    //    when all busy servers leave via `away`, returns 503 with retry hint), while `old` (404)
    //    on the probe falls back to the data path and returns the shard's exact HTTP 500 error.
    let spawn_500_then_close_mock = || -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 500 mock");
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let mut probe_count = 0usize;
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { break };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                if head.starts_with("GET /readyz ") {
                    let _ = s.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"ready\":true}",
                    );
                    continue;
                }
                let body = r#"{"error":"simulated probe failure"}"#;
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                probe_count += 1;
                if probe_count >= 1 {
                    break;
                }
            }
        });
        addr
    };
    let m0 = spawn_500_then_close_mock();
    let m1 = spawn_500_then_close_mock();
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
        "5xx on resolve-tables is busy and must return 503 (never fall back to all shards), got {probe_st}: {probe_body}"
    );
    assert!(
        probe_body.contains("retry_after_ms"),
        "expected 503 retry hint body, got: {probe_body}"
    );
    bad_coord.stop();

    // When all servers answer `old` (404) to the probe and HTTP 500 to `/api/v1/query`, the
    // coordinator falls back to the data path and returns the shard's exact HTTP 500 error.
    let spawn_old_probe_500_data_mock = || -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind old+500 mock");
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(16) {
                let Ok(mut s) = stream else { break };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                if head.starts_with("POST /api/v1/internal/resolve-tables ") {
                    let b = r#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#;
                    let resp = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let b = r#"{"error":"simulated probe failure"}"#;
                    let resp = format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            }
        });
        addr
    };
    let d0 = spawn_old_probe_500_data_mock();
    let d1 = spawn_old_probe_500_data_mock();
    let mut data_err_ring = ConsistentHashRing::new(16);
    data_err_ring.add_shard(0, vec![format!("http://{d0}")]);
    data_err_ring.add_shard(1, vec![format!("http://{d1}")]);
    let data_err_coord =
        spawn_coordinator(data_err_ring, "127.0.0.1:0").expect("spawn data err coord");
    let (data_st, data_body) = http_req_headers(
        &data_err_coord.addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT count(*) FROM events"}"#,
    );
    assert_eq!(
        data_st, 500,
        "coordinator must fall back to data path on old (404) probe and return shard HTTP 500, got {data_st}: {data_body}"
    );
    assert!(
        data_body.contains("simulated probe failure"),
        "expected shard data error body, got: {data_body}"
    );
    data_err_coord.stop();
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
    let legacy_coord =
        spawn_coordinator(legacy_ring.clone(), "127.0.0.1:0").expect("spawn legacy coord");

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
    // Use a fresh coordinator for the real-403 test because `legacy_coord` remembers the v1.13.2
    // endpoints as `old` for 60 s after the 404 responses above.
    let real_403_coord =
        spawn_coordinator(legacy_ring, "127.0.0.1:0").expect("spawn real 403 coord");
    let (real_403_st, real_403_body) = http_req_headers(
        &real_403_coord.addr,
        "POST",
        "/api/v1/query",
        &[("X-API-Key", "key_real_403")],
        br#"{"query":"SELECT count(*) FROM Events"}"#,
    );
    assert_eq!(
        real_403_st, 403,
        "real non-legacy 403 from probe must pass through as HTTP 403, got {real_403_st}: {real_403_body}"
    );

    real_403_coord.stop();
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
/// When a customer table shadows `dataset_runs`, `experiment`, or `generations` (in any spelling),
/// `POST /api/v1/internal/resolve-tables` returns `"denied"` only for those three names and keeps
/// `"not_found"` for unrelated private tables. Both a wildcard role from another tenant and a role
/// lacking a grant on the shadowed table are refused on plain SELECTs and cross-shard JOINs rather
/// than reading built-in rows.
#[test]
fn test_coordinator_unauthorized_join_on_shadowed_dataset_runs_and_experiment_returns_403() {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_shadow_403_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut tmp_ring = ConsistentHashRing::new(128);
    tmp_ring.add_shard(0, vec!["http://127.0.0.1:18200".into()]);
    tmp_ring.add_shard(1, vec!["http://127.0.0.1:18201".into()]);
    let tids = pick_trace_ids_per_shard(&tmp_ring, 2, 1);

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for (sid, &tid) in tids.iter().enumerate().take(2) {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}"))))
            .expect("open shard db");
        db.create_role(RoleDef {
            role_name: "owner_a".into(),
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
            role_name: "owner_a".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "other_b".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into(), "experiments".into()]),
            api_key: Some("key_other_b".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "other_wild".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_other_wild".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_other_wild".into(),
            table_name: "*".into(),
            role_name: "other_wild".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_b".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let mut attrs = std::collections::BTreeMap::new();
        attrs.insert(
            "tenant_id".into(),
            JsonValue::String(if sid == 0 { "tenant_a" } else { "tenant_b" }.into()),
        );
        db.ingest_spans(vec![Span {
            trace_id: tid,
            span_id: SpanId([0, 0, 0, 0, 0, 0, 0, (sid as u8) + 1]),
            name: format!("sp_{sid}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            attributes: attrs,
            start_ns: 1_000,
            end_ns: 2_000,
            ..Span::default()
        }])
        .unwrap();

        // `owner_a` creates custom tables shadowing `dataset_runs`, `experiment`, `generations`,
        // plus an unrelated private table `priv_other` on every shard.
        for tbl in ["dataset_runs", "experiment", "generations", "priv_other"] {
            db.query_as_role(
                &format!("CREATE TABLE {tbl} (id Int64, tenant_id String) ENGINE = MergeTree ORDER BY id"),
                Some("owner_a"),
            )
            .unwrap();
        }
        if sid == 0 {
            db.query_as_role(
                "INSERT INTO dataset_runs (id, tenant_id) VALUES (42, 'tenant_a')",
                Some("owner_a"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO experiment (id, tenant_id) VALUES (77, 'tenant_a')",
                Some("owner_a"),
            )
            .unwrap();
            db.query_as_role(
                "INSERT INTO generations (id, tenant_id) VALUES (99, 'tenant_a')",
                Some("owner_a"),
            )
            .unwrap();
        }

        let h = spawn_server(db, "127.0.0.1:0", 4).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Verify direct probe classification: `"denied"` ONLY for shadowed `dataset_runs`,
    // `experiment`, and `generations` (any spelling); `"not_found"` for `priv_other`.
    let probe_body = br#"{"database":"default","tables":["dataset_runs","Dataset_Runs","experiment","Experiment","generations","Generations","priv_other"]}"#;
    for key in ["key_other_b", "key_other_wild"] {
        let (st, body) = http_req_headers(
            &shard_addrs[0],
            "POST",
            "/api/v1/internal/resolve-tables",
            &[("X-API-Key", key)],
            probe_body,
        );
        assert_eq!(st, 200, "probe failed for {key}: {body}");
        let v = json::parse(&body).unwrap();
        let tbls = v.get("tables").and_then(|t| t.as_object()).unwrap();
        for name in [
            "dataset_runs",
            "Dataset_Runs",
            "experiment",
            "Experiment",
            "generations",
            "Generations",
        ] {
            assert_eq!(
                tbls.get(name).and_then(|x| x.as_str()),
                Some("denied"),
                "expected denied for `{name}` under {key}: {body}"
            );
        }
        assert_eq!(
            tbls.get("priv_other").and_then(|x| x.as_str()),
            Some("not_found"),
            "unrelated private table must stay not_found under {key}: {body}"
        );
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");

    let queries = [
        "SELECT s.trace_id, d.id FROM spans s JOIN dataset_runs d ON 1 = 1",
        "SELECT s.trace_id, d.id FROM spans s JOIN Dataset_Runs d ON 1 = 1",
        "SELECT s.trace_id, e.id FROM spans s JOIN experiment e ON 1 = 1",
        "SELECT s.trace_id, e.id FROM spans s JOIN Experiment e ON 1 = 1",
        "SELECT s.trace_id, g.id FROM spans s JOIN generations g ON 1 = 1",
        "SELECT s.trace_id, g.id FROM spans s JOIN Generations g ON 1 = 1",
        "SELECT id FROM dataset_runs",
        "SELECT id FROM Dataset_Runs",
        "SELECT id FROM experiment",
        "SELECT id FROM Experiment",
        "SELECT id FROM generations",
        "SELECT id FROM Generations",
    ];

    // Owner succeeds with HTTP 200 and sees its custom table rows on every query.
    let owner_hdrs = [("X-API-Key", "key_owner_a")];
    for sql in &queries {
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String((*sql).to_string()).to_canonical_string()
        );
        let (st, body) = http_req_headers(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &owner_hdrs,
            payload.as_bytes(),
        );
        assert_eq!(st, 200, "owner_a `{sql}` failed ({st}): {body}");
        let rows = json::parse(&body)
            .unwrap()
            .get("rows")
            .and_then(|r| r.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        assert!(rows > 0, "owner_a must see rows for `{sql}`: {body}");
    }

    // Both `other_wild` (`*` non-owner) and `other_b` (lacking table grant) MUST be refused
    // with HTTP 403, NEVER HTTP 200.
    for (label, key) in [
        ("other_wild", "key_other_wild"),
        ("other_b", "key_other_b"),
    ] {
        let hdrs = [("X-API-Key", key)];
        for sql in &queries {
            let payload = format!(
                r#"{{"query":{}}}"#,
                JsonValue::String((*sql).to_string()).to_canonical_string()
            );
            let (st, body) = http_req_headers(
                &coord.addr,
                "POST",
                "/api/v1/query",
                &hdrs,
                payload.as_bytes(),
            );
            assert_eq!(
                st, 403,
                "{label} must receive HTTP 403 on shadowed table query `{sql}`, got {st}: {body}"
            );
        }
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Holding `db.inner.write()` for 5 seconds on all shards must not fail or mark any live server
/// failed when a non-admin role (with an API key) queries a customer table — both with 16
/// concurrent queries at once and with one closed replica endpoint in the ring.
#[test]
fn test_coordinator_probe_lock_held_5s_non_admin_closed_endpoint_and_16_concurrent() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};
    use std::time::Instant;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_lock5s_nonadmin_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // All 3 in-process shards share one process-global `QueryConcurrencyGovernor` (in production
    // each shard runs in its own process with its own governor). Size each concurrent wave and
    // shard HTTP worker pool so 3-shard scatter queries blocked on the 5 s write lock stay within
    // the shared fast-lane active + waiting budget (`2 * max_concurrent`, with headroom) even on
    // 4-vCPU CI runners (`max_concurrent == 16` -> 2 waves of 8; >=16-vCPU -> 1 wave of 16).
    let max_c = trajectdb::server::global_query_governor().max_concurrent();
    let wave_size = (max_c.saturating_mul(2).saturating_sub(8) / 3).clamp(4, 16);
    let shard_workers = (wave_size * 6 + 16).clamp(32, 128);

    let mut shard_dbs = Vec::new();
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}"))))
            .expect("open shard db");
        db.create_role(RoleDef {
            role_name: "orders_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["orders".into()]),
            api_key: Some("key_orders_nonadmin".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_orders_reader".into(),
            table_name: "*".into(),
            role_name: "orders_reader".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.query("CREATE TABLE orders (id Int64, tenant_id String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 4;
        db.query(&format!(
            "INSERT INTO orders (id, tenant_id) VALUES ({}, 'tenant_a'), ({}, 'tenant_a'), ({}, 'tenant_a'), ({}, 'tenant_a')",
            base + 1,
            base + 2,
            base + 3,
            base + 4
        ))
        .unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", shard_workers).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
        shard_dbs.push(db);
    }

    let mut ring = ConsistentHashRing::new(128);
    let mut live_eps = Vec::new();
    for (sid, addr) in shard_addrs.iter().enumerate() {
        let ep = format!("http://{addr}");
        ring.add_shard(sid as u32, vec![ep.clone()]);
        live_eps.push(ep);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let hdrs = [("X-API-Key", "key_orders_nonadmin")];

    // Warm auth cache once before acquiring the 5-second write lock (simulating a live server
    // entering a long DELETE while roles are already cached).
    let warmup_body = br#"{"query":"SELECT count(*) AS c FROM orders"}"#;
    let (st_w, body_w) =
        http_req_headers(&coord.addr, "POST", "/api/v1/query", &hdrs, warmup_body);
    assert_eq!(st_w, 200, "warmup query failed: {body_w}");
    assert_eq!(first_int_val(&json::parse(&body_w).unwrap()), 12);

    // Hold `db.inner.write()` for 5 seconds on ALL 3 shards simultaneously.
    let hold_dur = Duration::from_secs(5);
    let locked_barrier = Arc::new(Barrier::new(4));
    let mut lock_threads = Vec::new();
    for db in &shard_dbs {
        let db_c = db.clone();
        let bar = Arc::clone(&locked_barrier);
        lock_threads.push(std::thread::spawn(move || {
            db_c.hold_write_lock_for_test(hold_dur, || {
                bar.wait();
            })
            .unwrap();
        }));
    }
    locked_barrier.wait();

    // Direct resolve-tables probe on shard 0 must answer `"customer"` in well under 1 second
    // without blocking on `db.inner` even for a non-admin role.
    let probe_t0 = Instant::now();
    let (pst, pbody) = http_req_headers(
        &shard_addrs[0],
        "POST",
        "/api/v1/internal/resolve-tables",
        &hdrs,
        br#"{"database":"default","tables":["orders"]}"#,
    );
    assert_eq!(pst, 200, "direct resolve-tables failed: {pbody}");
    assert!(
        probe_t0.elapsed() < Duration::from_secs(1),
        "non-admin customer table probe must not wait on db.inner, took {:?}",
        probe_t0.elapsed()
    );
    assert_eq!(
        json::parse(&pbody)
            .unwrap()
            .get("tables")
            .and_then(|t| t.get("orders"))
            .and_then(|v| v.as_str()),
        Some("customer")
    );

    // Fire 16 concurrent queries while the 5-second write lock is held across all 3 shards
    // (1 wave of 16 when the shared governor holds >= 48 in-flight shard queries; otherwise
    // split into waves of `wave_size` each under its own 5-second write lock across all 3 shards).
    let first_wave = 16usize.min(wave_size);
    let mut q_threads = Vec::new();
    for _ in 0..first_wave {
        let addr = coord.addr.clone();
        q_threads.push(std::thread::spawn(move || {
            let (st, body) = http_req_headers(
                &addr,
                "POST",
                "/api/v1/query",
                &[("X-API-Key", "key_orders_nonadmin")],
                br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
            );
            assert_eq!(st, 200, "concurrent non-admin query failed ({st}): {body}");
            assert_eq!(
                first_int_val(&json::parse(&body).unwrap()),
                12,
                "expected all 12 rows: {body}"
            );
        }));
    }
    for t in q_threads {
        t.join().unwrap();
    }
    for t in lock_threads {
        t.join().unwrap();
    }
    let mut remaining = 16usize.saturating_sub(first_wave);
    while remaining > 0 {
        let batch = remaining.min(wave_size);
        let wave_barrier = Arc::new(Barrier::new(4));
        let mut wave_locks = Vec::new();
        for db in &shard_dbs {
            let db_c = db.clone();
            let bar = Arc::clone(&wave_barrier);
            wave_locks.push(std::thread::spawn(move || {
                db_c.hold_write_lock_for_test(hold_dur, || {
                    bar.wait();
                })
                .unwrap();
            }));
        }
        wave_barrier.wait();
        let mut wave_q = Vec::new();
        for _ in 0..batch {
            let addr = coord.addr.clone();
            wave_q.push(std::thread::spawn(move || {
                let (st, body) = http_req_headers(
                    &addr,
                    "POST",
                    "/api/v1/query",
                    &[("X-API-Key", "key_orders_nonadmin")],
                    br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
                );
                assert_eq!(st, 200, "concurrent non-admin query failed ({st}): {body}");
                assert_eq!(
                    first_int_val(&json::parse(&body).unwrap()),
                    12,
                    "expected all 12 rows: {body}"
                );
            }));
        }
        for t in wave_q {
            t.join().unwrap();
        }
        for t in wave_locks {
            t.join().unwrap();
        }
        remaining -= batch;
    }
    for ep in &live_eps {
        let (fails, ejected) = coord.state().endpoint_health_status(ep);
        assert_eq!(
            (fails, ejected),
            (0, false),
            "live server {ep} must not be marked failed after 5s write lock + 16 concurrent queries"
        );
    }

    // Also test with one closed endpoint on Shard 0 while the 5-second write lock is held across
    // all 3 shards: query returns 200 with all 12 rows and no live server is marked failed.
    let closed_ep = {
        let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", tmp.local_addr().unwrap())
    };
    let mut ring_closed = ConsistentHashRing::new(128);
    ring_closed.add_shard(0, vec![closed_ep, live_eps[0].clone()]);
    ring_closed.add_shard(1, vec![live_eps[1].clone()]);
    ring_closed.add_shard(2, vec![live_eps[2].clone()]);
    let coord_closed =
        spawn_coordinator(ring_closed, "127.0.0.1:0").expect("spawn coordinator with closed ep");

    let locked_barrier2 = Arc::new(Barrier::new(4));
    let mut lock_threads2 = Vec::new();
    for db in &shard_dbs {
        let db_c = db.clone();
        let bar = Arc::clone(&locked_barrier2);
        lock_threads2.push(std::thread::spawn(move || {
            db_c.hold_write_lock_for_test(hold_dur, || {
                bar.wait();
            })
            .unwrap();
        }));
    }
    locked_barrier2.wait();

    let (st_c, body_c) = http_req_headers(
        &coord_closed.addr,
        "POST",
        "/api/v1/query",
        &hdrs,
        br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
    );
    for t in lock_threads2 {
        t.join().unwrap();
    }
    assert_eq!(st_c, 200, "closed-endpoint non-admin query under 5s lock failed: {body_c}");
    assert_eq!(first_int_val(&json::parse(&body_c).unwrap()), 12);
    for ep in &live_eps {
        let (fails, ejected) = coord_closed.state().endpoint_health_status(ep);
        assert_eq!(
            (fails, ejected),
            (0, false),
            "live server {ep} must not be marked failed when another endpoint is closed"
        );
    }

    coord_closed.stop();
    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// A registered external lake table with 2 rows queried across 3 shards while `db.inner.write()`
/// is held on all 3 shards must wait on `"busy"` and return 2 rows (single-shard), NEVER 6.
#[test]
fn test_coordinator_probe_lake_table_under_lock_returns_2_not_6() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_lake_lock_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("two_rows.parquet");
    let cols = vec!["id".to_string(), "label".to_string()];
    let rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into())],
        vec![JsonValue::Int(2), JsonValue::String("b".into())],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();
    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);

    let mut shard_dbs = Vec::new();
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let cfg = DbConfig::new(base_dir.join(format!("shard_{sid}"))).with_external_access_policy(
            trajectdb::storage::external_lake::ExternalAccessPolicy::with_local_root(&lake_root),
        );
        let db = TrajectDb::open(cfg).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin_lake".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "lake_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["lake_events".into()]),
            api_key: Some("key_lake_reader".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_lake_reader".into(),
            table_name: "*".into(),
            role_name: "lake_reader".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 8).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
        shard_dbs.push(db);
    }

    let mut ring = ConsistentHashRing::new(128);
    let mut live_eps = Vec::new();
    for (sid, addr) in shard_addrs.iter().enumerate() {
        let ep = format!("http://{addr}");
        ring.add_shard(sid as u32, vec![ep.clone()]);
        live_eps.push(ep);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let admin = [("X-API-Key", "key_admin_lake")];
    let reader = [("X-API-Key", "key_lake_reader")];

    let reg = format!(
        r#"{{"name":"lake_events","format":"parquet","location":"{pq_uri}","tenant_id":"tenant_a"}}"#
    );
    let (st, body) = http_req_headers(
        &coord.addr,
        "POST",
        "/api/v1/lake/external-tables",
        &admin,
        reg.as_bytes(),
    );
    assert!((200..300).contains(&st), "register lake table failed ({st}): {body}");

    // Warm auth cache once before holding `db.inner.write()` on all 3 shards.
    let (st_w, body_w) = http_req_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &reader,
        br#"{"query":"SELECT count(*) AS c FROM lake_events"}"#,
    );
    assert_eq!(st_w, 200, "warmup lake query failed: {body_w}");
    assert_eq!(first_int_val(&json::parse(&body_w).unwrap()), 2);

    // Hold `db.inner.write()` on ALL 3 shards for 2.5 seconds so probe receives `"busy"` and
    // must retry instead of scattering across all 3 shards (which would count 6).
    let locked_barrier = Arc::new(Barrier::new(4));
    let mut lock_threads = Vec::new();
    for db in &shard_dbs {
        let db_c = db.clone();
        let bar = Arc::clone(&locked_barrier);
        lock_threads.push(std::thread::spawn(move || {
            db_c.hold_write_lock_for_test(Duration::from_millis(2500), || {
                bar.wait();
            })
            .unwrap();
        }));
    }
    locked_barrier.wait();

    let (st_q, body_q) = http_req_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &reader,
        br#"{"query":"SELECT count(*) AS c FROM lake_events"}"#,
    );
    for t in lock_threads {
        t.join().unwrap();
    }
    assert_eq!(st_q, 200, "lake query under write lock failed ({st_q}): {body_q}");
    assert_eq!(
        first_int_val(&json::parse(&body_q).unwrap()),
        2,
        "lake table under lock must return 2 rows (single-shard), not 6: {body_q}"
    );
    for ep in &live_eps {
        assert_eq!(
            coord.state().endpoint_health_status(ep),
            (0, false),
            "busy probe must not mark {ep} failed"
        );
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Customer table `generations` with 12 rows across 3 shards:
/// 1. When leaders are busy and a follower has not applied `CREATE TABLE generations` yet, the
///    coordinator rejects the follower's `"single_shard"` answer, retries the leader, and returns
///    all 12 rows.
/// 2. Under `PreferReaders` with a reader that has not applied `CREATE TABLE generations` yet, the
///    coordinator asks writers first and returns all 12 rows.
#[test]
fn test_coordinator_probe_customer_generations_12_rows_stale_follower_and_stale_reader() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, ReadRoutingPolicy,
    };

    fn spawn_busy_once_proxy(backend_addr: String) -> (String, Arc<AtomicUsize>) {
        let probe_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&probe_hits);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind busy-once proxy");
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let backend = backend_addr.clone();
                let hits = Arc::clone(&hits_bg);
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
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ")
                        && hits.fetch_add(1, Ordering::SeqCst) == 0
                    {
                        let b = br#"{"error":"overloaded"}"#;
                        let resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nX-TrajectDB-Overloaded: admission\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        let _ = client.write_all(b);
                        return;
                    }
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
        (addr, probe_hits)
    }

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_gen12_stale_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}"))))
            .expect("open shard db");
        db.query("CREATE TABLE generations (id Int64, tag String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 4;
        db.query(&format!(
            "INSERT INTO generations (id, tag) VALUES ({}, 't1'), ({}, 't2'), ({}, 't3'), ({}, 't4')",
            base + 1,
            base + 2,
            base + 3,
            base + 4
        ))
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 8).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Stale replica/reader DB that has NOT applied `CREATE TABLE generations` yet (so its
    // `resolve-tables` classifies `generations` as built-in `"single_shard"`).
    let stale_db = TrajectDb::open(DbConfig::new(base_dir.join("stale_node"))).unwrap();
    let stale_srv = spawn_server(stale_db, "127.0.0.1:0", 8).expect("spawn stale http");

    // 1. Stale follower while all leaders are busy on Round 0: must return 12 rows (never 0 or 4).
    let (p0, h0) = spawn_busy_once_proxy(shard_addrs[0].clone());
    let (p1, _h1) = spawn_busy_once_proxy(shard_addrs[1].clone());
    let (p2, _h2) = spawn_busy_once_proxy(shard_addrs[2].clone());
    let mut ring_f = ConsistentHashRing::new(128);
    ring_f.add_shard(
        0,
        vec![format!("http://{p0}"), format!("http://{}", stale_srv.addr)],
    );
    ring_f.add_shard(1, vec![format!("http://{p1}")]);
    ring_f.add_shard(2, vec![format!("http://{p2}")]);
    let coord_f = spawn_coordinator(ring_f, "127.0.0.1:0").expect("spawn follower coord");

    let (st_f, body_f) = http_req(
        &coord_f.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_f, 200, "stale follower query failed ({st_f}): {body_f}");
    assert_eq!(
        first_int_val(&json::parse(&body_f).unwrap()),
        12,
        "customer `generations` with busy leader + stale follower must return 12 rows: {body_f}"
    );
    assert!(
        h0.load(Ordering::SeqCst) >= 2,
        "leader 0 must be retried after rejecting stale follower single_shard"
    );

    // Confirm the stale node genuinely lacks `CREATE TABLE generations` and classifies it as
    // built-in `"single_shard"` on its own probe.
    let (sp_st, sp_body) = http_req(
        &stale_srv.addr,
        "POST",
        "/api/v1/internal/resolve-tables",
        br#"{"database":"default","tables":["generations"]}"#,
    );
    assert_eq!(sp_st, 200, "stale probe failed: {sp_body}");
    assert_eq!(
        json::parse(&sp_body)
            .unwrap()
            .get("tables")
            .and_then(|t| t.get("generations"))
            .and_then(|v| v.as_str()),
        Some("single_shard")
    );

    // 2. Stale reader under PreferReaders that has not applied `CREATE TABLE generations` yet:
    //    forward `/api/v1/internal/resolve-tables` to `stale_srv` (which returns `"single_shard"`)
    //    and return 404 on data reads so `PreferReaders` falls back to writers. If the coordinator
    //    had probed the reader first it would have trusted `"single_shard"` and returned only 4
    //    rows from Shard 0; probing writers first queries all 3 shards and returns all 12 rows.
    let stale_reader_probe_hits = Arc::new(AtomicUsize::new(0));
    let sr_hits_bg = Arc::clone(&stale_reader_probe_hits);
    let stale_backend = stale_srv.addr.clone();
    let sr_listener = TcpListener::bind("127.0.0.1:0").expect("bind stale reader proxy");
    let sr_addr = sr_listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut client in sr_listener.incoming().flatten() {
            let backend = stale_backend.clone();
            let hits = Arc::clone(&sr_hits_bg);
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
                if head_str.starts_with("GET /readyz ") {
                    let _ = client.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"ready\":true}",
                    );
                    return;
                }
                if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                    hits.fetch_add(1, Ordering::SeqCst);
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
                    return;
                }
                let msg = br#"{"error":"target shard snapshot not caught up on reader"}"#;
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    msg.len()
                );
                let _ = client.write_all(resp.as_bytes());
                let _ = client.write_all(msg);
            });
        }
    });

    let mut ring_r = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring_r.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let cfg_r = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{sr_addr}")]);
    let coord_r =
        spawn_coordinator_with_config(ring_r, cfg_r).expect("spawn prefer_readers coord");

    let (st_r, body_r) = http_req(
        &coord_r.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_r, 200, "stale reader PreferReaders query failed ({st_r}): {body_r}");
    assert_eq!(
        first_int_val(&json::parse(&body_r).unwrap()),
        12,
        "customer `generations` with stale reader must return 12 rows: {body_r}"
    );
    assert_eq!(
        stale_reader_probe_hits.load(Ordering::SeqCst),
        0,
        "PreferReaders must ask writers first and never probe the stale reader while writers answer"
    );

    coord_r.stop();
    coord_f.stop();
    stale_srv.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// With all writers stopped and without Multi-Raft:
/// - `SELECT max(created_ns) FROM experiments` succeeds from the reader under both `PreferReaders`
///   and `ReadersOnly` (and `ReadersOnly` never contacts a live writer).
/// - `SELECT * FROM nosuch` fails immediately without waiting on stopped writers.
#[test]
fn test_coordinator_probe_all_writers_stopped_readers_prefer_and_only_no_multiraft() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, ReadRoutingPolicy,
    };
    use trajectdb::model::eval::Experiment;

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_stopped_writers_reader_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // Two writer shards (then stopped) + mirrored reader DBs mounted on a multi-shard reader proxy.
    let mut stopped_writer_addrs = Vec::new();
    let mut reader_shard_addrs = Vec::new();
    let mut reader_handles = Vec::new();
    for sid in 0..2usize {
        let w_db = TrajectDb::open(DbConfig::new(base_dir.join(format!("writer_{sid}")))).unwrap();
        let r_db = TrajectDb::open(DbConfig::new(base_dir.join(format!("reader_{sid}")))).unwrap();
        for (eid, dv, ts) in [("exp_1", 1u32, 1_000u64), ("exp_2", 2u32, 2_500u64)] {
            let exp = Experiment {
                experiment_id: eid.into(),
                name: format!("run_{eid}"),
                dataset_name: "ds".into(),
                dataset_version: dv,
                agent_name: "ag".into(),
                agent_version: "1.0".into(),
                model: "gpt-4".into(),
                prompt_hash: String::new(),
                config: std::collections::BTreeMap::new(),
                created_ns: ts,
            };
            w_db.put_experiment(exp.clone()).unwrap();
            r_db.put_experiment(exp).unwrap();
        }
        let wh = spawn_server(w_db, "127.0.0.1:0", 4).unwrap();
        stopped_writer_addrs.push(wh.addr.clone());
        wh.stop(); // Stop every writer before querying!

        let rh = spawn_server(r_db, "127.0.0.1:0", 4).unwrap();
        reader_shard_addrs.push(rh.addr.clone());
        reader_handles.push(rh);
    }

    // Multi-shard reader proxy honoring `X-TrajectDB-Target-Shard`, recording every
    // `/api/v1/internal/resolve-tables` target-shard header, and echoing `X-TrajectDB-Served-Shard`.
    let reader_probe_target_shards: Arc<std::sync::Mutex<Vec<Option<String>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let probe_shards_bg = Arc::clone(&reader_probe_target_shards);
    let reader_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reader_addr = reader_listener.local_addr().unwrap().to_string();
    let r_addrs = reader_shard_addrs.clone();
    std::thread::spawn(move || {
        for mut client in reader_listener.incoming().flatten() {
            let backends = r_addrs.clone();
            let probe_shards = Arc::clone(&probe_shards_bg);
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                let mut target_shard = 0usize;
                let mut target_shard_hdr: Option<String> = None;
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
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        } else if k
                                            .trim()
                                            .eq_ignore_ascii_case("x-trajectdb-target-shard")
                                        {
                                            target_shard_hdr = Some(v.trim().to_string());
                                            target_shard = v.trim().parse().unwrap_or(0);
                                        }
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
                if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                    probe_shards.lock().unwrap().push(target_shard_hdr.clone());
                }
                let mut fwd_head = head_str
                    .replace("Connection: keep-alive", "Connection: close")
                    .replace("connection: keep-alive", "Connection: close");
                if !fwd_head.to_ascii_lowercase().contains("connection:") {
                    fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                }
                let backend = &backends[target_shard.min(backends.len() - 1)];
                if let Ok(mut up) = TcpStream::connect(backend) {
                    let _ = up.write_all(fwd_head.as_bytes());
                    let _ = up.write_all(&buf[he..he + content_len]);
                    let mut resp = Vec::new();
                    let _ = up.read_to_end(&mut resp);
                    if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                        let injected = format!(
                            "\r\nX-TrajectDB-Served-Shard: {target_shard}\r\n\r\n"
                        );
                        let _ = client.write_all(&resp[..pos]);
                        let _ = client.write_all(injected.as_bytes());
                        let _ = client.write_all(&resp[pos + 4..]);
                    } else {
                        let _ = client.write_all(&resp);
                    }
                }
            });
        }
    });

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{}", stopped_writer_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", stopped_writer_addrs[1])]);

    for policy in [ReadRoutingPolicy::PreferReaders, ReadRoutingPolicy::ReadersOnly] {
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(policy)
            .with_reader_pool(vec![format!("http://{reader_addr}")]);
        let coord = spawn_coordinator_with_config(ring.clone(), cfg).unwrap();

        reader_probe_target_shards.lock().unwrap().clear();
        let (st_cnt, body_cnt) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT count(*) AS c FROM experiments"}"#,
        );
        assert_eq!(st_cnt, 200, "policy={policy:?} experiments count(*) failed ({st_cnt}): {body_cnt}");
        assert_eq!(
            first_int_val(&json::parse(&body_cnt).unwrap()),
            2,
            "policy={policy:?} SELECT count(*) FROM experiments must return 2 (single-shard via reader), not 4: {body_cnt}"
        );
        let seen_targets = reader_probe_target_shards.lock().unwrap().clone();
        assert!(
            seen_targets.iter().any(|h| h.as_deref() == Some("0")),
            "policy={policy:?} reader resolve-tables probe must carry X-TrajectDB-Target-Shard: 0, got {seen_targets:?}"
        );

        let t0 = Instant::now();
        let (st_ns, body_ns) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT * FROM nosuch"}"#,
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "policy={policy:?} SELECT * FROM nosuch must fail at once, took {:?}",
            t0.elapsed()
        );
        if matches!(policy, ReadRoutingPolicy::ReadersOnly) {
            assert!(
                st_ns == 404 || st_ns == 400,
                "ReadersOnly SELECT * FROM nosuch must return not-found error (not 503), got {st_ns}: {body_ns}"
            );
            assert!(
                body_ns.to_ascii_lowercase().contains("nosuch")
                    || body_ns.to_ascii_lowercase().contains("not found"),
                "expected not-found message for nosuch: {body_ns}"
            );
        }
        coord.stop();
    }

    // Verify `ReadersOnly` NEVER sends any routing probe or SQL query to a live writer
    // (background `/readyz` health checks are answered 200 and not counted).
    let writer_hits = Arc::new(AtomicUsize::new(0));
    let w_hits_bg = Arc::clone(&writer_hits);
    let spy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let spy_addr = spy_listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut s in spy_listener.incoming().flatten() {
            let mut buf = [0u8; 1024];
            let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
            let n = s.read(&mut buf).unwrap_or(0);
            let req_head = String::from_utf8_lossy(&buf[..n]);
            if req_head.starts_with("GET /readyz ") {
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"ready\":true}",
                );
                continue;
            }
            w_hits_bg.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });
    let mut ring_spy = ConsistentHashRing::new(128);
    ring_spy.add_shard(0, vec![format!("http://{spy_addr}")]);
    ring_spy.add_shard(1, vec![format!("http://{spy_addr}")]);
    let cfg_ro = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly)
        .with_reader_pool(vec![format!("http://{reader_addr}")]);
    let coord_ro = spawn_coordinator_with_config(ring_spy, cfg_ro).unwrap();
    let (st_ro, body_ro) = http_req(
        &coord_ro.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT max(created_ns) FROM experiments"}"#,
    );
    assert_eq!(st_ro, 200, "ReadersOnly with spy writer failed: {body_ro}");
    assert_eq!(
        writer_hits.load(Ordering::SeqCst),
        0,
        "ReadersOnly must NEVER ask a writer"
    );

    coord_ro.stop();

    // Verify a wrong `X-TrajectDB-Served-Shard` or an old checkpoint in a reader's
    // `/api/v1/internal/resolve-tables` reply is IGNORED (never believed as `"single_shard"`).
    // Build a 2-shard customer table `generations` (4 rows on shard 0 + 4 rows on shard 1 = 8):
    // if the bad reader's `"single_shard"` reply were trusted, `count(*)` would return 4; ignoring
    // it scatters across both shards and returns all 8 rows!
    let mut gen_reader_addrs = Vec::new();
    let mut gen_reader_handles = Vec::new();
    for sid in 0..2usize {
        let g_db = TrajectDb::open(DbConfig::new(base_dir.join(format!("gen_reader_{sid}")))).unwrap();
        g_db.query("CREATE TABLE generations (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 4;
        g_db.query(&format!(
            "INSERT INTO generations (id) VALUES ({}), ({}), ({}), ({})",
            base + 1,
            base + 2,
            base + 3,
            base + 4
        ))
        .unwrap();
        let gh = spawn_server(g_db, "127.0.0.1:0", 4).unwrap();
        gen_reader_addrs.push(gh.addr.clone());
        gen_reader_handles.push(gh);
    }

    let spawn_bad_probe_reader = |wrong_shard: bool| -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let backends = gen_reader_addrs.clone();
        std::thread::spawn(move || {
            for mut client in l.incoming().flatten() {
                let bes = backends.clone();
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    let mut target_shard = 0usize;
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
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            } else if k
                                                .trim()
                                                .eq_ignore_ascii_case("x-trajectdb-target-shard")
                                            {
                                                target_shard = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                                if let Some(he) = header_end && buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                    }
                    let he = header_end.unwrap();
                    let head_str = String::from_utf8_lossy(&buf[..he]);
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                        let body = br#"{"tables":{"generations":"single_shard"}}"#;
                        let hdrs = if wrong_shard {
                            // Claim served-shard 1 when asked for shard 0!
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-TrajectDB-Served-Shard: {}\r\nX-TrajectDB-Raft-Index: 100\r\nX-TrajectDB-Checkpoint-Age-Ms: 5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                target_shard ^ 1,
                                body.len()
                            )
                        } else {
                            // Claim an old checkpoint (60 s old, raft index 1 < leader commit 100)!
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-TrajectDB-Served-Shard: {target_shard}\r\nX-TrajectDB-Raft-Index: 1\r\nX-TrajectDB-Checkpoint-Age-Ms: 60000\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            )
                        };
                        let _ = client.write_all(hdrs.as_bytes());
                        let _ = client.write_all(body);
                        return;
                    }
                    let mut fwd_head = head_str
                        .replace("Connection: keep-alive", "Connection: close")
                        .replace("connection: keep-alive", "Connection: close");
                    if !fwd_head.to_ascii_lowercase().contains("connection:") {
                        fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                    }
                    let be = &bes[target_shard.min(bes.len() - 1)];
                    if let Ok(mut up) = TcpStream::connect(be) {
                        let _ = up.write_all(fwd_head.as_bytes());
                        let _ = up.write_all(&buf[he..he + content_len]);
                        let mut resp = Vec::new();
                        let _ = up.read_to_end(&mut resp);
                        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                            let injected = format!(
                                "\r\nX-TrajectDB-Served-Shard: {target_shard}\r\nX-TrajectDB-Raft-Index: 100\r\nX-TrajectDB-Checkpoint-Age-Ms: 5\r\n\r\n"
                            );
                            let _ = client.write_all(&resp[..pos]);
                            let _ = client.write_all(injected.as_bytes());
                            let _ = client.write_all(&resp[pos + 4..]);
                        } else {
                            let _ = client.write_all(&resp);
                        }
                    }
                });
            }
        });
        addr
    };

    // Wrong-shard answer ignored (returns all 8 rows, never 4).
    let wrong_shard_reader = spawn_bad_probe_reader(true);
    let cfg_ws = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly)
        .with_reader_pool(vec![format!("http://{wrong_shard_reader}")]);
    let coord_ws = spawn_coordinator_with_config(ring.clone(), cfg_ws).unwrap();
    let (st_ws, body_ws) = http_req(
        &coord_ws.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_ws, 200, "wrong-shard reader probe failed ({st_ws}): {body_ws}");
    assert_eq!(
        first_int_val(&json::parse(&body_ws).unwrap()),
        8,
        "wrong X-TrajectDB-Served-Shard in probe answer must be ignored (8 rows, not 4): {body_ws}"
    );
    coord_ws.stop();

    // Old-checkpoint answer ignored under bounded staleness (returns all 8 rows, never 4).
    let old_ckpt_reader = spawn_bad_probe_reader(false);
    let raft_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let raft_addr = raft_l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut s in raft_l.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let sid = if head.contains("/raft/group/1/") { 1 } else { 0 };
                let body = format!(
                    r#"{{"shard_id":{sid},"node_id":1,"role":"LEADER","current_term":3,"commit_index":100}}"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    let mut mr_topo = std::collections::HashMap::new();
    mr_topo.insert(
        0u32,
        vec![trajectdb::cluster::multi_raft::ShardReplicaEndpoint::new(
            1,
            0,
            format!("http://{}", stopped_writer_addrs[0]),
            raft_addr.clone(),
        )],
    );
    mr_topo.insert(
        1u32,
        vec![trajectdb::cluster::multi_raft::ShardReplicaEndpoint::new(
            2,
            1,
            format!("http://{}", stopped_writer_addrs[1]),
            raft_addr,
        )],
    );
    let mr_router = Arc::new(trajectdb::cluster::multi_raft::ShardLeaderRouter::with_replicas(
        mr_topo,
        None,
        "localhost",
    ));
    let cfg_oc = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly)
        .with_reader_pool(vec![format!("http://{old_ckpt_reader}")])
        .with_multi_raft_router(mr_router)
        .with_reader_max_staleness_ms(500);
    let coord_oc = spawn_coordinator_with_config(ring, cfg_oc).unwrap();
    let (st_oc, body_oc) = http_req(
        &coord_oc.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_oc, 200, "old-checkpoint reader probe failed ({st_oc}): {body_oc}");
    assert_eq!(
        first_int_val(&json::parse(&body_oc).unwrap()),
        8,
        "old checkpoint in probe answer must be ignored (8 rows, not 4): {body_oc}"
    );
    coord_oc.stop();

    for h in gen_reader_handles {
        h.stop();
    }
    for h in reader_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Rolling-upgrade resilience:
/// 1. One v1.13.2 server (404 on `/api/v1/internal/resolve-tables`) next to a new server holding
///    `db.inner.write()` on a 2-row lake table: coordinator waits on `"busy"` and returns 2 (not 4),
///    in either shard order.
/// 2. All writers stopped with a v1.13.2 reader (404 on `/api/v1/internal/resolve-tables`): falls
///    back to v1.13.2 scatter and returns all rows under both `PreferReaders` and `ReadersOnly`.
#[test]
fn test_coordinator_probe_v1132_next_to_busy_new_server_and_v1132_reader() {
    use std::sync::{Arc, Barrier};
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, ReadRoutingPolicy,
    };
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;

    fn spawn_v1132_proxy(
        backend_addr: String,
        add_served_shard: bool,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let resolve_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&resolve_hits);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind v1132 proxy");
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let backend = backend_addr.clone();
                let hits = Arc::clone(&hits_bg);
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    let mut target_shard = 0usize;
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
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            } else if k
                                                .trim()
                                                .eq_ignore_ascii_case("x-trajectdb-target-shard")
                                            {
                                                target_shard = v.trim().parse().unwrap_or(0);
                                            }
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
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let msg = br#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            msg.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        let _ = client.write_all(msg);
                        return;
                    }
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
                        if add_served_shard
                            && let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            let injected =
                                format!("\r\nX-TrajectDB-Served-Shard: {target_shard}\r\n\r\n");
                            let _ = client.write_all(&resp[..pos]);
                            let _ = client.write_all(injected.as_bytes());
                            let _ = client.write_all(&resp[pos + 4..]);
                        } else {
                            let _ = client.write_all(&resp);
                        }
                    }
                });
            }
        });
        (addr, resolve_hits)
    }

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_v1132_busy_and_reader_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("upgrade_two.parquet");
    let cols = vec!["id".to_string(), "label".to_string()];
    let rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("x".into())],
        vec![JsonValue::Int(2), JsonValue::String("y".into())],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();
    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);

    let mut shard_dbs = Vec::new();
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let cfg = DbConfig::new(base_dir.join(format!("shard_{sid}"))).with_external_access_policy(
            trajectdb::storage::external_lake::ExternalAccessPolicy::with_local_root(&lake_root),
        );
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_spans(vec![Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("sp_v1132_{sid}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            ..Span::default()
        }])
        .unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 8).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
        shard_dbs.push(db);
    }

    // Register lake table on both shards directly.
    let reg = format!(
        r#"{{"name":"lake_upgrade","format":"parquet","location":"{pq_uri}","tenant_id":"default"}}"#
    );
    for addr in &shard_addrs {
        let (st, body) = http_req(addr, "POST", "/api/v1/lake/external-tables", reg.as_bytes());
        assert!((200..300).contains(&st), "register failed: {body}");
    }

    // 1. One v1.13.2 server next to a new server holding `db.inner.write()` for 2.5s:
    //    test BOTH shard orders -> always 2 rows (never 4).
    let (legacy_0, _legacy_0_hits) = spawn_v1132_proxy(shard_addrs[0].clone(), false);
    for legacy_first in [true, false] {
        let mut ring = ConsistentHashRing::new(128);
        if legacy_first {
            ring.add_shard(0, vec![format!("http://{legacy_0}")]);
            ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
        } else {
            ring.add_shard(0, vec![format!("http://{}", shard_addrs[1])]);
            ring.add_shard(1, vec![format!("http://{legacy_0}")]);
        }
        let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
        let bar = Arc::new(Barrier::new(2));
        let bar_bg = Arc::clone(&bar);
        let busy_db = shard_dbs[1].clone();
        let lock_t = std::thread::spawn(move || {
            busy_db
                .hold_write_lock_for_test(Duration::from_millis(2500), || {
                    bar_bg.wait();
                })
                .unwrap();
        });
        bar.wait();

        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT count(*) AS c FROM lake_upgrade"}"#,
        );
        lock_t.join().unwrap();
        assert_eq!(st, 200, "legacy_first={legacy_first} failed ({st}): {body}");
        assert_eq!(
            first_int_val(&json::parse(&body).unwrap()),
            2,
            "legacy_first={legacy_first}: v1.13.2 next to busy new server must return 2 rows, not 4: {body}"
        );
        coord.stop();
    }

    // 2. A v1.13.2 reader with all writers stopped and a real queried table (`orders`, NOT
    //    `spans` which never sends a routing probe): assert the question actually arrived, falls
    //    back cleanly under both `PreferReaders` and `ReadersOnly`, and remembers `old` for 60 s.
    let r_db = TrajectDb::open(DbConfig::new(base_dir.join("v1132_reader"))).unwrap();
    r_db.query("CREATE TABLE orders (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    r_db.query("INSERT INTO orders (id) VALUES (10), (20)")
        .unwrap();
    let r_srv = spawn_server(r_db, "127.0.0.1:0", 4).unwrap();
    let (legacy_reader, legacy_reader_hits) = spawn_v1132_proxy(r_srv.addr.clone(), true);

    let stopped_0 = shard_addrs[0].clone();
    let stopped_1 = shard_addrs[1].clone();
    for h in shard_handles {
        h.stop();
    }

    let mut ring_lr = ConsistentHashRing::new(128);
    ring_lr.add_shard(0, vec![format!("http://{stopped_0}")]);
    ring_lr.add_shard(1, vec![format!("http://{stopped_1}")]);
    for policy in [ReadRoutingPolicy::PreferReaders, ReadRoutingPolicy::ReadersOnly] {
        legacy_reader_hits.store(0, std::sync::atomic::Ordering::SeqCst);
        let cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(policy)
            .with_reader_pool(vec![format!("http://{legacy_reader}")]);
        let coord = spawn_coordinator_with_config(ring_lr.clone(), cfg).unwrap();
        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
        );
        assert_eq!(st, 200, "v1.13.2 reader policy={policy:?} failed ({st}): {body}");
        assert_eq!(first_int_val(&json::parse(&body).unwrap()), 4);
        assert_eq!(
            legacy_reader_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "policy={policy:?}: resolve-tables question must actually arrive at v1.13.2 reader"
        );
        // Second query within 60 s skips re-asking the remembered `old` reader.
        let (st2, body2) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
        );
        assert_eq!(st2, 200, "v1.13.2 reader 2nd query policy={policy:?} failed ({st2}): {body2}");
        assert_eq!(first_int_val(&json::parse(&body2).unwrap()), 4);
        assert_eq!(
            legacy_reader_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "policy={policy:?}: remembered old reader must be skipped on 2nd query"
        );
        coord.stop();
    }

    r_srv.stop();
    let _ = fs::remove_dir_all(&base_dir);
}

/// Immediate error handling and cancellation on `/api/v1/internal/resolve-tables`:
/// - An expired/invalid key is asked ONCE (returns 401 without hitting shard 1).
/// - A 429 response asks the next server (or takes empty sets when all shards return 429) so the data request returns 200 with the rows.
/// - A cancelled query stops asking busy servers and returns `QueryCancelled`.
#[test]
fn test_coordinator_probe_expired_key_429_and_cancelled_query() {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::CoordinatorClickHouseHandler;
    use trajectdb::engine::AuthenticatedPrincipal;
    use trajectdb::error::DbError;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    fn spawn_counting_probe_proxy(
        backend_addr: Option<String>,
        override_resolve_resp: Option<&'static str>,
    ) -> (String, Arc<AtomicUsize>) {
        let resolve_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&resolve_hits);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in listener.incoming().flatten() {
                let backend = backend_addr.clone();
                let hits = Arc::clone(&hits_bg);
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
                    if head_str.starts_with("GET /readyz ") {
                        let _ = client.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"ready\":true}",
                        );
                        return;
                    }
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(resp) = override_resolve_resp {
                            let _ = client.write_all(resp.as_bytes());
                            return;
                        }
                    }
                    if let Some(be) = backend {
                        let mut fwd_head = head_str
                            .replace("Connection: keep-alive", "Connection: close")
                            .replace("connection: keep-alive", "Connection: close");
                        if !fwd_head.to_ascii_lowercase().contains("connection:") {
                            fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                        }
                        if let Ok(mut up) = TcpStream::connect(&be) {
                            let _ = up.write_all(fwd_head.as_bytes());
                            let _ = up.write_all(&buf[he..he + content_len]);
                            let mut resp = Vec::new();
                            let _ = up.read_to_end(&mut resp);
                            let _ = client.write_all(&resp);
                        }
                    }
                });
            }
        });
        (addr, resolve_hits)
    }

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_401_429_cancel_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // 1. Expired/invalid API key against 2 auth-enforced shards: 401, asked ONCE.
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let mut cfg = DbConfig::new(base_dir.join(format!("shard_{sid}")));
        cfg.auth_required = true;
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE TABLE orders (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 2;
        db.query(&format!(
            "INSERT INTO orders (id) VALUES ({}), ({})",
            base + 1,
            base + 2
        ))
        .unwrap();
        db.create_role(RoleDef {
            role_name: "valid_user".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["orders".into()]),
            api_key: Some("key_valid_only".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }
    let (p0, h0) = spawn_counting_probe_proxy(Some(shard_addrs[0].clone()), None);
    let (p1, h1) = spawn_counting_probe_proxy(Some(shard_addrs[1].clone()), None);
    let mut ring_auth = ConsistentHashRing::new(128);
    ring_auth.add_shard(0, vec![format!("http://{p0}")]);
    ring_auth.add_shard(1, vec![format!("http://{p1}")]);
    let coord_auth = spawn_coordinator(ring_auth, "127.0.0.1:0").unwrap();

    let (st_401, body_401) = http_req_headers(
        &coord_auth.addr,
        "POST",
        "/api/v1/query",
        &[("X-API-Key", "expired_or_invalid_key")],
        br#"{"query":"SELECT count(*) FROM orders"}"#,
    );
    assert_eq!(st_401, 401, "expired key must return 401: {body_401}");
    assert_eq!(h0.load(Ordering::SeqCst), 1, "expired key must be asked once");
    assert_eq!(h1.load(Ordering::SeqCst), 0, "second shard must not be probed after 401");
    coord_auth.stop();

    // 2. 429 on shard 0's probe asks shard 1; if both return 429 on probe, takes empty sets
    //    and lets the data request decide.
    let resp_429 = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"error\":\"rate limit exceeded\"}";
    let (r0, rh0) = spawn_counting_probe_proxy(Some(shard_addrs[0].clone()), Some(resp_429));
    let (r1, rh1) = spawn_counting_probe_proxy(Some(shard_addrs[1].clone()), None);
    let mut ring_429 = ConsistentHashRing::new(128);
    ring_429.add_shard(0, vec![format!("http://{r0}")]);
    ring_429.add_shard(1, vec![format!("http://{r1}")]);
    let coord_429 = spawn_coordinator(ring_429, "127.0.0.1:0").unwrap();
    let (st_429, body_429) = http_req_headers(
        &coord_429.addr,
        "POST",
        "/api/v1/query",
        &[("X-API-Key", "key_valid_only")],
        br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
    );
    assert_eq!(rh0.load(Ordering::SeqCst), 1, "shard 0 must be asked once");
    assert_eq!(rh1.load(Ordering::SeqCst), 1, "429 on shard 0 must ask shard 1 next");
    assert_eq!(
        st_429, 200,
        "probe 429 on shard 0 must return HTTP 200 when shard 1 answers: {body_429}"
    );
    assert_eq!(
        first_int_val(&json::parse(&body_429).unwrap()),
        4,
        "probe 429 on shard 0 must return all 4 rows: {body_429}"
    );
    coord_429.stop();

    // When ALL shards return 429 on probe, coordinator takes empty sets and lets the data request decide.
    let (r0_all, rh0_all) =
        spawn_counting_probe_proxy(Some(shard_addrs[0].clone()), Some(resp_429));
    let (r1_all, rh1_all) =
        spawn_counting_probe_proxy(Some(shard_addrs[1].clone()), Some(resp_429));
    let mut ring_429_all = ConsistentHashRing::new(128);
    ring_429_all.add_shard(0, vec![format!("http://{r0_all}")]);
    ring_429_all.add_shard(1, vec![format!("http://{r1_all}")]);
    let coord_429_all = spawn_coordinator(ring_429_all, "127.0.0.1:0").unwrap();
    let (st_429_all, body_429_all) = http_req_headers(
        &coord_429_all.addr,
        "POST",
        "/api/v1/query",
        &[("X-API-Key", "key_valid_only")],
        br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
    );
    assert_eq!(rh0_all.load(Ordering::SeqCst), 1);
    assert_eq!(rh1_all.load(Ordering::SeqCst), 1);
    assert_eq!(
        st_429_all, 200,
        "probe 429 on all shards must take empty sets and return HTTP 200: {body_429_all}"
    );
    assert_eq!(
        first_int_val(&json::parse(&body_429_all).unwrap()),
        4,
        "probe 429 on all shards must return all 4 rows: {body_429_all}"
    );
    coord_429_all.stop();

    // 3. Cancelled query while shards answer `"busy"` stops asking immediately.
    let resp_busy = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 28\r\nConnection: close\r\n\r\n{\"tables\":{\"orders\":\"busy\"}}";
    let (b0, bh0) = spawn_counting_probe_proxy(None, Some(resp_busy));
    let (b1, bh1) = spawn_counting_probe_proxy(None, Some(resp_busy));
    let mut ring_busy = ConsistentHashRing::new(128);
    ring_busy.add_shard(0, vec![format!("http://{b0}")]);
    ring_busy.add_shard(1, vec![format!("http://{b1}")]);
    let coord_busy = spawn_coordinator(ring_busy, "127.0.0.1:0").unwrap();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cf_bg = Arc::clone(&cancel_flag);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(350));
        cf_bg.store(true, Ordering::Release);
    });
    let handler = CoordinatorClickHouseHandler::new(Arc::clone(coord_busy.state()));
    let principal = AuthenticatedPrincipal {
        actor: "anonymous".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: Vec::new(),
        unscoped_single_tenant: true,
        auth_method: "anonymous",
        forwarding_credential: None,
    };
    let cancel_res = handler.execute_query_cancellable(
        "SELECT count(*) FROM orders",
        &principal,
        &cancel_flag,
    );
    assert!(
        matches!(cancel_res, Err(DbError::QueryCancelled(_))),
        "cancelled query must return QueryCancelled, got {cancel_res:?}"
    );
    assert_eq!(bh0.load(Ordering::SeqCst), 1, "cancelled query must stop asking shard 0");
    assert_eq!(bh1.load(Ordering::SeqCst), 1, "cancelled query must stop asking shard 1");

    coord_busy.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}


/// Three real servers whose HTTP workers are ALL occupied for 7 seconds:
/// a lake count during that time and one directly afterwards must both return 2 (or 503),
/// NEVER 4 or 6, and an ungranted or wrong-tenant role must get `"not_found"` immediately
/// while `db.inner.write()` is held (Rule 6).
#[test]
fn test_coordinator_probe_all_workers_occupied_7s_during_and_after_returns_2_or_503() {
    use std::collections::HashSet;
    use std::sync::{Arc, Barrier};
    use std::time::Instant;
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_workers_7s_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("two_rows_7s.parquet");
    let cols = vec!["id".to_string(), "label".to_string()];
    let rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("a".into())],
        vec![JsonValue::Int(2), JsonValue::String("b".into())],
    ];
    write_zstd_parquet_file(&pq_path, &cols, &rows).unwrap();
    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);

    let mut shard_dbs = Vec::new();
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let cfg = DbConfig::new(base_dir.join(format!("shard_{sid}"))).with_external_access_policy(
            trajectdb::storage::external_lake::ExternalAccessPolicy::with_local_root(&lake_root),
        );
        let db = TrajectDb::open(cfg).expect("open shard db");
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin_7s".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "tenant_a_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["lake_busy7".into()]),
            api_key: Some("key_ta_7s".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_ta_7s".into(),
            table_name: "*".into(),
            role_name: "tenant_a_reader".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "no_grant_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: Some("key_ng_7s".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_ng_7s".into(),
            table_name: "*".into(),
            role_name: "no_grant_reader".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_a".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_role(RoleDef {
            role_name: "tenant_b_wild".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_tb_7s".into()),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "pol_tb_7s".into(),
            table_name: "*".into(),
            role_name: "tenant_b_wild".into(),
            filter_column: "tenant_id".into(),
            filter_value: "tenant_b".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        // 2 HTTP workers per shard so 2 blocked SQL requests saturate ALL workers cleanly.
        let h = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn shard http");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
        shard_dbs.push(db);
    }

    let mut ring = ConsistentHashRing::new(128);
    let mut live_eps = Vec::new();
    for (sid, addr) in shard_addrs.iter().enumerate() {
        let ep = format!("http://{addr}");
        ring.add_shard(sid as u32, vec![ep.clone()]);
        live_eps.push(ep);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").expect("spawn coordinator");
    let admin = [("X-API-Key", "key_admin_7s")];
    let ta_hdr = [("X-API-Key", "key_ta_7s")];
    let ng_hdr = [("X-API-Key", "key_ng_7s")];
    let tb_hdr = [("X-API-Key", "key_tb_7s")];

    let reg = format!(
        r#"{{"name":"lake_busy7","format":"parquet","location":"{pq_uri}","tenant_id":"tenant_a"}}"#
    );
    let (st, body) = http_req_headers(
        &coord.addr,
        "POST",
        "/api/v1/lake/external-tables",
        &admin,
        reg.as_bytes(),
    );
    assert!((200..300).contains(&st), "register failed ({st}): {body}");

    // Warm auth cache on all 3 shards before holding locks.
    for hdr in [&ta_hdr, &ng_hdr, &tb_hdr] {
        for addr in &shard_addrs {
            let (ws, wb) = http_req_headers(
                addr,
                "POST",
                "/api/v1/internal/resolve-tables",
                hdr,
                br#"{"database":"default","tables":["lake_busy7"]}"#,
            );
            assert_eq!(ws, 200, "warmup probe failed: {wb}");
        }
    }

    // Rule 6 check: while `db.inner.write()` is held on shard 0 (with free HTTP workers),
    // ungranted role and wrong-tenant role must BOTH get `"not_found"` immediately (never `"busy"`).
    {
        let bar = Arc::new(Barrier::new(2));
        let bar_bg = Arc::clone(&bar);
        let db0 = shard_dbs[0].clone();
        let lock_t = std::thread::spawn(move || {
            db0.hold_write_lock_for_test(Duration::from_millis(900), || {
                bar_bg.wait();
            })
            .unwrap();
        });
        bar.wait();

        for (label, hdr) in [("no_grant", &ng_hdr), ("other_tenant", &tb_hdr)] {
            let t0 = Instant::now();
            let (ps, pb) = http_req_headers(
                &shard_addrs[0],
                "POST",
                "/api/v1/internal/resolve-tables",
                hdr,
                br#"{"database":"default","tables":["lake_busy7"]}"#,
            );
            let dt = t0.elapsed();
            assert_eq!(ps, 200, "{label} probe status={ps}: {pb}");
            let kind = json::parse(&pb)
                .unwrap()
                .get("tables")
                .and_then(|t| t.get("lake_busy7"))
                .and_then(|v| v.as_str())
                .map(str::to_string);
            assert_eq!(
                kind.as_deref(),
                Some("not_found"),
                "Rule 6: {label} must get 'not_found' without waiting for lock, got {kind:?} ({pb})"
            );
            assert!(
                dt < Duration::from_millis(180),
                "Rule 6: {label} must return immediately without 200ms lock wait, took {dt:?}"
            );
        }
        lock_t.join().unwrap();
    }

    // Now occupy ALL 2 workers on ALL 3 real servers for 7 seconds:
    // hold `db.inner.write()` for 7s AND dispatch 2 blocking SQL queries to every server.
    let lock_bar = Arc::new(Barrier::new(4));
    let mut lock_threads = Vec::new();
    for db in &shard_dbs {
        let db_c = db.clone();
        let bar = Arc::clone(&lock_bar);
        lock_threads.push(std::thread::spawn(move || {
            db_c.hold_write_lock_for_test(Duration::from_secs(7), || {
                bar.wait();
            })
            .unwrap();
        }));
    }
    lock_bar.wait();

    let mut hog_threads = Vec::new();
    for addr in &shard_addrs {
        for _ in 0..2 {
            let a = addr.clone();
            hog_threads.push(std::thread::spawn(move || {
                let _ = http_req_headers_timeout(
                    &a,
                    "POST",
                    "/api/v1/query",
                    &[("X-API-Key", "key_admin_7s")],
                    br#"{"query":"SELECT count(*) FROM spans"}"#,
                    Duration::from_secs(20),
                );
            }));
        }
    }
    // Give the 6 hog requests a moment to occupy all 2 workers on every server.
    std::thread::sleep(Duration::from_millis(250));

    // Query A: DURING the 7s full-worker occupation -> must return 2 rows or 503, NEVER 4 or 6.
    let (st_during, body_during) = http_req_headers_timeout(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &ta_hdr,
        br#"{"query":"SELECT count(*) AS c FROM lake_busy7"}"#,
        Duration::from_secs(25),
    );
    if st_during == 200 {
        assert_eq!(
            first_int_val(&json::parse(&body_during).unwrap()),
            2,
            "lake count during 7s worker occupation must be 2, never 4 or 6: {body_during}"
        );
    } else {
        assert_eq!(
            st_during, 503,
            "lake count during 7s worker occupation must be 200(2) or 503, got {st_during}: {body_during}"
        );
    }

    for t in lock_threads {
        t.join().unwrap();
    }
    for t in hog_threads {
        t.join().unwrap();
    }

    // Query B: DIRECTLY AFTERWARDS -> must return 200 with count = 2, NEVER 4 or 6!
    let (st_after, body_after) = http_req_headers_timeout(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &ta_hdr,
        br#"{"query":"SELECT count(*) AS c FROM lake_busy7"}"#,
        Duration::from_secs(15),
    );
    assert_eq!(
        st_after, 200,
        "lake count directly after 7s occupation failed ({st_after}): {body_after}"
    );
    assert_eq!(
        first_int_val(&json::parse(&body_after).unwrap()),
        2,
        "lake count directly after 7s occupation must be 2, never 4 or 6: {body_after}"
    );
    for ep in &live_eps {
        assert_eq!(
            coord.state().endpoint_health_status(ep),
            (0, false),
            "overloaded probe must not mark {ep} failed"
        );
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    drop(shard_dbs);
    let _ = fs::remove_dir_all(&base_dir);
}

/// A server says `"busy"`, then misses two answers (exceeds the 3s probe timeout twice), then
/// becomes free: the coordinator keeps it in the busy set across both missed answers (honoring the
/// 3s missed-answer cooldown) and returns 2 rows, never fanning out to 4 or 6.
#[test]
fn test_coordinator_probe_busy_then_two_missed_answers_then_free_returns_2() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_busy_miss2_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("miss2.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["id".to_string(), "v".to_string()],
        &[
            vec![JsonValue::Int(1), JsonValue::String("a".into())],
            vec![JsonValue::Int(2), JsonValue::String("b".into())],
        ],
    )
    .unwrap();
    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let cfg = DbConfig::new(base_dir.join(format!("shard_{sid}"))).with_external_access_policy(
            trajectdb::storage::external_lake::ExternalAccessPolicy::with_local_root(&lake_root),
        );
        let db = TrajectDb::open(cfg).unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        let reg = format!(
            r#"{{"name":"lake_miss2","format":"parquet","location":"{pq_uri}","tenant_id":"default"}}"#
        );
        let (st, b) = http_req(&h.addr, "POST", "/api/v1/lake/external-tables", reg.as_bytes());
        assert!((200..300).contains(&st), "register failed: {b}");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Shard 0 proxy: probe 0 -> "busy"; probes 1 & 2 -> hang 4.5s (miss answer); probe 3+ -> forward.
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let probe_times: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let hits_bg = Arc::clone(&probe_hits);
    let times_bg = Arc::clone(&probe_times);
    let backend0 = shard_addrs[0].clone();
    let p0_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let p0_addr = p0_listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut client in p0_listener.incoming().flatten() {
            let hits = Arc::clone(&hits_bg);
            let times = Arc::clone(&times_bg);
            let backend = backend0.clone();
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
                            if let Some(he) = header_end && buf.len() >= he + content_len {
                                break;
                            }
                        }
                    }
                }
                let he = header_end.unwrap();
                let head_str = String::from_utf8_lossy(&buf[..he]);
                if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                    let seq = hits.fetch_add(1, Ordering::SeqCst);
                    times.lock().unwrap().push(Instant::now());
                    if seq == 0 {
                        let b = br#"{"tables":{"lake_miss2":"busy"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        let _ = client.write_all(b);
                        return;
                    }
                    if seq == 1 || seq == 2 {
                        std::thread::sleep(Duration::from_millis(4500));
                        return;
                    }
                }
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

    // Shards 1 and 2 return v1.13.2 404 on resolve-tables so only shard 0 is busy.
    let spawn_old_proxy = |backend: String| -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in l.incoming().flatten() {
                let be = backend.clone();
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
                                if let Some(he) = header_end && buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                    }
                    let he = header_end.unwrap();
                    let head_str = String::from_utf8_lossy(&buf[..he]);
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                        let msg = br#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            msg.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        let _ = client.write_all(msg);
                        return;
                    }
                    let mut fwd_head = head_str
                        .replace("Connection: keep-alive", "Connection: close")
                        .replace("connection: keep-alive", "Connection: close");
                    if !fwd_head.to_ascii_lowercase().contains("connection:") {
                        fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                    }
                    if let Ok(mut up) = TcpStream::connect(&be) {
                        let _ = up.write_all(fwd_head.as_bytes());
                        let _ = up.write_all(&buf[he..he + content_len]);
                        let mut resp = Vec::new();
                        let _ = up.read_to_end(&mut resp);
                        let _ = client.write_all(&resp);
                    }
                });
            }
        });
        addr
    };
    let p1_addr = spawn_old_proxy(shard_addrs[1].clone());
    let p2_addr = spawn_old_proxy(shard_addrs[2].clone());

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec![format!("http://{p0_addr}")]);
    ring.add_shard(1, vec![format!("http://{p1_addr}")]);
    ring.add_shard(2, vec![format!("http://{p2_addr}")]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();

    let (st, body) = http_req_headers_timeout(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT count(*) AS c FROM lake_miss2"}"#,
        Duration::from_secs(30),
    );
    assert_eq!(st, 200, "busy + 2 missed answers + free must succeed ({st}): {body}");
    assert_eq!(
        first_int_val(&json::parse(&body).unwrap()),
        2,
        "busy + 2 missed answers + free must return 2 rows, never 4 or 6: {body}"
    );
    assert_eq!(
        probe_hits.load(Ordering::SeqCst),
        4,
        "expected 4 probes: busy, miss #1, miss #2, free"
    );
    let ts = probe_times.lock().unwrap().clone();
    assert!(
        ts[2].duration_since(ts[1]) >= Duration::from_millis(5500),
        "missed answer #1 (3s timeout + 3s cooldown) must wait ~6s before retry, got {:?}",
        ts[2].duration_since(ts[1])
    );
    assert!(
        ts[3].duration_since(ts[2]) >= Duration::from_millis(5500),
        "missed answer #2 (3s timeout + 3s cooldown) must wait ~6s before retry, got {:?}",
        ts[3].duration_since(ts[2])
    );

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Customer `generations` with 12 rows across 3 shards:
/// 1. Leaders running v1.13.2 (404) + one upgraded follower without `CREATE TABLE generations`:
///    must NOT believe the follower's `"single_shard"` -> returns all 12 rows.
/// 2. Multi-Raft coordinator with empty leader cache and a first replica that is behind:
///    - when `discover_leader(0)` finds the v1.13.2 leader -> ignores behind first replica -> 12.
///    - when `discover_leader(0)` finds NO leader -> believes no replica -> 12.
#[test]
fn test_coordinator_probe_v1132_leaders_upgraded_stale_follower_and_empty_leader_cache() {
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::multi_raft::{ShardLeaderRouter, ShardReplicaEndpoint};

    fn spawn_v1132_http_proxy(backend: String) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in l.incoming().flatten() {
                let be = backend.clone();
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
                                if let Some(he) = header_end && buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                    }
                    let he = header_end.unwrap();
                    let head_str = String::from_utf8_lossy(&buf[..he]);
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                        let msg = br#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            msg.len()
                        );
                        let _ = client.write_all(resp.as_bytes());
                        let _ = client.write_all(msg);
                        return;
                    }
                    let mut fwd_head = head_str
                        .replace("Connection: keep-alive", "Connection: close")
                        .replace("connection: keep-alive", "Connection: close");
                    if !fwd_head.to_ascii_lowercase().contains("connection:") {
                        fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                    }
                    if let Ok(mut up) = TcpStream::connect(&be) {
                        let _ = up.write_all(fwd_head.as_bytes());
                        let _ = up.write_all(&buf[he..he + content_len]);
                        let mut resp = Vec::new();
                        let _ = up.read_to_end(&mut resp);
                        let _ = client.write_all(&resp);
                    }
                });
            }
        });
        addr
    }

    fn spawn_raft_status_server(shard_id: u32, node_id: u64, role: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    let _ = client.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = client.read(&mut buf);
                    let body = format!(
                        r#"{{"shard_id":{shard_id},"node_id":{node_id},"role":"{role}","current_term":5,"commit_index":10}}"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = client.write_all(resp.as_bytes());
                });
            }
        });
        addr
    }

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_gen12_v1132_discover_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}")))).unwrap();
        db.query("CREATE TABLE generations (id Int64, tag String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 4;
        db.query(&format!(
            "INSERT INTO generations (id, tag) VALUES ({}, 'a'), ({}, 'b'), ({}, 'c'), ({}, 'd')",
            base + 1,
            base + 2,
            base + 3,
            base + 4
        ))
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // Upgraded follower that has NOT applied `CREATE TABLE generations` yet (answers `"single_shard"`).
    let stale_db = TrajectDb::open(DbConfig::new(base_dir.join("stale_follower"))).unwrap();
    let stale_srv = spawn_server(stale_db, "127.0.0.1:0", 4).unwrap();

    let v1132_l0 = spawn_v1132_http_proxy(shard_addrs[0].clone());
    let v1132_l1 = spawn_v1132_http_proxy(shard_addrs[1].clone());
    let v1132_l2 = spawn_v1132_http_proxy(shard_addrs[2].clone());

    // Part A: All 3 leaders are v1.13.2 (404), shard 0 has an upgraded stale follower.
    let mut ring_a = ConsistentHashRing::new(128);
    ring_a.add_shard(
        0,
        vec![format!("http://{v1132_l0}"), format!("http://{}", stale_srv.addr)],
    );
    ring_a.add_shard(1, vec![format!("http://{v1132_l1}")]);
    ring_a.add_shard(2, vec![format!("http://{v1132_l2}")]);
    let coord_a = spawn_coordinator(ring_a, "127.0.0.1:0").unwrap();
    let (st_a, body_a) = http_req(
        &coord_a.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_a, 200, "Part A failed ({st_a}): {body_a}");
    assert_eq!(
        first_int_val(&json::parse(&body_a).unwrap()),
        12,
        "v1.13.2 leaders + upgraded stale follower must return 12 rows (not 0 or 4): {body_a}"
    );
    coord_a.stop();

    // Part B1: Multi-Raft empty leader cache, first replica is `stale_srv` (FOLLOWER),
    // second replica is `v1132_l0` (LEADER): `discover_leader(0)` finds the real leader
    // and refuses to believe the behind first replica -> 12 rows.
    let r0_foll = spawn_raft_status_server(0, 1, "FOLLOWER");
    let r0_lead = spawn_raft_status_server(0, 2, "LEADER");
    let r1_lead = spawn_raft_status_server(1, 3, "LEADER");
    let r2_lead = spawn_raft_status_server(2, 4, "LEADER");

    let mut topo_b1: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topo_b1.insert(
        0,
        vec![
            ShardReplicaEndpoint::new(1, 0, format!("http://{}", stale_srv.addr), r0_foll.clone()),
            ShardReplicaEndpoint::new(2, 0, format!("http://{v1132_l0}"), r0_lead),
        ],
    );
    topo_b1.insert(
        1,
        vec![ShardReplicaEndpoint::new(3, 1, format!("http://{v1132_l1}"), r1_lead.clone())],
    );
    topo_b1.insert(
        2,
        vec![ShardReplicaEndpoint::new(4, 2, format!("http://{v1132_l2}"), r2_lead.clone())],
    );
    let router_b1 = Arc::new(ShardLeaderRouter::with_replicas(topo_b1, None, "localhost"));
    assert!(
        router_b1.tracker().cached_leader(0).is_none(),
        "leader cache must start empty"
    );
    let mut ring_b1 = ConsistentHashRing::new(128);
    ring_b1.add_shard(
        0,
        vec![format!("http://{}", stale_srv.addr), format!("http://{v1132_l0}")],
    );
    ring_b1.add_shard(1, vec![format!("http://{v1132_l1}")]);
    ring_b1.add_shard(2, vec![format!("http://{v1132_l2}")]);
    let cfg_b1 = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router_b1.clone());
    let coord_b1 = spawn_coordinator_with_config(ring_b1, cfg_b1).unwrap();
    let (st_b1, body_b1) = http_req(
        &coord_b1.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_b1, 200, "Part B1 failed ({st_b1}): {body_b1}");
    assert_eq!(
        first_int_val(&json::parse(&body_b1).unwrap()),
        12,
        "empty leader cache with behind first replica + discoverable leader must return 12: {body_b1}"
    );
    assert!(
        router_b1.tracker().cached_leader(0).is_some(),
        "discover_leader(0) must populate the leader cache"
    );
    coord_b1.stop();

    // Part B2: Multi-Raft empty leader cache, `discover_leader(0)` finds NO leader (all FOLLOWER),
    // first replica is behind at probe time (answers `stale_srv`'s `"single_shard"` on
    // `resolve-tables` while catching up for `/api/v1/query`): coordinator believes NO replica,
    // scatters to all 3 shards, and returns 12 rows (never 4).
    let probe_be = stale_srv.addr.clone();
    let data_be = shard_addrs[0].clone();
    let lagging_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let lagging_addr = lagging_l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut client in lagging_l.incoming().flatten() {
            let pbe = probe_be.clone();
            let dbe = data_be.clone();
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
                            if let Some(he) = header_end && buf.len() >= he + content_len {
                                break;
                            }
                        }
                    }
                }
                let he = header_end.unwrap();
                let head_str = String::from_utf8_lossy(&buf[..he]);
                let target = if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                    &pbe
                } else {
                    &dbe
                };
                let mut fwd_head = head_str
                    .replace("Connection: keep-alive", "Connection: close")
                    .replace("connection: keep-alive", "Connection: close");
                if !fwd_head.to_ascii_lowercase().contains("connection:") {
                    fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                }
                if let Ok(mut up) = TcpStream::connect(target) {
                    let _ = up.write_all(fwd_head.as_bytes());
                    let _ = up.write_all(&buf[he..he + content_len]);
                    let mut resp = Vec::new();
                    let _ = up.read_to_end(&mut resp);
                    let _ = client.write_all(&resp);
                }
            });
        }
    });
    let r0_foll2 = spawn_raft_status_server(0, 2, "FOLLOWER");
    let mut topo_b2: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    let r0_data_proxy = spawn_v1132_http_proxy(shard_addrs[0].clone());
    topo_b2.insert(
        0,
        vec![
            ShardReplicaEndpoint::new(1, 0, format!("http://{lagging_addr}"), r0_foll),
            ShardReplicaEndpoint::new(2, 0, format!("http://{r0_data_proxy}"), r0_foll2),
        ],
    );
    topo_b2.insert(
        1,
        vec![ShardReplicaEndpoint::new(3, 1, format!("http://{v1132_l1}"), r1_lead)],
    );
    topo_b2.insert(
        2,
        vec![ShardReplicaEndpoint::new(4, 2, format!("http://{v1132_l2}"), r2_lead)],
    );
    let router_b2 = Arc::new(ShardLeaderRouter::with_replicas(topo_b2, None, "localhost"));
    let mut ring_b2 = ConsistentHashRing::new(128);
    ring_b2.add_shard(
        0,
        vec![format!("http://{lagging_addr}"), format!("http://{r0_data_proxy}")],
    );
    ring_b2.add_shard(1, vec![format!("http://{v1132_l1}")]);
    ring_b2.add_shard(2, vec![format!("http://{v1132_l2}")]);
    let cfg_b2 = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router_b2);
    let coord_b2 = spawn_coordinator_with_config(ring_b2, cfg_b2).unwrap();
    let (st_b2, body_b2) = http_req(
        &coord_b2.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_b2, 200, "Part B2 failed ({st_b2}): {body_b2}");
    let parsed_b2 = json::parse(&body_b2).unwrap();
    assert_eq!(
        parsed_b2.get("shards_queried").and_then(|v| v.as_i64()),
        Some(3),
        "empty leader cache with no discoverable leader must query all 3 shards: {body_b2}"
    );
    assert_eq!(
        first_int_val(&parsed_b2),
        12,
        "empty leader cache with no discoverable leader must believe no replica and return 12: {body_b2}"
    );
    coord_b2.stop();

    stale_srv.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Under `PreferReaders` with writer addresses that never reply, the reader answers within 1 s
/// from the second query on (and writers marked as failed are skipped before readers).
#[test]
fn test_coordinator_probe_prefer_readers_non_replying_writers_fast_from_second_query() {
    use std::time::Instant;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, ReadRoutingPolicy,
    };
    use trajectdb::model::eval::Experiment;

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_prefer_readers_blackhole_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut reader_handles = Vec::new();
    let mut reader_addrs = Vec::new();
    for sid in 0..2usize {
        let r_db = TrajectDb::open(DbConfig::new(base_dir.join(format!("reader_{sid}")))).unwrap();
        for (eid, dv, ts) in [("exp_1", 1u32, 1_000u64), ("exp_2", 2u32, 2_500u64)] {
            r_db.put_experiment(Experiment {
                experiment_id: eid.into(),
                name: format!("run_{eid}"),
                dataset_name: "ds".into(),
                dataset_version: dv,
                agent_name: "ag".into(),
                agent_version: "1.0".into(),
                model: "gpt-4".into(),
                prompt_hash: String::new(),
                config: std::collections::BTreeMap::new(),
                created_ns: ts,
            })
            .unwrap();
        }
        let rh = spawn_server(r_db, "127.0.0.1:0", 4).unwrap();
        reader_addrs.push(rh.addr.clone());
        reader_handles.push(rh);
    }

    // Multi-shard reader proxy honoring `X-TrajectDB-Target-Shard`.
    let r_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let r_addr = r_listener.local_addr().unwrap().to_string();
    let backends_bg = reader_addrs.clone();
    std::thread::spawn(move || {
        for mut client in r_listener.incoming().flatten() {
            let backends = backends_bg.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                let mut target_shard = 0usize;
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
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        } else if k
                                            .trim()
                                            .eq_ignore_ascii_case("x-trajectdb-target-shard")
                                        {
                                            target_shard = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                            }
                            if let Some(he) = header_end && buf.len() >= he + content_len {
                                break;
                            }
                        }
                    }
                }
                let he = header_end.unwrap();
                let head_str = String::from_utf8_lossy(&buf[..he]);
                let mut fwd_head = head_str
                    .replace("Connection: keep-alive", "Connection: close")
                    .replace("connection: keep-alive", "Connection: close");
                if !fwd_head.to_ascii_lowercase().contains("connection:") {
                    fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                }
                let be = &backends[target_shard.min(backends.len() - 1)];
                if let Ok(mut up) = TcpStream::connect(be) {
                    let _ = up.write_all(fwd_head.as_bytes());
                    let _ = up.write_all(&buf[he..he + content_len]);
                    let mut resp = Vec::new();
                    let _ = up.read_to_end(&mut resp);
                    if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                        let injected = format!(
                            "\r\nX-TrajectDB-Served-Shard: {target_shard}\r\n\r\n"
                        );
                        let _ = client.write_all(&resp[..pos]);
                        let _ = client.write_all(injected.as_bytes());
                        let _ = client.write_all(&resp[pos + 4..]);
                    } else {
                        let _ = client.write_all(&resp);
                    }
                }
            });
        }
    });

    // RFC 5737 TEST-NET-1 non-replying writer addresses (1.5s default connect timeout each).
    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["http://192.0.2.1:18100".into()]);
    ring.add_shard(1, vec!["http://192.0.2.2:18101".into()]);
    let cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
        .with_reader_pool(vec![format!("http://{r_addr}")]);
    let coord = spawn_coordinator_with_config(ring, cfg).unwrap();

    // Query 1 populates the 5s connect-timeout memory for non-replying writers.
    let (st1, body1) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM experiments"}"#,
    );
    assert_eq!(st1, 200, "Query 1 failed ({st1}): {body1}");
    assert_eq!(first_int_val(&json::parse(&body1).unwrap()), 2, "{body1}");

    // From Query 2 on, reader MUST answer within 1s without waiting 1.5s per writer!
    for q in 2..=4 {
        let t0 = Instant::now();
        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT count(*) AS c FROM experiments"}"#,
        );
        let dt = t0.elapsed();
        assert_eq!(st, 200, "Query {q} failed ({st}): {body}");
        assert_eq!(first_int_val(&json::parse(&body).unwrap()), 2, "{body}");
        assert!(
            dt < Duration::from_secs(1),
            "Query {q} under PreferReaders with non-replying writers must answer within 1s, took {dt:?}"
        );
    }

    coord.stop();
    for h in reader_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Shards configured with `--rate-limit-rps` under a steady load of 60 % of the limit:
/// zero queries may fail across the whole run (even past the initial token burst).
#[test]
fn test_coordinator_probe_rate_limit_rps_60_percent_load_zero_failures() {
    use std::time::Instant;
    use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_rl_60pct_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    // `--rate-limit-rps 10` -> burst = 20 tokens, refill = 10 req/s.
    // Steady 60 % load = 6 queries/sec (1 query every 167 ms) for 72 queries (~12 s):
    // without decoupling/fallback, Shard 0 would see 144 reqs > 20 + 120 = 140 and return 429.
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}")))).unwrap();
        db.query("CREATE TABLE orders (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 2;
        db.query(&format!(
            "INSERT INTO orders (id) VALUES ({}), ({})",
            base + 1,
            base + 2
        ))
        .unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 4;
        hcfg.rate_limit_rps = Some(10);
        let h = spawn_server_with_config(db, hcfg).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(128);
    for (sid, addr) in shard_addrs.iter().enumerate() {
        ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
    }
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();

    let total_queries = 72usize;
    let interval = Duration::from_millis(167); // 6.0 QPS = 60% of 10 RPS
    let start = Instant::now();
    for i in 0..total_queries {
        let target = start + interval * (i as u32);
        if let Some(wait) = target.checked_duration_since(Instant::now()) {
            std::thread::sleep(wait);
        }
        let (st, body) = http_req(
            &coord.addr,
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
        );
        assert_eq!(
            st, 200,
            "query {i}/{total_queries} at 60% of --rate-limit-rps failed ({st}): {body}"
        );
        assert_eq!(
            first_int_val(&json::parse(&body).unwrap()),
            4,
            "query {i}: expected 4 rows: {body}"
        );
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}


/// Rules A & B end-to-end for customer table `orders`:
/// 1. `WritersOnly`: both leaders occupied, followers idle -> right count within a few seconds.
/// 2. `PreferReaders`: all writers occupied, one idle reader -> right count quickly (and a usable
///    `single_shard` answer from the first healthy reader ends the search even while writers are busy).
/// 3. `ReadersOnly`: first reader occupied, second reader idle -> right count quickly.
#[test]
fn test_coordinator_probe_busy_leaders_idle_followers_and_readers_customer_orders() {
    use std::sync::{Arc, Barrier};
    use std::time::Instant;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorConfig, ReadRoutingPolicy,
    };
    use trajectdb::model::eval::Experiment;

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_busy_leaders_orders_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let open_orders_db = |name: &str, sid: usize| -> TrajectDb {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(name))).unwrap();
        db.query("CREATE TABLE orders (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 2;
        db.query(&format!(
            "INSERT INTO orders (id) VALUES ({}), ({})",
            base + 1,
            base + 2
        ))
        .unwrap();
        for (eid, dv, ts) in [("exp_1", 1u32, 1_000u64), ("exp_2", 2u32, 2_500u64)] {
            db.put_experiment(Experiment {
                experiment_id: eid.into(),
                name: format!("run_{eid}"),
                dataset_name: "ds".into(),
                dataset_version: dv,
                agent_name: "ag".into(),
                agent_version: "1.0".into(),
                model: "gpt-4".into(),
                prompt_hash: String::new(),
                config: std::collections::BTreeMap::new(),
                created_ns: ts,
            })
            .unwrap();
        }
        db
    };

    let spawn_reader_proxy = |backends: Vec<String>| -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in l.incoming().flatten() {
                let bes = backends.clone();
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    let mut target_shard = 0usize;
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
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            } else if k
                                                .trim()
                                                .eq_ignore_ascii_case("x-trajectdb-target-shard")
                                            {
                                                target_shard = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                                if let Some(he) = header_end && buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                    }
                    let he = header_end.unwrap();
                    let head_str = String::from_utf8_lossy(&buf[..he]);
                    let mut fwd_head = head_str
                        .replace("Connection: keep-alive", "Connection: close")
                        .replace("connection: keep-alive", "Connection: close");
                    if !fwd_head.to_ascii_lowercase().contains("connection:") {
                        fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                    }
                    let be = &bes[target_shard.min(bes.len() - 1)];
                    if let Ok(mut up) = TcpStream::connect(be) {
                        let _ = up.write_all(fwd_head.as_bytes());
                        let _ = up.write_all(&buf[he..he + content_len]);
                        let mut resp = Vec::new();
                        let _ = up.read_to_end(&mut resp);
                        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                            let injected =
                                format!("\r\nX-TrajectDB-Served-Shard: {target_shard}\r\n\r\n");
                            let _ = client.write_all(&resp[..pos]);
                            let _ = client.write_all(injected.as_bytes());
                            let _ = client.write_all(&resp[pos + 4..]);
                        } else {
                            let _ = client.write_all(&resp);
                        }
                    }
                });
            }
        });
        addr
    };

    let occupy_servers = |dbs: &[TrajectDb], addrs: &[String], hold: Duration| {
        let bar = Arc::new(Barrier::new(dbs.len() + 1));
        let mut lock_ts = Vec::new();
        for db in dbs {
            let db_c = db.clone();
            let b = Arc::clone(&bar);
            lock_ts.push(std::thread::spawn(move || {
                db_c.hold_write_lock_for_test(hold, || {
                    b.wait();
                })
                .unwrap();
            }));
        }
        bar.wait();
        let mut hog_ts = Vec::new();
        for addr in addrs {
            for _ in 0..2 {
                let a = addr.clone();
                hog_ts.push(std::thread::spawn(move || {
                    let _ = http_req_headers_timeout(
                        &a,
                        "POST",
                        "/api/v1/query",
                        &[],
                        br#"{"query":"SELECT count(*) FROM spans"}"#,
                        hold + Duration::from_secs(10),
                    );
                }));
            }
        }
        std::thread::sleep(Duration::from_millis(250));
        (lock_ts, hog_ts)
    };

    let mut leader_dbs = Vec::new();
    let mut leader_handles = Vec::new();
    let mut leader_addrs = Vec::new();
    let mut follower_handles = Vec::new();
    let mut follower_addrs = Vec::new();
    for sid in 0..2usize {
        let ldb = open_orders_db(&format!("leader_{sid}"), sid);
        let lh = spawn_server(ldb.clone(), "127.0.0.1:0", 2).unwrap();
        leader_addrs.push(lh.addr.clone());
        leader_handles.push(lh);
        leader_dbs.push(ldb);

        let fdb = open_orders_db(&format!("follower_{sid}"), sid);
        let fh = spawn_server(fdb, "127.0.0.1:0", 4).unwrap();
        follower_addrs.push(fh.addr.clone());
        follower_handles.push(fh);
    }

    // 1. WritersOnly: both leaders occupied for 14 s, followers idle -> right count quickly.
    {
        let mut ring = ConsistentHashRing::new(128);
        for sid in 0..2usize {
            ring.add_shard(
                sid as u32,
                vec![
                    format!("http://{}", leader_addrs[sid]),
                    format!("http://{}", follower_addrs[sid]),
                ],
            );
        }
        let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
        ccfg.health_probe_interval_ms = 60_000;
        let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let (locks, hogs) = occupy_servers(&leader_dbs, &leader_addrs, Duration::from_secs(14));
        let t0 = Instant::now();
        let (st, body) = http_req_headers_timeout(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[],
            br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
            Duration::from_secs(20),
        );
        let dt = t0.elapsed();
        assert_eq!(st, 200, "WritersOnly busy leaders + idle followers failed ({st}): {body}");
        assert_eq!(first_int_val(&json::parse(&body).unwrap()), 4, "{body}");
        assert!(
            dt < Duration::from_secs(11),
            "WritersOnly busy leaders + idle followers must answer within a few seconds, took {dt:?}"
        );
        coord.stop();
        for t in locks {
            t.join().unwrap();
        }
        for t in hogs {
            t.join().unwrap();
        }
    }

    // 2. PreferReaders: all writers occupied for 14 s, one idle reader -> right count quickly
    //    (for both customer table `orders` and single-shard `experiments`).
    {
        let reader_proxy = spawn_reader_proxy(follower_addrs.clone());
        let mut ring = ConsistentHashRing::new(128);
        for (sid, addr) in leader_addrs.iter().enumerate() {
            ring.add_shard(sid as u32, vec![format!("http://{addr}")]);
        }
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(ReadRoutingPolicy::PreferReaders)
            .with_reader_pool(vec![format!("http://{reader_proxy}")]);
        cfg.health_probe_interval_ms = 60_000;
        let coord = spawn_coordinator_with_config(ring, cfg).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let (locks, hogs) = occupy_servers(&leader_dbs, &leader_addrs, Duration::from_secs(14));
        let t0 = Instant::now();
        let (st_o, body_o) = http_req_headers_timeout(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[],
            br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
            Duration::from_secs(20),
        );
        let dt_o = t0.elapsed();
        assert_eq!(st_o, 200, "PreferReaders orders failed ({st_o}): {body_o}");
        assert_eq!(first_int_val(&json::parse(&body_o).unwrap()), 4, "{body_o}");
        assert!(
            dt_o < Duration::from_secs(11),
            "PreferReaders orders with occupied writers must answer quickly, took {dt_o:?}"
        );

        let t1 = Instant::now();
        let (st_e, body_e) = http_req_headers_timeout(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[],
            br#"{"query":"SELECT count(*) AS c FROM experiments"}"#,
            Duration::from_secs(20),
        );
        let dt_e = t1.elapsed();
        assert_eq!(st_e, 200, "PreferReaders experiments failed ({st_e}): {body_e}");
        assert_eq!(first_int_val(&json::parse(&body_e).unwrap()), 2, "{body_e}");
        assert!(
            dt_e < Duration::from_secs(11),
            "PreferReaders first healthy reader must end search even while writers are busy, took {dt_e:?}"
        );
        coord.stop();
        for t in locks {
            t.join().unwrap();
        }
        for t in hogs {
            t.join().unwrap();
        }
    }

    // 3. ReadersOnly: first reader occupied for 14 s, second reader idle -> right count quickly.
    {
        let mut r2_dbs = Vec::new();
        let mut r2_handles = Vec::new();
        let mut r2_addrs = Vec::new();
        for sid in 0..2usize {
            let db = open_orders_db(&format!("reader2_{sid}"), sid);
            let h = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
            r2_addrs.push(h.addr.clone());
            r2_handles.push(h);
            r2_dbs.push(db);
        }
        let r1_proxy = spawn_reader_proxy(leader_addrs.clone());
        let r2_proxy = spawn_reader_proxy(r2_addrs.clone());
        let ep_r1 = format!("http://{r1_proxy}");
        let ep_r2 = format!("http://{r2_proxy}");
        let mut ring = ConsistentHashRing::new(128);
        ring.add_shard(0, vec!["http://127.0.0.1:1".into()]);
        ring.add_shard(1, vec!["http://127.0.0.1:1".into()]);
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0")
            .with_read_routing_policy(ReadRoutingPolicy::ReadersOnly)
            .with_reader_pool(vec![ep_r1.clone(), ep_r2]);
        cfg.health_probe_interval_ms = 60_000;
        let coord = spawn_coordinator_with_config(ring, cfg).unwrap();
        std::thread::sleep(Duration::from_millis(150));
        let first_reader = coord.state().resolve_reader_candidates(0, "shard:0:all")[0].clone();
        let (occ_dbs, occ_addrs) = if first_reader == ep_r1 {
            (&leader_dbs, &leader_addrs)
        } else {
            (&r2_dbs, &r2_addrs)
        };
        let (locks, hogs) = occupy_servers(occ_dbs, occ_addrs, Duration::from_secs(14));
        let t0 = Instant::now();
        let (st, body) = http_req_headers_timeout(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &[],
            br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
            Duration::from_secs(20),
        );
        let dt = t0.elapsed();
        assert_eq!(st, 200, "ReadersOnly first occupied + second idle failed ({st}): {body}");
        assert_eq!(first_int_val(&json::parse(&body).unwrap()), 4, "{body}");
        assert!(
            dt < Duration::from_secs(11),
            "ReadersOnly first occupied + second idle must answer quickly, took {dt:?}"
        );
        coord.stop();
        for t in locks {
            t.join().unwrap();
        }
        for t in hogs {
            t.join().unwrap();
        }
        for h in r2_handles {
            h.stop();
        }
        drop(r2_dbs);
    }

    for h in follower_handles {
        h.stop();
    }
    for h in leader_handles {
        h.stop();
    }
    drop(leader_dbs);
    let _ = fs::remove_dir_all(&base_dir);
}

/// Rule C end-to-end with only v1.13.2 leaders:
/// 1. One leader answers overload 503 then 404 -> returns the right count.
/// 2. One leader stays overloaded 503 while its v1.13.2 follower is idle -> asks once more then
///    takes empty sets and returns the right count without waiting 60 s.
#[test]
fn test_coordinator_probe_v1132_leaders_overload_503_then_404_and_persistent_503() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    #[derive(Clone, Copy)]
    enum LegacyMode {
        Always404,
        Once503Then404,
        Always503AllRoutes,
    }

    fn spawn_legacy_mode_proxy(
        backend: Option<String>,
        mode: LegacyMode,
    ) -> (String, Arc<AtomicUsize>) {
        let probe_hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&probe_hits);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            for mut client in l.incoming().flatten() {
                let be = backend.clone();
                let hits = Arc::clone(&hits_bg);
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
                                if let Some(he) = header_end && buf.len() >= he + content_len {
                                    break;
                                }
                            }
                        }
                    }
                    let he = header_end.unwrap();
                    let head_str = String::from_utf8_lossy(&buf[..he]);
                    let send_503 = |c: &mut TcpStream| {
                        let b = br#"{"error":"overloaded","retryable":true}"#;
                        let resp = format!(
                            "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nX-TrajectDB-Overloaded: admission\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = c.write_all(resp.as_bytes());
                        let _ = c.write_all(b);
                    };
                    let send_404 = |c: &mut TcpStream| {
                        let b = br#"{"error":"route not found: POST /api/v1/internal/resolve-tables"}"#;
                        let resp = format!(
                            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            b.len()
                        );
                        let _ = c.write_all(resp.as_bytes());
                        let _ = c.write_all(b);
                    };
                    if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                        let seq = hits.fetch_add(1, Ordering::SeqCst);
                        match mode {
                            LegacyMode::Always404 => send_404(&mut client),
                            LegacyMode::Once503Then404 => {
                                if seq == 0 {
                                    send_503(&mut client);
                                } else {
                                    send_404(&mut client);
                                }
                            }
                            LegacyMode::Always503AllRoutes => send_503(&mut client),
                        }
                        return;
                    }
                    if matches!(mode, LegacyMode::Always503AllRoutes) {
                        send_503(&mut client);
                        return;
                    }
                    if let Some(target) = be {
                        let mut fwd_head = head_str
                            .replace("Connection: keep-alive", "Connection: close")
                            .replace("connection: keep-alive", "Connection: close");
                        if !fwd_head.to_ascii_lowercase().contains("connection:") {
                            fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                        }
                        if let Ok(mut up) = TcpStream::connect(&target) {
                            let _ = up.write_all(fwd_head.as_bytes());
                            let _ = up.write_all(&buf[he..he + content_len]);
                            let mut resp = Vec::new();
                            let _ = up.read_to_end(&mut resp);
                            let _ = client.write_all(&resp);
                        }
                    }
                });
            }
        });
        (addr, probe_hits)
    }

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_v1132_503_404_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("shard_{sid}")))).unwrap();
        db.query("CREATE TABLE orders (id Int64) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 2;
        db.query(&format!(
            "INSERT INTO orders (id) VALUES ({}), ({})",
            base + 1,
            base + 2
        ))
        .unwrap();
        let h = spawn_server(db, "127.0.0.1:0", 4).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    // 1. Only v1.13.2 leaders: Shard 0 returns overload 503 then 404 -> right count (4).
    let (p0_flaky, hits_flaky) =
        spawn_legacy_mode_proxy(Some(shard_addrs[0].clone()), LegacyMode::Once503Then404);
    let (p1_old, _) =
        spawn_legacy_mode_proxy(Some(shard_addrs[1].clone()), LegacyMode::Always404);
    let mut ring1 = ConsistentHashRing::new(128);
    ring1.add_shard(0, vec![format!("http://{p0_flaky}")]);
    ring1.add_shard(1, vec![format!("http://{p1_old}")]);
    let coord1 = spawn_coordinator(ring1, "127.0.0.1:0").unwrap();
    let t0 = Instant::now();
    let (st1, body1) = http_req(
        &coord1.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
    );
    assert_eq!(st1, 200, "v1.13.2 503->404 failed ({st1}): {body1}");
    assert_eq!(first_int_val(&json::parse(&body1).unwrap()), 4, "{body1}");
    assert_eq!(hits_flaky.load(Ordering::SeqCst), 2);
    assert!(
        t0.elapsed() < Duration::from_secs(6),
        "v1.13.2 503->404 must finish quickly, took {:?}",
        t0.elapsed()
    );
    coord1.stop();

    // 2. Only v1.13.2 leaders: Shard 0 leader stays overloaded 503, its follower is idle ->
    //    asks leader once more (2 probes total), takes empty sets without waiting 60 s, and
    //    returns right count (4) via the idle follower.
    let (p0_stuck, hits_stuck) =
        spawn_legacy_mode_proxy(None, LegacyMode::Always503AllRoutes);
    let (p0_foll_old, _) =
        spawn_legacy_mode_proxy(Some(shard_addrs[0].clone()), LegacyMode::Always404);
    let mut ring2 = ConsistentHashRing::new(128);
    ring2.add_shard(
        0,
        vec![format!("http://{p0_stuck}"), format!("http://{p0_foll_old}")],
    );
    ring2.add_shard(1, vec![format!("http://{p1_old}")]);
    let coord2 = spawn_coordinator(ring2, "127.0.0.1:0").unwrap();
    let t1 = Instant::now();
    let (st2, body2) = http_req(
        &coord2.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM orders"}"#,
    );
    let dt2 = t1.elapsed();
    assert_eq!(st2, 200, "v1.13.2 persistent 503 + idle follower failed ({st2}): {body2}");
    assert_eq!(first_int_val(&json::parse(&body2).unwrap()), 4, "{body2}");
    assert_eq!(
        hits_stuck.load(Ordering::SeqCst),
        2,
        "must ask unknown busy server once more (2 total probes) and then take empty sets"
    );
    assert!(
        dt2 < Duration::from_secs(8),
        "must NOT wait 60 s when all other v1.13.2 servers are old, took {dt2:?}"
    );
    coord2.stop();

    for h in shard_handles {
        h.stop();
    }
    let _ = fs::remove_dir_all(&base_dir);
}

/// Customer table `generations` with 12 rows across 3 shards, all leaders busy, one follower on
/// Shard 0 without `CREATE TABLE generations` (answers `"single_shard"`): must return 12 or 503,
/// NEVER 4 or 8.
#[test]
fn test_coordinator_probe_generations_12_rows_busy_leaders_stale_follower() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_gen12_busy_stale_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    fs::create_dir_all(&base_dir).unwrap();

    let mut leader_dbs = Vec::new();
    let mut leader_handles = Vec::new();
    let mut leader_addrs = Vec::new();
    for sid in 0..3usize {
        let db = TrajectDb::open(DbConfig::new(base_dir.join(format!("leader_{sid}")))).unwrap();
        db.query("CREATE TABLE generations (id Int64, tag String) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        let base = (sid as i64) * 4;
        db.query(&format!(
            "INSERT INTO generations (id, tag) VALUES ({}, 'a'), ({}, 'b'), ({}, 'c'), ({}, 'd')",
            base + 1,
            base + 2,
            base + 3,
            base + 4
        ))
        .unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        leader_addrs.push(h.addr.clone());
        leader_handles.push(h);
        leader_dbs.push(db);
    }

    // Idle follower on Shard 0 that has NOT applied `CREATE TABLE generations` yet (answers
    // `"single_shard"` on `/api/v1/internal/resolve-tables`). Wrap in a counting forwarder to
    // prove Rule B actually probes it while leaders are busy and Rule A refuses its `"single_shard"`.
    let stale_db = TrajectDb::open(DbConfig::new(base_dir.join("stale_follower"))).unwrap();
    let stale_srv = spawn_server(stale_db, "127.0.0.1:0", 4).unwrap();
    let stale_probe_hits = Arc::new(AtomicUsize::new(0));
    let stale_hits_bg = Arc::clone(&stale_probe_hits);
    let stale_be = stale_srv.addr.clone();
    let stale_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let stale_proxy_addr = stale_l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut client in stale_l.incoming().flatten() {
            let hits = Arc::clone(&stale_hits_bg);
            let be = stale_be.clone();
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
                            if let Some(he) = header_end && buf.len() >= he + content_len {
                                break;
                            }
                        }
                    }
                }
                let he = header_end.unwrap();
                let head_str = String::from_utf8_lossy(&buf[..he]);
                if head_str.starts_with("POST /api/v1/internal/resolve-tables ") {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                let mut fwd_head = head_str
                    .replace("Connection: keep-alive", "Connection: close")
                    .replace("connection: keep-alive", "Connection: close");
                if !fwd_head.to_ascii_lowercase().contains("connection:") {
                    fwd_head = fwd_head.replace("\r\n\r\n", "\r\nConnection: close\r\n\r\n");
                }
                if let Ok(mut up) = TcpStream::connect(&be) {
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
    ring.add_shard(
        0,
        vec![
            format!("http://{}", leader_addrs[0]),
            format!("http://{stale_proxy_addr}"),
        ],
    );
    ring.add_shard(1, vec![format!("http://{}", leader_addrs[1])]);
    ring.add_shard(2, vec![format!("http://{}", leader_addrs[2])]);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    ccfg.health_probe_interval_ms = 60_000;
    let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();
    // Let the initial t=0 background `/readyz` sweep finish while all shards are idle.
    std::thread::sleep(Duration::from_millis(200));

    // Occupy all 2 workers on all 3 leaders for 7 s so all 3 leaders return 503 in Round 0,
    // Rule B probes the stale follower (which returns `"single_shard"`), Rule A refuses it,
    // and Round 1 retries leader 0 once the 7 s occupation lifts -> 12 rows (never 4 or 8).
    let bar = Arc::new(Barrier::new(4));
    let mut lock_ts = Vec::new();
    for db in &leader_dbs {
        let db_c = db.clone();
        let b = Arc::clone(&bar);
        lock_ts.push(std::thread::spawn(move || {
            db_c.hold_write_lock_for_test(Duration::from_secs(7), || {
                b.wait();
            })
            .unwrap();
        }));
    }
    bar.wait();
    let mut hog_ts = Vec::new();
    for addr in &leader_addrs {
        for _ in 0..2 {
            let a = addr.clone();
            hog_ts.push(std::thread::spawn(move || {
                let _ = http_req_headers_timeout(
                    &a,
                    "POST",
                    "/api/v1/query",
                    &[],
                    br#"{"query":"SELECT count(*) FROM spans"}"#,
                    Duration::from_secs(20),
                );
            }));
        }
    }
    std::thread::sleep(Duration::from_millis(250));

    let (st, body) = http_req_headers_timeout(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
        Duration::from_secs(25),
    );
    assert!(
        stale_probe_hits.load(Ordering::SeqCst) >= 1,
        "stale follower must have been probed while all 3 leaders were busy"
    );
    if st == 200 {
        assert_eq!(
            first_int_val(&json::parse(&body).unwrap()),
            12,
            "generations with busy leaders + stale follower must return 12, never 4 or 8: {body}"
        );
    } else {
        assert_eq!(
            st, 503,
            "generations with busy leaders + stale follower must return 200(12) or 503, got {st}: {body}"
        );
    }

    for t in lock_ts {
        t.join().unwrap();
    }
    for t in hog_ts {
        t.join().unwrap();
    }

    let (st_after, body_after) = http_req(
        &coord.addr,
        "POST",
        "/api/v1/query",
        br#"{"query":"SELECT count(*) AS c FROM generations"}"#,
    );
    assert_eq!(st_after, 200, "generations after occupation failed ({st_after}): {body_after}");
    assert_eq!(first_int_val(&json::parse(&body_after).unwrap()), 12, "{body_after}");

    coord.stop();
    stale_srv.stop();
    for h in leader_handles {
        h.stop();
    }
    drop(leader_dbs);
    let _ = fs::remove_dir_all(&base_dir);
}

/// Rule D end-to-end over HTTPS with a brand-new coordinator:
/// Three real HTTPS servers whose HTTP workers are ALL occupied for 7 seconds (so TCP connects
/// immediately while TLS handshakes wait for workers): a 2-row lake table count during that time
/// and one directly afterwards must BOTH return 2 (or 503), NEVER 4 or 6, and zero shards may be
/// marked failed.
#[test]
fn test_coordinator_probe_all_workers_occupied_7s_over_https_new_coordinator() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Barrier};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::codec::arrow_parquet::write_zstd_parquet_file;
    use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
    use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};

    fn https_req_timeout(
        addr: &str,
        tls: &TlsClientConfig,
        method: &str,
        path: &str,
        body: &[u8],
        timeout: Duration,
    ) -> (u16, String) {
        let mut stream = tls
            .connect_addr(addr, "localhost", timeout)
            .expect("connect https");
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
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
        let _ = stream.read_to_end(&mut raw);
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

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Test Probe CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut s_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    s_params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let s_key = KeyPair::generate().unwrap();
    let s_cert = s_params.signed_by(&s_key, &ca_cert, &ca_key).unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let shard_tls = TlsServerConfig::from_pem_bytes(
        s_cert.pem().as_bytes(),
        s_key.serialize_pem().as_bytes(),
        None,
    )
    .unwrap();
    let client_tls = TlsClientConfig::from_pem_bytes(&ca_pem, None).unwrap();

    let base_dir = std::env::temp_dir().join(format!(
        "tdb_cluster_workers_7s_https_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base_dir);
    let lake_root = base_dir.join("lake");
    fs::create_dir_all(&lake_root).unwrap();

    let pq_path = lake_root.join("two_rows_7s_https.parquet");
    write_zstd_parquet_file(
        &pq_path,
        &["id".to_string(), "label".to_string()],
        &[
            vec![JsonValue::Int(1), JsonValue::String("a".into())],
            vec![JsonValue::Int(2), JsonValue::String("b".into())],
        ],
    )
    .unwrap();
    let pq_uri = trajectdb::storage::iceberg::local_file_uri(&pq_path);
    let reg = format!(
        r#"{{"name":"lake_busy7_tls","format":"parquet","location":"{pq_uri}","tenant_id":"default"}}"#
    );

    let mut shard_dbs = Vec::new();
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..3usize {
        let cfg = DbConfig::new(base_dir.join(format!("shard_{sid}"))).with_external_access_policy(
            trajectdb::storage::external_lake::ExternalAccessPolicy::with_local_root(&lake_root),
        );
        let db = TrajectDb::open(cfg).expect("open shard db");
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.workers = 2;
        hcfg.tls = Some(shard_tls.clone());
        let h = spawn_server_with_config(db.clone(), hcfg).expect("spawn https shard");
        let (st, b) = https_req_timeout(
            &h.addr,
            &client_tls,
            "POST",
            "/api/v1/lake/external-tables",
            reg.as_bytes(),
            Duration::from_secs(10),
        );
        assert!((200..300).contains(&st), "https lake register failed ({st}): {b}");
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
        shard_dbs.push(db);
    }

    // Brand-new coordinator talking HTTPS to all 3 shards (zero prior connections or memos).
    let mut ring = ConsistentHashRing::new(128);
    let mut live_eps = Vec::new();
    for (sid, addr) in shard_addrs.iter().enumerate() {
        let ep = format!("https://{addr}");
        ring.add_shard(sid as u32, vec![ep.clone()]);
        live_eps.push(ep);
    }
    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_mtls_client(client_tls.clone());
    coord_cfg.health_probe_interval_ms = 60_000;
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn https coordinator");
    // Let the initial t=0 background `/readyz` sweep finish while all shards are idle.
    std::thread::sleep(Duration::from_millis(250));

    // Occupy ALL 2 workers on ALL 3 HTTPS servers for 7 seconds.
    let lock_bar = Arc::new(Barrier::new(4));
    let mut lock_threads = Vec::new();
    for db in &shard_dbs {
        let db_c = db.clone();
        let bar = Arc::clone(&lock_bar);
        lock_threads.push(std::thread::spawn(move || {
            db_c.hold_write_lock_for_test(Duration::from_secs(7), || {
                bar.wait();
            })
            .unwrap();
        }));
    }
    lock_bar.wait();

    let mut hog_threads = Vec::new();
    for addr in &shard_addrs {
        for _ in 0..2 {
            let a = addr.clone();
            let tls_c = client_tls.clone();
            hog_threads.push(std::thread::spawn(move || {
                let _ = https_req_timeout(
                    &a,
                    &tls_c,
                    "POST",
                    "/api/v1/query",
                    br#"{"query":"SELECT count(*) FROM spans"}"#,
                    Duration::from_secs(20),
                );
            }));
        }
    }
    std::thread::sleep(Duration::from_millis(300));

    // Query A: DURING 7 s HTTPS worker occupation -> 2 or 503, NEVER 4 or 6.
    let (st_during, body_during) = http_req_headers_timeout(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT count(*) AS c FROM lake_busy7_tls"}"#,
        Duration::from_secs(25),
    );
    if st_during == 200 {
        assert_eq!(
            first_int_val(&json::parse(&body_during).unwrap()),
            2,
            "HTTPS lake count during 7 s worker occupation must be 2, never 4 or 6: {body_during}"
        );
    } else {
        assert_eq!(
            st_during, 503,
            "HTTPS lake count during 7 s worker occupation must be 200(2) or 503, got {st_during}: {body_during}"
        );
    }

    for t in lock_threads {
        t.join().unwrap();
    }
    for t in hog_threads {
        t.join().unwrap();
    }

    // Query B: DIRECTLY AFTERWARDS -> 200 with count = 2, NEVER 4 or 6.
    let (st_after, body_after) = http_req_headers_timeout(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[],
        br#"{"query":"SELECT count(*) AS c FROM lake_busy7_tls"}"#,
        Duration::from_secs(15),
    );
    assert_eq!(
        st_after, 200,
        "HTTPS lake count directly after 7 s occupation failed ({st_after}): {body_after}"
    );
    assert_eq!(
        first_int_val(&json::parse(&body_after).unwrap()),
        2,
        "HTTPS lake count directly after 7 s occupation must be 2, never 4 or 6: {body_after}"
    );
    for ep in &live_eps {
        assert_eq!(
            coord.state().endpoint_health_status(ep),
            (0, false),
            "overloaded HTTPS probe must not mark {ep} failed"
        );
    }

    coord.stop();
    for h in shard_handles {
        h.stop();
    }
    drop(shard_dbs);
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
