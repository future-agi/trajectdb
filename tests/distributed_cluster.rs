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
