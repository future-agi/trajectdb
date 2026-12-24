//! End-to-end tests for compaction edge index limits:
//! - leader pre-proposal budget checks with no node-local budget enforcement during apply,
//! - apply-level gating of the 512-byte identifier cap (levels 1/2 keep 65,536 bytes; level 3
//!   and leader pre-checks enforce 512 bytes),
//! - per-tenant isolation, zero-growth trace-head updates, and Prometheus metric visibility.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::{base64_encode, hex_encode};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::merkle_dag::CompactionEdge;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_compaction_limits_{}_{}",
        tag,
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = l.local_addr().expect("local_addr").to_string();
    drop(l);
    addr
}

fn make_turn_hashes(seed: u32, count: usize) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&seed.to_le_bytes());
        h[4..8].copy_from_slice(&((i as u32) + 1).to_le_bytes());
        h[31] = 0x5A;
        out.push(h);
    }
    out
}

fn make_edge(trace_id: &str, tenant_id: &str, seed: u32, turn_count: usize) -> CompactionEdge {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x11;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x22;
    CompactionEdge::new(
        trace_id,
        tenant_id,
        1,
        pre,
        make_turn_hashes(seed, turn_count),
        sum,
        None,
        1_000,
        100,
        1_000_000 + i64::from(seed),
        "summary",
        BTreeMap::new(),
    )
}

fn make_compaction_record_body(
    trace_id: &str,
    tenant_id: &str,
    strategy: &str,
    seed: u32,
) -> Vec<u8> {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x31;
    let mut turn = [0u8; 32];
    turn[0..4].copy_from_slice(&seed.to_le_bytes());
    turn[30] = 0x32;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x33;
    format!(
        r#"{{"trace_id":"{trace_id}","tenant_id":"{tenant_id}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_node_hash":"{}","strategy":"{strategy}","timestamp_ns":1000001}}"#,
        hex_encode(&pre),
        hex_encode(&turn),
        hex_encode(&sum),
    )
    .into_bytes()
}

fn post_compaction_record(db: &TrajectDb, body: Vec<u8>) -> u16 {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/compaction/record".into(),
        query: String::new(),
        headers: HashMap::new(),
        body,
    };
    handle_request(db, &req).status
}

#[test]
fn e2e_compaction_id_cap_respects_apply_level_and_leader_precheck() {
    let dir = make_temp_dir("id_cap_levels");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    let long_trace = "t".repeat(600);
    let long_strat = "s".repeat(600);

    // Direct single-node requests must enforce the 512-byte cap.
    assert_eq!(
        post_compaction_record(
            &db,
            make_compaction_record_body(&long_trace, "tenant-a", "summary", 1)
        ),
        413,
        "direct request with 600-byte trace_id must return 413"
    );
    assert_eq!(
        post_compaction_record(
            &db,
            make_compaction_record_body("trace-short-strat", "tenant-a", &long_strat, 2)
        ),
        413,
        "direct request with 600-byte strategy must return 413"
    );

    // At apply levels 1 and 2 (rolling upgrade parity with v1.13.2), 600-byte trace_id and
    // strategy must succeed during replicated apply.
    {
        let _l1 = ApplyLevelScope::enter(1);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body(&long_trace, "tenant-a", "summary", 3)
            ),
            201,
            "apply level 1 must keep v1.13.2 65536-byte cap for trace_id"
        );
    }
    {
        let _l2 = ApplyLevelScope::enter(2);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body("trace-l2-strat", "tenant-a", &long_strat, 4)
            ),
            201,
            "apply level 2 must keep v1.13.2 65536-byte cap for strategy"
        );
    }

    // At apply level 3, the 512-byte cap is enforced at apply too.
    {
        let _l3 = ApplyLevelScope::enter(3);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body(&"z".repeat(600), "tenant-a", "summary", 5)
            ),
            413,
            "apply level 3 must enforce the 512-byte cap"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_per_tenant_isolation_zero_growth_head_and_metrics() {
    let dir = make_temp_dir("tenant_isolation");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // Fill tenant-a's compaction index share with 100,000-turn edges until tenant-a hits its cap.
    let mut hit_cap = false;
    let mut stored_a = 0u32;
    for i in 1..=140u32 {
        let edge = make_edge(&format!("tenant-a-trace-{i}"), "tenant-a", i, 100_000);
        match db.record_compaction_edge(edge) {
            Ok(_) => stored_a += 1,
            Err(DbError::PayloadTooLarge(_)) => {
                hit_cap = true;
                break;
            }
            Err(other) => panic!("unexpected error on edge {i}: {other:?}"),
        }
    }
    assert!(hit_cap, "tenant-a should reach its compaction index budget cap");
    assert!(stored_a >= 1, "at least one edge for tenant-a must succeed");

    // Another tenant MUST NOT be locked out when tenant-a hits its cap (use a 50k-turn edge
    // (~8.8 MB), which would fail against a full shared 256 MiB global cap where <5 MB remains).
    let tenant_b_edge = make_edge("tenant-b-trace-1", "tenant-b", 900_001, 50_000);
    db.record_compaction_edge(tenant_b_edge)
        .expect("tenant-b must still be able to record compaction edges when tenant-a is full");

    // Updating the trace head of an already-tracked tenant-a trace adds 0 bytes and MUST succeed.
    let mut new_head = [0u8; 32];
    new_head[0] = 0x77;
    new_head[31] = 0x88;
    db.record_compaction_trace_head("tenant-a-trace-1", "tenant-a", new_head)
        .expect("zero-growth trace head update on existing trace must succeed even at cap");

    // Prometheus metrics must report compaction index usage and budget.
    let metrics = db.prometheus_metrics().expect("prometheus_metrics");
    assert!(
        metrics.contains("trajectdb_compaction_index_bytes "),
        "metrics must expose trajectdb_compaction_index_bytes"
    );
    assert!(
        metrics.contains("trajectdb_compaction_index_limit_bytes "),
        "metrics must expose trajectdb_compaction_index_limit_bytes"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_multiraft_replicas_with_different_index_sizes_do_not_diverge() {
    let dir = make_temp_dir("multiraft_parity");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let peers_excluding = |self_id: u64| -> HashMap<u64, String> {
        addrs
            .iter()
            .filter(|&&(id, _)| id != self_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };

    // Pre-populate node 1's local compaction index up to its cap (simulating a replica holding
    // pre-snapshot compaction history while nodes 2 & 3 were rebuilt from a snapshot).
    let db1_dir = dir.join("db_n1");
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(&db1_dir)).expect("open db1"));
    let mut filled_edges = 0u32;
    for i in 1..=140u32 {
        let edge = make_edge(&format!("pre-snap-trace-{i}"), "tenant-pre", i, 100_000);
        match db1.record_compaction_edge(edge) {
            Ok(_) => filled_edges += 1,
            Err(DbError::PayloadTooLarge(_)) => break,
            Err(other) => panic!("unexpected pre-fill error: {other:?}"),
        }
    }
    // Top off remaining slack with 10k-turn edges so a 20k-turn edge (~1.8 MiB base64, well
    // below the 8 MiB Raft AppendEntries RPC cap) overflows node 1's local compaction budget.
    for i in 1..=30u32 {
        let edge = make_edge(&format!("pre-snap-top-{i}"), "tenant-pre", 10_000 + i, 10_000);
        match db1.record_compaction_edge(edge) {
            Ok(_) => filled_edges += 1,
            Err(DbError::PayloadTooLarge(_)) => break,
            Err(other) => panic!("unexpected top-off error: {other:?}"),
        }
    }
    assert!(filled_edges >= 1);
    // Confirm a direct non-replicated 20k-turn edge for tenant-pre fails on node 1 because it is full.
    assert!(
        matches!(
            db1.record_compaction_edge(make_edge("pre-snap-overflow", "tenant-pre", 500_000, 20_000)),
            Err(DbError::PayloadTooLarge(_))
        ),
        "node 1 must be at its local compaction cap before joining cluster"
    );

    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n2"))).expect("open db2"));
    let db3 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n3"))).expect("open db3"));
    let dbs = [Arc::clone(&db1), Arc::clone(&db2), Arc::clone(&db3)];

    let mut nodes = Vec::new();
    for (idx, &(id, ref addr)) in addrs.iter().enumerate() {
        let node_dir = dir.join(format!("node_{id}"));
        let mut ncfg = MultiRaftNodeConfig::new(id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn node");
        let mut scfg = ShardRaftConfig::new(
            0,
            id,
            node.addr().to_string(),
            peers_excluding(id),
            node_dir,
            Arc::clone(&dbs[idx]),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        node.add_shard_with_config(scfg).expect("attach shard");
        nodes.push(node);
    }

    // Wait for leader election.
    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(li) = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader)
        }) {
            break li;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(20));
    };

    // Leader pre-proposal check: an oversized 600-byte trace_id must be rejected BEFORE commit.
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let oversized_body =
        make_compaction_record_body(&"q".repeat(600), "tenant-pre", "summary", 888_001);
    let pre_err = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/compaction/record".into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body_b64: base64_encode(&oversized_body),
            auth_token: None,
            principal: None,
        },
        None,
    );
    assert!(
        matches!(pre_err, Err(DbError::PayloadTooLarge(_))),
        "leader must refuse 600-byte trace_id pre-proposal before Raft log, got {pre_err:?}"
    );

    // Replicated apply on the full node 1 vs empty nodes 2 & 3: commit an edge for tenant-pre
    // directly as a replicated entry (as happens when an emptier node leads), and verify ALL 3
    // replicas store it identically without node 1 rejecting it at apply!
    let rep_body =
        make_compaction_record_body("replicated-parity-trace", "tenant-pre", "summary", 777_001);
    let rep_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/compaction/record".into(),
        query: String::new(),
        headers: BTreeMap::new(),
        body_b64: base64_encode(&rep_body),
        auth_token: None,
        principal: None,
    };

    // If node 1 happens to be leader, verify its pre-check refuses a large over-cap edge, AND
    // test replicated apply of a valid edge across all 3 replicas with identical final state.
    let big_edge_body = {
        let hashes: Vec<String> = make_turn_hashes(777_002, 20_000)
            .into_iter()
            .map(|h| format!("\"{}\"", hex_encode(&h)))
            .collect();
        let pre = hex_encode(&[0x41u8; 32]);
        let sum = hex_encode(&[0x42u8; 32]);
        format!(
            r#"{{"trace_id":"replicated-big-parity","tenant_id":"tenant-pre","compaction_seq":1,"pre_compaction_head":"{pre}","compacted_turn_hashes":[{}],"summary_node_hash":"{sum}","strategy":"summary","timestamp_ns":1000002}}"#,
            hashes.join(",")
        )
        .into_bytes()
    };
    let big_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/compaction/record".into(),
        query: String::new(),
        headers: BTreeMap::new(),
        body_b64: base64_encode(&big_edge_body),
        auth_token: None,
        principal: None,
    };
    if leader_idx == 0 {
        // Full node 1 leads: pre-check must reject BEFORE appending to Raft log -> 0 nodes store it.
        let res = leader_group.propose_cmd_local(big_cmd, None);
        assert!(
            matches!(res, Err(DbError::PayloadTooLarge(_))),
            "full leader must reject over-cap compaction record before Raft commit, got {res:?}"
        );
        // Also verify direct replicated apply on full node 1 (as follower) succeeds under ApplyLevelScope!
        let _l3 = ApplyLevelScope::enter(3);
        assert_eq!(
            post_compaction_record(&db1, big_edge_body),
            201,
            "replicated apply must NOT reject an edge due to node-local compaction budget"
        );
    } else {
        // Emptier node 2 or 3 leads: proposal succeeds and EVERY replica (including full node 1)
        // must store the edge identically!
        let before_mem: Vec<usize> = dbs
            .iter()
            .map(|db| db.compaction_index_mem_stats().expect("mem stats before").0)
            .collect();
        let (idx, term, n) = leader_group
            .propose_cmd_local(big_cmd, None)
            .expect("emptier leader propose ok")
            .expect("leader");
        leader_group
            .wait_for_commit(idx, term, n, Duration::from_secs(10))
            .expect("commit big_cmd");
        let wait_dl = Instant::now() + Duration::from_secs(10);
        while !nodes
            .iter()
            .all(|node| node.shard_status(0).is_ok_and(|s| s.last_applied >= idx))
        {
            assert!(Instant::now() < wait_dl, "wait apply big_cmd");
            std::thread::sleep(Duration::from_millis(20));
        }
        // Verify ALL 3 replicas stored the 20,000-turn edge identically (same index memory growth,
        // and full node 0 stored it even above its local cap rather than rejecting at apply!).
        let deltas: Vec<usize> = dbs
            .iter()
            .enumerate()
            .map(|(i, db)| {
                let (after, _, _) = db.compaction_index_mem_stats().expect("mem stats after");
                let delta = after.saturating_sub(before_mem[i]);
                assert!(
                    delta >= 2 * 1024 * 1024,
                    "replica {i} must store replicated 20k-turn compaction edge regardless of local index size (before={}, after={}, delta={delta})",
                    before_mem[i],
                    after
                );
                delta
            })
            .collect();
        assert_eq!(
            deltas[0], deltas[1],
            "replica 0 (full) and replica 1 must record identical index growth: {deltas:?}"
        );
        assert_eq!(
            deltas[1], deltas[2],
            "replica 1 and replica 2 must record identical index growth: {deltas:?}"
        );
        let _ = rep_cmd;
    }

    for n in nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}
