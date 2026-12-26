//! End-to-End Test Suite for Gap #1 (v0.7):
//! Multi-Raft Per-Shard Quorum Replication, Monotonic Fencing Tokens,
//! Split-Brain Rejection, Automatic Leader Failover & Lagging Follower Snapshot Catch-Up.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    FencingGuard, FencingToken, MultiRaftClusterNode, MultiRaftNodeConfig, NotLeader,
    ProposeOutcome, ShardGroupStatus, ShardLeaderRouter, ShardLeaderTracker, ShardRaftConfig,
    ShardRaftGroup, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::{InstallSnapshotReq, RaftRole};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, TraceId, TrajectDb};

fn make_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v07_multiraft_{name}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn make_test_span(label: &str, idx: usize) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("{label}_span_{idx}"),
        kind: SpanKind::Llm,
        provider: "anthropic".into(),
        model: "claude-3-7-sonnet".into(),
        user_id: format!("user_{}", idx % 5),
        agent_name: "quorum-agent".into(),
        input_tokens: 120 + idx as u64,
        output_tokens: 45 + (idx % 10) as u64,
        output_text: format!("quorum-replicated payload for {label} #{idx}"),
        ..Span::default()
    }
}

fn open_shard_db(base_dir: &Path, node_id: u64, shard_id: u32) -> Arc<TrajectDb> {
    let mut cfg = DbConfig::new(
        base_dir
            .join(format!("node_{node_id}"))
            .join(format!("shard_{shard_id}_db")),
    );
    cfg.node_id = format!("node-{node_id}-shard-{shard_id}");
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    Arc::new(TrajectDb::open(cfg).expect("open shard TrajectDb"))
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
        if let Some((idx, st)) = best {
            // Ensure leader committed its §5.4.2 no-op and has quorum contact
            if st.commit_index >= 1 {
                return (idx, st);
            }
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

fn collect_span_ids(db: &TrajectDb) -> HashSet<(TraceId, SpanId)> {
    let mut out = HashSet::new();
    let mut offset = 0usize;
    loop {
        let page = db
            .export_hydrated_spans_page(offset, 500)
            .expect("export spans");
        let n = page.len();
        for sp in page {
            out.insert((sp.trace_id, sp.span_id));
        }
        if n < 500 {
            break;
        }
        offset += n;
    }
    out
}

fn build_replicas(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
) -> Vec<ShardReplicaEndpoint> {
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
}

fn peer_map_for(nodes: &[Arc<MultiRaftClusterNode>], self_id: u64) -> HashMap<u64, String> {
    nodes
        .iter()
        .filter(|n| n.node_id() != self_id)
        .map(|n| (n.node_id(), n.addr().to_string()))
        .collect()
}

// ── Test 1: 3-Replica × 2-Shard Live Multi-Raft Quorum Replication ────────────────────────────────

#[test]
fn test_01_three_replica_two_shard_live_multi_raft_quorum_replication() {
    let dir = make_temp_dir("t1_3rep_2shard");

    // Spin up 3 live multi-shard nodes over real TCP sockets
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaftClusterNode"));
    }

    // Attach BOTH Shard 0 and Shard 1 independently to all 3 nodes
    let mut dbs_shard0 = Vec::new();
    let mut dbs_shard1 = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db0 = open_shard_db(&dir, node.node_id(), 0);
        let db1 = open_shard_db(&dir, node.node_id(), 1);
        node.add_shard(0, peers.clone(), db0.clone(), None)
            .expect("attach shard 0");
        node.add_shard(1, peers, db1.clone(), None)
            .expect("attach shard 1");
        dbs_shard0.push(db0);
        dbs_shard1.push(db1);
    }

    // Wait for BOTH Shard 0 and Shard 1 to elect independent leaders
    let (_, l0_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let (l1_idx, l1_st) = wait_for_shard_leader(&nodes, 1, Duration::from_secs(6));
    assert!(l0_st.current_term >= 1);
    assert!(l1_st.current_term >= 1);

    // Re-query the CURRENT Shard 0 leader & pick an active follower with a known leader_id!
    let (cur_l0_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let follower0_idx = (0..3)
        .filter(|&i| i != cur_l0_idx)
        .find(|&i| {
            nodes[i]
                .shard_status(0)
                .map(|s| s.role == RaftRole::Follower && s.leader_id.is_some())
                .unwrap_or(false)
        })
        .unwrap_or((cur_l0_idx + 1) % 3);
    let probe_span = vec![make_test_span("hint_probe", 0)];
    let follower_res = nodes[follower0_idx]
        .propose_span_batch_quorum(0, probe_span, Duration::from_secs(2))
        .expect("follower propose call");
    match follower_res {
        ProposeOutcome::NotLeader(nl) => {
            assert_eq!(nl.shard_id, 0);
            assert!(nl.current_term >= 1);
            assert!(
                nl.leader_hint.is_some(),
                "follower should provide leader_hint redirect"
            );
        }
        ProposeOutcome::Committed(_) => {
            panic!("follower should not locally commit when another node is leader");
        }
    }

    // Create ShardLeaderRouter registered with BOTH shards (deliberately without pre-seeding leader!)
    let mut map = HashMap::new();
    map.insert(0, build_replicas(&nodes, 0));
    map.insert(1, build_replicas(&nodes, 1));
    let router = ShardLeaderRouter::with_replicas(map, None, "localhost");

    // Propose 3 batches (15 spans) to Shard 0 and 3 batches (12 spans) to Shard 1
    let mut expected_s0 = HashSet::new();
    for b in 0..3 {
        let batch: Vec<Span> = (0..5)
            .map(|i| make_test_span(&format!("s0_b{b}"), b * 5 + i))
            .collect();
        for sp in &batch {
            expected_s0.insert((sp.trace_id, sp.span_id));
        }
        let receipt = router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(5))
            .expect("shard 0 quorum commit");
        assert_eq!(receipt.shard_id, 0);
        assert_eq!(receipt.applied_spans, 5);
        assert!(receipt.fencing_token.term >= 1);
    }

    let mut expected_s1 = HashSet::new();
    for b in 0..3 {
        let batch: Vec<Span> = (0..4)
            .map(|i| make_test_span(&format!("s1_b{b}"), b * 4 + i))
            .collect();
        for sp in &batch {
            expected_s1.insert((sp.trace_id, sp.span_id));
        }
        let receipt = router
            .propose_span_batch_quorum(1, batch, Duration::from_secs(5))
            .expect("shard 1 quorum commit");
        assert_eq!(receipt.shard_id, 1);
        assert_eq!(receipt.applied_spans, 4);
        assert!(receipt.fencing_token.term >= 1);
    }

    // Verify ALL 3 replicas of Shard 0 and ALL 3 replicas of Shard 1 converge to IDENTICAL spans!
    wait_until(
        Duration::from_secs(5),
        "all 3 replicas apply shard 0 (15 spans) and shard 1 (12 spans)",
        || {
            dbs_shard0
                .iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 15)
                && dbs_shard1
                    .iter()
                    .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 12)
        },
    );

    for (i, db) in dbs_shard0.iter().enumerate() {
        assert_eq!(
            collect_span_ids(db),
            expected_s0,
            "shard 0 replica {i} span set must match committed oracle identically"
        );
        let q = db.query("SELECT COUNT(*) FROM spans").expect("sql count");
        assert_eq!(q.rows[0][0].as_i64(), Some(15));
    }
    for (i, db) in dbs_shard1.iter().enumerate() {
        assert_eq!(
            collect_span_ids(db),
            expected_s1,
            "shard 1 replica {i} span set must match committed oracle identically"
        );
        let q = db.query("SELECT COUNT(*) FROM spans").expect("sql count");
        assert_eq!(q.rows[0][0].as_i64(), Some(12));
    }

    // Also verify quorum-replicated DeleteByFilter propagates cleanly across all 3 replicas of Shard 1!
    let (del_tid, _) = *expected_s1.iter().next().unwrap();
    expected_s1.retain(|(t, _)| *t != del_tid);
    router
        .propose_delete_by_filter_quorum(
            1,
            Some(del_tid.to_hex()),
            None,
            None,
            Duration::from_secs(5),
        )
        .expect("replicated DeleteByFilter quorum commit");
    let expected_after_del = expected_s1.len();
    wait_until(
        Duration::from_secs(5),
        "all 3 shard 1 replicas apply replicated DeleteByFilter",
        || {
            dbs_shard1
                .iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(999) == expected_after_del)
        },
    );
    for (i, db) in dbs_shard1.iter().enumerate() {
        assert_eq!(
            collect_span_ids(db),
            expected_s1,
            "shard 1 replica {i} after DeleteByFilter must match oracle identically"
        );
    }

    // Verify independent group persistence directories exist under `<data_dir>/multi_raft/shard_<id>/`
    for node_id in 1..=3u64 {
        assert!(
            dir.join(format!("node_{node_id}/multi_raft/shard_0/raft_log.bin"))
                .exists()
        );
        assert!(
            dir.join(format!("node_{node_id}/multi_raft/shard_1/raft_log.bin"))
                .exists()
        );
        assert!(
            dir.join(format!("node_{node_id}/multi_raft/shard_0/applied_index.state"))
                .exists()
        );
    }

    // Keep l1_idx used without clippy warning
    assert!(l1_idx < 3);

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 2: Active Leader Kill + Automatic Re-Election + Zero Data Loss ───────────────────────────

#[test]
fn test_02_active_leader_kill_automatic_reelection_zero_data_loss() {
    let dir = make_temp_dir("t2_leader_kill");

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = open_shard_db(&dir, node.node_id(), 0);
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (old_leader_idx, old_leader_st) =
        wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let old_leader_id = old_leader_st.node_id;
    let old_term = old_leader_st.current_term;

    let mut map = HashMap::new();
    map.insert(0, build_replicas(&nodes, 0));
    let router = ShardLeaderRouter::with_replicas(map, None, "localhost");

    // Commit 20 pre-failover spans (4 batches of 5) via ShardLeaderRouter
    let mut oracle_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
    for b in 0..4 {
        let batch: Vec<Span> = (0..5)
            .map(|i| make_test_span(&format!("pre_failover_b{b}"), b * 5 + i))
            .collect();
        for sp in &batch {
            oracle_spans.insert((sp.trace_id, sp.span_id));
        }
        let receipt = router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(5))
            .expect("pre-failover quorum commit");
        assert_eq!(receipt.leader_id, old_leader_id);
    }

    // Confirm router currently caches the soon-to-be-killed leader!
    let (cached_ep, _) = router
        .tracker()
        .cached_leader(0)
        .expect("router cached old leader");
    assert_eq!(cached_ep.node_id, old_leader_id);

    // KILL the active leader mid-stream!
    nodes[old_leader_idx].stop();

    // Surviving followers automatically elect a NEW leader in a strictly higher term!
    let survivors: Vec<Arc<MultiRaftClusterNode>> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != old_leader_idx)
        .map(|(_, n)| n.clone())
        .collect();
    let (_, new_leader_st) = wait_for_shard_leader(&survivors, 0, Duration::from_secs(6));
    assert_ne!(new_leader_st.node_id, old_leader_id);
    assert!(
        new_leader_st.current_term > old_term,
        "new leader term {} must exceed old term {}",
        new_leader_st.current_term,
        old_term
    );

    // Propose 20 post-failover spans directly through the SAME ShardLeaderRouter
    // (must transparently fail over away from the dead leader and commit under 2/3 quorum!)
    for b in 0..4 {
        let batch: Vec<Span> = (0..5)
            .map(|i| make_test_span(&format!("post_failover_b{b}"), b * 5 + i))
            .collect();
        for sp in &batch {
            oracle_spans.insert((sp.trace_id, sp.span_id));
        }
        let receipt = router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(6))
            .expect("post-failover quorum commit must succeed automatically");
        assert_ne!(receipt.leader_id, old_leader_id);
        assert!(receipt.term > old_term);
    }

    // Verify 100% of pre-failover AND post-failover spans (40 total) exist on BOTH surviving replicas!
    let survivor_dbs: Vec<Arc<TrajectDb>> = dbs
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != old_leader_idx)
        .map(|(_, db)| db.clone())
        .collect();

    wait_until(
        Duration::from_secs(5),
        "both surviving replicas apply all 40 pre+post failover spans",
        || {
            survivor_dbs
                .iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 40)
        },
    );

    assert_eq!(oracle_spans.len(), 40);
    for (idx, db) in survivor_dbs.iter().enumerate() {
        let actual = collect_span_ids(db);
        assert_eq!(
            actual, oracle_spans,
            "surviving replica {idx} must have ZERO data loss and ZERO duplicates"
        );
        let q = db.query("SELECT COUNT(*) FROM spans").expect("sql query");
        assert_eq!(q.rows[0][0].as_i64(), Some(40));
    }

    for n in &survivors {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 3: Split-Brain Stale Leader Fencing ──────────────────────────────────────────────────────

#[test]
fn test_03_split_brain_stale_leader_fencing() {
    let dir = make_temp_dir("t3_split_brain_fence");
    let shared_fence_path = dir.join("shared_storage_fencing_guard.json");
    let shared_guard =
        Arc::new(FencingGuard::open(Some(shared_fence_path)).expect("open shared FencingGuard"));

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = open_shard_db(&dir, node.node_id(), 0);
        node.add_shard(0, peers, db.clone(), Some(shared_guard.clone()))
            .expect("add shard 0");
        dbs.push(db);
    }

    let (old_leader_idx, old_leader_st) =
        wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let old_leader_id = old_leader_st.node_id;
    let old_term = old_leader_st.current_term;

    let mut map = HashMap::new();
    map.insert(0, build_replicas(&nodes, 0));
    let router = ShardLeaderRouter::with_replicas(map, None, "localhost");

    // Commit Batch A under Term T_old and capture the old leader's fencing token
    let batch_a: Vec<Span> = (0..5).map(|i| make_test_span("batch_a", i)).collect();
    let receipt_a = router
        .propose_span_batch_quorum(0, batch_a, Duration::from_secs(5))
        .expect("commit batch A");
    let stale_token = FencingToken::new(old_term, old_leader_id, receipt_a.index);
    assert_eq!(receipt_a.term, old_term);

    // ISOLATE / PARTITION the old leader!
    nodes[old_leader_idx].set_partitioned(true);

    // Remaining majority elects a NEW leader in strictly higher term T_new > T_old
    let (_, new_leader_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let new_leader_id = new_leader_st.node_id;
    let new_term = new_leader_st.current_term;
    assert_ne!(new_leader_id, old_leader_id);
    assert!(
        new_term > old_term,
        "new leader term {new_term} must exceed stale term {old_term}"
    );

    // New leader commits Batch B under T_new -> advances shared & per-node FencingGuard to T_new
    let batch_b: Vec<Span> = (0..5).map(|i| make_test_span("batch_b", i)).collect();
    let receipt_b = router
        .propose_span_batch_quorum_fenced(0, batch_b, new_term, Duration::from_secs(5))
        .expect("new leader write with T_new must succeed");
    assert_eq!(receipt_b.term, new_term);
    assert_eq!(receipt_b.leader_id, new_leader_id);

    // 1. Shared storage / S3 manifest FencingGuard HARD-REJECTS stale leader token T_old < T_new!
    let err_shared = shared_guard
        .validate_token(0, &stale_token)
        .expect_err("shared FencingGuard MUST reject stale leader token T_old");
    assert!(
        FencingGuard::is_stale_fencing_error(&err_shared),
        "expected stale fencing error, got: {err_shared}"
    );
    let err_advance = shared_guard
        .validate_and_advance(0, stale_token)
        .expect_err("validate_and_advance MUST reject stale leader token T_old");
    assert!(FencingGuard::is_stale_fencing_error(&err_advance));

    // Meanwhile, shared FencingGuard ACCEPTS the new leader's valid token T_new!
    let valid_new_token = FencingToken::new(new_term, new_leader_id, receipt_b.index);
    shared_guard
        .validate_token(0, &valid_new_token)
        .expect("shared FencingGuard MUST accept new leader token T_new");

    // 2. Live RPC write stamped with zombie leader's stale fencing term T_old is HARD-REJECTED!
    let rogue_spans = vec![make_test_span("zombie_corrupt_write", 999)];
    let err_rpc = router
        .propose_span_batch_quorum_fenced(0, rogue_spans, old_term, Duration::from_secs(4))
        .expect_err("cluster MUST hard-reject zombie write carrying T_old < T_new");
    assert!(
        FencingGuard::is_stale_fencing_error(&err_rpc),
        "expected stale fencing error over RPC, got: {err_rpc}"
    );

    // 3. New leader continues accepting legitimate writes with T_new!
    let batch_c: Vec<Span> = (0..3).map(|i| make_test_span("batch_c", i)).collect();
    let receipt_c = router
        .propose_span_batch_quorum_fenced(0, batch_c, new_term, Duration::from_secs(5))
        .expect("new leader batch C must succeed");
    assert_eq!(receipt_c.leader_id, new_leader_id);

    // 4. Heal partition: stale leader rejoins, steps down to Follower, advances its local
    // FencingGuard to >= T_new, rejects T_old locally, and converges to EXACTLY 13 spans (0 rogue spans!)
    nodes[old_leader_idx].set_partitioned(false);

    wait_until(
        Duration::from_secs(6),
        "healed old leader steps down, advances fencing term, and catches up to 13 spans",
        || {
            let st_ok = nodes[old_leader_idx]
                .shard_status(0)
                .map(|s| s.role == RaftRole::Follower && s.highest_observed_term >= new_term)
                .unwrap_or(false);
            let spans_ok = dbs[old_leader_idx]
                .stats()
                .map(|s| s.total_spans == 13)
                .unwrap_or(false);
            st_ok && spans_ok
        },
    );

    // Healed old leader's OWN per-shard FencingGuard now hard-rejects its old term T_old!
    let old_group = nodes[old_leader_idx].shard_group(0).unwrap();
    let err_local = old_group
        .validate_fencing_term(old_term, Some(old_leader_id))
        .expect_err("healed old leader local FencingGuard must reject T_old");
    assert!(FencingGuard::is_stale_fencing_error(&err_local));

    // Confirm ZERO rogue spans exist anywhere in the cluster!
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(db.stats().unwrap().total_spans, 13, "replica {i} span count");
        let q = db
            .query("SELECT COUNT(*) FROM spans WHERE name = 'zombie_corrupt_write_span_999'")
            .expect("query rogue check");
        assert_eq!(
            q.rows[0][0].as_i64(),
            Some(0),
            "rogue zombie span must NEVER appear on replica {i}"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 4: Lagging Follower Catch-Up & Restart Durability (including InstallSnapshot!) ───────────

#[test]
fn test_04_lagging_follower_catchup_install_snapshot_and_restart_durability() {
    let dir = make_temp_dir("t4_snapshot_restart");

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        cfg.snapshot_threshold = 0; // We trigger explicit snapshot compaction deterministically!
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = open_shard_db(&dir, node.node_id(), 0);
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let lag_idx = (leader_idx + 1) % 3;
    let lag_node_id = nodes[lag_idx].node_id();
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers = peer_map_for(&nodes, lag_node_id);

    let mut map = HashMap::new();
    map.insert(0, build_replicas(&nodes, 0));
    let router = ShardLeaderRouter::with_replicas(map, None, "localhost");

    // Phase 1: Commit 12 spans (3 batches of 4) with all 3 replicas online
    let mut oracle_spans: HashSet<(TraceId, SpanId)> = HashSet::new();
    for b in 0..3 {
        let batch: Vec<Span> = (0..4)
            .map(|i| make_test_span(&format!("phase1_b{b}"), b * 4 + i))
            .collect();
        for sp in &batch {
            oracle_spans.insert((sp.trace_id, sp.span_id));
        }
        router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(5))
            .expect("phase 1 commit");
    }

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas have 12 spans before stopping follower",
        || {
            dbs.iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 12)
        },
    );
    let stopped_applied_idx = nodes[lag_idx].shard_status(0).unwrap().last_applied;
    assert!(stopped_applied_idx >= 3);

    // Phase 2: STOP lagging follower completely (closing node + dropping DB handle!)
    nodes[lag_idx].stop();
    drop(dbs.remove(lag_idx));

    // While follower is offline, commit 20 more spans (5 batches of 4) under 2/3 quorum!
    for b in 0..5 {
        let batch: Vec<Span> = (0..4)
            .map(|i| make_test_span(&format!("while_offline_b{b}"), b * 4 + i))
            .collect();
        for sp in &batch {
            oracle_spans.insert((sp.trace_id, sp.span_id));
        }
        router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(5))
            .expect("offline-follower quorum commit");
    }

    // Force log compaction on the active leader so leader's snapshot_index > stopped_applied_idx!
    // This forces the restarted lagging follower to catch up via `InstallSnapshot`!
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
    let compacted_snap_idx = active_leader
        .force_compact_snapshot(0)
        .expect("compact leader snapshot");
    assert!(
        compacted_snap_idx > stopped_applied_idx,
        "compacted_snap_idx ({compacted_snap_idx}) must exceed stopped follower applied ({stopped_applied_idx})"
    );

    // Commit 8 additional post-snapshot tail spans (2 batches of 4) so follower must execute
    // BOTH `InstallSnapshot` AND subsequent `AppendEntries` tail catch-up!
    for b in 0..2 {
        let batch: Vec<Span> = (0..4)
            .map(|i| make_test_span(&format!("post_snap_b{b}"), b * 4 + i))
            .collect();
        for sp in &batch {
            oracle_spans.insert((sp.trace_id, sp.span_id));
        }
        router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(5))
            .expect("post-snapshot quorum commit");
    }
    assert_eq!(oracle_spans.len(), 40);

    let target_commit_idx = active_leader.shard_status(0).unwrap().commit_index;

    // Phase 3: RESTART the lagging follower from disk on its original Raft address!
    let mut restart_cfg = MultiRaftNodeConfig::new(
        lag_node_id,
        lag_addr.clone(),
        dir.join(format!("node_{lag_node_id}")),
    );
    restart_cfg.heartbeat_ms = 35;
    restart_cfg.election_timeout_ms = 260;
    restart_cfg.snapshot_threshold = 0;

    let restarted_node = {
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
        spawned.expect("restart lagging follower on original address")
    };
    let restarted_db = open_shard_db(&dir, lag_node_id, 0);
    restarted_node
        .add_shard(0, lag_peers.clone(), restarted_db.clone(), None)
        .expect("re-attach shard 0 on restarted follower");

    // Verify follower automatically receives InstallSnapshot + tail AppendEntries and catches up!
    wait_until(
        Duration::from_secs(12),
        "restarted follower installs snapshot and catches up to leader commit_index & 40 spans",
        || {
            let st = match restarted_node.shard_status(0) {
                Ok(s) => s,
                Err(_) => return false,
            };
            let spans = restarted_db.stats().map(|s| s.total_spans).unwrap_or(0);
            st.snapshot_index >= compacted_snap_idx
                && st.last_applied >= target_commit_idx
                && spans == 40
        },
    );

    let caught_up_st = restarted_node.shard_status(0).unwrap();
    assert!(
        caught_up_st.snapshot_index >= compacted_snap_idx,
        "restarted follower MUST have caught up via InstallSnapshot (snap_idx={} vs leader={})",
        caught_up_st.snapshot_index,
        compacted_snap_idx
    );
    assert_eq!(
        collect_span_ids(&restarted_db),
        oracle_spans,
        "restarted follower span set must match oracle 100% identically"
    );

    // Phase 4: Restart durability & idempotency check (stop & reopen restarted follower once more!)
    restarted_node.stop();
    drop(restarted_db);

    let reopened_db = open_shard_db(&dir, lag_node_id, 0);
    let reopened_node = {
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
        spawned.expect("second restart of follower")
    };
    reopened_node
        .add_shard(0, lag_peers, reopened_db.clone(), None)
        .expect("re-attach shard 0 after second restart");

    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        reopened_db.stats().unwrap().total_spans,
        40,
        "reopening from disk must NOT duplicate any spans"
    );
    assert_eq!(collect_span_ids(&reopened_db), oracle_spans);

    reopened_node.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != lag_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 5 [P0]: Restarting Losing Candidate Must NEVER Self-Fence Real Leader ──────────────────

#[test]
fn test_05_regression_restart_losing_candidate_no_self_fencing() {
    let dir = make_temp_dir("t5_no_self_fence");
    let shared_guard = Arc::new(
        FencingGuard::open(Some(dir.join("shared_fencing.json"))).expect("open shared guard"),
    );

    let db1 = open_shard_db(&dir, 1, 0);
    let mut peers1 = HashMap::new();
    peers1.insert(2u64, "127.0.0.1:19102".to_string());
    peers1.insert(3u64, "127.0.0.1:19103".to_string());

    // Node 1 starts an election in Term 1 (persists `current_term=1, voted_for=Some(1)` on disk)
    // and loses election to Node 2, then restarts before hearing Node 2's heartbeat!
    let mut cfg1 = ShardRaftConfig::new(0, 1, "127.0.0.1:19101", peers1.clone(), dir.join("node_1"), db1.clone());
    cfg1.external_fencing_guard = Some(shared_guard.clone());
    let group1 = ShardRaftGroup::open(cfg1).expect("open group1");
    let rv_req = group1
        .trigger_election()
        .expect("trigger election on node 1")
        .expect("3-node candidate returns RequestVoteReq");
    assert_eq!(rv_req.term, 1);
    assert_eq!(rv_req.candidate_id, 1);
    drop(group1);

    // Reopen Node 1 from disk with shared_guard attached!
    let mut cfg1_reopen =
        ShardRaftConfig::new(0, 1, "127.0.0.1:19101", peers1, dir.join("node_1"), db1);
    cfg1_reopen.external_fencing_guard = Some(shared_guard.clone());
    let _group1_reopened = ShardRaftGroup::open(cfg1_reopen).expect("reopen group1");

    // Term floor MUST be preserved at 1, but `leader_id` MUST remain 0 (unknown leader) — NOT 1!
    let obs = shared_guard
        .highest_observed(0)
        .expect("term floor recorded");
    assert_eq!(obs.term, 1);
    assert_eq!(
        obs.leader_id, 0,
        "restarting losing candidate MUST NOT poison FencingGuard leader_id with voted_for=1"
    );

    // Legitimate Term-1 leader (Node 2) MUST be accepted and able to advance the guard!
    shared_guard
        .validate_write(0, 1, Some(2))
        .expect("legitimate Term-1 leader Node 2 must NOT be fenced by Node 1 restart");
    let tok = shared_guard
        .validate_and_advance(0, FencingToken::new(1, 2, 7))
        .expect("Node 2 must advance FencingGuard in Term 1");
    assert_eq!(tok, FencingToken::new(1, 2, 7));

    // Once Node 2 holds Term 1, conflicting leader Node 1 in Term 1 and stale Term 0 are rejected!
    assert!(FencingGuard::is_stale_fencing_error(
        &shared_guard.validate_write(0, 1, Some(1)).unwrap_err()
    ));
    assert!(FencingGuard::is_stale_fencing_error(
        &shared_guard.validate_write(0, 0, Some(2)).unwrap_err()
    ));

    let _ = fs::remove_dir_all(&dir);
}

// ── Test 6 [P0]: Snapshot Partial-Trace Delete Reconciliation & Stale-Term Guard ───────────────

#[test]
fn test_06_regression_snapshot_partial_trace_delete_and_stale_term_atomic() {
    let dir = make_temp_dir("t6_snap_partial_del");

    // Part A: Live 3-node cluster verifying partial-trace `DeleteByFilter` NEVER resurrects on InstallSnapshot!
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = open_shard_db(&dir, node.node_id(), 0);
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let lag_idx = (leader_idx + 1) % 3;
    let lag_node_id = nodes[lag_idx].node_id();
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers = peer_map_for(&nodes, lag_node_id);

    let mut map = HashMap::new();
    map.insert(0, build_replicas(&nodes, 0));
    let router = ShardLeaderRouter::with_replicas(map, None, "localhost");

    // Insert TWO spans sharing the SAME `trace_id` (`shared_tid`), belonging to different users!
    let shared_tid = TraceId::new_random();
    let mut span_alice = make_test_span("shared_trace_alice", 1);
    span_alice.trace_id = shared_tid;
    span_alice.user_id = "user_alice_delete_me".into();

    let mut span_bob = make_test_span("shared_trace_bob", 2);
    span_bob.trace_id = shared_tid;
    span_bob.user_id = "user_bob_keep_me".into();

    let alice_key = (span_alice.trace_id, span_alice.span_id);
    let bob_key = (span_bob.trace_id, span_bob.span_id);

    router
        .propose_span_batch_quorum(0, vec![span_alice, span_bob], Duration::from_secs(5))
        .expect("commit shared trace with 2 spans");

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas apply both spans in shared trace",
        || {
            dbs.iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 2)
        },
    );

    // Stop lagging follower while it holds BOTH `span_alice` and `span_bob` under `shared_tid`!
    nodes[lag_idx].stop();
    drop(dbs.remove(lag_idx));

    // Delete ONLY `user_alice_delete_me` via replicated DeleteByFilter -> `shared_tid` STILL exists
    // with `span_bob`, while `span_alice` is deleted (partial-trace deletion)!
    router
        .propose_delete_by_filter_quorum(
            0,
            None,
            Some("user_alice_delete_me".into()),
            None,
            Duration::from_secs(5),
        )
        .expect("replicated partial-trace user delete");

    // Compact snapshot on active leader so restarted follower MUST catch up via `InstallSnapshot`!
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
        .expect("compact snapshot after partial-trace delete");
    assert!(snap_idx >= 2);

    // Restart lagging follower from disk on its original address
    let mut restart_cfg = MultiRaftNodeConfig::new(
        lag_node_id,
        lag_addr,
        dir.join(format!("node_{lag_node_id}")),
    );
    restart_cfg.heartbeat_ms = 35;
    restart_cfg.election_timeout_ms = 260;
    restart_cfg.snapshot_threshold = 0;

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
    let restarted_db = open_shard_db(&dir, lag_node_id, 0);
    restarted
        .add_shard(0, lag_peers, restarted_db.clone(), None)
        .expect("re-attach shard 0");

    wait_until(
        Duration::from_secs(12),
        "restarted follower installs snapshot and reconciles partial-trace deletion to 1 span",
        || {
            let st_ok = restarted
                .shard_status(0)
                .map(|s| s.snapshot_index >= snap_idx)
                .unwrap_or(false);
            let ids = collect_span_ids(&restarted_db);
            st_ok && ids.len() == 1 && ids.contains(&bob_key) && !ids.contains(&alice_key)
        },
    );

    let final_ids = collect_span_ids(&restarted_db);
    assert!(
        !final_ids.contains(&alice_key),
        "partial-trace deleted span_alice MUST NOT resurrect on snapshot install!"
    );
    assert!(
        final_ids.contains(&bob_key),
        "surviving span_bob in the same trace MUST be preserved!"
    );

    // Part B: Stale-term `InstallSnapshot` MUST be rejected BEFORE mutating `self.db`!
    let stale_group = restarted.shard_group(0).unwrap();
    let cur_term = stale_group.fencing_term();
    // The payload carries the current format marker, so only its stale term can refuse it.
    let stale_payload = br#"{"applied_index":999,"fencing_leader_id":9,"fencing_term":0,"format":"trajectdb_multi_raft_snap_v1","shard_id":0,"snapshot_format_version":3,"spans":[]}"#;
    let stale_req = InstallSnapshotReq {
        term: cur_term.saturating_sub(1),
        leader_id: 99,
        last_included_index: 999,
        last_included_term: cur_term.saturating_sub(1),
        data: stale_payload.to_vec(),
    };
    let stale_resp = stale_group
        .handle_install_snapshot(&stale_req)
        .expect("handle stale InstallSnapshot");
    assert!(
        !stale_resp.success,
        "stale-term InstallSnapshot MUST return success=false"
    );
    assert!(stale_resp.term >= cur_term);
    assert_eq!(
        collect_span_ids(&restarted_db),
        final_ids,
        "stale-term InstallSnapshot MUST NOT overwrite or purge self.db!"
    );

    restarted.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != lag_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 7 [P1]: Separate Consensus/Propose Worker Pools & Validated leader_hint ──────────────

#[test]
fn test_07_regression_propose_pool_isolation_and_untrusted_leader_hint() {
    let dir = make_temp_dir("t7_pool_and_hint");

    // Part A: Spawn a 3-node cluster with minimal `workers = 2` (2 consensus + 2 propose workers)
    // and blast 8 concurrent proposals (4x worker count) simultaneously — verifying ZERO deadlock!
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        cfg.workers = 2;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = open_shard_db(&dir, node.node_id(), 0);
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));

    let mut map = HashMap::new();
    map.insert(0, build_replicas(&nodes, 0));
    let router = Arc::new(ShardLeaderRouter::with_replicas(map, None, "localhost"));

    let mut handles = Vec::new();
    for w in 0..8usize {
        let r = router.clone();
        handles.push(thread::spawn(move || {
            let batch = vec![
                make_test_span(&format!("concurrent_w{w}"), 0),
                make_test_span(&format!("concurrent_w{w}"), 1),
            ];
            r.propose_span_batch_quorum(0, batch, Duration::from_secs(8))
                .expect("concurrent proposal must commit without starving consensus pool")
        }));
    }
    for h in handles {
        let receipt = h.join().expect("worker join");
        assert_eq!(receipt.applied_spans, 2);
    }

    wait_until(
        Duration::from_secs(5),
        "all 3 replicas apply all 16 spans from 8 concurrent proposals",
        || {
            dbs.iter()
                .all(|db| db.stats().map(|s| s.total_spans).unwrap_or(0) == 16)
        },
    );

    // Part B: Untrusted `NotLeader.leader_hint` destination-host validation defense!
    // Spin up a rogue TCP listener that counts any dialed connections — router MUST NEVER dial it!
    let rogue_listener = TcpListener::bind("127.0.0.1:0").expect("bind rogue listener");
    let rogue_addr = rogue_listener.local_addr().unwrap().to_string();
    rogue_listener.set_nonblocking(true).unwrap();
    let rogue_hits = Arc::new(AtomicUsize::new(0));
    let rogue_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rogue_hits_bg = rogue_hits.clone();
    let rogue_stop_bg = rogue_stop.clone();
    let rogue_join = thread::spawn(move || {
        while !rogue_stop_bg.load(Ordering::Acquire) {
            match rogue_listener.accept() {
                Ok(_) => {
                    rogue_hits_bg.fetch_add(1, Ordering::SeqCst);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // 1. Unit check on ShardLeaderTracker: untrusted hint is rejected and never cached!
    let tracker = ShardLeaderTracker::new();
    tracker.register_shard(0, build_replicas(&nodes, 0));
    assert!(!tracker.is_registered_replica(0, &rogue_addr));
    tracker.apply_not_leader_hint(
        0,
        &NotLeader {
            shard_id: 0,
            leader_id: Some(999),
            leader_hint: Some(rogue_addr.clone()),
            current_term: 999,
        },
    );
    assert!(
        tracker.cached_leader_addr(0).is_none(),
        "ShardLeaderTracker MUST NOT cache an unregistered leader_hint!"
    );

    // 2. Live TCP check: a compromised registered replica returns HTTP 503 with `leader_hint`
    // pointing at `rogue_addr`; ShardLeaderRouter MUST ignore `rogue_addr` and fall back to the
    // real cluster replicas without making a SINGLE connection to `rogue_listener`!
    let fake_replica = TcpListener::bind("127.0.0.1:0").expect("bind fake replica");
    let fake_addr = fake_replica.local_addr().unwrap().to_string();
    let rogue_addr_for_fake = rogue_addr.clone();
    let fake_join = thread::spawn(move || {
        let _ = fake_replica.set_nonblocking(false);
        if let Ok((mut s, _)) = fake_replica.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = format!(
                r#"{{"committed":false,"current_term":50,"error":"not leader","leader_hint":"{rogue_addr_for_fake}","leader_id":999,"not_leader":true,"shard_id":0}}"#
            );
            let resp = format!(
                "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });

    let mut poisoned_replicas = vec![ShardReplicaEndpoint::new(
        99,
        0,
        format!("http://{fake_addr}"),
        fake_addr,
    )];
    poisoned_replicas.extend(build_replicas(&nodes, 0));
    let mut rmap = HashMap::new();
    rmap.insert(0, poisoned_replicas);
    let ssrf_router = ShardLeaderRouter::with_replicas(rmap, None, "localhost");

    let receipt = ssrf_router
        .propose_span_batch_quorum(0, vec![make_test_span("ssrf_safe", 0)], Duration::from_secs(6))
        .expect("router must ignore untrusted hint and commit via real leader");
    assert_eq!(receipt.applied_spans, 1);

    let _ = fake_join.join();
    rogue_stop.store(true, Ordering::Release);
    let _ = rogue_join.join();
    assert_eq!(
        rogue_hits.load(Ordering::SeqCst),
        0,
        "ShardLeaderRouter MUST NEVER dial an unregistered leader_hint (0 rogue connections)!"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}
