use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{
    parse_shard_spec, spawn_coordinator_with_config, CoordinatorConfig,
};
use trajectdb::cluster::multi_raft::{
    encode_append_entries_req_json, MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter,
    ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::{
    RaftNode, RaftRole, RequestVoteResp, MAX_APPEND_ENTRIES_BATCH_COUNT,
    MAX_APPEND_ENTRIES_ENCODED_BYTES,
};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;

fn tmp_dir(prefix: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let p = std::env::temp_dir().join(format!(
        "trajectdb_tra200_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn test_unit_build_append_entries_respects_encoded_byte_and_count_caps() {
    let dir = tmp_dir("unit_cap");
    let mut leader = RaftNode::new(1, vec![2, 3], Some(dir.join("raft_1"))).unwrap();
    let _ = leader.start_election().unwrap();
    leader
        .handle_vote_response(
            2,
            &RequestVoteResp {
                term: leader.current_term,
                vote_granted: true,
            },
        )
        .unwrap();
    assert_eq!(leader.role, RaftRole::Leader);

    // Append 100 entries of 1 MiB each (~133+ MiB base64 if sent all at once).
    let payload = vec![b'x'; 1024 * 1024];
    for _ in 0..100 {
        leader.propose(payload.clone()).unwrap();
    }
    // Follower 2 is behind at next_index = 1.
    leader.next_index.insert(2, 1);

    let req = leader
        .build_append_entries(2)
        .expect("leader must build AppendEntries for lagging follower");
    assert!(
        !req.entries.is_empty(),
        "build_append_entries must always include at least the first missing entry"
    );
    assert!(
        req.entries.len() < 100,
        "build_append_entries must not dump all 100 MiB into one RPC (got {})",
        req.entries.len()
    );
    assert!(req.entries.len() <= MAX_APPEND_ENTRIES_BATCH_COUNT);

    let encoded_len = encode_append_entries_req_json(&req)
        .to_canonical_string()
        .len();
    assert!(
        encoded_len <= MAX_APPEND_ENTRIES_ENCODED_BYTES,
        "encoded AppendEntries JSON length ({encoded_len}) must be <= MAX_APPEND_ENTRIES_ENCODED_BYTES ({MAX_APPEND_ENTRIES_ENCODED_BYTES})"
    );
    const {
        assert!(MAX_APPEND_ENTRIES_ENCODED_BYTES < 96 * 1024 * 1024);
    }

    // Positive control (Check 5b): InstallSnapshot is still chosen when next_index <= snapshot_index.
    leader.commit_index = 50;
    leader.compact_log(50, b"snap-bytes".to_vec()).unwrap();
    leader.next_index.insert(2, 50);
    assert!(
        leader.build_append_entries(2).is_none(),
        "build_append_entries must return None when next_index <= snapshot_index"
    );
    assert!(
        leader.build_install_snapshot(2).is_some(),
        "build_install_snapshot must be chosen when next_index <= snapshot_index"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn spawn_three_node_default_group(
    dir: &std::path::Path,
) -> (
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
    usize,
    usize,
) {
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    for i in 0..3 {
        let nid = (i + 1) as u64;
        // Keep default snapshot_threshold (4,096 entries / 128 MiB).
        let cfg = MultiRaftNodeConfig::new(nid, "127.0.0.1:0", dir.join(format!("mr_{nid}")));
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    for (i, node) in nodes.iter().enumerate() {
        let nid = (i + 1) as u64;
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).unwrap());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).unwrap();
    }

    let leader_idx = {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut found = None;
        while Instant::now() < deadline {
            for (i, n) in nodes.iter().enumerate() {
                if let Ok(st) = n.shard_status(0)
                    && st.role == RaftRole::Leader
                    && st.commit_index >= 1
                {
                    found = Some(i);
                    break;
                }
            }
            if found.is_some() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        found.expect("3-node leader election")
    };
    let lag_idx = (leader_idx + 1) % 3;

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");
    (nodes, dbs, router, leader_idx, lag_idx)
}

#[test]
fn test_80mib_follower_catchup_via_bounded_append_entries_and_oversized_rejection() {
    let dir = tmp_dir("80mib_catchup");
    let (nodes, dbs, router, leader_idx, lag_idx) = spawn_three_node_default_group(&dir);

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE event_log (id UInt64, body String) ENGINE = MergeTree() ORDER BY id"
                .to_string(),
            None,
            Duration::from_secs(10),
        )
        .expect("CREATE TABLE event_log");

    let wait_ddl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_ddl {
        if dbs
            .iter()
            .all(|db| db.query("SELECT COUNT(*) FROM event_log").is_ok())
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Partition follower F.
    nodes[lag_idx].set_partitioned(true);

    // Commit 330 custom-row batches of ~256 KiB each (~84.5 MiB command bytes, > 112 MiB base64,
    // well below 4,096 entries and 128 MiB compaction threshold).
    let chunk_body = "a".repeat(256 * 1024);
    let total_batches: u64 = 330;
    for i in 1..=total_batches {
        let rows_json = format!(r#"[{{"id":{i},"body":"{chunk_body}"}}]"#);
        router
            .propose_custom_rows_quorum(
                0,
                "event_log".to_string(),
                rows_json,
                None,
                Duration::from_secs(10),
            )
            .unwrap_or_else(|e| panic!("batch {i} commit failed: {e}"));
    }

    let cur_leader_idx = (0..3)
        .filter(|&i| i != lag_idx)
        .find(|&i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader)
        })
        .unwrap_or(leader_idx);
    let leader_st_before = nodes[cur_leader_idx].shard_status(0).unwrap();
    assert_eq!(
        leader_st_before.snapshot_index, 0,
        "leader must not have compacted a snapshot before reconnect"
    );
    let target_commit = leader_st_before.commit_index;

    // Reconnect F and send NO MORE WRITES; F must catch up via bounded AppendEntries within 30s!
    nodes[lag_idx].set_partitioned(false);
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(st) = nodes[lag_idx].shard_status(0)
            && st.last_applied >= target_commit
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let lag_st = nodes[lag_idx].shard_status(0).unwrap();
    let leader_st_after = nodes[cur_leader_idx].shard_status(0).unwrap();
    assert_eq!(
        lag_st.last_applied, leader_st_after.commit_index,
        "follower last_applied must catch up to leader commit_index while idle"
    );
    assert_eq!(
        leader_st_after.snapshot_index, 0,
        "leader snapshot_index must remain 0, proving catch-up went via AppendEntries"
    );

    let leader_cnt = dbs[cur_leader_idx]
        .query("SELECT COUNT(*) FROM event_log")
        .unwrap()
        .rows[0][0]
        .as_i64();
    let lag_cnt = dbs[lag_idx]
        .query("SELECT COUNT(*) FROM event_log")
        .unwrap()
        .rows[0][0]
        .as_i64();
    assert_eq!(leader_cnt, Some(total_batches as i64));
    assert_eq!(lag_cnt, Some(total_batches as i64));

    // Check 3: every append_entries request body sent by any node stayed at or below the cap.
    let max_sent = nodes
        .iter()
        .map(|n| n.max_append_entries_body_bytes())
        .max()
        .unwrap_or(0);
    assert!(max_sent > 0, "expected AppendEntries RPCs to be sent");
    assert!(
        max_sent <= MAX_APPEND_ENTRIES_ENCODED_BYTES,
        "max AppendEntries body ({max_sent}) exceeded cap ({MAX_APPEND_ENTRIES_ENCODED_BYTES})"
    );

    // Check 4: single command whose encoded size alone exceeds the cap is rejected cleanly with
    // PayloadTooLarge, and the group keeps committing later writes on all 3 replicas.
    let oversized_body = "z".repeat(7 * 1024 * 1024);
    let oversized_rows = format!(r#"[{{"id":999999,"body":"{oversized_body}"}}]"#);
    let oversized_err = router
        .propose_custom_rows_quorum(
            0,
            "event_log".to_string(),
            oversized_rows,
            None,
            Duration::from_secs(10),
        )
        .expect_err("oversized single command must be rejected before entering Raft log");
    assert!(
        matches!(oversized_err, DbError::PayloadTooLarge(_)),
        "expected DbError::PayloadTooLarge, got {oversized_err:?}"
    );

    // Subsequent normal write must commit & apply on all 3 replicas!
    router
        .propose_custom_rows_quorum(
            0,
            "event_log".to_string(),
            r#"[{"id":1000000,"body":"after-oversized"}]"#.to_string(),
            None,
            Duration::from_secs(10),
        )
        .expect("normal write after oversized rejection must commit");

    let post_commit = nodes[cur_leader_idx].shard_status(0).unwrap().commit_index;
    let wait_post = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_post {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= post_commit))
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    for (i, db) in dbs.iter().enumerate() {
        let cnt = db.query("SELECT COUNT(*) FROM event_log").unwrap().rows[0][0].as_i64();
        assert_eq!(
            cnt,
            Some((total_batches + 1) as i64),
            "replica {i} must apply write after oversized rejection"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_positive_control_4mib_suffix_converges() {
    let dir = tmp_dir("4mib_control");
    let (nodes, dbs, router, leader_idx, lag_idx) = spawn_three_node_default_group(&dir);

    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE event_log (id UInt64, body String) ENGINE = MergeTree() ORDER BY id"
                .to_string(),
            None,
            Duration::from_secs(10),
        )
        .unwrap();
    let wait_ddl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < wait_ddl {
        if dbs
            .iter()
            .all(|db| db.query("SELECT COUNT(*) FROM event_log").is_ok())
        {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }

    nodes[lag_idx].set_partitioned(true);
    let chunk_body = "b".repeat(256 * 1024);
    for i in 1..=16u64 {
        let rows_json = format!(r#"[{{"id":{i},"body":"{chunk_body}"}}]"#);
        router
            .propose_custom_rows_quorum(
                0,
                "event_log".to_string(),
                rows_json,
                None,
                Duration::from_secs(10),
            )
            .unwrap();
    }

    let cur_leader_idx = (0..3)
        .filter(|&i| i != lag_idx)
        .find(|&i| {
            nodes[i]
                .shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader)
        })
        .unwrap_or(leader_idx);
    let target_commit = nodes[cur_leader_idx].shard_status(0).unwrap().commit_index;

    nodes[lag_idx].set_partitioned(false);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if nodes[lag_idx]
            .shard_status(0)
            .is_ok_and(|st| st.last_applied >= target_commit)
        {
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        nodes[lag_idx].shard_status(0).unwrap().last_applied,
        target_commit
    );
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT COUNT(*) FROM event_log")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(16)
    );

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

fn post_json(addr: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect coordinator");
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(60))).unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).expect("write head");
    s.write_all(body).expect("write body");
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

#[test]
fn test_coordinator_http_proposal_oversized_write_returns_413() {
    let dir = tmp_dir("coord_413");
    let (nodes, _dbs, router, _leader_idx, _lag_idx) = spawn_three_node_default_group(&dir);

    let ring = parse_shard_spec(&format!("0=http://{}", nodes[0].addr())).unwrap();
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::new(router)),
    )
    .expect("spawn coordinator");

    // A keyed non-score write whose body is base64-encoded inside ApplyLocalHttpWrite
    // (about 9.3 MiB), over the AppendEntries cap, so the leader rejects it with PayloadTooLarge.
    let padding = "p".repeat(7 * 1024 * 1024);
    let body = format!(
        r#"{{"trace_id":"0123456789abcdef0123456789abcdef","padding":"{padding}"}}"#
    );
    let (status, resp) = post_json(&coord.addr, "/api/v1/rl/signals", body.as_bytes());
    assert_eq!(
        status,
        413,
        "oversized coordinator write through Multi-Raft must return 413, got {status}: {}",
        resp.chars().take(512).collect::<String>()
    );

    coord.stop();
    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}
