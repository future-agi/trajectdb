//! TRA-62 Regression Test: Multi-Raft follower MUST NOT silently drop committed entries on
//! local-state apply errors (missing custom table, locked KMS KeyRing) while leader acks success.
//!
//! Uses only APIs present on the pre-fix baseline so it compiles and proves failure there
//! and passes after the TRA-62 fix.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::APPLY_LEVEL_MAX;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, MultiRaftTransport, ShardGroupStatus,
    ShardLeaderRouter, ShardLeaderTracker, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra62_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn peer_map_for(nodes: &[Arc<MultiRaftClusterNode>], self_id: u64) -> HashMap<u64, String> {
    nodes
        .iter()
        .filter(|n| n.node_id() != self_id)
        .map(|n| (n.node_id(), n.addr().to_string()))
        .collect()
}

fn wait_for_shard_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(shard_id)
                && st.role == RaftRole::Leader
            {
                let replace = best
                    .as_ref()
                    .map(|(_, b)| st.current_term > b.current_term)
                    .unwrap_or(true);
                if replace {
                    best = Some((i, st));
                }
            }
        }
        if let Some(found) = best {
            return found;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for shard {shard_id} leader election"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn query_count(db: &TrajectDb, table: &str) -> u64 {
    let res = db
        .query(&format!("SELECT count() FROM {table}"))
        .expect("count query");
    let row = res.rows.first().expect("count row");
    match row.first().expect("count col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected count value: {other:?}"),
    }
}

fn make_rows_json(n: usize) -> String {
    let mut s = String::with_capacity(n * 16);
    s.push('[');
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"id\":{}}}", i + 1));
    }
    s.push(']');
    s
}

#[test]
fn test_tra62_missing_table_on_follower_halts_apply_and_recovers_on_repair() {
    let dir = make_temp_dir("missing_table");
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
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Positive control: table created via Raft replicates to all 3 nodes.
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_ok (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose ddl")
        .expect("leader ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit t_ok ddl");

    let (ok_ins_idx, ok_ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_ok".to_string(), make_rows_json(10), None),
            None,
        )
        .expect("propose ok insert")
        .expect("leader ok insert");
    leader_group
        .wait_for_commit(ok_ins_idx, ok_ins_term, 10, Duration::from_secs(5))
        .expect("commit ok insert");

    let ctrl_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|node| node.shard_status(0).unwrap().last_applied < ok_ins_idx)
    {
        assert!(
            Instant::now() < ctrl_deadline,
            "not all nodes applied positive control"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_count(db, "t_ok"), 10, "positive control node {i}");
    }

    // TRA-62 repro: create custom table `t` locally (not via Raft) on leader and f1 ONLY.
    let create_sql = "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id";
    dbs[leader_idx].query(create_sql).expect("create t on leader");
    dbs[f1_idx].query(create_sql).expect("create t on f1");

    // Propose InsertCustomRows with 1000 rows through the leader and wait for commit Ok.
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t".to_string(), make_rows_json(1000), None),
            None,
        )
        .expect("propose 1000 rows")
        .expect("leader 1000 rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 1000, Duration::from_secs(5))
        .expect("leader commit 1000 rows");

    // Wait for f1 to apply the 1000 rows.
    let f1_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins_idx {
        assert!(Instant::now() < f1_deadline, "f1 did not apply ins_idx");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[leader_idx], "t"), 1000);
    assert_eq!(query_count(&dbs[f1_idx], "t"), 1000);

    // Assert that f2 NEVER reports last_applied >= ins_idx without holding the rows,
    // and that f2 marks the DB apply-halted so `/readyz` fails closed with HTTP 503!
    let observe_until = Instant::now() + Duration::from_millis(750);
    let mut saw_halted_flag = false;
    while Instant::now() < observe_until {
        let f2_st = nodes[f2_idx].shard_status(0).expect("f2 status");
        assert!(
            f2_st.last_applied < ins_idx,
            "TRA-62 violation: follower f2 silently advanced last_applied={} >= ins_idx={} while table `t` is missing!",
            f2_st.last_applied,
            ins_idx
        );
        if dbs[f2_idx].is_multi_raft_apply_halted() {
            saw_halted_flag = true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        saw_halted_flag && dbs[f2_idx].is_multi_raft_apply_halted(),
        "TRA-62 violation: halted follower f2 must set multi_raft_apply_halted so /readyz returns 503"
    );
    let readyz_halted = trajectdb::server::routes::handle_request(
        &dbs[f2_idx],
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        readyz_halted.status, 503,
        "TRA-62 violation: /readyz must return 503 while follower apply is halted, got {}",
        readyz_halted.status
    );

    // Repair f2 by creating table `t` locally so the halted applier catches up cleanly.
    dbs[f2_idx].query(create_sql).expect("repair create t on f2");
    let repair_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx {
        assert!(
            Instant::now() < repair_deadline,
            "repaired f2 did not apply ins_idx={ins_idx} (last_applied={})",
            nodes[f2_idx].shard_status(0).unwrap().last_applied
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !dbs[f2_idx].is_multi_raft_apply_halted(),
        "f2 must clear multi_raft_apply_halted after apply recovers"
    );
    let readyz_recovered = trajectdb::server::routes::handle_request(
        &dbs[f2_idx],
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(
        readyz_recovered.status, 200,
        "/readyz must return 200 after follower apply recovers, got {}",
        readyz_recovered.status
    );

    // All three nodes must hold all 1000 rows locally.
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count(db, "t"),
            1000,
            "node {i} must hold 1000 rows after repair"
        );
    }

    // Transfer leadership directly to f2 (stop() may pick f1), then stop the old leader.
    let previous = nodes[leader_idx].shard_status(0).unwrap();
    assert_eq!(previous.role, RaftRole::Leader);
    let f2_group = nodes[f2_idx].shard_group(0).expect("f2 group");
    leader_group.step_down_for_transfer();
    let (accepted, _, _) = f2_group
        .handle_timeout_now(previous.current_term, previous.node_id)
        .expect("transfer to repaired follower");
    assert!(accepted, "f2 did not accept the leadership transfer");
    let elect_deadline = Instant::now() + Duration::from_secs(8);
    while nodes[f2_idx].shard_status(0).unwrap().role != RaftRole::Leader {
        assert!(Instant::now() < elect_deadline, "f2 did not become leader");
        std::thread::sleep(Duration::from_millis(25));
    }
    nodes[leader_idx].stop();
    let repaired = nodes[f2_idx].shard_status(0).unwrap();
    assert_eq!(repaired.role, RaftRole::Leader);
    assert!(repaired.current_term > previous.current_term);
    assert_eq!(
        query_count(&dbs[f2_idx], "t"),
        1000,
        "f2 must still hold 1000 rows after becoming leader"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_tra62_tde_locked_keyring_on_follower_halts_apply_and_recovers_on_unlock() {
    let dir = make_temp_dir("tde_locked");
    let master_key = derive_key_from_secret("tra62-tde-master-secret");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut key_rings = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let kr = KeyRing::new(1, master_key);
        let mut cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(cfg).expect("open tde db"));
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
        key_rings.push(kr);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f2_idx = followers[1];

    // Create TDE custom table on all 3 nodes via Raft DDL.
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_tde (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose tde ddl")
        .expect("leader tde ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit tde ddl");

    let ddl_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ddl_idx {
        assert!(Instant::now() < ddl_deadline, "f2 did not apply tde ddl");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Insert 1 seed row so `t_tde` has TDE-encrypted data on all 3 nodes before locking f2.
    let (seed_idx, seed_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_tde".to_string(), make_rows_json(1), None),
            None,
        )
        .expect("propose seed tde row")
        .expect("leader seed tde row");
    leader_group
        .wait_for_commit(seed_idx, seed_term, 1, Duration::from_secs(5))
        .expect("commit seed tde row");
    let seed_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < seed_idx {
        assert!(Instant::now() < seed_deadline, "f2 did not apply seed row");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Lock f2's KMS KeyRing so TDE inserts fail locally on f2.
    key_rings[f2_idx].lock_and_zeroize().expect("lock f2 keyring");

    // Propose 100 rows on leader -> succeeds on leader + f1.
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_tde".to_string(), make_rows_json(100), None),
            None,
        )
        .expect("propose 100 tde rows")
        .expect("leader 100 tde rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 100, Duration::from_secs(5))
        .expect("leader commit 100 tde rows");

    // f2 MUST NOT advance last_applied past ins_idx while its KeyRing is locked,
    // and `/readyz` MUST report 503 while halted!
    let observe_until = Instant::now() + Duration::from_millis(750);
    while Instant::now() < observe_until {
        let f2_st = nodes[f2_idx].shard_status(0).expect("f2 status");
        assert!(
            f2_st.last_applied < ins_idx,
            "TRA-62 TDE violation: locked follower f2 silently advanced last_applied={} >= ins_idx={}!",
            f2_st.last_applied,
            ins_idx
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        dbs[f2_idx].is_multi_raft_apply_halted(),
        "TRA-62 TDE violation: locked follower f2 must set multi_raft_apply_halted"
    );

    // Unlock f2's KeyRing and verify it applies the 100 rows cleanly.
    key_rings[f2_idx]
        .restore_master_key(1, master_key)
        .expect("unlock f2 keyring");
    let unlock_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx {
        assert!(
            Instant::now() < unlock_deadline,
            "unlocked f2 did not apply ins_idx={ins_idx}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        !dbs[f2_idx].is_multi_raft_apply_halted(),
        "f2 must clear multi_raft_apply_halted after KeyRing unlock recovery"
    );
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_count(db, "t_tde"), 101, "tde node {i}");
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Missing-table follower automatically recovers via leader-initiated snapshot repair (without
/// manual local `CREATE TABLE`), holds all acked rows, clears `/readyz` to 200, and retains all
/// rows after taking leadership.
#[test]
fn test_multiraft_halted_follower_auto_snapshot_repair_and_leader_takeover() {
    let dir = make_temp_dir("auto_snap_repair");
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
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Create custom table `t_auto` locally on leader + f1 ONLY (simulating schema divergence on f2).
    let create_sql = "CREATE TABLE t_auto (id Int64) ENGINE = MergeTree ORDER BY id";
    dbs[leader_idx].query(create_sql).expect("create on leader");
    dbs[f1_idx].query(create_sql).expect("create on f1");

    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_auto".to_string(), make_rows_json(1000), None),
            None,
        )
        .expect("propose 1000 rows")
        .expect("leader 1000 rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 1000, Duration::from_secs(5))
        .expect("commit 1000 rows");

    // First verify f2 halts instead of silently skipping the entry.
    let halt_deadline = Instant::now() + Duration::from_secs(3);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(Instant::now() < halt_deadline, "f2 did not halt on missing table");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx);

    // Without any manual `CREATE TABLE` on f2, the healthy leader automatically compacts and
    // streams a repair snapshot to f2 after the 3 s grace period.
    let repair_deadline = Instant::now() + Duration::from_secs(15);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < ins_idx
        || dbs[f2_idx].is_multi_raft_apply_halted()
    {
        assert!(
            Instant::now() < repair_deadline,
            "halted follower f2 did not automatically recover via snapshot repair (status={:?}, halted={})",
            nodes[f2_idx].shard_status(0),
            dbs[f2_idx].is_multi_raft_apply_halted()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let readyz_recovered = trajectdb::server::routes::handle_request(
        &dbs[f2_idx],
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: "/readyz".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(readyz_recovered.status, 200);
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count(db, "t_auto"),
            1000,
            "node {i} must hold 1000 rows after automatic snapshot repair"
        );
    }

    // Transfer leadership to the auto-repaired follower f2 and stop the old leader.
    let previous = nodes[leader_idx].shard_status(0).unwrap();
    let f2_group = nodes[f2_idx].shard_group(0).expect("f2 group");
    leader_group.step_down_for_transfer();
    let (accepted, _, _) = f2_group
        .handle_timeout_now(previous.current_term, previous.node_id)
        .expect("transfer to auto-repaired follower");
    assert!(accepted);
    let elect_deadline = Instant::now() + Duration::from_secs(8);
    while nodes[f2_idx].shard_status(0).unwrap().role != RaftRole::Leader {
        assert!(Instant::now() < elect_deadline, "f2 did not become leader");
        std::thread::sleep(Duration::from_millis(25));
    }
    nodes[leader_idx].stop();
    assert_eq!(
        query_count(&dbs[f2_idx], "t_auto"),
        1000,
        "f2 must retain all 1000 rows as new leader"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Typed `InsertCustomRows` targeting a missing table must fail cleanly with `NotFound` at leader
/// pre-check BEFORE appending to the Raft log, so zero entries are appended and no follower halts.
#[test]
fn test_multiraft_typed_insert_custom_rows_missing_table_rejected_before_log() {
    let dir = make_temp_dir("missing_table_precheck");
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
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Wait for initial leader no-op to commit & apply everywhere.
    let init_st = leader_group.status().unwrap();
    let init_idx = init_st.snapshot_index + init_st.log_len as u64;
    let init_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < init_idx)
    {
        assert!(Instant::now() < init_deadline, "initial no-op did not apply");
        std::thread::sleep(Duration::from_millis(20));
    }

    let before_st = leader_group.status().unwrap();
    let before_log_idx = before_st.snapshot_index + before_st.log_len as u64;
    let res = leader_group.propose_cmd_local(
        MultiRaftCmd::insert_custom_rows(
            0,
            "never_created_table".to_string(),
            make_rows_json(5),
            None,
        ),
        None,
    );
    assert!(
        matches!(res, Err(trajectdb::error::DbError::NotFound(_))),
        "missing table InsertCustomRows must return NotFound before proposal, got: {res:?}"
    );
    let after_st = leader_group.status().unwrap();
    assert_eq!(
        after_st.snapshot_index + after_st.log_len as u64,
        before_log_idx,
        "missing-table InsertCustomRows must append zero Raft entries"
    );

    // Wait briefly and confirm no follower halted.
    std::thread::sleep(Duration::from_millis(250));
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "node {i} must remain healthy after pre-checked missing-table rejection"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Losing the leader while both remaining followers are halted must NOT leave the shard
/// permanently leaderless: after the priority fallback window, a remaining voter elects leader
/// and once its local blocker is cleared the shard resumes full operation.
#[test]
fn test_multiraft_leader_loss_while_followers_halted_elects_fallback_leader() {
    let dir = make_temp_dir("leader_loss_halted_followers");
    let master_key = derive_key_from_secret("mr-leader-loss-halted-secret");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 220;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut key_rings = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let kr = KeyRing::new(1, master_key);
        let mut cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        cfg.key_ring = Some(kr.clone());
        let db = Arc::new(TrajectDb::open(cfg).expect("open tde db"));
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
        key_rings.push(kr);
    }

    let (leader_idx, prev_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();

    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_loss (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
                None,
            ),
            None,
        )
        .expect("propose ddl")
        .expect("leader ddl");
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .expect("commit ddl");

    let (seed_idx, seed_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_loss".to_string(), make_rows_json(1), None),
            None,
        )
        .expect("propose seed")
        .expect("leader seed");
    leader_group
        .wait_for_commit(seed_idx, seed_term, 1, Duration::from_secs(5))
        .expect("commit seed");
    let seed_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < seed_idx)
    {
        assert!(Instant::now() < seed_deadline, "seed did not apply");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Lock BOTH followers' KMS KeyRings so both halt on the next committed TDE insert.
    for &fi in &followers {
        key_rings[fi].lock_and_zeroize().expect("lock follower kr");
    }
    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_loss".to_string(), make_rows_json(10), None),
            None,
        )
        .expect("propose tde rows")
        .expect("leader tde rows");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 10, Duration::from_secs(5))
        .expect("commit tde rows");

    let halt_deadline = Instant::now() + Duration::from_secs(5);
    while followers
        .iter()
        .any(|&fi| !dbs[fi].is_multi_raft_apply_halted())
    {
        assert!(Instant::now() < halt_deadline, "followers did not halt");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Kill the leader while both remaining followers are halted.
    nodes[leader_idx].stop();

    // After the priority fallback delay, one of the remaining halted replicas must elect leader.
    let elect_deadline = Instant::now() + Duration::from_secs(10);
    let new_leader_idx = loop {
        if let Some(&fi) = followers.iter().find(|&&fi| {
            nodes[fi]
                .shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.current_term > prev_st.current_term)
        }) {
            break fi;
        }
        assert!(
            Instant::now() < elect_deadline,
            "shard remained leaderless after leader loss while followers halted"
        );
        std::thread::sleep(Duration::from_millis(50));
    };

    // Unlock both surviving nodes and verify they recover and apply all 11 rows cleanly.
    for &fi in &followers {
        key_rings[fi]
            .restore_master_key(1, master_key)
            .expect("unlock follower kr");
    }
    let recover_deadline = Instant::now() + Duration::from_secs(8);
    while followers
        .iter()
        .any(|&fi| nodes[fi].shard_status(0).unwrap().last_applied < ins_idx || dbs[fi].is_multi_raft_apply_halted())
    {
        assert!(
            Instant::now() < recover_deadline,
            "surviving nodes did not recover after unlock"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    for &fi in &followers {
        assert_eq!(query_count(&dbs[fi], "t_loss"), 11);
    }
    assert_eq!(
        nodes[new_leader_idx].shard_status(0).unwrap().role,
        RaftRole::Leader
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn query_count_where(db: &TrajectDb, sql: &str) -> u64 {
    let res = db.query(sql).expect("count query");
    let row = res.rows.first().expect("count row");
    match row.first().expect("count col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected count value: {other:?}"),
    }
}

fn wait_all_replicas_applied(
    nodes: &[Arc<MultiRaftClusterNode>],
    target_index: u64,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    while nodes
        .iter()
        .any(|node| node.shard_status(0).unwrap().last_applied < target_index)
    {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all replicas to apply index {target_index}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spawn_three_node_shard_with_router(
    tag: &str,
) -> (
    PathBuf,
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    let dir = make_temp_dir(tag);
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
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let tracker = Arc::new(ShardLeaderTracker::new());
    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id: 0,
            http_addr: String::new(),
            raft_addr: n.addr().to_string(),
        })
        .collect();
    tracker.register_shard(0, endpoints);
    let transport = Arc::new(MultiRaftTransport::new(None, "localhost"));
    let router = ShardLeaderRouter::new(tracker, transport);
    let _ = router.discover_leader(0);

    // Wait for automatic apply-level adoption to settle on all replicas so background adoption
    // entries do not change commit_index during the assertions below.
    let settle_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let leader_commit = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = leader_commit
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == APPLY_LEVEL_MAX && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "timed out waiting for shard 0 replicas to adopt apply level {APPLY_LEVEL_MAX}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (dir, nodes, dbs, router)
}

#[test]
fn test_unsupported_builtin_sql_mutation_rejected_before_log_without_halting_replicas() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("unsupported_builtin_sql");

    let create_receipt = router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE t_after (id Int64) ENGINE = MergeTree ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create t_after");
    wait_all_replicas_applied(&nodes, create_receipt.index, Duration::from_secs(5));

    let before_commits: Vec<u64> = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .collect();

    // 1. `DELETE FROM memories` via `/api/v1/query` is rejected with 4xx (`InvalidArgument`)
    //    well within 5 seconds without entering the Raft log.
    let start = Instant::now();
    let http_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            br#"{"query":"DELETE FROM memories WHERE memory_id = 'x'"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("DELETE FROM memories must be rejected");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "rejection took too long: {:?}",
        start.elapsed()
    );
    match http_err {
        DbError::InvalidArgument(msg) => {
            assert!(
                msg.contains("DELETE FROM is not supported on table 'memories'"),
                "unexpected message: {msg}"
            );
            assert!(
                msg.contains("/api/v1/admin/delete-by-filter"),
                "message should point to admin delete API: {msg}"
            );
        }
        other => panic!("expected InvalidArgument for DELETE FROM memories, got {other:?}"),
    }

    // 2. Direct ExecuteDdl variants targeting unsupported built-in tables are also rejected
    //    before the Raft log with `InvalidArgument`.
    for sql in [
        "DELETE FROM memories WHERE memory_id = 'x'",
        "UPDATE memories SET content = 'y' WHERE memory_id = 'x'",
        "INSERT INTO memories (memory_id) VALUES ('x')",
        "ALTER TABLE memories ADD COLUMN extra String",
        "TRUNCATE TABLE memories",
        "RENAME TABLE memories TO memories_renamed",
    ] {
        let t0 = Instant::now();
        let err = match router.propose_ddl_quorum(0, sql.into(), None, Duration::from_secs(5)) {
            Err(err) => err,
            Ok(receipt) => panic!("expected rejection for `{sql}`, got {receipt:?}"),
        };
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "`{sql}` took too long: {:?}",
            t0.elapsed()
        );
        assert!(
            matches!(err, DbError::InvalidArgument(_)),
            "expected InvalidArgument for `{sql}`, got {err:?}"
        );
    }

    let (_, leader_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    for (i, node) in nodes.iter().enumerate() {
        let st = node.shard_status(0).unwrap();
        assert!(
            st.commit_index <= before_commits[i] + 1,
            "replica {i} commit_index grew unexpectedly: before={} after={}",
            before_commits[i],
            st.commit_index
        );
        assert!(
            !dbs[i].is_multi_raft_apply_halted(),
            "replica {i} halted apply unexpectedly"
        );
        assert_eq!(
            st.last_applied, leader_st.commit_index,
            "replica {i} did not stay at leader commit_index"
        );
    }

    // Subsequent writes continue to replicate and apply across all 3 replicas.
    let ins_receipt = router
        .propose_custom_rows_quorum(
            0,
            "t_after".into(),
            make_rows_json(3),
            None,
            Duration::from_secs(5),
        )
        .expect("subsequent write after rejected built-in mutation");
    wait_all_replicas_applied(&nodes, ins_receipt.index, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(query_count(db, "t_after"), 3, "replica {i} row count");
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_leader_not_found_proposed_at_most_once() {
    let (dir, nodes, dbs, router) = spawn_three_node_shard_with_router("leader_not_found_once");

    let create_receipt = router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE t_nf (id Int64) ENGINE = MergeTree ORDER BY id".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("create t_nf");
    wait_all_replicas_applied(&nodes, create_receipt.index, Duration::from_secs(5));

    let (leader_idx, before_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let before_commit = before_st.commit_index;

    let start = Instant::now();
    let ddl_err = router
        .propose_ddl_quorum(
            0,
            "DELETE FROM unknown_missing_table WHERE id = 1".into(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("missing table DELETE must return NotFound");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "NotFound took too long: {:?}",
        start.elapsed()
    );
    assert!(
        matches!(ddl_err, DbError::NotFound(_)),
        "expected NotFound, got {ddl_err:?}"
    );

    let after_ddl_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert!(
        after_ddl_commit <= before_commit + 1,
        "NotFound DDL must be proposed at most once: before={before_commit} after={after_ddl_commit}"
    );

    let http_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            br#"{"query":"DELETE FROM unknown_missing_table WHERE id = 1"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("missing table HTTP DELETE must return NotFound");
    assert!(
        matches!(http_err, DbError::NotFound(_)),
        "expected NotFound for HTTP query, got {http_err:?}"
    );
    let after_http_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert!(
        after_http_commit <= after_ddl_commit + 1,
        "NotFound HTTP query must be proposed at most once: before={after_ddl_commit} after={after_http_commit}"
    );

    let col_err = router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE t_nf DROP COLUMN missing_column_xyz".into(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("missing column ALTER must return NotFound");
    assert!(
        matches!(col_err, DbError::NotFound(_)),
        "expected NotFound for missing column, got {col_err:?}"
    );
    let after_col_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert!(
        after_col_commit <= after_http_commit + 1,
        "NotFound ALTER must be proposed at most once: before={after_http_commit} after={after_col_commit}"
    );

    // No replica halts, and a subsequent write still succeeds on all 3 replicas.
    let ins_receipt = router
        .propose_custom_rows_quorum(
            0,
            "t_nf".into(),
            make_rows_json(2),
            None,
            Duration::from_secs(5),
        )
        .expect("subsequent insert into t_nf");
    wait_all_replicas_applied(&nodes, ins_receipt.index, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(query_count(db, "t_nf"), 2, "replica {i} row count");
    }

    // Built-in / namespace parity: `DELETE FROM spans` in `default` succeeds, `DELETE FROM spans`
    // in a non-default database is rejected before the log with `NotFound` (matching single-node
    // namespace binding without halting followers), and `DROP TABLE <builtin>` keeps v1.12.0 no-op.
    let def_spans_receipt = router
        .propose_ddl_quorum(
            0,
            "DELETE FROM spans WHERE name = 'nonexistent_span'".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("DELETE FROM spans in default database must succeed");
    wait_all_replicas_applied(&nodes, def_spans_receipt.index, Duration::from_secs(5));
    let create_db_receipt = router
        .propose_ddl_quorum(0, "CREATE DATABASE alt_db".into(), None, Duration::from_secs(5))
        .expect("create alt_db");
    wait_all_replicas_applied(&nodes, create_db_receipt.index, Duration::from_secs(5));
    let alt_spans_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            "database=alt_db".into(),
            br#"{"query":"DELETE FROM spans WHERE name = 'nonexistent_span'"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("DELETE FROM spans in alt_db must match single-node NotFound");
    assert!(
        matches!(alt_spans_err, DbError::NotFound(_)),
        "expected NotFound for alt_db.spans, got {alt_spans_err:?}"
    );
    let drop_mem_receipt = router
        .propose_ddl_quorum(0, "DROP TABLE memories".into(), None, Duration::from_secs(5))
        .expect("DROP TABLE memories admin no-op must preserve v1.12.0 behavior");
    wait_all_replicas_applied(&nodes, drop_mem_receipt.index, Duration::from_secs(5));

    // Non-vacuous AC3: a statement whose target exists (so leader pre-check admits it)
    // but whose referenced source table is missing fails with `NotFound` AT APPLY TIME on
    // the leader. Verify it enters the Raft log ONCE (`commit_index` grows by exactly 1)
    // and the router returns `NotFound` immediately without re-proposing.
    let (leader_idx, pre_apply_nf_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let before_apply_nf_commit = pre_apply_nf_st.commit_index;
    let apply_nf_start = Instant::now();
    let apply_nf_err = router
        .propose_ddl_quorum(
            0,
            "DELETE FROM t_nf WHERE id IN (SELECT missing_col FROM missing_source_tbl_ac3)".into(),
            None,
            Duration::from_secs(5),
        )
        .expect_err("apply-time missing subquery source must return NotFound");
    assert!(
        apply_nf_start.elapsed() < Duration::from_secs(5),
        "apply-time NotFound took too long: {:?}",
        apply_nf_start.elapsed()
    );
    assert!(
        matches!(apply_nf_err, DbError::NotFound(_)),
        "expected apply-time NotFound, got {apply_nf_err:?}"
    );
    let after_apply_nf_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert_eq!(
        after_apply_nf_commit,
        before_apply_nf_commit + 1,
        "apply-time NotFound must be proposed into the Raft log exactly once (not 0 and not retried): before={before_apply_nf_commit} after={after_apply_nf_commit}"
    );
    assert!(
        !dbs[leader_idx].is_multi_raft_apply_halted(),
        "leader must record locally proposed apply-time NotFound without halting"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_admin_delete_by_filter_replicates_and_survives_follower_snapshot_catchup() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("delete_by_filter_snapshot");

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Seed spans for two users across all 3 replicas via replicated span ingestion.
    let s1 = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(
                    "000000000000000000000000000000a1",
                )
                .unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex("00000000000000a1").unwrap(),
                user_id: "user_del".into(),
                name: "del_span".into(),
                output_text: "remove_me".into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("insert user_del span");
    let s2 = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(
                    "000000000000000000000000000000b2",
                )
                .unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex("00000000000000b2").unwrap(),
                user_id: "user_keep".into(),
                name: "keep_span".into(),
                output_text: "keep_me".into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("insert user_keep span");
    // Seed a memory record for each user via the replicated `/api/v1/memories` endpoint too.
    let m1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            br#"{"memory_id":"mem_del","user_id":"user_del","content":"delete me"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect("insert user_del memory");
    let m2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            br#"{"memory_id":"mem_keep","user_id":"user_keep","content":"keep me"}"#,
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect("insert user_keep memory");
    wait_all_replicas_applied(
        &nodes,
        s1.index.max(s2.index).max(m1.index).max(m2.index),
        Duration::from_secs(5),
    );
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_del'"),
            1,
            "seed user_del on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_keep'"),
            1,
            "seed user_keep on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_del'"),
            1,
            "seed user_del memory on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_keep'"),
            1,
            "seed user_keep memory on replica {i}"
        );
    }

    // Partition follower f2 so it misses the delete and must catch up via snapshot.
    nodes[f2_idx].set_partitioned(true);

    let del_receipt = router
        .propose_delete_by_filter_quorum(
            0,
            None,
            Some("user_del".into()),
            None,
            Duration::from_secs(5),
        )
        .expect("propose /api/v1/admin/delete-by-filter");
    assert!(
        del_receipt.index > 0,
        "expected committed index from delete-by-filter"
    );

    // Wait for leader and f1 to apply the deletion.
    let del_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[leader_idx].shard_status(0).unwrap().last_applied < del_receipt.index
        || nodes[f1_idx].shard_status(0).unwrap().last_applied < del_receipt.index
    {
        assert!(Instant::now() < del_deadline, "quorum did not apply delete");
        std::thread::sleep(Duration::from_millis(20));
    }
    for idx in [leader_idx, f1_idx] {
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM spans WHERE user_id = 'user_del'"
            ),
            0,
            "deleted user_del still visible on replica {idx}"
        );
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM spans WHERE user_id = 'user_keep'"
            ),
            1,
            "user_keep missing on replica {idx}"
        );
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM memories WHERE user_id = 'user_del'"
            ),
            0,
            "deleted user_del memory still visible on replica {idx}"
        );
        assert_eq!(
            query_count_where(
                &dbs[idx],
                "SELECT count() FROM memories WHERE user_id = 'user_keep'"
            ),
            1,
            "user_keep memory missing on replica {idx}"
        );
    }

    // Append one more write before compacting so the snapshot index strictly exceeds f2's next_index.
    let pre_snap = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(
                    "000000000000000000000000000000c3",
                )
                .unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex("00000000000000c3").unwrap(),
                user_id: "user_keep".into(),
                name: "keep_span_2".into(),
                output_text: "keep_me_2".into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("insert pre-snapshot span");
    let pre_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[leader_idx].shard_status(0).unwrap().last_applied < pre_snap.index {
        assert!(Instant::now() < pre_deadline, "leader did not apply pre_snap");
        std::thread::sleep(Duration::from_millis(20));
    }

    let snap_idx = nodes[leader_idx]
        .force_compact_snapshot(0)
        .expect("compact leader snapshot");
    assert!(
        snap_idx >= del_receipt.index,
        "snapshot index {snap_idx} should cover delete index {}",
        del_receipt.index
    );

    // Unpartition f2 and wait for it to install the snapshot and reach the leader's index.
    nodes[f2_idx].set_partitioned(false);
    let catchup_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = nodes[f2_idx].shard_status(0).unwrap();
        if st.last_applied >= pre_snap.index && st.snapshot_index >= snap_idx {
            break;
        }
        assert!(
            Instant::now() < catchup_deadline,
            "f2 did not catch up via snapshot (last_applied={}, snapshot_index={}, expected snap>={snap_idx})",
            st.last_applied,
            st.snapshot_index
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_del'"),
            0,
            "deleted user_del resurrected on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE user_id = 'user_keep'"),
            2,
            "user_keep count mismatch on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_del'"),
            0,
            "deleted user_del memory resurrected on replica {i}"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM memories WHERE user_id = 'user_keep'"),
            1,
            "user_keep memory count mismatch on replica {i}"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_media_and_robotics_refusals_do_not_halt_followers() {
    use std::collections::HashSet;
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
    use trajectdb::ingest::mcap::{McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter};
    use trajectdb::model::ids::{now_unix_nanos, TraceId};
    use trajectdb::security::{RlsPolicy, RoleDef};

    let dir = make_temp_dir("media_robotics_refusals");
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
        let db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())))
            .with_region_id("us-east-1");
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        db.create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin_super".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create admin_super");
        db.create_role(RoleDef {
            role_name: "writer_a".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_writer_a".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create writer_a");
        for tbl in ["spans", "media_assets", "media_tracks"] {
            db.create_policy(RlsPolicy {
                policy_name: format!("rls_writer_a_{tbl}"),
                table_name: tbl.into(),
                role_name: "writer_a".into(),
                filter_column: "user_id".into(),
                filter_value: "tenant_a".into(),
                created_ns: now_unix_nanos(),
            })
            .expect("create rls");
        }
        // Geo-residency policies: allow us-east-1 for tenant_a (positive control) and forbid us-east-1 for tenant_eu_only.
        let us = RegionId::new("us-east-1").unwrap();
        let eu = RegionId::new("eu-central-1").unwrap();
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("tenant_a", us.clone(), vec![us]).unwrap(),
        )
        .expect("set tenant_a geo policy");
        db.set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("tenant_eu_only", eu.clone(), vec![eu]).unwrap(),
        )
        .expect("set tenant_eu_only geo policy");
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let mut replicas = HashMap::new();
    replicas.insert(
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
            .collect::<Vec<_>>(),
    );
    let router = ShardLeaderRouter::with_replicas(replicas, None, "localhost");

    let writer_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_writer_a".into());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let super_json_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_admin_super".into());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let super_mcap_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_admin_super".into());
        h.insert("content-type".into(), "application/x-mcap".into());
        h
    };

    // Build a minimal valid MCAP episode with topic `/imu` and a minimal valid H.264 Annex-B IDR stream.
    let mut w = McapWriter::new(
        McapHeader::default(),
        McapWriteOptions {
            compression: McapCompression::None,
            use_chunks: false,
            chunk_target_bytes: 1024,
        },
    );
    let sid = w.add_schema("test", "raw", b"").unwrap();
    let cid = w.add_channel(sid, "/imu", "raw", BTreeMap::new()).unwrap();
    w.write_message(&McapMessage {
        channel_id: cid,
        sequence: 0,
        log_time: 100,
        publish_time: 100,
        data: b"ok".to_vec(),
    })
    .unwrap();
    let mcap_bytes = w.finish().unwrap();

    let mut h264_idr = Vec::new();
    h264_idr.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x1E, 0x8D, 0x68, 0x05, 0x00]);
    h264_idr.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80]);
    h264_idr.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xA0, 0x00, 0x11, 0x22]);
    let h264_b64 = trajectdb::codec::base64::base64_encode(&h264_idr);

    // Positive controls for ALL 4 endpoints: valid requests succeed (201) and replicate to all nodes.
    let ok_tid = TraceId::new_random().to_hex();
    let create_track_body = format!(
        r#"{{"track_id":"trk_ok","trace_id":"{ok_tid}","user_id":"tenant_a","attributes":{{"tenant_id":"tenant_a"}},"modality":"AUDIO","codec":"pcm16"}}"#
    );
    let r_trk = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/media/tracks".into(),
            String::new(),
            create_track_body.as_bytes(),
            writer_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control track create");
    assert_eq!(r_trk.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_trk.index, Duration::from_secs(5));

    let ok_chunk_body = format!(r#"{{"trace_id":"{ok_tid}","data_b64":"AAAA"}}"#);
    let r_chunk = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/media/tracks/trk_ok/chunks".into(),
            String::new(),
            ok_chunk_body.as_bytes(),
            writer_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control chunk append");
    assert_eq!(r_chunk.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_chunk.index, Duration::from_secs(5));

    let r_img_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/media/image".into(),
            String::new(),
            br#"{"user_id":"tenant_a","attributes":{"tenant_id":"tenant_a"},"width":1,"height":1,"pixel_format":"rgb8","pixels_b64":"AAAA"}"#,
            writer_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control media image upload");
    assert_eq!(r_img_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_img_ok.index, Duration::from_secs(5));

    let r_mcap_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/robotics/mcap".into(),
            "tenant_id=tenant_a&master_channel=/imu".into(),
            &mcap_bytes,
            super_mcap_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control MCAP upload");
    assert_eq!(r_mcap_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_mcap_ok.index, Duration::from_secs(5));

    let valid_video_body = format!(
        r#"{{"tenant_id":"tenant_a","track_id":"vid_ok","camera_name":"front","codec":"h264","raw_b64":"{h264_b64}"}}"#
    );
    let r_vid_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/robotics/video/ingest".into(),
            String::new(),
            valid_video_body.as_bytes(),
            super_json_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control robotics video ingest");
    assert_eq!(r_vid_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_vid_ok.index, Duration::from_secs(5));

    let r_sp_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/robotics/spatial/ingest".into(),
            String::new(),
            br#"{"tenant_id":"tenant_a","entries":[{"record_id":1,"timestamp_ns":100,"lat":37.77,"lon":-122.41}]}"#,
            super_json_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("positive control robotics spatial ingest");
    assert_eq!(r_sp_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_sp_ok.index, Duration::from_secs(5));

    let index_before_refusals = nodes[leader_idx].shard_status(0).unwrap().commit_index;

    // (a1) Non-admin writer unknown media track chunk append with trace_id -> NotFound before Raft append.
    let missing_chunk_body = format!(
        r#"{{"trace_id":"{}","data_b64":"AAAA"}}"#,
        TraceId::new_random().to_hex()
    );
    let res_a1 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/media/tracks/no-such-track/chunks".into(),
        String::new(),
        missing_chunk_body.as_bytes(),
        writer_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_a1 {
        Err(DbError::NotFound(msg)) => assert!(
            msg.contains("no-such-track"),
            "unexpected NotFound message: {msg}"
        ),
        other => panic!("expected NotFound for writer unknown track append, got {other:?}"),
    }

    // (a2) Superuser unknown media track chunk append -> MUST ALSO return NotFound before Raft append.
    let res_a2 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/media/tracks/no-such-track/chunks".into(),
        String::new(),
        missing_chunk_body.as_bytes(),
        super_json_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_a2 {
        Err(DbError::NotFound(msg)) => assert!(
            msg.contains("no-such-track"),
            "unexpected superuser NotFound message: {msg}"
        ),
        other => panic!("expected NotFound for superuser unknown track append, got {other:?}"),
    }

    // (b) Tenant-scoped image upload with unowned prev_frame_hash -> PermissionDenied before Raft append.
    let bad_prev_hash = "ab".repeat(32);
    let img_body = format!(
        r#"{{"user_id":"tenant_a","attributes":{{"tenant_id":"tenant_a"}},"width":1,"height":1,"pixel_format":"rgb8","pixels_b64":"AAAA","prev_frame_hash":"{bad_prev_hash}"}}"#
    );
    let res_b = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/media/image".into(),
        String::new(),
        img_body.as_bytes(),
        writer_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_b {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("prev_frame_hash"),
            "unexpected prev_frame_hash refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for unowned prev_frame_hash, got {other:?}"),
    }

    // (c) Authenticated MCAP with unknown master_channel -> NotFound before Raft append.
    let res_c = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/mcap".into(),
        "tenant_id=tenant_a&master_channel=/typo".into(),
        &mcap_bytes,
        super_mcap_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_c {
        Err(DbError::NotFound(msg)) => assert!(
            msg.contains("/typo"),
            "unexpected MCAP master_channel refusal message: {msg}"
        ),
        other => panic!("expected NotFound for unknown MCAP master_channel, got {other:?}"),
    }

    // (d) Authenticated geo-residency refusals on MCAP, robotics video, and robotics spatial -> PermissionDenied before append.
    let res_d1 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/mcap".into(),
        "tenant_id=tenant_eu_only".into(),
        &mcap_bytes,
        super_mcap_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_d1 {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("geo_residency") || msg.contains("residency"),
            "unexpected geo MCAP refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for geo-blocked MCAP, got {other:?}"),
    }

    let geo_vid_body = format!(
        r#"{{"tenant_id":"tenant_eu_only","track_id":"vid1","camera_name":"front","codec":"h264","raw_b64":"{h264_b64}"}}"#
    );
    let res_d2 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/video/ingest".into(),
        String::new(),
        geo_vid_body.as_bytes(),
        super_json_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_d2 {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("geo_residency") || msg.contains("residency"),
            "unexpected geo video refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for geo-blocked video ingest, got {other:?}"),
    }

    let res_d3 = router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/robotics/spatial/ingest".into(),
        String::new(),
        br#"{"tenant_id":"tenant_eu_only","entries":[{"record_id":2,"timestamp_ns":200,"lat":37.77,"lon":-122.41}]}"#,
        super_json_headers(),
        None,
        Duration::from_secs(5),
    );
    match res_d3 {
        Err(DbError::PermissionDenied(msg)) => assert!(
            msg.contains("geo_residency") || msg.contains("residency"),
            "unexpected geo spatial refusal message: {msg}"
        ),
        other => panic!("expected PermissionDenied for geo-blocked spatial ingest, got {other:?}"),
    }

    // Confirm NO refused request advanced the Raft log and ZERO followers halted.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        nodes[leader_idx].shard_status(0).unwrap().commit_index,
        index_before_refusals,
        "refused requests must not advance leader commit_index"
    );
    for (i, n) in nodes.iter().enumerate() {
        let st = n.shard_status(0).unwrap();
        assert_eq!(
            st.last_applied, index_before_refusals,
            "replica {i} last_applied must not advance past pre-refusal index"
        );
        let halted_idx = n
            .shard_group(0)
            .and_then(|g| g.apply_halted_index());
        assert!(
            halted_idx.is_none() && !dbs[i].is_multi_raft_apply_halted(),
            "replica {i} halted after refused media/robotics requests: halted_idx={halted_idx:?}"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_replay_missing_trace_does_not_commit_or_halt_followers() {
    use trajectdb::codec::base64;
    use trajectdb::{ChatMessage, Span, SpanId, SpanKind, TraceId};

    let dir = make_temp_dir("replay_missing_trace");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let admin_key = "tdb_replay_branch_admin_key_001";
    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        db_cfg.api_keys = vec![admin_key.to_string()];
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        node.add_shard(0, peers, Arc::clone(&db), None)
            .expect("add shard");
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(10));
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Positive control: ingest a real trace and replay it via ApplyLocalHttpWrite -> succeeds cleanly.
    let real_tid = TraceId::new_random();
    let real_span = Span {
        trace_id: real_tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 1_000,
        end_ns: 2_000,
        step_index: 1,
        input_messages: vec![ChatMessage::new("user", "hello")],
        ..Span::default()
    };
    let span_json = real_span.to_json().to_canonical_string();
    let (ing_idx, ing_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/spans".into(),
                query: String::new(),
                body_b64: base64::base64_encode(span_json.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose span")
        .expect("leader span");
    leader_group
        .wait_for_commit(ing_idx, ing_term, 1, Duration::from_secs(5))
        .expect("commit span");

    let (ok_rep_idx, ok_rep_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: format!("/api/v1/replay/{}/1", real_tid.to_hex()),
                query: String::new(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose valid replay")
        .expect("leader valid replay");
    leader_group
        .wait_for_commit(ok_rep_idx, ok_rep_term, 1, Duration::from_secs(5))
        .expect("commit valid replay");

    let ctrl_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < ok_rep_idx)
    {
        assert!(Instant::now() < ctrl_deadline, "replicas did not apply valid replay");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted on valid replay");
    }

    // Trigger 1: REST POST /api/v1/replay/<missing>/3 must be rejected before Raft commit.
    let missing_res = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/replay/00000000000000000000000000000abc/3".into(),
            query: String::new(),
            body_b64: String::new(),
            headers: BTreeMap::new(),
            auth_token: Some(admin_key.into()),
            principal: None,
        },
        None,
    );
    assert!(
        matches!(missing_res, Err(DbError::NotFound(_))),
        "REST REPLAY for a missing trace must be rejected on the leader with NotFound before Raft commit, got: {missing_res:?}"
    );

    // Trigger 2: SQL REPLAY '<missing>' FROM STEP 3 via /api/v1/query must also be rejected before Raft commit.
    let sql_body = r#"{"query":"REPLAY '00000000000000000000000000000abc' FROM STEP 3"}"#;
    let missing_sql_res = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            body_b64: base64::base64_encode(sql_body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: Some(admin_key.into()),
            principal: None,
        },
        None,
    );
    assert!(
        matches!(missing_sql_res, Err(DbError::NotFound(_))),
        "SQL REPLAY for a missing trace must be rejected on the leader with NotFound before Raft commit, got: {missing_sql_res:?}"
    );

    // Trigger 3: Authenticated admin (`tenant_scopes: ["*"]`) branch REPLAY via Multi-Raft must
    // resolve the wildcard scope to `default` and succeed cleanly after branch creation.
    let br_body = r#"{"name":"replay_br","parent":"main"}"#;
    let (br_idx, br_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/branches".into(),
                query: String::new(),
                body_b64: base64::base64_encode(br_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose branch")
        .expect("leader branch");
    leader_group
        .wait_for_commit(br_idx, br_term, 1, Duration::from_secs(5))
        .expect("commit branch");
    let (br_rep_idx, br_rep_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: format!("/api/v1/replay/{}/1", real_tid.to_hex()),
                query: "branch=replay_br".into(),
                body_b64: String::new(),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose authenticated admin branch replay")
        .expect("leader authenticated admin branch replay");
    leader_group
        .wait_for_commit(br_rep_idx, br_rep_term, 1, Duration::from_secs(5))
        .expect("commit branch replay");

    // Trigger 4: MCP `trajectdb_query_sql` branch REPLAY must forward `branch` into the leader
    // pre-check (rejecting nonexistent branches before Raft commit, accepting existing branch).
    let mcp_missing_br = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":"REPLAY '{}' FROM STEP 1","branch":"no_such_br"}}}}}}"#,
        real_tid.to_hex()
    );
    let mcp_missing_res = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/mcp".into(),
            query: String::new(),
            body_b64: base64::base64_encode(mcp_missing_br.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: Some(admin_key.into()),
            principal: None,
        },
        None,
    );
    assert!(
        matches!(mcp_missing_res, Err(DbError::NotFound(_))),
        "MCP REPLAY on a missing branch must be rejected on the leader with NotFound before Raft commit, got: {mcp_missing_res:?}"
    );
    let mcp_ok_br = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":"REPLAY '{}' FROM STEP 1","branch":"replay_br"}}}}}}"#,
        real_tid.to_hex()
    );
    let (mcp_idx, mcp_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                body_b64: base64::base64_encode(mcp_ok_br.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose MCP branch replay")
        .expect("leader MCP branch replay");
    leader_group
        .wait_for_commit(mcp_idx, mcp_term, 1, Duration::from_secs(5))
        .expect("commit MCP branch replay");

    // Trigger 5: Explicit `tenant` on SQL `/api/v1/query` and MCP `trajectdb_query_sql` branch
    // REPLAY must align leader pre-check and apply across all replicas.
    let tenant_tid = TraceId::new_random();
    let mut tenant_span = Span {
        trace_id: tenant_tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        model: "gpt-4o".into(),
        start_ns: 2_000,
        end_ns: 3_000,
        step_index: 1,
        input_messages: vec![ChatMessage::new("user", "tenant hello")],
        ..Span::default()
    };
    tenant_span.attributes.insert(
        "tenant_id".into(),
        trajectdb::codec::json::JsonValue::String("acme_replay".into()),
    );
    let tenant_span_json = tenant_span.to_json().to_canonical_string();
    let (ting_idx, ting_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/spans".into(),
                query: String::new(),
                body_b64: base64::base64_encode(tenant_span_json.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose tenant span")
        .expect("leader tenant span");
    leader_group
        .wait_for_commit(ting_idx, ting_term, 1, Duration::from_secs(5))
        .expect("commit tenant span");

    let tenant_br_body = r#"{"name":"tenant_replay_br","parent":"main","tenant_id":"acme_replay"}"#;
    let (tbr_idx, tbr_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/branches".into(),
                query: String::new(),
                body_b64: base64::base64_encode(tenant_br_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose tenant branch")
        .expect("leader tenant branch");
    leader_group
        .wait_for_commit(tbr_idx, tbr_term, 1, Duration::from_secs(5))
        .expect("commit tenant branch");

    // Wrong tenant must be rejected pre-log on the leader.
    let wrong_tenant_sql = format!(
        r#"{{"query":"REPLAY '{}' FROM STEP 1","branch":"tenant_replay_br","tenant":"other_tenant"}}"#,
        tenant_tid.to_hex()
    );
    let wrong_tenant_res = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            body_b64: base64::base64_encode(wrong_tenant_sql.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: Some(admin_key.into()),
            principal: None,
        },
        None,
    );
    assert!(
        matches!(wrong_tenant_res, Err(DbError::NotFound(_))),
        "SQL branch REPLAY for mismatched explicit tenant must be rejected on leader, got: {wrong_tenant_res:?}"
    );

    // Matching explicit tenant via SQL `/api/v1/query` must commit and apply cleanly.
    let tenant_sql_body = format!(
        r#"{{"query":"REPLAY '{}' FROM STEP 1","branch":"tenant_replay_br","tenant":"acme_replay"}}"#,
        tenant_tid.to_hex()
    );
    let (tsql_idx, tsql_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                body_b64: base64::base64_encode(tenant_sql_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose explicit-tenant SQL branch replay")
        .expect("leader explicit-tenant SQL branch replay");
    leader_group
        .wait_for_commit(tsql_idx, tsql_term, 1, Duration::from_secs(5))
        .expect("commit explicit-tenant SQL branch replay");

    // Matching explicit tenant via MCP `trajectdb_query_sql` must commit and apply cleanly.
    let tenant_mcp_body = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":"REPLAY '{}' FROM STEP 1","branch":"tenant_replay_br","tenant":"acme_replay"}}}}}}"#,
        tenant_tid.to_hex()
    );
    let (tmcp_idx, tmcp_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/mcp".into(),
                query: String::new(),
                body_b64: base64::base64_encode(tenant_mcp_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
        .expect("propose explicit-tenant MCP branch replay")
        .expect("leader explicit-tenant MCP branch replay");
    leader_group
        .wait_for_commit(tmcp_idx, tmcp_term, 1, Duration::from_secs(5))
        .expect("commit explicit-tenant MCP branch replay");

    // Verify all followers remain completely unhalted and agree on apply results.
    let br_deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < tmcp_idx)
    {
        assert!(Instant::now() < br_deadline, "replicas did not apply branch replay");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(120));

    // Explicit-tenant branch SELECT on `spans` and `scores` must honor `qctx.branch_tenant_scope`
    // in `execute_select_leaf_inner` (matching tenant -> 200 with branch view; wrong tenant -> 404).
    let mut auth_headers = std::collections::HashMap::new();
    auth_headers.insert(
        "authorization".to_string(),
        format!("Bearer {admin_key}"),
    );
    let sel_spans_resp = trajectdb::server::routes::handle_request(
        &dbs[leader_idx],
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: auth_headers.clone(),
            body: br#"{"query":"SELECT count() AS n FROM spans","branch":"tenant_replay_br","tenant":"acme_replay"}"#.to_vec(),
        },
    );
    assert_eq!(
        sel_spans_resp.status,
        200,
        "explicit-tenant branch SELECT on spans must succeed, got: {}",
        String::from_utf8_lossy(&sel_spans_resp.body)
    );
    let sel_spans_json =
        trajectdb::codec::json::parse(&String::from_utf8_lossy(&sel_spans_resp.body))
            .expect("valid JSON response from branch SELECT on spans");
    assert!(
        sel_spans_json
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|rows| rows.first())
            .and_then(|row| row.get("n"))
            .and_then(|c| c.as_i64())
            .unwrap_or(0)
            >= 1,
        "explicit-tenant branch SELECT on spans must return >= 1 span, got: {sel_spans_json:?}"
    );
    let sel_scores_resp = trajectdb::server::routes::handle_request(
        &dbs[leader_idx],
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: auth_headers.clone(),
            body: br#"{"query":"SELECT count() AS n FROM scores","branch":"tenant_replay_br","tenant":"acme_replay"}"#.to_vec(),
        },
    );
    assert_eq!(
        sel_scores_resp.status,
        200,
        "explicit-tenant branch SELECT on scores must succeed, got: {}",
        String::from_utf8_lossy(&sel_scores_resp.body)
    );
    let sel_wrong_tenant_resp = trajectdb::server::routes::handle_request(
        &dbs[leader_idx],
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: auth_headers,
            body: br#"{"query":"SELECT count() AS n FROM spans","branch":"tenant_replay_br","tenant":"other_tenant"}"#.to_vec(),
        },
    );
    let sel_wrong_body = String::from_utf8_lossy(&sel_wrong_tenant_resp.body);
    assert!(
        matches!(sel_wrong_tenant_resp.status, 400 | 404)
            && sel_wrong_body.contains("not found for tenant 'other_tenant'"),
        "explicit-tenant branch SELECT with mismatched tenant must fail with branch-not-found error, got status={} body={}",
        sel_wrong_tenant_resp.status,
        sel_wrong_body
    );

    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "replica {i} halted after missing-trace or branch REPLAY"
        );
    }
    assert!(
        leader_group.status().unwrap().apply_results_mismatch_peers.is_empty(),
        "leader reported apply_results_mismatch_peers after branch REPLAY: {:?}",
        leader_group.status().unwrap().apply_results_mismatch_peers
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_rehydrate_trajectory_is_read_only_and_never_halts_followers() {
    use trajectdb::codec::base64;
    use trajectdb::query::executor::is_read_only_sql_stmt;
    use trajectdb::query::parser::parse_query;
    use trajectdb::{ChatMessage, Span, SpanId, SpanKind, TraceId};

    // Part (a): REHYDRATE TRAJECTORY must be classified as read-only, routed by trace_id on the
    // coordinator, and work on a read-only node.
    let parsed = parse_query("REHYDRATE TRAJECTORY 'abc' EXACT_LLM").unwrap();
    assert!(
        is_read_only_sql_stmt(&parsed),
        "REHYDRATE TRAJECTORY must be classified as a read-only SQL statement"
    );
    let plan_pinned = trajectdb::cluster::coordinator::validate_coordinator_multi_shard_sql(
        "REHYDRATE TRAJECTORY '4bf92f3577b34da6a3ce929d0e0e4736' EXACT_LLM",
    );
    assert!(
        matches!(
            plan_pinned,
            Ok(trajectdb::cluster::coordinator::CoordinatorQueryPlanKind::SingleShardPinned { .. })
        ),
        "coordinator must pin REHYDRATE TRAJECTORY by trace_id, got: {plan_pinned:?}"
    );
    let plan_zero = trajectdb::cluster::coordinator::validate_coordinator_multi_shard_sql(
        "REHYDRATE TRAJECTORY '00000000000000000000000000000000' EXACT_LLM",
    );
    assert!(
        plan_zero.is_err(),
        "coordinator must reject unroutable zero trace_id REHYDRATE TRAJECTORY, got: {plan_zero:?}"
    );

    let dir = make_temp_dir("rehydrate_readonly");
    let db_path = dir.join("ro_db");
    let tid = TraceId::new_random();
    {
        let db = TrajectDb::open(DbConfig::new(&db_path)).unwrap();
        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            start_ns: 1_000,
            end_ns: 2_000,
            step_index: 1,
            input_messages: vec![
                ChatMessage::new("user", "hello"),
                ChatMessage::new("assistant", "world"),
            ],
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();

        // Positive control: writable DB returns both turns.
        let rw_res = db
            .query(&format!("REHYDRATE TRAJECTORY '{}' EXACT_LLM", tid.to_hex()))
            .unwrap();
        assert_eq!(rw_res.rows.len(), 2);
    }
    {
        let mut ro_cfg = DbConfig::new(&db_path);
        ro_cfg.read_only = true;
        let ro_db = TrajectDb::open(ro_cfg).unwrap();
        let ro_res = ro_db.query(&format!("REHYDRATE TRAJECTORY '{}' EXACT_LLM", tid.to_hex()));
        assert!(
            ro_res.is_ok(),
            "REHYDRATE TRAJECTORY must succeed on a read-only DB, got: {ro_res:?}"
        );
        assert_eq!(ro_res.unwrap().rows.len(), 2);
    }

    // Part (b): Even if a legacy/direct ApplyLocalHttpWrite carrying REHYDRATE TRAJECTORY
    // 'no-such-trace' enters a Multi-Raft shard log, followers must not halt apply.
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }
    let admin_key = "tdb_replay_branch_admin_key_001";
    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        db_cfg.api_keys = vec![admin_key.to_string()];
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        node.add_shard(0, peers, Arc::clone(&db), None)
            .expect("add shard");
        dbs.push(db);
    }
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(10));
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    let sql_body = r#"{"query":"REHYDRATE TRAJECTORY 'no-such-trace' EXACT_LLM"}"#;
    let res = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            body_b64: base64::base64_encode(sql_body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: Some(admin_key.into()),
            principal: None,
        },
        None,
    );
    let (idx, term, _) = res
        .expect("propose REHYDRATE TRAJECTORY")
        .expect("leader accept REHYDRATE TRAJECTORY");
    leader_group
        .wait_for_commit(idx, term, 1, Duration::from_secs(5))
        .expect("commit REHYDRATE TRAJECTORY");
    let deadline = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < idx)
    {
        if dbs.iter().any(|db| db.is_multi_raft_apply_halted()) {
            break;
        }
        assert!(Instant::now() < deadline, "followers stalled applying REHYDRATE entry");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Wait for heartbeats to exchange apply result digests across all 3 replicas.
    std::thread::sleep(Duration::from_millis(150));
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "replica {i} halted on REHYDRATE TRAJECTORY 'no-such-trace'"
        );
    }
    for (i, node) in nodes.iter().enumerate() {
        let status = node.shard_status(0).unwrap();
        assert!(
            status.last_applied >= idx,
            "replica {i} did not apply REHYDRATE entry (last_applied={} < {idx})",
            status.last_applied
        );
        assert!(
            status.apply_results_mismatch_peers.is_empty(),
            "replica {i} reported apply_results_mismatch_peers on REHYDRATE TRAJECTORY 'no-such-trace': {:?}",
            status.apply_results_mismatch_peers
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_prepared_rehydrate_replay_explain_analyze_and_unreadable_tool_payload_prechecked() {
    use trajectdb::codec::base64;
    use trajectdb::{Span, SpanId, SpanKind, SpanStatus, TraceId};

    let dir = make_temp_dir("prepared_replay_rehydrate_precheck");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }
    let admin_key = "tdb_prepared_replay_admin_key_001";
    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        db_cfg.api_keys = vec![admin_key.to_string()];
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        node.add_shard(0, peers, Arc::clone(&db), None)
            .expect("add shard");
        dbs.push(db);
    }
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(10));
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Wait for apply level 3 adoption so level-3 unreadable tool payload check is active.
    let adopt_deadline = Instant::now() + Duration::from_secs(10);
    while nodes[leader_idx].shard_status(0).unwrap().apply_level < APPLY_LEVEL_MAX {
        assert!(Instant::now() < adopt_deadline, "apply level 3 adoption timed out");
        std::thread::sleep(Duration::from_millis(25));
    }

    let propose_sql = |sql: &str| {
        let sql_body = JsonValue::Object(BTreeMap::from([(
            "query".to_string(),
            JsonValue::String(sql.to_string()),
        )]))
        .to_canonical_string();
        leader_group.propose_cmd_local(
            MultiRaftCmd::ApplyLocalHttpWrite {
                fencing_term: 0,
                method: "POST".into(),
                path: "/api/v1/query".into(),
                query: String::new(),
                body_b64: base64::base64_encode(sql_body.as_bytes()),
                headers: BTreeMap::new(),
                auth_token: Some(admin_key.into()),
                principal: None,
            },
            None,
        )
    };

    // Prepare unknown-trace REHYDRATE, ANALYZE COMPACTION, and REPLAY statements on the cluster.
    for prep in [
        "PREPARE p_rehyd AS REHYDRATE TRAJECTORY '00000000000000000000000000000099' FULL_LOSSLESS",
        "PREPARE p_ac AS ANALYZE COMPACTION '00000000000000000000000000000099'",
        "PREPARE p_replay AS REPLAY '00000000000000000000000000000099' FROM STEP 1",
    ] {
        let (idx, term, _) = propose_sql(prep).unwrap().unwrap();
        leader_group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .unwrap();
    }
    // Wait until leader has applied both PREPARE statements locally.
    let status_before = nodes[leader_idx].shard_status(0).unwrap();
    let wait_prep = Instant::now() + Duration::from_secs(5);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < status_before.commit_index)
    {
        assert!(Instant::now() < wait_prep);
        std::thread::sleep(Duration::from_millis(20));
    }

    let commit_before_rejects = nodes[leader_idx].shard_status(0).unwrap().commit_index;

    // 1. EXECUTE p_rehyd, EXECUTE p_ac, direct ANALYZE COMPACTION, EXECUTE p_replay, and
    //    EXPLAIN ANALYZE REPLAY must ALL be rejected on the leader BEFORE entering the Raft log!
    for bad_sql in [
        "EXECUTE p_rehyd",
        "EXECUTE p_ac",
        "ANALYZE COMPACTION '00000000000000000000000000000099'",
        "EXECUTE p_replay",
        "EXPLAIN ANALYZE REPLAY '00000000000000000000000000000099' FROM STEP 1",
    ] {
        let res = propose_sql(bad_sql);
        assert!(
            res.is_err(),
            "`{bad_sql}` must be rejected on leader before Raft log, got: {res:?}"
        );
    }

    assert_eq!(
        nodes[leader_idx].shard_status(0).unwrap().commit_index,
        commit_before_rejects,
        "rejected prepared REHYDRATE/REPLAY and EXPLAIN ANALYZE REPLAY must not advance Raft log"
    );

    // 2. At level 3, REPLAY of a trace whose tool span references a missing/unreadable offloaded
    //    tool payload blob must be rejected on the leader BEFORE entering the Raft log!
    let bad_tid = TraceId::new_random();
    let missing_blob_hash = trajectdb::model::ids::Hash256::of(b"missing_offloaded_tool_payload_blob");
    let bad_span = Span {
        trace_id: bad_tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Tool,
        tool_name: "broken_tool".into(),
        tool_args: String::new(),
        tool_args_ref: Some(missing_blob_hash),
        status: SpanStatus::Ok,
        start_ns: 10_000,
        end_ns: 11_000,
        step_index: 1,
        ..Span::default()
    };
    for db in &dbs {
        db.ingest_span(bad_span.clone()).unwrap();
        db.flush().unwrap();
    }
    let commit_after_ingest = nodes[leader_idx].shard_status(0).unwrap().commit_index;

    let replay_bad_blob = propose_sql(&format!("REPLAY '{}' FROM STEP 1", bad_tid.to_hex()));
    assert!(
        replay_bad_blob.is_err(),
        "level-3 REPLAY with unreadable offloaded tool payload must be rejected before Raft log, got: {replay_bad_blob:?}"
    );
    assert_eq!(
        nodes[leader_idx].shard_status(0).unwrap().commit_index,
        commit_after_ingest,
        "rejected unreadable-payload REPLAY must not enter the Raft log"
    );
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "replica {i} must remain healthy after pre-checked REHYDRATE/REPLAY rejections"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_single_shard_coordinator_analyze_compaction_and_cluster_never_write_raft_log() {
    use std::io::{Read, Write};
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::server::http::spawn_server;

    let dir = make_temp_dir("coord_analyze_cluster_no_raft");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }
    let mut dbs = Vec::new();
    let mut http_addrs = Vec::new();
    let mut _servers = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())))).unwrap(),
        );
        node.add_shard(0, peers, Arc::clone(&db), None).unwrap();
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn http");
        http_addrs.push(format!("http://{}", srv.addr));
        _servers.push(srv);
        dbs.push(db);
    }
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(10));
    let mut router_map = HashMap::new();
    router_map.insert(
        0u32,
        nodes
            .iter()
            .zip(http_addrs.iter())
            .map(|(n, addr)| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: addr.clone(),
            })
            .collect(),
    );
    let router = Arc::new(ShardLeaderRouter::with_replicas(
        router_map,
        None,
        "localhost",
    ));
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, http_addrs.clone());
    let ccfg = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router);
    let coord = spawn_coordinator_with_config(ring, ccfg).expect("spawn coordinator");

    let post_sql = |sql: &str| -> (u16, String) {
        let mut stream = std::net::TcpStream::connect(&coord.addr).expect("connect coord");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let body = JsonValue::Object(BTreeMap::from([(
            "query".to_string(),
            JsonValue::String(sql.to_string()),
        )]))
        .to_canonical_string();
        let req = format!(
            "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            coord.addr,
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        let status = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body_part = resp
            .split_once("\r\n\r\n")
            .or_else(|| resp.split_once("\n\n"))
            .map(|(_, b)| b)
            .unwrap_or("");
        (status, body_part.to_string())
    };

    // Wait for apply-level adoption / initial no-op commit to stabilize before measuring commit_index.
    let adopt_deadline = Instant::now() + Duration::from_secs(10);
    while nodes[leader_idx].shard_status(0).unwrap().apply_level < APPLY_LEVEL_MAX {
        assert!(Instant::now() < adopt_deadline);
        std::thread::sleep(Duration::from_millis(25));
    }
    std::thread::sleep(Duration::from_millis(120));
    let commit_before = nodes[leader_idx].shard_status(0).unwrap().commit_index;

    // 1. ANALYZE COMPACTION of an unknown trace returns a client read error without advancing Raft log or halting followers.
    let (st_analyze, body_analyze) =
        post_sql("ANALYZE COMPACTION '00000000000000000000000000000077'");
    assert!(
        (st_analyze == 400 || st_analyze == 404)
            && body_analyze.to_ascii_lowercase().contains("not found"),
        "ANALYZE COMPACTION of unknown trace must return a read NotFound error, got {st_analyze} {body_analyze}"
    );
    // 2. CLUSTER executes as a read without advancing Raft log.
    let (st_cluster, body_cluster) = post_sql("CLUSTER FAILURES K = 2");
    assert_eq!(
        st_cluster, 200,
        "CLUSTER FAILURES must succeed as read-only query, got {st_cluster} {body_cluster}"
    );

    std::thread::sleep(Duration::from_millis(120));
    let commit_after = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    assert_eq!(
        commit_after, commit_before,
        "ANALYZE COMPACTION and CLUSTER must never enter the Raft write log on a single-shard cluster"
    );
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "replica {i} must not halt after ANALYZE COMPACTION / CLUSTER"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
