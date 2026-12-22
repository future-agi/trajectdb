//! TRA-62 Regression Test: Multi-Raft follower MUST NOT silently drop committed entries on
//! local-state apply errors (missing custom table, locked KMS KeyRing) while leader acks success.
//!
//! Uses only APIs present on the pre-fix baseline so it compiles and proves failure there
//! and passes after the TRA-62 fix.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{derive_key_from_secret, KeyRing};
use trajectdb::engine::{DbConfig, TrajectDb};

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
