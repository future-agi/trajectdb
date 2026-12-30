//! Regression Test: Multi-Raft follower MUST NOT silently drop committed entries on
//! local-state apply errors (missing custom table, locked KMS KeyRing) while leader acks success.
//!
//! Uses only APIs present on the pre-fix baseline so it compiles and proves failure there
//! and passes after the fix.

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
        "trajectdb_e2e_{}_{}_{}",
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
fn test_missing_table_on_follower_halts_apply_and_recovers_on_repair() {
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

    // repro: create custom table `t` locally (not via Raft) on leader and f1 ONLY.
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
            "violation: follower f2 silently advanced last_applied={} >= ins_idx={} while table `t` is missing!",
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
        "violation: halted follower f2 must set multi_raft_apply_halted so /readyz returns 503"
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
        "violation: /readyz must return 503 while follower apply is halted, got {}",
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
fn test_tde_locked_keyring_on_follower_halts_apply_and_recovers_on_unlock() {
    let dir = make_temp_dir("tde_locked");
    let master_key = derive_key_from_secret("tdb-tde-master-secret");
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
            "TDE violation: locked follower f2 silently advanced last_applied={} >= ins_idx={}!",
            f2_st.last_applied,
            ins_idx
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        dbs[f2_idx].is_multi_raft_apply_halted(),
        "TDE violation: locked follower f2 must set multi_raft_apply_halted"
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

/// At apply level 3, a follower whose `custom_tables/ev/manifest.json` fails to write during a
/// replicated plain `VACUUM` halts below the `VACUUM` entry while keeping both rows, then
/// automatically converges via leader-initiated snapshot repair without manual intervention so
/// all three replicas hold only the surviving row (`id = 2`).
#[test]
fn test_multiraft_level3_vacuum_custom_table_node_fault_halts_and_auto_repairs() {
    let dir = make_temp_dir("level3_vacuum_node_fault");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut db_dirs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db_dir = dir.join(format!("db_n{}_s0", node.node_id()));
        let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open db"));
        node.add_shard(0, peers, db.clone(), None)
            .expect("add shard 0");
        dbs.push(db);
        db_dirs.push(db_dir);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let adopt_deadline = Instant::now() + Duration::from_secs(10);
    while !nodes
        .iter()
        .all(|n| n.shard_status(0).is_ok_and(|s| s.apply_level >= 3))
    {
        assert!(
            Instant::now() < adopt_deadline,
            "timed out waiting for shard 0 to adopt apply level 3: {:?}",
            nodes
                .iter()
                .map(|n| n.shard_status(0))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("unix clock")
        .as_secs() as i64;
    let old_ts = now_secs - 5 * 86_400;

    let (create_idx, create_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE ev (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
                 TTL ts + INTERVAL 1 DAY"
                    .into(),
                None,
            ),
            None,
        )
        .expect("propose create ev")
        .expect("leader create ev");
    leader_group
        .wait_for_commit(create_idx, create_term, 1, Duration::from_secs(5))
        .expect("commit create ev");

    let (ins_idx, ins_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                format!("INSERT INTO ev VALUES (1, {old_ts}), (2, {now_secs})"),
                None,
            ),
            None,
        )
        .expect("propose insert ev")
        .expect("leader insert ev");
    leader_group
        .wait_for_commit(ins_idx, ins_term, 1, Duration::from_secs(5))
        .expect("commit insert ev");

    let apply_deadline = Instant::now() + Duration::from_secs(5);
    while !nodes
        .iter()
        .all(|n| n.shard_status(0).is_ok_and(|s| s.last_applied >= ins_idx))
    {
        assert!(Instant::now() < apply_deadline, "replicas did not apply insert");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_count(db, "ev"), 2, "node {i} must start with 2 rows");
    }

    // Replace follower f2's `custom_tables/ev/manifest.json` with a non-empty directory so every
    // manifest write for `ev` fails on f2 only.
    let f2_manifest = db_dirs[f2_idx]
        .join("custom_tables")
        .join("ev")
        .join("manifest.json");
    if f2_manifest.is_file() {
        std::fs::remove_file(&f2_manifest).expect("remove f2 manifest file");
    } else if f2_manifest.is_dir() {
        std::fs::remove_dir_all(&f2_manifest).expect("remove existing f2 manifest dir");
    }
    std::fs::create_dir_all(&f2_manifest).expect("create blocking manifest dir on f2");
    std::fs::write(f2_manifest.join("blocker"), b"fault").expect("write blocker file");

    let (vac_idx, vac_term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, "VACUUM".into(), None), None)
        .expect("propose VACUUM")
        .expect("leader VACUUM");
    leader_group
        .wait_for_commit(vac_idx, vac_term, 1, Duration::from_secs(5))
        .expect("commit VACUUM");

    // Verify f2 halts below the VACUUM entry with both rows intact while healthy replicas hold 1.
    let halt_deadline = Instant::now() + Duration::from_secs(3);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(
            Instant::now() < halt_deadline,
            "f2 did not halt on custom-table manifest fault during level-3 VACUUM"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(nodes[f2_idx].shard_status(0).unwrap().last_applied < vac_idx);
    assert_eq!(
        query_count(&dbs[f2_idx], "ev"),
        2,
        "halted follower f2 must still hold 2 rows"
    );
    assert_eq!(query_count(&dbs[leader_idx], "ev"), 1);
    let f1_deadline = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < vac_idx {
        assert!(Instant::now() < f1_deadline, "f1 did not apply VACUUM");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "ev"), 1);

    // Without manual repair, the healthy leader automatically compacts and streams a repair
    // snapshot to f2 so all three replicas converge to 1 row (`id = 2`).
    let repair_deadline = Instant::now() + Duration::from_secs(20);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < vac_idx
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
            query_count(db, "ev"),
            1,
            "node {i} must hold 1 row after automatic snapshot repair"
        );
        let ids: Vec<i64> = db
            .query("SELECT id FROM ev ORDER BY id")
            .expect("select ev ids")
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(ids, vec![2], "node {i} must hold only id 2");
    }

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

/// Three real Multi-Raft servers: run `POST /api/v1/admin/compact` on one replica only for
/// `SummingMergeTree`, `CollapsingMergeTree`, and `VersionedCollapsingMergeTree`, then replicate
/// subsequent writes, `ALTER TABLE ... DELETE`, `ALTER TABLE ... UPDATE`, and `OPTIMIZE TABLE`
/// through the Raft log and verify all three servers hold identical rows.
#[test]
fn test_three_server_local_compact_preserves_summing_and_collapsing_convergence() {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("local_compact_three_servers");
    for db in &dbs {
        db.set_multi_raft_replica_guard(true);
    }

    let srv0 = trajectdb::server::http::spawn_server((*dbs[0]).clone(), "127.0.0.1:0", 2)
        .expect("spawn replica 0 HTTP server");
    let http_addr = srv0.addr.clone();

    let propose = |sql: &str| {
        let receipt = router
            .propose_ddl_quorum(0, sql.to_string(), None, Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("propose `{sql}` failed: {e}"));
        wait_all_replicas_applied(&nodes, receipt.index, Duration::from_secs(10));
    };

    let post_admin_compact = |table: &str| -> (u16, JsonValue) {
        let body = format!(r#"{{"table":"{table}"}}"#);
        let mut stream = TcpStream::connect(&http_addr).expect("connect replica 0 HTTP");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set read timeout");
        let req = format!(
            "POST /api/v1/admin/compact HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).expect("write compact req");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).expect("read compact resp");
        let (head, resp_body) = raw
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("missing HTTP status in: {head}"));
        let parsed = trajectdb::codec::json::parse(resp_body.trim())
            .unwrap_or_else(|e| panic!("invalid JSON body `{resp_body}`: {e}"));
        (status, parsed)
    };

    // 1. Create SummingMergeTree (partitioned by month), CollapsingMergeTree, and
    //    VersionedCollapsingMergeTree through the Raft log.
    propose(
        "CREATE TABLE smt_part (k Int64, ts String, v Int64) ENGINE = SummingMergeTree(v) PARTITION BY toYYYYMM(ts) ORDER BY k",
    );
    propose(
        "CREATE TABLE cmt (id Int64, val Int64, sign Int8) ENGINE = CollapsingMergeTree(sign) ORDER BY id",
    );
    propose(
        "CREATE TABLE vcmt (id Int64, ver UInt64, val Int64, sign Int8) ENGINE = VersionedCollapsingMergeTree(sign, ver) ORDER BY id",
    );

    // 2. Seed rows through the Raft log (flush `smt_part` at the exact same points on all 3).
    propose("INSERT INTO smt_part VALUES (1, '2026-02-10', 5)");
    for db in &dbs {
        db.custom_tables().flush_table("smt_part").unwrap();
    }
    propose("INSERT INTO smt_part VALUES (1, '2026-01-05', 5)");
    for db in &dbs {
        db.custom_tables().flush_table("smt_part").unwrap();
    }
    propose("INSERT INTO smt_part VALUES (2, '2026-02-15', 10), (2, '2026-02-16', 20)");

    propose("INSERT INTO cmt VALUES (1, 10, 1)");
    propose("INSERT INTO cmt VALUES (1, 20, 1)");
    propose("INSERT INTO cmt VALUES (2, 30, 1)");

    propose("INSERT INTO vcmt VALUES (1, 1, 10, 1)");
    propose("INSERT INTO vcmt VALUES (1, 1, 20, 1)");
    propose("INSERT INTO vcmt VALUES (2, 1, 30, 1)");

    // 3. Compact on server 0 ONLY via POST /api/v1/admin/compact.
    for tbl in ["smt_part", "cmt", "vcmt"] {
        let (status, body) = post_admin_compact(tbl);
        assert_eq!(status, 200, "admin compact for {tbl} must return 200: {body:?}");
        assert_eq!(
            body.get("status"),
            Some(&JsonValue::String("compacted".into())),
            "admin compact for {tbl} status must stay compacted"
        );
        assert_eq!(
            body.get("merge_left_to_log"),
            Some(&JsonValue::Bool(true)),
            "admin compact on replica 0 for {tbl} must report merge_left_to_log: true"
        );
    }

    // Verify FINAL on smt_part right after local compact on replica 0 still matches all peers
    // (February kept from first-inserted row on all 3 servers, including replica 0).
    let pre_mut_expected = vec![
        vec![
            JsonValue::Int(1),
            JsonValue::String("2026-02-10".into()),
            JsonValue::Int(10),
        ],
        vec![
            JsonValue::Int(2),
            JsonValue::String("2026-02-15".into()),
            JsonValue::Int(30),
        ],
    ];
    for (i, db) in dbs.iter().enumerate() {
        let got = db
            .query("SELECT k, ts, v FROM smt_part FINAL ORDER BY k")
            .unwrap()
            .rows;
        assert_eq!(got, pre_mut_expected, "replica {i} smt_part FINAL right after local compact");
    }

    // 4. Replicate cancelling rows, ALTER DELETE, ALTER UPDATE, and OPTIMIZE TABLE through the log.
    propose("INSERT INTO cmt VALUES (1, 10, -1)");
    propose("INSERT INTO vcmt VALUES (1, 1, 10, -1)");

    propose("ALTER TABLE smt_part DELETE WHERE k = 2 AND v = 10");
    propose("ALTER TABLE cmt DELETE WHERE id = 2");
    propose("ALTER TABLE vcmt DELETE WHERE id = 2");

    propose("ALTER TABLE smt_part UPDATE v = 7 WHERE k = 1 AND ts = '2026-01-05'");
    propose("ALTER TABLE cmt UPDATE val = 99 WHERE id = 1 AND val = 20");
    propose("ALTER TABLE vcmt UPDATE val = 99 WHERE id = 1 AND val = 20");

    propose("OPTIMIZE TABLE smt_part");
    propose("OPTIMIZE TABLE cmt");
    propose("OPTIMIZE TABLE vcmt");

    // 5. All three servers must hold the exact same raw and FINAL rows.
    let queries = [
        ("SELECT k, ts, v FROM smt_part ORDER BY k, ts, v", true),
        ("SELECT k, ts, v FROM smt_part FINAL ORDER BY k, ts, v", true),
        ("SELECT id, val, sign FROM cmt ORDER BY id, val, sign", false),
        ("SELECT id, val, sign FROM cmt FINAL ORDER BY id, val, sign", false),
        ("SELECT id, ver, val, sign FROM vcmt ORDER BY id, ver, val, sign", false),
        ("SELECT id, ver, val, sign FROM vcmt FINAL ORDER BY id, ver, val, sign", false),
    ];

    for (sql, is_smt) in queries {
        let r0 = dbs[0].query(sql).unwrap().rows;
        let r1 = dbs[1].query(sql).unwrap().rows;
        let r2 = dbs[2].query(sql).unwrap().rows;
        assert_eq!(r0, r1, "replica 0 vs 1 mismatch for `{sql}`");
        assert_eq!(r0, r2, "replica 0 vs 2 mismatch for `{sql}`");
        if is_smt {
            assert_eq!(
                r0,
                vec![
                    vec![
                        JsonValue::Int(1),
                        JsonValue::String("2026-01-05".into()),
                        JsonValue::Int(12),
                    ],
                    vec![
                        JsonValue::Int(2),
                        JsonValue::String("2026-02-16".into()),
                        JsonValue::Int(20),
                    ],
                ],
                "unexpected smt_part rows for `{sql}`"
            );
        } else {
            assert_eq!(r0.len(), 1, "expected 1 surviving row for `{sql}`, got {r0:?}");
        }
    }

    drop(srv0);
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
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
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != f2_idx).collect();
    let pre_deadline = Instant::now() + Duration::from_secs(10);
    while !active_indices.iter().all(|&i| {
        nodes[i]
            .shard_status(0)
            .is_ok_and(|st| st.last_applied >= pre_snap.index)
    }) {
        assert!(Instant::now() < pre_deadline, "active replicas did not apply pre_snap");
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut snap_idx = u64::MAX;
    for &i in &active_indices {
        let sidx = nodes[i]
            .force_compact_snapshot(0)
            .expect("compact active replica snapshot");
        snap_idx = snap_idx.min(sidx);
    }
    assert!(
        snap_idx >= del_receipt.index,
        "snapshot index {snap_idx} should cover delete index {}",
        del_receipt.index
    );

    // Wait for any pre-compaction AppendEntries to f2 to clear, then unpartition f2 and wait for
    // it to install the snapshot and reach the leader's index.
    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        &nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        Duration::from_secs(10),
    );
    nodes[f2_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        snap_idx,
        pre_snap.index,
        Duration::from_secs(15),
        "f2 to catch up via snapshot",
    );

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

fn post_raw_propose_local_http_write(
    leader_addr: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    headers: &BTreeMap<String, String>,
) -> (u16, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let body_b64 = if body.is_empty() {
        String::new()
    } else {
        trajectdb::codec::base64::base64_encode(body)
    };
    let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        body_b64,
        headers: headers.clone(),
        auth_token: None,
        principal: None,
    };
    let mut env = BTreeMap::new();
    env.insert("cmd".into(), cmd.to_json());
    env.insert("timeout_ms".into(), JsonValue::Int(5_000));
    let payload = JsonValue::Object(env).to_canonical_string();

    let mut stream = TcpStream::connect(leader_addr).expect("connect to shard leader");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set read timeout");
    let req_head = format!(
        "POST /raft/group/0/propose HTTP/1.1\r\nHost: {leader_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .expect("write propose headers");
    stream
        .write_all(payload.as_bytes())
        .expect("write propose payload");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read propose response");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response from /propose: {text:?}"));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("missing HTTP status in /propose response: {head:?}"));
    (status, resp_body.to_string())
}

fn single_server_http_request(
    db: &TrajectDb,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    headers: &BTreeMap<String, String>,
) -> (u16, String) {
    let mut hdr_map = HashMap::with_capacity(headers.len());
    for (k, v) in headers {
        hdr_map.insert(k.to_ascii_lowercase(), v.clone());
    }
    let req = trajectdb::server::http::HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers: hdr_map,
        body: body.to_vec(),
    };
    let resp = trajectdb::server::routes::handle_request(db, &req);
    (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
}

fn sample_otlp_protobuf_bytes(name: &str) -> Vec<u8> {
    use trajectdb::codec::protobuf::ProtoWriter;
    use trajectdb::model::ids::{SpanId, TraceId};

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let mut span_w = ProtoWriter::new();
    span_w.write_bytes(1, &tid.0);
    span_w.write_bytes(2, &sid.0);
    span_w.write_string(5, name);
    span_w.write_fixed64(7, 1_700_000_000_000_000_000);
    span_w.write_fixed64(8, 1_700_000_000_001_000_000);
    let mut scope_w = ProtoWriter::new();
    scope_w.write_bytes(2, &span_w.into_bytes());
    let mut res_w = ProtoWriter::new();
    res_w.write_bytes(2, &scope_w.into_bytes());
    let mut req_w = ProtoWriter::new();
    req_w.write_bytes(1, &res_w.into_bytes());
    req_w.into_bytes()
}

fn gzip_bytes(input: &[u8]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(input).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn run_branch_rollup_priority_leader_precheck_at_level(target_level: u32) {
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::model::ids::{SpanId, TraceId};

    let dir = make_temp_dir(&format!("branch_rollup_prio_l{target_level}"));
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        db.set_api_key(vec!["key_admin".into()])
            .expect("set admin api key");
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 100;
        scfg.election_timeout_ms = 1000;
        scfg.apply_level_max_override = Some(target_level);
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
    }

    // Standalone single-server DB with identical catalog state to verify full status+body parity.
    let single_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.join("single_server_db"))).expect("open single db"),
    );
    single_db
        .set_api_key(vec!["key_admin".into()])
        .expect("set single db admin api key");

    let (_leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let level_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(0).is_ok_and(|s| {
                s.apply_level == target_level
                    && s.last_applied >= s.commit_index
                    && s.commit_index >= 1
            })
        }) {
            break;
        }
        assert!(
            Instant::now() < level_deadline,
            "level {target_level}: replicas did not converge to apply_level={target_level}: {:?}",
            nodes.iter().map(|n| n.shard_status(0)).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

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

    // Replicate roles and policies through Raft so all 3 replicas (and single_db) share identical RBAC state.
    for ddl in [
        "CREATE ROLE w WRITE API_KEY 'k_w'",
        "CREATE ROLE r_acme WRITE API_KEY 'k_acme'",
        "GRANT ALL ON spans TO r_acme",
        "CREATE POLICY p_acme ON spans FOR r_acme USING (tenant_id = 'acme')",
    ] {
        let r = router
            .propose_ddl_quorum(0, ddl.into(), None, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("level {target_level}: DDL `{ddl}` failed: {e}"));
        wait_all_replicas_applied(&nodes, r.index, Duration::from_secs(5));
        single_db
            .query(ddl)
            .unwrap_or_else(|e| panic!("level {target_level}: single_db DDL `{ddl}` failed: {e}"));
    }

    let json_headers = |api_key: &str| {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), api_key.to_string());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let leader_log_len = || {
        let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        nodes[l_idx].shard_status(0).expect("leader status").log_len
    };
    let assert_all_healthy = |ctx: &str| {
        for (i, db) in dbs.iter().enumerate() {
            assert!(
                !db.is_multi_raft_apply_halted(),
                "level {target_level} ({ctx}): replica {i} halted"
            );
            let st = nodes[i].shard_status(0).expect("status");
            assert_eq!(
                st.apply_error_count, 0,
                "level {target_level} ({ctx}): replica {i} recorded apply error: {:?}",
                st.last_apply_error
            );
        }
    };
    let assert_propose_matches_single_server =
        |label: &str,
         expected_status: u16,
         method: &str,
         path: &str,
         query: &str,
         body: &[u8],
         headers: &BTreeMap<String, String>| {
            let log_before = leader_log_len();
            let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
            let leader_addr = nodes[l_idx].addr().to_string();
            let (propose_status, propose_body) =
                post_raw_propose_local_http_write(&leader_addr, method, path, query, body, headers);
            let (single_status, single_body) =
                single_server_http_request(&single_db, method, path, query, body, headers);
            assert_eq!(
                single_status, expected_status,
                "level {target_level} [{label}]: single-server status mismatch (body={single_body})"
            );
            assert_eq!(
                propose_status, expected_status,
                "level {target_level} [{label}]: /raft/group/0/propose status mismatch (propose={propose_body}, single={single_body})"
            );
            if expected_status == 400 || expected_status == 403 {
                assert_eq!(
                    propose_body, single_body,
                    "level {target_level} [{label}]: /raft/group/0/propose {expected_status} body diverged from single-server handler"
                );
            } else if expected_status == 404 {
                let p_json = trajectdb::codec::json::parse(&propose_body).unwrap_or_else(|e| {
                    panic!("level {target_level} [{label}]: invalid JSON from /propose: {e}: {propose_body}")
                });
                assert_eq!(
                    p_json.get("error_class").and_then(|v| v.as_str()),
                    Some("deterministic_client"),
                    "level {target_level} [{label}]: 404 from /propose must set error_class=deterministic_client, got {propose_body}"
                );
                let p_err = p_json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("level {target_level} [{label}]: missing error in {propose_body}"));
                let expected_not_found = DbError::NotFound(p_err.to_string()).to_string();
                let is_otlp_pb = path == "/v1/traces"
                    && headers
                        .get("content-type")
                        .is_some_and(|ct| ct.to_ascii_lowercase().contains("protobuf"));
                if is_otlp_pb {
                    assert!(
                        single_body.contains(&expected_not_found),
                        "level {target_level} [{label}]: single-server OTLP protobuf 404 status body did not contain `{expected_not_found}`: {single_body:?}"
                    );
                } else {
                    let s_json = trajectdb::codec::json::parse(&single_body).unwrap_or_else(|e| {
                        panic!("level {target_level} [{label}]: invalid JSON from single server: {e}: {single_body}")
                    });
                    let s_err = s_json
                        .get("error")
                        .and_then(|v| v.as_str())
                        .unwrap_or_else(|| panic!("level {target_level} [{label}]: missing error in {single_body}"));
                    assert_eq!(
                        expected_not_found,
                        s_err,
                        "level {target_level} [{label}]: 404 error text diverged from single-server handler"
                    );
                }
            }
            assert_eq!(
                leader_log_len(),
                log_before,
                "level {target_level} [{label}]: log_len grew on {expected_status} refusal"
            );
            assert_all_healthy(label);
        };
    let assert_next_span_replicates = |ctx: &str| {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"probe_{ctx}","tenant_id":"acme"}}"#
        );
        let r = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/spans".into(),
                String::new(),
                body.as_bytes(),
                json_headers("key_admin"),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("level {target_level} ({ctx}): probe span failed: {e}"));
        assert_eq!(
            r.http_status,
            Some(201),
            "level {target_level} ({ctx}): probe status"
        );
        wait_all_replicas_applied(&nodes, r.index, Duration::from_secs(5));
        assert_all_healthy(ctx);
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
                ),
                1,
                "level {target_level} ({ctx}): probe span missing on replica {i}"
            );
        }
    };

    // --- Trigger A: 403 tenant/spans-read refusals (exact /propose vs single-server body parity, log_len unchanged) ---
    let log_len_before_a = leader_log_len();
    let sample_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"call"}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let rollup_body =
        br#"{"name":"r1","bucket_secs":60,"group_by":["service"],"metrics":[{"op":"count"}]}"#;
    let rollup_foreign_body = br#"{"name":"r1","tenant":"other","bucket_secs":60,"group_by":["service"],"metrics":[{"op":"count"}]}"#;
    let prio_body = br#"{"updates":[{"sample_id":"s1","priority":1.5}]}"#;
    let prio_foreign_body = br#"{"tenant":"other","updates":[{"sample_id":"s1","priority":1.5}]}"#;

    type TriggerACase<'a> = (&'a str, &'a str, &'a str, &'a str, &'a [u8], &'a str);
    let trigger_a_cases: Vec<TriggerACase<'_>> = vec![
        (
            "w create branch",
            "POST",
            "/api/v1/branches",
            "",
            br#"{"name":"exp1"}"#,
            "k_w",
        ),
        (
            "r_acme foreign tenant create branch",
            "POST",
            "/api/v1/branches",
            "",
            br#"{"name":"exp1","tenant":"other"}"#,
            "k_acme",
        ),
        (
            "w merge branch",
            "POST",
            "/api/v1/branches/merge",
            "",
            br#"{"source":"exp1","target":"main"}"#,
            "k_w",
        ),
        (
            "r_acme foreign tenant merge branch",
            "POST",
            "/api/v1/branches/merge",
            "",
            br#"{"source":"exp1","target":"main","tenant":"other"}"#,
            "k_acme",
        ),
        (
            "w branch spans",
            "POST",
            "/api/v1/branches/exp1/spans",
            "",
            sample_span.as_bytes(),
            "k_w",
        ),
        (
            "w create rollup",
            "POST",
            "/api/v1/streaming/rollups",
            "",
            rollup_body,
            "k_w",
        ),
        (
            "r_acme foreign tenant create rollup",
            "POST",
            "/api/v1/streaming/rollups",
            "",
            rollup_foreign_body,
            "k_acme",
        ),
        (
            "w drop rollup",
            "DELETE",
            "/api/v1/streaming/rollups/r1",
            "",
            b"",
            "k_w",
        ),
        (
            "r_acme foreign tenant drop rollup",
            "DELETE",
            "/api/v1/streaming/rollups/r1",
            "tenant=other",
            b"",
            "k_acme",
        ),
        (
            "w training priorities",
            "POST",
            "/api/v1/training/per/priorities",
            "",
            prio_body,
            "k_w",
        ),
        (
            "r_acme foreign tenant training priorities",
            "POST",
            "/api/v1/training/per/priorities",
            "",
            prio_foreign_body,
            "k_acme",
        ),
        (
            "r_acme non-admin drop branch",
            "POST",
            "/api/v1/branches/drop",
            "",
            br#"{"name":"exp1"}"#,
            "k_acme",
        ),
    ];
    for (label, method, path, query, body, key) in trigger_a_cases {
        let hdrs = json_headers(key);
        assert_propose_matches_single_server(label, 403, method, path, query, body, &hdrs);
        let res = router.propose_local_http_write_quorum(
            0,
            method.into(),
            path.into(),
            query.into(),
            body,
            hdrs,
            None,
            Duration::from_secs(5),
        );
        match res {
            Err(DbError::PermissionDenied(_)) => {}
            other => {
                panic!("level {target_level} [{label}]: expected 403 PermissionDenied, got {other:?}")
            }
        }
        assert_eq!(
            leader_log_len(),
            log_len_before_a,
            "level {target_level} [{label}]: log_len grew on 403 refusal"
        );
        assert_all_healthy(label);
    }
    assert_next_span_replicates("after_trigger_a");

    // --- Trigger A2: invalid branch/policy/rollup inputs carrying "permission denied" ---
    // Client validation errors echoing "permission denied" return HTTP 400 with exact
    // single-server status+body parity and are refused before the log so v1.13.2 followers never
    // receive them.
    type PermDeniedNameCase<'a> = (&'a str, &'a str, &'a str, &'a str, &'a [u8], &'a str);
    let perm_denied_name_cases: Vec<PermDeniedNameCase<'_>> = vec![
        (
            "create branch without parent named permission denied",
            "POST",
            "/api/v1/branches",
            "",
            br#"{"name":"permission denied"}"#,
            "key_admin",
        ),
        (
            "r_acme create branch without parent named permission denied",
            "POST",
            "/api/v1/branches",
            "",
            br#"{"name":"permission denied"}"#,
            "k_acme",
        ),
        (
            "create branch with parent named permission denied",
            "POST",
            "/api/v1/branches",
            "",
            br#"{"name":"ok_child","parent":"permission denied"}"#,
            "key_admin",
        ),
        (
            "merge branch with policy permission denied",
            "POST",
            "/api/v1/branches/merge",
            "",
            br#"{"source":"exp1","target":"main","policy":"permission denied"}"#,
            "key_admin",
        ),
        (
            "delete branch path permission denied",
            "DELETE",
            "/api/v1/branches/permission%20denied",
            "",
            b"",
            "key_admin",
        ),
        (
            "delete branch path permission denied with if_exists",
            "DELETE",
            "/api/v1/branches/permission%20denied",
            "if_exists=true",
            b"",
            "key_admin",
        ),
        (
            "post drop branch permission denied with if_exists",
            "POST",
            "/api/v1/branches/drop",
            "",
            br#"{"name":"permission denied","if_exists":true}"#,
            "key_admin",
        ),
        (
            "create rollup with metric permission denied",
            "POST",
            "/api/v1/streaming/rollups",
            "",
            br#"{"name":"r_perm_metric","bucket_secs":60,"metrics":["permission denied"]}"#,
            "key_admin",
        ),
    ];
    for (label, method, path, query, body, key) in perm_denied_name_cases {
        assert_propose_matches_single_server(
            label,
            400,
            method,
            path,
            query,
            body,
            &json_headers(key),
        );
    }
    assert_next_span_replicates("after_perm_denied_names");

    // --- Trigger B: 404 missing branch/parent/rollup refusals as admin (exact parity, log_len unchanged) ---
    let log_len_before_b = leader_log_len();
    let batch_array_body = format!("[{sample_span}]");
    let batch_obj_body = format!(r#"{{"branch":"typo","spans":[{sample_span}]}}"#);
    let batch_obj_unicode_body = format!(r#"{{"\u0062ranch":"typo","spans":[{sample_span}]}}"#);
    let single_span_body_branch = format!(
        r#"{{"branch":"typo","trace_id":"{}","span_id":"{}","name":"call_body_br"}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    let single_span_unicode_branch = format!(
        r#"{{"\u0062ranch":"typo","trace_id":"{}","span_id":"{}","name":"call_u_br"}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );

    type TriggerBCase<'a> = (&'a str, &'a str, &'a str, &'a str, &'a [u8]);
    let trigger_b_cases: Vec<TriggerBCase<'_>> = vec![
        (
            "admin merge missing source",
            "POST",
            "/api/v1/branches/merge",
            "",
            br#"{"source":"typo","target":"main"}"#,
        ),
        (
            "admin merge missing target",
            "POST",
            "/api/v1/branches/merge",
            "",
            br#"{"source":"main","target":"typo"}"#,
        ),
        (
            "admin create branch missing parent",
            "POST",
            "/api/v1/branches",
            "",
            br#"{"name":"child","parent":"typo"}"#,
        ),
        (
            "admin post drop missing branch",
            "POST",
            "/api/v1/branches/drop",
            "",
            br#"{"name":"typo","if_exists":false}"#,
        ),
        (
            "admin delete missing branch",
            "DELETE",
            "/api/v1/branches/typo",
            "",
            b"",
        ),
        (
            "admin write spans missing branch path",
            "POST",
            "/api/v1/branches/typo/spans",
            "",
            sample_span.as_bytes(),
        ),
        (
            "admin write spans missing branch query",
            "POST",
            "/api/v1/spans",
            "branch=typo",
            sample_span.as_bytes(),
        ),
        (
            "admin write spans missing branch in JSON body",
            "POST",
            "/api/v1/spans",
            "",
            single_span_body_branch.as_bytes(),
        ),
        (
            "admin write spans missing branch via JSON unicode escape",
            "POST",
            "/api/v1/spans",
            "",
            single_span_unicode_branch.as_bytes(),
        ),
        (
            "admin write spans/batch object with branch key",
            "POST",
            "/api/v1/spans/batch",
            "",
            batch_obj_body.as_bytes(),
        ),
        (
            "admin write spans/batch object with unicode-escaped branch key",
            "POST",
            "/api/v1/spans/batch",
            "",
            batch_obj_unicode_body.as_bytes(),
        ),
        (
            "admin delete missing rollup",
            "DELETE",
            "/api/v1/streaming/rollups/typo",
            "",
            b"",
        ),
    ];
    for (label, method, path, query, body) in trigger_b_cases {
        let hdrs = json_headers("key_admin");
        assert_propose_matches_single_server(label, 404, method, path, query, body, &hdrs);
        let res = router.propose_local_http_write_quorum(
            0,
            method.into(),
            path.into(),
            query.into(),
            body,
            hdrs,
            None,
            Duration::from_secs(5),
        );
        match res {
            Err(DbError::NotFound(_)) => {}
            other => {
                panic!("level {target_level} [{label}]: expected 404 NotFound, got {other:?}")
            }
        }
        assert_eq!(
            leader_log_len(),
            log_len_before_b,
            "level {target_level} [{label}]: log_len grew on 404 refusal"
        );
        assert_all_healthy(label);
    }

    // JSON array on `/api/v1/spans/batch` with `x-trajectdb-branch` header -> 404, parity, log unchanged.
    let mut batch_hdr_branch = json_headers("key_admin");
    batch_hdr_branch.insert("x-trajectdb-branch".into(), "typo".into());
    assert_propose_matches_single_server(
        "spans/batch JSON array with x-trajectdb-branch header",
        404,
        "POST",
        "/api/v1/spans/batch",
        "",
        batch_array_body.as_bytes(),
        &batch_hdr_branch,
    );
    assert_next_span_replicates("after_trigger_b");

    // --- Unreadable/malformed JSON passes through untouched to normal handler 400 ---
    let r_bad_json = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            b"{not-valid-json",
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("malformed JSON should pass through to handler 400");
    assert_eq!(r_bad_json.http_status, Some(400));
    wait_all_replicas_applied(&nodes, r_bad_json.index, Duration::from_secs(5));
    assert_all_healthy("malformed_json");

    // --- Still accepted: role with row policy creates, writes, and merges its branch ---
    let r_br_create = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            br#"{"name":"acme_exp"}"#,
            json_headers("k_acme"),
            None,
            Duration::from_secs(5),
        )
        .expect("r_acme create branch");
    assert_eq!(r_br_create.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_br_create.index, Duration::from_secs(5));
    let (single_br_st, single_br_body) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/branches",
        "",
        br#"{"name":"acme_exp"}"#,
        &json_headers("k_acme"),
    );
    assert_eq!(single_br_st, 201, "single_db create acme_exp: {single_br_body}");

    // Row policy refusing a span on an existing branch (and a missing branch) -> 403 with exact parity.
    let foreign_rls_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"foreign_rls_op","tenant_id":"other"}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    assert_propose_matches_single_server(
        "r_acme row policy refuses span on existing branch",
        403,
        "POST",
        "/api/v1/branches/acme_exp/spans",
        "",
        foreign_rls_span.as_bytes(),
        &json_headers("k_acme"),
    );
    assert_propose_matches_single_server(
        "r_acme row policy refuses span on missing branch",
        403,
        "POST",
        "/api/v1/branches/typo/spans",
        "",
        foreign_rls_span.as_bytes(),
        &json_headers("k_acme"),
    );

    let acme_tid = TraceId::new_random().to_hex();
    let acme_sid = SpanId::new_random().to_hex();
    let acme_span_body = format!(
        r#"{{"trace_id":"{acme_tid}","span_id":"{acme_sid}","name":"acme_branch_op","tenant_id":"acme"}}"#
    );
    let r_br_span = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches/acme_exp/spans".into(),
            String::new(),
            acme_span_body.as_bytes(),
            json_headers("k_acme"),
            None,
            Duration::from_secs(5),
        )
        .expect("r_acme write branch span");
    assert_eq!(r_br_span.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_br_span.index, Duration::from_secs(5));

    let r_br_merge = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches/merge".into(),
            String::new(),
            br#"{"source":"acme_exp","target":"main"}"#,
            json_headers("k_acme"),
            None,
            Duration::from_secs(5),
        )
        .expect("r_acme merge branch");
    assert_eq!(r_br_merge.http_status, Some(200));
    wait_all_replicas_applied(&nodes, r_br_merge.index, Duration::from_secs(5));
    assert_all_healthy("r_acme_branch_lifecycle");
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(
                db,
                &format!("SELECT count() FROM spans WHERE trace_id = '{acme_tid}'")
            ),
            1,
            "level {target_level}: merged acme_exp span missing on replica {i}"
        );
    }

    // --- Cross-tenant rollup drop (with and without if_exists) refused with 403 before log ---
    let other_rollup_create = br#"{"name":"other_rv","tenant":"other","bucket_secs":60,"group_by":["service"],"metrics":[{"op":"count"}]}"#;
    let r_other_rollup = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/streaming/rollups".into(),
            String::new(),
            other_rollup_create,
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("admin create other tenant rollup");
    assert_eq!(r_other_rollup.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_other_rollup.index, Duration::from_secs(5));
    let (single_rv_st, single_rv_body) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/streaming/rollups",
        "",
        other_rollup_create,
        &json_headers("key_admin"),
    );
    assert_eq!(single_rv_st, 201, "single_db create other_rv: {single_rv_body}");

    for query in ["", "if_exists=true"] {
        assert_propose_matches_single_server(
            &format!("cross_tenant_rollup_drop({query})"),
            403,
            "DELETE",
            "/api/v1/streaming/rollups/other_rv",
            query,
            b"",
            &json_headers("k_acme"),
        );
    }

    // --- OTLP branch write to missing branch (plain JSON, gzip JSON, protobuf) -> 404 before log ---
    let otlp_body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"otlp_br","startTimeUnixNano":"1000","endTimeUnixNano":"2000"}}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    );
    assert_propose_matches_single_server(
        "otlp_json_missing_branch",
        404,
        "POST",
        "/v1/traces",
        "branch=typo",
        otlp_body.as_bytes(),
        &json_headers("key_admin"),
    );

    let otlp_gzip_body = gzip_bytes(otlp_body.as_bytes());
    let mut otlp_gzip_hdrs = json_headers("key_admin");
    otlp_gzip_hdrs.insert("content-encoding".into(), "gzip".into());
    assert_propose_matches_single_server(
        "otlp_gzip_missing_branch",
        404,
        "POST",
        "/v1/traces",
        "branch=typo",
        &otlp_gzip_body,
        &otlp_gzip_hdrs,
    );

    let otlp_pb_body = sample_otlp_protobuf_bytes("otlp_pb_br");
    let mut otlp_pb_hdrs = BTreeMap::new();
    otlp_pb_hdrs.insert("x-api-key".into(), "key_admin".into());
    otlp_pb_hdrs.insert("content-type".into(), "application/x-protobuf".into());
    otlp_pb_hdrs.insert("x-trajectdb-branch".into(), "typo".into());
    assert_propose_matches_single_server(
        "otlp_protobuf_missing_branch",
        404,
        "POST",
        "/v1/traces",
        "",
        &otlp_pb_body,
        &otlp_pb_hdrs,
    );

    // --- Still accepted: if_exists=true on missing rollup and missing branch ---
    let r_rollup_if_exists = router
        .propose_local_http_write_quorum(
            0,
            "DELETE".into(),
            "/api/v1/streaming/rollups/typo".into(),
            "if_exists=true".into(),
            b"",
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("DELETE rollup if_exists=true");
    assert_eq!(r_rollup_if_exists.http_status, Some(200));
    wait_all_replicas_applied(&nodes, r_rollup_if_exists.index, Duration::from_secs(5));

    let r_br_if_exists = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches/drop".into(),
            String::new(),
            br#"{"name":"typo","if_exists":true}"#,
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("POST branches/drop if_exists=true");
    assert_eq!(r_br_if_exists.http_status, Some(200));
    wait_all_replicas_applied(&nodes, r_br_if_exists.index, Duration::from_secs(5));
    assert_all_healthy("if_exists");

    // --- Still accepted: repeated drop with Idempotency-Key replays cached 200 ---
    let r_mk_idemp = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            br#"{"name":"exp_idemp_drop"}"#,
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("create exp_idemp_drop");
    assert_eq!(r_mk_idemp.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_mk_idemp.index, Duration::from_secs(5));

    let mut idemp_hdrs = json_headers("key_admin");
    idemp_hdrs.insert(
        "idempotency-key".into(),
        format!("br-drop-repeat-l{target_level}"),
    );
    let r_drop1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches/drop".into(),
            String::new(),
            br#"{"name":"exp_idemp_drop","if_exists":false}"#,
            idemp_hdrs.clone(),
            None,
            Duration::from_secs(5),
        )
        .expect("first idempotent branch drop");
    assert_eq!(r_drop1.http_status, Some(200));
    wait_all_replicas_applied(&nodes, r_drop1.index, Duration::from_secs(5));

    let log_len_after_drop1 = leader_log_len();
    let r_drop2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches/drop".into(),
            String::new(),
            br#"{"name":"exp_idemp_drop","if_exists":false}"#,
            idemp_hdrs,
            None,
            Duration::from_secs(5),
        )
        .expect("repeated idempotent branch drop must replay cached 200");
    assert_eq!(r_drop2.http_status, Some(200));
    assert_eq!(r_drop2.index, r_drop1.index);
    assert_eq!(leader_log_len(), log_len_after_drop1);

    let mut fresh_idemp_hdrs = json_headers("key_admin");
    fresh_idemp_hdrs.insert(
        "idempotency-key".into(),
        format!("br-drop-fresh-l{target_level}"),
    );
    match router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/branches/drop".into(),
        String::new(),
        br#"{"name":"exp_idemp_drop","if_exists":false}"#,
        fresh_idemp_hdrs,
        None,
        Duration::from_secs(5),
    ) {
        Err(DbError::NotFound(_)) => {}
        other => panic!(
            "level {target_level}: fresh drop of dropped branch expected 404, got {other:?}"
        ),
    }
    assert_eq!(leader_log_len(), log_len_after_drop1);

    // --- Fresh Idempotency-Key receiving a pre-check 404 releases its in-flight slot ---
    let mut slot_hdrs = json_headers("key_admin");
    slot_hdrs.insert(
        "idempotency-key".into(),
        format!("br-slot-release-l{target_level}"),
    );
    match router.propose_local_http_write_quorum(
        0,
        "POST".into(),
        "/api/v1/branches/drop".into(),
        String::new(),
        br#"{"name":"exp_slot_release","if_exists":false}"#,
        slot_hdrs.clone(),
        None,
        Duration::from_secs(5),
    ) {
        Err(DbError::NotFound(_)) => {}
        other => panic!(
            "level {target_level}: drop of missing exp_slot_release expected 404, got {other:?}"
        ),
    }
    assert_eq!(leader_log_len(), log_len_after_drop1);

    let r_mk_slot = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            br#"{"name":"exp_slot_release"}"#,
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("create exp_slot_release");
    assert_eq!(r_mk_slot.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_mk_slot.index, Duration::from_secs(5));

    let r_retry_slot = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches/drop".into(),
            String::new(),
            br#"{"name":"exp_slot_release","if_exists":false}"#,
            slot_hdrs,
            None,
            Duration::from_secs(5),
        )
        .expect("retrying same Idempotency-Key after pre-check 404 must succeed, not 409 InFlight");
    assert_eq!(r_retry_slot.http_status, Some(200));
    wait_all_replicas_applied(&nodes, r_retry_slot.index, Duration::from_secs(5));

    assert_next_span_replicates("final");

    for n in &nodes {
        n.stop();
    }
    drop(single_db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_branch_rollup_priority_precheck_level_1() {
    run_branch_rollup_priority_leader_precheck_at_level(1);
}

#[test]
fn test_multiraft_branch_rollup_priority_precheck_level_2() {
    run_branch_rollup_priority_leader_precheck_at_level(2);
}

#[test]
fn test_multiraft_branch_rollup_priority_precheck_level_3() {
    run_branch_rollup_priority_leader_precheck_at_level(3);
}

#[test]
fn test_multiraft_level1_lww_collision_does_not_mask_branch_precheck() {
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::model::ids::{SpanId, TraceId};

    let dir = make_temp_dir("l1_lww_collision_branch_precheck");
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
            TrajectDb::open(DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id()))))
                .expect("open db"),
        );
        db.set_api_key(vec!["key_admin".into()])
            .expect("set admin api key");
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 35;
        // Mixed-version cluster: voter 3 caps the shard at apply level 1 while upgraded nodes 1 & 2
        // support APPLY_LEVEL_MAX so the leader enforces the level-1 LWW 503 mixed-version gate.
        if node.node_id() == 3 {
            scfg.election_timeout_ms = 2_500;
            scfg.apply_level_max_override = Some(1);
        } else {
            scfg.election_timeout_ms = 260;
        }
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
    }

    let single_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.join("single_server_db"))).expect("open single db"),
    );
    single_db
        .set_api_key(vec!["key_admin".into()])
        .expect("set single db admin api key");

    let (_leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let level_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(0).is_ok_and(|s| {
                s.apply_level == 1 && s.last_applied >= s.commit_index && s.commit_index >= 1
            })
        }) {
            break;
        }
        assert!(
            Instant::now() < level_deadline,
            "level-1 cluster did not converge: {:?}",
            nodes.iter().map(|n| n.shard_status(0)).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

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

    for ddl in [
        "CREATE ROLE w WRITE API_KEY 'k_w'",
        "GRANT WRITE ON spans TO w",
        "CREATE ROLE r_acme WRITE API_KEY 'k_acme'",
        "GRANT ALL ON spans TO r_acme",
        "CREATE POLICY p_acme ON spans FOR r_acme USING (tenant_id = 'acme')",
    ] {
        let r = router
            .propose_ddl_quorum(0, ddl.into(), None, Duration::from_secs(5))
            .expect("setup DDL");
        wait_all_replicas_applied(&nodes, r.index, Duration::from_secs(5));
        single_db.query(ddl).expect("single_db setup DDL");
    }

    let json_headers = |api_key: &str| {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), api_key.to_string());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let leader_log_len = || {
        let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        nodes[l_idx].shard_status(0).expect("leader status").log_len
    };
    let assert_all_healthy = |ctx: &str| {
        for (i, db) in dbs.iter().enumerate() {
            assert!(
                !db.is_multi_raft_apply_halted(),
                "level-1 LWW ({ctx}): replica {i} halted"
            );
            let st = nodes[i].shard_status(0).expect("status");
            assert_eq!(st.apply_error_count, 0, "level-1 LWW ({ctx}): replica {i} error");
        }
    };

    // Seed live span (T, S, _version=1) on `main`.
    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let seed_body = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"orig_v1","_version":1,"tenant_id":"acme"}}"#
    );
    let r_seed = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans".into(),
            "dedup_span_id=true".into(),
            seed_body.as_bytes(),
            json_headers("key_admin"),
            None,
            Duration::from_secs(5),
        )
        .expect("seed live span on main");
    assert_eq!(r_seed.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_seed.index, Duration::from_secs(5));
    let (s_st, s_b) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true",
        seed_body.as_bytes(),
        &json_headers("key_admin"),
    );
    assert_eq!(s_st, 201, "single_db seed span: {s_b}");

    let log_len_before = leader_log_len();
    let colliding_body = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"changed_v1","_version":1,"tenant_id":"acme"}}"#
    );
    let colliding_unicode_branch_body = format!(
        r#"{{"\u0062ranch":"typo","trace_id":"{tid}","span_id":"{sid}","name":"changed_v1","_version":1,"tenant_id":"acme"}}"#
    );

    // Positive control: on `main` (no branch), colliding (T, S, _version=1) triggers the level-1 LWW 503 gate.
    let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let leader_addr = nodes[l_idx].addr().to_string();
    let (ctrl_st, ctrl_body) = post_raw_propose_local_http_write(
        &leader_addr,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true",
        colliding_body.as_bytes(),
        &json_headers("key_admin"),
    );
    assert_eq!(
        ctrl_st, 503,
        "positive control: colliding equal-version write on main must hit level-1 LWW 503 gate, got {ctrl_body}"
    );
    assert_eq!(leader_log_len(), log_len_before);

    // Regression 1: admin colliding (T, S, _version=1) with branch=typo returns 404 (NOT 503), log unchanged.
    let (adm_st, adm_body) = post_raw_propose_local_http_write(
        &leader_addr,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true&branch=typo",
        colliding_body.as_bytes(),
        &json_headers("key_admin"),
    );
    let (adm_single_st, adm_single_body) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true&branch=typo",
        colliding_body.as_bytes(),
        &json_headers("key_admin"),
    );
    assert_eq!(adm_st, 404, "admin colliding branch=typo must return 404, got {adm_body}");
    assert_eq!(adm_single_st, 404);
    let adm_p_json = trajectdb::codec::json::parse(&adm_body).expect("parse propose 404");
    let adm_s_json = trajectdb::codec::json::parse(&adm_single_body).expect("parse single 404");
    assert_eq!(
        adm_p_json.get("error_class").and_then(|v| v.as_str()),
        Some("deterministic_client")
    );
    assert_eq!(
        DbError::NotFound(
            adm_p_json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string()
        )
        .to_string(),
        adm_s_json.get("error").and_then(|v| v.as_str()).unwrap()
    );
    assert_eq!(leader_log_len(), log_len_before);
    assert_all_healthy("admin_colliding_branch_typo");

    // Regression 2: admin colliding (T, S, _version=1) with unicode-escaped `\u0062ranch` returns 404 (NOT 503).
    let (uni_st, uni_body) = post_raw_propose_local_http_write(
        &leader_addr,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true",
        colliding_unicode_branch_body.as_bytes(),
        &json_headers("key_admin"),
    );
    assert_eq!(
        uni_st, 404,
        "admin colliding unicode branch must return 404, got {uni_body}"
    );
    assert_eq!(leader_log_len(), log_len_before);
    assert_all_healthy("admin_colliding_unicode_branch");

    // Regression 3: non-admin writer `w` (no spans SELECT) colliding (T, S, _version=1) returns 403 (NOT 503).
    let (w_st, w_body) = post_raw_propose_local_http_write(
        &leader_addr,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true&branch=typo",
        colliding_body.as_bytes(),
        &json_headers("k_w"),
    );
    let (w_single_st, w_single_body) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true&branch=typo",
        colliding_body.as_bytes(),
        &json_headers("k_w"),
    );
    assert_eq!(w_st, 403, "writer w colliding branch=typo must return 403, got {w_body}");
    assert_eq!(w_single_st, 403);
    assert_eq!(w_body, w_single_body);
    assert_eq!(leader_log_len(), log_len_before);
    assert_all_healthy("writer_w_colliding_branch_typo");

    // Regression 4: `r_acme` with foreign tenant=other (no body tenant_id override) colliding (T, S, _version=1) returns 403 (NOT 503).
    let colliding_no_body_tenant = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"changed_v1","_version":1}}"#
    );
    let (acme_st, acme_body) = post_raw_propose_local_http_write(
        &leader_addr,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true&branch=typo&tenant=other",
        colliding_no_body_tenant.as_bytes(),
        &json_headers("k_acme"),
    );
    let (acme_single_st, acme_single_body) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/spans",
        "dedup_span_id=true&branch=typo&tenant=other",
        colliding_no_body_tenant.as_bytes(),
        &json_headers("k_acme"),
    );
    assert_eq!(
        acme_st, 403,
        "r_acme foreign tenant colliding branch=typo must return 403, got {acme_body}"
    );
    assert_eq!(acme_single_st, 403);
    assert_eq!(acme_body, acme_single_body);
    assert_eq!(leader_log_len(), log_len_before);
    assert_all_healthy("r_acme_foreign_colliding_branch_typo");

    for n in &nodes {
        n.stop();
    }
    drop(single_db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_follower_without_role_still_halts_on_committed_branch_write() {
    let dir = make_temp_dir("follower_missing_role_halts");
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
        let db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        db.set_api_key(vec!["key_admin".into()])
            .expect("set admin api key");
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

    // Replicate role `w` with spans read/write + RLS so the leader admits its branch write into the log.
    for ddl in [
        "CREATE ROLE w WRITE API_KEY 'k_w'",
        "GRANT ALL ON spans TO w",
        "CREATE POLICY p_w ON spans FOR w USING (tenant_id = 'acme')",
    ] {
        let r = router
            .propose_ddl_quorum(0, ddl.into(), None, Duration::from_secs(5))
            .expect("setup DDL");
        wait_all_replicas_applied(&nodes, r.index, Duration::from_secs(5));
    }

    // Remove role `w` locally from one follower to simulate catalog divergence on a committed log entry.
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower index");
    dbs[f2_idx]
        .drop_role("w")
        .expect("drop role w on follower f2");

    let mut hdrs = BTreeMap::new();
    hdrs.insert("x-api-key".into(), "k_w".into());
    hdrs.insert("content-type".into(), "application/json".into());
    let r_br = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            br#"{"name":"exp_committed"}"#,
            hdrs,
            None,
            Duration::from_secs(5),
        )
        .expect("leader admits authorized role w branch write");
    assert_eq!(r_br.http_status, Some(201));

    // Follower f2 (missing role `w`) must halt apply rather than skipping the committed entry.
    let halt_deadline = Instant::now() + Duration::from_secs(3);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(
            Instant::now() < halt_deadline,
            "follower f2 without role `w` did not halt on committed branch write (status={:?})",
            nodes[f2_idx].shard_status(0)
        );
        std::thread::sleep(Duration::from_millis(15));
    }
    let st = nodes[f2_idx].shard_status(0).expect("f2 status");
    assert!(
        st.apply_error_count >= 1,
        "halted follower f2 must record apply_error_count >= 1, got {st:?}"
    );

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
        use trajectdb::security::{RlsPolicy, RoleDef};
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

fn spawn_three_node_geo_shard_at_level_with_delay(
    tag: &str,
    region_id: &str,
    target_level: u32,
    auto_snapshot_repair_delay_ms: u64,
    install_initial_policies: bool,
) -> (
    PathBuf,
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    use std::collections::HashSet;
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let dir = make_temp_dir(tag);
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())))
            .with_region_id(region_id);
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
        if install_initial_policies {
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
        }
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}/shard_0", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 100;
        scfg.election_timeout_ms = 1000;
        scfg.auto_snapshot_repair_delay_ms = auto_snapshot_repair_delay_ms;
        scfg.apply_level_max_override = Some(target_level);
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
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
    let _ = router.discover_leader(0);

    let settle_dl = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let lc = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = lc
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == target_level && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_dl,
            "shard did not settle at apply level {target_level}: {statuses:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (dir, nodes, dbs, router)
}

fn exec_admin_sql_direct(db: &TrajectDb, api_key: &str, sql: &str) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    headers.insert("x-api-key".into(), api_key.to_string());
    let body = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    );
    let resp = trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers,
            body: body.into_bytes(),
        },
    );
    let resp_body = String::from_utf8_lossy(&resp.body);
    assert_eq!(
        resp.status, 200,
        "admin SQL `{sql}` failed with HTTP {}: {resp_body}",
        resp.status
    );
}

#[test]
fn test_multiraft_level3_region_whole_request_refusals_do_not_halt() {
    use trajectdb::cluster::apply_results::apply_results_mismatch_total;
    use trajectdb::codec::base64::base64_decode;
    use trajectdb::model::ids::{SpanId, TraceId};

    let (dir, nodes, dbs, router) = spawn_three_node_geo_shard_at_level_with_delay(
        "region_whole_req_l3",
        "us-east-1",
        3,
        60_000,
        true,
    );

    let admin_headers = |ct: &str| {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), ct.to_string()),
        ])
    };
    let leader_commit = || {
        let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        nodes[l_idx].shard_status(0).unwrap().commit_index
    };
    let assert_all_ready_and_clean = |ctx: &str, expect_no_snapshot: bool| {
        let target = leader_commit();
        wait_all_replicas_applied(&nodes, target, Duration::from_secs(8));
        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).unwrap();
            assert!(
                !dbs[i].is_multi_raft_apply_halted()
                    && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
                "{ctx}: replica {i} halted unexpectedly: {st:?}"
            );
            assert!(
                st.last_apply_error.is_none(),
                "{ctx}: replica {i} recorded apply error: {st:?}"
            );
            assert!(
                st.apply_results_mismatch_peers.is_empty(),
                "{ctx}: replica {i} reported apply mismatch: {st:?}"
            );
            if expect_no_snapshot {
                assert_eq!(
                    st.snapshot_index, 0,
                    "{ctx}: replica {i} installed unexpected snapshot copy: {st:?}"
                );
            }
            let readyz = trajectdb::server::routes::handle_request(
                &dbs[i],
                &trajectdb::server::http::HttpRequest {
                    method: "GET".into(),
                    path: "/readyz".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: Vec::new(),
                },
            );
            assert_eq!(
                readyz.status,
                200,
                "{ctx}: replica {i} /readyz returned {}: {}",
                readyz.status,
                String::from_utf8_lossy(&readyz.body)
            );
        }
    };
    let assert_probe_tenant_a_replicates = |ctx: &str| {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let name = format!("probe_a_{ctx}");
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{name}","attributes":{{"tenant_id":"tenant_a"}}}}"#
        );
        let r = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/spans".into(),
                String::new(),
                body.as_bytes(),
                admin_headers("application/json"),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("{ctx}: probe tenant_a span failed: {e:?}"));
        assert_eq!(r.http_status, Some(201), "{ctx}: probe tenant_a status");
        wait_all_replicas_applied(&nodes, r.index, Duration::from_secs(8));
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
                ),
                1,
                "{ctx}: probe tenant_a span missing on replica {i}"
            );
        }
        assert_all_ready_and_clean(ctx, true);
    };
    let assert_whole_http_refused_403 = |ctx: &str,
                                         path: &str,
                                         query: &str,
                                         content_type: &str,
                                         body: &[u8],
                                         absent_trace_ids: &[String]| {
        let before = leader_commit();
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                path.to_string(),
                query.to_string(),
                body,
                admin_headers(content_type),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("{ctx}: expected committed whole-request 403 receipt, got Err({e:?})")
            });
        assert_eq!(
            receipt.http_status,
            Some(403),
            "{ctx}: expected HTTP 403 refusal, got {receipt:?}"
        );
        let resp_body = receipt
            .http_body_b64
            .as_deref()
            .and_then(|b64| base64_decode(b64).ok())
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        assert!(
            resp_body.contains("geo_residency_violation"),
            "{ctx}: expected geo_residency_violation in 403 body, got: {resp_body}"
        );
        assert!(
            receipt.index > before,
            "{ctx}: expected whole-request entry to enter the Raft log past {before}, got {}",
            receipt.index
        );
        assert_all_ready_and_clean(ctx, true);
        for (i, db) in dbs.iter().enumerate() {
            for tid in absent_trace_ids {
                assert_eq!(
                    query_count_where(
                        db,
                        &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
                    ),
                    0,
                    "{ctx}: refused trace {tid} must not be stored on replica {i}"
                );
            }
        }
        assert_probe_tenant_a_replicates(ctx);
    };

    // 1. Without a tenant: `/api/v1/spans` and `/v1/traces`.
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"no_tenant_rest"}}"#);
        assert_whole_http_refused_403(
            "untenanted_rest_spans",
            "/api/v1/spans",
            "",
            "application/json",
            body.as_bytes(),
            &[tid],
        );
    }
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid}","spanId":"{sid}","name":"no_tenant_otlp","startTimeUnixNano":"1000","endTimeUnixNano":"2000"}}]}}]}}]}}"#
        );
        assert_whole_http_refused_403(
            "untenanted_otlp_traces",
            "/v1/traces",
            "",
            "application/json",
            body.as_bytes(),
            &[tid],
        );
    }

    // 2. `tenant_eu_only`: `/api/v1/internal/shard/import`,
    //    `POST /?query=INSERT INTO spans FORMAT JSONEachRow`, and `/api/v1/spans/batch`
    //    (with and without `?dedup_span_id=1`) mixed with a `tenant_a` span.
    {
        // With #463, `/api/v1/internal/shard/import` enforces geo-residency on the leader before
        // proposing to Raft, returning PermissionDenied without appending a log entry.
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"eu_shard_import","attributes":{{"tenant_id":"tenant_eu_only"}}}}]}}"#
        );
        let before = leader_commit();
        let err = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/internal/shard/import".to_string(),
                String::new(),
                body.as_bytes(),
                admin_headers("application/json"),
                None,
                Duration::from_secs(5),
            )
            .expect_err("eu_internal_shard_import must be refused before log by leader geo pre-check");
        assert!(
            matches!(&err, trajectdb::error::DbError::PermissionDenied(msg) if msg.contains("geo_residency_violation")),
            "eu_internal_shard_import: expected PermissionDenied(geo_residency_violation), got {err:?}"
        );
        assert_eq!(
            leader_commit(),
            before,
            "eu_internal_shard_import: refused import must not advance Raft log"
        );
        assert_all_ready_and_clean("eu_internal_shard_import", true);
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
                ),
                0,
                "eu_internal_shard_import: refused trace {tid} must not be stored on replica {i}"
            );
        }
        assert_probe_tenant_a_replicates("eu_internal_shard_import");
    }
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            "{{\"trace_id\":\"{tid}\",\"span_id\":\"{sid}\",\"name\":\"eu_ch_json_each_row\",\"attributes\":{{\"tenant_id\":\"tenant_eu_only\"}}}}\n"
        );
        assert_whole_http_refused_403(
            "eu_clickhouse_json_each_row",
            "/",
            "query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            "text/plain",
            body.as_bytes(),
            &[tid],
        );
    }
    for (ctx, query) in [
        ("eu_mixed_batch_plain", ""),
        ("eu_mixed_batch_dedup", "dedup_span_id=1"),
    ] {
        let tid_a = TraceId::new_random().to_hex();
        let sid_a = SpanId::new_random().to_hex();
        let tid_eu = TraceId::new_random().to_hex();
        let sid_eu = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid_a}","span_id":"{sid_a}","name":"{ctx}_a","attributes":{{"tenant_id":"tenant_a"}}}},{{"trace_id":"{tid_eu}","span_id":"{sid_eu}","name":"{ctx}_eu","attributes":{{"tenant_id":"tenant_eu_only"}}}}]}}"#
        );
        assert_whole_http_refused_403(
            ctx,
            "/api/v1/spans/batch",
            query,
            "application/json",
            body.as_bytes(),
            &[tid_a, tid_eu],
        );
    }

    // 3. `EXPLAIN ANALYZE INSERT INTO spans ...` on `/api/v1/query` and `execute_ddl`.
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let sql = format!(
            "EXPLAIN ANALYZE INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '{sid}', 'ea_http_query')"
        );
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql).to_canonical_string()
        );
        assert_whole_http_refused_403(
            "explain_analyze_insert_query",
            "/api/v1/query",
            "",
            "application/json",
            body.as_bytes(),
            &[tid],
        );
    }
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let sql = format!(
            "EXPLAIN ANALYZE INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '{sid}', 'ea_execute_ddl')"
        );
        let before = leader_commit();
        let err = router
            .propose_ddl_quorum(0, sql, None, Duration::from_secs(5))
            .expect_err("EXPLAIN ANALYZE INSERT via execute_ddl must be refused");
        assert!(
            matches!(err, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation")),
            "expected PermissionDenied(geo_residency_violation) from execute_ddl, got: {err:?}"
        );
        assert_eq!(err.http_status(), 403, "execute_ddl refusal must map to 403");
        assert!(
            leader_commit() > before,
            "EXPLAIN ANALYZE INSERT via execute_ddl must enter the Raft log past {before}"
        );
        assert_all_ready_and_clean("explain_analyze_insert_execute_ddl", true);
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
                ),
                0,
                "execute_ddl refused trace {tid} must not be stored on replica {i}"
            );
        }
        assert_probe_tenant_a_replicates("explain_analyze_insert_execute_ddl");
    }

    // 4. Same `INSERT`: via `PREPARE`/`EXECUTE`, `/api/v1/admin/migrations/record`, and
    //    `public.spans` with `concat('x', 'y')` as name.
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let prep_sql = format!(
            "PREPARE p_geo_refused AS INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '{sid}', 'prep_exec_span')"
        );
        let prep_body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(prep_sql).to_canonical_string()
        );
        let r_prep = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                prep_body.as_bytes(),
                admin_headers("application/json"),
                None,
                Duration::from_secs(5),
            )
            .expect("PREPARE statement must succeed");
        assert_eq!(r_prep.http_status, Some(200), "PREPARE HTTP status");
        wait_all_replicas_applied(&nodes, r_prep.index, Duration::from_secs(8));

        let exec_body = r#"{"query":"EXECUTE p_geo_refused"}"#;
        assert_whole_http_refused_403(
            "prepare_execute_insert_spans",
            "/api/v1/query",
            "",
            "application/json",
            exec_body.as_bytes(),
            &[tid],
        );
    }
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let ins_sql = format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}', '{sid}', 'mig_record_span')"
        );
        let body = format!(
            r#"{{"version":"v_geo_refused_1","statements":[{}]}}"#,
            JsonValue::String(ins_sql).to_canonical_string()
        );
        assert_whole_http_refused_403(
            "migration_record_insert_spans",
            "/api/v1/admin/migrations/record",
            "",
            "application/json",
            body.as_bytes(),
            &[tid],
        );
        for (i, db) in dbs.iter().enumerate() {
            assert!(
                db.migrations()
                    .get_applied("v_geo_refused_1")
                    .expect("read migrations")
                    .is_none(),
                "refused migration must not be recorded on replica {i}"
            );
        }
    }
    {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let sql = format!(
            "INSERT INTO public.spans (trace_id, span_id, name) VALUES ('{tid}', '{sid}', concat('x', 'y'))"
        );
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql).to_canonical_string()
        );
        assert_whole_http_refused_403(
            "public_spans_concat_insert",
            "/api/v1/query",
            "",
            "application/json",
            body.as_bytes(),
            &[tid],
        );
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(db, "SELECT count() FROM spans WHERE name = 'xy'"),
                0,
                "refused concat('x', 'y') span must not be stored on replica {i}"
            );
        }
    }

    // 5. Looser policy drift on one follower (`DROP GEO RESIDENCY POLICY 'tenant_eu_only'`):
    //    leader refuses `tenant_eu_only` span with 403, drifted follower stores it, nobody stops,
    //    and `trajectdb_multi_raft_apply_results_mismatch_total` rises.
    {
        let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
        let loose_idx = followers[0];
        let clean_idx = followers[1];
        let loose_node_id = nodes[loose_idx].node_id();

        exec_admin_sql_direct(
            &dbs[loose_idx],
            "key_admin_super",
            "DROP GEO RESIDENCY POLICY 'tenant_eu_only'",
        );
        let mismatch_before = apply_results_mismatch_total();

        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let body = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"drift_loose_eu","attributes":{{"tenant_id":"tenant_eu_only"}}}}"#
        );
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/spans".into(),
                String::new(),
                body.as_bytes(),
                admin_headers("application/json"),
                None,
                Duration::from_secs(5),
            )
            .expect("propose tenant_eu_only span with drifted follower");
        assert_eq!(
            receipt.http_status,
            Some(403),
            "leader must still refuse tenant_eu_only with 403"
        );
        wait_all_replicas_applied(&nodes, receipt.index, Duration::from_secs(8));

        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).unwrap();
            assert!(
                !dbs[i].is_multi_raft_apply_halted()
                    && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none()
                    && st.last_apply_error.is_none(),
                "looser follower drift must not halt replica {i}: {st:?}"
            );
        }
        assert_eq!(
            query_count_where(
                &dbs[leader_idx],
                &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
            ),
            0,
            "leader must not store refused tenant_eu_only span"
        );
        assert_eq!(
            query_count_where(
                &dbs[clean_idx],
                &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
            ),
            0,
            "clean follower must not store refused tenant_eu_only span"
        );
        assert_eq!(
            query_count_where(
                &dbs[loose_idx],
                &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
            ),
            1,
            "follower that dropped tenant_eu_only policy must store the span"
        );

        let mismatch_dl = Instant::now() + Duration::from_secs(8);
        loop {
            let cur_total = apply_results_mismatch_total();
            let (cur_l, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
            let peers = nodes[cur_l].shard_status(0).unwrap().apply_results_mismatch_peers;
            if cur_total > mismatch_before && peers.contains(&loose_node_id) {
                break;
            }
            assert!(
                Instant::now() < mismatch_dl,
                "expected apply_results_mismatch_total > {mismatch_before} (got {cur_total}) and peer {loose_node_id} in {peers:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_level3_stricter_follower_halts_and_snapshot_repairs() {
    use trajectdb::model::ids::{SpanId, TraceId};

    let (dir, nodes, dbs, router) = spawn_three_node_geo_shard_at_level_with_delay(
        "region_stricter_follower_repair",
        "us-east-1",
        3,
        1_200,
        true,
    );
    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let strict_idx = followers[0];
    let clean_idx = followers[1];

    // Tighten `tenant_a` locally on one follower while leader still allows `tenant_a` in `us-east-1`.
    exec_admin_sql_direct(
        &dbs[strict_idx],
        "key_admin_super",
        "SET GEO RESIDENCY POLICY 'tenant_a' REGION 'eu-central-1' ALLOWED 'eu-central-1' MODE STRICT",
    );

    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let body = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"leader_stores_stricter_halts","attributes":{{"tenant_id":"tenant_a"}}}}"#
    );
    let receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans".into(),
            String::new(),
            body.as_bytes(),
            admin_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("leader must store tenant_a span");
    assert_eq!(receipt.http_status, Some(201));

    // Stricter follower must halt first on the committed entry it refused while leader stored it.
    let halt_dl = Instant::now() + Duration::from_secs(5);
    loop {
        let st = nodes[strict_idx].shard_status(0).unwrap();
        if dbs[strict_idx].is_multi_raft_apply_halted()
            && st
                .last_apply_error
                .as_deref()
                .is_some_and(|m| m.contains("geo_residency_violation"))
        {
            assert!(
                st.last_applied < receipt.index,
                "halted stricter follower must not advance past {}: {st:?}",
                receipt.index
            );
            break;
        }
        assert!(
            Instant::now() < halt_dl,
            "stricter follower did not halt on leader-stored span: halted={}, st={st:?}",
            dbs[strict_idx].is_multi_raft_apply_halted()
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    assert!(!dbs[leader_idx].is_multi_raft_apply_halted());
    assert!(!dbs[clean_idx].is_multi_raft_apply_halted());

    // Leader automatically repairs the halted follower via snapshot copy, restoring the leader's
    // stored span and clearing the apply halt.
    let repair_dl = Instant::now() + Duration::from_secs(15);
    loop {
        let st = nodes[strict_idx].shard_status(0).unwrap();
        if !dbs[strict_idx].is_multi_raft_apply_halted()
            && st.last_apply_error.is_none()
            && st.snapshot_index >= receipt.index
            && st.last_applied >= receipt.index
        {
            break;
        }
        assert!(
            Instant::now() < repair_dl,
            "stricter follower did not recover via snapshot copy: halted={}, st={st:?}",
            dbs[strict_idx].is_multi_raft_apply_halted()
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(
                db,
                &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
            ),
            1,
            "replica {i} must hold leader-stored span after snapshot repair"
        );
    }

    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_level3_refused_span_after_policy_snapshot_copy_stops_nobody() {
    use trajectdb::model::ids::{SpanId, TraceId};

    let (dir, nodes, dbs, router) = spawn_three_node_geo_shard_at_level_with_delay(
        "region_refused_after_snap",
        "us-east-1",
        3,
        60_000,
        false,
    );
    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    // Partition f2 before policies are installed so f2 learns them exclusively from a snapshot copy.
    nodes[f2_idx].set_partitioned(true);
    let r_p1 = router
        .propose_ddl_quorum(
            0,
            "SET GEO RESIDENCY POLICY 'tenant_a' REGION 'us-east-1' ALLOWED 'us-east-1' MODE STRICT"
                .into(),
            None,
            Duration::from_secs(5),
        )
        .expect("set tenant_a policy on active quorum");
    let r_p2 = router
        .propose_ddl_quorum(
            0,
            "SET GEO RESIDENCY POLICY 'tenant_eu_only' REGION 'eu-central-1' ALLOWED 'eu-central-1' MODE STRICT"
                .into(),
            None,
            Duration::from_secs(5),
        )
        .expect("set tenant_eu_only policy on active quorum");
    let seed_tid = TraceId::new_random().to_hex();
    let seed_sid = SpanId::new_random().to_hex();
    let seed_body = format!(
        r#"{{"trace_id":"{seed_tid}","span_id":"{seed_sid}","name":"seed_a_before_snap","attributes":{{"tenant_id":"tenant_a"}}}}"#
    );
    let r_seed = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans".into(),
            String::new(),
            seed_body.as_bytes(),
            admin_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("seed tenant_a span");
    assert_eq!(r_seed.http_status, Some(201));
    assert!(r_seed.index > r_p2.index && r_p2.index > r_p1.index);
    assert!(
        dbs[f2_idx].list_geo_residency_policies().unwrap().is_empty(),
        "partitioned follower must have zero policies before snapshot"
    );

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r_seed.index,
        Duration::from_secs(15),
        "level-3 geo policy snapshot catchup",
    );
    assert_eq!(
        dbs[f2_idx].list_geo_residency_policies().unwrap().len(),
        2,
        "snapshot-restored follower must hold both geo-residency policies"
    );

    // Send refused spans (`tenant_eu_only` and untenanted) after the snapshot copy: 403, zero rows,
    // zero halts, zero apply mismatches across all three servers.
    for (label, body, tid) in [
        {
            let tid = TraceId::new_random().to_hex();
            let sid = SpanId::new_random().to_hex();
            (
                "post_snap_eu_only",
                format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"post_snap_eu","attributes":{{"tenant_id":"tenant_eu_only"}}}}"#
                ),
                tid,
            )
        },
        {
            let tid = TraceId::new_random().to_hex();
            let sid = SpanId::new_random().to_hex();
            (
                "post_snap_untenanted",
                format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"post_snap_untenanted"}}"#),
                tid,
            )
        },
    ] {
        let r_refused = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/spans".into(),
                String::new(),
                body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("{label}: expected committed 403 receipt, got {e:?}"));
        assert_eq!(r_refused.http_status, Some(403), "{label}: expected 403");
        wait_all_replicas_applied(&nodes, r_refused.index, Duration::from_secs(8));
        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).unwrap();
            assert!(
                !dbs[i].is_multi_raft_apply_halted()
                    && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none()
                    && st.last_apply_error.is_none()
                    && st.apply_results_mismatch_peers.is_empty(),
                "{label}: replica {i} halted or mismatched after post-snapshot refusal: {st:?}"
            );
            assert_eq!(
                query_count_where(
                    &dbs[i],
                    &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'")
                ),
                0,
                "{label}: refused span must not be stored on replica {i}"
            );
        }
    }

    // Confirm a new allowed `tenant_a` span lands on all three replicas.
    let ok_tid = TraceId::new_random().to_hex();
    let ok_sid = SpanId::new_random().to_hex();
    let ok_body = format!(
        r#"{{"trace_id":"{ok_tid}","span_id":"{ok_sid}","name":"post_snap_ok_a","attributes":{{"tenant_id":"tenant_a"}}}}"#
    );
    let r_ok = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans".into(),
            String::new(),
            ok_body.as_bytes(),
            admin_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("post-snapshot tenant_a span");
    assert_eq!(r_ok.http_status, Some(201));
    wait_all_replicas_applied(&nodes, r_ok.index, Duration::from_secs(8));
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(
                db,
                &format!("SELECT count() FROM spans WHERE trace_id = '{ok_tid}'")
            ),
            1,
            "post-snapshot tenant_a span missing on replica {i}"
        );
    }

    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_branch_span_geo_policy_checked_before_missing_branch() {
    use std::collections::HashSet;
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
    use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
    use trajectdb::security::RoleDef;

    let (dir, nodes, dbs, router) = spawn_three_node_geo_shard_at_level_with_delay(
        "branch_geo_before_missing",
        "us-east-1",
        3,
        60_000,
        true,
    );

    // Matching standalone single-server DB with identical region, admin role, and geo policies.
    let single_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.join("single_db")).with_region_id("us-east-1"))
            .expect("open single_db"),
    );
    single_db
        .create_role(RoleDef {
            role_name: "admin_super".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin_super".into()),
            created_ns: now_unix_nanos(),
        })
        .expect("create single_db admin_super");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-central-1").unwrap();
    single_db
        .set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("tenant_a", us.clone(), vec![us]).unwrap(),
        )
        .expect("set single_db tenant_a policy");
    single_db
        .set_geo_residency_policy(
            GeoResidencyPolicy::strict_pinned("tenant_eu_only", eu.clone(), vec![eu]).unwrap(),
        )
        .expect("set single_db tenant_eu_only policy");

    let json_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let assert_parity = |label: &str,
                         expected_status: u16,
                         path: &str,
                         query: &str,
                         body: &[u8],
                         headers: &BTreeMap<String, String>| {
        let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        let log_before = nodes[l_idx].shard_status(0).unwrap().log_len;
        let leader_addr = nodes[l_idx].addr().to_string();
        let (propose_status, propose_body) =
            post_raw_propose_local_http_write(&leader_addr, "POST", path, query, body, headers);
        let (single_status, single_body) =
            single_server_http_request(&single_db, "POST", path, query, body, headers);
        assert_eq!(
            single_status, expected_status,
            "[{label}]: single-server status mismatch (body={single_body})"
        );
        assert_eq!(
            propose_status, expected_status,
            "[{label}]: leader /propose status mismatch (propose={propose_body}, single={single_body})"
        );
        let is_otlp_pb = path == "/v1/traces"
            && headers
                .get("content-type")
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("protobuf"));
        if expected_status == 403 {
            if is_otlp_pb {
                let p_json = trajectdb::codec::json::parse(&propose_body).unwrap_or_else(|e| {
                    panic!("[{label}]: invalid JSON from /propose: {e}: {propose_body}")
                });
                let p_err = p_json
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("[{label}]: missing error in {propose_body}"));
                assert!(
                    p_err.contains("geo_residency_violation"),
                    "[{label}]: expected geo_residency_violation in /propose 403: {p_err}"
                );
                assert!(
                    single_body.contains(p_err),
                    "[{label}]: single-server OTLP protobuf 403 body did not contain `{p_err}`: {single_body:?}"
                );
            } else {
                assert!(
                    propose_body.contains("geo_residency_violation"),
                    "[{label}]: expected geo_residency_violation in /propose 403: {propose_body}"
                );
                assert_eq!(
                    propose_body, single_body,
                    "[{label}]: leader /propose 403 body diverged from single-server 403 body"
                );
            }
        } else if expected_status == 404 {
            let p_json = trajectdb::codec::json::parse(&propose_body).unwrap_or_else(|e| {
                panic!("[{label}]: invalid JSON from /propose: {e}: {propose_body}")
            });
            let p_err = p_json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("[{label}]: missing error in {propose_body}"));
            let expected_nf = DbError::NotFound(p_err.to_string()).to_string();
            let s_json = trajectdb::codec::json::parse(&single_body).unwrap_or_else(|e| {
                panic!("[{label}]: invalid JSON from single server: {e}: {single_body}")
            });
            let s_err = s_json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("[{label}]: missing error in {single_body}"));
            assert_eq!(expected_nf, s_err, "[{label}]: 404 error text diverged");
        }
        assert_eq!(
            nodes[l_idx].shard_status(0).unwrap().log_len,
            log_before,
            "[{label}]: leader log_len grew on pre-checked {expected_status} refusal"
        );
        for (i, db) in dbs.iter().enumerate() {
            assert!(!db.is_multi_raft_apply_halted(), "[{label}]: replica {i} halted");
        }
    };

    // JSON span ingests naming a missing branch AND violating region policy -> 403 matching single server.
    let eu_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"eu_missing_br","attributes":{{"tenant_id":"tenant_eu_only"}}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let untenanted_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"untenanted_missing_br"}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let eu_span_body_branch = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"eu_body_br","branch":"typo","attributes":{{"tenant_id":"tenant_eu_only"}}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let mixed_batch_body = format!(
        r#"{{"branch":"typo","spans":[{{"trace_id":"{}","span_id":"{}","name":"ok_a","attributes":{{"tenant_id":"tenant_a"}}}},{{"trace_id":"{}","span_id":"{}","name":"bad_eu","attributes":{{"tenant_id":"tenant_eu_only"}}}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );

    assert_parity(
        "json_branch_path_eu_only",
        403,
        "/api/v1/branches/typo/spans",
        "",
        eu_span.as_bytes(),
        &json_headers(),
    );
    assert_parity(
        "json_branch_path_untenanted",
        403,
        "/api/v1/branches/typo/spans",
        "",
        untenanted_span.as_bytes(),
        &json_headers(),
    );
    assert_parity(
        "json_spans_query_branch_eu_only",
        403,
        "/api/v1/spans",
        "branch=typo",
        eu_span.as_bytes(),
        &json_headers(),
    );
    assert_parity(
        "json_spans_body_branch_eu_only",
        403,
        "/api/v1/spans",
        "",
        eu_span_body_branch.as_bytes(),
        &json_headers(),
    );
    assert_parity(
        "json_spans_batch_mixed_missing_branch",
        403,
        "/api/v1/spans/batch",
        "",
        mixed_batch_body.as_bytes(),
        &json_headers(),
    );

    // OTLP span ingests (JSON, gzip JSON, protobuf) naming a missing branch AND violating region
    // policy -> 403 matching single server.
    let otlp_eu_json = format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"tenant_id","value":{{"stringValue":"tenant_eu_only"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"otlp_eu_missing_br","startTimeUnixNano":"1000","endTimeUnixNano":"2000"}}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let otlp_untenanted_json = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"otlp_untenanted_missing_br","startTimeUnixNano":"1000","endTimeUnixNano":"2000"}}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    assert_parity(
        "otlp_json_missing_branch_eu_only",
        403,
        "/v1/traces",
        "branch=typo",
        otlp_eu_json.as_bytes(),
        &json_headers(),
    );
    assert_parity(
        "otlp_json_missing_branch_untenanted",
        403,
        "/v1/traces",
        "branch=typo",
        otlp_untenanted_json.as_bytes(),
        &json_headers(),
    );
    let otlp_eu_gzip = gzip_bytes(otlp_eu_json.as_bytes());
    let mut gzip_hdrs = json_headers();
    gzip_hdrs.insert("content-encoding".into(), "gzip".into());
    assert_parity(
        "otlp_gzip_missing_branch_eu_only",
        403,
        "/v1/traces",
        "branch=typo",
        &otlp_eu_gzip,
        &gzip_hdrs,
    );
    let otlp_pb = sample_otlp_protobuf_bytes("otlp_pb_untenanted_missing_br");
    let pb_hdrs = BTreeMap::from([
        ("x-api-key".into(), "key_admin_super".into()),
        ("content-type".into(), "application/x-protobuf".into()),
        ("x-trajectdb-branch".into(), "typo".into()),
    ]);
    assert_parity(
        "otlp_protobuf_missing_branch_untenanted",
        403,
        "/v1/traces",
        "",
        &otlp_pb,
        &pb_hdrs,
    );

    // Contrast controls: allowed `tenant_a` span naming a missing branch still gets 404 on both
    // JSON and OTLP matching single server.
    let ok_json_span = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"a_missing_br","attributes":{{"tenant_id":"tenant_a"}}}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    assert_parity(
        "json_allowed_tenant_missing_branch_still_404",
        404,
        "/api/v1/branches/typo/spans",
        "",
        ok_json_span.as_bytes(),
        &json_headers(),
    );
    let ok_otlp_json = format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"tenant_id","value":{{"stringValue":"tenant_a"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"otlp_a_missing_br","startTimeUnixNano":"1000","endTimeUnixNano":"2000"}}]}}]}}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    assert_parity(
        "otlp_allowed_tenant_missing_branch_still_404",
        404,
        "/v1/traces",
        "branch=typo",
        ok_otlp_json.as_bytes(),
        &json_headers(),
    );

    // Empty span batch on missing branch stays 201 (neither geo-refused nor 404), matching single server.
    let (empty_single_st, empty_single_body) = single_server_http_request(
        &single_db,
        "POST",
        "/api/v1/spans/batch",
        "",
        br#"{"branch":"typo","spans":[]}"#,
        &json_headers(),
    );
    assert_eq!(empty_single_st, 201, "single-server empty branch batch: {empty_single_body}");
    let empty_r = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans/batch".into(),
            String::new(),
            br#"{"branch":"typo","spans":[]}"#,
            json_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("empty branch batch must not be pre-check refused");
    assert_eq!(empty_r.http_status, Some(201));
    wait_all_replicas_applied(&nodes, empty_r.index, Duration::from_secs(5));

    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);
    drop(single_db);
    let _ = std::fs::remove_dir_all(&dir);
}


fn run_shard_import_geo_residency_precheck_at_level(target_level: u32) {
    use std::collections::HashSet;
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
    use trajectdb::security::RoleDef;

    let dir = make_temp_dir(&format!("shard_import_geo_precheck_l{target_level}"));
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let configure_db = |db: &TrajectDb| {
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
    };

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())))
            .with_region_id("us-east-1");
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        configure_db(&db);
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        scfg.auto_snapshot_repair_delay_ms = 60_000;
        scfg.apply_level_max_override = Some(target_level);
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
    }

    let single_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.join("single_server_db")).with_region_id("us-east-1"))
            .expect("open single db"),
    );
    configure_db(&single_db);

    let (_leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let level_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(0).is_ok_and(|s| {
                s.apply_level == target_level
                    && s.last_applied >= s.commit_index
                    && s.commit_index >= 1
            })
        }) {
            break;
        }
        assert!(
            Instant::now() < level_deadline,
            "level {target_level}: replicas did not converge to apply_level={target_level}: {:?}",
            nodes.iter().map(|n| n.shard_status(0)).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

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

    let super_json_headers = || {
        let mut h = BTreeMap::new();
        h.insert("x-api-key".into(), "key_admin_super".into());
        h.insert("content-type".into(), "application/json".into());
        h
    };
    let span_json = |name: &str, tenant: Option<&str>| {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        match tenant {
            Some(t) => format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{name}","start_ns":1700000000000000001,"end_ns":1700000000000001001,"attributes":{{"tenant_id":"{t}"}}}}"#
            ),
            None => format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{name}","start_ns":1700000000000000001,"end_ns":1700000000000001001}}"#
            ),
        }
    };
    let assert_all_healthy = |ctx: &str| {
        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).expect("shard status");
            let halted_idx = n.shard_group(0).and_then(|g| g.apply_halted_index());
            assert!(
                halted_idx.is_none() && !dbs[i].is_multi_raft_apply_halted(),
                "level {target_level} ({ctx}): replica {i} halted (halted_idx={halted_idx:?}, last_apply_error={:?})",
                st.last_apply_error
            );
            assert_eq!(
                st.apply_error_count, 0,
                "level {target_level} ({ctx}): replica {i} recorded apply error: {:?}",
                st.last_apply_error
            );
        }
    };
    let assert_span_count_on_all = |expected: u64, ctx: &str| {
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(db, "SELECT count() FROM spans"),
                expected,
                "level {target_level} ({ctx}): unexpected span count on replica {i}"
            );
        }
    };

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let initial_status = nodes[leader_idx].shard_status(0).expect("leader status");
    let initial_log_len = initial_status.log_len;
    let initial_commit = initial_status.commit_index;

    // 1. Forbidden shard imports (tenant_eu_only, missing tenant, and mixed allowed + forbidden)
    //    both plain and with `?new_span_batch=1` must return 403 before entering the Raft log,
    //    matching single-server error text with zero stored rows and zero halted followers.
    let forbidden_cases: Vec<(&str, String)> = vec![
        (
            "tenant_eu_only",
            format!("[{}]", span_json("imp_eu_only", Some("tenant_eu_only"))),
        ),
        (
            "no_tenant",
            format!("[{}]", span_json("imp_no_tenant", None)),
        ),
        (
            "mixed_tenant_a_and_eu_only",
            format!(
                "[{},{}]",
                span_json("imp_mixed_ok_1", Some("tenant_a")),
                span_json("imp_mixed_eu", Some("tenant_eu_only"))
            ),
        ),
        (
            "mixed_tenant_a_and_no_tenant",
            format!(
                "[{},{}]",
                span_json("imp_mixed_ok_2", Some("tenant_a")),
                span_json("imp_mixed_none", None)
            ),
        ),
    ];

    for (label, body) in &forbidden_cases {
        for query in ["", "new_span_batch=1"] {
            let (l_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
            let leader_addr = nodes[l_idx].addr().to_string();
            let headers = super_json_headers();
            let (propose_status, propose_body) = post_raw_propose_local_http_write(
                &leader_addr,
                "POST",
                "/api/v1/internal/shard/import",
                query,
                body.as_bytes(),
                &headers,
            );
            let (single_status, single_body) = single_server_http_request(
                &single_db,
                "POST",
                "/api/v1/internal/shard/import",
                query,
                body.as_bytes(),
                &headers,
            );
            assert_eq!(
                single_status, 403,
                "level {target_level} [{label} query={query}]: single-server expected 403, got {single_status} ({single_body})"
            );
            assert_eq!(
                propose_status, 403,
                "level {target_level} [{label} query={query}]: /propose expected 403, got {propose_status} ({propose_body})"
            );
            assert_eq!(
                propose_body, single_body,
                "level {target_level} [{label} query={query}]: /propose 403 body diverged from single-server handler"
            );
            assert!(
                propose_body.contains("geo_residency_violation:"),
                "level {target_level} [{label} query={query}]: expected geo_residency_violation in {propose_body}"
            );
            let after_st = nodes[l_idx].shard_status(0).expect("leader status");
            assert_eq!(
                after_st.log_len, initial_log_len,
                "level {target_level} [{label} query={query}]: refused import must not append to leader log"
            );
            assert_eq!(
                after_st.commit_index, initial_commit,
                "level {target_level} [{label} query={query}]: refused import must not advance commit_index"
            );
            assert_span_count_on_all(0, &format!("{label} query={query}"));
            assert_all_healthy(&format!("{label} query={query}"));
        }
    }

    std::thread::sleep(Duration::from_millis(200));
    assert_all_healthy("after_forbidden_settle");
    assert_span_count_on_all(0, "after_forbidden_settle");

    // 2. Pass-through edge cases: `[]` -> 201, broken JSON -> 400, 10,001 spans -> 413.
    for query in ["", "new_span_batch=1"] {
        let r_empty = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/internal/shard/import".into(),
                query.into(),
                b"[]",
                super_json_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("level {target_level}: empty batch (query={query}) failed: {e}"));
        assert_eq!(
            r_empty.http_status,
            Some(201),
            "level {target_level}: empty shard import (query={query}) expected 201"
        );
        wait_all_replicas_applied(&nodes, r_empty.index, Duration::from_secs(5));
        assert_span_count_on_all(0, &format!("empty_batch query={query}"));
        assert_all_healthy(&format!("empty_batch query={query}"));
    }

    let r_bad_json = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/internal/shard/import".into(),
            String::new(),
            b"{not valid json",
            super_json_headers(),
            None,
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("level {target_level}: broken JSON propose failed: {e}"));
    assert_eq!(
        r_bad_json.http_status,
        Some(400),
        "level {target_level}: broken JSON shard import expected 400"
    );
    wait_all_replicas_applied(&nodes, r_bad_json.index, Duration::from_secs(5));
    assert_span_count_on_all(0, "broken_json");
    assert_all_healthy("broken_json");

    let mut oversized_body = String::with_capacity(10_001 * 14 + 2);
    oversized_body.push('[');
    for i in 0..10_001usize {
        if i > 0 {
            oversized_body.push(',');
        }
        oversized_body.push_str(r#"{"name":"s"}"#);
    }
    oversized_body.push(']');
    let r_oversized = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/internal/shard/import".into(),
            String::new(),
            oversized_body.as_bytes(),
            super_json_headers(),
            None,
            Duration::from_secs(10),
        )
        .unwrap_or_else(|e| panic!("level {target_level}: 10,001-span batch propose failed: {e}"));
    assert_eq!(
        r_oversized.http_status,
        Some(413),
        "level {target_level}: 10,001-span shard import expected 413"
    );
    wait_all_replicas_applied(&nodes, r_oversized.index, Duration::from_secs(5));
    assert_span_count_on_all(0, "oversized_10001");
    assert_all_healthy("oversized_10001");

    // 3. Positive control: an allowed `tenant_a` span reaches all three servers (plain & `?new_span_batch=1`).
    for (idx, (query, span_name)) in [
        ("", "imp_allowed_plain"),
        ("new_span_batch=1", "imp_allowed_new_batch"),
    ]
    .into_iter()
    .enumerate()
    {
        let ok_body = format!("[{}]", span_json(span_name, Some("tenant_a")));
        let r_ok = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/internal/shard/import".into(),
                query.into(),
                ok_body.as_bytes(),
                super_json_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("level {target_level}: allowed import ({span_name}) failed: {e}"));
        assert_eq!(
            r_ok.http_status,
            Some(201),
            "level {target_level}: allowed shard import ({span_name}) expected 201"
        );
        wait_all_replicas_applied(&nodes, r_ok.index, Duration::from_secs(5));
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    &format!("SELECT count() FROM spans WHERE name = '{span_name}'")
                ),
                1,
                "level {target_level}: allowed span {span_name} missing on replica {i}"
            );
        }
        assert_span_count_on_all((idx + 1) as u64, span_name);
        assert_all_healthy(span_name);
    }

    for n in &nodes {
        n.stop();
    }
    drop(single_db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_shard_import_geo_residency_precheck_level_1() {
    run_shard_import_geo_residency_precheck_at_level(1);
}

#[test]
fn test_multiraft_shard_import_geo_residency_precheck_level_2() {
    run_shard_import_geo_residency_precheck_at_level(2);
}

#[test]
fn test_multiraft_shard_import_geo_residency_precheck_level_3() {
    run_shard_import_geo_residency_precheck_at_level(3);
}


/// Replica restored from a Multi-Raft snapshot (which does not carry `branches/catalog.json`)
/// before a scoped `PURGE TRACE` / `DELETE /api/v1/traces/{id}` must make the EXACT same `main`
/// decision and return the exact same reply as the leader (which holds another tenant's branch
/// overlay for the same trace ID), with zero divergence and zero halted followers.
#[test]
fn test_scoped_trace_purge_matches_leader_on_snapshot_restored_replica() {
    use std::collections::HashSet;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::Span;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("scoped_trace_purge_snapshot_replica");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // Wait for shard 0 to adopt APPLY_LEVEL_MAX (level 3) across all 3 voters.
    let level_deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|s| s.apply_level >= 3))
        {
            break;
        }
        assert!(
            Instant::now() < level_deadline,
            "shard 0 did not adopt apply level 3 across all replicas"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Provision scoped tenant roles (with API key on `admin_b`) & RLS policies on every replica
    // BEFORE snapshot compaction so the snapshot installed onto f2 carries the exact RBAC/RLS state.
    let key_b = "k-mr-snap-admin-b-01234567";
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    for db in &dbs {
        for (role, key, proj) in [
            ("admin_a", None, "tenant_a"),
            ("admin_b", Some(key_b.to_string()), "tenant_b"),
        ] {
            db.create_role(RoleDef {
                role_name: role.into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: key,
                created_ns: now_ns,
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("p_{role}"),
                table_name: "spans".into(),
                role_name: role.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: now_ns,
            })
            .unwrap();
        }
    }
    let wait_all = |target: u64| {
        let dl = Instant::now() + Duration::from_secs(8);
        for (i, n) in nodes.iter().enumerate() {
            while n.shard_status(0).unwrap().last_applied < target {
                assert!(Instant::now() < dl, "replica {i} lagged behind index {target}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    };

    // Partition follower f2, write B's own main traces + A's foreign main trace, compact snapshot
    // on leader, then unpartition f2 so f2 restores from the snapshot (NO branches on f2!).
    nodes[f2_idx].set_partitioned(true);

    let tid_b_http = TraceId::new_random();
    let tid_b_sql = TraceId::new_random();
    let tid_a_foreign = TraceId::new_random();
    let mk_span = |tid: TraceId, proj: &str, name: &str| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(proj.into()));
        Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: name.into(),
            user_id: "u_snap".into(),
            attributes: attrs,
            ..Span::default()
        }
    };
    let seed = router
        .propose_span_batch_quorum(
            0,
            vec![
                mk_span(tid_b_http, "tenant_b", "b_main_http"),
                mk_span(tid_b_sql, "tenant_b", "b_main_sql"),
                mk_span(tid_a_foreign, "tenant_a", "a_main_foreign"),
            ],
            Duration::from_secs(5),
        )
        .expect("seed main spans");
    let seed_dl = Instant::now() + Duration::from_secs(5);
    while nodes[leader_idx].shard_status(0).unwrap().last_applied < seed.index
        || nodes[f1_idx].shard_status(0).unwrap().last_applied < seed.index
    {
        assert!(Instant::now() < seed_dl, "leader/f1 did not apply seed");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Create Tenant A's branch overlay on leader (and f1) for ALL THREE trace IDs, plus Tenant B's
    // own branch overlay for `tid_a_foreign` on leader. Snapshot-restored f2 will NOT have them!
    for &idx in &[leader_idx, f1_idx] {
        dbs[idx]
            .query_as_role("CREATE BRANCH alt", Some("admin_a"))
            .unwrap();
        for tid in [tid_b_http, tid_b_sql, tid_a_foreign] {
            dbs[idx]
                .query_as_role(
                    &format!(
                        "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'a_br_snap', 'tenant_a')",
                        tid.to_hex(),
                        SpanId::new_random().to_hex(),
                    ),
                    Some("admin_a"),
                )
                .unwrap();
        }
        dbs[idx]
            .query_as_role("CREATE BRANCH alt", Some("admin_b"))
            .unwrap();
        dbs[idx]
            .query_as_role(
                &format!(
                    "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, project_id) VALUES ('{}', '{}', 'b_br_foreign', 'tenant_b')",
                    tid_a_foreign.to_hex(),
                    SpanId::new_random().to_hex(),
                ),
                Some("admin_b"),
            )
            .unwrap();
    }

    // Compact snapshots on active replicas and unpartition f2 so f2 restores from the snapshot
    // (snapshot does NOT carry branches).
    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        seed.index,
        Duration::from_secs(10),
        "scoped trace purge: f2 snapshot catch-up",
    );
    assert!(
        !dbs[f2_idx].branches.has_any_overlays(),
        "snapshot-restored replica f2 has no branch overlays before purge"
    );

    // 1. Tenant B runs HTTP DELETE /api/v1/traces/{tid_b_http} (main all B's, A has branch on leader).
    let auth_headers = || BTreeMap::from([("authorization".into(), format!("Bearer {key_b}"))]);
    let http_del = router
        .propose_local_http_write_quorum(
            0,
            "DELETE".into(),
            format!("/api/v1/traces/{}", tid_b_http.to_hex()),
            String::new(),
            b"",
            auth_headers(),
            Some(key_b.into()),
            Duration::from_secs(5),
        )
        .expect("propose Tenant B HTTP DELETE on own main trace");

    // 2. Tenant B runs SQL PURGE TRACE `{tid_b_sql}` (main all B's, A has branch on leader).
    let sql_body = format!(
        r#"{{"query":"PURGE TRACE '{}'"}}"#,
        tid_b_sql.to_hex()
    );
    let mut sql_headers = auth_headers();
    sql_headers.insert("content-type".into(), "application/json".into());
    let sql_del = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            sql_body.as_bytes(),
            sql_headers,
            Some(key_b.into()),
            Duration::from_secs(5),
        )
        .expect("propose Tenant B SQL PURGE TRACE on own main trace");

    // 3. Tenant B runs HTTP DELETE on `tid_a_foreign` (main has A's foreign row, B has branch row
    //    on leader -> leader proposes; BOTH leader and snapshot-restored f2 keep main intact and
    //    return deterministic 403 without halting; leader erases B's branch row while keeping A's).
    let foreign_del = router
        .propose_local_http_write_quorum(
            0,
            "DELETE".into(),
            format!("/api/v1/traces/{}", tid_a_foreign.to_hex()),
            String::new(),
            b"",
            auth_headers(),
            Some(key_b.into()),
            Duration::from_secs(5),
        )
        .expect("propose Tenant B HTTP DELETE when B has branch row on foreign main trace");

    assert_eq!(
        http_del.http_status,
        Some(200),
        "leader HTTP DELETE on own main trace must return 200"
    );
    assert_eq!(
        sql_del.http_status,
        Some(200),
        "leader SQL PURGE TRACE on own main trace must return 200"
    );
    assert_eq!(
        foreign_del.http_status,
        Some(403),
        "leader HTTP DELETE on foreign main trace must return 403"
    );

    let final_idx = http_del.index.max(sql_del.index).max(foreign_del.index);
    wait_all(final_idx);

    // Compare recorded HTTP replies across leader, f1, and snapshot-restored f2 for all 3 entries
    // (stripping only the non-deterministic wall-clock `elapsed_ms` field from SQL JSON bodies).
    let normalize_reply = |rep: (u16, Vec<u8>)| -> (u16, String) {
        let mut val = trajectdb::codec::json::parse(std::str::from_utf8(&rep.1).unwrap()).unwrap();
        if let JsonValue::Object(ref mut obj) = val {
            obj.remove("elapsed_ms");
        }
        (rep.0, val.to_canonical_string())
    };
    for (label, idx, expected_status) in [
        ("http_del", http_del.index, 200u16),
        ("sql_del", sql_del.index, 200u16),
        ("foreign_del", foreign_del.index, 403u16),
    ] {
        let leader_reply = normalize_reply(
            nodes[leader_idx]
                .shard_group(0)
                .unwrap()
                .applied_http_response(idx)
                .unwrap_or_else(|| panic!("leader missing applied_http_response for {label} idx={idx}")),
        );
        assert_eq!(
            leader_reply.0, expected_status,
            "leader {label} status mismatch"
        );
        for (i, n) in nodes.iter().enumerate() {
            let g = n.shard_group(0).unwrap();
            assert!(
                g.apply_results_mismatch_peers().is_empty(),
                "replica {i} reported apply_results mismatch: {:?}",
                g.apply_results_mismatch_peers()
            );
            let rep = normalize_reply(
                g.applied_http_response(idx)
                    .unwrap_or_else(|| panic!("replica {i} missing applied_http_response for {label} idx={idx}")),
            );
            assert_eq!(
                rep, leader_reply,
                "replica {i} reply diverged from leader for {label} (idx={idx})",
            );
        }
    }

    // Every replica (including snapshot-restored f2!) must have IDENTICAL `main` state and ZERO halts.
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            nodes[i]
                .shard_group(0)
                .and_then(|g| g.apply_halted_index())
                .is_none(),
            "replica {i} halted unexpectedly"
        );
        assert!(
            db.get_trace_spans(&tid_b_http).unwrap().is_empty(),
            "replica {i}: tid_b_http main span must be erased"
        );
        assert!(
            db.get_trace_spans(&tid_b_sql).unwrap().is_empty(),
            "replica {i}: tid_b_sql main span must be erased"
        );
        assert_eq!(
            db.get_trace_spans(&tid_a_foreign).unwrap().len(),
            1,
            "replica {i}: foreign main span must remain intact"
        );
    }
    // Leader & f1: Tenant A's branch overlay rows for ALL 3 traces must remain intact; B's branch
    // overlay row for `tid_a_foreign` must be erased!
    for &idx in &[leader_idx, f1_idx] {
        let a_meta = dbs[idx]
            .branches
            .get_branch("alt", "project_id=tenant_a")
            .unwrap();
        assert_eq!(
            a_meta.overlay_spans.len(),
            3,
            "replica {idx}: all 3 of Tenant A's branch overlay rows must remain intact"
        );
        let a_rows = dbs[idx]
            .query_as_role("SELECT name FROM spans BRANCH 'alt'", Some("admin_a"))
            .unwrap()
            .rows;
        assert_eq!(
            a_rows.len(),
            4,
            "replica {idx}: Tenant A CoW branch view must see 1 main + 3 overlay spans"
        );
        let b_meta = dbs[idx]
            .branches
            .get_branch("alt", "project_id=tenant_b")
            .unwrap();
        assert!(
            b_meta.overlay_spans.is_empty(),
            "replica {idx}: Tenant B's branch overlay row on foreign main trace must be erased"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_three_node_shard_from_dirs(
    dir: &std::path::Path,
    key_rings: Option<&[KeyRing]>,
    with_admin_role: bool,
) -> (
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    spawn_three_node_shard_from_dirs_with_apply_level_max(dir, key_rings, with_admin_role, None)
}

fn spawn_three_node_shard_from_dirs_with_apply_level_max(
    dir: &std::path::Path,
    key_rings: Option<&[KeyRing]>,
    with_admin_role: bool,
    apply_level_max_override: Option<u32>,
) -> (
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let peers = peer_map_for(&nodes, node.node_id());
        let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        if let Some(krs) = key_rings {
            db_cfg.key_ring = Some(krs[idx].clone());
        }
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        if with_admin_role {
            let _ = db.create_role(RoleDef {
                role_name: "admin_super".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some("key_admin_super".into()),
                created_ns: now_unix_nanos(),
            });
        }
        if let Some(level_override) = apply_level_max_override {
            let mut scfg = trajectdb::cluster::multi_raft::ShardRaftConfig::new(
                0,
                node.node_id(),
                node.addr().to_string(),
                peers,
                dir.join(format!("node_{}", node.node_id())).join("shard_0"),
                db.clone(),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 260;
            scfg.apply_level_max_override = Some(level_override);
            node.add_shard_with_config(scfg)
                .expect("add shard 0 with apply_level_max_override");
        } else {
            node.add_shard(0, peers, db.clone(), None)
                .expect("add shard 0");
        }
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

    let expected_apply_level = apply_level_max_override.unwrap_or(APPLY_LEVEL_MAX);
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
                .all(|s| s.apply_level == expected_apply_level && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "timed out waiting for shard 0 replicas to settle"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (nodes, dbs, router)
}

fn propose_span_and_verify_all_three(
    nodes: &[Arc<MultiRaftClusterNode>],
    dbs: &[Arc<TrajectDb>],
    router: &ShardLeaderRouter,
    trace_hex: &str,
    span_hex: &str,
    name: &str,
) {
    let receipt = router
        .propose_span_batch_quorum(
            0,
            vec![trajectdb::model::span::Span {
                trace_id: trajectdb::model::ids::TraceId::from_hex(trace_hex).unwrap(),
                span_id: trajectdb::model::ids::SpanId::from_hex(span_hex).unwrap(),
                user_id: "default".into(),
                name: name.into(),
                ..trajectdb::model::span::Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("propose span batch");
    wait_all_replicas_applied(nodes, receipt.index, Duration::from_secs(5));
    let sql = format!("SELECT count() FROM spans WHERE name = '{name}'");
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "replica {i} must not be halted after span '{name}'"
        );
        assert_eq!(
            query_count_where(db, &sql),
            1,
            "replica {i} must hold span '{name}'"
        );
    }
}

#[test]
fn test_multiraft_refused_bad_input_phrases_do_not_halt_and_survive_restart() {
    let dir = make_temp_dir("refused_bad_input_phrases");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let phrases = [
        ("read-only replica", "read-only%20replica"),
        ("key ring is locked", "key%20ring%20is%20locked"),
        ("keyring is locked", "keyring%20is%20locked"),
    ];

    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };

    for (phrase, encoded) in phrases {
        // 1. POST /api/v1/branches/merge
        let before_merge = max_commit_index(&nodes);
        let merge_body = format!(r#"{{"source":"{phrase}","target":"main","tenant_id":"default"}}"#);
        let merge_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/branches/merge".into(),
                String::new(),
                merge_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("branches/merge with {phrase:?} must return 400, got {e:?}"));
        assert_eq!(
            merge_receipt.http_status,
            Some(400),
            "branches/merge with {phrase:?} must return HTTP 400"
        );
        assert!(
            merge_receipt.index > before_merge && max_commit_index(&nodes) > before_merge,
            "branches/merge with {phrase:?} must advance commit_index past {before_merge}"
        );

        // 2. DELETE /v1/namespaces/<encoded> (admin key): the leader refuses the invalid name
        // before the log.
        let before_ns = max_commit_index(&nodes);
        let ns_receipt = router
            .propose_local_http_write_quorum(
                0,
                "DELETE".into(),
                format!("/v1/namespaces/{encoded}"),
                String::new(),
                &[],
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("DELETE /v1/namespaces/{encoded} must return 400, got {e:?}")
            });
        assert_eq!(
            ns_receipt.http_status,
            Some(400),
            "DELETE /v1/namespaces/{encoded} must return HTTP 400"
        );
        assert_eq!(
            max_commit_index(&nodes),
            before_ns,
            "DELETE /v1/namespaces/{encoded} must not enter the Raft log"
        );

        // 3. ALTER TABLE scores DELETE WHERE name = '<phrase>'
        let before_alter = max_commit_index(&nodes);
        let alter_sql = format!("ALTER TABLE scores DELETE WHERE name = '{phrase}'");
        let alter_body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(alter_sql).to_canonical_string()
        );
        let alter_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                alter_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("ALTER TABLE scores DELETE with {phrase:?} must return 400, got {e:?}")
            });
        assert_eq!(
            alter_receipt.http_status,
            Some(400),
            "ALTER TABLE scores DELETE with {phrase:?} must return HTTP 400"
        );
        assert!(
            alter_receipt.index > before_alter && max_commit_index(&nodes) > before_alter,
            "ALTER TABLE scores DELETE with {phrase:?} must advance commit_index past {before_alter}"
        );
    }

    let leader_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, leader_commit, Duration::from_secs(5));
    for (i, n) in nodes.iter().enumerate() {
        assert!(
            !dbs[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt on refused bad-input phrases"
        );
    }

    // Next span reaches all 3 replicas.
    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000901",
        "0000000000000901",
        "span_before_restart",
    );

    // Restart all 3 servers from the same data and raft directories.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) = spawn_three_node_shard_from_dirs(&dir, None, false);
    for (i, n) in nodes2.iter().enumerate() {
        assert!(
            !dbs2[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt after restart"
        );
        assert_eq!(
            query_count_where(
                &dbs2[i],
                "SELECT count() FROM spans WHERE name = 'span_before_restart'",
            ),
            1,
            "replica {i} must retain pre-restart span"
        );
    }

    propose_span_and_verify_all_three(
        &nodes2,
        &dbs2,
        &router2,
        "00000000000000000000000000000902",
        "0000000000000902",
        "span_after_restart",
    );

    for n in &nodes2 {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_missing_name_phrases_leader_continues_and_repairs_followers() {
    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let leader_local_statements = [
        "USE 'read-only replica'",
        "USE 'key ring is locked'",
        "CHECK TABLE 'read-only replica'",
        "CHECK TABLE 'keyring is locked'",
        "PROVE TRACE 'read-only replica'",
        "PROVE TRACE 'key ring is locked'",
    ];
    let statements = [
        "OPTIMIZE TABLE \"read-only replica\"",
        "OPTIMIZE TABLE \"key ring is locked\"",
    ];
    let refresh_statements = [
        "REFRESH MATERIALIZED VIEW 'read-only replica'",
        "REFRESH MATERIALIZED VIEW 'keyring is locked'",
    ];
    // The leader looks up the dictionary of a reload before the append.
    let assert_reloads_refused_before_log =
        |router: &ShardLeaderRouter, leader: &MultiRaftClusterNode| {
            for name in ["read-only replica", "key ring is locked"] {
                let before_commit = leader.shard_status(0).unwrap().commit_index;
                let body = format!(r#"{{"query":"SYSTEM RELOAD DICTIONARY '{name}'"}}"#);
                let err = router
                    .propose_local_http_write_quorum(
                        0,
                        "POST".into(),
                        "/api/v1/query".into(),
                        String::new(),
                        body.as_bytes(),
                        admin_headers(),
                        None,
                        Duration::from_secs(5),
                    )
                    .expect_err("the reload of a missing dictionary must be refused");
                assert!(
                    matches!(&err, DbError::NotFound(m) if m.contains(name)),
                    "expected NotFound for the reload of {name:?}, got {err:?}"
                );
                assert_eq!(
                    leader.shard_status(0).unwrap().commit_index,
                    before_commit,
                    "the reload of {name:?} must not enter the Raft log"
                );
            }
        };

    // Part 1 (apply level 3): leader shares proposer-side refusals so nobody stops and no
    // snapshot copy is sent.
    {
        let dir = make_temp_dir("missing_name_phrases_level3");
        let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);
        let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        assert_reloads_refused_before_log(&router, &nodes[leader_idx]);

        for sql in &statements {
            let before_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
            let body = format!(
                r#"{{"query":{}}}"#,
                JsonValue::String((*sql).to_string()).to_canonical_string()
            );
            let receipt = router
                .propose_local_http_write_quorum(
                    0,
                    "POST".into(),
                    "/api/v1/query".into(),
                    String::new(),
                    body.as_bytes(),
                    admin_headers(),
                    None,
                    Duration::from_secs(5),
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "level 3 missing-name statement `{sql}` must return recorded HTTP 400, got {e:?}"
                    )
                });
            assert_eq!(
                receipt.http_status,
                Some(400),
                "level 3 missing-name statement `{sql}` must return HTTP 400"
            );
            assert!(
                receipt.index > before_commit
                    && nodes[leader_idx].shard_status(0).unwrap().commit_index > before_commit,
                "level 3 missing-name statement `{sql}` must advance commit_index past {before_commit}"
            );
        }

        for sql in &refresh_statements {
            let before_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
            let body = format!(
                r#"{{"query":{}}}"#,
                JsonValue::String((*sql).to_string()).to_canonical_string()
            );
            assert!(
                router
                    .propose_local_http_write_quorum(
                        0,
                        "POST".into(),
                        "/api/v1/query".into(),
                        String::new(),
                        body.as_bytes(),
                        admin_headers(),
                        None,
                        Duration::from_secs(5),
                    )
                    .is_err(),
                "missing materialized view must be refused before the log"
            );
            assert_eq!(
                nodes[leader_idx].shard_status(0).unwrap().commit_index,
                before_commit,
                "missing materialized view must not advance commit_index"
            );
        }

        let leader_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let all_ready = nodes.iter().enumerate().all(|(i, n)| {
                !dbs[i].is_multi_raft_apply_halted()
                    && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none()
                    && n.shard_status(0).is_ok_and(|st| st.last_applied >= leader_commit)
            });
            if all_ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "level 3 replicas did not apply missing-name entries without halting: {:?}",
                nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (i, dbs[i].is_multi_raft_apply_halted(), n.shard_status(0)))
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).unwrap();
            assert_eq!(
                st.snapshot_index, 0,
                "level 3 replica {i} must not install a snapshot copy: {st:?}"
            );
            assert!(
                st.last_apply_error.is_none() && !dbs[i].is_multi_raft_apply_halted(),
                "level 3 replica {i} must not halt: {st:?}"
            );
        }

        propose_span_and_verify_all_three(
            &nodes,
            &dbs,
            &router,
            "00000000000000000000000000000904",
            "0000000000000904",
            "span_after_missing_name_level3",
        );

        for n in &nodes {
            n.stop();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Part 2 (apply level 2 via apply_level_max_override): old behaviour — followers halt on the
    // first missing-name entry while the leader continues and repairs them via snapshot.
    let dir = make_temp_dir("missing_name_phrases_repair");
    let (nodes, dbs, router) =
        spawn_three_node_shard_from_dirs_with_apply_level_max(&dir, None, true, Some(2));

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();

    // USE, CHECK TABLE, and PROVE TRACE execute directly on the leader without appending to the
    // Raft log, returning HTTP 400 and leaving commit_index unchanged.
    for sql in leader_local_statements {
        let before_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.to_string()).to_canonical_string()
        );
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("leader-local missing-name statement `{sql}` must return HTTP 400, got {e:?}")
            });
        assert_eq!(
            receipt.http_status,
            Some(400),
            "leader-local missing-name statement `{sql}` must return HTTP 400"
        );
        assert_eq!(
            nodes[leader_idx].shard_status(0).unwrap().commit_index,
            before_commit,
            "leader-local missing-name statement `{sql}` must leave commit_index unchanged"
        );
    }

    assert_reloads_refused_before_log(&router, &nodes[leader_idx]);
    for sql in &refresh_statements {
        let before_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String((*sql).to_string()).to_canonical_string()
        );
        assert!(
            router
                .propose_local_http_write_quorum(
                    0,
                    "POST".into(),
                    "/api/v1/query".into(),
                    String::new(),
                    body.as_bytes(),
                    admin_headers(),
                    None,
                    Duration::from_secs(5),
                )
                .is_err(),
            "missing materialized view must be refused at apply level 2 before the log"
        );
        assert_eq!(
            nodes[leader_idx].shard_status(0).unwrap().commit_index,
            before_commit,
            "missing materialized view must not advance commit_index at level 2"
        );
    }

    for (stmt_i, sql) in statements.iter().enumerate() {
        let before_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String((*sql).to_string()).to_canonical_string()
        );
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| {
                panic!("missing-name statement `{sql}` must return recorded HTTP 400, got {e:?}")
            });
        assert_eq!(
            receipt.http_status,
            Some(400),
            "missing-name statement `{sql}` must return HTTP 400"
        );
        assert!(
            receipt.index > before_commit
                && nodes[leader_idx].shard_status(0).unwrap().commit_index > before_commit,
            "missing-name statement `{sql}` must advance commit_index past {before_commit}"
        );

        // After the first missing-name entry, verify both followers report a stop while the
        // leader keeps going.
        if stmt_i == 0 {
            let halt_deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let both_stopped = followers.iter().all(|&fi| {
                    dbs[fi].is_multi_raft_apply_halted()
                        && nodes[fi]
                            .shard_group(0)
                            .and_then(|g| g.apply_halted_index())
                            .is_some()
                });
                if both_stopped {
                    break;
                }
                assert!(
                    Instant::now() < halt_deadline,
                    "both followers must report a stop on missing-name entry: {:?}",
                    followers
                        .iter()
                        .map(|&fi| (
                            fi,
                            dbs[fi].is_multi_raft_apply_halted(),
                            nodes[fi].shard_group(0).and_then(|g| g.apply_halted_index()),
                            nodes[fi].shard_status(0),
                        ))
                        .collect::<Vec<_>>()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !dbs[leader_idx].is_multi_raft_apply_halted()
                    && nodes[leader_idx]
                        .shard_group(0)
                        .and_then(|g| g.apply_halted_index())
                        .is_none(),
                "leader must stay unhalted while followers halt on missing-name entry"
            );
        }
    }

    // Leader must stay unhalted and continue accepting writes.
    assert!(
        !dbs[leader_idx].is_multi_raft_apply_halted()
            && nodes[leader_idx]
                .shard_group(0)
                .and_then(|g| g.apply_halted_index())
                .is_none(),
        "leader must keep going after missing-name statements"
    );

    // Wait for automatic snapshot repair of any halted followers, then verify the next span
    // reaches all 3 servers.
    let leader_commit = nodes[leader_idx].shard_status(0).unwrap().commit_index;
    let repair_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let all_ready = nodes.iter().enumerate().all(|(i, n)| {
            !dbs[i].is_multi_raft_apply_halted()
                && n.shard_status(0)
                    .is_ok_and(|st| st.last_applied >= leader_commit)
        });
        if all_ready {
            break;
        }
        assert!(
            Instant::now() < repair_deadline,
            "replicas did not finish repair after missing-name entries: {:?}",
            nodes
                .iter()
                .enumerate()
                .map(|(i, n)| (i, dbs[i].is_multi_raft_apply_halted(), n.shard_status(0)))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000903",
        "0000000000000903",
        "span_after_missing_name_repair",
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_blocked_replica_states_halt_apply_while_peers_continue() {
    let dir = make_temp_dir("blocked_replica_states");
    let master_key = derive_key_from_secret("blocked-replica-states-tde-secret");
    let key_rings: Vec<KeyRing> = (0..3).map(|_| KeyRing::new(1, master_key)).collect();
    let (mut nodes, mut dbs, router) =
        spawn_three_node_shard_from_dirs(&dir, Some(&key_rings), true);

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Create a TDE custom table and insert 1 encrypted seed row on all 3 servers.
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_blk (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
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
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(1), None),
            None,
        )
        .expect("propose seed")
        .expect("leader seed");
    leader_group
        .wait_for_commit(seed_idx, seed_term, 1, Duration::from_secs(5))
        .expect("commit seed");
    wait_all_replicas_applied(&nodes, seed_idx, Duration::from_secs(5));

    // 1. Locked master KeyRing on f2: f2 halts while leader + f1 apply typed insert_custom_rows.
    key_rings[f2_idx].lock_and_zeroize().expect("lock f2");
    let (ins1_idx, ins1_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(5), None),
            None,
        )
        .expect("propose ins1")
        .expect("leader ins1");
    leader_group
        .wait_for_commit(ins1_idx, ins1_term, 5, Duration::from_secs(5))
        .expect("commit ins1");
    let wait_halt = |db: &TrajectDb, node: &MultiRaftClusterNode, target_idx: u64, label: &str| {
        let dl = Instant::now() + Duration::from_secs(3);
        while !db.is_multi_raft_apply_halted() {
            assert!(Instant::now() < dl, "{label}: follower did not halt");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            node.shard_status(0).unwrap().last_applied < target_idx,
            "{label}: halted follower must not advance past target_idx={target_idx}"
        );
    };
    wait_halt(&dbs[f2_idx], &nodes[f2_idx], ins1_idx, "locked keyring");
    assert_eq!(query_count(&dbs[leader_idx], "t_blk"), 6);
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins1_idx {
        assert!(Instant::now() < dl, "f1 did not apply ins1");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "t_blk"), 6);

    key_rings[f2_idx]
        .restore_master_key(1, master_key)
        .expect("unlock f2");
    wait_all_replicas_applied(&nodes, ins1_idx, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted());
    assert_eq!(query_count(&dbs[f2_idx], "t_blk"), 6);

    // 2. custom_tables().set_key_ring(None) on f2 while DB master KeyRing stays unlocked.
    dbs[f2_idx].custom_tables().set_key_ring(None);
    let (ins2_idx, ins2_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(5), None),
            None,
        )
        .expect("propose ins2")
        .expect("leader ins2");
    leader_group
        .wait_for_commit(ins2_idx, ins2_term, 5, Duration::from_secs(5))
        .expect("commit ins2");
    wait_halt(
        &dbs[f2_idx],
        &nodes[f2_idx],
        ins2_idx,
        "custom_tables set_key_ring(None)",
    );
    assert_eq!(query_count(&dbs[leader_idx], "t_blk"), 11);
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins2_idx {
        assert!(Instant::now() < dl, "f1 did not apply ins2");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "t_blk"), 11);

    dbs[f2_idx]
        .custom_tables()
        .set_key_ring(Some(key_rings[f2_idx].clone()));
    wait_all_replicas_applied(&nodes, ins2_idx, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted());
    assert_eq!(query_count(&dbs[f2_idx], "t_blk"), 11);

    // 3. Branch write when f2's branch store lost its key ring while DB master KeyRing stays unlocked.
    let branch_kr = KeyRing::new(1, master_key);
    dbs[f2_idx]
        .branches
        .set_key_ring(Some(branch_kr.clone()))
        .expect("install separate branch keyring on f2");
    branch_kr.lock_and_zeroize().expect("lock f2 branch keyring");

    let admin_headers = BTreeMap::from([
        ("x-api-key".into(), "key_admin_super".into()),
        ("content-type".into(), "application/json".into()),
    ]);
    let br_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/branches".into(),
            String::new(),
            br#"{"name":"feat-branch-locked","tenant_id":"default"}"#,
            admin_headers,
            None,
            Duration::from_secs(5),
        )
        .expect("propose create branch");
    assert_eq!(br_receipt.http_status, Some(201), "leader must create branch");
    let br_idx = br_receipt.index;
    wait_halt(&dbs[f2_idx], &nodes[f2_idx], br_idx, "branch store lost ring");
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < br_idx {
        assert!(Instant::now() < dl, "f1 did not apply branch write");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(dbs[leader_idx].branches.get_branch("feat-branch-locked", "default").is_ok());
    assert!(dbs[f1_idx].branches.get_branch("feat-branch-locked", "default").is_ok());
    assert!(dbs[f2_idx].branches.get_branch("feat-branch-locked", "default").is_err());

    branch_kr
        .restore_master_key(1, master_key)
        .expect("unlock f2 branch keyring");
    wait_all_replicas_applied(&nodes, br_idx, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted());
    assert!(dbs[f2_idx].branches.get_branch("feat-branch-locked", "default").is_ok());

    // 4. Follower reopened read_only: f2 halts while leader + f1 apply typed insert_custom_rows.
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_addr = nodes[f2_idx].addr().to_string();
    let f2_peers = peer_map_for(&nodes, f2_node_id);
    nodes[f2_idx].stop();
    let dummy_db = Arc::clone(&dbs[leader_idx]);
    let old_f2_db = std::mem::replace(&mut dbs[f2_idx], dummy_db);
    drop(old_f2_db);
    let mut ro_cfg = DbConfig::new(dir.join(format!("db_n{f2_node_id}_s0")))
        .with_read_only(true);
    ro_cfg.key_ring = Some(key_rings[f2_idx].clone());
    let f2_ro_db = Arc::new(TrajectDb::open(ro_cfg).expect("reopen f2 read_only"));
    dbs[f2_idx] = Arc::clone(&f2_ro_db);

    let mut f2_cfg = MultiRaftNodeConfig::new(
        f2_node_id,
        &f2_addr,
        dir.join(format!("node_{f2_node_id}")),
    );
    f2_cfg.heartbeat_ms = 35;
    f2_cfg.election_timeout_ms = 260;
    let f2_ro_node = MultiRaftClusterNode::spawn(f2_cfg).expect("respawn f2 on same addr");
    f2_ro_node
        .add_shard(0, f2_peers, f2_ro_db, None)
        .expect("re-add shard 0 on read_only f2");
    nodes[f2_idx] = f2_ro_node;

    let (ins3_idx, ins3_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_blk".to_string(), make_rows_json(5), None),
            None,
        )
        .expect("propose ins3")
        .expect("leader ins3");
    leader_group
        .wait_for_commit(ins3_idx, ins3_term, 5, Duration::from_secs(5))
        .expect("commit ins3");
    wait_halt(&dbs[f2_idx], &nodes[f2_idx], ins3_idx, "read_only follower");
    assert_eq!(query_count(&dbs[leader_idx], "t_blk"), 16);
    let dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < ins3_idx {
        assert!(Instant::now() < dl, "f1 did not apply ins3");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(query_count(&dbs[f1_idx], "t_blk"), 16);

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}
#[test]
fn test_multiraft_untagged_400_embedded_fault_phrases_do_not_halt_and_survive_restart() {
    let dir = make_temp_dir("untagged_400_embedded_phrases");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let admin_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "key_admin_super".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };

    // Create namespace `acme` so `POST /v1/namespaces/acme/tables` reaches table-name validation.
    let ns_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/v1/namespaces".into(),
            String::new(),
            br#"{"namespace":["acme"]}"#,
            admin_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("create acme namespace");
    assert_eq!(ns_receipt.http_status, Some(200), "expected HTTP 200 creating namespace acme");
    wait_all_replicas_applied(&nodes, ns_receipt.index, Duration::from_secs(5));

    let phrases = [
        "storage error: x",
        "unavailable: x",
        "i/o error: x",
        "data corruption: x",
        "lock poisoned: x",
        "timeout exceeded: x",
        "resource exhausted: x",
        "not found: x",
    ];

    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };

    for phrase in phrases {
        // 1. POST /v1/namespaces/acme/tables
        let before_tbl = max_commit_index(&nodes);
        let tbl_body = format!(
            r#"{{"name":{}}}"#,
            JsonValue::String(phrase.into()).to_canonical_string()
        );
        let tbl_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/v1/namespaces/acme/tables".into(),
                String::new(),
                tbl_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("tables create with {phrase:?} must return 400, got {e:?}"));
        assert_eq!(tbl_receipt.http_status, Some(400), "tables create with {phrase:?}");
        assert!(
            tbl_receipt.index > before_tbl && max_commit_index(&nodes) > before_tbl,
            "tables create with {phrase:?} must advance commit_index past {before_tbl}"
        );

        // 2. POST /api/v1/branches/merge
        let before_merge = max_commit_index(&nodes);
        let merge_body = format!(
            r#"{{"source":{},"target":"main","tenant_id":"default"}}"#,
            JsonValue::String(phrase.into()).to_canonical_string()
        );
        let merge_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/branches/merge".into(),
                String::new(),
                merge_body.as_bytes(),
                admin_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("branches/merge with {phrase:?} must return 400, got {e:?}"));
        assert_eq!(merge_receipt.http_status, Some(400), "branches/merge with {phrase:?}");
        assert!(
            merge_receipt.index > before_merge && max_commit_index(&nodes) > before_merge,
            "branches/merge with {phrase:?} must advance commit_index past {before_merge}"
        );
    }

    let leader_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, leader_commit, Duration::from_secs(5));
    for (i, n) in nodes.iter().enumerate() {
        assert!(
            !dbs[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt on refused embedded fault phrases"
        );
    }

    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000911",
        "0000000000000911",
        "span_untagged_400_before_restart",
    );

    // Restart all 3 servers and verify none halt and another span reaches all three.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) = spawn_three_node_shard_from_dirs(&dir, None, false);
    for (i, n) in nodes2.iter().enumerate() {
        assert!(
            !dbs2[i].is_multi_raft_apply_halted()
                && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
            "replica {i} must not halt after restart"
        );
        assert_eq!(
            query_count_where(
                &dbs2[i],
                "SELECT count() FROM spans WHERE name = 'span_untagged_400_before_restart'",
            ),
            1,
            "replica {i} must retain pre-restart span"
        );
    }

    propose_span_and_verify_all_three(
        &nodes2,
        &dbs2,
        &router2,
        "00000000000000000000000000000912",
        "0000000000000912",
        "span_untagged_400_after_restart",
    );

    for n in &nodes2 {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_iceberg_schedule_export_io_fault_halts_only_broken_follower_and_repairs() {
    let dir = make_temp_dir("iceberg_schedule_export_io_fault");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];
    let f2_node_id = nodes[f2_idx].node_id();

    // Place a regular file at `<data_dir>/exports` on follower f2 so local export directory
    // validation returns an untagged HTTP 400 starting with `I/O error: `.
    let f2_exports_path = dir.join(format!("db_n{f2_node_id}_s0")).join("exports");
    let _ = std::fs::remove_dir_all(&f2_exports_path);
    std::fs::write(&f2_exports_path, b"not-a-directory").expect("write blocking exports file");

    let admin_headers = BTreeMap::from([
        ("x-api-key".into(), "key_admin_super".into()),
        ("content-type".into(), "application/json".into()),
    ]);
    let sched_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/iceberg/schedules".into(),
            String::new(),
            br#"{"schedule_id":"s1","target":"s1"}"#,
            admin_headers,
            None,
            Duration::from_secs(5),
        )
        .expect("propose iceberg schedule");
    assert!(
        matches!(sched_receipt.http_status, Some(200 | 201)),
        "expected leader to accept iceberg schedule, got HTTP {:?}",
        sched_receipt.http_status
    );
    let sched_idx = sched_receipt.index;

    // Wait for healthy follower f1 to apply, and verify leader + f1 list schedule `s1`.
    let f1_dl = Instant::now() + Duration::from_secs(5);
    while nodes[f1_idx].shard_status(0).unwrap().last_applied < sched_idx {
        assert!(Instant::now() < f1_dl, "healthy follower f1 did not apply schedule");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!dbs[leader_idx].is_multi_raft_apply_halted());
    assert!(!dbs[f1_idx].is_multi_raft_apply_halted());
    assert!(
        dbs[leader_idx]
            .list_iceberg_refresh_schedules()
            .iter()
            .any(|s| s.schedule_id == "s1"),
        "leader must list schedule s1"
    );
    assert!(
        dbs[f1_idx]
            .list_iceberg_refresh_schedules()
            .iter()
            .any(|s| s.schedule_id == "s1"),
        "healthy follower f1 must list schedule s1"
    );

    // For the first second, only f2 stays halted below sched_idx with an empty schedule list.
    let halt_dl = Instant::now() + Duration::from_secs(2);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(Instant::now() < halt_dl, "f2 did not halt on export I/O error");
        std::thread::sleep(Duration::from_millis(20));
    }
    let observe_until = Instant::now() + Duration::from_secs(1);
    while Instant::now() < observe_until {
        assert!(
            nodes[f2_idx].shard_status(0).unwrap().last_applied < sched_idx,
            "f2 must stay below sched_idx={sched_idx} during the first second"
        );
        assert!(
            dbs[f2_idx].list_iceberg_refresh_schedules().is_empty(),
            "f2 schedule list must stay empty while halted"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // After the leader's 3-second grace period, automatic snapshot repair brings f2 up to date.
    let repair_dl = Instant::now() + Duration::from_secs(15);
    while nodes[f2_idx].shard_status(0).unwrap().last_applied < sched_idx
        || dbs[f2_idx].is_multi_raft_apply_halted()
    {
        assert!(
            Instant::now() < repair_dl,
            "leader did not repair halted follower f2 (status={:?}, halted={})",
            nodes[f2_idx].shard_status(0),
            dbs[f2_idx].is_multi_raft_apply_halted()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000913",
        "0000000000000913",
        "span_after_export_io_repair",
    );

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_row_policy_refusals_record_across_replicas_and_survive_restart() {
    let dir = make_temp_dir("row_policy_refusals");
    let (nodes, dbs, router) = spawn_three_node_shard_from_dirs(&dir, None, true);

    let acme_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "k1".into()),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let acme_ch_headers = || {
        BTreeMap::from([
            ("x-api-key".into(), "k1".into()),
            ("content-type".into(), "text/plain".into()),
        ])
    };
    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };
    let assert_all_replicas_healthy = |nodes: &[Arc<MultiRaftClusterNode>], dbs: &[Arc<TrajectDb>], label: &str| {
        let target = max_commit_index(nodes);
        wait_all_replicas_applied(nodes, target, Duration::from_secs(6));
        let expected_err_count = nodes[0].shard_status(0).unwrap().apply_error_count;
        for (i, n) in nodes.iter().enumerate() {
            let st = n.shard_status(0).unwrap();
            assert_eq!(
                st.apply_error_count, expected_err_count,
                "{label}: replica {i} apply_error_count must match peers (status={st:?})"
            );
            assert!(
                st.last_apply_error.is_none(),
                "{label}: replica {i} last_apply_error must stay None (status={st:?})"
            );
            assert!(
                !dbs[i].is_multi_raft_apply_halted()
                    && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
                "{label}: replica {i} must not stop apply"
            );
            assert_eq!(
                st.snapshot_index, 0,
                "{label}: replica {i} must not install a snapshot (status={st:?})"
            );
            assert!(
                st.apply_results_mismatch_peers.is_empty(),
                "{label}: replica {i} must not report apply result mismatch (status={st:?})"
            );
        }
    };

    // Setup: admin creates role acme; acme creates MergeTree `orders` and relational `rel`;
    // admin attaches row-level policies on `orders`, `rel`, and `scores`.
    router
        .propose_ddl_quorum(
            0,
            "CREATE ROLE acme WRITE API_KEY 'k1'".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("CREATE ROLE acme");
    router
        .propose_ddl_quorum(
            0,
            "GRANT ALL ON * TO acme".into(),
            None,
            Duration::from_secs(5),
        )
        .expect("GRANT ALL ON * TO acme");

    for sql in [
        "CREATE TABLE orders (id Int64, project_id String, note String) ENGINE = MergeTree ORDER BY id",
        "INSERT INTO orders VALUES (1, 'a', 'x')",
        "CREATE TABLE rel (id Int64, project_id String, note String)",
        "INSERT INTO rel VALUES (1, 'a', 'x')",
    ] {
        router
            .propose_ddl_quorum(0, sql.into(), Some("acme".into()), Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("setup SQL `{sql}` failed: {e:?}"));
    }

    for sql in [
        "CREATE POLICY p_orders ON orders FOR acme USING (project_id = 'a')",
        "CREATE POLICY p_rel ON rel FOR acme USING (project_id = 'a')",
        "CREATE POLICY p_scores ON scores FOR acme USING (name = 'a')",
    ] {
        router
            .propose_ddl_quorum(0, sql.into(), None, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("policy SQL `{sql}` failed: {e:?}"));
    }
    assert_all_replicas_healthy(&nodes, &dbs, "after_setup");

    let refused_sqls = [
        ("case1_update_orders", "UPDATE orders SET project_id = 'b' WHERE id = 1"),
        (
            "case2_insert_orders_concat",
            "INSERT INTO orders (id, note) VALUES (2, concat('a', 'b'))",
        ),
        (
            "case3_alter_rel_update",
            "ALTER TABLE rel UPDATE project_id = 'b' WHERE id = 1",
        ),
        (
            "case1_explain_analyze_update_orders",
            "EXPLAIN ANALYZE UPDATE orders SET project_id = 'b' WHERE id = 1",
        ),
        (
            "scores_explain_analyze_insert",
            "EXPLAIN ANALYZE INSERT INTO scores (trace_id, name, value) VALUES ('0102030405060708090a0b0c0d0e0f10', 'b', 0.5)",
        ),
    ];

    for (label, sql) in refused_sqls {
        // 1. ExecuteDdl path
        let before_ddl = max_commit_index(&nodes);
        let ddl_err = router
            .propose_ddl_quorum(0, sql.into(), Some("acme".into()), Duration::from_secs(5))
            .expect_err(&format!("{label} ExecuteDdl must be refused"));
        assert!(
            matches!(ddl_err, DbError::PermissionDenied(_)),
            "{label} ExecuteDdl expected PermissionDenied, got {ddl_err:?}"
        );
        assert!(
            max_commit_index(&nodes) > before_ddl,
            "{label} ExecuteDdl must commit refusal entry past {before_ddl}"
        );
        assert_all_replicas_healthy(&nodes, &dbs, &format!("{label}_ddl"));

        // 2. POST /api/v1/query path
        let before_http = max_commit_index(&nodes);
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                body.as_bytes(),
                acme_headers(),
                None,
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("{label} POST /api/v1/query failed unexpectedly: {e:?}"));
        assert_eq!(
            receipt.http_status,
            Some(403),
            "{label} POST /api/v1/query must return HTTP 403"
        );
        assert!(
            receipt.index > before_http && max_commit_index(&nodes) > before_http,
            "{label} POST /api/v1/query must commit refusal entry past {before_http}"
        );
        assert_all_replicas_healthy(&nodes, &dbs, &format!("{label}_http"));
    }

    // Also verify ClickHouse HTTP POST / refuses and records identically across all three servers.
    let before_ch = max_commit_index(&nodes);
    let ch_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            String::new(),
            b"UPDATE orders SET project_id = 'b' WHERE id = 1",
            acme_ch_headers(),
            None,
            Duration::from_secs(5),
        )
        .expect("case1 POST / must return 403");
    assert_eq!(ch_receipt.http_status, Some(403));
    assert!(ch_receipt.index > before_ch && max_commit_index(&nodes) > before_ch);
    assert_all_replicas_healthy(&nodes, &dbs, "case1_ch_http");

    // Verify row 1 keeps `a` in both `orders` and `rel`, and no refused rows were written.
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 1 AND project_id = 'a'"),
            1,
            "replica {i}: orders row 1 must keep project_id = a"
        );
        assert_eq!(query_count(db, "orders"), 1, "replica {i}: orders row count");
        assert_eq!(
            query_count_where(db, "SELECT count() FROM rel WHERE id = 1 AND project_id = 'a'"),
            1,
            "replica {i}: rel row 1 must keep project_id = a"
        );
        assert_eq!(query_count(db, "rel"), 1, "replica {i}: rel row count");
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'b'"),
            0,
            "replica {i}: refused score row must not exist"
        );
    }

    // Subsequent allowed inserts reach all three replicas before restart.
    router
        .propose_ddl_quorum(
            0,
            "INSERT INTO orders VALUES (3, 'a', 'ok_before_restart')".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed orders insert before restart");
    router
        .propose_ddl_quorum(
            0,
            "INSERT INTO scores (trace_id, name, value) VALUES ('0102030405060708090a0b0c0d0e0f10', 'a', 0.5)".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed scores insert before restart");
    assert_all_replicas_healthy(&nodes, &dbs, "before_restart_inserts");
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 3 AND note = 'ok_before_restart'"),
            1,
            "replica {i}: pre-restart orders insert must reach all replicas"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'a'"),
            1,
            "replica {i}: pre-restart scores insert must reach all replicas"
        );
    }

    // Stop and restart all three servers from the same data directories.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) = spawn_three_node_shard_from_dirs(&dir, None, true);
    assert_all_replicas_healthy(&nodes2, &dbs2, "after_restart");
    for (i, db) in dbs2.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 1 AND project_id = 'a'"),
            1,
            "restarted replica {i}: orders row 1 must keep project_id = a"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 3 AND note = 'ok_before_restart'"),
            1,
            "restarted replica {i}: pre-restart orders insert must survive restart"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM rel WHERE id = 1 AND project_id = 'a'"),
            1,
            "restarted replica {i}: rel row 1 must keep project_id = a"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'a'"),
            1,
            "restarted replica {i}: pre-restart scores insert must survive restart"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'b'"),
            0,
            "restarted replica {i}: refused score row must remain absent"
        );
    }

    // Subsequent allowed inserts reach all three replicas after restart.
    router2
        .propose_ddl_quorum(
            0,
            "INSERT INTO orders VALUES (4, 'a', 'ok_after_restart')".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed orders insert after restart");
    router2
        .propose_ddl_quorum(
            0,
            "INSERT INTO scores (trace_id, name, value) VALUES ('0102030405060708090a0b0c0d0e0f11', 'a', 0.75)".into(),
            Some("acme".into()),
            Duration::from_secs(5),
        )
        .expect("allowed scores insert after restart");
    assert_all_replicas_healthy(&nodes2, &dbs2, "after_restart_inserts");
    for (i, db) in dbs2.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM orders WHERE id = 4 AND note = 'ok_after_restart'"),
            1,
            "restarted replica {i}: post-restart orders insert must reach all replicas"
        );
        assert_eq!(
            query_count_where(db, "SELECT count() FROM scores WHERE name = 'a'"),
            2,
            "restarted replica {i}: post-restart scores insert must reach all replicas"
        );
    }

    for n in &nodes2 {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_branch_only_trace_delete_does_not_rebuild_views_across_snapshot_replica() {
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::Span;

    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("branch_only_delete_no_view_rebuild");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = followers[0];
    let f2_idx = followers[1];

    // 1. Cut off follower f2. Through Raft log, write a trace on main, then create usage_mv
    //    (without POPULATE).
    nodes[f2_idx].set_partitioned(true);

    let tid_main = TraceId::new_random();
    let seed = router
        .propose_span_batch_quorum(
            0,
            vec![Span {
                trace_id: tid_main,
                span_id: SpanId::new_random(),
                name: "main_seed".into(),
                user_id: "alice".into(),
                ..Span::default()
            }],
            Duration::from_secs(5),
        )
        .expect("propose main span");
    let wait_two = |target: u64| {
        let dl = Instant::now() + Duration::from_secs(6);
        while nodes[leader_idx].shard_status(0).unwrap().last_applied < target
            || nodes[f1_idx].shard_status(0).unwrap().last_applied < target
        {
            assert!(Instant::now() < dl, "leader/f1 lagged behind {target}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait_two(seed.index);
    for &idx in &[leader_idx, f1_idx] {
        dbs[idx].flush().unwrap();
    }

    let create_mv = router
        .propose_ddl_quorum(
            0,
            "CREATE MATERIALIZED VIEW usage_mv ENGINE = AggregatingMergeTree ORDER BY user_id AS SELECT user_id, count() AS n FROM spans GROUP BY user_id".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("propose CREATE MATERIALIZED VIEW usage_mv");
    wait_two(create_mv.index);

    // 2. On leader and f1, write a second trace ONLY on a branch.
    let tid_branch_only = TraceId::new_random();
    for &idx in &[leader_idx, f1_idx] {
        dbs[idx].query("CREATE BRANCH alt").unwrap();
        dbs[idx]
            .query(&format!(
                "INSERT INTO spans BRANCH 'alt' (trace_id, span_id, name, user_id) VALUES ('{}', '{}', 'draft', 'carol')",
                tid_branch_only.to_hex(),
                SpanId::new_random().to_hex(),
            ))
            .unwrap();
    }

    // 3. Take a snapshot on active replicas and let f2 install it. View must be empty on all three.
    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        create_mv.index,
        Duration::from_secs(10),
        "branch-only delete: f2 snapshot catch-up",
    );
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            db.query("SELECT * FROM usage_mv").unwrap().rows.is_empty(),
            "replica {i}: usage_mv must be empty before erasure"
        );
    }

    // 4. As the first erasure, send DELETE /api/v1/traces/{tid_branch_only}.
    //    The branch row is gone on leader/f1 and usage_mv stays empty on all three replicas.
    let del = router
        .propose_local_http_write_quorum(
            0,
            "DELETE".into(),
            format!("/api/v1/traces/{}", tid_branch_only.to_hex()),
            String::new(),
            b"",
            BTreeMap::new(),
            None,
            Duration::from_secs(5),
        )
        .expect("propose DELETE on branch-only trace");
    assert_eq!(del.http_status, Some(200));
    wait_all_replicas_applied(&nodes, del.index, Duration::from_secs(8));

    for &idx in &[leader_idx, f1_idx] {
        assert!(
            dbs[idx]
                .query("SELECT user_id FROM spans BRANCH 'alt' WHERE user_id = 'carol'")
                .unwrap()
                .rows
                .is_empty(),
            "replica {idx}: branch row must be erased"
        );
    }
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            db.query("SELECT * FROM usage_mv").unwrap().rows.is_empty(),
            "replica {i}: branch-only DELETE must not rebuild usage_mv over main"
        );
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_delete_user_unattributed_media_bytes_level2_vs_level3() {
    use std::collections::HashSet;
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::model::ids::{Hash256, SpanId, TraceId};
    use trajectdb::model::span::Span;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let run_cluster_at_level = |target_level: u32| {
        let dir = make_temp_dir(&format!("delete_user_media_lvl{target_level}"));
        let mut nodes = Vec::new();
        for node_id in 1..=3u64 {
            let mut cfg = MultiRaftNodeConfig::new(
                node_id,
                "127.0.0.1:0",
                dir.join(format!("node_{node_id}")),
            );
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
            let mut scfg = ShardRaftConfig::new(
                0,
                node.node_id(),
                node.addr().to_string(),
                peers,
                dir.join(format!("node_{}/shard_0", node.node_id())),
                db.clone(),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 260;
            scfg.apply_level_max_override = Some(target_level);
            node.add_shard_with_config(scfg).expect("add shard 0");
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

        let settle_dl = Instant::now() + Duration::from_secs(10);
        loop {
            let statuses: Vec<ShardGroupStatus> = nodes
                .iter()
                .map(|n| n.shard_status(0).expect("status"))
                .collect();
            let lc = statuses
                .iter()
                .find(|s| s.role == RaftRole::Leader)
                .map(|s| s.commit_index);
            if let Some(lc) = lc
                && lc > 0
                && statuses
                    .iter()
                    .all(|s| s.apply_level == target_level && s.last_applied >= lc)
            {
                break;
            }
            assert!(
                Instant::now() < settle_dl,
                "shard did not settle at apply level {target_level}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        let key_a = "k-mr-media-admin-a-01234567";
        let key_b = "k-mr-media-admin-b-01234567";
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        for db in &dbs {
            for (role, key, proj) in [
                ("admin_a", key_a, "tenant_a"),
                ("admin_b", key_b, "tenant_b"),
            ] {
                db.create_role(RoleDef {
                    role_name: role.into(),
                    is_superuser: false,
                    can_write: true,
                    can_admin: true,
                    allowed_tables: HashSet::from(["*".into()]),
                    api_key: Some(key.into()),
                    created_ns: now_ns,
                })
                .unwrap();
                db.create_policy(RlsPolicy {
                    policy_name: format!("p_{role}"),
                    table_name: "spans".into(),
                    role_name: role.into(),
                    filter_column: "project_id".into(),
                    filter_value: proj.into(),
                    created_ns: now_ns,
                })
                .unwrap();
            }
        }

        let tid_alice = TraceId::new_random();
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String("tenant_a".into()));
        let sp_res = router
            .propose_span_batch_quorum(
                0,
                vec![Span {
                    trace_id: tid_alice,
                    span_id: SpanId::new_random(),
                    name: "alice_call".into(),
                    user_id: "alice".into(),
                    attributes: attrs,
                    ..Span::default()
                }],
                Duration::from_secs(5),
            )
            .expect("seed alice span");
        wait_all_replicas_applied(&nodes, sp_res.index, Duration::from_secs(8));

        // Admin A creates unattributed media track `call-7` (no user_id) linked only to alice's trace.
        let hdr_a = BTreeMap::from([
            ("authorization".into(), format!("Bearer {key_a}")),
            ("content-type".into(), "application/json".into()),
        ]);
        let track_body = format!(
            r#"{{"track_id":"call-7","trace_id":"{}","track_name":"mic","modality":"AUDIO","codec":"pcm16","sample_rate_hz":16000,"channels":1}}"#,
            tid_alice.to_hex()
        );
        let trk_res = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/media/tracks".into(),
                String::new(),
                track_body.as_bytes(),
                hdr_a.clone(),
                Some(key_a.into()),
                Duration::from_secs(5),
            )
            .expect("create track call-7");
        assert!(
            matches!(trk_res.http_status, Some(200 | 201)),
            "level {target_level}: create track failed: {trk_res:?}"
        );
        wait_all_replicas_applied(&nodes, trk_res.index, Duration::from_secs(8));

        let chunk_res = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/media/tracks/call-7/chunks".into(),
                String::new(),
                br#"{"start_ms":0,"end_ms":100,"data_b64":"Y2x1c3Rlci11bmF0dHJpYnV0ZWQtYXVkaW8tY2h1bms="}"#,
                hdr_a.clone(),
                Some(key_a.into()),
                Duration::from_secs(5),
            )
            .expect("append audio chunk");
        assert!(
            matches!(chunk_res.http_status, Some(200 | 201)),
            "level {target_level}: append chunk failed: {chunk_res:?}"
        );
        wait_all_replicas_applied(&nodes, chunk_res.index, Duration::from_secs(8));
        let chunk_bytes = trajectdb::codec::base64::base64_decode(
            chunk_res.http_body_b64.as_deref().unwrap_or(""),
        )
        .unwrap();
        let chunk_json =
            trajectdb::codec::json::parse(std::str::from_utf8(&chunk_bytes).unwrap()).unwrap();
        let chunk_hash_hex = chunk_json
            .get("blob_hash")
            .and_then(JsonValue::as_str)
            .expect("blob_hash in chunk reply")
            .to_string();
        let chunk_hash = Hash256::from_hex(&chunk_hash_hex).unwrap();

        // Run DELETE USER 'alice' as superuser (no auth header) through Raft at `target_level`.
        let del_res = router
            .propose_ddl_quorum(0, "DELETE USER 'alice'".to_string(), None, Duration::from_secs(5))
            .expect("propose DELETE USER alice");
        wait_all_replicas_applied(&nodes, del_res.index, Duration::from_secs(8));

        let expect_erased = target_level >= 3;
        for (i, db) in dbs.iter().enumerate() {
            db.vacuum().unwrap();
            assert_eq!(
                db.get_media_blob(chunk_hash).is_err(),
                expect_erased,
                "level {target_level} replica {i}: unattributed chunk bytes erasure mismatch"
            );
            assert_eq!(
                db.media_acl().has_entry("media_track:call-7"),
                !expect_erased,
                "level {target_level} replica {i}: media_track:call-7 ACL state mismatch"
            );
        }

        // Another customer (Admin B) attempts to store a track with the same ID `call-7`.
        let tid_b = TraceId::new_random();
        let hdr_b = BTreeMap::from([
            ("authorization".into(), format!("Bearer {key_b}")),
            ("content-type".into(), "application/json".into()),
        ]);
        let track_body_b = format!(
            r#"{{"track_id":"call-7","trace_id":"{}","track_name":"mic","modality":"AUDIO","codec":"pcm16","sample_rate_hz":16000,"channels":1}}"#,
            tid_b.to_hex()
        );
        let b_res = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/media/tracks".into(),
                String::new(),
                track_body_b.as_bytes(),
                hdr_b,
                Some(key_b.into()),
                Duration::from_secs(5),
            )
            .expect("propose admin_b track call-7");
        wait_all_replicas_applied(&nodes, b_res.index, Duration::from_secs(8));
        if expect_erased {
            assert!(
                matches!(b_res.http_status, Some(200 | 201)),
                "level 3: admin_b must be allowed to create call-7 after level-3 erasure, got {b_res:?}"
            );
        } else {
            assert_eq!(
                b_res.http_status,
                Some(403),
                "level 2: admin_b must receive 403 cross-tenant overwrite rejected matching v1.13.2, got {b_res:?}"
            );
            let body_bytes = trajectdb::codec::base64::base64_decode(
                b_res.http_body_b64.as_deref().unwrap_or(""),
            )
            .unwrap_or_default();
            let body_str = String::from_utf8_lossy(&body_bytes);
            assert!(
                body_str.contains("cross-tenant overwrite rejected"),
                "level 2: expected cross-tenant overwrite rejected message, got: {body_str}"
            );
        }

        for n in &nodes {
            n.stop();
        }
        let _ = std::fs::remove_dir_all(&dir);
    };

    run_cluster_at_level(2);
    run_cluster_at_level(3);
}

fn exec_geo_sql(db: &TrajectDb, sql: &str) {
    let mut headers = HashMap::new();
    headers.insert("content-type".into(), "application/json".into());
    let mut payload = BTreeMap::new();
    payload.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(payload).to_canonical_string();
    let resp = trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers,
            body: body.into_bytes(),
        },
    );
    let resp_body = String::from_utf8_lossy(&resp.body);
    assert_eq!(
        resp.status, 200,
        "geo SQL `{sql}` failed with HTTP {}: {resp_body}",
        resp.status
    );
}

fn spawn_three_node_geo_shard_with_router(
    tag: &str,
    region_id: &str,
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
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn geo node"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(
                DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())))
                    .with_region_id(region_id),
            )
            .expect("open geo db"),
        );
        node.add_shard(0, peers, db.clone(), None)
            .expect("add geo shard 0");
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
            "timed out waiting for geo shard 0 replicas to adopt apply level {APPLY_LEVEL_MAX}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (dir, nodes, dbs, router)
}

fn make_geo_span(id_num: u64, name: &str, tenant_id: Option<&str>) -> trajectdb::model::span::Span {
    let mut attrs = BTreeMap::new();
    if let Some(tid) = tenant_id {
        attrs.insert("tenant_id".into(), JsonValue::String(tid.into()));
    }
    trajectdb::model::span::Span {
        trace_id: trajectdb::model::ids::TraceId::from_hex(&format!("{id_num:032x}")).unwrap(),
        span_id: trajectdb::model::ids::SpanId::from_hex(&format!("{id_num:016x}")).unwrap(),
        name: name.into(),
        start_ns: 1_000 + id_num,
        end_ns: 2_000 + id_num,
        attributes: attrs,
        ..trajectdb::model::span::Span::default()
    }
}

fn compact_and_catchup_partitioned_follower(
    nodes: &[Arc<MultiRaftClusterNode>],
    f2_idx: usize,
    target_applied: u64,
    timeout: Duration,
    desc: &str,
) {
    let active_indices: Vec<usize> = (0..nodes.len()).filter(|&i| i != f2_idx).collect();
    let apply_deadline = Instant::now() + Duration::from_secs(15);
    while !active_indices.iter().all(|&i| {
        nodes[i]
            .shard_status(0)
            .is_ok_and(|st| st.last_applied >= target_applied)
    }) {
        assert!(
            Instant::now() < apply_deadline,
            "{desc}: active replicas did not reach applied_index {target_applied}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let mut snap_idx = u64::MAX;
    for &i in &active_indices {
        let sidx = nodes[i]
            .force_compact_snapshot(0)
            .expect("compact active replica snapshot");
        snap_idx = snap_idx.min(sidx);
    }
    assert!(
        snap_idx >= target_applied,
        "{desc}: compacted snapshot index {snap_idx} < target {target_applied}"
    );

    crate::raft_snapshot::wait_leader_snapshot_ready_for_follower(
        nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        Duration::from_secs(10),
    );
    nodes[f2_idx].set_partitioned(false);
    crate::raft_snapshot::wait_follower_snapshot_installed(
        nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        snap_idx,
        target_applied,
        timeout,
        desc,
    );
}

fn assert_forbidden_span_refused(db: &TrajectDb, span: trajectdb::model::span::Span, ctx: &str) {
    let err_append = db
        .ingest_spans(vec![span.clone()])
        .expect_err("new forbidden append span must still be refused");
    assert!(
        matches!(err_append, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation")),
        "{ctx}: expected geo_residency_violation on ingest_spans, got: {err_append:?}"
    );
    let err_lww = db
        .ingest_spans_lww(vec![span.clone()])
        .expect_err("new forbidden LWW span must still be refused");
    assert!(
        matches!(err_lww, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation")),
        "{ctx}: expected geo_residency_violation on ingest_spans_lww, got: {err_lww:?}"
    );
    let err_rebal = db
        .import_rebalanced_spans(vec![span])
        .expect_err("rebalance import of forbidden span must still be refused");
    assert!(
        matches!(err_rebal, DbError::PermissionDenied(ref m) if m.contains("geo_residency_violation")),
        "{ctx}: expected geo_residency_violation on import_rebalanced_spans, got: {err_rebal:?}"
    );
}

const GEO_POLICY_ACME_US: &str =
    "SET GEO RESIDENCY POLICY 'acme' REGION 'us-east-1' ALLOWED 'us-east-1' MODE STRICT";
const GEO_POLICY_ACME_EU: &str =
    "SET GEO RESIDENCY POLICY 'acme' REGION 'eu-west-1' ALLOWED 'eu-west-1' MODE STRICT";
const GEO_POLICY_DROP_ACME: &str = "DROP GEO RESIDENCY POLICY 'acme'";

#[test]
fn test_geo_residency_snapshot_install_case1_untenanted_then_policy() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_case1", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    let s_untenanted = make_geo_span(0x101, "case1_untenanted", None);
    let r1 = router
        .propose_span_batch_quorum(0, vec![s_untenanted.clone()], Duration::from_secs(5))
        .expect("case 1 seed untenanted span");
    wait_all_replicas_applied(&nodes, r1.index, Duration::from_secs(5));

    for db in &dbs {
        exec_geo_sql(db, GEO_POLICY_ACME_US);
    }

    nodes[f2_idx].set_partitioned(true);
    let s_after = make_geo_span(0x102, "case1_acme_after", Some("acme"));
    let r2 = router
        .propose_span_batch_quorum(0, vec![s_after.clone()], Duration::from_secs(5))
        .expect("case 1 post-policy acme span");

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r2.index,
        Duration::from_secs(15),
        "case 1 follower snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "case 1: follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "case 1: unexpected follower apply error"
    );
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 2, "case 1: follower span count");
    assert_eq!(
        dbs[f2_idx].get_trace_spans(&s_untenanted.trace_id).unwrap().len(),
        1,
        "case 1: follower missing untenanted span"
    );
    assert_eq!(
        dbs[f2_idx].get_trace_spans(&s_after.trace_id).unwrap().len(),
        1,
        "case 1: follower missing post-policy span"
    );

    // After case 1, a new forbidden (untenanted) span is still refused on the follower.
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x103, "case1_forbidden_new", None),
        "case 1 post-install",
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_install_case2_tenant_then_policy_moved() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_case2", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    for db in &dbs {
        exec_geo_sql(db, GEO_POLICY_ACME_US);
    }
    let s_acme = make_geo_span(0x201, "case2_acme_old", Some("acme"));
    let r1 = router
        .propose_span_batch_quorum(0, vec![s_acme.clone()], Duration::from_secs(5))
        .expect("case 2 seed acme span");
    wait_all_replicas_applied(&nodes, r1.index, Duration::from_secs(5));

    for db in &dbs {
        exec_geo_sql(db, GEO_POLICY_ACME_EU);
    }

    nodes[f2_idx].set_partitioned(true);
    let s_other = make_geo_span(0x202, "case2_other_us", Some("other_us"));
    let r2 = router
        .propose_span_batch_quorum(0, vec![s_other.clone()], Duration::from_secs(5))
        .expect("case 2 allowed span after policy move");

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r2.index,
        Duration::from_secs(15),
        "case 2 follower snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "case 2: follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "case 2: unexpected follower apply error"
    );
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 2, "case 2: follower span count");
    assert_eq!(
        dbs[f2_idx].get_trace_spans(&s_acme.trace_id).unwrap().len(),
        1,
        "case 2: follower missing pre-move acme span"
    );
    assert_eq!(
        dbs[f2_idx].get_trace_spans(&s_other.trace_id).unwrap().len(),
        1,
        "case 2: follower missing post-move span"
    );

    // After case 2, a new forbidden (acme) span is still refused on the follower.
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x203, "case2_forbidden_acme_new", Some("acme")),
        "case 2 post-install",
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_install_case3_policy_dropped_then_untenanted() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_case3", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    for db in &dbs {
        exec_geo_sql(db, GEO_POLICY_ACME_US);
        exec_geo_sql(db, GEO_POLICY_DROP_ACME);
    }
    let s1 = make_geo_span(0x301, "case3_untenanted_1", None);
    let r1 = router
        .propose_span_batch_quorum(0, vec![s1.clone()], Duration::from_secs(5))
        .expect("case 3 seed untenanted span");
    wait_all_replicas_applied(&nodes, r1.index, Duration::from_secs(5));

    nodes[f2_idx].set_partitioned(true);
    let s2 = make_geo_span(0x302, "case3_untenanted_2", None);
    let r2 = router
        .propose_span_batch_quorum(0, vec![s2.clone()], Duration::from_secs(5))
        .expect("case 3 second untenanted span");

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r2.index,
        Duration::from_secs(15),
        "case 3 follower snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "case 3: follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "case 3: unexpected follower apply error"
    );
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 2, "case 3: follower span count");
    assert_eq!(dbs[f2_idx].get_trace_spans(&s1.trace_id).unwrap().len(), 1);
    assert_eq!(dbs[f2_idx].get_trace_spans(&s2.trace_id).unwrap().len(), 1);

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_install_empty_follower_with_policy() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_empty_follower", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    // Partition f2 before any span is written so f2 has zero local rows.
    nodes[f2_idx].set_partitioned(true);
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 0);

    let s_untenanted = make_geo_span(0x401, "empty_follower_untenanted", None);
    let r1 = router
        .propose_span_batch_quorum(0, vec![s_untenanted.clone()], Duration::from_secs(5))
        .expect("empty follower seed untenanted span on quorum");
    let active_indices: Vec<usize> = (0..3).filter(|&i| i != f2_idx).collect();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !active_indices.iter().all(|&i| {
        nodes[i]
            .shard_status(0)
            .is_ok_and(|st| st.last_applied >= r1.index)
    }) {
        assert!(Instant::now() < deadline, "active replicas did not apply r1");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Apply policy P on all three nodes while f2 still holds zero rows.
    for db in &dbs {
        exec_geo_sql(db, GEO_POLICY_ACME_US);
    }
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 0);

    let s_acme = make_geo_span(0x402, "empty_follower_acme", Some("acme"));
    let r2 = router
        .propose_span_batch_quorum(0, vec![s_acme.clone()], Duration::from_secs(5))
        .expect("empty follower acme span");

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r2.index,
        Duration::from_secs(15),
        "empty follower with policy snapshot catchup",
    );

    assert!(
        !dbs[f2_idx].is_multi_raft_apply_halted(),
        "empty follower with policy must not halt"
    );
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "empty follower with policy: unexpected apply error"
    );
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 2);
    assert_eq!(dbs[f2_idx].get_trace_spans(&s_untenanted.trace_id).unwrap().len(), 1);
    assert_eq!(dbs[f2_idx].get_trace_spans(&s_acme.trace_id).unwrap().len(), 1);

    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x403, "empty_follower_forbidden_new", None),
        "empty follower post-install",
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_install_bulk_over_4096_spans() {
    const BULK_EXTRA_SPANS: usize = 4_104;
    const BATCH_SIZE: usize = 456;

    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_bulk_4096", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    // Seed an untenanted span before setting policy P so the bulk snapshot carries a stored
    // pre-policy row alongside > 4,096 allowed spans (triggering `bulk_span_replay`).
    let s_untenanted = make_geo_span(0x50_0000, "bulk_untenanted_seed", None);
    let r_seed = router
        .propose_span_batch_quorum(0, vec![s_untenanted.clone()], Duration::from_secs(5))
        .expect("seed untenanted span");
    wait_all_replicas_applied(&nodes, r_seed.index, Duration::from_secs(5));

    for db in &dbs {
        exec_geo_sql(db, GEO_POLICY_ACME_US);
    }

    nodes[f2_idx].set_partitioned(true);

    let mut last_idx = r_seed.index;
    let mut written = 0usize;
    while written < BULK_EXTRA_SPANS {
        let take = (BULK_EXTRA_SPANS - written).min(BATCH_SIZE);
        let batch: Vec<_> = (0..take)
            .map(|offset| {
                let id_num = 0x50_0001 + (written + offset) as u64;
                make_geo_span(id_num, "bulk_acme_span", Some("acme"))
            })
            .collect();
        let receipt = router
            .propose_span_batch_quorum(0, batch, Duration::from_secs(10))
            .expect("propose bulk acme batch");
        last_idx = receipt.index;
        written += take;
    }

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        last_idx,
        Duration::from_secs(30),
        "bulk (>4096 spans) follower snapshot catchup",
    );

    let expected_total = (1 + BULK_EXTRA_SPANS) as u64;
    assert!(
        !dbs[f2_idx].is_multi_raft_apply_halted(),
        "bulk snapshot follower must not halt"
    );
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "bulk snapshot follower: unexpected apply error"
    );
    assert_eq!(
        query_count(&dbs[leader_idx], "spans"),
        expected_total,
        "leader span count mismatch"
    );
    assert_eq!(
        query_count(&dbs[f2_idx], "spans"),
        expected_total,
        "follower span count mismatch after >4096-span snapshot install"
    );
    assert_eq!(
        dbs[f2_idx].get_trace_spans(&s_untenanted.trace_id).unwrap().len(),
        1,
        "follower missing pre-policy untenanted span"
    );

    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x5f_ffff, "bulk_forbidden_new", None),
        "bulk snapshot post-install",
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);
    let _ = std::fs::remove_dir_all(&dir);
}

fn coord_http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect(addr).expect("connect coordinator http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("set read timeout");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct && !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write request head");
    if !body.is_empty() {
        stream.write_all(body).expect("write request body");
    }
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read response");
    let resp_str = String::from_utf8_lossy(&resp).to_string();
    let mut parts = resp_str.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let resp_body = parts.next().unwrap_or("").to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body)
}

#[test]
fn test_coordinator_branch_span_and_otlp_tenant_routing_all_levels() {
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::server::http::spawn_server;
    use trajectdb::storage::branching::DEFAULT_TENANT_ID;

    let run_at_level = |target_level: u32| {
        let dir = make_temp_dir(&format!("coord_branch_tenant_lvl{target_level}"));
        let admin_key = "k_branch_tenant_admin";

        let mut nodes = Vec::new();
        for node_id in 1..=3u64 {
            let mut cfg = MultiRaftNodeConfig::new(
                node_id,
                "127.0.0.1:0",
                dir.join(format!("node_{node_id}")),
            );
            cfg.heartbeat_ms = 35;
            cfg.election_timeout_ms = 260;
            nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
        }

        let mut dbs = Vec::new();
        let mut servers = Vec::new();
        for node in &nodes {
            let peers = peer_map_for(&nodes, node.node_id());
            let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
            db_cfg.api_keys = vec![admin_key.into()];
            let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
            let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn shard http");
            let mut scfg = ShardRaftConfig::new(
                0,
                node.node_id(),
                node.addr().to_string(),
                peers,
                dir.join(format!("node_{}/shard_0", node.node_id())),
                db.clone(),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 260;
            scfg.apply_level_max_override = Some(target_level);
            node.add_shard_with_config(scfg).expect("add shard 0");
            dbs.push(db);
            servers.push(srv);
        }

        let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
        let settle_dl = Instant::now() + Duration::from_secs(10);
        loop {
            let statuses: Vec<ShardGroupStatus> = nodes
                .iter()
                .map(|n| n.shard_status(0).expect("status"))
                .collect();
            let lc = statuses
                .iter()
                .find(|s| s.role == RaftRole::Leader)
                .map(|s| s.commit_index);
            if let Some(lc) = lc
                && lc > 0
                && statuses
                    .iter()
                    .all(|s| s.apply_level == target_level && s.last_applied >= lc)
            {
                break;
            }
            assert!(
                Instant::now() < settle_dl,
                "level {target_level}: shard did not settle"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        let replicas: Vec<ShardReplicaEndpoint> = nodes
            .iter()
            .zip(servers.iter())
            .map(|(n, srv)| {
                ShardReplicaEndpoint::new(
                    n.node_id(),
                    0,
                    format!("http://{}", srv.addr),
                    n.addr().to_string(),
                )
            })
            .collect();
        let mut rep_map = HashMap::new();
        rep_map.insert(0u32, replicas);
        let router = Arc::new(ShardLeaderRouter::with_replicas(rep_map, None, "localhost"));
        let _ = router.discover_leader(0);

        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(
            0,
            servers
                .iter()
                .map(|s| format!("http://{}", s.addr))
                .collect(),
        );
        let coord_cfg =
            CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router));
        let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
        let coord_addr = coord.addr.to_string();
        let auth_val = format!("Bearer {admin_key}");
        let hdrs = [("Authorization", auth_val.as_str())];

        let sync_all = |label: &str| {
            let (_, st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
            wait_all_replicas_applied(&nodes, st.commit_index, Duration::from_secs(8));
            for (i, n) in nodes.iter().enumerate() {
                let s = n.shard_status(0).expect("status");
                assert!(
                    s.last_apply_error.is_none(),
                    "level {target_level} ({label}): replica {i} halted: {:?}",
                    s.last_apply_error
                );
                assert!(
                    !dbs[i].is_multi_raft_apply_halted(),
                    "level {target_level} ({label}): replica {i} db halted"
                );
            }
        };

        // 1. Create `exp` for tenant `acme` BEFORE any untenant'd `exp` exists.
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches",
            &hdrs,
            br#"{"name":"exp","tenant":"acme"}"#,
        );
        assert_eq!(st, 201, "level {target_level}: create acme exp: {body}");
        sync_all("create acme exp");

        // Write via query `?tenant=acme` when ONLY `acme`'s `exp` exists -> must succeed (201).
        let t1 = TraceId::new_random().to_hex();
        let s1 = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches/exp/spans?tenant=acme",
            &hdrs,
            format!(r#"{{"trace_id":"{t1}","span_id":"{s1}","name":"acme_only_query"}}"#).as_bytes(),
        );
        assert_eq!(
            st, 201,
            "level {target_level}: POST /api/v1/branches/exp/spans?tenant=acme failed: {body}"
        );
        sync_all("acme_only_query");

        // 2. Now ALSO create an untenant'd `exp` and a special-char tenant `a&b%` `exp`.
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches",
            &hdrs,
            br#"{"name":"exp"}"#,
        );
        assert_eq!(st, 201, "level {target_level}: create default exp: {body}");
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches",
            &hdrs,
            br#"{"name":"exp","tenant":"a&b%"}"#,
        );
        assert_eq!(st, 201, "level {target_level}: create a&b% exp: {body}");
        sync_all("create default and special exp");

        // Query `?tenant=acme` while untenant'd `exp` also exists.
        let t2 = TraceId::new_random().to_hex();
        let s2 = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches/exp/spans?tenant=acme",
            &hdrs,
            format!(r#"{{"trace_id":"{t2}","span_id":"{s2}","name":"acme_coexist_query"}}"#)
                .as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: acme coexist query: {body}");

        // Wrapper `{"spans":[...],"tenant":"acme"}` (no query tenant).
        let t3 = TraceId::new_random().to_hex();
        let s3 = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches/exp/spans",
            &hdrs,
            format!(
                r#"{{"spans":[{{"trace_id":"{t3}","span_id":"{s3}","name":"acme_wrapper"}}],"tenant":"acme"}}"#
            )
            .as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: acme wrapper: {body}");

        // Special-char tenant `a&b%` via query `?tenant=a%26b%25` and via wrapper JSON.
        let t4 = TraceId::new_random().to_hex();
        let s4 = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches/exp/spans?tenant=a%26b%25",
            &hdrs,
            format!(r#"{{"trace_id":"{t4}","span_id":"{s4}","name":"special_query"}}"#).as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: special query: {body}");

        let t5 = TraceId::new_random().to_hex();
        let s5 = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches/exp/spans",
            &hdrs,
            format!(
                r#"{{"spans":[{{"trace_id":"{t5}","span_id":"{s5}","name":"special_wrapper"}}],"tenant":"a&b%"}}"#
            )
            .as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: special wrapper: {body}");

        // OTLP writes targeting branch `exp` for `acme` and `a&b%` via query string.
        let t6 = TraceId::new_random().to_hex();
        let s6 = SpanId::new_random().to_hex();
        let otlp_acme = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{t6}","spanId":"{s6}","name":"otlp_acme","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#
        );
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/v1/traces?branch=exp&tenant=acme",
            &hdrs,
            otlp_acme.as_bytes(),
        );
        assert_eq!(st, 200, "level {target_level}: otlp acme: {body}");

        let t7 = TraceId::new_random().to_hex();
        let s7 = SpanId::new_random().to_hex();
        let otlp_special = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{t7}","spanId":"{s7}","name":"otlp_special","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#
        );
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/v1/traces?branch=exp&tenant=a%26b%25",
            &hdrs,
            otlp_special.as_bytes(),
        );
        assert_eq!(st, 200, "level {target_level}: otlp special: {body}");
        sync_all("all tenanted branch writes");

        // Verify strict branch-tenant isolation across all 3 replicas.
        for (i, db) in dbs.iter().enumerate() {
            let acme_names: Vec<String> = db
                .list_branch_spans("exp", "acme", None)
                .expect("list acme exp")
                .into_iter()
                .map(|sp| sp.name)
                .collect();
            for expected in [
                "acme_only_query",
                "acme_coexist_query",
                "acme_wrapper",
                "otlp_acme",
            ] {
                assert!(
                    acme_names.iter().any(|n| n == expected),
                    "level {target_level} replica {i}: missing '{expected}' in acme exp: {acme_names:?}"
                );
            }
            assert_eq!(
                acme_names.len(),
                4,
                "level {target_level} replica {i}: unexpected spans in acme exp: {acme_names:?}"
            );

            let special_names: Vec<String> = db
                .list_branch_spans("exp", "a&b%", None)
                .expect("list a&b% exp")
                .into_iter()
                .map(|sp| sp.name)
                .collect();
            for expected in ["special_query", "special_wrapper", "otlp_special"] {
                assert!(
                    special_names.iter().any(|n| n == expected),
                    "level {target_level} replica {i}: missing '{expected}' in a&b% exp: {special_names:?}"
                );
            }
            assert_eq!(
                special_names.len(),
                3,
                "level {target_level} replica {i}: unexpected spans in a&b% exp: {special_names:?}"
            );

            let default_names: Vec<String> = db
                .list_branch_spans("exp", DEFAULT_TENANT_ID, None)
                .expect("list default exp")
                .into_iter()
                .map(|sp| sp.name)
                .collect();
            assert!(
                default_names.is_empty(),
                "level {target_level} replica {i}: untenant'd exp must stay empty, got: {default_names:?}"
            );
        }

        // 3. Guard: a lone span with `"tenant_id":"acme"` sent to a branch without a tenant must
        // stay 201 and land in that untenant'd branch (never treat lone-span `tenant_id` as the
        // branch tenant).
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches",
            &hdrs,
            br#"{"name":"plain_only"}"#,
        );
        assert_eq!(st, 201, "level {target_level}: create plain_only: {body}");
        sync_all("create plain_only");

        let t8 = TraceId::new_random().to_hex();
        let s8 = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/branches/plain_only/spans",
            &hdrs,
            format!(
                r#"{{"trace_id":"{t8}","span_id":"{s8}","name":"lone_span_attr_guard","tenant_id":"acme"}}"#
            )
            .as_bytes(),
        );
        assert_eq!(
            st, 201,
            "level {target_level}: lone span with tenant_id attr to untenant'd branch must stay 201: {body}"
        );
        sync_all("lone_span_attr_guard");
        for (i, db) in dbs.iter().enumerate() {
            let names: Vec<String> = db
                .list_branch_spans("plain_only", DEFAULT_TENANT_ID, None)
                .expect("list plain_only")
                .into_iter()
                .map(|sp| sp.name)
                .collect();
            assert_eq!(
                names,
                vec!["lone_span_attr_guard".to_string()],
                "level {target_level} replica {i}: plain_only must hold lone span"
            );
        }

        // 3b. Leader pre-check refusals through coordinator (REST query, wrapper, and OTLP):
        // missing branch for tenant (`?tenant=ghost` on untenanted `plain_only`) returns 404,
        // and a role with a row policy for `beta` sending `?tenant=acme` returns 403. Neither
        // appends to the Raft log and no replica halts.
        for ddl in [
            "CREATE ROLE r_beta WRITE API_KEY 'k_beta'",
            "GRANT ALL ON spans TO r_beta",
            "CREATE POLICY p_beta ON spans FOR r_beta USING (project_id = 'beta')",
        ] {
            let r = router
                .propose_ddl_quorum(0, ddl.into(), None, Duration::from_secs(5))
                .expect("setup r_beta DDL");
            wait_all_replicas_applied(&nodes, r.index, Duration::from_secs(5));
        }
        sync_all("setup r_beta role");

        let leader_log_len = || {
            let (_, st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
            st.log_len
        };

        // Missing tenant branch (`?tenant=ghost` on untenanted `plain_only`): 404, log_len unchanged.
        for (label, path, req_body) in [
            (
                "ghost_query",
                "/api/v1/branches/plain_only/spans?tenant=ghost",
                format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"ghost_q"}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
            (
                "ghost_wrapper",
                "/api/v1/branches/plain_only/spans",
                format!(
                    r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"ghost_w"}}],"tenant":"ghost"}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
            (
                "ghost_otlp",
                "/v1/traces?branch=plain_only&tenant=ghost",
                format!(
                    r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"ghost_otlp","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
        ] {
            let log_before = leader_log_len();
            let (st, body) = coord_http_request(&coord_addr, "POST", path, &hdrs, req_body.as_bytes());
            assert_eq!(
                st, 404,
                "level {target_level} ({label}): missing tenant branch must return 404, got {st}: {body}"
            );
            assert_eq!(
                leader_log_len(),
                log_before,
                "level {target_level} ({label}): 404 refusal must not append to Raft log"
            );
            sync_all(label);
        }

        // Role `r_beta` (row policy for `beta`) sending `?tenant=acme`: 403, log_len unchanged.
        let beta_auth = "Bearer k_beta";
        let beta_hdrs = [("Authorization", beta_auth)];
        for (label, path, req_body) in [
            (
                "beta_foreign_query",
                "/api/v1/branches/exp/spans?tenant=acme",
                format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"beta_q","project_id":"beta"}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
            (
                "beta_foreign_wrapper",
                "/api/v1/branches/exp/spans",
                format!(
                    r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"beta_w","project_id":"beta"}}],"tenant":"acme"}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
            (
                "beta_foreign_otlp",
                "/v1/traces?branch=exp&tenant=acme",
                format!(
                    r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"project_id","value":{{"stringValue":"beta"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"beta_otlp","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
        ] {
            let log_before = leader_log_len();
            let (st, body) =
                coord_http_request(&coord_addr, "POST", path, &beta_hdrs, req_body.as_bytes());
            assert_eq!(
                st, 403,
                "level {target_level} ({label}): foreign tenant for r_beta must return 403, got {st}: {body}"
            );
            assert_eq!(
                leader_log_len(),
                log_before,
                "level {target_level} ({label}): 403 refusal must not append to Raft log"
            );
            sync_all(label);
        }

        // 3c. Empty `?tenant=` / `?tenant=%20` through coordinator must return 400 matching
        // single-server validation without appending to Raft or writing to the untenanted branch.
        for (label, path, req_body) in [
            (
                "empty_tenant_query",
                "/api/v1/branches/plain_only/spans?tenant=",
                format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"empty_q"}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
            (
                "blank_tenant_query",
                "/api/v1/branches/plain_only/spans?tenant=%20",
                format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"blank_q"}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
            (
                "empty_tenant_otlp",
                "/v1/traces?branch=plain_only&tenant=",
                format!(
                    r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"empty_otlp","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                ),
            ),
        ] {
            let log_before = leader_log_len();
            let (st, body) = coord_http_request(&coord_addr, "POST", path, &hdrs, req_body.as_bytes());
            assert_eq!(
                st, 400,
                "level {target_level} ({label}): empty tenant must return 400, got {st}: {body}"
            );
            assert!(
                body.contains("tenant_id must be a non-empty string"),
                "level {target_level} ({label}): expected single-server error text, got: {body}"
            );
            assert_eq!(
                leader_log_len(),
                log_before,
                "level {target_level} ({label}): 400 refusal must not append to Raft log"
            );
            sync_all(label);
        }

        // Verify refused requests wrote nothing to `plain_only` or `acme`'s `exp`.
        for (i, db) in dbs.iter().enumerate() {
            let plain_names: Vec<String> = db
                .list_branch_spans("plain_only", DEFAULT_TENANT_ID, None)
                .expect("list plain_only after refusals")
                .into_iter()
                .map(|sp| sp.name)
                .collect();
            assert_eq!(
                plain_names,
                vec!["lone_span_attr_guard".to_string()],
                "level {target_level} replica {i}: refused writes must not modify plain_only"
            );
            let acme_count = db
                .list_branch_spans("exp", "acme", None)
                .expect("list acme exp after refusals")
                .len();
            assert_eq!(
                acme_count, 4,
                "level {target_level} replica {i}: refused writes must not modify acme exp"
            );
        }

        // 4. Normal span write after all branch cases reaches all 3 servers cleanly.
        let t_ok = TraceId::new_random().to_hex();
        let s_ok = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &hdrs,
            format!(r#"{{"trace_id":"{t_ok}","span_id":"{s_ok}","name":"after_branch_ok"}}"#)
                .as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: normal span write: {body}");
        sync_all("after_branch_ok");
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(db, "SELECT count() FROM spans WHERE name = 'after_branch_ok'"),
                1,
                "level {target_level} replica {i}: missing normal span after branch writes"
            );
        }

        drop(coord);
        drop(servers);
        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(dbs);
        let _ = std::fs::remove_dir_all(&dir);
    };

    for level in [1u32, 2, 3] {
        run_at_level(level);
    }
}

#[test]
fn test_sql_insert_into_scores_with_current_database_geo_residency_levels_2_and_3() {
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::server::http::spawn_server;

    let run_at_level = |target_level: u32| {
        let dir = make_temp_dir(&format!("sql_scores_geo_lvl{target_level}"));
        let admin_key = "k_sql_scores_geo_admin";

        let mut nodes = Vec::new();
        for node_id in 1..=3u64 {
            let mut cfg = MultiRaftNodeConfig::new(
                node_id,
                "127.0.0.1:0",
                dir.join(format!("node_{node_id}")),
            );
            cfg.heartbeat_ms = 35;
            cfg.election_timeout_ms = 260;
            nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
        }

        let mut dbs = Vec::new();
        let mut servers = Vec::new();
        for node in &nodes {
            let peers = peer_map_for(&nodes, node.node_id());
            let mut db_cfg =
                DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id()))).with_region_id("us-east-1");
            db_cfg.api_keys = vec![admin_key.into()];
            let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
            let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn shard http");
            let mut scfg = ShardRaftConfig::new(
                0,
                node.node_id(),
                node.addr().to_string(),
                peers,
                dir.join(format!("node_{}/shard_0", node.node_id())),
                db.clone(),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 260;
            scfg.apply_level_max_override = Some(target_level);
            node.add_shard_with_config(scfg).expect("add shard 0");
            dbs.push(db);
            servers.push(srv);
        }

        let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
        let settle_dl = Instant::now() + Duration::from_secs(10);
        loop {
            let statuses: Vec<ShardGroupStatus> = nodes
                .iter()
                .map(|n| n.shard_status(0).expect("status"))
                .collect();
            let lc = statuses
                .iter()
                .find(|s| s.role == RaftRole::Leader)
                .map(|s| s.commit_index);
            if let Some(lc) = lc
                && lc > 0
                && statuses
                    .iter()
                    .all(|s| s.apply_level == target_level && s.last_applied >= lc)
            {
                break;
            }
            assert!(
                Instant::now() < settle_dl,
                "level {target_level}: shard did not settle"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        let replicas: Vec<ShardReplicaEndpoint> = nodes
            .iter()
            .zip(servers.iter())
            .map(|(n, srv)| {
                ShardReplicaEndpoint::new(
                    n.node_id(),
                    0,
                    format!("http://{}", srv.addr),
                    n.addr().to_string(),
                )
            })
            .collect();
        let mut rep_map = HashMap::new();
        rep_map.insert(0u32, replicas);
        let router = Arc::new(ShardLeaderRouter::with_replicas(rep_map, None, "localhost"));
        let _ = router.discover_leader(0);

        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(
            0,
            servers
                .iter()
                .map(|s| format!("http://{}", s.addr))
                .collect(),
        );
        let coord_cfg =
            CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(Arc::clone(&router));
        let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
        let coord_addr = coord.addr.to_string();
        let auth_val = format!("Bearer {admin_key}");
        let hdrs = [("Authorization", auth_val.as_str())];

        let sync_all = |label: &str| {
            let (_, st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
            wait_all_replicas_applied(&nodes, st.commit_index, Duration::from_secs(8));
            for (i, n) in nodes.iter().enumerate() {
                let s = n.shard_status(0).expect("status");
                assert!(
                    s.last_apply_error.is_none(),
                    "level {target_level} ({label}): replica {i} halted: {:?}",
                    s.last_apply_error
                );
                assert!(
                    !dbs[i].is_multi_raft_apply_halted(),
                    "level {target_level} ({label}): replica {i} db halted"
                );
            }
        };

        // Seed two traces BEFORE enabling strict geo policies so both exist in durable storage
        // on all 3 replicas: `allowed_tid` belongs to `acme`, `forbidden_tid` belongs to `eu_only`.
        let allowed_tid = TraceId::new_random().to_hex();
        let forbidden_tid = TraceId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &hdrs,
            format!(
                r#"[{{"trace_id":"{allowed_tid}","span_id":"{}","name":"seed_acme","tenant_id":"acme"}},{{"trace_id":"{forbidden_tid}","span_id":"{}","name":"seed_eu","tenant_id":"eu_only"}}]"#,
                SpanId::new_random().to_hex(),
                SpanId::new_random().to_hex(),
            )
            .as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: seed spans: {body}");
        sync_all("seed traces");
        for db in &dbs {
            db.flush().expect("flush seeded spans");
        }

        // Enable strict geo residency policies on all 3 replicas (`us-east-1` allows `acme`,
        // forbids `eu_only`).
        for db in &dbs {
            db.query(
                "SET GEO RESIDENCY POLICY 'acme' REGION 'us-east-1' ALLOWED 'us-east-1' MODE STRICT",
            )
            .expect("set acme geo policy");
            db.query(
                "SET GEO RESIDENCY POLICY 'eu_only' REGION 'eu-west-1' ALLOWED 'eu-west-1' MODE STRICT",
            )
            .expect("set eu_only geo policy");
        }

        // 1. Forbidden trace tenant via POST /api/v1/query (`INSERT INTO scores ... currentDatabase()`):
        // must return 403, leave leader `log_len` unchanged, and never halt followers.
        let (_, before_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        let forbid_sql = format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{forbidden_tid}', 'forbid_json', 0.1, currentDatabase())"
        );
        let forbid_body = format!(r#"{{"query":"{forbid_sql}"}}"#);
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &hdrs,
            forbid_body.as_bytes(),
        );
        assert_eq!(
            st, 403,
            "level {target_level}: forbidden SQL score insert (/api/v1/query) must return 403, got {st}: {body}"
        );
        let (_, after_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        assert_eq!(
            after_st.log_len, before_st.log_len,
            "level {target_level}: forbidden SQL score insert (/api/v1/query) must not append to Raft log"
        );
        sync_all("after forbidden /api/v1/query score");

        // 2. Forbidden trace tenant via ClickHouse HTTP POST /:
        // must return 403, leave leader `log_len` unchanged, and never halt followers.
        let (_, before_ch_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        let forbid_ch_sql = format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{forbidden_tid}', 'forbid_ch', 0.1, currentDatabase())"
        );
        let ch_hdrs = [
            ("Authorization", auth_val.as_str()),
            ("Content-Type", "text/plain"),
        ];
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/",
            &ch_hdrs,
            forbid_ch_sql.as_bytes(),
        );
        assert_eq!(
            st, 403,
            "level {target_level}: forbidden SQL score insert (CH HTTP) must return 403, got {st}: {body}"
        );
        let (_, after_ch_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        assert_eq!(
            after_ch_st.log_len, before_ch_st.log_len,
            "level {target_level}: forbidden SQL score insert (CH HTTP) must not append to Raft log"
        );
        sync_all("after forbidden CH HTTP score");

        // 3. Allowed trace tenant via POST /api/v1/query (`INSERT INTO scores ... currentDatabase()`):
        // must succeed and store on all 3 replicas without refusal or halt.
        let allow_sql = format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{allowed_tid}', 'allow_json', 0.9, currentDatabase())"
        );
        let allow_body = format!(r#"{{"query":"{allow_sql}"}}"#);
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &hdrs,
            allow_body.as_bytes(),
        );
        assert_eq!(
            st, 200,
            "level {target_level}: allowed SQL score insert (/api/v1/query) must succeed, got {st}: {body}"
        );
        sync_all("after allowed /api/v1/query score");

        // 4. Allowed trace tenant via ClickHouse HTTP POST /:
        let allow_ch_sql = format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{allowed_tid}', 'allow_ch', 0.8, currentDatabase())"
        );
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/",
            &ch_hdrs,
            allow_ch_sql.as_bytes(),
        );
        assert_eq!(
            st, 200,
            "level {target_level}: allowed SQL score insert (CH HTTP) must succeed, got {st}: {body}"
        );
        sync_all("after allowed CH HTTP score");

        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(db, "SELECT count() FROM scores WHERE name = 'allow_json'"),
                1,
                "level {target_level} replica {i}: missing allow_json score"
            );
            assert_eq!(
                query_count_where(db, "SELECT count() FROM scores WHERE name = 'allow_ch'"),
                1,
                "level {target_level} replica {i}: missing allow_ch score"
            );
            assert_eq!(
                query_count_where(
                    db,
                    "SELECT count() FROM scores WHERE name IN ('forbid_json', 'forbid_ch')"
                ),
                0,
                "level {target_level} replica {i}: forbidden score must not be stored"
            );
        }

        // 4b. SQL score insert carrying BOTH an explicit `project_id` and `comment = currentDatabase()`:
        // the replicated payload must preserve the `__meta__` suffix (`to_replication_json`) so all
        // replicas see `project_id = 'acme'` without halting, while a forbidden `project_id` returns
        // 403 before appending to the Raft log.
        let allow_proj_sql = format!(
            "INSERT INTO scores (trace_id, name, value, project_id, comment) VALUES ('{allowed_tid}', 'allow_proj_comment_json', 0.9, 'acme', currentDatabase())"
        );
        let allow_proj_body = format!(r#"{{"query":"{allow_proj_sql}"}}"#);
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &hdrs,
            allow_proj_body.as_bytes(),
        );
        assert_eq!(
            st, 200,
            "level {target_level}: SQL score insert with project_id+comment (/api/v1/query) must succeed, got {st}: {body}"
        );
        sync_all("after allowed project_id+comment /api/v1/query score");

        let allow_proj_ch_sql = format!(
            "INSERT INTO scores (trace_id, name, value, project_id, comment) VALUES ('{allowed_tid}', 'allow_proj_comment_ch', 0.95, 'acme', currentDatabase())"
        );
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/",
            &ch_hdrs,
            allow_proj_ch_sql.as_bytes(),
        );
        assert_eq!(
            st, 200,
            "level {target_level}: SQL score insert with project_id+comment (CH HTTP) must succeed, got {st}: {body}"
        );
        sync_all("after allowed project_id+comment CH HTTP score");

        let (_, before_fp_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        let forbid_proj_sql = format!(
            "INSERT INTO scores (trace_id, name, value, project_id, comment) VALUES ('{allowed_tid}', 'forbid_proj_comment_json', 0.2, 'eu_only', currentDatabase())"
        );
        let forbid_proj_body = format!(r#"{{"query":"{forbid_proj_sql}"}}"#);
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/query",
            &hdrs,
            forbid_proj_body.as_bytes(),
        );
        assert_eq!(
            st, 403,
            "level {target_level}: forbidden project_id+comment SQL score (/api/v1/query) must return 403, got {st}: {body}"
        );
        let (_, after_fp_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        assert_eq!(
            after_fp_st.log_len, before_fp_st.log_len,
            "level {target_level}: forbidden project_id+comment SQL score (/api/v1/query) must not append to Raft log"
        );
        sync_all("after forbidden project_id+comment /api/v1/query score");

        let (_, before_fp_ch_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        let forbid_proj_ch_sql = format!(
            "INSERT INTO scores (trace_id, name, value, project_id, comment) VALUES ('{allowed_tid}', 'forbid_proj_comment_ch', 0.2, 'eu_only', currentDatabase())"
        );
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/",
            &ch_hdrs,
            forbid_proj_ch_sql.as_bytes(),
        );
        assert_eq!(
            st, 403,
            "level {target_level}: forbidden project_id+comment SQL score (CH HTTP) must return 403, got {st}: {body}"
        );
        let (_, after_fp_ch_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
        assert_eq!(
            after_fp_ch_st.log_len, before_fp_ch_st.log_len,
            "level {target_level}: forbidden project_id+comment SQL score (CH HTTP) must not append to Raft log"
        );
        sync_all("after forbidden project_id+comment CH HTTP score");

        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    "SELECT count() FROM scores WHERE name = 'allow_proj_comment_json' AND project_id = 'acme'"
                ),
                1,
                "level {target_level} replica {i}: missing allow_proj_comment_json with project_id='acme'"
            );
            assert_eq!(
                query_count_where(
                    db,
                    "SELECT count() FROM scores WHERE name = 'allow_proj_comment_ch' AND project_id = 'acme'"
                ),
                1,
                "level {target_level} replica {i}: missing allow_proj_comment_ch with project_id='acme'"
            );
            assert_eq!(
                query_count_where(
                    db,
                    "SELECT count() FROM scores WHERE name IN ('forbid_proj_comment_json', 'forbid_proj_comment_ch')"
                ),
                0,
                "level {target_level} replica {i}: forbidden project_id+comment score must not be stored"
            );
        }

        // 5. Normal allowed span write reaches all 3 servers cleanly after every case.
        let t_ok = TraceId::new_random().to_hex();
        let s_ok = SpanId::new_random().to_hex();
        let (st, body) = coord_http_request(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &hdrs,
            format!(
                r#"{{"trace_id":"{t_ok}","span_id":"{s_ok}","name":"after_sql_score_ok","tenant_id":"acme"}}"#
            )
            .as_bytes(),
        );
        assert_eq!(st, 201, "level {target_level}: normal span write: {body}");
        sync_all("after_sql_score_ok");
        for (i, db) in dbs.iter().enumerate() {
            assert_eq!(
                query_count_where(
                    db,
                    "SELECT count() FROM spans WHERE name = 'after_sql_score_ok'"
                ),
                1,
                "level {target_level} replica {i}: missing normal span after SQL score cases"
            );
        }

        drop(coord);
        drop(servers);
        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(dbs);
        let _ = std::fs::remove_dir_all(&dir);
    };

    for level in [2u32, 3] {
        run_at_level(level);
    }
}


#[test]
fn test_coordinator_scoped_key_rejects_foreign_branch_tenant() {
    use std::collections::BTreeMap;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorApiKeyPolicy, CoordinatorConfig,
    };
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::server::http::spawn_server;
    use trajectdb::storage::branching::DEFAULT_TENANT_ID;

    let dir = make_temp_dir("coord_scoped_key_branch_tenant");
    let db0 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_0"))).expect("open shard 0"));
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("shard_1"))).expect("open shard 1"));
    let srv0 = spawn_server((*db0).clone(), "127.0.0.1:0", 2).expect("spawn shard 0");
    let srv1 = spawn_server((*db1).clone(), "127.0.0.1:0", 2).expect("spawn shard 1");

    // Create branch `exp` for `ta` and `tb` and an untenant'd `plain` branch on both keyless shards.
    for srv in [&srv0, &srv1] {
        let addr = srv.addr.to_string();
        for body in [
            r#"{"name":"exp","tenant":"ta"}"#,
            r#"{"name":"exp","tenant":"tb"}"#,
            r#"{"name":"plain"}"#,
        ] {
            let (st, resp) =
                coord_http_request(&addr, "POST", "/api/v1/branches", &[], body.as_bytes());
            assert_eq!(st, 201, "create branch on shard {addr}: {resp}");
        }
    }

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", srv0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", srv1.addr)]);

    let mut tb_scopes = BTreeMap::new();
    tb_scopes.insert("project_id".to_string(), vec!["tb".to_string()]);
    let policies = vec![
        CoordinatorApiKeyPolicy::new("admin", "k_admin_scoped", true, true, BTreeMap::new()),
        CoordinatorApiKeyPolicy::new("tb_writer", "k_tb_writer", false, true, tb_scopes),
    ];
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_key_policies(policies);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    let coord_addr = coord.addr.to_string();
    let tb_auth = "Bearer k_tb_writer";
    let tb_hdrs = [("Authorization", tb_auth)];

    // Foreign branch tenant `ta`: query, wrapper body, and OTLP must all return 403.
    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/api/v1/branches/exp/spans?tenant=ta",
        &tb_hdrs,
        format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"forbid_q","project_id":"tb"}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 403, "scoped key query to foreign branch tenant must return 403: {body}");

    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/api/v1/branches/exp/spans",
        &tb_hdrs,
        format!(
            r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"forbid_w","project_id":"tb"}}],"tenant":"ta"}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 403, "scoped key wrapper to foreign branch tenant must return 403: {body}");

    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/v1/traces?branch=exp&tenant=ta",
        &tb_hdrs,
        format!(
            r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"project_id","value":{{"stringValue":"tb"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"forbid_otlp","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 403, "scoped key OTLP to foreign branch tenant must return 403: {body}");

    for (sid, db) in [(0, &db0), (1, &db1)] {
        let ta_spans = db.list_branch_spans("exp", "ta", None).expect("list ta exp");
        assert!(
            ta_spans.is_empty(),
            "shard {sid}: ta exp must remain empty after 403 refusals, got {ta_spans:?}"
        );
    }

    // Own branch tenant `tb`: query, wrapper body, and OTLP must succeed and land in `tb`'s `exp`.
    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/api/v1/branches/exp/spans?tenant=tb",
        &tb_hdrs,
        format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"own_q","project_id":"tb"}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 201, "scoped key query to own branch tenant must succeed: {body}");

    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/api/v1/branches/exp/spans",
        &tb_hdrs,
        format!(
            r#"{{"spans":[{{"trace_id":"{}","span_id":"{}","name":"own_w","project_id":"tb"}}],"tenant":"tb"}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 201, "scoped key wrapper to own branch tenant must succeed: {body}");

    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/v1/traces?branch=exp&tenant=tb",
        &tb_hdrs,
        format!(
            r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"project_id","value":{{"stringValue":"tb"}}}}]}},"scopeSpans":[{{"spans":[{{"traceId":"{}","spanId":"{}","name":"own_otlp","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}}]}}]}}]}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 200, "scoped key OTLP to own branch tenant must succeed: {body}");

    let mut tb_names: Vec<String> = Vec::new();
    for (sid, db) in [(0, &db0), (1, &db1)] {
        assert!(
            db.list_branch_spans("exp", "ta", None)
                .expect("list ta exp")
                .is_empty(),
            "shard {sid}: ta exp must still be empty"
        );
        tb_names.extend(
            db.list_branch_spans("exp", "tb", None)
                .expect("list tb exp")
                .into_iter()
                .map(|sp| sp.name),
        );
    }
    tb_names.sort();
    assert_eq!(tb_names, vec!["own_otlp", "own_q", "own_w"]);

    // No explicit branch tenant sent: keeps existing behavior (writes to untenant'd `plain`).
    let (st, body) = coord_http_request(
        &coord_addr,
        "POST",
        "/api/v1/branches/plain/spans",
        &tb_hdrs,
        format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"own_plain","project_id":"tb"}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        )
        .as_bytes(),
    );
    assert_eq!(st, 201, "scoped key without explicit branch tenant keeps existing behavior: {body}");
    let plain_total: usize = [&db0, &db1]
        .iter()
        .map(|db| {
            db.list_branch_spans("plain", DEFAULT_TENANT_ID, None)
                .expect("list plain")
                .len()
        })
        .sum();
    assert_eq!(plain_total, 1, "plain branch must contain the single written span");

    drop(coord);
    drop(srv0);
    drop(srv1);
    drop(db0);
    drop(db1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_copies_missed_set_policy_across_restart() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_copy_set", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_db_dir = dir.join(format!("db_n{f2_node_id}_s0"));

    // Partition f2 before the leader sets policy P forbidding `acme` in `us-east-1`.
    nodes[f2_idx].set_partitioned(true);
    let r_pol = router
        .propose_ddl_quorum(0, GEO_POLICY_ACME_EU.to_string(), None, Duration::from_secs(5))
        .expect("propose SET GEO RESIDENCY POLICY on active quorum");
    let s_allowed = make_geo_span(0x601, "copy_set_allowed", Some("us_co"));
    let r_span = router
        .propose_span_batch_quorum(0, vec![s_allowed.clone()], Duration::from_secs(5))
        .expect("propose allowed span after policy set");
    assert!(r_span.index > r_pol.index);
    assert!(
        dbs[f2_idx].list_geo_residency_policies().unwrap().is_empty(),
        "partitioned follower must start with zero geo policies"
    );

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r_span.index,
        Duration::from_secs(15),
        "missed SET GEO RESIDENCY POLICY snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "unexpected follower apply error"
    );
    let (cur_leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_policies = dbs[cur_leader_idx].list_geo_residency_policies().unwrap();
    let follower_policies = dbs[f2_idx].list_geo_residency_policies().unwrap();
    assert_eq!(leader_policies.len(), 1);
    assert_eq!(
        follower_policies, leader_policies,
        "follower must receive exact geo-residency policy set via snapshot"
    );
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x602, "copy_set_forbidden_acme", Some("acme")),
        "post-install missed SET policy",
    );

    // Stop cluster and reopen follower DB from disk to verify durable TGEO01 persistence.
    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);

    let reopened = TrajectDb::open(DbConfig::new(&f2_db_dir).with_region_id("us-east-1"))
        .expect("reopen follower db");
    assert_eq!(
        reopened.list_geo_residency_policies().unwrap(),
        leader_policies,
        "reopened follower must retain snapshot-installed geo-residency policies"
    );
    assert_forbidden_span_refused(
        &reopened,
        make_geo_span(0x603, "copy_set_forbidden_acme_reopen", Some("acme")),
        "post-restart missed SET policy",
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_copies_missed_drop_policy_across_restart() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_copy_drop", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_db_dir = dir.join(format!("db_n{f2_node_id}_s0"));

    // All three replicas apply policy P forbidding `acme` in `us-east-1`.
    let r_set = router
        .propose_ddl_quorum(0, GEO_POLICY_ACME_EU.to_string(), None, Duration::from_secs(5))
        .expect("propose initial SET GEO RESIDENCY POLICY");
    wait_all_replicas_applied(&nodes, r_set.index, Duration::from_secs(5));
    assert_eq!(dbs[f2_idx].list_geo_residency_policies().unwrap().len(), 1);
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x700, "pre_drop_forbidden", Some("acme")),
        "pre-drop",
    );

    // Partition f2, drop policy on active quorum, then write `acme` + untenanted spans.
    nodes[f2_idx].set_partitioned(true);
    let r_drop = router
        .propose_ddl_quorum(0, GEO_POLICY_DROP_ACME.to_string(), None, Duration::from_secs(5))
        .expect("propose DROP GEO RESIDENCY POLICY on active quorum");
    let s_acme_1 = make_geo_span(0x701, "post_drop_acme_1", Some("acme"));
    let s_untenanted_1 = make_geo_span(0x702, "post_drop_untenanted_1", None);
    let r_span_1 = router
        .propose_span_batch_quorum(
            0,
            vec![s_acme_1.clone(), s_untenanted_1.clone()],
            Duration::from_secs(5),
        )
        .expect("propose post-drop spans on active quorum");
    assert!(r_span_1.index > r_drop.index);
    assert!(dbs[leader_idx].list_geo_residency_policies().unwrap().is_empty());

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r_span_1.index,
        Duration::from_secs(15),
        "missed DROP GEO RESIDENCY POLICY snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "unexpected follower apply error"
    );
    assert!(
        dbs[f2_idx].list_geo_residency_policies().unwrap().is_empty(),
        "follower must clear stale dropped policy after snapshot install"
    );

    // Subsequent replicated log writes for `acme` and untenanted spans apply cleanly on f2
    // without halting or needing another snapshot repair.
    let snap_before_followup = nodes[f2_idx].shard_status(0).unwrap().snapshot_index;
    let s_acme_2 = make_geo_span(0x703, "post_catchup_acme_2", Some("acme"));
    let s_untenanted_2 = make_geo_span(0x704, "post_catchup_untenanted_2", None);
    let r_followup = router
        .propose_span_batch_quorum(
            0,
            vec![s_acme_2.clone(), s_untenanted_2.clone()],
            Duration::from_secs(5),
        )
        .expect("propose post-catchup allowed spans");
    wait_all_replicas_applied(&nodes, r_followup.index, Duration::from_secs(5));
    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "follower halted on follow-up write");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "unexpected follow-up apply error on follower"
    );
    assert_eq!(
        nodes[f2_idx].shard_status(0).unwrap().snapshot_index,
        snap_before_followup,
        "follow-up write must apply via log without triggering snapshot repair"
    );
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 4);

    // Restart follower from disk and confirm stale policy did not return.
    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);

    let reopened = TrajectDb::open(DbConfig::new(&f2_db_dir).with_region_id("us-east-1"))
        .expect("reopen follower db after missed DROP");
    assert!(
        reopened.list_geo_residency_policies().unwrap().is_empty(),
        "reopened follower must stay clear of dropped policy"
    );
    reopened
        .ingest_spans(vec![
            make_geo_span(0x705, "reopen_acme_ok", Some("acme")),
            make_geo_span(0x706, "reopen_untenanted_ok", None),
        ])
        .expect("reopened follower must accept writes after policy drop");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_copies_updated_policy_across_restart() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_copy_update", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_db_dir = dir.join(format!("db_n{f2_node_id}_s0"));

    // All three replicas start with P1 (`acme` allowed in `us-east-1`).
    let r_p1 = router
        .propose_ddl_quorum(0, GEO_POLICY_ACME_US.to_string(), None, Duration::from_secs(5))
        .expect("propose P1");
    let s_old = make_geo_span(0x801, "pre_move_acme", Some("acme"));
    let r_s1 = router
        .propose_span_batch_quorum(0, vec![s_old.clone()], Duration::from_secs(5))
        .expect("propose pre-move acme span");
    assert!(r_s1.index > r_p1.index);
    wait_all_replicas_applied(&nodes, r_s1.index, Duration::from_secs(5));

    // Partition f2, update P1 -> P2 (`acme` pinned to `eu-west-1`), write an allowed span.
    nodes[f2_idx].set_partitioned(true);
    let r_p2 = router
        .propose_ddl_quorum(0, GEO_POLICY_ACME_EU.to_string(), None, Duration::from_secs(5))
        .expect("propose P2 update");
    let s_other = make_geo_span(0x802, "post_move_other", Some("other_us"));
    let r_s2 = router
        .propose_span_batch_quorum(0, vec![s_other.clone()], Duration::from_secs(5))
        .expect("propose post-move allowed span");
    assert!(r_s2.index > r_p2.index);

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r_s2.index,
        Duration::from_secs(15),
        "updated policy P1->P2 snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "unexpected follower apply error"
    );
    assert_eq!(query_count(&dbs[f2_idx], "spans"), 2);
    let (cur_leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_policies = dbs[cur_leader_idx].list_geo_residency_policies().unwrap();
    let follower_policies = dbs[f2_idx].list_geo_residency_policies().unwrap();
    assert_eq!(leader_policies.len(), 1);
    assert_eq!(
        leader_policies[0].get("home_region").and_then(|v| v.as_str()),
        Some("eu-west-1")
    );
    assert_eq!(
        leader_policies[0].get("policy_version").and_then(|v| v.as_u64()),
        Some(2)
    );
    assert_eq!(
        follower_policies, leader_policies,
        "follower must update stale P1 to exact P2 via snapshot"
    );
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x803, "post_move_forbidden_acme", Some("acme")),
        "post-install updated policy P2",
    );

    // Restart follower from disk and confirm P2 persisted durably.
    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);

    let reopened = TrajectDb::open(DbConfig::new(&f2_db_dir).with_region_id("us-east-1"))
        .expect("reopen follower db after P1->P2");
    assert_eq!(
        reopened.list_geo_residency_policies().unwrap(),
        leader_policies,
        "reopened follower must retain updated P2 policy"
    );
    assert_forbidden_span_refused(
        &reopened,
        make_geo_span(0x804, "post_move_forbidden_acme_reopen", Some("acme")),
        "post-restart updated policy P2",
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn test_geo_residency_snapshot_drop_if_exists_on_leader_without_policy_clears_follower() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_drop_if_exists_absent", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_db_dir = dir.join(format!("db_n{f2_node_id}_s0"));

    // Partition f2 and give ONLY f2 a stale local policy for `acme` while the active quorum has
    // zero geo-residency policies (simulating pre-upgrade skew across replicas).
    nodes[f2_idx].set_partitioned(true);
    dbs[f2_idx]
        .query(GEO_POLICY_ACME_EU)
        .expect("set local policy on follower f2");
    assert_eq!(dbs[f2_idx].list_geo_residency_policies().unwrap().len(), 1);
    assert!(
        dbs[leader_idx].list_geo_residency_policies().unwrap().is_empty(),
        "leader must hold no policy before DROP IF EXISTS"
    );
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x900, "pre_drop_if_exists_acme", Some("acme")),
        "pre-drop-if-exists",
    );

    // Ensure leader's DROP timestamp is strictly later than f2's direct local SET.
    std::thread::sleep(Duration::from_millis(5));
    let r_drop = router
        .propose_ddl_quorum(
            0,
            "DROP GEO RESIDENCY POLICY IF EXISTS 'acme'".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("propose DROP GEO RESIDENCY POLICY IF EXISTS on leader without policy");
    let s_acme = make_geo_span(0x901, "post_drop_if_exists_acme", Some("acme"));
    let r_span = router
        .propose_span_batch_quorum(0, vec![s_acme], Duration::from_secs(5))
        .expect("propose acme span after DROP IF EXISTS");
    assert!(r_span.index > r_drop.index);

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r_span.index,
        Duration::from_secs(15),
        "DROP IF EXISTS on leader without policy snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "unexpected follower apply error"
    );
    assert!(
        dbs[f2_idx].list_geo_residency_policies().unwrap().is_empty(),
        "follower must drop stale policy after receiving leader DROP IF EXISTS watermark"
    );
    dbs[f2_idx]
        .ingest_spans(vec![make_geo_span(0x902, "after_drop_if_exists_ok", Some("acme"))])
        .expect("follower must accept acme writes without restart after DROP IF EXISTS snapshot");

    // Restart follower from disk and confirm the dropped policy stays gone.
    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);

    let reopened = TrajectDb::open(DbConfig::new(&f2_db_dir).with_region_id("us-east-1"))
        .expect("reopen follower db after DROP IF EXISTS");
    assert!(reopened.list_geo_residency_policies().unwrap().is_empty());
    reopened
        .ingest_spans(vec![make_geo_span(0x903, "reopen_drop_if_exists_ok", Some("acme"))])
        .expect("reopened follower must continue accepting acme writes");
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_snapshot_from_leader_without_policy_preserves_follower_policy() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_preserve_local", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    // Partition f2 and configure policy P on f2 while the active quorum holds no policy and
    // executes no DROP for `acme`.
    nodes[f2_idx].set_partitioned(true);
    dbs[f2_idx]
        .query(GEO_POLICY_ACME_EU)
        .expect("set local policy on follower f2");
    assert_eq!(dbs[f2_idx].list_geo_residency_policies().unwrap().len(), 1);
    assert!(dbs[leader_idx].list_geo_residency_policies().unwrap().is_empty());

    let s_other = make_geo_span(0x950, "leader_no_policy_other", Some("us_co"));
    let r_span = router
        .propose_span_batch_quorum(0, vec![s_other], Duration::from_secs(5))
        .expect("propose span on leader without policy");

    compact_and_catchup_partitioned_follower(
        &nodes,
        f2_idx,
        r_span.index,
        Duration::from_secs(15),
        "leader without policy snapshot catchup",
    );

    assert!(!dbs[f2_idx].is_multi_raft_apply_halted(), "follower halted");
    assert!(
        nodes[f2_idx].shard_status(0).unwrap().last_apply_error.is_none(),
        "unexpected follower apply error"
    );
    // WITHOUT restart: follower keeps its local policy and continues refusing `acme` writes.
    assert_eq!(
        dbs[f2_idx].list_geo_residency_policies().unwrap().len(),
        1,
        "snapshot from leader without policy must preserve follower's unnamed local policy"
    );
    assert_forbidden_span_refused(
        &dbs[f2_idx],
        make_geo_span(0x951, "still_refused_without_restart", Some("acme")),
        "post-install preserved local policy",
    );
    let audit_events = dbs[f2_idx]
        .audit_logger()
        .query_logs(100, Some("geo.residency.snapshot_merge"))
        .expect("query snapshot merge audit events");
    assert!(
        audit_events.iter().any(|ev| {
            ev.actor == "raft_snapshot"
                && ev.resource.contains("local_kept_diff=1 [acme]")
                && ev.resource.contains("GET /api/v1/cluster/geo/policies")
                && ev.resource.contains("POST /api/v1/cluster/geo/policies")
                && ev.resource.contains("apply_level >= 2")
                && ev.resource.contains("DROP ... IF EXISTS")
        }),
        "expected raft_snapshot audit event naming preserved local policy: {audit_events:?}"
    );

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_geo_residency_drop_without_if_exists_then_set_repairs_all_three_nodes() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_geo_shard_with_router("geo_snap_drop_no_if_exists_set", "us-east-1");
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let other_indices: Vec<usize> = (0..3).filter(|&i| i != leader_idx).collect();
    let f1_idx = other_indices[0];
    let f2_idx = other_indices[1];
    let f2_node_id = nodes[f2_idx].node_id();
    let f2_db_dir = dir.join(format!("db_n{f2_node_id}_s0"));

    // Simulate pre-upgrade skew where leader + f1 hold `acme` while f2 has no policy for `acme`.
    dbs[leader_idx]
        .query(GEO_POLICY_ACME_EU)
        .expect("seed local policy on leader");
    dbs[f1_idx]
        .query(GEO_POLICY_ACME_EU)
        .expect("seed local policy on f1");
    assert!(dbs[f2_idx].list_geo_residency_policies().unwrap().is_empty());

    // Partition f2 briefly while leader + f1 commit DROP (without IF EXISTS) immediately followed
    // by SET, so when f2 rejoins and attempts DROP its local wall clock is strictly later than SET.
    nodes[f2_idx].set_partitioned(true);
    let r_drop = router
        .propose_ddl_quorum(
            0,
            "DROP GEO RESIDENCY POLICY 'acme'".to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("propose DROP GEO RESIDENCY POLICY without IF EXISTS on leader+f1");
    let r_set = router
        .propose_ddl_quorum(
            0,
            GEO_POLICY_ACME_EU.to_string(),
            None,
            Duration::from_secs(5),
        )
        .expect("propose SET GEO RESIDENCY POLICY immediately after DROP");
    assert!(r_set.index > r_drop.index);

    let active_indices = [leader_idx, f1_idx];
    let apply_deadline = Instant::now() + Duration::from_secs(15);
    while !active_indices.iter().all(|&i| {
        nodes[i]
            .shard_status(0)
            .is_ok_and(|st| st.last_applied >= r_set.index)
    }) {
        assert!(
            Instant::now() < apply_deadline,
            "active replicas did not apply SET at index {}",
            r_set.index
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Ensure f2 attempts DROP at a strictly later timestamp than SET on the leader.
    std::thread::sleep(Duration::from_millis(30));
    nodes[f2_idx].set_partitioned(false);

    // Wait for f2 to halt on DROP without IF EXISTS (recording the DROP watermark at r_drop.index
    // with a later wall clock than SET).
    let halt_deadline = Instant::now() + Duration::from_secs(10);
    while !dbs[f2_idx].is_multi_raft_apply_halted() {
        assert!(
            Instant::now() < halt_deadline,
            "f2 did not halt on DROP GEO RESIDENCY POLICY without IF EXISTS"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Let the halted applier retry at least twice (25 ms tick) before snapshot repair.
    std::thread::sleep(Duration::from_millis(60));
    assert!(dbs[f2_idx].is_multi_raft_apply_halted());
    assert!(dbs[f2_idx].list_geo_residency_policies().unwrap().is_empty());

    // Compact active replicas so the leader sends a repair snapshot carrying the SET at r_set.index
    // (above f2's applied index before install).
    let mut snap_idx = u64::MAX;
    for &i in &active_indices {
        let sidx = nodes[i]
            .force_compact_snapshot(0)
            .expect("compact active replica snapshot for repair");
        snap_idx = snap_idx.min(sidx);
    }
    assert!(snap_idx >= r_set.index);

    crate::raft_snapshot::wait_follower_snapshot_installed(
        &nodes,
        &active_indices,
        0,
        &nodes[f2_idx],
        snap_idx,
        r_set.index,
        Duration::from_secs(15),
        "repair halted follower after DROP without IF EXISTS then SET",
    );

    // All three servers must now be unhalted, hold `acme`, and refuse forbidden `acme` writes.
    for (idx, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "node {idx} still halted");
        assert!(
            nodes[idx].shard_status(0).unwrap().last_apply_error.is_none(),
            "unexpected apply error on node {idx}"
        );
        assert_eq!(
            db.list_geo_residency_policies().unwrap().len(),
            1,
            "node {idx} must hold the acme geo-residency policy after repair"
        );
        assert_forbidden_span_refused(
            db,
            make_geo_span(0x980 + idx as u64, "after_drop_set_repair", Some("acme")),
            &format!("node {idx} post-repair policy check"),
        );
    }

    for n in &nodes {
        n.stop();
    }
    drop(dbs);
    drop(nodes);

    let reopened = TrajectDb::open(DbConfig::new(&f2_db_dir).with_region_id("us-east-1"))
        .expect("reopen repaired follower db");
    assert_eq!(reopened.list_geo_residency_policies().unwrap().len(), 1);
    assert_forbidden_span_refused(
        &reopened,
        make_geo_span(0x990, "after_drop_set_repair_reopen", Some("acme")),
        "reopened follower post-repair policy check",
    );
    drop(reopened);
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_n_node_shard_from_dirs(
    dir: &std::path::Path,
    server_count: usize,
    master_key: Option<[u8; 32]>,
    create_roles: bool,
) -> (
    Vec<Arc<MultiRaftClusterNode>>,
    Vec<Arc<TrajectDb>>,
    ShardLeaderRouter,
) {
    use std::collections::HashSet;
    use trajectdb::model::ids::now_unix_nanos;
    use trajectdb::security::RoleDef;

    let mut nodes = Vec::with_capacity(server_count);
    for node_id in 1..=(server_count as u64) {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", dir.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::with_capacity(server_count);
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let mut db_cfg = DbConfig::new(dir.join(format!("db_n{}_s0", node.node_id())));
        if let Some(mk) = master_key {
            db_cfg.key_ring = Some(KeyRing::new(1, mk));
        }
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open db"));
        if create_roles {
            let _ = db.create_role(RoleDef {
                role_name: "admin_super".into(),
                is_superuser: true,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some("key_admin_super".into()),
                created_ns: now_unix_nanos(),
            });
            let _ = db.create_role(RoleDef {
                role_name: "admin_ops".into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some("key_admin_ops".into()),
                created_ns: now_unix_nanos(),
            });
            let _ = db.create_role(RoleDef {
                role_name: "r".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::new(),
                api_key: None,
                created_ns: now_unix_nanos(),
            });
        }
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
            "timed out waiting for {server_count}-node shard 0 to settle"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);
    (nodes, dbs, router)
}

fn run_migration_rollback_refused_rights_and_keys_scenario(server_count: usize) {
    let api_headers = |key: &str| {
        BTreeMap::from([
            ("authorization".into(), format!("Bearer {key}")),
            ("content-type".into(), "application/json".into()),
        ])
    };
    let max_commit_index = |nodes: &[Arc<MultiRaftClusterNode>]| {
        nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap()
    };
    let assert_all_healthy =
        |nodes: &[Arc<MultiRaftClusterNode>], dbs: &[Arc<TrajectDb>], label: &str| {
            let target = max_commit_index(nodes);
            wait_all_replicas_applied(nodes, target, Duration::from_secs(6));
            for (i, n) in nodes.iter().enumerate() {
                let st = n.shard_status(0).unwrap();
                assert!(
                    st.last_apply_error.is_none(),
                    "{label}: node {i} last_apply_error must stay None (status={st:?})"
                );
                assert!(
                    !dbs[i].is_multi_raft_apply_halted()
                        && n.shard_group(0).and_then(|g| g.apply_halted_index()).is_none(),
                    "{label}: node {i} must not halt apply"
                );
                assert!(
                    st.apply_results_mismatch_peers.is_empty(),
                    "{label}: node {i} must not report apply mismatch (status={st:?})"
                );
            }
        };
    let propose_span_and_verify_all = |nodes: &[Arc<MultiRaftClusterNode>],
                                       dbs: &[Arc<TrajectDb>],
                                       router: &ShardLeaderRouter,
                                       trace_hex: &str,
                                       span_hex: &str,
                                       name: &str| {
        let receipt = router
            .propose_span_batch_quorum(
                0,
                vec![trajectdb::model::span::Span {
                    trace_id: trajectdb::model::ids::TraceId::from_hex(trace_hex).unwrap(),
                    span_id: trajectdb::model::ids::SpanId::from_hex(span_hex).unwrap(),
                    user_id: "default".into(),
                    name: name.into(),
                    ..trajectdb::model::span::Span::default()
                }],
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("span `{name}` write failed: {e:?}"));
        wait_all_replicas_applied(nodes, receipt.index, Duration::from_secs(6));
        for (i, db) in dbs.iter().enumerate() {
            let q = format!("SELECT count() FROM spans WHERE name = '{name}'");
            assert_eq!(
                query_count_where(db, &q),
                1,
                "node {i}: span `{name}` must be present"
            );
        }
    };

    // --- Part 1: No master key (Statements 1 & 3), span write, restart, span write ---
    let dir_plain = make_temp_dir(&format!("mig_rb_plain_{server_count}n"));
    let (nodes, dbs, router) = spawn_n_node_shard_from_dirs(&dir_plain, server_count, None, true);
    let rec_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/admin/migrations/record".into(),
            String::new(),
            br#"{"version":"v1","statements":["SELECT 1"]}"#,
            api_headers("key_admin_super"),
            Some("key_admin_super".into()),
            Duration::from_secs(5),
        )
        .expect("record v1");
    assert_eq!(rec_receipt.http_status, Some(200));
    assert_all_healthy(&nodes, &dbs, "plain_after_record");

    let commit_before_plain = max_commit_index(&nodes);
    let stmt1_body = br#"{"version":"v1","inverse_sqls":["CREATE TABLE n (id Int64, x String ENCRYPTED) ENGINE = MergeTree ORDER BY id"]}"#;
    let err1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/admin/migrations/rollback".into(),
            String::new(),
            stmt1_body,
            api_headers("key_admin_super"),
            Some("key_admin_super".into()),
            Duration::from_secs(5),
        )
        .expect_err("statement 1 without master key must be refused immediately");
    assert!(
        matches!(err1, DbError::PermissionDenied(_)),
        "statement 1: expected PermissionDenied, got {err1:?}"
    );
    assert!(
        err1.to_string().contains("migration 'v1' inverse statement 1/1"),
        "statement 1: expected migration version/statement context, got {err1}"
    );
    assert_eq!(
        max_commit_index(&nodes),
        commit_before_plain,
        "statement 1: log must not grow"
    );
    assert_all_healthy(&nodes, &dbs, "plain_after_stmt1");

    let stmt3_body = br#"{"version":"v1","inverse_sqls":["DROP ROLE r"]}"#;
    let err3 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/admin/migrations/rollback".into(),
            String::new(),
            stmt3_body,
            api_headers("key_admin_ops"),
            Some("key_admin_ops".into()),
            Duration::from_secs(5),
        )
        .expect_err("statement 3 as non-superuser admin must be refused immediately");
    assert!(
        matches!(err3, DbError::PermissionDenied(_)),
        "statement 3: expected PermissionDenied, got {err3:?}"
    );
    assert!(
        err3.to_string().contains("migration 'v1' inverse statement 1/1 (DROP ROLE r) failed:"),
        "statement 3: expected migration version/statement context, got {err3}"
    );
    assert_eq!(
        max_commit_index(&nodes),
        commit_before_plain,
        "statement 3: log must not grow"
    );
    assert_all_healthy(&nodes, &dbs, "plain_after_stmt3");

    propose_span_and_verify_all(
        &nodes,
        &dbs,
        &router,
        "10000000000000000000000000000001",
        "1000000000000001",
        "rb_plain_before_restart",
    );

    // Restart all servers from the same directories and verify no halt and writes still work.
    for n in &nodes {
        n.stop();
    }
    drop(router);
    drop(nodes);
    drop(dbs);

    let (nodes2, dbs2, router2) =
        spawn_n_node_shard_from_dirs(&dir_plain, server_count, None, false);
    assert_all_healthy(&nodes2, &dbs2, "plain_after_restart");
    for (i, db) in dbs2.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE name = 'rb_plain_before_restart'"),
            1,
            "restarted node {i}: pre-restart span must survive"
        );
    }
    propose_span_and_verify_all(
        &nodes2,
        &dbs2,
        &router2,
        "10000000000000000000000000000002",
        "1000000000000002",
        "rb_plain_after_restart",
    );
    assert_all_healthy(&nodes2, &dbs2, "plain_after_restart_span");
    for n in &nodes2 {
        n.stop();
    }
    drop(router2);
    drop(nodes2);
    drop(dbs2);
    let _ = std::fs::remove_dir_all(&dir_plain);

    // --- Part 2: Master key set, unknown named key 'k' (Statement 2), span write, restart ---
    let master_key = [0x5Au8; 32];
    let dir_tde = make_temp_dir(&format!("mig_rb_tde_{server_count}n"));
    let (nodes_k, dbs_k, router_k) =
        spawn_n_node_shard_from_dirs(&dir_tde, server_count, Some(master_key), true);
    router_k
        .propose_ddl_quorum(
            0,
            "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id".into(),
            Some("admin_super".into()),
            Duration::from_secs(5),
        )
        .expect("create MergeTree table t");
    let rec_k = router_k
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/admin/migrations/record".into(),
            String::new(),
            br#"{"version":"v1","statements":["SELECT 1"]}"#,
            api_headers("key_admin_super"),
            Some("key_admin_super".into()),
            Duration::from_secs(5),
        )
        .expect("record v1 on tde shard");
    assert_eq!(rec_k.http_status, Some(200));
    assert_all_healthy(&nodes_k, &dbs_k, "tde_after_setup");

    let commit_before_tde = max_commit_index(&nodes_k);
    let stmt2_body = br#"{"version":"v1","inverse_sqls":["ALTER TABLE t ADD COLUMN x String ENCRYPTED WITH KEY 'k'"]}"#;
    let err2 = router_k
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/admin/migrations/rollback".into(),
            String::new(),
            stmt2_body,
            api_headers("key_admin_super"),
            Some("key_admin_super".into()),
            Duration::from_secs(5),
        )
        .expect_err("statement 2 with unknown named key must be refused immediately");
    assert!(
        matches!(err2, DbError::PermissionDenied(_)),
        "statement 2: expected PermissionDenied, got {err2:?}"
    );
    assert!(
        err2.to_string().contains("migration 'v1' inverse statement 1/1")
            && err2.to_string().contains("requires encryption key 'k'"),
        "statement 2: expected wrapped missing key 'k' message, got {err2}"
    );
    assert_eq!(
        max_commit_index(&nodes_k),
        commit_before_tde,
        "statement 2: log must not grow"
    );
    assert_all_healthy(&nodes_k, &dbs_k, "tde_after_stmt2");

    propose_span_and_verify_all(
        &nodes_k,
        &dbs_k,
        &router_k,
        "20000000000000000000000000000001",
        "2000000000000001",
        "rb_tde_before_restart",
    );

    for n in &nodes_k {
        n.stop();
    }
    drop(router_k);
    drop(nodes_k);
    drop(dbs_k);

    let (nodes_k2, dbs_k2, router_k2) =
        spawn_n_node_shard_from_dirs(&dir_tde, server_count, Some(master_key), false);
    assert_all_healthy(&nodes_k2, &dbs_k2, "tde_after_restart");
    for (i, db) in dbs_k2.iter().enumerate() {
        assert_eq!(
            query_count_where(db, "SELECT count() FROM spans WHERE name = 'rb_tde_before_restart'"),
            1,
            "restarted tde node {i}: pre-restart span must survive"
        );
    }
    propose_span_and_verify_all(
        &nodes_k2,
        &dbs_k2,
        &router_k2,
        "20000000000000000000000000000002",
        "2000000000000002",
        "rb_tde_after_restart",
    );
    assert_all_healthy(&nodes_k2, &dbs_k2, "tde_after_restart_span");
    for n in &nodes_k2 {
        n.stop();
    }
    drop(router_k2);
    drop(nodes_k2);
    drop(dbs_k2);
    let _ = std::fs::remove_dir_all(&dir_tde);
}

#[test]
fn test_multiraft_migration_rollback_refused_rights_and_keys_three_servers() {
    run_migration_rollback_refused_rights_and_keys_scenario(3);
}

#[test]
fn test_multiraft_migration_rollback_refused_rights_and_keys_single_server() {
    run_migration_rollback_refused_rights_and_keys_scenario(1);
}

fn iceberg_folder_http_req(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    api_key: &str,
) -> (u16, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect(addr).expect("connect coordinator http");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-API-Key: {api_key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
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
    let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, resp_body)
}

struct ThreeNodeCoordCluster {
    nodes: Vec<Arc<MultiRaftClusterNode>>,
    dbs: Vec<Arc<TrajectDb>>,
    router: Arc<ShardLeaderRouter>,
    coord: trajectdb::cluster::coordinator::CoordinatorHandle,
}

fn spawn_three_node_shard_with_coord_at_level(
    dir: &std::path::Path,
    target_level: u32,
) -> ThreeNodeCoordCluster {
    use std::collections::HashSet;
    use trajectdb::cluster::coordinator::{
        CoordinatorConfig, spawn_coordinator_with_config,
    };
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::security::{RlsPolicy, RoleDef};

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("node_{node_id}")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        let _ = db.create_role(RoleDef {
            role_name: "admin_iceberg".into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_admin_iceberg_folder".into()),
            created_ns: now_ns,
        });
        let _ = db.create_role(RoleDef {
            role_name: "writer_iceberg_n".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_writer_iceberg_folder".into()),
            created_ns: now_ns,
        });
        let _ = db.create_policy(RlsPolicy {
            policy_name: "rls_writer_iceberg_n".into(),
            table_name: "*".into(),
            role_name: "writer_iceberg_n".into(),
            filter_column: "project_id".into(),
            filter_value: "n".into(),
            created_ns: now_ns,
        });
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}/shard_0", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        scfg.apply_level_max_override = Some(target_level);
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let tracker = Arc::new(ShardLeaderTracker::new());
    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id: 0,
            http_addr: "http://127.0.0.1:1".into(),
            raft_addr: n.addr().to_string(),
        })
        .collect();
    tracker.register_shard(0, endpoints);
    let transport = Arc::new(MultiRaftTransport::new(None, "localhost"));
    let router = Arc::new(ShardLeaderRouter::new(tracker, transport));
    let _ = router.discover_leader(0);

    let settle_dl = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let lc = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = lc
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == target_level && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_dl,
            "shard did not settle at apply level {target_level}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = router.discover_leader(0);

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec!["http://127.0.0.1:1".into()]);
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router.clone());
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    ThreeNodeCoordCluster {
        nodes,
        dbs,
        router,
        coord,
    }
}

fn iceberg_create_table_body(name: &str, location: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert("name".into(), JsonValue::String(name.into()));
    m.insert("location".into(), JsonValue::String(location.into()));
    JsonValue::Object(m).to_canonical_string()
}

#[test]
fn test_multiraft_iceberg_create_table_unwritable_folder_refused_before_log() {
    const ADMIN_KEY: &str = "key_admin_iceberg_folder";
    const WRITER_KEY: &str = "key_writer_iceberg_folder";

    let run_at_level = |target_level: u32| {
        let dir = make_temp_dir(&format!("iceberg_folder_precheck_l{target_level}"));
        let dir_str = dir.to_string_lossy().into_owned();
        // `<dir>/f` is an ordinary file so `<dir>/f/t` fails for root too.
        std::fs::write(dir.join("f"), b"ordinary-file").expect("create ordinary file f");

        let ThreeNodeCoordCluster {
            mut nodes,
            mut dbs,
            mut router,
            mut coord,
        } = spawn_three_node_shard_with_coord_at_level(&dir, target_level);

        let wait_quorum_settled = |nodes: &[Arc<MultiRaftClusterNode>]| {
            let max_commit = nodes
                .iter()
                .map(|n| n.shard_status(0).unwrap().commit_index)
                .max()
                .unwrap();
            wait_all_replicas_applied(nodes, max_commit, Duration::from_secs(5));
        };

        let (ns_status, ns_body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces",
            br#"{"namespace":["n"]}"#,
            ADMIN_KEY,
        );
        assert_eq!(ns_status, 200, "create namespace n failed: {ns_body}");
        wait_quorum_settled(&nodes);

        let mut span_seq: u64 = 1;
        let assert_refused = |nodes: &[Arc<MultiRaftClusterNode>],
                              dbs: &[Arc<TrajectDb>],
                              router: &ShardLeaderRouter,
                              coord_addr: &str,
                              path: &str,
                              table_name: &str,
                              location: &str,
                              label: &str,
                              span_seq: &mut u64| {
            wait_quorum_settled(nodes);
            let commit_before: Vec<u64> = nodes
                .iter()
                .map(|n| n.shard_status(0).unwrap().commit_index)
                .collect();
            let body = iceberg_create_table_body(table_name, location);
            let (status, resp_body) =
                iceberg_folder_http_req(coord_addr, "POST", path, body.as_bytes(), ADMIN_KEY);
            assert_eq!(
                status, 400,
                "level {target_level} {label}: expected HTTP 400, got {status} body={resp_body}"
            );
            let parsed = trajectdb::codec::json::parse(&resp_body).unwrap_or_else(|e| {
                panic!("level {target_level} {label}: expected JSON body, got {resp_body:?}: {e}")
            });
            let err_obj = parsed
                .get("error")
                .and_then(|v| v.as_object())
                .unwrap_or_else(|| {
                    panic!(
                        "level {target_level} {label}: expected Iceberg error object, got {resp_body}"
                    )
                });
            assert_eq!(
                err_obj.get("code"),
                Some(&JsonValue::Int(400)),
                "level {target_level} {label}: error.code must be 400, got {resp_body}"
            );
            assert_eq!(
                err_obj.get("type").and_then(|v| v.as_str()),
                Some("BadRequestException"),
                "level {target_level} {label}: error.type must be BadRequestException, got {resp_body}"
            );
            let msg = err_obj
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            assert!(
                !msg.is_empty(),
                "level {target_level} {label}: error.message must not be empty"
            );
            assert!(
                !msg.contains(&dir_str) && !msg.contains(location),
                "level {target_level} {label}: error.message must not include path, got {msg:?}"
            );

            let commit_after: Vec<u64> = nodes
                .iter()
                .map(|n| n.shard_status(0).unwrap().commit_index)
                .collect();
            assert_eq!(
                commit_after, commit_before,
                "level {target_level} {label}: commit_index must stay unchanged"
            );
            for (i, db) in dbs.iter().enumerate() {
                assert!(
                    !db.is_multi_raft_apply_halted(),
                    "level {target_level} {label}: replica {i} must not be halted"
                );
            }

            let seq = *span_seq;
            *span_seq += 1;
            let trace_hex = format!("{seq:032x}");
            let span_hex = format!("{seq:016x}");
            let span_name = format!("iceberg_folder_ok_l{target_level}_{seq}");
            propose_span_and_verify_all_three(
                nodes, dbs, router, &trace_hex, &span_hex, &span_name,
            );
        };

        let f_t = dir.join("f/t").to_string_lossy().into_owned();
        // 1. `<dir>/f/t` on `/v1/namespaces/..` and `/v1/trajectdb/namespaces/..`.
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/namespaces/n/tables",
            "t_f1",
            &f_t,
            "f/t on /v1/namespaces",
            &mut span_seq,
        );
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/trajectdb/namespaces/n/tables",
            "t_f2",
            &f_t,
            "f/t on /v1/trajectdb/namespaces",
            &mut span_seq,
        );

        // 2. Restart all three servers and verify `<dir>/f/t` is still refused on both routes.
        drop(coord);
        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(dbs);
        let restarted = spawn_three_node_shard_with_coord_at_level(&dir, target_level);
        nodes = restarted.nodes;
        dbs = restarted.dbs;
        router = restarted.router;
        coord = restarted.coord;

        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/namespaces/n/tables",
            "t_f1_restart",
            &f_t,
            "f/t on /v1/namespaces after restart",
            &mut span_seq,
        );
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/trajectdb/namespaces/n/tables",
            "t_f2_restart",
            &f_t,
            "f/t on /v1/trajectdb/namespaces after restart",
            &mut span_seq,
        );

        // 3. `<dir>/g`: `metadata` is a file, or a symlink, or holds a folder `version-hint.text`.
        let g_file = dir.join("g_file");
        std::fs::create_dir_all(&g_file).unwrap();
        std::fs::write(g_file.join("metadata"), b"not-a-dir").unwrap();
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/namespaces/n/tables",
            "t_g_file",
            &g_file.to_string_lossy(),
            "g where metadata is a file",
            &mut span_seq,
        );

        #[cfg(unix)]
        {
            let g_symlink = dir.join("g_symlink");
            let g_symlink_target = dir.join("g_symlink_target");
            std::fs::create_dir_all(&g_symlink).unwrap();
            std::fs::create_dir_all(&g_symlink_target).unwrap();
            std::os::unix::fs::symlink(&g_symlink_target, g_symlink.join("metadata")).unwrap();
            assert_refused(
                &nodes,
                &dbs,
                &router,
                &coord.addr,
                "/v1/namespaces/n/tables",
                "t_g_symlink",
                &g_symlink.to_string_lossy(),
                "g where metadata is a symlink",
                &mut span_seq,
            );
        }

        let g_hint_dir = dir.join("g_hint_dir");
        std::fs::create_dir_all(g_hint_dir.join("metadata/version-hint.text")).unwrap();
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/namespaces/n/tables",
            "t_g_hint_dir",
            &g_hint_dir.to_string_lossy(),
            "g where metadata/version-hint.text is a folder",
            &mut span_seq,
        );

        // 4. `<dir>/i`: create, drop without purge, make folder `metadata/v1.metadata.json`, create again.
        let i_dir = dir.join("i");
        let i_loc = i_dir.to_string_lossy().into_owned();
        let i_body = iceberg_create_table_body("t_i", &i_loc);
        let (st_i_create, body_i_create) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            i_body.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(
            st_i_create, 200,
            "level {target_level}: initial create at <i> failed: {body_i_create}"
        );
        wait_quorum_settled(&nodes);

        let (st_i_drop, body_i_drop) = iceberg_folder_http_req(
            &coord.addr,
            "DELETE",
            "/v1/namespaces/n/tables/t_i",
            &[],
            ADMIN_KEY,
        );
        assert_eq!(
            st_i_drop, 204,
            "level {target_level}: drop without purge at <i> failed: {body_i_drop}"
        );
        wait_quorum_settled(&nodes);

        std::fs::create_dir_all(i_dir.join("metadata/v1.metadata.json")).unwrap();
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "/v1/namespaces/n/tables",
            "t_i",
            &i_loc,
            "i after drop without purge with folder metadata/v1.metadata.json",
            &mut span_seq,
        );

        // 5. Passing cases that must keep working:
        //    - `<dir>/lake/t`: 200, and `metadata` holds only `v0.metadata.json` and `version-hint.text`.
        let lake_t = dir.join("lake/t");
        let lake_body = iceberg_create_table_body("t_lake", &lake_t.to_string_lossy());
        let (st_lake, body_lake) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            lake_body.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(
            st_lake, 200,
            "level {target_level}: writable <dir>/lake/t must return 200: {body_lake}"
        );
        wait_quorum_settled(&nodes);
        let mut meta_entries: Vec<String> = std::fs::read_dir(lake_t.join("metadata"))
            .expect("read <dir>/lake/t/metadata")
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        meta_entries.sort();
        assert_eq!(
            meta_entries,
            vec![
                "v0.metadata.json".to_string(),
                "version-hint.text".to_string(),
            ],
            "level {target_level}: <dir>/lake/t/metadata must hold only v0.metadata.json and version-hint.text"
        );

        //    - `s3://b/t`: 200.
        let s3_body = iceberg_create_table_body("t_s3", "s3://b/t");
        let (st_s3, body_s3) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            s3_body.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(
            st_s3, 200,
            "level {target_level}: s3://b/t must return 200: {body_s3}"
        );
        wait_quorum_settled(&nodes);

        //    - `<dir>/f/t` from a writer who is not an admin: 200 (location is ignored for non-admins).
        let non_admin_body = iceberg_create_table_body("t_non_admin", &f_t);
        let (st_na, body_na) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            non_admin_body.as_bytes(),
            WRITER_KEY,
        );
        assert_eq!(
            st_na, 200,
            "level {target_level}: non-admin writer with <dir>/f/t must return 200: {body_na}"
        );
        wait_quorum_settled(&nodes);
        for (i, db) in dbs.iter().enumerate() {
            assert!(
                !db.is_multi_raft_apply_halted(),
                "level {target_level}: replica {i} must not be halted after passing cases"
            );
            for tbl in ["t_lake", "t_s3", "t_non_admin"] {
                assert_eq!(
                    db.iceberg_catalog().load_table("n", tbl).0,
                    200,
                    "level {target_level}: replica {i} must hold table n.{tbl}"
                );
            }
        }

        drop(coord);
        for n in &nodes {
            n.stop();
        }
        let _ = std::fs::remove_dir_all(&dir);
    };

    run_at_level(2);
    run_at_level(3);
}

#[test]
fn test_multiraft_iceberg_create_table_unwritable_folder_level1_succeeds() {
    const ADMIN_KEY: &str = "key_admin_iceberg_folder";

    let dir = make_temp_dir("iceberg_folder_precheck_l1");
    std::fs::write(dir.join("f"), b"ordinary-file").expect("create ordinary file f");

    let ThreeNodeCoordCluster {
        nodes,
        dbs,
        router,
        coord,
    } = spawn_three_node_shard_with_coord_at_level(&dir, 1);

    let (ns_status, ns_body) = iceberg_folder_http_req(
        &coord.addr,
        "POST",
        "/v1/namespaces",
        br#"{"namespace":["n"]}"#,
        ADMIN_KEY,
    );
    assert_eq!(ns_status, 200, "level 1 create namespace n failed: {ns_body}");

    let f_t = dir.join("f/t").to_string_lossy().into_owned();
    let body = iceberg_create_table_body("t_l1", &f_t);
    let (status, resp_body) = iceberg_folder_http_req(
        &coord.addr,
        "POST",
        "/v1/namespaces/n/tables",
        body.as_bytes(),
        ADMIN_KEY,
    );
    assert_eq!(
        status, 200,
        "level 1 admin create with <dir>/f/t must return 200: {resp_body}"
    );
    let max_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, max_commit, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            !db.is_multi_raft_apply_halted(),
            "level 1: replica {i} must not be halted"
        );
    }
    propose_span_and_verify_all_three(
        &nodes,
        &dbs,
        &router,
        "00000000000000000000000000000771",
        "0000000000000771",
        "iceberg_folder_l1_next_span",
    );

    drop(coord);
    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn iceberg_folder_http_req_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    api_key: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut stream = TcpStream::connect(addr).expect("connect coordinator http");
    stream
        .set_read_timeout(Some(Duration::from_secs(35)))
        .unwrap();
    let mut extra = String::new();
    for (k, v) in extra_headers {
        extra.push_str(k);
        extra.push_str(": ");
        extra.push_str(v);
        extra.push_str("\r\n");
    }
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nX-API-Key: {api_key}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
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
    let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, resp_body)
}

fn iceberg_add_snapshots_commit_body(snaps: &[(i64, &str)]) -> String {
    let mut updates = Vec::with_capacity(snaps.len());
    for &(sid, manifest_list) in snaps {
        let mut snap = BTreeMap::new();
        snap.insert("snapshot-id".into(), JsonValue::Int(sid));
        snap.insert(
            "manifest-list".into(),
            JsonValue::String(manifest_list.into()),
        );
        let mut upd = BTreeMap::new();
        upd.insert("action".into(), JsonValue::String("add-snapshot".into()));
        upd.insert("snapshot".into(), JsonValue::Object(snap));
        updates.push(JsonValue::Object(upd));
    }
    let mut root = BTreeMap::new();
    root.insert("updates".into(), JsonValue::Array(updates));
    JsonValue::Object(root).to_canonical_string()
}

fn has_any_check_file(root: &std::path::Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if has_any_check_file(&path) {
                return true;
            }
        } else if entry
            .file_name()
            .to_string_lossy()
            .ends_with(".check")
        {
            return true;
        }
    }
    false
}

#[test]
fn test_multiraft_iceberg_commit_and_refs_unwritable_folder_refused_before_log() {
    const ADMIN_KEY: &str = "key_admin_iceberg_folder";
    const WRITER_KEY: &str = "key_writer_iceberg_folder";

    let run_at_level = |target_level: u32| {
        let dir = make_temp_dir(&format!("iceberg_commit_folder_precheck_l{target_level}"));
        let dir_str = dir.to_string_lossy().into_owned();

        let ThreeNodeCoordCluster {
            nodes,
            dbs,
            router,
            coord,
        } = spawn_three_node_shard_with_coord_at_level(&dir, target_level);

        let wait_quorum_settled = |nodes: &[Arc<MultiRaftClusterNode>]| {
            let max_commit = nodes
                .iter()
                .map(|n| n.shard_status(0).unwrap().commit_index)
                .max()
                .unwrap();
            wait_all_replicas_applied(nodes, max_commit, Duration::from_secs(5));
        };

        // 1. Create namespace `n`.
        let (st, body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces",
            br#"{"namespace":["n"]}"#,
            ADMIN_KEY,
        );
        assert_eq!(st, 200, "level {target_level}: create namespace n: {body}");
        wait_quorum_settled(&nodes);

        // 2. Create table `t` at external folder `<dir>/lake/t` (writes v0.metadata.json).
        let lake_t = dir.join("lake").join("t");
        let create_body = iceberg_create_table_body("t", &lake_t.to_string_lossy());
        let (st, body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            create_body.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(st, 200, "level {target_level}: create table t: {body}");
        wait_quorum_settled(&nodes);

        // 3. Commit snapshot 1 (writes v1.metadata.json).
        let m1 = lake_t
            .join("metadata")
            .join("m1.avro")
            .to_string_lossy()
            .into_owned();
        let snap1_body = iceberg_add_snapshots_commit_body(&[(1, &m1)]);
        let (st, body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t",
            snap1_body.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(st, 200, "level {target_level}: commit snapshot 1: {body}");
        wait_quorum_settled(&nodes);

        // 4. Create ref `b` pointing to snapshot 1 with Idempotency-Key (writes v2.metadata.json).
        let ref_b_body = br#"{"ref_name":"b","snapshot_id":1}"#;
        let (st, body) = iceberg_folder_http_req_with_headers(
            &coord.addr,
            "POST",
            "/api/v1/iceberg/v1/namespaces/n/tables/t/refs",
            ref_b_body,
            ADMIN_KEY,
            &[("Idempotency-Key", "idem-ref-b")],
        );
        assert_eq!(st, 200, "level {target_level}: create ref b: {body}");
        wait_quorum_settled(&nodes);

        let mut span_seq: u64 = 1;
        let assert_refused = |nodes: &[Arc<MultiRaftClusterNode>],
                              dbs: &[Arc<TrajectDb>],
                              router: &ShardLeaderRouter,
                              coord_addr: &str,
                              method: &str,
                              path: &str,
                              req_body: &[u8],
                              api_key: &str,
                              expect_iceberg_err: bool,
                              label: &str,
                              span_seq: &mut u64| {
            wait_quorum_settled(nodes);
            let commit_before: Vec<u64> = nodes
                .iter()
                .map(|n| n.shard_status(0).unwrap().commit_index)
                .collect();
            let (status, resp_body) =
                iceberg_folder_http_req(coord_addr, method, path, req_body, api_key);
            assert_eq!(
                status, 400,
                "level {target_level} {label}: expected HTTP 400, got {status} body={resp_body}"
            );
            assert!(
                !resp_body.contains(&dir_str),
                "level {target_level} {label}: error body must not expose filesystem path: {resp_body}"
            );
            let parsed = trajectdb::codec::json::parse(&resp_body).unwrap_or_else(|e| {
                panic!("level {target_level} {label}: expected JSON body, got {resp_body:?}: {e}")
            });
            if expect_iceberg_err {
                let err_obj = parsed
                    .get("error")
                    .and_then(|v| v.as_object())
                    .unwrap_or_else(|| {
                        panic!(
                            "level {target_level} {label}: expected Iceberg error object, got {resp_body}"
                        )
                    });
                assert_eq!(
                    err_obj.get("code"),
                    Some(&JsonValue::Int(400)),
                    "level {target_level} {label}: error.code must be 400: {resp_body}"
                );
                assert_eq!(
                    err_obj.get("type").and_then(|v| v.as_str()),
                    Some("BadRequestException"),
                    "level {target_level} {label}: error.type must be BadRequestException: {resp_body}"
                );
                let msg = err_obj.get("message").and_then(|v| v.as_str()).unwrap_or("");
                assert!(
                    !msg.is_empty(),
                    "level {target_level} {label}: error.message must be non-empty: {resp_body}"
                );
            } else {
                let err_str = parsed
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| {
                        panic!(
                            "level {target_level} {label}: expected plain {{\"error\":\"...\"}} string, got {resp_body}"
                        )
                    });
                assert!(
                    !err_str.is_empty(),
                    "level {target_level} {label}: plain error must be non-empty: {resp_body}"
                );
            }
            let commit_after: Vec<u64> = nodes
                .iter()
                .map(|n| n.shard_status(0).unwrap().commit_index)
                .collect();
            assert_eq!(
                commit_after, commit_before,
                "level {target_level} {label}: refused write must not advance commit_index"
            );
            for (i, db) in dbs.iter().enumerate() {
                assert!(
                    !db.is_multi_raft_apply_halted(),
                    "level {target_level} {label}: replica {i} must not halt"
                );
            }
            let seq = *span_seq;
            *span_seq += 1;
            let trace_id = format!("{:032x}", 0x9900u64 + (target_level as u64) * 100 + seq);
            let span_id = format!("{:016x}", 0x9900u64 + (target_level as u64) * 100 + seq);
            propose_span_and_verify_all_three(
                nodes,
                dbs,
                router,
                &trace_id,
                &span_id,
                &format!("iceberg_commit_folder_next_span_{target_level}_{seq}"),
            );
        };

        // Block `v3.metadata.json` with a directory.
        let v3_dir = lake_t.join("metadata").join("v3.metadata.json");
        std::fs::create_dir_all(&v3_dir).expect("create blocking v3.metadata.json dir");

        let set_props_body = br#"{"updates":[{"action":"set-properties","updates":{"a":"b"}}]}"#;

        // Commit as admin -> 400 Iceberg error object.
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t",
            set_props_body,
            ADMIN_KEY,
            true,
            "v3_dir_commit_admin",
            &mut span_seq,
        );
        // Commit as writer of namespace `n` -> 400 Iceberg error object.
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t",
            set_props_body,
            WRITER_KEY,
            true,
            "v3_dir_commit_writer",
            &mut span_seq,
        );
        // Prefixed commit as admin -> 400 Iceberg error object.
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "POST",
            "/v1/trajectdb/namespaces/n/tables/t",
            set_props_body,
            ADMIN_KEY,
            true,
            "v3_dir_commit_prefixed_admin",
            &mut span_seq,
        );
        // Refs POST -> 400 plain {"error":"..."}.
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "POST",
            "/api/v1/iceberg/v1/namespaces/n/tables/t/refs",
            br#"{"ref_name":"c","snapshot_id":1}"#,
            ADMIN_KEY,
            false,
            "v3_dir_refs_post",
            &mut span_seq,
        );
        // Refs DELETE -> 400 plain {"error":"..."}.
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "DELETE",
            "/api/v1/iceberg/v1/namespaces/n/tables/t/refs/b",
            b"",
            ADMIN_KEY,
            false,
            "v3_dir_refs_delete",
            &mut span_seq,
        );

        // Controls while `v3.metadata.json` is still blocked:
        // - Empty `"updates":[]` -> 200.
        let (st_empty, body_empty) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t",
            br#"{"updates":[]}"#,
            ADMIN_KEY,
        );
        assert_eq!(
            st_empty, 200,
            "level {target_level}: empty updates must still return 200 on blocked folder: {body_empty}"
        );
        wait_quorum_settled(&nodes);

        // - Repeated refs POST with its Idempotency-Key -> stored 200 replay without advancing commit_index.
        let commit_before_replay: Vec<u64> = nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .collect();
        let (st_rep, body_rep) = iceberg_folder_http_req_with_headers(
            &coord.addr,
            "POST",
            "/api/v1/iceberg/v1/namespaces/n/tables/t/refs",
            ref_b_body,
            ADMIN_KEY,
            &[("Idempotency-Key", "idem-ref-b")],
        );
        assert_eq!(
            st_rep, 200,
            "level {target_level}: repeated refs POST with same Idempotency-Key must replay 200: {body_rep}"
        );
        let commit_after_replay: Vec<u64> = nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .collect();
        assert_eq!(
            commit_after_replay, commit_before_replay,
            "level {target_level}: idempotency replay must not append a new Raft entry"
        );

        // Replace `version-hint.text` with a directory (removing `v3.metadata.json` dir first):
        std::fs::remove_dir_all(&v3_dir).expect("remove v3 dir");
        let hint_path = lake_t.join("metadata").join("version-hint.text");
        std::fs::remove_file(&hint_path).expect("remove version-hint.text file");
        std::fs::create_dir_all(&hint_path).expect("create blocking version-hint.text dir");
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t",
            set_props_body,
            ADMIN_KEY,
            true,
            "version_hint_dir_commit",
            &mut span_seq,
        );
        // Restore `version-hint.text` file so later raw-log test blocks cleanly on `v3.metadata.json`.
        std::fs::remove_dir_all(&hint_path).expect("remove blocking version-hint.text dir");
        std::fs::write(&hint_path, b"2").expect("restore version-hint.text");

        // After step 3 (v1.metadata.json), a folder at `v3.metadata.json`:
        // - commit with TWO more snapshots -> 400 (needs v3.metadata.json)
        // - commit with ONE more snapshot -> 200 (writes v2.metadata.json)
        let lake_t2 = dir.join("lake").join("t_two");
        let create_t2 = iceberg_create_table_body("t_two", &lake_t2.to_string_lossy());
        let (st, body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            create_t2.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(st, 200, "level {target_level}: create t_two: {body}");
        wait_quorum_settled(&nodes);

        let t2_m1 = lake_t2
            .join("metadata")
            .join("m1.avro")
            .to_string_lossy()
            .into_owned();
        let t2_m2 = lake_t2
            .join("metadata")
            .join("m2.avro")
            .to_string_lossy()
            .into_owned();
        let t2_m3 = lake_t2
            .join("metadata")
            .join("m3.avro")
            .to_string_lossy()
            .into_owned();
        let t2_snap1 = iceberg_add_snapshots_commit_body(&[(1, &t2_m1)]);
        let (st, body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t_two",
            t2_snap1.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(st, 200, "level {target_level}: t_two snap 1: {body}");
        wait_quorum_settled(&nodes);

        std::fs::create_dir_all(lake_t2.join("metadata").join("v3.metadata.json"))
            .expect("create blocking v3.metadata.json dir on t_two");

        let two_more_body = iceberg_add_snapshots_commit_body(&[(2, &t2_m2), (3, &t2_m3)]);
        assert_refused(
            &nodes,
            &dbs,
            &router,
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t_two",
            two_more_body.as_bytes(),
            ADMIN_KEY,
            true,
            "v3_dir_two_more_snapshots",
            &mut span_seq,
        );

        let one_more_body = iceberg_add_snapshots_commit_body(&[(2, &t2_m2)]);
        let (st_one, body_one) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t_two",
            one_more_body.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(
            st_one, 200,
            "level {target_level}: commit with one more snapshot must succeed (writes v2): {body_one}"
        );
        wait_quorum_settled(&nodes);
        assert!(
            lake_t2.join("metadata").join("v2.metadata.json").is_file(),
            "level {target_level}: v2.metadata.json must be written for single-snapshot commit"
        );

        // `metadata` folder deleted: 200, no trial file remains.
        let lake_del = dir.join("lake").join("t_del");
        let create_del = iceberg_create_table_body("t_del", &lake_del.to_string_lossy());
        let (st, body) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables",
            create_del.as_bytes(),
            ADMIN_KEY,
        );
        assert_eq!(st, 200, "level {target_level}: create t_del: {body}");
        wait_quorum_settled(&nodes);
        std::fs::remove_dir_all(lake_del.join("metadata")).expect("delete metadata dir");
        let (st_del, body_del) = iceberg_folder_http_req(
            &coord.addr,
            "POST",
            "/v1/namespaces/n/tables/t_del",
            set_props_body,
            ADMIN_KEY,
        );
        assert_eq!(
            st_del, 200,
            "level {target_level}: commit after deleting metadata dir must return 200: {body_del}"
        );
        wait_quorum_settled(&nodes);
        assert!(
            !lake_del.join("metadata").exists(),
            "level {target_level}: deleted metadata dir must not be recreated by trial"
        );
        assert!(
            !has_any_check_file(&dir),
            "level {target_level}: no .check trial file may remain anywhere under test dir"
        );

        // Raw log entry (proposed without `x-trajectdb-iceberg-try-folder`, straight into the
        // Raft log) still stops servers until the blocking folder is removed, then recovers.
        std::fs::create_dir_all(&v3_dir).expect("recreate blocking v3.metadata.json dir");
        let raw_props = br#"{"updates":[{"action":"set-properties","updates":{"raw":"ok"}}]}"#;
        let commit_before_raw = nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap();
        let raw_res = router.propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/v1/namespaces/n/tables/t".into(),
            String::new(),
            raw_props,
            BTreeMap::new(),
            Some(ADMIN_KEY.into()),
            Duration::from_secs(2),
        );
        assert!(
            raw_res.is_err(),
            "level {target_level}: raw log entry into blocked folder must not complete cleanly: {raw_res:?}"
        );
        let halt_dl = Instant::now() + Duration::from_secs(6);
        while !dbs.iter().all(|db| db.is_multi_raft_apply_halted()) {
            assert!(
                Instant::now() < halt_dl,
                "level {target_level}: expected all replicas to halt on raw log entry, halted={:?}",
                dbs.iter()
                    .map(|db| db.is_multi_raft_apply_halted())
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        let commit_during_halt = nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap();
        assert!(
            commit_during_halt > commit_before_raw,
            "level {target_level}: raw log entry must have been appended to Raft log"
        );

        // Free the folder: all three replicas must recover automatically and apply the entry.
        std::fs::remove_dir_all(&v3_dir).expect("remove blocking v3 dir for recovery");
        let recover_dl = Instant::now() + Duration::from_secs(10);
        while !dbs.iter().all(|db| !db.is_multi_raft_apply_halted())
            || !nodes
                .iter()
                .all(|n| n.shard_status(0).unwrap().last_applied >= commit_during_halt)
        {
            assert!(
                Instant::now() < recover_dl,
                "level {target_level}: replicas did not recover after folder became writable: {:?}",
                nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (i, dbs[i].is_multi_raft_apply_halted(), n.shard_status(0)))
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(30));
        }
        for (i, db) in dbs.iter().enumerate() {
            let (load_st, load_val) = db.iceberg_catalog().load_table("n", "t");
            assert_eq!(load_st, 200, "level {target_level}: replica {i} load_table failed");
            let raw_prop = load_val
                .get("metadata")
                .and_then(|m| m.get("properties"))
                .and_then(|p| p.get("raw"))
                .and_then(|v| v.as_str());
            assert_eq!(
                raw_prop,
                Some("ok"),
                "level {target_level}: replica {i} missing recovered property raw=ok: {load_val:?}"
            );
        }
        propose_span_and_verify_all_three(
            &nodes,
            &dbs,
            &router,
            &format!("{:032x}", 0x9990u64 + target_level as u64),
            &format!("{:016x}", 0x9990u64 + target_level as u64),
            &format!("iceberg_commit_folder_after_recovery_{target_level}"),
        );

        drop(coord);
        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(router);
        drop(dbs);
        let _ = std::fs::remove_dir_all(&dir);
    };

    run_at_level(2);
    run_at_level(3);
}

#[test]
fn test_multiraft_coordinator_sql_insert_spans_request_branch() {
    use std::collections::HashSet;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use trajectdb::cluster::coordinator::{
        spawn_coordinator_with_config, CoordinatorApiKeyPolicy, CoordinatorConfig,
    };
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::model::ids::TraceId;
    use trajectdb::security::RoleDef;
    use trajectdb::server::http::spawn_server;

    const ADMIN_KEY: &str = "key_mr_sql_branch_admin_1234";
    const COORD_ONLY_KEY: &str = "key_mr_sql_branch_coord_only_5678";
    const SHARD_ROLE_KEY: &str = "key_mr_sql_branch_shard_role_9012";
    const LAMBDA_EXPR: &str = "arrayStringConcat(arrayMap(x -> upper(x), ['a','b']), '-')";

    let raw_http = |addr: &str,
                    method: &str,
                    path: &str,
                    body: &[u8],
                    extra_headers: &[(&str, &str)]|
     -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect coordinator");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        let mut has_ct = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_ct {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header separator");
        let header_str = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = header_str
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
        (status, resp_body)
    };

    let post_query = |addr: &str,
                      path: &str,
                      sql: &str,
                      body_branch: Option<&str>,
                      headers: &[(&str, &str)]| {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(sql.into()));
        if let Some(br) = body_branch {
            m.insert("branch".into(), JsonValue::String(br.into()));
        }
        let payload = JsonValue::Object(m).to_canonical_string();
        raw_http(addr, "POST", path, payload.as_bytes(), headers)
    };

    let log_state = |nodes: &[Arc<MultiRaftClusterNode>]| -> Vec<(usize, u64, u64)> {
        nodes
            .iter()
            .map(|n| {
                let st = n.shard_status(0).unwrap();
                (st.log_len, st.commit_index, st.last_applied)
            })
            .collect()
    };

    let wait_settled = |nodes: &[Arc<MultiRaftClusterNode>]| {
        let max_commit = nodes
            .iter()
            .map(|n| n.shard_status(0).unwrap().commit_index)
            .max()
            .unwrap();
        wait_all_replicas_applied(nodes, max_commit, Duration::from_secs(8));
    };

    for target_level in [1u32, 2u32, 3u32] {
        let dir = make_temp_dir(&format!("mr_coord_sql_insert_branch_l{target_level}"));

        let mut nodes = Vec::new();
        for node_id in 1..=3u64 {
            let mut cfg = MultiRaftNodeConfig::new(
                node_id,
                "127.0.0.1:0",
                dir.join(format!("node_{node_id}")),
            );
            cfg.heartbeat_ms = 35;
            cfg.election_timeout_ms = 260;
            nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
        }

        let mut dbs = Vec::new();
        let mut servers = Vec::new();
        let mut http_eps = Vec::new();
        let mut mr_reps = Vec::new();
        for node in &nodes {
            let nid = node.node_id();
            let peers = peer_map_for(&nodes, nid);
            let db = Arc::new(
                TrajectDb::open(DbConfig::new(dir.join(format!("db_n{nid}_s0"))))
                    .expect("open db"),
            );
            let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn http");
            let http_url = format!("http://{}", srv.addr);
            http_eps.push(http_url.clone());
            mr_reps.push(ShardReplicaEndpoint::new(
                nid,
                0,
                http_url,
                node.addr().to_string(),
            ));
            let mut scfg = ShardRaftConfig::new(
                0,
                nid,
                node.addr().to_string(),
                peers,
                dir.join(format!("node_{nid}/shard_0")),
                db.clone(),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 260;
            scfg.apply_level_max_override = Some(target_level);
            node.add_shard_with_config(scfg).expect("add shard 0");
            dbs.push(db);
            servers.push(srv);
        }

        let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(8));
        let mut replica_map = HashMap::new();
        replica_map.insert(0u32, mr_reps);
        let router = Arc::new(ShardLeaderRouter::with_replicas(
            replica_map,
            None,
            "localhost",
        ));
        let _ = router.discover_leader(0);

        let settle_dl = Instant::now() + Duration::from_secs(12);
        loop {
            let statuses: Vec<ShardGroupStatus> = nodes
                .iter()
                .map(|n| n.shard_status(0).expect("status"))
                .collect();
            let lc = statuses
                .iter()
                .find(|s| s.role == RaftRole::Leader)
                .map(|s| s.commit_index);
            if let Some(lc) = lc
                && lc > 0
                && statuses
                    .iter()
                    .all(|s| s.apply_level == target_level && s.last_applied >= lc)
            {
                break;
            }
            assert!(
                Instant::now() < settle_dl,
                "level {target_level}: shard did not settle: {statuses:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }

        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, http_eps);

        let assert_on_exp_all = |expected_names: &[&str], phase: &str| {
            wait_settled(&nodes);
            for (idx, db) in dbs.iter().enumerate() {
                assert_eq!(
                    query_count(db, "spans"),
                    0,
                    "L{target_level} {phase}: server {idx} spans must have 0 rows"
                );
                let br_spans = db.list_branch_spans("exp", "default", None).unwrap();
                assert_eq!(
                    br_spans.len(),
                    expected_names.len(),
                    "L{target_level} {phase}: server {idx} exp span count mismatch: {br_spans:?}"
                );
                for name in expected_names {
                    assert!(
                        br_spans.iter().any(|s| s.name == *name),
                        "L{target_level} {phase}: server {idx} missing span '{name}' on exp"
                    );
                }
            }
        };

        let mut expected_exp_names: Vec<String> = Vec::new();
        let mut span_seq = 1u64;
        let mut next_insert_sql = |name: &str| -> String {
            let tid = TraceId::new_random().to_hex();
            let sid = format!("{:016x}", span_seq);
            span_seq += 1;
            format!(
                "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid}', '{sid}', '{name}', 'ok_{name}')"
            )
        };

        // Phase 1: Coordinator without keys (shards without keys).
        {
            let coord = spawn_coordinator_with_config(
                ring.clone(),
                CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router.clone()),
            )
            .expect("spawn no-key coordinator");
            let caddr = coord.addr.to_string();

            let (st, b) = raw_http(&caddr, "POST", "/api/v1/branches", br#"{"name":"exp"}"#, &[]);
            assert!(
                (200..300).contains(&st),
                "L{target_level}: create exp failed ({st}): {b}"
            );
            wait_settled(&nodes);

            // Body, ?branch=, and header without keys -> on exp on all 3 servers.
            for (name, path, body_br, extra) in [
                ("nokey_body", "/api/v1/query", Some("exp"), None),
                ("nokey_query", "/api/v1/query?branch=exp", None, None),
                (
                    "nokey_hdr",
                    "/api/v1/query",
                    None,
                    Some(("X-TrajectDB-Branch", "exp")),
                ),
            ] {
                let hdrs: Vec<(&str, &str)> = extra.into_iter().collect();
                let sql = next_insert_sql(name);
                let (st, b) = post_query(&caddr, path, &sql, body_br, &hdrs);
                assert_eq!(st, 200, "L{target_level} {name}: {b}");
                expected_exp_names.push(name.into());
            }
            let refs: Vec<&str> = expected_exp_names.iter().map(String::as_str).collect();
            assert_on_exp_all(&refs, "nokey");

            // Refusals: typo (404) and lambda with body branch (400) store nothing and append no log entry.
            for (label, path, body_br, hdrs, expected_status, sql) in [
                (
                    "typo_body",
                    "/api/v1/query",
                    Some("typo"),
                    vec![],
                    404u16,
                    next_insert_sql("typo_b"),
                ),
                (
                    "typo_query",
                    "/api/v1/query?branch=typo",
                    None,
                    vec![],
                    404u16,
                    next_insert_sql("typo_q"),
                ),
                (
                    "typo_hdr",
                    "/api/v1/query",
                    None,
                    vec![("X-TrajectDB-Branch", "typo")],
                    404u16,
                    next_insert_sql("typo_h"),
                ),
                (
                    "lambda_body_branch",
                    "/api/v1/query",
                    Some("exp"),
                    vec![],
                    400u16,
                    format!(
                        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{}', '000000000000f101', 'lambda_b', {LAMBDA_EXPR})",
                        TraceId::new_random().to_hex(),
                    ),
                ),
                (
                    "lambda_query_branch",
                    "/api/v1/query?branch=exp",
                    None,
                    vec![],
                    400u16,
                    format!(
                        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{}', '000000000000f102', 'lambda_q', {LAMBDA_EXPR})",
                        TraceId::new_random().to_hex(),
                    ),
                ),
            ] {
                wait_settled(&nodes);
                let before = log_state(&nodes);
                let (st, b) = post_query(&caddr, path, &sql, body_br, &hdrs);
                assert_eq!(
                    st, expected_status,
                    "L{target_level} {label}: expected {expected_status}, got {st}: {b}"
                );
                if expected_status == 400 {
                    assert!(
                        b.contains("use constant values")
                            && b.contains("POST /api/v1/branches/<name>/spans"),
                        "L{target_level} {label}: unexpected 400 message: {b}"
                    );
                }
                assert_eq!(
                    log_state(&nodes),
                    before,
                    "L{target_level} {label}: refused request must not append a Raft log entry"
                );
                assert_on_exp_all(&refs, label);
            }

            // Lambda in INSERT INTO scores with body branch: unchanged (200, writes score).
            let score_tid = TraceId::new_random().to_hex();
            let score_sql = format!(
                "INSERT INTO scores (trace_id, span_id, name, value, label, comment) VALUES ('{score_tid}', '00000000000000e1', 'lambda_score', 0.9, 'ok', {LAMBDA_EXPR})"
            );
            let (st, b) = post_query(&caddr, "/api/v1/query", &score_sql, Some("exp"), &[]);
            assert_eq!(
                st, 200,
                "L{target_level}: lambda INSERT INTO scores with body branch must stay 200: {b}"
            );
            wait_settled(&nodes);
            for (idx, db) in dbs.iter().enumerate() {
                let res = db
                    .query("SELECT comment FROM scores WHERE name = 'lambda_score'")
                    .unwrap();
                assert_eq!(
                    res.rows.len(),
                    1,
                    "L{target_level}: server {idx} missing lambda score"
                );
                assert_eq!(
                    res.rows[0][0].as_str(),
                    Some("A-B"),
                    "L{target_level}: server {idx} unexpected score comment"
                );
            }
            assert_on_exp_all(&refs, "after_scores_lambda");
        }

        // Phase 2: Coordinator with an admin key and a coordinator-only role key (shards have no RBAC).
        {
            let policies = vec![
                CoordinatorApiKeyPolicy::new("coord_admin", ADMIN_KEY, true, true, BTreeMap::new()),
                CoordinatorApiKeyPolicy::new(
                    "coord_only_writer",
                    COORD_ONLY_KEY,
                    false,
                    true,
                    BTreeMap::new(),
                ),
            ];
            let coord = spawn_coordinator_with_config(
                ring.clone(),
                CoordinatorConfig::new("127.0.0.1:0")
                    .with_multi_raft_router(router.clone())
                    .with_api_key_policies(policies),
            )
            .expect("spawn admin+coord-only coordinator");
            let caddr = coord.addr.to_string();

            let admin_hdr = format!("Bearer {ADMIN_KEY}");
            for (name, path, body_br, extra) in [
                ("admin_body", "/api/v1/query", Some("exp"), None),
                ("admin_query", "/api/v1/query?branch=exp", None, None),
                (
                    "admin_hdr",
                    "/api/v1/query",
                    None,
                    Some(("X-TrajectDB-Branch", "exp")),
                ),
            ] {
                let mut hdrs = vec![("Authorization", admin_hdr.as_str())];
                if let Some(h) = extra {
                    hdrs.push(h);
                }
                let sql = next_insert_sql(name);
                let (st, b) = post_query(&caddr, path, &sql, body_br, &hdrs);
                assert_eq!(st, 200, "L{target_level} {name}: {b}");
                expected_exp_names.push(name.into());
            }
            let refs: Vec<&str> = expected_exp_names.iter().map(String::as_str).collect();
            assert_on_exp_all(&refs, "admin_key");

            // Coordinator-only role key -> 403, nothing stored, no new log entry.
            let coord_only_hdr = format!("Bearer {COORD_ONLY_KEY}");
            for (label, path, body_br, extra) in [
                ("coord_only_body", "/api/v1/query", Some("exp"), None),
                ("coord_only_query", "/api/v1/query?branch=exp", None, None),
                (
                    "coord_only_hdr",
                    "/api/v1/query",
                    None,
                    Some(("X-TrajectDB-Branch", "exp")),
                ),
            ] {
                wait_settled(&nodes);
                let before = log_state(&nodes);
                let mut hdrs = vec![("Authorization", coord_only_hdr.as_str())];
                if let Some(h) = extra {
                    hdrs.push(h);
                }
                let sql = next_insert_sql(label);
                let (st, b) = post_query(&caddr, path, &sql, body_br, &hdrs);
                assert_eq!(
                    st, 403,
                    "L{target_level} {label}: expected 403, got {st}: {b}"
                );
                assert_eq!(
                    log_state(&nodes),
                    before,
                    "L{target_level} {label}: 403 refusal must not append a Raft log entry"
                );
                assert_on_exp_all(&refs, label);
            }
        }

        // Phase 3: Role key known to both shards and coordinator -> on exp on all 3 servers.
        {
            let now_ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64;
            for db in &dbs {
                db.create_role(RoleDef {
                    role_name: "shard_writer".into(),
                    is_superuser: false,
                    can_write: true,
                    can_admin: false,
                    allowed_tables: HashSet::from(["*".into()]),
                    api_key: Some(SHARD_ROLE_KEY.into()),
                    created_ns: now_ns,
                })
                .expect("create shard_writer role");
            }
            let policies = vec![CoordinatorApiKeyPolicy::new(
                "shard_writer",
                SHARD_ROLE_KEY,
                false,
                true,
                BTreeMap::new(),
            )];
            let coord = spawn_coordinator_with_config(
                ring.clone(),
                CoordinatorConfig::new("127.0.0.1:0")
                    .with_multi_raft_router(router.clone())
                    .with_api_key_policies(policies),
            )
            .expect("spawn shard-role coordinator");
            let caddr = coord.addr.to_string();

            let role_hdr = format!("Bearer {SHARD_ROLE_KEY}");
            for (name, path, body_br, extra) in [
                ("role_body", "/api/v1/query", Some("exp"), None),
                ("role_query", "/api/v1/query?branch=exp", None, None),
                (
                    "role_hdr",
                    "/api/v1/query",
                    None,
                    Some(("X-TrajectDB-Branch", "exp")),
                ),
            ] {
                let mut hdrs = vec![("Authorization", role_hdr.as_str())];
                if let Some(h) = extra {
                    hdrs.push(h);
                }
                let sql = next_insert_sql(name);
                let (st, b) = post_query(&caddr, path, &sql, body_br, &hdrs);
                assert_eq!(st, 200, "L{target_level} {name}: {b}");
                expected_exp_names.push(name.into());
            }
            let refs: Vec<&str> = expected_exp_names.iter().map(String::as_str).collect();
            assert_on_exp_all(&refs, "shard_role_key");
        }

        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(router);
        drop(servers);
        drop(dbs);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn multiraft_coordinator_sql_insert_spans_with_dict_get_routes_to_request_branch() {
    use std::fs;
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::model::ids::TraceId;
    use trajectdb::server::http::spawn_server;

    let dir = make_temp_dir("mr_coord_dict_insert_branch");

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("node_{node_id}")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    // Two Multi-Raft shards (0 and 1), 3 replicas each, so `try_route_dict_builtin_sql_insert`
    // takes the multi-shard dictGet evaluation + routing path.
    let mut shard_dbs: Vec<Vec<Arc<TrajectDb>>> = Vec::new();
    let mut servers = Vec::new();
    let mut replica_map = HashMap::new();
    let mut ring = ConsistentHashRing::new(64);
    for shard_id in 0..2u32 {
        let mut dbs = Vec::new();
        let mut http_eps = Vec::new();
        let mut mr_reps = Vec::new();
        for node in &nodes {
            let nid = node.node_id();
            let peers = peer_map_for(&nodes, nid);
            let db = Arc::new(
                TrajectDb::open(DbConfig::new(dir.join(format!("db_n{nid}_s{shard_id}"))))
                    .expect("open db"),
            );
            let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn http");
            let http_url = format!("http://{}", srv.addr);
            http_eps.push(http_url.clone());
            mr_reps.push(ShardReplicaEndpoint::new(
                nid,
                shard_id,
                http_url,
                node.addr().to_string(),
            ));
            let mut scfg = ShardRaftConfig::new(
                shard_id,
                nid,
                node.addr().to_string(),
                peers,
                dir.join(format!("node_{nid}/shard_{shard_id}")),
                db.clone(),
            );
            scfg.heartbeat_ms = 35;
            scfg.election_timeout_ms = 260;
            node.add_shard_with_config(scfg).expect("add shard");
            dbs.push(db);
            servers.push(srv);
        }
        ring.add_shard(shard_id, http_eps);
        replica_map.insert(shard_id, mr_reps);
        shard_dbs.push(dbs);
    }

    let router = Arc::new(ShardLeaderRouter::with_replicas(
        replica_map,
        None,
        "localhost",
    ));
    for shard_id in 0..2u32 {
        let _ = wait_for_shard_leader(&nodes, shard_id, Duration::from_secs(8));
        let _ = router.discover_leader(shard_id);
    }

    let wait_settled = |nodes: &[Arc<MultiRaftClusterNode>]| {
        for shard_id in 0..2u32 {
            let max_commit = nodes
                .iter()
                .map(|n| n.shard_status(shard_id).expect("status").commit_index)
                .max()
                .unwrap();
            let dl = Instant::now() + Duration::from_secs(8);
            while Instant::now() < dl {
                if nodes
                    .iter()
                    .all(|n| n.shard_status(shard_id).is_ok_and(|s| s.last_applied >= max_commit))
                {
                    break;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            for n in nodes {
                let st = n.shard_status(shard_id).expect("status");
                assert!(
                    st.last_applied >= max_commit,
                    "shard {shard_id} node {} lagged: last_applied={} < {max_commit}",
                    n.node_id(),
                    st.last_applied
                );
            }
        }
    };
    let replica_main_count = |rep_idx: usize| -> u64 {
        shard_dbs
            .iter()
            .map(|dbs| query_count(&dbs[rep_idx], "spans"))
            .sum()
    };
    let replica_exp_spans = |rep_idx: usize| -> Vec<trajectdb::model::span::Span> {
        let mut out = Vec::new();
        for dbs in &shard_dbs {
            let meta = dbs[rep_idx].branches.get_branch("exp", "default").unwrap();
            out.extend(meta.overlay_spans.values().cloned());
        }
        out
    };

    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router),
    )
    .expect("spawn coordinator");
    let caddr = coord.addr.to_string();

    let raw_http = |method: &str, path: &str, body: &[u8], extra_headers: &[(&str, &str)]| {
        use std::io::{Read as _, Write as _};
        let mut stream = std::net::TcpStream::connect(&caddr).expect("tcp connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {caddr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{hdrs}Connection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body_str = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body_str)
    };
    let post_query = |path: &str, sql: &str, body_branch: Option<&str>, hdrs: &[(&str, &str)]| {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(sql.into()));
        if let Some(br) = body_branch {
            m.insert("branch".into(), JsonValue::String(br.into()));
        }
        let payload = JsonValue::Object(m).to_canonical_string();
        raw_http("POST", path, payload.as_bytes(), hdrs)
    };

    let (st, b) = post_query(
        "/api/v1/query",
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
        None,
        &[],
    );
    assert_eq!(st, 200, "CREATE DICTIONARY labels failed: {b}");
    let (st, b) = raw_http(
        "POST",
        "/api/v1/dictionaries/labels/rows",
        br#"{"rows":[{"key":"a","value":"good"},{"key":"b","value":"beta"}]}"#,
        &[],
    );
    assert!((200..300).contains(&st), "upsert labels failed ({st}): {b}");
    let (st, b) = raw_http("POST", "/api/v1/branches", br#"{"name":"exp"}"#, &[]);
    assert!((200..300).contains(&st), "create branch exp failed ({st}): {b}");
    wait_settled(&nodes);

    // 1. Branch in JSON body `"branch": "exp"`.
    let tid1 = TraceId::new_random().to_hex();
    let sql1 = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid1}', '0000000000000e01', 'mr_dict_body', dictGet('labels', 'value', 'a'))"
    );
    let (st, b) = post_query("/api/v1/query", &sql1, Some("exp"), &[]);
    assert_eq!(st, 200, "mr dict body branch failed: {b}");
    wait_settled(&nodes);
    for idx in 0..3 {
        assert_eq!(replica_main_count(idx), 0, "replica {idx}: main must stay empty");
        let br = replica_exp_spans(idx);
        assert!(
            br.iter().any(|s| s.name == "mr_dict_body" && s.output_text == "good"),
            "replica {idx}: mr_dict_body missing on exp: {br:?}"
        );
    }

    // 2. Branch in query string `?branch=exp`.
    let tid2 = TraceId::new_random().to_hex();
    let sql2 = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid2}', '0000000000000e02', 'mr_dict_query', dictGet('labels', 'value', 'b'))"
    );
    let (st, b) = post_query("/api/v1/query?branch=exp", &sql2, None, &[]);
    assert_eq!(st, 200, "mr dict ?branch=exp failed: {b}");
    wait_settled(&nodes);
    for idx in 0..3 {
        assert_eq!(replica_main_count(idx), 0, "replica {idx}: main must stay empty");
        let br = replica_exp_spans(idx);
        assert_eq!(br.len(), 2, "replica {idx}: expected 2 exp spans: {br:?}");
        assert!(
            br.iter().any(|s| s.name == "mr_dict_query" && s.output_text == "beta"),
            "replica {idx}: mr_dict_query missing on exp: {br:?}"
        );
    }

    // 3. `?branch=main` with header `X-TrajectDB-Branch: exp` -> lands on main, exp untouched.
    let tid3 = TraceId::new_random().to_hex();
    let sql3 = format!(
        "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid3}', '0000000000000e03', 'mr_dict_main', dictGet('labels', 'value', 'a'))"
    );
    let (st, b) = post_query(
        "/api/v1/query?branch=main",
        &sql3,
        None,
        &[("X-TrajectDB-Branch", "exp")],
    );
    assert_eq!(st, 200, "mr dict ?branch=main with header exp failed: {b}");
    wait_settled(&nodes);
    for idx in 0..3 {
        assert_eq!(replica_main_count(idx), 1, "replica {idx}: expected 1 span on main");
        let texts: Vec<String> = shard_dbs
            .iter()
            .flat_map(|dbs| {
                dbs[idx]
                    .query("SELECT output_text FROM spans WHERE name = 'mr_dict_main'")
                    .unwrap()
                    .rows
                    .into_iter()
                    .filter_map(|r| r[0].as_str().map(str::to_string))
            })
            .collect();
        assert_eq!(texts, vec!["good".to_string()], "replica {idx}");
        assert_eq!(replica_exp_spans(idx).len(), 2, "replica {idx}: exp must stay untouched");
    }

    // 4. Non-existent branch -> error, nothing stored.
    for (label, path, body_br) in [
        ("missing_body", "/api/v1/query", Some("no_such_branch")),
        ("missing_query", "/api/v1/query?branch=no_such_branch", None),
    ] {
        let tid = TraceId::new_random().to_hex();
        let sql = format!(
            "INSERT INTO spans (trace_id, span_id, name, output_text) VALUES ('{tid}', '0000000000000e99', '{label}', dictGet('labels', 'value', 'a'))"
        );
        let (st, b) = post_query(path, &sql, body_br, &[]);
        assert!(
            (st == 400 || st == 404) && b.contains("no_such_branch"),
            "{label}: expected 400/404 naming unknown branch, got {st}: {b}"
        );
        wait_settled(&nodes);
        for idx in 0..3 {
            assert_eq!(replica_main_count(idx), 1, "replica {idx} {label}: main changed");
            assert_eq!(
                replica_exp_spans(idx).len(),
                2,
                "replica {idx} {label}: exp changed"
            );
        }
    }

    coord.stop();
    for n in &nodes {
        n.stop();
    }
    for s in servers {
        s.stop();
    }
    drop(shard_dbs);
    let _ = fs::remove_dir_all(&dir);
}

/// Three real Multi-Raft servers on a shard group at apply level 3: pushing spans without a start
/// time (missing time, `"end_ns":0`, `"latency_ms":50`, and a follow-up `_version:1,"end_ns":0`
/// update) through `POST /api/v1/edge/sync` stores identical `start_ns` and `end_ns` on every
/// replica.
#[test]
fn test_three_server_edge_sync_span_without_time_stores_equal_times() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("edge_span_entry_time_three_servers");

    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let push1 = format!(
        r#"{{"mode":"push","spans":[{{"trace_id":"{trace_id}","span_id":"00f067aa0ba902b7","name":"plan"}},{{"trace_id":"{trace_id}","span_id":"00f067aa0ba902b8","name":"plan_end_zero","end_ns":0}},{{"trace_id":"{trace_id}","span_id":"00f067aa0ba902b9","name":"plan_latency","latency_ms":50}},{{"trace_id":"{trace_id}","span_id":"00f067aa0ba902ba","name":"plan_then_v1_end_zero"}}]}}"#
    );
    let r1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/edge/sync".into(),
            String::new(),
            push1.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose edge sync push without start time");
    assert_eq!(r1.http_status, Some(200), "edge sync push 1 HTTP status");

    // Follow-up entry for the fourth span with `_version: 1, "end_ns": 0` in a separate log entry.
    std::thread::sleep(Duration::from_millis(5));
    let push2 = format!(
        r#"{{"mode":"push","spans":[{{"trace_id":"{trace_id}","span_id":"00f067aa0ba902ba","_version":1,"end_ns":0}}]}}"#
    );
    let r2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/edge/sync".into(),
            String::new(),
            push2.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose edge sync follow-up v1 end_ns:0 push");
    assert_eq!(r2.http_status, Some(200), "edge sync push 2 HTTP status");

    wait_all_replicas_applied(&nodes, r1.index.max(r2.index), Duration::from_secs(10));

    let mut plain_start = 0u64;
    let mut updated_start = 0u64;
    for (span_id, expected_duration_ns) in [
        ("00f067aa0ba902b7", 0u64),
        ("00f067aa0ba902b8", 0u64),
        ("00f067aa0ba902b9", 50_000_000u64),
        ("00f067aa0ba902ba", 0u64),
    ] {
        let sql = format!(
            "SELECT start_ns, end_ns FROM spans WHERE trace_id = '{trace_id}' AND span_id = '{span_id}'"
        );
        let mut replica_times: Vec<(u64, u64)> = Vec::with_capacity(dbs.len());
        for (i, db) in dbs.iter().enumerate() {
            let rows = db.query(&sql).expect("query span times").rows;
            assert_eq!(
                rows.len(),
                1,
                "replica {i} span {span_id}: expected 1 row, got {}",
                rows.len()
            );
            let start_ns = rows[0][0].as_u64().expect("start_ns u64");
            let end_ns = rows[0][1].as_u64().expect("end_ns u64");
            assert!(start_ns > 0, "replica {i} span {span_id}: start_ns must be > 0");
            assert_eq!(
                end_ns,
                start_ns + expected_duration_ns,
                "replica {i} span {span_id}: unexpected duration"
            );
            replica_times.push((start_ns, end_ns));
        }
        assert_eq!(
            replica_times[0], replica_times[1],
            "span {span_id}: replica 0 and replica 1 times differ: {replica_times:?}"
        );
        assert_eq!(
            replica_times[0], replica_times[2],
            "span {span_id}: replica 0 and replica 2 times differ: {replica_times:?}"
        );
        if span_id == "00f067aa0ba902b7" {
            plain_start = replica_times[0].0;
        } else if span_id == "00f067aa0ba902ba" {
            updated_start = replica_times[0].0;
        }
    }
    assert!(
        updated_start > plain_start,
        "follow-up v1 end_ns:0 entry must adopt the later entry time: updated={updated_start} plain={plain_start}"
    );

    for n in &nodes {
        n.stop();
    }
    drop(nodes);
    drop(router);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Three real Multi-Raft servers:
/// 1. Pushing a memory without `memory_id`, `valid_from_ns`, or `recorded_ns` through
///    `POST /api/v1/edge/sync` stamps all three once on the leader so all three replicas store
///    the exact same `memory_id`, `valid_from_ns`, and `recorded_ns`.
/// 2. Superseding that memory via `POST /api/v1/memories` closes the old memory on all three
///    servers; after stopping the leader, recall on every surviving replica returns only
///    `"likes coffee"` active.
/// 3. Repeating the same push twice without an `Idempotency-Key` stores two distinct memories
///    (identical across all three replicas), while repeating it twice with one `Idempotency-Key`
///    stores a single memory (identical across all three replicas).
#[test]
fn test_multiraft_edge_sync_memory_without_id_converges_and_supersedes_across_three_servers() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("edge_mem_without_id_three_servers");

    let propose_edge = |body: &[u8], headers: BTreeMap<String, String>| {
        let receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/edge/sync".into(),
                String::new(),
                body,
                headers,
                None,
                Duration::from_secs(10),
            )
            .expect("propose /api/v1/edge/sync");
        assert_eq!(receipt.http_status, Some(200), "edge sync status: {receipt:?}");
        wait_all_replicas_applied(&nodes, receipt.index, Duration::from_secs(5));
        receipt
    };

    let fetch_user_memories = |db: &TrajectDb, user_id: &str| -> Vec<(String, u64, u64, String)> {
        let sql = format!(
            "SELECT memory_id, valid_from_ns, recorded_ns, content FROM memories              WHERE user_id = '{user_id}' ORDER BY memory_id"
        );
        let rows = db.query(&sql).expect("query memories").rows;
        rows.into_iter()
            .map(|r| {
                (
                    r[0].as_str().expect("memory_id str").to_string(),
                    r[1].as_u64().expect("valid_from_ns u64"),
                    r[2].as_u64().expect("recorded_ns u64"),
                    r[3].as_str().expect("content str").to_string(),
                )
            })
            .collect()
    };

    // Step 1: push a memory without ID or timestamps to the leader.
    let tea_push = br#"{"mode":"push","memories":[{"user_id":"u1","content":"likes tea"}]}"#;
    propose_edge(tea_push, BTreeMap::new());

    let per_replica_step1: Vec<Vec<(String, u64, u64, String)>> = dbs
        .iter()
        .map(|db| fetch_user_memories(db, "u1"))
        .collect();
    for (i, rows) in per_replica_step1.iter().enumerate() {
        assert_eq!(rows.len(), 1, "replica {i} must have exactly 1 memory for u1");
        assert!(
            rows[0].0.starts_with("mem_"),
            "replica {i} expected generated mem_ ID, got {:?}",
            rows[0].0
        );
        assert!(rows[0].1 > 0 && rows[0].2 > 0, "replica {i} timestamps must be > 0");
        assert_eq!(rows[0].3, "likes tea");
    }
    assert_eq!(
        per_replica_step1[0], per_replica_step1[1],
        "replica 0 and replica 1 must agree on memory_id and timestamps"
    );
    assert_eq!(
        per_replica_step1[0], per_replica_step1[2],
        "replica 0 and replica 2 must agree on memory_id and timestamps"
    );
    let leader_idx = nodes
        .iter()
        .position(|n| n.shard_status(0).unwrap().role == RaftRole::Leader)
        .expect("active leader");
    let tea_id = per_replica_step1[leader_idx][0].0.clone();
    let tea_valid_from = per_replica_step1[leader_idx][0].1;

    // Step 1 twice without Idempotency-Key -> two distinct memories, equal on every replica.
    let dup_push = br#"{"mode":"push","memories":[{"user_id":"u_dup","content":"likes tea"}]}"#;
    propose_edge(dup_push, BTreeMap::new());
    propose_edge(dup_push, BTreeMap::new());
    let dup_rows: Vec<Vec<(String, u64, u64, String)>> = dbs
        .iter()
        .map(|db| fetch_user_memories(db, "u_dup"))
        .collect();
    assert_eq!(dup_rows[0].len(), 2, "two unkeyed pushes must produce 2 memories");
    assert_ne!(dup_rows[0][0].0, dup_rows[0][1].0, "unkeyed pushes must have distinct IDs");
    assert_eq!(dup_rows[0], dup_rows[1]);
    assert_eq!(dup_rows[0], dup_rows[2]);

    // Step 1 twice with one Idempotency-Key -> one memory, equal on every replica.
    let idem_push = br#"{"mode":"push","memories":[{"user_id":"u_idem","content":"likes tea"}]}"#;
    let mut idem_hdrs = BTreeMap::new();
    idem_hdrs.insert("idempotency-key".to_string(), "edge-mem-no-id-idem-1".to_string());
    let r1 = propose_edge(idem_push, idem_hdrs.clone());
    assert!(!r1.idempotency_replayed);
    let r2 = propose_edge(idem_push, idem_hdrs);
    assert!(r2.idempotency_replayed, "second keyed push must replay leader receipt");
    let idem_rows: Vec<Vec<(String, u64, u64, String)>> = dbs
        .iter()
        .map(|db| fetch_user_memories(db, "u_idem"))
        .collect();
    assert_eq!(idem_rows[0].len(), 1, "two pushes with one Idempotency-Key must store 1 memory");
    assert_eq!(idem_rows[0], idem_rows[1]);
    assert_eq!(idem_rows[0], idem_rows[2]);

    // Step 3: supersede the tea memory via POST /api/v1/memories using the leader's ID.
    let coffee_body = format!(
        r#"{{"memory_id":"mem_likes_coffee","user_id":"u1","content":"likes coffee","valid_from_ns":{},"recorded_ns":{},"supersedes":"{tea_id}"}}"#,
        tea_valid_from.saturating_add(1_000_000),
        tea_valid_from.saturating_add(1_000_000),
    );
    let coffee_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/memories".into(),
            String::new(),
            coffee_body.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose /api/v1/memories supersede");
    assert_eq!(
        coffee_receipt.http_status,
        Some(201),
        "supersede memory status: {coffee_receipt:?}"
    );
    wait_all_replicas_applied(&nodes, coffee_receipt.index, Duration::from_secs(5));

    // Step 4: stop the leader and verify recall on every surviving replica returns only
    // "likes coffee" active (and never resurrects "likes tea").
    nodes[leader_idx].stop();
    for (i, db) in dbs.iter().enumerate() {
        let active = db
            .recall_memories("likes", Some("u1"), None, 10)
            .expect("recall u1");
        let active_contents: Vec<&str> = active.iter().map(|(_, m)| m.content.as_str()).collect();
        assert_eq!(
            active_contents,
            vec!["likes coffee"],
            "replica {i} (leader_idx={leader_idx}) must leave only 'likes coffee' active, got {active_contents:?}"
        );
    }

    for (i, n) in nodes.iter().enumerate() {
        if i != leader_idx {
            n.stop();
        }
    }
    drop(nodes);
    drop(router);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Three real Multi-Raft servers behind a coordinator: sending an `/api/v1/edge/sync` push with
/// an `Idempotency-Key`, a multi-chunk blob recipe, and a memory referencing `content_blob`
/// without `memory_id`/`valid_from_ns`/`recorded_ns`/`content` twice produces exactly one memory
/// with the resolved blob content and identical `memory_id`, `valid_from_ns`, and `recorded_ns`
/// on every replica.
#[test]
fn test_multiraft_coordinator_edge_sync_keyed_blob_memory_without_id_idempotent() {
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::server::http::spawn_server;

    let dir = make_temp_dir("coord_edge_mem_blob_idem");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("node_{node_id}")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn shard http");
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}/shard_0", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
        servers.push(srv);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let settle_dl = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let lc = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = lc
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == APPLY_LEVEL_MAX && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_dl,
            "shard 0 did not settle at apply level {APPLY_LEVEL_MAX}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let replicas: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .zip(servers.iter())
        .map(|(n, srv)| {
            ShardReplicaEndpoint::new(
                n.node_id(),
                0,
                format!("http://{}", srv.addr),
                n.addr().to_string(),
            )
        })
        .collect();
    let http_addrs: Vec<String> = servers.iter().map(|s| format!("http://{}", s.addr)).collect();
    let mut rep_map = HashMap::new();
    rep_map.insert(0u32, replicas);
    let router = Arc::new(ShardLeaderRouter::with_replicas(rep_map, None, "localhost"));
    let _ = router.discover_leader(0);

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, http_addrs);
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router.clone());
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");

    let part1 = b"edge memory part one; ";
    let part2 = b"edge memory part two";
    let mut full_bytes = Vec::with_capacity(part1.len() + part2.len());
    full_bytes.extend_from_slice(part1);
    full_bytes.extend_from_slice(part2);
    let h1 = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(part1)).to_hex();
    let h2 = trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(part2)).to_hex();
    let blob_hex =
        trajectdb::model::ids::Hash256(trajectdb::crypto::blake3::hash(&full_bytes)).to_hex();
    let push_body = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{h1}","data_b64":"{}"}},{{"hash":"{h2}","data_b64":"{}"}}],"blobs":[{{"hash":"{blob_hex}","chunk_hashes":["{h1}","{h2}"]}}],"memories":[{{"user_id":"u_coord_blob","content_blob":"{blob_hex}"}}]}}"#,
        base64_encode(part1),
        base64_encode(part2),
    );
    let hdrs = [("Idempotency-Key", "coord-edge-blob-mem-no-id-key-1")];

    let (st1, resp1) = coord_http_request(
        &coord.addr,
        "POST",
        "/api/v1/edge/sync",
        &hdrs,
        push_body.as_bytes(),
    );
    assert_eq!(st1, 200, "first coordinator push failed: {resp1}");

    let (st2, resp2) = coord_http_request(
        &coord.addr,
        "POST",
        "/api/v1/edge/sync",
        &hdrs,
        push_body.as_bytes(),
    );
    assert_eq!(st2, 200, "second coordinator push failed: {resp2}");

    let max_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, max_commit, Duration::from_secs(5));

    let mut per_replica: Vec<Vec<(String, u64, u64, String)>> = Vec::new();
    for (i, db) in dbs.iter().enumerate() {
        let rows = db
            .query(
                "SELECT memory_id, valid_from_ns, recorded_ns, content FROM memories                  WHERE user_id = 'u_coord_blob' ORDER BY memory_id",
            )
            .expect("query u_coord_blob memories")
            .rows;
        assert_eq!(
            rows.len(),
            1,
            "replica {i}: retried keyed push with blob + ID-less memory must store exactly 1 memory"
        );
        let mid = rows[0][0].as_str().expect("memory_id").to_string();
        let vf = rows[0][1].as_u64().expect("valid_from_ns");
        let rec = rows[0][2].as_u64().expect("recorded_ns");
        let content = rows[0][3].as_str().expect("content").to_string();
        assert!(mid.starts_with("mem_"), "replica {i}: unexpected memory_id {mid:?}");
        assert!(vf > 0 && rec > 0, "replica {i}: timestamps must be > 0");
        assert_eq!(content, "edge memory part one; edge memory part two");
        per_replica.push(vec![(mid, vf, rec, content)]);
    }
    assert_eq!(per_replica[0], per_replica[1], "replica 0 and 1 must match");
    assert_eq!(per_replica[0], per_replica[2], "replica 0 and 2 must match");

    drop(coord);
    drop(servers);
    for n in &nodes {
        n.stop();
    }
    drop(nodes);
    drop(router);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_coordinator_sql_insert_ch_mcp_and_empty_url_branch_land_on_main() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::server::http::spawn_server;

    let raw_http = |addr: &str,
                    method: &str,
                    path: &str,
                    body: &[u8],
                    extra_headers: &[(&str, &str)]|
     -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect coordinator");
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        let mut has_ct = false;
        for (k, v) in extra_headers {
            if k.eq_ignore_ascii_case("content-type") {
                has_ct = true;
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_ct {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header separator");
        let header_str = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = header_str
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let resp_body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
        (status, resp_body)
    };

    let dir = make_temp_dir("mr_coord_sql_insert_ch_mcp_empty_branch");
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("node_{node_id}")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut http_eps = Vec::new();
    let mut mr_reps = Vec::new();
    for node in &nodes {
        let nid = node.node_id();
        let peers = peer_map_for(&nodes, nid);
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_n{nid}_s0")))).expect("open db"),
        );
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn http");
        let http_url = format!("http://{}", srv.addr);
        http_eps.push(http_url.clone());
        mr_reps.push(ShardReplicaEndpoint::new(
            nid,
            0,
            http_url,
            node.addr().to_string(),
        ));
        let mut scfg = ShardRaftConfig::new(
            0,
            nid,
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{nid}/shard_0")),
            db.clone(),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
        servers.push(srv);
    }

    let _leader = wait_for_shard_leader(&nodes, 0, Duration::from_secs(10));
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, http_eps);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    let router = Arc::new(ShardLeaderRouter::with_replicas(
        HashMap::from([(0u32, mr_reps)]),
        None,
        "localhost",
    ));
    ccfg.multi_raft_router = Some(router.clone());
    let coord = spawn_coordinator_with_config(ring, ccfg).expect("spawn coordinator");
    let caddr = coord.addr.to_string();

    // Create branch `exp` on the cluster.
    let (st, body) = raw_http(
        &caddr,
        "POST",
        "/api/v1/branches",
        br#"{"name":"exp"}"#,
        &[],
    );
    assert!(
        (200..300).contains(&st),
        "create branch exp failed: {st} {body}"
    );

    let now_ns: u64 = 1_760_000_000_000_000_000;
    let hdr_exp = &[("X-TrajectDB-Branch", "exp")];
    let hdr_exp_text = &[
        ("X-TrajectDB-Branch", "exp"),
        ("Content-Type", "text/plain; charset=utf-8"),
    ];

    // 1. POST / with VALUES + X-TrajectDB-Branch: exp -> lands on main on all 3 servers.
    let sql_vals = format!(
        "INSERT INTO spans (trace_id, span_id, name, start_ns, end_ns) VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '0000000000000001', 'ch_vals', {now_ns}, {})",
        now_ns + 1_000
    );
    let (st, body) = raw_http(&caddr, "POST", "/", sql_vals.as_bytes(), hdr_exp_text);
    assert_eq!(st, 200, "POST / VALUES failed: {st} {body}");

    // 2. POST / with FORMAT JSONEachRow + X-TrajectDB-Branch: exp -> lands on main on all 3 servers.
    let ch_ndjson = format!(
        "INSERT INTO spans FORMAT JSONEachRow\n{{\"trace_id\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"span_id\":\"0000000000000002\",\"name\":\"ch_json\",\"start_ns\":{now_ns},\"end_ns\":{}}}\n",
        now_ns + 1_000
    );
    let (st, body) = raw_http(&caddr, "POST", "/", ch_ndjson.as_bytes(), hdr_exp_text);
    assert_eq!(st, 200, "POST / JSONEachRow failed: {st} {body}");

    // 3. POST /mcp trajectdb_query_sql + X-TrajectDB-Branch: exp -> lands on main on all 3 servers.
    let mcp_sql = format!(
        "INSERT INTO spans (trace_id, span_id, name, start_ns, end_ns) VALUES ('cccccccccccccccccccccccccccccccc', '0000000000000003', 'mcp_vals', {now_ns}, {})",
        now_ns + 1_000
    );
    let mcp_body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":"{}"}}}}}}"#,
        mcp_sql
    );
    let (st, body) = raw_http(&caddr, "POST", "/mcp", mcp_body.as_bytes(), hdr_exp);
    assert_eq!(st, 200, "POST /mcp failed: {st} {body}");
    assert!(
        !body.contains("\"isError\":true"),
        "POST /mcp returned tool error: {body}"
    );

    // 4. POST /api/v1/query?branch= (empty) + X-TrajectDB-Branch: exp -> empty query param wins over header and lands on main.
    let q_sql = format!(
        "INSERT INTO spans (trace_id, span_id, name, start_ns, end_ns) VALUES ('dddddddddddddddddddddddddddddddd', '0000000000000004', 'empty_q_branch', {now_ns}, {})",
        now_ns + 1_000
    );
    let q_body = format!(r#"{{"query":"{}"}}"#, q_sql);
    let (st, body) = raw_http(
        &caddr,
        "POST",
        "/api/v1/query?branch=",
        q_body.as_bytes(),
        hdr_exp,
    );
    assert_eq!(st, 200, "POST /api/v1/query?branch= failed: {st} {body}");

    let max_commit = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .max()
        .unwrap();
    wait_all_replicas_applied(&nodes, max_commit, Duration::from_secs(10));

    let expected = vec![
        "ch_json".to_string(),
        "ch_vals".to_string(),
        "empty_q_branch".to_string(),
        "mcp_vals".to_string(),
    ];
    for (idx, db) in dbs.iter().enumerate() {
        let main_rows: Vec<String> = db
            .query("SELECT name FROM spans ORDER BY name")
            .unwrap()
            .rows
            .into_iter()
            .filter_map(|r| r[0].as_str().map(ToString::to_string))
            .collect();
        assert_eq!(
            main_rows, expected,
            "replica {idx}: all 4 rows must land on main"
        );
        assert!(
            !db.branches.has_any_overlays(),
            "replica {idx}: branch exp must have no overlay rows"
        );
    }

    drop(coord);
    drop(servers);
    for n in &nodes {
        n.stop();
    }
    drop(nodes);
    drop(router);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}


struct PreparedStmtCoordCluster {
    dir: PathBuf,
    nodes: Vec<Arc<MultiRaftClusterNode>>,
    dbs: Vec<Arc<TrajectDb>>,
    _servers: Vec<trajectdb::server::http::ServerHandle>,
    router: Arc<ShardLeaderRouter>,
    coord: trajectdb::cluster::coordinator::CoordinatorHandle,
}

impl Drop for PreparedStmtCoordCluster {
    fn drop(&mut self) {
        for n in &self.nodes {
            n.stop();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const PREP_E2E_SUPER_KEY: &str = "key_prep_e2e_super";
const PREP_E2E_SUPER_ROLE: &str = "su_prep_role";

fn spawn_prepared_stmt_coord_cluster(
    tag: &str,
    target_level: u32,
    auto_snapshot_repair_delay_ms: u64,
) -> PreparedStmtCoordCluster {
    use std::collections::HashSet;
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::security::RoleDef;
    use trajectdb::server::http::spawn_server;

    let dir = make_temp_dir(tag);
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("node_{node_id}")),
        );
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn node"));
    }
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(
                dir.join(format!("db_n{}_s0", node.node_id())),
            ))
            .expect("open db"),
        );
        let _ = db.create_role(RoleDef {
            role_name: PREP_E2E_SUPER_ROLE.into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(PREP_E2E_SUPER_KEY.into()),
            created_ns: now_ns,
        });
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 2).expect("spawn shard http");
        let mut scfg = ShardRaftConfig::new(
            0,
            node.node_id(),
            node.addr().to_string(),
            peers,
            dir.join(format!("node_{}/shard_0", node.node_id())),
            db.clone(),
        );
        scfg.heartbeat_ms = 100;
        scfg.election_timeout_ms = 1000;
        scfg.apply_level_max_override = Some(target_level);
        scfg.auto_snapshot_repair_delay_ms = auto_snapshot_repair_delay_ms;
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(db);
        servers.push(srv);
    }

    let _ = wait_for_shard_leader(&nodes, 0, Duration::from_secs(30));
    let settle_dl = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let lc = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = lc
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == target_level && s.last_applied >= lc)
        {
            break;
        }
        assert!(
            Instant::now() < settle_dl,
            "shard did not settle at apply level {target_level}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let tracker = Arc::new(ShardLeaderTracker::new());
    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .zip(servers.iter())
        .map(|(n, srv)| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id: 0,
            http_addr: format!("http://{}", srv.addr),
            raft_addr: n.addr().to_string(),
        })
        .collect();
    tracker.register_shard(0, endpoints);
    let transport = Arc::new(MultiRaftTransport::new(None, "localhost"));
    let router = Arc::new(ShardLeaderRouter::new(tracker, transport));
    let _ = router.discover_leader(0);

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(
        0,
        servers
            .iter()
            .map(|srv| format!("http://{}", srv.addr))
            .collect(),
    );
    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router.clone());
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");

    PreparedStmtCoordCluster {
        dir,
        nodes,
        dbs,
        _servers: servers,
        router,
        coord,
    }
}

fn prep_query_json_body(sql: &str) -> Vec<u8> {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    JsonValue::Object(m).to_canonical_string().into_bytes()
}

fn prep_mcp_query_body(sql: &str) -> Vec<u8> {
    let mut args = BTreeMap::new();
    args.insert("query".into(), JsonValue::String(sql.into()));
    let mut params = BTreeMap::new();
    params.insert("name".into(), JsonValue::String("trajectdb_query_sql".into()));
    params.insert("arguments".into(), JsonValue::Object(args));
    let mut root = BTreeMap::new();
    root.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    root.insert("id".into(), JsonValue::Int(1));
    root.insert("method".into(), JsonValue::String("tools/call".into()));
    root.insert("params".into(), JsonValue::Object(params));
    JsonValue::Object(root).to_canonical_string().into_bytes()
}

fn prep_mig_body(version: &str, stmts: &[&str]) -> Vec<u8> {
    let mut m = BTreeMap::new();
    m.insert("version".into(), JsonValue::String(version.into()));
    m.insert(
        "statements".into(),
        JsonValue::Array(
            stmts
                .iter()
                .map(|s| JsonValue::String((*s).to_string()))
                .collect(),
        ),
    );
    JsonValue::Object(m).to_canonical_string().into_bytes()
}

fn prep_coord_sql(addr: &str, sql: &str) -> (u16, String) {
    coord_http_request(
        addr,
        "POST",
        "/api/v1/query",
        &[("X-API-Key", PREP_E2E_SUPER_KEY)],
        &prep_query_json_body(sql),
    )
}

fn prep_coord_ch(addr: &str, sql: &str) -> (u16, String) {
    coord_http_request(
        addr,
        "POST",
        "/",
        &[
            ("X-API-Key", PREP_E2E_SUPER_KEY),
            ("Content-Type", "text/plain"),
        ],
        sql.as_bytes(),
    )
}

fn prep_coord_mcp(addr: &str, sql: &str) -> (u16, String) {
    coord_http_request(
        addr,
        "POST",
        "/mcp",
        &[("X-API-Key", PREP_E2E_SUPER_KEY)],
        &prep_mcp_query_body(sql),
    )
}

fn prep_coord_mig(addr: &str, version: &str, stmts: &[&str]) -> (u16, String) {
    coord_http_request(
        addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &[("X-API-Key", PREP_E2E_SUPER_KEY)],
        &prep_mig_body(version, stmts),
    )
}

fn prep_sorted_labels(db: &TrajectDb, table: &str) -> Vec<String> {
    let res = db
        .query(&format!("SELECT label FROM {table} ORDER BY label"))
        .expect("query labels");
    res.rows
        .iter()
        .map(|row| match &row[0] {
            JsonValue::String(s) => s.clone(),
            other => other.to_canonical_string(),
        })
        .collect()
}

fn prep_wait_all_caught_up(nodes: &[Arc<MultiRaftClusterNode>], timeout: Duration) -> u64 {
    let leader_commit = nodes
        .iter()
        .filter_map(|n| n.shard_status(0).ok())
        .filter(|s| s.role == RaftRole::Leader)
        .map(|s| s.commit_index)
        .max()
        .expect("active leader commit_index");
    wait_all_replicas_applied(nodes, leader_commit, timeout);
    leader_commit
}

fn prep_read_raft_log_entries(shard_dir: &std::path::Path) -> Vec<(u64, u64, Vec<u8>)> {
    let log_path = shard_dir.join("multi_raft").join("shard_0").join("raft_log.bin");
    let raw = std::fs::read(&log_path)
        .unwrap_or_else(|e| panic!("read raft_log.bin at {}: {e}", log_path.display()));
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 8 <= raw.len() {
        let rec_len = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 8; // skip rec_len + crc32c
        if off + rec_len > raw.len() || rec_len < 20 {
            break;
        }
        let rec = &raw[off..off + rec_len];
        off += rec_len;
        let index = u64::from_le_bytes(rec[0..8].try_into().unwrap());
        let term = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let plen = u32::from_le_bytes(rec[16..20].try_into().unwrap()) as usize;
        if 20 + plen <= rec.len() {
            out.push((index, term, rec[20..20 + plen].to_vec()));
        }
    }
    out
}

#[test]
fn test_level3_prepared_statement_snapshot_divergence_all_routes() {
    let c = spawn_prepared_stmt_coord_cluster("prep_l3_all_routes", 3, 60_000);
    let addr = c.coord.addr.to_string();

    let (st, body) = prep_coord_sql(
        &addr,
        "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "create audit failed: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    let routes = ["query", "ch_root", "mcp", "migration", "explain_analyze", "nested_q"];
    for (round, route) in routes.iter().enumerate() {
        let old_lbl = format!("old_{route}");
        let new_lbl = format!("new_{route}");
        let base_id = (round as i64) * 10 + 1;
        let (st, body) = prep_coord_sql(
            &addr,
            &format!(
                "INSERT INTO audit (id, label) VALUES ({base_id}, '{old_lbl}'), ({}, '{new_lbl}')",
                base_id + 1
            ),
        );
        assert_eq!(st, 200, "{route}: seed rows failed: {body}");
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
        let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

        // Step 1: PREPARE p AS DELETE FROM audit WHERE label = 'old_<route>'
        let prep_old = format!("PREPARE p AS DELETE FROM audit WHERE label = '{old_lbl}'");
        let (st, body) = match *route {
            "ch_root" => prep_coord_ch(&addr, &prep_old),
            "mcp" => prep_coord_mcp(&addr, &prep_old),
            _ => prep_coord_sql(&addr, &prep_old),
        };
        assert_eq!(st, 200, "{route}: step 1 PREPARE old failed: {body}");
        if *route == "nested_q" {
            let (st_q, body_q) = prep_coord_sql(&addr, "PREPARE q AS EXECUTE p");
            assert_eq!(st_q, 200, "nested_q: PREPARE q failed: {body_q}");
        }
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        // Step 2: Cut C off while keeping it running.
        c.nodes[f2_idx].set_partitioned(true);

        // Step 3: Replace p with DELETE ... 'new_<route>'.
        let prep_new = format!("PREPARE p AS DELETE FROM audit WHERE label = '{new_lbl}'");
        let (st, body) = match *route {
            "ch_root" => prep_coord_ch(&addr, &prep_new),
            "mcp" => prep_coord_mcp(&addr, &prep_new),
            _ => prep_coord_sql(&addr, &prep_new),
        };
        assert_eq!(st, 200, "{route}: step 3 PREPARE new failed: {body}");
        let target_applied = c.nodes[leader_idx].shard_status(0).unwrap().commit_index;

        // Steps 4 & 5: Compact leader/B log and reconnect C so C receives a snapshot.
        compact_and_catchup_partitioned_follower(
            &c.nodes,
            f2_idx,
            target_applied,
            Duration::from_secs(15),
            &format!("prep_l3_route_{route}"),
        );

        // Step 6: Execute p through this route.
        let (st, body) = match *route {
            "query" => prep_coord_sql(&addr, "EXECUTE p"),
            "ch_root" => prep_coord_ch(&addr, "EXECUTE p"),
            "mcp" => prep_coord_mcp(&addr, "EXECUTE p"),
            "migration" => prep_coord_mig(&addr, &format!("mig_exec_{round}"), &["EXECUTE p"]),
            "explain_analyze" => prep_coord_sql(&addr, "EXPLAIN ANALYZE EXECUTE p"),
            "nested_q" => prep_coord_sql(&addr, "EXECUTE q"),
            _ => unreachable!(),
        };
        assert_eq!(st, 200, "{route}: step 6 EXECUTE failed: {body}");
        if *route == "mcp" {
            assert!(
                !body.contains("\"isError\":true"),
                "mcp: EXECUTE p returned MCP tool error: {body}"
            );
        }
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        // Verify: `old` stays and `new` is deleted on ALL 3 servers!
        for (i, db) in c.dbs.iter().enumerate() {
            let labels = prep_sorted_labels(db, "audit");
            assert!(
                labels.contains(&old_lbl),
                "{route}: replica {i} wrongly deleted {old_lbl}; labels={labels:?}"
            );
            assert!(
                !labels.contains(&new_lbl),
                "{route}: replica {i} failed to delete {new_lbl}; labels={labels:?}"
            );
        }
    }
}

#[test]
fn test_level3_prepared_statement_deallocate_and_stale_leader_c_refusal() {
    let c = spawn_prepared_stmt_coord_cluster("prep_l3_dealloc_stale_c", 3, 60_000);
    let addr = c.coord.addr.to_string();

    let (st, body) = prep_coord_sql(
        &addr,
        "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "create audit: {body}");
    let (st, body) = prep_coord_sql(
        &addr,
        "INSERT INTO audit (id, label) VALUES (1, 'old'), (2, 'new')",
    );
    assert_eq!(st, 200, "seed audit: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower C");

    // --- Part A: DEALLOCATE p as step 3 ---
    let (st, body) = prep_coord_sql(
        &addr,
        "PREPARE p AS DELETE FROM audit WHERE label = 'old'",
    );
    assert_eq!(st, 200, "PREPARE p: {body}");
    let (st, body) = prep_coord_ch(
        &addr,
        "PREPARE p_ch AS DELETE FROM audit WHERE label = 'old'",
    );
    assert_eq!(st, 200, "PREPARE p_ch: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    c.nodes[f2_idx].set_partitioned(true);
    let (st, body) = prep_coord_sql(&addr, "DEALLOCATE p");
    assert_eq!(st, 200, "DEALLOCATE p: {body}");
    let (st, body) = prep_coord_ch(&addr, "DEALLOCATE p_ch");
    assert_eq!(st, 200, "DEALLOCATE p_ch: {body}");
    let target_applied = c.nodes[leader_idx].shard_status(0).unwrap().commit_index;

    compact_and_catchup_partitioned_follower(
        &c.nodes,
        f2_idx,
        target_applied,
        Duration::from_secs(15),
        "prep_l3_dealloc_c",
    );

    let log_len_before = c.nodes[leader_idx].shard_status(0).unwrap().log_len;

    // /api/v1/query, /, migration -> HTTP 404; ExecuteDdl via router -> DbError::NotFound.
    let (st_q, body_q) = prep_coord_sql(&addr, "EXECUTE p");
    assert_eq!(st_q, 404, "/api/v1/query EXECUTE deallocated p must return 404: {body_q}");
    let (st_ch, body_ch) = prep_coord_ch(&addr, "EXECUTE p_ch");
    assert_eq!(st_ch, 404, "/ EXECUTE deallocated p_ch must return 404: {body_ch}");
    let (st_mig, body_mig) = prep_coord_mig(&addr, "mig_dealloc_p", &["EXECUTE p"]);
    assert_eq!(st_mig, 404, "migration EXECUTE deallocated p must return 404: {body_mig}");
    let ddl_err = c
        .router
        .propose_ddl_quorum(0, "EXECUTE p".into(), None, Duration::from_secs(10))
        .expect_err("ExecuteDdl EXECUTE deallocated p must return NotFound");
    assert!(
        matches!(ddl_err, DbError::NotFound(ref m) if m.contains("prepared statement 'p' not found")),
        "expected DbError::NotFound, got {ddl_err:?}"
    );
    assert_eq!(
        c.nodes[leader_idx].shard_status(0).unwrap().log_len,
        log_len_before,
        "refused EXECUTE after DEALLOCATE must not append to leader log"
    );
    for (i, db) in c.dbs.iter().enumerate() {
        assert_eq!(
            prep_sorted_labels(db, "audit"),
            vec!["new".to_string(), "old".to_string()],
            "replica {i} rows must remain intact after DEALLOCATE refusal"
        );
    }

    // --- Part B: Promote snapshot-repaired C as leader ---
    let (st, body) = prep_coord_sql(
        &addr,
        "PREPARE p2 AS DELETE FROM audit WHERE label = 'old'",
    );
    assert_eq!(st, 200, "PREPARE p2: {body}");
    let r_ddl = c
        .router
        .propose_ddl_quorum(
            0,
            "PREPARE p2_ddl AS DELETE FROM audit WHERE label = 'old'".into(),
            None,
            Duration::from_secs(10),
        )
        .expect("PREPARE p2_ddl");
    wait_all_replicas_applied(&c.nodes, r_ddl.index, Duration::from_secs(10));

    c.nodes[f2_idx].set_partitioned(true);
    let (st, body) = prep_coord_sql(
        &addr,
        "PREPARE p2 AS DELETE FROM audit WHERE label = 'new'",
    );
    assert_eq!(st, 200, "replace p2: {body}");
    let target_applied = c.nodes[leader_idx].shard_status(0).unwrap().commit_index;
    compact_and_catchup_partitioned_follower(
        &c.nodes,
        f2_idx,
        target_applied,
        Duration::from_secs(15),
        "prep_l3_promote_c",
    );

    // Promote C to leader by partitioning the previous leader and triggering election on C.
    c.nodes[leader_idx].set_partitioned(true);
    let promote_dl = Instant::now() + Duration::from_secs(10);
    loop {
        if c.nodes[f2_idx]
            .shard_status(0)
            .is_ok_and(|s| s.role == RaftRole::Leader)
        {
            break;
        }
        if let Some(g) = c.nodes[f2_idx].shard_group(0) {
            let _ = g.trigger_election();
        }
        assert!(
            Instant::now() < promote_dl,
            "snapshot-repaired follower C did not become leader"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = c.router.discover_leader(0);
    // Wait for C's new-term no-op to apply so C is ready for proposals.
    let c_commit = c.nodes[f2_idx].shard_status(0).unwrap().commit_index;
    let ready_dl = Instant::now() + Duration::from_secs(10);
    while c.nodes[f2_idx].shard_status(0).unwrap().last_applied < c_commit {
        assert!(Instant::now() < ready_dl, "leader C did not apply term no-op");
        std::thread::sleep(Duration::from_millis(20));
    }

    let c_log_len_before = c.nodes[f2_idx].shard_status(0).unwrap().log_len;

    let (st_c, body_c) = prep_coord_sql(&addr, "EXECUTE p2");
    assert_eq!(
        st_c, 404,
        "promoted leader C must return 404 for stale pre-snapshot p2: {body_c}"
    );
    let ddl_err_c = c
        .router
        .propose_ddl_quorum(0, "EXECUTE p2_ddl".into(), None, Duration::from_secs(10))
        .expect_err("promoted leader C must return DbError::NotFound for stale p2_ddl");
    assert!(
        matches!(ddl_err_c, DbError::NotFound(ref m) if m.contains("prepared statement 'p2_ddl' not found")),
        "expected DbError::NotFound on promoted leader C, got {ddl_err_c:?}"
    );
    assert_eq!(
        c.nodes[f2_idx].shard_status(0).unwrap().log_len,
        c_log_len_before,
        "promoted leader C log_len must remain unchanged on stale EXECUTE refusal"
    );

    c.nodes[leader_idx].set_partitioned(false);
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));
    for (i, db) in c.dbs.iter().enumerate() {
        assert_eq!(
            prep_sorted_labels(db, "audit"),
            vec!["new".to_string(), "old".to_string()],
            "replica {i} must keep equal untouched rows after stale leader C refusal"
        );
    }
}

#[test]
fn test_level3_prepared_statement_superuser_role_isolation_query_vs_root() {
    let c = spawn_prepared_stmt_coord_cluster("prep_l3_su_role_iso", 3, 60_000);
    let addr = c.coord.addr.to_string();

    let (st, body) = prep_coord_sql(
        &addr,
        "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "create audit: {body}");
    let (st, body) = prep_coord_sql(
        &addr,
        "INSERT INTO audit (id, label) VALUES (1, 'q_old'), (2, 'q_new'), (3, 'ch_old'), (4, 'ch_new')",
    );
    assert_eq!(st, 200, "seed audit: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    // Superuser key with role name `su_prep_role`: `/api/v1/query` stores under `Some("su_prep_role")`
    // while ClickHouse `/` stores under `None`.
    assert_eq!(
        prep_coord_sql(&addr, "PREPARE p AS DELETE FROM audit WHERE label = 'q_old'").0,
        200
    );
    assert_eq!(
        prep_coord_ch(&addr, "PREPARE p AS DELETE FROM audit WHERE label = 'ch_old'").0,
        200
    );
    assert_eq!(
        prep_coord_ch(&addr, "PREPARE only_root AS DELETE FROM audit WHERE label = 'ch_old'").0,
        200
    );
    assert_eq!(
        prep_coord_sql(&addr, "PREPARE only_query AS DELETE FROM audit WHERE label = 'q_old'").0,
        200
    );
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    // Cross-route isolation: each route refuses statements prepared only in the other namespace.
    let log_len_before = c.nodes[leader_idx].shard_status(0).unwrap().log_len;
    assert_eq!(
        prep_coord_sql(&addr, "EXECUTE only_root").0,
        404,
        "/api/v1/query must not fall back to `/` superuser statement"
    );
    assert_eq!(
        prep_coord_ch(&addr, "EXECUTE only_query").0,
        404,
        "`/` must not read `/api/v1/query` role-scoped statement"
    );
    assert_eq!(
        c.nodes[leader_idx].shard_status(0).unwrap().log_len,
        log_len_before,
        "cross-namespace 404 refusals must not append to leader log"
    );

    // Cut C off, update both `p` definitions, snapshot-repair C, then execute each route.
    c.nodes[f2_idx].set_partitioned(true);
    assert_eq!(
        prep_coord_sql(&addr, "PREPARE p AS DELETE FROM audit WHERE label = 'q_new'").0,
        200
    );
    assert_eq!(
        prep_coord_ch(&addr, "PREPARE p AS DELETE FROM audit WHERE label = 'ch_new'").0,
        200
    );
    let target_applied = c.nodes[leader_idx].shard_status(0).unwrap().commit_index;
    compact_and_catchup_partitioned_follower(
        &c.nodes,
        f2_idx,
        target_applied,
        Duration::from_secs(15),
        "prep_l3_su_role_snap",
    );

    // Execute on `/api/v1/query` -> deletes ONLY `q_new` everywhere.
    let (st, body) = prep_coord_sql(&addr, "EXECUTE p");
    assert_eq!(st, 200, "EXECUTE p on /api/v1/query failed: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));
    for (i, db) in c.dbs.iter().enumerate() {
        assert_eq!(
            prep_sorted_labels(db, "audit"),
            vec!["ch_new".to_string(), "ch_old".to_string(), "q_old".to_string()],
            "replica {i}: /api/v1/query EXECUTE p must delete only q_new"
        );
    }

    // Execute on `/` -> deletes ONLY `ch_new` everywhere.
    let (st, body) = prep_coord_ch(&addr, "EXECUTE p");
    assert_eq!(st, 200, "EXECUTE p on / failed: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));
    for (i, db) in c.dbs.iter().enumerate() {
        assert_eq!(
            prep_sorted_labels(db, "audit"),
            vec!["ch_old".to_string(), "q_old".to_string()],
            "replica {i}: / EXECUTE p must delete only ch_new"
        );
    }
}

#[test]
fn test_level3_prepared_statement_migration_reprepare_applied_twice() {
    let c = spawn_prepared_stmt_coord_cluster("prep_l3_mig_twice", 3, 60_000);
    let addr = c.coord.addr.to_string();

    let (st, body) = prep_coord_sql(
        &addr,
        "CREATE TABLE mig_order (id Int64, step1 String, step2 String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "create mig_order: {body}");
    let (st, body) = prep_coord_sql(
        &addr,
        "INSERT INTO mig_order (id, step1, step2) VALUES (1, '', '')",
    );
    assert_eq!(st, 200, "seed mig_order: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
    let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

    // Prepare initial `p` (sets step1 = 'old' only while step2 = ''), cut C off and update `p`
    // so C has stale pre-snapshot text before the migration runs.
    assert_eq!(
        prep_coord_sql(
            &addr,
            "PREPARE p AS UPDATE mig_order SET step1 = 'wrong_stale' WHERE id = 1",
        )
        .0,
        200
    );
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    c.nodes[f2_idx].set_partitioned(true);
    let old_sql = "UPDATE mig_order SET step1 = 'old' WHERE id = 1 AND step2 = ''";
    let new_sql = "UPDATE mig_order SET step2 = 'new' WHERE id = 1 AND step1 = 'old'";
    assert_eq!(
        prep_coord_sql(&addr, &format!("PREPARE p AS {old_sql}")).0,
        200
    );
    let target_applied = c.nodes[leader_idx].shard_status(0).unwrap().commit_index;
    compact_and_catchup_partitioned_follower(
        &c.nodes,
        f2_idx,
        target_applied,
        Duration::from_secs(15),
        "prep_l3_mig_twice_snap",
    );

    // Apply #1: migration `EXECUTE p; PREPARE p AS <new>; EXECUTE p`.
    let prep_new_stmt = format!("PREPARE p AS {new_sql}");
    let (st, body) = prep_coord_mig(
        &addr,
        "mig_reprepare_v1",
        &["EXECUTE p", &prep_new_stmt, "EXECUTE p"],
    );
    assert_eq!(st, 200, "migration apply #1 failed: {body}");
    let mig_idx = prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    let read_steps = |db: &TrajectDb| -> (String, String) {
        let res = db
            .query("SELECT step1, step2 FROM mig_order WHERE id = 1")
            .expect("query mig_order");
        let row = &res.rows[0];
        let s1 = match &row[0] {
            JsonValue::String(s) => s.clone(),
            other => other.to_canonical_string(),
        };
        let s2 = match &row[1] {
            JsonValue::String(s) => s.clone(),
            other => other.to_canonical_string(),
        };
        (s1, s2)
    };

    for (i, db) in c.dbs.iter().enumerate() {
        assert_eq!(
            read_steps(db),
            ("old".to_string(), "new".to_string()),
            "apply #1 replica {i}: older text must run first, then new text"
        );
        // Verify `p` now holds `new_sql` by resetting step2 and executing `p` locally.
        db.query("UPDATE mig_order SET step2 = '' WHERE id = 1").unwrap();
        db.query_as_role("EXECUTE p", Some(PREP_E2E_SUPER_ROLE)).unwrap();
        assert_eq!(
            read_steps(db),
            ("old".to_string(), "new".to_string()),
            "apply #1 replica {i}: p must hold new text after migration"
        );
    }

    // Grab the exact committed Raft log entry bytes of `mig_reprepare_v1` from leader's log.
    let leader_node_id = c.nodes[leader_idx].node_id();
    let leader_shard_dir = c.dir.join(format!("node_{leader_node_id}/shard_0"));
    let entries = prep_read_raft_log_entries(&leader_shard_dir);
    let (_, _, mig_cmd_bytes) = entries
        .into_iter()
        .find(|(idx, _, _)| *idx == mig_idx)
        .expect("committed migration entry in leader raft_log.bin");

    // Verify stamped envelope holds ONLY the pre-migration `old_sql` (never `pending_prepared`).
    let mig_env = trajectdb::codec::json::parse(std::str::from_utf8(&mig_cmd_bytes).unwrap()).unwrap();
    assert_eq!(
        mig_env
            .get("prepared_statements")
            .and_then(|ps| ps.get("p"))
            .and_then(|v| v.get("sql"))
            .and_then(JsonValue::as_str),
        Some(old_sql),
        "stamped migration entry must carry pre-migration text, not pending PREPARE text"
    );

    // Apply #2: apply the exact same committed migration entry a second time on a live node
    // whose in-memory `p` ALREADY holds `new_sql` (simulating a second execution after clearing
    // the migration record and resetting the table, before applying the entry again).
    let replay_dir = make_temp_dir("prep_l3_mig_apply_twice_replay");
    let replay_db = Arc::new(TrajectDb::open(DbConfig::new(replay_dir.join("db"))).unwrap());
    replay_db
        .create_role(trajectdb::security::RoleDef {
            role_name: PREP_E2E_SUPER_ROLE.into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: std::collections::HashSet::from(["*".into()]),
            api_key: Some(PREP_E2E_SUPER_KEY.into()),
            created_ns: 1,
        })
        .unwrap();
    replay_db
        .query("CREATE TABLE mig_order (id Int64, step1 String, step2 String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    replay_db
        .query("INSERT INTO mig_order (id, step1, step2) VALUES (1, '', '')")
        .unwrap();
    let mut r_peers = HashMap::new();
    r_peers.insert(1u64, "127.0.0.1:1".to_string());
    let mut r_cfg = trajectdb::cluster::multi_raft::ShardRaftConfig::new(
        0,
        2,
        "127.0.0.1:0",
        r_peers,
        replay_dir.join("raft"),
        replay_db.clone(),
    );
    r_cfg.apply_level_max_override = Some(3);
    let replay_group = trajectdb::cluster::multi_raft::ShardRaftGroup::open(r_cfg).unwrap();
    let adopt_bytes = br#"{"op":"adopt_apply_level","level":3,"apply_level":3}"#.to_vec();
    let resp = replay_group
        .handle_append_entries(&trajectdb::cluster::raft::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 0,
            prev_log_term: 0,
            entries: vec![
                trajectdb::cluster::raft::RaftLogEntry {
                    index: 1,
                    term: 1,
                    command: adopt_bytes,
                },
                trajectdb::cluster::raft::RaftLogEntry {
                    index: 2,
                    term: 1,
                    command: mig_cmd_bytes.clone(),
                },
            ],
            leader_commit: 2,
        })
        .unwrap();
    assert!(resp.success);
    replay_group.apply_committed().unwrap();
    assert_eq!(read_steps(&replay_db), ("old".to_string(), "new".to_string()));
    // Confirm `p` now holds `new_sql` in memory on `replay_db`.
    replay_db.query("UPDATE mig_order SET step2 = '' WHERE id = 1").unwrap();
    replay_db.query_as_role("EXECUTE p", Some(PREP_E2E_SUPER_ROLE)).unwrap();
    assert_eq!(read_steps(&replay_db), ("old".to_string(), "new".to_string()));

    // Now `p` is `new_sql` in memory! Clear `mig_order`, remove migration record, and apply the
    // exact same stamped migration entry a second time at index 3: older text must run first,
    // then new text.
    replay_db
        .query("UPDATE mig_order SET step1 = '', step2 = '' WHERE id = 1")
        .unwrap();
    assert!(
        replay_db
            .migrations()
            .remove_applied("mig_reprepare_v1")
            .unwrap()
    );
    let resp2 = replay_group
        .handle_append_entries(&trajectdb::cluster::raft::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 2,
            prev_log_term: 1,
            entries: vec![trajectdb::cluster::raft::RaftLogEntry {
                index: 3,
                term: 1,
                command: mig_cmd_bytes.clone(),
            }],
            leader_commit: 3,
        })
        .unwrap();
    assert!(resp2.success);
    replay_group.apply_committed().unwrap();
    assert_eq!(
        read_steps(&replay_db),
        ("old".to_string(), "new".to_string()),
        "apply #2 (with p already holding new_sql in memory): older text must run first, then new"
    );
    replay_db.query("UPDATE mig_order SET step2 = '' WHERE id = 1").unwrap();
    replay_db.query_as_role("EXECUTE p", Some(PREP_E2E_SUPER_ROLE)).unwrap();
    assert_eq!(read_steps(&replay_db), ("old".to_string(), "new".to_string()));

    // Apply #3 while `mig_reprepare_v1` IS already recorded: must no-op without clobbering `p` back to `old_sql`.
    let resp3 = replay_group
        .handle_append_entries(&trajectdb::cluster::raft::AppendEntriesReq {
            term: 1,
            leader_id: 1,
            prev_log_index: 3,
            prev_log_term: 1,
            entries: vec![trajectdb::cluster::raft::RaftLogEntry {
                index: 4,
                term: 1,
                command: mig_cmd_bytes,
            }],
            leader_commit: 4,
        })
        .unwrap();
    assert!(resp3.success);
    replay_group.apply_committed().unwrap();
    replay_db.query("UPDATE mig_order SET step2 = '' WHERE id = 1").unwrap();
    replay_db.query_as_role("EXECUTE p", Some(PREP_E2E_SUPER_ROLE)).unwrap();
    assert_eq!(
        read_steps(&replay_db),
        ("old".to_string(), "new".to_string()),
        "already-applied migration replay must keep p at new_sql"
    );

    drop(replay_group);
    drop(replay_db);
    let _ = std::fs::remove_dir_all(&replay_dir);
}

#[test]
fn test_level3_prepared_statement_restarted_follower_long_repair_delay() {
    use std::collections::HashSet;
    use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
    use trajectdb::cluster::multi_raft::ShardRaftConfig;
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::security::RoleDef;

    // Very long auto_snapshot_repair_delay_ms (5 minutes): restarted follower must apply
    // `EXECUTE p` directly from the stamped log entry with no halt and no snapshot copy.
    let dir = make_temp_dir("prep_l3_restart_f");
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            dir.join(format!("node_{node_id}")),
        );
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        nodes.push(Some(MultiRaftClusterNode::spawn(cfg).expect("spawn node")));
    }
    let addrs: Vec<String> = nodes
        .iter()
        .map(|n| n.as_ref().unwrap().addr().to_string())
        .collect();
    let peer_map = |self_id: u64| -> HashMap<u64, String> {
        addrs
            .iter()
            .enumerate()
            .filter_map(|(i, a)| {
                let pid = (i + 1) as u64;
                (pid != self_id).then_some((pid, a.clone()))
            })
            .collect()
    };

    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for (idx, n_opt) in nodes.iter().enumerate() {
        let node = n_opt.as_ref().unwrap();
        let node_id = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_n{node_id}_s0")))).expect("open db"),
        );
        let _ = db.create_role(RoleDef {
            role_name: PREP_E2E_SUPER_ROLE.into(),
            is_superuser: true,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(PREP_E2E_SUPER_KEY.into()),
            created_ns: 1,
        });
        let mut scfg = ShardRaftConfig::new(
            0,
            node_id,
            addrs[idx].clone(),
            peer_map(node_id),
            dir.join(format!("node_{node_id}/shard_0")),
            db.clone(),
        );
        scfg.heartbeat_ms = 100;
        scfg.election_timeout_ms = 1000;
        scfg.apply_level_max_override = Some(3);
        scfg.auto_snapshot_repair_delay_ms = 300_000;
        node.add_shard_with_config(scfg).expect("add shard 0");
        dbs.push(Some(db));
    }

    let live_nodes: Vec<Arc<MultiRaftClusterNode>> =
        nodes.iter().map(|n| n.as_ref().unwrap().clone()).collect();
    let (leader_idx, _) = wait_for_shard_leader(&live_nodes, 0, Duration::from_secs(6));
    let settle_dl = Instant::now() + Duration::from_secs(10);
    loop {
        let statuses: Vec<ShardGroupStatus> = live_nodes
            .iter()
            .map(|n| n.shard_status(0).expect("status"))
            .collect();
        let lc = statuses
            .iter()
            .find(|s| s.role == RaftRole::Leader)
            .map(|s| s.commit_index);
        if let Some(lc) = lc
            && lc > 0
            && statuses
                .iter()
                .all(|s| s.apply_level == 3 && s.last_applied >= lc)
        {
            break;
        }
        assert!(Instant::now() < settle_dl, "shard did not settle at level 3");
        std::thread::sleep(Duration::from_millis(25));
    }
    drop(live_nodes);

    let tracker = Arc::new(ShardLeaderTracker::new());
    let endpoints: Vec<ShardReplicaEndpoint> = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| ShardReplicaEndpoint {
            node_id: (i + 1) as u64,
            shard_id: 0,
            http_addr: "http://127.0.0.1:1".into(),
            raft_addr: a.clone(),
        })
        .collect();
    tracker.register_shard(0, endpoints);
    let transport = Arc::new(MultiRaftTransport::new(None, "localhost"));
    let router = Arc::new(ShardLeaderRouter::new(tracker, transport));
    let _ = router.discover_leader(0);
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec!["http://127.0.0.1:1".into()]);
    let coord = spawn_coordinator_with_config(
        ring,
        CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router.clone()),
    )
    .expect("spawn coordinator");
    let addr = coord.addr.to_string();

    assert_eq!(
        prep_coord_sql(
            &addr,
            "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
        )
        .0,
        200
    );
    assert_eq!(
        prep_coord_sql(
            &addr,
            "INSERT INTO audit (id, label) VALUES (1, 'old'), (2, 'new')",
        )
        .0,
        200
    );
    assert_eq!(
        prep_coord_sql(
            &addr,
            "PREPARE p AS DELETE FROM audit WHERE label = 'new'",
        )
        .0,
        200
    );
    {
        let ln: Vec<Arc<MultiRaftClusterNode>> =
            nodes.iter().map(|n| n.as_ref().unwrap().clone()).collect();
        prep_wait_all_caught_up(&ln, Duration::from_secs(10));
    }

    let f_idx = (0..3).find(|&i| i != leader_idx).expect("follower");
    let f_node_id = (f_idx + 1) as u64;
    let f_addr = addrs[f_idx].clone();
    let snap_idx_before = nodes[f_idx]
        .as_ref()
        .unwrap()
        .shard_status(0)
        .unwrap()
        .snapshot_index;

    // Stop and completely drop follower node + db handle so disk locks & TCP socket are freed.
    if let Some(old_node) = nodes[f_idx].take() {
        old_node.stop();
        drop(old_node);
    }
    drop(dbs[f_idx].take());

    let reopened_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.join(format!("db_n{f_node_id}_s0"))))
            .expect("reopen follower db"),
    );
    let _ = reopened_db.create_role(RoleDef {
        role_name: PREP_E2E_SUPER_ROLE.into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(PREP_E2E_SUPER_KEY.into()),
        created_ns: 1,
    });
    assert!(
        matches!(
            reopened_db.query_as_role("EXECUTE p", Some(PREP_E2E_SUPER_ROLE)),
            Err(DbError::NotFound(_))
        ),
        "restarted follower must start with empty in-memory prepared_stmts map"
    );

    let bind_dl = Instant::now() + Duration::from_secs(5);
    let restarted_node = loop {
        let mut cfg = MultiRaftNodeConfig::new(
            f_node_id,
            &f_addr,
            dir.join(format!("node_{f_node_id}")),
        );
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        match MultiRaftClusterNode::spawn(cfg) {
            Ok(n) => break n,
            Err(_) if Instant::now() < bind_dl => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => panic!("rebind restarted follower {f_node_id} on {f_addr}: {e}"),
        }
    };
    let mut scfg = ShardRaftConfig::new(
        0,
        f_node_id,
        f_addr,
        peer_map(f_node_id),
        dir.join(format!("node_{f_node_id}/shard_0")),
        reopened_db.clone(),
    );
    scfg.heartbeat_ms = 100;
    scfg.election_timeout_ms = 1000;
    scfg.apply_level_max_override = Some(3);
    scfg.auto_snapshot_repair_delay_ms = 300_000;
    restarted_node
        .add_shard_with_config(scfg)
        .expect("re-add shard 0 on restarted follower");
    nodes[f_idx] = Some(restarted_node);
    dbs[f_idx] = Some(reopened_db);

    // Leader runs EXECUTE p; restarted follower must apply cleanly with no halt and no snapshot.
    let (st, body) = prep_coord_sql(&addr, "EXECUTE p");
    assert_eq!(st, 200, "EXECUTE p with restarted follower failed: {body}");
    {
        let ln: Vec<Arc<MultiRaftClusterNode>> =
            nodes.iter().map(|n| n.as_ref().unwrap().clone()).collect();
        prep_wait_all_caught_up(&ln, Duration::from_secs(10));
    }

    let f_status = nodes[f_idx].as_ref().unwrap().shard_status(0).unwrap();
    assert!(
        !dbs[f_idx].as_ref().unwrap().is_multi_raft_apply_halted(),
        "restarted follower must not halt on EXECUTE p"
    );
    assert!(
        f_status.last_apply_error.is_none(),
        "restarted follower must record no apply error: {:?}",
        f_status.last_apply_error
    );
    assert_eq!(
        f_status.snapshot_index, snap_idx_before,
        "restarted follower must apply EXECUTE p directly without snapshot repair"
    );
    for (i, db_opt) in dbs.iter().enumerate() {
        assert_eq!(
            prep_sorted_labels(db_opt.as_ref().unwrap(), "audit"),
            vec!["old".to_string()],
            "replica {i}: 'new' must be deleted and 'old' preserved"
        );
    }

    drop(coord);
    for n in nodes.iter_mut() {
        if let Some(node) = n.take() {
            node.stop();
        }
    }
    drop(nodes);
    drop(router);
    drop(dbs);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_level3_prepared_statement_explain_nosuch_4mib_and_levels_1_2_no_key() {
    // --- Part A: Level 3: EXPLAIN EXECUTE nosuch (200) and 4 MiB prepared text ---
    {
        let c = spawn_prepared_stmt_coord_cluster("prep_l3_explain_4mib", 3, 60_000);
        let addr = c.coord.addr.to_string();

        let (st, body) = prep_coord_sql(
            &addr,
            "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
        );
        assert_eq!(st, 200, "create audit: {body}");
        let (st, body) = prep_coord_sql(
            &addr,
            "INSERT INTO audit (id, label) VALUES (1, 'old'), (2, 'big_new')",
        );
        assert_eq!(st, 200, "seed audit: {body}");
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        // EXPLAIN EXECUTE nosuch and EXPLAIN ESTIMATE EXECUTE nosuch -> 200 (both coordinator
        // and direct replicated ApplyLocalHttpWrite / ExecuteDdl paths).
        let (st_e1, body_e1) = prep_coord_sql(&addr, "EXPLAIN EXECUTE nosuch");
        assert_eq!(st_e1, 200, "EXPLAIN EXECUTE nosuch via /api/v1/query must return 200: {body_e1}");
        let (st_e2, body_e2) = prep_coord_sql(&addr, "EXPLAIN ESTIMATE EXECUTE nosuch");
        assert_eq!(
            st_e2, 200,
            "EXPLAIN ESTIMATE EXECUTE nosuch via /api/v1/query must return 200: {body_e2}"
        );
        let (st_e3, body_e3) = prep_coord_ch(&addr, "EXPLAIN EXECUTE nosuch");
        assert_eq!(st_e3, 200, "EXPLAIN EXECUTE nosuch via / must return 200: {body_e3}");
        let mut hdrs = BTreeMap::new();
        hdrs.insert("X-API-Key".into(), PREP_E2E_SUPER_KEY.into());
        let direct_rec = c
            .router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                &prep_query_json_body("EXPLAIN EXECUTE nosuch"),
                hdrs,
                None,
                Duration::from_secs(10),
            )
            .expect("replicated EXPLAIN EXECUTE nosuch must not be refused");
        assert_eq!(direct_rec.http_status, Some(200));
        wait_all_replicas_applied(&c.nodes, direct_rec.index, Duration::from_secs(10));

        // 4 MiB prepared statement text runs cleanly across all 3 servers after snapshot repair.
        let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
        let f2_idx = (0..3).find(|&i| i != leader_idx).expect("follower");

        assert_eq!(
            prep_coord_sql(&addr, "PREPARE p_4m AS DELETE FROM audit WHERE label = 'old'").0,
            200
        );
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        c.nodes[f2_idx].set_partitioned(true);
        let pad_4mib = "x".repeat(4 * 1024 * 1024);
        let big_prep = format!(
            "PREPARE p_4m AS DELETE FROM audit WHERE label = 'big_new' /* {pad_4mib} */"
        );
        let (st_p, body_p) = prep_coord_sql(&addr, &big_prep);
        assert_eq!(st_p, 200, "4 MiB PREPARE failed: {body_p}");
        let target_applied = c.nodes[leader_idx].shard_status(0).unwrap().commit_index;

        compact_and_catchup_partitioned_follower(
            &c.nodes,
            f2_idx,
            target_applied,
            Duration::from_secs(20),
            "prep_l3_4mib_snap",
        );

        let (st_exec, body_exec) = prep_coord_sql(&addr, "EXECUTE p_4m");
        assert_eq!(st_exec, 200, "4 MiB EXECUTE failed: {body_exec}");
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(20));

        for (i, db) in c.dbs.iter().enumerate() {
            assert_eq!(
                prep_sorted_labels(db, "audit"),
                vec!["old".to_string()],
                "replica {i}: 4 MiB EXECUTE must delete 'big_new' and keep 'old'"
            );
        }
    }

    // --- Part B: Levels 1 and 2 write NO `prepared_statements` key to the Raft log entry ---
    for legacy_level in [1u32, 2u32] {
        let c = spawn_prepared_stmt_coord_cluster(
            &format!("prep_legacy_l{legacy_level}_no_key"),
            legacy_level,
            60_000,
        );
        let addr = c.coord.addr.to_string();

        assert_eq!(
            prep_coord_sql(
                &addr,
                "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
            )
            .0,
            200
        );
        assert_eq!(
            prep_coord_sql(&addr, "INSERT INTO audit (id, label) VALUES (1, 'old'), (2, 'new')").0,
            200
        );
        assert_eq!(
            prep_coord_sql(&addr, "PREPARE p AS DELETE FROM audit WHERE label = 'new'").0,
            200
        );
        prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        let (st, body) = prep_coord_sql(&addr, "EXECUTE p");
        assert_eq!(st, 200, "level {legacy_level}: EXECUTE p failed: {body}");
        let exec_idx = prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

        let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
        let leader_node_id = c.nodes[leader_idx].node_id();
        let shard_dir = c.dir.join(format!("node_{leader_node_id}/shard_0"));
        let entries = prep_read_raft_log_entries(&shard_dir);
        let (_, _, cmd_bytes) = entries
            .into_iter()
            .find(|(idx, _, _)| *idx == exec_idx)
            .expect("committed EXECUTE entry at legacy level");
        let env = trajectdb::codec::json::parse(std::str::from_utf8(&cmd_bytes).unwrap()).unwrap();
        assert!(
            env.get("prepared_statements").is_none(),
            "level {legacy_level} must not write 'prepared_statements' key into log entry: {env:?}"
        );
        for (i, db) in c.dbs.iter().enumerate() {
            assert_eq!(
                prep_sorted_labels(db, "audit"),
                vec!["old".to_string()],
                "level {legacy_level} replica {i}: EXECUTE p must still apply cleanly"
            );
        }
    }
}

#[test]
fn test_level3_prepared_statement_empty_name_three_servers() {
    let c = spawn_prepared_stmt_coord_cluster("prep_l3_empty_name", 3, 60_000);
    let addr = c.coord.addr.to_string();

    let (st, body) = prep_coord_sql(
        &addr,
        "CREATE TABLE audit (id Int64, label String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "create audit: {body}");
    let (st, body) = prep_coord_sql(
        &addr,
        "INSERT INTO audit (id, label) VALUES (1, 'keep'), (2, 'drop_me')",
    );
    assert_eq!(st, 200, "seed audit: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    // Empty prepared statement name `''`: PREPARE '' AS SELECT 1 and EXECUTE '' both answer 200.
    let (st, body) = prep_coord_sql(&addr, "PREPARE '' AS SELECT 1");
    assert_eq!(st, 200, "PREPARE '' AS SELECT 1 must answer 200: {body}");
    let (st, body) = prep_coord_sql(&addr, "EXECUTE ''");
    assert_eq!(st, 200, "EXECUTE '' (SELECT 1) must answer 200: {body}");
    prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    // Re-prepare `''` as a mutating statement and execute it across all 3 servers at level 3.
    let (st, body) = prep_coord_sql(
        &addr,
        "PREPARE '' AS DELETE FROM audit WHERE label = 'drop_me'",
    );
    assert_eq!(st, 200, "PREPARE '' AS DELETE must answer 200: {body}");
    let (st, body) = prep_coord_sql(&addr, "EXECUTE ''");
    assert_eq!(st, 200, "EXECUTE '' (DELETE) must answer 200: {body}");
    let exec_idx = prep_wait_all_caught_up(&c.nodes, Duration::from_secs(10));

    // Confirm the committed level-3 Raft log entry stamped the empty key `""` and decoded cleanly.
    let (leader_idx, _) = wait_for_shard_leader(&c.nodes, 0, Duration::from_secs(6));
    let leader_node_id = c.nodes[leader_idx].node_id();
    let shard_dir = c.dir.join(format!("node_{leader_node_id}/shard_0"));
    let entries = prep_read_raft_log_entries(&shard_dir);
    let (_, _, cmd_bytes) = entries
        .into_iter()
        .find(|(idx, _, _)| *idx == exec_idx)
        .expect("committed EXECUTE '' entry in leader log");
    let env = trajectdb::codec::json::parse(std::str::from_utf8(&cmd_bytes).unwrap()).unwrap();
    let stamped_empty = env
        .get("prepared_statements")
        .and_then(|ps| ps.get(""))
        .and_then(|entry| entry.get("sql"))
        .and_then(JsonValue::as_str);
    assert_eq!(
        stamped_empty,
        Some("DELETE FROM audit WHERE label = 'drop_me'"),
        "level-3 EXECUTE '' must stamp empty key in prepared_statements: {env:?}"
    );

    // Nobody stops and all three replicas hold equal rows.
    for i in 0..3 {
        assert!(
            !c.dbs[i].is_multi_raft_apply_halted(),
            "replica {i}: must not halt on empty prepared statement name"
        );
        let status = c.nodes[i].shard_status(0).unwrap();
        assert!(
            status.last_apply_error.is_none(),
            "replica {i}: must record no apply error: {:?}",
            status.last_apply_error
        );
        assert_eq!(
            prep_sorted_labels(&c.dbs[i], "audit"),
            vec!["keep".to_string()],
            "replica {i}: EXECUTE '' must leave identical rows across all 3 servers"
        );
    }
}

/// `REFRESH` of a view that apply would not find is refused before the log at every apply level;
/// names that apply accepts still work.
#[test]
fn refresh_of_a_missing_view_is_refused_before_the_log() {
    for level in 1..=APPLY_LEVEL_MAX {
        let dir = make_temp_dir(&format!("refresh_missing_l{level}"));
        let (nodes, dbs, router) =
            spawn_three_node_shard_from_dirs_with_apply_level_max(&dir, None, true, Some(level));
        let (leader, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(10));
        let ddl = |sql: &str| {
            router.propose_cmd_with_failover(
                0,
                &MultiRaftCmd::execute_ddl(0, sql.to_string(), None),
                None,
                Duration::from_secs(10),
            )
        };
        let http = |sql: &str| {
            let body = format!(
                r#"{{"query":{}}}"#,
                JsonValue::String(sql.to_string()).to_canonical_string()
            );
            router.propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                body.as_bytes(),
                BTreeMap::from([
                    ("x-api-key".into(), "key_admin_super".into()),
                    ("content-type".into(), "application/json".into()),
                ]),
                None,
                Duration::from_secs(10),
            )
        };
        for sql in [
            "CREATE MATERIALIZED VIEW m AS SELECT 1 AS x",
            "CREATE TABLE src (id Int64, v Int64) ENGINE = MergeTree ORDER BY id",
            "CREATE MATERIALIZED VIEW mv_inc ENGINE = SummingMergeTree ORDER BY id AS SELECT id, sum(v) AS v FROM src GROUP BY id",
        ] {
            ddl(sql).unwrap_or_else(|e| panic!("level {level}: {sql}: {e:?}"));
        }
        for sql in ["REFRESH MATERIALIZED VIEW M", "REFRESH MATERIALIZED VIEW default.m"] {
            ddl(sql).unwrap_or_else(|e| panic!("level {level}: {sql}: {e:?}"));
        }
        let log_end = || nodes[leader].shard_status(0).unwrap().commit_index;
        for sql in [
            "REFRESH MATERIALIZED VIEW no_such_view",
            "REFRESH MATERIALIZED VIEW default.no_such_view",
            "REFRESH MATERIALIZED VIEW other_db.v",
            "REFRESH MATERIALIZED VIEW mv_inc",
            "EXPLAIN ANALYZE REFRESH MATERIALIZED VIEW no_such_view",
        ] {
            let before = log_end();
            for (via, result) in [("ddl", ddl(sql)), ("http", http(sql))] {
                assert!(
                    matches!(result, Err(DbError::NotFound(_))),
                    "level {level} {via}: {sql}: {result:?}"
                );
            }
            assert_eq!(log_end(), before, "level {level}: {sql} reached the log");
        }
        propose_span_and_verify_all_three(
            &nodes,
            &dbs,
            &router,
            "00000000000000000000000000000932",
            "0000000000000932",
            "after_refused_refresh",
        );
        for (i, node) in nodes.iter().enumerate() {
            assert!(!dbs[i].is_multi_raft_apply_halted(), "level {level}: node {i} halted");
            assert_eq!(node.shard_status(0).unwrap().snapshot_index, 0, "level {level}: node {i}");
        }
        for node in &nodes {
            node.stop();
        }
        drop((nodes, dbs, router));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
