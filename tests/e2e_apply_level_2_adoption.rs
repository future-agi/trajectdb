//! End-to-end Multi-Raft tests for voter-gated apply level 2 adoption, mixed-version
//! downgrade safety, `preserve_downgrade`, and restart persistence.

use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{
    encode_apply_level_state, APPLY_LEVEL_MAX, APPLY_LEVEL_MIN, APPLY_LEVEL_STATE_FILE,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardRaftConfig,
    ShardRaftGroup,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_apply_level_2_{}_{}",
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

fn peers_excluding(addrs: &[(u64, String)], self_id: u64) -> HashMap<u64, String> {
    addrs
        .iter()
        .filter(|&&(id, _)| id != self_id)
        .map(|(id, addr)| (*id, addr.clone()))
        .collect()
}

fn spawn_replica(
    dir: &std::path::Path,
    node_id: u64,
    addr: &str,
    all_addrs: &[(u64, String)],
    apply_level_max_override: Option<u32>,
    preserve_downgrade: bool,
) -> (Arc<MultiRaftClusterNode>, Arc<TrajectDb>) {
    let node_dir = dir.join(format!("node_{node_id}"));
    let db_dir = dir.join(format!("db_n{node_id}_s0"));
    let mut ncfg = MultiRaftNodeConfig::new(node_id, addr, &node_dir);
    ncfg.heartbeat_ms = 35;
    ncfg.election_timeout_ms = 260;
    let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn MultiRaftClusterNode");
    let db = Arc::new(TrajectDb::open(DbConfig::new(&db_dir)).expect("open TrajectDb"));
    let mut scfg = ShardRaftConfig::new(
        0,
        node_id,
        node.addr().to_string(),
        peers_excluding(all_addrs, node_id),
        node_dir,
        Arc::clone(&db),
    );
    scfg.heartbeat_ms = 35;
    scfg.election_timeout_ms = 260;
    scfg.apply_level_max_override = apply_level_max_override;
    scfg.preserve_downgrade = preserve_downgrade;
    node.add_shard_with_config(scfg).expect("attach shard 0");
    (node, db)
}

fn wait_for_leader(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n_opt) in nodes.iter().enumerate() {
            let Some(n) = n_opt else {
                continue;
            };
            if let Ok(st) = n.shard_status(0)
                && st.role == RaftRole::Leader
                && best
                    .as_ref()
                    .is_none_or(|(_, b)| st.current_term > b.current_term)
            {
                best = Some((i, st));
            }
        }
        if let Some(found) = best {
            return found;
        }
        assert!(Instant::now() < deadline, "timed out waiting for shard 0 leader");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn commit_ddl(nodes: &[Option<Arc<MultiRaftClusterNode>>], sql: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        if let Ok(Ok((idx, term, n))) =
            group.propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            && group
                .wait_for_commit(idx, term, n, Duration::from_secs(5))
                .is_ok()
        {
            return idx;
        }
        assert!(Instant::now() < deadline, "failed to commit DDL: {sql}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// Propose `sql` and wait for it to commit on the leader, returning `(log_index, apply_outcome)`
/// even when the replicated statement records a deterministic apply error.
fn commit_ddl_expect_outcome(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    sql: &str,
) -> (u64, trajectdb::error::Result<()>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        match group.propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None) {
            Ok(Ok((idx, term, n))) => {
                let res = group
                    .wait_for_commit(idx, term, n, Duration::from_secs(5))
                    .map(|_| ());
                return (idx, res);
            }
            Ok(Err(_)) | Err(_) => {
                assert!(Instant::now() < deadline, "failed to propose DDL: {sql}");
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    }
}

fn wait_all_applied(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    target_idx: u64,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let ready = nodes.iter().flatten().all(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.last_applied >= target_idx)
        });
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all live replicas to apply index {target_idx}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_all_apply_level(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    expected_level: u32,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        let ready = nodes.iter().flatten().all(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.apply_level == expected_level)
        });
        if ready {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all live replicas to reach apply_level={expected_level}; statuses={:?}",
            nodes
                .iter()
                .flatten()
                .map(|n| n.shard_status(0).map(|s| (s.node_id, s.role, s.apply_level, s.apply_level_max)))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn query_shifted(db: &TrajectDb, table: &str, id: i64) -> String {
    let res = db
        .query(&format!("SELECT shifted FROM {table} WHERE id = {id}"))
        .expect("query shifted");
    assert_eq!(res.rows.len(), 1, "expected 1 row for id={id}, got {:?}", res.rows);
    match &res.rows[0][0] {
        JsonValue::String(s) => s.clone(),
        other => panic!("expected String for shifted, got {other:?}"),
    }
}

/// An all-upgraded 3-node cluster automatically adopts apply level 2, executes level-2
/// replicated SQL semantics (exact fractional interval multipliers), and persists level 2
/// across a full restart.
#[test]
fn e2e_all_voters_upgraded_cluster_adopts_apply_level_2_and_persists_across_restart() {
    assert_eq!(APPLY_LEVEL_MAX, 3);
    let dir = make_temp_dir("all_upgraded");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, None, false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    wait_all_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));
    for n in nodes.iter().flatten() {
        let st = n.shard_status(0).expect("status");
        assert_eq!(st.apply_level, APPLY_LEVEL_MAX);
        assert_eq!(st.apply_level_min, APPLY_LEVEL_MIN);
        assert_eq!(st.apply_level_max, APPLY_LEVEL_MAX);
    }

    commit_ddl(
        &nodes,
        "CREATE TABLE lvl2_t (id Int64, shifted String) ENGINE = MergeTree ORDER BY id",
    );
    let ins_idx = commit_ddl(
        &nodes,
        "INSERT INTO lvl2_t VALUES (1, formatDateTime(toDateTime('2026-01-31 12:00:00') + 1.5 * INTERVAL 1 HOUR, '%F %T'))",
    );
    wait_all_applied(&nodes, ins_idx, Duration::from_secs(10));

    // At apply level 2, `1.5 * INTERVAL 1 HOUR` scales exactly to 90 minutes (13:30:00).
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_shifted(db, "lvl2_t", 1),
            "2026-01-31 13:30:00",
            "node {i} must apply level-2 exact fractional interval semantics"
        );
    }

    // Stop all 3 nodes and verify `apply_level.state` persisted `active_level=2`.
    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    for &(id, _) in &addrs {
        let state_path = dir
            .join(format!("node_{id}"))
            .join("multi_raft")
            .join("shard_0")
            .join(APPLY_LEVEL_STATE_FILE);
        assert_eq!(
            fs::read_to_string(&state_path).expect("read apply_level.state"),
            encode_apply_level_state(APPLY_LEVEL_MAX),
            "node {id} must persist active_level=2"
        );
    }

    // Restart all 3 nodes and verify adopted apply level 2 survives restart.
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, None, false);
        assert_eq!(
            node.shard_status(0).expect("reopened status").apply_level,
            APPLY_LEVEL_MAX,
            "node {id} must restore apply_level=2 on restart"
        );
        nodes.push(Some(node));
        dbs.push(Some(db));
    }
    let _ = wait_for_leader(&nodes, Duration::from_secs(6));
    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

/// A mixed-version cluster (one voter advertising level 1) or a cluster with a down/unreported
/// voter stays at apply level 1 and keeps level-1 replicated semantics; once the 3rd voter is
/// upgraded to level 2, the cluster automatically adopts level 2.
#[test]
fn e2e_mixed_version_and_down_voter_stay_at_level_1_until_all_voters_support_level_2() {
    let dir = make_temp_dir("mixed_and_down");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    // Nodes 1 & 2 support level 2; node 3 is simulated at level 1.
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let override_max = (id == 3).then_some(APPLY_LEVEL_MIN);
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, override_max, false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    let _ = wait_for_leader(&nodes, Duration::from_secs(6));
    commit_ddl(
        &nodes,
        "CREATE TABLE mv_t (id Int64, shifted String) ENGINE = MergeTree ORDER BY id",
    );
    let idx1 = commit_ddl(
        &nodes,
        "INSERT INTO mv_t VALUES (1, formatDateTime(toDateTime('2026-01-31 12:00:00') + 1.5 * INTERVAL 1 HOUR, '%F %T'))",
    );
    wait_all_applied(&nodes, idx1, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(350));

    // Every replica must stay at apply level 1 and agree on level-1 interval semantics (13:00:00).
    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert_eq!(st.apply_level, APPLY_LEVEL_MIN, "mixed cluster node {i} must stay at level 1");
    }
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_shifted(db, "mv_t", 1),
            "2026-01-31 13:00:00",
            "mixed cluster node {i} must apply level-1 semantics"
        );
    }

    // Stop node 3: down/unreported voter must STILL block adoption while quorum writes succeed.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let idx_down = commit_ddl(
        &nodes,
        "INSERT INTO mv_t VALUES (2, formatDateTime(toDateTime('2026-01-31 12:00:00') + 1.5 * INTERVAL 1 HOUR, '%F %T'))",
    );
    wait_all_applied(&nodes, idx_down, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(350));
    for (i, n) in nodes.iter().flatten().enumerate() {
        assert_eq!(
            n.shard_status(0).expect("status").apply_level,
            APPLY_LEVEL_MIN,
            "down-voter cluster node {i} must stay at level 1"
        );
    }

    // Upgrade node 3 to level 2 and rejoin: cluster automatically adopts level 2.
    let (n3_up, db3_up) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None, false);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);

    wait_all_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));
    let idx_after = commit_ddl(
        &nodes,
        "INSERT INTO mv_t VALUES (3, formatDateTime(toDateTime('2026-01-31 12:00:00') + 1.5 * INTERVAL 1 HOUR, '%F %T'))",
    );
    wait_all_applied(&nodes, idx_after, Duration::from_secs(10));

    // Historical level-1 rows keep 13:00:00; post-adoption level-2 row gets 13:30:00 on all 3 nodes.
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(query_shifted(db, "mv_t", 1), "2026-01-31 13:00:00", "node {i} row 1");
        assert_eq!(query_shifted(db, "mv_t", 2), "2026-01-31 13:00:00", "node {i} row 2");
        assert_eq!(query_shifted(db, "mv_t", 3), "2026-01-31 13:30:00", "node {i} row 3");
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

/// `preserve_downgrade` holds an all-level-2 cluster at apply level 1 until cleared, then the
/// cluster automatically adopts apply level 2.
#[test]
fn e2e_preserve_downgrade_holds_cluster_at_level_1_until_released() {
    let dir = make_temp_dir("preserve_downgrade");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, None, true);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    let _ = wait_for_leader(&nodes, Duration::from_secs(6));
    let idx1 = commit_ddl(
        &nodes,
        "CREATE TABLE pd_t (id Int64) ENGINE = MergeTree ORDER BY id",
    );
    wait_all_applied(&nodes, idx1, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(350));
    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert_eq!(st.apply_level, APPLY_LEVEL_MIN, "preserve_downgrade must hold node {i} at level 1");
        assert_eq!(st.apply_level_max, APPLY_LEVEL_MAX);
    }

    // Stop all nodes and restart with preserve_downgrade released.
    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, None, false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    wait_all_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));
    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

/// After a cluster adopts apply level 2, a level-1 binary refuses to open an adopted shard
/// directory, and a fresh level-1 replica encountering level-2 entries halts apply cleanly
/// (`/readyz` 503) instead of silently diverging, then catches up once upgraded.
#[test]
fn e2e_level_1_replica_halts_cleanly_on_level_2_entries_and_recovers_on_upgrade() {
    let dir = make_temp_dir("level1_halt_and_recover");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, None, false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    wait_all_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));
    commit_ddl(
        &nodes,
        "CREATE TABLE halt_t (id Int64) ENGINE = MergeTree ORDER BY id",
    );

    // Stop node 3 and verify an in-place downgrade to level 1 refuses to open its shard directory.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    let db3_existing = dbs[2].take().expect("db3");
    let mut downgraded_cfg = ShardRaftConfig::new(
        0,
        3,
        addrs[2].1.clone(),
        peers_excluding(&addrs, 3),
        dir.join("node_3"),
        db3_existing,
    );
    downgraded_cfg.apply_level_max_override = Some(APPLY_LEVEL_MIN);
    let open_err = ShardRaftGroup::open(downgraded_cfg)
        .err()
        .expect("a level-1 binary must refuse to open a level-2 shard directory");
    assert!(open_err.to_string().contains("apply level"), "{open_err}");

    // Wipe node 3 and rejoin it as a simulated level-1 replica: it must halt cleanly when it
    // encounters the level-2 adoption / entries instead of silently diverging.
    let _ = fs::remove_dir_all(dir.join("node_3"));
    let _ = fs::remove_dir_all(dir.join("db_n3_s0"));
    let (n3_l1, db3_l1) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, Some(APPLY_LEVEL_MIN), false);
    nodes[2] = Some(n3_l1);
    dbs[2] = Some(db3_l1);

    let ins_idx = commit_ddl(&nodes, "INSERT INTO halt_t VALUES (42)");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st = nodes[2].as_ref().unwrap().shard_status(0).expect("node 3 status");
        let halted = dbs[2].as_ref().unwrap().is_multi_raft_apply_halted();
        if halted && st.last_apply_error.as_deref().is_some_and(|e| e.contains("apply level")) {
            assert_eq!(st.apply_level, APPLY_LEVEL_MIN);
            assert!(
                st.last_applied < ins_idx,
                "halted level-1 replica must not apply past the level-2 entry"
            );
            assert!(
                dbs[2]
                    .as_ref()
                    .unwrap()
                    .query("SELECT count() FROM halt_t")
                    .is_err(),
                "level-2 table/rows must not be silently applied on the level-1 replica"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "simulated level-1 replica did not halt cleanly on level-2 entries: halted={halted}, status={st:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    // Upgrade node 3 back to level 2: it resumes, clears the halt, adopts level 2, and catches up.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_l2, db3_l2) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None, false);
    nodes[2] = Some(n3_l2);
    dbs[2] = Some(db3_l2);

    wait_all_applied(&nodes, ins_idx, Duration::from_secs(10));
    wait_all_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));
    assert!(
        !dbs[2].as_ref().unwrap().is_multi_raft_apply_halted(),
        "upgraded replica must clear apply halt"
    );
    let rows = dbs[2]
        .as_ref()
        .unwrap()
        .query("SELECT id FROM halt_t")
        .expect("upgraded replica must hold halt_t")
        .rows;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0].as_i64(), Some(42));

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

/// Rolling upgrade from `v1.13.2` (`apply_level_max_override = Some(2)`) to the current build
/// (`APPLY_LEVEL_MAX = 3`):
/// - A 3-node cluster running `v1.13.2` adopts level 2.
/// - Upgrading 2 of 3 nodes to level 3 keeps the shard at apply level 2 while the 3rd voter still
///   advertises level 2, and all 3 replicas agree identically on:
///   1) incremental MV `attributes['k']` encoding & custom-table map lookups (`LEVEL_MV_ATTR_PREFIX_AND_MAP_CHECK`),
///   2) `*Merge` combinator checks on stored MV and inline `__ch_state__` states (`LEVEL_MERGE_COMBINATOR_CHECK`),
///   3) pre-projection `LIMIT`/`OFFSET` slicing in replicated SQL DML (`LEVEL_PRE_PROJECTION_LIMIT`).
/// - Upgrading the 3rd voter automatically adopts level 3 across all 3 replicas, activating all
///   three level-3 behaviors identically on every replica.
#[test]
fn e2e_mixed_version_level2_to_level3_rolling_upgrade_zero_divergence() {
    assert_eq!(APPLY_LEVEL_MAX, 3);
    let dir = make_temp_dir("mixed_l2_to_l3");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    // Phase 1: Start all 3 nodes as simulated v1.13.2 replicas (`apply_level_max_override = Some(2)`)
    // and let the cluster adopt apply level 2.
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, Some(2), false);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }
    wait_all_apply_level(&nodes, 2, Duration::from_secs(10));

    // Seed tables and a baseline MV with sumState while all nodes are at level 2.
    commit_ddl(
        &nodes,
        "CREATE TABLE l23_ev (id Int64, s String) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(
        &nodes,
        "INSERT INTO l23_ev VALUES (1, '2026-01-01 00:00:00'), (2, 'not_a_ts')",
    );
    commit_ddl(
        &nodes,
        "CREATE TABLE l23_dst (id Int64, hit Int64) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(&nodes, "INSERT INTO l23_dst VALUES (1, 0)");
    commit_ddl(
        &nodes,
        "CREATE TABLE l23_sm (grp String, v Float64) ENGINE = MergeTree ORDER BY grp",
    );
    commit_ddl(&nodes, "INSERT INTO l23_sm VALUES ('g', 10.0), ('g', 30.0)");
    commit_ddl(
        &nodes,
        "CREATE TABLE l23_merge_out (id Int64, val Float64) ENGINE = MergeTree ORDER BY id",
    );
    commit_ddl(
        &nodes,
        "INSERT INTO l23_merge_out VALUES (1, -1.0), (2, -1.0), (3, -1.0), (4, -1.0)",
    );
    commit_ddl(
        &nodes,
        "CREATE MATERIALIZED VIEW l23_sum_mv ENGINE = AggregatingMergeTree() ORDER BY grp AS \
         SELECT grp, sumState(v) AS s FROM l23_sm GROUP BY grp",
    );
    let seed_idx = commit_ddl(
        &nodes,
        "INSERT INTO l23_sm VALUES ('g', 20.0)",
    );
    wait_all_applied(&nodes, seed_idx, Duration::from_secs(10));

    // Phase 2: Rolling-upgrade nodes 1 & 2 to level 3 while node 3 remains at level 2.
    for idx in 0..2 {
        if let Some(n) = nodes[idx].take() {
            n.stop();
        }
        dbs[idx] = None;
        let (id, ref addr) = addrs[idx];
        let (n_up, db_up) = spawn_replica(&dir, id, addr, &addrs, None, false);
        nodes[idx] = Some(n_up);
        dbs[idx] = Some(db_up);
    }
    let _ = wait_for_leader(&nodes, Duration::from_secs(8));
    std::thread::sleep(Duration::from_millis(350));

    // Cluster MUST remain at apply level 2 while node 3 still advertises apply_level_max = 2.
    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert_eq!(st.apply_level, 2, "mixed 2/3 cluster node {i} must stay at level 2");
    }

    // 2a. MV attributes['cost'] at level 2: leader + follower MUST build identical level-2 defs
    //     (bare `cost` / `status`, NOT `attr:cost` / `attr:status`).
    let mv_l2_idx = commit_ddl(
        &nodes,
        "CREATE MATERIALIZED VIEW l23_attr_mv_l2 ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, sumState(attributes['cost']) AS s FROM spans WHERE attributes['status'] = 'ok' GROUP BY model",
    );
    wait_all_applied(&nodes, mv_l2_idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let def = db
            .mv_catalog()
            .get_mv("l23_attr_mv_l2")
            .unwrap()
            .expect("l23_attr_mv_l2 must exist on every replica");
        assert_eq!(
            def.aggregates[0].expr, "cost",
            "node {i}: level-2 MV must keep v1.13.2 bare attribute expression"
        );
        assert!(
            matches!(
                def.where_filter.as_ref(),
                Some(trajectdb::storage::materialized_views::MvFilter::Equals { field, .. })
                if field == "status"
            ),
            "node {i}: level-2 MV WHERE must keep v1.13.2 bare field name, got {:?}",
            def.where_filter
        );
    }

    // 2b. Mismatched `*Merge` (both MV `avgMerge(sumState)` and inline `sumMerge(avgState)`) at
    //     level 2 MUST skip level-3 validation and update identical rows on all 3 replicas.
    let mv_mismatch_idx = commit_ddl(
        &nodes,
        "UPDATE l23_merge_out SET val = (SELECT avgMerge(s) FROM l23_sum_mv GROUP BY grp LIMIT 1) WHERE id = 1",
    );
    let inline_mismatch_idx = commit_ddl(
        &nodes,
        "UPDATE l23_merge_out SET val = (SELECT sumMerge(st) FROM (SELECT grp, avgState(v) AS st FROM l23_sm GROUP BY grp) GROUP BY grp LIMIT 1) WHERE id = 2",
    );
    wait_all_applied(&nodes, inline_mismatch_idx.max(mv_mismatch_idx), Duration::from_secs(10));
    let expected_l2_merge = dbs[0]
        .as_ref()
        .unwrap()
        .query("SELECT id, val FROM l23_merge_out ORDER BY id")
        .unwrap()
        .rows;
    assert_eq!(expected_l2_merge.len(), 4);
    assert!(
        expected_l2_merge[0][1].as_f64() != Some(-1.0)
            && expected_l2_merge[1][1].as_f64() != Some(-1.0),
        "both level-2 *Merge DMLs must update rows identically, got {expected_l2_merge:?}"
    );
    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db
            .query("SELECT id, val FROM l23_merge_out ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(rows, expected_l2_merge, "node {i} diverged on level-2 *Merge DML");
    }

    // 2c. Pre-projection `LIMIT 1` over unpushable WHERE with failing row 2 at level 2 MUST still
    //     project row 2 (matching v1.13.2) and fail identically, leaving `l23_dst.hit == 0` on all 3!
    let (lim_l2_idx, lim_l2_res) = commit_ddl_expect_outcome(
        &nodes,
        "UPDATE l23_dst SET hit = 1 WHERE (SELECT CAST(s AS DateTime) FROM l23_ev WHERE id + 0 < 10 ORDER BY id LIMIT 1) IS NOT NULL",
    );
    assert!(
        lim_l2_res.is_err(),
        "level-2 replicated LIMIT 1 must fail on row 2's invalid DateTime cast"
    );
    wait_all_applied(&nodes, lim_l2_idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db.query("SELECT hit FROM l23_dst ORDER BY id").unwrap().rows;
        assert_eq!(
            rows,
            vec![vec![JsonValue::Int(0)]],
            "node {i}: level-2 replicated LIMIT 1 must keep v1.13.2 post-projection semantics"
        );
    }

    // Phase 3: Upgrade node 3 to level 3 -> cluster automatically adopts apply level 3!
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None, false);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);
    wait_all_apply_level(&nodes, 3, Duration::from_secs(10));

    // 3a. At level 3, MV `attributes['cost']` and `attributes['http-code']` encode explicit `attr:`.
    let mv_l3_idx = commit_ddl(
        &nodes,
        "CREATE MATERIALIZED VIEW l23_attr_mv_l3 ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, sumState(attributes['cost']) AS s FROM spans WHERE attributes['http-code'] = '502' GROUP BY model",
    );
    wait_all_applied(&nodes, mv_l3_idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let def = db
            .mv_catalog()
            .get_mv("l23_attr_mv_l3")
            .unwrap()
            .expect("l23_attr_mv_l3 must exist on every replica");
        assert_eq!(
            def.aggregates[0].expr, "attr:cost",
            "node {i}: level-3 MV must encode attr:cost"
        );
        assert!(
            matches!(
                def.where_filter.as_ref(),
                Some(trajectdb::storage::materialized_views::MvFilter::Equals { field, .. })
                if field == "attr:http-code"
            ),
            "node {i}: level-3 MV WHERE must encode attr:http-code, got {:?}",
            def.where_filter
        );
    }

    // 3b. At level 3, mismatched `*Merge` (MV + inline) MUST be rejected identically (rows 3 & 4 unchanged).
    let (mv_l3_bad, mv_l3_res) = commit_ddl_expect_outcome(
        &nodes,
        "UPDATE l23_merge_out SET val = (SELECT avgMerge(s) FROM l23_sum_mv GROUP BY grp LIMIT 1) WHERE id = 3",
    );
    assert!(
        mv_l3_res.is_err(),
        "level-3 replicated MV avgMerge(sumState) must return InvalidArgument"
    );
    let (inline_l3_bad, inline_l3_res) = commit_ddl_expect_outcome(
        &nodes,
        "UPDATE l23_merge_out SET val = (SELECT sumMerge(st) FROM (SELECT grp, avgState(v) AS st FROM l23_sm GROUP BY grp) GROUP BY grp LIMIT 1) WHERE id = 4",
    );
    assert!(
        inline_l3_res.is_err(),
        "level-3 replicated inline sumMerge(avgState) must return InvalidArgument"
    );
    wait_all_applied(&nodes, inline_l3_bad.max(mv_l3_bad), Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db
            .query("SELECT id, val FROM l23_merge_out ORDER BY id")
            .unwrap()
            .rows;
        assert_eq!(
            rows, expected_l2_merge,
            "node {i}: level-3 replicated *Merge mismatches must leave rows 3 & 4 untouched"
        );
    }

    // 3c. At level 3, pre-projection `LIMIT 1` skips failing row 2 and updates `hit = 1` on all 3 nodes!
    let lim_l3_idx = commit_ddl(
        &nodes,
        "UPDATE l23_dst SET hit = 1 WHERE (SELECT CAST(s AS DateTime) FROM l23_ev WHERE id + 0 < 10 ORDER BY id LIMIT 1) IS NOT NULL",
    );
    wait_all_applied(&nodes, lim_l3_idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db.query("SELECT hit FROM l23_dst ORDER BY id").unwrap().rows;
        assert_eq!(
            rows,
            vec![vec![JsonValue::Int(1)]],
            "node {i}: level-3 replicated LIMIT 1 must pre-slice before projection"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}
