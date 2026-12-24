//! End-to-end Multi-Raft tests verifying apply level 3 voter-gated adoption and rolling-upgrade
//! parity across mixed level-2 and level-3 replicas for:
//! - custom-row Map column access in incremental materialized views,
//! - wide-integer Top-K ordering in DML subqueries,
//! - derived-table JSON path merge refusal in DML subqueries,
//! - SELECT projection alias filter pushdown in DML subqueries,
//! - LIKE and regex operator rendering in stored definitions.

use std::collections::HashMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::SpanId;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_apply_level_3_{}_{}",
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
    scfg.preserve_downgrade = false;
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
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn commit_sql(nodes: &[Option<Arc<MultiRaftClusterNode>>], sql: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        let last_err = match group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(_) => return idx,
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(e)) => format!("propose inner: {e:?}"),
            Err(e) => format!("propose outer: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit SQL: {sql} (last_err={last_err})"
        );
        std::thread::sleep(Duration::from_millis(30));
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
            "timed out waiting for replicas to apply index {target_idx}"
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
            "timed out waiting for apply_level={expected_level}; statuses={:?}",
            nodes
                .iter()
                .flatten()
                .map(|n| n
                    .shard_status(0)
                    .map(|s| (s.node_id, s.role, s.apply_level, s.apply_level_max)))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn query_col(db: &TrajectDb, table: &str, col: &str) -> Vec<i64> {
    let res = db
        .query(&format!("SELECT {col} FROM {table} ORDER BY {col}"))
        .expect("query col");
    res.rows
        .iter()
        .map(|r| r[0].as_i64().expect("int col"))
        .collect()
}

fn query_ids(db: &TrajectDb, table: &str) -> Vec<i64> {
    query_col(db, table, "id")
}

#[test]
fn e2e_apply_level_3_rolling_upgrade_parity_and_adoption() {
    const { assert!(APPLY_LEVEL_MAX >= 3) };
    let dir = make_temp_dir("rolling_upgrade");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    // Mixed cluster: replicas 1 & 2 support level 3; replica 3 is capped at level 2 (v1.13.2).
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let override_max = (id == 3).then_some(2);
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, override_max);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }

    // All voters support level 2, so the shard adopts level 2 and stays at level 2 while voter 3
    // remains capped at level 2.
    wait_all_apply_level(&nodes, 2, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(350));
    for (i, n) in nodes.iter().flatten().enumerate() {
        let st = n.shard_status(0).expect("status");
        assert_eq!(
            st.apply_level, 2,
            "mixed level-2/level-3 cluster node {i} must hold at apply_level=2"
        );
    }

    // --- 1. Map access in incremental MV at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE mv_map_l2 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "CREATE MATERIALIZED VIEW mv_map_l2_v ENGINE = AggregatingMergeTree() ORDER BY r AS \
         SELECT metadata['region'] AS r, countState() AS c FROM mv_map_l2 GROUP BY r",
    );
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO mv_map_l2 VALUES (1, '{"region":"eu"}'), (2, '{"region":"us"}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let mv_def = db
            .mv_catalog()
            .get_mv("mv_map_l2_v")
            .expect("get mv_map_l2_v")
            .expect("mv_map_l2_v exists");
        assert!(
            mv_def.map_col_defaults.is_empty(),
            "node {i}: CREATE MATERIALIZED VIEW at apply level 2 must leave map_col_defaults empty for v1.13.2 parity, got {:?}",
            mv_def.map_col_defaults
        );
        let qr = db
            .query("SELECT r, countMerge(c) AS cnt FROM mv_map_l2_v GROUP BY r ORDER BY r")
            .expect("query mv_map_l2_v");
        assert_eq!(
            qr.rows,
            vec![vec![JsonValue::String(String::new()), JsonValue::Int(2)]],
            "node {i}: at apply level 2, custom-table metadata['region'] MV must preserve v1.13.2 single empty group"
        );
    }

    // --- 2. Wide-integer Top-K DELETE at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE wide_l2 (id Int64, u UInt64) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO wide_l2 VALUES (1, 9500000000000000000), (2, 10000000000000000000)",
    );
    let idx = commit_sql(
        &nodes,
        "DELETE FROM wide_l2 WHERE id IN (SELECT id FROM wide_l2 ORDER BY u DESC LIMIT 1)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        // v1.13.2 compared UInt64 Top-K keys as text ("9500..." > "10000..."), deleting id=1.
        assert_eq!(
            query_ids(db, "wide_l2"),
            vec![2],
            "node {i}: at apply level 2, wide UInt64 Top-K DELETE must preserve v1.13.2 ordering"
        );
    }

    // --- 3. Derived-table JSON path DELETE at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE drv_l2 (id Int64, payload String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        r#"INSERT INTO drv_l2 VALUES (1, '{"user":{"name":"ann"}}'), (2, '{"user":{"name":"bob"}}')"#,
    );
    commit_sql(
        &nodes,
        "CREATE TABLE drv_l2_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO drv_l2_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM drv_l2_dst WHERE k IN \
         (SELECT id FROM (SELECT id, payload->'user' AS u FROM drv_l2) s WHERE u->'name' = 'ann')",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        // v1.13.2 merged the derived table and evaluated u->'name' against base rows (NULL), deleting 0 rows.
        assert_eq!(
            query_col(db, "drv_l2_dst", "k"),
            vec![1, 2],
            "node {i}: at apply level 2, derived-table JSON path DELETE must preserve v1.13.2 merge"
        );
    }

    // --- 4. SELECT alias filter DELETE at level 2 ---
    commit_sql(
        &nodes,
        "CREATE TABLE alias_l2 (id Int64, tag String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO alias_l2 VALUES (1, 'alpha'), (2, 'beta')",
    );
    commit_sql(
        &nodes,
        "CREATE TABLE alias_l2_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO alias_l2_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM alias_l2_dst WHERE k IN \
         (SELECT id FROM (SELECT id, concat(tag, '_x') AS tag_lbl FROM alias_l2 WHERE tag_lbl LIKE 'a%') s)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        // v1.13.2 pushed tag_lbl down as an extra column predicate, matching 0 rows.
        assert_eq!(
            query_col(db, "alias_l2_dst", "k"),
            vec![1, 2],
            "node {i}: at apply level 2, SELECT alias filter DELETE must preserve v1.13.2 pushdown"
        );
    }

    // --- 5. LIKE/regex text in stored definitions at level 2 ---
    let idx = commit_sql(
        &nodes,
        "CREATE TABLE like_def_l2 (id Int64, tag String, flag Int64 MATERIALIZED (tag LIKE 'a%')) ENGINE = MergeTree ORDER BY id",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let schema = db
            .custom_tables()
            .describe_table("like_def_l2")
            .expect("like_def_l2 schema");
        let flag_col = schema
            .columns
            .iter()
            .find(|c| c.name == "flag")
            .expect("flag col");
        let def_sql = flag_col.materialized_expr.as_deref().unwrap_or("");
        assert!(
            def_sql.contains('=') && !def_sql.contains("LIKE"),
            "node {i}: at apply level 2, expr_to_sql must preserve v1.13.2 '=' rendering for LIKE, got '{def_sql}'"
        );
    }

    // --- Upgrade replica 3 to level 3: cluster must adopt level 3 ---
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);

    wait_all_apply_level(&nodes, 3, Duration::from_secs(10));

    // Positive controls at level 3: all 5 changes now activate identically across all 3 replicas.
    commit_sql(
        &nodes,
        "CREATE TABLE mv_map_l3 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "CREATE MATERIALIZED VIEW mv_map_l3_v ENGINE = AggregatingMergeTree() ORDER BY r AS \
         SELECT metadata['region'] AS r, countState() AS c FROM mv_map_l3 GROUP BY r",
    );
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO mv_map_l3 VALUES (1, '{"region":"eu"}'), (2, '{"region":"us"}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let mv_def = db
            .mv_catalog()
            .get_mv("mv_map_l3_v")
            .expect("get mv_map_l3_v")
            .expect("mv_map_l3_v exists");
        assert_eq!(
            mv_def.map_col_defaults.get("metadata"),
            Some(&JsonValue::String(String::new())),
            "node {i}: CREATE MATERIALIZED VIEW at apply level 3 must record map_col_defaults"
        );
        let qr = db
            .query("SELECT r, countMerge(c) AS cnt FROM mv_map_l3_v GROUP BY r ORDER BY r")
            .expect("query mv_map_l3_v");
        assert_eq!(
            qr.rows,
            vec![
                vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
                vec![JsonValue::String("us".into()), JsonValue::Int(1)],
            ],
            "node {i}: at apply level 3, custom-table metadata['region'] MV must group by actual map values"
        );
    }

    commit_sql(
        &nodes,
        "CREATE TABLE wide_l3 (id Int64, u UInt64) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO wide_l3 VALUES (1, 9500000000000000000), (2, 10000000000000000000)",
    );
    let idx = commit_sql(
        &nodes,
        "DELETE FROM wide_l3 WHERE id IN (SELECT id FROM wide_l3 ORDER BY u DESC LIMIT 1)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "wide_l3"),
            vec![1],
            "node {i}: at apply level 3, wide UInt64 Top-K DELETE must delete numeric max (id=2)"
        );
    }

    commit_sql(
        &nodes,
        "CREATE TABLE drv_l3 (id Int64, payload String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        r#"INSERT INTO drv_l3 VALUES (1, '{"user":{"name":"ann"}}'), (2, '{"user":{"name":"bob"}}')"#,
    );
    commit_sql(
        &nodes,
        "CREATE TABLE drv_l3_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO drv_l3_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM drv_l3_dst WHERE k IN \
         (SELECT id FROM (SELECT id, payload->'user' AS u FROM drv_l3) s WHERE u->'name' = 'ann')",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_col(db, "drv_l3_dst", "k"),
            vec![2],
            "node {i}: at apply level 3, derived-table JSON path DELETE must delete matching row"
        );
    }

    commit_sql(
        &nodes,
        "CREATE TABLE alias_l3 (id Int64, tag String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO alias_l3 VALUES (1, 'alpha'), (2, 'beta')",
    );
    commit_sql(
        &nodes,
        "CREATE TABLE alias_l3_dst (k Int64) ENGINE = MergeTree ORDER BY k",
    );
    commit_sql(&nodes, "INSERT INTO alias_l3_dst VALUES (1), (2)");
    let idx = commit_sql(
        &nodes,
        "DELETE FROM alias_l3_dst WHERE k IN \
         (SELECT id FROM (SELECT id, concat(tag, '_x') AS tag_lbl FROM alias_l3 WHERE tag_lbl LIKE 'a%') s)",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_col(db, "alias_l3_dst", "k"),
            vec![2],
            "node {i}: at apply level 3, SELECT alias filter DELETE must delete matching row"
        );
    }

    let idx = commit_sql(
        &nodes,
        "CREATE TABLE like_def_l3 (id Int64, tag String, flag Int64 MATERIALIZED (tag LIKE 'a%')) ENGINE = MergeTree ORDER BY id",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let schema = db
            .custom_tables()
            .describe_table("like_def_l3")
            .expect("like_def_l3 schema");
        let flag_col = schema
            .columns
            .iter()
            .find(|c| c.name == "flag")
            .expect("flag col");
        let def_sql = flag_col.materialized_expr.as_deref().unwrap_or("");
        assert!(
            def_sql.contains("LIKE"),
            "node {i}: at apply level 3, expr_to_sql must preserve LIKE operator, got '{def_sql}'"
        );
    }

    // Verify level 1 also keeps v1.13.2 semantics via explicit ApplyLevelScope.
    let db1 = dbs[0].as_ref().unwrap();
    {
        let _l1 = ApplyLevelScope::enter(1);
        db1.query("CREATE TABLE like_def_l1 (id Int64, tag String, flag Int64 MATERIALIZED (tag ~ '^a')) ENGINE = MergeTree ORDER BY id")
            .expect("create like_def_l1");
    }
    let l1_schema = db1
        .custom_tables()
        .describe_table("like_def_l1")
        .expect("like_def_l1 schema");
    let l1_def = l1_schema
        .columns
        .iter()
        .find(|c| c.name == "flag")
        .unwrap()
        .materialized_expr
        .as_deref()
        .unwrap_or("");
    assert!(
        l1_def.contains('=') && !l1_def.contains('~'),
        "apply level 1 must also keep v1.13.2 '=' rendering for regex, got '{l1_def}'"
    );

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}
