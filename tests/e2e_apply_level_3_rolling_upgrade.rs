//! End-to-end Multi-Raft tests verifying apply level 3 voter-gated adoption and rolling-upgrade
//! parity across mixed level-2 and level-3 replicas for:
//! - custom-row Map column access in incremental materialized views,
//! - wide-integer Top-K ordering in DML subqueries,
//! - derived-table JSON path merge refusal in DML subqueries,
//! - SELECT projection alias filter pushdown in DML subqueries,
//! - LIKE and regex operator rendering in stored definitions,
//! - negative numeric parameters after `-` in prepared statements.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ReplicatedPrincipal, ShardGroupStatus,
    ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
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

fn commit_http_write(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: method.into(),
            path: path.into(),
            query: query.into(),
            body_b64: base64_encode(body),
            headers,
            auth_token: None,
            principal: Some(ReplicatedPrincipal {
                actor: "admin".into(),
                resolved_role: None,
                is_admin: true,
                is_superuser: true,
                can_write: true,
                tenant_scopes: Vec::new(),
                unscoped_single_tenant: false,
                auth_method: "test".into(),
            }),
        };
        let last_err = match group.propose_cmd_local(cmd, None) {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(res) => {
                        if let Some(status) = res.http_status {
                            assert!(
                                (200..300).contains(&status),
                                "unexpected HTTP status {status} for {method} {path}: {:?}",
                                res.http_body_b64
                            );
                        }
                        return idx;
                    }
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(e)) => format!("propose inner: {e:?}"),
            Err(e) => format!("propose outer: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit HTTP write {method} {path} (last_err={last_err})"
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
            mv_def.map_col_defaults.is_none(),
            "node {i}: CREATE MATERIALIZED VIEW at apply level 2 must leave map_col_defaults None for v1.13.2 parity, got {:?}",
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
        // `default_expr_name` must still print LIKE properly at level 2 (matching v1.13.2).
        let _l2 = ApplyLevelScope::enter(2);
        let lbl_res = db
            .query("SELECT tag LIKE 'a%' FROM like_def_l2 LIMIT 1")
            .expect("query LIKE label at level 2");
        assert!(
            lbl_res
                .columns
                .first()
                .is_some_and(|c| c.contains("LIKE") && !c.contains('=')),
            "node {i}: default_expr_name must keep LIKE at level 2, got {:?}",
            lbl_res.columns
        );
    }

    // --- 5b. RENAME COLUMN on a bracket-subscript MV column succeeds at level 2 (v1.13.2 parity) ---
    {
        use trajectdb::storage::materialized_views::{
            MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey, MvSourceTable,
        };
        let idx = commit_sql(
            &nodes,
            "CREATE TABLE mv_ren_l2 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
        );
        wait_all_applied(&nodes, idx, Duration::from_secs(10));
        // Install an MV whose group key stores the raw bracket-subscript expression
        // `coalesce(metadata['region'], 'none')` on all 3 replicas (as persisted or written via
        // bracket subscript); v1.13.2 accepted RENAME COLUMN on `metadata` while level 3 refuses it.
        for db in dbs.iter().flatten() {
            let def = MaterializedViewDef::new(
                "mv_ren_l2_v",
                MvSourceTable::Custom("mv_ren_l2".into()),
                None,
                vec![MvGroupKey::Expr {
                    expr: "coalesce(metadata['region'], 'none')".into(),
                    alias: "r".into(),
                }],
                None,
                vec![MvAggregateSpec {
                    alias: "c".into(),
                    func: MvAggregateFunc::Count,
                    expr: "*".into(),
                    condition: None,
                }],
            );
            db.mv_catalog()
                .create_mv(def, false)
                .expect("install bracket-subscript MV on replica");
        }
    }
    let idx = commit_sql(
        &nodes,
        "ALTER TABLE mv_ren_l2 RENAME COLUMN metadata TO meta_renamed",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let schema = db
            .custom_tables()
            .describe_table("mv_ren_l2")
            .expect("mv_ren_l2 schema");
        assert!(
            schema.columns.iter().any(|c| c.name == "meta_renamed"),
            "node {i}: RENAME COLUMN on bracket-subscript MV column must succeed at apply level 2"
        );
    }

    // --- 6. Prepared DELETE with `-$1` and negative parameter at level 2 (v1.13.2 parity) ---
    commit_sql(
        &nodes,
        "CREATE TABLE notes_neg_l2 (id Int64, seq Int64, base Int64, owner String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO notes_neg_l2 VALUES (1, 5, 3, 'alice'), (2, 5, 3, 'bob'), (3, 3, 3, 'alice')",
    );
    commit_sql(
        &nodes,
        "PREPARE d_neg_l2 AS DELETE FROM notes_neg_l2 WHERE seq >= base-$1 AND owner = $2",
    );
    let idx = commit_sql(&nodes, "EXECUTE d_neg_l2(-1, 'alice')");
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert!(
            query_ids(db, "notes_neg_l2").is_empty(),
            "node {i}: at apply level 2, prepared DELETE with `-$1` and -1 must preserve v1.13.2 binding and empty notes_neg_l2"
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

    // Views created at level 2 keep v1.13.2 Map-key grouping even after the shard adopts level 3.
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO mv_map_l2 VALUES (3, '{"region":"eu"}'), (4, '{}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let qr = db
            .query("SELECT r, countMerge(c) AS cnt FROM mv_map_l2_v GROUP BY r ORDER BY r")
            .expect("query mv_map_l2_v after level 3");
        assert_eq!(
            qr.rows,
            vec![vec![JsonValue::String(String::new()), JsonValue::Int(4)]],
            "node {i}: view created at apply level 2 must keep v1.13.2 grouping after level 3 adoption"
        );
    }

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
            mv_def
                .map_col_defaults
                .as_ref()
                .and_then(|m| m.get("metadata")),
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

    // At apply level 3, RENAME COLUMN on a column referenced via `coalesce(metadata['region'], 'none')`
    // in an MV must be refused.
    {
        let _l3 = ApplyLevelScope::enter(3);
        db1.query(
            "CREATE TABLE mv_ren_l3 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
        )
        .expect("create mv_ren_l3");
        db1.query(
            "CREATE MATERIALIZED VIEW mv_ren_l3_v ENGINE = AggregatingMergeTree() ORDER BY r AS \
             SELECT coalesce(metadata['region'], 'none') AS r, countState() AS c FROM mv_ren_l3 GROUP BY r",
        )
        .expect("create mv_ren_l3_v");
        let ren_err = db1.query("ALTER TABLE mv_ren_l3 RENAME COLUMN metadata TO meta_l3_renamed");
        assert!(
            ren_err.is_err(),
            "apply level 3 must refuse RENAME COLUMN on column referenced by MV bracket subscript, got {ren_err:?}"
        );
    }

    // At apply level 3, a fresh table and PREPARE (replica 3 restarted above) separate `-` from a
    // negative numeric parameter across EXECUTE, -1.5, EXPLAIN ANALYZE EXECUTE, UPDATE,
    // POST /api/v1/query, and replicated migrations on all three servers.
    commit_sql(
        &nodes,
        "CREATE TABLE notes_neg_l3 (id Int64, seq Int64, base Int64, owner String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO notes_neg_l3 VALUES (1, 5, 3, 'alice'), (2, 5, 3, 'bob'), (3, 3, 3, 'alice')",
    );
    commit_sql(
        &nodes,
        "PREPARE d_neg_l3 AS DELETE FROM notes_neg_l3 WHERE seq >= base-$1 AND owner = $2",
    );
    let idx = commit_sql(&nodes, "EXECUTE d_neg_l3(-1, 'alice')");
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "notes_neg_l3"),
            vec![2, 3],
            "node {i}: at apply level 3, EXECUTE d_neg_l3(-1, 'alice') must keep rows 2 and 3"
        );
    }

    // Floating-point negative parameter (-1.5)
    commit_sql(&nodes, "INSERT INTO notes_neg_l3 VALUES (1, 5, 3, 'alice')");
    let idx = commit_sql(&nodes, "EXECUTE d_neg_l3(-1.5, 'alice')");
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "notes_neg_l3"),
            vec![2, 3],
            "node {i}: at apply level 3, EXECUTE d_neg_l3(-1.5, 'alice') must keep rows 2 and 3"
        );
    }

    // EXPLAIN ANALYZE EXECUTE
    commit_sql(&nodes, "INSERT INTO notes_neg_l3 VALUES (1, 5, 3, 'alice')");
    let idx = commit_sql(&nodes, "EXPLAIN ANALYZE EXECUTE d_neg_l3(-1, 'alice')");
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "notes_neg_l3"),
            vec![2, 3],
            "node {i}: at apply level 3, EXPLAIN ANALYZE EXECUTE must keep rows 2 and 3"
        );
    }

    // Prepared UPDATE with `qty-$1` and -5 updates only id=1 by +5.
    commit_sql(
        &nodes,
        "CREATE TABLE stock_neg_l3 (id Int64, qty Int64) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(&nodes, "INSERT INTO stock_neg_l3 VALUES (1, 10), (2, 20)");
    commit_sql(
        &nodes,
        "PREPARE u_neg_l3 AS UPDATE stock_neg_l3 SET qty = qty-$1 WHERE id = $2",
    );
    let idx = commit_sql(&nodes, "EXECUTE u_neg_l3(-5, 1)");
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db
            .query("SELECT id, qty FROM stock_neg_l3 ORDER BY id")
            .expect("query stock_neg_l3")
            .rows;
        assert_eq!(
            rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(15)],
                vec![JsonValue::Int(2), JsonValue::Int(20)],
            ],
            "node {i}: at apply level 3, prepared UPDATE with -5 must add 5 to row 1 only"
        );
    }

    // POST /api/v1/query via ApplyLocalHttpWrite
    commit_sql(
        &nodes,
        "CREATE TABLE notes_neg_http_l3 (id Int64, seq Int64, base Int64, owner String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO notes_neg_http_l3 VALUES (1, 5, 3, 'alice'), (2, 5, 3, 'bob'), (3, 3, 3, 'alice')",
    );
    commit_http_write(
        &nodes,
        "POST",
        "/api/v1/query",
        "",
        br#"{"query":"PREPARE d_neg_http_l3 AS DELETE FROM notes_neg_http_l3 WHERE seq >= base-$1 AND owner = $2"}"#,
    );
    let idx = commit_http_write(
        &nodes,
        "POST",
        "/api/v1/query",
        "",
        br#"{"query":"EXECUTE d_neg_http_l3(-1, 'alice')"}"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "notes_neg_http_l3"),
            vec![2, 3],
            "node {i}: at apply level 3, POST /api/v1/query EXECUTE must keep rows 2 and 3"
        );
    }

    // Replicated migration at level 3 via POST /api/v1/admin/migrations/record
    commit_sql(
        &nodes,
        "CREATE TABLE notes_neg_mig_l3 (id Int64, seq Int64, base Int64, owner String) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO notes_neg_mig_l3 VALUES (1, 5, 3, 'alice'), (2, 5, 3, 'bob'), (3, 3, 3, 'alice')",
    );
    let idx = commit_http_write(
        &nodes,
        "POST",
        "/api/v1/admin/migrations/record",
        "",
        br#"{
            "version": "20261227_01",
            "name": "prepared_negative_param_l3",
            "statements": [
                "PREPARE d_neg_mig_l3 AS DELETE FROM notes_neg_mig_l3 WHERE seq >= base-$1 AND owner = $2",
                "EXECUTE d_neg_mig_l3(-1, 'alice')"
            ]
        }"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            query_ids(db, "notes_neg_mig_l3"),
            vec![2, 3],
            "node {i}: at apply level 3, replicated migration EXECUTE must keep rows 2 and 3"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
    dbs.clear();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_restart_view_catchup_honors_persisted_shard_apply_level_2() {
    let dir = make_temp_dir("restart_catchup_l2");

    // 1. Create a custom table + bracket-subscript MV and insert rows under apply level 2,
    //    then rewind the MV's custom_table write_seq watermark by removing its checkpoint/WAL
    //    so reopen must catch up the view from the base table's committed rows.
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query(
                "CREATE TABLE ev_restart (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
            )
            .expect("create ev_restart");
            db.query(
                "CREATE MATERIALIZED VIEW mv_restart_l2 ENGINE = AggregatingMergeTree() ORDER BY r AS \
                 SELECT metadata['region'] AS r, countState() AS c FROM ev_restart GROUP BY r",
            )
            .expect("create mv_restart_l2");
        }
        // Commit base-table rows WITHOUT feeding the MV, simulating a crash right after base-table
        // WAL/segment commit while the shard's persisted apply level is 2.
        {
            let _l2 = ApplyLevelScope::enter(2);
            let mut r1 = std::collections::BTreeMap::new();
            r1.insert("id".into(), JsonValue::Int(1));
            let mut m1 = std::collections::BTreeMap::new();
            m1.insert("region".into(), JsonValue::String("eu".into()));
            r1.insert("metadata".into(), JsonValue::Object(m1));
            let mut r2 = std::collections::BTreeMap::new();
            r2.insert("id".into(), JsonValue::Int(2));
            let mut m2 = std::collections::BTreeMap::new();
            m2.insert("region".into(), JsonValue::String("us".into()));
            r2.insert("metadata".into(), JsonValue::Object(m2));
            db.custom_tables()
                .insert_rows("ev_restart", vec![r1, r2])
                .expect("insert base rows directly");
        }
        db.flush().expect("flush base table");
    }

    // Persist shard 0 at apply level 2 (`multi_raft/shard_0/apply_level.state`).
    let shard0_dir = dir.join("multi_raft").join("shard_0");
    fs::create_dir_all(&shard0_dir).expect("create multi_raft/shard_0");
    fs::write(
        shard0_dir.join("apply_level.state"),
        trajectdb::cluster::apply_level::encode_apply_level_state(2),
    )
    .expect("write apply_level.state = 2");

    // 2. Reopen: custom-table MV startup reconciliation MUST run at shard 0's persisted level 2
    //    (grouping all 2 rows under "" like v1.13.2), NOT under level 3 rules ("eu"/"us")!
    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen at level 2");
    let qr_l2 = reopened
        .query("SELECT r, countMerge(c) AS cnt FROM mv_restart_l2 GROUP BY r ORDER BY r")
        .expect("query mv_restart_l2 after level-2 catchup");
    assert_eq!(
        qr_l2.rows,
        vec![vec![JsonValue::String(String::new()), JsonValue::Int(2)]],
        "restart catch-up on a level-2 shard must run under level 2 rules, not level 3: got {:?}",
        qr_l2.rows
    );
    drop(reopened);

    // 3. Positive control: when shard 0's persisted apply level is 3 and a fresh MV catches up
    //    on reopen, it uses level 3 rules and groups by "ap".
    fs::write(
        shard0_dir.join("apply_level.state"),
        trajectdb::cluster::apply_level::encode_apply_level_state(3),
    )
    .expect("write apply_level.state = 3");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open at level 3");
        db.query(
            "CREATE MATERIALIZED VIEW mv_restart_l3 ENGINE = AggregatingMergeTree() ORDER BY r AS \
             SELECT metadata['region'] AS r, countState() AS c FROM ev_restart GROUP BY r",
        )
        .expect("create mv_restart_l3");
        let mut r3 = std::collections::BTreeMap::new();
        r3.insert("id".into(), JsonValue::Int(3));
        let mut m3 = std::collections::BTreeMap::new();
        m3.insert("region".into(), JsonValue::String("ap".into()));
        r3.insert("metadata".into(), JsonValue::Object(m3));
        db.custom_tables()
            .insert_rows("ev_restart", vec![r3])
            .expect("insert row 3 directly for catchup");
        db.flush().expect("flush");
    }
    let reopened_l3 = TrajectDb::open(DbConfig::new(&dir)).expect("reopen at level 3");
    let qr_l3 = reopened_l3
        .query("SELECT r, countMerge(c) AS cnt FROM mv_restart_l3 GROUP BY r ORDER BY r")
        .expect("query mv_restart_l3 after level-3 catchup");
    assert_eq!(
        qr_l3.rows,
        vec![vec![JsonValue::String("ap".into()), JsonValue::Int(1)]],
        "positive control: restart catch-up on a level-3 shard must group by map value 'ap': got {:?}",
        qr_l3.rows
    );

    drop(reopened_l3);

    // 4. Also verify open-time span-MV WAL replay (`src/engine.rs:8261-8299`) honors persisted
    //    `apply_level.state = 2` vs `3`!
    let span_dir = make_temp_dir("restart_span_wal_l2");
    {
        use trajectdb::model::ids::TraceId;
        use trajectdb::model::span::{Span, SpanKind, SpanStatus};
        use trajectdb::storage::materialized_views::{
            MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec,
            MvGroupKey, MvSourceTable,
        };

        let db = TrajectDb::open(DbConfig::new(&span_dir)).expect("open span_dir db");
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("env".into(), JsonValue::String("prod".into()));
        // Write span to WAL WITHOUT flushing segments so WAL replay feeds it to MVs on reopen.
        db.ingest_spans(vec![sp]).expect("ingest span to wal");
        drop(db);

        // Add a span MV grouping on `attributes['env']` and rewind `mv_watermark.lsn` to 0 so
        // open-time WAL replay feeds the unflushed WAL span into `mv_span_wal`.
        let cat = MaterializedViewCatalog::open(&span_dir).expect("open mv cat");
        let def = MaterializedViewDef::new(
            "mv_span_wal",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Expr {
                expr: "attributes['env']".into(),
                alias: "env".into(),
            }],
            None,
            vec![MvAggregateSpec {
                alias: "cnt".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        );
        cat.create_mv(def, false).expect("create mv_span_wal");
        cat.flush().expect("flush mv cat");
        fs::write(span_dir.join("mv_watermark.lsn"), b"0\n").expect("rewind mv_watermark.lsn");

        let s0 = span_dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(
            s0.join("apply_level.state"),
            trajectdb::cluster::apply_level::encode_apply_level_state(2),
        )
        .expect("write level 2");
    }

    let span_reopened_l2 = TrajectDb::open(DbConfig::new(&span_dir)).expect("reopen span_dir l2");
    let span_l2_rows = span_reopened_l2
        .query("SELECT env, countMerge(cnt) FROM mv_span_wal GROUP BY env")
        .expect("query mv_span_wal after level-2 WAL replay");
    assert_eq!(
        span_l2_rows.rows,
        vec![vec![JsonValue::Null, JsonValue::Int(1)]],
        "open-time span-MV WAL replay at persisted level 2 must use level 2 rules (NULL), not level 3: got {:?}",
        span_l2_rows.rows
    );
    drop(span_reopened_l2);

    // Positive control: open-time span-MV WAL replay at persisted level 3 evaluates attributes['env'] = "prod".
    let span_dir_l3 = make_temp_dir("restart_span_wal_l3");
    {
        use trajectdb::model::ids::{SpanId, TraceId};
        use trajectdb::model::span::{Span, SpanKind, SpanStatus};
        use trajectdb::storage::materialized_views::{
            MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec,
            MvGroupKey, MvSourceTable,
        };

        let db = TrajectDb::open(DbConfig::new(&span_dir_l3)).expect("open span_dir_l3 db");
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "llm".into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            model: "gpt-4".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_001_000_000_000,
            ..Default::default()
        };
        sp.attributes
            .insert("env".into(), JsonValue::String("prod".into()));
        db.ingest_spans(vec![sp]).expect("ingest span to wal");
        drop(db);

        let cat = MaterializedViewCatalog::open(&span_dir_l3).expect("open mv cat l3");
        let def = MaterializedViewDef::new(
            "mv_span_wal_l3",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Expr {
                expr: "attributes['env']".into(),
                alias: "env".into(),
            }],
            None,
            vec![MvAggregateSpec {
                alias: "cnt".into(),
                func: MvAggregateFunc::Count,
                expr: "*".into(),
                condition: None,
            }],
        );
        cat.create_mv(def, false).expect("create mv_span_wal_l3");
        cat.flush().expect("flush mv cat l3");
        fs::write(span_dir_l3.join("mv_watermark.lsn"), b"0\n").expect("rewind mv_watermark.lsn");

        let s0 = span_dir_l3.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(
            s0.join("apply_level.state"),
            trajectdb::cluster::apply_level::encode_apply_level_state(3),
        )
        .expect("write level 3");
    }

    let span_reopened_l3 =
        TrajectDb::open(DbConfig::new(&span_dir_l3)).expect("reopen span_dir_l3");
    let span_l3_rows = span_reopened_l3
        .query("SELECT env, countMerge(cnt) FROM mv_span_wal_l3 GROUP BY env")
        .expect("query mv_span_wal_l3 after level-3 WAL replay");
    assert_eq!(
        span_l3_rows.rows,
        vec![vec![JsonValue::String("prod".into()), JsonValue::Int(1)]],
        "positive control: open-time span-MV WAL replay at persisted level 3 must evaluate 'prod': got {:?}",
        span_l3_rows.rows
    );
    drop(span_reopened_l3);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&span_dir);
    let _ = fs::remove_dir_all(&span_dir_l3);
}

#[test]
fn e2e_standalone_migration_uses_level_3_rules() {
    let dir = make_temp_dir("standalone_migrate_l3");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open standalone db");

    // Pre-populate base table with Map(String, String) rows before running a standalone migration.
    db.query(
        "CREATE TABLE ev_mig (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create ev_mig");
    db.query(r#"INSERT INTO ev_mig VALUES (1, '{"region":"eu"}'), (2, '{"region":"us"}')"#)
        .expect("insert ev_mig");

    // `trajectdb migrate up` (`apply_migrations_dir`) runs inside replicated apply without a
    // Multi-Raft shard apply level (`scoped_apply_level() == None`). Standalone migrations MUST
    // execute under level 3 rules (NOT fall back to level-1/2 legacy rules)!
    db.query(
        "CREATE TABLE notes_mig (id Int64, seq Int64, base Int64, owner String) ENGINE = MergeTree ORDER BY id",
    )
    .expect("create notes_mig");
    db.query(
        "INSERT INTO notes_mig VALUES (1, 5, 3, 'alice'), (2, 5, 3, 'bob'), (3, 3, 3, 'alice')",
    )
    .expect("insert notes_mig");

    let mig_dir = dir.join("migrations");
    fs::create_dir_all(&mig_dir).expect("create migrations dir");
    fs::write(
        mig_dir.join("0001_mv_pop_and_like.sql"),
        "CREATE MATERIALIZED VIEW mv_mig_pop ENGINE = AggregatingMergeTree() ORDER BY r POPULATE AS \
         SELECT metadata['region'] AS r, countState() AS c FROM ev_mig GROUP BY r;\n\
         CREATE TABLE mig_like (id Int64, tag String, flag Int64 MATERIALIZED (tag LIKE 'a%')) ENGINE = MergeTree ORDER BY id;\n",
    )
    .expect("write migration file");
    fs::write(
        mig_dir.join("0002_prepared_negative_param.sql"),
        "PREPARE d_mig AS DELETE FROM notes_mig WHERE seq >= base-$1 AND owner = $2;\n\
         EXECUTE d_mig(-1, 'alice');\n",
    )
    .expect("write prepared negative param migration file");
    let applied = db
        .apply_migrations_dir(&mig_dir, None)
        .expect("standalone apply_migrations_dir must succeed");
    assert_eq!(applied.len(), 2);

    let qr = db
        .query("SELECT r, countMerge(c) AS cnt FROM mv_mig_pop GROUP BY r ORDER BY r ASC")
        .expect("query mv_mig_pop");
    assert_eq!(
        qr.rows,
        vec![
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
            vec![JsonValue::String("us".into()), JsonValue::Int(1)],
        ],
        "standalone migration POPULATE MV must group by actual map values ('eu'/'us'), not '' (level 1/2 legacy): got {:?}",
        qr.rows
    );

    let like_schema = db
        .custom_tables()
        .describe_table("mig_like")
        .expect("mig_like schema");
    let flag_expr = like_schema
        .columns
        .iter()
        .find(|c| c.name == "flag")
        .unwrap()
        .materialized_expr
        .as_deref()
        .unwrap_or("");
    assert!(
        flag_expr.contains("LIKE"),
        "standalone migration must preserve LIKE in expr_to_sql, got '{flag_expr}'"
    );

    assert_eq!(
        query_ids(&db, "notes_mig"),
        vec![2, 3],
        "standalone migration with PREPARE + EXECUTE (-1) must leave rows 2 and 3"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}


fn commit_spans_cmd(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    spans: &[trajectdb::model::span::Span],
) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader present")
            .shard_group(0)
            .expect("shard 0 group");
        let last_err = match group.propose_cmd_local(MultiRaftCmd::from_spans(0, spans), None) {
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
            "failed to commit spans (last_err={last_err})"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn make_bool_attr_span(
    seed: u8,
    model: &str,
    cache_hit: bool,
    version: Option<i64>,
) -> trajectdb::model::span::Span {
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::span::{Span, SpanKind, SpanStatus};

    let mut sp = Span {
        trace_id: TraceId([seed; 16]),
        span_id: SpanId([seed, 2, 0, 0, 0, 0, 0, 1]),
        name: format!("bool_span_{seed}"),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.to_string(),
        cost_usd: 0.1,
        start_ns: 1_700_000_000_000_000_000 + u64::from(seed) * 1_000,
        end_ns: 1_700_000_000_000_000_500 + u64::from(seed) * 1_000,
        ..Default::default()
    };
    sp.attributes
        .insert("cache_hit".to_string(), JsonValue::Bool(cache_hit));
    if let Some(v) = version {
        sp.attributes
            .insert("_version".to_string(), JsonValue::Int(v));
    }
    sp
}

#[test]
fn e2e_apply_level_3_sum_avg_stored_bool_spans() {
    let assert_near = |label: &str, val: &JsonValue, expected: f64| {
        let got = val
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: expected numeric {expected}, got {val:?}"));
        assert!(
            (got - expected).abs() < 1e-6,
            "{label}: expected {expected}, got {got}"
        );
    };

    // --- Part A: Level 1 cluster preserves v1.13.2 behavior ---
    let dir_l1 = make_temp_dir("sum_avg_bool_l1");
    let addrs_l1: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let mut nodes_l1: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs_l1: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs_l1 {
        let (node, db) = spawn_replica(&dir_l1, id, addr, &addrs_l1, Some(1));
        nodes_l1.push(Some(node));
        dbs_l1.push(Some(db));
    }
    wait_all_apply_level(&nodes_l1, 1, Duration::from_secs(10));

    commit_sql(
        &nodes_l1,
        "CREATE TABLE bool_out_l1 (id BIGINT, s DOUBLE, a DOUBLE)",
    );
    commit_sql(
        &nodes_l1,
        "INSERT INTO bool_out_l1 VALUES (1, NULL, NULL), (2, NULL, NULL), (3, NULL, NULL), (4, NULL, NULL)",
    );
    let idx = commit_spans_cmd(
        &nodes_l1,
        &[
            make_bool_attr_span(1, "l1", true, None),
            make_bool_attr_span(2, "l1", true, None),
            make_bool_attr_span(3, "l1", false, None),
        ],
    );
    wait_all_applied(&nodes_l1, idx, Duration::from_secs(10));

    // Level 1 before flush (no duplicate removal): stores (NULL, NULL) matching v1.13.2.
    let idx = commit_sql(
        &nodes_l1,
        "UPDATE bool_out_l1 SET s = (SELECT sum(cache_hit) FROM spans), a = (SELECT avg(cache_hit) FROM spans) WHERE id = 1",
    );
    wait_all_applied(&nodes_l1, idx, Duration::from_secs(10));

    // Flush all replicas, then repeat at level 1 after flush.
    for db in dbs_l1.iter().flatten() {
        db.flush().expect("flush l1 replica");
    }
    let idx = commit_sql(
        &nodes_l1,
        "UPDATE bool_out_l1 SET s = (SELECT sum(cache_hit) FROM spans), a = (SELECT avg(cache_hit) FROM spans) WHERE id = 2",
    );
    wait_all_applied(&nodes_l1, idx, Duration::from_secs(10));

    // Activate read-time duplicate removal on every level-1 replica via direct ingest_spans with
    // versioned duplicates so live spans remain (true, true, false) while queries take the whole-row
    // path, matching v1.13.2 level-1 behavior (sum=2 via ExactSumAcc, avg=NULL via legacy float branch).
    for db in dbs_l1.iter().flatten() {
        db.ingest_spans(vec![
            make_bool_attr_span(3, "l1", false, Some(1)),
            make_bool_attr_span(3, "l1", false, Some(2)),
        ])
        .expect("ingest versioned duplicate spans on l1 replica");
    }
    let idx = commit_sql(
        &nodes_l1,
        "UPDATE bool_out_l1 SET s = (SELECT sum(cache_hit) FROM spans), a = (SELECT avg(cache_hit) FROM spans) WHERE id = 3",
    );
    wait_all_applied(&nodes_l1, idx, Duration::from_secs(10));
    for db in dbs_l1.iter().flatten() {
        db.flush().expect("flush l1 dup replica");
    }
    let idx = commit_sql(
        &nodes_l1,
        "UPDATE bool_out_l1 SET s = (SELECT sum(cache_hit) FROM spans), a = (SELECT avg(cache_hit) FROM spans) WHERE id = 4",
    );
    wait_all_applied(&nodes_l1, idx, Duration::from_secs(10));

    for (i, db) in dbs_l1.iter().flatten().enumerate() {
        let rows = db
            .query("SELECT id, s, a FROM bool_out_l1 ORDER BY id")
            .expect("query bool_out_l1")
            .rows;
        assert_eq!(
            rows[0],
            vec![JsonValue::Int(1), JsonValue::Null, JsonValue::Null],
            "l1 node {i} id=1"
        );
        assert_eq!(
            rows[1],
            vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Null],
            "l1 node {i} id=2"
        );
        assert_near(&format!("l1 node {i} id=3 sum"), &rows[2][1], 2.0);
        assert_eq!(rows[2][2], JsonValue::Null, "l1 node {i} id=3 avg");
        assert_near(&format!("l1 node {i} id=4 sum"), &rows[3][1], 2.0);
        assert_eq!(rows[3][2], JsonValue::Null, "l1 node {i} id=4 avg");
    }
    for n in nodes_l1.into_iter().flatten() {
        n.stop();
    }
    drop(dbs_l1);
    let _ = fs::remove_dir_all(&dir_l1);

    // --- Part B: Rolling upgrade Level 2 -> Level 3 ---
    let dir = make_temp_dir("sum_avg_bool_l2_to_l3");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let override_max = (id == 3).then_some(2);
        let (node, db) = spawn_replica(&dir, id, addr, &addrs, override_max);
        nodes.push(Some(node));
        dbs.push(Some(db));
    }
    wait_all_apply_level(&nodes, 2, Duration::from_secs(10));

    commit_sql(
        &nodes,
        "CREATE TABLE bool_out (id BIGINT, s DOUBLE, a DOUBLE)",
    );
    commit_sql(
        &nodes,
        "INSERT INTO bool_out VALUES \
         (1, NULL, NULL), (2, NULL, NULL), (3, NULL, NULL), (4, NULL, NULL), \
         (5, NULL, NULL), (6, NULL, NULL), (7, NULL, NULL)",
    );
    let idx = commit_spans_cmd(
        &nodes,
        &[
            make_bool_attr_span(11, "base", true, None),
            make_bool_attr_span(12, "base", true, None),
            make_bool_attr_span(13, "base", false, None),
        ],
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // Level 2 (before flush, no duplicate removal): stores (NULL, NULL) matching v1.13.2.
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'base'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'base') WHERE id = 1",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // Flush all replicas, then repeat at level 2 after flush.
    for db in dbs.iter().flatten() {
        db.flush().expect("flush l2 replica");
    }
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'base'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'base') WHERE id = 2",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db
            .query("SELECT id, s, a FROM bool_out WHERE id IN (1, 2) ORDER BY id")
            .expect("query bool_out l2")
            .rows;
        assert_eq!(
            rows[0],
            vec![JsonValue::Int(1), JsonValue::Null, JsonValue::Null],
            "l2 node {i} id=1"
        );
        assert_eq!(
            rows[1],
            vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Null],
            "l2 node {i} id=2"
        );
    }

    // Upgrade replica 3 to level 3 -> cluster adopts apply level 3.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);
    wait_all_apply_level(&nodes, 3, Duration::from_secs(10));

    // Level 3 (no duplicate removal, already flushed): stores (2, 2/3).
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'base'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'base') WHERE id = 3",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // Level 3 (no duplicate removal, fresh unflushed spans -> before flush & after flush): stores (2, 2/3).
    let idx = commit_spans_cmd(
        &nodes,
        &[
            make_bool_attr_span(21, "fresh", true, None),
            make_bool_attr_span(22, "fresh", true, None),
            make_bool_attr_span(23, "fresh", false, None),
        ],
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'fresh'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'fresh') WHERE id = 4",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    for db in dbs.iter().flatten() {
        db.flush().expect("flush l3 fresh replica");
    }
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'fresh'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'fresh') WHERE id = 5",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // Level 3 (WITH duplicate removal active on replica 0 only first, then all replicas, before
    // flush & after flush): both whole-row dedup and vectorized replicas must store (2, 2/3).
    dbs[0]
        .as_ref()
        .expect("replica 0")
        .ingest_spans(vec![
            make_bool_attr_span(23, "fresh", false, Some(1)),
            make_bool_attr_span(23, "fresh", false, Some(2)),
        ])
        .expect("activate LWW dedup on replica 0");
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'fresh'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'fresh') WHERE id = 6",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    for db in dbs.iter().flatten().skip(1) {
        db.ingest_spans(vec![
            make_bool_attr_span(23, "fresh", false, Some(1)),
            make_bool_attr_span(23, "fresh", false, Some(2)),
        ])
        .expect("activate LWW dedup on remaining replicas");
    }
    for db in dbs.iter().flatten() {
        db.flush().expect("flush l3 dup replica");
    }
    let idx = commit_sql(
        &nodes,
        "UPDATE bool_out SET s = (SELECT sum(cache_hit) FROM spans WHERE model = 'fresh'), \
                             a = (SELECT avg(cache_hit) FROM spans WHERE model = 'fresh') WHERE id = 7",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db
            .query("SELECT id, s, a FROM bool_out ORDER BY id")
            .expect("query bool_out l3")
            .rows;
        assert_eq!(rows.len(), 7);
        assert_eq!(
            rows[0],
            vec![JsonValue::Int(1), JsonValue::Null, JsonValue::Null]
        );
        assert_eq!(
            rows[1],
            vec![JsonValue::Int(2), JsonValue::Null, JsonValue::Null]
        );
        for (row_idx, row) in rows.iter().enumerate().take(7).skip(2) {
            let rid = row_idx + 1;
            assert_near(&format!("l3 node {i} id={rid} sum"), &row[1], 2.0);
            assert_near(&format!("l3 node {i} id={rid} avg"), &row[2], 2.0 / 3.0);
        }
    }

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_standalone_migration_avg_stored_bool_spans() {
    let assert_near = |label: &str, val: &JsonValue, expected: f64| {
        let got = val
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: expected numeric {expected}, got {val:?}"));
        assert!(
            (got - expected).abs() < 1e-6,
            "{label}: expected {expected}, got {got}"
        );
    };

    // Case 1: Standalone migration without duplicate spans (vectorized span agg path).
    let dir_vec = make_temp_dir("standalone_mig_bool_vec");
    let db_vec = TrajectDb::open(DbConfig::new(&dir_vec)).expect("open db_vec");
    db_vec
        .query("CREATE TABLE mig_bool (id BIGINT, s DOUBLE, a DOUBLE, aif DOUBLE)")
        .expect("create mig_bool");
    db_vec
        .query("INSERT INTO mig_bool VALUES (1, NULL, NULL, NULL), (2, NULL, NULL, NULL)")
        .expect("insert mig_bool");
    db_vec
        .ingest_spans(vec![
            make_bool_attr_span(31, "m", true, None),
            make_bool_attr_span(32, "m", true, None),
            make_bool_attr_span(33, "m", false, None),
        ])
        .expect("ingest spans");

    let mig_dir_1 = dir_vec.join("mig1");
    fs::create_dir_all(&mig_dir_1).expect("mkdir mig1");
    fs::write(
        mig_dir_1.join("0001_unflushed.sql"),
        "UPDATE mig_bool SET s = (SELECT sum(cache_hit) FROM spans), \
                             a = (SELECT avg(cache_hit) FROM spans), \
                             aif = (SELECT avgIf(cache_hit, cost_usd >= 0) FROM spans) WHERE id = 1;\n",
    )
    .expect("write 0001");
    db_vec
        .apply_migrations_dir(&mig_dir_1, None)
        .expect("apply mig 1");
    db_vec.flush().expect("flush db_vec");
    fs::write(
        mig_dir_1.join("0002_flushed.sql"),
        "UPDATE mig_bool SET s = (SELECT sum(cache_hit) FROM spans), \
                             a = (SELECT avg(cache_hit) FROM spans), \
                             aif = (SELECT avgIf(cache_hit, cost_usd >= 0) FROM spans) WHERE id = 2;\n",
    )
    .expect("write 0002");
    db_vec
        .apply_migrations_dir(&mig_dir_1, None)
        .expect("apply mig 2");

    let rows_vec = db_vec
        .query("SELECT id, s, a, aif FROM mig_bool ORDER BY id")
        .expect("query mig_bool")
        .rows;
    for (idx, phase) in [(0, "unflushed"), (1, "flushed")] {
        assert_near(&format!("vec {phase} sum"), &rows_vec[idx][1], 2.0);
        assert_near(&format!("vec {phase} avg"), &rows_vec[idx][2], 2.0 / 3.0);
        assert_near(&format!("vec {phase} avgIf"), &rows_vec[idx][3], 2.0 / 3.0);
    }

    // Case 2: Standalone migration with duplicate spans active (whole-row legacy agg branches).
    let dir_dup = make_temp_dir("standalone_mig_bool_dup");
    let db_dup = TrajectDb::open(DbConfig::new(&dir_dup)).expect("open db_dup");
    db_dup
        .query("CREATE TABLE mig_bool_dup (id BIGINT, s DOUBLE, a DOUBLE, aif DOUBLE)")
        .expect("create mig_bool_dup");
    db_dup
        .query("INSERT INTO mig_bool_dup VALUES (1, NULL, NULL, NULL), (2, NULL, NULL, NULL)")
        .expect("insert mig_bool_dup");
    db_dup
        .ingest_spans(vec![
            make_bool_attr_span(41, "m", true, Some(1)),
            make_bool_attr_span(42, "m", true, Some(1)),
            make_bool_attr_span(43, "m", false, Some(1)),
            make_bool_attr_span(43, "m", false, Some(2)),
        ])
        .expect("ingest dup spans");

    let mig_dir_2 = dir_dup.join("mig2");
    fs::create_dir_all(&mig_dir_2).expect("mkdir mig2");
    fs::write(
        mig_dir_2.join("0001_dup_unflushed.sql"),
        "UPDATE mig_bool_dup SET s = (SELECT sum(cache_hit) FROM spans), \
                                 a = (SELECT avg(cache_hit) FROM spans), \
                                 aif = (SELECT avgIf(cache_hit, cost_usd >= 0) FROM spans) WHERE id = 1;\n",
    )
    .expect("write dup 0001");
    db_dup
        .apply_migrations_dir(&mig_dir_2, None)
        .expect("apply dup mig 1");
    db_dup.flush().expect("flush db_dup");
    fs::write(
        mig_dir_2.join("0002_dup_flushed.sql"),
        "UPDATE mig_bool_dup SET s = (SELECT sum(cache_hit) FROM spans), \
                                 a = (SELECT avg(cache_hit) FROM spans), \
                                 aif = (SELECT avgIf(cache_hit, cost_usd >= 0) FROM spans) WHERE id = 2;\n",
    )
    .expect("write dup 0002");
    db_dup
        .apply_migrations_dir(&mig_dir_2, None)
        .expect("apply dup mig 2");

    let rows_dup = db_dup
        .query("SELECT id, s, a, aif FROM mig_bool_dup ORDER BY id")
        .expect("query mig_bool_dup")
        .rows;
    for (idx, phase) in [(0, "unflushed"), (1, "flushed")] {
        assert_near(&format!("dup {phase} sum"), &rows_dup[idx][1], 2.0);
        assert_near(&format!("dup {phase} avg"), &rows_dup[idx][2], 2.0 / 3.0);
        assert_near(&format!("dup {phase} avgIf"), &rows_dup[idx][3], 2.0 / 3.0);
    }

    drop(db_vec);
    drop(db_dup);
    let _ = fs::remove_dir_all(&dir_vec);
    let _ = fs::remove_dir_all(&dir_dup);
}

/// Level-3 rolling-upgrade test for `LEVEL_SUM_AVG_STORED_BOOL` on custom tables (`t`),
/// promoted JSON sub-columns (`j`), and `ReplacingMergeTree` `FINAL` (`m`):
/// - At levels 1 and 2, `UPDATE` stores what `v1.13.2` stores before and after flush & merge
///   (`t`: NULL before and after flush; `j`: 2 before flush via whole-row path, NULL after flush;
///   `m FINAL`: 2 before `OPTIMIZE TABLE m FINAL`, NULL after `OPTIMIZE TABLE m FINAL`).
/// - At level 3, `UPDATE` stores `2` (and `avg = 2/3`) from `t`, `j`, and `m FINAL` before and
///   after flush & merge, including when replicas have mixed flush/merge states.
#[test]
fn e2e_apply_level_3_sum_avg_stored_bool_custom_tables() {
    let assert_near = |label: &str, val: &JsonValue, expected: f64| {
        let got = val
            .as_f64()
            .unwrap_or_else(|| panic!("{label}: expected numeric {expected}, got {val:?}"));
        assert!(
            (got - expected).abs() < 1e-6,
            "{label}: expected {expected}, got {got} (raw={val:?})"
        );
    };

    type KeptCluster = (
        PathBuf,
        Vec<(u64, String)>,
        Vec<Option<Arc<MultiRaftClusterNode>>>,
        Vec<Option<Arc<TrajectDb>>>,
    );
    let setup_and_verify_legacy = |tag: &str, level: u32, keep_cluster: bool| -> Option<KeptCluster> {
        let dir = make_temp_dir(tag);
        let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
        let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
        let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
        for &(id, ref addr) in &addrs {
            let override_max = if level == 1 || id == 3 {
                Some(level)
            } else {
                None
            };
            let (node, db) = spawn_replica(&dir, id, addr, &addrs, override_max);
            nodes.push(Some(node));
            dbs.push(Some(db));
        }
        wait_all_apply_level(&nodes, level, Duration::from_secs(10));

        commit_sql(
            &nodes,
            "CREATE TABLE ct_bool_out (\
                id BIGINT, t_s DOUBLE, t_a DOUBLE, j_s DOUBLE, j_a DOUBLE, m_s DOUBLE, m_a DOUBLE\
             )",
        );
        commit_sql(
            &nodes,
            "INSERT INTO ct_bool_out VALUES \
             (1, NULL, NULL, NULL, NULL, NULL, NULL), \
             (2, NULL, NULL, NULL, NULL, NULL, NULL), \
             (3, NULL, NULL, NULL, NULL, NULL, NULL), \
             (4, NULL, NULL, NULL, NULL, NULL, NULL), \
             (5, NULL, NULL, NULL, NULL, NULL, NULL), \
             (6, NULL, NULL, NULL, NULL, NULL, NULL), \
             (7, NULL, NULL, NULL, NULL, NULL, NULL)",
        );
        commit_sql(
            &nodes,
            "CREATE TABLE t (id Int64, ok Bool) ENGINE = MergeTree ORDER BY id",
        );
        commit_sql(
            &nodes,
            "CREATE TABLE j (id Int64, data JSON) ENGINE = MergeTree ORDER BY id",
        );
        commit_sql(
            &nodes,
            "CREATE TABLE m (id Int64, ok Bool) ENGINE = ReplacingMergeTree ORDER BY id",
        );

        // Seed `m` batch 1 and flush ONLY so `m` has 2 unmerged segments after the next flush,
        // while `t` and `j` are inserted AFTER this flush so they are strictly unflushed in Phase 1.
        let idx = commit_sql(
            &nodes,
            "INSERT INTO m VALUES (1, true), (2, true), (3, true)",
        );
        wait_all_applied(&nodes, idx, Duration::from_secs(10));
        for db in dbs.iter().flatten() {
            db.custom_tables().flush_table("m").expect("flush m seg 1");
        }
        commit_sql(
            &nodes,
            "INSERT INTO t VALUES (1, true), (2, true), (3, false)",
        );
        commit_sql(
            &nodes,
            "INSERT INTO j VALUES \
             (1, '{\"ok\": true}'), (2, '{\"ok\": true}'), (3, '{\"ok\": false}')",
        );
        let idx = commit_sql(&nodes, "INSERT INTO m VALUES (3, false)");
        wait_all_applied(&nodes, idx, Duration::from_secs(10));

        // Phase 1 (before flush of t/j/m-batch2):
        //   At level 1, v1.13.2 stores: t -> (NULL, NULL), j -> (2, NULL), m FINAL -> (2, NULL)
        //   (at level 2, j and m FINAL store avg = 2/3).
        let idx = commit_sql(
            &nodes,
            "UPDATE ct_bool_out SET \
                t_s = (SELECT sum(ok) FROM t), t_a = (SELECT avg(ok) FROM t), \
                j_s = (SELECT sum(j.data.ok) FROM j), j_a = (SELECT avg(j.data.ok) FROM j), \
                m_s = (SELECT sum(ok) FROM m FINAL), m_a = (SELECT avg(ok) FROM m FINAL) \
             WHERE id = 1",
        );
        wait_all_applied(&nodes, idx, Duration::from_secs(10));

        // Phase 2 (after flush of t/j/m-batch2; `m` has 2 unmerged segments so `need_lww = true`):
        //   At level 1, v1.13.2 stores: t -> (NULL, NULL), j -> (NULL, NULL), m FINAL -> (2, NULL)
        //   (at level 2, m FINAL stores avg = 2/3).
        for db in dbs.iter().flatten() {
            db.custom_tables()
                .flush_all()
                .expect("flush all custom tables phase 2");
            assert!(
                db.custom_tables()
                    .resolve_json_subcol("j", "data", "ok")
                    .is_some(),
                "j.data.ok must be promoted after custom table flush"
            );
        }
        let idx = commit_sql(
            &nodes,
            "UPDATE ct_bool_out SET \
                t_s = (SELECT sum(ok) FROM t), t_a = (SELECT avg(ok) FROM t), \
                j_s = (SELECT sum(j.data.ok) FROM j), j_a = (SELECT avg(j.data.ok) FROM j), \
                m_s = (SELECT sum(ok) FROM m FINAL), m_a = (SELECT avg(ok) FROM m FINAL) \
             WHERE id = 2",
        );
        wait_all_applied(&nodes, idx, Duration::from_secs(10));

        // Phase 3 (after `OPTIMIZE TABLE m FINAL` on all replicas -> `m` is clean_deduped):
        //   v1.13.2 stores: t -> (NULL, NULL), j -> (NULL, NULL), m FINAL -> (NULL, NULL).
        for db in dbs.iter().flatten() {
            db.query("OPTIMIZE TABLE m FINAL")
                .expect("optimize m FINAL on replica");
        }
        let idx = commit_sql(
            &nodes,
            "UPDATE ct_bool_out SET \
                t_s = (SELECT sum(ok) FROM t), t_a = (SELECT avg(ok) FROM t), \
                j_s = (SELECT sum(j.data.ok) FROM j), j_a = (SELECT avg(j.data.ok) FROM j), \
                m_s = (SELECT sum(ok) FROM m FINAL), m_a = (SELECT avg(ok) FROM m FINAL) \
             WHERE id = 3",
        );
        wait_all_applied(&nodes, idx, Duration::from_secs(10));

        for (i, db) in dbs.iter().flatten().enumerate() {
            let rows = db
                .query(
                    "SELECT id, t_s, t_a, j_s, j_a, m_s, m_a \
                     FROM ct_bool_out WHERE id IN (1, 2, 3) ORDER BY id",
                )
                .expect("query legacy ct_bool_out")
                .rows;
            // id=1 (before flush): t takes custom_tables memtable fold -> (NULL, NULL);
            // j and m FINAL take whole-row ExactSumAcc (sum=2 at L1/L2; avg=NULL at L1 via
            // LEVEL_JOIN_EXACT_INT_AGG=2, avg=2/3 at L2 matching v1.13.2).
            assert_eq!(rows[0][1], JsonValue::Null, "l{level} node {i} id=1 t_s");
            assert_eq!(rows[0][2], JsonValue::Null, "l{level} node {i} id=1 t_a");
            assert_near(&format!("l{level} node {i} id=1 j_s"), &rows[0][3], 2.0);
            if level == 1 {
                assert_eq!(rows[0][4], JsonValue::Null, "l{level} node {i} id=1 j_a");
            } else {
                assert_near(&format!("l{level} node {i} id=1 j_a"), &rows[0][4], 2.0 / 3.0);
            }
            assert_near(&format!("l{level} node {i} id=1 m_s"), &rows[0][5], 2.0);
            if level == 1 {
                assert_eq!(rows[0][6], JsonValue::Null, "l{level} node {i} id=1 m_a");
            } else {
                assert_near(&format!("l{level} node {i} id=1 m_a"), &rows[0][6], 2.0 / 3.0);
            }

            // id=2 (after flush, before OPTIMIZE m FINAL): t and flushed j take custom_tables
            // columnar path -> (NULL, NULL); unmerged m FINAL still takes whole-row path.
            assert_eq!(rows[1][1], JsonValue::Null, "l{level} node {i} id=2 t_s");
            assert_eq!(rows[1][2], JsonValue::Null, "l{level} node {i} id=2 t_a");
            assert_eq!(rows[1][3], JsonValue::Null, "l{level} node {i} id=2 j_s");
            assert_eq!(rows[1][4], JsonValue::Null, "l{level} node {i} id=2 j_a");
            assert_near(&format!("l{level} node {i} id=2 m_s"), &rows[1][5], 2.0);
            if level == 1 {
                assert_eq!(rows[1][6], JsonValue::Null, "l{level} node {i} id=2 m_a");
            } else {
                assert_near(&format!("l{level} node {i} id=2 m_a"), &rows[1][6], 2.0 / 3.0);
            }

            // id=3 (after OPTIMIZE m FINAL): all (NULL, NULL)
            assert_eq!(
                rows[2],
                vec![
                    JsonValue::Int(3),
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                    JsonValue::Null,
                ],
                "l{level} node {i} id=3"
            );
        }

        if keep_cluster {
            Some((dir, addrs, nodes, dbs))
        } else {
            for n in nodes.into_iter().flatten() {
                n.stop();
            }
            drop(dbs);
            let _ = fs::remove_dir_all(&dir);
            None
        }
    };

    // Part A: Level 1 cluster matches v1.13.2 across all 3 phases.
    setup_and_verify_legacy("ct_bool_l1", 1, false);

    // Part B: Level 2 cluster matches v1.13.2, then upgrades to Level 3.
    let (dir, addrs, mut nodes, mut dbs) = setup_and_verify_legacy("ct_bool_l2_to_l3", 2, true)
        .expect("level-2 cluster retained for upgrade");

    // Upgrade replica 3 to level 3 -> cluster adopts apply level 3.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_replica(&dir, 3, &addrs[2].1, &addrs, None);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);
    wait_all_apply_level(&nodes, 3, Duration::from_secs(10));

    // Level 3 id=4 (already flushed t/j and OPTIMIZE-FINAL-merged m): ALL store (2, 2/3).
    let idx = commit_sql(
        &nodes,
        "UPDATE ct_bool_out SET \
            t_s = (SELECT sum(ok) FROM t), t_a = (SELECT avg(ok) FROM t), \
            j_s = (SELECT sum(j.data.ok) FROM j), j_a = (SELECT avg(j.data.ok) FROM j), \
            m_s = (SELECT sum(ok) FROM m FINAL), m_a = (SELECT avg(ok) FROM m FINAL) \
         WHERE id = 4",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // Fresh tables `t2`, `j2`, `m2` at Level 3: verify before flush, mixed flush/merge states
    // across replicas (replica 0 flushed & merged while replicas 1/2 stay unflushed/unmerged),
    // and after flush & merge on all replicas.
    commit_sql(
        &nodes,
        "CREATE TABLE t2 (id Int64, ok Bool) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "CREATE TABLE j2 (id Int64, data JSON) ENGINE = MergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "CREATE TABLE m2 (id Int64, ok Bool) ENGINE = ReplacingMergeTree ORDER BY id",
    );
    commit_sql(
        &nodes,
        "INSERT INTO t2 VALUES (1, true), (2, true), (3, false)",
    );
    commit_sql(
        &nodes,
        "INSERT INTO j2 VALUES \
         (1, '{\"ok\": true}'), (2, '{\"ok\": true}'), (3, '{\"ok\": false}')",
    );
    commit_sql(
        &nodes,
        "INSERT INTO m2 VALUES (1, true), (2, true), (3, true)",
    );
    let idx = commit_sql(&nodes, "INSERT INTO m2 VALUES (3, false)");
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // id=5: Level 3 before flush on all replicas.
    let idx = commit_sql(
        &nodes,
        "UPDATE ct_bool_out SET \
            t_s = (SELECT sum(ok) FROM t2), t_a = (SELECT avg(ok) FROM t2), \
            j_s = (SELECT sum(j2.data.ok) FROM j2), j_a = (SELECT avg(j2.data.ok) FROM j2), \
            m_s = (SELECT sum(ok) FROM m2 FINAL), m_a = (SELECT avg(ok) FROM m2 FINAL) \
         WHERE id = 5",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // id=6: Level 3 mixed-replica state — flush + OPTIMIZE FINAL on replica 0 ONLY so replica 0
    // uses the flushed/merged columnar fast path while replicas 1 & 2 use unflushed/whole-row paths.
    {
        let db0 = dbs[0].as_ref().expect("replica 0");
        db0.custom_tables()
            .flush_all()
            .expect("flush custom tables on replica 0 only");
        assert!(
            db0.custom_tables()
                .resolve_json_subcol("j2", "data", "ok")
                .is_some(),
            "j2.data.ok must be promoted on replica 0"
        );
        db0.query("OPTIMIZE TABLE m2 FINAL")
            .expect("optimize m2 FINAL on replica 0 only");
    }
    let idx = commit_sql(
        &nodes,
        "UPDATE ct_bool_out SET \
            t_s = (SELECT sum(ok) FROM t2), t_a = (SELECT avg(ok) FROM t2), \
            j_s = (SELECT sum(j2.data.ok) FROM j2), j_a = (SELECT avg(j2.data.ok) FROM j2), \
            m_s = (SELECT sum(ok) FROM m2 FINAL), m_a = (SELECT avg(ok) FROM m2 FINAL) \
         WHERE id = 6",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    // id=7: Level 3 after flush + OPTIMIZE TABLE m2 FINAL on all replicas.
    for db in dbs.iter().flatten() {
        db.custom_tables()
            .flush_all()
            .expect("flush all custom tables l3");
        db.query("OPTIMIZE TABLE m2 FINAL")
            .expect("optimize m2 FINAL on all replicas l3");
    }
    let idx = commit_sql(
        &nodes,
        "UPDATE ct_bool_out SET \
            t_s = (SELECT sum(ok) FROM t2), t_a = (SELECT avg(ok) FROM t2), \
            j_s = (SELECT sum(j2.data.ok) FROM j2), j_a = (SELECT avg(j2.data.ok) FROM j2), \
            m_s = (SELECT sum(ok) FROM m2 FINAL), m_a = (SELECT avg(ok) FROM m2 FINAL) \
         WHERE id = 7",
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));

    for (i, db) in dbs.iter().flatten().enumerate() {
        let rows = db
            .query(
                "SELECT id, t_s, t_a, j_s, j_a, m_s, m_a \
                 FROM ct_bool_out WHERE id IN (4, 5, 6, 7) ORDER BY id",
            )
            .expect("query l3 ct_bool_out")
            .rows;
        assert_eq!(rows.len(), 4);
        for (idx_r, row) in rows.iter().enumerate() {
            let rid = idx_r + 4;
            assert_near(&format!("l3 node {i} id={rid} t_s"), &row[1], 2.0);
            assert_near(&format!("l3 node {i} id={rid} t_a"), &row[2], 2.0 / 3.0);
            assert_near(&format!("l3 node {i} id={rid} j_s"), &row[3], 2.0);
            assert_near(&format!("l3 node {i} id={rid} j_a"), &row[4], 2.0 / 3.0);
            assert_near(&format!("l3 node {i} id={rid} m_s"), &row[5], 2.0);
            assert_near(&format!("l3 node {i} id={rid} m_a"), &row[6], 2.0 / 3.0);
        }
    }

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

fn make_eu_spans(count: usize) -> Vec<trajectdb::model::span::Span> {
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::{Span, SpanKind, SpanStatus};

    (0..count)
        .map(|i| {
            let mut sp = Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "llm".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                model: "gpt-4".into(),
                start_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000,
                end_ns: 1_700_000_001_000_000_000 + (i as u64) * 1_000_000,
                ..Default::default()
            };
            sp.attributes
                .insert("region".into(), JsonValue::String("eu".into()));
            sp
        })
        .collect()
}

#[test]
fn e2e_replay_apply_level_ignores_leftover_shard_dir_for_spans() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;
    use trajectdb::storage::materialized_views::{
        MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec,
        MvGroupKey, MvSourceTable,
    };

    // Case 1: raft_apply_level.state and multi_raft/shard_1/apply_level.state at level 3,
    // leftover multi_raft/shard_0/apply_level.state at level 2.
    let dir = make_temp_dir("replay_leftover_s0_spans");
    fs::write(dir.join("raft_apply_level.state"), encode_apply_level_state(3))
        .expect("write raft_apply_level.state = 3");
    let shard0 = dir.join("multi_raft").join("shard_0");
    let shard1 = dir.join("multi_raft").join("shard_1");
    fs::create_dir_all(&shard0).expect("create shard_0");
    fs::create_dir_all(&shard1).expect("create shard_1");
    fs::write(shard0.join("apply_level.state"), encode_apply_level_state(2))
        .expect("write leftover shard_0 = 2");
    fs::write(shard1.join("apply_level.state"), encode_apply_level_state(3))
        .expect("write shard_1 = 3");

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
        db.query(
            "CREATE MATERIALIZED VIEW by_region ENGINE = AggregatingMergeTree ORDER BY r AS              SELECT coalesce(attributes['region'], 'none') AS r, countState() AS c              FROM spans GROUP BY r",
        )
        .expect("create by_region");
        db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
        let before = db
            .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
            .expect("query by_region before drop");
        assert_eq!(
            before.rows,
            vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
            "before drop: expected eu 3, got {:?}",
            before.rows
        );
        // Drop without flushing so open-time WAL replay re-feeds the three spans into by_region.
    }
    assert!(
        !dir.join("mv_watermark.lsn").exists(),
        "without flush, mv_watermark.lsn must remain absent so reopen replays the WAL"
    );

    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen db");
    let after = reopened
        .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
        .expect("query by_region after reopen");
    assert_eq!(
        after.rows,
        vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
        "reopen with raft_apply_level.state=3 and leftover shard_0=2 must keep eu 3: got {:?}",
        after.rows
    );
    assert!(
        dir.join("raft_apply_level.state").is_file(),
        "raft_apply_level.state must not be deleted on reopen"
    );
    drop(reopened);

    // Case 2: corrupt / unreadable raft_apply_level.state must fall back to level 1 even when
    // multi_raft/shard_1/apply_level.state is at level 3.
    for as_dir in [false, true] {
        let cdir = make_temp_dir(if as_dir {
            "replay_unreadable_state_file"
        } else {
            "replay_corrupt_state_file"
        });
        let cs1 = cdir.join("multi_raft").join("shard_1");
        fs::create_dir_all(&cs1).expect("create shard_1");
        fs::write(cs1.join("apply_level.state"), encode_apply_level_state(3))
            .expect("write shard_1 = 3");
        fs::write(
            cdir.join("raft_apply_level.state"),
            encode_apply_level_state(3),
        )
        .expect("write raft_apply_level.state = 3");

        {
            let db = TrajectDb::open(DbConfig::new(&cdir)).expect("open cdir db");
            db.query(
                "CREATE MATERIALIZED VIEW by_region ENGINE = AggregatingMergeTree ORDER BY r AS                  SELECT coalesce(attributes['region'], 'none') AS r, countState() AS c                  FROM spans GROUP BY r",
            )
            .expect("create by_region");
            db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
        }

        // Register a second MV after drop so it has not seen the 3 spans yet, while `by_region`
        // already saw them at equal version. At level 1:
        // - `by_region_unseen` evaluates under level-1 rules (`none 3`, proving level < 3),
        // - `by_region` skips equal-version replacement (`eu 3`, proving level 1 rather than 2).
        {
            let cat = MaterializedViewCatalog::open(&cdir).expect("open mv catalog");
            let def = MaterializedViewDef::new(
                "by_region_unseen",
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Expr {
                    expr: "coalesce(attributes['region'], 'none')".into(),
                    alias: "r".into(),
                }],
                None,
                vec![MvAggregateSpec {
                    alias: "c".into(),
                    func: MvAggregateFunc::Count,
                    expr: "*".into(),
                    condition: None,
                }],
            );
            cat.create_mv(def, false).expect("create by_region_unseen");
            cat.flush().expect("flush mv catalog");
        }

        let state_path = cdir.join("raft_apply_level.state");
        if as_dir {
            fs::remove_file(&state_path).expect("remove state file");
            fs::create_dir(&state_path).expect("replace state file with dir");
        } else {
            fs::write(&state_path, b"corrupt_level_state").expect("corrupt state file");
        }

        let reopened = TrajectDb::open(DbConfig::new(&cdir)).expect("reopen cdir db");
        let unseen_qr = reopened
            .query("SELECT r, countMerge(c) AS c FROM by_region_unseen GROUP BY r")
            .expect("query by_region_unseen");
        assert_eq!(
            unseen_qr.rows,
            vec![vec![JsonValue::String("none".into()), JsonValue::Int(3)]],
            "as_dir={as_dir}: corrupt/unreadable raft_apply_level.state must fall back to level 1 (not shard_1=3): got {:?}",
            unseen_qr.rows
        );
        let seen_qr = reopened
            .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
            .expect("query by_region");
        assert_eq!(
            seen_qr.rows,
            vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
            "as_dir={as_dir}: level-1 fallback disables equal-version MV replace on already-seen spans (distinct from level 2): got {:?}",
            seen_qr.rows
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&cdir);
    }

    // Case 3: absent raft_apply_level.state still scans multi_raft/shard_* directories and picks
    // the minimum (level 2 from shard_0 over level 3 from shard_1).
    let adir = make_temp_dir("replay_absent_state_file");
    {
        let db = TrajectDb::open(DbConfig::new(&adir)).expect("open adir db");
        db.query(
            "CREATE MATERIALIZED VIEW by_region ENGINE = AggregatingMergeTree ORDER BY r AS              SELECT coalesce(attributes['region'], 'none') AS r, countState() AS c              FROM spans GROUP BY r",
        )
        .expect("create by_region");
        db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
    }
    assert!(!adir.join("raft_apply_level.state").exists());
    let as0 = adir.join("multi_raft").join("shard_0");
    let as1 = adir.join("multi_raft").join("shard_1");
    fs::create_dir_all(&as0).expect("create shard_0");
    fs::create_dir_all(&as1).expect("create shard_1");
    fs::write(as0.join("apply_level.state"), encode_apply_level_state(2)).expect("write s0 = 2");
    fs::write(as1.join("apply_level.state"), encode_apply_level_state(3)).expect("write s1 = 3");

    let reopened_absent = TrajectDb::open(DbConfig::new(&adir)).expect("reopen adir db");
    let absent_qr = reopened_absent
        .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
        .expect("query by_region when state file absent");
    assert_eq!(
        absent_qr.rows,
        vec![vec![JsonValue::String("none".into()), JsonValue::Int(3)]],
        "absent raft_apply_level.state must still scan multi_raft/shard_* and replay at min level 2: got {:?}",
        absent_qr.rows
    );
    drop(reopened_absent);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&adir);
}

#[test]
fn e2e_replay_apply_level_ignores_leftover_shard_dir_for_custom_table_mv() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;

    let dir = make_temp_dir("replay_leftover_s0_custom_mv");
    let addrs = [(1u64, free_addr())];
    let (node, db) = spawn_replica(&dir, 1, &addrs[0].1, &addrs, Some(2));
    let nodes = [Some(node)];

    // Create the custom table through the cluster helper so it records shard 0 in its owning
    // shard list (a replicated write under shard 0 records shard 0 in applied_raft_indices).
    wait_all_apply_level(&nodes, 2, Duration::from_secs(10));
    commit_sql(
        &nodes,
        "CREATE TABLE ev_leftover_s0 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    );
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO ev_leftover_s0 VALUES (0, '{"region":"seed"}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    assert_eq!(
        db.custom_tables().owning_shard_ids("ev_leftover_s0"),
        vec![0],
        "table created and written through shard-0 cluster helper must list shard 0"
    );

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    drop(db);

    // Server now hosts shard 1 at level 3 with raft_apply_level.state=3, while leftover
    // multi_raft/shard_0 remains at level 2.
    let db_dir = dir.join("db_n1_s0");
    fs::write(
        db_dir.join("raft_apply_level.state"),
        encode_apply_level_state(3),
    )
    .expect("write raft_apply_level.state = 3");
    let shard0 = db_dir.join("multi_raft").join("shard_0");
    let shard1 = db_dir.join("multi_raft").join("shard_1");
    fs::create_dir_all(&shard0).expect("create shard_0");
    fs::create_dir_all(&shard1).expect("create shard_1");
    fs::write(shard0.join("apply_level.state"), encode_apply_level_state(2))
        .expect("write leftover shard_0 = 2");
    fs::write(shard1.join("apply_level.state"), encode_apply_level_state(3))
        .expect("write shard_1 = 3");

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).expect("open db at level 3");
        assert_eq!(
            db.custom_tables().owning_shard_ids("ev_leftover_s0"),
            vec![0],
            "owning_shard_ids must persist shard 0 across reopen"
        );
        db.query(
            "CREATE MATERIALIZED VIEW by_region_ct ENGINE = AggregatingMergeTree() ORDER BY r AS              SELECT coalesce(metadata['region'], 'none') AS r, countState() AS c              FROM ev_leftover_s0 GROUP BY r",
        )
        .expect("create by_region_ct");

        // Insert three eu rows directly into the base table without feeding the MV (same as
        // `e2e_restart_view_catchup_honors_persisted_shard_apply_level_2`), then drop without
        // flushing so open-time custom-table MV catch-up must reconcile them.
        let mut rows = Vec::with_capacity(3);
        for id in 1..=3i64 {
            let mut row = std::collections::BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            let mut meta = std::collections::BTreeMap::new();
            meta.insert("region".into(), JsonValue::String("eu".into()));
            row.insert("metadata".into(), JsonValue::Object(meta));
            rows.push(row);
        }
        db.custom_tables()
            .insert_rows("ev_leftover_s0", rows)
            .expect("insert 3 eu rows directly");

        let before = db
            .query("SELECT r, countMerge(c) AS c FROM by_region_ct GROUP BY r")
            .expect("query lagging by_region_ct before drop");
        assert!(
            before.rows.is_empty(),
            "custom-table MV must lag before reopen, got {:?}",
            before.rows
        );
    }

    let reopened = TrajectDb::open(DbConfig::new(&db_dir)).expect("reopen db for catch-up");
    assert_eq!(
        reopened.custom_tables().owning_shard_ids("ev_leftover_s0"),
        vec![0]
    );
    let after = reopened
        .query("SELECT r, countMerge(c) AS c FROM by_region_ct GROUP BY r")
        .expect("query by_region_ct after reopen");
    assert_eq!(
        after.rows,
        vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
        "custom-table MV catch-up must ignore leftover shard_0=2 below raft_apply_level.state=3 and evaluate eu 3: got {:?}",
        after.rows
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_replay_apply_level_control_level_2_file_without_shard_dirs() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;

    let dir = make_temp_dir("replay_control_l2_no_shards");
    fs::write(dir.join("raft_apply_level.state"), encode_apply_level_state(2))
        .expect("write raft_apply_level.state = 2");
    assert!(
        !dir.join("multi_raft").exists(),
        "control test must have no shard directories"
    );

    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open level-2 control db");
        {
            let _l2 = ApplyLevelScope::enter(2);
            db.query(
                "CREATE MATERIALIZED VIEW by_region_eu_where ENGINE = AggregatingMergeTree ORDER BY name AS                  SELECT name, countState() AS c FROM spans                  WHERE coalesce(attributes['region'], 'none') = 'eu' GROUP BY name",
            )
            .expect("create WHERE view at level 2");
            db.ingest_spans(make_eu_spans(3))
                .expect("ingest 3 eu spans at level 2");
        }
        let before = db
            .query("SELECT name, countMerge(c) AS c FROM by_region_eu_where GROUP BY name")
            .expect("query WHERE view before drop");
        assert!(
            before.rows.is_empty(),
            "at level 2, WHERE coalesce(attributes['region'], 'none') = 'eu' must count 0 before drop, got {:?}",
            before.rows
        );
        // Drop without flushing so open-time WAL replay re-evaluates the three spans.
    }
    assert!(!dir.join("multi_raft").exists());

    let reopened = TrajectDb::open(DbConfig::new(&dir)).expect("reopen level-2 control db");
    let span_cnt = reopened
        .query("SELECT count() FROM spans")
        .expect("count spans");
    assert_eq!(span_cnt.rows, vec![vec![JsonValue::Int(3)]]);
    let after = reopened
        .query("SELECT name, countMerge(c) AS c FROM by_region_eu_where GROUP BY name")
        .expect("query WHERE view after reopen");
    assert!(
        after.rows.is_empty(),
        "control: raft_apply_level.state=2 without shard dirs must keep WHERE view at 0 after reopen, got {:?}",
        after.rows
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}


fn open_single_server_cfg(dir: &std::path::Path, single_server: bool) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.single_server = single_server;
    cfg
}

const SINGLE_SERVER_BY_REGION_DDL: &str = "CREATE MATERIALIZED VIEW by_region \
    ENGINE = AggregatingMergeTree ORDER BY r AS \
    SELECT coalesce(attributes['region'], 'none') AS r, countState() AS c \
    FROM spans GROUP BY r";

const SINGLE_SERVER_W_DDL: &str = "CREATE MATERIALIZED VIEW w \
    ENGINE = AggregatingMergeTree ORDER BY name AS \
    SELECT name, countState() AS c FROM spans \
    WHERE coalesce(attributes['region'], 'none') = 'eu' GROUP BY name";

#[test]
fn e2e_single_server_span_mv_replay_levels_1_2_3_case2_case11_and_offline_guard() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;

    // Case 1: member folder at levels 1, 2, and 3 opened with `single_server: true`,
    // crashed before flush, and restarted twice keeps `eu 3` in `by_region` and `3` in `w`.
    for level in [1u32, 2, 3] {
        let dir = make_temp_dir(&format!("single_server_case1_l{level}"));
        let saved_state = encode_apply_level_state(level);
        fs::write(dir.join("raft_apply_level.state"), &saved_state)
            .expect("write raft_apply_level.state");
        let s0 = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(s0.join("apply_level.state"), &saved_state)
            .expect("write shard_0/apply_level.state");

        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("open db");
            db.query(SINGLE_SERVER_BY_REGION_DDL)
                .expect("create by_region");
            db.query(SINGLE_SERVER_W_DDL).expect("create w");
            db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
            assert_eq!(
                db.query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
                    .expect("query by_region before crash")
                    .rows,
                vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]]
            );
            assert_eq!(
                db.query("SELECT name, countMerge(c) AS c FROM w GROUP BY name")
                    .expect("query w before crash")
                    .rows,
                vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]]
            );
        }
        assert!(
            !dir.join("mv_watermark.lsn").exists(),
            "level {level}: without flush, mv_watermark.lsn must remain absent before restart 1"
        );

        for restart in 1..=2 {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("reopen db");
            let by_region = db
                .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
                .expect("query by_region after restart");
            assert_eq!(
                by_region.rows,
                vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
                "level {level} restart {restart}: single_server=true must keep eu 3, got {:?}",
                by_region.rows
            );
            let w = db
                .query("SELECT name, countMerge(c) AS c FROM w GROUP BY name")
                .expect("query w after restart");
            assert_eq!(
                w.rows,
                vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]],
                "level {level} restart {restart}: single_server=true must keep w=3, got {:?}",
                w.rows
            );
            assert_eq!(
                fs::read_to_string(dir.join("raft_apply_level.state"))
                    .expect("read raft_apply_level.state"),
                saved_state,
                "level {level} restart {restart}: single_server=true must not modify raft_apply_level.state"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 1 offline-command guard: reopening with `single_server: false` at level 2 keeps
    // level-2 replay semantics (`none 3` and empty `w`).
    {
        let dir = make_temp_dir("single_server_false_guard_l2");
        let saved_state = encode_apply_level_state(2);
        fs::write(dir.join("raft_apply_level.state"), &saved_state)
            .expect("write raft_apply_level.state = 2");
        let s0 = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(s0.join("apply_level.state"), &saved_state)
            .expect("write shard_0/apply_level.state = 2");

        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("open initial");
            db.query(SINGLE_SERVER_BY_REGION_DDL)
                .expect("create by_region");
            db.query(SINGLE_SERVER_W_DDL).expect("create w");
            db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
        }
        assert!(!dir.join("mv_watermark.lsn").exists());

        let db = TrajectDb::open(open_single_server_cfg(&dir, false))
            .expect("reopen with single_server=false");
        let by_region = db
            .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
            .expect("query by_region");
        assert_eq!(
            by_region.rows,
            vec![vec![JsonValue::String("none".into()), JsonValue::Int(3)]],
            "single_server=false guard at level 2 must keep level-2 replay answer (none 3), got {:?}",
            by_region.rows
        );
        let w = db
            .query("SELECT name, countMerge(c) AS c FROM w GROUP BY name")
            .expect("query w");
        assert!(
            w.rows.is_empty(),
            "single_server=false guard at level 2 must keep w empty, got {:?}",
            w.rows
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 2: only `multi_raft/shard_0/apply_level.state` at level 2, no `raft_apply_level.state`.
    {
        let dir = make_temp_dir("single_server_case2_shard_dir_only");
        let s0 = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(s0.join("apply_level.state"), encode_apply_level_state(2))
            .expect("write shard_0 = 2");
        assert!(!dir.join("raft_apply_level.state").exists());

        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("open case 2");
            db.query(SINGLE_SERVER_BY_REGION_DDL)
                .expect("create by_region");
            db.query(SINGLE_SERVER_W_DDL).expect("create w");
            db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
        }
        assert!(!dir.join("mv_watermark.lsn").exists());

        for restart in 1..=2 {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("reopen case 2");
            assert_eq!(
                db.query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
                    .expect("query by_region")
                    .rows,
                vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
                "case 2 restart {restart}: expected eu 3"
            );
            assert_eq!(
                db.query("SELECT name, countMerge(c) AS c FROM w GROUP BY name")
                    .expect("query w")
                    .rows,
                vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]],
                "case 2 restart {restart}: expected w=3"
            );
            assert!(
                !dir.join("raft_apply_level.state").exists(),
                "case 2 restart {restart}: must not create raft_apply_level.state"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // Case 11: folder that never belonged to a cluster behaves unchanged with `single_server: true`.
    {
        let dir = make_temp_dir("single_server_case11_never_cluster");
        assert!(!dir.join("raft_apply_level.state").exists());
        assert!(!dir.join("multi_raft").exists());

        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("open case 11");
            db.query(SINGLE_SERVER_BY_REGION_DDL)
                .expect("create by_region");
            db.query(SINGLE_SERVER_W_DDL).expect("create w");
            db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
        }
        assert!(!dir.join("mv_watermark.lsn").exists());

        for restart in 1..=2 {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("reopen case 11");
            assert_eq!(
                db.query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
                    .expect("query by_region")
                    .rows,
                vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
                "case 11 restart {restart}: expected eu 3"
            );
            assert_eq!(
                db.query("SELECT name, countMerge(c) AS c FROM w GROUP BY name")
                    .expect("query w")
                    .rows,
                vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]],
                "case 11 restart {restart}: expected w=3"
            );
            assert!(!dir.join("raft_apply_level.state").exists());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn e2e_single_server_split_span_parts_views_levels_1_2_3_and_offline_guard() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::span::Span;
    use trajectdb::streaming::incremental_mv::{RollupMetricSpec, RollupViewDef};

    let by_model_ddl = "CREATE MATERIALIZED VIEW by_model         ENGINE = AggregatingMergeTree ORDER BY model AS         SELECT model, countState() AS c FROM spans GROUP BY model";
    let by_model_pop_ddl = "CREATE MATERIALIZED VIEW by_model_pop         ENGINE = AggregatingMergeTree ORDER BY model POPULATE AS         SELECT model, countState() AS c FROM spans GROUP BY model";
    let parse_span = |raw: &str| {
        Span::from_json(&trajectdb::codec::json::parse(raw).expect("parse span json"))
            .expect("span from_json")
    };
    let make_split_parts = |tid: &str, sid: &str| {
        let part1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","model":"gpt-4o","user_id":"u_keep","start_ns":1700000001000000000,"end_ns":1700000002000000000}}"#
        ));
        let part2 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output_tokens":42}}"#
        ));
        (part1, part2)
    };
    let make_other_user_span = || {
        parse_span(&format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"other","model":"other-model","user_id":"u_other","start_ns":1700000003000000000,"end_ns":1700000004000000000}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
        ))
    };
    let assert_only_gpt4o = |rows: &[Vec<JsonValue>], label: &str| {
        assert_eq!(
            rows,
            &[vec![JsonValue::String("gpt-4o".into()), JsonValue::Int(1)]],
            "{label}: expected only gpt-4o -> 1 and no empty model, got {rows:?}"
        );
    };
    let check_rollup_only_gpt4o = |db: &TrajectDb, view_name: &str, label: &str| {
        let def = RollupViewDef {
            name: view_name.into(),
            tenant_id: String::new(),
            time_bucket_ns: 60_000_000_000,
            group_by_fields: vec!["model".into()],
            where_filters: Vec::new(),
            metrics: vec![RollupMetricSpec::Count {
                alias: "c".into(),
            }],
            max_groups_per_view: 128,
            created_ns: 1,
        };
        db.create_rollup_view(def).expect("create rollup view");
        let res = db
            .query_rollup_view(view_name, "", None, None)
            .expect("query rollup view");
        let model_idx = res
            .columns
            .iter()
            .position(|col| col == "model")
            .unwrap_or_else(|| panic!("{label}: missing model column in {:?}", res.columns));
        let c_idx = res
            .columns
            .iter()
            .position(|col| col == "c")
            .unwrap_or_else(|| panic!("{label}: missing c column in {:?}", res.columns));
        let pairs: Vec<(String, i64)> = res
            .rows
            .iter()
            .map(|r| {
                let m = r[model_idx].as_str().unwrap_or_default().to_string();
                let c = r[c_idx].as_i64().unwrap_or_else(|| {
                    panic!("{label}: non-integer rollup count {:?}", r[c_idx])
                });
                (m, c)
            })
            .collect();
        assert_eq!(
            pairs,
            vec![("gpt-4o".to_string(), 1)],
            "{label}: rollup must report gpt-4o -> 1 and no empty model, got {pairs:?}"
        );
    };

    for level in [1u32, 2, 3] {
        let dir = make_temp_dir(&format!("single_server_split_parts_l{level}"));
        let saved_state = encode_apply_level_state(level);
        fs::write(dir.join("raft_apply_level.state"), &saved_state).unwrap();
        let s0 = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).unwrap();
        fs::write(s0.join("apply_level.state"), &saved_state).unwrap();

        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let (part1, part2) = make_split_parts(&tid, &sid);

        // Live: two calls for one span -> gpt-4o 1, no empty model.
        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).unwrap();
            db.query(by_model_ddl).unwrap();
            db.ingest_spans(vec![part1.clone()]).unwrap();
            db.ingest_spans(vec![part2.clone()]).unwrap();
            let live = db
                .query("SELECT model, countMerge(c) AS c FROM by_model GROUP BY model ORDER BY model")
                .unwrap()
                .rows;
            assert_only_gpt4o(&live, &format!("level {level} live"));
            // Drop without FLUSH.
        }
        assert!(!dir.join("mv_watermark.lsn").exists());

        // Two restarts without FLUSH: gpt-4o 1, no empty model.
        for restart in 1..=2 {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).unwrap();
            let rows = db
                .query("SELECT model, countMerge(c) AS c FROM by_model GROUP BY model ORDER BY model")
                .unwrap()
                .rows;
            assert_only_gpt4o(&rows, &format!("level {level} restart {restart}"));
        }

        // After DELETE USER of another user, with POPULATE, and with a new rollup.
        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).unwrap();
            db.ingest_spans(vec![make_other_user_span()]).unwrap();
            db.flush().unwrap();
            db.query("DELETE USER 'u_other'").unwrap();

            let after_del = db
                .query("SELECT model, countMerge(c) AS c FROM by_model GROUP BY model ORDER BY model")
                .unwrap()
                .rows;
            assert_only_gpt4o(&after_del, &format!("level {level} after DELETE USER"));

            db.query(by_model_pop_ddl).unwrap();
            let pop_rows = db
                .query("SELECT model, countMerge(c) AS c FROM by_model_pop GROUP BY model ORDER BY model")
                .unwrap()
                .rows;
            assert_only_gpt4o(&pop_rows, &format!("level {level} POPULATE"));

            check_rollup_only_gpt4o(&db, "rollup_by_model", &format!("level {level} rollup"));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // Guard: the same folder at level 2 with `single_server = false` gives the level-2 answer
    // (empty model "" -> 1 instead of joining the two v0 parts).
    {
        let dir = make_temp_dir("single_server_split_parts_guard_l2_false");
        let saved_l2 = encode_apply_level_state(2);
        fs::write(dir.join("raft_apply_level.state"), &saved_l2).unwrap();
        let s0 = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).unwrap();
        fs::write(s0.join("apply_level.state"), &saved_l2).unwrap();

        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        let (part1, part2) = make_split_parts(&tid, &sid);
        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).unwrap();
            db.query(by_model_ddl).unwrap();
            db.ingest_spans(vec![part1]).unwrap();
            db.ingest_spans(vec![part2]).unwrap();
            // Drop without FLUSH.
        }
        assert!(!dir.join("mv_watermark.lsn").exists());

        let db = TrajectDb::open(open_single_server_cfg(&dir, false)).unwrap();
        let replay_rows = db
            .query("SELECT model, countMerge(c) AS c FROM by_model GROUP BY model ORDER BY model")
            .unwrap()
            .rows;
        assert_eq!(
            replay_rows,
            vec![vec![JsonValue::String(String::new()), JsonValue::Int(1)]],
            "level-2 single_server=false replay must give level-2 answer (empty model -> 1), got {replay_rows:?}"
        );

        db.query(by_model_pop_ddl).unwrap();
        let pop_rows = db
            .query("SELECT model, countMerge(c) AS c FROM by_model_pop GROUP BY model ORDER BY model")
            .unwrap()
            .rows;
        assert_eq!(
            pop_rows,
            vec![vec![JsonValue::String(String::new()), JsonValue::Int(1)]],
            "level-2 single_server=false POPULATE must give level-2 answer (empty model -> 1), got {pop_rows:?}"
        );
        let rdef = RollupViewDef {
            name: "rollup_l2_guard".into(),
            tenant_id: String::new(),
            time_bucket_ns: 60_000_000_000,
            group_by_fields: vec!["model".into()],
            where_filters: Vec::new(),
            metrics: vec![RollupMetricSpec::Count {
                alias: "c".into(),
            }],
            max_groups_per_view: 128,
            created_ns: 1,
        };
        db.create_rollup_view(rdef).expect("create guard rollup");
        let rres = db
            .query_rollup_view("rollup_l2_guard", "", None, None)
            .expect("query guard rollup");
        let model_idx = rres
            .columns
            .iter()
            .position(|col| col == "model")
            .unwrap_or_else(|| panic!("guard rollup missing model column in {:?}", rres.columns));
        let c_idx = rres
            .columns
            .iter()
            .position(|col| col == "c")
            .unwrap_or_else(|| panic!("guard rollup missing c column in {:?}", rres.columns));
        let rpairs: Vec<(String, i64)> = rres
            .rows
            .iter()
            .map(|r| {
                let m = r[model_idx].as_str().unwrap_or_default().to_string();
                let c = r[c_idx].as_i64().unwrap_or_else(|| {
                    panic!("guard rollup non-integer count {:?}", r[c_idx])
                });
                (m, c)
            })
            .collect();
        assert_eq!(
            rpairs,
            vec![(String::new(), 1)],
            "level-2 single_server=false rollup must give level-2 answer (empty model -> 1), got {rpairs:?}"
        );
        drop(db);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn e2e_single_server_custom_table_mv_catchup_case5_level_2() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;

    let dir = make_temp_dir("single_server_case5_custom_mv");
    let addrs = [(1u64, free_addr())];
    let (node, db) = spawn_replica(&dir, 1, &addrs[0].1, &addrs, Some(2));
    let nodes = [Some(node)];

    wait_all_apply_level(&nodes, 2, Duration::from_secs(10));
    commit_sql(
        &nodes,
        "CREATE TABLE ev_single_s0 (id Int64, metadata Map(String, String)) ENGINE = MergeTree ORDER BY id",
    );
    let idx = commit_sql(
        &nodes,
        r#"INSERT INTO ev_single_s0 VALUES (0, '{"region":"seed"}')"#,
    );
    wait_all_applied(&nodes, idx, Duration::from_secs(10));
    assert_eq!(
        db.custom_tables().owning_shard_ids("ev_single_s0"),
        vec![0],
        "table created via cluster helper must list shard 0"
    );

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    drop(db);

    let db_dir = dir.join("db_n1_s0");
    let saved_l2 = encode_apply_level_state(2);
    fs::write(db_dir.join("raft_apply_level.state"), &saved_l2)
        .expect("write raft_apply_level.state = 2");
    let s0 = db_dir.join("multi_raft").join("shard_0");
    fs::create_dir_all(&s0).expect("create shard_0");
    fs::write(s0.join("apply_level.state"), &saved_l2).expect("write shard_0 = 2");

    {
        let db = TrajectDb::open(open_single_server_cfg(&db_dir, true))
            .expect("open single server on level-2 shard folder");
        assert_eq!(db.custom_tables().owning_shard_ids("ev_single_s0"), vec![0]);
        db.query(
            "CREATE MATERIALIZED VIEW by_region_ct ENGINE = AggregatingMergeTree() ORDER BY r AS \
             SELECT coalesce(metadata['region'], 'none') AS r, countState() AS c \
             FROM ev_single_s0 GROUP BY r",
        )
        .expect("create by_region_ct");

        // Insert eu and us rows directly into the base table without feeding the MV so open-time
        // catch-up must reconcile them after restart.
        let mut rows = Vec::with_capacity(2);
        for (id, region) in [(1i64, "eu"), (2i64, "us")] {
            let mut row = std::collections::BTreeMap::new();
            row.insert("id".into(), JsonValue::Int(id));
            let mut meta = std::collections::BTreeMap::new();
            meta.insert("region".into(), JsonValue::String(region.into()));
            row.insert("metadata".into(), JsonValue::Object(meta));
            rows.push(row);
        }
        db.custom_tables()
            .insert_rows("ev_single_s0", rows)
            .expect("insert eu and us rows directly");

        let before = db
            .query("SELECT r, countMerge(c) AS c FROM by_region_ct GROUP BY r")
            .expect("query lagging by_region_ct");
        assert!(
            before.rows.is_empty(),
            "custom-table MV must lag before reopen, got {:?}",
            before.rows
        );
    }

    let reopened = TrajectDb::open(open_single_server_cfg(&db_dir, true))
        .expect("reopen single server for custom-table MV catch-up");
    assert_eq!(
        reopened.custom_tables().owning_shard_ids("ev_single_s0"),
        vec![0]
    );
    let after = reopened
        .query("SELECT r, countMerge(c) AS c FROM by_region_ct GROUP BY r ORDER BY r ASC")
        .expect("query by_region_ct after reopen");
    assert_eq!(
        after.rows,
        vec![
            vec![JsonValue::String("eu".into()), JsonValue::Int(1)],
            vec![JsonValue::String("us".into()), JsonValue::Int(1)],
        ],
        "case 5: single_server=true must catch up custom-table MV under newest rules (eu 1, us 1), got {:?}",
        after.rows
    );
    assert_eq!(
        fs::read_to_string(db_dir.join("raft_apply_level.state")).expect("read state file"),
        saved_l2
    );
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_single_server_pending_span_view_rebuild_case6_levels_1_and_2() {
    use trajectdb::cluster::apply_level::encode_apply_level_state;

    for level in [1u32, 2] {
        let dir = make_temp_dir(&format!("single_server_case6_rebuild_l{level}"));
        let saved_state = encode_apply_level_state(level);
        fs::write(dir.join("raft_apply_level.state"), &saved_state)
            .expect("write raft_apply_level.state");
        let s0 = dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&s0).expect("create shard_0");
        fs::write(s0.join("apply_level.state"), &saved_state)
            .expect("write shard_0/apply_level.state");

        {
            let db = TrajectDb::open(open_single_server_cfg(&dir, true)).expect("open db");
            db.query(SINGLE_SERVER_BY_REGION_DDL)
                .expect("create by_region");
            db.query(SINGLE_SERVER_W_DDL).expect("create w");
            db.ingest_spans(make_eu_spans(3)).expect("ingest 3 eu spans");
            db.flush().expect("flush spans before pending rebuild");
        }

        // Plant the durable rebuild marker so open takes the rebuild_views path.
        fs::write(dir.join("span_views.pending"), b"1").expect("write span_views.pending");

        let reopened = TrajectDb::open(open_single_server_cfg(&dir, true))
            .expect("reopen for pending rebuild");
        assert!(
            !dir.join("span_views.pending").exists(),
            "level {level}: span_views.pending must be cleared after rebuild"
        );
        let by_region = reopened
            .query("SELECT r, countMerge(c) AS c FROM by_region GROUP BY r")
            .expect("query by_region after rebuild");
        assert_eq!(
            by_region.rows,
            vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
            "case 6 level {level}: pending rebuild under single_server=true must produce eu 3, got {:?}",
            by_region.rows
        );
        let w = reopened
            .query("SELECT name, countMerge(c) AS c FROM w GROUP BY name")
            .expect("query w after rebuild");
        assert_eq!(
            w.rows,
            vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]],
            "case 6 level {level}: pending rebuild under single_server=true must produce w=3, got {:?}",
            w.rows
        );
        assert_eq!(
            fs::read_to_string(dir.join("raft_apply_level.state")).expect("read state file"),
            saved_state
        );
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn e2e_single_server_trajectdb_serve_sigkill_reopen_level_2() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Command, Stdio};
    use trajectdb::cluster::apply_level::encode_apply_level_state;
    use trajectdb::codec::json;
    use trajectdb::model::ids::TraceId;

    struct ServeGuard(Option<Child>);
    impl ServeGuard {
        fn kill_abruptly(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
    impl Drop for ServeGuard {
        fn drop(&mut self) {
            self.kill_abruptly();
        }
    }

    fn http_json(port: u16, method: &str, path: &str, body: &str) -> std::io::Result<(u16, String)> {
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(15)))?;
        stream.set_write_timeout(Some(Duration::from_secs(15)))?;
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let text = String::from_utf8_lossy(&raw).to_string();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let resp_body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        Ok((status, resp_body))
    }

    fn spawn_single_serve(data_dir: &std::path::Path) -> (ServeGuard, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
        let port = listener.local_addr().expect("local_addr").port();
        drop(listener);

        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let mut cmd = Command::new(bin);
        cmd.env_remove("TRAJECTDB_API_KEYS")
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .env_remove("TRAJECTDB_OIDC_ISSUER")
            .env_remove("TRAJECTDB_OIDC_AUDIENCE")
            .env_remove("TRAJECTDB_OIDC_HS256_SECRET")
            .args([
                "serve",
                "--data",
                data_dir.to_str().expect("utf8 data_dir"),
                "--bind",
                &format!("127.0.0.1:{port}"),
                "--workers",
                "2",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut guard = ServeGuard(Some(cmd.spawn().expect("spawn trajectdb serve")));
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Some(ref mut c) = guard.0
                && let Ok(Some(st)) = c.try_wait()
            {
                let mut err_buf = String::new();
                if let Some(ref mut stderr) = c.stderr {
                    let _ = stderr.read_to_string(&mut err_buf);
                }
                panic!("trajectdb serve exited early with {st}: {err_buf}");
            }
            if let Ok((200, _)) = http_json(port, "GET", "/healthz", "") {
                return (guard, port);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("timed out waiting for trajectdb serve /healthz on port {port}");
    }

    fn sql_rows(port: u16, sql: &str, cols: &[&str]) -> Vec<Vec<JsonValue>> {
        let mut obj = std::collections::BTreeMap::new();
        obj.insert("query".into(), JsonValue::String(sql.into()));
        let body = JsonValue::Object(obj).to_canonical_string();
        let (st, resp) = http_json(port, "POST", "/api/v1/query", &body).expect("POST /api/v1/query");
        assert_eq!(st, 200, "SQL failed ({st}) for `{sql}`: {resp}");
        let parsed = json::parse(&resp).expect("parse query json");
        parsed
            .get("rows")
            .and_then(|v| v.as_array())
            .map(|rows| {
                rows.iter()
                    .map(|r| {
                        if let Some(arr) = r.as_array() {
                            arr.to_vec()
                        } else if let Some(map) = r.as_object() {
                            cols.iter()
                                .map(|c| map.get(*c).cloned().unwrap_or(JsonValue::Null))
                                .collect()
                        } else {
                            Vec::new()
                        }
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    let dir = make_temp_dir("single_server_serve_sigkill_l2");
    let saved_l2 = encode_apply_level_state(2);
    fs::write(dir.join("raft_apply_level.state"), &saved_l2)
        .expect("write raft_apply_level.state = 2");
    let s0 = dir.join("multi_raft").join("shard_0");
    fs::create_dir_all(&s0).expect("create shard_0");
    fs::write(s0.join("apply_level.state"), &saved_l2).expect("write shard_0 = 2");

    // First boot: create views, ingest 3 eu spans, verify live answers, then SIGKILL before flush.
    {
        let (mut srv, port) = spawn_single_serve(&dir);
        let _ = sql_rows(port, SINGLE_SERVER_BY_REGION_DDL, &[]);
        let _ = sql_rows(port, SINGLE_SERVER_W_DDL, &[]);

        for i in 0..3i64 {
            let mut attrs = std::collections::BTreeMap::new();
            attrs.insert("region".into(), JsonValue::String("eu".into()));
            let mut span = std::collections::BTreeMap::new();
            span.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
            span.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
            span.insert("name".into(), JsonValue::String("llm".into()));
            span.insert("kind".into(), JsonValue::String("LLM".into()));
            span.insert("model".into(), JsonValue::String("gpt-4".into()));
            span.insert("start_ns".into(), JsonValue::Int(1_700_000_000_000_000_000 + i * 1_000_000));
            span.insert("end_ns".into(), JsonValue::Int(1_700_000_001_000_000_000 + i * 1_000_000));
            span.insert("attributes".into(), JsonValue::Object(attrs));
            let body = JsonValue::Object(span).to_canonical_string();
            let (st, resp) = http_json(port, "POST", "/api/v1/spans", &body).expect("POST /api/v1/spans");
            assert!(st == 200 || st == 201, "ingest span failed ({st}): {resp}");
        }

        assert_eq!(
            sql_rows(port, "SELECT r, countMerge(c) AS c FROM by_region GROUP BY r", &["r", "c"]),
            vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]]
        );
        assert_eq!(
            sql_rows(port, "SELECT name, countMerge(c) AS c FROM w GROUP BY name", &["name", "c"]),
            vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]]
        );
        assert!(
            !dir.join("mv_watermark.lsn").exists(),
            "before SIGKILL, mv_watermark.lsn must remain absent so next boot replays WAL"
        );
        srv.kill_abruptly();
    }

    // Two abrupt kill + restart cycles through real `trajectdb serve`.
    for restart in 1..=2 {
        let (mut srv, port) = spawn_single_serve(&dir);
        let by_region = sql_rows(port, "SELECT r, countMerge(c) AS c FROM by_region GROUP BY r", &["r", "c"]);
        assert_eq!(
            by_region,
            vec![vec![JsonValue::String("eu".into()), JsonValue::Int(3)]],
            "trajectdb serve restart {restart}: expected by_region eu 3, got {by_region:?}"
        );
        let w = sql_rows(port, "SELECT name, countMerge(c) AS c FROM w GROUP BY name", &["name", "c"]);
        assert_eq!(
            w,
            vec![vec![JsonValue::String("llm".into()), JsonValue::Int(3)]],
            "trajectdb serve restart {restart}: expected w=3, got {w:?}"
        );
        assert_eq!(
            fs::read_to_string(dir.join("raft_apply_level.state")).expect("read state file"),
            saved_l2,
            "trajectdb serve restart {restart}: must not modify raft_apply_level.state"
        );
        srv.kill_abruptly();
    }

    let _ = fs::remove_dir_all(&dir);
}
