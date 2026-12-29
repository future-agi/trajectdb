//! Multi-Raft leader pre-checks for statement authorization (`DROP TABLE`, `TRUNCATE TABLE`,
//! built-in `ALTER TABLE`, and `DROP DATABASE`) before Raft log append.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::APPLY_LEVEL_MAX;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, MultiRaftTransport, ProposeOutcome,
    ShardGroupStatus, ShardLeaderRouter, ShardLeaderTracker, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::security::RoleDef;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_stmt_rights_{}_{}_{}",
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
    // entries do not change commit_index or log_len during the assertions below.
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

fn propose_ddl_and_wait(
    router: &ShardLeaderRouter,
    nodes: &[Arc<MultiRaftClusterNode>],
    sql: &str,
    caller_role: Option<&str>,
) {
    let receipt = router
        .propose_ddl_quorum(
            0,
            sql.to_string(),
            caller_role.map(str::to_string),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("setup DDL `{sql}` failed: {e:?}"));
    wait_all_replicas_applied(nodes, receipt.index, Duration::from_secs(5));
}

fn query_body(sql: &str) -> Vec<u8> {
    format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(sql.to_string()).to_canonical_string()
    )
    .into_bytes()
}

fn assert_permission_denied_exact(err: DbError, expected: &str, label: &str) {
    match err {
        DbError::PermissionDenied(msg) => {
            assert_eq!(msg, expected, "{label}: unexpected refusal text");
        }
        other => panic!("{label}: expected PermissionDenied({expected:?}), got {other:?}"),
    }
}

fn assert_permission_denied_contains(err: DbError, expected: &str, label: &str) {
    match err {
        DbError::PermissionDenied(msg) => {
            assert!(
                msg.contains(expected),
                "{label}: expected refusal containing {expected:?}, got {msg:?}"
            );
        }
        other => panic!("{label}: expected PermissionDenied containing {expected:?}, got {other:?}"),
    }
}

#[test]
fn test_statement_rights_precheck_refuses_before_log_and_keeps_replicas_healthy() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("stmt_rights_cases_1_to_4");

    const WRITER_KEY: &str = "k-stmt-rights-writer";
    const OWNER_KEY: &str = "k-stmt-rights-owner";
    const OBS_ADMIN_KEY: &str = "k-stmt-rights-obs-admin";

    for sql in [
        format!("CREATE ROLE w WRITE API_KEY '{WRITER_KEY}'"),
        "GRANT WRITE ON * TO w".to_string(),
        format!("CREATE ROLE a WRITE API_KEY '{OWNER_KEY}'"),
        "GRANT WRITE ON * TO a".to_string(),
        "CREATE DATABASE analytics".to_string(),
        "CREATE TABLE t_after (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
    ] {
        propose_ddl_and_wait(&router, &nodes, &sql, None);
    }
    propose_ddl_and_wait(
        &router,
        &nodes,
        "CREATE TABLE priv (id Int64) ENGINE = MergeTree ORDER BY id",
        Some("a"),
    );

    // Register a non-superuser admin role whose table grant covers only `observations`, not `spans`.
    for db in &dbs {
        db.create_role(RoleDef {
            role_name: "obs_admin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["observations".to_string()]),
            api_key: None,
            created_ns: 1,
        })
        .expect("create obs_admin role");
        db.set_role_api_key("obs_admin", Some(OBS_ADMIN_KEY))
            .expect("set obs_admin api key");
    }

    let before_commits: Vec<u64> = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().commit_index)
        .collect();
    let before_log_lens: Vec<usize> = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().log_len)
        .collect();

    let writer_cases = [
        (
            "case1_drop_missing",
            "DROP TABLE IF EXISTS nosuch",
            "only an admin/superuser may DROP legacy user table 'nosuch'",
        ),
        (
            "case1_truncate_missing",
            "TRUNCATE TABLE IF EXISTS nosuch",
            "only an admin/superuser may TRUNCATE legacy user table 'nosuch'",
        ),
        (
            "case2_drop_upper_priv",
            "DROP TABLE IF EXISTS PRIV",
            "object access denied",
        ),
        (
            "case2_truncate_upper_priv",
            "TRUNCATE TABLE IF EXISTS PRIV",
            "object access denied",
        ),
        (
            "delete_other_owner",
            "DELETE FROM priv WHERE id = 1",
            "object access denied",
        ),
        (
            "update_other_owner",
            "UPDATE default.priv SET id = 2 WHERE id = 1",
            "object access denied",
        ),
        (
            "insert_other_owner",
            "INSERT INTO priv (id) VALUES (1)",
            "object access denied",
        ),
        (
            "explain_analyze_other_owner",
            "EXPLAIN ANALYZE DELETE FROM priv WHERE id = 1",
            "object access denied",
        ),
        (
            "explain_analyze_alter_other_owner",
            "EXPLAIN ANALYZE ALTER TABLE priv DELETE WHERE id = 1",
            "object access denied",
        ),
        (
            "explain_analyze_truncate_other_owner",
            "EXPLAIN ANALYZE TRUNCATE TABLE priv",
            "object access denied",
        ),
        (
            "case3_alter_spans_add_column",
            "ALTER TABLE spans ADD COLUMN c Int64",
            "only an admin may alter built-in table 'spans'",
        ),
        (
            "case3_alter_spans_remove_ttl",
            "ALTER TABLE spans REMOVE TTL",
            "only an admin may alter built-in table 'spans'",
        ),
        (
            "case3_alter_spans_remove_ttl_plus_add_column",
            "ALTER TABLE spans REMOVE TTL, ADD COLUMN c Int64",
            "only an admin may alter built-in table 'spans'",
        ),
        (
            "case3_alter_scores_comment",
            "ALTER TABLE scores MODIFY COMMENT 'note'",
            "only an admin may alter built-in table 'scores'",
        ),
        (
            "case4_drop_database_analytics",
            "DROP DATABASE analytics",
            "role 'w' requires admin/superuser privilege for DROP DATABASE",
        ),
        (
            "case4_drop_database_if_exists_analytics",
            "DROP DATABASE IF EXISTS analytics",
            "role 'w' requires admin/superuser privilege for DROP DATABASE",
        ),
    ];

    for (label, sql, expected_msg) in writer_cases {
        let ddl_err = router
            .propose_ddl_quorum(0, sql.into(), Some("w".into()), Duration::from_secs(5))
            .expect_err(&format!("{label} (ExecuteDdl) must be refused"));
        assert_permission_denied_exact(ddl_err, expected_msg, &format!("{label} ExecuteDdl"));

        let http_err = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                &query_body(sql),
                BTreeMap::new(),
                Some(WRITER_KEY.into()),
                Duration::from_secs(5),
            )
            .expect_err(&format!("{label} (HTTP) must be refused"));
        assert_permission_denied_contains(http_err, expected_msg, &format!("{label} HTTP"));
    }

    let format_err = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            String::new(),
            b"INSERT INTO priv FORMAT JSONEachRow\n{\"id\":1}",
            BTreeMap::new(),
            Some(WRITER_KEY.into()),
            Duration::from_secs(5),
        )
        .expect_err("an INSERT ... FORMAT into another role's table must be refused");
    assert_permission_denied_contains(format_err, "object access denied", "INSERT ... FORMAT");

    // An admin role granted only `observations` must be refused on all five built-in column
    // actions because built-in schema writes check canonical `spans`.
    let obs_expected = "role 'obs_admin' lacks write/admin privilege for ALTER TABLE 'spans'";
    for (label, obs_sql) in [
        ("obs_admin_add_column", "ALTER TABLE observations ADD COLUMN c Int64"),
        ("obs_admin_drop_column", "ALTER TABLE observations DROP COLUMN IF EXISTS c"),
        ("obs_admin_modify_column", "ALTER TABLE observations MODIFY COLUMN IF EXISTS c String"),
        ("obs_admin_rename_column", "ALTER TABLE observations RENAME COLUMN IF EXISTS c TO c2"),
        ("obs_admin_clear_column", "ALTER TABLE observations CLEAR COLUMN IF EXISTS c"),
    ] {
        let obs_ddl_err = router
            .propose_ddl_quorum(
                0,
                obs_sql.into(),
                Some("obs_admin".into()),
                Duration::from_secs(5),
            )
            .expect_err(&format!("{label} ExecuteDdl must be refused"));
        assert_permission_denied_exact(obs_ddl_err, obs_expected, &format!("{label} ExecuteDdl"));

        let obs_http_err = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                &query_body(obs_sql),
                BTreeMap::new(),
                Some(OBS_ADMIN_KEY.into()),
                Duration::from_secs(5),
            )
            .expect_err(&format!("{label} HTTP must be refused"));
        assert_permission_denied_contains(obs_http_err, obs_expected, &format!("{label} HTTP"));
    }

    // Raft log did not grow and no replica halted.
    let (_, leader_st) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    for (i, node) in nodes.iter().enumerate() {
        let st = node.shard_status(0).unwrap();
        assert_eq!(
            st.log_len, before_log_lens[i],
            "replica {i} Raft log grew after refused statements"
        );
        assert_eq!(
            st.commit_index, before_commits[i],
            "replica {i} commit_index grew after refused statements"
        );
        assert!(
            !dbs[i].is_multi_raft_apply_halted(),
            "replica {i} halted apply unexpectedly"
        );
        assert_eq!(
            st.last_applied, leader_st.commit_index,
            "replica {i} fell behind leader commit_index"
        );
        assert!(
            dbs[i].custom_tables().resolve_table_name("priv").is_some(),
            "replica {i} should retain table priv"
        );
        assert!(
            dbs[i]
                .list_databases()
                .iter()
                .any(|d| d.eq_ignore_ascii_case("analytics")),
            "replica {i} should retain database analytics"
        );
    }

    propose_ddl_and_wait(&router, &nodes, "INSERT INTO priv (id) VALUES (1)", Some("a"));
    for (i, db) in dbs.iter().enumerate() {
        assert_eq!(query_count(db, "priv"), 1, "replica {i} owner insert");
    }

    // Subsequent insert replicates cleanly to all 3 replicas.
    let ins_receipt = router
        .propose_custom_rows_quorum(
            0,
            "t_after".into(),
            make_rows_json(3),
            None,
            Duration::from_secs(5),
        )
        .expect("subsequent insert into t_after");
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
fn test_statement_rights_unchanged_writer_paths_and_follower_not_leader() {
    let (dir, nodes, dbs, router) =
        spawn_three_node_shard_with_router("stmt_rights_unchanged_and_follower");

    const WRITER_KEY: &str = "k-stmt-rights-writer-2";
    const OWNER_KEY: &str = "k-stmt-rights-owner-2";
    const ADMIN_KEY: &str = "k-stmt-rights-admin-2";

    for sql in [
        format!("CREATE ROLE w WRITE API_KEY '{WRITER_KEY}'"),
        "GRANT WRITE ON * TO w".to_string(),
        format!("CREATE ROLE a WRITE API_KEY '{OWNER_KEY}'"),
        "GRANT WRITE ON * TO a".to_string(),
        format!("CREATE ROLE adm SUPERUSER WRITE API_KEY '{ADMIN_KEY}'"),
        "CREATE DATABASE analytics".to_string(),
        "CREATE TABLE t_after (id Int64) ENGINE = MergeTree ORDER BY id".to_string(),
    ] {
        propose_ddl_and_wait(&router, &nodes, &sql, None);
    }
    propose_ddl_and_wait(
        &router,
        &nodes,
        "CREATE TABLE priv (id Int64) ENGINE = MergeTree ORDER BY id",
        Some("a"),
    );
    propose_ddl_and_wait(
        &router,
        &nodes,
        "CREATE TABLE mine (id Int64) ENGINE = MergeTree ORDER BY id",
        Some("w"),
    );

    // 1. Unchanged: `DROP TABLE nosuch` (without IF EXISTS) still answers "does not exist"
    //    without growing the Raft log.
    let before_log_lens: Vec<usize> = nodes
        .iter()
        .map(|n| n.shard_status(0).unwrap().log_len)
        .collect();
    let nf_ddl = router
        .propose_ddl_quorum(
            0,
            "DROP TABLE nosuch".into(),
            Some("w".into()),
            Duration::from_secs(5),
        )
        .expect_err("DROP TABLE nosuch must return NotFound");
    match nf_ddl {
        DbError::NotFound(msg) => {
            assert!(
                msg.contains("does not exist"),
                "expected 'does not exist' for DROP TABLE nosuch, got {msg:?}"
            );
        }
        other => panic!("expected NotFound for DROP TABLE nosuch, got {other:?}"),
    }
    let nf_http = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            &query_body("DROP TABLE nosuch"),
            BTreeMap::new(),
            Some(WRITER_KEY.into()),
            Duration::from_secs(5),
        )
        .expect_err("HTTP DROP TABLE nosuch must return NotFound");
    match nf_http {
        DbError::NotFound(msg) => {
            assert!(
                msg.contains("does not exist"),
                "expected 'does not exist' for HTTP DROP TABLE nosuch, got {msg:?}"
            );
        }
        other => panic!("expected NotFound for HTTP DROP TABLE nosuch, got {other:?}"),
    }
    for (i, node) in nodes.iter().enumerate() {
        assert_eq!(
            node.shard_status(0).unwrap().log_len,
            before_log_lens[i],
            "replica {i} log grew on DROP TABLE nosuch"
        );
    }

    // 2. Unchanged: `DROP TABLE IF EXISTS analytics.nosuch` and `DROP TABLE IF EXISTS analytics.priv`
    //    (where `priv` lives in `default`) answer OK without disturbing `default.priv`.
    for sql in [
        "DROP TABLE IF EXISTS analytics.nosuch",
        "DROP TABLE IF EXISTS analytics.priv",
    ] {
        let ddl_receipt = router
            .propose_ddl_quorum(0, sql.into(), Some("w".into()), Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("`{sql}` (ExecuteDdl) must answer OK, got {e:?}"));
        wait_all_replicas_applied(&nodes, ddl_receipt.index, Duration::from_secs(5));

        let http_receipt = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                "/api/v1/query".into(),
                String::new(),
                &query_body(sql),
                BTreeMap::new(),
                Some(WRITER_KEY.into()),
                Duration::from_secs(5),
            )
            .unwrap_or_else(|e| panic!("`{sql}` (HTTP) must answer OK, got {e:?}"));
        assert_eq!(http_receipt.http_status, Some(200));
        wait_all_replicas_applied(&nodes, http_receipt.index, Duration::from_secs(5));
    }
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            db.custom_tables().resolve_table_name("priv").is_some(),
            "replica {i} should keep default.priv intact"
        );
    }

    // 3. Unchanged: `ALTER TABLE spans DELETE WHERE ...` answers OK for `w`, and
    //    `ALTER TABLE spans REMOVE TTL` still succeeds for an admin over both ExecuteDdl and HTTP.
    let del_receipt = router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE spans DELETE WHERE name = 'nonexistent_span'".into(),
            Some("w".into()),
            Duration::from_secs(5),
        )
        .expect("ALTER TABLE spans DELETE WHERE must keep answering OK");
    wait_all_replicas_applied(&nodes, del_receipt.index, Duration::from_secs(5));
    let admin_ttl_ddl = router
        .propose_ddl_quorum(
            0,
            "ALTER TABLE spans REMOVE TTL".into(),
            Some("adm".into()),
            Duration::from_secs(5),
        )
        .expect("admin ALTER TABLE spans REMOVE TTL (ExecuteDdl) must succeed");
    wait_all_replicas_applied(&nodes, admin_ttl_ddl.index, Duration::from_secs(5));
    let admin_ttl_http = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            &query_body("ALTER TABLE spans REMOVE TTL"),
            BTreeMap::new(),
            Some(ADMIN_KEY.into()),
            Duration::from_secs(5),
        )
        .expect("admin ALTER TABLE spans REMOVE TTL (HTTP) must succeed");
    assert_eq!(admin_ttl_http.http_status, Some(200));
    wait_all_replicas_applied(&nodes, admin_ttl_http.index, Duration::from_secs(5));

    // 4. Unchanged: `DROP TABLE IF EXISTS MINE` drops `w`'s own table `mine`.
    let drop_mine_receipt = router
        .propose_ddl_quorum(
            0,
            "DROP TABLE IF EXISTS MINE".into(),
            Some("w".into()),
            Duration::from_secs(5),
        )
        .expect("DROP TABLE IF EXISTS MINE must drop caller's own table");
    wait_all_replicas_applied(&nodes, drop_mine_receipt.index, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(
            db.custom_tables().resolve_table_name("mine").is_none(),
            "replica {i} should have dropped table mine"
        );
    }

    // 5. Case 1 sent to a follower is refused with NotLeader by the early leadership check
    //    before pre-checking. The `leader_ready_for_catalog_check()` gate around
    //    `pre_check_statement_rights` is for a server that loses leadership between that early
    //    check and pre-check or has not yet applied an earlier schema change, not why a follower
    //    answers NotLeader.
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(5));
    let follower_idx = (0..3)
        .filter(|&i| i != leader_idx)
        .find(|&i| {
            nodes[i]
                .shard_status(0)
                .map(|s| s.role == RaftRole::Follower)
                .unwrap_or(false)
        })
        .expect("cluster must have an active follower");

    let case1_ddl_cmd =
        MultiRaftCmd::execute_ddl(0, "DROP TABLE IF EXISTS nosuch".into(), Some("w".into()));
    let follower_group = nodes[follower_idx].shard_group(0).expect("follower group");
    let local_res = follower_group
        .propose_cmd_local(case1_ddl_cmd.clone(), None)
        .expect("follower local propose must not return permission error");
    match local_res {
        Err(nl) => {
            assert_eq!(nl.shard_id, 0);
            assert_eq!(nl.to_json().get("not_leader"), Some(&JsonValue::Bool(true)));
        }
        Ok(appended) => panic!("follower must not append ExecuteDdl: {appended:?}"),
    }

    let transport = MultiRaftTransport::new(None, "localhost");
    let rpc_ddl_res = transport
        .send_propose(
            nodes[follower_idx].addr(),
            0,
            &case1_ddl_cmd,
            None,
            Duration::from_secs(5),
        )
        .expect("follower RPC propose for ExecuteDdl must return NotLeader");
    assert!(
        matches!(rpc_ddl_res, ProposeOutcome::NotLeader(_)),
        "expected ProposeOutcome::NotLeader for ExecuteDdl, got {rpc_ddl_res:?}"
    );

    let case1_http_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: base64_encode(&query_body("DROP TABLE IF EXISTS nosuch")),
        headers: BTreeMap::new(),
        auth_token: Some(WRITER_KEY.into()),
        principal: None,
    };
    let rpc_http_res = transport
        .send_propose(
            nodes[follower_idx].addr(),
            0,
            &case1_http_cmd,
            None,
            Duration::from_secs(5),
        )
        .expect("follower RPC propose for HTTP write must return NotLeader");
    assert!(
        matches!(rpc_http_res, ProposeOutcome::NotLeader(_)),
        "expected ProposeOutcome::NotLeader for HTTP write, got {rpc_http_res:?}"
    );

    // Subsequent insert still reaches all 3 replicas with zero halted replicas.
    let ins_receipt = router
        .propose_custom_rows_quorum(
            0,
            "t_after".into(),
            make_rows_json(2),
            None,
            Duration::from_secs(5),
        )
        .expect("subsequent insert into t_after");
    wait_all_replicas_applied(&nodes, ins_receipt.index, Duration::from_secs(5));
    for (i, db) in dbs.iter().enumerate() {
        assert!(!db.is_multi_raft_apply_halted(), "replica {i} halted");
        assert_eq!(query_count(db, "t_after"), 2, "replica {i} row count");
    }

    for n in &nodes {
        n.stop();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_catalog_drops_append_one_entry_and_replay_cached_alert_receipts() {
    let (dir, nodes, dbs, router) = spawn_three_node_shard_with_router("catalog_drops");
    let submit = |method: &str, path: &str, body: &[u8], key: Option<&str>| {
        let mut headers = BTreeMap::new();
        if let Some(key) = key {
            headers.insert("idempotency-key".to_string(), key.to_string());
        }
        router.propose_local_http_write_quorum(
            0, method.into(), path.into(), String::new(), body, headers, None,
            Duration::from_secs(5),
        ).expect("catalog drop response")
    };
    let created = submit("POST", "/v1/namespaces", br#"{"namespace":["orders"]}"#, None);
    assert_eq!(created.http_status, Some(200));
    wait_all_replicas_applied(&nodes, created.index, Duration::from_secs(5));
    let drop_namespace = || submit("DELETE", "/v1/namespaces/orders", b"", None);
    let (first, second) = std::thread::scope(|scope| {
        let handle = scope.spawn(drop_namespace);
        let second = drop_namespace();
        (handle.join().unwrap(), second)
    });
    let mut statuses = [first.http_status, second.http_status];
    statuses.sort();
    assert_eq!(statuses, [Some(204), Some(404)]);
    wait_all_replicas_applied(&nodes, created.index + 1, Duration::from_secs(5));

    let alert = || submit(
        "POST", "/api/v1/alerts/drop",
        br#"{"name":"inactive","tenant_id":"orders","if_exists":true}"#, Some("drop-alert"),
    );
    let receipt = alert();
    assert_eq!(receipt.index, created.index + 2);
    assert_eq!(receipt.http_status, Some(200));
    let repeated = alert();
    assert_eq!(repeated.index, receipt.index);
    assert_eq!(repeated.http_body_b64, receipt.http_body_b64);
    wait_all_replicas_applied(&nodes, receipt.index, Duration::from_secs(5));
    for (node, db) in nodes.iter().zip(&dbs) {
        assert_eq!(node.shard_status(0).unwrap().commit_index, receipt.index);
        assert_eq!(db.iceberg_catalog().get_namespace("orders").0, 404);
        assert!(!db.is_multi_raft_apply_halted());
    }

    // A repeated request keeps its cached reply after its target is gone; a new one gets 404.
    for (path, body) in [
        ("/v1/namespaces", br#"{"namespace":["lake"]}"#.as_slice()),
        ("/v1/namespaces/lake/tables", br#"{"name":"t"}"#),
        (
            "/v1/namespaces/lake/tables/t",
            br#"{"updates":[{"action":"add-snapshot","snapshot":{"snapshot-id":1,"timestamp-ms":1000,"summary":{"operation":"append"},"manifest-list":"s3://b/m1.avro","schema-id":0}}]}"#,
        ),
    ] {
        assert_eq!(submit("POST", path, body, None).http_status, Some(200), "{path}");
    }
    let set_ref = |key: &str| submit(
        "POST", "/api/v1/iceberg/v1/namespaces/lake/tables/t/refs",
        br#"{"ref_name":"b","snapshot_id":1}"#, Some(key),
    );
    let stored = set_ref("ref-1");
    assert_eq!(stored.http_status, Some(200));
    let dropped = submit("DELETE", "/v1/namespaces/lake/tables/t", b"", None);
    assert_eq!(dropped.http_status, Some(204));
    let repeated = set_ref("ref-1");
    assert_eq!(repeated.index, stored.index);
    assert_eq!(repeated.http_body_b64, stored.http_body_b64);
    assert_eq!(set_ref("ref-2").http_status, Some(404));
    wait_all_replicas_applied(&nodes, dropped.index, Duration::from_secs(5));
    for (node, db) in nodes.iter().zip(&dbs) {
        assert_eq!(node.shard_status(0).unwrap().commit_index, dropped.index);
        assert!(!db.is_multi_raft_apply_halted());
    }
    for node in &nodes {
        node.stop();
    }
    let _ = std::fs::remove_dir_all(dir);
}
