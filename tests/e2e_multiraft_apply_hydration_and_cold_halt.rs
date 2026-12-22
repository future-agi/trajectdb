//! Regression tests for Multi-Raft replicated-apply span hydration and detached cold segments:
//!
//! 1. Replicated `DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM spans WHERE output_text LIKE ...)`
//!    with a missing local payload chunk on proposer-only or follower-only must halt apply with a
//!    sanitized `Storage` error (never leaking chunk hex hashes or paths), never diverge, and
//!    converge identically once the chunk store is restored.
//! 2. Replicated `CREATE MATERIALIZED VIEW ... POPULATE`, materialized snapshot `CREATE MATERIALIZED VIEW ... AS SELECT`,
//!    and SELECT-backed DML over `spans` with a missing local payload chunk on proposer-only or
//!    follower-only must halt apply with a sanitized `Storage` error and converge once restored.
//! 3. Replicated `DELETE FROM spans` over detached cold segments on proposer-only or follower-only
//!    must halt apply with `Storage` (never recording `InvalidArgument` and silently skipping the
//!    delete) and converge once the cold object store is attached.
//! 4. Deterministic content hydration errors identical on every replica (such as a valid
//!    Merkle-DAG message chunk whose payload is malformed JSON) must be recorded as deterministic
//!    apply errors without halting the shard so subsequent committed writes keep applying.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{
    encode_apply_level_state, APPLY_LEVEL_MAX, APPLY_LEVEL_STATE_FILE,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;

/// Target apply level adopting replicated node-local hydration and detached-cold-segment halts.
const HALT_APPLY_LEVEL: u32 = APPLY_LEVEL_MAX + 1;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_mr_hyd_cold_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn contains_hex64(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 64 {
        return false;
    }
    let mut run = 0usize;
    for &b in bytes {
        if b.is_ascii_hexdigit() {
            run += 1;
            if run >= 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

fn retry_fs_op<F>(label: &str, mut op: F)
where
    F: FnMut() -> std::io::Result<()>,
{
    let mut last_err = None;
    for _ in 0..60 {
        match op() {
            Ok(()) => return,
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("{label}: {last_err:?}");
}

fn move_dir_aside(src: &Path, dst: &Path) {
    retry_fs_op("move chunks directory aside", || {
        if dst.exists() {
            fs::remove_dir_all(dst)?;
        }
        fs::rename(src, dst)
    });
}

fn restore_dir_from_backup(backup: &Path, dst: &Path) {
    retry_fs_op("restore chunks directory from backup", || {
        if dst.exists() {
            fs::remove_dir_all(dst)?;
        }
        fs::rename(backup, dst)
    });
}

fn open_db_with_retry(mut make_cfg: impl FnMut() -> DbConfig) -> Arc<TrajectDb> {
    let mut last_err = None;
    for _ in 0..60 {
        match TrajectDb::open(make_cfg()) {
            Ok(db) => return Arc::new(db),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("failed to open replica db after retries: {last_err:?}");
}

fn peer_map_from_addrs(addrs: &[String], self_idx: usize) -> HashMap<u64, String> {
    addrs
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != self_idx)
        .map(|(i, addr)| ((i + 1) as u64, addr.clone()))
        .collect()
}

fn wait_for_shard_leader(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    shard_id: u32,
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, slot) in nodes.iter().enumerate() {
            let Some(n) = slot else {
                continue;
            };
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

fn spawn_with_retry(cfg: MultiRaftNodeConfig) -> Arc<MultiRaftClusterNode> {
    let mut last_err = None;
    for _ in 0..40 {
        match MultiRaftClusterNode::spawn(cfg.clone()) {
            Ok(n) => return n,
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    panic!("failed to spawn MultiRaftClusterNode: {last_err:?}");
}

type ClusterNodes = Vec<Option<Arc<MultiRaftClusterNode>>>;
type ClusterDbs = Vec<Option<Arc<TrajectDb>>>;

fn write_shard_apply_level(node_data_dir: &Path, shard_id: u32, level: u32) {
    let persist_dir = node_data_dir
        .join("multi_raft")
        .join(format!("shard_{shard_id}"));
    fs::create_dir_all(&persist_dir).expect("create shard persist dir");
    fs::write(
        persist_dir.join(APPLY_LEVEL_STATE_FILE),
        encode_apply_level_state(level),
    )
    .expect("write apply_level.state");
}

fn attach_shard_at_halt_level(
    node: &Arc<MultiRaftClusterNode>,
    node_data_dir: &Path,
    peers: HashMap<u64, String>,
    db: Arc<TrajectDb>,
    heartbeat_ms: u64,
    election_timeout_ms: u64,
) {
    let mut scfg = ShardRaftConfig::new(
        0,
        node.node_id(),
        node.addr().to_string(),
        peers,
        node_data_dir,
        db,
    );
    scfg.heartbeat_ms = heartbeat_ms;
    scfg.election_timeout_ms = election_timeout_ms;
    scfg.apply_level_max_override = Some(HALT_APPLY_LEVEL);
    node.add_shard_with_config(scfg).expect("add shard 0");
}

fn spawn_three_node_cluster(
    dir: &Path,
    db_cfgs: Vec<DbConfig>,
) -> (ClusterNodes, ClusterDbs, Vec<String>) {
    assert_eq!(db_cfgs.len(), 3);
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::with_capacity(3);
    let mut addrs: Vec<String> = Vec::with_capacity(3);
    for i in 0..3usize {
        let node_id = (i + 1) as u64;
        let node_dir = dir.join(format!("node_{node_id}"));
        write_shard_apply_level(&node_dir, 0, HALT_APPLY_LEVEL);
        let mut cfg = MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", &node_dir);
        cfg.heartbeat_ms = 35;
        // Node 1 elects quickly so proposer-missing vs follower-missing roles are deterministic.
        cfg.election_timeout_ms = if i == 0 { 160 } else { 3_000 };
        let node = MultiRaftClusterNode::spawn(cfg).expect("spawn cluster node");
        addrs.push(node.addr().to_string());
        nodes.push(Some(node));
    }
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::with_capacity(3);
    for (i, cfg) in db_cfgs.into_iter().enumerate() {
        let db = Arc::new(TrajectDb::open(cfg).expect("open replica db"));
        let peers = peer_map_from_addrs(&addrs, i);
        let node_dir = dir.join(format!("node_{}", i + 1));
        attach_shard_at_halt_level(
            nodes[i].as_ref().unwrap(),
            &node_dir,
            peers,
            db.clone(),
            35,
            if i == 0 { 160 } else { 3_000 },
        );
        dbs.push(Some(db));
    }
    (nodes, dbs, addrs)
}

fn stop_all_nodes(
    nodes: &mut [Option<Arc<MultiRaftClusterNode>>],
    dbs: &mut [Option<Arc<TrajectDb>>],
) {
    for slot in nodes.iter_mut() {
        if let Some(n) = slot.take() {
            n.stop();
        }
    }
    for slot in dbs.iter_mut() {
        let _ = slot.take();
    }
}

fn assert_halted_with_sanitized_storage_error(
    node: &MultiRaftClusterNode,
    db: &TrajectDb,
    target_idx: u64,
    dir: &Path,
    label: &str,
) {
    let dir_str = dir.to_string_lossy().to_string();
    let halt_deadline = Instant::now() + Duration::from_secs(10);
    let err_msg = loop {
        let st = node.shard_status(0).expect("shard status");
        assert!(
            st.last_applied < target_idx,
            "{label}: replica silently advanced last_applied={} >= target_idx={} (last_apply_error={:?})",
            st.last_applied,
            target_idx,
            st.last_apply_error
        );
        if db.is_multi_raft_apply_halted()
            && let Some(err) = st.last_apply_error
        {
            break err;
        }
        assert!(
            Instant::now() < halt_deadline,
            "{label}: timed out waiting for replica to halt on target_idx={target_idx} (halted={}, last_apply_error={:?})",
            db.is_multi_raft_apply_halted(),
            st.last_apply_error
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    // Confirm the replica remains halted and does not subsequently advance past target_idx.
    let hold_until = Instant::now() + Duration::from_millis(400);
    while Instant::now() < hold_until {
        let st = node.shard_status(0).expect("shard status");
        assert!(
            st.last_applied < target_idx,
            "{label}: halted replica advanced last_applied={} >= target_idx={}",
            st.last_applied,
            target_idx
        );
        assert!(
            db.is_multi_raft_apply_halted(),
            "{label}: replica cleared multi_raft_apply_halted before data was restored"
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let low = err_msg.to_ascii_lowercase();
    assert!(
        low.contains("storage error:"),
        "{label}: expected halting Storage error in last_apply_error, got: {err_msg}"
    );
    assert!(
        !contains_hex64(&err_msg),
        "{label}: last_apply_error must never leak chunk hex hashes: {err_msg}"
    );
    assert!(
        !err_msg.contains(&dir_str),
        "{label}: last_apply_error must never leak local filesystem paths: {err_msg}"
    );
}

fn wait_for_applied(node: &MultiRaftClusterNode, target_idx: u64, timeout: Duration, label: &str) {
    let deadline = Instant::now() + timeout;
    loop {
        let st = node.shard_status(0).expect("shard status");
        if st.last_applied >= target_idx {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{label}: timed out waiting for last_applied >= {target_idx} (got {}, err={:?})",
            st.last_applied,
            st.last_apply_error
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn seed_payload_spans(dir: &Path, create_target_table: bool) -> Vec<PathBuf> {
    let base_ns = 1_700_000_000_000_000_000u64;
    let spans = vec![
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u1".into(),
            model: "gpt-4o".into(),
            name: "victim".into(),
            output_text: "alpha_secret_needle payload body".into(),
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            ..Span::default()
        },
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u2".into(),
            model: "claude".into(),
            name: "survivor".into(),
            output_text: "benign_keep payload body".into(),
            start_ns: base_ns + 2_000,
            end_ns: base_ns + 3_000,
            ..Span::default()
        },
    ];
    let mut db_dirs = Vec::with_capacity(3);
    for i in 0..3usize {
        let db_dir = dir.join(format!("db_n{}", i + 1));
        {
            let db = TrajectDb::open(DbConfig::new(&db_dir)).expect("open seed db");
            db.ingest_spans(spans.clone()).expect("ingest seed spans");
            if create_target_table {
                db.query(
                    "CREATE TABLE target_counts (id Int64, cnt Int64) ENGINE = MergeTree ORDER BY id",
                )
                .expect("create target_counts");
                db.query("INSERT INTO target_counts VALUES (1, 0)")
                    .expect("seed target_counts");
            }
            db.flush().expect("flush seed db");
        }
        db_dirs.push(db_dir);
    }
    db_dirs
}

fn seed_promoted_and_payload_spans(dir: &Path) -> Vec<PathBuf> {
    let base_ns = 1_700_000_000_000_000_000u64;
    let mut victim_policy = BTreeMap::new();
    victim_policy.insert("name".to_string(), JsonValue::String("block_pii".into()));
    victim_policy.insert("pad".to_string(), JsonValue::String("g".repeat(3000)));
    let mut victim_attrs = BTreeMap::new();
    victim_attrs.insert(
        "prompt_name".to_string(),
        JsonValue::String(format!("prompt_v2_{}", "p".repeat(3000))),
    );
    victim_attrs.insert(
        "guardrail_policy".to_string(),
        JsonValue::Object(victim_policy),
    );
    let mut survivor_policy = BTreeMap::new();
    survivor_policy.insert("name".to_string(), JsonValue::String("allow_all".into()));
    survivor_policy.insert("pad".to_string(), JsonValue::String("h".repeat(3000)));
    let mut survivor_attrs = BTreeMap::new();
    survivor_attrs.insert(
        "prompt_name".to_string(),
        JsonValue::String(format!("prompt_v1_{}", "q".repeat(3000))),
    );
    survivor_attrs.insert(
        "guardrail_policy".to_string(),
        JsonValue::Object(survivor_policy),
    );
    let spans = vec![
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u1".into(),
            model: "gpt-4o".into(),
            name: "victim".into(),
            output_text: "alpha_secret_needle payload body".into(),
            attributes: victim_attrs,
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            ..Span::default()
        },
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "u2".into(),
            model: "claude".into(),
            name: "survivor".into(),
            output_text: "benign_keep payload body".into(),
            attributes: survivor_attrs,
            start_ns: base_ns + 2_000,
            end_ns: base_ns + 3_000,
            ..Span::default()
        },
    ];
    let mut db_dirs = Vec::with_capacity(3);
    for i in 0..3usize {
        let db_dir = dir.join(format!("db_n{}", i + 1));
        {
            let db = TrajectDb::open(DbConfig::new(&db_dir)).expect("open seed db");
            db.ingest_spans(spans.clone()).expect("ingest seed spans");
            db.flush().expect("flush seed db");
        }
        db_dirs.push(db_dir);
    }
    db_dirs
}

fn span_names_sorted(db: &TrajectDb) -> Vec<String> {
    db.query("SELECT name FROM spans ORDER BY name")
        .expect("query span names")
        .rows
        .into_iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
        .collect()
}

fn query_i64(db: &TrajectDb, sql: &str) -> i64 {
    let res = db.query(sql).expect("query scalar i64");
    match &res.rows[0][0] {
        JsonValue::Int(n) => *n,
        JsonValue::Float(f) => *f as i64,
        other => panic!("unexpected scalar result for `{sql}`: {other:?}"),
    }
}

fn restart_replica_with_restored_chunks(
    dir: &Path,
    db_dirs: &[PathBuf],
    addrs: &[String],
    nodes: &mut [Option<Arc<MultiRaftClusterNode>>],
    dbs: &mut [Option<Arc<TrajectDb>>],
    replica_idx: usize,
) {
    if let Some(n) = nodes[replica_idx].take() {
        n.stop();
    }
    let _ = dbs[replica_idx].take();

    let chunks_dir = db_dirs[replica_idx].join("chunks");
    let chunks_bak = db_dirs[replica_idx].join("chunks.bak");
    restore_dir_from_backup(&chunks_bak, &chunks_dir);

    let db = open_db_with_retry(|| DbConfig::new(&db_dirs[replica_idx]));
    let node_id = (replica_idx + 1) as u64;
    let node_dir = dir.join(format!("node_{node_id}"));
    let mut cfg = MultiRaftNodeConfig::new(node_id, &addrs[replica_idx], &node_dir);
    cfg.heartbeat_ms = 35;
    cfg.election_timeout_ms = 300;
    let node = spawn_with_retry(cfg);
    let peers = peer_map_from_addrs(addrs, replica_idx);
    attach_shard_at_halt_level(&node, &node_dir, peers, db.clone(), 35, 300);
    nodes[replica_idx] = Some(node);
    dbs[replica_idx] = Some(db);
}

fn seed_detached_cold_cluster(
    dir: &Path,
    detached_replica_idx: usize,
) -> (Vec<Arc<dyn ObjectStore>>, ClusterNodes, ClusterDbs) {
    let old_ns = 1_700_000_000_000_000_000u64;
    let cold_span = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "u-cold".into(),
        model: "gpt-4o".into(),
        name: "cold_victim".into(),
        start_ns: old_ns,
        end_ns: old_ns + 1_000,
        ..Span::default()
    };
    let mut colds: Vec<Arc<dyn ObjectStore>> = Vec::with_capacity(3);
    let mut db_cfgs: Vec<DbConfig> = Vec::with_capacity(3);
    for i in 0..3usize {
        let cold: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let db_dir = dir.join(format!("db_n{}", i + 1));
        {
            let mut cfg = DbConfig::new(&db_dir);
            cfg.cold_store = Some(cold.clone());
            let db = TrajectDb::open(cfg).expect("open cold seed db");
            db.ingest_span(cold_span.clone()).expect("ingest cold span");
            db.flush().expect("flush cold span");
            db.set_retention_policy(RetentionPolicy {
                policy_id: "detached_cold_delete".into(),
                warm_after_secs: Some(60),
                cold_after_secs: Some(3_600),
                tape_after_secs: None,
                expire_after_secs: None,
                keep_eval_scores_forever: true,
                created_ns: old_ns,
                rules: Vec::new(),
            })
            .expect("set retention policy");
            let moved = db
                .apply_retention(None, None, Some(old_ns + 7_200 * 1_000_000_000))
                .expect("apply cold retention");
            assert_eq!(moved.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
        }
        let mut reopen_cfg = DbConfig::new(&db_dir);
        if i != detached_replica_idx {
            reopen_cfg.cold_store = Some(cold.clone());
        }
        db_cfgs.push(reopen_cfg);
        colds.push(cold);
    }
    let (nodes, dbs, _addrs) = spawn_three_node_cluster(dir, db_cfgs);
    (colds, nodes, dbs)
}

#[test]
fn test_replicated_delete_payload_subquery_missing_chunk_on_proposer_halts_and_converges() {
    let dir = make_temp_dir("del_subquery_proposer");
    let db_dirs = seed_payload_spans(&dir, false);
    move_dir_aside(&db_dirs[0].join("chunks"), &db_dirs[0].join("chunks.bak"));

    let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
    let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "node 1 must win initial leadership");

    let sql = "DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM spans WHERE output_text LIKE '%alpha_secret_needle%')";
    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let (idx, term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        .expect("propose delete subquery")
        .expect("leader accepted proposal");
    let wait_res = leader_group.wait_for_commit(idx, term, 1, Duration::from_millis(800));
    assert!(
        !matches!(
            wait_res,
            Ok(_) | Err(DbError::NotFound(_)) | Err(DbError::InvalidArgument(_))
        ),
        "proposer must halt rather than record NotFound/InvalidArgument: {wait_res:?}"
    );

    // Healthy followers apply the committed DELETE.
    for f in [1usize, 2] {
        wait_for_applied(
            nodes[f].as_ref().unwrap(),
            idx,
            Duration::from_secs(15),
            "healthy follower",
        );
        assert_eq!(span_names_sorted(dbs[f].as_ref().unwrap()), vec!["survivor"]);
    }

    // Broken proposer halts with sanitized Storage error and does NOT advance last_applied.
    assert_halted_with_sanitized_storage_error(
        nodes[0].as_ref().unwrap(),
        dbs[0].as_ref().unwrap(),
        idx,
        &dir,
        "proposer missing chunk (DELETE payload subquery)",
    );

    // Drop the cached shard handle so the old replica's Arc<TrajectDb> releases its dir lock.
    drop(leader_group);

    // Restore proposer chunks and reopen: apply completes and all 3 replicas converge.
    restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 0);
    wait_for_applied(
        nodes[0].as_ref().unwrap(),
        idx,
        Duration::from_secs(15),
        "restored proposer",
    );
    assert!(!dbs[0].as_ref().unwrap().is_multi_raft_apply_halted());
    for (i, db) in dbs.iter().enumerate().take(3) {
        assert_eq!(
            span_names_sorted(db.as_ref().unwrap()),
            vec!["survivor"],
            "replica {i} must converge to identical rows"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_delete_payload_subquery_missing_chunk_on_follower_halts_and_converges() {
    let dir = make_temp_dir("del_subquery_follower");
    let db_dirs = seed_payload_spans(&dir, false);
    move_dir_aside(&db_dirs[2].join("chunks"), &db_dirs[2].join("chunks.bak"));

    let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
    let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "healthy node 1 must win initial leadership");

    let sql = "DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM spans WHERE output_text LIKE '%alpha_secret_needle%')";
    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let (idx, term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        .expect("propose delete subquery")
        .expect("leader accepted proposal");
    leader_group
        .wait_for_commit(idx, term, 1, Duration::from_secs(15))
        .expect("healthy leader commits delete subquery");
    drop(leader_group);

    wait_for_applied(
        nodes[1].as_ref().unwrap(),
        idx,
        Duration::from_secs(15),
        "healthy follower",
    );
    assert_eq!(span_names_sorted(dbs[0].as_ref().unwrap()), vec!["survivor"]);
    assert_eq!(span_names_sorted(dbs[1].as_ref().unwrap()), vec!["survivor"]);

    assert_halted_with_sanitized_storage_error(
        nodes[2].as_ref().unwrap(),
        dbs[2].as_ref().unwrap(),
        idx,
        &dir,
        "follower missing chunk (DELETE payload subquery)",
    );

    restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 2);
    wait_for_applied(
        nodes[2].as_ref().unwrap(),
        idx,
        Duration::from_secs(15),
        "restored follower",
    );
    assert!(!dbs[2].as_ref().unwrap().is_multi_raft_apply_halted());
    for (i, db) in dbs.iter().enumerate().take(3) {
        assert_eq!(
            span_names_sorted(db.as_ref().unwrap()),
            vec!["survivor"],
            "replica {i} must converge to identical rows"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_mv_populate_and_select_dml_missing_chunk_on_proposer_halts_and_converges() {
    for (tag, sql, check_sql, expected) in [
        (
            "mv_pop_proposer",
            "CREATE MATERIALIZED VIEW mv_pop TO mv_pop_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model",
            "SELECT countMerge(c) FROM mv_pop_t",
            2i64,
        ),
        (
            "mv_snap_proposer",
            "CREATE MATERIALIZED VIEW mv_snap AS SELECT name, output_text FROM spans WHERE output_text LIKE '%alpha_secret_needle%'",
            "SELECT count() FROM mv_snap",
            1i64,
        ),
        (
            "update_sel_proposer",
            "UPDATE target_counts SET cnt = (SELECT count() FROM spans WHERE output_text LIKE '%alpha_secret_needle%') WHERE id = 1",
            "SELECT cnt FROM target_counts WHERE id = 1",
            1i64,
        ),
    ] {
        let dir = make_temp_dir(tag);
        let db_dirs = seed_payload_spans(&dir, true);
        move_dir_aside(&db_dirs[0].join("chunks"), &db_dirs[0].join("chunks.bak"));

        let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
        let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
        let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
        assert_eq!(leader_idx, 0, "{tag}: node 1 must win initial leadership");

        let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
        let (idx, term, _) = leader_group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            .expect("propose ddl")
            .expect("leader accepted proposal");
        let wait_res = leader_group.wait_for_commit(idx, term, 1, Duration::from_millis(800));
        assert!(
            !matches!(
                wait_res,
                Ok(_) | Err(DbError::NotFound(_)) | Err(DbError::InvalidArgument(_))
            ),
            "{tag}: proposer must halt rather than record NotFound/InvalidArgument: {wait_res:?}"
        );

        for f in [1usize, 2] {
            wait_for_applied(nodes[f].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
            assert_eq!(query_i64(dbs[f].as_ref().unwrap(), check_sql), expected);
        }

        assert_halted_with_sanitized_storage_error(
            nodes[0].as_ref().unwrap(),
            dbs[0].as_ref().unwrap(),
            idx,
            &dir,
            tag,
        );

        drop(leader_group);
        restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 0);
        wait_for_applied(nodes[0].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
        assert!(!dbs[0].as_ref().unwrap().is_multi_raft_apply_halted());
        for (i, db) in dbs.iter().enumerate().take(3) {
            assert_eq!(
                query_i64(db.as_ref().unwrap(), check_sql),
                expected,
                "{tag}: replica {i} must converge to identical rows"
            );
        }

        stop_all_nodes(&mut nodes, &mut dbs);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_replicated_mv_populate_and_select_dml_missing_chunk_on_follower_halts_and_converges() {
    let dir = make_temp_dir("mv_pop_and_select_follower");
    let db_dirs = seed_payload_spans(&dir, true);
    move_dir_aside(&db_dirs[2].join("chunks"), &db_dirs[2].join("chunks.bak"));

    let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
    let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "healthy node 1 must win initial leadership");

    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let stmts = [
        "CREATE MATERIALIZED VIEW mv_pop TO mv_pop_t POPULATE AS SELECT model, countState() AS c FROM spans GROUP BY model",
        "CREATE MATERIALIZED VIEW mv_snap AS SELECT name, output_text FROM spans WHERE output_text LIKE '%alpha_secret_needle%'",
        "UPDATE target_counts SET cnt = (SELECT count() FROM spans WHERE output_text LIKE '%alpha_secret_needle%') WHERE id = 1",
    ];
    let mut first_idx = 0u64;
    let mut last_idx = 0u64;
    for (i, sql) in stmts.iter().enumerate() {
        let (idx, term, _) = leader_group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, (*sql).to_string(), None), None)
            .expect("propose ddl")
            .expect("leader accepted proposal");
        leader_group
            .wait_for_commit(idx, term, 1, Duration::from_secs(15))
            .expect("healthy leader commits statement");
        if i == 0 {
            first_idx = idx;
        }
        last_idx = idx;
    }
    drop(leader_group);

    wait_for_applied(
        nodes[1].as_ref().unwrap(),
        last_idx,
        Duration::from_secs(15),
        "healthy follower",
    );
    assert_halted_with_sanitized_storage_error(
        nodes[2].as_ref().unwrap(),
        dbs[2].as_ref().unwrap(),
        first_idx,
        &dir,
        "follower missing chunk (MV POPULATE + SELECT DML)",
    );

    restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 2);
    wait_for_applied(
        nodes[2].as_ref().unwrap(),
        last_idx,
        Duration::from_secs(15),
        "restored follower",
    );
    assert!(!dbs[2].as_ref().unwrap().is_multi_raft_apply_halted());
    for db in dbs.iter().take(3) {
        let db = db.as_ref().unwrap();
        assert_eq!(query_i64(db, "SELECT countMerge(c) FROM mv_pop_t"), 2);
        assert_eq!(query_i64(db, "SELECT count() FROM mv_snap"), 1);
        assert_eq!(query_i64(db, "SELECT cnt FROM target_counts WHERE id = 1"), 1);
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_span_delete_detached_cold_on_proposer_halts_and_converges() {
    let dir = make_temp_dir("span_del_cold_proposer");
    let (colds, mut nodes, mut dbs) = seed_detached_cold_cluster(&dir, 0);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "node 1 must win initial leadership");

    let sql = "DELETE FROM spans WHERE user_id = 'u-cold'";
    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let (idx, term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        .expect("propose span delete")
        .expect("leader accepted proposal");
    let wait_res = leader_group.wait_for_commit(idx, term, 1, Duration::from_millis(800));
    drop(leader_group);
    assert!(
        !matches!(
            wait_res,
            Ok(_) | Err(DbError::NotFound(_)) | Err(DbError::InvalidArgument(_))
        ),
        "proposer must halt on detached cold segment rather than record InvalidArgument: {wait_res:?}"
    );

    for f in [1usize, 2] {
        wait_for_applied(
            nodes[f].as_ref().unwrap(),
            idx,
            Duration::from_secs(15),
            "healthy follower",
        );
        assert_eq!(query_i64(dbs[f].as_ref().unwrap(), "SELECT COUNT(*) FROM spans"), 0);
    }

    assert_halted_with_sanitized_storage_error(
        nodes[0].as_ref().unwrap(),
        dbs[0].as_ref().unwrap(),
        idx,
        &dir,
        "proposer detached cold segment (DELETE FROM spans)",
    );

    // Attach cold object store live on the halted proposer: apply resumes and converges.
    dbs[0]
        .as_ref()
        .unwrap()
        .attach_cold_object_store(colds[0].clone())
        .expect("attach cold store on proposer");
    wait_for_applied(
        nodes[0].as_ref().unwrap(),
        idx,
        Duration::from_secs(15),
        "proposer after cold attach",
    );
    assert!(!dbs[0].as_ref().unwrap().is_multi_raft_apply_halted());
    for (i, db) in dbs.iter().enumerate().take(3) {
        assert_eq!(
            query_i64(db.as_ref().unwrap(), "SELECT COUNT(*) FROM spans"),
            0,
            "replica {i} must converge to 0 spans after cold attach"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_span_delete_detached_cold_on_follower_halts_and_converges() {
    let dir = make_temp_dir("span_del_cold_follower");
    let (colds, mut nodes, mut dbs) = seed_detached_cold_cluster(&dir, 2);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "healthy node 1 must win initial leadership");

    let sql = "DELETE FROM spans WHERE user_id = 'u-cold'";
    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let (idx, term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        .expect("propose span delete")
        .expect("leader accepted proposal");
    leader_group
        .wait_for_commit(idx, term, 1, Duration::from_secs(15))
        .expect("healthy leader commits span delete");
    drop(leader_group);

    wait_for_applied(
        nodes[1].as_ref().unwrap(),
        idx,
        Duration::from_secs(15),
        "healthy follower",
    );
    assert_eq!(query_i64(dbs[0].as_ref().unwrap(), "SELECT COUNT(*) FROM spans"), 0);
    assert_eq!(query_i64(dbs[1].as_ref().unwrap(), "SELECT COUNT(*) FROM spans"), 0);

    assert_halted_with_sanitized_storage_error(
        nodes[2].as_ref().unwrap(),
        dbs[2].as_ref().unwrap(),
        idx,
        &dir,
        "follower detached cold segment (DELETE FROM spans)",
    );

    dbs[2]
        .as_ref()
        .unwrap()
        .attach_cold_object_store(colds[2].clone())
        .expect("attach cold store on follower");
    wait_for_applied(
        nodes[2].as_ref().unwrap(),
        idx,
        Duration::from_secs(15),
        "follower after cold attach",
    );
    assert!(!dbs[2].as_ref().unwrap().is_multi_raft_apply_halted());
    for (i, db) in dbs.iter().enumerate().take(3) {
        assert_eq!(
            query_i64(db.as_ref().unwrap(), "SELECT COUNT(*) FROM spans"),
            0,
            "replica {i} must converge to 0 spans after cold attach"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_deterministic_hydration_error_records_and_keeps_applying() {
    let dir = make_temp_dir("det_hydration_error_continues");
    let base_ns = 1_700_000_000_000_000_000u64;
    let trace_id = TraceId::new_random();
    let span_id = SpanId::new_random();

    let mut db_cfgs = Vec::with_capacity(3);
    for i in 0..3usize {
        let db_dir = dir.join(format!("db_n{}", i + 1));
        let dag_head = {
            let mut merkle =
                MerkleDagStore::open(db_dir.join("chunks")).expect("open merkle store");
            let chunk_hash = merkle
                .intern_blob(b"{not valid json")
                .expect("intern malformed message json chunk");
            let node = merkle
                .put_dag_node(None, chunk_hash, 1, 1)
                .expect("put dag node");
            merkle.sync_local_only().expect("sync merkle store");
            node.node_hash
        };
        let bad_span = Span {
            trace_id,
            span_id,
            user_id: "u1".into(),
            model: "gpt-4o".into(),
            name: "bad_msg_json_span".into(),
            context_dag_head: Some(dag_head),
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            ..Span::default()
        };
        {
            let db = TrajectDb::open(DbConfig::new(&db_dir)).expect("open seed db");
            db.ingest_span(bad_span).expect("ingest bad_msg_json span");
            db.query("CREATE TABLE after_ok (id Int64) ENGINE = MergeTree ORDER BY id")
                .expect("create after_ok");
            db.flush().expect("flush seed db");
        }
        db_cfgs.push(DbConfig::new(&db_dir));
    }

    let (mut nodes, mut dbs, _addrs) = spawn_three_node_cluster(&dir, db_cfgs);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "node 1 must win initial leadership");

    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let bad_sql =
        "DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM spans WHERE input_text LIKE '%x%')";
    let (bad_idx, bad_term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, bad_sql.to_string(), None), None)
        .expect("propose deterministic bad-json delete")
        .expect("leader accepted proposal");
    let bad_res = leader_group.wait_for_commit(bad_idx, bad_term, 1, Duration::from_secs(15));
    assert!(
        matches!(bad_res, Err(DbError::Json(_))),
        "deterministic malformed-JSON hydration error must be recorded rather than halting: {bad_res:?}"
    );

    // Subsequent committed writes must continue applying on all 3 replicas without halting.
    let (ok_idx, ok_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(0, "INSERT INTO after_ok VALUES (42)".into(), None),
            None,
        )
        .expect("propose follow-up insert")
        .expect("leader accepted follow-up");
    leader_group
        .wait_for_commit(ok_idx, ok_term, 1, Duration::from_secs(15))
        .expect("follow-up insert must commit and apply cleanly");
    drop(leader_group);

    for (i, (node, db)) in nodes.iter().zip(dbs.iter()).enumerate().take(3) {
        wait_for_applied(
            node.as_ref().unwrap(),
            ok_idx,
            Duration::from_secs(15),
            "replica after deterministic hydration error",
        );
        assert!(
            !db.as_ref().unwrap().is_multi_raft_apply_halted(),
            "replica {i} must not be halted after deterministic hydration error"
        );
        assert_eq!(
            query_i64(db.as_ref().unwrap(), "SELECT id FROM after_ok"),
            42,
            "replica {i} must apply subsequent entries"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_direct_delete_promoted_attr_and_lambda_missing_chunk_on_proposer_halts_and_converges() {
    for (tag, sql) in [
        (
            "del_promoted_proposer",
            "DELETE FROM spans WHERE prompt_name LIKE '%prompt_v2_%'",
        ),
        (
            "del_lambda_proposer",
            "DELETE FROM spans WHERE arrayExists(x -> output_text LIKE x, ['%alpha_secret_needle%'])",
        ),
    ] {
        let dir = make_temp_dir(tag);
        let db_dirs = seed_promoted_and_payload_spans(&dir);
        move_dir_aside(&db_dirs[0].join("chunks"), &db_dirs[0].join("chunks.bak"));

        let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
        let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
        let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
        assert_eq!(leader_idx, 0, "{tag}: node 1 must win initial leadership");

        let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
        let (idx, term, _) = leader_group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            .expect("propose direct delete")
            .expect("leader accepted proposal");
        let wait_res = leader_group.wait_for_commit(idx, term, 1, Duration::from_millis(800));
        assert!(
            !matches!(
                wait_res,
                Ok(_) | Err(DbError::NotFound(_)) | Err(DbError::InvalidArgument(_))
            ),
            "{tag}: proposer must halt rather than swallow or record NotFound/InvalidArgument: {wait_res:?}"
        );

        for f in [1usize, 2] {
            wait_for_applied(nodes[f].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
            assert_eq!(
                span_names_sorted(dbs[f].as_ref().unwrap()),
                vec!["survivor"],
                "{tag}: healthy follower {f} must delete victim"
            );
        }

        assert_halted_with_sanitized_storage_error(
            nodes[0].as_ref().unwrap(),
            dbs[0].as_ref().unwrap(),
            idx,
            &dir,
            tag,
        );

        drop(leader_group);
        restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 0);
        wait_for_applied(nodes[0].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
        assert!(!dbs[0].as_ref().unwrap().is_multi_raft_apply_halted());
        for (i, db) in dbs.iter().enumerate().take(3) {
            assert_eq!(
                span_names_sorted(db.as_ref().unwrap()),
                vec!["survivor"],
                "{tag}: replica {i} must converge to identical rows"
            );
        }

        stop_all_nodes(&mut nodes, &mut dbs);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_replicated_direct_delete_promoted_attr_and_lambda_missing_chunk_on_follower_halts_and_converges() {
    for (tag, sql) in [
        (
            "del_promoted_follower",
            "DELETE FROM spans WHERE prompt_name LIKE '%prompt_v2_%'",
        ),
        (
            "del_lambda_follower",
            "DELETE FROM spans WHERE arrayExists(x -> output_text LIKE x, ['%alpha_secret_needle%'])",
        ),
    ] {
        let dir = make_temp_dir(tag);
        let db_dirs = seed_promoted_and_payload_spans(&dir);
        move_dir_aside(&db_dirs[2].join("chunks"), &db_dirs[2].join("chunks.bak"));

        let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
        let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
        let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
        assert_eq!(leader_idx, 0, "{tag}: healthy node 1 must win initial leadership");

        let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
        let (idx, term, _) = leader_group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            .expect("propose direct delete")
            .expect("leader accepted proposal");
        leader_group
            .wait_for_commit(idx, term, 1, Duration::from_secs(15))
            .expect("healthy leader commits direct delete");
        drop(leader_group);

        wait_for_applied(nodes[1].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
        assert_eq!(
            span_names_sorted(dbs[0].as_ref().unwrap()),
            vec!["survivor"],
            "{tag}: healthy leader must delete victim"
        );
        assert_eq!(
            span_names_sorted(dbs[1].as_ref().unwrap()),
            vec!["survivor"],
            "{tag}: healthy follower must delete victim"
        );

        assert_halted_with_sanitized_storage_error(
            nodes[2].as_ref().unwrap(),
            dbs[2].as_ref().unwrap(),
            idx,
            &dir,
            tag,
        );

        restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 2);
        wait_for_applied(nodes[2].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
        assert!(!dbs[2].as_ref().unwrap().is_multi_raft_apply_halted());
        for (i, db) in dbs.iter().enumerate().take(3) {
            assert_eq!(
                span_names_sorted(db.as_ref().unwrap()),
                vec!["survivor"],
                "{tag}: replica {i} must converge to identical rows"
            );
        }

        stop_all_nodes(&mut nodes, &mut dbs);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_replicated_direct_delete_dotted_promoted_col_missing_chunk_on_proposer_halts_and_converges() {
    let tag = "del_dotted_promoted_proposer";
    let sql = "DELETE FROM spans WHERE guardrail_policy.name = 'block_pii'";
    let dir = make_temp_dir(tag);
    let db_dirs = seed_promoted_and_payload_spans(&dir);
    move_dir_aside(&db_dirs[0].join("chunks"), &db_dirs[0].join("chunks.bak"));

    let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
    let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "{tag}: node 1 must win initial leadership");

    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let (idx, term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        .expect("propose dotted promoted direct delete")
        .expect("leader accepted proposal");
    let wait_res = leader_group.wait_for_commit(idx, term, 1, Duration::from_millis(800));
    assert!(
        !matches!(
            wait_res,
            Ok(_) | Err(DbError::NotFound(_)) | Err(DbError::InvalidArgument(_))
        ),
        "{tag}: proposer must halt rather than swallow or record NotFound/InvalidArgument: {wait_res:?}"
    );

    for f in [1usize, 2] {
        wait_for_applied(nodes[f].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
        assert_eq!(
            span_names_sorted(dbs[f].as_ref().unwrap()),
            vec!["survivor"],
            "{tag}: healthy follower {f} must delete victim"
        );
    }

    assert_halted_with_sanitized_storage_error(
        nodes[0].as_ref().unwrap(),
        dbs[0].as_ref().unwrap(),
        idx,
        &dir,
        tag,
    );

    drop(leader_group);
    restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 0);
    wait_for_applied(nodes[0].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
    assert!(!dbs[0].as_ref().unwrap().is_multi_raft_apply_halted());
    for (i, db) in dbs.iter().enumerate().take(3) {
        assert_eq!(
            span_names_sorted(db.as_ref().unwrap()),
            vec!["survivor"],
            "{tag}: replica {i} must converge to identical rows"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_replicated_direct_delete_dotted_promoted_col_missing_chunk_on_follower_halts_and_converges() {
    let tag = "del_dotted_promoted_follower";
    let sql = "DELETE FROM spans WHERE guardrail_policy.name = 'block_pii'";
    let dir = make_temp_dir(tag);
    let db_dirs = seed_promoted_and_payload_spans(&dir);
    move_dir_aside(&db_dirs[2].join("chunks"), &db_dirs[2].join("chunks.bak"));

    let db_cfgs: Vec<DbConfig> = db_dirs.iter().map(DbConfig::new).collect();
    let (mut nodes, mut dbs, addrs) = spawn_three_node_cluster(&dir, db_cfgs);
    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(15));
    assert_eq!(leader_idx, 0, "{tag}: healthy node 1 must win initial leadership");

    let leader_group = nodes[0].as_ref().unwrap().shard_group(0).unwrap();
    let (idx, term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        .expect("propose dotted promoted direct delete")
        .expect("leader accepted proposal");
    leader_group
        .wait_for_commit(idx, term, 1, Duration::from_secs(15))
        .expect("healthy leader commits dotted promoted direct delete");
    drop(leader_group);

    wait_for_applied(nodes[1].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
    assert_eq!(
        span_names_sorted(dbs[0].as_ref().unwrap()),
        vec!["survivor"],
        "{tag}: healthy leader must delete victim"
    );
    assert_eq!(
        span_names_sorted(dbs[1].as_ref().unwrap()),
        vec!["survivor"],
        "{tag}: healthy follower must delete victim"
    );

    assert_halted_with_sanitized_storage_error(
        nodes[2].as_ref().unwrap(),
        dbs[2].as_ref().unwrap(),
        idx,
        &dir,
        tag,
    );

    restart_replica_with_restored_chunks(&dir, &db_dirs, &addrs, &mut nodes, &mut dbs, 2);
    wait_for_applied(nodes[2].as_ref().unwrap(), idx, Duration::from_secs(15), tag);
    assert!(!dbs[2].as_ref().unwrap().is_multi_raft_apply_halted());
    for (i, db) in dbs.iter().enumerate().take(3) {
        assert_eq!(
            span_names_sorted(db.as_ref().unwrap()),
            vec!["survivor"],
            "{tag}: replica {i} must converge to identical rows"
        );
    }

    stop_all_nodes(&mut nodes, &mut dbs);
    let _ = fs::remove_dir_all(&dir);
}
