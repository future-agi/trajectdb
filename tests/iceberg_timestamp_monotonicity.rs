//! Regression tests verifying Apache Iceberg `TableMetadata` timestamp invariants across:
//! 1. REST `commit_table_updates` when a client clock is >60 s ahead of the server (`add-snapshot`
//!    with `timestamp-ms = now + 120_000` + `set-snapshot-ref` `main`).
//! 2. Subsequent metadata-only commits, standalone `set_snapshot_ref`, `remove_snapshot_ref`, and
//!    legacy `commit_table_snapshot` after a forward timestamp or backward server clock step.
//! 3. Native Iceberg local export (`append_iceberg_v2_data_local`) after a backward server clock
//!    step.
//! 4. Multi-Raft replicated Iceberg commits deriving timestamps deterministically from the
//!    replicated log entry rather than each replica's local wall clock.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{
    ApplyLevelScope, APPLY_LEVEL_MAX, LEVEL_ICEBERG_MONOTONIC_TIMESTAMPS,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::iceberg::{append_iceberg_v2_data_local, local_file_uri};
use trajectdb::storage::iceberg_catalog::{IcebergRestCatalog, IcebergSnapshotCommit};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_iceberg_ts_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Assert Apache Iceberg's `org.apache.iceberg.TableMetadata` constructor timestamp invariants
/// (`last-updated-ms` must not precede any `snapshot-log` or `metadata-log` entry, and server
/// timestamps remain non-decreasing).
fn assert_iceberg_metadata_timestamps_valid(meta: &JsonValue, label: &str) {
    let last_updated = meta
        .get("last-updated-ms")
        .and_then(|v| v.as_i64())
        .unwrap_or_else(|| panic!("{label}: missing integer last-updated-ms in {meta:?}"));
    if let Some(snap_log) = meta.get("snapshot-log").and_then(|v| v.as_array()) {
        let mut prev_ts = i64::MIN;
        for (i, entry) in snap_log.iter().enumerate() {
            let ts = entry
                .get("timestamp-ms")
                .and_then(|v| v.as_i64())
                .unwrap_or_else(|| panic!("{label}: snapshot-log[{i}] missing timestamp-ms"));
            assert!(
                ts >= prev_ts,
                "{label}: snapshot-log[{i}] ({ts}) regressed below snapshot-log[{}] ({prev_ts})",
                i.saturating_sub(1)
            );
            assert!(
                last_updated >= ts,
                "{label}: invalid update timestamp {last_updated} before snapshot-log[{i}] at {ts} (skew={}ms)",
                last_updated - ts
            );
            prev_ts = ts;
        }
    }
    if let Some(meta_log) = meta.get("metadata-log").and_then(|v| v.as_array()) {
        let mut prev_ts = i64::MIN;
        for (i, entry) in meta_log.iter().enumerate() {
            let ts = entry
                .get("timestamp-ms")
                .and_then(|v| v.as_i64())
                .unwrap_or_else(|| panic!("{label}: metadata-log[{i}] missing timestamp-ms"));
            assert!(
                ts >= prev_ts,
                "{label}: metadata-log[{i}] ({ts}) regressed below metadata-log[{}] ({prev_ts})",
                i.saturating_sub(1)
            );
            assert!(
                last_updated >= ts,
                "{label}: invalid update timestamp {last_updated} before metadata-log[{i}] at {ts} (skew={}ms)",
                last_updated - ts
            );
            prev_ts = ts;
        }
    }
    if let Some(snaps) = meta.get("snapshots").and_then(|v| v.as_array()) {
        for (i, snap) in snaps.iter().enumerate() {
            if let Some(ts) = snap.get("timestamp-ms").and_then(|v| v.as_i64()) {
                assert!(
                    last_updated >= ts,
                    "{label}: invalid update timestamp {last_updated} before snapshots[{i}] at {ts}"
                );
            }
        }
    }
}

/// Positive control: normal REST commit with current timestamps satisfies all Iceberg metadata
/// timestamp invariants.
#[test]
fn iceberg_rest_commit_current_clock_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = json::parse(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        cat.create_table_from_spec("ns", "t", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );

    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let updates = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"timestamp-ms":{now_ms},"manifest-list":"file:///tmp/ml1.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":101}"#,
        )
        .unwrap(),
    ];
    let (st, resp) = cat.commit_table_updates("ns", "t", &[], &updates);
    assert_eq!(st, 200, "{resp:?}");
    let meta = resp.get("metadata").expect("metadata in commit response");
    assert_iceberg_metadata_timestamps_valid(meta, "positive_control");
}

/// Client clock 2 minutes ahead of server (`timestamp-ms = now + 120_000`): `last-updated-ms` must
/// be at least as large as the appended `snapshot-log` entry, and subsequent metadata-only commits,
/// `set_snapshot_ref`, `remove_snapshot_ref`, and `commit_table_snapshot` must stay non-decreasing.
#[test]
fn iceberg_rest_commit_client_skew_and_monotonic_subsequent_ops() {
    let g = DirGuard(temp_dir("skew"));
    let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = json::parse(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        cat.create_table_from_spec("ns", "skewed", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );

    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let client_future_ms = now_ms + 120_000;
    let updates = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":201,"timestamp-ms":{client_future_ms},"manifest-list":"file:///tmp/ml201.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":201}"#,
        )
        .unwrap(),
    ];
    let (st, resp) = cat.commit_table_updates("ns", "skewed", &[], &updates);
    assert_eq!(st, 200, "{resp:?}");
    let meta1 = resp.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta1, "client_ahead_120s");
    assert!(
        meta1.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= client_future_ms,
        "last-updated-ms must be >= client snapshot timestamp {client_future_ms}"
    );

    // 2. Subsequent properties-only commit while server clock is still behind `client_future_ms`.
    let prop_updates = vec![
        json::parse(r#"{"action":"set-properties","updates":{"k":"v"}}"#).unwrap(),
    ];
    let (st2, resp2) = cat.commit_table_updates("ns", "skewed", &[], &prop_updates);
    assert_eq!(st2, 200, "{resp2:?}");
    let meta2 = resp2.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta2, "subsequent_properties_commit");
    assert!(
        meta2.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= client_future_ms,
        "properties commit must not step last-updated-ms backward below {client_future_ms}"
    );

    // 3. Standalone `set_snapshot_ref` targeting `main` and a tag branch.
    let (st3, resp3) = cat.set_snapshot_ref("ns", "skewed", "main", "branch", 201, None, None);
    assert_eq!(st3, 200, "{resp3:?}");
    let meta3 = resp3.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta3, "standalone_set_snapshot_ref_main");
    let snap_log3 = meta3.get("snapshot-log").and_then(|v| v.as_array()).unwrap();
    let last_log_ts = snap_log3
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(
        last_log_ts >= client_future_ms,
        "server-generated snapshot-log entry must stay non-decreasing (>= {client_future_ms}), got {last_log_ts}"
    );

    let (st_tag, _) = cat.set_snapshot_ref("ns", "skewed", "v1_tag", "tag", 201, None, None);
    assert_eq!(st_tag, 200);
    let (st_rm, resp_rm) = cat.remove_snapshot_ref("ns", "skewed", "v1_tag");
    assert_eq!(st_rm, 200, "{resp_rm:?}");
    assert_iceberg_metadata_timestamps_valid(
        resp_rm.get("metadata").unwrap(),
        "remove_snapshot_ref",
    );

    // 4. Legacy `commit_table_snapshot` with server-assigned timestamp (`timestamp_ms: None`).
    let (st4, resp4) = cat.commit_table_snapshot(
        "ns",
        "skewed",
        Some(201),
        IcebergSnapshotCommit {
            snapshot_id: 202,
            manifest_list: "file:///tmp/ml202.avro".into(),
            operation: "append".into(),
            summary: BTreeMap::new(),
            schema_id: 0,
            timestamp_ms: None,
            ref_name: Some("main".into()),
        },
    );
    assert_eq!(st4, 200, "{resp4:?}");
    let meta4 = resp4.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta4, "legacy_commit_table_snapshot");
    let snap_log4 = meta4.get("snapshot-log").and_then(|v| v.as_array()).unwrap();
    let ts4 = snap_log4
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(
        ts4 >= client_future_ms,
        "legacy commit_table_snapshot server timestamp must stay non-decreasing (>= {client_future_ms}), got {ts4}"
    );
}

/// Native local Iceberg export (`append_iceberg_v2_data_local`): simulate a backward server clock
/// step of 3 minutes by advancing v1 metadata's timestamps to `now + 180_000`, then append v2 and
/// verify `snapshot-log`, `metadata-log`, and `last-updated-ms` remain monotonic.
#[test]
fn iceberg_native_export_append_is_monotonic_across_clock_step() {
    let g = DirGuard(temp_dir("native_export"));
    let cols = vec!["id".to_string(), "msg".to_string()];
    let r1 = vec![vec![JsonValue::Int(1), JsonValue::String("a".into())]];
    append_iceberg_v2_data_local(&g.0, "events", &cols, &r1).unwrap();

    // Advance v1 metadata's timestamps 3 minutes into the future to simulate a backward clock step.
    let v1_path = g.0.join("metadata").join("v1.metadata.json");
    let raw = std::fs::read_to_string(&v1_path).unwrap();
    let mut meta_v1 = json::parse(&raw).unwrap();
    let future_ms = (now_unix_nanos() / 1_000_000) as i64 + 180_000;
    if let JsonValue::Object(ref mut m) = meta_v1 {
        m.insert("last-updated-ms".into(), JsonValue::Int(future_ms));
        if let Some(JsonValue::Array(snaps)) = m.get_mut("snapshots")
            && let Some(JsonValue::Object(s0)) = snaps.get_mut(0)
        {
            s0.insert("timestamp-ms".into(), JsonValue::Int(future_ms));
        }
        if let Some(JsonValue::Array(log)) = m.get_mut("snapshot-log")
            && let Some(JsonValue::Object(l0)) = log.get_mut(0)
        {
            l0.insert("timestamp-ms".into(), JsonValue::Int(future_ms));
        }
    }
    std::fs::write(&v1_path, meta_v1.to_canonical_string()).unwrap();

    let r2 = vec![vec![JsonValue::Int(2), JsonValue::String("b".into())]];
    append_iceberg_v2_data_local(&g.0, "events", &cols, &r2).unwrap();

    let v2_path = g.0.join("metadata").join("v2.metadata.json");
    let meta_v2 = json::parse(&std::fs::read_to_string(&v2_path).unwrap()).unwrap();
    assert_iceberg_metadata_timestamps_valid(&meta_v2, "native_export_v2");
    assert!(
        meta_v2.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= future_ms,
        "native Iceberg append must keep last-updated-ms >= {future_ms}"
    );
    let snap_log = meta_v2.get("snapshot-log").and_then(|v| v.as_array()).unwrap();
    assert_eq!(snap_log.len(), 2);
    let ts0 = snap_log[0].get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();
    let ts1 = snap_log[1].get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();
    assert!(
        ts1 >= ts0,
        "native Iceberg snapshot-log must be non-decreasing: ts0={ts0}, ts1={ts1}"
    );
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
        for (i, n) in nodes.iter().enumerate() {
            if let Ok(st) = n.shard_status(shard_id)
                && st.role == RaftRole::Leader
            {
                return (i, st);
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Multi-Raft replicas applying the same Iceberg REST create/commit entries must record identical
/// `last-updated-ms` values derived from the replicated log entry rather than each replica's own
/// wall clock.
#[test]
fn iceberg_multiraft_replicas_record_identical_last_updated_ms() {
    let g = DirGuard(temp_dir("mr_ts"));
    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg =
            MultiRaftNodeConfig::new(node_id, "127.0.0.1:0", g.0.join(format!("node_{node_id}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 260;
        nodes.push(MultiRaftClusterNode::spawn(cfg).unwrap());
    }
    let mut dbs = Vec::new();
    for node in &nodes {
        let peers = peer_map_for(&nodes, node.node_id());
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(g.0.join(format!("db_n{}", node.node_id())))).unwrap(),
        );
        node.add_shard(0, peers, db.clone(), None).unwrap();
        dbs.push(db);
    }

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(8));
    let leader_group = nodes[leader_idx].shard_group(0).unwrap();

    // Wait for automatic apply-level adoption so all replicas run the current apply level.
    let deadline = Instant::now() + Duration::from_secs(8);
    while nodes.iter().any(|n| {
        n.shard_status(0)
            .map(|s| s.apply_level < s.apply_level_max)
            .unwrap_or(true)
    }) {
        assert!(Instant::now() < deadline, "timed out waiting for apply-level adoption");
        std::thread::sleep(Duration::from_millis(25));
    }

    let propose_http = |method: &str, path: &str, body: &str| {
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: method.into(),
            path: path.into(),
            query: String::new(),
            body_b64: base64_encode(body.as_bytes()),
            headers: BTreeMap::new(),
            auth_token: None,
            principal: None,
        };
        let (idx, term, _) = leader_group.propose_cmd_local(cmd, None).unwrap().unwrap();
        leader_group
            .wait_for_commit(idx, term, 1, Duration::from_secs(6))
            .unwrap();
        idx
    };

    propose_http("POST", "/v1/namespaces", r#"{"namespace":["acme"]}"#);
    propose_http(
        "POST",
        "/v1/namespaces/acme/tables",
        r#"{"name":"t1","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}}"#,
    );
    // Commit a properties-only update whose `last-updated-ms` comes from server clock, plus a
    // slightly delayed replay check: all 3 replicas must record the exact same `last-updated-ms`.
    let commit_idx = propose_http(
        "POST",
        "/v1/namespaces/acme/tables/t1",
        r#"{"requirements":[],"updates":[{"action":"set-properties","updates":{"env":"prod"}}]}"#,
    );

    // Wait for all 3 replicas to apply `commit_idx` first.
    let deadline = Instant::now() + Duration::from_secs(6);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < commit_idx)
    {
        assert!(Instant::now() < deadline, "replicas did not apply commit");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Stop one follower (not the leader), commit a new server-timestamped properties update on the
    // remaining 2-of-3 quorum, sleep 65 ms so wall clocks advance strictly past the leader's
    // apply time, then bring a fresh follower back so it replays the same Raft entry later.
    let follower_idx = (0..nodes.len()).find(|&i| i != leader_idx).unwrap();
    let follower_id = nodes[follower_idx].node_id();
    let follower_addr = nodes[follower_idx].addr().to_string();
    let follower_peers = peer_map_for(&nodes, follower_id);
    nodes[follower_idx].stop();
    dbs[follower_idx] = Arc::new(
        TrajectDb::open(DbConfig::new(g.0.join(format!("db_n{follower_id}_rejoin")))).unwrap(),
    );

    let delayed_idx = propose_http(
        "POST",
        "/v1/namespaces/acme/tables/t1",
        r#"{"requirements":[],"updates":[{"action":"set-properties","updates":{"delayed":"yes"}}]}"#,
    );
    let deadline = Instant::now() + Duration::from_secs(6);
    while nodes[leader_idx].shard_status(0).unwrap().last_applied < delayed_idx {
        assert!(Instant::now() < deadline, "leader did not apply delayed commit");
        std::thread::sleep(Duration::from_millis(15));
    }

    std::thread::sleep(Duration::from_millis(65));

    // Rejoin the follower on its original address with a fresh shard directory so it catches up
    // via Raft log replication at a strictly later wall-clock time.
    let rejoin_dir = g.0.join(format!("node_{follower_id}_rejoin"));
    let mut cfg = MultiRaftNodeConfig::new(follower_id, &follower_addr, &rejoin_dir);
    cfg.heartbeat_ms = 35;
    cfg.election_timeout_ms = 260;
    let rejoined = MultiRaftClusterNode::spawn(cfg).unwrap();
    rejoined
        .add_shard(0, follower_peers, dbs[follower_idx].clone(), None)
        .unwrap();
    nodes[follower_idx] = rejoined;

    let deadline = Instant::now() + Duration::from_secs(10);
    while nodes
        .iter()
        .any(|n| n.shard_status(0).unwrap().last_applied < delayed_idx)
    {
        assert!(Instant::now() < deadline, "rejoined follower did not catch up");
        std::thread::sleep(Duration::from_millis(20));
    }

    let ts_values: Vec<i64> = dbs
        .iter()
        .map(|db| {
            let (st, body) = db.iceberg_catalog().load_table("acme", "t1");
            assert_eq!(st, 200, "{body:?}");
            body.get("metadata")
                .and_then(|m| m.get("last-updated-ms"))
                .and_then(|v| v.as_i64())
                .unwrap()
        })
        .collect();
    let create_ts_values: Vec<i64> = dbs
        .iter()
        .map(|db| {
            let (_, body) = db.iceberg_catalog().load_table("acme", "t1");
            body.get("metadata")
                .and_then(|m| m.get("metadata-log"))
                .and_then(|l| l.as_array())
                .and_then(|a| a.first())
                .and_then(|e| e.get("timestamp-ms"))
                .and_then(|v| v.as_i64())
                .unwrap()
        })
        .collect();

    assert_eq!(
        ts_values[0], ts_values[1],
        "replica 0 and 1 last-updated-ms diverged: {ts_values:?}"
    );
    assert_eq!(
        ts_values[0], ts_values[2],
        "replica 0 and 2 last-updated-ms diverged: {ts_values:?}"
    );
    assert_eq!(
        create_ts_values[0], create_ts_values[1],
        "replica 0 and 1 create_table timestamps diverged: {create_ts_values:?}"
    );
    assert_eq!(
        create_ts_values[0], create_ts_values[2],
        "replica 0 and 2 create_table timestamps diverged: {create_ts_values:?}"
    );

    drop(leader_group);
    for n in &nodes {
        n.stop();
    }
}

/// Rolling-upgrade compatibility: at apply level 2, replicated apply preserves the pre-level-3
/// timestamp behavior while level 3 enables monotonic clamping.
#[test]
fn iceberg_apply_level_2_preserves_legacy_timestamp_behavior() {
    const { assert!(APPLY_LEVEL_MAX >= LEVEL_ICEBERG_MONOTONIC_TIMESTAMPS) };
    let g = DirGuard(temp_dir("lvl2_compat"));
    let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = json::parse(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        cat.create_table_from_spec("ns", "t", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );

    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let client_future_ms = now_ms + 120_000;
    let updates = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":301,"timestamp-ms":{client_future_ms},"manifest-list":"file:///tmp/ml301.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":301}"#,
        )
        .unwrap(),
    ];

    // Under apply level 2, `last-updated-ms` is written from the un-clamped server clock.
    {
        let _lvl = ApplyLevelScope::enter(2);
        let (st, resp) = cat.commit_table_updates("ns", "t", &[], &updates);
        assert_eq!(st, 200, "{resp:?}");
        let last_updated = resp
            .get("metadata")
            .and_then(|m| m.get("last-updated-ms"))
            .and_then(|v| v.as_i64())
            .unwrap();
        assert!(
            last_updated < client_future_ms,
            "apply level 2 must preserve pre-level-3 timestamp behavior for rolling upgrades"
        );
    }

    // Once apply level 3 is active, a subsequent commit monotonically repairs `last-updated-ms`.
    {
        let _lvl = ApplyLevelScope::enter(LEVEL_ICEBERG_MONOTONIC_TIMESTAMPS);
        let prop_updates = vec![
            json::parse(r#"{"action":"set-properties","updates":{"repaired":"true"}}"#).unwrap(),
        ];
        let (st, resp) = cat.commit_table_updates("ns", "t", &[], &prop_updates);
        assert_eq!(st, 200, "{resp:?}");
        let meta = resp.get("metadata").unwrap();
        assert_iceberg_metadata_timestamps_valid(meta, "level_3_repair");
        assert!(
            meta.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= client_future_ms
        );
    }
}

/// Client-supplied `timestamp-ms` must be stored unchanged in `snapshots[]`, a fast clock on a
/// side branch must never shift `main`'s `snapshot-log` into the future, and lagging commits on
/// `main` raise ONLY the newly appended `main` `snapshot-log` entry strictly against `main`'s own
/// `snapshot-log`.
#[test]
fn iceberg_side_branch_fast_clock_preserves_main_and_client_snapshot_timestamps() {
    use trajectdb::storage::iceberg_catalog::{resolve_snapshot_from_metadata, IcebergReadTarget};

    let g = DirGuard(temp_dir("side_branch_clock"));
    let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = json::parse(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        cat.create_table_from_spec("ns", "t", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );

    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let t_main_1 = now_ms;
    let t_side_fast = now_ms + 3_600_000; // +1 hour fast clock on side branch
    let t_main_2 = now_ms + 1_000;
    let t_main_lag_rest = now_ms - 50_000;
    let t_main_lag_legacy = now_ms - 40_000;

    // 1. Initial commit S1 on `main`.
    let u1 = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":101,"timestamp-ms":{t_main_1},"manifest-list":"file:///tmp/s101.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":101}"#,
        )
        .unwrap(),
    ];
    let (st1, r1) = cat.commit_table_updates("ns", "t", &[], &u1);
    assert_eq!(st1, 200, "{r1:?}");
    assert_iceberg_metadata_timestamps_valid(r1.get("metadata").unwrap(), "main_s1");

    // 2. Fast-clock writer commits S200 on side branch `staging`.
    let u_side = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":200,"timestamp-ms":{t_side_fast},"manifest-list":"file:///tmp/s200.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"staging","type":"branch","snapshot-id":200}"#,
        )
        .unwrap(),
    ];
    let (st_s, r_s) = cat.commit_table_updates("ns", "t", &[], &u_side);
    assert_eq!(st_s, 200, "{r_s:?}");
    let meta_s = r_s.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta_s, "side_branch_s200");
    assert_eq!(
        meta_s.get("snapshot-log").unwrap().as_array().unwrap().len(),
        1,
        "side-branch commit must not append to main snapshot-log"
    );

    // 3. Subsequent commit S102 on `main` at `t_main_2` (< `t_side_fast`):
    //    both S102's snapshot timestamp AND `main`'s snapshot-log entry must stay `t_main_2`
    //    (never shifted into the future by side branch `staging`).
    let u2 = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":102,"parent-snapshot-id":101,"timestamp-ms":{t_main_2},"manifest-list":"file:///tmp/s102.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":102}"#,
        )
        .unwrap(),
    ];
    let (st2, r2) = cat.commit_table_updates("ns", "t", &[], &u2);
    assert_eq!(st2, 200, "{r2:?}");
    let meta2 = r2.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta2, "main_s102");
    let snap102_ts = meta2
        .get("snapshots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(102))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(snap102_ts, t_main_2, "snapshot timestamp must stay unchanged");
    let log102_ts = meta2
        .get("snapshot-log")
        .unwrap()
        .as_array()
        .unwrap()
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(
        log102_ts, t_main_2,
        "side-branch fast clock must not shift main snapshot-log into the future"
    );
    // `AS OF TIMESTAMP` on `main` right after `t_main_2` resolves S102 (not old S101).
    let resolved = resolve_snapshot_from_metadata(
        meta2,
        &IcebergReadTarget::TimestampMs(t_main_2 + 500),
    )
    .unwrap()
    .unwrap();
    assert_eq!(resolved.snapshot_id, 102);

    // 4. Lagging REST writer commits S103 on `main`: snapshot keeps `t_main_lag_rest` unchanged,
    //    while ONLY `main`'s new `snapshot-log` entry rises to `t_main_2 + 1`.
    let u3 = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":103,"parent-snapshot-id":102,"timestamp-ms":{t_main_lag_rest},"manifest-list":"file:///tmp/s103.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":103}"#,
        )
        .unwrap(),
    ];
    let (st3, r3) = cat.commit_table_updates("ns", "t", &[], &u3);
    assert_eq!(st3, 200, "{r3:?}");
    let meta3 = r3.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta3, "main_s103_lag");
    let snap103_ts = meta3
        .get("snapshots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(103))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(
        snap103_ts, t_main_lag_rest,
        "client snapshot timestamp-ms must be stored unchanged in snapshots[]"
    );
    let log103_ts = meta3
        .get("snapshot-log")
        .unwrap()
        .as_array()
        .unwrap()
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(log103_ts, t_main_2 + 1);

    // 5. Lagging `commit_table_snapshot` commit S104 on `main`: snapshot keeps `t_main_lag_legacy`
    //    unchanged, while ONLY `main`'s new `snapshot-log` entry rises to `t_main_2 + 2`.
    let mut c4 = IcebergSnapshotCommit::append(104, "file:///tmp/s104.avro");
    c4.timestamp_ms = Some(t_main_lag_legacy);
    let (st4, r4) = cat.commit_table_snapshot("ns", "t", Some(103), c4);
    assert_eq!(st4, 200, "{r4:?}");
    let meta4 = r4.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta4, "main_s104_lag_snapshot_api");
    let snap104_ts = meta4
        .get("snapshots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(104))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(
        snap104_ts, t_main_lag_legacy,
        "commit_table_snapshot must keep client snapshot timestamp-ms unchanged in snapshots[]"
    );
    let log104_ts = meta4
        .get("snapshot-log")
        .unwrap()
        .as_array()
        .unwrap()
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(log104_ts, t_main_2 + 2);
}

/// Tables that `v1.13.2` (apply level 2) left on disk with an unsorted `snapshot-log` and
/// under-dated `last-updated-ms` must load cleanly via `load_table` with monotonic logs under
/// apply level 3, and repair durably on the next commit while leaving snapshot timestamps intact.
#[test]
fn iceberg_v1132_unsorted_snapshot_log_loads_and_repairs_cleanly() {
    let g = DirGuard(temp_dir("v1132_unsorted_log"));
    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let t_fast = now_ms + 120_000;
    let t_slow = now_ms + 60_000;

    {
        let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
        assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
        let schema = json::parse(
            r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
        )
        .unwrap();
        assert_eq!(
            cat.create_table_from_spec(
                "ns",
                "legacy_unsorted",
                Some(&schema),
                None,
                None,
                BTreeMap::new(),
                None,
            )
            .0,
            200
        );

        // Simulate `v1.13.2` (apply level 2) writing an unsorted snapshot-log (`t_fast`, then `t_slow`).
        let _lvl = ApplyLevelScope::enter(2);
        let u1 = vec![
            json::parse(&format!(
                r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":401,"timestamp-ms":{t_fast},"manifest-list":"file:///tmp/s401.avro","summary":{{"operation":"append"}}}}}}"#
            ))
            .unwrap(),
            json::parse(
                r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":401}"#,
            )
            .unwrap(),
        ];
        assert_eq!(cat.commit_table_updates("ns", "legacy_unsorted", &[], &u1).0, 200);

        let u2 = vec![
            json::parse(&format!(
                r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":402,"parent-snapshot-id":401,"timestamp-ms":{t_slow},"manifest-list":"file:///tmp/s402.avro","summary":{{"operation":"append"}}}}}}"#
            ))
            .unwrap(),
            json::parse(
                r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":402}"#,
            )
            .unwrap(),
        ];
        let (st2, r2) = cat.commit_table_updates("ns", "legacy_unsorted", &[], &u2);
        assert_eq!(st2, 200, "{r2:?}");
        // Confirm level 2 actually persisted the unsorted log `[t_fast, t_slow]`.
        let raw_log = r2.get("metadata").unwrap().get("snapshot-log").unwrap().as_array().unwrap();
        assert_eq!(raw_log[0].get("timestamp-ms").and_then(|v| v.as_i64()), Some(t_fast));
        assert_eq!(raw_log[1].get("timestamp-ms").and_then(|v| v.as_i64()), Some(t_slow));
    }

    // Reopen under apply level 3: `load_table` must immediately return a valid monotonic log
    // while keeping each snapshot's original `timestamp-ms` untouched.
    let cat2 = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    let (st_load, loaded) = cat2.load_table("ns", "legacy_unsorted");
    assert_eq!(st_load, 200, "{loaded:?}");
    let loaded_meta = loaded.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(loaded_meta, "v1132_repaired_on_load");
    let loaded_snaps = loaded_meta.get("snapshots").unwrap().as_array().unwrap();
    assert_eq!(loaded_snaps[0].get("timestamp-ms").and_then(|v| v.as_i64()), Some(t_fast));
    assert_eq!(loaded_snaps[1].get("timestamp-ms").and_then(|v| v.as_i64()), Some(t_slow));

    // A follow-up commit durably persists the repaired monotonic logs.
    let prop_u = vec![
        json::parse(r#"{"action":"set-properties","updates":{"checked":"true"}}"#).unwrap(),
    ];
    let (st_c, committed) = cat2.commit_table_updates("ns", "legacy_unsorted", &[], &prop_u);
    assert_eq!(st_c, 200, "{committed:?}");
    assert_iceberg_metadata_timestamps_valid(
        committed.get("metadata").unwrap(),
        "v1132_repaired_on_commit",
    );
}

/// Fast clock on a side branch (`staging` +1 hour ahead, raising `last-updated-ms` and
/// `metadata-log`) must NOT shift `main`'s `snapshot-log` or server-assigned `main` snapshot
/// timestamps into the future across all five code paths:
/// 1. Rollback of `main` (`commit_table_updates` `set-snapshot-ref` to an older snapshot)
/// 2. Publish of `staging` to `main` (`commit_table_updates` `set-snapshot-ref`)
/// 3. Standalone refs route (`set_snapshot_ref("main", ...)`)
/// 4. `add-snapshot` without `timestamp-ms` (`commit_table_updates` and `commit_table_snapshot`)
/// 5. Native incremental export (`append_iceberg_v2_data_local` / `build_incremental_metadata`)
///
/// After each operation, `AS OF TIMESTAMP` right after server time must resolve the latest `main`
/// snapshot rather than the stale pre-operation snapshot.
#[test]
fn iceberg_fast_side_branch_does_not_shift_main_across_all_five_paths() {
    use trajectdb::storage::iceberg_catalog::{resolve_snapshot_from_metadata, IcebergReadTarget};

    let g = DirGuard(temp_dir("side_branch_all_five"));
    let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = json::parse(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        cat.create_table_from_spec("ns", "t", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );

    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let t_s1 = now_ms - 120_000;
    let t_s2 = now_ms - 60_000;
    let t_side_fast = now_ms + 3_600_000; // +1 hour fast clock on side branch

    // Seed S1 and S2 on `main`.
    for (sid, parent, ts) in [(101i64, None, t_s1), (102, Some(101), t_s2)] {
        let parent_field = parent
            .map(|p| format!(r#","parent-snapshot-id":{p}"#))
            .unwrap_or_default();
        let u = vec![
            json::parse(&format!(
                r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":{sid}{parent_field},"timestamp-ms":{ts},"manifest-list":"file:///tmp/s{sid}.avro","summary":{{"operation":"append"}}}}}}"#
            ))
            .unwrap(),
            json::parse(&format!(
                r#"{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":{sid}}}"#
            ))
            .unwrap(),
        ];
        assert_eq!(cat.commit_table_updates("ns", "t", &[], &u).0, 200);
    }

    // Commit S200 on side branch `staging` with +1 hour fast clock -> raises `last-updated-ms`.
    let u_side = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":200,"timestamp-ms":{t_side_fast},"manifest-list":"file:///tmp/s200.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"staging","type":"branch","snapshot-id":200}"#,
        )
        .unwrap(),
    ];
    let (st_s, r_s) = cat.commit_table_updates("ns", "t", &[], &u_side);
    assert_eq!(st_s, 200, "{r_s:?}");
    let meta_s = r_s.get("metadata").unwrap();
    assert!(
        meta_s.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= t_side_fast,
        "side-branch commit raises table last-updated-ms"
    );

    let assert_main_not_shifted = |meta: &JsonValue, expected_sid: i64, label: &str| {
        assert_iceberg_metadata_timestamps_valid(meta, label);
        assert!(
            meta.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= t_side_fast,
            "{label}: last-updated-ms must remain monotonic across side branch"
        );
        let last_log = meta
            .get("snapshot-log")
            .and_then(|v| v.as_array())
            .unwrap()
            .last()
            .unwrap();
        assert_eq!(
            last_log.get("snapshot-id").and_then(|v| v.as_i64()),
            Some(expected_sid),
            "{label}: snapshot-log tail snapshot-id"
        );
        let log_ts = last_log.get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();
        assert!(
            log_ts < t_side_fast - 1_800_000,
            "{label}: main snapshot-log entry ({log_ts}) was shifted into future by side branch ({t_side_fast})"
        );
        let probe_ts = log_ts + 10_000;
        let resolved = resolve_snapshot_from_metadata(
            meta,
            &IcebergReadTarget::TimestampMs(probe_ts),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            resolved.snapshot_id, expected_sid,
            "{label}: AS OF TIMESTAMP {probe_ts} must return {expected_sid}, got {}",
            resolved.snapshot_id
        );
    };

    // Path 1: Rollback of `main` to S101 via `commit_table_updates` `set-snapshot-ref`.
    let u_rb = vec![json::parse(
        r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":101}"#,
    )
    .unwrap()];
    let (st_rb, r_rb) = cat.commit_table_updates("ns", "t", &[], &u_rb);
    assert_eq!(st_rb, 200, "{r_rb:?}");
    assert_main_not_shifted(r_rb.get("metadata").unwrap(), 101, "rollback_main");

    // Path 2: Publish `staging` (S200) to `main` via `commit_table_updates` `set-snapshot-ref`.
    let u_pub = vec![json::parse(
        r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":200}"#,
    )
    .unwrap()];
    let (st_pub, r_pub) = cat.commit_table_updates("ns", "t", &[], &u_pub);
    assert_eq!(st_pub, 200, "{r_pub:?}");
    assert_main_not_shifted(r_pub.get("metadata").unwrap(), 200, "publish_staging_to_main");

    // Path 3: Standalone refs route `set_snapshot_ref("main", S102)`.
    let (st_ref, r_ref) = cat.set_snapshot_ref("ns", "t", "main", "branch", 102, None, None);
    assert_eq!(st_ref, 200, "{r_ref:?}");
    assert_main_not_shifted(r_ref.get("metadata").unwrap(), 102, "refs_route_main");

    // Path 4a: `add-snapshot` without `timestamp-ms` via `commit_table_updates`.
    let u_nots = vec![
        json::parse(
            r#"{"action":"add-snapshot","snapshot":{"snapshot-id":103,"parent-snapshot-id":102,"manifest-list":"file:///tmp/s103.avro","summary":{"operation":"append"}}}"#,
        )
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":103}"#,
        )
        .unwrap(),
    ];
    let (st_nots, r_nots) = cat.commit_table_updates("ns", "t", &[], &u_nots);
    assert_eq!(st_nots, 200, "{r_nots:?}");
    let meta_nots = r_nots.get("metadata").unwrap();
    let snap103_ts = meta_nots
        .get("snapshots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(103))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(
        snap103_ts < t_side_fast - 1_800_000,
        "server-chosen add-snapshot timestamp ({snap103_ts}) must not be shifted by side branch"
    );
    assert_main_not_shifted(meta_nots, 103, "add_snapshot_without_timestamp");

    // Path 4b: `commit_table_snapshot` with `timestamp_ms: None`.
    let (st_cs, r_cs) = cat.commit_table_snapshot(
        "ns",
        "t",
        Some(103),
        IcebergSnapshotCommit {
            snapshot_id: 104,
            manifest_list: "file:///tmp/s104.avro".into(),
            operation: "append".into(),
            summary: BTreeMap::new(),
            schema_id: 0,
            timestamp_ms: None,
            ref_name: Some("main".into()),
        },
    );
    assert_eq!(st_cs, 200, "{r_cs:?}");
    let meta_cs = r_cs.get("metadata").unwrap();
    let snap104_ts = meta_cs
        .get("snapshots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(104))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(
        snap104_ts < t_side_fast - 1_800_000,
        "commit_table_snapshot server-chosen timestamp ({snap104_ts}) must not be shifted by side branch"
    );
    assert_main_not_shifted(meta_cs, 104, "commit_table_snapshot_without_timestamp");

    // Path 5: Native incremental export (`append_iceberg_v2_data_local` / `build_incremental_metadata`)
    // when a side branch has pushed `last-updated-ms` 1 hour ahead of server time.
    let g_nat = DirGuard(temp_dir("side_branch_native"));
    let cols = vec!["id".to_string(), "msg".to_string()];
    let r1 = vec![vec![JsonValue::Int(1), JsonValue::String("a".into())]];
    append_iceberg_v2_data_local(&g_nat.0, "events", &cols, &r1).unwrap();
    let v1_path = g_nat.0.join("metadata").join("v1.metadata.json");
    let mut meta_v1 = json::parse(&std::fs::read_to_string(&v1_path).unwrap()).unwrap();
    if let JsonValue::Object(ref mut m) = meta_v1 {
        m.insert("last-updated-ms".into(), JsonValue::Int(t_side_fast));
    }
    std::fs::write(&v1_path, meta_v1.to_canonical_string()).unwrap();

    let r2 = vec![vec![JsonValue::Int(2), JsonValue::String("b".into())]];
    let rep2 = append_iceberg_v2_data_local(&g_nat.0, "events", &cols, &r2).unwrap();
    let v2_path = g_nat.0.join("metadata").join("v2.metadata.json");
    let meta_v2 = json::parse(&std::fs::read_to_string(&v2_path).unwrap()).unwrap();
    assert_main_not_shifted(&meta_v2, rep2.snapshot_id, "native_incremental_export");
}

/// LNDS repair of legacy out-of-order logs must preserve `AS OF TIMESTAMP` answers for every valid
/// entry across all three disorder shapes (one entry too late, one entry too early, wrong entry in
/// first place) and must leave disorders strictly below 60 seconds untouched.
#[test]
fn iceberg_lnds_log_repair_preserves_as_of_timestamp_and_60s_tolerance() {
    use trajectdb::storage::iceberg_catalog::{resolve_snapshot_from_metadata, IcebergReadTarget};

    let base_ms: i64 = 1_700_000_000_000;
    let m = |mins: i64| base_ms + mins * 60_000;
    let s = |secs: i64| base_ms + secs * 1_000;

    let seed_legacy_table = |dir: &std::path::Path, tbl: &str, entries: &[(i64, i64)]| -> JsonValue {
        let cat = IcebergRestCatalog::open(dir, local_file_uri(dir)).unwrap();
        let _ = cat.create_namespace("ns", BTreeMap::new());
        let schema = json::parse(
            r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
        )
        .unwrap();
        assert_eq!(
            cat.create_table_from_spec("ns", tbl, Some(&schema), None, None, BTreeMap::new(), None)
                .0,
            200
        );
        let _lvl2 = ApplyLevelScope::enter(2);
        let mut last_meta = JsonValue::Null;
        let mut prev_sid: Option<i64> = None;
        for &(sid, ts) in entries {
            let parent = prev_sid
                .map(|p| format!(r#","parent-snapshot-id":{p}"#))
                .unwrap_or_default();
            let u = vec![
                json::parse(&format!(
                    r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":{sid}{parent},"timestamp-ms":{ts},"manifest-list":"file:///tmp/s{sid}.avro","summary":{{"operation":"append"}}}}}}"#
                ))
                .unwrap(),
                json::parse(&format!(
                    r#"{{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":{sid}}}"#
                ))
                .unwrap(),
            ];
            let (st, resp) = cat.commit_table_updates("ns", tbl, &[], &u);
            assert_eq!(st, 200, "{resp:?}");
            last_meta = resp.get("metadata").unwrap().clone();
            prev_sid = Some(sid);
        }
        last_meta
    };

    let log_timestamps = |meta: &JsonValue| -> Vec<i64> {
        meta.get("snapshot-log")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.get("timestamp-ms").and_then(|v| v.as_i64()).unwrap())
            .collect()
    };

    let as_of = |meta: &JsonValue, ts: i64| -> i64 {
        resolve_snapshot_from_metadata(meta, &IcebergReadTarget::TimestampMs(ts))
            .unwrap()
            .unwrap()
            .snapshot_id
    };

    let g = DirGuard(temp_dir("lnds_repair"));

    // Case 1: One entry too late -> [10:00, 11:00, 10:10, 10:20] repairs to [10:00, 10:10, 10:10, 10:20].
    let raw_late = seed_legacy_table(
        &g.0,
        "too_late",
        &[(1, m(0)), (2, m(60)), (3, m(10)), (4, m(20))],
    );
    let before_late = [as_of(&raw_late, m(5)), as_of(&raw_late, m(15)), as_of(&raw_late, m(25))];
    assert_eq!(before_late, [1, 3, 4]);

    let cat3 = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    let (st_l, loaded_late) = cat3.load_table("ns", "too_late");
    assert_eq!(st_l, 200);
    let rep_late = loaded_late.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(rep_late, "lnds_too_late");
    assert_eq!(log_timestamps(rep_late), vec![m(0), m(10), m(10), m(20)]);
    let after_late = [as_of(rep_late, m(5)), as_of(rep_late, m(15)), as_of(rep_late, m(25))];
    assert_eq!(after_late, before_late, "too-late repair must preserve AS OF TIMESTAMP answers");

    // Case 2: One entry too early -> [10:00, 10:10, 09:00, 10:20] repairs to [10:00, 10:10, 10:20, 10:20].
    let raw_early = seed_legacy_table(
        &g.0,
        "too_early",
        &[(11, m(0)), (12, m(10)), (13, m(-60)), (14, m(20))],
    );
    let before_early = [as_of(&raw_early, m(5)), as_of(&raw_early, m(15)), as_of(&raw_early, m(25))];
    assert_eq!(before_early, [11, 12, 14]);

    let cat3b = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    let (st_e, loaded_early) = cat3b.load_table("ns", "too_early");
    assert_eq!(st_e, 200);
    let rep_early = loaded_early.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(rep_early, "lnds_too_early");
    assert_eq!(log_timestamps(rep_early), vec![m(0), m(10), m(20), m(20)]);
    let after_early = [as_of(rep_early, m(5)), as_of(rep_early, m(15)), as_of(rep_early, m(25))];
    assert_eq!(after_early, before_early, "too-early repair must preserve AS OF TIMESTAMP answers");

    // Case 3: Wrong entry in first place -> [11:00, 10:00, 10:10, 10:20] repairs to [10:00, 10:00, 10:10, 10:20].
    let raw_first = seed_legacy_table(
        &g.0,
        "wrong_first",
        &[(21, m(60)), (22, m(0)), (23, m(10)), (24, m(20))],
    );
    let before_first = [as_of(&raw_first, m(5)), as_of(&raw_first, m(15)), as_of(&raw_first, m(25))];
    assert_eq!(before_first, [22, 23, 24]);

    let cat3c = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    let (st_f, loaded_first) = cat3c.load_table("ns", "wrong_first");
    assert_eq!(st_f, 200);
    let rep_first = loaded_first.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(rep_first, "lnds_wrong_first");
    assert_eq!(log_timestamps(rep_first), vec![m(0), m(0), m(10), m(20)]);
    let after_first = [as_of(rep_first, m(5)), as_of(rep_first, m(15)), as_of(rep_first, m(25))];
    assert_eq!(after_first, before_first, "wrong-first repair must preserve AS OF TIMESTAMP answers");

    // Case 4: Disorder strictly below 60 seconds -> left untouched.
    let _raw_small = seed_legacy_table(
        &g.0,
        "small_jitter",
        &[(31, s(30)), (32, s(0)), (33, s(60))],
    );
    let cat3d = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    let (st_j, loaded_jitter) = cat3d.load_table("ns", "small_jitter");
    assert_eq!(st_j, 200);
    let rep_jitter = loaded_jitter.get("metadata").unwrap();
    assert_eq!(
        log_timestamps(rep_jitter),
        vec![s(30), s(0), s(60)],
        "disorder strictly below 60 seconds must be left as is"
    );
}

/// A client-supplied snapshot timestamp more than one day in the future (e.g. microseconds instead
/// of milliseconds) must NEVER be refused, and subsequent commits on `main` at apply level 3 must
/// skip entries more than one day ahead of their own time so one outlier cannot push all later
/// `main` log entries into the far future.
#[test]
fn iceberg_future_outlier_over_one_day_skipped_not_refused() {
    use trajectdb::storage::iceberg_catalog::{resolve_snapshot_from_metadata, IcebergReadTarget};

    let g = DirGuard(temp_dir("future_outlier_skip"));
    let cat = IcebergRestCatalog::open(&g.0, local_file_uri(&g.0)).unwrap();
    assert_eq!(cat.create_namespace("ns", BTreeMap::new()).0, 200);
    let schema = json::parse(
        r#"{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        cat.create_table_from_spec("ns", "t", Some(&schema), None, None, BTreeMap::new(), None)
            .0,
        200
    );

    let now_ms = (now_unix_nanos() / 1_000_000) as i64;
    let t_micros = now_ms.saturating_mul(1_000); // microseconds (~year 55,000 -> >> 1 day ahead)

    // 1. Seed normal S1, then commit S2 with a microsecond timestamp: accepted (never refused!).
    let u1 = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":501,"timestamp-ms":{now_ms},"manifest-list":"file:///tmp/s501.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":501}"#,
        )
        .unwrap(),
    ];
    assert_eq!(cat.commit_table_updates("ns", "t", &[], &u1).0, 200);

    let u2 = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":502,"parent-snapshot-id":501,"timestamp-ms":{t_micros},"manifest-list":"file:///tmp/s502.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":502}"#,
        )
        .unwrap(),
    ];
    let (st2, r2) = cat.commit_table_updates("ns", "t", &[], &u2);
    assert_eq!(st2, 200, "far-future snapshot timestamp must not be refused: {r2:?}");
    let snap502_ts = r2
        .get("metadata")
        .unwrap()
        .get("snapshots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(502))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(snap502_ts, t_micros, "client snapshot timestamp stays unchanged");

    // 2. Explicit `set-snapshot-ref` commit S503 at normal time: skips >1-day outlier, stays at t3.
    let t3 = now_ms + 5_000;
    let u3 = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":503,"parent-snapshot-id":502,"timestamp-ms":{t3},"manifest-list":"file:///tmp/s503.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":503}"#,
        )
        .unwrap(),
    ];
    let (st3, r3) = cat.commit_table_updates("ns", "t", &[], &u3);
    assert_eq!(st3, 200, "{r3:?}");
    let meta3 = r3.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta3, "after_outlier_explicit_ref");
    let log503_ts = meta3
        .get("snapshot-log")
        .unwrap()
        .as_array()
        .unwrap()
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert_eq!(log503_ts, t3, "normal commit after >1-day outlier must stay at normal time");
    let res3 = resolve_snapshot_from_metadata(meta3, &IcebergReadTarget::TimestampMs(t3 + 500))
        .unwrap()
        .unwrap();
    assert_eq!(res3.snapshot_id, 503);

    // 3. Another >1-day outlier S504 followed by implicit-ref `commit_table_updates` S505.
    let u4 = vec![json::parse(&format!(
        r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":504,"parent-snapshot-id":503,"timestamp-ms":{t_micros},"manifest-list":"file:///tmp/s504.avro","summary":{{"operation":"append"}}}}}}"#
    ))
    .unwrap()];
    assert_eq!(cat.commit_table_updates("ns", "t", &[], &u4).0, 200);
    let t5 = now_ms + 10_000;
    let u5 = vec![json::parse(&format!(
        r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":505,"parent-snapshot-id":504,"timestamp-ms":{t5},"manifest-list":"file:///tmp/s505.avro","summary":{{"operation":"append"}}}}}}"#
    ))
    .unwrap()];
    let (st5, r5) = cat.commit_table_updates("ns", "t", &[], &u5);
    assert_eq!(st5, 200, "{r5:?}");
    let meta5 = r5.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta5, "after_outlier_implicit_ref");
    assert_eq!(
        meta5
            .get("snapshot-log")
            .unwrap()
            .as_array()
            .unwrap()
            .last()
            .and_then(|e| e.get("timestamp-ms"))
            .and_then(|v| v.as_i64()),
        Some(t5)
    );

    // 4. Another >1-day outlier S506 followed by `commit_table_snapshot` S507.
    let mut c6 = IcebergSnapshotCommit::append(506, "file:///tmp/s506.avro");
    c6.timestamp_ms = Some(t_micros);
    assert_eq!(cat.commit_table_snapshot("ns", "t", Some(505), c6).0, 200);
    let t7 = now_ms + 15_000;
    let mut c7 = IcebergSnapshotCommit::append(507, "file:///tmp/s507.avro");
    c7.timestamp_ms = Some(t7);
    let (st7, r7) = cat.commit_table_snapshot("ns", "t", Some(506), c7);
    assert_eq!(st7, 200, "{r7:?}");
    let meta7 = r7.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta7, "after_outlier_commit_table_snapshot");
    assert_eq!(
        meta7
            .get("snapshot-log")
            .unwrap()
            .as_array()
            .unwrap()
            .last()
            .and_then(|e| e.get("timestamp-ms"))
            .and_then(|v| v.as_i64()),
        Some(t7)
    );
}
