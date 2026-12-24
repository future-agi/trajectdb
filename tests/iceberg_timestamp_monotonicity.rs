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
                last_updated >= ts,
                "{label}: invalid update timestamp {last_updated} before snapshot-log[{i}] at {ts} (skew={}ms)",
                last_updated - ts
            );
            assert!(
                ts >= prev_ts,
                "{label}: non-monotonic snapshot-log[{i}] timestamp {ts} < previous {prev_ts}"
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
                last_updated >= ts,
                "{label}: invalid update timestamp {last_updated} before metadata-log[{i}] at {ts} (skew={}ms)",
                last_updated - ts
            );
            assert!(
                ts >= prev_ts,
                "{label}: non-monotonic metadata-log[{i}] timestamp {ts} < previous {prev_ts}"
            );
            prev_ts = ts;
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

    // 5. Staged / non-main branch `add-snapshot` with a further-ahead client timestamp (no
    //    `snapshot-log` entry written for non-main refs) must still advance `last-updated-ms`.
    let staged_future_ms = client_future_ms + 120_000;
    let branch_updates = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":203,"timestamp-ms":{staged_future_ms},"manifest-list":"file:///tmp/ml203.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"dev_branch","type":"branch","snapshot-id":203}"#,
        )
        .unwrap(),
    ];
    let (st5, resp5) = cat.commit_table_updates("ns", "skewed", &[], &branch_updates);
    assert_eq!(st5, 200, "{resp5:?}");
    let meta5 = resp5.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta5, "non_main_branch_future_snapshot");
    assert!(
        meta5.get("last-updated-ms").and_then(|v| v.as_i64()).unwrap() >= staged_future_ms,
        "non-main branch add-snapshot must advance last-updated-ms >= {staged_future_ms}"
    );

    // 6. Second writer with a slower client clock (older `timestamp-ms` than the prior snapshot)
    //    must have its snapshot and `snapshot-log` timestamp clamped monotonically so readers
    //    never observe a backward `snapshot-log` step.
    let lagging_client_ms = (now_unix_nanos() / 1_000_000) as i64 - 60_000;
    let lagging_updates = vec![
        json::parse(&format!(
            r#"{{"action":"add-snapshot","snapshot":{{"snapshot-id":204,"timestamp-ms":{lagging_client_ms},"manifest-list":"file:///tmp/ml204.avro","summary":{{"operation":"append"}}}}}}"#
        ))
        .unwrap(),
        json::parse(
            r#"{"action":"set-snapshot-ref","ref-name":"main","type":"branch","snapshot-id":204}"#,
        )
        .unwrap(),
    ];
    let (st6, resp6) = cat.commit_table_updates("ns", "skewed", &[], &lagging_updates);
    assert_eq!(st6, 200, "{resp6:?}");
    let meta6 = resp6.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(meta6, "lagging_second_writer");
    let snap_log6 = meta6.get("snapshot-log").and_then(|v| v.as_array()).unwrap();
    let ts6 = snap_log6
        .last()
        .and_then(|e| e.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(
        ts6 > staged_future_ms,
        "lagging client snapshot timestamp must be clamped above prior metadata floor ({staged_future_ms}), got {ts6}"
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

/// `IcebergRestCatalog::commit_table_snapshot` must also clamp explicit lagging client-supplied
/// `timestamp_ms` values monotonically against prior snapshots while preserving synthetic
/// historical timestamps on fresh tables with no prior snapshots.
#[test]
fn iceberg_commit_table_snapshot_clamps_lagging_client_timestamps() {
    use trajectdb::storage::iceberg_catalog::IcebergSnapshotCommit;

    let g = DirGuard(temp_dir("snap_commit_clamp"));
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

    // 1. Fresh table (no prior snapshot): historical timestamp 1000 is preserved as-is.
    let mut c1 = IcebergSnapshotCommit::append(101, "file:///tmp/s101.avro");
    c1.timestamp_ms = Some(1_000);
    let (st1, r1) = cat.commit_table_snapshot("ns", "t", None, c1);
    assert_eq!(st1, 200, "{r1:?}");
    let m1 = r1.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(m1, "commit_snap_historical");
    assert_eq!(
        m1.get("snapshots").unwrap().as_array().unwrap()[0]
            .get("timestamp-ms")
            .and_then(|v| v.as_i64()),
        Some(1_000)
    );

    // 2. Writer A commits a future-skewed timestamp.
    let future_ts = 5_000_000_000_000i64;
    let mut c2 = IcebergSnapshotCommit::append(202, "file:///tmp/s202.avro");
    c2.timestamp_ms = Some(future_ts);
    let (st2, r2) = cat.commit_table_snapshot("ns", "t", Some(101), c2);
    assert_eq!(st2, 200, "{r2:?}");
    let m2 = r2.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(m2, "commit_snap_future");

    // 3. Writer B with lagging clock commits an earlier explicit timestamp: must clamp >= future_ts + 1.
    let mut c3 = IcebergSnapshotCommit::append(303, "file:///tmp/s303.avro");
    c3.timestamp_ms = Some(future_ts - 60_000);
    let (st3, r3) = cat.commit_table_snapshot("ns", "t", Some(202), c3);
    assert_eq!(st3, 200, "{r3:?}");
    let m3 = r3.get("metadata").unwrap();
    assert_iceberg_metadata_timestamps_valid(m3, "commit_snap_lagging");
    let snaps3 = m3.get("snapshots").unwrap().as_array().unwrap();
    let ts3 = snaps3
        .iter()
        .find(|s| s.get("snapshot-id").and_then(|v| v.as_i64()) == Some(303))
        .and_then(|s| s.get("timestamp-ms"))
        .and_then(|v| v.as_i64())
        .unwrap();
    assert!(
        ts3 > future_ts,
        "lagging explicit timestamp in commit_table_snapshot must clamp above prior snapshot {future_ts}, got {ts3}"
    );
}
