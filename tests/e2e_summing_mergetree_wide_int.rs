//! Regression tests for `SummingMergeTree` wide-integer arithmetic (`UInt64`, `Int128`,
//! `UInt128`) and apply-level-3 rolling-upgrade gating:
//! 1. `UInt64` `Int + Int` sums crossing `i64::MAX` (e.g. `5e18 + 5e18 = 1e19`) preserve exact
//!    unsigned 64-bit sums on both `FINAL` reads and `OPTIMIZE TABLE ... FINAL` compaction.
//! 2. `UInt64` values above `i64::MAX` inserted via ClickHouse HTTP `JSONEachRow` and ClickHouse
//!    HTTP `FORMAT Native` (stored as strings) sum with exact `u128` arithmetic instead of going
//!    through `f64 as i64`.
//! 3. Both listed (`SummingMergeTree(s, u)`) and unlisted (`SummingMergeTree()`) `Int128` and
//!    `UInt128` columns sum with exact 128-bit arithmetic and drop zero-sum groups cleanly.
//! 4. Rolling-upgrade parity: under `ApplyLevelScope::enter(2)` (and in a mixed Multi-Raft cluster
//!    with a `v1.13.2` follower advertising `apply_level_max = 2`), level-2 `v1.13.2` summing
//!    semantics are preserved on reads and node-local compaction until all voters support level 3
//!    and adopt apply level 3.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{ApplyLevelScope, APPLY_LEVEL_MAX};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, TrajectDb};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_summing_wide_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn http_post(addr: &str, path: &str, content_type: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let txt = String::from_utf8_lossy(&resp).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, txt)
}

fn write_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_ch_str(buf: &mut Vec<u8>, s: &str) {
    write_varint(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

fn encode_native_u8_u64_block(rows: &[(u8, u64)]) -> Vec<u8> {
    let mut blk = Vec::new();
    write_varint(&mut blk, 2); // num columns
    write_varint(&mut blk, rows.len() as u64); // num rows
    write_ch_str(&mut blk, "k");
    write_ch_str(&mut blk, "UInt8");
    for &(k, _) in rows {
        blk.push(k);
    }
    write_ch_str(&mut blk, "bytes");
    write_ch_str(&mut blk, "UInt64");
    for &(_, v) in rows {
        blk.extend_from_slice(&v.to_le_bytes());
    }
    blk
}

#[test]
fn summing_mergetree_uint64_int_plus_int_and_jsoneachrow_and_native_and_int128_exact_sums() {
    let tmp = TempDir::new("wide_sum");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // 1. UInt64 Int + Int crossing i64::MAX (5e18 + 5e18 = 1e19, NOT i64::MAX!).
    db.query("CREATE TABLE b (k UInt8, bytes UInt64) ENGINE = SummingMergeTree(bytes) ORDER BY k")
        .unwrap();
    db.query("INSERT INTO b VALUES (1, 5000000000000000000)").unwrap();
    db.query("INSERT INTO b VALUES (1, 5000000000000000000)").unwrap();
    // Positive control: saturation at u64::MAX still clamps cleanly.
    db.query("INSERT INTO b VALUES (2, 18446744073709551610)").unwrap();
    db.query("INSERT INTO b VALUES (2, 100)").unwrap();

    let q_final = db
        .query("SELECT k, bytes FROM b FINAL ORDER BY k")
        .unwrap();
    assert_eq!(
        q_final.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::UInt(10_000_000_000_000_000_000)],
            vec![JsonValue::Int(2), JsonValue::UInt(u64::MAX)],
        ],
        "FINAL read must compute exact UInt64 sum across i64::MAX"
    );

    db.query("OPTIMIZE TABLE b FINAL").unwrap();
    let q_after = db.query("SELECT k, bytes FROM b ORDER BY k").unwrap();
    assert_eq!(
        q_after.rows, q_final.rows,
        "OPTIMIZE TABLE FINAL must persist exact UInt64 sum without capping at i64::MAX"
    );

    // 2. UInt64 values > i64::MAX inserted through ClickHouse HTTP JSONEachRow and FORMAT Native.
    db.query(
        "CREATE TABLE b_jer (k UInt8, bytes UInt64) ENGINE = SummingMergeTree(bytes) ORDER BY k",
    )
    .unwrap();
    db.query(
        "CREATE TABLE b_nat (k UInt8, bytes UInt64) ENGINE = SummingMergeTree(bytes) ORDER BY k",
    )
    .unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let payload = concat!(
        "{\"k\":1,\"bytes\":10000000000000000000}\n",
        "{\"k\":1,\"bytes\":1}\n",
        "{\"k\":2,\"bytes\":5000000000000000000}\n",
        "{\"k\":2,\"bytes\":5000000000000000000}\n",
    );
    let (st, body) = http_post(
        &srv.addr,
        "/?query=INSERT%20INTO%20b_jer%20FORMAT%20JSONEachRow",
        "application/json",
        payload.as_bytes(),
    );
    assert_eq!(st, 200, "JSONEachRow insert failed: {body}");

    let native_blk = encode_native_u8_u64_block(&[
        (1, 10_000_000_000_000_000_000u64),
        (1, 1u64),
        (2, 5_000_000_000_000_000_000u64),
        (2, 5_000_000_000_000_000_000u64),
    ]);
    let (nst, nbody) = http_post(
        &srv.addr,
        "/?query=INSERT%20INTO%20b_nat%20FORMAT%20Native",
        "application/octet-stream",
        &native_blk,
    );
    assert_eq!(nst, 200, "FORMAT Native insert failed: {nbody}");

    let expected_wire = vec![
        vec![JsonValue::Int(1), JsonValue::String("10000000000000000001".into())],
        vec![JsonValue::Int(2), JsonValue::String("10000000000000000000".into())],
    ];
    for tbl in ["b_jer", "b_nat"] {
        let f_res = db
            .query(&format!("SELECT k, toString(bytes) FROM {tbl} FINAL ORDER BY k"))
            .unwrap();
        assert_eq!(
            f_res.rows, expected_wire,
            "{tbl} UInt64 rows must sum accurately above i64::MAX on FINAL read"
        );
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL")).unwrap();
        let a_res = db
            .query(&format!("SELECT k, toString(bytes) FROM {tbl} ORDER BY k"))
            .unwrap();
        assert_eq!(
            a_res.rows, expected_wire,
            "{tbl} UInt64 rows must persist exact sum after OPTIMIZE TABLE FINAL"
        );
    }

    // 3. Listed AND unlisted Int128 and UInt128 columns in SummingMergeTree.
    for (tbl, eng) in [
        ("b128_listed", "SummingMergeTree(s, u)"),
        ("b128_auto", "SummingMergeTree()"),
    ] {
        db.query(&format!(
            "CREATE TABLE {tbl} (k UInt8, s Int128, u UInt128) ENGINE = {eng} ORDER BY k"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, 5000000000000000000, 10000000000000000000)"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, 5000000000000000000, 10000000000000000000)"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (2, '100000000000000000000000000', '200000000000000000000000000')"
        ))
        .unwrap();
        db.query(&format!("INSERT INTO {tbl} VALUES (2, '5', '7')"))
            .unwrap();
        // Positive control: zero-sum Int128/UInt128 group is dropped.
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (3, '100000000000000000000', 0)"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (3, '-100000000000000000000', 0)"
        ))
        .unwrap();

        let expected_128 = vec![
            vec![
                JsonValue::Int(1),
                JsonValue::String("10000000000000000000".into()),
                JsonValue::String("20000000000000000000".into()),
            ],
            vec![
                JsonValue::Int(2),
                JsonValue::String("100000000000000000000000005".into()),
                JsonValue::String("200000000000000000000000007".into()),
            ],
        ];
        let r128 = db
            .query(&format!("SELECT k, toString(s), toString(u) FROM {tbl} FINAL ORDER BY k"))
            .unwrap();
        assert_eq!(
            r128.rows, expected_128,
            "{tbl} Int128/UInt128 columns must sum with exact 128-bit arithmetic and drop zero-sum groups"
        );
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL")).unwrap();
        let r128_after = db
            .query(&format!("SELECT k, toString(s), toString(u) FROM {tbl} ORDER BY k"))
            .unwrap();
        assert_eq!(r128_after.rows, expected_128);
    }

    // 4. Rolling-upgrade parity: apply level 2 preserves v1.13.2 behavior so mixed-version
    //    clusters upgrading from v1.13.2 never diverge before adopting apply level 3.
    db.query(
        "CREATE TABLE b_l2 (k UInt8, bytes UInt64) ENGINE = SummingMergeTree(bytes) ORDER BY k",
    )
    .unwrap();
    db.query("INSERT INTO b_l2 VALUES (1, 5000000000000000000)").unwrap();
    db.query("INSERT INTO b_l2 VALUES (1, 5000000000000000000)").unwrap();
    let l2_res = {
        let _lvl2 = ApplyLevelScope::enter(2);
        db.query("SELECT bytes FROM b_l2 FINAL").unwrap()
    };
    assert_eq!(
        l2_res.rows,
        vec![vec![JsonValue::Int(i64::MAX)]],
        "apply level 2 must preserve v1.13.2 SummingMergeTree merge behavior during rolling upgrades"
    );
    let l3_res = {
        let _lvl3 = ApplyLevelScope::enter(3);
        db.query("SELECT bytes FROM b_l2 FINAL").unwrap()
    };
    assert_eq!(
        l3_res.rows,
        vec![vec![JsonValue::UInt(10_000_000_000_000_000_000)]],
        "apply level 3 must enable exact wide-integer SummingMergeTree sums"
    );
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = l.local_addr().expect("local_addr").to_string();
    drop(l);
    addr
}

fn spawn_mr_replica(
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
    let peers: HashMap<u64, String> = all_addrs
        .iter()
        .filter(|&&(id, _)| id != node_id)
        .map(|(id, a)| (*id, a.clone()))
        .collect();
    let mut scfg = ShardRaftConfig::new(
        0,
        node_id,
        node.addr().to_string(),
        peers,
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

fn wait_mr_leader(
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

fn wait_mr_apply_level(
    nodes: &[Option<Arc<MultiRaftClusterNode>>],
    target: u32,
    timeout: Duration,
) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes
            .iter()
            .flatten()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.apply_level == target))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all nodes to reach apply_level={target}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn commit_mr_sql(nodes: &[Option<Arc<MultiRaftClusterNode>>], sql: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (leader_idx, _) = wait_mr_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx]
            .as_ref()
            .expect("leader")
            .shard_group(0)
            .expect("shard 0");
        if let Ok(Ok((idx, term, n))) =
            group.propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            && group
                .wait_for_commit(idx, term, n, Duration::from_secs(5))
                .is_ok()
        {
            return idx;
        }
        assert!(Instant::now() < deadline, "failed to commit SQL: {sql}");
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn wait_mr_applied(nodes: &[Option<Arc<MultiRaftClusterNode>>], target_idx: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes
            .iter()
            .flatten()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= target_idx))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all nodes to apply index {target_idx}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn multiraft_rolling_upgrade_from_level_2_holds_until_all_voters_support_level_3() {
    assert_eq!(APPLY_LEVEL_MAX, 3);
    let tmp = TempDir::new("raft_l2_to_l3");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    // Nodes 1 & 2 are candidate (max=3); Node 3 simulates v1.13.2 (max=2).
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let override_max = (id == 3).then_some(2);
        let (n, db) = spawn_mr_replica(&tmp.0, id, addr, &addrs, override_max);
        nodes.push(Some(n));
        dbs.push(Some(db));
    }

    // Mixed cluster MUST adopt level 2 (safe for v1.13.2) and MUST stay at level 2.
    wait_mr_apply_level(&nodes, 2, Duration::from_secs(10));
    std::thread::sleep(Duration::from_millis(350));
    for (i, n) in nodes.iter().flatten().enumerate() {
        assert_eq!(
            n.shard_status(0).unwrap().apply_level,
            2,
            "mixed v1.13.2 cluster node {i} must stay at apply level 2 until all voters upgrade"
        );
    }

    commit_mr_sql(
        &nodes,
        "CREATE TABLE smt_roll (k UInt8, bytes UInt64) ENGINE = SummingMergeTree(bytes) ORDER BY k",
    );
    commit_mr_sql(&nodes, "INSERT INTO smt_roll VALUES (1, 5000000000000000000)");
    commit_mr_sql(&nodes, "INSERT INTO smt_roll VALUES (1, 5000000000000000000)");
    let opt_l2_idx = commit_mr_sql(&nodes, "OPTIMIZE TABLE smt_roll FINAL");
    wait_mr_applied(&nodes, opt_l2_idx, Duration::from_secs(10));

    // At level 2, every replica (including candidate nodes 1 & 2) agrees with v1.13.2 (i64::MAX).
    for (i, db) in dbs.iter().flatten().enumerate() {
        let r = db
            .query("SELECT bytes FROM smt_roll WHERE k = 1")
            .unwrap();
        assert_eq!(
            r.rows,
            vec![vec![JsonValue::Int(i64::MAX)]],
            "node {i} must agree on level-2 SummingMergeTree compaction during rolling upgrade"
        );
    }

    // Upgrade node 3 from v1.13.2 (max=2) to candidate (max=3): cluster adopts level 3.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_mr_replica(&tmp.0, 3, &addrs[2].1, &addrs, None);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);

    wait_mr_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));

    commit_mr_sql(&nodes, "INSERT INTO smt_roll VALUES (2, 5000000000000000000)");
    commit_mr_sql(&nodes, "INSERT INTO smt_roll VALUES (2, 5000000000000000000)");
    let opt_l3_idx = commit_mr_sql(&nodes, "OPTIMIZE TABLE smt_roll FINAL");
    wait_mr_applied(&nodes, opt_l3_idx, Duration::from_secs(10));

    // At level 3, all 3 replicas agree on the exact UInt64 sum (10_000_000_000_000_000_000).
    for (i, db) in dbs.iter().flatten().enumerate() {
        let r = db
            .query("SELECT bytes FROM smt_roll WHERE k = 2")
            .unwrap();
        assert_eq!(
            r.rows,
            vec![vec![JsonValue::UInt(10_000_000_000_000_000_000)]],
            "node {i} must compute exact UInt64 SummingMergeTree sum after adopting apply level 3"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
}

#[test]
fn multiraft_adopt_level_3_compaction_timing_determinism_across_u64_i128_u128() {
    use trajectdb::storage::custom_tables::CompactionOptions;

    assert_eq!(APPLY_LEVEL_MAX, 3);
    let tmp = TempDir::new("raft_l3_compact_det");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();

    // Start a 3-node cluster held at level 2 by node 3 simulating v1.13.2 (max=2).
    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = Vec::new();
    let mut dbs: Vec<Option<Arc<TrajectDb>>> = Vec::new();
    for &(id, ref addr) in &addrs {
        let override_max = (id == 3).then_some(2);
        let (n, db) = spawn_mr_replica(&tmp.0, id, addr, &addrs, override_max);
        nodes.push(Some(n));
        dbs.push(Some(db));
    }

    wait_mr_apply_level(&nodes, 2, Duration::from_secs(10));

    // Create UInt64, listed Int128, listed UInt128, and unlisted Int128/UInt128 SummingMergeTree
    // tables and insert duplicate keys WITHOUT calling OPTIMIZE TABLE yet.
    for sql in [
        "CREATE TABLE det_u64 (k UInt8, bytes UInt64) ENGINE = SummingMergeTree(bytes) ORDER BY k",
        "INSERT INTO det_u64 VALUES (1, 5000000000000000000)",
        "INSERT INTO det_u64 VALUES (1, 5000000000000000000)",
        "CREATE TABLE det_i128 (k UInt8, s Int128) ENGINE = SummingMergeTree(s) ORDER BY k",
        "INSERT INTO det_i128 VALUES (1, 5000000000000000000)",
        "INSERT INTO det_i128 VALUES (1, 5000000000000000000)",
        "CREATE TABLE det_u128 (k UInt8, u UInt128) ENGINE = SummingMergeTree(u) ORDER BY k",
        "INSERT INTO det_u128 VALUES (1, 5000000000000000000)",
        "INSERT INTO det_u128 VALUES (1, 5000000000000000000)",
        "CREATE TABLE det_auto128 (k UInt8, s Int128, u UInt128) ENGINE = SummingMergeTree() ORDER BY k",
        "INSERT INTO det_auto128 VALUES (1, 5000000000000000000, 10)",
        "INSERT INTO det_auto128 VALUES (1, 5000000000000000000, 20)",
    ] {
        let idx = commit_mr_sql(&nodes, sql);
        wait_mr_applied(&nodes, idx, Duration::from_secs(10));
    }

    // Replica 1 runs node-local compaction BEFORE AdoptApplyLevel(3) while Replica 2 does NOT.
    let db1 = dbs[0].as_ref().unwrap();
    for tbl in ["det_u64", "det_i128", "det_u128", "det_auto128"] {
        db1.custom_tables()
            .compact_table_with(tbl, CompactionOptions::layout_only())
            .expect("node-local compaction on replica 1 at level 2");
    }

    // Upgrade node 3 from max=2 to max=3 -> cluster adopts apply level 3!
    // During AdoptApplyLevel(3), every replica deterministically compacts pre-existing
    // SummingMergeTree tables under level-2 rules before level 3 activates.
    if let Some(n3) = nodes[2].take() {
        n3.stop();
    }
    dbs[2] = None;
    let (n3_up, db3_up) = spawn_mr_replica(&tmp.0, 3, &addrs[2].1, &addrs, None);
    nodes[2] = Some(n3_up);
    dbs[2] = Some(db3_up);

    wait_mr_apply_level(&nodes, APPLY_LEVEL_MAX, Duration::from_secs(10));

    // Also run node-local compaction on Replica 2 AFTER AdoptApplyLevel(3) to prove compaction
    // timing before vs after adoption produces bit-identical state across all replicas!
    let db2 = dbs[1].as_ref().unwrap();
    for tbl in ["det_u64", "det_i128", "det_u128", "det_auto128"] {
        db2.custom_tables()
            .compact_table_with(tbl, CompactionOptions::layout_only())
            .expect("node-local compaction on replica 2 after level 3");
    }

    let queries = [
        ("det_u64", "SELECT k, toString(bytes) FROM det_u64 FINAL ORDER BY k"),
        ("det_i128", "SELECT k, toString(s) FROM det_i128 FINAL ORDER BY k"),
        ("det_u128", "SELECT k, toString(u) FROM det_u128 FINAL ORDER BY k"),
        (
            "det_auto128",
            "SELECT k, toString(s), toString(u) FROM det_auto128 FINAL ORDER BY k",
        ),
    ];
    for (tbl, q) in queries {
        let r1 = dbs[0].as_ref().unwrap().query(q).unwrap().rows;
        let r2 = dbs[1].as_ref().unwrap().query(q).unwrap().rows;
        let r3 = dbs[2].as_ref().unwrap().query(q).unwrap().rows;
        assert_eq!(
            r1, r2,
            "{tbl}: replica 1 (compacted before AdoptApplyLevel(3)) and replica 2 (compacted after) diverged!"
        );
        assert_eq!(
            r1, r3,
            "{tbl}: replica 1 and upgraded replica 3 diverged after AdoptApplyLevel(3)!"
        );
    }

    // Now write new level-3 rows (`k = 2`) into all 4 tables and verify all 3 replicas agree on
    // exact wide-integer sums after level-3 adoption!
    for sql in [
        "INSERT INTO det_u64 VALUES (2, 5000000000000000000)",
        "INSERT INTO det_u64 VALUES (2, 5000000000000000000)",
        "INSERT INTO det_i128 VALUES (2, 5000000000000000000)",
        "INSERT INTO det_i128 VALUES (2, 5000000000000000000)",
        "INSERT INTO det_u128 VALUES (2, 5000000000000000000)",
        "INSERT INTO det_u128 VALUES (2, 5000000000000000000)",
        "INSERT INTO det_auto128 VALUES (2, 5000000000000000000, 10000000000000000000)",
        "INSERT INTO det_auto128 VALUES (2, 5000000000000000000, 10000000000000000000)",
    ] {
        let idx = commit_mr_sql(&nodes, sql);
        wait_mr_applied(&nodes, idx, Duration::from_secs(10));
    }
    for (i, db) in dbs.iter().flatten().enumerate() {
        assert_eq!(
            db.query("SELECT toString(bytes) FROM det_u64 FINAL WHERE k = 2")
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("10000000000000000000".into())]],
            "node {i} det_u64 k=2 at level 3"
        );
        assert_eq!(
            db.query("SELECT toString(s) FROM det_i128 FINAL WHERE k = 2")
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("10000000000000000000".into())]],
            "node {i} det_i128 k=2 at level 3"
        );
        assert_eq!(
            db.query("SELECT toString(u) FROM det_u128 FINAL WHERE k = 2")
                .unwrap()
                .rows,
            vec![vec![JsonValue::String("10000000000000000000".into())]],
            "node {i} det_u128 k=2 at level 3"
        );
        assert_eq!(
            db.query("SELECT toString(s), toString(u) FROM det_auto128 FINAL WHERE k = 2")
                .unwrap()
                .rows,
            vec![vec![
                JsonValue::String("10000000000000000000".into()),
                JsonValue::String("20000000000000000000".into()),
            ]],
            "node {i} det_auto128 k=2 at level 3"
        );
    }

    for n in nodes.drain(..).flatten() {
        n.stop();
    }
}
