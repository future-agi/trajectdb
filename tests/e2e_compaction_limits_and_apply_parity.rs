//! End-to-end tests for compaction edge index limits:
//! - leader pre-proposal budget checks with no node-local budget enforcement during apply,
//! - apply-level gating of the 512-byte identifier cap (levels 1/2 keep 65,536 bytes; level 3
//!   and leader pre-checks enforce 512 bytes),
//! - per-tenant isolation, zero-growth trace-head updates, and Prometheus metric visibility.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardRaftConfig,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::{base64_encode, hex_encode};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::storage::merkle_dag::CompactionEdge;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_compaction_limits_{}_{}",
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

fn make_turn_hashes(seed: u32, count: usize) -> Vec<[u8; 32]> {
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&seed.to_le_bytes());
        h[4..8].copy_from_slice(&((i as u32) + 1).to_le_bytes());
        h[31] = 0x5A;
        out.push(h);
    }
    out
}

fn make_edge(trace_id: &str, tenant_id: &str, seed: u32, turn_count: usize) -> CompactionEdge {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x11;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x22;
    CompactionEdge::new(
        trace_id,
        tenant_id,
        1,
        pre,
        make_turn_hashes(seed, turn_count),
        sum,
        None,
        1_000,
        100,
        1_000_000 + i64::from(seed),
        "summary",
        BTreeMap::new(),
    )
}

fn make_compaction_record_body(
    trace_id: &str,
    tenant_id: &str,
    strategy: &str,
    seed: u32,
) -> Vec<u8> {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x31;
    let mut turn = [0u8; 32];
    turn[0..4].copy_from_slice(&seed.to_le_bytes());
    turn[30] = 0x32;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x33;
    format!(
        r#"{{"trace_id":"{trace_id}","tenant_id":"{tenant_id}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_node_hash":"{}","strategy":"{strategy}","timestamp_ns":1000001}}"#,
        hex_encode(&pre),
        hex_encode(&turn),
        hex_encode(&sum),
    )
    .into_bytes()
}

fn make_compaction_record_body_with_turns(
    trace_id: &str,
    tenant_id: &str,
    strategy: &str,
    seed: u32,
    turn_count: usize,
) -> Vec<u8> {
    let mut pre = [0u8; 32];
    pre[0..4].copy_from_slice(&seed.to_le_bytes());
    pre[30] = 0x31;
    let mut sum = [0u8; 32];
    sum[0..4].copy_from_slice(&seed.to_le_bytes());
    sum[30] = 0x33;
    let hashes = make_turn_hashes(seed, turn_count);
    let mut hashes_json = String::with_capacity(turn_count.saturating_mul(67));
    for (idx, h) in hashes.iter().enumerate() {
        if idx > 0 {
            hashes_json.push(',');
        }
        hashes_json.push('"');
        hashes_json.push_str(&hex_encode(h));
        hashes_json.push('"');
    }
    format!(
        r#"{{"trace_id":"{trace_id}","tenant_id":"{tenant_id}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":[{hashes_json}],"summary_node_hash":"{}","strategy":"{strategy}","timestamp_ns":1000001}}"#,
        hex_encode(&pre),
        hex_encode(&sum),
    )
    .into_bytes()
}

fn post_compaction_record_resp(db: &TrajectDb, body: Vec<u8>) -> (u16, String) {
    let req = HttpRequest {
        method: "POST".into(),
        path: "/api/v1/compaction/record".into(),
        query: String::new(),
        headers: HashMap::new(),
        body,
    };
    let resp = handle_request(db, &req);
    (resp.status, String::from_utf8_lossy(&resp.body).into_owned())
}

fn post_compaction_record(db: &TrajectDb, body: Vec<u8>) -> u16 {
    post_compaction_record_resp(db, body).0
}

#[test]
fn e2e_compaction_id_cap_respects_apply_level_and_leader_precheck() {
    let dir = make_temp_dir("id_cap_levels");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    let long_trace = "t".repeat(600);
    let long_strat = "s".repeat(600);

    // Direct single-node requests must enforce the 512-byte cap.
    assert_eq!(
        post_compaction_record(
            &db,
            make_compaction_record_body(&long_trace, "tenant-a", "summary", 1)
        ),
        413,
        "direct request with 600-byte trace_id must return 413"
    );
    assert_eq!(
        post_compaction_record(
            &db,
            make_compaction_record_body("trace-short-strat", "tenant-a", &long_strat, 2)
        ),
        413,
        "direct request with 600-byte strategy must return 413"
    );

    // At apply levels 1 and 2 (rolling upgrade parity with v1.13.2), 600-byte trace_id and
    // strategy must succeed during replicated apply.
    {
        let _l1 = ApplyLevelScope::enter(1);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body(&long_trace, "tenant-a", "summary", 3)
            ),
            201,
            "apply level 1 must keep v1.13.2 65536-byte cap for trace_id"
        );
    }
    {
        let _l2 = ApplyLevelScope::enter(2);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body("trace-l2-strat", "tenant-a", &long_strat, 4)
            ),
            201,
            "apply level 2 must keep v1.13.2 65536-byte cap for strategy"
        );
    }

    // At apply level 3, the 512-byte cap is enforced at apply too.
    {
        let _l3 = ApplyLevelScope::enter(3);
        assert_eq!(
            post_compaction_record(
                &db,
                make_compaction_record_body(&"z".repeat(600), "tenant-a", "summary", 5)
            ),
            413,
            "apply level 3 must enforce the 512-byte cap"
        );
    }

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_per_tenant_isolation_zero_growth_head_and_metrics() {
    let dir = make_temp_dir("tenant_isolation");
    let mut cfg = DbConfig::new(&dir);
    cfg.compaction_index_max_bytes = Some(256 * 1024 * 1024);
    let db = TrajectDb::open(cfg).expect("open db");

    // Fill tenant-a's compaction index share with 100,000-turn edges until tenant-a hits its cap.
    let mut hit_cap = false;
    let mut stored_a = 0u32;
    for i in 1..=140u32 {
        let edge = make_edge(&format!("tenant-a-trace-{i}"), "tenant-a", i, 100_000);
        match db.record_compaction_edge(edge) {
            Ok(_) => stored_a += 1,
            Err(DbError::PayloadTooLarge(_)) => {
                hit_cap = true;
                break;
            }
            Err(other) => panic!("unexpected error on edge {i}: {other:?}"),
        }
    }
    assert!(hit_cap, "tenant-a should reach its compaction index budget cap");
    assert!(stored_a >= 1, "at least one edge for tenant-a must succeed");

    // Another tenant MUST NOT be locked out when tenant-a hits its cap (use a 50k-turn edge
    // (~8.8 MB), which would fail against a full shared 256 MiB global cap where <5 MB remains).
    let tenant_b_edge = make_edge("tenant-b-trace-1", "tenant-b", 900_001, 50_000);
    db.record_compaction_edge(tenant_b_edge)
        .expect("tenant-b must still be able to record compaction edges when tenant-a is full");

    // Updating the trace head of an already-tracked tenant-a trace adds 0 bytes and MUST succeed.
    let mut new_head = [0u8; 32];
    new_head[0] = 0x77;
    new_head[31] = 0x88;
    db.record_compaction_trace_head("tenant-a-trace-1", "tenant-a", new_head)
        .expect("zero-growth trace head update on existing trace must succeed even at cap");

    // Prometheus metrics must report compaction index usage and budget.
    let metrics = db.prometheus_metrics().expect("prometheus_metrics");
    assert!(
        metrics.contains("trajectdb_compaction_index_bytes "),
        "metrics must expose trajectdb_compaction_index_bytes"
    );
    assert!(
        metrics.contains("trajectdb_compaction_index_limit_bytes "),
        "metrics must expose trajectdb_compaction_index_limit_bytes"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_multiraft_replicas_with_different_index_sizes_do_not_diverge() {
    let dir = make_temp_dir("multiraft_parity");
    let addrs: Vec<(u64, String)> = (1..=3u64).map(|id| (id, free_addr())).collect();
    let peers_excluding = |self_id: u64| -> HashMap<u64, String> {
        addrs
            .iter()
            .filter(|&&(id, _)| id != self_id)
            .map(|(id, a)| (*id, a.clone()))
            .collect()
    };

    // Give all 3 replicas the exact same explicit compaction index budget (16 MiB total / 4 MiB
    // per tenant) so we can deterministically saturate a follower or leader regardless of which
    // node wins leader election.
    let db1 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n1"))).expect("open db1"));
    let db2 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n2"))).expect("open db2"));
    let db3 = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db_n3"))).expect("open db3"));
    let dbs = [Arc::clone(&db1), Arc::clone(&db2), Arc::clone(&db3)];
    for db in &dbs {
        db.set_compaction_index_budget(16 * 1024 * 1024, Some(4 * 1024 * 1024))
            .expect("set explicit budget");
    }

    let mut nodes = Vec::new();
    for (idx, &(id, ref addr)) in addrs.iter().enumerate() {
        let node_dir = dir.join(format!("node_{id}"));
        let mut ncfg = MultiRaftNodeConfig::new(id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 240;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn node");
        let mut scfg = ShardRaftConfig::new(
            0,
            id,
            node.addr().to_string(),
            peers_excluding(id),
            node_dir,
            Arc::clone(&dbs[idx]),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        node.add_shard_with_config(scfg).expect("attach shard");
        nodes.push(node);
    }

    // Wait for leader election FIRST so the test deterministically exercises BOTH:
    //  (A) emptier leader committing an edge that exceeds a full follower's local cap (verifying
    //      ALL 3 replicas apply it identically with zero halts or divergence), AND
    //  (B) full leader rejecting an over-cap edge BEFORE appending to Raft (0 replicas change).
    let deadline = Instant::now() + Duration::from_secs(10);
    let leader_idx = loop {
        if let Some(li) = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|st| st.role == RaftRole::Leader)
        }) {
            break li;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(20));
    };
    let follower_idx = (leader_idx + 1) % 3;
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Leader pre-proposal check: an oversized 600-byte trace_id must be rejected BEFORE commit.
    let oversized_body =
        make_compaction_record_body(&"q".repeat(600), "tenant-pre", "summary", 888_001);
    let pre_err = leader_group.propose_cmd_local(
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/compaction/record".into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body_b64: base64_encode(&oversized_body),
            auth_token: None,
            principal: None,
        },
        None,
    );
    assert!(
        matches!(pre_err, Err(DbError::PayloadTooLarge(_))),
        "leader must refuse 600-byte trace_id pre-proposal before Raft log, got {pre_err:?}"
    );

    let fill_to_cap = |db: &TrajectDb, tag: &str, seed_base: u32| {
        let mut filled = 0u32;
        for i in 1..=20u32 {
            let edge = make_edge(&format!("{tag}-big-{i}"), "tenant-pre", seed_base + i, 5_000);
            match db.record_compaction_edge(edge) {
                Ok(_) => filled += 1,
                Err(DbError::PayloadTooLarge(_)) => break,
                Err(other) => panic!("unexpected fill error: {other:?}"),
            }
        }
        for i in 1..=20u32 {
            let edge = make_edge(
                &format!("{tag}-top-{i}"),
                "tenant-pre",
                seed_base + 1_000 + i,
                1_000,
            );
            match db.record_compaction_edge(edge) {
                Ok(_) => filled += 1,
                Err(DbError::PayloadTooLarge(_)) => break,
                Err(other) => panic!("unexpected top-off error: {other:?}"),
            }
        }
        assert!(filled >= 1, "must fill at least one edge for {tag}");
        assert!(
            matches!(
                db.record_compaction_edge(make_edge(
                    &format!("{tag}-overflow-probe"),
                    "tenant-pre",
                    seed_base + 5_000,
                    10_000,
                )),
                Err(DbError::PayloadTooLarge(_))
            ),
            "{tag} must be saturated so a 10k-turn edge overflows its local per-tenant cap"
        );
    };

    let make_big_cmd = |trace_id: &str, seed: u32| {
        let hashes: Vec<String> = make_turn_hashes(seed, 10_000)
            .into_iter()
            .map(|h| format!("\"{}\"", hex_encode(&h)))
            .collect();
        let pre = hex_encode(&[0x41u8; 32]);
        let sum = hex_encode(&[0x42u8; 32]);
        let body = format!(
            r#"{{"trace_id":"{trace_id}","tenant_id":"tenant-pre","compaction_seq":1,"pre_compaction_head":"{pre}","compacted_turn_hashes":[{}],"summary_node_hash":"{sum}","strategy":"summary","timestamp_ns":1000002}}"#,
            hashes.join(",")
        )
        .into_bytes();
        MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: "POST".into(),
            path: "/api/v1/compaction/record".into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body_b64: base64_encode(&body),
            auth_token: None,
            principal: None,
        }
    };

    // Scenario A: Saturate `follower_idx`'s local compaction index while `leader_idx` is empty.
    // Proposing a 10,000-turn edge (~1.76 MiB) on the emptier leader MUST commit and apply
    // identically on ALL 3 replicas — including the full follower!
    fill_to_cap(&dbs[follower_idx], "follower-pre", 10_000);
    let before_mem: Vec<usize> = dbs
        .iter()
        .map(|db| db.compaction_index_mem_stats().expect("mem stats before").0)
        .collect();
    let (idx, term, n) = leader_group
        .propose_cmd_local(make_big_cmd("replicated-big-parity", 777_002), None)
        .expect("emptier leader propose ok")
        .expect("leader");
    leader_group
        .wait_for_commit(idx, term, n, Duration::from_secs(10))
        .expect("commit big_cmd");
    let wait_dl = Instant::now() + Duration::from_secs(10);
    while !nodes
        .iter()
        .all(|node| node.shard_status(0).is_ok_and(|s| s.last_applied >= idx))
    {
        assert!(Instant::now() < wait_dl, "wait apply big_cmd on all 3 replicas");
        std::thread::sleep(Duration::from_millis(20));
    }
    for (i, node) in nodes.iter().enumerate() {
        let st = node.shard_status(0).expect("shard status");
        assert!(
            st.last_apply_error.is_none()
                && st.apply_error_count == 0
                && st.apply_results_mismatch_peers.is_empty(),
            "replica {i} must NOT halt or report mismatch when applying replicated compaction edge above local cap: last_apply_error={:?}, apply_error_count={}, mismatch={:?}",
            st.last_apply_error,
            st.apply_error_count,
            st.apply_results_mismatch_peers
        );
    }
    let deltas: Vec<usize> = dbs
        .iter()
        .enumerate()
        .map(|(i, db)| {
            let (after, _, _) = db.compaction_index_mem_stats().expect("mem stats after");
            let delta = after.saturating_sub(before_mem[i]);
            assert!(
                delta >= 1_500_000,
                "replica {i} (leader={leader_idx}, full_follower={follower_idx}) must store replicated 10k-turn edge (before={}, after={}, delta={delta})",
                before_mem[i],
                after
            );
            delta
        })
        .collect();
    assert_eq!(
        deltas[0], deltas[1],
        "replica 0 and replica 1 must record identical compaction index growth: {deltas:?}"
    );
    assert_eq!(
        deltas[1], deltas[2],
        "replica 1 and replica 2 must record identical compaction index growth: {deltas:?}"
    );

    // Scenario B: Now saturate `leader_idx` as well; the full leader MUST refuse the next
    // over-cap proposal BEFORE appending to the Raft log, leaving ALL 3 replicas unchanged!
    fill_to_cap(&dbs[leader_idx], "leader-pre", 20_000);
    let mem_before_reject: Vec<usize> = dbs
        .iter()
        .map(|db| db.compaction_index_mem_stats().expect("mem before reject").0)
        .collect();
    let applied_before_reject: Vec<u64> = nodes
        .iter()
        .map(|n| n.shard_status(0).expect("status").last_applied)
        .collect();
    let res = leader_group.propose_cmd_local(make_big_cmd("rejected-full-leader", 777_003), None);
    assert!(
        matches!(res, Err(DbError::PayloadTooLarge(_))),
        "full leader must reject over-cap compaction record before Raft commit, got {res:?}"
    );
    for (i, db) in dbs.iter().enumerate() {
        let (after, _, _) = db.compaction_index_mem_stats().expect("mem after reject");
        assert_eq!(
            after, mem_before_reject[i],
            "rejected leader proposal must leave replica {i} compaction index unchanged"
        );
        assert_eq!(
            nodes[i].shard_status(0).expect("status").last_applied,
            applied_before_reject[i],
            "rejected leader proposal must not append to Raft log on replica {i}"
        );
    }

    for n in nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_budget_preserved_across_erasure_and_vacuum_repack() {
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::span::Span;

    let dir = make_temp_dir("vacuum_preserves_budget");
    let total_cap = 16 * 1024 * 1024usize;
    let tenant_cap = 4 * 1024 * 1024usize;
    let mut cfg = DbConfig::new(&dir);
    cfg.compaction_index_max_bytes = Some(total_cap);
    cfg.compaction_index_per_tenant_max_bytes = Some(tenant_cap);
    let db = TrajectDb::open(cfg).expect("open db");

    assert_eq!(
        db.compaction_index_mem_stats().expect("initial stats").1,
        total_cap
    );
    assert_eq!(
        db.compaction_index_mem_stats().expect("initial stats").2,
        tenant_cap
    );

    // Store a span for `alice` with unique payload large enough to be stored in Merkle chunks,
    // plus a live span for `bob` so VACUUM repacks local chunks rather than dropping everything.
    let make_span = |user: &str, unique_tag: &str| {
        let mut sp = Span::default();
        sp.trace_id = TraceId::new_random();
        sp.span_id = SpanId::new_random();
        sp.name = format!("span_{user}");
        sp.user_id = user.to_string();
        sp.output_text = format!("{unique_tag}-{}", "p".repeat(8192));
        sp.start_ns = 1_700_000_000_000_000_000;
        sp.end_ns = sp.start_ns + 1_000;
        sp
    };
    db.ingest_span(make_span("alice", "alice-exclusive-payload-9911"))
        .expect("ingest alice span");
    db.ingest_span(make_span("bob", "bob-retained-payload-2233"))
        .expect("ingest bob span");
    db.flush().expect("flush segments");

    db.query("DELETE USER 'alice'")
        .expect("DELETE USER 'alice'");

    let mut merkle_reclaim = None;
    for _ in 0..10 {
        let vac = db.vacuum().expect("VACUUM");
        let status = vac
            .get("merkle_reclaim")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        if status.as_deref() == Some("reclaimed_local") {
            merkle_reclaim = status;
            break;
        }
        assert_eq!(
            status.as_deref(),
            Some("deferred_busy"),
            "unexpected merkle_reclaim status: {vac:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        merkle_reclaim.as_deref(),
        Some("reclaimed_local"),
        "VACUUM must execute local Merkle repack"
    );

    let (_, got_total, got_tenant) = db.compaction_index_mem_stats().expect("stats after VACUUM");
    assert_eq!(
        got_total, 16_777_216,
        "VACUUM repack must preserve total compaction index limit"
    );
    assert_eq!(
        got_tenant, 4_194_304,
        "VACUUM repack must preserve per-tenant compaction index limit"
    );

    let metrics = db.prometheus_metrics().expect("metrics after VACUUM");
    assert!(
        metrics.contains("trajectdb_compaction_index_limit_bytes 16777216\n"),
        "metrics must still expose 16 MiB total limit after VACUUM: {metrics}"
    );
    assert!(
        metrics.contains("trajectdb_compaction_index_per_tenant_limit_bytes 4194304\n"),
        "metrics must still expose 4 MiB per-tenant limit after VACUUM: {metrics}"
    );

    // A record with 30,000 hashes (~5.28 MiB > 4 MiB per-tenant cap) must still be refused.
    let (status, body) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("post-vacuum-over", "tenant-a", "summary", 101, 30_000),
    );
    assert_eq!(
        status, 413,
        "30,000-hash compaction record must still be refused after VACUUM: {body}"
    );
    assert!(
        matches!(
            db.record_compaction_edge(make_edge("post-vacuum-over-api", "tenant-a", 102, 30_000)),
            Err(DbError::PayloadTooLarge(_))
        ),
        "direct record_compaction_edge with 30,000 hashes must still be refused after VACUUM"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_default_unlimited_accepts_four_100k_requests_and_reopen() {
    let dir = make_temp_dir("default_unlimited");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open default db");
        let (_, total_lim, tenant_lim) = db.compaction_index_mem_stats().expect("default stats");
        assert_eq!(total_lim, usize::MAX, "default total limit must be usize::MAX");
        assert_eq!(
            tenant_lim,
            usize::MAX,
            "default per-tenant limit must be usize::MAX"
        );

        let metrics = db.prometheus_metrics().expect("default metrics");
        assert!(
            metrics.contains("trajectdb_compaction_index_limit_bytes +Inf\n"),
            "default metrics must report +Inf for total limit: {metrics}"
        );
        assert!(
            metrics.contains("trajectdb_compaction_index_per_tenant_limit_bytes +Inf\n"),
            "default metrics must report +Inf for per-tenant limit: {metrics}"
        );

        // Four POST /api/v1/compaction/record requests for one tenant, each with a new trace_id
        // and 100,000 distinct compacted_turn_hashes (~70 MiB total > old 64 MiB default cap).
        for i in 1..=4u32 {
            let (status, body) = post_compaction_record_resp(
                &db,
                make_compaction_record_body_with_turns(
                    &format!("unlimited-trace-{i}"),
                    "single-tenant",
                    "summary",
                    1000 + i,
                    100_000,
                ),
            );
            assert_eq!(
                status, 201,
                "default unlimited store must accept 100k-hash request #{i}, got {status}: {body}"
            );
        }
    }

    // Reopen with default config: limits remain unlimited and one more record returns 201.
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("reopen default db");
    let (used, total_lim, tenant_lim) = db.compaction_index_mem_stats().expect("reopened stats");
    assert!(used > 64 * 1024 * 1024, "reopened index must hold loaded edges (used={used})");
    assert_eq!(total_lim, usize::MAX);
    assert_eq!(tenant_lim, usize::MAX);
    let (status, body) = post_compaction_record_resp(
        &db,
        make_compaction_record_body("unlimited-trace-5", "single-tenant", "summary", 1005),
    );
    assert_eq!(
        status, 201,
        "record after reopen must return 201 under default unlimited config: {body}"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2e_compaction_explicit_budget_413_names_both_options_and_isolates_tenants() {
    let dir = make_temp_dir("explicit_budget_413");
    let mut cfg = DbConfig::new(&dir);
    cfg.compaction_index_max_bytes = Some(16 * 1024 * 1024);
    cfg.compaction_index_per_tenant_max_bytes = Some(4 * 1024 * 1024);
    let db = TrajectDb::open(cfg).expect("open db");

    // 1. Per-tenant cap exceeded: HTTP 413 names BOTH CLI flags, and a second tenant still succeeds.
    let (status_a, body_a) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("tenant-a-over", "tenant-a", "summary", 2001, 30_000),
    );
    assert_eq!(status_a, 413, "expected 413 for tenant-a over 4 MiB cap: {body_a}");
    assert!(
        body_a.contains("--compaction-index-max-mb")
            && body_a.contains("--compaction-index-per-tenant-max-mb"),
        "per-tenant 413 message must name both options, got: {body_a}"
    );

    let (status_b, body_b) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("tenant-b-ok", "tenant-b", "summary", 2002, 10_000),
    );
    assert_eq!(
        status_b, 201,
        "second tenant must still be able to record when tenant-a hits per-tenant cap: {body_b}"
    );

    // 2. Total cap exceeded across multiple tenants: HTTP 413 also names BOTH CLI flags.
    for t in 1..=5u32 {
        let (st, _) = post_compaction_record_resp(
            &db,
            make_compaction_record_body_with_turns(
                &format!("tenant-fill-{t}"),
                &format!("tenant-fill-{t}"),
                "summary",
                2100 + t,
                20_000,
            ),
        );
        if st == 413 {
            break;
        }
        assert_eq!(st, 201);
    }
    let (status_tot, body_tot) = post_compaction_record_resp(
        &db,
        make_compaction_record_body_with_turns("tenant-tot-over", "tenant-fresh", "summary", 2200, 20_000),
    );
    assert_eq!(
        status_tot, 413,
        "expected 413 when total 16 MiB cap is exceeded: {body_tot}"
    );
    assert!(
        body_tot.contains("--compaction-index-max-mb")
            && body_tot.contains("--compaction-index-per-tenant-max-mb"),
        "total 413 message must name both options, got: {body_tot}"
    );

    // 3. Total-only sets per-tenant to a quarter; per-tenant-only leaves total unlimited (+Inf).
    let dir_tot_only = make_temp_dir("total_only_quarter");
    let mut cfg_tot = DbConfig::new(&dir_tot_only);
    cfg_tot.compaction_index_max_bytes = Some(16 * 1024 * 1024);
    let db_tot = TrajectDb::open(cfg_tot).expect("open total-only db");
    let (_, tot_l, ten_l) = db_tot.compaction_index_mem_stats().expect("total-only stats");
    assert_eq!(tot_l, 16 * 1024 * 1024);
    assert_eq!(ten_l, 4 * 1024 * 1024);
    drop(db_tot);
    let _ = fs::remove_dir_all(&dir_tot_only);

    let dir_ten_only = make_temp_dir("tenant_only_unlimited_total");
    let mut cfg_ten = DbConfig::new(&dir_ten_only);
    cfg_ten.compaction_index_per_tenant_max_bytes = Some(4 * 1024 * 1024);
    let db_ten = TrajectDb::open(cfg_ten).expect("open per-tenant-only db");
    let (_, tot_l2, ten_l2) = db_ten.compaction_index_mem_stats().expect("tenant-only stats");
    assert_eq!(tot_l2, usize::MAX);
    assert_eq!(ten_l2, 4 * 1024 * 1024);
    let m_ten = db_ten.prometheus_metrics().expect("tenant-only metrics");
    assert!(m_ten.contains("trajectdb_compaction_index_limit_bytes +Inf\n"));
    assert!(m_ten.contains("trajectdb_compaction_index_per_tenant_limit_bytes 4194304\n"));
    drop(db_ten);
    let _ = fs::remove_dir_all(&dir_ten_only);

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
