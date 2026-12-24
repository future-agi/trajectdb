//! Integration tests for deterministic partial span merges across WAL replication,
//! compaction, flush timing, and stateless reads, plus deterministic leader-evaluated
//! Multi-Raft SQL `INSERT INTO spans/scores` and atomic multi-row score inserts.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId, ATTR_PARTIAL_MASK};
use trajectdb::model::span::{Span, SpanLwwMerger, SpanStatus};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::StatelessS3Config;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_partial_merge_raft_insert_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_db_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn parse_span(raw: &str) -> Span {
    let val = json::parse(raw).expect("valid span json");
    Span::from_json(&val).expect("Span::from_json")
}

#[test]
fn partial_span_merge_explicit_clears_roundtrip_and_associativity() {
    let tid = "11111111111111111111111111111111";
    let sid = "2222222222222222";

    // Plain non-LWW JSON span must NOT turn on LWW mode or expose internal mask in public JSON.
    let plain = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"plain_call","start_ns":1000000}}"#
    ));
    assert!(
        !plain.has_lww_attrs(),
        "partial mask must not activate LWW mode on non-LWW spans"
    );
    let pub_json = plain.to_json();
    assert!(
        pub_json
            .get("attributes")
            .and_then(|a| a.get(ATTR_PARTIAL_MASK))
            .is_none(),
        "public to_json() must hide internal partial mask"
    );

    // Build v1 (full), v2 (explicit numeric/string/attribute clears including comma-containing key),
    // and v3 (partial status/output update).
    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm_call","model":"gpt-5","session_id":"sess-42","start_ns":1000000,"input_tokens":120,"cost_usd":0.42,"step_index":3,"output_text":"draft","attributes":{{"tier":"gold","keep":"yes","note,attributes":"comma_val"}},"_version":1}}"#
    ));
    let mut v2_val = json::parse(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"","input_tokens":0,"cost_usd":0.0,"step_index":0,"output":"","attributes":{{"tier":null,"note,attributes":null}},"_version":2}}"#
    ))
    .unwrap();
    // Exercise fast owned JSON path to ensure `"output": ""` clear is preserved before take_first_non_null.
    let v2 = Span::from_json_owned_fast(&mut v2_val, false).expect("from_json_owned_fast");
    let v3 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","end_ns":5000000,"status":"OK","_version":3}}"#
    ));

    // Internal JSON round-trip (Multi-Raft / WAL shipping / rebalance) must preserve masks losslessly.
    let v1_rt = Span::from_internal_json(&v1.to_internal_json()).unwrap();
    let v2_rt = Span::from_internal_json(&v2.to_internal_json()).unwrap();
    let v3_rt = Span::from_internal_json(&v3.to_internal_json()).unwrap();
    assert_eq!(v1.partial_mask(), v1_rt.partial_mask());
    assert_eq!(v2.partial_mask(), v2_rt.partial_mask());
    assert_eq!(v3.partial_mask(), v3_rt.partial_mask());

    // Wholesale legacy span (no partial mask) stays mask-free across to_internal_json -> from_internal_json.
    let wholesale = Span {
        trace_id: TraceId::parse_flexible(tid).unwrap(),
        span_id: SpanId::parse_flexible(sid).unwrap(),
        name: "wholesale".into(),
        start_ns: 2_000_000,
        end_ns: 3_000_000,
        ..Span::default()
    };
    let wholesale_rt = Span::from_internal_json(&wholesale.to_internal_json()).unwrap();
    assert!(wholesale_rt.partial_mask().is_none());

    // Associativity check: (v3 ⊕ v2) ⊕ v1 == v3 ⊕ (v2 ⊕ v1).
    let mut left = v3_rt.clone();
    left.merge_partial_from(&v2_rt);
    left.merge_partial_from(&v1_rt);

    let mut v21 = v2_rt.clone();
    v21.merge_partial_from(&v1_rt);
    let mut right = v3_rt.clone();
    right.merge_partial_from(&v21);

    assert_eq!(left.name, "");
    assert_eq!(left.model, "gpt-5");
    assert_eq!(left.session_id, "sess-42");
    assert_eq!(left.start_ns, 1_000_000);
    assert_eq!(left.end_ns, 5_000_000);
    assert_eq!(left.status, SpanStatus::Ok);
    assert_eq!(left.input_tokens, 0, "explicit numeric clear 0 must survive");
    assert_eq!(left.cost_usd, 0.0, "explicit float clear 0.0 must survive");
    assert_eq!(left.step_index, 0, "explicit step_index clear 0 must survive");
    assert_eq!(left.output_text, "", "fast-path empty output clear must survive");
    assert_eq!(
        left.attributes.get("keep").and_then(|v| v.as_str()),
        Some("yes"),
        "comma in cleared attr key must not clear unrelated attributes"
    );
    assert!(!left.attributes.contains_key("tier"));
    assert!(!left.attributes.contains_key("note,attributes"));

    assert_eq!(left.name, right.name);
    assert_eq!(left.model, right.model);
    assert_eq!(left.start_ns, right.start_ns);
    assert_eq!(left.end_ns, right.end_ns);
    assert_eq!(left.input_tokens, right.input_tokens);
    assert_eq!(left.cost_usd, right.cost_usd);
    assert_eq!(left.output_text, right.output_text);
    assert_eq!(left.attributes, right.attributes);

    // Permutation invariance across all 6 scan orders via SpanLwwMerger.
    let items = [(1u64, &v1_rt), (2u64, &v2_rt), (3u64, &v3_rt)];
    let perms = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for p in perms {
        let mut m = SpanLwwMerger::new(items[p[0]].0, false, 1, items[p[0]].1.clone());
        m.push(items[p[1]].0, false, 2, items[p[1]].1.clone());
        m.push(items[p[2]].0, false, 3, items[p[2]].1.clone());
        let (ver, del, _, sp) = m.finalize();
        assert_eq!(ver, 3);
        assert!(!del);
        assert_eq!(sp.name, left.name);
        assert_eq!(sp.model, left.model);
        assert_eq!(sp.start_ns, left.start_ns);
        assert_eq!(sp.end_ns, left.end_ns);
        assert_eq!(sp.input_tokens, 0);
        assert_eq!(sp.output_text, "");
        assert_eq!(sp.attributes, left.attributes);
    }
}

#[test]
fn partial_span_merge_converges_across_wal_follower_compaction_repack_and_stateless_s3() {
    let tid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sid = "bbbbbbbbbbbbbbbb";

    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm_call","model":"gpt-5","session_id":"sess-9","start_ns":1700000001000000000,"input_tokens":150,"cost_usd":0.25,"attributes":{{"project_id":"tenant_a","tier":"gold"}},"_version":1}}"#
    ));
    let v2 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","input_tokens":0,"cost_usd":0.0,"end_ns":1700000005000000000,"output_text":"done","attributes":{{"project_id":"tenant_a","tier":null}},"_version":2}}"#
    ));
    let v3 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","attributes":{{"project_id":"tenant_a"}},"_version":3}}"#
    ));
    let other_tenant = parse_span(
        r#"{"trace_id":"cccccccccccccccccccccccccccccccc","span_id":"dddddddddddddddd","name":"other","start_ns":1700000002000000000,"attributes":{"project_id":"tenant_b"}}"#,
    );

    // 1. Leader writes v1, v2, v3 across separate mixed-tenant segments, flushes, runs tenant-repack
    //    compaction, and restarts from disk.
    let leader_dir = TempDirGuard::new("leader");
    let follower_dir = TempDirGuard::new("follower");
    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        leader.ingest_spans(vec![v1.clone(), other_tenant.clone()]).unwrap();
        leader.flush().unwrap();
        leader.ingest_spans(vec![v2.clone()]).unwrap();
        leader.flush().unwrap();
        leader.ingest_spans(vec![v3.clone()]).unwrap();
        leader.flush().unwrap();

        // Replicate all WAL entries to async WAL-shipping follower.
        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        follower.flush().unwrap();

        // Trigger mixed-tenant compaction on leader.
        let _ = leader.compact_tenant_partitioned(10_000);

        let query = format!(
            "SELECT name, model, session_id, start_ns, end_ns, input_tokens, cost_usd, status, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        );
        let l_res = leader.query(&query).unwrap();
        let f_res = follower.query(&query).unwrap();
        assert_eq!(l_res.rows.len(), 1);
        assert_eq!(f_res.rows.len(), 1);
        assert_eq!(l_res.rows, f_res.rows, "leader and WAL follower must agree");

        let row = &l_res.rows[0];
        assert_eq!(row[0].as_str(), Some("llm_call"));
        assert_eq!(row[1].as_str(), Some("gpt-5"));
        assert_eq!(row[2].as_str(), Some("sess-9"));
        assert_eq!(row[3].as_i64(), Some(1_700_000_001_000_000_000));
        assert_eq!(row[4].as_i64(), Some(1_700_000_005_000_000_000));
        assert_eq!(row[5].as_i64(), Some(0), "numeric clear input_tokens=0 must survive compaction");
        assert_eq!(row[6].as_f64(), Some(0.0), "numeric clear cost_usd=0.0 must survive compaction");
        assert_eq!(row[7].as_str(), Some("OK"));
        assert_eq!(row[8].as_str(), Some("done"));
    }

    // Reopen leader from disk and verify numeric clears + merged fields survive restart.
    {
        let reopened = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let res = reopened
            .query(&format!(
                "SELECT name, model, input_tokens, cost_usd, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some("llm_call"));
        assert_eq!(res.rows[0][1].as_str(), Some("gpt-5"));
        assert_eq!(res.rows[0][2].as_i64(), Some(0));
        assert_eq!(res.rows[0][3].as_f64(), Some(0.0));
        assert_eq!(res.rows[0][4].as_str(), Some("done"));
        assert_eq!(res.rows[0][5].as_str(), Some("OK"));
    }

    // 2. Flush-timing invariance: two nodes apply unversioned R1, R2 then versioned V;
    //    node A flushes between R1 and R2 while node B keeps both in memtable.
    let node_a_dir = TempDirGuard::new("flush_a");
    let node_b_dir = TempDirGuard::new("flush_b");
    let r1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"step","output_tokens":10,"end_ns":1700000010000000000}}"#
    ));
    let r2 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output_tokens":50,"end_ns":1700000020000000000}}"#
    ));
    let v_up = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":1}}"#
    ));
    let db_a = TrajectDb::open(test_db_cfg(node_a_dir.path())).unwrap();
    let db_b = TrajectDb::open(test_db_cfg(node_b_dir.path())).unwrap();

    db_a.ingest_spans(vec![r1.clone()]).unwrap();
    db_a.flush().unwrap();
    db_a.ingest_spans(vec![r2.clone()]).unwrap();
    db_a.flush().unwrap();
    db_a.ingest_spans_lww(vec![v_up.clone()]).unwrap();

    db_b.ingest_spans(vec![r1, r2]).unwrap();
    db_b.ingest_spans_lww(vec![v_up]).unwrap();

    let qa = db_a
        .query(&format!(
            "SELECT name, output_tokens, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    let qb = db_b
        .query(&format!(
            "SELECT name, output_tokens, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(qa.rows, qb.rows, "merge result must not depend on flush timing");
    assert_eq!(qa.rows[0][0].as_str(), Some("step"));
    assert_eq!(qa.rows[0][1].as_i64(), Some(50));
    assert_eq!(qa.rows[0][2].as_i64(), Some(1_700_000_020_000_000_000));
    assert_eq!(qa.rows[0][3].as_str(), Some("OK"));

    // 3. Stateless S3 unbounded vs LIMIT bounded read parity on partial spans.
    let s3_dir = TempDirGuard::new("s3_partial");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = |node: &str| {
        StatelessS3Config::new("partial-test", s3_dir.path().join(node))
            .with_manifest_poll_ttl_ms(0)
    };
    let s3_writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
    s3_writer.ingest_spans_lww(vec![v1]).unwrap();
    s3_writer.flush().unwrap();
    s3_writer.ingest_spans_lww(vec![v2]).unwrap();
    s3_writer.flush().unwrap();
    s3_writer.ingest_spans_lww(vec![v3]).unwrap();
    s3_writer.flush().unwrap();

    let s3_reader = TrajectDb::open(
        test_db_cfg(&s3_dir.path().join("reader_db"))
            .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
            .with_read_only(true),
    )
    .unwrap();

    let unbounded = s3_reader
        .query("SELECT name, model, input_tokens, output_text, status FROM spans")
        .unwrap();
    let bounded = s3_reader
        .query("SELECT name, model, input_tokens, output_text, status FROM spans LIMIT 10")
        .unwrap();
    assert_eq!(unbounded.rows.len(), 1);
    assert_eq!(
        unbounded.rows, bounded.rows,
        "stateless S3 bounded LIMIT read must return identical merged partial span"
    );
    assert_eq!(bounded.rows[0][0].as_str(), Some("llm_call"));
    assert_eq!(bounded.rows[0][1].as_str(), Some("gpt-5"));
    assert_eq!(bounded.rows[0][2].as_i64(), Some(0));
    assert_eq!(bounded.rows[0][3].as_str(), Some("done"));
    assert_eq!(bounded.rows[0][4].as_str(), Some("OK"));
}

#[test]
fn sql_insert_scores_multi_row_error_is_atomic() {
    let dir = TempDirGuard::new("atomic_scores");
    let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
    let t1 = "11111111111111111111111111111111";
    let t2 = "22222222222222222222222222222222";
    let t3 = "33333333333333333333333333333333";

    // Row 3 has an empty score name -> EvalScore::from_json fails.
    // Rows 1 and 2 MUST NOT be partially persisted!
    let err = db.query(&format!(
        "INSERT INTO scores (trace_id, name, value) VALUES ('{t1}', 'acc_1', 0.9), ('{t2}', 'acc_2', 0.8), ('{t3}', '', 0.5)"
    ));
    assert!(err.is_err(), "invalid row 3 must fail multi-row score insert");

    let count_res = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(
        count_res.rows[0][0].as_i64(),
        Some(0),
        "failed multi-row INSERT INTO scores must leave zero partial rows"
    );

    // Valid multi-row insert succeeds atomically with all rows visible.
    let ok = db
        .query(&format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{t1}', 'acc_1', 0.9), ('{t2}', 'acc_2', 0.8)"
        ))
        .unwrap();
    assert_eq!(ok.rows[0][1].as_i64(), Some(2));
    let count_after = db.query("SELECT COUNT(*) FROM scores").unwrap();
    assert_eq!(count_after.rows[0][0].as_i64(), Some(2));
}

#[test]
fn multiraft_sql_insert_spans_and_scores_determinism_across_three_voters() {
    let base = TempDirGuard::new("multiraft_sql_insert");
    let shard_id = 0u32;

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            base.path().join(format!("node_{node_id}_raft")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaftClusterNode"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let db_dir = base.path().join(format!("node_{}_db", node.node_id()));
        fs::create_dir_all(&db_dir).unwrap();
        let db = Arc::new(TrajectDb::open(test_db_cfg(&db_dir)).unwrap());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != node.node_id())
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(shard_id, peers, Arc::clone(&db), None)
            .expect("attach shard");
        dbs.push(db);
    }

    // Wait for leader election and initial no-op commit across the 3 voters.
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let has_leader = nodes.iter().any(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        if has_leader {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for 3-voter leader");
        thread::sleep(Duration::from_millis(30));
    }

    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id,
            raft_addr: n.addr().to_string(),
            http_addr: n.addr().to_string(),
        })
        .collect();
    let mut shard_map = HashMap::new();
    shard_map.insert(shard_id, endpoints);
    let router = ShardLeaderRouter::with_replicas(shard_map, None, "localhost");

    let tid_explicit = "44444444444444444444444444444444";

    // 1. SQL INSERT INTO spans with omitted span_id + non-literal lower() + volatile now64().
    let body1 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(format!(
            "INSERT INTO spans (trace_id, name, start_ns) VALUES ('{tid_explicit}', lower('LLM_GEN'), toUnixTimestamp64Nano(now64()))"
        )),
    )]))
    .to_canonical_string();
    let r1 = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            body1.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("propose SQL INSERT INTO spans with now64()");
    assert_eq!(r1.http_status, Some(200));

    // 2. SQL INSERT INTO spans with omitted trace_id, omitted span_id, omitted start_ns, and concat().
    let body2 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(
            "INSERT INTO spans (name, model) VALUES (concat('auto_', 'span'), 'gpt-4o')".into(),
        ),
    )]))
    .to_canonical_string();
    let r2 = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            body2.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("propose SQL INSERT INTO spans with random ids");
    assert_eq!(r2.http_status, Some(200));

    // 3. SQL INSERT INTO scores with omitted score_id, omitted created_ns, and volatile rand().
    let body3 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_explicit}', 'acc', rand())"
        )),
    )]))
    .to_canonical_string();
    let r3 = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/api/v1/query".into(),
            String::new(),
            body3.as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("propose SQL INSERT INTO scores with rand()");
    assert_eq!(r3.http_status, Some(200));

    // 4. Failing multi-row SQL INSERT INTO scores must be rejected atomically before inserting anything.
    let body4 = JsonValue::Object(BTreeMap::from([(
        "query".into(),
        JsonValue::String(format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{tid_explicit}', 'should_not_exist', 0.9), ('{tid_explicit}', '', 0.1)"
        )),
    )]))
    .to_canonical_string();
    let r4 = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/api/v1/query".into(),
        String::new(),
        body4.as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        r4.is_err() || r4.as_ref().is_ok_and(|rc| rc.http_status != Some(200)),
        "invalid multi-row INSERT INTO scores must fail"
    );

    // Wait for all 3 voters to apply through r3.index.
    let target_idx = r3.index;
    let apply_deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let all_caught_up = nodes.iter().all(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.last_applied >= target_idx)
        });
        if all_caught_up {
            break;
        }
        assert!(
            Instant::now() < apply_deadline,
            "timed out waiting for all 3 voters to apply index {target_idx}"
        );
        thread::sleep(Duration::from_millis(30));
    }

    // Verify all 3 voters hold byte-identical spans (identical generated trace_id, span_id, start_ns, end_ns).
    let span_sql =
        "SELECT trace_id, span_id, name, model, start_ns, end_ns FROM spans ORDER BY name, span_id";
    let voter0_spans = dbs[0].query(span_sql).unwrap().rows;
    assert_eq!(voter0_spans.len(), 2, "expected 2 spans on voter 0");
    assert_eq!(voter0_spans[0][2].as_str(), Some("auto_span"));
    assert_eq!(voter0_spans[0][3].as_str(), Some("gpt-4o"));
    assert_eq!(voter0_spans[1][0].as_str(), Some(tid_explicit));
    assert_eq!(voter0_spans[1][2].as_str(), Some("llm_gen"));
    for (i, db_i) in dbs.iter().enumerate().skip(1) {
        let vi_spans = db_i.query(span_sql).unwrap().rows;
        assert_eq!(
            voter0_spans, vi_spans,
            "voter {i} spans diverged from voter 0"
        );
    }

    // Verify all 3 voters hold byte-identical scores (identical score_id, rand() value, created_ns)
    // and ZERO rows from the failed multi-row score insert.
    let score_sql =
        "SELECT score_id, trace_id, name, value, created_ns FROM scores ORDER BY score_id";
    let voter0_scores = dbs[0].query(score_sql).unwrap().rows;
    assert_eq!(
        voter0_scores.len(),
        1,
        "expected exactly 1 score (failed multi-row insert must leave zero rows)"
    );
    assert_eq!(voter0_scores[0][1].as_str(), Some(tid_explicit));
    assert_eq!(voter0_scores[0][2].as_str(), Some("acc"));
    for (i, db_i) in dbs.iter().enumerate().skip(1) {
        let vi_scores = db_i.query(score_sql).unwrap().rows;
        assert_eq!(
            voter0_scores, vi_scores,
            "voter {i} scores diverged from voter 0"
        );
    }

    for n in &nodes {
        n.stop();
    }
}

#[test]
fn multiraft_clickhouse_http_readonly_session_and_params_enforced_for_builtin_inserts() {
    let base = TempDirGuard::new("multiraft_ch_readonly");
    let shard_id = 0u32;

    let mut nodes = Vec::new();
    for node_id in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            base.path().join(format!("node_{node_id}_raft")),
        );
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn MultiRaftClusterNode"));
    }

    let mut dbs = Vec::new();
    for node in &nodes {
        let db_dir = base.path().join(format!("node_{}_db", node.node_id()));
        fs::create_dir_all(&db_dir).unwrap();
        let db = Arc::new(TrajectDb::open(test_db_cfg(&db_dir)).unwrap());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != node.node_id())
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(shard_id, peers, Arc::clone(&db), None)
            .expect("attach shard");
        dbs.push(db);
    }

    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let has_leader = nodes.iter().any(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.role == RaftRole::Leader && st.commit_index >= 1)
        });
        if has_leader {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        thread::sleep(Duration::from_millis(30));
    }

    let endpoints: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .map(|n| ShardReplicaEndpoint {
            node_id: n.node_id(),
            shard_id,
            raft_addr: n.addr().to_string(),
            http_addr: n.addr().to_string(),
        })
        .collect();
    let mut shard_map = HashMap::new();
    shard_map.insert(shard_id, endpoints);
    let router = ShardLeaderRouter::with_replicas(shard_map, None, "localhost");

    // 1. Latch ClickHouse session `ro_sess` to readonly = 1 across the 3-voter shard.
    let set_ro = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/".into(),
            "session_id=ro_sess".into(),
            b"SET readonly = 1",
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("SET readonly = 1");
    assert_eq!(set_ro.http_status, Some(200));

    // Wait for all 3 voters to apply SET readonly = 1.
    let apply_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.last_applied >= set_ro.index)
        }) {
            break;
        }
        assert!(Instant::now() < apply_deadline);
        thread::sleep(Duration::from_millis(25));
    }

    let tid = "77777777777777777777777777777777";
    // 2. Session-readonly INSERT INTO spans must be rejected!
    let ro_span = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/".into(),
        "session_id=ro_sess".into(),
        format!("INSERT INTO spans (trace_id, name) VALUES ('{tid}', 'forbidden_span')").as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        ro_span.is_err() || ro_span.as_ref().is_ok_and(|r| r.http_status == Some(403)),
        "session readonly=1 must reject INSERT INTO spans, got {ro_span:?}"
    );

    // 3. Session-readonly INSERT INTO scores must be rejected!
    let ro_score = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/".into(),
        "session_id=ro_sess".into(),
        format!("INSERT INTO scores (trace_id, name, value) VALUES ('{tid}', 'forbid', 1.0)")
            .as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        ro_score.is_err() || ro_score.as_ref().is_ok_and(|r| r.http_status == Some(403)),
        "session readonly=1 must reject INSERT INTO scores, got {ro_score:?}"
    );

    // 4. Inline `SETTINGS readonly = 1` on a writable session must also be rejected!
    let inline_ro = router.propose_local_http_write_quorum(
        shard_id,
        "POST".into(),
        "/".into(),
        String::new(),
        format!(
            "INSERT INTO spans (trace_id, name) VALUES ('{tid}', 'inline_ro_span') SETTINGS readonly = 1"
        )
        .as_bytes(),
        BTreeMap::new(),
        None,
        Duration::from_secs(15),
    );
    assert!(
        inline_ro.is_err() || inline_ro.as_ref().is_ok_and(|r| r.http_status == Some(403)),
        "inline SETTINGS readonly = 1 must reject INSERT INTO spans, got {inline_ro:?}"
    );

    // 5. Writable parameterized ClickHouse POST / with trailing FORMAT succeeds identically on all 3 voters!
    let ok_param = router
        .propose_local_http_write_quorum(
            shard_id,
            "POST".into(),
            "/".into(),
            "param_sname=ch_param_span".into(),
            format!(
                "INSERT INTO spans (trace_id, name, start_ns) VALUES ('{tid}', {{sname:String}}, toUnixTimestamp64Nano(now64())) FORMAT JSON"
            )
            .as_bytes(),
            BTreeMap::new(),
            None,
            Duration::from_secs(15),
        )
        .expect("writable parameterized ClickHouse INSERT INTO spans");
    assert_eq!(ok_param.http_status, Some(200));

    let apply_deadline2 = Instant::now() + Duration::from_secs(10);
    loop {
        if nodes.iter().all(|n| {
            n.shard_status(shard_id)
                .is_ok_and(|st| st.last_applied >= ok_param.index)
        }) {
            break;
        }
        assert!(Instant::now() < apply_deadline2);
        thread::sleep(Duration::from_millis(25));
    }

    let v0_spans = dbs[0]
        .query("SELECT trace_id, span_id, name, start_ns FROM spans")
        .unwrap()
        .rows;
    assert_eq!(v0_spans.len(), 1, "only the non-readonly parameterized span may exist");
    assert_eq!(v0_spans[0][2].as_str(), Some("ch_param_span"));
    for (i, db_i) in dbs.iter().enumerate().skip(1) {
        let vi_spans = db_i
            .query("SELECT trace_id, span_id, name, start_ns FROM spans")
            .unwrap()
            .rows;
        assert_eq!(v0_spans, vi_spans, "voter {i} diverged on ClickHouse POST / insert");
    }
    for db_i in &dbs {
        let sc_cnt = db_i.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64();
        assert_eq!(sc_cnt, Some(0), "readonly score insert must leave zero rows");
    }

    for n in &nodes {
        n.stop();
    }
}

#[test]
fn stateless_s3_time_windowed_limit_preserves_out_of_window_partial_update() {
    let s3_dir = TempDirGuard::new("s3_out_of_window_partial");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = |node: &str| {
        StatelessS3Config::new("partial-window", s3_dir.path().join(node))
            .with_manifest_poll_ttl_ms(0)
    };
    let tid = "88888888888888888888888888888888";
    let sid = "9999999999999999";

    // Segment 1: v1 has start_ns strictly inside [1_700_000_000_000_000_000, 1_700_000_010_000_000_000].
    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"windowed_llm","model":"gpt-5","start_ns":1700000001000000000,"end_ns":1700000002000000000,"_version":1}}"#
    ));
    // Segment 2: partial v2 omits start_ns (gets synthetic wall-clock ~1.79e18 outside the query window!).
    let v2 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","output_text":"merged_out","_version":2}}"#
    ));

    let writer =
        TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
    writer.ingest_spans_lww(vec![v1]).unwrap();
    writer.flush().unwrap();
    writer.ingest_spans_lww(vec![v2]).unwrap();
    writer.flush().unwrap();
    drop(writer);

    let reader = TrajectDb::open(
        test_db_cfg(&s3_dir.path().join("reader_db"))
            .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
            .with_read_only(true),
    )
    .unwrap();

    let bounded = reader
        .query("SELECT name, model, output_text, status, start_ns FROM spans WHERE start_ns >= 1700000000000000000 AND start_ns <= 1700000010000000000 LIMIT 10")
        .unwrap();
    let unbounded = reader
        .query("SELECT name, model, output_text, status, start_ns FROM spans WHERE start_ns >= 1700000000000000000 AND start_ns <= 1700000010000000000")
        .unwrap();
    assert_eq!(
        bounded.rows.len(),
        1,
        "time-windowed LIMIT query must not drop span updated by out-of-window partial v2"
    );
    assert_eq!(bounded.rows, unbounded.rows);
    assert_eq!(bounded.rows[0][0].as_str(), Some("windowed_llm"));
    assert_eq!(bounded.rows[0][1].as_str(), Some("gpt-5"));
    assert_eq!(bounded.rows[0][2].as_str(), Some("merged_out"));
    assert_eq!(bounded.rows[0][3].as_str(), Some("OK"));
    assert_eq!(bounded.rows[0][4].as_i64(), Some(1_700_000_001_000_000_000));

    // Also verify `StatelessS3Reader::read_spans_bounded_remote` directly (newest-first segment scan).
    let direct_reader = trajectdb::storage::stateless_ingest::StatelessS3Reader::new(
        Arc::clone(&store),
        s3_cfg("direct_reader"),
    )
    .unwrap();
    let direct_bounded = direct_reader
        .read_spans_bounded_remote(
            Some(1_700_000_000_000_000_000),
            Some(1_700_000_010_000_000_000),
            10,
        )
        .unwrap();
    assert_eq!(
        direct_bounded.len(),
        1,
        "read_spans_bounded_remote must retain out-of-window partial v2 when merged start_ns is in window"
    );
    assert_eq!(direct_bounded[0].name, "windowed_llm");
    assert_eq!(direct_bounded[0].model, "gpt-5");
    assert_eq!(
        direct_bounded[0]
            .attributes
            .get("output_text")
            .and_then(|v| v.as_str()),
        Some("merged_out")
    );
    assert_eq!(direct_bounded[0].status, SpanStatus::Ok);
    assert_eq!(direct_bounded[0].start_ns, 1_700_000_001_000_000_000);
}

#[test]
fn lww_tombstone_watermark_blocks_pre_delete_field_resurrection_on_partial_updates() {
    let dir = TempDirGuard::new("tombstone_barrier");
    let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
    let tid = "abababababababababababababababab";
    let sid = "cdcdcdcdcdcdcdcd";

    // Write v1 with pre-delete fields, then flush to segment 1.
    let v1 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"pre_delete_name","model":"old_model","start_ns":1700000001000000000,"input_tokens":77,"_version":1}}"#
    ));
    db.ingest_spans(vec![v1.clone()]).unwrap();
    db.flush().unwrap();

    // Tombstone at v2 (deletes v1 and records v2 watermark in lww_tombstones).
    let v2_del = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
    ));
    db.ingest_spans_lww(vec![v2_del]).unwrap();

    // Re-append an older uncompacted v1 copy via plain ingest (simulating an uncompacted
    // segment or out-of-order replay while v2 exists only in `lww_tombstones`), then append
    // partial v3 and partial v4 after the tombstone.
    db.ingest_spans(vec![v1]).unwrap();
    let v3 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":3}}"#
    ));
    db.ingest_spans(vec![v3]).unwrap();

    // Read-time SQL dedup + get_trace must honour the v2 watermark barrier and NOT resurrect v1!
    let pre_v4 = db
        .query(&format!(
            "SELECT name, model, input_tokens, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(pre_v4.rows.len(), 1);
    assert_eq!(pre_v4.rows[0][0].as_str(), Some(""), "v2 tombstone watermark must block v1 name");
    assert_eq!(pre_v4.rows[0][1].as_str(), Some(""), "v2 tombstone watermark must block v1 model");
    assert_eq!(pre_v4.rows[0][2].as_i64(), Some(0), "v2 tombstone watermark must block v1 tokens");
    assert_eq!(pre_v4.rows[0][3].as_str(), Some("OK"));

    // Now ingest partial v4 through ingest_spans_lww -> must merge v3 but NOT cross v2 into v1!
    let v4 = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output_text":"post_resurrect","_version":4}}"#
    ));
    db.ingest_spans_lww(vec![v4]).unwrap();

    let post_v4 = db
        .query(&format!(
            "SELECT name, model, input_tokens, status, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(post_v4.rows.len(), 1);
    assert_eq!(post_v4.rows[0][0].as_str(), Some(""));
    assert_eq!(post_v4.rows[0][1].as_str(), Some(""));
    assert_eq!(post_v4.rows[0][2].as_i64(), Some(0));
    assert_eq!(post_v4.rows[0][3].as_str(), Some("OK"));
    assert_eq!(post_v4.rows[0][4].as_str(), Some("post_resurrect"));

    let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
    assert_eq!(hydrated.len(), 1);
    let root_sp = &hydrated[0];
    assert_eq!(root_sp.name, "");
    assert_eq!(root_sp.model, "");
    assert_eq!(root_sp.input_tokens, 0);
    assert_eq!(root_sp.status, SpanStatus::Ok);
    assert_eq!(root_sp.output_text, "post_resurrect");
}

#[test]
fn unfinished_span_duration_and_end_are_null_in_sql_and_rollups() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;
    use trajectdb::query::streaming_alerts::StreamingEvent;
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let dir = TempDirGuard::new("unfinished_span_null_duration");
    let db = TrajectDb::open(test_db_cfg(dir.path())).expect("open db");

    db.query(
        "CREATE ROLLUP VIEW model_dur_rv BUCKET 60s GROUP BY model METRICS COUNT, AVG(duration_ms), DDSKETCH(duration_ms)",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW model_dur_mv ENGINE = AggregatingMergeTree() ORDER BY model AS \
         SELECT model, countState() AS cnt, avgState(duration_ms) AS avg_ms, minState(duration_ms) AS min_ms FROM spans GROUP BY model",
    )
    .unwrap();

    let t0: u64 = 1_770_000_000_000_000_000;
    let tid = TraceId::new_random().to_hex();
    let sid_unfin = SpanId::new_random().to_hex();
    let sid_fin = SpanId::new_random().to_hex();
    let sid_zero = SpanId::new_random().to_hex();

    // Span A: started, no end_ns/end_time/latency_ms/duration_ms (still in flight).
    // Span B: completed, took 10,000 ms (10s).
    // Span C (positive control on model 'm_zero'): explicitly completed at 0 ms (start_ns == end_ns).
    let body = format!(
        r#"{{"spans":[
            {{"trace_id":"{tid}","span_id":"{sid_unfin}","kind":"LLM","model":"m_unfin","start_ns":{t0}}},
            {{"trace_id":"{tid}","span_id":"{sid_fin}","kind":"LLM","model":"m_unfin","start_ns":{t0},"end_ns":{}}},
            {{"trace_id":"{tid}","span_id":"{sid_zero}","kind":"LLM","model":"m_zero","start_ns":{t0},"end_ns":{t0}}}
        ]}}"#,
        t0 + 10_000_000_000
    );
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: body.into_bytes(),
        },
    );
    assert_eq!(resp.status, 201, "span ingest failed: {}", String::from_utf8_lossy(&resp.body));

    // Streaming alerts: unfinished span omits duration_ms/latency_ms metric instead of reporting 0.
    let unfin_span = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid_unfin}","kind":"LLM","model":"m_unfin","start_ns":{t0}}}"#
    ));
    let ev_unfin = StreamingEvent::from_span("default", &unfin_span);
    assert_eq!(ev_unfin.metric_value, None);
    assert!(
        !ev_unfin.extra_metrics.iter().any(|(k, _)| k == "latency_ms"),
        "unfinished span must not emit 0ms latency_ms alert metric"
    );
    let zero_span = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid_zero}","kind":"LLM","model":"m_zero","start_ns":{t0},"end_ns":{t0}}}"#
    ));
    let ev_zero = StreamingEvent::from_span("default", &zero_span);
    assert_eq!(ev_zero.metric_value, Some(0.0));

    for phase in ["memtable", "flushed"] {
        if phase == "flushed" {
            db.flush().unwrap();
        }

        // Unfinished span A must expose NULL for end_ns, end_time, duration_ns, duration_ms.
        let row_a = db
            .query(&format!(
                "SELECT end_ns, end_time, duration_ns, duration_ms FROM spans WHERE span_id = '{sid_unfin}'"
            ))
            .unwrap();
        assert_eq!(row_a.rows.len(), 1, "{phase}: span A missing");
        assert_eq!(
            row_a.rows[0],
            vec![JsonValue::Null, JsonValue::Null, JsonValue::Null, JsonValue::Null],
            "{phase}: unfinished span must return NULL for end_ns/end_time/duration_ns/duration_ms"
        );

        // Positive control: explicit 0 ms span C must return concrete 0.0 (not NULL).
        let row_c = db
            .query(&format!(
                "SELECT end_ns, duration_ns, duration_ms FROM spans WHERE span_id = '{sid_zero}'"
            ))
            .unwrap();
        assert_eq!(row_c.rows.len(), 1);
        assert_eq!(row_c.rows[0][0], JsonValue::Int(t0 as i64));
        assert_eq!(row_c.rows[0][1], JsonValue::Int(0));
        assert_eq!(row_c.rows[0][2], JsonValue::Float(0.0));

        // Aggregate on model 'm_unfin': COUNT(*)=2, COUNT(duration_ms)=1, AVG=10000, MIN=10000.
        let agg = db
            .query("SELECT COUNT(*), COUNT(duration_ms), AVG(duration_ms), MIN(duration_ms) FROM spans WHERE model = 'm_unfin'")
            .unwrap();
        assert_eq!(agg.rows.len(), 1);
        assert_eq!(agg.rows[0][0], JsonValue::Int(2), "{phase}: COUNT(*)");
        assert_eq!(agg.rows[0][1], JsonValue::Int(1), "{phase}: COUNT(duration_ms)");
        let avg = agg.rows[0][2].as_f64().expect("AVG float");
        let min = agg.rows[0][3].as_f64().expect("MIN float");
        assert!((avg - 10_000.0).abs() < 1e-6, "{phase}: expected AVG 10000, got {avg}");
        assert!((min - 10_000.0).abs() < 1e-6, "{phase}: expected MIN 10000, got {min}");

        // Filtering unfinished calls via WHERE end_ns IS NULL works before and after flush.
        let unfin = db
            .query("SELECT span_id FROM spans WHERE model = 'm_unfin' AND end_ns IS NULL")
            .unwrap();
        assert_eq!(unfin.rows, vec![vec![JsonValue::String(sid_unfin.clone())]], "{phase}: IS NULL filter");

        // Rolling-upgrade parity: under apply level 2, unfinished span retains legacy 0ms duration.
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            let l2_row = db
                .query(&format!(
                    "SELECT duration_ms FROM spans WHERE span_id = '{sid_unfin}'"
                ))
                .unwrap();
            assert_eq!(l2_row.rows[0][0], JsonValue::Float(0.0));
        }
    }

    // Rollup view must skip unfinished span A in AVG(duration_ms) while counting both in COUNT.
    let rv = db
        .query("SELECT count, avg_duration_ms FROM rollup('model_dur_rv') WHERE model = 'm_unfin'")
        .unwrap();
    assert_eq!(rv.rows.len(), 1, "rollup row missing: {:?}", rv.rows);
    assert_eq!(rv.rows[0][0], JsonValue::Int(2));
    let rv_avg = rv.rows[0][1].as_f64().expect("rollup avg float");
    assert!(
        (rv_avg - 10_000.0).abs() < 1e-3,
        "rollup AVG(duration_ms) must ignore unfinished span and equal 10000, got {rv_avg}"
    );

    // Incremental Materialized View must also skip unfinished span A in AVG/MIN while counting both.
    let mv = db
        .query("SELECT countMerge(cnt), avgMerge(avg_ms), minMerge(min_ms) FROM model_dur_mv WHERE model = 'm_unfin' GROUP BY model")
        .unwrap();
    assert_eq!(mv.rows.len(), 1, "MV row missing: {:?}", mv.rows);
    assert_eq!(mv.rows[0][0], JsonValue::Int(2));
    assert!((mv.rows[0][1].as_f64().unwrap() - 10_000.0).abs() < 1e-6);
    assert!((mv.rows[0][2].as_f64().unwrap() - 10_000.0).abs() < 1e-6);
}

#[test]
fn unfinished_spans_limit_order_hydrate_mv_lww_similar_types_and_apply_levels() {
    use trajectdb::cluster::apply_level::{encode_apply_level_state, ApplyLevelScope};
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;

    let dir = TempDirGuard::new("unfin_all_paths");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    // 1. P1-2: Materialized view with COUNT(*) and SUM(duration_ms) (no avgState).
    // Transparent MV rewrite must NOT rewrite AVG(duration_ms) into SUM(duration_ms) / COUNT(*)
    // because unfinished spans have NULL duration_ms.
    db.query(
        "CREATE MATERIALIZED VIEW mv_sum_only AS          SELECT model, count() AS cnt, sum(duration_ms) AS sum_ms FROM spans GROUP BY model",
    )
    .unwrap();

    let ingest_json = |body: &str| {
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/spans".into(),
                query: String::new(),
                headers: HashMap::new(),
                body: body.as_bytes().to_vec(),
            },
        );
        assert_eq!(
            resp.status,
            201,
            "POST /api/v1/spans failed: {}",
            String::from_utf8_lossy(&resp.body)
        );
    };

    let tid_lim = TraceId::new_random().to_hex();
    let sid_unfin = SpanId::new_random().to_hex();
    let sid_fin = SpanId::new_random().to_hex();
    let sid_fast = SpanId::new_random().to_hex();
    let sid_only_u1 = SpanId::new_random().to_hex();
    let sid_only_u2 = SpanId::new_random().to_hex();

    // Mixed model 'm_u_lim': one unfinished span (with needle text) + one 10s finished span.
    ingest_json(&format!(
        r#"{{"trace_id":"{tid_lim}","span_id":"{sid_unfin}","name":"open_call","kind":"LLM","model":"m_u_lim","start_ns":1000000000,"output_text":"database connection timeout retry partial_needle"}}"#
    ));
    ingest_json(&format!(
        r#"{{"trace_id":"{tid_lim}","span_id":"{sid_fin}","name":"closed_call","kind":"LLM","model":"m_u_lim","start_ns":2000000000,"end_ns":12000000000,"output_text":"database connection timeout retry done"}}"#
    ));
    // Fast finished span (5ms) for SIMILAR_TO + duration_ms < 10 positive check.
    ingest_json(&format!(
        r#"{{"trace_id":"{tid_lim}","span_id":"{sid_fast}","name":"fast_call","kind":"LLM","model":"m_u_fast","start_ns":3000000000,"end_ns":3005000000,"output_text":"database connection timeout retry quick"}}"#
    ));
    // All-unfinished group 'm_only_u' for transparent MV rewrite NULL AVG check.
    ingest_json(&format!(
        r#"{{"trace_id":"{tid_lim}","span_id":"{sid_only_u1}","name":"only_u1","model":"m_only_u","start_ns":4000000000}}"#
    ));
    ingest_json(&format!(
        r#"{{"trace_id":"{tid_lim}","span_id":"{sid_only_u2}","name":"only_u2","model":"m_only_u","start_ns":5000000000}}"#
    ));

    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        let phase = if flushed { "flushed" } else { "hot" };

        // P1-1a: WHERE model = ... AND end_ns IS NULL LIMIT 10
        let lim_null = db
            .query("SELECT span_id FROM spans WHERE model = 'm_u_lim' AND end_ns IS NULL LIMIT 10")
            .unwrap();
        assert_eq!(
            lim_null.rows,
            vec![vec![JsonValue::String(sid_unfin.clone())]],
            "{phase}: LIMIT query with end_ns IS NULL must return the unfinished span"
        );

        // P1-1b: ORDER BY duration_ms ASC/DESC LIMIT 1 must match full sort and never treat NULL as 0.0.
        let full_asc = db
            .query("SELECT span_id, duration_ms FROM spans WHERE model = 'm_u_lim' ORDER BY duration_ms ASC")
            .unwrap()
            .rows;
        let lim_asc = db
            .query("SELECT span_id, duration_ms FROM spans WHERE model = 'm_u_lim' ORDER BY duration_ms ASC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(lim_asc, vec![full_asc[0].clone()], "{phase}: ORDER BY duration_ms ASC LIMIT 1 mismatch");

        let full_desc = db
            .query("SELECT span_id, duration_ms FROM spans WHERE model = 'm_u_lim' ORDER BY duration_ms DESC")
            .unwrap()
            .rows;
        let lim_desc = db
            .query("SELECT span_id, duration_ms FROM spans WHERE model = 'm_u_lim' ORDER BY duration_ms DESC LIMIT 1")
            .unwrap()
            .rows;
        assert_eq!(lim_desc, vec![full_desc[0].clone()], "{phase}: ORDER BY duration_ms DESC LIMIT 1 mismatch");
        assert!(
            full_asc.iter().any(|r| r[0] == JsonValue::String(sid_unfin.clone()) && r[1] == JsonValue::Null),
            "{phase}: unfinished span must have NULL duration_ms in sorted results: {full_asc:?}"
        );

        // P1-1c: Hydrated path (output_text LIKE '%partial_needle%' AND end_ns IS NULL LIMIT 10)
        let hyd = db
            .query("SELECT span_id FROM spans WHERE output_text LIKE '%partial_needle%' AND end_ns IS NULL LIMIT 10")
            .unwrap();
        assert_eq!(
            hyd.rows,
            vec![vec![JsonValue::String(sid_unfin.clone())]],
            "{phase}: hydrated LIKE + end_ns IS NULL LIMIT must return the unfinished span"
        );

        // P1-2: AVG(duration_ms) with COUNT+SUM MV present must skip unfinished spans (10000, not 5000)
        // and return NULL for an all-unfinished group (not 0.0).
        let avg_rows = db
            .query("SELECT model, AVG(duration_ms) FROM spans WHERE model IN ('m_u_lim', 'm_only_u') GROUP BY model ORDER BY model")
            .unwrap()
            .rows;
        assert_eq!(avg_rows.len(), 2, "{phase}: expected 2 groups, got {avg_rows:?}");
        assert_eq!(avg_rows[0][0], JsonValue::String("m_only_u".into()));
        assert_eq!(
            avg_rows[0][1],
            JsonValue::Null,
            "{phase}: all-unfinished group AVG(duration_ms) must be NULL"
        );
        assert_eq!(avg_rows[1][0], JsonValue::String("m_u_lim".into()));
        let mix_avg = avg_rows[1][1].as_f64().expect("m_u_lim AVG float");
        assert!(
            (mix_avg - 10_000.0).abs() < 1e-6,
            "{phase}: mixed group AVG(duration_ms) must be 10000.0, got {mix_avg}"
        );

        // P1-4: SIMILAR_TO(...) combined with end_ns IS NULL and duration_ms < 10.
        let sim_null = db
            .query("SELECT span_id FROM spans WHERE SIMILAR_TO 'database connection timeout retry' TOP 5 AND end_ns IS NULL")
            .unwrap()
            .rows;
        assert_eq!(
            sim_null,
            vec![vec![JsonValue::String(sid_unfin.clone())]],
            "{phase}: SIMILAR_TO + end_ns IS NULL must return the unfinished span"
        );
        let sim_lt = db
            .query("SELECT span_id FROM spans WHERE SIMILAR_TO 'database connection timeout retry' TOP 1 AND duration_ms < 10")
            .unwrap()
            .rows;
        assert_eq!(
            sim_lt,
            vec![vec![JsonValue::String(sid_fast.clone())]],
            "{phase}: SIMILAR_TO(..., 1) + duration_ms < 10 must return the 5ms finished span, not the unfinished span"
        );
    }

    // P2-6: Built-in column metadata (DESCRIBE + toTypeName) reports Nullable(...) for
    // spans.{end_time,end_ns,duration_ns,duration_ms} and sensor_frames.control_hz, while
    // retaining non-Nullable types under apply level 2.
    let desc_spans: HashMap<String, String> = db
        .query("DESCRIBE spans")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(desc_spans.get("end_time").map(String::as_str), Some("Nullable(DateTime64(9))"));
    assert_eq!(desc_spans.get("end_ns").map(String::as_str), Some("Nullable(Int64)"));
    assert_eq!(desc_spans.get("duration_ns").map(String::as_str), Some("Nullable(UInt64)"));
    assert_eq!(desc_spans.get("duration_ms").map(String::as_str), Some("Nullable(Float64)"));

    let tn = db
        .query("SELECT toTypeName(end_time), toTypeName(end_ns), toTypeName(duration_ns), toTypeName(duration_ms) FROM spans LIMIT 1")
        .unwrap()
        .rows;
    assert_eq!(
        tn[0],
        vec![
            JsonValue::String("Nullable(DateTime64(9))".into()),
            JsonValue::String("Nullable(Int64)".into()),
            JsonValue::String("Nullable(UInt64)".into()),
            JsonValue::String("Nullable(Float64)".into()),
        ]
    );
    let desc_sf: HashMap<String, String> = db
        .query("DESCRIBE sensor_frames")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(desc_sf.get("control_hz").map(String::as_str), Some("Nullable(Float64)"));
    {
        let _lvl2 = ApplyLevelScope::enter(2);
        let desc_l2: HashMap<String, String> = db
            .query("DESCRIBE spans")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(desc_l2.get("duration_ms").map(String::as_str), Some("Float64"));
        let desc_sf_l2: HashMap<String, String> = db
            .query("DESCRIBE sensor_frames")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| (r[0].as_str().unwrap().to_string(), r[1].as_str().unwrap().to_string()))
            .collect();
        assert_eq!(desc_sf_l2.get("control_hz").map(String::as_str), Some("Float64"));
    }

    // P1-3: LWW split-segment guard — segment 1 has a finished span matching provider='prov_keep',
    // and segment 2 has a newer unfinished revision of the same span with provider='prov_other'
    // (pruned out of matching_segs for WHERE provider='prov_keep', retained in lww_candidate_segs).
    let dir_lww = TempDirGuard::new("unfin_lww_split");
    let db_lww = TrajectDb::open(DbConfig::new(&dir_lww.0)).unwrap();
    let tid_lww = TraceId::new_random().to_hex();
    let sid_lww = SpanId::new_random().to_hex();
    let resp1 = handle_request(
        &db_lww,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: format!(
                r#"{{"trace_id":"{tid_lww}","span_id":"{sid_lww}","name":"lww_v1","provider":"prov_keep","model":"m_lww","start_ns":1000000000,"end_ns":11000000000}}"#
            )
            .into_bytes(),
        },
    );
    assert_eq!(resp1.status, 201);
    db_lww.flush().unwrap();
    let resp2 = handle_request(
        &db_lww,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: format!(
                r#"{{"trace_id":"{tid_lww}","span_id":"{sid_lww}","name":"lww_v2","provider":"prov_other","model":"m_lww","start_ns":1000000000}}"#
            )
            .into_bytes(),
        },
    );
    assert_eq!(resp2.status, 201);
    db_lww.flush().unwrap();
    let lww_agg = db_lww
        .query("SELECT COUNT(*), COUNT(duration_ms), AVG(duration_ms) FROM spans WHERE model = 'm_lww'")
        .unwrap()
        .rows;
    assert_eq!(lww_agg[0][0], JsonValue::Int(1));
    assert_eq!(lww_agg[0][1], JsonValue::Int(1));
    let lww_prov = db_lww
        .query("SELECT COUNT(*), AVG(duration_ms) FROM spans WHERE provider = 'prov_keep'")
        .unwrap()
        .rows;
    assert_eq!(
        lww_prov[0][0],
        JsonValue::Int(0),
        "newer split-segment revision must shadow provider='prov_keep' row: {lww_prov:?}"
    );
    assert_eq!(lww_prov[0][1], JsonValue::Null);
    drop(db_lww);

    // P1-6b & P1-6c: CREATE ROLLUP VIEW background backfill preserves caller's apply level,
    // and open-time view catch-up / rebuild preserves persisted raft_apply_level.state.
    let dir_al = TempDirGuard::new("unfin_apply_level_bg_and_restart");
    {
        let db_al = TrajectDb::open(DbConfig::new(&dir_al.0)).unwrap();
        let tid_al = TraceId::new_random().to_hex();
        for body in [
            format!(
                r#"{{"trace_id":"{tid_al}","span_id":"{}","name":"al_fin","model":"m_al","start_ns":1000000000,"end_ns":11000000000}}"#,
                SpanId::new_random().to_hex()
            ),
            format!(
                r#"{{"trace_id":"{tid_al}","span_id":"{}","name":"al_unfin","model":"m_al","start_ns":2000000000}}"#,
                SpanId::new_random().to_hex()
            ),
        ] {
            let r = handle_request(
                &db_al,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/spans".into(),
                    query: String::new(),
                    headers: HashMap::new(),
                    body: body.into_bytes(),
                },
            );
            assert_eq!(r.status, 201);
        }
        // Flush so CREATE ROLLUP VIEW backfills spans in its background thread.
        db_al.flush().unwrap();
        {
            let _lvl2 = ApplyLevelScope::enter(2);
            db_al
                .query("CREATE ROLLUP VIEW rv_bg_l2 BUCKET 60s GROUP BY model METRICS COUNT, AVG(duration_ms), DDSKETCH(duration_ms)")
                .unwrap();
        }
        db_al.wait_for_pending_rollup_backfills();
        let rv_l2 = db_al
            .query("SELECT count, avg_duration_ms FROM rollup('rv_bg_l2') WHERE model = 'm_al'")
            .unwrap()
            .rows;
        assert_eq!(rv_l2.len(), 1);
        assert_eq!(rv_l2[0][0], JsonValue::Int(2));
        let avg_l2 = rv_l2[0][1].as_f64().unwrap();
        assert!(
            (avg_l2 - 5_000.0).abs() < 1e-3,
            "background rollup backfill entered at apply level 2 must use level-2 0ms duration (expected 5000, got {avg_l2})"
        );

        // Also create a second rollup view at level 3, then mark view rebuild + persist
        // raft_apply_level.state = 2 before reopen to verify restart view rebuild uses level 2.
        db_al
            .query("CREATE ROLLUP VIEW rv_restart_l2 BUCKET 60s GROUP BY model METRICS COUNT, AVG(duration_ms), DDSKETCH(duration_ms)")
            .unwrap();
        db_al.wait_for_pending_rollup_backfills();
        let rv_before = db_al
            .query("SELECT avg_duration_ms FROM rollup('rv_restart_l2') WHERE model = 'm_al'")
            .unwrap()
            .rows;
        assert!(
            (rv_before[0][0].as_f64().unwrap() - 10_000.0).abs() < 1e-3,
            "level-3 rollup before restart must average 10000ms"
        );
        drop(db_al);
    }
    fs::write(dir_al.0.join("raft_apply_level.state"), encode_apply_level_state(2)).unwrap();
    fs::write(dir_al.0.join("span_views.pending"), b"1").unwrap();
    {
        let db_reopen = TrajectDb::open(DbConfig::new(&dir_al.0)).unwrap();
        let rv_after = db_reopen
            .query("SELECT count, avg_duration_ms FROM rollup('rv_restart_l2') WHERE model = 'm_al'")
            .unwrap()
            .rows;
        assert_eq!(rv_after.len(), 1);
        assert_eq!(rv_after[0][0], JsonValue::Int(2));
        let avg_after = rv_after[0][1].as_f64().unwrap();
        assert!(
            (avg_after - 5_000.0).abs() < 1e-3,
            "restart view rebuild under persisted raft_apply_level.state=2 must use level-2 rules (expected 5000, got {avg_after})"
        );
    }
}


#[test]
fn per_segment_unfinished_span_preserves_vectorized_agg_fast_path() {
    use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
    use trajectdb::query::parser::parse_query;

    let dir = TempDirGuard::new("per_seg_unfin_vec_agg");
    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();

    // Flush 5 clean segments of finished spans (100 spans each = 500 finished spans across m_a/m_b)
    // plus 1 segment containing 1 unfinished span (start_ns only, no end_ns).
    for seg_i in 0..5u64 {
        let mut batch = Vec::with_capacity(100);
        for j in 0..100u64 {
            let model = if (seg_i * 100 + j) % 2 == 0 { "m_a" } else { "m_b" };
            let start = 10_000_000_000 + (seg_i * 100 + j) * 1_000_000;
            let mut m = BTreeMap::new();
            m.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
            m.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
            m.insert("name".into(), JsonValue::String("fin_call".into()));
            m.insert("model".into(), JsonValue::String(model.into()));
            m.insert("start_ns".into(), JsonValue::Int(start as i64));
            m.insert("end_ns".into(), JsonValue::Int((start + 100_000_000) as i64)); // 100 ms
            batch.push(Span::from_json(&JsonValue::Object(m)).unwrap());
        }
        db.ingest_spans(batch).unwrap();
        db.flush().unwrap();
    }

    // One flushed segment with 1 unfinished span for model m_a (plus 1 finished span for m_b).
    let mut unfin_m = BTreeMap::new();
    unfin_m.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
    unfin_m.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
    unfin_m.insert("name".into(), JsonValue::String("hanging_call".into()));
    unfin_m.insert("model".into(), JsonValue::String("m_a".into()));
    unfin_m.insert("start_ns".into(), JsonValue::Int(20_000_000_000));
    let unfin_sp = Span::from_json(&JsonValue::Object(unfin_m)).unwrap();
    assert!(unfin_sp.is_unfinished());

    let mut fin_dirty_m = BTreeMap::new();
    fin_dirty_m.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
    fin_dirty_m.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
    fin_dirty_m.insert("name".into(), JsonValue::String("fin_in_dirty_seg".into()));
    fin_dirty_m.insert("model".into(), JsonValue::String("m_b".into()));
    fin_dirty_m.insert("start_ns".into(), JsonValue::Int(20_000_000_000));
    fin_dirty_m.insert("end_ns".into(), JsonValue::Int(20_100_000_000));
    db.ingest_spans(vec![unfin_sp, Span::from_json(&JsonValue::Object(fin_dirty_m)).unwrap()])
        .unwrap();
    db.flush().unwrap();

    // Tight memory limit (256 KiB): full row materialization of 502 spans would fail, while
    // per-segment vectorized aggregation keeps all 5 clean segments on SIMD and streams only the
    // 1 dirty segment in O(groups) RAM.
    let qctx = QueryExecutionContext::new(None, 256 * 1024, None);
    let res = execute_statement_with_ctx(
        &db,
        parse_query("SELECT model, COUNT(*), COUNT(duration_ms), AVG(duration_ms) FROM spans GROUP BY model ORDER BY model").unwrap(),
        None,
        "__default__",
        &qctx,
    )
    .expect("per-segment vectorized agg must succeed under tight memory budget");
    assert_eq!(
        qctx.exec_stats.vectorized_span_aggs(),
        1,
        "aggregation with 1 dirty segment must stay on try_vectorized_span_aggregation"
    );
    assert_eq!(res.rows.len(), 2);
    assert_eq!(res.rows[0][0], JsonValue::String("m_a".into()));
    assert_eq!(res.rows[0][1], JsonValue::Int(251));
    assert_eq!(res.rows[0][2], JsonValue::Int(250));
    assert!((res.rows[0][3].as_f64().unwrap() - 100.0).abs() < 1e-6);
    assert_eq!(res.rows[1][0], JsonValue::String("m_b".into()));
    assert_eq!(res.rows[1][1], JsonValue::Int(251));
    assert_eq!(res.rows[1][2], JsonValue::Int(251));
    assert!((res.rows[1][3].as_f64().unwrap() - 100.0).abs() < 1e-6);

    // IS NULL / IS NOT NULL / 3VL NOT(duration_ms < 50) on vectorized span agg!
    let qctx_null = QueryExecutionContext::new(None, 256 * 1024, None);
    let r_null = execute_statement_with_ctx(
        &db,
        parse_query("SELECT model, COUNT(*) FROM spans WHERE end_ns IS NULL GROUP BY model").unwrap(),
        None,
        "__default__",
        &qctx_null,
    )
    .unwrap();
    assert_eq!(qctx_null.exec_stats.vectorized_span_aggs(), 1);
    assert_eq!(
        r_null.rows,
        vec![vec![JsonValue::String("m_a".into()), JsonValue::Int(1)]]
    );

    let r_not_null = db
        .query("SELECT COUNT(*) FROM spans WHERE duration_ms IS NOT NULL")
        .unwrap();
    assert_eq!(r_not_null.rows, vec![vec![JsonValue::Int(501)]]);

    let r_3vl = db
        .query("SELECT COUNT(*) FROM spans WHERE NOT (duration_ms < 50)")
        .unwrap();
    assert_eq!(
        r_3vl.rows,
        vec![vec![JsonValue::Int(501)]],
        "SQL 3VL: NOT (NULL < 50) is UNKNOWN and must exclude the unfinished span"
    );

    // COALESCE / IFNULL fallbacks on nullable end/duration columns must not be stripped away
    // by the vectorized numeric source parser when unfinished spans report NULL.
    let r_sum_coal = db
        .query("SELECT SUM(COALESCE(duration_ms, 100)) FROM spans")
        .unwrap();
    assert!(
        (r_sum_coal.rows[0][0].as_f64().unwrap() - 50_200.0).abs() < 1e-6,
        "SUM(COALESCE(duration_ms, 100)) must include the 100ms fallback for the unfinished span: {:?}",
        r_sum_coal.rows
    );

    let r_avg_coal = db
        .query("SELECT AVG(COALESCE(duration_ms, 0)) FROM spans WHERE model = 'm_a'")
        .unwrap();
    assert!(
        (r_avg_coal.rows[0][0].as_f64().unwrap() - (25_000.0 / 251.0)).abs() < 1e-6,
        "AVG(COALESCE(duration_ms, 0)) must include the 0ms fallback in denominator: {:?}",
        r_avg_coal.rows
    );

    let r_max_ifnull = db
        .query("SELECT MAX(IFNULL(end_ns, start_ns)) FROM spans WHERE model = 'm_a'")
        .unwrap();
    assert_eq!(
        r_max_ifnull.rows[0][0].as_f64().unwrap() as i64,
        20_000_000_000,
        "MAX(IFNULL(end_ns, start_ns)) must use start_ns fallback for the unfinished span: {:?}",
        r_max_ifnull.rows
    );
}

#[test]
fn dirty_segment_stream_agg_with_deleted_row_uses_physical_row_idx_under_rls() {
    use trajectdb::query::executor::{execute_statement_with_ctx, QueryExecutionContext};
    use trajectdb::query::parser::parse_query;

    let dir = TempDirGuard::new("dirty_seg_phys_row_rls");
    let db = TrajectDb::open_path(dir.path()).unwrap();

    let make_span = |name: &str, model: &str, tenant: &str, out: &str, start: i64, end: Option<i64>| {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(TraceId::new_random().to_hex()));
        m.insert("span_id".into(), JsonValue::String(SpanId::new_random().to_hex()));
        m.insert("name".into(), JsonValue::String(name.into()));
        m.insert("model".into(), JsonValue::String(model.into()));
        m.insert("output_text".into(), JsonValue::String(out.into()));
        m.insert("start_ns".into(), JsonValue::Int(start));
        if let Some(e) = end {
            m.insert("end_ns".into(), JsonValue::Int(e));
        }
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(tenant.into()));
        m.insert("attributes".into(), JsonValue::Object(attrs));
        Span::from_json(&JsonValue::Object(m)).unwrap()
    };

    // Single flushed segment containing:
    //  - phys row 0: soft-deleted span (creates .tdv deletion bitmap offset)
    //  - phys row 1: tenant_a finished span for m1
    //  - phys row 2: tenant_b unfinished span for m1 (triggers stream_segs path)
    //  - phys row 3: tenant_b finished span for m1
    //  - phys row 4: tenant_a finished span for m2
    //  - phys row 5: tenant_b unfinished-only span for m2
    let spans = vec![
        make_span("row_0_del", "m1", "tenant_a", "deleted_row_0", 1_000_000_000, Some(1_010_000_000)),
        make_span("row_1_a", "m1", "tenant_a", "tenant_a_payload", 1_000_000_001, Some(1_050_000_001)),
        make_span("row_2_b_unfin", "m1", "tenant_b", "tenant_b_payload", 1_000_000_002, None),
        make_span("row_3_b_fin", "m1", "tenant_b", "tenant_b_fin_payload", 1_000_000_003, Some(1_120_000_003)),
        make_span("row_4_a_m2", "m2", "tenant_a", "tenant_a_m2_payload", 1_000_000_004, Some(1_060_000_004)),
        make_span("row_5_b_m2_unfin", "m2", "tenant_b", "tenant_b_m2_payload", 1_000_000_005, None),
    ];
    let del_trace_id = spans[0].trace_id;
    assert!(spans[2].is_unfinished());
    assert!(spans[5].is_unfinished());
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    // Soft-delete physical row 0 via trace purge so the flushed segment carries a .tdv deletion
    // bitmap while vectorized aggregation remains active (no LWW read-dedup fallback).
    db.purge_trace(&del_trace_id).unwrap();
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE name = 'row_0_del'")
            .unwrap()
            .rows,
        vec![vec![JsonValue::Int(0)]]
    );

    db.query("CREATE ROLE role_b").unwrap();
    db.query("GRANT SELECT ON spans TO role_b").unwrap();
    db.query("CREATE POLICY pol_b ON spans FOR role_b USING (project_id = 'tenant_b')")
        .unwrap();

    let qctx = QueryExecutionContext::new(None, 256 * 1024, None);
    let res = execute_statement_with_ctx(
        &db,
        parse_query(
            "SELECT model, any(output_text), AVG(duration_ms), COUNT(*), COUNT(duration_ms)              FROM spans GROUP BY model ORDER BY model",
        )
        .unwrap(),
        Some("role_b"),
        "__default__",
        &qctx,
    )
    .unwrap();
    assert_eq!(
        qctx.exec_stats.vectorized_span_aggs(),
        1,
        "dirty segment aggregation with payload hydration must stay on try_vectorized_span_aggregation"
    );
    assert_eq!(res.rows.len(), 2, "expected m1 and m2 groups: {:?}", res.rows);

    assert_eq!(res.rows[0][0], JsonValue::String("m1".into()));
    assert_eq!(
        res.rows[0][1],
        JsonValue::String("tenant_b_payload".into()),
        "physical row hydration must return tenant_b row 2, never tenant_a row 1: {:?}",
        res.rows[0]
    );
    assert!((res.rows[0][2].as_f64().unwrap() - 120.0).abs() < 1e-6);
    assert_eq!(res.rows[0][3], JsonValue::Int(2));
    assert_eq!(res.rows[0][4], JsonValue::Int(1));

    assert_eq!(res.rows[1][0], JsonValue::String("m2".into()));
    assert_eq!(
        res.rows[1][1],
        JsonValue::String("tenant_b_m2_payload".into()),
        "physical row hydration must return tenant_b row 5, never tenant_a row 4: {:?}",
        res.rows[1]
    );
    assert_eq!(res.rows[1][2], JsonValue::Null);
    assert_eq!(res.rows[1][3], JsonValue::Int(1));
    assert_eq!(res.rows[1][4], JsonValue::Int(0));
}

#[test]
fn asof_join_rejects_swapped_side_inequalities_on_shared_column_names() {
    let dir = TempDirGuard::new("asof_swapped_cols");
    let db = TrajectDb::open_path(dir.path()).unwrap();

    db.query("CREATE TABLE lhs_asof (k TEXT, a BIGINT, b BIGINT)").unwrap();
    db.query("CREATE TABLE rhs_asof (k TEXT, a BIGINT, b BIGINT)").unwrap();
    db.query("INSERT INTO lhs_asof VALUES ('x', 100, 120)").unwrap();
    db.query("INSERT INTO rhs_asof VALUES ('x', 90, 110)").unwrap();

    // Swapped-side inequalities sharing column names (`j.a >= c.b - 30` vs `c.a <= j.b`)
    // compare different column pairs across sides and must be rejected as ambiguous.
    let err = db
        .query(
            "SELECT j.k FROM lhs_asof j ASOF JOIN rhs_asof c              ON j.k = c.k AND j.a >= c.b - 30 AND c.a <= j.b",
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("ambiguous ASOF JOIN ON clause"),
        "expected ambiguous ASOF JOIN error, got: {err}"
    );

    // Same-side anchor + offset window on the same column pair must succeed.
    let ok = db
        .query(
            "SELECT j.k, j.a, c.a FROM lhs_asof j ASOF JOIN rhs_asof c              ON j.k = c.k AND j.a >= c.a AND j.a <= c.a + 30",
        )
        .unwrap();
    assert_eq!(ok.rows.len(), 1);
}
