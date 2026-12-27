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
use trajectdb::storage::wal::WalRecordType;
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

fn post_spans_http(db: &TrajectDb, query: &str, body: &str) -> (u16, String) {
    let resp = trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: query.to_string(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: body.as_bytes().to_vec(),
        },
    );
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

#[test]
fn covers_older_part_checks_masks_attrs_and_clears() {
    let tid = "11111111111111111111111111111111";
    let sid = "2222222222222222";

    let part_a = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm","start_ns":1700000001000000000,"attributes":{{"tier":"gold","env":"prod"}}}}"#
    ));
    let part_b = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"done","end_ns":1700000005000000000}}"#
    ));
    assert!(!part_b.covers_older_part(&part_a));
    assert!(!part_a.covers_older_part(&part_b));

    // Same fields + same attributes (or explicitly cleared attribute counts as present).
    let covers_with_clear = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm2","start_ns":1700000002000000000,"attributes":{{"tier":null,"env":"staging"}}}}"#
    ));
    assert!(covers_with_clear.covers_older_part(&part_a));

    // Missing an older cleared attribute means not covered.
    let lacks_clear = parse_span(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm3","start_ns":1700000003000000000,"attributes":{{"env":"prod"}}}}"#
    ));
    assert!(!lacks_clear.covers_older_part(&covers_with_clear));

    // Complete/wholesale span always covers any partial span; partial span never covers wholesale.
    let wholesale = Span {
        trace_id: TraceId::parse_flexible(tid).unwrap(),
        span_id: SpanId::parse_flexible(sid).unwrap(),
        name: "whole".into(),
        start_ns: 1_700_000_001_000_000_000,
        end_ns: 1_700_000_002_000_000_000,
        ..Span::default()
    };
    assert!(wholesale.covers_older_part(&part_a));
    assert!(wholesale.covers_older_part(&covers_with_clear));
    assert!(!part_a.covers_older_part(&wholesale));
}

#[test]
fn two_unflushed_parts_survive_reopen() {
    let dir = TempDirGuard::new("two_unflushed_parts");
    let tid = "1234567890abcdef1234567890abcdef";
    let sid_plain = "1111222233334444";
    let sid_no_ts = "1111222233334445";
    let sid_v7 = "1111222233334446";

    let q_plain = format!(
        "SELECT name, model, session_id, input_text, output_text, start_ns, end_ns, duration_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_plain}'"
    );
    let q_no_ts = format!(
        "SELECT name, model, output_text, start_ns, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_no_ts}'"
    );
    let q_v7 = format!(
        "SELECT name, model, session_id, input_text, output_text, start_ns, end_ns, duration_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_v7}'"
    );

    let live_plain;
    let live_no_ts;
    let live_v7;
    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();

        // Plain two-part HTTP POST /api/v1/spans (no _version).
        let (st1, b1) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_plain}","name":"agent_turn","model":"gpt-5","session_id":"sess-wal-01","input":"summarize quarterly results","start_ns":1700000001000000000,"attributes":{{"project_id":"tenant_a","tier":"gold","stage":"start"}}}}"#
            ),
        );
        assert_eq!(st1, 201, "plain part 1 failed: {b1}");
        let (st2, b2) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_plain}","output":"quarterly revenue grew 18%","end_ns":1700000005000000000,"status":"OK","attributes":{{"project_id":"tenant_a","stage":"complete"}}}}"#
            ),
        );
        assert_eq!(st2, 201, "plain part 2 failed: {b2}");

        // Part 2 omits both start_ns and end_ns: arrival timestamp must not overwrite Part 1's start_ns.
        let (st3, b3) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_no_ts}","name":"follow_up","model":"gpt-5-mini","start_ns":1700000010000000000}}"#
            ),
        );
        assert_eq!(st3, 201, "no_ts part 1 failed: {b3}");
        let (st4, b4) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_no_ts}","output":"done_without_ts","status":"OK"}}"#
            ),
        );
        assert_eq!(st4, 201, "no_ts part 2 failed: {b4}");

        // Same explicit _version: 7 on both parts.
        let (st5, b5) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_v7}","name":"v7_turn","model":"claude-4","session_id":"sess-v7","input":"v7 prompt body","start_ns":1700000020000000000,"_version":7,"attributes":{{"project_id":"tenant_a","tier":"silver"}}}}"#
            ),
        );
        assert_eq!(st5, 201, "v7 part 1 failed: {b5}");
        let (st6, b6) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_v7}","output":"v7 output body","end_ns":1700000026000000000,"status":"OK","_version":7,"attributes":{{"project_id":"tenant_a"}}}}"#
            ),
        );
        assert_eq!(st6, 201, "v7 part 2 failed: {b6}");

        live_plain = db.query(&q_plain).unwrap().rows;
        live_no_ts = db.query(&q_no_ts).unwrap().rows;
        live_v7 = db.query(&q_v7).unwrap().rows;
        assert_eq!(live_plain.len(), 1);
        assert_eq!(live_plain[0][0].as_str(), Some("agent_turn"));
        assert_eq!(live_plain[0][1].as_str(), Some("gpt-5"));
        assert_eq!(live_plain[0][2].as_str(), Some("sess-wal-01"));
        assert!(live_plain[0][3]
            .as_str()
            .is_some_and(|s| s.contains("summarize quarterly results")));
        assert_eq!(live_plain[0][4].as_str(), Some("quarterly revenue grew 18%"));
        assert_eq!(live_plain[0][5].as_i64(), Some(1_700_000_001_000_000_000));
        assert_eq!(live_plain[0][6].as_i64(), Some(1_700_000_005_000_000_000));
        assert_eq!(live_plain[0][7].as_i64(), Some(4_000_000_000));
        assert_eq!(live_plain[0][8].as_str(), Some("OK"));

        assert_eq!(live_no_ts.len(), 1);
        assert_eq!(live_no_ts[0][3].as_i64(), Some(1_700_000_010_000_000_000));
        assert_eq!(live_no_ts[0][4].as_i64(), Some(1_700_000_010_000_000_000));

        assert_eq!(live_v7.len(), 1);
        assert_eq!(live_v7[0][0].as_str(), Some("v7_turn"));
        assert_eq!(live_v7[0][1].as_str(), Some("claude-4"));
        assert_eq!(live_v7[0][7].as_i64(), Some(6_000_000_000));
        // Drop WITHOUT calling flush().
    }

    // Reopen without flush -> verify exact parity with live reads, plus 3rd partial update & flush.
    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert_eq!(reopened.query(&q_plain).unwrap().rows, live_plain);
        assert_eq!(reopened.query(&q_no_ts).unwrap().rows, live_no_ts);
        assert_eq!(reopened.query(&q_v7).unwrap().rows, live_v7);

        let hydrated = reopened.get_trace_spans_hydrated_by_str(tid).unwrap();
        let sp_plain = hydrated
            .iter()
            .find(|s| s.span_id.to_hex() == sid_plain)
            .expect("plain span hydrated after reopen");
        assert_eq!(
            sp_plain.attributes.get("tier").and_then(|v| v.as_str()),
            Some("gold")
        );
        assert_eq!(
            sp_plain.attributes.get("stage").and_then(|v| v.as_str()),
            Some("complete")
        );
        let sp_v7 = hydrated
            .iter()
            .find(|s| s.span_id.to_hex() == sid_v7)
            .expect("v7 span hydrated after reopen");
        assert_eq!(
            sp_v7.attributes.get("tier").and_then(|v| v.as_str()),
            Some("silver")
        );

        // Fulltext index built at reopen must see both Part 1 input-only and Part 2 output-only terms.
        let ft_part1_hits = reopened
            .query(&format!(
                "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'summarize'"
            ))
            .unwrap()
            .rows;
        assert_eq!(
            ft_part1_hits.len(),
            1,
            "Part 1-only token 'summarize' must be searchable after reopen"
        );
        let ft_part2_hits = reopened
            .query(&format!(
                "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'revenue'"
            ))
            .unwrap()
            .rows;
        assert_eq!(
            ft_part2_hits.len(),
            1,
            "Part 2-only token 'revenue' must be searchable after reopen"
        );

        let (st7, b7) = post_spans_http(
            &reopened,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_plain}","cost_usd":0.12,"attributes":{{"project_id":"tenant_a"}}}}"#
            ),
        );
        assert_eq!(st7, 201, "part 3 failed: {b7}");
        reopened.flush().unwrap();
    }

    // Reopen after flush -> all fields and the post-reopen 3rd part persist.
    {
        let post_flush = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert_eq!(post_flush.query(&q_plain).unwrap().rows, live_plain);
        assert_eq!(post_flush.query(&q_no_ts).unwrap().rows, live_no_ts);
        assert_eq!(post_flush.query(&q_v7).unwrap().rows, live_v7);
        let cost = post_flush
            .query(&format!(
                "SELECT cost_usd FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_plain}'"
            ))
            .unwrap()
            .rows[0][0]
            .as_f64()
            .unwrap();
        assert!((cost - 0.12).abs() < 1e-9);
    }
}

#[test]
fn merged_write_replays_to_one_row() {
    let dir = TempDirGuard::new("merged_write_one_row");
    let tid = "2234567890abcdef1234567890abcdef";
    let sid = "2111222233334444";

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let part_a = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"agent_call","model":"gpt-5","start_ns":1700000001000000000,"attributes":{{"tier":"gold"}}}}"#
        ));
        let part_p = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_out","end_ns":1700000005000000000,"status":"OK"}}"#
        ));
        let merged_lww = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","finish_reason":"stop"}}"#
        ));
        db.ingest_spans(vec![part_a]).unwrap();
        db.ingest_spans(vec![part_p]).unwrap();
        db.ingest_spans_lww(vec![merged_lww]).unwrap();
        // Drop WITHOUT calling flush(): WAL holds A, P, and the merged row carrying finish_reason="stop".
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let before = reopened
            .query(&format!(
                "SELECT name, model, output_text, finish_reason FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(before.len(), 1);
        assert_eq!(before[0][0].as_str(), Some("agent_call"));
        assert_eq!(before[0][1].as_str(), Some("gpt-5"));
        assert_eq!(before[0][2].as_str(), Some("partial_out"));
        assert_eq!(before[0][3].as_str(), Some("stop"));

        reopened
            .query("DELETE FROM spans WHERE finish_reason = 'stop'")
            .unwrap();
        let after = reopened
            .query(&format!(
                "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert!(
            after.is_empty(),
            "covered parts A and P must not remain after deleting the merged row: {after:?}"
        );
    }
}

#[test]
fn follower_row_delete_keeps_other_part() {
    let leader_dir = TempDirGuard::new("follower_del_leader");
    let follower_dir = TempDirGuard::new("follower_del_follower");
    let tid = "4234567890abcdef1234567890abcdef";
    let sid = "4111222233334444";

    let query = format!(
        "SELECT name, input_text, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
    );

    let leader_rows;
    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        let part_a = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"part_a_name","input":"keep_prompt","status":"UNSET","start_ns":1700000001000000000}}"#
        ));
        let part_p = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"deleted_output","end_ns":1700000005000000000,"status":"OK"}}"#
        ));
        leader.ingest_spans(vec![part_a]).unwrap();
        leader.ingest_spans(vec![part_p]).unwrap();
        {
            let _scope = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            leader
                .query("DELETE FROM spans WHERE status = 'OK'")
                .unwrap();
        }

        leader_rows = leader.query(&query).unwrap().rows;
        assert_eq!(leader_rows.len(), 1);
        assert_eq!(leader_rows[0][0].as_str(), Some("part_a_name"));
        assert!(leader_rows[0][1]
            .as_str()
            .is_some_and(|s| s.contains("keep_prompt")));
        assert_eq!(leader_rows[0][2].as_str(), Some(""));
        assert_ne!(leader_rows[0][3].as_str(), Some("OK"));

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        // Drop follower WITHOUT calling flush() so WAL replays A, P, and SpanDelete.
    }

    {
        let reopened_follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        let follower_rows = reopened_follower.query(&query).unwrap().rows;
        assert_eq!(
            follower_rows, leader_rows,
            "reopened follower must match leader and retain A without deleted part P"
        );
    }
}

#[test]
fn user_purge_takes_all_parts() {
    let leader_dir = TempDirGuard::new("user_purge_leader");
    let live_follower_dir = TempDirGuard::new("user_purge_live_follower");
    let follower_dir = TempDirGuard::new("user_purge_follower");
    let tid_a = "6234567890abcdef1234567890abcdef";
    let sid_a = "6111222233334444";
    let tid_b = "7234567890abcdef1234567890abcdef";
    let sid_b = "7111222233334444";
    let tid_c = "7834567890abcdef1234567890abcdef";
    let sid_c = "7811222233334444";
    let tid_bob = "8234567890abcdef1234567890abcdef";
    let sid_bob = "8111222233334444";

    let q = |tid: &str| {
        format!(
            "SELECT span_id, name, user_id, input_text, output_text FROM spans WHERE trace_id = '{tid}'"
        )
    };

    let leader_a;
    let leader_b;
    let leader_c;
    let leader_bob;
    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let live_follower = TrajectDb::open(test_db_cfg(live_follower_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        // Span A: Part 1 carries user_id="alice" + input; Part 2 omits user_id and adds output.
        let a_p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid_a}","span_id":"{sid_a}","user_id":"alice","name":"alice_span_1","input":"alice secret prompt 1","start_ns":1700000001000000000}}"#
        ));
        let a_p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid_a}","span_id":"{sid_a}","output":"untagged output 1","end_ns":1700000005000000000,"status":"OK"}}"#
        ));
        // Span B: Part 1 omits user_id + carries input; Part 2 sets user_id="alice" + output.
        let b_p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid_b}","span_id":"{sid_b}","name":"untagged_span_2","input":"untagged prompt 2","start_ns":1700000002000000000}}"#
        ));
        let b_p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid_b}","span_id":"{sid_b}","user_id":"alice","output":"alice secret output 2","end_ns":1700000006000000000,"status":"OK"}}"#
        ));
        // Span C: Both parts carry user_id="alice" -> both parts must be removed on leader and follower.
        let c_p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid_c}","span_id":"{sid_c}","user_id":"alice","name":"alice_both_parts","input":"alice both prompt","start_ns":1700000002500000000}}"#
        ));
        let c_p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid_c}","span_id":"{sid_c}","user_id":"alice","output":"alice both output","end_ns":1700000006500000000,"status":"OK"}}"#
        ));
        // Bystander Bob span must remain intact.
        let bob = parse_span(&format!(
            r#"{{"trace_id":"{tid_bob}","span_id":"{sid_bob}","user_id":"bob","name":"bob_span","input":"bob prompt","output":"bob output","start_ns":1700000003000000000}}"#
        ));

        leader
            .ingest_spans(vec![a_p1, b_p1, c_p1, bob])
            .unwrap();
        leader.ingest_spans(vec![a_p2, b_p2, c_p2]).unwrap();
        let lsn_before_purge = leader.wal_last_lsn();
        live_follower
            .apply_replicated_wal_entries(leader.wal_entries_since(0, 10_000).unwrap())
            .unwrap();
        leader.delete_user_data("alice").unwrap();
        live_follower
            .apply_replicated_wal_entries(
                leader.wal_entries_since(lsn_before_purge, 10_000).unwrap(),
            )
            .unwrap();

        // Capture exact running-leader row-by-row purge results.
        leader_a = leader.query(&q(tid_a)).unwrap().rows;
        leader_b = leader.query(&q(tid_b)).unwrap().rows;
        leader_c = leader.query(&q(tid_c)).unwrap().rows;
        leader_bob = leader.query(&q(tid_bob)).unwrap().rows;

        // Running server judges each stored row by itself:
        // - Span A keeps untagged Part 2 (output only), drops Part 1 (user_id="alice").
        assert_eq!(leader_a.len(), 1);
        assert_eq!(leader_a[0][3].as_str(), Some(""));
        assert_eq!(leader_a[0][4].as_str(), Some("untagged output 1"));
        // - Span B keeps untagged Part 1 (input only), drops Part 2 (user_id="alice").
        assert_eq!(leader_b.len(), 1);
        assert!(leader_b[0][3].as_str().is_some_and(|s| s.contains("untagged prompt 2")));
        assert_eq!(leader_b[0][4].as_str(), Some(""));
        // - Span C drops both parts.
        assert!(leader_c.is_empty());

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        // Drop follower WITHOUT calling flush() so WAL replays all parts + GdprPurgeUser.
    }

    for (label, path) in [
        ("restarted_leader", leader_dir.path()),
        ("restarted_live_follower", live_follower_dir.path()),
        ("restarted_lagging_follower", follower_dir.path()),
    ] {
        let reopened = TrajectDb::open(test_db_cfg(path)).unwrap();
        assert_eq!(
            reopened.query(&q(tid_a)).unwrap().rows,
            leader_a,
            "{label} must match running leader row-by-row for Span A"
        );
        assert_eq!(
            reopened.query(&q(tid_b)).unwrap().rows,
            leader_b,
            "{label} must match running leader row-by-row for Span B"
        );
        assert_eq!(
            reopened.query(&q(tid_c)).unwrap().rows,
            leader_c,
            "{label} must remove both alice-tagged parts for Span C"
        );
        assert_eq!(reopened.query(&q(tid_bob)).unwrap().rows, leader_bob);

        // Vacuum after reopen must preserve the surviving untagged part's payload on both Span A and Span B.
        reopened.vacuum().unwrap();
        assert_eq!(reopened.query(&q(tid_a)).unwrap().rows, leader_a);
        assert_eq!(reopened.query(&q(tid_b)).unwrap().rows, leader_b);
    }
}

#[test]
fn late_row_below_delete_stays_hidden() {
    let dir = TempDirGuard::new("late_row_below_delete");
    let tid = "9234567890abcdef1234567890abcdef";
    let sid_reborn_v1_first = "9111222233334444";
    let sid_reborn_v3_first = "9111222233334446";
    let sid_deleted = "9111222233334445";

    let q_reborn = |sid: &str| {
        format!(
            "SELECT name, model, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        )
    };
    let q_deleted = format!(
        "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid_deleted}'"
    );

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();

        // Flush v1 live row + v2 delete mark for all 3 spans so the delete marks are durable.
        for sid in [sid_reborn_v1_first, sid_reborn_v3_first, sid_deleted] {
            let v1_before = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"before_delete","model":"gpt-5","start_ns":1700000001000000000,"_version":1}}"#
            ));
            let v2_del = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
            ));
            db.ingest_spans(vec![v1_before]).unwrap();
            db.flush().unwrap();
            // Write delete via ingest_spans_lww + flush so segments retain zero physical v2 rows
            // and ONLY the durable mark in `lww_tombstones` can hide late v1 rows.
            db.ingest_spans_lww(vec![v2_del]).unwrap();
            db.flush().unwrap();
        }

        // Order 1: write late v1 FIRST, then higher-version partial v3 AFTER.
        let v1_late_first = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn_v1_first}","name":"late_v1_below_delete","model":"stale-model","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let v3_part_after = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn_v1_first}","output":"v3_after_delete","end_ns":1700000005000000000,"status":"OK","_version":3}}"#
        ));
        db.ingest_spans(vec![v1_late_first]).unwrap();
        db.ingest_spans(vec![v3_part_after]).unwrap();

        // Order 2: write higher-version partial v3 FIRST, then late v1 AFTER.
        let v3_part_first = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn_v3_first}","output":"v3_after_delete","end_ns":1700000005000000000,"status":"OK","_version":3}}"#
        ));
        let v1_late_after = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_reborn_v3_first}","name":"late_v1_below_delete","model":"stale-model","start_ns":1700000001000000000,"_version":1}}"#
        ));
        let v1_late_deleted = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_deleted}","output":"late_v1","status":"OK","_version":1}}"#
        ));
        db.ingest_spans(vec![v3_part_first]).unwrap();
        db.ingest_spans(vec![v1_late_after, v1_late_deleted]).unwrap();

        for sid in [sid_reborn_v1_first, sid_reborn_v3_first] {
            let live_reborn = db.query(&q_reborn(sid)).unwrap().rows;
            assert_eq!(live_reborn.len(), 1);
            assert_eq!(live_reborn[0][0].as_str(), Some(""));
            assert_eq!(live_reborn[0][1].as_str(), Some(""));
            assert_eq!(live_reborn[0][2].as_str(), Some("v3_after_delete"));
            assert_eq!(live_reborn[0][3].as_str(), Some("OK"));
        }
        assert!(db.query(&q_deleted).unwrap().rows.is_empty());
        // Drop WITHOUT calling flush().
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        // Raw memtable must hold only v3_a, v3_b, and v1_late_deleted (3 rows total); both
        // late v1 rows below the v2 mark behind v3 winners must have been dropped on replay.
        assert_eq!(
            reopened.stats().unwrap().memtable_spans,
            3,
            "reopened memtable must drop both late v1 rows behind v3 winners"
        );
        for (label, sid) in [
            ("v1-first then v3", sid_reborn_v1_first),
            ("v3-first then late v1", sid_reborn_v3_first),
        ] {
            let rows = reopened.query(&q_reborn(sid)).unwrap().rows;
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0][0].as_str(),
                Some(""),
                "({label}) late lower-version row below delete mark must stay hidden behind higher-version partial row on reopen: {rows:?}"
            );
            assert_eq!(rows[0][1].as_str(), Some(""));
            assert_eq!(rows[0][2].as_str(), Some("v3_after_delete"));
            assert_eq!(rows[0][3].as_str(), Some("OK"));
        }
        assert!(
            reopened.query(&q_deleted).unwrap().rows.is_empty(),
            "deleted span with late lower-version partial row must stay hidden on reopen"
        );
        reopened.flush().unwrap();
    }

    {
        let post_flush = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        for sid in [sid_reborn_v1_first, sid_reborn_v3_first] {
            let rows = post_flush.query(&q_reborn(sid)).unwrap().rows;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0][0].as_str(), Some(""));
            assert_eq!(rows[0][1].as_str(), Some(""));
            assert_eq!(rows[0][2].as_str(), Some("v3_after_delete"));
            assert_eq!(rows[0][3].as_str(), Some("OK"));
        }
        assert!(post_flush.query(&q_deleted).unwrap().rows.is_empty());
    }
}

#[test]
fn different_version_parts_survive_reopen_both_orders() {
    let dir = TempDirGuard::new("diff_ver_parts_both_orders");
    let tid = "d434567890abcdef1234567890abcdef";
    let sid_rising = "d411222233334444";
    let sid_reversed = "d411222233334445";
    let sid_late_full = "d411222233334446";
    let sid_three_ooo = "d411222233334447";
    let sid_tomb_123 = "d411222233334448";
    let sid_tomb_312 = "d411222233334449";
    let sid_tomb_321 = "d41122223333444a";

    let q_full = |sid: &str| {
        format!(
            "SELECT name, model, session_id, input_text, output_text, start_ns, end_ns, duration_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        )
    };

    let live_rising;
    let live_reversed;
    let live_late_full;
    let live_three_ooo;
    let live_tomb_123;
    let live_tomb_312;
    let live_tomb_321;
    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();

        // 1. Rising versions: A v1 then P v2
        let (st, b) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_rising}","name":"rising_call","model":"gpt-5","session_id":"sess-rise","input":"zebra rising prompt","start_ns":1700000001000000000,"_version":1,"attributes":{{"project_id":"tenant_a","tier":"gold","stage":"start"}}}}"#
            ),
        );
        assert_eq!(st, 201, "rising v1 failed: {b}");
        let (st, b) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_rising}","output":"rising_output","end_ns":1700000005000000000,"status":"OK","_version":2,"attributes":{{"project_id":"tenant_a","stage":"done"}}}}"#
            ),
        );
        assert_eq!(st, 201, "rising v2 failed: {b}");

        // 2. Reversed versions: P v2 first, late A v1 second
        let (st, b) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_reversed}","output":"reversed_output","end_ns":1700000006000000000,"status":"OK","_version":2,"attributes":{{"project_id":"tenant_a","stage":"done"}}}}"#
            ),
        );
        assert_eq!(st, 201, "reversed v2 failed: {b}");
        let (st, b) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_reversed}","name":"reversed_call","model":"claude-4","session_id":"sess-rev","input":"zebra reversed prompt","start_ns":1700000001000000000,"_version":1,"attributes":{{"project_id":"tenant_a","tier":"silver","stage":"start"}}}}"#
            ),
        );
        assert_eq!(st, 201, "reversed late v1 failed: {b}");

        // 3. Late FULL/wholesale lower-version row (no partial mask) arriving after partial P v2
        let p2_partial = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_late_full}","output":"v2_partial_out","end_ns":1700000009000000000,"status":"OK","_version":2}}"#
        ));
        let mut full_v1 = Span {
            trace_id: TraceId::parse_flexible(tid).unwrap(),
            span_id: SpanId::parse_flexible(sid_late_full).unwrap(),
            name: "wholesale_v1_name".into(),
            model: "gpt-5-wholesale".into(),
            session_id: "sess-whole".into(),
            output_text: "stale_v1_output".into(),
            start_ns: 1_700_000_002_000_000_000,
            end_ns: 1_700_000_003_000_000_000,
            status: SpanStatus::Error,
            ..Span::default()
        };
        full_v1
            .attributes
            .insert("_version".into(), JsonValue::Int(1));
        full_v1
            .attributes
            .insert("origin".into(), JsonValue::String("wholesale_v1".into()));
        assert!(full_v1.partial_mask().is_none());
        db.ingest_spans(vec![p2_partial]).unwrap();
        db.ingest_spans(vec![full_v1]).unwrap();

        // 4. Three versions out of order: P v3 -> A v1 -> B v2 (v2 model must beat v1 model)
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_three_ooo}","output":"v3_out","end_ns":1700000010000000000,"status":"OK","_version":3}}"#
        ))])
        .unwrap();
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_three_ooo}","name":"three_name","model":"m1_old","session_id":"sess-3","input":"zebra three prompt","start_ns":1700000001000000000,"_version":1}}"#
        ))])
        .unwrap();
        db.ingest_spans(vec![parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_three_ooo}","model":"m2_mid","_version":2}}"#
        ))])
        .unwrap();

        // 5. In-WAL tombstone v2 between A v1 and P v3 in all 3 arrival orders
        for (sid, order) in [
            (sid_tomb_123, [1u64, 2, 3]),
            (sid_tomb_312, [3, 1, 2]),
            (sid_tomb_321, [3, 2, 1]),
        ] {
            for ver in order {
                let row = match ver {
                    1 => parse_span(&format!(
                        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"hidden_v1","model":"hidden_m1","input":"hidden_prompt","start_ns":1700000001000000000,"_version":1}}"#
                    )),
                    2 => parse_span(&format!(
                        r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
                    )),
                    3 => parse_span(&format!(
                        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"v3_only_out","end_ns":1700000008000000000,"status":"OK","_version":3}}"#
                    )),
                    _ => unreachable!(),
                };
                db.ingest_spans(vec![row]).unwrap();
            }
        }

        live_rising = db.query(&q_full(sid_rising)).unwrap().rows;
        live_reversed = db.query(&q_full(sid_reversed)).unwrap().rows;
        live_late_full = db.query(&q_full(sid_late_full)).unwrap().rows;
        live_three_ooo = db.query(&q_full(sid_three_ooo)).unwrap().rows;
        live_tomb_123 = db.query(&q_full(sid_tomb_123)).unwrap().rows;
        live_tomb_312 = db.query(&q_full(sid_tomb_312)).unwrap().rows;
        live_tomb_321 = db.query(&q_full(sid_tomb_321)).unwrap().rows;

        assert_eq!(live_rising[0][0].as_str(), Some("rising_call"));
        assert_eq!(live_rising[0][4].as_str(), Some("rising_output"));
        assert_eq!(live_reversed[0][0].as_str(), Some("reversed_call"));
        assert_eq!(live_reversed[0][4].as_str(), Some("reversed_output"));
        assert_eq!(live_late_full[0][0].as_str(), Some("wholesale_v1_name"));
        assert_eq!(live_late_full[0][1].as_str(), Some("gpt-5-wholesale"));
        assert_eq!(live_late_full[0][4].as_str(), Some("v2_partial_out"));
        assert_eq!(live_late_full[0][8].as_str(), Some("OK"));
        assert_eq!(live_three_ooo[0][0].as_str(), Some("three_name"));
        assert_eq!(live_three_ooo[0][1].as_str(), Some("m2_mid"));
        assert_eq!(live_three_ooo[0][4].as_str(), Some("v3_out"));
        for rows in [&live_tomb_123, &live_tomb_312, &live_tomb_321] {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0][0].as_str(), Some(""));
            assert_eq!(rows[0][1].as_str(), Some(""));
            assert_eq!(rows[0][4].as_str(), Some("v3_only_out"));
        }
        // Drop WITHOUT calling flush().
    }

    // Reopen without flush -> exact parity with live reads, then flush.
    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert_eq!(reopened.query(&q_full(sid_rising)).unwrap().rows, live_rising);
        assert_eq!(reopened.query(&q_full(sid_reversed)).unwrap().rows, live_reversed);
        assert_eq!(reopened.query(&q_full(sid_late_full)).unwrap().rows, live_late_full);
        assert_eq!(reopened.query(&q_full(sid_three_ooo)).unwrap().rows, live_three_ooo);
        assert_eq!(reopened.query(&q_full(sid_tomb_123)).unwrap().rows, live_tomb_123);
        assert_eq!(reopened.query(&q_full(sid_tomb_312)).unwrap().rows, live_tomb_312);
        assert_eq!(reopened.query(&q_full(sid_tomb_321)).unwrap().rows, live_tomb_321);

        let hydrated = reopened.get_trace_spans_hydrated_by_str(tid).unwrap();
        let sp_rise = hydrated.iter().find(|s| s.span_id.to_hex() == sid_rising).unwrap();
        assert_eq!(sp_rise.attributes.get("tier").and_then(|v| v.as_str()), Some("gold"));
        assert_eq!(sp_rise.attributes.get("stage").and_then(|v| v.as_str()), Some("done"));
        let sp_rev = hydrated.iter().find(|s| s.span_id.to_hex() == sid_reversed).unwrap();
        assert_eq!(sp_rev.attributes.get("tier").and_then(|v| v.as_str()), Some("silver"));
        assert_eq!(sp_rev.attributes.get("stage").and_then(|v| v.as_str()), Some("done"));
        let sp_whole = hydrated.iter().find(|s| s.span_id.to_hex() == sid_late_full).unwrap();
        assert_eq!(sp_whole.attributes.get("origin").and_then(|v| v.as_str()), Some("wholesale_v1"));

        reopened.flush().unwrap();
    }

    // Reopen after flush -> persisted segments preserve exact parity.
    {
        let post_flush = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert_eq!(post_flush.query(&q_full(sid_rising)).unwrap().rows, live_rising);
        assert_eq!(post_flush.query(&q_full(sid_reversed)).unwrap().rows, live_reversed);
        assert_eq!(post_flush.query(&q_full(sid_late_full)).unwrap().rows, live_late_full);
        assert_eq!(post_flush.query(&q_full(sid_three_ooo)).unwrap().rows, live_three_ooo);
        assert_eq!(post_flush.query(&q_full(sid_tomb_123)).unwrap().rows, live_tomb_123);
        assert_eq!(post_flush.query(&q_full(sid_tomb_312)).unwrap().rows, live_tomb_312);
        assert_eq!(post_flush.query(&q_full(sid_tomb_321)).unwrap().rows, live_tomb_321);
    }
}

#[test]
fn cross_segment_intermediate_version_beats_late_lower_wal_row() {
    let dir = TempDirGuard::new("cross_seg_ver_order");
    let tid = "a234567890abcdef1234567890abcdef";
    let sid = "a111222233334444";

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let v5_flushed = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v5_new","model":"m5","start_ns":1700000001000000000,"_version":5}}"#
        ));
        db.ingest_spans(vec![v5_flushed]).unwrap();
        db.flush().unwrap();

        let v6_partial = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"v6_out","end_ns":1700000006000000000,"status":"OK","_version":6}}"#
        ));
        let v1_stale = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v1_stale","model":"m1","start_ns":1700000000000000000,"_version":1}}"#
        ));
        db.ingest_spans(vec![v6_partial]).unwrap();
        db.ingest_spans(vec![v1_stale]).unwrap();
        // Drop WITHOUT calling flush().
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let rows = reopened
            .query(&format!(
                "SELECT name, model, output_text, start_ns, end_ns, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_str(), Some("v5_new"));
        assert_eq!(rows[0][1].as_str(), Some("m5"));
        assert_eq!(rows[0][2].as_str(), Some("v6_out"));
        assert_eq!(rows[0][3].as_i64(), Some(1_700_000_001_000_000_000));
        assert_eq!(rows[0][4].as_i64(), Some(1_700_000_006_000_000_000));
        assert_eq!(rows[0][5].as_str(), Some("OK"));
    }
}

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn decode_hydrated_wal_span(payload: &[u8]) -> Span {
    let prefix = b"TDBHSPAN";
    assert!(
        payload.starts_with(prefix),
        "expected hydrated WAL span prefix, got {} bytes",
        payload.len()
    );
    let json_str = std::str::from_utf8(&payload[prefix.len()..]).expect("utf8 hydrated span json");
    let jv = json::parse(json_str).expect("valid hydrated span json");
    Span::from_internal_json(&jv).expect("Span::from_internal_json")
}

fn assert_erased_delete_stays_deleted_on_late_follower(
    tag: &str,
    tid: &str,
    expected_sid: &str,
    part1_body: &str,
    part2_delete_body: &str,
) {
    let leader_dir = TempDirGuard::new(&format!("{tag}_leader"));
    let follower_dir = TempDirGuard::new(&format!("{tag}_follower"));
    let q = format!("SELECT span_id, input_text FROM spans WHERE trace_id = '{tid}'");

    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        let (st1, b1) = post_spans_http(&leader, "", part1_body);
        assert_eq!(st1, 201, "part 1 POST failed: {b1}");
        let before_delete = leader.query(&q).unwrap().rows;
        assert_eq!(
            before_delete.len(),
            1,
            "part 1 must be queryable before delete"
        );
        assert_eq!(before_delete[0][0].as_str(), Some(expected_sid));
        assert!(
            before_delete[0][1]
                .as_str()
                .is_some_and(|s| s.contains("my prompt")),
            "part 1 prompt must be present before delete"
        );

        let (st2, b2) = post_spans_http(&leader, "", part2_delete_body);
        assert_eq!(st2, 201, "part 2 delete POST failed: {b2}");

        leader.query("DELETE USER 'alice'").unwrap();
        assert!(
            leader.query(&q).unwrap().rows.is_empty(),
            "leader must show 0 rows after delete and user purge"
        );

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        assert!(
            wal_entries
                .iter()
                .all(|e| !bytes_contain(&e.payload, b"alice-answer-1")),
            "WAL page must not contain erased output text"
        );

        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        assert!(
            follower.query(&q).unwrap().rows.is_empty(),
            "late follower must show 0 rows live after erased delete replay"
        );
        // Drop follower without calling flush() to verify un-flushed reopen.
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        assert!(
            reopened.query(&q).unwrap().rows.is_empty(),
            "late follower must show 0 rows after reopen without flush"
        );
        reopened.flush().unwrap();
    }

    {
        let after_flush = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        assert!(
            after_flush.query(&q).unwrap().rows.is_empty(),
            "late follower must show 0 rows after flush and reopen"
        );
    }
}

#[test]
fn erased_delete_stays_deleted_on_follower() {
    let tid = "b234567890abcdef1234567890abcdef";
    let sid = "b111222233334444";
    assert_erased_delete_stays_deleted_on_late_follower(
        "erased_del_basic",
        tid,
        sid,
        &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"a","input":"my prompt"}}"#),
        &format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"user_id":"alice","output":"alice-answer-1"}}"#
        ),
    );
}

#[test]
fn erased_delete_stays_deleted_after_flushed_part_one() {
    let leader_dir = TempDirGuard::new("erased_del_flushed_p1_leader");
    let follower_dir = TempDirGuard::new("erased_del_flushed_p1_follower");
    let tid = "c134567890abcdef1234567890abcdef";
    let sid = "c111222233334444";
    let q = format!("SELECT span_id, input_text FROM spans WHERE trace_id = '{tid}'");

    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        let (st1, b1) = post_spans_http(
            &leader,
            "",
            &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"a","input":"my prompt"}}"#),
        );
        assert_eq!(st1, 201, "part 1 POST failed: {b1}");
        let lsn_after_part1 = leader.wal_last_lsn();
        let page1 = leader.wal_entries_since(0, 10_000).unwrap();
        follower.apply_replicated_wal_entries(page1).unwrap();
        assert_eq!(
            follower.query(&q).unwrap().rows.len(),
            1,
            "follower must see part 1 before flushing it"
        );
        follower.flush().unwrap();

        let (st2, b2) = post_spans_http(
            &leader,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"user_id":"alice","output":"alice-answer-1"}}"#
            ),
        );
        assert_eq!(st2, 201, "part 2 delete POST failed: {b2}");
        leader.query("DELETE USER 'alice'").unwrap();

        let rest = leader.wal_entries_since(lsn_after_part1, 10_000).unwrap();
        assert!(
            rest.iter()
                .all(|e| !bytes_contain(&e.payload, b"alice-answer-1")),
            "replicated tail must not contain erased output text"
        );
        follower.apply_replicated_wal_entries(rest).unwrap();
        assert!(
            follower.query(&q).unwrap().rows.is_empty(),
            "follower must show 0 rows live after applying erased delete over flushed part 1"
        );
        // Reopen follower without flushing the delete + user purge WAL entries.
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        assert!(
            reopened.query(&q).unwrap().rows.is_empty(),
            "reopened follower must keep flushed part 1 deleted without flush"
        );
    }
}

#[test]
fn erased_delete_stays_deleted_with_project_version_and_raw_span_id() {
    let tid = "c234567890abcdef1234567890abcdef";
    assert_erased_delete_stays_deleted_on_late_follower(
        "erased_del_tenant_ver_raw_sid",
        tid,
        "step-1",
        &format!(
            r#"{{"trace_id":"{tid}","span_id":"step-1","project_id":"p1","_version":5,"name":"a","input":"my prompt"}}"#
        ),
        &format!(
            r#"{{"trace_id":"{tid}","span_id":"step-1","project_id":"p1","_version":5,"is_deleted":true,"user_id":"alice","output":"alice-answer-1"}}"#
        ),
    );
}

#[test]
fn erased_delete_placeholder_is_minimal() {
    let leader_dir = TempDirGuard::new("erased_del_minimal_leader");
    let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();

    let (st, body) = post_spans_http(
        &leader,
        "",
        r#"{"trace_id":"order-4711","span_id":"step-1","parent_span_id":"step-0","is_deleted":true,"user_id":"alice","output":"alice-delete-output","_version":"9223372036854775808"}"#,
    );
    assert_eq!(st, 201, "delete POST failed: {body}");
    leader.query("DELETE USER 'alice'").unwrap();

    let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
    let span_entries: Vec<_> = wal_entries
        .iter()
        .filter(|e| e.record_type == WalRecordType::Span)
        .collect();
    assert_eq!(
        span_entries.len(),
        1,
        "expected exactly one span WAL entry"
    );

    let payload = &span_entries[0].payload;
    assert!(
        !bytes_contain(payload, b"alice-delete-output"),
        "erased delete placeholder must drop output text"
    );
    assert!(
        !bytes_contain(payload, b"order-4711"),
        "erased delete placeholder must drop raw trace_id"
    );
    assert!(
        !bytes_contain(payload, b"step-0"),
        "erased delete placeholder must drop parent_span_id"
    );
    assert!(
        !bytes_contain(payload, b"alice"),
        "erased delete placeholder must drop user_id"
    );
    assert!(
        bytes_contain(payload, b"step-1"),
        "erased delete placeholder must retain raw span_id"
    );
    assert!(
        bytes_contain(payload, b"9223372036854775808"),
        "erased delete placeholder must retain full unsigned _version"
    );

    let sp = decode_hydrated_wal_span(payload);
    assert!(
        sp.is_lww_deleted(),
        "erased delete placeholder must keep is_deleted flag"
    );
    assert_eq!(sp.display_span_id(), "step-1");
    assert_eq!(sp.lww_version(), 9_223_372_036_854_775_808u64);
    assert!(sp.parent_span_id.is_none());
    assert!(sp.user_id.is_empty());
}

#[test]
fn erased_placeholder_has_no_attribute_names() {
    let leader_dir = TempDirGuard::new("erased_placeholder_no_attr_names_leader");
    let follower_dir = TempDirGuard::new("erased_placeholder_no_attr_names_follower");
    let tid = "d234567890abcdef1234567890abcdef";
    let sid = "d111222233334444";
    let q = format!("SELECT span_id FROM spans WHERE trace_id = '{tid}'");

    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        let (st, body) = post_spans_http(
            &leader,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","output":"alice-answer-2","attributes":{{"note_about_alice":null}}}}"#
            ),
        );
        assert_eq!(st, 201, "non-delete POST failed: {body}");
        assert_eq!(
            leader.query(&q).unwrap().rows.len(),
            1,
            "non-delete span must be visible before user purge"
        );
        leader.query("DELETE USER 'alice'").unwrap();

        let wal_entries = leader.wal_entries_since(0, 10_000).unwrap();
        assert!(
            wal_entries
                .iter()
                .all(|e| !bytes_contain(&e.payload, b"note_about_alice")),
            "no WAL payload may carry cleared attribute names of an erased row"
        );
        assert!(
            wal_entries
                .iter()
                .all(|e| !bytes_contain(&e.payload, b"alice-answer-2")),
            "no WAL payload may carry erased output text"
        );

        let span_entries: Vec<_> = wal_entries
            .iter()
            .filter(|e| e.record_type == WalRecordType::Span)
            .collect();
        assert_eq!(
            span_entries.len(),
            1,
            "expected exactly one span WAL entry"
        );
        assert!(
            bytes_contain(&span_entries[0].payload, ATTR_PARTIAL_MASK.as_bytes()),
            "non-delete placeholder must retain __trajectdb_partial_mask"
        );

        let sp = decode_hydrated_wal_span(&span_entries[0].payload);
        let mask = sp
            .partial_mask()
            .expect("non-delete placeholder must decode a partial mask");
        assert!(
            mask.cleared_attrs.is_empty(),
            "non-delete placeholder partial mask must have empty cleared_attrs"
        );
        assert_eq!(
            sp.user_id, "alice",
            "non-delete placeholder must keep user_id for purge matching"
        );

        follower.apply_replicated_wal_entries(wal_entries).unwrap();
        assert!(follower.query(&q).unwrap().rows.is_empty());
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        assert!(reopened.query(&q).unwrap().rows.is_empty());
    }
}

#[test]
fn delete_mark_survives_user_purge() {
    let dir = TempDirGuard::new("del_mark_user_purge");
    let tid = "b134567890abcdef1234567890abcdef";
    let sid = "b111222233334444";
    let q = format!(
        "SELECT name, input_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
    );
    let q_ft = format!(
        "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'prompt_user_purge'"
    );

    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let (st1, body1) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"a","input":"my prompt_user_purge"}}"#
            ),
        );
        assert_eq!(st1, 201, "POST initial span failed: {body1}");
        db.flush().unwrap();

        let (st2, body2) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"user_id":"alice"}}"#
            ),
        );
        assert_eq!(st2, 201, "POST delete span failed: {body2}");
        db.query("DELETE USER 'alice'").unwrap();
        assert!(
            db.query(&q).unwrap().rows.is_empty(),
            "live store must hide deleted span after DELETE USER"
        );
        // Drop WITHOUT calling flush() so delete and user purge replay from WAL.
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert!(
            reopened.query(&q).unwrap().rows.is_empty(),
            "reopened store must keep deleted span hidden after DELETE USER"
        );
        assert!(
            reopened.query(&q_ft).unwrap().rows.is_empty(),
            "fulltext index must keep deleted span hidden after DELETE USER"
        );
        reopened.flush().unwrap();
    }

    {
        let post_flush = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        assert!(
            post_flush.query(&q).unwrap().rows.is_empty(),
            "post-flush reopened store must keep deleted span hidden after DELETE USER"
        );
        assert!(
            post_flush.query(&q_ft).unwrap().rows.is_empty(),
            "post-flush fulltext index must keep deleted span hidden after DELETE USER"
        );
    }
}

fn run_with_and_without_restart<S, C>(tag: &str, setup: S, check: C)
where
    S: Fn(&TrajectDb),
    C: Fn(&TrajectDb, &str),
{
    {
        let dir = TempDirGuard::new(&format!("{tag}_live"));
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        setup(&db);
        check(&db, "live");
    }
    {
        let dir = TempDirGuard::new(&format!("{tag}_crash"));
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            setup(&db);
            // Drop WITHOUT calling flush().
        }
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        check(&reopened, "reopened");
    }
}

fn make_full_span(tid: &str, sid: &str, name: &str, user_id: &str, ver: u64) -> Span {
    let mut sp = Span {
        trace_id: TraceId::parse_flexible(tid).unwrap(),
        span_id: SpanId::parse_flexible(sid).unwrap(),
        name: name.into(),
        user_id: user_id.into(),
        start_ns: 1_700_000_000_000_000_000 + ver * 1_000_000_000,
        end_ns: 1_700_000_001_000_000_000 + ver * 1_000_000_000,
        ..Span::default()
    };
    sp.attributes
        .insert("_version".into(), JsonValue::Int(ver as i64));
    assert!(
        !sp.has_incomplete_partial_mask(),
        "full Span struct must not carry an incomplete partial mask"
    );
    sp
}

#[test]
fn delete_mark_survives_trace_purge() {
    for use_lww in [false, true] {
        let mode = if use_lww { "lww" } else { "plain" };
        let tid = "b234567890abcdef1234567890abcdef";
        let sid = "b211222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            &format!("del_mark_trace_purge_{mode}"),
            |db| {
                let v1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v1","input":"prompt_v1","_version":1}}"#
                ));
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                if use_lww {
                    db.ingest_spans_lww(vec![v1]).unwrap();
                    db.ingest_spans_lww(vec![del5]).unwrap();
                } else {
                    db.ingest_spans(vec![v1]).unwrap();
                    db.ingest_spans(vec![del5]).unwrap();
                }
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_late","input":"prompt_v3","_version":3}}"#
                ));
                if use_lww {
                    db.ingest_spans_lww(vec![v3]).unwrap();
                } else {
                    db.ingest_spans(vec![v3]).unwrap();
                }
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{mode}/{phase}: version 3 must remain hidden behind erased delete 5"
                );
                db.flush().unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{mode}/{phase}: version 3 must remain hidden after flush"
                );
            },
        );
    }

    // Delete 5, purge, plain delete 3, purge, version 4: must remain hidden (0 rows).
    {
        let tid = "b334567890abcdef1234567890abcdef";
        let sid = "b311222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "del_mark_trace_purge_lower_plain_del",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                let del3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":3}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                db.ingest_spans(vec![del3]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v4 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v4_late","_version":4}}"#
                ));
                db.ingest_spans(vec![v4]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{phase}: lower-version plain delete 3 must not weaken erased delete 5 mark"
                );
            },
        );
    }

    // Rebalance span-only trace prune must also preserve the delete mark across reopen.
    {
        let tid = "b434567890abcdef1234567890abcdef";
        let sid = "b411222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "del_mark_rebalance_prune",
            |db| {
                let v1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v1","_version":1}}"#
                ));
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![v1]).unwrap();
                db.ingest_spans(vec![del5]).unwrap();
                let trace_id = TraceId::parse_flexible(tid).unwrap();
                db.purge_trace_spans_only(&trace_id).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_late","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{phase}: rebalance prune must preserve erased delete 5 mark"
                );
            },
        );
    }
}

#[test]
fn erased_full_row_clears_mark() {
    for (label, use_lww, add_same_ver_partial) in [
        ("plain", false, false),
        ("lww", true, false),
        ("plain_older_part", false, true),
    ] {
        let tid = "b534567890abcdef1234567890abcdef";
        let sid = "b511222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            &format!("erased_full_row_{label}"),
            |db| {
                let v1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v1","_version":1}}"#
                ));
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                if use_lww {
                    db.ingest_spans_lww(vec![v1]).unwrap();
                    db.ingest_spans_lww(vec![del5]).unwrap();
                } else {
                    db.ingest_spans(vec![v1]).unwrap();
                    db.ingest_spans(vec![del5]).unwrap();
                }
                db.flush().unwrap();

                let full_v6 = make_full_span(tid, sid, "full_v6", "", 6);
                if use_lww {
                    db.ingest_spans_lww(vec![full_v6]).unwrap();
                } else {
                    db.ingest_spans(vec![full_v6]).unwrap();
                }

                if add_same_ver_partial {
                    let partial_v6 = parse_span(&format!(
                        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"part_v6","_version":6}}"#
                    ));
                    assert!(partial_v6.has_incomplete_partial_mask());
                    db.ingest_spans(vec![partial_v6]).unwrap();
                }

                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                if use_lww {
                    db.ingest_spans_lww(vec![v3]).unwrap();
                } else {
                    db.ingest_spans(vec![v3]).unwrap();
                }
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "{label}/{phase}: erased full version 6 row must clear persisted delete 5 mark"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );
    }
}

#[test]
fn erased_partial_row_changes_nothing() {
    // 1. ingest_spans_lww: delete 5, purge, JSON row 6, purge, version 3 -> 0 rows at level 3 /
    //    standalone (1 row at level 2).
    {
        let tid = "b634567890abcdef1234567890abcdef";
        let sid = "b611222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "erased_partial_lww",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                let json_v6 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"partial_v6","_version":6}}"#
                ));
                assert!(json_v6.has_incomplete_partial_mask());

                db.ingest_spans_lww(vec![del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                db.ingest_spans_lww(vec![json_v6]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_lww","_version":3}}"#
                ));
                db.ingest_spans_lww(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{phase}: ingest_spans_lww partial row 6 must keep earlier delete 5 mark intact"
                );
            },
        );

        // Level-2 shard guard: level 2 keeps prior behaviour (1 row live and after restart).
        for restart in [false, true] {
            let dir = TempDirGuard::new(&format!("erased_partial_lww_l2_{restart}"));
            let shard_dir = dir.path().join("multi_raft").join("shard_0");
            std::fs::create_dir_all(&shard_dir).unwrap();
            std::fs::write(
                shard_dir.join(trajectdb::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
                trajectdb::cluster::apply_level::encode_apply_level_state(2),
            )
            .unwrap();
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            {
                let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                let json_v6 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"partial_v6","_version":6}}"#
                ));
                db.ingest_spans_lww(vec![del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                db.ingest_spans_lww(vec![json_v6]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            }
            let db = if restart {
                drop(db);
                TrajectDb::open(test_db_cfg(dir.path())).unwrap()
            } else {
                db
            };
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let v3 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_lww_l2","_version":3}}"#
            ));
            db.ingest_spans_lww(vec![v3]).unwrap();
            let rows = db.query(&q).unwrap().rows;
            assert_eq!(
                rows.len(),
                1,
                "level2/restart={restart}: level 2 must keep prior erased partial LWW behaviour"
            );
            assert_eq!(rows[0][0].as_str(), Some("v3_lww_l2"));
        }
    }

    // 2. ingest_spans: delete 5, flush, JSON row 6, purge, version 3 -> 0 rows.
    {
        let tid = "b734567890abcdef1234567890abcdef";
        let sid = "b711222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "erased_partial_plain",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let json_v6 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"partial_v6","_version":6}}"#
                ));
                assert!(json_v6.has_incomplete_partial_mask());
                db.ingest_spans(vec![json_v6]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_plain","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{phase}: ingest_spans erased partial row 6 must not clear persisted delete 5 mark"
                );
            },
        );
    }
}

#[test]
fn follower_keeps_mark_after_row_delete() {
    let leader_dir = TempDirGuard::new("follower_del_mark_leader");
    let follower_dir = TempDirGuard::new("follower_del_mark_follower");
    let tid = "b834567890abcdef1234567890abcdef";
    let sid = "b811222233334444";
    let q = format!(
        "SELECT name, input_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
    );

    {
        let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
        let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();

        let part1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"part1","input":"my follower prompt","start_ns":1700000001000000000}}"#
        ));
        leader.ingest_spans(vec![part1]).unwrap();
        let lsn_after_part1 = leader.wal_last_lsn();

        follower
            .apply_replicated_wal_entries(leader.wal_entries_since(0, 10_000).unwrap())
            .unwrap();
        follower.flush().unwrap();

        let del = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"user_id":"alice"}}"#
        ));
        leader.ingest_spans(vec![del]).unwrap();
        leader
            .query("DELETE FROM spans WHERE user_id = 'alice'")
            .unwrap();
        assert!(leader.query(&q).unwrap().rows.is_empty());

        follower
            .apply_replicated_wal_entries(
                leader.wal_entries_since(lsn_after_part1, 10_000).unwrap(),
            )
            .unwrap();
        assert!(
            follower.query(&q).unwrap().rows.is_empty(),
            "live follower must hide deleted span after SQL row delete"
        );
        // Drop follower WITHOUT calling flush().
    }

    {
        let reopened_follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        assert!(
            reopened_follower.query(&q).unwrap().rows.is_empty(),
            "reopened follower must keep deleted span hidden after SQL row delete"
        );
        reopened_follower.flush().unwrap();
    }

    {
        let post_flush_follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
        assert!(
            post_flush_follower.query(&q).unwrap().rows.is_empty(),
            "post-flush reopened follower must keep deleted span hidden after SQL row delete"
        );
    }
}

fn post_spans_http_dedup(db: &TrajectDb, body: &str) -> (u16, String) {
    let resp = trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: "dedup_span_id=1".into(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: body.as_bytes().to_vec(),
        },
    );
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

#[test]
fn delete_and_later_part_in_one_batch_keeps_deleted_fields_empty() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let v_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","user_id":"alice","_version":1}}"#
    );
    let d_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"","_version":2,"is_deleted":true}}"#
    );
    let p_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","_version":3,"is_deleted":false}}"#
    );
    let q = format!("SELECT name, user_id, output_text FROM spans WHERE span_id = '{sid}'");
    let assert_clean = |db: &TrajectDb, label: &str| {
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1, "{label}: expected 1 row, got {:?}", res.rows);
        assert_eq!(res.rows[0][0].as_str(), Some(""), "{label}: name");
        assert_eq!(res.rows[0][1].as_str(), Some(""), "{label}: user_id");
        assert_eq!(res.rows[0][2].as_str(), Some("4"), "{label}: output_text");
    };

    for delete_first in [true, false] {
        let ord = if delete_first { "d_then_p" } else { "p_then_d" };

        // 1a. SQL path (in-memory, flushed, and reopened).
        for flush_v_before in [false, true] {
            let dir = TempDirGuard::new(&format!("del_part_sql_{ord}_{flush_v_before}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                db.query(&format!(
                    "INSERT INTO spans (trace_id, span_id, name, user_id, _version) VALUES ('{tid}','{sid}','chat','alice',1)"
                ))
                .unwrap();
                if flush_v_before {
                    db.flush().unwrap();
                }
                let batch_sql = if delete_first {
                    format!(
                        "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','',2,1), ('{tid}','{sid}','4',3,0)"
                    )
                } else {
                    format!(
                        "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','4',3,0), ('{tid}','{sid}','',2,1)"
                    )
                };
                db.query(&batch_sql).unwrap();
                assert_clean(&db, &format!("sql/{ord}/flush_v={flush_v_before}/mem"));
                db.flush().unwrap();
                assert_clean(&db, &format!("sql/{ord}/flush_v={flush_v_before}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_clean(&reopened, &format!("sql/{ord}/flush_v={flush_v_before}/reopened"));
        }

        // 1b. HTTP POST /api/v1/spans?dedup_span_id=1 path (in-memory, flushed, reopened).
        for flush_v_before in [false, true] {
            let dir = TempDirGuard::new(&format!("del_part_http_{ord}_{flush_v_before}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                let (st_v, body_v) = post_spans_http_dedup(&db, &format!("[{v_json}]"));
                assert_eq!(st_v, 201, "POST V failed: {body_v}");
                if flush_v_before {
                    db.flush().unwrap();
                }
                let batch_body = if delete_first {
                    format!("[{d_json},{p_json}]")
                } else {
                    format!("[{p_json},{d_json}]")
                };
                let (st_dp, body_dp) = post_spans_http_dedup(&db, &batch_body);
                assert_eq!(st_dp, 201, "POST D+P failed: {body_dp}");
                assert_clean(&db, &format!("http/{ord}/flush_v={flush_v_before}/mem"));
                db.flush().unwrap();
                assert_clean(&db, &format!("http/{ord}/flush_v={flush_v_before}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_clean(&reopened, &format!("http/{ord}/flush_v={flush_v_before}/reopened"));
        }

        // 1c. Direct ingest_spans_lww path (in-memory, flushed, reopened).
        for flush_v_before in [false, true] {
            let dir = TempDirGuard::new(&format!("del_part_lww_{ord}_{flush_v_before}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                db.ingest_spans_lww(vec![parse_span(&v_json)]).unwrap();
                if flush_v_before {
                    db.flush().unwrap();
                }
                let batch = if delete_first {
                    vec![parse_span(&d_json), parse_span(&p_json)]
                } else {
                    vec![parse_span(&p_json), parse_span(&d_json)]
                };
                db.ingest_spans_lww(batch).unwrap();
                assert_clean(&db, &format!("lww/{ord}/flush_v={flush_v_before}/mem"));
                db.flush().unwrap();
                assert_clean(&db, &format!("lww/{ord}/flush_v={flush_v_before}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_clean(&reopened, &format!("lww/{ord}/flush_v={flush_v_before}/reopened"));
        }

        // 1d. Stateless S3 mode (SQL, ?dedup_span_id=1, and ingest_spans_lww).
        for mode in ["sql", "http", "lww"] {
            let s3_dir = TempDirGuard::new(&format!("del_part_s3_{mode}_{ord}"));
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let s3_cfg = |node: &str| {
                StatelessS3Config::new("del-part-s3", s3_dir.path().join(node))
                    .with_manifest_poll_ttl_ms(0)
            };
            let writer =
                TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
            writer.ingest_spans_lww(vec![parse_span(&v_json)]).unwrap();
            writer.flush().unwrap();
            match mode {
                "sql" => {
                    let batch_sql = if delete_first {
                        format!(
                            "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','',2,1), ('{tid}','{sid}','4',3,0)"
                        )
                    } else {
                        format!(
                            "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','4',3,0), ('{tid}','{sid}','',2,1)"
                        )
                    };
                    writer.query(&batch_sql).unwrap();
                }
                "http" => {
                    let batch_body = if delete_first {
                        format!("[{d_json},{p_json}]")
                    } else {
                        format!("[{p_json},{d_json}]")
                    };
                    let (st, body) = post_spans_http_dedup(&writer, &batch_body);
                    assert_eq!(st, 201, "S3 POST D+P failed: {body}");
                }
                _ => {
                    let batch = if delete_first {
                        vec![parse_span(&d_json), parse_span(&p_json)]
                    } else {
                        vec![parse_span(&p_json), parse_span(&d_json)]
                    };
                    writer.ingest_spans_lww(batch).unwrap();
                }
            }
            writer.flush().unwrap();

            let reader = TrajectDb::open(
                test_db_cfg(&s3_dir.path().join("reader_db"))
                    .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
                    .with_read_only(true),
            )
            .unwrap();
            assert_clean(&reader, &format!("s3/{mode}/{ord}"));
        }
    }
}

#[test]
fn late_delete_mark_survives_flushed_clear_and_erasure() {
    for (label, erase_sql) in [
        (
            "purge_trace",
            "PURGE TRACE 'b934567890abcdef1234567890abcdef'",
        ),
        ("delete_user", "DELETE USER 'bob'"),
    ] {
        let tid = "b934567890abcdef1234567890abcdef";
        let sid = "b911222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            &format!("late_del_flushed_{label}"),
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"bob","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                db.ingest_spans(vec![make_full_span(tid, sid, "full_v6", "bob", 6)])
                    .unwrap();
                let late_del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"user_id":"alice","_version":5}}"#
                ));
                db.ingest_spans(vec![late_del5]).unwrap();
                db.query(erase_sql).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_late","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{label}/{phase}: version 3 must remain hidden after re-applied delete 5"
                );
            },
        );
    }
}

#[test]
fn unflushed_late_delete_after_full_row_leaves_mark_unset() {
    let tid = "ba34567890abcdef1234567890abcdef";
    let sid = "ba11222233334444";
    let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

    // Crash + reopen with nothing flushed: full row 6 of bob, delete 5 of alice, DELETE USER bob.
    // the log does not show how these rows were grouped
    let dir = TempDirGuard::new("late_del_unflushed_crash");
    {
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        db.ingest_spans(vec![make_full_span(tid, sid, "full_v6_bob", "bob", 6)])
            .unwrap();
        let del5_alice = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"user_id":"alice","_version":5}}"#
        ));
        db.ingest_spans(vec![del5_alice]).unwrap();
        db.query("DELETE USER 'bob'").unwrap();
        // Drop WITHOUT calling flush().
    }

    {
        let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        let v3 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_late","_version":3}}"#
        ));
        reopened.ingest_spans(vec![v3]).unwrap();
        let rows = reopened.query(&q).unwrap().rows;
        assert_eq!(
            rows.len(),
            1,
            "reopened store keeps legacy replay answer when grouping of full 6 and delete 5 is unknown"
        );
        assert_eq!(rows[0][0].as_str(), Some("v3_late"));
    }
}

#[test]
fn erased_plain_rows_behind_higher_partial_keep_mark() {
    // 1. Plain ingest_spans: delete 5, FLUSH, full row 6, JSON partial row 7, PURGE TRACE ->
    //    1 row at level 3 / standalone (0 rows on level-2 crash).
    {
        let tid = "bb34567890abcdef1234567890abcdef";
        let sid = "bb11222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "full_v6_partial_v7_purge_plain",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full_v6 = make_full_span(tid, sid, "full_v6", "", 6);
                let json_v7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json_v7.has_incomplete_partial_mask());
                db.ingest_spans(vec![full_v6]).unwrap();
                db.ingest_spans(vec![json_v7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "plain/{phase}: complete row 6 clears flushed delete 5 even before partial row 7"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );

        let dir_l2 = TempDirGuard::new("full_v6_partial_v7_purge_plain_l2");
        let shard_l2 = dir_l2.path().join("multi_raft").join("shard_0");
        std::fs::create_dir_all(&shard_l2).unwrap();
        std::fs::write(
            shard_l2.join(trajectdb::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
            trajectdb::cluster::apply_level::encode_apply_level_state(2),
        )
        .unwrap();
        {
            let db = TrajectDb::open(test_db_cfg(dir_l2.path())).unwrap();
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let del5 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
            ));
            db.ingest_spans(vec![del5]).unwrap();
            db.flush().unwrap();
            let full_v6 = make_full_span(tid, sid, "full_v6", "", 6);
            let json_v7 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
            ));
            db.ingest_spans(vec![full_v6]).unwrap();
            db.ingest_spans(vec![json_v7]).unwrap();
            db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
        }
        {
            let reopened = TrajectDb::open(test_db_cfg(dir_l2.path())).unwrap();
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let v3 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
            ));
            reopened.ingest_spans(vec![v3]).unwrap();
            assert!(
                reopened.query(&q).unwrap().rows.is_empty(),
                "plain/level2: crash at level 2 keeps flushed delete 5 set behind partial row 7"
            );
        }
    }

    // 2. Plain ingest_spans: delete 5 (alice), FLUSH, full row 6 (alice), JSON partial row 7 (bob),
    //    DELETE USER bob, DELETE USER alice -> 1 row at level 3 / standalone (0 rows on level-2 crash).
    {
        let tid = "bc34567890abcdef1234567890abcdef";
        let sid = "bc11222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "full_v6_partial_v7_user_purge_drop",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full_v6 = make_full_span(tid, sid, "full_v6_alice", "alice", 6);
                let json_v7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"bob","output":"partial_v7","_version":7}}"#
                ));
                assert!(json_v7.has_incomplete_partial_mask());
                db.ingest_spans(vec![full_v6]).unwrap();
                db.ingest_spans(vec![json_v7]).unwrap();
                db.query("DELETE USER 'bob'").unwrap();
                db.query("DELETE USER 'alice'").unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "plain/{phase}: complete row 6 clears flushed delete 5 even with partial row 7 and user purges"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );

        let dir_l2 = TempDirGuard::new("full_v6_partial_v7_user_purge_drop_l2");
        let shard_l2 = dir_l2.path().join("multi_raft").join("shard_0");
        std::fs::create_dir_all(&shard_l2).unwrap();
        std::fs::write(
            shard_l2.join(trajectdb::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
            trajectdb::cluster::apply_level::encode_apply_level_state(2),
        )
        .unwrap();
        {
            let db = TrajectDb::open(test_db_cfg(dir_l2.path())).unwrap();
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let del5 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":5}}"#
            ));
            db.ingest_spans(vec![del5]).unwrap();
            db.flush().unwrap();
            let full_v6 = make_full_span(tid, sid, "full_v6_alice", "alice", 6);
            let json_v7 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"bob","output":"partial_v7","_version":7}}"#
            ));
            db.ingest_spans(vec![full_v6]).unwrap();
            db.ingest_spans(vec![json_v7]).unwrap();
            db.query("DELETE USER 'bob'").unwrap();
            db.query("DELETE USER 'alice'").unwrap();
        }
        {
            let reopened = TrajectDb::open(test_db_cfg(dir_l2.path())).unwrap();
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let v3 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
            ));
            reopened.ingest_spans(vec![v3]).unwrap();
            assert!(
                reopened.query(&q).unwrap().rows.is_empty(),
                "plain/level2: crash at level 2 keeps flushed delete 5 set after user purges"
            );
        }
    }

    // 3. Plain ingest_spans: delete 5, FLUSH, full row 6, JSON partial row 7, late delete 5,
    //    PURGE TRACE, version 3 -> 0 rows.
    {
        let tid = "bd34567890abcdef1234567890abcdef";
        let sid = "bd11222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "partial_v7_keeps_later_del5",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full_v6 = make_full_span(tid, sid, "full_v6", "", 6);
                let json_v7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json_v7.has_incomplete_partial_mask());
                let late_del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));

                db.ingest_spans(vec![full_v6]).unwrap();
                db.ingest_spans(vec![json_v7]).unwrap();
                db.ingest_spans(vec![late_del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{phase}: erased partial row 7 must keep delete 5 hiding version 3"
                );
            },
        );
    }
}

#[test]
fn erased_full_row_behind_higher_partial_clears_mark() {
    // 1. ingest_spans_lww: delete 5, FLUSH, full row 6, JSON partial row 7, PURGE TRACE -> 1 row.
    {
        let tid = "bb34567890abcdef1234567890abcdef";
        let sid = "bb22222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "full_v6_partial_v7_purge_lww",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans_lww(vec![del5]).unwrap();
                db.flush().unwrap();

                let full_v6 = make_full_span(tid, sid, "full_v6", "", 6);
                let json_v7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json_v7.has_incomplete_partial_mask());
                db.ingest_spans_lww(vec![full_v6]).unwrap();
                db.ingest_spans_lww(vec![json_v7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                db.ingest_spans_lww(vec![v3]).unwrap();
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "lww/{phase}: merged write of partial row 7 over full row 6 clears flushed delete 5 mark"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );
    }

    // 2. Full row 7, delete 5, non-winning full row 6, PURGE TRACE, version 3 -> 1 row.
    {
        let tid = "be34567890abcdef1234567890abcdef";
        let sid = "be11222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "nonwinning_full_v6_clears_del5",
            |db| {
                db.ingest_spans(vec![make_full_span(tid, sid, "full_v7", "", 7)])
                    .unwrap();
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.ingest_spans(vec![make_full_span(tid, sid, "full_v6", "", 6)])
                    .unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "{phase}: non-winning full row 6 leaves no delete mark after purge"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );
    }
}

#[test]
fn replay_top_preserves_flushed_and_batched_mark_invariants() {
    // 1. Old JSON row without a user, FLUSH; delete 5 (alice), FLUSH; full 6, delete 7, JSON 8,
    //    all alice; DELETE USER 'alice' -> 0 rows.
    {
        let tid = "c134567890abcdef1234567890abcdef";
        let sid = "c111222233334444";
        let q = format!(
            "SELECT name, input_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        );
        let q_ft = format!(
            "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'prompt_old_row_c1'"
        );

        run_with_and_without_restart(
            "replay_top_case1_flushed_old_row",
            |db| {
                let old_row = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"old_row","input":"prompt_old_row_c1","_version":1}}"#
                ));
                assert!(old_row.has_incomplete_partial_mask());
                db.ingest_spans(vec![old_row]).unwrap();
                db.flush().unwrap();

                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full6 = make_full_span(tid, sid, "full_v6", "alice", 6);
                let del7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":7}}"#
                ));
                let json8 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","output":"partial_v8","_version":8}}"#
                ));
                assert!(json8.has_incomplete_partial_mask());
                db.ingest_spans(vec![full6]).unwrap();
                db.ingest_spans(vec![del7]).unwrap();
                db.ingest_spans(vec![json8]).unwrap();
                db.query("DELETE USER 'alice'").unwrap();
            },
            |db, phase| {
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case1/{phase}: old userless row must stay hidden after DELETE USER 'alice'"
                );
                assert!(
                    db.query(&q_ft).unwrap().rows.is_empty(),
                    "case1/{phase}: fulltext index must keep old userless prompt hidden"
                );
            },
        );
    }

    // 2. Delete 5, FLUSH, full 6, delete 5 again, JSON 7, PURGE TRACE, version 3 -> 0 rows.
    {
        let tid = "c234567890abcdef1234567890abcdef";
        let sid = "c211222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case2_del5_full6_del5_json7",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full6 = make_full_span(tid, sid, "full_v6", "", 6);
                let del5_again = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                let json7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json7.has_incomplete_partial_mask());
                db.ingest_spans(vec![full6]).unwrap();
                db.ingest_spans(vec![del5_again]).unwrap();
                db.ingest_spans(vec![json7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case2/{phase}: version 3 must remain hidden behind delete 5"
                );
            },
        );
    }

    // 3. JSON 7, delete 5, full 6, [crash], PURGE TRACE, version 3 -> 1 row.
    {
        let tid = "c334567890abcdef1234567890abcdef";
        let sid = "c311222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case3_json7_del5_full6_then_purge",
            |db| {
                let json7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json7.has_incomplete_partial_mask());
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                let full6 = make_full_span(tid, sid, "full_v6", "", 6);
                db.ingest_spans(vec![json7]).unwrap();
                db.ingest_spans(vec![del5]).unwrap();
                db.ingest_spans(vec![full6]).unwrap();
            },
            |db, phase| {
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "case3/{phase}: version 3 must be visible after PURGE TRACE"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );
    }

    // 4. One request with [JSON 6, delete 5], PURGE TRACE, version 3 -> 0 rows at level 3 /
    //    standalone (1 row at level 2).
    {
        let tid = "c434567890abcdef1234567890abcdef";
        let sid = "c411222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case4_single_batch_json6_del5",
            |db| {
                let json6 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"partial_v6","_version":6}}"#
                ));
                assert!(json6.has_incomplete_partial_mask());
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![json6, del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case4/{phase}: single batch [JSON 6, delete 5] must keep delete 5 mark under partial JSON 6"
                );
            },
        );

        for restart in [false, true] {
            let dir = TempDirGuard::new(&format!("replay_top_case4_l2_{restart}"));
            let shard_dir = dir.path().join("multi_raft").join("shard_0");
            std::fs::create_dir_all(&shard_dir).unwrap();
            std::fs::write(
                shard_dir.join(trajectdb::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
                trajectdb::cluster::apply_level::encode_apply_level_state(2),
            )
            .unwrap();
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            {
                let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
                let json6 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"partial_v6","_version":6}}"#
                ));
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![json6, del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            }
            let db = if restart {
                drop(db);
                TrajectDb::open(test_db_cfg(dir.path())).unwrap()
            } else {
                db
            };
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let v3 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_l2","_version":3}}"#
            ));
            db.ingest_spans(vec![v3]).unwrap();
            let rows = db.query(&q).unwrap().rows;
            assert_eq!(
                rows.len(),
                1,
                "case4/level2/restart={restart}: level 2 keeps prior single-batch [JSON 6, delete 5] behaviour"
            );
            assert_eq!(rows[0][0].as_str(), Some("v3_l2"));
        }
    }

    // 5. Delete 5, FLUSH, one call with [full 6, JSON 7], PURGE TRACE, version 3 -> 1 row at
    //    level 3 / standalone (0 rows at level 2).
    {
        let tid = "c534567890abcdef1234567890abcdef";
        let sid = "c511222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case5_single_batch_full6_json7",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full6 = make_full_span(tid, sid, "full_v6", "", 6);
                let json7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json7.has_incomplete_partial_mask());
                db.ingest_spans(vec![full6, json7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_visible","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "case5/{phase}: single batch [full 6, JSON 7] must let complete row 6 clear flushed delete 5"
                );
                assert_eq!(rows[0][0].as_str(), Some("v3_visible"));
            },
        );

        for restart in [false, true] {
            let dir = TempDirGuard::new(&format!("replay_top_case5_l2_{restart}"));
            let shard_dir = dir.path().join("multi_raft").join("shard_0");
            std::fs::create_dir_all(&shard_dir).unwrap();
            std::fs::write(
                shard_dir.join(trajectdb::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
                trajectdb::cluster::apply_level::encode_apply_level_state(2),
            )
            .unwrap();
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            {
                let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();
                let full6 = make_full_span(tid, sid, "full_v6", "", 6);
                let json7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                db.ingest_spans(vec![full6, json7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            }
            let db = if restart {
                drop(db);
                TrajectDb::open(test_db_cfg(dir.path())).unwrap()
            } else {
                db
            };
            let _lvl2 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(2);
            let v3 = parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_l2","_version":3}}"#
            ));
            db.ingest_spans(vec![v3]).unwrap();
            assert!(
                db.query(&q).unwrap().rows.is_empty(),
                "case5/level2/restart={restart}: level 2 keeps prior [full 6, JSON 7] behaviour"
            );
        }
    }

    // 6. JSON 7, PURGE TRACE, delete 5, PURGE TRACE, version 3 -> 0 rows.
    {
        let tid = "c634567890abcdef1234567890abcdef";
        let sid = "c611222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case6_json7_purge_del5_purge",
            |db| {
                let json7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json7.has_incomplete_partial_mask());
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![json7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                db.ingest_spans(vec![del5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case6/{phase}: delete 5 after purged JSON 7 must set delete 5 mark"
                );
            },
        );
    }

    // 7. JSON v1 without a user (with prompt), FLUSH; delete 5 (alice), FLUSH; delete 7 (alice);
    //    JSON 8 (alice); DELETE USER 'alice'; late delete 4 (alice); full 6 (alice);
    //    DELETE USER 'alice' -> 0 rows.
    {
        let tid = "c734567890abcdef1234567890abcdef";
        let sid = "c711222233334444";
        let q = format!(
            "SELECT name, input_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        );
        let q_ft = format!(
            "SELECT span_id FROM spans WHERE trace_id = '{tid}' AND MATCHES 'prompt_old_row_c7'"
        );

        run_with_and_without_restart(
            "replay_top_case7_late_del4_full6_below_del7",
            |db| {
                let v1 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"old_row","input":"prompt_old_row_c7","_version":1}}"#
                ));
                assert!(v1.has_incomplete_partial_mask());
                db.ingest_spans(vec![v1]).unwrap();
                db.flush().unwrap();

                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let del7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":7}}"#
                ));
                let json8 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","output":"partial_v8","_version":8}}"#
                ));
                assert!(json8.has_incomplete_partial_mask());
                let del4 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","user_id":"alice","is_deleted":true,"_version":4}}"#
                ));
                let full6 = make_full_span(tid, sid, "full_v6", "alice", 6);

                db.ingest_spans(vec![del7]).unwrap();
                db.ingest_spans(vec![json8]).unwrap();
                db.query("DELETE USER 'alice'").unwrap();
                db.ingest_spans(vec![del4]).unwrap();
                db.ingest_spans(vec![full6]).unwrap();
                db.query("DELETE USER 'alice'").unwrap();
            },
            |db, phase| {
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case7/{phase}: full row 6 below earlier delete 7 must not clear flushed delete 5"
                );
                assert!(
                    db.query(&q_ft).unwrap().rows.is_empty(),
                    "case7/{phase}: fulltext index must keep flushed userless prompt hidden"
                );
            },
        );
    }

    // 8. Delete 3, FLUSH, JSON 7, delete 6, PURGE TRACE, delete 3, full 5, PURGE TRACE,
    //    version 3 -> 0 rows.
    {
        let tid = "c834567890abcdef1234567890abcdef";
        let sid = "c811222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case8_del3_json7_del6_purge_del3_full5",
            |db| {
                let del3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":3}}"#
                ));
                db.ingest_spans(vec![del3]).unwrap();
                db.flush().unwrap();

                let json7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"partial_v7","_version":7}}"#
                ));
                assert!(json7.has_incomplete_partial_mask());
                let del6 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":6}}"#
                ));
                let del3_late = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":3}}"#
                ));
                let full5 = make_full_span(tid, sid, "full_v5", "", 5);

                db.ingest_spans(vec![json7]).unwrap();
                db.ingest_spans(vec![del6]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                db.ingest_spans(vec![del3_late]).unwrap();
                db.ingest_spans(vec![full5]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case8/{phase}: full row 5 below earlier delete 6 must not clear flushed delete 3"
                );
            },
        );
    }

    // 9. Delete 5, FLUSH, full 8, delete 7, PURGE TRACE, delete 4, full 6, PURGE TRACE,
    //    version 3 -> 0 rows.
    {
        let tid = "c934567890abcdef1234567890abcdef";
        let sid = "c911222233334444";
        let q = format!("SELECT name FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'");

        run_with_and_without_restart(
            "replay_top_case9_del5_full8_del7_purge_del4_full6",
            |db| {
                let del5 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":5}}"#
                ));
                db.ingest_spans(vec![del5]).unwrap();
                db.flush().unwrap();

                let full8 = make_full_span(tid, sid, "full_v8", "", 8);
                let del7 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":7}}"#
                ));
                let del4 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":4}}"#
                ));
                let full6 = make_full_span(tid, sid, "full_v6", "", 6);

                db.ingest_spans(vec![full8]).unwrap();
                db.ingest_spans(vec![del7]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
                db.ingest_spans(vec![del4]).unwrap();
                db.ingest_spans(vec![full6]).unwrap();
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v3 = parse_span(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"v3_hidden","_version":3}}"#
                ));
                db.ingest_spans(vec![v3]).unwrap();
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "case9/{phase}: full row 6 below earlier delete 7 must not clear flushed delete 5"
                );
            },
        );
    }
}

fn post_spans_http_dedup(db: &TrajectDb, body: &str) -> (u16, String) {
    let resp = trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/spans".into(),
            query: "dedup_span_id=1".into(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: body.as_bytes().to_vec(),
        },
    );
    (
        resp.status,
        String::from_utf8_lossy(&resp.body).into_owned(),
    )
}

#[test]
fn delete_and_later_part_in_one_batch_keeps_deleted_fields_empty() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let v_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","user_id":"alice","_version":1}}"#
    );
    let d_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"","_version":2,"is_deleted":true}}"#
    );
    let p_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","_version":3,"is_deleted":false}}"#
    );
    let q = format!("SELECT name, user_id, output_text FROM spans WHERE span_id = '{sid}'");
    let assert_clean = |db: &TrajectDb, label: &str| {
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1, "{label}: expected 1 row, got {:?}", res.rows);
        assert_eq!(res.rows[0][0].as_str(), Some(""), "{label}: name");
        assert_eq!(res.rows[0][1].as_str(), Some(""), "{label}: user_id");
        assert_eq!(res.rows[0][2].as_str(), Some("4"), "{label}: output_text");
    };

    for delete_first in [true, false] {
        let ord = if delete_first { "d_then_p" } else { "p_then_d" };

        // 1a. SQL path (in-memory, flushed, and reopened).
        for flush_v_before in [false, true] {
            let dir = TempDirGuard::new(&format!("del_part_sql_{ord}_{flush_v_before}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                db.query(&format!(
                    "INSERT INTO spans (trace_id, span_id, name, user_id, _version) VALUES ('{tid}','{sid}','chat','alice',1)"
                ))
                .unwrap();
                if flush_v_before {
                    db.flush().unwrap();
                }
                let batch_sql = if delete_first {
                    format!(
                        "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','',2,1), ('{tid}','{sid}','4',3,0)"
                    )
                } else {
                    format!(
                        "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','4',3,0), ('{tid}','{sid}','',2,1)"
                    )
                };
                db.query(&batch_sql).unwrap();
                assert_clean(&db, &format!("sql/{ord}/flush_v={flush_v_before}/mem"));
                db.flush().unwrap();
                assert_clean(&db, &format!("sql/{ord}/flush_v={flush_v_before}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_clean(&reopened, &format!("sql/{ord}/flush_v={flush_v_before}/reopened"));
        }

        // 1b. HTTP POST /api/v1/spans?dedup_span_id=1 path (in-memory, flushed, reopened).
        for flush_v_before in [false, true] {
            let dir = TempDirGuard::new(&format!("del_part_http_{ord}_{flush_v_before}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                let (st_v, body_v) = post_spans_http_dedup(&db, &format!("[{v_json}]"));
                assert_eq!(st_v, 201, "POST V failed: {body_v}");
                if flush_v_before {
                    db.flush().unwrap();
                }
                let batch_body = if delete_first {
                    format!("[{d_json},{p_json}]")
                } else {
                    format!("[{p_json},{d_json}]")
                };
                let (st_dp, body_dp) = post_spans_http_dedup(&db, &batch_body);
                assert_eq!(st_dp, 201, "POST D+P failed: {body_dp}");
                assert_clean(&db, &format!("http/{ord}/flush_v={flush_v_before}/mem"));
                db.flush().unwrap();
                assert_clean(&db, &format!("http/{ord}/flush_v={flush_v_before}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_clean(&reopened, &format!("http/{ord}/flush_v={flush_v_before}/reopened"));
        }

        // 1c. Direct ingest_spans_lww path (in-memory, flushed, reopened).
        for flush_v_before in [false, true] {
            let dir = TempDirGuard::new(&format!("del_part_lww_{ord}_{flush_v_before}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                db.ingest_spans_lww(vec![parse_span(&v_json)]).unwrap();
                if flush_v_before {
                    db.flush().unwrap();
                }
                let batch = if delete_first {
                    vec![parse_span(&d_json), parse_span(&p_json)]
                } else {
                    vec![parse_span(&p_json), parse_span(&d_json)]
                };
                db.ingest_spans_lww(batch).unwrap();
                assert_clean(&db, &format!("lww/{ord}/flush_v={flush_v_before}/mem"));
                db.flush().unwrap();
                assert_clean(&db, &format!("lww/{ord}/flush_v={flush_v_before}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_clean(&reopened, &format!("lww/{ord}/flush_v={flush_v_before}/reopened"));
        }

        // 1d. Stateless S3 mode (SQL, ?dedup_span_id=1, and ingest_spans_lww).
        for mode in ["sql", "http", "lww"] {
            let s3_dir = TempDirGuard::new(&format!("del_part_s3_{mode}_{ord}"));
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let s3_cfg = |node: &str| {
                StatelessS3Config::new("del-part-s3", s3_dir.path().join(node))
                    .with_manifest_poll_ttl_ms(0)
            };
            let writer =
                TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
            writer.ingest_spans_lww(vec![parse_span(&v_json)]).unwrap();
            writer.flush().unwrap();
            match mode {
                "sql" => {
                    let batch_sql = if delete_first {
                        format!(
                            "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','',2,1), ('{tid}','{sid}','4',3,0)"
                        )
                    } else {
                        format!(
                            "INSERT INTO spans (trace_id, span_id, output, _version, is_deleted) VALUES ('{tid}','{sid}','4',3,0), ('{tid}','{sid}','',2,1)"
                        )
                    };
                    writer.query(&batch_sql).unwrap();
                }
                "http" => {
                    let batch_body = if delete_first {
                        format!("[{d_json},{p_json}]")
                    } else {
                        format!("[{p_json},{d_json}]")
                    };
                    let (st, body) = post_spans_http_dedup(&writer, &batch_body);
                    assert_eq!(st, 201, "S3 POST D+P failed: {body}");
                }
                _ => {
                    let batch = if delete_first {
                        vec![parse_span(&d_json), parse_span(&p_json)]
                    } else {
                        vec![parse_span(&p_json), parse_span(&d_json)]
                    };
                    writer.ingest_spans_lww(batch).unwrap();
                }
            }
            writer.flush().unwrap();

            let reader = TrajectDb::open(
                test_db_cfg(&s3_dir.path().join("reader_db"))
                    .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
                    .with_read_only(true),
            )
            .unwrap();
            assert_clean(&reader, &format!("s3/{mode}/{ord}"));
        }
    }
}

#[test]
fn stale_delete_before_newer_stored_version_with_later_part_matches_separate_calls() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let v_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","user_id":"alice","_version":1}}"#
    );
    let m3_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","model":"m3","_version":3}}"#
    );
    let d_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"","_version":2,"is_deleted":true}}"#
    );
    let p4_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","_version":4,"is_deleted":false}}"#
    );
    let q = format!(
        "SELECT name, user_id, output_text, model FROM spans WHERE span_id = '{sid}'"
    );
    let assert_row = |db: &TrajectDb, expected: (&str, &str, &str, &str), label: &str| {
        let res = db.query(&q).unwrap();
        assert_eq!(res.rows.len(), 1, "{label}: expected 1 row, got {:?}", res.rows);
        assert_eq!(res.rows[0][0].as_str(), Some(expected.0), "{label}: name");
        assert_eq!(res.rows[0][1].as_str(), Some(expected.1), "{label}: user_id");
        assert_eq!(res.rows[0][2].as_str(), Some(expected.2), "{label}: output_text");
        assert_eq!(res.rows[0][3].as_str(), Some(expected.3), "{label}: model");
    };

    // Local store: one call (both orders) must match two separate calls -> chat, alice, 4, m3.
    for separate in [true, false] {
        for delete_first in [true, false] {
            if separate && !delete_first {
                continue;
            }
            let dir = TempDirGuard::new(&format!("stale_del_local_{separate}_{delete_first}"));
            {
                let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
                db.ingest_spans_lww(vec![parse_span(&v_json)]).unwrap();
                db.ingest_spans_lww(vec![parse_span(&m3_json)]).unwrap();
                if separate {
                    db.ingest_spans_lww(vec![parse_span(&d_json)]).unwrap();
                    db.ingest_spans_lww(vec![parse_span(&p4_json)]).unwrap();
                } else {
                    let batch = if delete_first {
                        vec![parse_span(&d_json), parse_span(&p4_json)]
                    } else {
                        vec![parse_span(&p4_json), parse_span(&d_json)]
                    };
                    db.ingest_spans_lww(batch).unwrap();
                }
                let tag = format!("local/sep={separate}/df={delete_first}");
                assert_row(&db, ("chat", "alice", "4", "m3"), &format!("{tag}/mem"));
                db.flush().unwrap();
                assert_row(&db, ("chat", "alice", "4", "m3"), &format!("{tag}/flushed"));
            }
            let reopened = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_row(
                &reopened,
                ("chat", "alice", "4", "m3"),
                &format!("local/sep={separate}/df={delete_first}/reopened"),
            );
        }
    }

    // Stateless S3: one call (both orders) must match two separate calls -> '', '', 4, m3.
    for separate in [true, false] {
        for delete_first in [true, false] {
            if separate && !delete_first {
                continue;
            }
            let s3_dir = TempDirGuard::new(&format!("stale_del_s3_{separate}_{delete_first}"));
            let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
            let s3_cfg = |node: &str| {
                StatelessS3Config::new("stale-del-s3", s3_dir.path().join(node))
                    .with_manifest_poll_ttl_ms(0)
            };
            let writer =
                TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
            writer.ingest_spans_lww(vec![parse_span(&v_json)]).unwrap();
            writer.flush().unwrap();
            writer.ingest_spans_lww(vec![parse_span(&m3_json)]).unwrap();
            writer.flush().unwrap();
            if separate {
                writer.ingest_spans_lww(vec![parse_span(&d_json)]).unwrap();
                writer.flush().unwrap();
                writer.ingest_spans_lww(vec![parse_span(&p4_json)]).unwrap();
            } else {
                let batch = if delete_first {
                    vec![parse_span(&d_json), parse_span(&p4_json)]
                } else {
                    vec![parse_span(&p4_json), parse_span(&d_json)]
                };
                writer.ingest_spans_lww(batch).unwrap();
            }
            writer.flush().unwrap();

            let reader = TrajectDb::open(
                test_db_cfg(&s3_dir.path().join("reader_db"))
                    .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
                    .with_read_only(true),
            )
            .unwrap();
            assert_row(
                &reader,
                ("", "", "4", "m3"),
                &format!("s3/sep={separate}/df={delete_first}"),
            );
        }
    }
}

fn assert_long_merged_span(
    db: &TrajectDb,
    tid: &str,
    sid: &str,
    expected_long: (&str, &str, &str),
    expected_cost: f64,
    label: &str,
) {
    let (long_a, long_b, long_c) = expected_long;
    let rows = db
        .query(&format!(
            "SELECT name, output_text, status, start_ns, end_ns, cost_usd, \
             attributes->'input', attributes->'p' \
             FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        ))
        .unwrap()
        .rows;
    assert_eq!(rows.len(), 1, "{label}: expected 1 SQL row, got {}", rows.len());
    assert_eq!(rows[0][0].as_str(), Some("chat"), "{label}: name");
    assert_eq!(rows[0][1].as_str(), Some("4"), "{label}: output_text");
    assert_eq!(rows[0][2].as_str(), Some("OK"), "{label}: status");
    assert_eq!(
        rows[0][3].as_i64(),
        Some(1_760_000_000_000_000_000),
        "{label}: start_ns"
    );
    assert_eq!(
        rows[0][4].as_i64(),
        Some(1_760_000_001_000_000_000),
        "{label}: end_ns"
    );
    let cost = rows[0][5].as_f64().unwrap_or(f64::NAN);
    assert!(
        (cost - expected_cost).abs() < 1e-9,
        "{label}: expected cost_usd={expected_cost}, got {cost}"
    );
    assert_eq!(rows[0][6].as_str(), Some(long_a), "{label}: SQL input attr");
    assert_eq!(rows[0][7].as_str(), Some(long_b), "{label}: SQL p attr");

    let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
    let matches: Vec<&Span> = hydrated
        .iter()
        .filter(|s| s.span_id.to_hex() == sid)
        .collect();
    assert_eq!(matches.len(), 1, "{label}: expected 1 hydrated span");
    let sp = matches[0];
    assert_eq!(sp.name, "chat", "{label}: hydrated name");
    assert_eq!(sp.output_text, "4", "{label}: hydrated output");
    assert_eq!(sp.status, SpanStatus::Ok, "{label}: hydrated status");
    assert_eq!(
        sp.attributes.get("input").and_then(|v| v.as_str()),
        Some(long_a),
        "{label}: hydrated input"
    );
    assert_eq!(
        sp.attributes.get("p").and_then(|v| v.as_str()),
        Some(long_b),
        "{label}: hydrated p"
    );
    assert_eq!(
        sp.attributes
            .get("doc")
            .and_then(|v| v.get("body"))
            .and_then(|v| v.as_str()),
        Some(long_c),
        "{label}: hydrated doc.body"
    );
    let canon = sp.to_json().to_canonical_string();
    assert!(
        !canon.contains("__tdb_cdc__"),
        "{label}: hydrated span must not contain CDC pointers"
    );
}

#[test]
fn partial_span_merge_preserves_long_input_and_attributes_across_http_and_sql() {
    let long_a = "a".repeat(3_000);
    let long_b = "b".repeat(3_000);
    let long_c = "c".repeat(3_000);
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";

    // (a) Default settings, HTTP ?dedup_span_id=1 without flush, plus reopen.
    {
        let dir = TempDirGuard::new("long_val_http_default");
        let sid = "00f067aa0ba902b7";
        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            let (st1, b1) = post_spans_http(
                &db,
                "",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":"{long_a}","attributes":{{"p":"{long_b}","doc":{{"body":"{long_c}"}}}}}}"#
                ),
            );
            assert_eq!(st1, 201, "part 1 failed: {b1}");
            let (st2, b2) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000}}"#
                ),
            );
            assert_eq!(st2, 201, "part 2 failed: {b2}");
            assert_long_merged_span(&db, tid, sid, (&long_a, &long_b, &long_c), 0.0, "default live");
        }
        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.0,
                "default reopen",
            );
        }
    }

    // (b) Flush between part 1 and part 2, plus third part (cost_usd: 0.1), plus reopen.
    {
        let dir = TempDirGuard::new("long_val_http_flush_part3");
        let sid = "00f067aa0ba902b8";
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            let (st1, b1) = post_spans_http(
                &db,
                "",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":"{long_a}","attributes":{{"p":"{long_b}","doc":{{"body":"{long_c}"}}}}}}"#
                ),
            );
            assert_eq!(st1, 201, "flushed part 1 failed: {b1}");
            db.flush().unwrap();
            let (st2, b2) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000}}"#
                ),
            );
            assert_eq!(st2, 201, "flushed part 2 failed: {b2}");
            assert_long_merged_span(&db, tid, sid, (&long_a, &long_b, &long_c), 0.0, "flushed part 2");
            let (st3, b3) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","cost_usd":0.1}}"#),
            );
            assert_eq!(st3, 201, "part 3 failed: {b3}");
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.1,
                "flushed part 3 live",
            );
        }
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.1,
                "flushed part 3 reopen",
            );
        }
    }

    // (c) Explicit _version 1 and 2 (both unflushed and with flush in between), plus part 3 (_version 3).
    for flush_between in [false, true] {
        let dir = TempDirGuard::new(if flush_between {
            "long_val_ver_flush"
        } else {
            "long_val_ver_mem"
        });
        let sid = "00f067aa0ba902b9";
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            let (st1, b1) = post_spans_http(
                &db,
                "",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":"{long_a}","_version":1,"attributes":{{"p":"{long_b}","doc":{{"body":"{long_c}"}}}}}}"#
                ),
            );
            assert_eq!(st1, 201, "versioned part 1 failed: {b1}");
            if flush_between {
                db.flush().unwrap();
            }
            let (st2, b2) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000,"_version":2}}"#
                ),
            );
            assert_eq!(st2, 201, "versioned part 2 failed: {b2}");
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.0,
                "versioned part 2 live",
            );
            let (st3, b3) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","cost_usd":0.1,"_version":3}}"#
                ),
            );
            assert_eq!(st3, 201, "versioned part 3 failed: {b3}");
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.1,
                "versioned part 3 live",
            );
        }
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.1,
                "versioned reopen",
            );
        }
    }

    // (d) Via SQL INSERT INTO spans (unflushed and with flush in between, plus third part and reopen).
    for flush_between in [false, true] {
        let dir = TempDirGuard::new(if flush_between {
            "long_val_sql_flush"
        } else {
            "long_val_sql_mem"
        });
        let sid = "00f067aa0ba902ba";
        let meta_json = format!(r#"{{"p":"{long_b}","doc":{{"body":"{long_c}"}}}}"#);
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            db.query(&format!(
                "INSERT INTO spans (trace_id, span_id, name, start_ns, input, metadata) \
                 VALUES ('{tid}', '{sid}', 'chat', 1760000000000000000, '{long_a}', '{meta_json}')"
            ))
            .expect("SQL part 1 INSERT INTO spans");
            if flush_between {
                db.flush().unwrap();
            }
            db.query(&format!(
                "INSERT INTO spans (trace_id, span_id, output, status, end_ns) \
                 VALUES ('{tid}', '{sid}', '4', 'OK', 1760000001000000000)"
            ))
            .expect("SQL part 2 INSERT INTO spans");
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.0,
                "SQL part 2 live",
            );
            db.query(&format!(
                "INSERT INTO spans (trace_id, span_id, cost_usd) \
                 VALUES ('{tid}', '{sid}', 0.1)"
            ))
            .expect("SQL part 3 INSERT INTO spans");
            assert_long_merged_span(
                &db,
                tid,
                sid,
                (&long_a, &long_b, &long_c),
                0.1,
                "SQL part 3 live",
            );
        }
        {
            let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
            assert_long_merged_span(&db, tid, sid, (&long_a, &long_b, &long_c), 0.1, "SQL reopen");
        }
    }

    // (e) Chat `input` of 3,000 characters whose message carries a `cache_control` field.
    for flush_between in [false, true] {
        let dir = TempDirGuard::new(if flush_between {
            "long_val_chat_cache_ctrl_flush"
        } else {
            "long_val_chat_cache_ctrl_mem"
        });
        let sid = "00f067aa0ba902bb";
        let verify_chat = |db: &TrajectDb, label: &str| {
            let rows = db
                .query(&format!(
                    "SELECT name, output_text, status, start_ns, end_ns \
                     FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                ))
                .unwrap()
                .rows;
            assert_eq!(rows.len(), 1, "{label}: expected 1 row");
            assert_eq!(rows[0][0].as_str(), Some("chat"), "{label}: name");
            assert_eq!(rows[0][1].as_str(), Some("4"), "{label}: output_text");
            assert_eq!(rows[0][2].as_str(), Some("OK"), "{label}: status");
            assert_eq!(rows[0][3].as_i64(), Some(1_760_000_000_000_000_000), "{label}: start_ns");
            assert_eq!(rows[0][4].as_i64(), Some(1_760_000_001_000_000_000), "{label}: end_ns");

            let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
            let matches: Vec<&Span> = hydrated
                .iter()
                .filter(|s| s.span_id.to_hex() == sid)
                .collect();
            assert_eq!(matches.len(), 1, "{label}: expected 1 hydrated span");
            let sp = matches[0];
            assert_eq!(sp.output_text, "4", "{label}: hydrated output");
            assert_eq!(sp.status, SpanStatus::Ok, "{label}: hydrated status");
            let canon = sp.to_json().to_canonical_string();
            assert!(
                canon.contains(&long_a),
                "{label}: hydrated chat input must contain full 3,000-char prompt"
            );
            assert!(
                !canon.contains("__tdb_cdc__"),
                "{label}: hydrated chat span must not contain CDC pointers"
            );
        };
        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            let (st1, b1) = post_spans_http(
                &db,
                "",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":[{{"role":"user","content":"{long_a}","cache_control":{{"type":"ephemeral"}}}}]}}"#
                ),
            );
            assert_eq!(st1, 201, "chat cache_control part 1 failed: {b1}");
            if flush_between {
                db.flush().unwrap();
            }
            let (st2, b2) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000}}"#
                ),
            );
            assert_eq!(st2, 201, "chat cache_control part 2 failed: {b2}");
            verify_chat(&db, "chat cache_control live");
        }
        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            verify_chat(&db, "chat cache_control reopen");
        }
    }
}

#[test]
fn partial_span_merge_long_attribute_feeds_materialized_view_with_full_value() {
    const CREATE_PROMPTS: &str = "CREATE MATERIALIZED VIEW prompts ENGINE = AggregatingMergeTree \
        ORDER BY prompt AS SELECT attributes->'p' AS prompt, count() AS n FROM spans GROUP BY attributes->'p'";

    let long_a = "a".repeat(3_000);
    let long_b = "b".repeat(3_000);
    let long_c = "c".repeat(3_000);
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";

    for flush_between in [false, true] {
        let dir = TempDirGuard::new(if flush_between {
            "long_val_mv_flush"
        } else {
            "long_val_mv_mem"
        });
        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            db.query(CREATE_PROMPTS).expect("create prompts view");
            let (st1, b1) = post_spans_http(
                &db,
                "",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":"{long_a}","attributes":{{"p":"{long_b}","doc":{{"body":"{long_c}"}}}}}}"#
                ),
            );
            assert_eq!(st1, 201, "mv part 1 failed: {b1}");
            if flush_between {
                db.flush().unwrap();
            }
            let (st2, b2) = post_spans_http(
                &db,
                "dedup_span_id=1",
                &format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000}}"#
                ),
            );
            assert_eq!(st2, 201, "mv part 2 failed: {b2}");

            let rows = db.query("SELECT * FROM prompts").unwrap().rows;
            assert_eq!(rows.len(), 1, "prompts view must contain exactly 1 row: {rows:?}");
            assert_eq!(rows[0][0].as_str(), Some(long_b.as_str()));
            assert_eq!(rows[0][1].as_i64(), Some(1));
        }
        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            let rows = db.query("SELECT * FROM prompts").unwrap().rows;
            assert_eq!(rows.len(), 1, "reopened prompts view must contain 1 row: {rows:?}");
            assert_eq!(rows[0][0].as_str(), Some(long_b.as_str()));
            assert_eq!(rows[0][1].as_i64(), Some(1));
        }
    }
}

#[test]
fn partial_span_merge_rejects_client_supplied_cdc_pointer() {
    let dir = TempDirGuard::new("long_val_reject_client_ptr");
    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();

    // First store another span with a long text attribute so a real internal CDC pointer exists.
    let other_tid = "5bf92f3577b34da6a3ce929d0e0e4736";
    let other_sid = "00f067aa0ba902ff";
    let other_text = "s".repeat(3_000);
    let (st_other, b_other) = post_spans_http(
        &db,
        "",
        &format!(
            r#"{{"trace_id":"{other_tid}","span_id":"{other_sid}","name":"other","start_ns":1760000000000000000,"attributes":{{"other_body":"{other_text}"}}}}"#
        ),
    );
    assert_eq!(st_other, 201, "other span ingest failed: {b_other}");
    let raw_other = db
        .get_trace_spans(&TraceId::parse_flexible(other_tid).unwrap())
        .unwrap();
    assert_eq!(raw_other.len(), 1);
    let stored_ptr = raw_other[0]
        .attributes
        .get("other_body")
        .and_then(|v| v.as_str())
        .expect("other span long attribute must be stored as CDC pointer")
        .to_string();
    assert!(
        stored_ptr.starts_with("__tdb_cdc__:"),
        "expected __tdb_cdc__: pointer, got {stored_ptr}"
    );

    // Target span part 1 has legitimate long stored values.
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let long_a = "a".repeat(3_000);
    let long_b = "b".repeat(3_000);
    let long_c = "c".repeat(3_000);
    let (st1, b1) = post_spans_http(
        &db,
        "",
        &format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"input":"{long_a}","attributes":{{"p":"{long_b}","doc":{{"body":"{long_c}"}}}}}}"#
        ),
    );
    assert_eq!(st1, 201, "target part 1 failed: {b1}");

    // Part 2 includes a client-supplied CDC pointer pointing to the other span's text.
    let (st2, b2) = post_spans_http(
        &db,
        "dedup_span_id=1",
        &format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000,"attributes":{{"x":"{stored_ptr}"}}}}"#
        ),
    );
    assert_eq!(st2, 400, "client-supplied CDC pointer must return 400, got {st2}: {b2}");
    assert!(
        b2.contains("reserved internal FastCDC blob pointer prefix"),
        "expected reserved prefix error message, got: {b2}"
    );

    // Nothing from part 2 (and none of the other span's text) may be stored on the target span.
    let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
    assert_eq!(hydrated.len(), 1);
    let sp = &hydrated[0];
    assert_eq!(sp.name, "chat");
    assert_eq!(sp.output_text, "");
    assert_eq!(sp.end_ns, 1_760_000_000_000_000_000);
    assert!(!sp.attributes.contains_key("x"));
    assert_eq!(
        sp.attributes.get("input").and_then(|v| v.as_str()),
        Some(long_a.as_str())
    );
    assert_eq!(
        sp.attributes.get("p").and_then(|v| v.as_str()),
        Some(long_b.as_str())
    );
    assert_eq!(
        sp.attributes
            .get("doc")
            .and_then(|v| v.get("body"))
            .and_then(|v| v.as_str()),
        Some(long_c.as_str())
    );
    assert!(!sp.to_json().to_canonical_string().contains(&other_text));
}

#[test]
fn partial_span_merge_missing_chunk_returns_500_without_hash() {
    let dir = TempDirGuard::new("long_val_missing_chunk_500");
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b9";
    let long_b = "b".repeat(3_000);

    let chunk_hex = {
        let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
        let (st1, b1) = post_spans_http(
            &db,
            "",
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"attributes":{{"p":"{long_b}"}}}}"#
            ),
        );
        assert_eq!(st1, 201, "part 1 failed: {b1}");
        let raw = db
            .get_trace_spans(&TraceId::parse_flexible(tid).unwrap())
            .unwrap();
        assert_eq!(raw.len(), 1);
        let ptr = raw[0]
            .attributes
            .get("p")
            .and_then(|v| v.as_str())
            .expect("long attribute must be interned as CDC pointer");
        let hex = ptr
            .strip_prefix("__tdb_cdc__:")
            .expect("expected __tdb_cdc__: prefix")
            .to_string();
        assert_eq!(hex.len(), 64, "expected 64-hex chunk hash, got {hex}");
        db.flush().unwrap();
        hex
    };

    let chunks_dir = dir.path().join("chunks");
    assert!(chunks_dir.exists(), "expected Merkle chunks directory");
    std::fs::remove_dir_all(&chunks_dir).unwrap();

    let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
    let part2_body = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000}}"#
    );
    let (st2, b2) = post_spans_http(&db, "dedup_span_id=1", &part2_body);
    assert_eq!(
        st2, 500,
        "missing stored chunk during single-server merge must return 500, got {st2}: {b2}"
    );
    assert!(
        b2.contains("span payload could not be read from storage"),
        "expected sanitized hydration storage error, got: {b2}"
    );
    assert!(
        !b2.contains(&chunk_hex),
        "500 response must not expose internal chunk hash {chunk_hex}: {b2}"
    );

    let part2_span = Span::from_json(&trajectdb::codec::json::parse(&part2_body).unwrap()).unwrap();
    let err = db
        .ingest_spans_lww(vec![part2_span])
        .expect_err("direct single-server merge with missing chunk must error");
    assert_eq!(err.http_status(), 500, "expected 500 status, got {err:?}");
    let err_str = err.to_string();
    assert!(
        err_str.contains("span payload could not be read from storage"),
        "expected sanitized hydration storage error, got: {err_str}"
    );
    assert!(
        !err_str.contains(&chunk_hex),
        "engine error must not expose internal chunk hash {chunk_hex}: {err_str}"
    );
}


fn build_large_partial_merge_batch(
    tid: &str,
    count: usize,
    p_val: &str,
    versioned: bool,
) -> (Vec<Span>, Vec<Span>) {
    let ver1 = if versioned { r#","_version":1"# } else { "" };
    let ver2 = if versioned { r#","_version":2"# } else { "" };
    let mut first_parts = Vec::with_capacity(count);
    let mut second_parts = Vec::with_capacity(count);
    for i in 0..count {
        let sid = format!("{:016x}", 0x00f0_67aa_0ba9_0000u64 + i as u64);
        let mut p1 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","start_ns":1760000000000000000,"attributes":{{"p":"x"}}{ver1}}}"#
        ));
        p1.attributes
            .insert("p".into(), JsonValue::String(p_val.to_string()));
        let p2 = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","status":"OK","end_ns":1760000001000000000{ver2}}}"#
        ));
        first_parts.push(p1);
        second_parts.push(p2);
    }
    (first_parts, second_parts)
}

fn assert_large_partial_merge_rows(
    db: &TrajectDb,
    tid: &str,
    count: usize,
    expected_p: &str,
    expected_output: &str,
    versioned: bool,
    label: &str,
) {
    let trace_id = TraceId::parse_flexible(tid).unwrap();
    let raw = db.get_trace_spans(&trace_id).unwrap();
    assert_eq!(
        raw.len(),
        count,
        "{label}: expected exactly 1 raw row per span ({count}), got {}",
        raw.len()
    );
    let sql_cnt = db.query("SELECT count() FROM spans").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        sql_cnt as usize, count,
        "{label}: SQL count() must equal {count}, got {sql_cnt}"
    );
    let hydrated = db.get_trace_spans_hydrated_by_str(tid).unwrap();
    assert_eq!(
        hydrated.len(),
        count,
        "{label}: expected {count} hydrated rows, got {}",
        hydrated.len()
    );
    let by_sid: HashMap<String, &Span> = hydrated
        .iter()
        .map(|s| (s.span_id.to_hex(), s))
        .collect();
    assert_eq!(by_sid.len(), count, "{label}: duplicate span_ids present");
    for i in 0..count {
        let sid = format!("{:016x}", 0x00f0_67aa_0ba9_0000u64 + i as u64);
        let sp = by_sid
            .get(&sid)
            .unwrap_or_else(|| panic!("{label}: missing span {sid}"));
        assert_eq!(sp.name, "chat", "{label}: span {sid} lost name");
        assert_eq!(
            sp.output_text, expected_output,
            "{label}: span {sid} output mismatch"
        );
        assert!(
            !sp.attributes.contains_key("x"),
            "{label}: span {sid} must not carry rejected attribute x"
        );
        assert_eq!(
            sp.attributes.get("p").and_then(|v| v.as_str()),
            Some(expected_p),
            "{label}: span {sid} lost full p attribute"
        );
        if versioned {
            let expected_ver = if expected_output.is_empty() { 1 } else { 2 };
            assert_eq!(
                sp.attributes.get("_version").and_then(|v| v.as_i64()),
                Some(expected_ver),
                "{label}: span {sid} _version mismatch"
            );
        }
    }
}

#[test]
fn partial_span_merge_chunks_large_hydrated_batches() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let count = 200usize;

    // Control case: 200 spans with 3,000-byte `p` stay below 64 MiB -> 1 group commit.
    {
        let dir = TempDirGuard::new("chunk_hydrated_3k_control");
        let short_p = "b".repeat(3_000);
        let (first_parts, second_parts) =
            build_large_partial_merge_batch(tid, count, &short_p, false);
        let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
        for chunk in first_parts.chunks(20) {
            db.ingest_spans(chunk.to_vec()).unwrap();
        }
        let gc_before = db.group_commit_stats().0;
        let ids = db.ingest_spans_dedup(second_parts).unwrap();
        let gc_delta = db.group_commit_stats().0 - gc_before;
        assert_eq!(ids.len(), count);
        assert_eq!(
            gc_delta, 1,
            "200 spans with 3,000-byte p must commit in 1 group commit, got {gc_delta}"
        );
        assert_large_partial_merge_rows(&db, tid, count, &short_p, "4", false, "3k control");
    }

    // Large hydrated batch: 200 spans with 1 MiB `p`, 20 per call for part 1, all 200 part 2 in
    // one `ingest_spans_dedup` -> group_commit_stats().0 grows by 4, each span has 1 row with
    // output "4" and full `p` both live and after reopen. Repeat with `_version` 1/2 and with
    // `span_memtable_flush_rows = 50`.
    let big_p = "b".repeat(1_048_576);
    for (versioned, flush_rows, tag) in [
        (false, None, "unversioned_default"),
        (true, None, "versioned_default"),
        (false, Some(50usize), "unversioned_flush50"),
        (true, Some(50usize), "versioned_flush50"),
    ] {
        let dir = TempDirGuard::new(&format!("chunk_hydrated_{tag}"));
        let (first_parts, second_parts) =
            build_large_partial_merge_batch(tid, count, &big_p, versioned);
        let make_cfg = || {
            let mut cfg = DbConfig::new(dir.path());
            if let Some(rows) = flush_rows {
                cfg.span_memtable_flush_rows = rows;
            }
            cfg
        };

        {
            let db = TrajectDb::open(make_cfg()).unwrap();
            for chunk in first_parts.chunks(20) {
                db.ingest_spans(chunk.to_vec()).unwrap();
            }
            let gc_before = db.group_commit_stats().0;
            let ids = db.ingest_spans_dedup(second_parts).unwrap();
            let gc_delta = db.group_commit_stats().0 - gc_before;
            assert_eq!(ids.len(), count, "{tag}: expected {count} committed ids");
            assert_eq!(
                gc_delta, 4,
                "{tag}: 200 spans with 1 MiB p must grow group_commit_stats().0 by 4, got {gc_delta}"
            );
            assert_large_partial_merge_rows(
                &db,
                tid,
                count,
                &big_p,
                "4",
                versioned,
                &format!("{tag} live"),
            );
        }

        {
            let reopened = TrajectDb::open(make_cfg()).unwrap();
            assert_large_partial_merge_rows(
                &reopened,
                tid,
                count,
                &big_p,
                "4",
                versioned,
                &format!("{tag} reopen"),
            );
        }
    }
}

/// Regression guard: verifies that chunking hydrated partial-merge batches into 64 MiB parts
/// preserves all-or-nothing refusal before any part commits when a reserved internal FastCDC blob
/// pointer prefix appears in a deferred part (both on a deferred hydrated row and on a deferred
/// trailing row without long text).
#[test]
fn partial_span_merge_chunked_batch_refuses_reserved_prefix_in_last_part() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let count = 200usize;
    let big_p = "b".repeat(1_048_576);
    let reserved_ptr = format!("__tdb_cdc__:{}", "1".repeat(64));

    for (versioned, tag) in [(false, "unversioned"), (true, "versioned")] {
        let dir = TempDirGuard::new(&format!("chunk_hydrated_reserved_last_{tag}"));
        let (first_parts, mut second_parts) =
            build_large_partial_merge_batch(tid, count, &big_p, versioned);
        let last_sid = format!("{:016x}", 0x00f0_67aa_0ba9_0000u64 + (count - 1) as u64);
        let ver2 = if versioned { r#","_version":2"# } else { "" };
        let mut with_bad_tail = second_parts.clone();
        second_parts[count - 1] = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{last_sid}","output":"4","status":"OK","end_ns":1760000001000000000,"attributes":{{"x":"{reserved_ptr}"}}{ver2}}}"#
        ));

        {
            let db = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            for chunk in first_parts.chunks(20) {
                db.ingest_spans(chunk.to_vec()).unwrap();
            }
            let gc_before = db.group_commit_stats().0;
            // Also guard a deferred trailing brand-new span without long text carrying the
            // reserved prefix after the 64 MiB cut (all 200 preceding rows are clean).
            let tail_sid = format!("{:016x}", 0x00f0_67aa_0ba9_0000u64 + count as u64);
            with_bad_tail.push(parse_span(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{tail_sid}","name":"tail","start_ns":1760000000000000000,"end_ns":1760000001000000000,"attributes":{{"x":"{reserved_ptr}"}}{ver2}}}"#
            )));
            let tail_err = db
                .ingest_spans_dedup(with_bad_tail)
                .expect_err("reserved prefix in deferred trailing row must refuse the entire batch");
            match tail_err {
                trajectdb::DbError::InvalidArgument(ref msg)
                    if msg.contains("reserved internal FastCDC blob pointer prefix") => {}
                other => panic!(
                    "{tag}: expected InvalidArgument for deferred trailing row, got {other:?}"
                ),
            }
            assert_eq!(
                db.group_commit_stats().0,
                gc_before,
                "{tag}: refused trailing-row batch must not commit any chunk"
            );

            let err = db
                .ingest_spans_dedup(second_parts)
                .expect_err("reserved prefix in last part must refuse the entire batch");
            match err {
                trajectdb::DbError::InvalidArgument(ref msg)
                    if msg.contains("reserved internal FastCDC blob pointer prefix") => {}
                other => panic!(
                    "{tag}: expected InvalidArgument with reserved prefix message, got {other:?}"
                ),
            }
            assert_eq!(
                db.group_commit_stats().0,
                gc_before,
                "{tag}: refused batch must not commit any chunk"
            );
            assert_large_partial_merge_rows(
                &db,
                tid,
                count,
                &big_p,
                "",
                versioned,
                &format!("{tag} refused live"),
            );
        }

        {
            let reopened = TrajectDb::open(DbConfig::new(dir.path())).unwrap();
            assert_large_partial_merge_rows(
                &reopened,
                tid,
                count,
                &big_p,
                "",
                versioned,
                &format!("{tag} refused reopen"),
            );
        }
    }
}


#[test]
fn delete_and_part_redaction_with_default_deny_http_201() {
    use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};

    let dir = TempDirGuard::new("del_part_redaction_default_deny_http");
    let eu = RegionId::new("eu-west-1").unwrap();
    let mut cfg = test_db_cfg(dir.path()).with_geo_default_deny_unregistered(true);
    cfg.region_id = Some("eu-west-1".into());
    cfg.enable_pii_redaction = true;
    let db = TrajectDb::open(cfg).unwrap();
    db.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("4111111111111111", eu.clone(), vec![eu]).unwrap(),
    )
    .unwrap();

    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let v_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","user_id":"alice","attributes":{{"tenant_id":"4111111111111111"}},"_version":1}}"#
    );
    let d_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"","attributes":{{"tenant_id":"4111111111111111"}},"_version":2,"is_deleted":true}}"#
    );
    let p_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","attributes":{{"tenant_id":"4111111111111111"}},"_version":3,"is_deleted":false}}"#
    );

    let (st_v, body_v) = post_spans_http_dedup(&db, &format!("[{v_json}]"));
    assert_eq!(st_v, 201, "POST V with redaction+default_deny failed: {body_v}");

    let (st_dp, body_dp) = post_spans_http_dedup(&db, &format!("[{d_json},{p_json}]"));
    assert_eq!(
        st_dp, 201,
        "POST D+P with redaction+default_deny must return 201: {body_dp}"
    );

    let res = db
        .query(&format!(
            "SELECT name, user_id, output_text FROM spans WHERE span_id = '{sid}'"
        ))
        .unwrap();
    assert_eq!(res.rows.len(), 1, "expected 1 row, got {:?}", res.rows);
    assert_eq!(res.rows[0][0].as_str(), Some(""));
    assert_eq!(res.rows[0][1].as_str(), Some(""));
    assert_eq!(res.rows[0][2].as_str(), Some("4"));
}

#[test]
fn delete_and_part_accepts_losing_and_delete_rows_with_reserved_prefix_and_s3_live() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid_pair = "00f067aa0ba902b7";
    let sid_lost_batch = "00f067aa0ba902b8";
    let sid_lost_stored = "00f067aa0ba902b9";
    let sid_del_prefix = "00f067aa0ba902ba";
    let sid_live_prefix = "00f067aa0ba902bb";
    let parse_sp = |raw: &str| Span::from_json(&json::parse(raw).unwrap()).unwrap();
    let reserved = "__tdb_cdc__:0000000000000000000000000000000000000000000000000000000000000000";

    let v = parse_sp(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid_pair}","name":"chat","user_id":"alice","_version":1}}"#
    ));
    let keep_stored = parse_sp(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid_lost_stored}","name":"kept","output":"ok","_version":10}}"#
    ));
    let target_for_del = parse_sp(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid_del_prefix}","name":"victim","_version":1}}"#
    ));

    let make_batch = |include_live_prefix: bool| {
        let mut batch = vec![
            parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_pair}","output":"","_version":2,"is_deleted":true}}"#
            )),
            parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_pair}","output":"4","_version":3,"is_deleted":false}}"#
            )),
            // Losing row beaten inside the batch by a higher-version clean row.
            parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_lost_batch}","name":"loser","attributes":{{"blob":"{reserved}"}},"_version":1}}"#
            )),
            parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_lost_batch}","name":"winner","output":"clean","attributes":{{"blob":"clean"}},"_version":2}}"#
            )),
            // Losing row beaten by the higher-version stored row.
            parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_lost_stored}","name":"stale","attributes":{{"blob":"{reserved}"}},"_version":5}}"#
            )),
            // Winning delete row carrying the reserved prefix attribute.
            parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_del_prefix}","attributes":{{"blob":"{reserved}"}},"_version":2,"is_deleted":true}}"#
            )),
        ];
        if include_live_prefix {
            batch.push(parse_sp(&format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid_live_prefix}","name":"live_p","output":"ok","attributes":{{"blob":"{reserved}"}},"_version":1}}"#
            )));
        }
        batch
    };

    // Local store: losing rows and delete row with reserved prefix next to D and P are accepted.
    {
        let dir = TempDirGuard::new("del_part_prefix_accept_local");
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        db.ingest_spans_lww(vec![v.clone(), keep_stored.clone(), target_for_del.clone()])
            .unwrap();
        db.ingest_spans_lww(make_batch(false))
            .expect("losing rows and delete row with reserved prefix must be accepted on local store");

        let res = db
            .query(&format!(
                "SELECT name, user_id, output_text FROM spans WHERE span_id = '{sid_pair}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some(""));
        assert_eq!(res.rows[0][1].as_str(), Some(""));
        assert_eq!(res.rows[0][2].as_str(), Some("4"));

        let res_kept = db
            .query(&format!(
                "SELECT name FROM spans WHERE span_id = '{sid_lost_stored}'"
            ))
            .unwrap();
        assert_eq!(res_kept.rows.len(), 1);
        assert_eq!(res_kept.rows[0][0].as_str(), Some("kept"));

        let res_del = db
            .query(&format!(
                "SELECT span_id FROM spans WHERE span_id = '{sid_del_prefix}'"
            ))
            .unwrap();
        assert!(res_del.rows.is_empty(), "delete row with prefix must delete victim");
    }

    // Stateless S3: losing rows, delete row, and a living row with reserved prefix are all accepted.
    {
        let s3_dir = TempDirGuard::new("del_part_prefix_accept_s3");
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let s3_cfg = |node: &str| {
            StatelessS3Config::new("del-part-prefix-s3", s3_dir.path().join(node))
                .with_manifest_poll_ttl_ms(0)
        };
        let writer =
            TrajectDb::open_stateless_s3(Arc::clone(&store), s3_cfg("writer"), None).unwrap();
        writer
            .ingest_spans_lww(vec![v, keep_stored, target_for_del])
            .unwrap();
        writer.flush().unwrap();
        writer
            .ingest_spans_lww(make_batch(true))
            .expect("S3 path must accept losing, delete, and living rows with reserved prefix");
        writer.flush().unwrap();

        let reader = TrajectDb::open(
            test_db_cfg(&s3_dir.path().join("reader_db"))
                .with_stateless_s3(Arc::clone(&store), s3_cfg("reader"))
                .with_read_only(true),
        )
        .unwrap();
        let res = reader
            .query(&format!(
                "SELECT name, user_id, output_text FROM spans WHERE span_id = '{sid_pair}'"
            ))
            .unwrap();
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0][0].as_str(), Some(""));
        assert_eq!(res.rows[0][1].as_str(), Some(""));
        assert_eq!(res.rows[0][2].as_str(), Some("4"));

        let res_live = reader
            .query(&format!(
                "SELECT name FROM spans WHERE span_id = '{sid_live_prefix}'"
            ))
            .unwrap();
        assert_eq!(res_live.rows.len(), 1);
        assert_eq!(res_live.rows[0][0].as_str(), Some("live_p"));
    }
}

#[test]
fn delete_and_part_single_lww_call_returns_two() {
    let tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let sid = "00f067aa0ba902b7";
    let parse_sp = |raw: &str| Span::from_json(&json::parse(raw).unwrap()).unwrap();
    let v = parse_sp(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","user_id":"alice","_version":1}}"#
    ));
    let d = parse_sp(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"","_version":2,"is_deleted":true}}"#
    ));
    let p = parse_sp(&format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","output":"4","_version":3,"is_deleted":false}}"#
    ));

    // Local store: with prior V and without prior V, single call with D and P returns 2.
    for seed_v in [true, false] {
        let dir = TempDirGuard::new(&format!("del_part_ret2_local_{seed_v}"));
        let db = TrajectDb::open(test_db_cfg(dir.path())).unwrap();
        if seed_v {
            assert_eq!(db.ingest_spans_lww(vec![v.clone()]).unwrap(), 1);
        }
        let n = db.ingest_spans_lww(vec![d.clone(), p.clone()]).unwrap();
        assert_eq!(
            n, 2,
            "local seed_v={seed_v}: single ingest_spans_lww([D, P]) must return 2"
        );
    }

    // Stateless S3: single call with D and P returns 2.
    let s3_dir = TempDirGuard::new("del_part_ret2_s3");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let s3_cfg = StatelessS3Config::new("del-part-ret2-s3", s3_dir.path().join("writer"))
        .with_manifest_poll_ttl_ms(0);
    let writer = TrajectDb::open_stateless_s3(store, s3_cfg, None).unwrap();
    assert_eq!(writer.ingest_spans_lww(vec![v]).unwrap(), 1);
    writer.flush().unwrap();
    let n_s3 = writer.ingest_spans_lww(vec![d, p]).unwrap();
    assert_eq!(n_s3, 2, "S3: single ingest_spans_lww([D, P]) must return 2");
}


#[test]
fn partial_span_preserves_delete_mark_across_plain_lww_follower_and_reopen() {
    let assert_empty_fields_ok = |db: &TrajectDb, tid: &str, sid: &str, label: &str| {
        let rows = db
            .query(&format!(
                "SELECT name, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ))
            .unwrap()
            .rows;
        assert_eq!(rows.len(), 1, "{label}: expected 1 row, got {rows:?}");
        assert_eq!(rows[0][0].as_str(), Some(""), "{label}: name must stay empty");
        assert_eq!(
            rows[0][1].as_str(),
            Some(""),
            "{label}: output_text must stay empty"
        );
        assert_eq!(rows[0][2].as_str(), Some("OK"), "{label}: status must be OK");
    };

    // 1. Trigger A (crash/reopen without flush): V1, FLUSH, D, V3 partial -> '', '', OK
    //    (both separate plain requests and one plain request carrying D and V3).
    for (tag, single_batch) in [("trigger_a_separate", false), ("trigger_a_batched", true)] {
        let tid = if single_batch {
            "d1111111111111111111111111111112"
        } else {
            "d1111111111111111111111111111111"
        };
        let sid = "d111111111111111";
        let v1 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","output":"old","_version":1}}"#
        );
        let d = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
        );
        let v3 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":3}}"#
        );

        run_with_and_without_restart(
            tag,
            |db| {
                let (st1, b1) = post_spans_http(db, "", &v1);
                assert_eq!(st1, 201, "{tag} V1 failed: {b1}");
                db.flush().unwrap();
                if single_batch {
                    let (st2, b2) = post_spans_http(db, "", &format!("[{d},{v3}]"));
                    assert_eq!(st2, 201, "{tag} [D,V3] failed: {b2}");
                } else {
                    let (st2, b2) = post_spans_http(db, "", &d);
                    assert_eq!(st2, 201, "{tag} D failed: {b2}");
                    let (st3, b3) = post_spans_http(db, "", &v3);
                    assert_eq!(st3, 201, "{tag} V3 failed: {b3}");
                }
            },
            |db, phase| {
                assert_empty_fields_ok(db, tid, sid, &format!("{tag}/{phase}"));
            },
        );
    }

    // 2. Trigger B (late retry): V1, D, V3 with ?dedup_span_id=1, then late V1 without -> '', '', OK
    //    live and reopened without a flush.
    {
        let tid = "d2222222222222222222222222222222";
        let sid = "d222222222222222";
        let v1 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","output":"old","_version":1}}"#
        );
        let d = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
        );
        let v3 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":3}}"#
        );

        run_with_and_without_restart(
            "trigger_b_dedup_then_late_plain_v1",
            |db| {
                let (st1, b1) = post_spans_http(db, "dedup_span_id=1", &v1);
                assert_eq!(st1, 201, "V1 dedup failed: {b1}");
                let (st2, b2) = post_spans_http(db, "dedup_span_id=1", &d);
                assert_eq!(st2, 201, "D dedup failed: {b2}");
                let (st3, b3) = post_spans_http(db, "dedup_span_id=1", &v3);
                assert_eq!(st3, 201, "V3 dedup failed: {b3}");
                let (st4, b4) = post_spans_http(db, "", &v1);
                assert_eq!(st4, 201, "late plain V1 failed: {b4}");
            },
            |db, phase| {
                assert_empty_fields_ok(db, tid, sid, &format!("trigger_b/{phase}"));
            },
        );
    }

    // 2b. WAL log follower: V1, D, V3 partial replicated to follower, then late V1 -> '', '', OK
    //     both live and reopened without a flush.
    {
        let leader_dir = TempDirGuard::new("partial_del_mark_wal_leader");
        let follower_dir = TempDirGuard::new("partial_del_mark_wal_follower");
        let tid = "d2333333333333333333333333333333";
        let sid = "d233333333333333";
        let v1 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","output":"old","_version":1}}"#
        );
        let d = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
        );
        let v3 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":3}}"#
        );

        {
            let leader = TrajectDb::open(test_db_cfg(leader_dir.path())).unwrap();
            let follower = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
            let (st1, _) = post_spans_http(&leader, "", &v1);
            assert_eq!(st1, 201);
            let (st2, _) = post_spans_http(&leader, "", &d);
            assert_eq!(st2, 201);
            let (st3, _) = post_spans_http(&leader, "", &v3);
            assert_eq!(st3, 201);
            let (st4, _) = post_spans_http(&leader, "", &v1);
            assert_eq!(st4, 201);

            let entries = leader.wal_entries_since(0, 10_000).unwrap();
            follower.apply_replicated_wal_entries(entries).unwrap();
            assert_empty_fields_ok(&follower, tid, sid, "wal_follower/live");
        }
        {
            let reopened = TrajectDb::open(test_db_cfg(follower_dir.path())).unwrap();
            assert_empty_fields_ok(&reopened, tid, sid, "wal_follower/reopen");
        }
    }

    // 3. One plain request with D and V3, PURGE TRACE, V1 -> no row (live and reopened without flush).
    for (tag, d_first) in [("one_plain_d_v3_purge", true), ("one_plain_v3_d_purge", false)] {
        let tid = if d_first {
            "d3333333333333333333333333333331"
        } else {
            "d3333333333333333333333333333332"
        };
        let sid = "d333333333333333";
        let q = format!(
            "SELECT name, output_text, status FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        );
        let d = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
        );
        let v3 = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","status":"OK","_version":3}}"#
        );
        let batch = if d_first {
            format!("[{d},{v3}]")
        } else {
            format!("[{v3},{d}]")
        };

        run_with_and_without_restart(
            tag,
            |db| {
                let (st, body) = post_spans_http(db, "", &batch);
                assert_eq!(st, 201, "{tag} batch failed: {body}");
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v1 = format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","output":"old","_version":1}}"#
                );
                let (st, body) = post_spans_http(db, "", &v1);
                assert_eq!(st, 201, "{tag}/{phase} V1 failed: {body}");
                assert!(
                    db.query(&q).unwrap().rows.is_empty(),
                    "{tag}/{phase}: late V1 must stay hidden behind delete mark from single plain [D, V3] request"
                );
            },
        );
    }

    // 4. Guard: D, a complete version 3, PURGE TRACE, V1 -> one row (live and reopened without flush,
    //    both separate calls and single plain request).
    for (tag, single_batch) in [
        ("guard_complete_v3_separate", false),
        ("guard_complete_v3_batched", true),
    ] {
        let tid = if single_batch {
            "d4444444444444444444444444444442"
        } else {
            "d4444444444444444444444444444441"
        };
        let sid = "d444444444444444";
        let q = format!(
            "SELECT name, output_text FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
        );
        let d = parse_span(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","is_deleted":true,"_version":2}}"#
        ));
        let full_v3 = make_full_span(tid, sid, "complete_v3", "", 3);
        assert!(!full_v3.has_incomplete_partial_mask());

        run_with_and_without_restart(
            tag,
            |db| {
                if single_batch {
                    db.ingest_spans(vec![d.clone(), full_v3.clone()]).unwrap();
                } else {
                    db.ingest_spans(vec![d.clone()]).unwrap();
                    db.ingest_spans(vec![full_v3.clone()]).unwrap();
                }
                db.query(&format!("PURGE TRACE '{tid}'")).unwrap();
            },
            |db, phase| {
                let v1 = format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","output":"old","_version":1}}"#
                );
                let (st, body) = post_spans_http(db, "", &v1);
                assert_eq!(st, 201, "{tag}/{phase} V1 failed: {body}");
                let rows = db.query(&q).unwrap().rows;
                assert_eq!(
                    rows.len(),
                    1,
                    "{tag}/{phase}: complete version 3 must clear delete mark so late V1 returns one row"
                );
                assert_eq!(rows[0][0].as_str(), Some("chat"));
                assert_eq!(rows[0][1].as_str(), Some("old"));
            },
        );
    }
}
