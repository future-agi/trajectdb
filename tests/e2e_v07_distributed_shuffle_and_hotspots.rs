//! End-to-End Test Suite for v0.7 Wave 2:
//! 1. 3-Shard Distributed Apache Arrow IPC Shuffle Exchange (cross-shard arbitrary JOINs,
//!    cross-shard `users` & `conversations` post-merge `WHERE`, deduped `COUNT(*)`,
//!    `score_count`-weighted `avg_score`, and orphan cross-shard eval score attribution).
//! 2. Live 3-Replica Multi-Raft `ShardLeaderRouter` wired into `Coordinator` with mid-run
//!    active leader kill, automatic re-election failover, and 0 lost spans.
//! 3. Roaring `.tdv` SQL `DELETE FROM spans` without rewriting `.tseg` (exact bytes &
//!    mtime verified unchanged, persistence across DB restart, vectorized/slow query & stats &
//!    autocomplete masking, and physical reclamation via `COMPACT`).
//! 4. Real-World Query Hotspots:
//!    - Vectorized shredded numeric `WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12)` fast-path
//!      (verified under tight RAM cap + exact parity with slow path including NULL/0/buckets+1).
//!    - `SEARCH_TEXT` lazy Merkle-DAG hydration & dropped-row memory release under a tight
//!      `max_query_memory_bytes` cap smaller than the uncompressed corpus.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardGroupStatus, ShardLeaderRouter,
    ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::blake3;
use trajectdb::memory::{MemoryRecord, MemoryTier};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::executor::{
    extract_entity_shuffle_accumulators, extract_trace_entity_lookup,
};
use trajectdb::security::{sign_jwt_hs256, OidcConfig, RlsPolicy, RoleDef};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::columnar_seg::ColumnarSegment;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::tiering::{read_and_verify_tape_archive, RetentionPolicy};
use trajectdb::{DbConfig, TrajectDb};

fn make_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v07_dist_hotspots_{name}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn http_call(addr: &str, method: &str, path: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
    http_call_headers(addr, method, path, &[], body)
}

fn http_call_headers(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect HTTP server");
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    ));
    stream.write_all(req.as_bytes()).expect("write HTTP head");
    if !payload.is_empty() {
        stream.write_all(payload).expect("write HTTP body");
    }
    stream.flush().expect("flush HTTP");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_raw = &raw[header_end + 4..];
    if !is_chunked {
        return (status, body_raw.to_vec());
    }
    let mut decoded = Vec::new();
    let mut pos = 0usize;
    while pos < body_raw.len() {
        let Some(rel_crlf) = body_raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = String::from_utf8_lossy(&body_raw[pos..pos + rel_crlf]);
        let hex = sz_str.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16).unwrap_or(0);
        pos += rel_crlf + 2;
        if len == 0 {
            break;
        }
        let end = (pos + len).min(body_raw.len());
        decoded.extend_from_slice(&body_raw[pos..end]);
        pos = end.saturating_add(2);
    }
    (status, decoded)
}

fn coord_query(coord_addr: &str, sql: &str) -> (u16, JsonValue) {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(m).to_canonical_string().into_bytes();
    let (status, resp) = http_call(coord_addr, "POST", "/api/v1/query", Some(&body));
    let parsed = json::parse(&String::from_utf8_lossy(&resp))
        .unwrap_or_else(|_| JsonValue::String(String::from_utf8_lossy(&resp).to_string()));
    (status, parsed)
}

fn cell<'a>(row: &'a JsonValue, idx: usize, cols: &[String]) -> &'a JsonValue {
    match row {
        JsonValue::Object(map) => cols
            .get(idx)
            .and_then(|c| map.get(c))
            .unwrap_or(&JsonValue::Null),
        _ => panic!("expected object row matching single-node shape, got {row:?}"),
    }
}

fn extract_cols_rows(doc: &JsonValue) -> (Vec<String>, Vec<JsonValue>) {
    let cols = doc
        .get("columns")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|c| c.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let rows = doc
        .get("rows")
        .and_then(|v| v.as_array())
        .map(|a| a.to_vec())
        .unwrap_or_default();
    (cols, rows)
}

fn wait_for_shard_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    shard_id: u32,
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
            if n.is_partitioned() {
                continue;
            }
            if let Ok(st) = n.shard_status(shard_id)
                && st.role == RaftRole::Leader
                && st.commit_index >= 1
            {
                let replace = best
                    .as_ref()
                    .is_none_or(|(_, prev)| st.current_term > prev.current_term);
                if replace {
                    best = Some((i, st));
                }
            }
        }
        if let Some(found) = best {
            return found;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for leader on shard {shard_id}");
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for condition: {desc}");
}

// ── Test 1: 3-Shard Distributed Arrow IPC Shuffle (JOINs + Cross-Shard Users/Conversations) ────

#[test]
fn test_01_three_shard_arrow_shuffle_joins_and_entity_rollups() {
    let base = make_temp_dir("t1_3shard_shuffle");
    let base_ns = now_unix_nanos();

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..3u32 {
        let mut cfg = DbConfig::new(base.join(format!("shard_{sid}")));
        cfg.node_id = format!("shard-{sid}");
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open shard db"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }

    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coordinator");

    // Populate user `u_split` across Shard 0 ($6.00) and Shard 1 ($6.00) -> total $12.00 (> $10!),
    // neither shard alone exceeds $10.00!
    // Also attach eval scores across ALL 3 shards:
    // - Shard 0: 1 score = 0.90 on tid_s0
    // - Shard 1: 3 scores = 0.50, 0.50, 0.50 on tid_s1
    // - Shard 2: 1 cross-shard eval score = 1.00 on tid_s0 (orphan on Shard 2!)
    // Weighted exact avg_score = (0.90 + 1.50 + 1.00) / 5 = 3.40 / 5 = 0.68!
    let tid_s0 = TraceId::new_random();
    let tid_s1 = TraceId::new_random();
    let tid_s2 = TraceId::new_random();

    // Shard 0: 3 spans for u_split ($2.00 each = $6.00) in conversation `conv_split`
    for i in 0..3u64 {
        dbs[0]
            .ingest_span(Span {
                trace_id: tid_s0,
                span_id: SpanId::new_random(),
                name: format!("s0_step_{i}"),
                kind: SpanKind::Llm,
                model: "claude-opus-4".into(),
                user_id: "u_split".into(),
                conversation_id: "conv_split".into(),
                start_ns: base_ns + i * 1_000_000,
                end_ns: base_ns + (i + 1) * 1_000_000,
                input_tokens: 100,
                output_tokens: 50,
                cost_usd: 2.0,
                status: SpanStatus::Ok,
                ..Span::default()
            })
            .unwrap();
    }
    dbs[0]
        .put_score(EvalScore {
            score_id: "sc_s0_1".into(),
            trace_id: tid_s0,
            span_id: None,
            name: "quality".into(),
            value_num: Some(0.90),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            rationale: "great".into(),
            created_ns: base_ns,
            version_ns: base_ns,
        })
        .unwrap();
    dbs[0].flush().unwrap();

    // Shard 1: 3 spans for u_split ($2.00 each = $6.00) in same conversation `conv_split`
    for i in 0..3u64 {
        dbs[1]
            .ingest_span(Span {
                trace_id: tid_s1,
                span_id: SpanId::new_random(),
                name: format!("s1_step_{i}"),
                kind: SpanKind::Llm,
                model: "gpt-5".into(),
                user_id: "u_split".into(),
                conversation_id: "conv_split".into(),
                start_ns: base_ns + (10 + i) * 1_000_000,
                end_ns: base_ns + (11 + i) * 1_000_000,
                input_tokens: 200,
                output_tokens: 100,
                cost_usd: 2.0,
                status: SpanStatus::Ok,
                ..Span::default()
            })
            .unwrap();
    }
    for j in 0..3 {
        dbs[1]
            .put_score(EvalScore {
                score_id: format!("sc_s1_{j}"),
                trace_id: tid_s1,
                span_id: None,
                name: "quality".into(),
                value_num: Some(0.50),
                value_bool: Some(false),
                value_cat: None,
                source: ScoreSource::LlmJudge,
                evaluator_version: "v1".into(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                rationale: "mid".into(),
                created_ns: base_ns + j,
                version_ns: base_ns + j,
            })
            .unwrap();
    }
    dbs[1].flush().unwrap();

    // Shard 2: `u_small` ($2.00 total) + orphan eval score `1.00` for `tid_s0` + Memory for `u_split`!
    dbs[2]
        .ingest_span(Span {
            trace_id: tid_s2,
            span_id: SpanId::new_random(),
            name: "s2_small".into(),
            kind: SpanKind::Llm,
            model: "gemini-2.5-pro".into(),
            user_id: "u_small".into(),
            conversation_id: "conv_small".into(),
            start_ns: base_ns + 50_000_000,
            end_ns: base_ns + 51_000_000,
            input_tokens: 50,
            output_tokens: 25,
            cost_usd: 2.0,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
    dbs[2]
        .put_score(EvalScore {
            score_id: "sc_s2_cross".into(),
            trace_id: tid_s0,
            span_id: None,
            name: "cross_shard_judge".into(),
            value_num: Some(1.00),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::Human,
            evaluator_version: "v2".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            rationale: "cross-shard eval".into(),
            created_ns: base_ns + 99,
            version_ns: base_ns + 99,
        })
        .unwrap();
    dbs[2]
        .put_memory(MemoryRecord {
            memory_id: "mem_u_split_1".into(),
            tier: MemoryTier::Semantic,
            user_id: "u_split".into(),
            agent_name: "planner".into(),
            conversation_id: "conv_split".into(),
            content: "prefers concise rust patches".into(),
            edges: Vec::new(),
            salience: 0.9,
            confidence: 0.95,
            source_trace_id: Some(tid_s0),
            source_span_id: None,
            valid_from_ns: base_ns,
            valid_until_ns: None,
            recorded_ns: base_ns,
            superseded_by: None,
            tags: Vec::new(),
            attributes: BTreeMap::new(),
        })
        .unwrap();
    dbs[2].flush().unwrap();

    // 1a. Cross-shard `users` post-merge `WHERE cost_usd > 10` + exact weighted `avg_score`!
    let (st, doc) = coord_query(
        &coord.addr,
        "SELECT user_id, cost_usd, avg_score, score_count, trace_count FROM users WHERE cost_usd > 10",
    );
    assert_eq!(st, 200, "users post-merge WHERE failed: {doc:?}");
    let (cols, rows) = extract_cols_rows(&doc);
    assert_eq!(rows.len(), 1, "expected only u_split > $10, got {rows:?}");
    assert_eq!(cell(&rows[0], 0, &cols).as_str(), Some("u_split"));
    let cost = cell(&rows[0], 1, &cols).as_f64().unwrap();
    assert!((cost - 12.0).abs() < 1e-6, "expected cost=12.0, got {cost}");
    let avg_sc = cell(&rows[0], 2, &cols).as_f64().unwrap();
    assert!(
        (avg_sc - 0.68).abs() < 1e-6,
        "expected weighted avg_score=0.68 (3.40/5), got {avg_sc}"
    );
    assert_eq!(cell(&rows[0], 3, &cols).as_i64(), Some(5));
    assert_eq!(cell(&rows[0], 4, &cols).as_i64(), Some(2));

    // 1b. Cross-shard `SELECT COUNT(*) FROM users` & `SELECT SUM(cost_usd) FROM users` (deduped!)
    let (st_c, doc_c) = coord_query(&coord.addr, "SELECT COUNT(*), SUM(cost_usd) FROM users");
    assert_eq!(st_c, 200, "users COUNT(*) failed: {doc_c:?}");
    let (ccols, crows) = extract_cols_rows(&doc_c);
    assert_eq!(crows.len(), 1);
    assert_eq!(
        cell(&crows[0], 0, &ccols).as_i64(),
        Some(2),
        "deduped user COUNT(*) must be 2 (u_split + u_small), not double-counted!"
    );
    let tot_cost = cell(&crows[0], 1, &ccols).as_f64().unwrap();
    assert!((tot_cost - 14.0).abs() < 1e-6, "expected SUM(cost_usd)=14.0, got {tot_cost}");

    // 1c. Cross-shard `conversations` post-merge `WHERE cost_usd > 10`
    let (st_cv, doc_cv) = coord_query(
        &coord.addr,
        "SELECT conversation_id, cost_usd, trace_count FROM conversations WHERE cost_usd > 10",
    );
    assert_eq!(st_cv, 200, "conversations post-merge WHERE failed: {doc_cv:?}");
    let (cvcols, cvrows) = extract_cols_rows(&doc_cv);
    assert_eq!(cvrows.len(), 1);
    assert_eq!(cell(&cvrows[0], 0, &cvcols).as_str(), Some("conv_split"));
    assert!((cell(&cvrows[0], 1, &cvcols).as_f64().unwrap() - 12.0).abs() < 1e-6);
    assert_eq!(cell(&cvrows[0], 2, &cvcols).as_i64(), Some(2));

    // 1d. Cross-shard `spans JOIN scores` via Arrow IPC Shuffle (including Shard 0 spans x Shard 2 score!)
    let (st_j, doc_j) = coord_query(
        &coord.addr,
        "SELECT s.trace_id, s.model, sc.score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id ORDER BY sc.score DESC",
    );
    assert_eq!(st_j, 200, "cross-shard spans JOIN scores failed: {doc_j:?}");
    let (jcols, jrows) = extract_cols_rows(&doc_j);
    // tid_s0: 3 spans × 2 scores (1 on shard 0 + 1 on shard 2) = 6 joined rows
    // tid_s1: 3 spans × 3 scores = 9 joined rows
    // Total = 15 exact cross-shard joined rows!
    assert_eq!(
        jrows.len(),
        15,
        "expected 15 joined rows (6 for tid_s0 incl. cross-shard score + 9 for tid_s1), got {}",
        jrows.len()
    );
    // Top rows must be the cross-shard score 1.00 from Shard 2 joined with Shard 0's claude-opus-4 spans!
    assert_eq!(cell(&jrows[0], 0, &jcols).as_str(), Some(tid_s0.to_hex().as_str()));
    assert_eq!(cell(&jrows[0], 1, &jcols).as_str(), Some("claude-opus-4"));
    assert!((cell(&jrows[0], 2, &jcols).as_f64().unwrap() - 1.00).abs() < 1e-6);

    // 1e. Cross-shard `traces JOIN scores` AND `spans JOIN memories`
    let (st_tj, doc_tj) = coord_query(
        &coord.addr,
        "SELECT t.trace_id, t.cost_usd, sc.score FROM traces t JOIN scores sc ON t.trace_id = sc.trace_id",
    );
    assert_eq!(st_tj, 200, "traces JOIN scores failed: {doc_tj:?}");
    let (_, tjrows) = extract_cols_rows(&doc_tj);
    // 2 scores for tid_s0 + 3 scores for tid_s1 = 5 rows
    assert_eq!(tjrows.len(), 5);

    let (st_mj, doc_mj) = coord_query(
        &coord.addr,
        "SELECT s.user_id, m.content FROM spans s JOIN memories m ON s.user_id = m.user_id",
    );
    assert_eq!(st_mj, 200, "spans JOIN memories failed: {doc_mj:?}");
    let (mcols, mrows) = extract_cols_rows(&doc_mj);
    // 6 spans of u_split (3 on shard 0 + 3 on shard 1) joined with 1 memory on shard 2 = 6 rows!
    assert_eq!(mrows.len(), 6);
    assert_eq!(cell(&mrows[0], 1, &mcols).as_str(), Some("prefers concise rust patches"));

    // A Go/TypeScript client uses the same QueryResponse for DDL/DML and reads, so the
    // coordinator's write acknowledgements are object rows keyed by column name too.
    for (sql, status, count) in [
        ("CREATE TABLE ack_test (id Int64) ENGINE = MergeTree ORDER BY id", "OK (3/3 shards)", None),
        ("INSERT INTO ack_test (id) VALUES (42)", "INSERT", Some(1)),
    ] {
        let (code, doc) = coord_query(&coord.addr, sql);
        assert_eq!(code, 200, "{doc:?}");
        let (cols, rows) = extract_cols_rows(&doc);
        assert_eq!(rows.len(), 1);
        assert_eq!(cell(&rows[0], 0, &cols).as_str(), Some(status));
        assert_eq!(rows[0].get("affected_rows").and_then(JsonValue::as_i64), count);
    }
    // ClickHouse CSVWithNames output (header included) does not depend on a derived table.
    let grouped = "SELECT model, count(*) AS n FROM spans GROUP BY model ORDER BY model";
    let derived = "SELECT model, n FROM (SELECT model, count(*) AS n FROM spans GROUP BY model) WHERE n > 0 ORDER BY model";
    let csv = |sql: &str| {
        let query = format!("{sql} FORMAT CSVWithNames");
        let (code, body) = http_call(&coord.addr, "POST", "/", Some(query.as_bytes()));
        assert_eq!(code, 200);
        String::from_utf8(body).unwrap()
    };
    assert_eq!(csv(grouped), csv(derived));
    assert!(csv(derived).starts_with("model,n\n"));

    // 1f. Verify `/api/v1/flight/query` streams valid Arrow IPC for cross-shard JOIN too!
    let flight_req =
        br#"{"query":"SELECT s.trace_id, s.model, sc.score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id"}"#;
    let (st_fl, fl_bytes) = http_call(
        &coord.addr,
        "POST",
        "/api/v1/flight/query",
        Some(flight_req),
    );
    assert_eq!(st_fl, 200, "flight shuffle join failed");
    let reader = ArrowIpcStreamReader::try_new(std::io::Cursor::new(fl_bytes), None)
        .expect("decode Arrow IPC stream from /api/v1/flight/query");
    let fl_rows: usize = reader.map(|b| b.unwrap().num_rows()).sum();
    assert_eq!(fl_rows, 15);

    coord.stop();
    drop(servers);
    drop(dbs);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 2: Coordinator Wired with Live 3-Replica MultiRaft ShardLeaderRouter Failover ─────────

#[test]
fn test_02_coordinator_multi_raft_shard_leader_router_failover() {
    let base = make_temp_dir("t2_coord_multiraft");
    let shard_id = 0u32;

    // 1. Spawn 3 live Multi-Raft nodes + 3 replica TrajectDb stores + HTTP servers
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut dbs: Vec<Arc<TrajectDb>> = Vec::new();
    let mut http_servers = Vec::new();

    for node_id in 1..=3u64 {
        let mut rcfg = MultiRaftNodeConfig::new(
            node_id,
            "127.0.0.1:0",
            base.join(format!("raft_node_{node_id}")),
        );
        rcfg.heartbeat_ms = 35;
        rcfg.election_timeout_ms = 180;
        let node = MultiRaftClusterNode::spawn(rcfg).expect("spawn MultiRaft node");

        let mut db_cfg = DbConfig::new(base.join(format!("db_node_{node_id}")));
        db_cfg.node_id = format!("replica-{node_id}");
        db_cfg.auto_sketch_embeddings = false;
        db_cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(db_cfg).expect("open replica db"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn replica http");

        nodes.push(node);
        dbs.push(db);
        http_servers.push(srv);
    }

    for (idx, node) in nodes.iter().enumerate() {
        let self_id = node.node_id();
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != self_id)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(shard_id, peers, dbs[idx].clone(), None)
            .expect("attach shard 0 Raft group");
    }

    let (leader1_idx, leader1_st) =
        wait_for_shard_leader(&nodes, shard_id, Duration::from_secs(6));

    // 2. Wire `ShardLeaderRouter` into `CoordinatorConfig::with_multi_raft_router`!
    let replicas: Vec<ShardReplicaEndpoint> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            ShardReplicaEndpoint::new(
                n.node_id(),
                shard_id,
                format!("http://{}", http_servers[i].addr),
                n.addr().to_string(),
            )
        })
        .collect();
    let mut rep_map = HashMap::new();
    rep_map.insert(shard_id, replicas);
    let router = Arc::new(ShardLeaderRouter::with_replicas(rep_map, None, "localhost"));

    let mut ring = ConsistentHashRing::new(64);
    let http_eps: Vec<String> = http_servers
        .iter()
        .map(|s| format!("http://{}", s.addr))
        .collect();
    ring.add_shard(shard_id, http_eps);

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_multi_raft_router(router.clone());
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");

    // 3. Ingest batch 1 (20 spans: 10 via HTTP POST /api/v1/spans + 10 via coord.ingest_spans)
    let mut expected_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
    let mut batch1_http = Vec::new();
    for i in 0..10 {
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("mr_batch1_http_{i}"),
            kind: SpanKind::Llm,
            model: "claude-4".into(),
            user_id: "quorum_user".into(),
            ..Span::default()
        };
        expected_ids.insert((sp.trace_id, sp.span_id));
        batch1_http.push(sp.to_json());
    }
    let b1_bytes = JsonValue::Array(batch1_http)
        .to_canonical_string()
        .into_bytes();
    let (st1, resp1) = http_call(&coord.addr, "POST", "/api/v1/spans", Some(&b1_bytes));
    assert_eq!(
        st1,
        201,
        "batch 1 HTTP ingest failed: {}",
        String::from_utf8_lossy(&resp1)
    );

    let mut batch1_direct = Vec::new();
    for i in 0..10 {
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("mr_batch1_direct_{i}"),
            kind: SpanKind::Llm,
            model: "claude-4".into(),
            user_id: "quorum_user".into(),
            ..Span::default()
        };
        expected_ids.insert((sp.trace_id, sp.span_id));
        batch1_direct.push(sp);
    }
    let ingested_direct = coord.ingest_spans(batch1_direct).expect("direct ingest_spans");
    assert_eq!(ingested_direct, 10);

    // Confirm all 3 replicas applied batch 1 before killing the leader
    wait_until(Duration::from_secs(5), "batch 1 replicated to all 3 replicas", || {
        dbs.iter()
            .all(|db| db.stats().map(|s| s.total_spans >= 20).unwrap_or(false))
    });

    // 4. KILL active Shard 0 leader mid-run!
    nodes[leader1_idx].stop();

    // Wait for surviving 2 nodes to elect a NEW leader in a higher term
    let survivors: Vec<Arc<MultiRaftClusterNode>> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != leader1_idx)
        .map(|(_, n)| n.clone())
        .collect();
    let (_, leader2_st) = wait_for_shard_leader(&survivors, shard_id, Duration::from_secs(6));
    assert_ne!(
        leader2_st.node_id, leader1_st.node_id,
        "a surviving node must become the new leader"
    );
    assert!(
        leader2_st.current_term > leader1_st.current_term,
        "new leader term must advance"
    );

    // 5. Ingest batch 2 (20 spans) through the SAME Coordinator -> automatic leader failover!
    let mut batch2_http = Vec::new();
    for i in 0..20 {
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("mr_batch2_failover_{i}"),
            kind: SpanKind::Llm,
            model: "gpt-5".into(),
            user_id: "quorum_user".into(),
            ..Span::default()
        };
        expected_ids.insert((sp.trace_id, sp.span_id));
        batch2_http.push(sp.to_json());
    }
    let b2_bytes = JsonValue::Array(batch2_http)
        .to_canonical_string()
        .into_bytes();
    let (st2, resp2) = http_call(&coord.addr, "POST", "/api/v1/spans", Some(&b2_bytes));
    assert_eq!(
        st2,
        201,
        "batch 2 HTTP ingest after leader kill failed: {}",
        String::from_utf8_lossy(&resp2)
    );

    // 6. Verify 0 lost spans across BOTH surviving replicas!
    wait_until(Duration::from_secs(5), "all 40 spans applied on surviving replicas", || {
        dbs.iter()
            .enumerate()
            .filter(|&(i, _)| i != leader1_idx)
            .all(|(_, db)| db.stats().map(|s| s.total_spans >= 40).unwrap_or(false))
    });

    for (i, db) in dbs.iter().enumerate() {
        if i == leader1_idx {
            continue;
        }
        let spans = db.export_hydrated_spans_page(0, 100).unwrap();
        let actual_ids: HashSet<(TraceId, SpanId)> =
            spans.iter().map(|s| (s.trace_id, s.span_id)).collect();
        assert_eq!(
            actual_ids.len(),
            40,
            "surviving replica {i} must contain all 40 spans"
        );
        assert_eq!(actual_ids, expected_ids, "0 lost spans across failover");
    }

    coord.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != leader1_idx {
            n.stop();
        }
    }
    drop(http_servers);
    drop(dbs);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 3: Local `.tdv` SQL DELETE Without Rewriting `.tseg` + COMPACT Physical Reclamation ────

fn snapshot_tseg_files(seg_dir: &Path) -> BTreeMap<PathBuf, ([u8; 32], SystemTime)> {
    let mut out = BTreeMap::new();
    for entry in fs::read_dir(seg_dir).expect("read segments dir") {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tseg") {
            let bytes = fs::read(&p).unwrap();
            let hash = blake3::hash(&bytes);
            let mtime = fs::metadata(&p).unwrap().modified().unwrap();
            out.insert(p, (hash, mtime));
        }
    }
    out
}

fn list_tdv_files(seg_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in fs::read_dir(seg_dir).expect("read segments dir") {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("tdv") {
            out.push(p);
        }
    }
    out
}

#[test]
fn test_03_o1_tdv_delete_without_rewriting_tseg_and_compact_reclaim() {
    let base = make_temp_dir("t3_tdv_o1_delete");
    let seg_dir = base.join("segments");
    let base_ns = now_unix_nanos();

    let mut victim_tids: HashSet<String> = HashSet::new();
    let expected_survivor_cost: f64;
    let before_tseg_snap: BTreeMap<PathBuf, ([u8; 32], SystemTime)>;

    {
        let mut cfg = DbConfig::new(&base);
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = 10_000;
        let db = TrajectDb::open(cfg).expect("open db");

        let mut spans = Vec::with_capacity(2_000);
        let mut surv_cost = 0.0f64;
        for i in 0..2_000usize {
            let is_victim = i % 10 == 0; // exact 200 victim spans, 1,800 survivors!
            let tid = TraceId::new_random();
            let uid = if is_victim {
                victim_tids.insert(tid.to_hex());
                "gdpr_victim".to_string()
            } else {
                format!("user_{}", i % 20)
            };
            let model = if i % 2 == 0 { "claude-4" } else { "gpt-5" };
            let cost = if is_victim { 99.0 } else { 0.25 };
            if !is_victim {
                surv_cost += cost;
            }
            spans.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("span_{i}"),
                kind: SpanKind::Llm,
                model: model.into(),
                user_id: uid,
                conversation_id: format!("conv_{}", i % 50),
                start_ns: base_ns + (i as u64) * 1_000,
                end_ns: base_ns + (i as u64) * 1_000 + 500,
                cost_usd: cost,
                output_text: if is_victim {
                    "secret gdpr payload".into()
                } else {
                    "normal payload".into()
                },
                status: SpanStatus::Ok,
                ..Span::default()
            });
        }
        expected_survivor_cost = surv_cost;
        db.ingest_spans(spans).expect("ingest 2000 spans");
        db.flush().expect("flush to .tseg");

        // Record exact `.tseg` bytes (BLAKE3 hash) & mtime BEFORE delete!
        before_tseg_snap = snapshot_tseg_files(&seg_dir);
        assert!(!before_tseg_snap.is_empty(), "must have flushed .tseg");
        assert!(list_tdv_files(&seg_dir).is_empty(), "no .tdv before delete");

        // Sleep briefly so any rewrite would observably change filesystem mtime!
        thread::sleep(Duration::from_millis(25));

        // Execute SQL `DELETE FROM spans WHERE user_id = 'gdpr_victim'`!
        let del_res = db
            .query("DELETE FROM spans WHERE user_id = 'gdpr_victim'")
            .expect("SQL DELETE FROM spans");
        assert_eq!(del_res.rows[0][1].as_i64(), Some(200));

        // Verify `.tseg` bytes AND mtime are 100% UNCHANGED, while `.tdv` sidecar exists!
        let after_tseg_snap = snapshot_tseg_files(&seg_dir);
        assert_eq!(
            after_tseg_snap, before_tseg_snap,
            "immutable .tseg bytes and mtime MUST be 100% unchanged after a partial .tdv delete"
        );
        let tdvs = list_tdv_files(&seg_dir);
        assert!(!tdvs.is_empty(), ".tdv sidecar file MUST exist after a partial local delete");

        // Verify EVERY query path excludes deleted rows!
        let verify_all_queries = |inst: &TrajectDb| {
            // 1. O(1) metadata-guarded COUNT(*)
            let cnt = inst.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(cnt.rows[0][0].as_i64(), Some(1_800));

            // 2. Vectorized MIN/MAX/SUM (victim had cost=99.0, survivors all 0.25!)
            let agg = inst
                .query("SELECT MIN(cost_usd), MAX(cost_usd), SUM(cost_usd) FROM spans")
                .unwrap();
            assert!((agg.rows[0][0].as_f64().unwrap() - 0.25).abs() < 1e-6);
            assert!(
                (agg.rows[0][1].as_f64().unwrap() - 0.25).abs() < 1e-6,
                "MAX(cost_usd) MUST NOT see deleted victim's 99.0 from zonemap!"
            );
            assert!(
                (agg.rows[0][2].as_f64().unwrap() - expected_survivor_cost).abs() < 1e-4
            );

            // 3. Vectorized GROUP BY
            let gb = inst
                .query("SELECT model, COUNT(*) FROM spans GROUP BY model ORDER BY model")
                .unwrap();
            let gb_sum: i64 = gb.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
            assert_eq!(gb_sum, 1_800);

            // 4. Vectorized span scan (Top-K & unordered)
            let scan = inst
                .query("SELECT user_id FROM spans WHERE user_id = 'gdpr_victim' ORDER BY start_ns DESC LIMIT 10")
                .unwrap();
            assert!(scan.rows.is_empty());

            // 5. Entity rollups (`traces` & `users`)
            let tr_cnt = inst.query("SELECT COUNT(*) FROM traces").unwrap();
            assert_eq!(tr_cnt.rows[0][0].as_i64(), Some(1_800));
            let u_victim = inst
                .query("SELECT user_id FROM users WHERE user_id = 'gdpr_victim'")
                .unwrap();
            assert!(u_victim.rows.is_empty());

            // 6. Slow path (`SEARCH_TEXT` / full row hydration)
            let slow = inst
                .query("SELECT span_id, output_text FROM spans WHERE SEARCH_TEXT('secret gdpr payload')")
                .unwrap();
            assert!(slow.rows.is_empty(), "slow path MUST exclude .tdv-deleted rows");

            // 7. `stats()` and `autocomplete_attribute_values()`
            let st = inst.stats().unwrap();
            assert_eq!(st.total_spans, 1_800);
            let ac = inst
                .autocomplete_attribute_values("user_id", "gdpr_victim", 50, None)
                .unwrap();
            assert!(ac.is_empty(), "autocomplete MUST NOT leak deleted user_id");
        };

        verify_all_queries(&db);
    }

    // Reopen DB from disk -> verify `.tdv` persists across restart AND `.tseg` is STILL untouched!
    {
        let mut cfg = DbConfig::new(&base);
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db2 = TrajectDb::open(cfg).expect("reopen db");

        assert_eq!(
            snapshot_tseg_files(&seg_dir),
            before_tseg_snap,
            ".tseg must remain untouched across restart"
        );
        assert_eq!(
            db2.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1_800)
        );
        assert_eq!(
            db2.query("SELECT COUNT(*) FROM users WHERE user_id = 'gdpr_victim'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0)
        );
        assert_eq!(db2.stats().unwrap().total_spans, 1_800);

        // Run `COMPACT` -> physically reclaim `.tdv` sidecar!
        db2.query("COMPACT").expect("SQL COMPACT");
        assert!(
            list_tdv_files(&seg_dir).is_empty(),
            "COMPACT MUST physically reclaim and remove all .tdv sidecar files!"
        );
        assert_eq!(
            db2.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1_800)
        );
        assert_eq!(
            db2.query("SELECT MAX(cost_usd) FROM spans").unwrap().rows[0][0].as_f64(),
            Some(0.25)
        );
    }

    let _ = fs::remove_dir_all(&base);
}

// ── Test 4: Real-World Query Hotspots (Vectorized Shredded WIDTH_BUCKET + SEARCH_TEXT Mem Release) ─

#[test]
fn test_04_real_world_hotspots_shredded_width_bucket_and_search_text_memory_release() {
    // ── Part A: Vectorized Shredded Numeric `WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12)` ──
    let dir_wb = make_temp_dir("t4_width_bucket");
    let base_ns = now_unix_nanos();
    {
        let mut cfg = DbConfig::new(&dir_wb);
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = 10_000;
        let db = TrajectDb::open(cfg).expect("open wb db");

        let mut spans = Vec::with_capacity(5_000);
        for i in 0..5_000usize {
            let mut attrs = BTreeMap::new();
            // Cover underflow (< -3.0 -> 0), exact lo (-3.0 -> 1), interior buckets (1..=12),
            // exact hi (3.0 -> 13), overflow (> 3.0 -> 13), AND NULL (missing attribute)!
            match i % 20 {
                0 => {
                    attrs.insert("j0".into(), JsonValue::Float(-4.5)); // underflow -> 0
                }
                1 => {
                    attrs.insert("j0".into(), JsonValue::Float(-3.0)); // exact min -> 1
                }
                2 => {
                    attrs.insert("j0".into(), JsonValue::Float(3.0)); // exact max -> 13
                }
                3 => {
                    attrs.insert("j0".into(), JsonValue::Float(5.25)); // overflow -> 13
                }
                4 => {
                    // Missing `j0` -> SQL NULL bucket!
                }
                m => {
                    let v = -2.75 + ((m - 5) as f64) * 0.37; // spans across buckets 1..=12
                    attrs.insert("j0".into(), JsonValue::Float(v));
                }
            }
            attrs.insert("j_int".into(), JsonValue::Int((i % 15) as i64 - 2));
            spans.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("frame_{i}"),
                kind: SpanKind::Tool,
                model: "droid-franka".into(),
                start_ns: base_ns + (i as u64) * 1_000,
                end_ns: base_ns + (i as u64) * 1_000 + 500,
                output_text: "ok".into(),
                attributes: attrs,
                ..Span::default()
            });
        }
        db.ingest_spans(spans).expect("ingest 5000 frames");
        db.flush().expect("flush frames");

        // Compare vectorized fast-path vs forced slow-path (`LENGTH(output_text) >= 0` forces heavy RowMap!)
        let fast_res = db
            .query("SELECT WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12) AS b, COUNT(*) AS cnt FROM spans GROUP BY b ORDER BY b")
            .expect("vectorized WIDTH_BUCKET");
        let slow_res = db
            .query("SELECT WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12) AS b, COUNT(*) AS cnt FROM spans WHERE LENGTH(output_text) >= 0 GROUP BY b ORDER BY b")
            .expect("slow WIDTH_BUCKET");

        assert_eq!(
            fast_res.rows, slow_res.rows,
            "vectorized shredded WIDTH_BUCKET MUST match slow path 100% (incl. NULL, 0, 1..=12, 13)!"
        );
        assert!(fast_res.segments_scanned > 0);
        let total_cnt: i64 = fast_res.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
        assert_eq!(total_cnt, 5_000);
        // Verify NULL (250 rows), underflow 0 (250 rows), and overflow 13 (500 rows) are all present!
        let by_bucket: HashMap<Option<i64>, i64> = fast_res
            .rows
            .iter()
            .map(|r| (r[0].as_i64(), r[1].as_i64().unwrap()))
            .collect();
        assert_eq!(by_bucket.get(&None), Some(&250), "NULL bucket count");
        assert_eq!(by_bucket.get(&Some(0)), Some(&250), "underflow bucket 0 count");
        assert_eq!(by_bucket.get(&Some(13)), Some(&500), "overflow bucket 13 count");

        // Also verify shredded integer attribute `j_int` parity!
        let fast_int = db
            .query("SELECT WIDTH_BUCKET(attributes->'j_int', 0, 10, 5) AS b, COUNT(*) FROM spans GROUP BY b ORDER BY b")
            .expect("vectorized int WIDTH_BUCKET");
        let slow_int = db
            .query("SELECT WIDTH_BUCKET(attributes->'j_int', 0, 10, 5) AS b, COUNT(*) FROM spans WHERE LENGTH(output_text) >= 0 GROUP BY b ORDER BY b")
            .expect("slow int WIDTH_BUCKET");
        assert_eq!(fast_int.rows, slow_int.rows);
    }

    // Reopen with a tight 256 KiB `max_query_memory_bytes` cap:
    // RowMap materialization of 5,000 rows would need >= 5 MiB (aborts immediately!),
    // proving our shredded `WidthBucketAttr` executes strictly in the vectorized fast-path!
    {
        let mut cfg = DbConfig::new(&dir_wb);
        cfg.max_query_memory_bytes = 256 * 1024;
        cfg.enable_query_cache = false;
        let db_tight = TrajectDb::open(cfg).expect("open tight-mem wb db");
        let res = db_tight
            .query("SELECT WIDTH_BUCKET(attributes->'j0', -3.0, 3.0, 12) AS b, COUNT(*) AS cnt FROM spans GROUP BY b ORDER BY b")
            .expect("vectorized shredded WIDTH_BUCKET must succeed under 256 KiB cap!");
        let tot: i64 = res.rows.iter().map(|r| r[1].as_i64().unwrap()).sum();
        assert_eq!(tot, 5_000);
    }
    let _ = fs::remove_dir_all(&dir_wb);

    // ── Part B: `SEARCH_TEXT` Lazy Merkle Hydration & Dropped-Row Memory Release ──
    let dir_st = make_temp_dir("t4_search_text_mem");
    {
        let mut cfg = DbConfig::new(&dir_st);
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open search_text db");

        // 120 spans × ~48 KiB unique Merkle-offloaded payload = ~5.7 MiB uncompressed corpus!
        let mut spans = Vec::with_capacity(120);
        for i in 0..120usize {
            let mut body = String::with_capacity(49_152);
            for line in 0..768 {
                body.push_str(&format!(
                    "fn module_{i}_line_{line:04}(x: usize) -> usize {{ x + {} }}\n",
                    (i * 1009 + line * 37) % 9973
                ));
            }
            if i == 37 || i == 91 {
                body.push_str("\n// needle_rare_v07_token_found_here\n");
            }
            let model = if i == 37 { "claude-4" } else { "gpt-5" };
            spans.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("swe_step_{i}"),
                kind: SpanKind::Llm,
                model: model.into(),
                start_ns: base_ns + (i as u64) * 10_000,
                end_ns: base_ns + (i as u64) * 10_000 + 1_000,
                output_text: body,
                ..Span::default()
            });
        }
        db.ingest_spans(spans).expect("ingest 120 large spans");
        db.flush().expect("flush large Merkle-offloaded spans");
    }

    // Reopen under a tight 1.5 MiB `max_query_memory_bytes` cap (< 1/3 of the ~5.7 MiB corpus!):
    // Without dropped-row `qctx.release_memory(hbytes)`, scanning all 120 spans would hit 5.7 MiB -> OOM!
    {
        let mut cfg = DbConfig::new(&dir_st);
        cfg.max_query_memory_bytes = 1_500_000;
        cfg.enable_query_cache = false;
        let db_tight = TrajectDb::open(cfg).expect("open tight search_text db");

        // 1. Unfiltered non-LIMIT `SEARCH_TEXT` scan over full ~5.7 MiB Merkle corpus
        let r1 = db_tight
            .query("SELECT trace_id, model FROM spans WHERE SEARCH_TEXT('needle_rare_v07_token_found_here') ORDER BY model")
            .expect("SEARCH_TEXT must release dropped-row Merkle memory mid-scan!");
        assert_eq!(r1.rows.len(), 2, "expected exact 2 rare matches");
        assert_eq!(r1.rows[0][1].as_str(), Some("claude-4"));
        assert_eq!(r1.rows[1][1].as_str(), Some("gpt-5"));

        // 2. Compound cheap + payload predicate (`model = 'claude-4' AND SEARCH_TEXT(...)`) with LIMIT
        // Skips Merkle hydration completely for all 119 `gpt-5` spans!
        let r2 = db_tight
            .query("SELECT trace_id, model FROM spans WHERE model = 'claude-4' AND SEARCH_TEXT('needle_rare_v07_token_found_here') LIMIT 5")
            .expect("compound cheap+SEARCH_TEXT must succeed under tight memory cap!");
        assert_eq!(r2.rows.len(), 1);
        assert_eq!(r2.rows[0][1].as_str(), Some("claude-4"));

        // 3. Aggregate COUNT(*) over `SEARCH_TEXT` under tight memory cap
        let r3 = db_tight
            .query("SELECT COUNT(*) FROM spans WHERE SEARCH_TEXT('needle_rare_v07_token_found_here')")
            .expect("COUNT(*) + SEARCH_TEXT must succeed under tight memory cap!");
        assert_eq!(r3.rows[0][0].as_i64(), Some(2));
    }

    let _ = fs::remove_dir_all(&dir_st);
}

// ── Test 5: Wave 3 Security & Perf Regressions ───────────────────────────────────────────────

#[test]
fn test_05_wave3_oidc_requires_auth_wildcard_rls_kms_fail_closed_and_buffered_audit() {
    let dir = make_temp_dir("t5_wave3_oidc_kms_audit");
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_cost_estimation = false;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;
    let db = TrajectDb::open(cfg).expect("open db");

    // 1. [P0]: `requires_auth()` MUST become true in OIDC-only deployments (no API keys!)
    assert!(
        !db.requires_auth(),
        "empty dev DB with zero keys and zero OIDC should not require auth"
    );
    let secret = "wave3_oidc_super_secret_key_32bytes!";
    let mut oidc = OidcConfig::new("https://idp.example.com", "trajectdb-api");
    oidc.hs256_secret = Some(secret.into());
    oidc.tenant_rls_column = "project_id".into();
    oidc.admin_roles = vec!["platform_admin".into()];
    oidc.write_roles = vec!["ingestor".into()];
    db.configure_oidc(oidc).expect("configure OIDC");
    assert!(
        db.requires_auth(),
        "Audit #1: OIDC-only DB MUST return requires_auth() == true!"
    );

    // Create user-defined SQL tables to verify `table_name: "*"` tenant RLS!
    db.query("CREATE TABLE tenant_notes (id TEXT, project_id TEXT, secret TEXT)")
        .unwrap();
    db.query(
        "INSERT INTO tenant_notes (id, project_id, secret) VALUES ('n1', 'alpha', 'alpha_secret')",
    )
    .unwrap();
    db.query(
        "INSERT INTO tenant_notes (id, project_id, secret) VALUES ('n2', 'beta', 'beta_secret')",
    )
    .unwrap();
    db.query("CREATE TABLE global_secrets (id TEXT, secret TEXT)")
        .unwrap();
    db.query("INSERT INTO global_secrets (id, secret) VALUES ('g1', 'top_secret')")
        .unwrap();

    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let exp_s = now_s + 3600;
    let mint = |sub: &str, role: &str, tenant: Option<&str>| -> String {
        let mut claims = BTreeMap::new();
        claims.insert("iss".into(), JsonValue::String("https://idp.example.com".into()));
        claims.insert("aud".into(), JsonValue::String("trajectdb-api".into()));
        claims.insert("sub".into(), JsonValue::String(sub.into()));
        claims.insert("exp".into(), JsonValue::Int(exp_s as i64));
        claims.insert("role".into(), JsonValue::String(role.into()));
        if let Some(t) = tenant {
            claims.insert("tenant_id".into(), JsonValue::String(t.into()));
        }
        sign_jwt_hs256(None, &claims, secret.as_bytes())
    };

    // 2. [P0]: "admin" NOT in `admin_roles` cannot escalate without allowlist!
    let tok_unlisted_admin = mint("u_fake_admin", "admin", None);
    assert!(
        db.authenticate_http_bearer(Some(&tok_unlisted_admin)).is_err(),
        "Audit #2b: unlisted 'admin' role without tenant MUST fail closed!"
    );

    // Unknown IdP role WITH tenant -> auto-provisioned strictly read-only (`can_write == false`)
    // AND tenant RLS scoped to `table_name: "*"` protecting user-created SQL tables!
    let tok_unknown_ro = mint("u_idp_group", "idp_group_uuid_999", Some("alpha"));
    let p_ro = db
        .authenticate_http_bearer(Some(&tok_unknown_ro))
        .expect("tenant-scoped unknown OIDC role authenticates as read-only");
    assert!(!p_ro.is_admin);
    assert!(
        !p_ro.can_write,
        "Audit #2b: unknown OIDC role MUST default strictly read-only!"
    );
    let ro_role = p_ro.resolved_role.as_deref().expect("scoped role name");
    let notes_res = db
        .query_as_role("SELECT id, secret FROM tenant_notes ORDER BY id", Some(ro_role))
        .expect("tenant query on user table");
    assert_eq!(notes_res.rows.len(), 1);
    assert_eq!(notes_res.rows[0][0].as_str(), Some("n1"));
    assert_eq!(notes_res.rows[0][1].as_str(), Some("alpha_secret"));

    let global_res = db
        .query_as_role("SELECT id FROM global_secrets", Some(ro_role))
        .expect("tenant query on unscoped user table");
    assert!(
        global_res.rows.is_empty(),
        "Audit #2b: `table_name: '*'` RLS MUST hide user tables lacking tenant column!"
    );

    // Explicitly allowlisted `write_roles` gets `can_write: true` (still non-admin & tenant-scoped)
    let tok_writer = mint("u_writer", "ingestor", Some("alpha"));
    let p_rw = db
        .authenticate_http_bearer(Some(&tok_writer))
        .expect("allowlisted write_role");
    assert!(!p_rw.is_admin);
    assert!(p_rw.can_write);

    // Explicitly allowlisted `admin_roles` (no tenant) gets full admin
    let tok_admin = mint("u_admin", "platform_admin", None);
    let p_adm = db
        .authenticate_http_bearer(Some(&tok_admin))
        .expect("allowlisted admin_role");
    assert!(p_adm.is_admin);
    assert!(p_adm.can_write);

    // 3. [P0]: `rotate_kms_key` MUST fail closed when no KMS provider is configured!
    let rot_err = db.rotate_kms_key("admin");
    assert!(
        rot_err.is_err(),
        "Audit #3a: rotate_kms_key MUST fail closed when kms_envelope_manager() is None!"
    );
    assert!(
        db.kms_envelope_manager().is_none(),
        "Audit #3a: rotate_kms_key MUST NOT create an ephemeral RAM master key!"
    );

    // 4. Perf: HTTP read-only SELECT uses buffered hash-chained audit logging while mutations
    // keep sync fsync — verify chain integrity (`valid == true`) with both events present!
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn http");
    let auth_hdr = format!("Bearer {tok_admin}");
    let (st_sel, _) = http_call_headers(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Authorization", auth_hdr.as_str())],
        Some(br#"{"query":"SELECT COUNT(*) FROM spans"}"#),
    );
    assert_eq!(st_sel, 200);
    let (st_del, _) = http_call_headers(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Authorization", auth_hdr.as_str())],
        Some(br#"{"query":"DELETE FROM spans WHERE user_id = 'nonexistent'"}"#),
    );
    assert_eq!(st_del, 200);

    let report = db.audit_logger().verify_chain().expect("verify audit chain");
    assert!(
        report.valid,
        "SIEM hash chain MUST verify valid after buffered SELECT + sync DELETE"
    );
    let q_logs = db
        .audit_logger()
        .query_logs(50, Some("sql.query"))
        .expect("query audit logs");
    assert!(
        q_logs.iter().any(|e| e.resource.contains("SELECT COUNT")),
        "buffered SELECT audit event must be persisted in chain"
    );
    assert!(
        q_logs.iter().any(|e| e.resource.contains("DELETE FROM spans")),
        "sync DELETE audit event must be persisted in chain"
    );

    drop(srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

// ── Test 6: Wave 3 Distributed Shuffle Tenant RBAC/RLS & Orphan-Score Isolation ──────────────

#[test]
fn test_06_wave3_distributed_shuffle_tenant_rbac_rls_and_orphan_isolation() {
    let base = make_temp_dir("t6_wave3_shuffle_rls");
    let base_ns = now_unix_nanos();

    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);

    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(base.join(format!("shard_{sid}")));
        cfg.node_id = format!("shard-{sid}");
        cfg.api_keys = vec!["admin_cluster_key".into()];
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open shard db");
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }

    let coord_cfg = CoordinatorConfig::new("127.0.0.1:0").with_api_keys(&[
        "admin_cluster_key".to_string(),
        "key_tenant_a".to_string(),
        "key_tenant_b".to_string(),
    ]);
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coord");

    // Ingest multi-tenant spans + cross-shard scores:
    // - `proj_a` user `alice`: $4 on Shard 0 + $7 on Shard 1 ($11 total > $10) + score on Shard 1
    // - `proj_b` user `bob`: $50 on Shard 0 + ORPHAN score on Shard 1 (spans on Shard 0!)
    // - Mixed-tenant trace `t_mixed` on Shard 0 with 1 `proj_a` span + 1 `proj_b` span
    let tid_alice_0 = TraceId::new_random();
    let sid_alice_0 = SpanId::new_random();
    let tid_alice_1 = TraceId::new_random();
    let tid_bob_0 = TraceId::new_random();
    let tid_mixed = TraceId::new_random();

    let make_tenant_span = |tid: TraceId, sid: SpanId, uid: &str, proj: &str, cost: f64| -> Span {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".into(), JsonValue::String(proj.into()));
        Span {
            trace_id: tid,
            span_id: sid,
            name: format!("span_{uid}_{proj}"),
            kind: SpanKind::Llm,
            model: "claude-4".into(),
            user_id: uid.into(),
            conversation_id: format!("conv_{uid}"),
            start_ns: base_ns,
            end_ns: base_ns + 1_000,
            cost_usd: cost,
            status: SpanStatus::Ok,
            attributes: attrs,
            ..Span::default()
        }
    };

    dbs[0]
        .ingest_spans(vec![
            make_tenant_span(tid_alice_0, sid_alice_0, "alice", "proj_a", 4.0),
            make_tenant_span(tid_bob_0, SpanId::new_random(), "bob", "proj_b", 50.0),
            make_tenant_span(tid_mixed, SpanId::new_random(), "mixed_a", "proj_a", 1.0),
            make_tenant_span(tid_mixed, SpanId::new_random(), "mixed_b", "proj_b", 1.0),
        ])
        .unwrap();
    dbs[0].flush().unwrap();

    dbs[1]
        .ingest_spans(vec![make_tenant_span(
            tid_alice_1,
            SpanId::new_random(),
            "alice",
            "proj_a",
            7.0,
        )])
        .unwrap();
    dbs[1]
        .put_score(EvalScore {
            score_id: "sc_alice_1".into(),
            trace_id: tid_alice_1,
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(0.95),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            rationale: String::new(),
            created_ns: base_ns + 100,
            version_ns: base_ns + 100,
        })
        .unwrap();
    // Orphan score for `proj_b`'s trace `tid_bob_0` placed on Shard 1 (spans live on Shard 0!)
    dbs[1]
        .put_score(EvalScore {
            score_id: "sc_bob_orphan".into(),
            trace_id: tid_bob_0,
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(0.11),
            value_bool: Some(false),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            rationale: String::new(),
            created_ns: base_ns + 200,
            version_ns: base_ns + 200,
        })
        .unwrap();
    dbs[1].flush().unwrap();

    // Provision RBAC roles + RLS policies identically across both shards!
    let sid_alice_0_hex = sid_alice_0.to_hex();
    for db in &dbs {
        for (rname, akey, proj) in [
            ("tenant_a", "key_tenant_a", "proj_a"),
            ("tenant_b", "key_tenant_b", "proj_b"),
        ] {
            db.create_role(RoleDef {
                role_name: rname.into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: Some(akey.into()),
                created_ns: base_ns,
            })
            .unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("rls_{rname}"),
                table_name: "*".into(),
                role_name: rname.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: base_ns,
            })
            .unwrap();
        }
        // Uncompilable `span_id` RLS policy
        db.create_role(RoleDef {
            role_name: "span_id_rls".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_span_id_rls".into()),
            created_ns: base_ns,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_span_id".into(),
            table_name: "spans".into(),
            role_name: "span_id_rls".into(),
            filter_column: "span_id".into(),
            filter_value: sid_alice_0_hex.clone(),
            created_ns: base_ns,
        })
        .unwrap();
        // Unknown column entity RLS policy (must fail closed, NOT `_ => true`!)
        db.create_role(RoleDef {
            role_name: "bad_entity_rls".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_bad_entity".into()),
            created_ns: base_ns,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_bad_ent".into(),
            table_name: "users".into(),
            role_name: "bad_entity_rls".into(),
            filter_column: "nonexistent_tenant_col".into(),
            filter_value: "alpha".into(),
            created_ns: base_ns,
        })
        .unwrap();
        // Memories-only role (`extract_trace_entity_lookup` must enforce `allowed_tables`!)
        let mut only_mem = HashSet::new();
        only_mem.insert("memories".to_string());
        db.create_role(RoleDef {
            role_name: "memories_only".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: only_mem,
            api_key: Some("key_mem_only".into()),
            created_ns: base_ns,
        })
        .unwrap();
    }

    // (a) Non-admin `tenant_a` runs cross-shard `users` post-merge WHERE & cross-shard JOIN via Coordinator!
    let q_users = br#"{"query":"SELECT user_id, cost_usd, avg_score FROM users WHERE cost_usd > 10 ORDER BY user_id"}"#;
    let (st_u, body_u) = http_call_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("X-Api-Key", "key_tenant_a")],
        Some(q_users),
    );
    assert_eq!(
        st_u,
        200,
        "Audit #4a: non-admin tenant cross-shard users shuffle MUST succeed: {}",
        String::from_utf8_lossy(&body_u)
    );
    let ju = json::parse(std::str::from_utf8(&body_u).unwrap()).unwrap();
    let u_rows = ju.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(u_rows.len(), 1, "tenant_a must ONLY see alice ($11), never bob ($50)!");
    assert_eq!(u_rows[0].get("user_id").and_then(|v| v.as_str()), Some("alice"));
    assert!((u_rows[0].get("cost_usd").and_then(|v| v.as_f64()).unwrap() - 11.0).abs() < 1e-6);
    assert!((u_rows[0].get("avg_score").and_then(|v| v.as_f64()).unwrap() - 0.95).abs() < 1e-6);

    let q_join = br#"{"query":"SELECT s.user_id, sc.score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id ORDER BY s.user_id"}"#;
    let (st_j, body_j) = http_call_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &[("X-Api-Key", "key_tenant_a")],
        Some(q_join),
    );
    assert_eq!(
        st_j,
        200,
        "Audit #4a: non-admin tenant cross-shard JOIN shuffle MUST succeed: {}",
        String::from_utf8_lossy(&body_j)
    );
    let jj = json::parse(std::str::from_utf8(&body_j).unwrap()).unwrap();
    let j_rows = jj.get("rows").and_then(|v| v.as_array()).unwrap();
    assert_eq!(j_rows.len(), 1, "tenant_a JOIN must only return alice's score");
    assert_eq!(j_rows[0].get("user_id").and_then(|v| v.as_str()), Some("alice"));

    // (b) Uncompilable `span_id` RLS policy falls back to exact row-level RLS (NO bypass!)
    let (s_cols, s_rows) =
        extract_entity_shuffle_accumulators(&dbs[0], "users", &[], Some("span_id_rls"))
            .expect("span_id RLS row-level fallback");
    let key_i = s_cols.iter().position(|c| c == "entity_key").unwrap();
    let keys: Vec<&str> = s_rows
        .iter()
        .filter_map(|r| r[key_i].as_str().filter(|s| !s.is_empty()))
        .collect();
    assert_eq!(
        keys,
        vec!["alice"],
        "Audit #4b: uncompilable span_id RLS MUST only return exact matching span's user!"
    );

    // (c) Unknown entity_rls column MUST fail closed (`_ => false`), returning 0 rows!
    let (_, bad_rows) =
        extract_entity_shuffle_accumulators(&dbs[0], "users", &[], Some("bad_entity_rls"))
            .expect("unknown entity_rls");
    assert!(
        bad_rows.is_empty(),
        "Audit #4c: unknown entity_rls filter_column MUST fail closed with 0 rows!"
    );

    // (d) Orphan scores on Shard 1 MUST NOT be emitted under tenant RLS!
    let (o_cols, o_rows) =
        extract_entity_shuffle_accumulators(&dbs[1], "users", &[], Some("tenant_a"))
            .expect("tenant_a accumulators on shard 1");
    let orphan_i = o_cols.iter().position(|c| c == "orphan_trace_id").unwrap();
    let leaked_orphans: Vec<&str> = o_rows
        .iter()
        .filter_map(|r| r[orphan_i].as_str().filter(|s| !s.is_empty()))
        .collect();
    assert!(
        leaked_orphans.is_empty(),
        "Audit #4d: orphan scores MUST NOT leak under tenant RLS (got {leaked_orphans:?})!"
    );

    // (e) `extract_trace_entity_lookup` enforces `allowed_tables` AND excludes mixed-tenant traces!
    let t_mixed_hex = tid_mixed.to_hex();
    let t_alice0_hex = tid_alice_0.to_hex();
    let denied = extract_trace_entity_lookup(
        &dbs[0],
        std::slice::from_ref(&t_alice0_hex),
        Some("memories_only"),
    );
    assert!(
        denied.is_err(),
        "Audit #4e: memories_only role MUST be denied on trace_entity_lookup!"
    );

    let (_, lookup_rows) = extract_trace_entity_lookup(
        &dbs[0],
        &[t_mixed_hex.clone(), t_alice0_hex.clone()],
        Some("tenant_a"),
    )
    .expect("tenant_a trace_entity_lookup");
    assert_eq!(
        lookup_rows.len(),
        1,
        "Audit #4e: mixed-tenant trace MUST be excluded from trace_entity_lookup!"
    );
    assert_eq!(lookup_rows[0][0].as_str(), Some(t_alice0_hex.as_str()));
    assert_eq!(lookup_rows[0][1].as_str(), Some("alice"));

    coord.stop();
    drop(servers);
    drop(dbs);
    let _ = fs::remove_dir_all(&base);
}

// ── Test 7: Wave 3 `.tdv` Export Pagination, Cold/Tape Archival & Catalog ────────────────────

#[test]
fn test_07_wave3_tdv_export_pagination_cold_tape_archival_and_catalog_masking() {
    let base = make_temp_dir("t7_wave3_tdv_export_archival_catalog");
    let base_ns = now_unix_nanos();

    // ── Part A: `export_hydrated_spans_page` pagination across `.tdv` holes
    //           + `attribute_catalog` + `read_analytical_projections` `.tdv` masking ──
    {
        let mut cfg = DbConfig::new(base.join("part_a"));
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = 10_000;
        let db = TrajectDb::open(cfg).expect("open part_a db");

        // Flush Segment 0 (200 spans: 40 `gdpr_victim` + 160 `live_user`)
        let mut seg0 = Vec::with_capacity(200);
        for i in 0..200usize {
            let is_victim = i % 5 == 0; // exact 40 deleted rows scattered in Seg 0!
            let mut attrs = BTreeMap::new();
            if is_victim {
                attrs.insert("gdpr_only_attr".into(), JsonValue::Float(999_999.0));
                attrs.insert("shared_metric".into(), JsonValue::Float(1_000.0));
            } else {
                attrs.insert("shared_metric".into(), JsonValue::Float((i % 10 + 1) as f64));
            }
            seg0.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("seg0_{i}"),
                kind: SpanKind::Llm,
                user_id: if is_victim {
                    "gdpr_victim".into()
                } else {
                    "live_user".into()
                },
                start_ns: base_ns + i as u64,
                end_ns: base_ns + i as u64 + 10,
                attributes: attrs,
                ..Span::default()
            });
        }
        db.ingest_spans(seg0).unwrap();
        db.flush().unwrap();

        // Flush Segment 1 (200 live spans)
        let mut seg1 = Vec::with_capacity(200);
        for i in 0..200usize {
            let mut attrs = BTreeMap::new();
            attrs.insert("shared_metric".into(), JsonValue::Float(5.0));
            seg1.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("seg1_{i}"),
                kind: SpanKind::Llm,
                user_id: "live_user".into(),
                start_ns: base_ns + 1_000 + i as u64,
                end_ns: base_ns + 1_000 + i as u64 + 10,
                attributes: attrs,
                ..Span::default()
            });
        }
        db.ingest_spans(seg1).unwrap();
        db.flush().unwrap();

        // Keep 50 live spans in memtable (total live after delete = 160 + 200 + 50 = 410!)
        let mut mem = Vec::with_capacity(50);
        for i in 0..50usize {
            mem.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("mem_{i}"),
                kind: SpanKind::Llm,
                user_id: "live_user".into(),
                start_ns: base_ns + 2_000 + i as u64,
                end_ns: base_ns + 2_000 + i as u64 + 10,
                ..Span::default()
            });
        }
        db.ingest_spans(mem).unwrap();

        // Local `.tdv` delete 40 victim rows from Segment 0
        let del = db
            .query("DELETE FROM spans WHERE user_id = 'gdpr_victim'")
            .unwrap();
        assert_eq!(del.rows[0][1].as_i64(), Some(40));

        // Paginate with limit = 200 -> MUST return 200, 200, 10 (total 410, 0 deleted, 0 dup!)
        let p1 = db.export_hydrated_spans_page(0, 200).unwrap();
        assert_eq!(
            p1.len(),
            200,
            "Audit #7: page 1 must fill full 200 live rows across Seg 0 (.tdv) + Seg 1!"
        );
        let p2 = db.export_hydrated_spans_page(200, 200).unwrap();
        assert_eq!(
            p2.len(),
            200,
            "Audit #7: page 2 must fill full 200 live rows across Seg 1 + memtable!"
        );
        let p3 = db.export_hydrated_spans_page(400, 200).unwrap();
        assert_eq!(p3.len(), 10, "Audit #7: page 3 must return final 10 live rows!");

        let mut all_ids: HashSet<(TraceId, SpanId)> = HashSet::new();
        for sp in p1.iter().chain(p2.iter()).chain(p3.iter()) {
            assert_ne!(sp.user_id, "gdpr_victim", "deleted span leaked in export");
            assert!(
                all_ids.insert((sp.trace_id, sp.span_id)),
                "duplicate span returned across export pages"
            );
        }
        assert_eq!(all_ids.len(), 410);

        // Non-RLS `attribute_catalog` MUST exclude `.tdv`-deleted keys & max values!
        let cat = db
            .query("SELECT attr_key, non_null_rows, max_num FROM attribute_catalog")
            .unwrap();
        let cat_map: HashMap<String, (i64, Option<f64>)> = cat
            .rows
            .iter()
            .map(|r| {
                (
                    r[0].as_str().unwrap().to_string(),
                    (r[1].as_i64().unwrap(), r[2].as_f64()),
                )
            })
            .collect();
        assert!(
            !cat_map.contains_key("gdpr_only_attr"),
            "Audit #13: deleted-only attribute MUST NOT appear in attribute_catalog!"
        );
        let (cnt, mx) = cat_map.get("shared_metric").copied().expect("shared_metric present");
        assert_eq!(cnt, 360, "shared_metric non_null_rows must exclude 40 deleted rows");
        assert!(
            mx.unwrap_or(9999.0) <= 10.0,
            "Audit #13: attribute_catalog max_num must exclude deleted row's 1000.0 (got {mx:?})"
        );

        // `read_analytical_projections()` MUST exclude `.tdv`-deleted rows!
        let (projs, mem_spans) = db.read_analytical_projections().unwrap();
        let seg_proj_rows: usize = projs.iter().map(|p| p.trace_ids.len()).sum();
        assert_eq!(
            seg_proj_rows + mem_spans.len(),
            410,
            "Audit #13: read_analytical_projections must return exact 410 live rows"
        );
        for p in &projs {
            assert!(
                !p.user_ids.iter().any(|u| u == "gdpr_victim"),
                "Audit #13: deleted user_id leaked into AnalyticalProjection!"
            );
        }
    }

    // ── Part B: `apply_retention` Cold S3 & ArchiveTape reclaim `.tdv` & skip 0-live segs! ──
    {
        let mut cfg = DbConfig::new(base.join("part_b_cold"));
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = 10_000;
        let db = TrajectDb::open(cfg).expect("open part_b_cold db");

        let old_ns = 1_000_000_000u64; // T = 1s
        let future_ns = old_ns + 40 * 86_400 * 1_000_000_000u64; // +40 days -> Cold!

        // Seg A: 100 spans (30 `gdpr_victim` + 70 `survivor`)
        let mut seg_a = Vec::with_capacity(100);
        for i in 0..100usize {
            seg_a.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("cold_a_{i}"),
                kind: SpanKind::Llm,
                user_id: if i < 30 { "gdpr_victim".into() } else { "survivor".into() },
                start_ns: old_ns + i as u64,
                end_ns: old_ns + i as u64 + 5,
                ..Span::default()
            });
        }
        db.ingest_spans(seg_a).unwrap();
        db.flush().unwrap();

        // Seg B: 50 spans, ALL `gdpr_victim` (0 live after delete -> must NEVER upload!)
        let mut seg_b = Vec::with_capacity(50);
        for i in 0..50usize {
            seg_b.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("cold_b_{i}"),
                kind: SpanKind::Llm,
                user_id: "gdpr_victim".into(),
                start_ns: old_ns + i as u64,
                end_ns: old_ns + i as u64 + 5,
                ..Span::default()
            });
        }
        db.ingest_spans(seg_b).unwrap();
        db.flush().unwrap();

        let del = db
            .query("DELETE FROM spans WHERE user_id = 'gdpr_victim'")
            .unwrap();
        assert_eq!(del.rows[0][1].as_i64(), Some(80));

        let cold_dir = base.join("cold_store");
        let cold_store = LocalFsObjectStore::new(&cold_dir).unwrap();
        let pol = RetentionPolicy {
            warm_after_secs: Some(7 * 86_400),
            cold_after_secs: Some(30 * 86_400),
            tape_after_secs: Some(180 * 86_400),
            expire_after_secs: Some(365 * 86_400),
            ..RetentionPolicy::default()
        };
        db.set_retention_policy(pol).unwrap();

        db.apply_retention(Some(&cold_store), None, Some(future_ns))
            .expect("apply Cold retention");

        let cold_keys = cold_store.list("cold/").unwrap();
        assert_eq!(
            cold_keys.len(),
            1,
            "Audit #8b: only the 1 non-empty reclaimed segment must be uploaded to Cold store (got {cold_keys:?})"
        );
        let uploaded_bytes = cold_store.get(&cold_keys[0]).unwrap();
        let tmp_cold = base.join("verify_cold.tseg");
        fs::write(&tmp_cold, &uploaded_bytes).unwrap();
        let opened = ColumnarSegment::open(&tmp_cold).unwrap();
        let cold_spans = opened.read_all_spans().unwrap();
        assert_eq!(cold_spans.len(), 70, "Cold .tseg must contain exact 70 live spans");
        assert!(
            !cold_spans.iter().any(|s| s.user_id == "gdpr_victim"),
            "Audit #8b: deleted GDPR rows MUST NEVER resurrect in Cold S3 .tseg!"
        );
    }

    // ArchiveTape `.ttape` verification
    {
        let mut cfg = DbConfig::new(base.join("part_b_tape"));
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        cfg.span_memtable_flush_rows = 10_000;
        let db = TrajectDb::open(cfg).expect("open part_b_tape db");

        let old_ns = 1_000_000_000u64;
        let tape_future_ns = old_ns + 200 * 86_400 * 1_000_000_000u64; // +200 days -> ArchiveTape!

        let mut spans = Vec::with_capacity(60);
        for i in 0..60usize {
            spans.push(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("tape_{i}"),
                kind: SpanKind::Llm,
                user_id: if i < 20 { "gdpr_victim".into() } else { "survivor".into() },
                start_ns: old_ns + i as u64,
                end_ns: old_ns + i as u64 + 5,
                ..Span::default()
            });
        }
        db.ingest_spans(spans).unwrap();
        db.flush().unwrap();
        let del = db
            .query("DELETE FROM spans WHERE user_id = 'gdpr_victim'")
            .unwrap();
        assert_eq!(del.rows[0][1].as_i64(), Some(20));

        let tape_dir = base.join("tapes");
        fs::create_dir_all(&tape_dir).unwrap();
        db.apply_retention(None, Some(&tape_dir), Some(tape_future_ns))
            .expect("apply ArchiveTape retention");

        let tape_files: Vec<PathBuf> = fs::read_dir(&tape_dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("ttape"))
            .collect();
        assert_eq!(tape_files.len(), 1, "expected 1 .ttape archive written");

        let (rep, entries) = read_and_verify_tape_archive(&tape_files[0]).unwrap();
        assert!(rep.healthy);
        assert_eq!(entries.len(), 1);
        let tmp_tape_seg = base.join("verify_tape.tseg");
        fs::write(&tmp_tape_seg, &entries[0].1).unwrap();
        let opened = ColumnarSegment::open(&tmp_tape_seg).unwrap();
        let tape_spans = opened.read_all_spans().unwrap();
        assert_eq!(tape_spans.len(), 40, "ArchiveTape .tseg must contain exact 40 live spans");
        assert!(
            !tape_spans.iter().any(|s| s.user_id == "gdpr_victim"),
            "Audit #8b: deleted GDPR rows MUST NEVER resurrect in .ttape archive!"
        );
    }

    let _ = fs::remove_dir_all(&base);
}


// ── Cross-shard JOIN full column & alias coverage tests ──────────────────────────────────────

struct TwoShardJoinFixture {
    base: PathBuf,
    dbs: Vec<Arc<TrajectDb>>,
    servers: Vec<trajectdb::server::http::ServerHandle>,
    coord: Option<trajectdb::cluster::coordinator::CoordinatorHandle>,
    coord_addr: String,
    tid1: TraceId,
    sid1: SpanId,
}

impl Drop for TwoShardJoinFixture {
    fn drop(&mut self) {
        if let Some(c) = self.coord.take() {
            c.stop();
        }
        for s in self.servers.drain(..) {
            s.stop();
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn join_cell<'a>(cols: &[String], row: &'a JsonValue, idx: usize) -> &'a JsonValue {
    match row {
        JsonValue::Object(map) => cols
            .get(idx)
            .and_then(|c| map.get(c))
            .unwrap_or(&JsonValue::Null),
        JsonValue::Array(arr) => arr.get(idx).unwrap_or(&JsonValue::Null),
        _ => panic!("expected object or array row, got {row:?}"),
    }
}

fn setup_two_shard_join_fixture(name: &str, api_keys: &[&str]) -> TwoShardJoinFixture {
    let base = make_temp_dir(name);
    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(base.join(format!("shard_{sid}")));
        cfg.node_id = format!("shard-{sid}");
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open shard db"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }

    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
    if !api_keys.is_empty() {
        let keys: Vec<String> = api_keys.iter().map(|s| (*s).to_string()).collect();
        coord_cfg = coord_cfg.with_api_keys(&keys);
    }
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");

    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let mut attrs = BTreeMap::new();
    attrs.insert("input".into(), JsonValue::String("hello".into()));
    attrs.insert("service_name".into(), JsonValue::String("api".into()));
    attrs.insert("plan".into(), JsonValue::String("pro".into()));
    attrs.insert("project_id".into(), JsonValue::String("p1".into()));

    dbs[0]
        .ingest_span(Span {
            trace_id: tid1,
            span_id: sid1,
            name: "op1".into(),
            kind: SpanKind::Llm,
            model: "m1".into(),
            user_id: "u1".into(),
            start_ns: 1_000_000_000,
            end_ns: 3_000_000_000,
            status: SpanStatus::Ok,
            embedding: Some(vec![0.5, 0.25]),
            attributes: attrs,
            ..Span::default()
        })
        .unwrap();
    dbs[0].flush().unwrap();

    let mut mem_attrs = BTreeMap::new();
    mem_attrs.insert("project_id".into(), JsonValue::String("p1".into()));
    dbs[1]
        .put_memory(MemoryRecord {
            memory_id: "mem_u1".into(),
            tier: MemoryTier::Episodic,
            user_id: "u1".into(),
            agent_name: "agent1".into(),
            conversation_id: "conv1".into(),
            content: "remembered".into(),
            edges: Vec::new(),
            salience: 0.8,
            confidence: 0.9,
            source_trace_id: Some(tid1),
            source_span_id: Some(sid1),
            valid_from_ns: 1_000_000_000,
            valid_until_ns: None,
            recorded_ns: 1_000_000_000,
            superseded_by: None,
            tags: Vec::new(),
            attributes: mem_attrs,
        })
        .unwrap();
    dbs[1].flush().unwrap();

    let coord_addr = coord.addr.clone();
    TwoShardJoinFixture {
        base,
        dbs,
        servers,
        coord: Some(coord),
        coord_addr,
        tid1,
        sid1,
    }
}

fn coord_sql(addr: &str, sql: &str, headers: &[(&str, &str)]) -> (Vec<String>, Vec<JsonValue>) {
    let mut req_obj = BTreeMap::new();
    req_obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(req_obj).to_canonical_string().into_bytes();
    let (st, resp) = http_call_headers(addr, "POST", "/api/v1/query", headers, Some(&body));
    assert_eq!(
        st,
        200,
        "coordinator SQL failed ({st}) for `{sql}`: {}",
        String::from_utf8_lossy(&resp)
    );
    let doc = json::parse(std::str::from_utf8(&resp).unwrap()).unwrap();
    extract_cols_rows(&doc)
}

#[test]
fn cluster_join_span_columns() {
    let fx = setup_two_shard_join_fixture("join_span_cols", &[]);
    let (cols, rows) = coord_sql(
        &fx.coord_addr,
        "SELECT s.input_text, s.start_time, s.latency_ms, s.service_name, s.embedding FROM spans s JOIN memories m ON s.user_id = m.user_id",
        &[],
    );
    assert_eq!(rows.len(), 1, "expected 1 joined row, got {rows:?}");
    assert_eq!(join_cell(&cols, &rows[0], 0), &JsonValue::String("hello".into()));
    assert_eq!(join_cell(&cols, &rows[0], 1), &JsonValue::Int(1_000_000_000));
    assert_eq!(
        join_cell(&cols, &rows[0], 2).as_f64(),
        Some(2000.0),
        "expected latency_ms = 2000, got {:?}",
        join_cell(&cols, &rows[0], 2)
    );
    assert_eq!(join_cell(&cols, &rows[0], 3), &JsonValue::String("api".into()));
    assert_eq!(
        join_cell(&cols, &rows[0], 4),
        &JsonValue::Array(vec![JsonValue::Float(0.5), JsonValue::Float(0.25)])
    );

    let (cols2, rows2) = coord_sql(
        &fx.coord_addr,
        "SELECT s.span_id FROM spans s JOIN memories m ON s.user_id = m.user_id WHERE s.latency_ms > 1000",
        &[],
    );
    assert_eq!(rows2.len(), 1, "WHERE s.latency_ms > 1000 must return 1 row");
    assert_eq!(
        join_cell(&cols2, &rows2[0], 0),
        &JsonValue::String(fx.sid1.to_hex())
    );

    // Non-aggregated spans JOIN scores over 2 shards must also preserve aliases & input_text.
    fx.dbs[1]
        .put_score(EvalScore {
            score_id: "sc_join_1".into(),
            trace_id: fx.tid1,
            span_id: Some(fx.sid1),
            name: "accuracy".into(),
            value_num: Some(0.875),
            value_bool: None,
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            rationale: String::new(),
            created_ns: 1_000_000_000,
            version_ns: 1_000_000_000,
        })
        .unwrap();
    fx.dbs[1].flush().unwrap();

    let (cols3, rows3) = coord_sql(
        &fx.coord_addr,
        "SELECT s.span_id, s.start_time, s.latency_ms, s.input_text, sc.score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id",
        &[],
    );
    assert_eq!(rows3.len(), 1, "spans JOIN scores must return 1 row");
    assert_eq!(join_cell(&cols3, &rows3[0], 0), &JsonValue::String(fx.sid1.to_hex()));
    assert_eq!(join_cell(&cols3, &rows3[0], 1), &JsonValue::Int(1_000_000_000));
    assert_eq!(join_cell(&cols3, &rows3[0], 2).as_f64(), Some(2000.0));
    assert_eq!(join_cell(&cols3, &rows3[0], 3), &JsonValue::String("hello".into()));
    assert_eq!(join_cell(&cols3, &rows3[0], 4).as_f64(), Some(0.875));

    let (cols4, rows4) = coord_sql(
        &fx.coord_addr,
        "SELECT s.span_id, s.start_time, s.latency_ms, s.input_text, sc.score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id WHERE s.latency_ms > 0",
        &[],
    );
    assert_eq!(rows4.len(), 1, "spans JOIN scores WHERE s.latency_ms > 0 must return 1 row");
    assert_eq!(join_cell(&cols4, &rows4[0], 0), &JsonValue::String(fx.sid1.to_hex()));
    assert_eq!(join_cell(&cols4, &rows4[0], 3), &JsonValue::String("hello".into()));
    assert_eq!(join_cell(&cols4, &rows4[0], 4).as_f64(), Some(0.875));
}

#[test]
fn cluster_join_added_column() {
    let fx = setup_two_shard_join_fixture("join_added_col", &[]);
    for db in &fx.dbs {
        db.query("ALTER TABLE spans ADD COLUMN cc Int64 DEFAULT 7")
            .unwrap();
    }
    let (cols, rows) = coord_sql(
        &fx.coord_addr,
        "SELECT s.cc FROM spans s JOIN memories m ON s.user_id = m.user_id",
        &[],
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(join_cell(&cols, &rows[0], 0), &JsonValue::Int(7));
}

#[test]
fn cluster_join_traces_columns() {
    let fx = setup_two_shard_join_fixture("join_traces_cols", &[]);
    let (cols1, rows1) = coord_sql(
        &fx.coord_addr,
        "SELECT t.project_id, t.critical_path_ms FROM traces t JOIN memories m ON t.user_id = m.user_id WHERE t.attributes->'plan' = 'pro'",
        &[],
    );
    assert_eq!(rows1.len(), 1, "expected 1 trace row matching attributes->plan = pro");
    assert_eq!(join_cell(&cols1, &rows1[0], 0), &JsonValue::String("p1".into()));
    assert_eq!(join_cell(&cols1, &rows1[0], 1).as_f64(), Some(2000.0));

    let (cols2, rows2) = coord_sql(
        &fx.coord_addr,
        "SELECT t.project_id, t.max_depth FROM traces t JOIN memories m ON t.user_id = m.user_id",
        &[],
    );
    assert_eq!(rows2.len(), 1);
    assert_eq!(join_cell(&cols2, &rows2[0], 0), &JsonValue::String("p1".into()));
    assert_eq!(join_cell(&cols2, &rows2[0], 1), &JsonValue::Int(0));
}

#[test]
fn cluster_join_wildcard_with_extra_columns() {
    let fx = setup_two_shard_join_fixture("join_wildcard_extra", &[]);
    let (base_cols, base_rows) = coord_sql(
        &fx.coord_addr,
        "SELECT s.* FROM spans s JOIN memories m ON s.user_id = m.user_id",
        &[],
    );
    assert_eq!(base_rows.len(), 1);

    let (where_cols, where_rows) = coord_sql(
        &fx.coord_addr,
        "SELECT s.* FROM spans s JOIN memories m ON s.user_id = m.user_id WHERE s.input_text = 'hello'",
        &[],
    );
    assert_eq!(where_rows.len(), 1, "WHERE s.input_text = 'hello' must return 1 row");
    assert_eq!(
        where_cols, base_cols,
        "extra column used only in WHERE must not change SELECT s.* column list"
    );

    let (cte_cols, cte_rows) = coord_sql(
        &fx.coord_addr,
        "WITH c AS (SELECT * FROM spans) SELECT c.embedding FROM c JOIN memories m ON c.user_id = m.user_id",
        &[],
    );
    assert_eq!(cte_rows.len(), 1);
    assert_eq!(
        join_cell(&cte_cols, &cte_rows[0], 0),
        &JsonValue::Array(vec![JsonValue::Float(0.5), JsonValue::Float(0.25)])
    );
}

#[test]
fn cluster_join_hidden_bare_names() {
    let fx = setup_two_shard_join_fixture("join_hidden_names", &[]);
    fx.dbs[1]
        .put_score(EvalScore {
            score_id: "sc_meta_1".into(),
            trace_id: fx.tid1,
            span_id: Some(fx.sid1),
            name: "quality".into(),
            value_num: Some(0.95),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            rationale: r#"{"target_type":"span"}"#.into(),
            created_ns: 1_000_000_000,
            version_ns: 1_000_000_000,
        })
        .unwrap();
    fx.dbs[1]
        .put_voice_session(trajectdb::multimodal::voice::VoiceSession {
            session_id: "vs_1".into(),
            trace_id: fx.tid1,
            user_id: "u1".into(),
            ..trajectdb::multimodal::voice::VoiceSession::default()
        })
        .unwrap();
    fx.dbs[1].flush().unwrap();

    let (cols1, rows1) = coord_sql(
        &fx.coord_addr,
        "SELECT sc.target_type, project_id FROM scores sc JOIN spans s ON sc.trace_id = s.trace_id",
        &[],
    );
    assert_eq!(rows1.len(), 1);
    assert_eq!(join_cell(&cols1, &rows1[0], 0), &JsonValue::String("span".into()));
    assert_eq!(join_cell(&cols1, &rows1[0], 1), &JsonValue::String("p1".into()));

    let (cols2, rows2) = coord_sql(
        &fx.coord_addr,
        "SELECT model FROM voice_sessions v JOIN spans s ON v.trace_id = s.trace_id",
        &[],
    );
    assert_eq!(rows2.len(), 1);
    assert_eq!(join_cell(&cols2, &rows2[0], 0), &JsonValue::String("m1".into()));
}

#[test]
fn cluster_join_rls_policy_columns() {
    let fx = setup_two_shard_join_fixture("join_rls_cols", &["key_p1"]);

    // Add a second trace/span for project p2 on Shard 0.
    let tid2 = TraceId::new_random();
    let sid2 = SpanId::new_random();
    let mut attrs2 = BTreeMap::new();
    attrs2.insert("input".into(), JsonValue::String("other_input".into()));
    attrs2.insert("service_name".into(), JsonValue::String("api2".into()));
    attrs2.insert("plan".into(), JsonValue::String("pro".into()));
    attrs2.insert("project_id".into(), JsonValue::String("p2".into()));
    fx.dbs[0]
        .ingest_span(Span {
            trace_id: tid2,
            span_id: sid2,
            name: "op2".into(),
            kind: SpanKind::Llm,
            model: "m2".into(),
            user_id: "u1".into(),
            start_ns: 1_000_000_000,
            end_ns: 4_000_000_000,
            status: SpanStatus::Ok,
            embedding: Some(vec![0.9, 0.1]),
            attributes: attrs2,
            ..Span::default()
        })
        .unwrap();
    fx.dbs[0].flush().unwrap();
    let mut mem_attrs_p2 = BTreeMap::new();
    mem_attrs_p2.insert("project_id".into(), JsonValue::String("p2".into()));
    fx.dbs[1]
        .put_memory(MemoryRecord {
            memory_id: "mem_u1_p2".into(),
            tier: MemoryTier::Episodic,
            user_id: "u1".into(),
            agent_name: "agent2".into(),
            conversation_id: "conv2".into(),
            content: "p2_memory".into(),
            edges: Vec::new(),
            salience: 0.8,
            confidence: 0.9,
            source_trace_id: Some(tid2),
            source_span_id: Some(sid2),
            valid_from_ns: 1_000_000_000,
            valid_until_ns: None,
            recorded_ns: 1_000_000_000,
            superseded_by: None,
            tags: Vec::new(),
            attributes: mem_attrs_p2,
        })
        .unwrap();
    fx.dbs[1].flush().unwrap();

    for db in &fx.dbs {
        db.create_role(RoleDef {
            role_name: "role_p1".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some("key_p1".into()),
            created_ns: 1_000_000_000,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_spans_p1".into(),
            table_name: "spans".into(),
            role_name: "role_p1".into(),
            filter_column: "project_id".into(),
            filter_value: "p1".into(),
            created_ns: 1_000_000_000,
        })
        .unwrap();
    }

    let hdrs = [("X-Api-Key", "key_p1")];
    let (cols1, rows1) = coord_sql(
        &fx.coord_addr,
        "SELECT s.input_text, s.start_time, s.latency_ms, s.service_name, s.embedding FROM spans s JOIN memories m ON s.user_id = m.user_id",
        &hdrs,
    );
    assert_eq!(rows1.len(), 1, "RLS role must see only the p1 span row");
    assert_eq!(join_cell(&cols1, &rows1[0], 0), &JsonValue::String("hello".into()));
    assert_eq!(join_cell(&cols1, &rows1[0], 1), &JsonValue::Int(1_000_000_000));
    assert_eq!(join_cell(&cols1, &rows1[0], 2).as_f64(), Some(2000.0));
    assert_eq!(join_cell(&cols1, &rows1[0], 3), &JsonValue::String("api".into()));
    assert_eq!(
        join_cell(&cols1, &rows1[0], 4),
        &JsonValue::Array(vec![JsonValue::Float(0.5), JsonValue::Float(0.25)])
    );

    let (cols2, rows2) = coord_sql(
        &fx.coord_addr,
        "SELECT t.project_id, t.critical_path_ms FROM traces t JOIN memories m ON t.user_id = m.user_id WHERE t.attributes->'plan' = 'pro'",
        &hdrs,
    );
    assert_eq!(rows2.len(), 1, "RLS role must see only the p1 trace row");
    assert_eq!(join_cell(&cols2, &rows2[0], 0), &JsonValue::String("p1".into()));
    assert_eq!(join_cell(&cols2, &rows2[0], 1).as_f64(), Some(2000.0));
}


fn single_node_sql(db: &TrajectDb, sql: &str) -> (Vec<String>, Vec<Vec<JsonValue>>) {
    let res = db
        .query(sql)
        .unwrap_or_else(|e| panic!("single-node query failed for `{sql}`: {e}"));
    (res.columns, res.rows)
}

fn coord_rows_as_vecs(cols: &[String], rows: &[JsonValue]) -> Vec<Vec<JsonValue>> {
    rows.iter()
        .map(|row| {
            (0..cols.len())
                .map(|i| join_cell(cols, row, i).clone())
                .collect()
        })
        .collect()
}

#[test]
fn cluster_join_bare_extra_col_does_not_shadow_other_table() {
    let fx = setup_two_shard_join_fixture("join_bare_no_shadow", &[]);
    let single_dir = make_temp_dir("join_bare_no_shadow_single");
    let mut single_cfg = DbConfig::new(single_dir.clone());
    single_cfg.auto_cost_estimation = false;
    single_cfg.auto_sketch_embeddings = false;
    single_cfg.async_secondary_indexing = false;
    let single_db = TrajectDb::open(single_cfg).unwrap();

    // Replicate span + memory to single-node ground truth DB.
    let mut attrs = BTreeMap::new();
    attrs.insert("input".into(), JsonValue::String("hello".into()));
    attrs.insert("service_name".into(), JsonValue::String("api".into()));
    attrs.insert("plan".into(), JsonValue::String("pro".into()));
    attrs.insert("project_id".into(), JsonValue::String("p1".into()));
    single_db
        .ingest_span(Span {
            trace_id: fx.tid1,
            span_id: fx.sid1,
            name: "op1".into(),
            kind: SpanKind::Llm,
            model: "m1".into(),
            user_id: "u1".into(),
            start_ns: 1_000_000_000,
            end_ns: 3_000_000_000,
            status: SpanStatus::Ok,
            embedding: Some(vec![0.5, 0.25]),
            attributes: attrs,
            ..Span::default()
        })
        .unwrap();

    // Custom table `customers` DDL on both shards + single_db; row lives on Shard 0 (and single_db).
    for db in [&*fx.dbs[0], &*fx.dbs[1], &single_db] {
        db.query("CREATE TABLE customers (id String, created_at Int64)")
            .unwrap();
    }
    fx.dbs[0]
        .query("INSERT INTO customers (id, created_at) VALUES ('item_1', 9999)")
        .unwrap();
    single_db
        .query("INSERT INTO customers (id, created_at) VALUES ('item_1', 9999)")
        .unwrap();

    // Score on Shard 1 with distinct `created_ns = 1234` and `dataset_item_id = 'item_1'`.
    let score = EvalScore {
        score_id: "sc_cust_1".into(),
        trace_id: fx.tid1,
        span_id: Some(fx.sid1),
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        experiment_id: String::new(),
        dataset_item_id: "item_1".into(),
        rationale: "ok".into(),
        created_ns: 1234,
        version_ns: 1234,
    };
    fx.dbs[1].put_score(score.clone()).unwrap();
    single_db.put_score(score).unwrap();

    // Voice session (overlap_ms = 777) on Shard 0 and voice turn (overlap_ms = 222) on Shard 1.
    let vs = trajectdb::multimodal::voice::VoiceSession {
        session_id: "vs_overlap_1".into(),
        trace_id: fx.tid1,
        user_id: "u1".into(),
        overlap_ms: 777,
        ..trajectdb::multimodal::voice::VoiceSession::default()
    };
    let vt = trajectdb::multimodal::voice::VoiceTurn {
        turn_id: "vt_overlap_1".into(),
        session_id: "vs_overlap_1".into(),
        trace_id: fx.tid1,
        user_id: "u1".into(),
        overlap_ms: 222,
        ..trajectdb::multimodal::voice::VoiceTurn::default()
    };
    fx.dbs[0].put_voice_session(vs.clone()).unwrap();
    fx.dbs[1].put_voice_turn(vt.clone()).unwrap();
    single_db.put_voice_session(vs).unwrap();
    single_db.put_voice_turn(vt).unwrap();

    fx.dbs[0].flush().unwrap();
    fx.dbs[1].flush().unwrap();
    single_db.flush().unwrap();

    // 1a. Bare `created_at` in `scores sc JOIN customers c` MUST take `customers.created_at` (9999),
    // NOT `scores.created_at` (1234).
    let (cols1, rows1) = coord_sql(
        &fx.coord_addr,
        "SELECT sc.score_id, created_at FROM scores sc JOIN customers c ON sc.dataset_item_id = c.id",
        &[],
    );
    assert_eq!(rows1.len(), 1);
    assert_eq!(
        join_cell(&cols1, &rows1[0], 0),
        &JsonValue::String("sc_cust_1".into())
    );
    assert_eq!(
        join_cell(&cols1, &rows1[0], 1),
        &JsonValue::Int(9999),
        "bare created_at must come from customers, not scores extra column"
    );

    // 1b. Qualified `sc.created_at` and `c.created_at` both return their respective values, matching single-node.
    let q_both = "SELECT sc.score_id, sc.created_at, c.created_at FROM scores sc JOIN customers c ON sc.dataset_item_id = c.id";
    let (c_both, r_both) = coord_sql(&fx.coord_addr, q_both, &[]);
    let (s_both_c, s_both_r) = single_node_sql(&single_db, q_both);
    assert_eq!(c_both, s_both_c);
    assert_eq!(coord_rows_as_vecs(&c_both, &r_both), s_both_r);

    // 1c. When no other table provides `created_at` (`scores sc JOIN spans s`), bare `created_at`
    // is filled after the final join and matches single-node (`1234`).
    let q_only_score =
        "SELECT sc.score_id, created_at FROM scores sc JOIN spans s ON sc.trace_id = s.trace_id";
    let (c_only, r_only) = coord_sql(&fx.coord_addr, q_only_score, &[]);
    let (s_only_c, s_only_r) = single_node_sql(&single_db, q_only_score);
    assert_eq!(c_only, s_only_c);
    assert_eq!(coord_rows_as_vecs(&c_only, &r_only), s_only_r);
    assert_eq!(join_cell(&c_only, &r_only[0], 1), &JsonValue::Int(1234));

    // 1d. Bare `overlap_ms` in `voice_sessions JOIN voice_turns` MUST take `voice_turns.overlap_ms` (222),
    // NOT `voice_sessions.overlap_ms` (777), while qualified `vs.overlap_ms` returns 777.
    let (cols_v, rows_v) = coord_sql(
        &fx.coord_addr,
        "SELECT overlap_ms, vs.overlap_ms, vt.overlap_ms FROM voice_sessions vs JOIN voice_turns vt ON vs.session_id = vt.session_id",
        &[],
    );
    assert_eq!(rows_v.len(), 1);
    assert_eq!(
        join_cell(&cols_v, &rows_v[0], 0),
        &JsonValue::Int(222),
        "bare overlap_ms must come from voice_turns, not voice_sessions extra column"
    );
    assert_eq!(join_cell(&cols_v, &rows_v[0], 1), &JsonValue::Int(777));
    assert_eq!(join_cell(&cols_v, &rows_v[0], 2), &JsonValue::Int(222));

    let q_v_qual = "SELECT vs.overlap_ms, vt.overlap_ms FROM voice_sessions vs JOIN voice_turns vt ON vs.session_id = vt.session_id";
    let (cvq, rvq) = coord_sql(&fx.coord_addr, q_v_qual, &[]);
    let (svq_c, svq_r) = single_node_sql(&single_db, q_v_qual);
    assert_eq!(cvq, svq_c);
    assert_eq!(coord_rows_as_vecs(&cvq, &rvq), svq_r);

    drop(single_db);
    let _ = fs::remove_dir_all(&single_dir);
}

#[test]
fn cluster_join_having_and_order_by_alias_collision_vs_single_node() {
    let base = make_temp_dir("join_alias_collision");
    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(base.join(format!("shard_{sid}")));
        cfg.node_id = format!("shard-{sid}");
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open shard db"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coordinator");

    let mut single_cfg = DbConfig::new(base.join("single"));
    single_cfg.auto_cost_estimation = false;
    single_cfg.auto_sketch_embeddings = false;
    single_cfg.async_secondary_indexing = false;
    let single_db = TrajectDb::open(single_cfg).unwrap();

    // Two spans with opposite order of `cost_usd` vs `duration_ms`, and token sums above/below 100.
    let sp1 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "fast_expensive".into(),
        kind: SpanKind::Llm,
        model: "m1".into(),
        user_id: "u_big".into(),
        start_ns: 1_000_000_000,
        end_ns: 1_100_000_000, // 100 ms
        input_tokens: 80,
        output_tokens: 50, // total_tokens = 130 > 100
        cost_usd: 10.0,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    let sp2 = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "slow_cheap".into(),
        kind: SpanKind::Llm,
        model: "m1".into(),
        user_id: "u_small".into(),
        start_ns: 1_000_000_000,
        end_ns: 1_500_000_000, // 500 ms
        input_tokens: 10,
        output_tokens: 20, // total_tokens = 30 <= 100
        cost_usd: 1.0,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    dbs[0].ingest_span(sp1.clone()).unwrap();
    dbs[1].ingest_span(sp2.clone()).unwrap();
    single_db.ingest_span(sp1).unwrap();
    single_db.ingest_span(sp2).unwrap();

    for (idx, uid) in ["u_big", "u_small"].iter().enumerate() {
        let mem = MemoryRecord {
            memory_id: format!("mem_{uid}"),
            tier: MemoryTier::Episodic,
            user_id: (*uid).into(),
            agent_name: "a1".into(),
            conversation_id: format!("c_{uid}"),
            content: "note".into(),
            edges: Vec::new(),
            salience: 0.5,
            confidence: 0.9,
            source_trace_id: None,
            source_span_id: None,
            valid_from_ns: 1_000_000_000,
            valid_until_ns: None,
            recorded_ns: 1_000_000_000,
            superseded_by: None,
            tags: Vec::new(),
            attributes: BTreeMap::new(),
        };
        dbs[1 - idx].put_memory(mem.clone()).unwrap();
        single_db.put_memory(mem).unwrap();
    }
    dbs[0].flush().unwrap();
    dbs[1].flush().unwrap();
    single_db.flush().unwrap();

    // 2a. HAVING sum(total_tokens) > 100 with SELECT alias `AS total_tokens` (fixed expected values).
    let q_having = "SELECT s.user_id, sum(s.input_tokens + s.output_tokens) AS total_tokens FROM spans s JOIN memories m ON s.user_id = m.user_id GROUP BY s.user_id HAVING sum(total_tokens) > 100";
    let (ch, rh) = coord_sql(&coord.addr, q_having, &[]);
    assert_eq!(ch, vec!["user_id".to_string(), "total_tokens".to_string()]);
    assert_eq!(
        coord_rows_as_vecs(&ch, &rh),
        vec![vec![JsonValue::String("u_big".into()), JsonValue::Int(130)]],
        "HAVING sum(total_tokens) > 100 must retain base total_tokens on coordinator"
    );

    // 2b. ORDER BY duration_ms + 1 with `s.cost_usd AS duration_ms` (fixed expected values).
    let q_order = "SELECT s.name, s.cost_usd AS duration_ms FROM spans s JOIN memories m ON s.user_id = m.user_id ORDER BY duration_ms + 1";
    let (co, ro) = coord_sql(&coord.addr, q_order, &[]);
    assert_eq!(co, vec!["name".to_string(), "duration_ms".to_string()]);
    assert_eq!(
        coord_rows_as_vecs(&co, &ro),
        vec![
            vec![JsonValue::String("fast_expensive".into()), JsonValue::Float(10.0)],
            vec![JsonValue::String("slow_cheap".into()), JsonValue::Float(1.0)],
        ],
        "ORDER BY duration_ms + 1 must order by base duration_ms (100ms before 500ms), not alias cost_usd"
    );

    // 2c. Single-node regression: HAVING avg_score > 0.5 on `spans JOIN scores` returns matching row.
    let sc_avg = EvalScore {
        score_id: "sc_avg_1".into(),
        trace_id: single_db
            .query("SELECT trace_id FROM spans WHERE user_id = 'u_big'")
            .unwrap()
            .rows[0][0]
            .as_str()
            .and_then(|s| TraceId::from_hex(s).ok())
            .unwrap(),
        span_id: None,
        name: "quality".into(),
        value_num: Some(0.9),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        experiment_id: String::new(),
        dataset_item_id: String::new(),
        rationale: "ok".into(),
        created_ns: 1_000_000_000,
        version_ns: 1_000_000_000,
    };
    single_db.put_score(sc_avg).unwrap();
    single_db.flush().unwrap();
    let (sa_c, sa_r) = single_node_sql(
        &single_db,
        "SELECT s.model, avg(sc.score) AS avg_score FROM spans s JOIN scores sc ON s.trace_id = sc.trace_id GROUP BY s.model HAVING avg_score > 0.5",
    );
    assert_eq!(sa_c, vec!["model".to_string(), "avg_score".to_string()]);
    assert_eq!(sa_r.len(), 1);
    assert_eq!(sa_r[0][0], JsonValue::String("m1".into()));
    assert_eq!(sa_r[0][1].as_f64(), Some(0.9));

    coord.stop();
    for s in servers {
        s.stop();
    }
    drop(single_db);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cluster_join_alter_table_service_name_wildcard_and_cte_vs_single_node() {
    let fx = setup_two_shard_join_fixture("join_alter_svc_name", &[]);
    let single_dir = make_temp_dir("join_alter_svc_name_single");
    let mut single_cfg = DbConfig::new(single_dir.clone());
    single_cfg.auto_cost_estimation = false;
    single_cfg.auto_sketch_embeddings = false;
    single_cfg.async_secondary_indexing = false;
    let single_db = TrajectDb::open(single_cfg).unwrap();

    // Mirror fixture span + memory into single-node ground truth DB.
    let mut attrs = BTreeMap::new();
    attrs.insert("input".into(), JsonValue::String("hello".into()));
    attrs.insert("service_name".into(), JsonValue::String("api".into()));
    attrs.insert("plan".into(), JsonValue::String("pro".into()));
    attrs.insert("project_id".into(), JsonValue::String("p1".into()));
    single_db
        .ingest_span(Span {
            trace_id: fx.tid1,
            span_id: fx.sid1,
            name: "op1".into(),
            kind: SpanKind::Llm,
            model: "m1".into(),
            user_id: "u1".into(),
            start_ns: 1_000_000_000,
            end_ns: 3_000_000_000,
            status: SpanStatus::Ok,
            embedding: Some(vec![0.5, 0.25]),
            attributes: attrs,
            ..Span::default()
        })
        .unwrap();
    let mut mem_attrs = BTreeMap::new();
    mem_attrs.insert("project_id".into(), JsonValue::String("p1".into()));
    single_db
        .put_memory(MemoryRecord {
            memory_id: "mem_u1".into(),
            tier: MemoryTier::Episodic,
            user_id: "u1".into(),
            agent_name: "agent1".into(),
            conversation_id: "conv1".into(),
            content: "remembered".into(),
            edges: Vec::new(),
            salience: 0.8,
            confidence: 0.9,
            source_trace_id: Some(fx.tid1),
            source_span_id: Some(fx.sid1),
            valid_from_ns: 1_000_000_000,
            valid_until_ns: None,
            recorded_ns: 1_000_000_000,
            superseded_by: None,
            tags: Vec::new(),
            attributes: mem_attrs,
        })
        .unwrap();
    single_db.flush().unwrap();

    // Add `service_name` as a real ALTER TABLE column on both shards and single-node.
    for db in [&*fx.dbs[0], &*fx.dbs[1], &single_db] {
        db.query("ALTER TABLE spans ADD COLUMN service_name String DEFAULT ''")
            .unwrap();
    }

    // 3a. SELECT s.* without WHERE includes `service_name = 'api'`.
    let q_base = "SELECT s.* FROM spans s JOIN memories m ON s.user_id = m.user_id";
    let (base_c, base_r) = coord_sql(&fx.coord_addr, q_base, &[]);
    let base_idx = base_c
        .iter()
        .position(|c| c.eq_ignore_ascii_case("service_name"))
        .expect("ALTER TABLE service_name must be present in SELECT s.*");
    assert_eq!(
        join_cell(&base_c, &base_r[0], base_idx),
        &JsonValue::String("api".into())
    );

    // 3b. SELECT s.* WITH WHERE s.service_name = 'api' MUST retain `service_name` in columns & value!
    let q_where =
        "SELECT s.* FROM spans s JOIN memories m ON s.user_id = m.user_id WHERE s.service_name = 'api'";
    let (where_c, where_r) = coord_sql(&fx.coord_addr, q_where, &[]);
    let (s_where_c, s_where_r) = single_node_sql(&single_db, q_where);
    assert_eq!(where_r.len(), 1);
    assert_eq!(
        where_c, base_c,
        "WHERE s.service_name = 'api' must NOT drop ALTER TABLE column service_name from SELECT s.*"
    );
    let where_idx = where_c
        .iter()
        .position(|c| c.eq_ignore_ascii_case("service_name"))
        .expect("service_name must survive WHERE s.service_name = 'api'");
    let s_where_idx = s_where_c
        .iter()
        .position(|c| c.eq_ignore_ascii_case("service_name"))
        .expect("single-node SELECT s.* must include service_name");
    assert_eq!(
        join_cell(&where_c, &where_r[0], where_idx),
        &s_where_r[0][s_where_idx]
    );
    assert_eq!(
        join_cell(&where_c, &where_r[0], where_idx),
        &JsonValue::String("api".into())
    );

    // 3c. CTE `WITH c AS (SELECT * FROM spans) SELECT c.service_name ...` must return 'api' (NOT NULL),
    // matching single-node ground truth!
    let q_cte =
        "WITH c AS (SELECT * FROM spans) SELECT c.service_name FROM c JOIN memories m ON c.user_id = m.user_id";
    let (cte_c, cte_r) = coord_sql(&fx.coord_addr, q_cte, &[]);
    let (s_cte_c, s_cte_r) = single_node_sql(&single_db, q_cte);
    assert_eq!(cte_c, s_cte_c);
    assert_eq!(
        coord_rows_as_vecs(&cte_c, &cte_r),
        s_cte_r,
        "CTE SELECT * over ALTER TABLE spans ADD COLUMN service_name must match single-node"
    );
    assert_eq!(
        join_cell(&cte_c, &cte_r[0], 0),
        &JsonValue::String("api".into())
    );

    drop(single_db);
    let _ = fs::remove_dir_all(&single_dir);
}

#[test]
fn cluster_join_output_column_scoped_avoids_413_vs_single_node() {
    let base = make_temp_dir("join_output_scoped");
    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(base.join(format!("shard_{sid}")));
        cfg.node_id = format!("shard-{sid}");
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open shard db"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }

    // Coordinator with tight 1 MiB fan-in cap: shipping ~1.6 MiB of spans.output_text would 413.
    let mut tight_cfg = CoordinatorConfig::new("127.0.0.1:0");
    tight_cfg.max_fanin_bytes = 1024 * 1024;
    let tight_coord =
        spawn_coordinator_with_config(ring.clone(), tight_cfg).expect("spawn tight coordinator");
    let wide_coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn wide coordinator");

    let mut single_cfg = DbConfig::new(base.join("single"));
    single_cfg.auto_cost_estimation = false;
    single_cfg.auto_sketch_embeddings = false;
    single_cfg.async_secondary_indexing = false;
    let single_db = TrajectDb::open(single_cfg).unwrap();

    // Custom table `docs` DDL on both shards + single_db; row lives on Shard 1 (and single_db).
    for db in [&*dbs[0], &*dbs[1], &single_db] {
        db.query("CREATE TABLE docs (k String, output String)")
            .unwrap();
    }
    dbs[1]
        .query("INSERT INTO docs (k, output) VALUES ('u1', 'doc_output_val')")
        .unwrap();
    single_db
        .query("INSERT INTO docs (k, output) VALUES ('u1', 'doc_output_val')")
        .unwrap();

    // 4 spans x 400 KiB output_text = ~1.6 MiB > 1 MiB fan-in cap.
    let huge_output = "Z".repeat(400 * 1024);
    for i in 0..4u32 {
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("sp_{i}"),
            kind: SpanKind::Llm,
            model: "m1".into(),
            user_id: "u1".into(),
            start_ns: 1_000_000_000 + u64::from(i) * 1000,
            end_ns: 2_000_000_000 + u64::from(i) * 1000,
            output_text: huge_output.clone(),
            status: SpanStatus::Ok,
            ..Span::default()
        };
        dbs[0].ingest_span(sp.clone()).unwrap();
        single_db.ingest_span(sp).unwrap();
    }
    dbs[0].flush().unwrap();
    dbs[1].flush().unwrap();
    single_db.flush().unwrap();

    // 4a. Qualified `d.output` must NOT ship `spans.output_text`, so tight 1 MiB coordinator returns 200
    // and matches single-node ground truth!
    let q_doc_only =
        "SELECT d.output, s.name FROM docs d JOIN spans s ON d.k = s.user_id ORDER BY s.name";
    let (cd, rd) = coord_sql(&tight_coord.addr, q_doc_only, &[]);
    let (sd_c, sd_r) = single_node_sql(&single_db, q_doc_only);
    assert_eq!(cd, sd_c);
    assert_eq!(
        coord_rows_as_vecs(&cd, &rd),
        sd_r,
        "d.output JOIN spans must succeed without shipping spans.output_text and match single-node"
    );
    assert_eq!(rd.len(), 4);

    // 4b. Unqualified `output` in `docs d JOIN spans s` MUST NOT ship `spans.output_text`, so even
    // under the tight 1 MiB fan-in cap it returns HTTP 200 with `docs.output`, matching single-node!
    let q_bare_out =
        "SELECT output, s.name FROM docs d JOIN spans s ON d.k = s.user_id ORDER BY s.name";
    let (cb, rb) = coord_sql(&tight_coord.addr, q_bare_out, &[]);
    let (sb_c, sb_r) = single_node_sql(&single_db, q_bare_out);
    assert_eq!(cb, sb_c);
    assert_eq!(
        coord_rows_as_vecs(&cb, &rb),
        sb_r,
        "bare output in docs JOIN spans must not transfer spans.output_text and must match single-node under 1 MiB cap"
    );

    // 4c. Qualified `s.output` still resolves `spans.output_text` via extra_columns, matching single-node.
    let q_span_out = "SELECT s.name, length(s.output) AS span_out_len, d.output FROM docs d JOIN spans s ON d.k = s.user_id ORDER BY s.name";
    let (cs, rs) = coord_sql(&wide_coord.addr, q_span_out, &[]);
    let (ss_c, ss_r) = single_node_sql(&single_db, q_span_out);
    assert_eq!(cs, ss_c);
    assert_eq!(coord_rows_as_vecs(&cs, &rs), ss_r);
    assert_eq!(join_cell(&cs, &rs[0], 1), &JsonValue::Int(400 * 1024));
    assert_eq!(
        join_cell(&cs, &rs[0], 2),
        &JsonValue::String("doc_output_val".into())
    );

    tight_coord.stop();
    wide_coord.stop();
    for s in servers {
        s.stop();
    }
    drop(single_db);
    let _ = fs::remove_dir_all(&base);
}


#[test]
fn cluster_join_where_select_alias_on_pred_and_span_alias_keys_vs_single_node() {
    let base = make_temp_dir("join_alias_on_keys");
    let mut dbs = Vec::new();
    let mut servers = Vec::new();
    let mut ring = ConsistentHashRing::new(64);
    for sid in 0..2u32 {
        let mut cfg = DbConfig::new(base.join(format!("shard_{sid}")));
        cfg.node_id = format!("shard-{sid}");
        cfg.auto_cost_estimation = false;
        cfg.auto_sketch_embeddings = false;
        cfg.async_secondary_indexing = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open shard db"));
        let srv = spawn_server((*db).clone(), "127.0.0.1:0", 4).expect("spawn shard http");
        ring.add_shard(sid, vec![format!("http://{}", srv.addr)]);
        dbs.push(db);
        servers.push(srv);
    }
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0"))
        .expect("spawn coordinator");

    let mut single_cfg = DbConfig::new(base.join("single"));
    single_cfg.auto_cost_estimation = false;
    single_cfg.auto_sketch_embeddings = false;
    single_cfg.async_secondary_indexing = false;
    let single_db = TrajectDb::open(single_cfg).unwrap();

    for db in [&*dbs[0], &*dbs[1], &single_db] {
        db.query("CREATE TABLE customers (id String, tenant String)")
            .unwrap();
    }
    dbs[0]
        .query("INSERT INTO customers (id, tenant) VALUES ('item_p1', 'p1')")
        .unwrap();
    single_db
        .query("INSERT INTO customers (id, tenant) VALUES ('item_p1', 'p1')")
        .unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let mut attrs = BTreeMap::new();
    attrs.insert("input".into(), JsonValue::String("x".into()));
    let sp = Span {
        trace_id: tid,
        span_id: sid,
        session_id: "sess_1".into(),
        name: "op_x".into(),
        kind: SpanKind::Llm,
        model: "m1".into(),
        user_id: "u1".into(),
        start_ns: 1_000_000_000,
        end_ns: 2_000_000_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    };
    dbs[0].ingest_span(sp.clone()).unwrap();
    single_db.ingest_span(sp).unwrap();

    // Score on Shard 1 with a different project_id in metadata ('p_other') so fetching
    // `scores.project_id` would overrule `c.tenant AS project_id` and return 0 rows!
    let sc = EvalScore {
        score_id: "sc_alias_1".into(),
        trace_id: tid,
        span_id: Some(sid),
        name: "quality".into(),
        value_num: Some(0.95),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        experiment_id: String::new(),
        dataset_item_id: "item_p1".into(),
        rationale: r#"{"project_id":"p_other"}"#.into(),
        created_ns: 1_000_000_000,
        version_ns: 1_000_000_000,
    };
    dbs[1].put_score(sc.clone()).unwrap();
    single_db.put_score(sc).unwrap();

    let mem = MemoryRecord {
        memory_id: "mem_x".into(),
        tier: MemoryTier::Episodic,
        user_id: "u1".into(),
        agent_name: "a1".into(),
        conversation_id: "sess_1".into(),
        content: "hit".into(),
        edges: Vec::new(),
        salience: 0.7,
        confidence: 0.9,
        source_trace_id: Some(tid),
        source_span_id: Some(sid),
        valid_from_ns: 1_000_000_000,
        valid_until_ns: None,
        recorded_ns: 1_000_000_000,
        superseded_by: None,
        tags: Vec::new(),
        attributes: BTreeMap::new(),
    };
    dbs[1].put_memory(mem.clone()).unwrap();
    single_db.put_memory(mem).unwrap();

    dbs[0].flush().unwrap();
    dbs[1].flush().unwrap();
    single_db.flush().unwrap();

    // 1. SELECT alias in WHERE (`c.tenant AS project_id ... WHERE project_id = 'p1'`) must NOT
    //    be overruled by `scores.project_id`, matching single-node.
    let q_where_alias = "SELECT c.id, c.tenant AS project_id FROM customers c JOIN scores sc ON c.id = sc.dataset_item_id WHERE project_id = 'p1'";
    let (c1, r1) = coord_sql(&coord.addr, q_where_alias, &[]);
    let (s1_c, s1_r) = single_node_sql(&single_db, q_where_alias);
    assert_eq!(c1, s1_c);
    assert_eq!(
        coord_rows_as_vecs(&c1, &r1),
        s1_r,
        "WHERE project_id = 'p1' with c.tenant AS project_id must match single-node"
    );
    assert_eq!(r1.len(), 1);

    // 2. Bare extra column in JOIN ON (`ON s.user_id = m.user_id AND input_text = 'x'`) must be
    //    present immediately before ON evaluation and match single-node.
    let q_on_bare = "SELECT s.name, m.content FROM spans s JOIN memories m ON s.user_id = m.user_id AND input_text = 'x'";
    let (c2, r2) = coord_sql(&coord.addr, q_on_bare, &[]);
    let (s2_c, s2_r) = single_node_sql(&single_db, q_on_bare);
    assert_eq!(c2, s2_c);
    assert_eq!(
        coord_rows_as_vecs(&c2, &r2),
        s2_r,
        "JOIN ON ... AND input_text = 'x' must match single-node"
    );
    assert_eq!(r2.len(), 1);

    // 3. Span alias join keys (`s.id = sc.span_id`, `s.end_user_id = m.user_id`,
    //    `s.trace_session_id = m.conversation_id`) must resolve via canonical_span_alias and match single-node.
    for q_alias_key in [
        "SELECT s.name, sc.score_id FROM spans s JOIN scores sc ON s.id = sc.span_id",
        "SELECT s.name, m.memory_id FROM spans s JOIN memories m ON s.end_user_id = m.user_id",
        "SELECT s.name, m.memory_id FROM spans s JOIN memories m ON s.trace_session_id = m.conversation_id",
        "SELECT m.memory_id, s.name FROM memories m JOIN spans s ON m.user_id = s.end_user_id",
    ] {
        let (ca, ra) = coord_sql(&coord.addr, q_alias_key, &[]);
        let (sa_c, sa_r) = single_node_sql(&single_db, q_alias_key);
        assert_eq!(ca, sa_c, "cols mismatch for `{q_alias_key}`");
        assert_eq!(
            coord_rows_as_vecs(&ca, &ra),
            sa_r,
            "rows mismatch for `{q_alias_key}`"
        );
        assert_eq!(ra.len(), 1, "expected 1 row for `{q_alias_key}`");
    }

    coord.stop();
    for s in servers {
        s.stop();
    }
    drop(single_db);
    let _ = fs::remove_dir_all(&base);
}
