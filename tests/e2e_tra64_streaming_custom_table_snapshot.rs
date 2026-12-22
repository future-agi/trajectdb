//! TRA-64 Regression Test: Streaming Snapshots v2 MUST split custom-table rows across bounded
//! chunks (`<= 4 MiB` wire / `<= 2 MiB` raw budget) instead of putting all custom-table rows
//! into a single chunk, and followers must catch up cleanly from the streamed chunks.
//!
//! Uses only APIs present on the pre-fix baseline so it compiles and proves failure there
//! and passes after the TRA-64 fix.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra64_{}_{}_{}",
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

fn query_single_u64(db: &TrajectDb, sql: &str) -> u64 {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed ({sql}): {e}"));
    let row = res.rows.first().expect("expected row");
    match row.first().expect("first col") {
        JsonValue::Int(n) => *n as u64,
        JsonValue::Float(n) => *n as u64,
        other => panic!("unexpected count value: {other:?}"),
    }
}

/// Generate a pseudo-random (incompressible) ASCII hex payload of `len` bytes so Zstd cannot
/// collapse a monolithic 10 MiB custom-table chunk down below 4 MiB.
fn incompressible_hex(seed: u64, len: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push(HEX[(x & 0x0F) as usize] as char);
    }
    out
}

#[test]
fn test_tra64_custom_table_snapshot_streams_in_bounded_chunks_and_catches_up_wiped_follower() {
    let dir = make_temp_dir("stream_ct");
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

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_node_id = nodes[leader_idx].node_id();
    let follower_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    let follower_node_id = nodes[follower_idx].node_id();
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Create MergeTree custom table via Raft DDL
    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_big (id UInt64, payload String) ENGINE = MergeTree ORDER BY id"
                    .to_string(),
                None,
            ),
            None,
        )
        .unwrap()
        .unwrap();
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .unwrap();

    // Insert a few spans + scores as positive control alongside ~10 MiB of incompressible custom-table rows
    let tid = TraceId::new_random();
    let sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "tra64_span".into(),
        kind: SpanKind::Llm,
        ..Span::default()
    };
    let (sp_idx, sp_term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::from_spans(0, &[sp]), None)
        .unwrap()
        .unwrap();
    leader_group
        .wait_for_commit(sp_idx, sp_term, 1, Duration::from_secs(5))
        .unwrap();

    let sc_json = trajectdb::codec::json::parse(&format!(
        r#"{{"score_id":"tra64-sc-1","trace_id":"{}","name":"acc","value_num":0.99}}"#,
        tid.to_hex()
    ))
    .unwrap();
    let sc = EvalScore::from_json(&sc_json).unwrap();
    let (sc_idx, sc_term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::from_scores(0, &[sc]), None)
        .unwrap()
        .unwrap();
    leader_group
        .wait_for_commit(sc_idx, sc_term, 1, Duration::from_secs(5))
        .unwrap();

    // Stop follower before bulk insert + compaction so it MUST catch up via InstallSnapshot!
    let follower_addr = nodes[follower_idx].addr().to_string();
    nodes[follower_idx].stop();

    // Insert 10 batches × 100 rows × 10 KiB incompressible hex = ~10 MiB custom-table data
    let total_rows = 1_000usize;
    let batch_size = 100usize;
    for b in 0..(total_rows / batch_size) {
        let mut arr = String::with_capacity(batch_size * 10_500);
        arr.push('[');
        for j in 0..batch_size {
            if j > 0 {
                arr.push(',');
            }
            let id = b * batch_size + j + 1;
            let payload = incompressible_hex(id as u64, 10_240);
            arr.push_str(&format!("{{\"id\":{id},\"payload\":\"{payload}\"}}"));
        }
        arr.push(']');
        let (idx, term, _) = leader_group
            .propose_cmd_local(
                MultiRaftCmd::insert_custom_rows(0, "t_big".to_string(), arr, None),
                None,
            )
            .unwrap()
            .unwrap();
        leader_group
            .wait_for_commit(idx, term, batch_size, Duration::from_secs(10))
            .unwrap();
    }
    assert_eq!(
        query_single_u64(&dbs[leader_idx], "SELECT count() FROM t_big"),
        total_rows as u64
    );

    // Compact snapshot on leader and inspect the generated SnapshotStream v2 chunk files!
    let snap_idx = leader_group
        .force_compact_snapshot()
        .expect("force_compact_snapshot");
    let snap_root = dir
        .join(format!("node_{leader_node_id}"))
        .join("multi_raft")
        .join("shard_0")
        .join("snapshot_stream_v2");
    let mut chunk_files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&snap_root).expect("read snapshot_stream_v2 dir") {
        let p = entry.unwrap().path();
        if p.is_dir() {
            for f in fs::read_dir(&p).unwrap() {
                let fp = f.unwrap().path();
                if fp
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.starts_with("chunk_") && s.ends_with(".bin"))
                {
                    chunk_files.push(fp);
                }
            }
        }
    }
    chunk_files.sort();
    let max_chunk_bytes = chunk_files
        .iter()
        .map(|p| fs::metadata(p).unwrap().len() as usize)
        .max()
        .unwrap_or(0);
    assert!(
        chunk_files.len() >= 5,
        "TRA-64 violation: 10 MiB custom table was not split into multiple bounded snapshot chunks (chunk_count={}, max_chunk_bytes={})",
        chunk_files.len(),
        max_chunk_bytes
    );
    assert!(
        max_chunk_bytes <= 4 * 1024 * 1024,
        "TRA-64 violation: snapshot chunk size {} bytes exceeds 4 MiB wire cap (chunk_count={})",
        max_chunk_bytes,
        chunk_files.len()
    );

    // Wipe follower's data dir & DB dir completely and restart it on the same address so it MUST
    // catch up from the leader via Streaming InstallSnapshot v2!
    let wiped_node_dir = dir.join(format!("node_{follower_node_id}"));
    let wiped_db_dir = dir.join(format!("db_n{follower_node_id}_s0"));
    drop(dbs.remove(follower_idx));
    let _ = fs::remove_dir_all(&wiped_node_dir);
    let _ = fs::remove_dir_all(&wiped_db_dir);

    let mut f_cfg = MultiRaftNodeConfig::new(follower_node_id, &follower_addr, &wiped_node_dir);
    f_cfg.heartbeat_ms = 35;
    f_cfg.election_timeout_ms = 260;
    let restarted_follower = MultiRaftClusterNode::spawn(f_cfg).expect("respawn follower");
    let f_db = Arc::new(TrajectDb::open(DbConfig::new(&wiped_db_dir)).expect("reopen follower db"));
    let f_peers: HashMap<u64, String> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != follower_idx)
        .map(|(_, n)| (n.node_id(), n.addr().to_string()))
        .collect();
    restarted_follower
        .add_shard(0, f_peers, f_db.clone(), None)
        .expect("re-attach shard 0");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = restarted_follower.shard_status(0).unwrap();
        if st.last_applied >= snap_idx {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wiped follower did not catch up to snap_idx={snap_idx} (last_applied={})",
            st.last_applied
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        query_single_u64(&f_db, "SELECT count() FROM t_big"),
        total_rows as u64,
        "wiped follower custom-table row count must match leader after streaming snapshot"
    );
    assert_eq!(
        query_single_u64(&f_db, "SELECT count() FROM spans"),
        1,
        "wiped follower span count must match leader"
    );
    assert_eq!(
        query_single_u64(&f_db, "SELECT count() FROM scores"),
        1,
        "wiped follower score count must match leader"
    );

    restarted_follower.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != follower_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra64_keyed_tables_snapshot_streams_in_bounded_chunks_and_replicates_all_scores_and_memories()
{
    let dir = make_temp_dir("stream_keyed");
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

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_node_id = nodes[leader_idx].node_id();
    let follower_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    let follower_node_id = nodes[follower_idx].node_id();
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Stop follower before bulk keyed-table load + compaction so it MUST catch up via InstallSnapshot v2!
    let follower_addr = nodes[follower_idx].addr().to_string();
    nodes[follower_idx].stop();

    // Populate >3 MiB of incompressible keyed-table data across BOTH `memories` and `scores`:
    // - 200 memories × 16 KiB incompressible hex (~3.2 MiB raw, ~4.3 MiB base64 JSON)
    // - 120 scores × 8 KiB incompressible rationale (~1.0 MiB raw, ~1.3 MiB base64 JSON)
    let mem_count = 200usize;
    let score_count = 120usize;
    let mut expected_memories: HashMap<String, String> = HashMap::with_capacity(mem_count);
    for i in 0..mem_count {
        let mid = format!("tra64-mem-{i:04}");
        let content = format!("memtag_{i:04}_{}", incompressible_hex((i as u64) + 1000, 16_384));
        let mem_json = trajectdb::codec::json::parse(&format!(
            r#"{{"memory_id":"{mid}","user_id":"tra64_user","content":"{content}","recorded_ns":{}}}"#,
            (i as u64) + 1
        ))
        .unwrap();
        let rec = trajectdb::memory::MemoryRecord::from_json(&mem_json).unwrap();
        dbs[leader_idx].put_memory(rec).expect("put_memory");
        expected_memories.insert(mid, content);
    }

    let tid = TraceId::new_random();
    let sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "tra64_keyed_span".into(),
        kind: SpanKind::Llm,
        ..Span::default()
    };
    let (sp_idx, sp_term, _) = leader_group
        .propose_cmd_local(MultiRaftCmd::from_spans(0, &[sp]), None)
        .unwrap()
        .unwrap();
    leader_group
        .wait_for_commit(sp_idx, sp_term, 1, Duration::from_secs(5))
        .unwrap();

    let mut expected_scores: HashMap<String, String> = HashMap::with_capacity(score_count);
    let mut score_batch = Vec::with_capacity(30);
    for i in 0..score_count {
        let sid = format!("tra64-score-{i:04}");
        let rationale = format!(
            "scrat_{i:04}_{}",
            incompressible_hex((i as u64) + 50_000, 8_192)
        );
        let sc_json = trajectdb::codec::json::parse(&format!(
            r#"{{"score_id":"{sid}","trace_id":"{}","name":"quality","value_num":0.875,"rationale":"{rationale}"}}"#,
            tid.to_hex()
        ))
        .unwrap();
        let sc = EvalScore::from_json(&sc_json).unwrap();
        expected_scores.insert(sid, rationale);
        score_batch.push(sc);
        if score_batch.len() == 30 || i + 1 == score_count {
            let n = score_batch.len();
            let (idx, term, _) = leader_group
                .propose_cmd_local(MultiRaftCmd::from_scores(0, &score_batch), None)
                .unwrap()
                .unwrap();
            leader_group
                .wait_for_commit(idx, term, n, Duration::from_secs(10))
                .unwrap();
            score_batch.clear();
        }
    }

    // Verify `stream_keyed_tables_chunks` splits >3 MiB of keyed data into multiple ~1 MiB chunks directly.
    let mut direct_chunk_sizes = Vec::new();
    let direct_count = dbs[leader_idx]
        .stream_keyed_tables_chunks(1024 * 1024, |chunk_json| {
            direct_chunk_sizes.push(chunk_json.len());
            Ok(())
        })
        .expect("stream_keyed_tables_chunks");
    assert!(
        direct_count >= 4,
        "expected >= 4 bounded ~1 MiB keyed-table chunks, got {direct_count} (sizes={direct_chunk_sizes:?})"
    );
    for (idx, &sz) in direct_chunk_sizes.iter().enumerate() {
        assert!(
            sz <= 2 * 1024 * 1024,
            "keyed-table chunk {idx} exceeded bounded chunk target: {sz} bytes"
        );
    }

    // Compact snapshot on leader and inspect the generated SnapshotStream v2 chunk files!
    let snap_idx = leader_group
        .force_compact_snapshot()
        .expect("force_compact_snapshot");
    let snap_root = dir
        .join(format!("node_{leader_node_id}"))
        .join("multi_raft")
        .join("shard_0")
        .join("snapshot_stream_v2");
    let mut chunk_files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&snap_root).expect("read snapshot_stream_v2 dir") {
        let p = entry.unwrap().path();
        if p.is_dir() {
            for f in fs::read_dir(&p).unwrap() {
                let fp = f.unwrap().path();
                if fp
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.starts_with("chunk_") && s.ends_with(".bin"))
                {
                    chunk_files.push(fp);
                }
            }
        }
    }
    chunk_files.sort();
    let max_chunk_bytes = chunk_files
        .iter()
        .map(|p| fs::metadata(p).unwrap().len() as usize)
        .max()
        .unwrap_or(0);
    assert!(
        chunk_files.len() >= 5,
        "TRA-64 violation: >3 MiB keyed-table snapshot was not split into multiple bounded chunks (chunk_count={}, max_chunk_bytes={})",
        chunk_files.len(),
        max_chunk_bytes
    );
    assert!(
        max_chunk_bytes <= 4 * 1024 * 1024,
        "TRA-64 violation: keyed-table snapshot chunk size {} bytes exceeds 4 MiB wire cap",
        max_chunk_bytes
    );

    // Wipe follower completely and restart it so it MUST catch up via Streaming InstallSnapshot v2!
    let wiped_node_dir = dir.join(format!("node_{follower_node_id}"));
    let wiped_db_dir = dir.join(format!("db_n{follower_node_id}_s0"));
    drop(dbs.remove(follower_idx));
    let _ = fs::remove_dir_all(&wiped_node_dir);
    let _ = fs::remove_dir_all(&wiped_db_dir);

    let mut f_cfg = MultiRaftNodeConfig::new(follower_node_id, &follower_addr, &wiped_node_dir);
    f_cfg.heartbeat_ms = 35;
    f_cfg.election_timeout_ms = 260;
    let restarted_follower = MultiRaftClusterNode::spawn(f_cfg).expect("respawn follower");
    let f_db = Arc::new(TrajectDb::open(DbConfig::new(&wiped_db_dir)).expect("reopen follower db"));
    let f_peers: HashMap<u64, String> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != follower_idx)
        .map(|(_, n)| (n.node_id(), n.addr().to_string()))
        .collect();
    restarted_follower
        .add_shard(0, f_peers, f_db.clone(), None)
        .expect("re-attach shard 0");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = restarted_follower.shard_status(0).unwrap();
        if st.last_applied >= snap_idx {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wiped follower did not catch up to snap_idx={snap_idx} (last_applied={})",
            st.last_applied
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Verify EVERY SINGLE score row matches on follower!
    let follower_scores = f_db
        .export_scores_for_trace(&tid)
        .expect("export_scores_for_trace on follower");
    assert_eq!(
        follower_scores.len(),
        expected_scores.len(),
        "wiped follower score count must match leader"
    );
    for sc in &follower_scores {
        let exp = expected_scores
            .get(&sc.score_id)
            .unwrap_or_else(|| panic!("unexpected score_id on follower: {}", sc.score_id));
        assert_eq!(
            &sc.rationale, exp,
            "score rationale mismatch on follower for {}",
            sc.score_id
        );
    }

    // Verify EVERY SINGLE memory row matches on follower!
    let mem_res = f_db
        .query("SELECT memory_id, content FROM memories")
        .expect("query memories on follower");
    assert_eq!(
        mem_res.rows.len(),
        expected_memories.len(),
        "wiped follower memory row count must match leader"
    );
    for row in &mem_res.rows {
        let mid = row[0].as_str().expect("memory_id string");
        let content = row[1].as_str().expect("content string");
        let exp = expected_memories
            .get(mid)
            .unwrap_or_else(|| panic!("unexpected memory_id on follower: {mid}"));
        assert_eq!(content, exp, "memory content mismatch on follower for {mid}");
    }

    restarted_follower.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != follower_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// Decode one plaintext Snapshot v2 chunk file (`TRZST\x01` + raw length + Zstd JSON).
fn decode_snapshot_chunk_file(path: &std::path::Path) -> JsonValue {
    let bytes = fs::read(path).expect("read chunk file");
    assert!(
        bytes.starts_with(b"TRZST\x01") && bytes.len() >= 10,
        "unexpected snapshot chunk framing in {}",
        path.display()
    );
    let raw_len = u32::from_le_bytes(bytes[6..10].try_into().unwrap()) as usize;
    let raw = zstd::bulk::decompress(&bytes[10..], raw_len).expect("zstd chunk");
    trajectdb::codec::json::parse(std::str::from_utf8(&raw).expect("utf8 chunk"))
        .expect("chunk JSON")
}

/// TRA-64: the MV catalog, the dictionaries and the extensions-plus-databases catalog each go in
/// their own snapshot chunks instead of one combined trailing chunk, and a wiped follower restores
/// the MV state from them. The MV catalog and the dictionaries are written as a definitions chunk
/// plus bounded parts under the v3 chunk tag, never as one whole chunk; the unit tests in
/// `cluster::multi_raft` cover the single-chunk form a leader rebuilds for older followers.
#[test]
fn test_tra64_catalog_parts_use_separate_chunks_and_restore_mv_state_on_wiped_follower() {
    let dir = make_temp_dir("catalog_parts");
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

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let leader_node_id = nodes[leader_idx].node_id();
    let follower_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    let follower_node_id = nodes[follower_idx].node_id();
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    // Stop the follower first so the table, the MV and its state reach it only by snapshot.
    let follower_addr = nodes[follower_idx].addr().to_string();
    nodes[follower_idx].stop();

    for sql in [
        "CREATE TABLE t_mv64 (id UInt64, grp String) ENGINE = MergeTree ORDER BY id",
        "CREATE MATERIALIZED VIEW mv_t64 ENGINE = AggregatingMergeTree() AS SELECT grp, countState() AS c FROM t_mv64 GROUP BY grp",
    ] {
        let (idx, term, _) = leader_group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
            .unwrap()
            .unwrap();
        leader_group
            .wait_for_commit(idx, term, 1, Duration::from_secs(5))
            .unwrap();
    }
    let rows: Vec<String> = (1..=10)
        .map(|id| format!("{{\"id\":{id},\"grp\":\"g\"}}"))
        .collect();
    let rows_json = format!("[{}]", rows.join(","));
    let (idx, term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::insert_custom_rows(0, "t_mv64".to_string(), rows_json, None),
            None,
        )
        .unwrap()
        .unwrap();
    leader_group
        .wait_for_commit(idx, term, 10, Duration::from_secs(5))
        .unwrap();
    assert_eq!(query_single_u64(&dbs[leader_idx], "SELECT countMerge(c) FROM mv_t64"), 10);

    let snap_idx = leader_group
        .force_compact_snapshot()
        .expect("force_compact_snapshot");
    let snap_root = dir
        .join(format!("node_{leader_node_id}"))
        .join("multi_raft")
        .join("shard_0")
        .join("snapshot_stream_v2");
    // Check every published snapshot directory on its own. Each catalog piece has a chunk of
    // its own; the last two keys are the single-chunk form, which the leader no longer stores.
    let catalog_keys = [
        "databases_state",
        "mv_state_defs",
        "dict_state_defs",
        "mv_state_part",
        "dict_state_part",
        "mv_catalog_state",
        "dictionaries_state",
    ];
    let mut snapshot_dirs = 0usize;
    for entry in fs::read_dir(&snap_root).expect("read snapshot_stream_v2 dir") {
        let snap_dir = entry.unwrap().path();
        if !snap_dir.is_dir() {
            continue;
        }
        let mut chunk_files: Vec<PathBuf> = fs::read_dir(&snap_dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|fp| {
                fp.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.starts_with("chunk_") && s.ends_with(".bin"))
            })
            .collect();
        if chunk_files.is_empty() {
            continue;
        }
        chunk_files.sort();
        snapshot_dirs += 1;
        let mut chunks_with_key = [0usize; 7];
        for path in &chunk_files {
            let chunk = decode_snapshot_chunk_file(path);
            let present: Vec<usize> = (0..catalog_keys.len())
                .filter(|&k| chunk.get(catalog_keys[k]).is_some())
                .collect();
            assert!(
                present.len() <= 1,
                "TRA-64: catalog parts {:?} share chunk {}",
                present.iter().map(|&k| catalog_keys[k]).collect::<Vec<_>>(),
                path.display()
            );
            // A chunk that carries an MV or dictionary part uses the tag older releases do not
            // read, so they can never install a snapshot without its MV and dictionary state.
            if present.iter().any(|&k| (1..=4).contains(&k)) {
                assert_eq!(
                    chunk.get("format").and_then(|f| f.as_str()),
                    Some("trajectdb_multi_raft_snap_stream_chunk_v3"),
                    "MV or dictionary part without the v3 tag in {}",
                    path.display()
                );
                assert_eq!(
                    chunk.get("snapshot_format_version").and_then(|v| v.as_u64()),
                    Some(3),
                    "MV or dictionary part without format version 3 in {}",
                    path.display()
                );
            }
            for k in present {
                chunks_with_key[k] += 1;
            }
        }
        // `databases_state`, `mv_state_defs` and `dict_state_defs` once each, any number of
        // bounded parts, and never the whole MV catalog or dictionary set in one chunk.
        let whole_and_defs = [
            chunks_with_key[0],
            chunks_with_key[1],
            chunks_with_key[2],
            chunks_with_key[5],
            chunks_with_key[6],
        ];
        assert_eq!(
            whole_and_defs,
            [1, 1, 1, 0, 0],
            "catalog pieces ({catalog_keys:?}) found {chunks_with_key:?} times across the {} chunks in {}",
            chunk_files.len(),
            snap_dir.display()
        );
    }
    assert!(snapshot_dirs >= 1, "no snapshot chunk files under {}", snap_root.display());

    // Wipe the follower and restart it on the same address: it must install the snapshot.
    let wiped_node_dir = dir.join(format!("node_{follower_node_id}"));
    let wiped_db_dir = dir.join(format!("db_n{follower_node_id}_s0"));
    drop(dbs.remove(follower_idx));
    let _ = fs::remove_dir_all(&wiped_node_dir);
    let _ = fs::remove_dir_all(&wiped_db_dir);

    let mut f_cfg = MultiRaftNodeConfig::new(follower_node_id, &follower_addr, &wiped_node_dir);
    f_cfg.heartbeat_ms = 35;
    f_cfg.election_timeout_ms = 260;
    let restarted_follower = MultiRaftClusterNode::spawn(f_cfg).expect("respawn follower");
    let f_db = Arc::new(TrajectDb::open(DbConfig::new(&wiped_db_dir)).expect("reopen follower db"));
    let f_peers: HashMap<u64, String> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != follower_idx)
        .map(|(_, n)| (n.node_id(), n.addr().to_string()))
        .collect();
    restarted_follower
        .add_shard(0, f_peers, f_db.clone(), None)
        .expect("re-attach shard 0");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = restarted_follower.shard_status(0).unwrap();
        if st.last_applied >= snap_idx {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wiped follower did not catch up to snap_idx={snap_idx} (last_applied={})",
            st.last_applied
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        query_single_u64(&f_db, "SELECT count() FROM t_mv64"),
        10,
        "wiped follower custom-table rows must match the leader"
    );
    assert_eq!(
        query_single_u64(&f_db, "SELECT countMerge(c) FROM mv_t64"),
        10,
        "wiped follower MV state must come from the snapshot's MV catalog chunk, counted once"
    );

    restarted_follower.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != follower_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-64: the keyed-table snapshot export must not hold the engine lock while the caller handles
/// a chunk (on the leader, while the chunk file is written). Before the fix the whole export ran
/// under `inner.read()`, so a writer that needs `inner.write()` (here `put_memory`) stalled until
/// the export finished. The writer runs on its own thread and is awaited with a timeout, so a
/// regression fails instead of hanging.
#[test]
fn test_tra64_keyed_export_releases_engine_lock_while_emitting_chunks() {
    let dir = make_temp_dir("keyed_lock");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).expect("open db"));
    // ~640 KiB of incompressible memories (40 x 16 KiB, more after base64) against the 64 KiB
    // chunk floor, so most chunks are emitted in the middle of the `memories` namespace rather
    // than only after the last namespace scan.
    for i in 0..40u64 {
        let content = format!("lock_probe_{i}_{}", incompressible_hex(i + 7_000, 16_384));
        let mem_json = trajectdb::codec::json::parse(&format!(
            r#"{{"memory_id":"tra64-lock-mem-{i:03}","user_id":"tra64_user","content":"{content}","recorded_ns":{}}}"#,
            i + 1
        ))
        .unwrap();
        db.put_memory(trajectdb::memory::MemoryRecord::from_json(&mem_json).unwrap())
            .expect("put_memory");
    }

    let mut emitted = 0usize;
    let mut writer_handles = Vec::new();
    let mut writer_done_in_time: Vec<Option<bool>> = Vec::new();
    db.stream_keyed_tables_chunks(64 * 1024, |_chunk_json| {
        emitted += 1;
        let n = emitted as u64;
        let (tx, rx) = std::sync::mpsc::channel();
        let db_w = db.clone();
        writer_handles.push(std::thread::spawn(move || {
            let mem_json = trajectdb::codec::json::parse(&format!(
                r#"{{"memory_id":"tra64-lock-writer-{n}","user_id":"tra64_user","content":"written_during_export","recorded_ns":{}}}"#,
                1_000 + n
            ))
            .unwrap();
            let res = db_w.put_memory(trajectdb::memory::MemoryRecord::from_json(&mem_json).unwrap());
            let _ = tx.send(res.is_ok());
        }));
        writer_done_in_time.push(rx.recv_timeout(Duration::from_secs(10)).ok());
        Ok(())
    })
    .expect("stream_keyed_tables_chunks");
    for h in writer_handles {
        h.join().expect("writer thread panicked");
    }

    assert!(
        emitted >= 4,
        "expected several keyed-table chunks emitted mid-namespace, got {emitted}"
    );
    for (i, done) in writer_done_in_time.iter().enumerate() {
        assert_eq!(
            *done,
            Some(true),
            "TRA-64 violation: a writer needing the engine write lock did not finish while keyed chunk {i} was being handled"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-199, TRA-15: a streamed snapshot replaces the custom-table catalog and makes its spans
/// visible only when the exact last chunk arrives. A reset header or span in an unfinished
/// stream, a chunk that claims to close the stream early and a last chunk that does not close it
/// all leave the local tables, the spans and the Raft snapshot alone.
#[test]
fn test_tra199_interrupted_stream_never_installs_a_partial_catalog() {
    use trajectdb::cluster::multi_raft::{ShardRaftConfig, ShardRaftGroup};
    use trajectdb::cluster::raft::InstallSnapshotReq;

    let dir = make_temp_dir("tra199_interrupted");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("db"))).expect("open db"));
    db.query("CREATE TABLE keep_me (id UInt64) ENGINE = MergeTree ORDER BY id")
        .expect("create keep_me");
    db.query("INSERT INTO keep_me VALUES (42)")
        .expect("insert keep_me");
    let group = ShardRaftGroup::open(ShardRaftConfig::new(
        0,
        2,
        "127.0.0.1:0",
        HashMap::new(),
        dir.join("raft"),
        db.clone(),
    ))
    .expect("open group");

    // Two-chunk stream as a current leader writes it: in-chunk `total_chunks` is 0, so the
    // envelope count applies. Chunk 0 carries one span and the reset header of a leader with
    // no tables left.
    let span_json = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "incoming".into(),
        ..Default::default()
    }
    .to_internal_json()
    .to_canonical_string();
    let chunk = |seq: usize| {
        let batch = if seq == 0 { span_json.as_str() } else { "" };
        let catalog = if seq == 0 {
            r#","custom_tables_chunk":"{\"v\":2,\"reset\":true,\"schemas\":[]}""#
        } else {
            ""
        };
        InstallSnapshotReq {
            term: 1,
            leader_id: 1,
            last_included_index: 9,
            last_included_term: 1,
            data: format!(
                r#"{{"format":"trajectdb_multi_raft_snap_stream_chunk_v2","snapshot_format_version":3,"shard_id":0,"chunk_seq":{seq},"total_chunks":0,"applied_index":9,"spans":[{batch}]{catalog}}}"#
            )
            .into_bytes(),
        }
    };
    let send = |seq: usize, done: bool| {
        group
            .handle_install_snapshot_chunk(&chunk(seq), seq, 2, done)
            .expect("install snapshot chunk")
            .success
    };
    let assert_intact = |stage: &str| {
        assert_eq!(
            query_single_u64(&db, "SELECT id FROM keep_me"),
            42,
            "keep_me lost after {stage}"
        );
        assert_eq!(
            query_single_u64(&db, "SELECT count() FROM spans"),
            0,
            "a staged span became visible after {stage}"
        );
        assert_eq!(
            group.status().expect("status").snapshot_index,
            0,
            "snapshot installed after {stage}"
        );
    };

    assert!(send(0, false), "chunk 0 of 2 must be accepted");
    assert_intact("staging the reset header");

    assert!(!send(0, true), "chunk 0 of 2 marked done must be refused");
    assert_intact("an early done flag");

    assert!(send(0, false), "a restarted chunk 0 must be accepted");
    assert!(!send(1, false), "the last chunk without done must be refused");
    assert_intact("a last chunk without done");
    assert!(
        !send(1, true),
        "the refusal must drop the session, so chunk 1 cannot continue it"
    );
    assert_intact("an orphan last chunk");

    assert!(send(0, false), "chunk 0 of a complete stream must be accepted");
    assert!(send(1, true), "a complete stream must install");
    assert!(
        db.custom_tables().describe_table("keep_me").is_err(),
        "the complete stream's reset header must drop keep_me"
    );
    assert_eq!(
        query_single_u64(&db, "SELECT count() FROM spans"),
        1,
        "the complete stream must install its span"
    );
    assert_eq!(group.status().expect("status").snapshot_index, 9);

    drop(group);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-199: a custom-table reset chunk must carry its `schemas` array. A reset without one is
/// refused and keeps the local tables; an explicit empty array still drops every table.
#[test]
fn test_tra199_reset_chunk_without_schemas_keeps_local_tables() {
    let dir = make_temp_dir("tra199_reset_schemas");
    let db = TrajectDb::open(DbConfig::new(dir.join("db"))).expect("open db");
    db.query("CREATE TABLE keep_me (id UInt64) ENGINE = MergeTree ORDER BY id")
        .expect("create keep_me");
    db.query("INSERT INTO keep_me VALUES (42)")
        .expect("insert keep_me");

    let err = db
        .custom_tables()
        .import_snapshot_chunk_bytes(br#"{"v":2,"reset":true}"#)
        .expect_err("a reset chunk without schemas must be refused");
    assert!(
        err.to_string().contains("missing schemas array"),
        "unexpected error: {err}"
    );
    assert_eq!(query_single_u64(&db, "SELECT id FROM keep_me"), 42);

    db.custom_tables()
        .import_snapshot_chunk_bytes(br#"{"v":2,"reset":true,"schemas":[]}"#)
        .expect("an explicit empty reset installs");
    assert!(
        db.custom_tables().describe_table("keep_me").is_err(),
        "an explicit empty reset must drop keep_me"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
fn read_proc_rss_anon_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("RssAnon:") {
            let num = rest.split_whitespace().next()?;
            return num.parse::<u64>().ok();
        }
    }
    None
}

/// Streaming Snapshot v2 follower replay must keep incremental anonymous RSS bounded (`<= 64 MiB`)
/// across multi-megabyte custom-table chunks and bulk span chunks while preserving exact counts
/// and streaming text-search fidelity on the restored follower.
#[test]
fn test_streaming_snapshot_v2_follower_bounded_rss_and_full_fidelity() {
    let dir = make_temp_dir("stream_rss_bound");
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

    let (leader_idx, _) = wait_for_shard_leader(&nodes, 0, Duration::from_secs(6));
    let follower_idx = (0..3).find(|&i| i != leader_idx).unwrap();
    let follower_node_id = nodes[follower_idx].node_id();
    let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

    let (ddl_idx, ddl_term, _) = leader_group
        .propose_cmd_local(
            MultiRaftCmd::execute_ddl(
                0,
                "CREATE TABLE t_rss (id UInt64, payload String) ENGINE = MergeTree ORDER BY id"
                    .to_string(),
                None,
            ),
            None,
        )
        .unwrap()
        .unwrap();
    leader_group
        .wait_for_commit(ddl_idx, ddl_term, 1, Duration::from_secs(5))
        .unwrap();

    // Stop follower before bulk load + snapshot compaction so it catches up via Snapshot v2.
    let follower_addr = nodes[follower_idx].addr().to_string();
    nodes[follower_idx].stop();

    // Load 2,400 incompressible custom-table rows (~24 MiB) across 24 batches.
    let total_rows = 2_400usize;
    let batch_size = 100usize;
    for b in 0..(total_rows / batch_size) {
        let mut arr = String::with_capacity(batch_size * 10_500);
        arr.push('[');
        for j in 0..batch_size {
            if j > 0 {
                arr.push(',');
            }
            let id = b * batch_size + j + 1;
            let payload = incompressible_hex(id as u64 + 77_000, 10_240);
            arr.push_str(&format!("{{\"id\":{id},\"payload\":\"{payload}\"}}"));
        }
        arr.push(']');
        let (idx, term, _) = leader_group
            .propose_cmd_local(
                MultiRaftCmd::insert_custom_rows(0, "t_rss".to_string(), arr, None),
                None,
            )
            .unwrap()
            .unwrap();
        leader_group
            .wait_for_commit(idx, term, batch_size, Duration::from_secs(15))
            .unwrap();
    }

    // Load 12,000 spans (crossing the bulk streaming snapshot replay threshold) including a
    // needle span to verify streaming full-text search fallback after bulk replay.
    let total_spans = 12_000usize;
    let span_batch = 500usize;
    let shared_tids: Vec<TraceId> = (0..120).map(|_| TraceId::new_random()).collect();
    for b in 0..(total_spans / span_batch) {
        let mut spans = Vec::with_capacity(span_batch);
        for j in 0..span_batch {
            let ordinal = b * span_batch + j;
            let tid = shared_tids[ordinal % shared_tids.len()];
            let output_text = if ordinal == 7_777 {
                "unique_snapshot_needle_token_xyz".to_string()
            } else {
                format!("bulk_span_body_{ordinal}")
            };
            spans.push(Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "snap_rss_span".into(),
                kind: SpanKind::Llm,
                output_text,
                ..Span::default()
            });
        }
        let (idx, term, _) = leader_group
            .propose_cmd_local(MultiRaftCmd::from_spans(0, &spans), None)
            .unwrap()
            .unwrap();
        leader_group
            .wait_for_commit(idx, term, span_batch, Duration::from_secs(15))
            .unwrap();
    }

    let snap_idx = leader_group
        .force_compact_snapshot()
        .expect("force_compact_snapshot");

    // Wipe follower and establish a pre-transfer baseline before re-attaching it.
    let wiped_node_dir = dir.join(format!("node_{follower_node_id}"));
    let wiped_db_dir = dir.join(format!("db_n{follower_node_id}_s0"));
    drop(dbs.remove(follower_idx));
    let _ = fs::remove_dir_all(&wiped_node_dir);
    let _ = fs::remove_dir_all(&wiped_db_dir);

    #[cfg(target_os = "linux")]
    let baseline_anon_kib = read_proc_rss_anon_kib().unwrap_or(0);

    let mut f_cfg = MultiRaftNodeConfig::new(follower_node_id, &follower_addr, &wiped_node_dir);
    f_cfg.heartbeat_ms = 35;
    f_cfg.election_timeout_ms = 260;
    let restarted_follower = MultiRaftClusterNode::spawn(f_cfg).expect("respawn follower");
    let f_db = Arc::new(TrajectDb::open(DbConfig::new(&wiped_db_dir)).expect("reopen follower db"));
    let f_peers: HashMap<u64, String> = nodes
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != follower_idx)
        .map(|(_, n)| (n.node_id(), n.addr().to_string()))
        .collect();
    restarted_follower
        .add_shard(0, f_peers, f_db.clone(), None)
        .expect("re-attach shard 0");

    #[cfg(target_os = "linux")]
    let mut peak_anon_kib = baseline_anon_kib;

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        #[cfg(target_os = "linux")]
        if let Some(cur) = read_proc_rss_anon_kib() {
            peak_anon_kib = peak_anon_kib.max(cur);
        }
        let st = restarted_follower.shard_status(0).unwrap();
        if st.last_applied >= snap_idx {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "wiped follower did not catch up to snap_idx={snap_idx} (last_applied={})",
            st.last_applied
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    #[cfg(target_os = "linux")]
    {
        let growth_kib = peak_anon_kib.saturating_sub(baseline_anon_kib);
        println!("streaming snapshot v2 follower anonymous RSS growth: {growth_kib} KiB");
        assert!(
            growth_kib <= 64 * 1024,
            "streaming snapshot follower anonymous RSS grew by {growth_kib} KiB (>{} KiB bound)",
            64 * 1024
        );
    }

    assert_eq!(
        query_single_u64(&f_db, "SELECT count() FROM t_rss"),
        total_rows as u64
    );
    assert_eq!(
        query_single_u64(&f_db, "SELECT count() FROM spans"),
        total_spans as u64
    );
    assert_eq!(
        query_single_u64(
            &f_db,
            "SELECT count() FROM spans WHERE MATCHES 'unique_snapshot_needle_token_xyz'"
        ),
        1,
        "streaming text-search fallback must find restored spans after bulk snapshot replay"
    );

    restarted_follower.stop();
    for (i, n) in nodes.iter().enumerate() {
        if i != follower_idx {
            n.stop();
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
