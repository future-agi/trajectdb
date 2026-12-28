//! End-to-end tests for client-input 4xx classification across Multi-Raft apply levels 1-3,
//! direct log replay parity, query-slot permits during Raft apply, non-object JSON body
//! validation, and leader-side geo-residency pre-checks for direct span and custom-row commands.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::geo_replication::{GeoResidencyPolicy, RegionId};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardGroupStatus, ShardRaftConfig,
    ReplicatedPrincipal, ShardRaftGroup,
};
use trajectdb::cluster::raft::{AppendEntriesReq, RaftLogEntry, RaftRole};
use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::ingest::mcap::{
    crc32_ieee, McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
    OP_CHANNEL, OP_CHUNK, OP_DATA_END, OP_FOOTER, OP_HEADER, OP_MESSAGE, OP_SCHEMA,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::routes::handle_request;
use trajectdb::server::{global_query_governor, QueryLane};
use trajectdb::DbError;

const MCAP_MAGIC: &[u8; 8] = b"\x89MCAP0\r\n";

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "tdb_bad_input_4xx_{tag}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self(path)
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

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let addr = l.local_addr().expect("local_addr").to_string();
    drop(l);
    addr
}

fn peers_excluding(addrs: &[(u64, String)], self_id: u64) -> HashMap<u64, String> {
    addrs
        .iter()
        .filter(|&&(id, _)| id != self_id)
        .map(|(id, addr)| (*id, addr.clone()))
        .collect()
}

fn make_span(tenant: Option<&str>, name: &str) -> Span {
    let now = now_unix_nanos();
    let mut attrs = BTreeMap::new();
    if let Some(t) = tenant {
        attrs.insert("tenant_id".into(), JsonValue::String(t.into()));
        attrs.insert("project_id".into(), JsonValue::String(t.into()));
    }
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Custom,
        status: SpanStatus::Ok,
        start_ns: now,
        end_ns: now + 1_000,
        attributes: attrs,
        ..Span::default()
    }
}

fn build_valid_mcap(compression: McapCompression) -> Vec<u8> {
    let mut w = McapWriter::new(
        McapHeader::default(),
        McapWriteOptions {
            compression,
            use_chunks: true,
            chunk_target_bytes: 512,
        },
    );
    let sid = w
        .add_schema("sensor_msgs/Imu", "jsonschema", b"{}")
        .expect("add_schema");
    let cid = w
        .add_channel(sid, "/imu", "json", BTreeMap::new())
        .expect("add_channel");
    for seq in 0..3u32 {
        w.write_message(&McapMessage {
            channel_id: cid,
            sequence: seq,
            log_time: 1_000_000_000 + u64::from(seq) * 10_000_000,
            publish_time: 1_000_000_000 + u64::from(seq) * 10_000_000,
            data: format!(r#"{{"accel_z":9.81,"seq":{seq}}}"#).into_bytes(),
        })
        .expect("write_message");
    }
    w.finish().expect("finish mcap")
}

/// Flip one byte inside the first MCAP chunk's payload so chunk decompression or CRC32 fails.
fn flip_byte_inside_mcap_chunk(mut bytes: Vec<u8>) -> Vec<u8> {
    let mut pos = 8usize;
    let end = bytes.len() - 8;
    let mut flipped = false;
    while pos + 9 <= end {
        let op = bytes[pos];
        let len = u64::from_le_bytes(bytes[pos + 1..pos + 9].try_into().unwrap()) as usize;
        let body_start = pos + 9;
        let body_end = body_start + len;
        if op == OP_CHUNK {
            let comp_len =
                u32::from_le_bytes(bytes[body_start + 28..body_start + 32].try_into().unwrap())
                    as usize;
            let rec_start = body_start + 32 + comp_len + 8;
            assert!(rec_start < body_end, "chunk payload must be non-empty");
            bytes[rec_start] ^= 0xFF;
            flipped = true;
            break;
        }
        pos = body_end;
    }
    assert!(flipped, "expected to locate an OP_CHUNK record");
    bytes
}

fn push_mcap_str(out: &mut Vec<u8>, s: &str) {
    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn push_mcap_rec(out: &mut Vec<u8>, op: u8, body: &[u8]) {
    out.push(op);
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(body);
}

/// Build an MCAP file containing a Chunk record whose compression string is `compression_name`
/// (for example, `"permission denied"`).
fn build_mcap_with_custom_compression(compression_name: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(MCAP_MAGIC);

    let mut hdr = Vec::new();
    push_mcap_str(&mut hdr, "ros2");
    push_mcap_str(&mut hdr, "test-writer");
    push_mcap_rec(&mut buf, OP_HEADER, &hdr);

    // Build minimal inner chunk records: Schema + Channel + Message.
    let mut inner = Vec::new();
    let mut schema = Vec::new();
    schema.extend_from_slice(&1u16.to_le_bytes());
    push_mcap_str(&mut schema, "s");
    push_mcap_str(&mut schema, "jsonschema");
    schema.extend_from_slice(&2u32.to_le_bytes());
    schema.extend_from_slice(b"{}");
    push_mcap_rec(&mut inner, OP_SCHEMA, &schema);

    let mut chan = Vec::new();
    chan.extend_from_slice(&1u16.to_le_bytes());
    chan.extend_from_slice(&1u16.to_le_bytes());
    push_mcap_str(&mut chan, "/imu");
    push_mcap_str(&mut chan, "json");
    chan.extend_from_slice(&0u32.to_le_bytes());
    push_mcap_rec(&mut inner, OP_CHANNEL, &chan);

    let mut msg = Vec::new();
    msg.extend_from_slice(&1u16.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    msg.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    msg.extend_from_slice(br#"{"v":1}"#);
    push_mcap_rec(&mut inner, OP_MESSAGE, &msg);

    let mut chunk = Vec::new();
    chunk.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    chunk.extend_from_slice(&1_000_000_000u64.to_le_bytes());
    chunk.extend_from_slice(&(inner.len() as u64).to_le_bytes());
    chunk.extend_from_slice(&crc32_ieee(&inner).to_le_bytes());
    push_mcap_str(&mut chunk, compression_name);
    chunk.extend_from_slice(&(inner.len() as u64).to_le_bytes());
    chunk.extend_from_slice(&inner);
    push_mcap_rec(&mut buf, OP_CHUNK, &chunk);

    let data_crc = crc32_ieee(&buf);
    push_mcap_rec(&mut buf, OP_DATA_END, &data_crc.to_le_bytes());

    let mut footer = Vec::with_capacity(20);
    footer.extend_from_slice(&0u64.to_le_bytes());
    footer.extend_from_slice(&0u64.to_le_bytes());
    footer.extend_from_slice(&0u32.to_le_bytes());
    push_mcap_rec(&mut buf, OP_FOOTER, &footer);
    buf.extend_from_slice(MCAP_MAGIC);
    buf
}

fn broken_video_body() -> String {
    format!(
        r#"{{"track_id":"trk_bad_vid","camera_name":"front_cam","codec":"h264","raw_b64":"{}"}}"#,
        base64_encode(b"not-a-valid-h264-elementary-stream")
    )
}

fn wrong_hash_flight_policy_body() -> String {
    format!(
        r#"{{"policy_id":"fleet_bad_hash","version":1,"policy_hash":"{}","rules":[{{"rule_id":"r1","condition":{{"type":"metric_threshold","metric":"brake_g","op":">=","value":0.8}}}}]}}"#,
        "00".repeat(32)
    )
}

fn perm_denied_video_codec_body() -> String {
    format!(
        r#"{{"track_id":"trk_perm_codec","camera_name":"front_cam","codec":"permission denied","raw_b64":"{}"}}"#,
        base64_encode(b"not-a-valid-stream")
    )
}

fn perm_denied_trigger_op_body() -> &'static str {
    r#"{"policy_id":"fleet_bad_op","version":1,"rules":[{"rule_id":"r1","condition":{"type":"metric_threshold","metric":"brake_g","op":"permission denied","value":0.8}}]}"#
}

fn perm_denied_trigger_cond_type_body() -> &'static str {
    r#"{"policy_id":"fleet_bad_cond","version":1,"rules":[{"rule_id":"r1","condition":{"type":"permission denied"}}]}"#
}

fn iceberg_create_ns_body() -> &'static str {
    r#"{"namespace":["bad_input_ns"]}"#
}

fn iceberg_create_table_body() -> &'static str {
    r#"{"name":"events","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true},{"id":2,"name":"name","type":"string","required":false}]}}"#
}

fn iceberg_add_schema_max_id_body() -> String {
    format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-schema","schema":{{"type":"struct","schema-id":{},"fields":[{{"id":1,"name":"id","type":"long","required":true}},{{"id":2,"name":"name","type":"string","required":false}},{{"id":3,"name":"extra_a","type":"string","required":false}}]}},"last-column-id":3}}]}}"#,
        i64::MAX
    )
}

fn iceberg_add_schema_overflow_body() -> &'static str {
    r#"{"requirements":[],"updates":[{"action":"add-schema","schema":{"type":"struct","fields":[{"id":1,"name":"id","type":"long","required":true},{"id":2,"name":"name","type":"string","required":false},{"id":3,"name":"extra_a","type":"string","required":false},{"id":4,"name":"extra_b","type":"long","required":false}]},"last-column-id":4}]}"#
}

fn iceberg_add_sort_order_max_id_body() -> String {
    format!(
        r#"{{"requirements":[],"updates":[{{"action":"add-sort-order","sort-order":{{"order-id":{},"fields":[{{"source-id":1,"transform":"identity","direction":"asc","null-order":"nulls-first"}}]}}}}]}}"#,
        i64::MAX
    )
}

fn iceberg_add_sort_order_overflow_body() -> &'static str {
    r#"{"requirements":[],"updates":[{"action":"add-sort-order","sort-order":{"fields":[{"source-id":2,"transform":"identity","direction":"desc","null-order":"nulls-last"}]}}]}"#
}

#[derive(Clone)]
struct ClusterOpts {
    level: u32,
    region_id: Option<String>,
    enable_pii_redaction: bool,
    api_keys: Vec<String>,
}

fn open_node_db(dir: &Path, node_id: u64, opts: &ClusterOpts) -> Arc<TrajectDb> {
    let db_dir = dir.join(format!("db_n{node_id}_s0"));
    let mut cfg = DbConfig::new(&db_dir);
    if let Some(ref reg) = opts.region_id {
        cfg = cfg.with_region_id(reg);
    }
    cfg.enable_pii_redaction = opts.enable_pii_redaction;
    cfg.api_keys = opts.api_keys.clone();
    Arc::new(TrajectDb::open(cfg).expect("open TrajectDb"))
}

fn spawn_three_nodes(
    dir: &Path,
    addrs: &[(u64, String)],
    opts: &ClusterOpts,
) -> (Vec<Arc<MultiRaftClusterNode>>, Vec<Arc<TrajectDb>>) {
    let mut nodes = Vec::with_capacity(3);
    let mut dbs = Vec::with_capacity(3);
    for &(node_id, ref addr) in addrs {
        let node_dir = dir.join(format!("node_{node_id}"));
        let mut ncfg = MultiRaftNodeConfig::new(node_id, addr, &node_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 260;
        let node = MultiRaftClusterNode::spawn(ncfg).expect("spawn MultiRaftClusterNode");
        let db = open_node_db(dir, node_id, opts);
        let mut scfg = ShardRaftConfig::new(
            0,
            node_id,
            node.addr().to_string(),
            peers_excluding(addrs, node_id),
            node_dir,
            Arc::clone(&db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        scfg.apply_level_max_override = Some(opts.level);
        scfg.preserve_downgrade = opts.level == 1;
        node.add_shard_with_config(scfg).expect("attach shard 0");
        nodes.push(node);
        dbs.push(db);
    }
    (nodes, dbs)
}

fn wait_for_leader(
    nodes: &[Arc<MultiRaftClusterNode>],
    timeout: Duration,
) -> (usize, ShardGroupStatus) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut best: Option<(usize, ShardGroupStatus)> = None;
        for (i, n) in nodes.iter().enumerate() {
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
        assert!(Instant::now() < deadline, "timed out waiting for leader");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_all_apply_level(nodes: &[Arc<MultiRaftClusterNode>], level: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.apply_level == level))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for apply_level={level}; statuses={:?}",
            nodes
                .iter()
                .map(|n| n.shard_status(0).map(|s| (s.node_id, s.role, s.apply_level)))
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_all_applied(nodes: &[Arc<MultiRaftClusterNode>], target_idx: u64, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if nodes
            .iter()
            .all(|n| n.shard_status(0).is_ok_and(|st| st.last_applied >= target_idx))
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all nodes to apply index {target_idx}; statuses={:?}",
            nodes
                .iter()
                .map(|n| {
                    n.shard_status(0)
                        .map(|s| (s.node_id, s.last_applied, s.last_apply_error))
                })
                .collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_all_healthy(nodes: &[Arc<MultiRaftClusterNode>], ctx: &str) {
    for (i, n) in nodes.iter().enumerate() {
        let g = n.shard_group(0).expect("shard 0 group");
        let st = n.shard_status(0).expect("shard 0 status");
        assert!(
            g.apply_halted_index().is_none(),
            "{ctx}: node {i} halted at {:?}, err={:?}",
            g.apply_halted_index(),
            st.last_apply_error
        );
        assert!(
            st.last_apply_error.is_none(),
            "{ctx}: node {i} recorded apply error: {:?}",
            st.last_apply_error
        );
    }
}

fn commit_span_write(
    nodes: &[Arc<MultiRaftClusterNode>],
    tenant: Option<&str>,
    label: &str,
) -> (u64, u64) {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
        let sp = make_span(tenant, label);
        let cmd = MultiRaftCmd::from_spans(0, &[sp]);
        let last_err = match group.propose_cmd_local(cmd, None) {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(_) => {
                        wait_all_applied(nodes, idx, Duration::from_secs(8));
                        assert_all_healthy(nodes, label);
                        return (idx, term);
                    }
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(nl)) => format!("not leader: {nl:?}"),
            Err(e) => format!("propose err: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit span write '{label}': {last_err}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn commit_ddl(nodes: &[Arc<MultiRaftClusterNode>], sql: &str) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
        let last_err = match group
            .propose_cmd_local(MultiRaftCmd::execute_ddl(0, sql.to_string(), None), None)
        {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(5)) {
                    Ok(_) => {
                        wait_all_applied(nodes, idx, Duration::from_secs(8));
                        assert_all_healthy(nodes, sql);
                        return idx;
                    }
                    Err(e) => format!("wait_for_commit: {e:?}"),
                }
            }
            Ok(Err(nl)) => format!("not leader: {nl:?}"),
            Err(e) => format!("propose err: {e:?}"),
        };
        assert!(
            Instant::now() < deadline,
            "failed to commit DDL '{sql}': {last_err}"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

/// Propose an `ApplyLocalHttpWrite` through the current shard leader.
/// Returns `(http_status, body_text, entered_log)`.
fn propose_http_write(
    nodes: &[Arc<MultiRaftClusterNode>],
    method: &str,
    path: &str,
    query: &str,
    headers: BTreeMap<String, String>,
    body: &[u8],
    auth_token: Option<&str>,
) -> (u16, String, bool) {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (leader_idx, _) = wait_for_leader(nodes, Duration::from_secs(6));
        let group = nodes[leader_idx].shard_group(0).expect("leader shard 0");
        let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
            fencing_term: 0,
            method: method.into(),
            path: path.into(),
            query: query.into(),
            body_b64: base64_encode(body),
            headers: headers.clone(),
            auth_token: auth_token.map(str::to_string),
            principal: None,
        };
        match group.propose_cmd_local(cmd, None) {
            Ok(Ok((idx, term, n))) => {
                match group.wait_for_commit(idx, term, n, Duration::from_secs(8)) {
                    Ok(receipt) => {
                        wait_all_applied(nodes, idx, Duration::from_secs(8));
                        let status = receipt.http_status.expect("receipt http_status");
                        let resp_body = receipt
                            .http_body_b64
                            .as_deref()
                            .and_then(|b64| base64_decode(b64).ok())
                            .map(|b| String::from_utf8_lossy(&b).into_owned())
                            .unwrap_or_default();
                        return (status, resp_body, true);
                    }
                    Err(e) => {
                        assert!(
                            Instant::now() < deadline,
                            "wait_for_commit failed for {method} {path}: {e:?}"
                        );
                    }
                }
            }
            Ok(Err(_not_leader)) => {
                assert!(
                    Instant::now() < deadline,
                    "timed out finding leader for {method} {path}"
                );
            }
            Err(db_err) => {
                let status = match &db_err {
                    DbError::InvalidArgument(msg)
                        if msg.to_ascii_lowercase().contains("permission denied") =>
                    {
                        403
                    }
                    other => other.http_status(),
                };
                return (status, db_err.to_string(), false);
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn json_headers() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("content-type".into(), "application/json".into());
    h
}

fn superuser_principal() -> ReplicatedPrincipal {
    ReplicatedPrincipal {
        actor: "superuser".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec!["*".into()],
        unscoped_single_tenant: false,
        auth_method: "api_key".into(),
    }
}

fn octet_headers() -> BTreeMap<String, String> {
    let mut h = BTreeMap::new();
    h.insert("content-type".into(), "application/octet-stream".into());
    h
}

/// Encode a `MultiRaftCmd` into Raft log entry bytes at `level`:
/// level 1 omits `apply_level` (matching an unstamped v1.13.2 leader entry),
/// while levels 2 and 3 stamp `"apply_level": level`.
fn encode_direct_log_entry(cmd: &MultiRaftCmd, level: u32) -> Vec<u8> {
    let mut val = cmd.to_json();
    if let JsonValue::Object(ref mut map) = val {
        map.insert("purge_floor_ns".into(), JsonValue::Int(now_unix_nanos() as i64));
        if level >= 2 {
            map.insert("apply_level".into(), JsonValue::Int(i64::from(level)));
        }
    }
    val.to_canonical_string().into_bytes()
}

fn find_files_with_ext(root: &Path, ext: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|e| e.to_str()) == Some(ext) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn corrupt_file_bytes_preserve_len(path: &Path) {
    let mut data = fs::read(path).expect("read segment file to corrupt");
    assert!(!data.is_empty(), "segment file must not be empty");
    for b in &mut data {
        *b ^= 0xFF;
    }
    fs::write(path, &data).expect("write corrupted segment file");
}

#[test]
fn three_servers_levels_1_2_3_points_1_to_6_and_restart() {
    for level in [1u32, 2, 3] {
        let dir = TempDirGuard::new(&format!("3srv_p1_p6_l{level}"));
        let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
        let admin_key = "super_admin_key_4xx";
        let writer_key = "role_writer_key_4xx";
        let opts = ClusterOpts {
            level,
            region_id: None,
            enable_pii_redaction: false,
            api_keys: vec![admin_key.into()],
        };
        let (mut nodes, mut dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
        wait_for_leader(&nodes, Duration::from_secs(10));
        wait_all_apply_level(&nodes, level, Duration::from_secs(10));

        // Create a non-superuser role that may write to verify RBAC writer path on MCAP.
        commit_ddl(
            &nodes,
            &format!("CREATE ROLE mcap_writer WRITE API_KEY '{writer_key}'"),
        );
        commit_ddl(&nodes, "GRANT WRITE ON sensor_frames TO mcap_writer");
        commit_ddl(&nodes, "GRANT WRITE ON spans TO mcap_writer");

        // Set up Iceberg namespace, table, and max schema-id / sort-order-id for Point 4.
        let (st_ns, b_ns, _) = propose_http_write(
            &nodes,
            "POST",
            "/v1/namespaces",
            "",
            json_headers(),
            iceberg_create_ns_body().as_bytes(),
            Some(admin_key),
        );
        assert_eq!(st_ns, 200, "level {level} create ns: {b_ns}");
        let (st_tbl, b_tbl, _) = propose_http_write(
            &nodes,
            "POST",
            "/v1/namespaces/bad_input_ns/tables",
            "",
            json_headers(),
            iceberg_create_table_body().as_bytes(),
            Some(admin_key),
        );
        assert_eq!(st_tbl, 200, "level {level} create table: {b_tbl}");
        // At apply level 1, Iceberg table commits only accept `add-snapshot` updates and reject
        // schema/sort-order updates with `400 "missing 'add-snapshot' action"`, so the level-2+
        // schema-id and sort-order-id overflow arms cannot be reached at level 1.
        if level >= 2 {
            let (st_sm, b_sm, _) = propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces/bad_input_ns/tables/events",
                "",
                json_headers(),
                iceberg_add_schema_max_id_body().as_bytes(),
                Some(admin_key),
            );
            assert_eq!(st_sm, 200, "level {level} add max schema-id: {b_sm}");
            let (st_om, b_om, _) = propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces/bad_input_ns/tables/events",
                "",
                json_headers(),
                iceberg_add_sort_order_max_id_body().as_bytes(),
                Some(admin_key),
            );
            assert_eq!(st_om, 200, "level {level} add max sort-order-id: {b_om}");
        }

        // --- Point 1: MCAP (4 malformed cases, refused before log with 400) ---
        let flipped_chunk = flip_byte_inside_mcap_chunk(build_valid_mcap(McapCompression::Zstd));
        let perm_denied_mcap = build_mcap_with_custom_compression("permission denied");
        let b64_x_body = format!(r#"{{"mcap_base64":"{}"}}"#, base64_encode(b"x"));

        let mcap_cases: Vec<(&str, BTreeMap<String, String>, Vec<u8>)> = vec![
            ("mcap_raw_x", octet_headers(), b"x".to_vec()),
            ("mcap_base64_x", json_headers(), b64_x_body.into_bytes()),
            ("mcap_chunk_bitflip", octet_headers(), flipped_chunk),
            (
                "mcap_comp_permission_denied",
                octet_headers(),
                perm_denied_mcap,
            ),
        ];
        for (label, hdrs, body) in mcap_cases {
            let (st, resp_body, entered_log) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/robotics/mcap",
                "",
                hdrs,
                &body,
                Some(writer_key),
            );
            assert_eq!(
                st, 400,
                "level {level} {label} must return 400 (never 500 or 403), got {st}: {resp_body}"
            );
            assert!(
                !entered_log,
                "level {level} {label} must be refused on leader before log"
            );
            if label == "mcap_comp_permission_denied" {
                assert!(
                    resp_body.contains(
                        "MCAP unsupported chunk compression (expected none, lz4 or zstd)"
                    ),
                    "unexpected compression error text: {resp_body}"
                );
                assert!(!resp_body.to_ascii_lowercase().contains("permission denied"));
            }
            assert_all_healthy(&nodes, label);
            commit_span_write(&nodes, None, &format!("after_{label}_l{level}"));
        }

        // --- Point 2: Video (malformed elementary stream -> 400) ---
        {
            let (st, resp_body, _) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/robotics/video/ingest",
                "",
                json_headers(),
                broken_video_body().as_bytes(),
                Some(admin_key),
            );
            assert_eq!(
                st, 400,
                "level {level} broken video must return 400: {resp_body}"
            );
            assert_all_healthy(&nodes, "broken_video");
            commit_span_write(&nodes, None, &format!("after_video_l{level}"));

            let (st, resp_body, _) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/robotics/video/ingest",
                "",
                json_headers(),
                perm_denied_video_codec_body().as_bytes(),
                Some(admin_key),
            );
            assert_eq!(
                st, 400,
                "level {level} video codec 'permission denied' must return 400 (never 403): {resp_body}"
            );
            assert!(
                resp_body.contains("unsupported video codec (expected h264, h265, or av1)"),
                "unexpected video codec error text: {resp_body}"
            );
            assert!(
                !resp_body.to_ascii_lowercase().contains("permission denied"),
                "video codec error must not echo client text: {resp_body}"
            );
            assert_all_healthy(&nodes, "video_codec_permission_denied");
            commit_span_write(&nodes, None, &format!("after_video_codec_l{level}"));
        }

        // --- Point 3: Flight policy (wrong BLAKE3 hash -> 400, same text; fixed unsupported op/type text) ---
        {
            let (st, resp_body, _) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/robotics/flight-recorder/policy",
                "",
                json_headers(),
                wrong_hash_flight_policy_body().as_bytes(),
                Some(admin_key),
            );
            assert_eq!(
                st, 400,
                "level {level} wrong flight policy hash must return 400: {resp_body}"
            );
            assert!(
                resp_body.contains("TriggerPolicy BLAKE3 policy_hash mismatch"),
                "flight policy error must keep text: {resp_body}"
            );
            assert_all_healthy(&nodes, "wrong_flight_policy_hash");
            commit_span_write(&nodes, None, &format!("after_flight_policy_l{level}"));

            for (label, body, expected_msg) in [
                (
                    "trigger_op_permission_denied",
                    perm_denied_trigger_op_body(),
                    "unsupported trigger threshold operator",
                ),
                (
                    "trigger_cond_permission_denied",
                    perm_denied_trigger_cond_type_body(),
                    "unsupported trigger condition type",
                ),
            ] {
                let (st, resp_body, _) = propose_http_write(
                    &nodes,
                    "POST",
                    "/api/v1/robotics/flight-recorder/policy",
                    "",
                    json_headers(),
                    body.as_bytes(),
                    Some(admin_key),
                );
                assert_eq!(
                    st, 400,
                    "level {level} {label} must return 400 (never 403): {resp_body}"
                );
                assert!(
                    resp_body.contains(expected_msg),
                    "level {level} {label} unexpected error text: {resp_body}"
                );
                assert!(
                    !resp_body.to_ascii_lowercase().contains("permission denied"),
                    "level {level} {label} must not echo client text: {resp_body}"
                );
                assert_all_healthy(&nodes, label);
                commit_span_write(&nodes, None, &format!("after_{label}_l{level}"));
            }
        }

        // --- Point 4: Iceberg schema-id & sort-order order-id overflow -> 400 BadRequestException ---
        // Note: at apply level 1, the overflow arms cannot be reached because level-1 Iceberg commits
        // only support `add-snapshot` updates and return `400 "missing 'add-snapshot' action"`. 
        for (label, body) in [
            ("iceberg_schema_overflow", iceberg_add_schema_overflow_body()),
            (
                "iceberg_sort_order_overflow",
                iceberg_add_sort_order_overflow_body(),
            ),
        ] {
            let (st, resp_body, _) = propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces/bad_input_ns/tables/events",
                "",
                json_headers(),
                body.as_bytes(),
                Some(admin_key),
            );
            assert_eq!(st, 400, "level {level} {label} must return 400: {resp_body}");
            if level >= 2 {
                assert!(
                    resp_body.contains("BadRequestException"),
                    "level {level} {label} must report BadRequestException: {resp_body}"
                );
            } else {
                assert!(
                    resp_body.contains("missing 'add-snapshot' action"),
                    "level 1 {label} cannot reach overflow arms and must report missing add-snapshot: {resp_body}"
                );
            }
            assert_all_healthy(&nodes, label);
            commit_span_write(&nodes, None, &format!("after_{label}_l{level}"));
        }

        // --- Point 5: Query slot saturated -> permit granted immediately inside Raft apply ---
        {
            let gov = global_query_governor();
            let mut held_permits = Vec::new();
            while let Some(p) = gov.try_acquire_lane(QueryLane::Heavy) {
                held_permits.push(p);
            }
            while let Some(p) = gov.try_acquire_lane(QueryLane::Fast) {
                held_permits.push(p);
            }
            assert!(gov.try_acquire_lane(QueryLane::Fast).is_none());
            assert!(gov.try_acquire_lane(QueryLane::Heavy).is_none());
            let (st, resp_body, entered_log) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/query",
                "",
                json_headers(),
                format!(
                    r#"{{"query":"CREATE TABLE slot_ok_l{level} (id Int64) ENGINE = MergeTree ORDER BY id"}}"#
                )
                .as_bytes(),
                Some(admin_key),
            );
            drop(held_permits);
            assert!(entered_log);
            assert_eq!(
                st, 200,
                "level {level} replicated query write must receive permit immediately despite saturated governor: {resp_body}"
            );
            assert_all_healthy(&nodes, "query_slot_saturated");
            commit_span_write(&nodes, None, &format!("after_query_slot_l{level}"));
        }

        // --- Point 6: Non-object JSON bodies -> 400 before log, /voice/turns [] stays 201 ---
        for path in [
            "/api/v1/media/tracks",
            "/api/v1/voice/sessions",
            "/api/v1/computer-use",
            "/api/v1/robotics/frames",
            "/api/v1/robotics/plans",
        ] {
            for bad_body in ["[]", "123"] {
                let (st, resp_body, entered_log) = propose_http_write(
                    &nodes,
                    "POST",
                    path,
                    "",
                    json_headers(),
                    bad_body.as_bytes(),
                    Some(admin_key),
                );
                assert_eq!(
                    st, 400,
                    "level {level} {path} body={bad_body} must return 400: {resp_body}"
                );
                assert!(
                    !entered_log,
                    "level {level} {path} body={bad_body} must be refused before log"
                );
                assert_all_healthy(&nodes, path);
                commit_span_write(&nodes, None, &format!("after_non_obj_{level}"));
            }
        }
        for bad_turns in ["123", "[1]", r#"[{},"bad"]"#] {
            let (st, resp_body, entered_log) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/voice/turns",
                "",
                json_headers(),
                bad_turns.as_bytes(),
                Some(admin_key),
            );
            assert_eq!(
                st, 400,
                "level {level} /api/v1/voice/turns body={bad_turns} must return 400: {resp_body}"
            );
            assert!(!entered_log);
            assert_all_healthy(&nodes, "voice_turns_bad");
            commit_span_write(&nodes, None, &format!("after_bad_turns_{level}"));
        }
        {
            let (st, resp_body, _) = propose_http_write(
                &nodes,
                "POST",
                "/api/v1/voice/turns",
                "",
                json_headers(),
                b"[]",
                Some(admin_key),
            );
            assert_eq!(
                st, 201,
                "level {level} /api/v1/voice/turns [] must stay 201: {resp_body}"
            );
            assert_eq!(resp_body, "[]");
            assert_all_healthy(&nodes, "voice_turns_empty");
            commit_span_write(&nodes, None, &format!("after_empty_turns_{level}"));
        }

        // --- Restart all 3 servers and verify nobody stops and writes continue ---
        for n in &nodes {
            n.stop();
        }
        nodes.clear();
        dbs.clear();

        let (restarted_nodes, restarted_dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
        wait_for_leader(&restarted_nodes, Duration::from_secs(10));
        wait_all_apply_level(&restarted_nodes, level, Duration::from_secs(10));
        assert_all_healthy(&restarted_nodes, &format!("after_restart_l{level}"));
        commit_span_write(&restarted_nodes, None, &format!("post_restart_span_l{level}"));

        for n in &restarted_nodes {
            n.stop();
        }
        drop(restarted_nodes);
        drop(restarted_dbs);
    }
}

#[test]
fn three_servers_levels_1_2_3_direct_log_injection_points_1_to_4() {
    for level in [1u32, 2, 3] {
        let dir = TempDirGuard::new(&format!("3srv_direct_log_l{level}"));
        let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
        let opts = ClusterOpts {
            level,
            region_id: None,
            enable_pii_redaction: false,
            api_keys: Vec::new(),
        };

        // 1. Boot live 3-server cluster at `level`, set up Iceberg table with max schema/sort IDs,
        //    and commit a marker span so all 3 replicas end at the same `(prev_index, prev_term)`.
        let (nodes, dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
        wait_for_leader(&nodes, Duration::from_secs(10));
        wait_all_apply_level(&nodes, level, Duration::from_secs(10));

        assert_eq!(
            propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces",
                "",
                json_headers(),
                iceberg_create_ns_body().as_bytes(),
                None,
            )
            .0,
            200
        );
        assert_eq!(
            propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces/bad_input_ns/tables",
                "",
                json_headers(),
                iceberg_create_table_body().as_bytes(),
                None,
            )
            .0,
            200
        );
        // At apply level 1, the Iceberg schema-id / sort-order-id overflow arms cannot be reached
        // because level-1 commits return `400 "missing 'add-snapshot' action"`.
        if level >= 2 {
            let (st_s, b_s, _) = propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces/bad_input_ns/tables/events",
                "",
                json_headers(),
                iceberg_add_schema_max_id_body().as_bytes(),
                None,
            );
            assert_eq!(st_s, 200, "level {level} max schema-id: {b_s}");
            let (st_o, b_o, _) = propose_http_write(
                &nodes,
                "POST",
                "/v1/namespaces/bad_input_ns/tables/events",
                "",
                json_headers(),
                iceberg_add_sort_order_max_id_body().as_bytes(),
                None,
            );
            assert_eq!(st_o, 200, "level {level} max sort-order-id: {b_o}");
        }
        let (marker_idx, marker_term) =
            commit_span_write(&nodes, None, &format!("marker_l{level}"));
        // Ensure all 3 replicas are caught up to the same tail before stopping simultaneously so no
        // follower times out and starts an election while the leader is shutting down.
        let sync_deadline = Instant::now() + Duration::from_secs(6);
        loop {
            let sts: Vec<_> = nodes
                .iter()
                .map(|n| n.shard_status(0).expect("status"))
                .collect();
            let target = sts
                .iter()
                .map(|st| st.snapshot_index + st.log_len as u64)
                .max()
                .unwrap_or(marker_idx);
            let all_synced = target >= marker_idx
                && sts.iter().all(|st| {
                    st.last_applied == target
                        && st.commit_index == target
                        && st.snapshot_index + st.log_len as u64 == target
                });
            if all_synced {
                break;
            }
            assert!(
                Instant::now() < sync_deadline,
                "level {level}: replicas did not reach unanimous tail before stop: {sts:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        std::thread::scope(|scope| {
            for n in &nodes {
                scope.spawn(move || n.stop());
            }
        });
        drop(nodes);
        drop(dbs);

        // 2. Reopen all 3 replicas directly as ShardRaftGroups (without background timers)
        //    and inject Points 1 to 4 straight into their Raft logs as a v1.13.2 leader does.
        let mut groups = Vec::with_capacity(3);
        let mut direct_dbs = Vec::with_capacity(3);
        for &(node_id, ref addr) in &addrs {
            let db = open_node_db(dir.path(), node_id, &opts);
            let mut scfg = ShardRaftConfig::new(
                0,
                node_id,
                addr.clone(),
                peers_excluding(&addrs, node_id),
                dir.path().join(format!("node_{node_id}")),
                Arc::clone(&db),
            );
            scfg.apply_level_max_override = Some(level);
            scfg.preserve_downgrade = level == 1;
            let group = ShardRaftGroup::open(scfg).expect("open ShardRaftGroup");
            groups.push(group);
            direct_dbs.push(db);
        }

        let reopened_statuses: Vec<_> = groups
            .iter()
            .map(|g| g.status().expect("reopened status"))
            .collect();
        let mut prev_idx = reopened_statuses[0].last_applied;
        let mut prev_term = reopened_statuses[0].current_term.max(marker_term);
        for (i, st) in reopened_statuses.iter().enumerate() {
            assert_eq!(
                st.last_applied, prev_idx,
                "level {level} node {i}: reopened tail mismatch: {reopened_statuses:?}"
            );
            assert_eq!(
                st.snapshot_index + st.log_len as u64,
                prev_idx,
                "level {level} node {i}: reopened log tail != last_applied: {reopened_statuses:?}"
            );
            assert_eq!(
                st.current_term, prev_term,
                "level {level} node {i}: reopened term mismatch: {reopened_statuses:?}"
            );
        }
        assert!(
            prev_idx >= marker_idx,
            "level {level}: reopened tail {prev_idx} behind marker {marker_idx}"
        );
        let inject_term = prev_term + 1;
        let flipped_chunk = flip_byte_inside_mcap_chunk(build_valid_mcap(McapCompression::Zstd));
        let perm_denied_mcap = build_mcap_with_custom_compression("permission denied");
        let b64_x = format!(r#"{{"mcap_base64":"{}"}}"#, base64_encode(b"x"));

        let injected_cases: Vec<(&str, MultiRaftCmd)> = vec![
            (
                "mcap_raw_x",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/mcap".into(),
                    query: String::new(),
                    body_b64: base64_encode(b"x"),
                    headers: octet_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "mcap_base64_x",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/mcap".into(),
                    query: String::new(),
                    body_b64: base64_encode(b64_x.as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "mcap_chunk_bitflip",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/mcap".into(),
                    query: String::new(),
                    body_b64: base64_encode(&flipped_chunk),
                    headers: octet_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "mcap_comp_permission_denied",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/mcap".into(),
                    query: String::new(),
                    body_b64: base64_encode(&perm_denied_mcap),
                    headers: octet_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "broken_video",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/video/ingest".into(),
                    query: String::new(),
                    body_b64: base64_encode(broken_video_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "video_codec_permission_denied",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/video/ingest".into(),
                    query: String::new(),
                    body_b64: base64_encode(perm_denied_video_codec_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "trigger_op_permission_denied",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/flight-recorder/policy".into(),
                    query: String::new(),
                    body_b64: base64_encode(perm_denied_trigger_op_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "trigger_cond_permission_denied",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/flight-recorder/policy".into(),
                    query: String::new(),
                    body_b64: base64_encode(perm_denied_trigger_cond_type_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "wrong_flight_policy_hash",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/api/v1/robotics/flight-recorder/policy".into(),
                    query: String::new(),
                    body_b64: base64_encode(wrong_hash_flight_policy_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "iceberg_schema_overflow",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/v1/namespaces/bad_input_ns/tables/events".into(),
                    query: String::new(),
                    body_b64: base64_encode(iceberg_add_schema_overflow_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
            (
                "iceberg_sort_order_overflow",
                MultiRaftCmd::ApplyLocalHttpWrite {
                    fencing_term: inject_term,
                    method: "POST".into(),
                    path: "/v1/namespaces/bad_input_ns/tables/events".into(),
                    query: String::new(),
                    body_b64: base64_encode(iceberg_add_sort_order_overflow_body().as_bytes()),
                    headers: json_headers(),
                    auth_token: None,
                    principal: Some(superuser_principal()),
                },
            ),
        ];

        for (label, cmd) in injected_cases {
            let next_idx = prev_idx + 1;
            let entry_bytes = encode_direct_log_entry(&cmd, level);
            for (i, group) in groups.iter().enumerate() {
                let leader_id = if i == 0 { 2 } else { 1 };
                let ae = AppendEntriesReq {
                    term: inject_term,
                    leader_id,
                    prev_log_index: prev_idx,
                    prev_log_term: prev_term,
                    leader_commit: next_idx,
                    entries: vec![RaftLogEntry {
                        index: next_idx,
                        term: inject_term,
                        command: entry_bytes.clone(),
                    }],
                };
                let resp = group
                    .handle_append_entries(&ae)
                    .expect("handle_append_entries");
                assert!(resp.success, "level {level} node {i} {label} append failed");
                assert_eq!(
                    group.last_applied_index(),
                    next_idx,
                    "level {level} node {i} {label} did not advance last_applied"
                );
                assert!(
                    group.apply_halted_index().is_none(),
                    "level {level} node {i} {label} halted unexpectedly: {:?}",
                    group.status().unwrap().last_apply_error
                );
                let (http_st, http_body) = group
                    .applied_http_response(next_idx)
                    .unwrap_or_else(|| {
                        let st = group.status().unwrap();
                        panic!(
                            "level {level} node {i} {label} idx={next_idx} missing applied_http_response; status={st:?}"
                        );
                    });
                let body_txt = String::from_utf8_lossy(&http_body);
                assert_eq!(
                    http_st, 400,
                    "level {level} node {i} direct log {label} must record HTTP 400, got {http_st}: {body_txt}"
                );
                if label.starts_with("iceberg_") {
                    if level >= 2 {
                        assert!(
                            body_txt.contains("BadRequestException"),
                            "level {level} node {i} {label} body must contain BadRequestException: {body_txt}"
                        );
                    } else {
                        assert!(
                            body_txt.contains("missing 'add-snapshot' action"),
                            "level 1 node {i} {label} cannot reach overflow arms: {body_txt}"
                        );
                    }
                }
                if label.ends_with("_permission_denied") {
                    assert!(
                        !body_txt.to_ascii_lowercase().contains("permission denied"),
                        "level {level} node {i} direct log {label} must not echo client text: {body_txt}"
                    );
                }
            }
            prev_idx = next_idx;
            prev_term = inject_term;
        }

        drop(groups);
        drop(direct_dbs);

        // 3. Restart all 3 servers as a live cluster and verify none halt on replay and writes work.
        let (restarted_nodes, restarted_dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
        wait_for_leader(&restarted_nodes, Duration::from_secs(10));
        wait_all_apply_level(&restarted_nodes, level, Duration::from_secs(10));
        assert_all_healthy(&restarted_nodes, &format!("direct_log_restart_l{level}"));
        commit_span_write(
            &restarted_nodes,
            None,
            &format!("after_direct_log_restart_l{level}"),
        );
        for n in &restarted_nodes {
            n.stop();
        }
        drop(restarted_nodes);
        drop(restarted_dbs);
    }
}

#[test]
fn three_servers_unreadable_segment_during_mcap_upload_returns_500_and_halts_only_that_server() {
    let dir = TempDirGuard::new("unreadable_seg_mcap");
    let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
    let admin_key = "mcap_seg_admin_key";
    let writer_key = "mcap_seg_writer_key";
    let opts = ClusterOpts {
        level: 3,
        region_id: None,
        enable_pii_redaction: false,
        api_keys: vec![admin_key.into()],
    };
    let (nodes, dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
    let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(10));
    wait_all_apply_level(&nodes, 3, Duration::from_secs(10));

    // Create a tenant-scoped writer role with an RLS policy so MCAP apply reads the flushed
    // eval_lsm `.tsst` segment on every replica.
    commit_ddl(
        &nodes,
        &format!("CREATE ROLE seg_mcap_writer WRITE API_KEY '{writer_key}'"),
    );
    commit_ddl(&nodes, "GRANT WRITE ON sensor_frames TO seg_mcap_writer");
    commit_ddl(&nodes, "GRANT WRITE ON spans TO seg_mcap_writer");
    commit_ddl(
        &nodes,
        "CREATE POLICY p_seg_mcap_spans ON spans FOR seg_mcap_writer USING (tenant_id = 'tenant_a')",
    );
    commit_ddl(
        &nodes,
        "CREATE POLICY p_seg_mcap_sf ON sensor_frames FOR seg_mcap_writer USING (tenant_id = 'tenant_a')",
    );

    // Flush all 3 DBs so the RLS policy is persisted in an immutable `.tsst` segment on disk.
    for db in &dbs {
        db.flush().expect("flush db");
    }

    // Pick ONE follower, restart ONLY that follower cleanly so its lazy `policy_index` is empty,
    // warm `auth_cache` via `role_exists`, and then corrupt its `.tsst` segment file(s) on disk so
    // MCAP apply hits an unreadable segment (`DbError::Corruption`/`Io` -> HTTP 500).
    let victim_idx = (0..3).find(|&i| i != leader_idx).expect("pick follower");
    let victim_node_id = (victim_idx + 1) as u64;
    let victim_addr = addrs[victim_idx].1.clone();
    let mut node_slots: Vec<Option<Arc<MultiRaftClusterNode>>> =
        nodes.into_iter().map(Some).collect();
    let mut db_slots: Vec<Option<Arc<TrajectDb>>> = dbs.into_iter().map(Some).collect();
    node_slots[victim_idx].as_ref().unwrap().stop();
    node_slots[victim_idx] = None;
    db_slots[victim_idx] = None;

    let placeholder_dir = dir.path().join(format!("node_{victim_node_id}"));
    let victim_db_dir = dir.path().join(format!("db_n{victim_node_id}_s0"));
    {
        let mut ncfg = MultiRaftNodeConfig::new(victim_node_id, &victim_addr, &placeholder_dir);
        ncfg.heartbeat_ms = 35;
        ncfg.election_timeout_ms = 260;
        let new_node = MultiRaftClusterNode::spawn(ncfg).expect("respawn victim node");
        let new_db = open_node_db(dir.path(), victim_node_id, &opts);
        let mut scfg = ShardRaftConfig::new(
            0,
            victim_node_id,
            new_node.addr().to_string(),
            peers_excluding(&addrs, victim_node_id),
            placeholder_dir,
            Arc::clone(&new_db),
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 260;
        scfg.apply_level_max_override = Some(3);
        scfg.preserve_downgrade = false;
        new_node
            .add_shard_with_config(scfg)
            .expect("reattach victim shard 0");
        node_slots[victim_idx] = Some(new_node);
        db_slots[victim_idx] = Some(new_db);
    }
    let nodes: Vec<Arc<MultiRaftClusterNode>> = node_slots.into_iter().flatten().collect();
    let dbs: Vec<Arc<TrajectDb>> = db_slots.into_iter().flatten().collect();
    wait_for_leader(&nodes, Duration::from_secs(10));
    assert!(dbs[victim_idx].role_exists("seg_mcap_writer"));

    let tsst_files = find_files_with_ext(&victim_db_dir, "tsst");
    assert!(
        !tsst_files.is_empty(),
        "expected flushed .tsst segment(s) in {}",
        victim_db_dir.display()
    );
    for tsst in &tsst_files {
        corrupt_file_bytes_preserve_len(tsst);
    }

    // Send a VALID MCAP upload through the leader: leader + healthy follower apply it with 201,
    // while ONLY the follower with the corrupted `.tsst` segment gets 500 and halts!
    let valid_mcap = build_valid_mcap(McapCompression::Zstd);
    let (cur_leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(6));
    assert_ne!(cur_leader_idx, victim_idx, "victim follower must not be leader");
    let leader_group = nodes[cur_leader_idx].shard_group(0).expect("leader group");
    let cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/robotics/mcap".into(),
        query: String::new(),
        body_b64: base64_encode(&valid_mcap),
        headers: octet_headers(),
        auth_token: Some(writer_key.into()),
        principal: None,
    };
    let (idx, term, n) = leader_group
        .propose_cmd_local(cmd, None)
        .expect("propose valid MCAP")
        .expect("leader accepted");
    let receipt = leader_group
        .wait_for_commit(idx, term, n, Duration::from_secs(8))
        .expect("wait_for_commit");
    assert_eq!(receipt.http_status, Some(201));

    // Wait for the healthy non-victim replicas to apply `idx` and for the victim follower to halt.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let healthy_ok = (0..3)
            .filter(|&i| i != victim_idx)
            .all(|i| nodes[i].shard_status(0).is_ok_and(|st| st.last_applied >= idx));
        let victim_halted = nodes[victim_idx]
            .shard_group(0)
            .unwrap()
            .apply_halted_index()
            .is_some();
        if healthy_ok && victim_halted {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expected healthy replicas to advance and ONLY victim node {victim_idx} to halt; statuses={:?}",
            nodes.iter().map(|n| n.shard_status(0)).collect::<Vec<_>>()
        );
        std::thread::sleep(Duration::from_millis(25));
    }

    let victim_status = nodes[victim_idx].shard_status(0).expect("victim status");
    let victim_err = victim_status
        .last_apply_error
        .as_deref()
        .unwrap_or_default();
    assert!(
        victim_err.contains("HTTP 500"),
        "victim follower must halt with HTTP 500 on unreadable segment, got: {victim_err}"
    );

    // The two healthy servers must NOT be halted and must still commit a subsequent span write.
    for i in (0..3).filter(|&i| i != victim_idx) {
        assert!(
            nodes[i].shard_group(0).unwrap().apply_halted_index().is_none(),
            "healthy node {i} must not halt"
        );
    }
    let sp_cmd = MultiRaftCmd::from_spans(0, &[make_span(Some("tenant_a"), "after_victim_halt")]);
    let (sp_idx, sp_term, sp_n) = leader_group
        .propose_cmd_local(sp_cmd, None)
        .expect("propose span after victim halt")
        .expect("leader accepted");
    leader_group
        .wait_for_commit(sp_idx, sp_term, sp_n, Duration::from_secs(8))
        .expect("quorum of 2 healthy servers commits span");

    for n in &nodes {
        n.stop();
    }
    drop(nodes);
    drop(dbs);

    // Also verify single-server MCAP upload with a corrupted `.tsst` segment returns 500.
    let single_dir = TempDirGuard::new("unreadable_tsst_mcap_1srv");
    {
        let mut cfg = DbConfig::new(single_dir.path());
        cfg.api_keys = vec![admin_key.into()];
        let db = TrajectDb::open(cfg).expect("open single db");
        for sql in [
            format!("CREATE ROLE seg_mcap_writer WRITE API_KEY '{writer_key}'"),
            "GRANT WRITE ON sensor_frames TO seg_mcap_writer".to_string(),
            "GRANT WRITE ON spans TO seg_mcap_writer".to_string(),
            "CREATE POLICY p_seg_mcap_spans ON spans FOR seg_mcap_writer USING (tenant_id = 'tenant_a')".to_string(),
            "CREATE POLICY p_seg_mcap_sf ON sensor_frames FOR seg_mcap_writer USING (tenant_id = 'tenant_a')".to_string(),
        ] {
            let mut h = HashMap::new();
            h.insert("content-type".into(), "application/json".into());
            h.insert("authorization".into(), format!("Bearer {admin_key}"));
            let r = handle_request(
                &db,
                &HttpRequest {
                    method: "POST".into(),
                    path: "/api/v1/query".into(),
                    query: String::new(),
                    headers: h,
                    body: format!(r#"{{"sql":"{sql}"}}"#).into_bytes(),
                },
            );
            assert_eq!(r.status, 200, "1-srv DDL {sql} failed: {}", String::from_utf8_lossy(&r.body));
        }
        db.flush().expect("flush .tsst");
    }
    {
        let mut cfg = DbConfig::new(single_dir.path());
        cfg.api_keys = vec![admin_key.into()];
        let db = TrajectDb::open(cfg).expect("reopen single db");
        assert!(db.role_exists("seg_mcap_writer"));
        let tsst_files = find_files_with_ext(single_dir.path(), "tsst");
        assert!(!tsst_files.is_empty(), "expected .tsst segment file");
        for f in &tsst_files {
            corrupt_file_bytes_preserve_len(f);
        }
        let mut hdrs = HashMap::new();
        hdrs.insert("content-type".into(), "application/octet-stream".into());
        hdrs.insert("authorization".into(), format!("Bearer {writer_key}"));
        let resp = handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: "/api/v1/robotics/mcap".into(),
                query: String::new(),
                headers: hdrs,
                body: build_valid_mcap(McapCompression::Zstd),
            },
        );
        assert_eq!(
            resp.status,
            500,
            "unreadable segment during single-server MCAP upload must stay 500, got: {}",
            String::from_utf8_lossy(&resp.body)
        );
    }
}

#[test]
fn three_servers_region_direct_commands_precheck() {
    for level in [1u32, 2, 3] {
        for enable_pii in [false, true] {
            let dir = TempDirGuard::new(&format!("3srv_geo_l{level}_pii{enable_pii}"));
            let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
            let opts = ClusterOpts {
                level,
                region_id: Some("us-east-1".into()),
                enable_pii_redaction: enable_pii,
                api_keys: Vec::new(),
            };
            let (nodes, dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
            wait_for_leader(&nodes, Duration::from_secs(10));
            wait_all_apply_level(&nodes, level, Duration::from_secs(10));

            // Configure identical strict geo-residency policies on all 3 servers:
            // `tenant_us` pinned to `us-east-1` (local) and `tenant_eu` pinned to `eu-central-1`
            // (elsewhere). Note `authorize_write` ALWAYS fails closed on empty tenant_id even when
            // `default_deny_unregistered == false`: a row omitting `tenant_id` passes when
            // `materialize_row_defaults` fills in a dynamic `default_expr` (e.g.
            // `DEFAULT generateUUIDv4()`), whereas a constant default (`DEFAULT 'tenant_us'`) is
            // filled in later during storage insert and is still refused with 403.
            let us = RegionId::new("us-east-1").unwrap();
            let eu = RegionId::new("eu-central-1").unwrap();
            for db in &dbs {
                db.set_geo_residency_policy(
                    GeoResidencyPolicy::strict_pinned("tenant_us", us.clone(), vec![us.clone()])
                        .unwrap(),
                )
                .expect("pin tenant_us");
                db.set_geo_residency_policy(
                    GeoResidencyPolicy::strict_pinned("tenant_eu", eu.clone(), vec![eu.clone()])
                        .unwrap(),
                )
                .expect("pin tenant_eu");
            }

            // Create custom table with a dynamic DEFAULT tenant column materialized before geo check.
            commit_ddl(
                &nodes,
                "CREATE TABLE t_geo_us_def (id Int64, tenant_id String DEFAULT generateUUIDv4()) ENGINE = MergeTree ORDER BY id",
            );

            let (leader_idx, leader_st_before) = wait_for_leader(&nodes, Duration::from_secs(6));
            let follower_idx = (0..3).find(|&i| i != leader_idx).expect("follower");
            let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");
            let follower_group = nodes[follower_idx].shard_group(0).expect("follower group");

            // 1. Span batch for `tenant_eu` (belongs elsewhere): 403 and NOTHING enters the log.
            let log_len_before = leader_st_before.log_len;
            let eu_span_cmd =
                MultiRaftCmd::from_spans(0, &[make_span(Some("tenant_eu"), "eu_sp")]);
            let err = leader_group
                .propose_cmd_local(eu_span_cmd.clone(), None)
                .expect_err("cross-region span batch must be rejected before log");
            assert_eq!(
                err.http_status(),
                403,
                "level {level} pii={enable_pii} span batch must return 403, got: {err}"
            );
            assert_eq!(
                nodes[leader_idx].shard_status(0).unwrap().log_len,
                log_len_before,
                "level {level} pii={enable_pii} rejected span batch must not enter Raft log"
            );
            assert_all_healthy(&nodes, "after_eu_span_reject");

            // 2. Custom rows for `tenant_eu` (belongs elsewhere): 403 and NOTHING enters the log.
            let eu_row_cmd = MultiRaftCmd::insert_custom_rows(
                0,
                "t_geo_us_def".into(),
                r#"[{"id":10,"tenant_id":"tenant_eu"}]"#.into(),
                None,
            );
            let err = leader_group
                .propose_cmd_local(eu_row_cmd.clone(), None)
                .expect_err("cross-region custom rows must be rejected before log");
            assert_eq!(
                err.http_status(),
                403,
                "level {level} pii={enable_pii} custom rows must return 403, got: {err}"
            );
            assert_eq!(
                nodes[leader_idx].shard_status(0).unwrap().log_len,
                log_len_before,
                "level {level} pii={enable_pii} rejected custom rows must not enter Raft log"
            );
            assert_all_healthy(&nodes, "after_eu_rows_reject");

            // 3. Custom row with no tenant and no default on a plain table: empty tenant -> 403, nothing in log.
            commit_ddl(
                &nodes,
                "CREATE TABLE t_geo_no_def (id Int64, tenant_id String) ENGINE = MergeTree ORDER BY id",
            );
            let log_len_before_nodef = nodes[leader_idx].shard_status(0).unwrap().log_len;
            let no_def_cmd = MultiRaftCmd::insert_custom_rows(
                0,
                "t_geo_no_def".into(),
                r#"[{"id":11}]"#.into(),
                None,
            );
            let err = leader_group
                .propose_cmd_local(no_def_cmd, None)
                .expect_err("row with empty tenant and no default must be rejected before log");
            assert_eq!(err.http_status(), 403);
            assert_eq!(
                nodes[leader_idx].shard_status(0).unwrap().log_len,
                log_len_before_nodef,
                "empty-tenant row must not enter Raft log"
            );

            // 4. Empty span batch and empty custom-row batch work as today.
            {
                let empty_spans = MultiRaftCmd::from_spans(0, &[]);
                let (idx, term, n) = leader_group
                    .propose_cmd_local(empty_spans, None)
                    .expect("empty span batch allowed")
                    .expect("leader accepted");
                leader_group
                    .wait_for_commit(idx, term, n, Duration::from_secs(5))
                    .expect("commit empty span batch");
                wait_all_applied(&nodes, idx, Duration::from_secs(5));

                let empty_rows = MultiRaftCmd::insert_custom_rows(
                    0,
                    "t_geo_us_def".into(),
                    "[]".into(),
                    None,
                );
                let (idx, term, n) = leader_group
                    .propose_cmd_local(empty_rows, None)
                    .expect("empty custom rows allowed")
                    .expect("leader accepted");
                leader_group
                    .wait_for_commit(idx, term, n, Duration::from_secs(5))
                    .expect("commit empty custom rows");
                wait_all_applied(&nodes, idx, Duration::from_secs(5));
                assert_all_healthy(&nodes, "after_empty_batches");
            }

            // 5a. Row whose tenant comes from a dynamic default expression (`DEFAULT generateUUIDv4()`),
            //     materialized by `materialize_row_defaults` before the geo pre-check (non-empty and
            //     allowed because `default_deny_unregistered == false`): stored on all 3 servers.
            {
                let dyn_def_cmd = MultiRaftCmd::insert_custom_rows(
                    0,
                    "t_geo_us_def".into(),
                    r#"[{"id":42}]"#.into(),
                    None,
                );
                let (idx, term, n) = leader_group
                    .propose_cmd_local(dyn_def_cmd, None)
                    .expect("row with dynamic default tenant expression must pass geo precheck")
                    .expect("leader accepted");
                leader_group
                    .wait_for_commit(idx, term, n, Duration::from_secs(5))
                    .expect("commit dynamic default row");
                wait_all_applied(&nodes, idx, Duration::from_secs(5));
                assert_all_healthy(&nodes, "after_dynamic_default_tenant_row");
                for (i, db) in dbs.iter().enumerate() {
                    let qr = db
                        .query("SELECT id, tenant_id FROM t_geo_us_def WHERE id = 42")
                        .expect("query dynamic-default-tenant row");
                    assert_eq!(
                        qr.rows.len(),
                        1,
                        "level {level} pii={enable_pii} node {i} must store dynamic-default-tenant row"
                    );
                }
            }

            // 5b. Row omitting `tenant_id` on a table with a constant default (`DEFAULT 'tenant_us'`):
            //     constant defaults are filled in later during storage insert (not by
            //     `materialize_row_defaults`), so the row is still refused with 403 and nothing
            //     enters the Raft log.
            {
                commit_ddl(
                    &nodes,
                    "CREATE TABLE t_geo_const_def (id Int64, tenant_id String DEFAULT 'tenant_us') ENGINE = MergeTree ORDER BY id",
                );
                let log_len_before_const = nodes[leader_idx].shard_status(0).unwrap().log_len;
                let const_def_cmd = MultiRaftCmd::insert_custom_rows(
                    0,
                    "t_geo_const_def".into(),
                    r#"[{"id":43}]"#.into(),
                    None,
                );
                let err = leader_group
                    .propose_cmd_local(const_def_cmd, None)
                    .expect_err("constant DEFAULT tenant_id is filled in later and must still return 403");
                assert_eq!(
                    err.http_status(),
                    403,
                    "level {level} pii={enable_pii} constant default row must return 403, got: {err}"
                );
                assert_eq!(
                    nodes[leader_idx].shard_status(0).unwrap().log_len,
                    log_len_before_const,
                    "level {level} pii={enable_pii} rejected constant-default row must not enter Raft log"
                );
                assert_all_healthy(&nodes, "after_const_default_tenant_reject");
            }

            // 6. Non-leader (follower) must answer `NotLeader` (NOT 403) for both commands!
            let nl_span = follower_group
                .propose_cmd_local(eu_span_cmd, None)
                .expect("follower must not return geo 403 for span batch");
            assert!(
                nl_span.is_err(),
                "level {level} pii={enable_pii} follower must answer NotLeader for span batch"
            );
            let nl_rows = follower_group
                .propose_cmd_local(eu_row_cmd, None)
                .expect("follower must not return geo 403 for custom rows");
            assert!(
                nl_rows.is_err(),
                "level {level} pii={enable_pii} follower must answer NotLeader for custom rows"
            );

            for n in &nodes {
                n.stop();
            }
            drop(nodes);
            drop(dbs);
        }
    }
}

#[test]
fn three_servers_region_pii_redaction_default_deny_recheck() {
    for level in [1u32, 2, 3] {
        let dir = TempDirGuard::new(&format!("3srv_geo_pii_deny_l{level}"));
        let addrs: Vec<(u64, String)> = (1..=3).map(|id| (id, free_addr())).collect();
        let opts = ClusterOpts {
            level,
            region_id: Some("us-east-1".into()),
            enable_pii_redaction: true,
            api_keys: Vec::new(),
        };
        let (nodes, dbs) = spawn_three_nodes(dir.path(), &addrs, &opts);
        let (leader_idx, _) = wait_for_leader(&nodes, Duration::from_secs(10));
        wait_all_apply_level(&nodes, level, Duration::from_secs(10));

        let us = RegionId::new("us-east-1").unwrap();
        for db in &dbs {
            db.set_geo_default_deny_unregistered(true)
                .expect("enable default_deny_unregistered");
            db.set_geo_residency_policy(
                GeoResidencyPolicy::strict_pinned("tenant_us", us.clone(), vec![us.clone()])
                    .unwrap(),
            )
            .expect("pin tenant_us");
            // Also register a PII-shaped tenant (`123-45-6789`) pinned to the local region so the
            // pre-redaction geo check accepts it and only the post-redaction re-check catches the
            // redacted `[REDACTED_SSN]` tenant under `default_deny_unregistered`.
            db.set_geo_residency_policy(
                GeoResidencyPolicy::strict_pinned("123-45-6789", us.clone(), vec![us.clone()])
                    .unwrap(),
            )
            .expect("pin pii-shaped tenant");
        }

        let leader_group = nodes[leader_idx].shard_group(0).expect("leader group");

        // 1. Email as tenant (`ops@acme.com`) with PII redaction + default deny: already refused
        //    by the pre-redaction geo check (case 2 below with the registered SSN proves the
        //    post-redaction re-check): 403, nothing in log.
        {
            let log_len_before = nodes[leader_idx].shard_status(0).unwrap().log_len;
            let cmd = MultiRaftCmd::from_spans(0, &[make_span(Some("ops@acme.com"), "email_t")]);
            let err = leader_group
                .propose_cmd_local(cmd, None)
                .expect_err("email tenant under PII redaction + default deny must return 403");
            assert_eq!(
                err.http_status(),
                403,
                "level {level} email tenant must return 403, got: {err}"
            );
            assert_eq!(
                nodes[leader_idx].shard_status(0).unwrap().log_len,
                log_len_before,
                "level {level} rejected email tenant must not enter Raft log"
            );
            assert_all_healthy(&nodes, "after_email_tenant_reject");
        }

        // 2. Registered PII-shaped tenant (`123-45-6789` -> `[REDACTED_SSN]`): passes pre-redaction
        //    check, then post-redaction re-check catches `[REDACTED_SSN]` -> 403, nothing in log.
        {
            let log_len_before = nodes[leader_idx].shard_status(0).unwrap().log_len;
            let cmd = MultiRaftCmd::from_spans(0, &[make_span(Some("123-45-6789"), "ssn_t")]);
            let err = leader_group
                .propose_cmd_local(cmd, None)
                .expect_err("redacted tenant under default deny must be refused before log");
            assert_eq!(
                err.http_status(),
                403,
                "level {level} redacted tenant must return 403, got: {err}"
            );
            assert_eq!(
                nodes[leader_idx].shard_status(0).unwrap().log_len,
                log_len_before,
                "level {level} rejected redacted tenant must not enter Raft log"
            );
            assert_all_healthy(&nodes, "after_redacted_tenant_reject");
        }

        // 3. Allowed clean tenant (`tenant_us`) with PII in output_text: `redacted_any` is true,
        //    re-check still passes, entry commits cleanly with redacted output on all 3 servers.
        {
            let mut sp = make_span(Some("tenant_us"), "clean_t_pii_body");
            sp.output_text = "reach ops@acme.com for details".into();
            let cmd = MultiRaftCmd::from_spans(0, &[sp]);
            let (idx, term, n) = leader_group
                .propose_cmd_local(cmd, None)
                .expect("clean tenant with redacted body must pass")
                .expect("leader accepted");
            leader_group
                .wait_for_commit(idx, term, n, Duration::from_secs(5))
                .expect("commit redacted clean-tenant span");
            wait_all_applied(&nodes, idx, Duration::from_secs(5));
            assert_all_healthy(&nodes, "after_clean_tenant_pii_body");
            for (i, db) in dbs.iter().enumerate() {
                let res = db
                    .query("SELECT output_text FROM spans WHERE name = 'clean_t_pii_body'")
                    .expect("query clean_t_pii_body");
                assert_eq!(
                    res.rows.len(),
                    1,
                    "level {level} node {i}: expected 1 clean_t_pii_body row, got {:?}",
                    res.rows
                );
                let out = res.rows[0][0].as_str().unwrap_or("");
                assert!(
                    !out.contains("ops@acme.com") && out.contains("[REDACTED_EMAIL]"),
                    "level {level} node {i}: expected redacted output_text, got {out:?}"
                );
            }
        }

        for n in &nodes {
            n.stop();
        }
        drop(nodes);
        drop(dbs);
    }
}

/// Covers single-server parity for points 1-4 and 6 plus single-server migration execution.
/// Point 5 (query governor permit behavior inside a Raft apply entry vs. standalone migration
/// guard) is covered by the 3-server cluster test and unit tests in `server::mod` / `server::routes`.
#[test]
fn single_server_points_1_to_4_6_and_migration() {
    let dir = TempDirGuard::new("1srv_p1_p6");
    let db = TrajectDb::open(DbConfig::new(dir.path())).expect("open single db");

    let send = |method: &str, path: &str, content_type: &str, body: &[u8]| {
        let mut headers = HashMap::new();
        headers.insert("content-type".into(), content_type.into());
        handle_request(
            &db,
            &HttpRequest {
                method: method.into(),
                path: path.into(),
                query: String::new(),
                headers,
                body: body.to_vec(),
            },
        )
    };

    // Point 1: MCAP (all 4 variants -> 400, never 500 or 403)
    let r1 = send(
        "POST",
        "/api/v1/robotics/mcap",
        "application/octet-stream",
        b"x",
    );
    assert_eq!(r1.status, 400, "{}", String::from_utf8_lossy(&r1.body));

    let b64_x = format!(r#"{{"mcap_base64":"{}"}}"#, base64_encode(b"x"));
    let r2 = send(
        "POST",
        "/api/v1/robotics/mcap",
        "application/json",
        b64_x.as_bytes(),
    );
    assert_eq!(r2.status, 400, "{}", String::from_utf8_lossy(&r2.body));

    let flipped = flip_byte_inside_mcap_chunk(build_valid_mcap(McapCompression::Zstd));
    let r3 = send(
        "POST",
        "/api/v1/robotics/mcap",
        "application/octet-stream",
        &flipped,
    );
    assert_eq!(r3.status, 400, "{}", String::from_utf8_lossy(&r3.body));

    let perm_denied = build_mcap_with_custom_compression("permission denied");
    let r4 = send(
        "POST",
        "/api/v1/robotics/mcap",
        "application/octet-stream",
        &perm_denied,
    );
    assert_eq!(r4.status, 400, "{}", String::from_utf8_lossy(&r4.body));
    assert!(
        !String::from_utf8_lossy(&r4.body)
            .to_ascii_lowercase()
            .contains("permission denied")
    );

    // Point 2: Video -> 400
    let rv = send(
        "POST",
        "/api/v1/robotics/video/ingest",
        "application/json",
        broken_video_body().as_bytes(),
    );
    assert_eq!(rv.status, 400, "{}", String::from_utf8_lossy(&rv.body));

    // Point 3: Flight policy wrong hash -> 400 with same text
    let rf = send(
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        "application/json",
        wrong_hash_flight_policy_body().as_bytes(),
    );
    assert_eq!(rf.status, 400, "{}", String::from_utf8_lossy(&rf.body));
    assert!(
        String::from_utf8_lossy(&rf.body).contains("TriggerPolicy BLAKE3 policy_hash mismatch")
    );

    let rvc = send(
        "POST",
        "/api/v1/robotics/video/ingest",
        "application/json",
        perm_denied_video_codec_body().as_bytes(),
    );
    assert_eq!(rvc.status, 400, "{}", String::from_utf8_lossy(&rvc.body));
    assert!(
        String::from_utf8_lossy(&rvc.body)
            .contains("unsupported video codec (expected h264, h265, or av1)")
    );
    assert!(
        !String::from_utf8_lossy(&rvc.body)
            .to_ascii_lowercase()
            .contains("permission denied")
    );

    let rfo = send(
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        "application/json",
        perm_denied_trigger_op_body().as_bytes(),
    );
    assert_eq!(rfo.status, 400, "{}", String::from_utf8_lossy(&rfo.body));
    assert!(
        String::from_utf8_lossy(&rfo.body).contains("unsupported trigger threshold operator")
    );
    assert!(
        !String::from_utf8_lossy(&rfo.body)
            .to_ascii_lowercase()
            .contains("permission denied")
    );

    let rfc = send(
        "POST",
        "/api/v1/robotics/flight-recorder/policy",
        "application/json",
        perm_denied_trigger_cond_type_body().as_bytes(),
    );
    assert_eq!(rfc.status, 400, "{}", String::from_utf8_lossy(&rfc.body));
    assert!(
        String::from_utf8_lossy(&rfc.body).contains("unsupported trigger condition type")
    );
    assert!(
        !String::from_utf8_lossy(&rfc.body)
            .to_ascii_lowercase()
            .contains("permission denied")
    );

    // Point 4: Iceberg schema-id & sort-order order-id overflow -> 400 BadRequestException
    assert_eq!(
        send(
            "POST",
            "/v1/namespaces",
            "application/json",
            iceberg_create_ns_body().as_bytes(),
        )
        .status,
        200
    );
    assert_eq!(
        send(
            "POST",
            "/v1/namespaces/bad_input_ns/tables",
            "application/json",
            iceberg_create_table_body().as_bytes(),
        )
        .status,
        200
    );
    assert_eq!(
        send(
            "POST",
            "/v1/namespaces/bad_input_ns/tables/events",
            "application/json",
            iceberg_add_schema_max_id_body().as_bytes(),
        )
        .status,
        200
    );
    let ris = send(
        "POST",
        "/v1/namespaces/bad_input_ns/tables/events",
        "application/json",
        iceberg_add_schema_overflow_body().as_bytes(),
    );
    assert_eq!(ris.status, 400, "{}", String::from_utf8_lossy(&ris.body));
    assert!(String::from_utf8_lossy(&ris.body).contains("BadRequestException"));

    assert_eq!(
        send(
            "POST",
            "/v1/namespaces/bad_input_ns/tables/events",
            "application/json",
            iceberg_add_sort_order_max_id_body().as_bytes(),
        )
        .status,
        200
    );
    let rio = send(
        "POST",
        "/v1/namespaces/bad_input_ns/tables/events",
        "application/json",
        iceberg_add_sort_order_overflow_body().as_bytes(),
    );
    assert_eq!(rio.status, 400, "{}", String::from_utf8_lossy(&rio.body));
    assert!(String::from_utf8_lossy(&rio.body).contains("BadRequestException"));

    // Point 6: Non-object JSON bodies -> 400 on single server; /voice/turns [] stays 201.
    for path in [
        "/api/v1/media/tracks",
        "/api/v1/voice/sessions",
        "/api/v1/computer-use",
        "/api/v1/robotics/frames",
        "/api/v1/robotics/plans",
    ] {
        for bad in ["[]", "123", r#""text""#, "null"] {
            let r = send("POST", path, "application/json", bad.as_bytes());
            assert_eq!(
                r.status,
                400,
                "single-server {path} body={bad} must return 400: {}",
                String::from_utf8_lossy(&r.body)
            );
        }
    }
    for bad in ["123", "[1]", r#"[{},null]"#, r#""str""#] {
        let r = send("POST", "/api/v1/voice/turns", "application/json", bad.as_bytes());
        assert_eq!(
            r.status,
            400,
            "single-server /api/v1/voice/turns body={bad} must return 400: {}",
            String::from_utf8_lossy(&r.body)
        );
    }
    let empty_turns = send("POST", "/api/v1/voice/turns", "application/json", b"[]");
    assert_eq!(empty_turns.status, 201);
    assert_eq!(String::from_utf8_lossy(&empty_turns.body), "[]");

    // Verify a single-server migration executes cleanly (migration uses ReplicatedApplyGuard
    // without a Raft apply entry; unit tests in server::mod and server::routes also verify
    // governor & route behavior under ReplicatedApplyGuard directly).
    let mig_resp = send(
        "POST",
        "/api/v1/admin/migrations/record",
        "application/json",
        br#"{"version":"20261226_1srv_mig","statements":["CREATE TABLE mig_1srv_t (id Int64) ENGINE = MergeTree ORDER BY id"]}"#,
    );
    assert_eq!(
        mig_resp.status,
        200,
        "single-server migration must succeed: {}",
        String::from_utf8_lossy(&mig_resp.body)
    );
    let _ = json::parse(&String::from_utf8_lossy(&mig_resp.body)).expect("valid json");
}
