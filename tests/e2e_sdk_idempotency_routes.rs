//! End-to-end tests verifying server-side `Idempotency-Key` receipt deduplication
//! across every mutating POST route retried by the Python, TypeScript, and Go SDKs,
//! in-flight `409 Conflict` + `Retry-After: 1` signaling, and Multi-Raft replica
//! convergence when a keyed HTTP write is retried after a follower restart.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::apply_level::{
    encode_apply_level_state, APPLY_LEVEL_MIN, APPLY_LEVEL_STATE_FILE,
    LEVEL_REPLICATED_HTTP_RECEIPT_BYPASS,
};
use trajectdb::cluster::multi_raft::{
    MultiRaftClusterNode, MultiRaftNodeConfig, ShardLeaderRouter, ShardRaftConfig,
    ShardReplicaEndpoint,
};
use trajectdb::cluster::raft::RaftRole;
use trajectdb::codec::base64::{base64_encode, hex_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::video_gop::escape_rbsp;
use trajectdb::engine::IdempCheck;
use trajectdb::ingest::mcap::{
    McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::external_lake::ExternalAccessPolicy;
use trajectdb::storage::iceberg_catalog::{IcebergFieldDef, IcebergSnapshotCommit};
use trajectdb::{DbConfig, SpanId, TraceId, TrajectDb};

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    content_type: Option<&str>,
    idemp_key: Option<&str>,
    body: &str,
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).expect("connect to test HTTP server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if let Some(k) = idemp_key {
        req.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).expect("write HTTP request");
    s.flush().expect("flush HTTP request");
    let mut raw = String::new();
    s.read_to_string(&mut raw).expect("read HTTP response");
    let (hdrs, resp_body) = raw.split_once("\r\n\r\n").expect("valid HTTP response");
    let status = hdrs
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .expect("HTTP status code");
    (status, hdrs.to_string(), resp_body.to_string())
}

fn assert_idempotent_post_with_ct(
    addr: &str,
    path: &str,
    content_type: Option<&str>,
    key: &str,
    body: &str,
) -> String {
    let (st1, h1, b1) = http_request(addr, "POST", path, content_type, Some(key), body);
    assert!(
        (200..300).contains(&st1),
        "first POST {path} with key {key} failed with {st1}: {b1}"
    );
    assert!(
        !h1.to_ascii_lowercase().contains("x-idempotency-replayed"),
        "first POST {path} must not be marked replayed"
    );

    let (st2, h2, b2) = http_request(addr, "POST", path, content_type, Some(key), body);
    assert_eq!(
        st2, st1,
        "retry POST {path} with key {key} changed status from {st1} to {st2}: {b2}"
    );
    assert!(
        h2.to_ascii_lowercase()
            .contains("x-idempotency-replayed: true"),
        "retry POST {path} with key {key} missing X-Idempotency-Replayed: true; headers:\n{h2}"
    );
    assert_eq!(
        b2, b1,
        "retry POST {path} with key {key} body differed from first response"
    );
    b1
}

fn assert_idempotent_post(addr: &str, path: &str, key: &str, body: &str) -> String {
    assert_idempotent_post_with_ct(addr, path, Some("application/json"), key, body)
}

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur: 0,
            bits: 0,
        }
    }

    fn write_bit(&mut self, b: u8) {
        self.cur = (self.cur << 1) | (b & 1);
        self.bits += 1;
        if self.bits == 8 {
            self.buf.push(self.cur);
            self.cur = 0;
            self.bits = 0;
        }
    }

    fn write_bits(&mut self, val: u32, n: u8) {
        for shift in (0..n).rev() {
            self.write_bit(((val >> shift) & 1) as u8);
        }
    }

    fn write_ue(&mut self, val: u32) {
        let code_num = (val as u64) + 1;
        let width = 64 - code_num.leading_zeros();
        for _ in 0..(width - 1) {
            self.write_bit(0);
        }
        self.write_bits(code_num as u32, width as u8);
    }

    fn finish_rbsp(mut self) -> Vec<u8> {
        self.write_bit(1);
        while self.bits != 0 {
            self.write_bit(0);
        }
        self.buf
    }
}

fn build_minimal_h264_stream(width: u32, height: u32) -> Vec<u8> {
    let coded_w = width.div_ceil(16) * 16;
    let coded_h = height.div_ceil(16) * 16;
    let crop_right = (coded_w - width) / 2;
    let crop_bottom = (coded_h - height) / 2;
    let has_crop = crop_right > 0 || crop_bottom > 0;

    let mut bw = BitWriter::new();
    bw.write_bits(66, 8);
    bw.write_bits(0x00, 8);
    bw.write_bits(40, 8);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(0);
    bw.write_ue(2);
    bw.write_bit(0);
    bw.write_ue(coded_w / 16 - 1);
    bw.write_ue(coded_h / 16 - 1);
    bw.write_bit(1);
    bw.write_bit(1);
    bw.write_bit(u8::from(has_crop));
    if has_crop {
        bw.write_ue(0);
        bw.write_ue(crop_right);
        bw.write_ue(0);
        bw.write_ue(crop_bottom);
    }
    let mut sps = vec![0x67];
    sps.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    let pps = [0x68u8, 0xEE, 0x3C, 0x80];

    let mut stream = Vec::new();
    stream.extend_from_slice(&[0, 0, 0, 1]);
    stream.extend_from_slice(&sps);
    stream.extend_from_slice(&[0, 0, 0, 1]);
    stream.extend_from_slice(&pps);
    let mut idr_rbsp = vec![0x88, 0x11, 0, 0, 0, 0];
    idr_rbsp.extend_from_slice(&[0xAA; 24]);
    stream.extend_from_slice(&[0, 0, 0, 1, 0x65]);
    stream.extend_from_slice(&escape_rbsp(&idr_rbsp));

    let mut p_rbsp = vec![0x9A, 0x11, 0, 0, 0, 1];
    p_rbsp.extend_from_slice(&[0x55; 12]);
    stream.extend_from_slice(&[0, 0, 1, 0x41]);
    stream.extend_from_slice(&escape_rbsp(&p_rbsp));
    stream
}

fn build_minimal_mcap_bytes() -> Vec<u8> {
    let mut writer = McapWriter::new(
        McapHeader {
            profile: "ros2_autonomy".into(),
            library: "trajectdb-idempotency-test".into(),
        },
        McapWriteOptions {
            compression: McapCompression::Lz4,
            ..McapWriteOptions::default()
        },
    );
    let schema = writer
        .add_schema("telemetry_json", "jsonschema", b"{}")
        .expect("add mcap schema");
    let planner = writer
        .add_channel(schema, "/planner/state", "json", BTreeMap::new())
        .expect("add planner channel");
    let imu = writer
        .add_channel(schema, "/sensor/imu", "json", BTreeMap::new())
        .expect("add imu channel");
    let base = 1_700_000_000_000_000_000u64;
    for i in 0..3u64 {
        let ts = base + i * 100_000_000;
        writer
            .write_message(&McapMessage {
                channel_id: imu,
                sequence: i as u32,
                log_time: ts - 5_000_000,
                publish_time: ts - 5_000_000,
                data: br#"{"steering_torque_nm": 0.4}"#.to_vec(),
            })
            .expect("write imu message");
        writer
            .write_message(&McapMessage {
                channel_id: planner,
                sequence: i as u32,
                log_time: ts,
                publish_time: ts,
                data: br#"{"ttc_sec": 6.5, "brake_g": 0.05, "human_disengagement": false}"#.to_vec(),
            })
            .expect("write planner message");
    }
    writer.finish().expect("finish mcap")
}

fn seed_compaction_heads(db: &TrajectDb, trace_id: TraceId) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let base_ns = now_unix_nanos().saturating_add(123);
    let m0 = ChatMessage::new("user", "initial context turn");
    let m_sum = ChatMessage::new("system", "compacted summary");
    let m_post = ChatMessage::new("assistant", "post-compaction reply");

    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String("default".into()));

    let mk = |name: &str, step: u32, msgs: Vec<ChatMessage>| Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        step_index: step,
        start_ns: base_ns + (step as u64) * 10_000_000,
        end_ns: base_ns + (step as u64) * 10_000_000 + 5_000_000,
        input_messages: msgs,
        attributes: attrs.clone(),
        ..Span::default()
    };

    db.ingest_spans(vec![mk("c_turn_0", 0, vec![m0])])
        .expect("ingest compaction turn 0");
    db.ingest_spans(vec![mk("c_summary", 1, vec![m_sum.clone()])])
        .expect("ingest compaction summary");
    db.ingest_spans(vec![mk("c_post", 2, vec![m_sum, m_post])])
        .expect("ingest compaction post");

    let spans = db.get_trace_spans(&trace_id).expect("get compaction trace spans");
    let head_for = |step: u32| -> [u8; 32] {
        spans
            .iter()
            .find(|s| s.step_index == step)
            .and_then(|s| s.context_dag_head)
            .expect("span must have context_dag_head")
            .0
    };
    (head_for(0), head_for(1), head_for(2))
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
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {desc}");
}

#[test]
fn sdk_retried_mutating_post_routes_deduplicate_to_single_effect() {
    let dir = std::env::temp_dir().join(format!(
        "sdk_idemp_routes_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    let lake_dir = dir.join("lake_root");
    fs::create_dir_all(&lake_dir).expect("create lake_root dir");
    let lake_file = lake_dir.join("evals.parquet");
    fs::write(&lake_file, b"PAR1").expect("seed lake parquet marker");

    let mut cfg = DbConfig::new(&dir);
    cfg.external_access_policy = Some(ExternalAccessPolicy::with_local_root(&lake_dir));
    let db = TrajectDb::open(cfg).expect("open TrajectDb");

    // Seed Iceberg table + snapshot for /api/v1/iceberg/v1/namespaces/.../refs
    {
        let cat = db.iceberg_catalog();
        let (st_ns, _) = cat.create_namespace("ns_idem", BTreeMap::new());
        assert!(st_ns == 200 || st_ns == 409, "create_namespace: {st_ns}");
        let fields = vec![
            IcebergFieldDef::new(1, "id", "long", true),
            IcebergFieldDef::new(2, "label", "string", false),
        ];
        let (st_tbl, _) = cat.create_table("ns_idem", "events", fields, BTreeMap::new(), None);
        assert_eq!(st_tbl, 200, "create_table failed");
        let (st_s1, _) = cat.commit_table_snapshot(
            "ns_idem",
            "events",
            None,
            IcebergSnapshotCommit::append(1001, "metadata/snap-1001-manifest-list.avro"),
        );
        assert_eq!(st_s1, 200, "commit snap 1001 failed");
    }

    // Seed compaction Merkle heads on a dedicated trace for /api/v1/compaction/record
    let comp_tid = TraceId::new_random();
    let (pre_head, summary_head, post_head) = seed_compaction_heads(&db, comp_tid);

    let server = spawn_server(db.clone(), "127.0.0.1:0", 4).expect("spawn server");

    let trace_id = TraceId::new_random().to_hex();
    let span_id_1 = SpanId::new_random().to_hex();
    let span_id_2 = SpanId::new_random().to_hex();
    let span_id_otlp = SpanId::new_random().to_hex();
    let span_id_edge = SpanId::new_random().to_hex();

    // 1. /api/v1/spans (single span ingest; also includes RLVR tokens/reward for DLPack export)
    let span_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id_1}","name":"step_1","kind":"LLM","step_index":0,"start_ns":1000,"end_ns":2000,"status":"OK","input_messages":[{{"role":"user","content":"hello"}}],"output_text":"world","attributes":{{"tenant_id":"default","token_ids":[101,102,103],"reward":1.0}}}}"#
    );
    assert_idempotent_post(&server.addr, "/api/v1/spans", "sdk-span-1", &span_body);

    // 2. /api/v1/spans/batch
    let batch_body = format!(
        r#"{{"spans":[{{"trace_id":"{trace_id}","span_id":"{span_id_2}","name":"step_2","kind":"TOOL","tool_name":"lookup","tool_result":"ok","step_index":1,"start_ns":2000,"end_ns":3000,"status":"OK"}}]}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/spans/batch",
        "sdk-batch-1",
        &batch_body,
    );

    // 3. /v1/traces (OTLP JSON)
    let otlp_body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{trace_id}","spanId":"{span_id_otlp}","name":"otlp_step","startTimeUnixNano":"3000","endTimeUnixNano":"4000"}}]}}]}}]}}"#
    );
    assert_idempotent_post(&server.addr, "/v1/traces", "sdk-otlp-1", &otlp_body);

    // 4. /api/v1/edge/sync (push spans)
    let edge_body = format!(
        r#"{{"mode":"push","spans":[{{"trace_id":"{trace_id}","span_id":"{span_id_edge}","name":"edge_step","kind":"TOOL","step_index":2,"start_ns":4000,"end_ns":5000,"status":"OK"}}]}}"#
    );
    assert_idempotent_post(&server.addr, "/api/v1/edge/sync", "sdk-edge-1", &edge_body);

    // Verify exactly 4 spans exist on `trace_id` (zero duplicates from any retried ingest!)
    let span_count = db
        .query(&format!(
            "SELECT count(*) AS n FROM spans WHERE trace_id = '{trace_id}'"
        ))
        .expect("count spans")
        .rows[0][0]
        .as_i64()
        .expect("span count int");
    assert_eq!(span_count, 4, "retried span ingests must produce 4 spans");

    // 5. /api/v1/datasets and /api/v1/datasets/promote — retrying with same key MUST stay at version 1!
    let ds_body = format!(r#"{{"name":"ds_direct","trace_ids":["{trace_id}"]}}"#);
    assert_idempotent_post(&server.addr, "/api/v1/datasets", "sdk-ds-1", &ds_body);

    let promote_body = format!(
        r#"{{"name":"golden_retry","trace_ids":["{trace_id}"],"description":"v1"}}"#
    );
    let promote_resp = assert_idempotent_post(
        &server.addr,
        "/api/v1/datasets/promote",
        "sdk-promote-1",
        &promote_body,
    );
    let promote_json = json::parse(&promote_resp).expect("parse promote response");
    assert_eq!(
        promote_json.get("version").and_then(|v| v.as_i64()),
        Some(1)
    );
    let (get_ds_st, _, get_ds_body) =
        http_request(&server.addr, "GET", "/api/v1/datasets/golden_retry", None, None, "");
    assert_eq!(get_ds_st, 200, "GET dataset failed: {get_ds_body}");
    let ds_json = json::parse(&get_ds_body).expect("parse dataset");
    assert_eq!(
        ds_json.get("version").and_then(|v| v.as_i64()),
        Some(1),
        "retrying /api/v1/datasets/promote with same key must not create version 2"
    );

    // 6. /api/v1/experiments
    assert_idempotent_post(
        &server.addr,
        "/api/v1/experiments",
        "sdk-exp-1",
        r#"{"name":"exp_retry_1","dataset_name":"ds_direct","model":"gpt-5"}"#,
    );

    // 7. /api/v1/replay/<trace_id>/<step> — retrying with same key MUST replay exact checkpoint_id!
    let replay_path = format!("/api/v1/replay/{trace_id}/0");
    assert_idempotent_post(&server.addr, &replay_path, "sdk-replay-1", "{}");

    // 8. /api/v1/vectors/build
    let vec_body = format!(
        r#"{{"items":[{{"trace_id":"{trace_id}","span_id":"{span_id_1}","vector":[1.0,0.0,0.0,0.0]}}],"dim":4,"metric":"cosine","nlist":1,"store_exact_f32":true}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/vectors/build",
        "sdk-vectors-build-1",
        &vec_body,
    );

    // 9. /api/v1/scores & /api/v1/annotations
    let score_body = format!(
        r#"{{"trace_id":"{trace_id}","name":"quality","value":0.95,"source":"HEURISTIC"}}"#
    );
    assert_idempotent_post(&server.addr, "/api/v1/scores", "sdk-score-1", &score_body);

    let ann_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id_1}","label":"good","comment":"verified"}}"#
    );
    assert_idempotent_post(&server.addr, "/api/v1/annotations", "sdk-ann-1", &ann_body);

    // 10. /api/v1/blobs, /api/v1/media, /api/v1/media/image, /api/v1/computer-use, /api/v1/memories
    assert_idempotent_post(
        &server.addr,
        "/api/v1/blobs",
        "sdk-blob-1",
        r#"{"data_b64":"aGVsbG8="}"#,
    );

    let media_body = format!(
        r#"{{"trace_id":"{trace_id}","modality":"SCREENSHOT","mime_type":"image/png","data_base64":"iVBORw0KGgo="}}"#
    );
    assert_idempotent_post(&server.addr, "/api/v1/media", "sdk-media-1", &media_body);

    assert_idempotent_post(
        &server.addr,
        "/api/v1/media/image",
        "sdk-image-1",
        r#"{"width":1,"height":1,"pixel_format":"rgba8","pixels_b64":"/wAA/w=="}"#,
    );

    let action_body = format!(
        r##"{{"action_id":"act_1","trace_id":"{trace_id}","action_type":"CLICK","x":10,"y":20,"target_selector":"#ok"}}"##
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/computer-use",
        "sdk-action-1",
        &action_body,
    );

    let mem_body = r#"{"user_id":"u1","agent_name":"a1","tier":"PROCEDURAL","content":"always verify receipts"}"#;
    assert_idempotent_post(&server.addr, "/api/v1/memories", "sdk-mem-1", mem_body);

    // 11. Robotics & RL routes: frames, plans, mcap, video/ingest, spatial/ingest, flight-recorder/policy,
    //     training/per/priorities, training/dlpack/export, rl/generations, rl/signals
    let frame_body = format!(
        r#"{{"frame_id":"f1","embodiment_id":"arm1","episode_id":"ep1","trace_id":"{trace_id}","step_index":0,"control_hz":10.0,"joint_positions":[0.1,0.2]}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/robotics/frames",
        "sdk-frame-1",
        &frame_body,
    );

    let plan_body = format!(
        r#"{{"trace_id":"{trace_id}","plan_id":"plan_1","steps":["pick","place"]}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/robotics/plans",
        "sdk-plan-1",
        &plan_body,
    );

    let mcap_b64 = base64_encode(&build_minimal_mcap_bytes());
    let mcap_body = format!(
        r#"{{"mcap_base64":"{mcap_b64}","master_channel":"/planner/state","max_skew_ns":50000000}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/robotics/mcap",
        "sdk-mcap-1",
        &mcap_body,
    );

    let h264_b64 = base64_encode(&build_minimal_h264_stream(320, 240));
    let video_body = format!(
        r#"{{"track_id":"trk_vid_idem","camera_name":"front_cam","rig_id":"rig_1","codec":"h264","raw_b64":"{h264_b64}","frame_timestamps_ns":[1750000000000000000,1750000000033333333]}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/robotics/video/ingest",
        "sdk-video-1",
        &video_body,
    );

    assert_idempotent_post(
        &server.addr,
        "/api/v1/robotics/spatial/ingest",
        "sdk-spatial-1",
        r#"{"entries":[{"record_id":1,"timestamp_ns":1000,"x":1.0,"y":2.0,"z":3.0}]}"#,
    );

    let policy_body = r#"{"policy_id":"fleet_retry_v1","version":1,"rules":[{"rule_id":"r1","condition":{"type":"metric_threshold","metric":"brake_g","op":">=","value":0.8},"priority":1,"pre_trigger_ms":1000,"post_trigger_ms":1000,"cooldown_ms":500,"max_clips_per_hour":10}]}"#;
    assert_idempotent_post(
        &server.addr,
        "/api/v1/robotics/flight-recorder/policy",
        "sdk-policy-1",
        policy_body,
    );

    assert_idempotent_post(
        &server.addr,
        "/api/v1/training/per/priorities",
        "sdk-per-1",
        r#"{"updates":[{"sample_id":"s1","priority":2.5}]}"#,
    );

    assert_idempotent_post(
        &server.addr,
        "/api/v1/training/dlpack/export",
        "sdk-dlpack-1",
        r#"{"ring_path":"idem_rank0.shm","rank":0,"world_size":1,"batch_size":2,"seed":42}"#,
    );

    assert_idempotent_post(
        &server.addr,
        "/api/v1/rl/generations",
        "sdk-rlgen-1",
        r#"{"generation_id":"gen_idem_1","model_name":"m1","training_method":"GRPO"}"#,
    );

    let rl_sig_body = format!(
        r#"{{"signal_id":"sig_1","trace_id":"{trace_id}","step_index":0,"reward":1.0}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/rl/signals",
        "sdk-rlsig-1",
        &rl_sig_body,
    );

    // 12. Voice sessions, voice turns, media tracks, media track chunks
    let vs_body = format!(
        r#"{{"session_id":"vs_1","trace_id":"{trace_id}","user_id":"u1","transport":"webrtc","pipeline_arch":"CASCADED"}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/voice/sessions",
        "sdk-vs-1",
        &vs_body,
    );

    let vt_body = format!(
        r#"{{"turn_id":"vt_1","session_id":"vs_1","trace_id":"{trace_id}","user_id":"u1","turn_index":0,"speaker":"AGENT","spoken_text":"hi","generated_text":"hi"}}"#
    );
    assert_idempotent_post(&server.addr, "/api/v1/voice/turns", "sdk-vt-1", &vt_body);

    let track_body = format!(
        r#"{{"track_id":"trk_1","trace_id":"{trace_id}","modality":"AUDIO","codec":"pcm16","sample_rate_hz":16000,"channels":1}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/media/tracks",
        "sdk-trk-1",
        &track_body,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/media/tracks/trk_1/chunks",
        "sdk-trk-chunk-1",
        r#"{"start_ms":0,"end_ms":100,"data_b64":"AAAAAA=="}"#,
    );

    // 13. Compaction DAG record
    let comp_tid_hex = comp_tid.to_hex();
    let comp_body = format!(
        r#"{{"trace_id":"{comp_tid_hex}","compaction_seq":1,"pre_compaction_head":"{}","compacted_turn_hashes":["{}"],"summary_node_hash":"{}","post_compaction_first_hash":"{}","trace_head":"{}","pre_tokens":120,"summary_tokens":30,"strategy":"rolling_summary"}}"#,
        hex_encode(&pre_head),
        hex_encode(&pre_head),
        hex_encode(&summary_head),
        hex_encode(&post_head),
        hex_encode(&post_head),
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/compaction/record",
        "sdk-compaction-1",
        &comp_body,
    );

    // 14. Branches (create, merge, drop with if_exists=false -> retry MUST replay 200 instead of 404!)
    assert_idempotent_post(
        &server.addr,
        "/api/v1/branches",
        "sdk-branch-create-1",
        r#"{"name":"exp/retry_a","description":"test"}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/branches",
        "sdk-branch-create-2",
        r#"{"name":"exp/retry_b","parent":"exp/retry_a","description":"child"}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/branches/merge",
        "sdk-branch-merge-1",
        r#"{"source":"exp/retry_b","target":"exp/retry_a","policy":"source_wins"}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/branches/drop",
        "sdk-branch-drop-1",
        r#"{"name":"exp/retry_b","if_exists":false}"#,
    );

    // 15. Continuous alerts (create + drop with if_exists=false -> retry MUST replay 200 instead of 404!)
    assert_idempotent_post(
        &server.addr,
        "/api/v1/alerts",
        "sdk-alert-create-1",
        r#"{"name":"retry_latency_alert","metric":"latency_ms","condition":"GT","threshold":500.0}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/alerts/drop",
        "sdk-alert-drop-1",
        r#"{"name":"retry_latency_alert","if_exists":false}"#,
    );

    // 16. Streaming rollups, sources, CDC sinks, geo residency policies, external lake tables
    assert_idempotent_post(
        &server.addr,
        "/api/v1/streaming/rollups",
        "sdk-rollup-1",
        r#"{"name":"retry_rollup","bucket_secs":60,"group_by":["model"],"metrics":["COUNT"]}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/streaming/sources",
        "sdk-stream-src-1",
        r#"{"source_id":"kafka_idem_1","tenant_id":"default","payload_format":"otlp_json","kind":{"type":"kafka","brokers":["broker.example.com:9092"],"topic":"agent.spans.v1","partitions":[0],"consumer_group":"tdb-cg-idem","use_tls":true}}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/streaming/cdc-sinks",
        "sdk-cdc-sink-1",
        r#"{"sink_id":"webhook_idem_1","tenant_id":"default","batch_size":50,"target":{"type":"webhook","url":"https://hooks.example.com/tdb/cdc"}}"#,
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/cluster/geo/policies",
        "sdk-geo-1",
        r#"{"tenant_id":"acme_geo","home_region":"us-east-1","require_tls":false}"#,
    );

    let lake_loc = lake_file
        .canonicalize()
        .expect("canonicalize lake_file")
        .to_string_lossy()
        .replace('\\', "/");
    let lake_body = format!(
        r#"{{"name":"idem_ext_tbl","format":"PARQUET","location":"{lake_loc}","if_not_exists":false}}"#
    );
    assert_idempotent_post(
        &server.addr,
        "/api/v1/lake/external-tables",
        "sdk-lake-ext-1",
        &lake_body,
    );

    // 17. Dictionaries rows upsert & Iceberg snapshot refs
    let (cd_st, _, cd_body) = http_request(
        &server.addr,
        "POST",
        "/api/v1/query",
        Some("application/json"),
        None,
        r#"{"query":"CREATE DICTIONARY idem_dict (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())"}"#,
    );
    assert_eq!(cd_st, 200, "CREATE DICTIONARY failed: {cd_body}");
    assert_idempotent_post(
        &server.addr,
        "/api/v1/dictionaries/idem_dict/rows",
        "sdk-dict-rows-1",
        r#"{"rows":[{"key":"k1","value":"v1"}]}"#,
    );

    assert_idempotent_post(
        &server.addr,
        "/api/v1/iceberg/v1/namespaces/ns_idem/tables/events/refs",
        "sdk-iceberg-ref-1",
        r#"{"ref_name":"exp/v2","ref_type":"branch","snapshot_id":1001,"min_snapshots_to_keep":2}"#,
    );

    // 18. Admin maintenance POSTs retried by SDKs
    assert_idempotent_post(&server.addr, "/api/v1/admin/flush", "sdk-flush-1", "{}");
    assert_idempotent_post(&server.addr, "/api/v1/admin/compact", "sdk-compact-1", "{}");
    assert_idempotent_post(&server.addr, "/api/v1/admin/vacuum", "sdk-vacuum-1", "{}");
    assert_idempotent_post(&server.addr, "/api/v1/admin/scrub", "sdk-scrub-1", "{}");

    // 19. Mutating SQL via /api/v1/query, ClickHouse HTTP INSERT via /, and MCP via /mcp
    let (cr_st, _, cr_body) = http_request(
        &server.addr,
        "POST",
        "/api/v1/query",
        Some("application/json"),
        None,
        r#"{"query":"CREATE TABLE sdk_idem_log (id UInt64) ENGINE = MergeTree() ORDER BY id"}"#,
    );
    assert_eq!(cr_st, 200, "create table failed: {cr_body}");
    assert_idempotent_post(
        &server.addr,
        "/api/v1/query",
        "sdk-sql-insert-1",
        r#"{"query":"INSERT INTO sdk_idem_log VALUES (99)"}"#,
    );
    assert_idempotent_post_with_ct(
        &server.addr,
        "/?query=INSERT%20INTO%20sdk_idem_log%20FORMAT%20JSONEachRow",
        Some("text/plain"),
        "sdk-ch-insert-1",
        "{\"id\":100}\n",
    );
    let sql_cnt = db
        .query("SELECT count(*) AS n FROM sdk_idem_log WHERE id IN (99, 100)")
        .expect("count sql rows")
        .rows[0][0]
        .as_i64()
        .expect("sql count int");
    assert_eq!(sql_cnt, 2, "retried SQL and ClickHouse INSERTs must commit once each");

    let mcp_body = r#"{"jsonrpc":"2.0","id":"mcp-1","method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"user_id":"u1","agent_name":"a1","tier":"PROCEDURAL","content":"mcp idempotency check"}}}"#;
    assert_idempotent_post(&server.addr, "/mcp", "sdk-mcp-1", mcp_body);

    // 20. Verify in-flight reservation on newly added route returns 409 + Retry-After: 1
    let inflight_ck = "_|POST|/api/v1/datasets/promote|inflight-promote-key";
    assert!(
        matches!(db.begin_idempotency(inflight_ck), IdempCheck::Proceed),
        "expected fresh reservation"
    );
    let (st_409, h_409, b_409) = http_request(
        &server.addr,
        "POST",
        "/api/v1/datasets/promote",
        Some("application/json"),
        Some("inflight-promote-key"),
        &promote_body,
    );
    assert_eq!(st_409, 409, "in-flight duplicate must return 409: {b_409}");
    assert!(
        h_409.to_ascii_lowercase().contains("retry-after: 1"),
        "409 in-flight response must include Retry-After: 1; got:\n{h_409}"
    );
    db.finish_idempotency(inflight_ck, None);

    server.stop();
    drop(db);

    // Verify read-only replicas still serve POST /api/v1/replay/<trace_id>/0 (200 OK).
    let ro_db = TrajectDb::open(DbConfig::new(&dir).with_read_only(true))
        .expect("reopen seeded db read-only");
    let ro_server = spawn_server(ro_db.clone(), "127.0.0.1:0", 2)
        .expect("spawn read-only http server");
    let (ro_st, _, ro_body) = http_request(
        &ro_server.addr,
        "POST",
        &format!("/api/v1/replay/{trace_id}/0"),
        Some("application/json"),
        None,
        "{}",
    );
    assert_eq!(
        ro_st, 200,
        "read-only replica must accept POST /api/v1/replay/<trace_id>/0: {ro_body}"
    );
    assert!(
        ro_body.contains("checkpoint_id"),
        "expected replay plan body, got: {ro_body}"
    );
    ro_server.stop();
    drop(ro_db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_raft_retried_dataset_promote_converges_after_replica_restart() {
    let dir = std::env::temp_dir().join(format!(
        "mr_idemp_promote_converge_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create multi-raft test dir");

    const {
        assert!(
            LEVEL_REPLICATED_HTTP_RECEIPT_BYPASS
                <= trajectdb::cluster::apply_level::APPLY_LEVEL_MAX
        );
    }
    let next_level = LEVEL_REPLICATED_HTTP_RECEIPT_BYPASS;
    let mut nodes = Vec::new();
    let mut dbs = Vec::new();
    for i in 1..=3u64 {
        let mr_dir = dir.join(format!("mr_{i}"));
        let persist_dir = mr_dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&persist_dir).expect("create shard persist dir");
        fs::write(
            persist_dir.join(APPLY_LEVEL_STATE_FILE),
            encode_apply_level_state(next_level),
        )
        .expect("write level-2 apply_level.state");
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", &mr_dir);
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open node db"),
        );
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        let mut scfg = ShardRaftConfig::new(
            0,
            nid,
            node.addr(),
            peers,
            dir.join(format!("mr_{nid}")),
            db,
        );
        scfg.heartbeat_ms = 35;
        scfg.election_timeout_ms = 240;
        scfg.snapshot_threshold = 0;
        node.add_shard_with_config(scfg)
            .expect("add shard 0 at apply level 2");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    let mut leader_idx = None;
    wait_until(Duration::from_secs(10), "3-node leader elected", || {
        leader_idx = nodes.iter().position(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        });
        leader_idx.is_some()
    });
    let leader_idx = leader_idx.expect("leader index");
    let lag_idx = (leader_idx + 1) % 3;

    let trace_id = TraceId::new_random().to_hex();
    let span_id = SpanId::new_random().to_hex();
    let span_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"mr_step","kind":"LLM","step_index":0,"start_ns":1000,"end_ns":2000,"status":"OK"}}"#
    );
    let mut base_headers = BTreeMap::new();
    base_headers.insert("content-type".to_string(), "application/json".to_string());
    let span_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans".into(),
            String::new(),
            span_body.as_bytes(),
            base_headers.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose initial span");
    wait_until(Duration::from_secs(10), "all replicas apply span", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= span_receipt.index)
        })
    });

    // 1. Propose POST /api/v1/datasets/promote carrying Idempotency-Key.
    let promote_body = format!(
        r#"{{"name":"golden_mr","trace_ids":["{trace_id}"],"description":"replicated"}}"#
    );
    let mut keyed_headers = base_headers;
    keyed_headers.insert("idempotency-key".to_string(), "mr-promote-key-1".to_string());
    let r1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/datasets/promote".into(),
            String::new(),
            promote_body.as_bytes(),
            keyed_headers.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose first dataset promote");
    assert_eq!(r1.http_status, Some(201), "first promote must return 201");
    assert!(!r1.idempotency_replayed);

    let ds_version = |db: &Arc<TrajectDb>| -> Option<u32> {
        db.get_dataset("golden_mr", None)
            .ok()
            .flatten()
            .map(|d| d.version)
    };
    wait_until(Duration::from_secs(10), "all 3 replicas at version 1", || {
        dbs.iter().all(|db| ds_version(db) == Some(1))
    });

    // 2. Restart one follower (clearing any process-local in-memory caches).
    // Drop both the old node handle and old TrajectDb Arc BEFORE reopening so the
    // exclusive directory lock is released cleanly.
    let lag_nid = nodes[lag_idx].node_id();
    let lag_addr = nodes[lag_idx].addr().to_string();
    let lag_peers: HashMap<u64, String> = nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != lag_idx)
        .map(|(_, n)| (n.node_id(), n.addr().to_string()))
        .collect();
    let old_node = nodes.remove(lag_idx);
    old_node.stop();
    drop(old_node);
    drop(dbs.remove(lag_idx));

    let reopened_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.join(format!("db_{lag_nid}"))))
            .expect("reopen follower db"),
    );
    let mut restart_cfg =
        MultiRaftNodeConfig::new(lag_nid, &lag_addr, dir.join(format!("mr_{lag_nid}")));
    restart_cfg.heartbeat_ms = 35;
    restart_cfg.election_timeout_ms = 240;
    restart_cfg.snapshot_threshold = 0;
    let restarted_node = {
        let mut spawned = None;
        for _ in 0..20 {
            match MultiRaftClusterNode::spawn(restart_cfg.clone()) {
                Ok(n) => {
                    spawned = Some(n);
                    break;
                }
                Err(_) => thread::sleep(Duration::from_millis(25)),
            }
        }
        spawned.expect("respawn restarted follower")
    };
    let mut restart_scfg = ShardRaftConfig::new(
        0,
        lag_nid,
        restarted_node.addr(),
        lag_peers,
        dir.join(format!("mr_{lag_nid}")),
        reopened_db.clone(),
    );
    restart_scfg.heartbeat_ms = 35;
    restart_scfg.election_timeout_ms = 240;
    restart_scfg.snapshot_threshold = 0;
    restarted_node
        .add_shard_with_config(restart_scfg)
        .expect("re-attach shard 0 at apply level 2 on restarted follower");
    nodes.insert(lag_idx, restarted_node);
    dbs.insert(lag_idx, reopened_db);

    wait_until(Duration::from_secs(10), "restarted follower rejoins", || {
        nodes[lag_idx]
            .shard_status(0)
            .is_ok_and(|s| s.last_applied >= r1.index)
    });

    // 3a. Same-leader retry after follower restart: the shard leader's proposer receipt cache
    // replays the original 201 receipt without appending a second Raft entry -> single effect (v1)!
    let r_replay = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/datasets/promote".into(),
            String::new(),
            promote_body.as_bytes(),
            keyed_headers.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose same-leader retried dataset promote");
    assert_eq!(r_replay.http_status, Some(201));
    assert!(
        r_replay.idempotency_replayed,
        "same-leader retry must replay from proposer HTTP receipt cache"
    );
    assert_eq!(r_replay.index, r1.index, "replay must not append a second Raft entry");
    assert_eq!(
        dbs.iter().map(ds_version).collect::<Vec<_>>(),
        vec![Some(1), Some(1), Some(1)],
        "all 3 replicas must stay at version 1 after same-leader retry"
    );

    // 3b. Force leader failover by stopping the original leader. The new leader has a fresh
    // term-scoped proposer cache and appends a second entry with the same Idempotency-Key.
    // At apply level 2, BOTH the non-restarted survivor and the restarted follower circumvention
    // process-local db.idempotency during apply and converge deterministically to version 2!
    let old_leader = nodes.remove(leader_idx);
    old_leader.stop();
    drop(old_leader);
    drop(dbs.remove(leader_idx));

    wait_until(Duration::from_secs(10), "new leader elected after failover", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.current_term > r1.term)
        })
    });

    let r2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/datasets/promote".into(),
            String::new(),
            promote_body.as_bytes(),
            keyed_headers,
            None,
            Duration::from_secs(10),
        )
        .expect("propose post-failover dataset promote");
    assert_eq!(r2.http_status, Some(201), "post-failover promote must return 201");

    wait_until(
        Duration::from_secs(10),
        "surviving replicas apply second promote and converge to identical version 2",
        || {
            nodes.iter().all(|n| {
                n.shard_status(0)
                    .is_ok_and(|s| s.last_applied >= r2.index)
            }) && dbs.iter().all(|db| ds_version(db) == Some(2))
        },
    );

    let versions: Vec<Option<u32>> = dbs.iter().map(ds_version).collect();
    assert_eq!(
        versions,
        vec![Some(2), Some(2)],
        "surviving Multi-Raft replicas must converge to identical dataset version after follower restart + failover"
    );

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_raft_retried_allowlisted_non_idempotent_routes_deduplicate_to_single_effect() {
    let dir = std::env::temp_dir().join(format!(
        "mr_idemp_all_routes_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create multi-raft test dir");

    let mut nodes = Vec::new();
    let mut dbs = Vec::new();
    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 35;
        cfg.election_timeout_ms = 240;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open node db"),
        );
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    wait_until(Duration::from_secs(10), "3-node leader elected", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        })
    });

    let assert_mr_idempotent = |path: &str, key: &str, body: &str| {
        let mut hdrs = BTreeMap::new();
        hdrs.insert("content-type".to_string(), "application/json".to_string());
        hdrs.insert("idempotency-key".to_string(), key.to_string());

        let r1 = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                path.into(),
                String::new(),
                body.as_bytes(),
                hdrs.clone(),
                None,
                Duration::from_secs(10),
            )
            .unwrap_or_else(|e| panic!("first Multi-Raft POST {path} failed: {e}"));
        let st1 = r1.http_status.expect("first http_status");
        assert!(
            (200..300).contains(&st1),
            "first Multi-Raft POST {path} returned {st1}"
        );
        assert!(
            !r1.idempotency_replayed,
            "first Multi-Raft POST {path} must not be replayed"
        );

        let r2 = router
            .propose_local_http_write_quorum(
                0,
                "POST".into(),
                path.into(),
                String::new(),
                body.as_bytes(),
                hdrs,
                None,
                Duration::from_secs(10),
            )
            .unwrap_or_else(|e| panic!("retry Multi-Raft POST {path} failed: {e}"));
        assert_eq!(r2.http_status, r1.http_status, "retry status differed on {path}");
        assert_eq!(r2.http_body_b64, r1.http_body_b64, "retry body differed on {path}");
        assert_eq!(r2.index, r1.index, "retry on {path} must not append a second Raft entry");
        assert!(
            r2.idempotency_replayed,
            "retry Multi-Raft POST {path} must report idempotency_replayed=true"
        );
        r1
    };

    // Seed an initial span and verify /api/v1/spans deduplicates to single effect.
    let trace_id = TraceId::new_random().to_hex();
    let span_id = SpanId::new_random().to_hex();
    let span_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"mr_step_0","kind":"LLM","step_index":0,"start_ns":1000,"end_ns":2000,"status":"OK","input_messages":[{{"role":"user","content":"hi"}}],"output_text":"ok"}}"#
    );
    let r_span = assert_mr_idempotent("/api/v1/spans", "mr-span-1", &span_body);
    wait_until(Duration::from_secs(10), "all replicas apply span", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= r_span.index)
        })
    });

    // 1. /api/v1/datasets/promote — retrying with same key MUST stay at version 1 on every replica!
    let promote_body = format!(
        r#"{{"name":"mr_golden_once","trace_ids":["{trace_id}"],"description":"v1"}}"#
    );
    let r_prom = assert_mr_idempotent("/api/v1/datasets/promote", "mr-promote-once", &promote_body);
    wait_until(Duration::from_secs(10), "all replicas apply promote", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= r_prom.index)
        })
    });
    for (idx, db) in dbs.iter().enumerate() {
        let ver = db
            .get_dataset("mr_golden_once", None)
            .expect("get_dataset")
            .expect("dataset exists")
            .version;
        assert_eq!(
            ver, 1,
            "replica {idx} must hold dataset version 1 after retried promote"
        );
    }

    // 2. /api/v1/replay/<trace_id>/0 — retrying replays exact checkpoint_id!
    let replay_path = format!("/api/v1/replay/{trace_id}/0");
    assert_mr_idempotent(&replay_path, "mr-replay-once", "{}");

    // 3. /api/v1/vectors/build
    let vec_body = format!(
        r#"{{"items":[{{"trace_id":"{trace_id}","span_id":"{span_id}","vector":[1.0,0.0,0.0,0.0]}}],"dim":4,"metric":"cosine","nlist":1,"store_exact_f32":true}}"#
    );
    assert_mr_idempotent("/api/v1/vectors/build", "mr-vec-once", &vec_body);

    // 4. /api/v1/branches + /api/v1/branches/drop (if_exists=false -> retry replays 200 instead of 404!)
    assert_mr_idempotent(
        "/api/v1/branches",
        "mr-br-create",
        r#"{"name":"exp/mr_once","description":"test"}"#,
    );
    assert_mr_idempotent(
        "/api/v1/branches/drop",
        "mr-br-drop",
        r#"{"name":"exp/mr_once","if_exists":false}"#,
    );

    // 5. /api/v1/alerts + /api/v1/alerts/drop (if_exists=false -> retry replays 200 instead of 404!)
    assert_mr_idempotent(
        "/api/v1/alerts",
        "mr-alert-create",
        r#"{"name":"mr_alert_once","metric":"latency_ms","condition":"GT","threshold":250.0}"#,
    );
    assert_mr_idempotent(
        "/api/v1/alerts/drop",
        "mr-alert-drop",
        r#"{"name":"mr_alert_once","if_exists":false}"#,
    );

    // 6. /api/v1/query mutating SQL INSERT -> single row across all 3 replicas!
    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE mr_idem_log (id UInt64) ENGINE = MergeTree() ORDER BY id".into(),
            None,
            Duration::from_secs(10),
        )
        .expect("create mr_idem_log");
    let r_sql = assert_mr_idempotent(
        "/api/v1/query",
        "mr-sql-ins-once",
        r#"{"query":"INSERT INTO mr_idem_log VALUES (42)"}"#,
    );
    wait_until(Duration::from_secs(10), "all replicas apply SQL insert", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= r_sql.index)
        })
    });
    for (idx, db) in dbs.iter().enumerate() {
        let cnt = db
            .query("SELECT count(*) AS n FROM mr_idem_log WHERE id = 42")
            .expect("count mr_idem_log")
            .rows[0][0]
            .as_i64()
            .expect("count int");
        assert_eq!(
            cnt, 1,
            "replica {idx} must hold exactly 1 row after retried SQL INSERT"
        );
    }

    // 7. /api/v1/annotations (no client annotation_id), /api/v1/experiments, /api/v1/rl/generations
    let ann_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","label":"good","comment":"verified"}}"#
    );
    let r_ann = assert_mr_idempotent("/api/v1/annotations", "mr-ann-once", &ann_body);
    wait_until(Duration::from_secs(10), "all replicas apply annotation", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= r_ann.index)
        })
    });
    for (idx, db) in dbs.iter().enumerate() {
        let cnt = db
            .query(&format!(
                "SELECT count(*) AS n FROM annotations WHERE trace_id = '{trace_id}'"
            ))
            .expect("count annotations")
            .rows[0][0]
            .as_i64()
            .expect("annotation count int");
        assert_eq!(
            cnt, 1,
            "replica {idx} must hold exactly 1 annotation row after retried POST"
        );
    }

    assert_mr_idempotent(
        "/api/v1/experiments",
        "mr-exp-once",
        r#"{"name":"mr_exp_once","dataset_name":"mr_golden_once","model":"gpt-5"}"#,
    );
    assert_mr_idempotent(
        "/api/v1/rl/generations",
        "mr-rl-gen-once",
        r#"{"generation_id":"gen_mr_once","model_name":"m1","training_method":"GRPO"}"#,
    );

    // 8. ClickHouse HTTP INSERT on POST / -> single row across all 3 replicas!
    let mut ch_hdrs = BTreeMap::new();
    ch_hdrs.insert("content-type".to_string(), "text/plain".to_string());
    ch_hdrs.insert("idempotency-key".to_string(), "mr-ch-ins-once".to_string());
    let ch_r1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            "query=INSERT%20INTO%20mr_idem_log%20FORMAT%20JSONEachRow".into(),
            b"{\"id\":43}\n",
            ch_hdrs.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("first Multi-Raft CH insert");
    assert_eq!(ch_r1.http_status, Some(200));
    assert!(!ch_r1.idempotency_replayed);
    let ch_r2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/".into(),
            "query=INSERT%20INTO%20mr_idem_log%20FORMAT%20JSONEachRow".into(),
            b"{\"id\":43}\n",
            ch_hdrs,
            None,
            Duration::from_secs(10),
        )
        .expect("retry Multi-Raft CH insert");
    assert_eq!(ch_r2.http_status, Some(200));
    assert_eq!(ch_r2.index, ch_r1.index);
    assert!(ch_r2.idempotency_replayed);
    wait_until(Duration::from_secs(10), "all replicas apply CH insert", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= ch_r1.index)
        })
    });
    for (idx, db) in dbs.iter().enumerate() {
        let cnt = db
            .query("SELECT count(*) AS n FROM mr_idem_log WHERE id = 43")
            .expect("count mr_idem_log ch")
            .rows[0][0]
            .as_i64()
            .expect("count int");
        assert_eq!(
            cnt, 1,
            "replica {idx} must hold exactly 1 row after retried CH INSERT"
        );
    }

    // 9. /mcp tool call deduplicates to single effect!
    let mcp_body = r#"{"jsonrpc":"2.0","id":"mr-mcp-1","method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"user_id":"u1","agent_name":"a1","tier":"PROCEDURAL","content":"mr mcp once"}}}"#;
    assert_mr_idempotent("/mcp", "mr-mcp-once", mcp_body);

    for n in &nodes {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn multi_raft_level1_newly_added_routes_do_not_cache_local_receipts_while_direct_requests_do() {
    let dir = std::env::temp_dir().join(format!(
        "mr_idemp_level1_parity_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create level-1 parity test dir");

    // 1. Spawn a 3-node Multi-Raft shard held at apply level 1 (preserve_downgrade = true)
    //    so every committed entry applies at APPLY_LEVEL_MIN (1), matching a rolling upgrade.
    let mut nodes = Vec::new();
    let mut dbs = Vec::new();
    for i in 1..=3u64 {
        let mr_dir = dir.join(format!("mr_{i}"));
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", &mr_dir);
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        cfg.snapshot_threshold = 0;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open node db"),
        );
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        let mut scfg = ShardRaftConfig::new(
            0,
            nid,
            node.addr(),
            peers,
            dir.join(format!("mr_{nid}")),
            db,
        );
        scfg.preserve_downgrade = true;
        scfg.heartbeat_ms = 100;
        scfg.election_timeout_ms = 1000;
        scfg.snapshot_threshold = 0;
        node.add_shard_with_config(scfg)
            .expect("add shard 0 at apply level 1");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    let mut leader_idx = None;
    wait_until(Duration::from_secs(20), "level-1 leader elected", || {
        leader_idx = nodes.iter().position(|n| {
            n.shard_status(0).is_ok_and(|s| {
                s.role == RaftRole::Leader
                    && s.commit_index >= 1
                    && s.apply_level == APPLY_LEVEL_MIN
            })
        });
        leader_idx.is_some()
    });
    let leader_idx = leader_idx.expect("leader index");

    let trace_id = TraceId::new_random().to_hex();
    let span_id = SpanId::new_random().to_hex();
    let span_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"l1_step","kind":"LLM","step_index":0,"start_ns":1000,"end_ns":2000,"status":"OK"}}"#
    );
    let mut base_headers = BTreeMap::new();
    base_headers.insert("content-type".to_string(), "application/json".to_string());
    let span_receipt = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/spans".into(),
            String::new(),
            span_body.as_bytes(),
            base_headers.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("propose initial span");
    wait_until(Duration::from_secs(10), "all replicas apply span", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= span_receipt.index)
        })
    });

    // Propose keyed POST /api/v1/datasets/promote and POST /api/v1/experiments at level 1.
    let promote_body = format!(
        r#"{{"name":"l1_golden","trace_ids":["{trace_id}"],"description":"l1"}}"#
    );
    let mut promote_headers = base_headers.clone();
    promote_headers.insert("idempotency-key".to_string(), "l1-promote-key-1".to_string());
    let p1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/datasets/promote".into(),
            String::new(),
            promote_body.as_bytes(),
            promote_headers.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("first level-1 promote");
    assert_eq!(p1.http_status, Some(201));

    let exp_body = r#"{"name":"l1_exp","dataset_name":"l1_golden","model":"gpt-5"}"#;
    let mut exp_headers = base_headers;
    exp_headers.insert("idempotency-key".to_string(), "l1-exp-key-1".to_string());
    let e1 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/experiments".into(),
            String::new(),
            exp_body.as_bytes(),
            exp_headers.clone(),
            None,
            Duration::from_secs(10),
        )
        .expect("first level-1 experiment");
    assert_eq!(e1.http_status, Some(201));

    wait_until(Duration::from_secs(10), "all 3 replicas apply level-1 writes", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= e1.index && s.apply_level == APPLY_LEVEL_MIN)
        })
    });

    // Neither newly added route may have populated any replica's process-local db.idempotency!
    for (idx, db) in dbs.iter().enumerate() {
        for ck in [
            "_|POST|/api/v1/datasets/promote|l1-promote-key-1",
            "_|POST|/api/v1/experiments|l1-exp-key-1",
        ] {
            assert!(
                matches!(db.begin_idempotency(ck), IdempCheck::Proceed),
                "replica {idx} must not cache level-1 receipt for newly added route key {ck}"
            );
            db.finish_idempotency(ck, None);
        }
    }

    // Fail over the leader so the new leader has an empty proposer cache and commits a second
    // level-1 entry with the same Idempotency-Key. Every surviving replica must advance
    // identically to dataset version 2 (matching dev/v1.12.0 replicas).
    let old_leader = nodes.remove(leader_idx);
    old_leader.stop();
    drop(old_leader);
    drop(dbs.remove(leader_idx));

    wait_until(
        Duration::from_secs(20),
        "new level-1 leader elected and quorum-settled",
        || {
            let Some((new_leader_id, new_term)) = nodes.iter().find_map(|n| {
                let s = n.shard_status(0).ok()?;
                (s.role == RaftRole::Leader
                    && s.current_term > e1.term
                    && s.commit_index > e1.index
                    && s.last_applied > e1.index
                    && s.apply_level == APPLY_LEVEL_MIN)
                    .then_some((n.node_id(), s.current_term))
            }) else {
                return false;
            };
            nodes.iter().all(|n| {
                n.shard_status(0).is_ok_and(|s| {
                    s.current_term == new_term
                        && s.leader_id == Some(new_leader_id)
                        && s.last_applied > e1.index
                        && s.apply_level == APPLY_LEVEL_MIN
                })
            })
        },
    );

    let p2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/datasets/promote".into(),
            String::new(),
            promote_body.as_bytes(),
            promote_headers,
            None,
            Duration::from_secs(10),
        )
        .expect("second level-1 promote after failover");
    assert_eq!(p2.http_status, Some(201));
    let e2 = router
        .propose_local_http_write_quorum(
            0,
            "POST".into(),
            "/api/v1/experiments".into(),
            String::new(),
            exp_body.as_bytes(),
            exp_headers,
            None,
            Duration::from_secs(10),
        )
        .expect("second level-1 experiment after failover");
    assert_eq!(e2.http_status, Some(201));

    let ds_version = |db: &Arc<TrajectDb>| -> Option<u32> {
        db.get_dataset("l1_golden", None)
            .ok()
            .flatten()
            .map(|d| d.version)
    };
    wait_until(Duration::from_secs(10), "surviving replicas reach version 2 at level 1", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= e2.index && s.apply_level == APPLY_LEVEL_MIN)
        }) && dbs.iter().all(|db| ds_version(db) == Some(2))
    });
    assert_eq!(
        dbs.iter().map(ds_version).collect::<Vec<_>>(),
        vec![Some(2), Some(2)]
    );
    for n in &nodes {
        n.stop();
    }

    // 2. Direct (non-replicated) standalone HTTP requests on the exact same newly added routes
    //    must still deduplicate cleanly via X-Idempotency-Replayed: true.
    let standalone_db =
        TrajectDb::open(DbConfig::new(dir.join("standalone_db"))).expect("open standalone db");
    let server = spawn_server(standalone_db.clone(), "127.0.0.1:0", 2).expect("spawn standalone");
    let addr = server.addr.to_string();

    let (st, _, _) = http_request(
        &addr,
        "POST",
        "/api/v1/spans",
        Some("application/json"),
        None,
        &span_body,
    );
    assert!(st == 200 || st == 201);

    let (st1, h1, _) = http_request(
        &addr,
        "POST",
        "/api/v1/datasets/promote",
        Some("application/json"),
        Some("direct-promote-key-1"),
        &promote_body,
    );
    assert_eq!(st1, 201);
    assert!(!h1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let (st2, h2, _) = http_request(
        &addr,
        "POST",
        "/api/v1/datasets/promote",
        Some("application/json"),
        Some("direct-promote-key-1"),
        &promote_body,
    );
    assert_eq!(st2, 201);
    assert!(
        h2.to_ascii_lowercase()
            .contains("x-idempotency-replayed: true"),
        "direct POST /api/v1/datasets/promote must deduplicate; headers: {h2}"
    );
    assert_eq!(
        standalone_db
            .get_dataset("l1_golden", None)
            .expect("get standalone dataset")
            .expect("dataset exists")
            .version,
        1
    );

    let (es1, eh1, _) = http_request(
        &addr,
        "POST",
        "/api/v1/experiments",
        Some("application/json"),
        Some("direct-exp-key-1"),
        exp_body,
    );
    assert_eq!(es1, 201);
    assert!(!eh1.to_ascii_lowercase().contains("x-idempotency-replayed"));
    let (es2, eh2, _) = http_request(
        &addr,
        "POST",
        "/api/v1/experiments",
        Some("application/json"),
        Some("direct-exp-key-1"),
        exp_body,
    );
    assert_eq!(es2, 201);
    assert!(
        eh2.to_ascii_lowercase()
            .contains("x-idempotency-replayed: true"),
        "direct POST /api/v1/experiments must deduplicate; headers: {eh2}"
    );

    server.stop();
    drop(standalone_db);
    let _ = fs::remove_dir_all(&dir);
}
