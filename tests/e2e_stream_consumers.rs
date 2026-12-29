//! Standalone regression suite:
//! 1. Drives the REAL shipped `CARGO_BIN_EXE_trajectdb serve --allow-private-stream-brokers` binary
//!    against local TCP Kafka & NATS JetStream mock brokers (fails if `spawn_stream_consumers`
//!    wiring in `src/bin/trajectdb.rs` is removed!).
//! 2. Verifies per-span explicit ID preservation:
//!    - Binary OTLP protobuf keeps exact wire `trace_id`, `span_id`, `parent_span_id` (intact edges).
//!    - JSON `"id"` keeps exact wire ID.
//!    - Multi-span JSON arrays with mixed explicit + omitted IDs keep explicit IDs and derive
//!      deterministic BLAKE3 IDs only for omitted spans.
//! 3. Real `SIGKILL` between WAL fsync and Kafka `OffsetCommit`, followed by restart and full
//!    re-delivery, asserting exact row count with zero duplicates.
//! 4. Verifies `--allow-private-stream-brokers` is runtime-only (NOT persisted on registered
//!    sources), link-local/cloud-metadata endpoints stay permanently blocked even with the flag on,
//!    and Kafka `OffsetFetch` errors fail closed instead of silently resetting to `EARLIEST`.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::streaming::kafka_nats::{
    KAFKA_API_FIND_COORDINATOR, KafkaClientConfig, KafkaCoordinator, KafkaProduceRecord,
    KafkaWireClient, KafkaWireReader, KafkaWireWriter, PayloadFormat, StreamSourceCatalog,
    StreamSourceDef, StreamSourceKind, encode_record_batch_v2_with_codec,
};
use trajectdb::streaming::{
    NetworkEndpointPolicy, resolve_and_validate_socket_addrs,
    validate_endpoint_host_syntax_and_policy,
};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_e2e_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn send_http(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let txt = String::from_utf8_lossy(&raw).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = txt
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            if String::from_utf8_lossy(&buf).contains("200") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("trajectdb serve at {addr} did not become ready");
}

fn sql_query_json(addr: &str, sql: &str) -> JsonValue {
    let body = format!(
        r#"{{"sql":{}}}"#,
        JsonValue::String(sql.into()).to_canonical_string()
    );
    let (st, resp) = send_http(addr, "POST", "/api/v1/query", body.as_bytes());
    assert_eq!(st, 200, "SQL `{sql}` failed ({st}): {resp}");
    json::parse(&resp).unwrap_or_else(|e| panic!("invalid JSON `{resp}`: {e}"))
}

fn sql_count_spans(addr: &str) -> i64 {
    let j = sql_query_json(addr, "SELECT COUNT(*) AS c FROM spans");
    let r0 = &j.get("rows").unwrap().as_array().unwrap()[0];
    if let Some(arr) = r0.as_array() {
        arr[0].as_i64().unwrap()
    } else {
        r0.get("c").unwrap().as_i64().unwrap()
    }
}

/// Build a binary OTLP `ExportTraceServiceRequest` protobuf containing a parent+child span pair.
fn encode_otlp_parent_child_protobuf(
    trace_id: TraceId,
    root_sid: SpanId,
    child_sid: SpanId,
) -> Vec<u8> {
    let mut sp_root = ProtoWriter::new();
    sp_root.write_bytes(1, &trace_id.0);
    sp_root.write_bytes(2, &root_sid.0);
    sp_root.write_string(5, "otlp_proto_root");
    sp_root.write_fixed64(7, 1_700_000_000_000_000_001);
    sp_root.write_fixed64(8, 1_700_000_000_000_001_000);

    let mut sp_child = ProtoWriter::new();
    sp_child.write_bytes(1, &trace_id.0);
    sp_child.write_bytes(2, &child_sid.0);
    sp_child.write_bytes(4, &root_sid.0); // parent_span_id!
    sp_child.write_string(5, "otlp_proto_child");
    sp_child.write_fixed64(7, 1_700_000_000_000_000_100);
    sp_child.write_fixed64(8, 1_700_000_000_000_000_900);

    let mut scope_spans = ProtoWriter::new();
    scope_spans.write_message(2, &sp_root.into_bytes());
    scope_spans.write_message(2, &sp_child.into_bytes());

    let mut res_spans = ProtoWriter::new();
    res_spans.write_message(2, &scope_spans.into_bytes());

    let mut req = ProtoWriter::new();
    req.write_message(1, &res_spans.into_bytes());
    req.into_bytes()
}

type PartBatchMap = HashMap<i32, Vec<(i64, Vec<u8>, i64)>>;

struct MockKafkaState {
    topic: String,
    /// partition -> list of `(base_offset, encoded_record_batch_v2, end_offset_exclusive)`
    part_batches: Mutex<PartBatchMap>,
    committed: Mutex<HashMap<i32, i64>>,
    fail_offset_commit: AtomicBool,
    commit_pending: AtomicBool,
    fail_offset_fetch: AtomicBool,
    stop: AtomicBool,
}

fn spawn_multi_part_mock_kafka(state: Arc<MockKafkaState>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let handle = thread::spawn(move || {
        while !state.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                    loop {
                        let mut len_buf = [0u8; 4];
                        if sock.read_exact(&mut len_buf).is_err() {
                            break;
                        }
                        let frame_len = u32::from_be_bytes(len_buf) as usize;
                        let mut body = vec![0u8; frame_len];
                        if sock.read_exact(&mut body).is_err() {
                            break;
                        }
                        let mut r = KafkaWireReader::new(&body);
                        let api_key = r.read_i16().unwrap();
                        let _api_ver = r.read_i16().unwrap();
                        let corr_id = r.read_i32().unwrap();
                        let _client_id = r.read_nullable_string().unwrap();

                        let mut w = KafkaWireWriter::new();
                        w.write_i32(corr_id);
                        match api_key {
                            KAFKA_API_FIND_COORDINATOR => {
                                // FindCoordinator v0
                                let _group = r.read_string().unwrap();
                                w.write_i16(0);
                                w.write_i32(1);
                                w.write_string("127.0.0.1").unwrap();
                                w.write_i32(local_port);
                            }
                            9 => {
                                // OffsetFetch v1
                                let _group = r.read_string().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                let err_code: i16 = if state.fail_offset_fetch.load(Ordering::Acquire) {
                                    15 // COORDINATOR_NOT_AVAILABLE
                                } else {
                                    0
                                };
                                let cur = state
                                    .committed
                                    .lock()
                                    .unwrap()
                                    .get(&pidx)
                                    .copied()
                                    .unwrap_or(-1);
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i64(cur);
                                w.write_nullable_string(None).unwrap();
                                w.write_i16(err_code);
                            }
                            2 => {
                                // ListOffsets v1
                                let _rep = r.read_i32().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i16(0);
                                w.write_i64(-1);
                                w.write_i64(0);
                            }
                            1 => {
                                // Fetch v4
                                let _rep = r.read_i32().unwrap();
                                let _mw = r.read_i32().unwrap();
                                let _mb = r.read_i32().unwrap();
                                let _maxb = r.read_i32().unwrap();
                                let _iso = r.read_i8().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                let fetch_off = r.read_i64().unwrap();

                                let mut rec_bytes = Vec::new();
                                let mut hwm = 0i64;
                                if let Some(batches) =
                                    state.part_batches.lock().unwrap().get(&pidx)
                                {
                                    for (base_off, b, end_off) in batches {
                                        hwm = hwm.max(*end_off);
                                        if *base_off >= fetch_off {
                                            rec_bytes.extend_from_slice(b);
                                        }
                                    }
                                }
                                w.write_i32(0);
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i16(0);
                                w.write_i64(hwm);
                                w.write_i64(hwm);
                                w.write_i32(0);
                                w.write_nullable_bytes(if rec_bytes.is_empty() {
                                    None
                                } else {
                                    Some(&rec_bytes)
                                })
                                .unwrap();
                            }
                            8 => {
                                // OffsetCommit v2
                                let _group = r.read_string().unwrap();
                                let _gen = r.read_i32().unwrap();
                                let _mem = r.read_string().unwrap();
                                let _ret = r.read_i64().unwrap();
                                let _tc = r.read_array_len().unwrap();
                                let _tn = r.read_string().unwrap();
                                let _pc = r.read_array_len().unwrap();
                                let pidx = r.read_i32().unwrap();
                                let off = r.read_i64().unwrap();

                                let err_code: i16 =
                                    if state.fail_offset_commit.load(Ordering::Acquire) {
                                        if pidx == 1 {
                                            // Block after receipt of OffsetCommit and before
                                            // applying it until the child has been killed.
                                            state.commit_pending.store(true, Ordering::Release);
                                            let end = Instant::now() + Duration::from_secs(15);
                                            while state.fail_offset_commit.load(Ordering::Acquire)
                                                && Instant::now() < end
                                            {
                                                thread::sleep(Duration::from_millis(10));
                                            }
                                            state.commit_pending.store(false, Ordering::Release);
                                        }
                                        15
                                    } else {
                                        state.committed.lock().unwrap().insert(pidx, off);
                                        0
                                    };
                                w.write_i32(1);
                                w.write_string(&state.topic).unwrap();
                                w.write_i32(1);
                                w.write_i32(pidx);
                                w.write_i16(err_code);
                            }
                            _ => break,
                        }
                        let resp_bytes = w.into_bytes();
                        let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                        framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                        framed.extend_from_slice(&resp_bytes);
                        if sock.write_all(&framed).is_err() {
                            break;
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (addr, handle)
}

#[test]
fn shipped_serve_kafka_otlp_protobuf_mixed_ids_json_id_and_sigkill_replay() {
    let dir = TempDirGuard::new("kafka_serve");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    // Wire IDs that MUST be preserved verbatim (never overwritten by BLAKE3!)
    let otlp_tid = TraceId::new_random();
    let otlp_root_sid = SpanId::new_random();
    let otlp_child_sid = SpanId::new_random();
    let otlp_proto_bytes = encode_otlp_parent_child_protobuf(otlp_tid, otlp_root_sid, otlp_child_sid);

    let json_id_tid = TraceId::new_random();
    let json_id_sid = SpanId::new_random();
    let json_id_payload = format!(
        r#"{{"trace_id":"{}","id":"{}","name":"json_id_span","start_ns":1700000000000000200,"end_ns":1700000000000000300}}"#,
        json_id_tid.to_hex(),
        json_id_sid.to_hex()
    );

    let mixed_explicit_tid = TraceId::new_random();
    let mixed_explicit_sid = SpanId::new_random();
    // Multi-span JSON message where span 0 has explicit IDs and span 1 omits BOTH trace_id & span_id!
    let mixed_array_payload = format!(
        r#"[{{"trace_id":"{}","span_id":"{}","name":"mixed_explicit","start_ns":1700000000000000400,"end_ns":1700000000000000500}},{{"name":"mixed_omitted","start_ns":1700000000000000600,"end_ns":1700000000000000700}}]"#,
        mixed_explicit_tid.to_hex(),
        mixed_explicit_sid.to_hex()
    );

    let mk_rec = |payload: &[u8]| KafkaProduceRecord {
        key: None,
        value: Some(payload.to_vec()),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    // Partition 0: OTLP protobuf (2 spans) + JSON "id" (1 span), Gzip-compressed (codec=1)
    let p0_batch = encode_record_batch_v2_with_codec(
        0,
        &[mk_rec(&otlp_proto_bytes), mk_rec(json_id_payload.as_bytes())],
        1,
    )
    .unwrap();
    // Partition 1: mixed multi-span JSON array (2 spans: 1 explicit, 1 omitted), uncompressed (codec=0)
    let p1_batch = encode_record_batch_v2_with_codec(
        0,
        &[mk_rec(mixed_array_payload.as_bytes())],
        0,
    )
    .unwrap();

    let mut part_batches = HashMap::new();
    part_batches.insert(0i32, vec![(0i64, p0_batch, 2i64)]);
    part_batches.insert(1i32, vec![(0i64, p1_batch, 1i64)]);
    let kafka_state = Arc::new(MockKafkaState {
        topic: "tdb-events".into(),
        part_batches: Mutex::new(part_batches),
        committed: Mutex::new(HashMap::new()),
        // Fail OffsetCommit during Phase 1 to guarantee crash happens strictly between sync_wal
        // and broker OffsetCommit!
        fail_offset_commit: AtomicBool::new(true),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let (kafka_addr, kafka_thread) = spawn_multi_part_mock_kafka(Arc::clone(&kafka_state));

    let spawn_serve = |port: u16, allow_private: bool| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{port}");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &addr,
        ]);
        if allow_private {
            cmd.arg("--allow-private-stream-brokers");
        }
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve");
        wait_ready(&addr);
        (ChildGuard(child), addr)
    };

    // ---- Phase 1: Ingest via real `trajectdb serve`, fail OffsetCommit, then SIGKILL! ----
    {
        let (mut srv, http_addr) = spawn_serve(free_port(), true);
        // Cloud metadata endpoints MUST be rejected 403 even WITH --allow-private-stream-brokers!
        for bad_broker in ["169.254.169.254:9092", "metadata.google.internal:9092"] {
            let bad_body = format!(
                r#"{{"source_id":"bad_meta","tenant_id":"t1","kind":{{"type":"kafka","brokers":["{bad_broker}"],"topic":"t"}}}}"#
            );
            let (st, resp) = send_http(
                &http_addr,
                "POST",
                "/api/v1/streaming/sources",
                bad_body.as_bytes(),
            );
            assert_eq!(st, 403, "metadata broker {bad_broker} must return 403, got {st}: {resp}");
        }

        // Register real multi-partition [0, 1] Kafka source via HTTP!
        let reg_body = format!(
            r#"{{"source_id":"kafka_tdb","tenant_id":"t_tdb","payload_format":"auto","kind":{{"type":"kafka","brokers":["{kafka_addr}"],"topic":"tdb-events","partitions":[0,1],"consumer_group":"cg-tdb"}}}}"#
        );
        let (st, resp) = send_http(
            &http_addr,
            "POST",
            "/api/v1/streaming/sources",
            reg_body.as_bytes(),
        );
        assert_eq!(st, 201, "register kafka source failed ({st}): {resp}");

        // Wait until background `spawn_stream_consumers` in `trajectdb serve` ingests all 5 spans!
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if kafka_state.commit_pending.load(Ordering::Acquire) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            sql_count_spans(&http_addr),
            5,
            "shipped `trajectdb serve` must consume all 5 spans from partitions [0, 1]"
        );
        assert!(
            kafka_state.committed.lock().unwrap().is_empty(),
            "OffsetCommit was intentionally failing in Phase 1"
        );
        assert!(kafka_state.commit_pending.load(Ordering::Acquire));
        // The broker has the request but has not applied the offset.
        srv.0.kill().unwrap();
        let _ = srv.0.wait();
    }

    // ---- Phase 2: Restart `trajectdb serve` with OffsetCommit succeeding -> full replay dedup! ----
    kafka_state.fail_offset_commit.store(false, Ordering::Release);
    {
        let (_srv, http_addr) = spawn_serve(free_port(), true);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let c = kafka_state.committed.lock().unwrap();
            if c.get(&0).copied().unwrap_or(-1) >= 2 && c.get(&1).copied().unwrap_or(-1) >= 1 {
                break;
            }
            drop(c);
            thread::sleep(Duration::from_millis(50));
        }
        {
            let c = kafka_state.committed.lock().unwrap();
            assert_eq!(c.get(&0).copied(), Some(2), "partition 0 must commit next_offset=2");
            assert_eq!(c.get(&1).copied(), Some(1), "partition 1 must commit next_offset=1");
        }

        // Exact dedup across SIGKILL replay: STILL exactly 5 spans (zero duplicates on omitted-ID span too!)
        assert_eq!(
            sql_count_spans(&http_addr),
            5,
            "SIGKILL replay must produce EXACTLY 5 spans with 0 duplicates!"
        );

        // Verify exact OTLP protobuf trace_id, span_id, parent_span_id AND JSON "id" preserved!
        let q = sql_query_json(
            &http_addr,
            "SELECT name, trace_id, span_id, parent_span_id FROM spans ORDER BY start_ns ASC",
        );
        let rows = q.get("rows").unwrap().as_array().unwrap();
        assert_eq!(rows.len(), 5, "rows={rows:?}");
        let mut by_name: HashMap<String, (String, String, Option<String>)> = HashMap::new();
        for r in rows {
            let (nm, tid, sid, pid) = if let Some(arr) = r.as_array() {
                (
                    arr[0].as_str().unwrap().to_string(),
                    arr[1].as_str().unwrap().to_string(),
                    arr[2].as_str().unwrap().to_string(),
                    arr[3].as_str().map(str::to_string),
                )
            } else {
                (
                    r.get("name").unwrap().as_str().unwrap().to_string(),
                    r.get("trace_id").unwrap().as_str().unwrap().to_string(),
                    r.get("span_id").unwrap().as_str().unwrap().to_string(),
                    r.get("parent_span_id").and_then(|v| v.as_str()).map(str::to_string),
                )
            };
            by_name.insert(nm, (tid, sid, pid));
        }
        assert_eq!(
            by_name.get("otlp_proto_root"),
            Some(&(otlp_tid.to_hex(), otlp_root_sid.to_hex(), None)),
            "OTLP protobuf root span IDs were overwritten!"
        );
        assert_eq!(
            by_name.get("otlp_proto_child"),
            Some(&(
                otlp_tid.to_hex(),
                otlp_child_sid.to_hex(),
                Some(otlp_root_sid.to_hex()),
            )),
            "OTLP protobuf child span IDs or parent_span_id link broke!"
        );
        assert_eq!(
            by_name.get("json_id_span"),
            Some(&(json_id_tid.to_hex(), json_id_sid.to_hex(), None)),
            "JSON `id` field was overwritten!"
        );
        assert_eq!(
            by_name.get("mixed_explicit"),
            Some(&(mixed_explicit_tid.to_hex(), mixed_explicit_sid.to_hex(), None)),
            "Mixed-array explicit span IDs were overwritten!"
        );
        assert!(
            by_name.contains_key("mixed_omitted"),
            "Mixed-array omitted-ID span missing!"
        );
    }

    // ---- Phase 3: Restart WITHOUT `--allow-private-stream-brokers` -> opt-in MUST NOT persist! ----
    let extra_payload = r#"{"name":"must_not_be_consumed_without_flag","start_ns":1700000000000000900,"end_ns":1700000000000001000}"#;
    let extra_batch =
        encode_record_batch_v2_with_codec(2, &[mk_rec(extra_payload.as_bytes())], 0).unwrap();
    kafka_state
        .part_batches
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .push((2, extra_batch, 3));

    {
        let (_srv, http_addr) = spawn_serve(free_port(), false);
        let (st, src_body) = send_http(&http_addr, "GET", "/api/v1/streaming/sources", b"");
        assert_eq!(st, 200, "{src_body}");
        assert!(
            src_body.contains("\"allow_private_endpoints_for_test\":false"),
            "persisted source MUST NOT save allow_private_endpoints_for_test=true: {src_body}"
        );
        thread::sleep(Duration::from_millis(500));
        assert_eq!(
            sql_count_spans(&http_addr),
            5,
            "without --allow-private-stream-brokers, localhost Kafka broker MUST NOT be polled!"
        );
    }

    kafka_state.stop.store(true, Ordering::Release);
    kafka_thread.join().unwrap();
}

#[test]
fn shipped_serve_nats_otlp_protobuf_and_ack() {
    let dir = TempDirGuard::new("nats_serve");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let otlp_tid = TraceId::new_random();
    let otlp_root = SpanId::new_random();
    let otlp_child = SpanId::new_random();
    let otlp_bytes = encode_otlp_parent_child_protobuf(otlp_tid, otlp_root, otlp_child);

    let ack_count = Arc::new(AtomicUsize::new(0));
    let delivered = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let nats_addr = listener.local_addr().unwrap().to_string();

    let ack_c = Arc::clone(&ack_count);
    let del_c = Arc::clone(&delivered);
    let stop_c = Arc::clone(&stop);
    let payload_for_nats = otlp_bytes.clone();
    let nats_thread = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut w = sock.try_clone().unwrap();
                    let mut r = BufReader::new(sock);
                    let _ = w.write_all(b"INFO {\"server_id\":\"mock-nats\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true}\r\n");
                    let _ = w.flush();
                    let mut sub_sid = String::from("1");
                    let mut line = String::new();
                    loop {
                        if stop_c.load(Ordering::Acquire) {
                            break;
                        }
                        line.clear();
                        match r.read_line(&mut line) {
                            Ok(0) => break,
                            Err(ref e)
                                if e.kind() == std::io::ErrorKind::WouldBlock
                                    || e.kind() == std::io::ErrorKind::TimedOut =>
                            {
                                continue;
                            }
                            Err(_) => break,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                        if trimmed.starts_with("CONNECT ") {
                            continue;
                        } else if trimmed == "PING" {
                            let _ = w.write_all(b"PONG\r\n");
                            let _ = w.flush();
                        } else if trimmed.starts_with("SUB ") {
                            let parts: Vec<&str> = trimmed.split_whitespace().collect();
                            if parts.len() >= 3 {
                                sub_sid = parts.last().unwrap().to_string();
                            }
                        } else if trimmed.starts_with("PUB ") {
                            let parts: Vec<&str> = trimmed.split_whitespace().collect();
                            let subj = parts[1];
                            let nbytes: usize = parts.last().unwrap().parse().unwrap_or(0);
                            let mut body = vec![0u8; nbytes + 2];
                            if r.read_exact(&mut body).is_err() {
                                break;
                            }
                            if subj.starts_with("$JS.ACK.") {
                                if body[..nbytes].starts_with(b"+ACK") {
                                    ack_c.fetch_add(1, Ordering::AcqRel);
                                }
                            } else if subj.starts_with("$JS.API.CONSUMER.MSG.NEXT.") {
                                if !del_c.swap(true, Ordering::AcqRel) {
                                    let reply = "$JS.ACK.TRACES.c1.1.1.1.1700000000000000000.0";
                                    let hdr = format!(
                                        "MSG traces.otlp {sub_sid} {reply} {}\r\n",
                                        payload_for_nats.len()
                                    );
                                    let _ = w.write_all(hdr.as_bytes());
                                    let _ = w.write_all(&payload_for_nats);
                                    let _ = w.write_all(b"\r\n");
                                    // Signal batch end (408 Request Timeout) as JetStream does
                                    // when fewer than `batch` messages are queued.
                                    let status = b"NATS/1.0 408 Request Timeout\r\n\r\n";
                                    let end_hdr = format!(
                                        "HMSG _INBOX.resp {sub_sid} {} {}\r\n",
                                        status.len(),
                                        status.len()
                                    );
                                    let _ = w.write_all(end_hdr.as_bytes());
                                    let _ = w.write_all(status);
                                    let _ = w.write_all(b"\r\n");
                                    let _ = w.flush();
                                } else {
                                    // Signal no more messages (404 No Messages)
                                    let status = b"NATS/1.0 404 No Messages\r\n\r\n";
                                    let hdr = format!(
                                        "HMSG _INBOX.resp {sub_sid} {} {}\r\n",
                                        status.len(),
                                        status.len()
                                    );
                                    let _ = w.write_all(hdr.as_bytes());
                                    let _ = w.write_all(status);
                                    let _ = w.write_all(b"\r\n");
                                    let _ = w.flush();
                                }
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let http_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let _srv = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--allow-private-stream-brokers",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve for nats"),
    );
    wait_ready(&http_addr);

    let reg_body = format!(
        r#"{{"source_id":"nats_tdb","tenant_id":"t_nats","payload_format":"auto","kind":{{"type":"nats_jetstream","addr":"{nats_addr}","stream":"TRACES","consumer":"c1"}}}}"#
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/api/v1/streaming/sources",
        reg_body.as_bytes(),
    );
    assert_eq!(st, 201, "register nats source failed ({st}): {resp}");

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if sql_count_spans(&http_addr) >= 2 && ack_count.load(Ordering::Acquire) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(sql_count_spans(&http_addr), 2, "NATS serve consumer must ingest both OTLP protobuf spans");
    assert_eq!(ack_count.load(Ordering::Acquire), 1, "NATS serve consumer must send +ACK after WAL ingest");

    let q = sql_query_json(
        &http_addr,
        "SELECT name, trace_id, span_id, parent_span_id FROM spans ORDER BY start_ns ASC",
    );
    let rows = q.get("rows").unwrap().as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let get_col = |r: &JsonValue, idx: usize, key: &str| -> Option<String> {
        if let Some(arr) = r.as_array() {
            arr[idx].as_str().map(str::to_string)
        } else {
            r.get(key).and_then(|v| v.as_str()).map(str::to_string)
        }
    };
    assert_eq!(get_col(&rows[0], 1, "trace_id").as_deref(), Some(otlp_tid.to_hex().as_str()));
    assert_eq!(get_col(&rows[0], 2, "span_id").as_deref(), Some(otlp_root.to_hex().as_str()));
    assert_eq!(get_col(&rows[1], 1, "trace_id").as_deref(), Some(otlp_tid.to_hex().as_str()));
    assert_eq!(get_col(&rows[1], 2, "span_id").as_deref(), Some(otlp_child.to_hex().as_str()));
    assert_eq!(
        get_col(&rows[1], 3, "parent_span_id").as_deref(),
        Some(otlp_root.to_hex().as_str())
    );

    stop.store(true, Ordering::Release);
    nats_thread.join().unwrap();
}

#[test]
fn ssrf_metadata_permanently_blocked_and_offset_fetch_error_hard_fails() {
    // 1. Link-local & cloud metadata endpoints remain permanently blocked EVEN with
    //    `allow_private_endpoints_for_test: true` at BOTH syntax and DNS-resolution time!
    let priv_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    for forbidden in [
        "169.254.169.254",
        "169.254.0.1",
        "100.100.100.200",
        "[fe80::1]",
        "[fd00:ec2::254]",
        "[::ffff:169.254.169.254]",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data.ec2.internal",
    ] {
        assert!(
            validate_endpoint_host_syntax_and_policy(forbidden, 9092, &priv_policy).is_err(),
            "permanently blocked endpoint `{forbidden}` MUST fail validation even when private brokers allowed"
        );
        assert!(
            resolve_and_validate_socket_addrs(forbidden, 9092, &priv_policy).is_err(),
            "permanently blocked endpoint `{forbidden}` MUST fail connect-time resolve even when private brokers allowed"
        );
    }
    // Loopback/RFC1918 IS permitted when private brokers are allowed
    assert!(validate_endpoint_host_syntax_and_policy("127.0.0.1", 9092, &priv_policy).is_ok());
    assert!(validate_endpoint_host_syntax_and_policy("10.0.0.5", 9092, &priv_policy).is_ok());

    // 2. Kafka OffsetFetch broker error MUST propagate as Err (NOT silently fall back to EARLIEST!)
    let state = Arc::new(MockKafkaState {
        topic: "err-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(true),
        stop: AtomicBool::new(false),
    });
    let (addr, thr) = spawn_multi_part_mock_kafka(Arc::clone(&state));
    let mut cat = StreamSourceCatalog::new();
    cat.register_source(StreamSourceDef {
        source_id: "of_err".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr],
            topic: "err-topic".into(),
            partitions: vec![0],
            consumer_group: "cg-err".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();
    let res = cat.poll_kafka_with_ingest("of_err", 0, 65536, None, true, None, None, |_| Ok(()));
    assert!(
        res.is_err(),
        "Kafka OffsetFetch error MUST hard-fail instead of silently falling back to EARLIEST, got: {res:?}"
    );
    state.stop.store(true, Ordering::Release);
    thr.join().unwrap();
}

#[test]
fn quickstart_consumes_and_multiraft_refuses_and_surfaces_last_error() {
    // 1. `trajectdb quickstart --no-seed --allow-private-stream-brokers` MUST actually consume
    //    from registered Kafka sources (never return 201 with zero polling!) and surface `last_error`
    //    on `GET /api/v1/streaming/sources` for failing sources.
    let dir = TempDirGuard::new("quickstart");
    let http_port = free_port();
    let pg_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let pg_addr = format!("127.0.0.1:{pg_port}");

    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let span_json = format!(
        r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"qs-kafka-span","kind":"LLM","start_ns":1700000000000000000}}"#
    );
    let rec_batch = encode_record_batch_v2_with_codec(
        0,
        &[KafkaProduceRecord {
            key: None,
            value: Some(span_json.into_bytes()),
            timestamp_ms: None,
            headers: Vec::new(),
        }],
        0,
    )
    .unwrap();
    let mut part_batches = HashMap::new();
    part_batches.insert(0i32, vec![(0i64, rec_batch, 1i64)]);
    let k_state = Arc::new(MockKafkaState {
        topic: "qs-topic".into(),
        part_batches: Mutex::new(part_batches),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let (k_addr, k_thr) = spawn_multi_part_mock_kafka(Arc::clone(&k_state));

    let _qs = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "quickstart",
                "--no-seed",
                "--allow-private-stream-brokers",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--pg-bind",
                &pg_addr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb quickstart"),
    );
    wait_ready(&http_addr);

    let reg_body = format!(
        r#"{{"source_id":"qs_k","tenant_id":"t_qs","payload_format":"auto","kind":{{"type":"kafka","brokers":["{k_addr}"],"topic":"qs-topic","partitions":[0],"consumer_group":"qs-cg"}}}}"#
    );
    let (st_reg, b_reg) = send_http(&http_addr, "POST", "/api/v1/streaming/sources", reg_body.as_bytes());
    assert_eq!(st_reg, 201, "quickstart stream source register failed: {b_reg}");

    // Poll until quickstart background consumer ingests the Kafka span!
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let j = sql_query_json(&http_addr, "SELECT COUNT(*) AS c FROM spans WHERE name = 'qs-kafka-span'");
        let cnt = j
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|r| r.get("c").or_else(|| r.as_array().and_then(|arr| arr.first())))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if cnt == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "trajectdb quickstart returned 201 for stream source but NEVER consumed span (count={cnt})"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // Register a broken source pointing at an unused local port and verify `GET /api/v1/streaming/sources`
    // surfaces a non-null `last_error` (health visibility instead of stderr-only!).
    let dead_port = free_port();
    let bad_reg = format!(
        r#"{{"source_id":"orders:eu[0]","tenant_id":"t_qs","payload_format":"auto","kind":{{"type":"kafka","brokers":["127.0.0.1:{dead_port}"],"topic":"dead-topic","partitions":[0],"consumer_group":"dead-cg","timeout_ms":500}}}}"#
    );
    let (st_bad, b_bad) = send_http(&http_addr, "POST", "/api/v1/streaming/sources", bad_reg.as_bytes());
    assert_eq!(st_bad, 201, "register dead source failed: {b_bad}");

    let err_deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_last_error = false;
    while Instant::now() < err_deadline {
        let (st_l, b_l) = send_http(&http_addr, "GET", "/api/v1/streaming/sources", b"");
        if st_l == 200
            && let Ok(jv) = json::parse(&b_l)
            && let Some(arr) = jv.get("sources").and_then(|v| v.as_array())
            && arr.iter().any(|s| {
                s.get("source_id").and_then(|v| v.as_str()) == Some("orders:eu[0]")
                    && s.get("last_error").and_then(|v| v.as_str()).is_some_and(|e| !e.is_empty())
            })
        {
            saw_last_error = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        saw_last_error,
        "GET /api/v1/streaming/sources MUST surface non-empty last_error for failing source"
    );

    k_state.stop.store(true, Ordering::Release);
    k_thr.join().unwrap();

    // 2. Multi-Raft replica guard MUST refuse local stream source registration AND suppress polling
    //    so stream consumers NEVER silently write outside Raft!
    let mr_dir = TempDirGuard::new("multiraft_guard");
    let db_mr = trajectdb::engine::TrajectDb::open(trajectdb::engine::DbConfig::new(&mr_dir.0)).unwrap();
    db_mr.set_allow_private_stream_brokers(true);
    let def = StreamSourceDef {
            source_id: "mr_blocked".into(),
            tenant_id: "t1".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec!["127.0.0.1:9092".into()],
                topic: "t".into(),
                partitions: vec![0],
                consumer_group: "cg".into(),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 1000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
    };
    db_mr.register_stream_source(def.clone()).unwrap();
    assert_eq!(db_mr.list_stream_sources(None).unwrap().len(), 1);
    db_mr.set_multi_raft_replica_guard(true);
    let mr_err = db_mr.register_stream_source(def)
        .expect_err("Multi-Raft replica MUST refuse local stream source registration");
    assert!(
        mr_err.to_string().to_ascii_lowercase().contains("multi-raft"),
        "expected Multi-Raft refusal error, got: {mr_err}"
    );
    let http = trajectdb::server::routes::handle_request(
        &db_mr,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/api/v1/streaming/sources".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: bad_reg.into_bytes(),
        },
    );
    assert_eq!(http.status, 503);
    let mr_summary = db_mr.poll_stream_sources_once().unwrap();
    assert_eq!(mr_summary.sources_polled, 0);
    assert_eq!(mr_summary.spans_ingested, 0);
}

#[test]
fn stream_commit_waits_for_publication_even_with_async_ingest() {
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};
    use trajectdb::TrajectDb;

    let dir = TempDirGuard::new("broker_async");
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |name: &str| {
        let mut config = StatelessS3Config::new("test-stream", dir.0.join(name))
            .with_durability(StatelessDurability::Async)
            .with_manifest_poll_ttl_ms(0);
        config.flush_interval_ms = 60_000;
        TrajectDb::open_stateless_s3(Arc::clone(&store), config, None).unwrap()
    };
    let writer = open("writer");
    let records = [br#"{"name":"persisted"}"#.to_vec(), b"{".to_vec()]
        .map(|value| KafkaProduceRecord {
            key: None,
            value: Some(value),
            timestamp_ms: None,
            headers: Vec::new(),
        });
    let batch = encode_record_batch_v2_with_codec(0, &records, 0).unwrap();
    let state = Arc::new(MockKafkaState {
        topic: "durable".into(),
        part_batches: Mutex::new(HashMap::from([(0, vec![(0, batch, 2)])])),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let (addr, worker) = spawn_multi_part_mock_kafka(Arc::clone(&state));
    writer.set_allow_private_stream_brokers(true);
    writer.register_stream_source(StreamSourceDef {
        source_id: "mixed".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr],
            topic: "durable".into(),
            partitions: vec![0],
            consumer_group: "local".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: false,
        },
        enabled: true,
        created_ns: 1,
    }).unwrap();
    let outcome = writer.poll_stream_sources_once().unwrap();
    state.stop.store(true, Ordering::Release);
    worker.join().unwrap();
    assert!(outcome.errors.is_empty(), "{:?}", outcome.errors);
    assert_eq!(state.committed.lock().unwrap().get(&0), Some(&2));
    let source = writer.list_stream_sources(None).unwrap().remove(0);
    assert_eq!(source.get("skipped_count").and_then(JsonValue::as_u64), Some(1));
    // Keep the writer alive without flushing it. A fresh cache can see only
    // spans already committed to the shared object store and manifest.
    let reader = open("reader");
    let rows = reader.query("SELECT name FROM spans").unwrap().rows;
    assert_eq!(rows, vec![vec![JsonValue::String("persisted".into())]]);
}

/// Real brokers, not mocks: runs `tests/support/stream_brokers.py` against the shipped
/// `trajectdb serve`, a fresh KRaft Kafka broker and a fresh JetStream `nats-server`, covering
/// all five Kafka codecs, bad records, a SIGKILL restart and a kill before the broker commit.
/// Needs an unpacked Apache Kafka distribution, `nats-server`, `JAVA_HOME`, and a Python with
/// `nats-py` and `confluent-kafka`:
///
/// ```text
/// TRAJECTDB_TEST_KAFKA_HOME=/opt/kafka TRAJECTDB_TEST_NATS_SERVER=/usr/local/bin/nats-server \
///   TRAJECTDB_TEST_PYTHON=python3 cargo test --locked --test suite_platform \
///   real_kafka_and_nats_brokers_drive_the_shipped_serve_binary -- --ignored
/// ```
#[test]
#[ignore = "requires real Kafka and NATS brokers; see tests/support/stream_brokers.py"]
fn real_kafka_and_nats_brokers_drive_the_shipped_serve_binary() {
    let kafka = std::env::var("TRAJECTDB_TEST_KAFKA_HOME")
        .expect("set TRAJECTDB_TEST_KAFKA_HOME to an unpacked Apache Kafka distribution");
    let nats = std::env::var("TRAJECTDB_TEST_NATS_SERVER")
        .expect("set TRAJECTDB_TEST_NATS_SERVER to a nats-server binary");
    let python = std::env::var("TRAJECTDB_TEST_PYTHON").unwrap_or_else(|_| "python3".into());
    let status = Command::new(python)
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/stream_brokers.py"
        ))
        .arg("--binary")
        .arg(env!("CARGO_BIN_EXE_trajectdb"))
        .arg("--kafka")
        .arg(kafka)
        .arg("--nats")
        .arg(nats)
        .status()
        .expect("spawn Python for tests/support/stream_brokers.py");
    assert!(status.success(), "stream_brokers.py failed: {status}");
}

#[test]
fn kafka_consumer_discovers_coordinator_before_offset_fetch_and_commit() {
    use trajectdb::{DbConfig, TrajectDb};

    struct GatedCoordinatorState {
        topic: String,
        part_batches: Mutex<PartBatchMap>,
        committed: Mutex<HashMap<i32, i64>>,
        fetched_offsets: Mutex<Vec<i64>>,
        find_coordinator_called: AtomicBool,
        find_coordinator_count: AtomicUsize,
        stop: AtomicBool,
    }

    let mk_single_batch = |offset: i64, name: &str, start_ns: u64| -> (i64, Vec<u8>, i64) {
        let payload = format!(
            r#"{{"name":"{name}","start_ns":{start_ns},"end_ns":{}}}"#,
            start_ns + 100
        );
        let batch = encode_record_batch_v2_with_codec(
            offset,
            &[KafkaProduceRecord {
                key: None,
                value: Some(payload.into_bytes()),
                timestamp_ms: None,
                headers: Vec::new(),
            }],
            0,
        )
        .unwrap();
        (offset, batch, offset + 1)
    };

    let state = Arc::new(GatedCoordinatorState {
        topic: "coord-single-topic".into(),
        part_batches: Mutex::new(HashMap::from([(
            0i32,
            vec![
                mk_single_batch(0, "coord_span_0", 1_700_000_000_000_000_100),
                mk_single_batch(1, "coord_span_1", 1_700_000_000_000_000_300),
            ],
        )])),
        committed: Mutex::new(HashMap::new()),
        fetched_offsets: Mutex::new(Vec::new()),
        find_coordinator_called: AtomicBool::new(false),
        find_coordinator_count: AtomicUsize::new(0),
        stop: AtomicBool::new(false),
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let st_bg = Arc::clone(&state);
    let broker_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !st_bg.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&st_bg);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    st.find_coordinator_called.store(true, Ordering::Release);
                                    st.find_coordinator_count.fetch_add(1, Ordering::AcqRel);
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(local_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let (cur, err_code) =
                                        if !st.find_coordinator_called.load(Ordering::Acquire) {
                                            (-1, 16i16)
                                        } else {
                                            let cur = st
                                                .committed
                                                .lock()
                                                .unwrap()
                                                .get(&pidx)
                                                .copied()
                                                .unwrap_or(-1);
                                            (cur, 0i16)
                                        };
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(err_code);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    st.fetched_offsets.lock().unwrap().push(fetch_off);

                                    let mut rec_bytes = Vec::new();
                                    let mut hwm = 0i64;
                                    if let Some(batches) =
                                        st.part_batches.lock().unwrap().get(&pidx)
                                    {
                                        for (base_off, b, end_off) in batches {
                                            hwm = hwm.max(*end_off);
                                            if *base_off >= fetch_off {
                                                rec_bytes.extend_from_slice(b);
                                            }
                                        }
                                    }
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(hwm);
                                    w.write_i64(hwm);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if rec_bytes.is_empty() {
                                        None
                                    } else {
                                        Some(&rec_bytes)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    let err_code =
                                        if !st.find_coordinator_called.load(Ordering::Acquire) {
                                            16i16
                                        } else {
                                            st.committed.lock().unwrap().insert(pidx, off);
                                            0i16
                                        };
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(err_code);
                                }
                                _ => break,
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let make_def = |broker_addr: &str| StreamSourceDef {
        source_id: "coord_single_src".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![broker_addr.to_string()],
            topic: "coord-single-topic".into(),
            partitions: vec![0],
            consumer_group: "cg-coord-single".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    };

    let dir = TempDirGuard::new("coord_single");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(make_def(&addr)).unwrap();

        let summary = db.poll_stream_sources_once().unwrap();
        assert!(summary.errors.is_empty(), "poll errors: {:?}", summary.errors);
        assert_eq!(summary.spans_ingested, 2);
        assert!(state.find_coordinator_count.load(Ordering::Acquire) >= 1);
        assert_eq!(state.committed.lock().unwrap().get(&0), Some(&2));

        let sources = db.list_stream_sources(None).unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(sources[0].get("last_error"), Some(&JsonValue::Null));
        let p0 = &sources[0].get("partition_status").unwrap().as_array().unwrap()[0];
        assert_eq!(p0.get("stalled").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(p0.get("last_error"), Some(&JsonValue::Null));
        assert_eq!(p0.get("next_offset").and_then(JsonValue::as_i64), Some(2));
    }

    // Produce a third record and reopen with cleared local stream state so the fresh consumer
    // must discover the coordinator, fetch the broker-committed offset (2), and resume without
    // re-reading offsets 0..2.
    state
        .part_batches
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .push(mk_single_batch(2, "coord_span_2", 1_700_000_000_000_000_500));
    let _ = fs::remove_file(dir.0.join("streaming").join("stream_sources.tsof"));
    state.find_coordinator_called.store(false, Ordering::Release);
    state.fetched_offsets.lock().unwrap().clear();

    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db2.set_allow_private_stream_brokers(true);
    db2.register_stream_source(make_def(&addr)).unwrap();

    let summary2 = db2.poll_stream_sources_once().unwrap();
    assert!(summary2.errors.is_empty(), "reopen poll errors: {:?}", summary2.errors);
    assert_eq!(summary2.spans_ingested, 1);
    assert_eq!(state.fetched_offsets.lock().unwrap().as_slice(), &[2]);
    assert_eq!(state.committed.lock().unwrap().get(&0), Some(&3));
    let sources2 = db2.list_stream_sources(None).unwrap();
    assert_eq!(sources2[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(sources2[0].get("last_error"), Some(&JsonValue::Null));
    let cnt2 = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt2.rows[0][0], JsonValue::Int(3));

    // Poll again WITH an existing local checkpoint (skips OffsetFetch) and verify FindCoordinator
    // is still invoked before OffsetCommit.
    state
        .part_batches
        .lock()
        .unwrap()
        .get_mut(&0)
        .unwrap()
        .push(mk_single_batch(3, "coord_span_3", 1_700_000_000_000_000_700));
    state.find_coordinator_called.store(false, Ordering::Release);
    state.fetched_offsets.lock().unwrap().clear();

    let summary3 = db2.poll_stream_sources_once().unwrap();
    assert!(summary3.errors.is_empty(), "checkpointed poll errors: {:?}", summary3.errors);
    assert_eq!(summary3.spans_ingested, 1);
    assert!(state.find_coordinator_called.load(Ordering::Acquire));
    assert_eq!(state.fetched_offsets.lock().unwrap().as_slice(), &[3]);
    assert_eq!(state.committed.lock().unwrap().get(&0), Some(&4));
    let sources3 = db2.list_stream_sources(None).unwrap();
    assert_eq!(sources3[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(sources3[0].get("last_error"), Some(&JsonValue::Null));
    let cnt3 = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt3.rows[0][0], JsonValue::Int(4));

    state.stop.store(true, Ordering::Release);
    broker_thread.join().unwrap();
}

#[test]
fn kafka_consumer_routes_offsets_to_remote_coordinator_and_retries_load_in_progress() {
    use trajectdb::{DbConfig, TrajectDb};

    let topic = "remote-coord-topic".to_string();
    let rec0 = KafkaProduceRecord {
        key: None,
        value: Some(
            br#"{"name":"remote_span_0","start_ns":1700000000000001000,"end_ns":1700000000000001100}"#
                .to_vec(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let rec1 = KafkaProduceRecord {
        key: None,
        value: Some(
            br#"{"name":"remote_span_1","start_ns":1700000000000001200,"end_ns":1700000000000001300}"#
                .to_vec(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let batch_bytes = encode_record_batch_v2_with_codec(0, &[rec0, rec1], 0).unwrap();

    // Broker #2: group coordinator (returns COORDINATOR_LOAD_IN_PROGRESS=14 once on OffsetFetch
    // and once on OffsetCommit, then succeeds on retry).
    let coord_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    coord_listener.set_nonblocking(true).unwrap();
    let coord_addr = coord_listener.local_addr().unwrap();
    let coord_port = i32::from(coord_addr.port());

    let coord_committed = Arc::new(Mutex::new(HashMap::<i32, i64>::new()));
    let coord_fetch_calls = Arc::new(AtomicUsize::new(0));
    let coord_commit_calls = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let coord_topic = topic.clone();
    let coord_committed_bg = Arc::clone(&coord_committed);
    let coord_fetch_bg = Arc::clone(&coord_fetch_calls);
    let coord_commit_bg = Arc::clone(&coord_commit_calls);
    let stop_coord = Arc::clone(&stop);
    let coord_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_coord.load(Ordering::Acquire) {
            match coord_listener.accept() {
                Ok((mut sock, _)) => {
                    let topic_c = coord_topic.clone();
                    let committed_c = Arc::clone(&coord_committed_bg);
                    let fetch_c = Arc::clone(&coord_fetch_bg);
                    let commit_c = Arc::clone(&coord_commit_bg);
                    let stop_c = Arc::clone(&stop_coord);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(2);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(coord_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let attempt = fetch_c.fetch_add(1, Ordering::AcqRel);
                                    let (cur, err_code) = if attempt == 0 {
                                        (-1, 14i16)
                                    } else {
                                        let cur = committed_c
                                            .lock()
                                            .unwrap()
                                            .get(&pidx)
                                            .copied()
                                            .unwrap_or(-1);
                                        (cur, 0i16)
                                    };
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(err_code);
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    let attempt = commit_c.fetch_add(1, Ordering::AcqRel);
                                    let err_code = if attempt == 0 {
                                        14i16
                                    } else {
                                        committed_c.lock().unwrap().insert(pidx, off);
                                        0i16
                                    };
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(err_code);
                                }
                                _ => break,
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Broker #1: bootstrap/data broker (returns NOT_COORDINATOR=16 on OffsetFetch/OffsetCommit,
    // serves Fetch/ListOffsets, and directs FindCoordinator to Broker #2 after one transient 15).
    let boot_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    boot_listener.set_nonblocking(true).unwrap();
    let boot_addr = boot_listener.local_addr().unwrap().to_string();

    let boot_find_calls = Arc::new(AtomicUsize::new(0));
    let boot_offset_calls = Arc::new(AtomicUsize::new(0));
    let boot_find_bg = Arc::clone(&boot_find_calls);
    let boot_offset_bg = Arc::clone(&boot_offset_calls);
    let stop_boot = Arc::clone(&stop);
    let boot_topic = topic.clone();
    let boot_batch = batch_bytes.clone();
    let boot_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_boot.load(Ordering::Acquire) {
            match boot_listener.accept() {
                Ok((mut sock, _)) => {
                    let topic_c = boot_topic.clone();
                    let batch_c = boot_batch.clone();
                    let find_c = Arc::clone(&boot_find_bg);
                    let off_c = Arc::clone(&boot_offset_bg);
                    let stop_c = Arc::clone(&stop_boot);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    let call_idx = find_c.fetch_add(1, Ordering::AcqRel);
                                    if call_idx == 0 {
                                        w.write_i16(15);
                                        w.write_i32(-1);
                                        w.write_string("").unwrap();
                                        w.write_i32(-1);
                                    } else {
                                        w.write_i16(0);
                                        w.write_i32(2);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(coord_port);
                                    }
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    off_c.fetch_add(1, Ordering::AcqRel);
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(16);
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let _off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    off_c.fetch_add(1, Ordering::AcqRel);
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(16);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&topic_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(2);
                                    w.write_i64(2);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if fetch_off == 0 {
                                        Some(&batch_c)
                                    } else {
                                        None
                                    })
                                    .unwrap();
                                }
                                _ => break,
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let dir = TempDirGuard::new("coord_two_broker");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(StreamSourceDef {
        source_id: "remote_coord_src".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![boot_addr.clone()],
            topic,
            partitions: vec![0],
            consumer_group: "cg-remote-coord".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();

    let summary = db.poll_stream_sources_once().unwrap();
    assert!(summary.errors.is_empty(), "remote coord poll errors: {:?}", summary.errors);
    assert_eq!(summary.spans_ingested, 2);
    assert_eq!(
        boot_offset_calls.load(Ordering::Acquire),
        0,
        "OffsetFetch/OffsetCommit must route to coordinator broker #2, never bootstrap broker #1"
    );
    assert!(boot_find_calls.load(Ordering::Acquire) >= 3);
    assert_eq!(coord_fetch_calls.load(Ordering::Acquire), 2);
    assert_eq!(coord_commit_calls.load(Ordering::Acquire), 2);
    assert_eq!(coord_committed.lock().unwrap().get(&0), Some(&2));

    let sources = db.list_stream_sources(None).unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].get("stalled").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(sources[0].get("last_error"), Some(&JsonValue::Null));

    let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(2));

    // Verify direct KafkaWireClient::find_coordinator RPC against bootstrap broker #1.
    let mut direct_client = KafkaWireClient::connect(
        &KafkaClientConfig {
            broker: boot_addr,
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let coord = direct_client.find_coordinator("cg-remote-coord").unwrap();
    assert_eq!(
        coord,
        KafkaCoordinator {
            node_id: 2,
            host: "127.0.0.1".into(),
            port: coord_port,
        }
    );

    stop.store(true, Ordering::Release);
    boot_thread.join().unwrap();
    coord_thread.join().unwrap();
}

#[test]
fn kafka_find_coordinator_unreachable_host_falls_back_to_bootstrap() {
    use trajectdb::{DbConfig, TrajectDb};

    // Simulate a Kafka proxy / port-forward setup where `FindCoordinator` returns an advertised
    // host:port that is unreachable from TrajectDB (here a closed localhost port). The consumer
    // must fall back cleanly to the bootstrap connection (`brokers[0]`) and complete OffsetFetch,
    // Fetch, ingest, and OffsetCommit rather than aborting all ingest.
    let unreachable_port = i32::from(free_port());
    let payload = r#"{"name":"fallback_coord_span","start_ns":1700000000000000100,"end_ns":1700000000000000200}"#;
    let batch = encode_record_batch_v2_with_codec(
        0,
        &[KafkaProduceRecord {
            key: None,
            value: Some(payload.as_bytes().to_vec()),
            timestamp_ms: None,
            headers: Vec::new(),
        }],
        0,
    )
    .unwrap();

    let topic = "fallback-coord-topic".to_string();
    let committed = Arc::new(Mutex::new(HashMap::<i32, i64>::new()));
    let find_calls = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let boot_addr = listener.local_addr().unwrap().to_string();

    let t_bg = topic.clone();
    let b_bg = batch.clone();
    let comm_bg = Arc::clone(&committed);
    let find_bg = Arc::clone(&find_calls);
    let stop_bg = Arc::clone(&stop);
    let broker_thread = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let t_c = t_bg.clone();
                    let b_c = b_bg.clone();
                    let comm_c = Arc::clone(&comm_bg);
                    let find_c = Arc::clone(&find_bg);
                    let stop_c = Arc::clone(&stop_bg);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !stop_c.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    find_c.fetch_add(1, Ordering::AcqRel);
                                    w.write_i16(0);
                                    w.write_i32(99);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(unreachable_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let cur = comm_c
                                        .lock()
                                        .unwrap()
                                        .get(&pidx)
                                        .copied()
                                        .unwrap_or(-1);
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(1);
                                    w.write_i64(1);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if fetch_off == 0 {
                                        Some(&b_c)
                                    } else {
                                        None
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    comm_c.lock().unwrap().insert(pidx, off);
                                    w.write_i32(1);
                                    w.write_string(&t_c).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let dir = TempDirGuard::new("coord_unreachable_fallback");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(StreamSourceDef {
        source_id: "fallback_coord_src".into(),
        tenant_id: "acme".into(),
        org_id: None,
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![boot_addr],
            topic,
            partitions: vec![0],
            consumer_group: "cg-fallback".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();

    let summary = db.poll_stream_sources_once().unwrap();
    assert!(
        summary.errors.is_empty(),
        "unreachable advertised coordinator must fall back to bootstrap without error: {:?}",
        summary.errors
    );
    assert_eq!(summary.spans_ingested, 1);
    assert!(find_calls.load(Ordering::Acquire) >= 1);
    assert_eq!(committed.lock().unwrap().get(&0), Some(&1));

    let cnt = db.query("SELECT COUNT(*) FROM spans WHERE name = 'fallback_coord_span'").unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(1));

    stop.store(true, Ordering::Release);
    broker_thread.join().unwrap();
}

fn spawn_serve_shard_private_brokers(dir: &std::path::Path, name: &str) -> (ChildGuard, String) {
    let data = dir.join(name);
    fs::create_dir_all(&data).unwrap();
    let addr = format!("127.0.0.1:{}", free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--bind",
            &addr,
            "--allow-private-stream-brokers",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve shard");
    wait_ready(&addr);
    (ChildGuard(child), addr)
}

fn spawn_static_coordinator(shards: &[String]) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let spec = shards
        .iter()
        .enumerate()
        .map(|(i, a)| format!("{i}=http://{a}"))
        .collect::<Vec<_>>()
        .join(",");
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(["coordinator", "--bind", &addr, "--shards", &spec])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    wait_ready(&addr);
    (ChildGuard(child), addr)
}

fn spawn_concurrent_mock_kafka(state: Arc<MockKafkaState>) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !state.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&state);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        while !st.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _client_id = r.read_nullable_string().unwrap();

                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _group = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(local_port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let cur = st
                                        .committed
                                        .lock()
                                        .unwrap()
                                        .get(&pidx)
                                        .copied()
                                        .unwrap_or(-1);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();

                                    let mut rec_bytes = Vec::new();
                                    let mut hwm = 0i64;
                                    if let Some(batches) =
                                        st.part_batches.lock().unwrap().get(&pidx)
                                    {
                                        for (base_off, b, end_off) in batches {
                                            hwm = hwm.max(*end_off);
                                            if *base_off >= fetch_off {
                                                rec_bytes.extend_from_slice(b);
                                            }
                                        }
                                    }
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(hwm);
                                    w.write_i64(hwm);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if rec_bytes.is_empty() {
                                        None
                                    } else {
                                        Some(&rec_bytes)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    st.committed.lock().unwrap().insert(pidx, off);
                                    w.write_i32(1);
                                    w.write_string(&st.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => {}
                            }
                            let resp_bytes = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp_bytes.len());
                            framed.extend_from_slice(&(resp_bytes.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp_bytes);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                            let _ = sock.flush();
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (addr, handle)
}

fn push_single_span_kafka_messages(
    state: &MockKafkaState,
    start_offset: i64,
    count: usize,
    prefix: &str,
) {
    let chunk_size = 100usize;
    let mut off = start_offset;
    let mut created = 0usize;
    let mut guard = state.part_batches.lock().unwrap();
    let list = guard.entry(0).or_default();
    while created < count {
        let take = (count - created).min(chunk_size);
        let mut recs = Vec::with_capacity(take);
        for i in 0..take {
            let seq = created + i;
            let tid = TraceId::new_random().to_hex();
            let sid = SpanId::new_random().to_hex();
            let payload = format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{prefix}_{seq}"}}"#
            );
            recs.push(KafkaProduceRecord {
                key: None,
                value: Some(payload.into_bytes()),
                timestamp_ms: Some(1_700_000_000_000 + off),
                headers: Vec::new(),
            });
        }
        let batch = encode_record_batch_v2_with_codec(off, &recs, 0).unwrap();
        let end_off = off + take as i64;
        list.push((off, batch, end_off));
        off = end_off;
        created += take;
    }
}

fn wait_source_next_offset(addr: &str, source_id: &str, expected: i64) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (st, body) = send_http(addr, "GET", "/api/v1/streaming/sources", b"");
        if st == 200
            && let Ok(v) = json::parse(&body)
            && let Some(arr) = v.get("sources").and_then(JsonValue::as_array)
            && let Some(src) = arr
                .iter()
                .find(|s| s.get("source_id").and_then(JsonValue::as_str) == Some(source_id))
            && let Some(parts) = src.get("partition_status").and_then(JsonValue::as_array)
            && parts.iter().any(|p| {
                p.get("partition").and_then(JsonValue::as_i64) == Some(0)
                    && p.get("next_offset").and_then(JsonValue::as_i64) == Some(expected)
            })
        {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let (st, body) = send_http(addr, "GET", "/api/v1/streaming/sources", b"");
    panic!(
        "timed out waiting for source {source_id} on {addr} to reach next_offset={expected}; last ({st}): {body}"
    );
}

#[test]
fn two_shard_coordinator_refuses_stream_sources() {
    let dir = TempDirGuard::new("coord_refuses_sources");
    let (_s0, a0) = spawn_serve_shard_private_brokers(&dir.0, "s0");
    let (_s1, a1) = spawn_serve_shard_private_brokers(&dir.0, "s1");
    let (_coord, coord_addr) = spawn_static_coordinator(&[a0.clone(), a1.clone()]);

    let kafka_state = Arc::new(MockKafkaState {
        topic: "cluster-refuse-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&kafka_state, 0, 1_000, "refused_span");
    let (kafka_addr, kafka_thread) = spawn_concurrent_mock_kafka(Arc::clone(&kafka_state));

    let kafka_body = format!(
        r#"{{"source_id":"k_cluster","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{kafka_addr}"],"topic":"cluster-refuse-topic","partitions":[0],"consumer_group":"cg-refuse"}}}}"#
    );
    let (st_k, resp_k) = send_http(
        &coord_addr,
        "POST",
        "/api/v1/streaming/sources",
        kafka_body.as_bytes(),
    );
    assert_eq!(
        st_k, 501,
        "multi-shard coordinator must refuse Kafka source registration with 501, got {st_k}: {resp_k}"
    );
    assert!(
        resp_k.contains("/v1/traces") && resp_k.contains("refused"),
        "501 body must explain refusal and ingest API: {resp_k}"
    );

    let nats_port = free_port();
    let nats_body = format!(
        r#"{{"source_id":"n_cluster","tenant_id":"t1","payload_format":"auto","kind":{{"type":"nats_jetstream","addr":"127.0.0.1:{nats_port}","stream":"TRACES","consumer":"c1"}}}}"#
    );
    let (st_n, resp_n) = send_http(
        &coord_addr,
        "POST",
        "/api/v1/streaming/sources",
        nats_body.as_bytes(),
    );
    assert_eq!(
        st_n, 501,
        "multi-shard coordinator must refuse NATS source registration with 501, got {st_n}: {resp_n}"
    );

    thread::sleep(Duration::from_millis(500));
    for shard_addr in [&a0, &a1] {
        let (st, body) = send_http(shard_addr, "GET", "/api/v1/streaming/sources", b"");
        assert_eq!(st, 200, "GET sources on shard {shard_addr} failed: {body}");
        let v = json::parse(&body).unwrap();
        assert_eq!(v.get("count").and_then(JsonValue::as_i64), Some(0));
        assert!(v.get("sources").and_then(JsonValue::as_array).unwrap().is_empty());
        assert_eq!(sql_count_spans(shard_addr), 0);
    }
    assert_eq!(sql_count_spans(&coord_addr), 0);

    kafka_state.stop.store(true, Ordering::Release);
    kafka_thread.join().unwrap();
}

#[test]
fn leftover_stream_sources_are_listed_and_stopped_across_shards() {
    let dir = TempDirGuard::new("leftover_sources");
    let (_s0, a0) = spawn_serve_shard_private_brokers(&dir.0, "s0");
    let (_s1, a1) = spawn_serve_shard_private_brokers(&dir.0, "s1");
    let (_coord, coord_addr) = spawn_static_coordinator(&[a0.clone(), a1.clone()]);

    let kafka_state = Arc::new(MockKafkaState {
        topic: "cluster-leftover-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&kafka_state, 0, 1, "warmup");
    let (kafka_addr, kafka_thread) = spawn_concurrent_mock_kafka(Arc::clone(&kafka_state));

    let reg_body = format!(
        r#"{{"source_id":"k_leftover","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{kafka_addr}"],"topic":"cluster-leftover-topic","partitions":[0],"consumer_group":"cg-leftover"}}}}"#
    );

    // Register directly on shard 0 and wait for warm-up checkpoint.
    let (st0, b0) = send_http(&a0, "POST", "/api/v1/streaming/sources", reg_body.as_bytes());
    assert_eq!(st0, 201, "direct register on shard 0 failed: {b0}");
    wait_source_next_offset(&a0, "k_leftover", 1);

    // Clear broker committed offsets so shard 1 also starts at offset 0 and builds its own checkpoint.
    kafka_state.committed.lock().unwrap().clear();
    let (st1, b1) = send_http(&a1, "POST", "/api/v1/streaming/sources", reg_body.as_bytes());
    assert_eq!(st1, 201, "direct register on shard 1 failed: {b1}");
    wait_source_next_offset(&a1, "k_leftover", 1);

    // Publish 1,000 single-span messages: both shards consume all 1,000, so coordinator counts 2,000 new.
    push_single_span_kafka_messages(&kafka_state, 1, 1_000, "steady");
    wait_source_next_offset(&a0, "k_leftover", 1_001);
    wait_source_next_offset(&a1, "k_leftover", 1_001);
    assert_eq!(sql_count_spans(&a0), 1_001);
    assert_eq!(sql_count_spans(&a1), 1_001);
    assert_eq!(sql_count_spans(&coord_addr), 2_002);

    // Coordinator GET /api/v1/streaming/sources lists both shards with shard_id and summed count.
    let (st_list, list_body) = send_http(&coord_addr, "GET", "/api/v1/streaming/sources", b"");
    assert_eq!(st_list, 200, "coordinator GET sources failed: {list_body}");
    let list_json = json::parse(&list_body).unwrap();
    assert_eq!(
        list_json.get("count").and_then(JsonValue::as_i64),
        Some(2),
        "expected both shard entries in coordinator list: {list_body}"
    );
    let listed = list_json.get("sources").and_then(JsonValue::as_array).unwrap();
    assert_eq!(listed.len(), 2, "expected 2 entries: {list_body}");
    let shard_ids: Vec<i64> = listed
        .iter()
        .map(|s| s.get("shard_id").and_then(JsonValue::as_i64).unwrap_or(-1))
        .collect();
    assert_eq!(shard_ids, vec![0, 1], "entries must carry shard_id in order: {list_body}");

    // Delete on shard 0 directly, then delete through coordinator: must still visit shard 1 and return 200.
    let (st_d0, b_d0) = send_http(&a0, "DELETE", "/api/v1/streaming/sources/k_leftover", b"");
    assert_eq!(st_d0, 200, "direct delete on shard 0 failed: {b_d0}");

    let (st_dc, b_dc) = send_http(
        &coord_addr,
        "DELETE",
        "/api/v1/streaming/sources/k_leftover",
        b"",
    );
    assert_eq!(
        st_dc, 200,
        "coordinator DELETE must reach shard 1 after shard 0 returns 404: {b_dc}"
    );
    let del_json = json::parse(&b_dc).unwrap();
    assert_eq!(del_json.get("dropped").and_then(JsonValue::as_bool), Some(true));

    // Confirm no sources remain and publishing 100 more messages stores zero new rows.
    let (st_empty, empty_body) = send_http(&coord_addr, "GET", "/api/v1/streaming/sources", b"");
    assert_eq!(st_empty, 200, "{empty_body}");
    assert_eq!(
        json::parse(&empty_body)
            .unwrap()
            .get("count")
            .and_then(JsonValue::as_i64),
        Some(0)
    );
    thread::sleep(Duration::from_secs(1));
    push_single_span_kafka_messages(&kafka_state, 1_001, 100, "after_delete");
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        sql_count_spans(&coord_addr),
        2_002,
        "no shard may consume new messages after coordinator DELETE"
    );

    kafka_state.stop.store(true, Ordering::Release);
    kafka_thread.join().unwrap();
}

#[test]
fn stream_source_pause_and_single_shard_still_work() {
    let dir = TempDirGuard::new("pause_and_single_shard");

    // Part A: single-shard coordinator still registers, consumes, lists, and deletes sources.
    let (_single_s0, single_a0) = spawn_serve_shard_private_brokers(&dir.0, "single_s0");
    let (_single_c, single_coord) = spawn_static_coordinator(std::slice::from_ref(&single_a0));

    let single_kafka = Arc::new(MockKafkaState {
        topic: "single-shard-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&single_kafka, 0, 5, "single_span");
    let (single_kafka_addr, single_kafka_thread) =
        spawn_concurrent_mock_kafka(Arc::clone(&single_kafka));

    let single_reg = format!(
        r#"{{"source_id":"k_single","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{single_kafka_addr}"],"topic":"single-shard-topic","partitions":[0],"consumer_group":"cg-single"}}}}"#
    );
    let (st_reg, b_reg) = send_http(
        &single_coord,
        "POST",
        "/api/v1/streaming/sources",
        single_reg.as_bytes(),
    );
    assert_eq!(st_reg, 201, "single-shard coordinator must register source: {b_reg}");
    wait_source_next_offset(&single_coord, "k_single", 5);
    assert_eq!(sql_count_spans(&single_coord), 5);
    let (st_del, b_del) = send_http(
        &single_coord,
        "DELETE",
        "/api/v1/streaming/sources/k_single",
        b"",
    );
    assert_eq!(st_del, 200, "single-shard DELETE failed: {b_del}");
    single_kafka.stop.store(true, Ordering::Release);
    single_kafka_thread.join().unwrap();

    // Part B: two-shard coordinator still allows pausing a leftover source with enabled:false.
    let (_s0, a0) = spawn_serve_shard_private_brokers(&dir.0, "two_s0");
    let (_s1, a1) = spawn_serve_shard_private_brokers(&dir.0, "two_s1");
    let (_two_c, two_coord) = spawn_static_coordinator(&[a0.clone(), a1.clone()]);

    let pause_kafka = Arc::new(MockKafkaState {
        topic: "pause-topic".into(),
        part_batches: Mutex::new(HashMap::new()),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    push_single_span_kafka_messages(&pause_kafka, 0, 2, "before_pause");
    let (pause_kafka_addr, pause_kafka_thread) =
        spawn_concurrent_mock_kafka(Arc::clone(&pause_kafka));

    let enabled_body = format!(
        r#"{{"source_id":"k_pause","tenant_id":"t1","payload_format":"auto","kind":{{"type":"kafka","brokers":["{pause_kafka_addr}"],"topic":"pause-topic","partitions":[0],"consumer_group":"cg-pause"}}}}"#
    );
    let paused_body = format!(
        r#"{{"source_id":"k_pause","tenant_id":"t1","enabled":false,"payload_format":"auto","kind":{{"type":"kafka","brokers":["{pause_kafka_addr}"],"topic":"pause-topic","partitions":[0],"consumer_group":"cg-pause"}}}}"#
    );

    let (st0, b0) = send_http(&a0, "POST", "/api/v1/streaming/sources", enabled_body.as_bytes());
    assert_eq!(st0, 201, "{b0}");
    wait_source_next_offset(&a0, "k_pause", 2);
    pause_kafka.committed.lock().unwrap().clear();
    let (st1, b1) = send_http(&a1, "POST", "/api/v1/streaming/sources", enabled_body.as_bytes());
    assert_eq!(st1, 201, "{b1}");
    wait_source_next_offset(&a1, "k_pause", 2);

    // Pause through the two-shard coordinator using enabled:false.
    let (st_p, b_p) = send_http(
        &two_coord,
        "POST",
        "/api/v1/streaming/sources",
        paused_body.as_bytes(),
    );
    assert_eq!(
        st_p, 201,
        "pausing with enabled:false through two-shard coordinator must succeed: {b_p}"
    );

    let count_before = sql_count_spans(&two_coord);
    thread::sleep(Duration::from_secs(1));
    push_single_span_kafka_messages(&pause_kafka, 2, 50, "after_pause");
    thread::sleep(Duration::from_secs(1));
    assert_eq!(
        sql_count_spans(&two_coord),
        count_before,
        "paused sources must not consume new messages"
    );

    pause_kafka.stop.store(true, Ordering::Release);
    pause_kafka_thread.join().unwrap();
}

fn test_crc32c(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

fn patch_record_batch_v2_tx(mut batch: Vec<u8>, attributes: i16, producer_id: i64) -> Vec<u8> {
    assert!(batch.len() >= 61, "RecordBatch v2 too short");
    // CRC covers bytes [21..]; attributes is at [21..23], producer_id is at [43..51]
    batch[21..23].copy_from_slice(&attributes.to_be_bytes());
    batch[43..51].copy_from_slice(&producer_id.to_be_bytes());
    let crc = test_crc32c(&batch[21..]);
    batch[17..21].copy_from_slice(&crc.to_be_bytes());
    batch
}

#[test]
fn kafka_multi_broker_leader_routing_read_committed_parallel_and_lag() {
    use std::sync::atomic::AtomicI8;

    let dir = TempDirGuard::new("multi_broker_tx");
    let data_dir = dir.0.join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let mk_rec = |key: Option<&[u8]>, payload: Option<&[u8]>| KafkaProduceRecord {
        key: key.map(|k| k.to_vec()),
        value: payload.map(|v| v.to_vec()),
        timestamp_ms: None,
        headers: Vec::new(),
    };

    let aborted_json = br#"{"name":"aborted_tx_span","start_ns":1700000000000000100,"end_ns":1700000000000000200}"#;
    let committed_json = br#"{"name":"committed_tx_span","start_ns":1700000000000000300,"end_ns":1700000000000000400}"#;
    let plain_p0_json = br#"{"name":"plain_p0_span","start_ns":1700000000000000500,"end_ns":1700000000000000600}"#;
    let broker2_p1_json = br#"{"name":"broker2_p1_span","start_ns":1700000000000000700,"end_ns":1700000000000000800}"#;
    let failover_p1_json = br#"{"name":"failover_p1_span","start_ns":1700000000000000900,"end_ns":1700000000000001000}"#;

    // Partition 0 on Broker 1:
    // - offsets 0..2: aborted transactional batch (producer_id = 77)
    // - offset 2: abort control marker (producer_id = 77, attributes = 0x0030, key = version 0 + type 0 ABORT)
    // - offset 3: committed transactional batch (same producer_id = 77, after abort marker)
    // - offset 4: plain non-transactional batch
    let aborted_batch = patch_record_batch_v2_tx(
        encode_record_batch_v2_with_codec(
            0,
            &[mk_rec(None, Some(aborted_json)), mk_rec(None, Some(aborted_json))],
            0,
        )
        .unwrap(),
        0x0010,
        77,
    );
    let abort_marker = patch_record_batch_v2_tx(
        encode_record_batch_v2_with_codec(
            2,
            &[mk_rec(Some(&[0, 0, 0, 0]), Some(&[0, 0, 0, 0, 0, 0]))],
            0,
        )
        .unwrap(),
        0x0030,
        77,
    );
    let committed_batch = patch_record_batch_v2_tx(
        encode_record_batch_v2_with_codec(3, &[mk_rec(None, Some(committed_json))], 0).unwrap(),
        0x0010,
        77,
    );
    let plain_p0_batch =
        encode_record_batch_v2_with_codec(4, &[mk_rec(None, Some(plain_p0_json))], 0).unwrap();

    let p1_initial_batch =
        encode_record_batch_v2_with_codec(0, &[mk_rec(None, Some(broker2_p1_json))], 0).unwrap();
    let p1_failover_batch =
        encode_record_batch_v2_with_codec(1, &[mk_rec(None, Some(failover_p1_json))], 0).unwrap();

    type PartitionLogState = (Vec<(i64, Vec<u8>)>, Vec<(i64, i64)>, i64, i64);
    struct ClusterShared {
        topic: String,
        p1_leader_node: Mutex<i32>,
        /// (partition) -> (batches, aborted_txs, hwm, lso)
        part_data: Mutex<HashMap<i32, PartitionLogState>>,
        committed: Mutex<HashMap<i32, i64>>,
        broker_ports: [i32; 2],
        conn_counts: [AtomicUsize; 2],
        last_isolation_level: AtomicI8,
        stop: AtomicBool,
    }

    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    l1.set_nonblocking(true).unwrap();
    l2.set_nonblocking(true).unwrap();
    let addr1 = l1.local_addr().unwrap();
    let addr2 = l2.local_addr().unwrap();

    let mut part_data = HashMap::new();
    part_data.insert(
        0i32,
        (
            vec![
                (0, aborted_batch),
                (2, abort_marker),
                (3, committed_batch),
                (4, plain_p0_batch),
            ],
            vec![(77i64, 0i64)],
            5i64,
            5i64,
        ),
    );
    part_data.insert(1i32, (vec![(0, p1_initial_batch)], Vec::new(), 1i64, 1i64));
    part_data.insert(2i32, (Vec::new(), Vec::new(), 0i64, 0i64));

    let shared = Arc::new(ClusterShared {
        topic: "mb-events".into(),
        p1_leader_node: Mutex::new(2),
        part_data: Mutex::new(part_data),
        committed: Mutex::new(HashMap::new()),
        broker_ports: [i32::from(addr1.port()), i32::from(addr2.port())],
        conn_counts: [AtomicUsize::new(0), AtomicUsize::new(0)],
        last_isolation_level: AtomicI8::new(-1),
        stop: AtomicBool::new(false),
    });

    let spawn_broker = |listener: TcpListener, node_id: i32, st: Arc<ClusterShared>| {
        thread::spawn(move || {
            let mut workers = Vec::new();
            while !st.stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        st.conn_counts[(node_id - 1) as usize].fetch_add(1, Ordering::AcqRel);
                        let st_w = Arc::clone(&st);
                        workers.push(thread::spawn(move || {
                            let _ = sock.set_nonblocking(false);
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                            while !st_w.stop.load(Ordering::Acquire) {
                                let mut len_buf = [0u8; 4];
                                match sock.read_exact(&mut len_buf) {
                                    Ok(()) => {}
                                    Err(ref e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let frame_len = u32::from_be_bytes(len_buf) as usize;
                                let mut body = vec![0u8; frame_len];
                                if sock.read_exact(&mut body).is_err() {
                                    break;
                                }
                                let mut r = KafkaWireReader::new(&body);
                                let api_key = r.read_i16().unwrap();
                                let _api_ver = r.read_i16().unwrap();
                                let corr_id = r.read_i32().unwrap();
                                let _client_id = r.read_nullable_string().unwrap();

                                let mut w = KafkaWireWriter::new();
                                w.write_i32(corr_id);
                                let leader_for = |pidx: i32| -> i32 {
                                    if pidx == 1 {
                                        *st_w.p1_leader_node.lock().unwrap()
                                    } else {
                                        1
                                    }
                                };
                                match api_key {
                                    3 => {
                                        // Metadata v1
                                        w.write_i32(2); // 2 brokers
                                        for (idx, &port) in st_w.broker_ports.iter().enumerate() {
                                            w.write_i32((idx + 1) as i32);
                                            w.write_string("127.0.0.1").unwrap();
                                            w.write_i32(port);
                                            w.write_nullable_string(None).unwrap();
                                        }
                                        w.write_i32(1); // controller_id
                                        w.write_i32(1); // 1 topic
                                        w.write_i16(0); // error_code
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i8(0); // is_internal
                                        w.write_i32(3); // 3 partitions: 0, 1, 2
                                        for pidx in 0..3 {
                                            let ldr = leader_for(pidx);
                                            w.write_i16(0);
                                            w.write_i32(pidx);
                                            w.write_i32(ldr);
                                            w.write_i32(2);
                                            w.write_i32(1);
                                            w.write_i32(2);
                                            w.write_i32(2);
                                            w.write_i32(1);
                                            w.write_i32(2);
                                        }
                                    }
                                    KAFKA_API_FIND_COORDINATOR => {
                                        let _group = r.read_string().unwrap();
                                        w.write_i16(0);
                                        w.write_i32(1);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(st_w.broker_ports[0]);
                                    }
                                    9 => {
                                        let _group = r.read_string().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let cur = st_w
                                            .committed
                                            .lock()
                                            .unwrap()
                                            .get(&pidx)
                                            .copied()
                                            .unwrap_or(-1);
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i64(cur);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_i16(0);
                                    }
                                    2 => {
                                        let _rep = r.read_i32().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let err_code = if leader_for(pidx) == node_id { 0 } else { 6 };
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(err_code);
                                        w.write_i64(-1);
                                        w.write_i64(0);
                                    }
                                    1 => {
                                        let _rep = r.read_i32().unwrap();
                                        let max_wait_ms = r.read_i32().unwrap();
                                        let _mb = r.read_i32().unwrap();
                                        let _maxb = r.read_i32().unwrap();
                                        let iso = r.read_i8().unwrap();
                                        st_w.last_isolation_level.store(iso, Ordering::Release);
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let fetch_off = r.read_i64().unwrap();

                                        let err_code = if leader_for(pidx) == node_id { 0 } else { 6 };
                                        let mut rec_bytes = Vec::new();
                                        let mut aborted = Vec::new();
                                        let mut hwm = 0i64;
                                        let mut lso = 0i64;
                                        if err_code == 0 {
                                            if let Some((batches, ab, h, l)) =
                                                st_w.part_data.lock().unwrap().get(&pidx)
                                            {
                                                hwm = *h;
                                                lso = *l;
                                                for (bo, bytes) in batches {
                                                    if *bo >= fetch_off {
                                                        rec_bytes.extend_from_slice(bytes);
                                                    }
                                                }
                                                if !rec_bytes.is_empty() && iso == 1 {
                                                    aborted = ab.clone();
                                                }
                                            }
                                            if rec_bytes.is_empty() && pidx == 2 {
                                                let wait = (max_wait_ms.clamp(0, 250)) as u64;
                                                if wait > 0 {
                                                    thread::sleep(Duration::from_millis(wait));
                                                }
                                            }
                                        }
                                        w.write_i32(0); // throttle
                                        w.write_i32(1); // 1 topic
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1); // 1 partition
                                        w.write_i32(pidx);
                                        w.write_i16(err_code);
                                        w.write_i64(hwm);
                                        w.write_i64(lso);
                                        w.write_i32(aborted.len() as i32);
                                        for (pid, foff) in aborted {
                                            w.write_i64(pid);
                                            w.write_i64(foff);
                                        }
                                        w.write_nullable_bytes(if rec_bytes.is_empty() {
                                            None
                                        } else {
                                            Some(&rec_bytes)
                                        })
                                        .unwrap();
                                    }
                                    8 => {
                                        let _group = r.read_string().unwrap();
                                        let _gen = r.read_i32().unwrap();
                                        let _mem = r.read_string().unwrap();
                                        let _ret = r.read_i64().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let off = r.read_i64().unwrap();
                                        st_w.committed.lock().unwrap().insert(pidx, off);
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                    }
                                    _ => break,
                                }
                                let resp = w.into_bytes();
                                let mut framed = Vec::with_capacity(4 + resp.len());
                                framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                                framed.extend_from_slice(&resp);
                                if sock.write_all(&framed).is_err() {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        })
    };

    let b1_handle = spawn_broker(l1, 1, Arc::clone(&shared));
    let b2_handle = spawn_broker(l2, 2, Arc::clone(&shared));

    let http_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let _srv = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--allow-private-stream-brokers",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    );
    wait_ready(&http_addr);

    // Omit `partitions` completely: consumer must discover partitions [0, 1, 2] via Metadata
    // and route partition 1 to Broker 2 instead of failing against Broker 1.
    let reg_body = format!(
        r#"{{"source_id":"kafka_mb_tx","tenant_id":"t_mb","payload_format":"auto","kind":{{"type":"kafka","brokers":["{}","{}"],"topic":"mb-events","consumer_group":"cg-mb"}}}}"#,
        addr1, addr2
    );
    let (st, resp) = send_http(
        &http_addr,
        "POST",
        "/api/v1/streaming/sources",
        reg_body.as_bytes(),
    );
    assert_eq!(st, 201, "register multi-broker kafka source failed ({st}): {resp}");

    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let c = shared.committed.lock().unwrap();
        if c.get(&0).copied().unwrap_or(-1) >= 5 && c.get(&1).copied().unwrap_or(-1) >= 1 {
            break;
        }
        drop(c);
        thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        shared.last_isolation_level.load(Ordering::Acquire),
        1,
        "Kafka fetch must request read_committed (isolation_level=1)"
    );

    // Positive controls: committed transactional span, plain p0 span, and Broker 2 p1 span exist.
    for expected in ["committed_tx_span", "plain_p0_span", "broker2_p1_span"] {
        let q = format!("SELECT COUNT(*) AS c FROM spans WHERE name = '{expected}'");
        let j = sql_query_json(&http_addr, &q);
        let r0 = &j.get("rows").unwrap().as_array().unwrap()[0];
        let c = r0
            .as_array()
            .map(|a| a[0].as_i64().unwrap())
            .unwrap_or_else(|| r0.get("c").unwrap().as_i64().unwrap());
        assert_eq!(c, 1, "expected span '{expected}' to be ingested");
    }
    // Aborted transactional span must NOT be stored.
    {
        let j = sql_query_json(
            &http_addr,
            "SELECT COUNT(*) AS c FROM spans WHERE name = 'aborted_tx_span'",
        );
        let r0 = &j.get("rows").unwrap().as_array().unwrap()[0];
        let c = r0
            .as_array()
            .map(|a| a[0].as_i64().unwrap())
            .unwrap_or_else(|| r0.get("c").unwrap().as_i64().unwrap());
        assert_eq!(c, 0, "aborted transactional message must not be stored as a span");
    }
    assert_eq!(sql_count_spans(&http_addr), 3);

    // Verify GET /api/v1/streaming/sources exposes all 3 discovered partitions, non-stalled, and lag/HWM.
    let status_deadline = Instant::now() + Duration::from_secs(5);
    let mut list_resp = String::new();
    let mut p0_hwm = None;
    let mut p0_lag = None;
    let mut pstats_len = 0usize;
    let mut stalled = None;
    while Instant::now() < status_deadline {
        let (st, resp_body) = send_http(&http_addr, "GET", "/api/v1/streaming/sources", b"");
        assert_eq!(st, 200, "list sources failed: {resp_body}");
        list_resp = resp_body;
        let list_json = json::parse(&list_resp).unwrap();
        let src = list_json
            .get("sources")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s.get("source_id").and_then(|v| v.as_str()) == Some("kafka_mb_tx"))
            .expect("source listed");
        stalled = src.get("stalled").and_then(|v| v.as_bool());
        let pstats = src.get("partition_status").unwrap().as_array().unwrap();
        pstats_len = pstats.len();
        if let Some(p0_stat) = pstats
            .iter()
            .find(|p| p.get("partition").and_then(|v| v.as_i64()) == Some(0))
        {
            p0_hwm = p0_stat.get("high_watermark").and_then(|v| v.as_i64());
            p0_lag = p0_stat.get("lag").and_then(|v| v.as_i64());
        }
        if pstats_len == 3 && p0_hwm == Some(5) && p0_lag == Some(0) && stalled == Some(false) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(stalled, Some(false), "source must not be stalled: {list_resp}");
    assert_eq!(
        pstats_len, 3,
        "all 3 Metadata-discovered partitions must appear in partition_status: {list_resp}"
    );
    assert_eq!(p0_hwm, Some(5), "p0 high_watermark mismatch: {list_resp}");
    assert_eq!(p0_lag, Some(0), "p0 lag mismatch: {list_resp}");

    // Connection reuse check: wait ~1s across several idle poll cycles; connection count should stay small.
    let conns_before =
        shared.conn_counts[0].load(Ordering::Acquire) + shared.conn_counts[1].load(Ordering::Acquire);
    thread::sleep(Duration::from_millis(900));
    let conns_after =
        shared.conn_counts[0].load(Ordering::Acquire) + shared.conn_counts[1].load(Ordering::Acquire);
    assert!(
        conns_after.saturating_sub(conns_before) <= 2,
        "broker connections should be reused across poll cycles (before={conns_before}, after={conns_after})"
    );

    // Leader failover: move partition 1 leadership from Broker 2 to Broker 1 and produce offset 1.
    {
        let mut pd = shared.part_data.lock().unwrap();
        let entry = pd.get_mut(&1).unwrap();
        entry.0.push((1, p1_failover_batch));
        entry.2 = 2;
        entry.3 = 2;
    }
    *shared.p1_leader_node.lock().unwrap() = 1;

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if shared.committed.lock().unwrap().get(&1).copied().unwrap_or(-1) >= 2 {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        sql_count_spans(&http_addr),
        4,
        "leader failover for partition 1 must refresh metadata and ingest new record from Broker 1"
    );

    shared.stop.store(true, Ordering::Release);
    b1_handle.join().unwrap();
    b2_handle.join().unwrap();
}

/// Multi-partition concurrent poll rounds (3 partitions and 20 partitions > 16 chunk boundary)
/// advance each partition checkpoint independently without reverting sibling partitions, while
/// preserving per-partition `skipped_count` and `last_decode_error`.
#[test]
fn kafka_multi_partition_concurrent_polls_preserve_all_checkpoints_and_metadata() {
    use trajectdb::streaming::kafka_nats::KAFKA_API_METADATA;
    use trajectdb::{DbConfig, TrajectDb};

    for num_partitions in [3i32, 20i32] {
        let dir = TempDirGuard::new(&format!("multipart_p{num_partitions}"));
        let mk_rec = |payload: &[u8]| KafkaProduceRecord {
            key: None,
            value: Some(payload.to_vec()),
            timestamp_ms: None,
            headers: Vec::new(),
        };

        type MultiPartBatchMap = HashMap<i32, Vec<(i64, Vec<u8>, i64)>>;
        struct MultiPartCluster {
            topic: String,
            num_partitions: i32,
            /// partition -> list of (base_offset, encoded_batch, next_offset)
            batches: Mutex<MultiPartBatchMap>,
            committed: Mutex<HashMap<i32, i64>>,
            stop: AtomicBool,
        }

        let mut initial_batches: HashMap<i32, Vec<(i64, Vec<u8>, i64)>> = HashMap::new();
        for p in 0..num_partitions {
            // Poll 1: partition 0 includes a malformed JSON record (offset 0) followed by a valid
            // record (offset 1); other partitions include a valid record at offset 0.
            let b = if p == 0 {
                let good = r#"{"name":"p0_r1","start_ns":1700000000000000100,"end_ns":1700000000000000200}"#;
                encode_record_batch_v2_with_codec(
                    0,
                    &[mk_rec(b"{bad_json"), mk_rec(good.as_bytes())],
                    0,
                )
                .unwrap()
            } else {
                let good = format!(
                    r#"{{"name":"p{p}_r1","start_ns":1700000000000000100,"end_ns":1700000000000000200}}"#
                );
                encode_record_batch_v2_with_codec(0, &[mk_rec(good.as_bytes())], 0).unwrap()
            };
            let next = if p == 0 { 2 } else { 1 };
            initial_batches.insert(p, vec![(0, b, next)]);
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let port = i32::from(addr.port());
        let shared = Arc::new(MultiPartCluster {
            topic: format!("mp-topic-{num_partitions}"),
            num_partitions,
            batches: Mutex::new(initial_batches),
            committed: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
        });
        let st_srv = Arc::clone(&shared);
        let srv = thread::spawn(move || {
            let mut workers = Vec::new();
            while !st_srv.stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        let st_w = Arc::clone(&st_srv);
                        workers.push(thread::spawn(move || {
                            let _ = sock.set_nonblocking(false);
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                            while !st_w.stop.load(Ordering::Acquire) {
                                let mut len_buf = [0u8; 4];
                                match sock.read_exact(&mut len_buf) {
                                    Ok(()) => {}
                                    Err(ref e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let frame_len = u32::from_be_bytes(len_buf) as usize;
                                let mut body = vec![0u8; frame_len];
                                if sock.read_exact(&mut body).is_err() {
                                    break;
                                }
                                let mut r = KafkaWireReader::new(&body);
                                let api_key = r.read_i16().unwrap();
                                let _api_ver = r.read_i16().unwrap();
                                let corr_id = r.read_i32().unwrap();
                                let _client_id = r.read_nullable_string().unwrap();

                                let mut w = KafkaWireWriter::new();
                                w.write_i32(corr_id);
                                match api_key {
                                    KAFKA_API_METADATA => {
                                        w.write_i32(1); // 1 broker
                                        w.write_i32(1);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(port);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_i32(1); // controller
                                        w.write_i32(1); // 1 topic
                                        w.write_i16(0);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i8(0);
                                        w.write_i32(st_w.num_partitions);
                                        for p in 0..st_w.num_partitions {
                                            w.write_i16(0);
                                            w.write_i32(p);
                                            w.write_i32(1);
                                            w.write_i32(1);
                                            w.write_i32(1);
                                            w.write_i32(1);
                                            w.write_i32(1);
                                        }
                                    }
                                    KAFKA_API_FIND_COORDINATOR => {
                                        w.write_i16(0);
                                        w.write_i32(1);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(port);
                                    }
                                    9 => {
                                        // OffsetFetch v1
                                        let _group = r.read_string().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let cur = st_w
                                            .committed
                                            .lock()
                                            .unwrap()
                                            .get(&pidx)
                                            .copied()
                                            .unwrap_or(-1);
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i64(cur);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_i16(0);
                                    }
                                    8 => {
                                        // OffsetCommit v2
                                        let _group = r.read_string().unwrap();
                                        let _gen = r.read_i32().unwrap();
                                        let _member = r.read_string().unwrap();
                                        let _ret = r.read_i64().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let off = r.read_i64().unwrap();
                                        let _meta = r.read_nullable_string().unwrap();
                                        st_w.committed.lock().unwrap().insert(pidx, off);
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                    }
                                    2 => {
                                        // ListOffsets v1
                                        let _rep = r.read_i32().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                        w.write_i64(-1);
                                        w.write_i64(0);
                                    }
                                    1 => {
                                        // Fetch v4
                                        let _rep = r.read_i32().unwrap();
                                        let _max_wait = r.read_i32().unwrap();
                                        let _min_bytes = r.read_i32().unwrap();
                                        let _max_bytes = r.read_i32().unwrap();
                                        let _iso = r.read_i8().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let fetch_off = r.read_i64().unwrap();
                                        let _pmax = r.read_i32().unwrap();
                                        let guard = st_w.batches.lock().unwrap();
                                        let plist = guard.get(&pidx).cloned().unwrap_or_default();
                                        drop(guard);
                                        let hwm = plist.last().map(|x| x.2).unwrap_or(0);
                                        let mut rec_bytes = Vec::new();
                                        for (base, bytes, end) in &plist {
                                            if *end > fetch_off {
                                                let _ = base;
                                                rec_bytes.extend_from_slice(bytes);
                                            }
                                        }
                                        w.write_i32(0); // throttle_ms
                                        w.write_i32(1);
                                        w.write_string(&st_w.topic).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                        w.write_i64(hwm);
                                        w.write_i64(hwm);
                                        w.write_i32(0); // aborted_txs
                                        w.write_nullable_bytes(Some(&rec_bytes)).unwrap();
                                    }
                                    _ => break,
                                }
                                let resp = w.into_bytes();
                                let mut framed = Vec::with_capacity(4 + resp.len());
                                framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                                framed.extend_from_slice(&resp);
                                if sock.write_all(&framed).is_err() {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let mut cfg = DbConfig::new(&dir.0);
        cfg.auto_sketch_embeddings = false;
        let db = TrajectDb::open(cfg).unwrap();
        db.set_allow_private_stream_brokers(true);
        db.register_stream_source(StreamSourceDef {
            source_id: format!("src_mp_{num_partitions}"),
            tenant_id: "t1".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec![addr.to_string()],
                topic: shared.topic.clone(),
                partitions: Vec::new(),
                consumer_group: format!("cg_mp_{num_partitions}"),
                sasl_plain: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 2000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 1,
        })
        .unwrap();

        // Poll #1: consumes initial records on all partitions (partition 0 skips offset 0 + consumes offset 1).
        let s1 = db.poll_stream_sources_once().unwrap();
        assert_eq!(s1.spans_ingested, num_partitions as usize);

        // Poll #2: produce new records ONLY on partitions 1..num_partitions; partition 0 stays idle.
        {
            let mut bmap = shared.batches.lock().unwrap();
            for p in 1..num_partitions {
                let good = format!(
                    r#"{{"name":"p{p}_r2","start_ns":1700000000000000300,"end_ns":1700000000000000400}}"#
                );
                let batch = encode_record_batch_v2_with_codec(1, &[mk_rec(good.as_bytes())], 0).unwrap();
                bmap.get_mut(&p).unwrap().push((1, batch, 2));
            }
        }
        let s2 = db.poll_stream_sources_once().unwrap();
        assert_eq!(
            s2.spans_ingested,
            (num_partitions - 1) as usize,
            "poll #2 must consume only new records on partitions 1..{num_partitions}"
        );

        // Poll #3: produce new records on ALL partitions (including partition 0 at offset 2).
        {
            let mut bmap = shared.batches.lock().unwrap();
            for p in 0..num_partitions {
                let next_off = 2i64;
                let good = format!(
                    r#"{{"name":"p{p}_r3","start_ns":1700000000000000500,"end_ns":1700000000000000600}}"#
                );
                let batch =
                    encode_record_batch_v2_with_codec(next_off, &[mk_rec(good.as_bytes())], 0)
                        .unwrap();
                bmap.get_mut(&p)
                    .unwrap()
                    .push((next_off, batch, next_off + 1));
            }
        }
        let s3 = db.poll_stream_sources_once().unwrap();
        assert_eq!(
            s3.spans_ingested, num_partitions as usize,
            "poll #3 must advance every partition without re-reading prior offsets"
        );

        // Poll #4 (idle): must ingest 0 spans (no checkpoint regression on any partition!).
        let s4 = db.poll_stream_sources_once().unwrap();
        assert_eq!(s4.spans_ingested, 0, "idle poll #4 must ingest zero spans");

        // Verify total span count AND partition 0's skipped_count / last_decode_error preserved!
        let total = db.query("SELECT COUNT(*) FROM spans").unwrap();
        let expected_total = (num_partitions as i64) * 3 - 1;
        assert_eq!(total.rows[0][0].as_i64(), Some(expected_total));

        let sources = db.list_stream_sources(None).unwrap();
        let src = sources
            .iter()
            .find(|v| {
                v.get("source_id").and_then(|s| s.as_str())
                    == Some(format!("src_mp_{num_partitions}").as_str())
            })
            .expect("source listed");
        let pstats = src.get("partition_status").unwrap().as_array().unwrap();
        assert_eq!(pstats.len(), num_partitions as usize);
        let p0 = pstats
            .iter()
            .find(|ps| ps.get("partition").and_then(|v| v.as_i64()) == Some(0))
            .expect("partition 0 status");
        assert_eq!(p0.get("next_offset").and_then(|v| v.as_i64()), Some(3));
        assert_eq!(
            p0.get("skipped_count").and_then(|v| v.as_i64()),
            Some(1),
            "partition 0 skipped_count must survive sibling partition commits: {p0:?}"
        );
        assert!(
            p0.get("last_error")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty()),
            "partition 0 last_decode_error must survive sibling partition commits: {p0:?}"
        );
        for p in 1..num_partitions {
            let ps = pstats
                .iter()
                .find(|x| x.get("partition").and_then(|v| v.as_i64()) == Some(i64::from(p)))
                .expect("partition status");
            assert_eq!(ps.get("next_offset").and_then(|v| v.as_i64()), Some(3));
        }

        shared.stop.store(true, Ordering::Release);
        srv.join().unwrap();
    }
}

/// Session pool metadata failover tries `brokers[1..]` when `brokers[0]` accepts TCP but fails
/// `Metadata`, and isolates cached broker sessions/metadata across SASL password and timeout scope.
#[test]
fn kafka_session_pool_metadata_failover_and_scope_isolation() {
    use trajectdb::streaming::SecretString;
    use trajectdb::streaming::kafka_nats::{KAFKA_API_METADATA, KafkaSaslPlain};
    use trajectdb::{DbConfig, TrajectDb};

    // Broker 0: accepts TCP, reads the Metadata request frame, and closes immediately.
    let bad_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    bad_listener.set_nonblocking(true).unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();

    // Broker 1: serves Metadata (2 partitions), SASL PLAIN, FindCoordinator, OffsetFetch, ListOffsets, Fetch.
    let good_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    good_listener.set_nonblocking(true).unwrap();
    let good_addr = good_listener.local_addr().unwrap();
    let good_port = i32::from(good_addr.port());

    let stop = Arc::new(AtomicBool::new(false));
    let good_conns = Arc::new(AtomicUsize::new(0));
    let auth_payloads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let stop_bad = Arc::clone(&stop);
    let h_bad = thread::spawn(move || {
        while !stop_bad.load(Ordering::Acquire) {
            match bad_listener.accept() {
                Ok((mut sock, _)) => {
                    let _ = sock.set_nonblocking(false);
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut hdr = [0u8; 4];
                    let _ = sock.read_exact(&mut hdr);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let stop_good = Arc::clone(&stop);
    let conns_good = Arc::clone(&good_conns);
    let auth_log = Arc::clone(&auth_payloads);
    let h_good = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_good.load(Ordering::Acquire) {
            match good_listener.accept() {
                Ok((mut sock, _)) => {
                    conns_good.fetch_add(1, Ordering::AcqRel);
                    let st_w = Arc::clone(&stop_good);
                    let al_w = Arc::clone(&auth_log);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        while !st_w.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_METADATA => {
                                    w.write_i32(1);
                                    w.write_i32(2);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(good_port);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(2);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("failover-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(2);
                                    for p in 0..2i32 {
                                        w.write_i16(0);
                                        w.write_i32(p);
                                        w.write_i32(2);
                                        w.write_i32(1);
                                        w.write_i32(2);
                                        w.write_i32(1);
                                        w.write_i32(2);
                                    }
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    w.write_i16(0);
                                    w.write_i32(2);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(good_port);
                                }
                                17 => {
                                    // SaslHandshake v1 -> PLAIN
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("PLAIN").unwrap();
                                }
                                36 => {
                                    // SaslAuthenticate v0
                                    if let Ok(Some(raw)) = r.read_nullable_bytes() {
                                        al_w.lock()
                                            .unwrap()
                                            .push(String::from_utf8_lossy(&raw).into_owned());
                                    }
                                    w.write_i16(0);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_nullable_bytes(Some(&[])).unwrap();
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("failover-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("failover-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _mxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let _off = r.read_i64().unwrap();
                                    let _pmax = r.read_i32().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string("failover-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(0);
                                    w.write_i64(0);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(Some(&[])).unwrap();
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let dir = TempDirGuard::new("pool_failover_scope");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.encryption_key = Some([0x42u8; 32]);
    let db = TrajectDb::open(cfg).unwrap();
    db.set_allow_private_stream_brokers(true);

    // 1. Source with [bad_addr, good_addr] must fail over to brokers[1] and discover both partitions.
    db.register_stream_source(StreamSourceDef {
        source_id: "src_failover".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![bad_addr.to_string(), good_addr.to_string()],
            topic: "failover-topic".into(),
            partitions: Vec::new(),
            consumer_group: "cg_fo".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 1500,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();
    let _ = db.poll_stream_sources_once().unwrap();
    let sources = db.list_stream_sources(None).unwrap();
    let src_fo = sources
        .iter()
        .find(|v| v.get("source_id").and_then(|s| s.as_str()) == Some("src_failover"))
        .expect("failover source listed");
    let pstats = src_fo
        .get("partition_status")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(
        pstats.len(),
        2,
        "failover to brokers[1] must discover both Metadata partitions: {src_fo:?}"
    );

    // 2. Two sources on the same broker address with identical timeout_ms and distinct SASL
    //    passwords must authenticate separately instead of sharing a cached broker session.
    let conns_before = good_conns.load(Ordering::Acquire);
    for (sid, pw, tmo) in [
        ("src_pw_a", "secret-alpha", 1500u64),
        ("src_pw_b", "secret-beta", 1500u64),
    ] {
        db.register_stream_source(StreamSourceDef {
            source_id: sid.into(),
            tenant_id: "t1".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec![good_addr.to_string()],
                topic: "failover-topic".into(),
                partitions: vec![0],
                consumer_group: format!("cg_{sid}"),
                sasl_plain: Some(KafkaSaslPlain {
                    username: "svc".into(),
                    password: SecretString::new(pw),
                }),
                use_tls: false,
                tls_server_name: None,
                timeout_ms: tmo,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: 2,
        })
        .unwrap();
    }
    let _ = db.poll_stream_sources_once().unwrap();
    let conns_after = good_conns.load(Ordering::Acquire);
    let auths = auth_payloads.lock().unwrap().clone();
    assert!(
        conns_after.saturating_sub(conns_before) >= 2,
        "distinct SASL/timeout scopes must open isolated sessions (before={conns_before}, after={conns_after})"
    );
    assert!(
        auths.iter().any(|a| a.contains("secret-alpha"))
            && auths.iter().any(|a| a.contains("secret-beta")),
        "both SASL credentials must authenticate independently: {auths:?}"
    );

    stop.store(true, Ordering::Release);
    h_bad.join().unwrap();
    h_good.join().unwrap();
}

/// Under KIP-98 `read_committed`, non-transactional batches with `base_offset >= last_stable_offset`
/// are withheld until LSO advances, and uncheckpointed pruned empty partitions (`earliest == hwm > 0`)
/// report `lag == 0`.
#[test]
fn kafka_read_committed_lso_non_transactional_and_pruned_empty_partition_lag() {
    use trajectdb::streaming::kafka_nats::KAFKA_API_METADATA;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = TempDirGuard::new("kip98_lso_and_lag");
    let mk_rec = |payload: &[u8]| KafkaProduceRecord {
        key: None,
        value: Some(payload.to_vec()),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let plain_0 = encode_record_batch_v2_with_codec(
        0,
        &[mk_rec(
            br#"{"name":"below_lso","start_ns":1700000000000000100,"end_ns":1700000000000000200}"#,
        )],
        0,
    )
    .unwrap();
    let plain_1 = encode_record_batch_v2_with_codec(
        1,
        &[mk_rec(
            br#"{"name":"at_lso","start_ns":1700000000000000300,"end_ns":1700000000000000400}"#,
        )],
        0,
    )
    .unwrap();

    struct LsoShared {
        topic: String,
        lso_p0: Mutex<i64>,
        batches_p0: Vec<(i64, Vec<u8>)>,
        stop: AtomicBool,
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let port = i32::from(addr.port());
    let shared = Arc::new(LsoShared {
        topic: "kip98-topic".into(),
        lso_p0: Mutex::new(1), // offset 0 < LSO(1), offset 1 >= LSO(1)
        batches_p0: vec![(0, plain_0), (1, plain_1)],
        stop: AtomicBool::new(false),
    });
    let st_srv = Arc::clone(&shared);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !st_srv.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st_w = Arc::clone(&st_srv);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        while !st_w.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_METADATA => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i8(0);
                                    w.write_i32(2); // p0 (LSO test) + p1 (pruned empty earliest=hwm=50)
                                    for p in 0..2i32 {
                                        w.write_i16(0);
                                        w.write_i32(p);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                    }
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port);
                                }
                                9 => {
                                    let _group = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                8 => {
                                    let _group = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _member = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let _off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                2 => {
                                    // ListOffsets v1: p0 earliest=0, p1 earliest=50 (pruned empty partition)
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let earliest = if pidx == 1 { 50i64 } else { 0i64 };
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(earliest);
                                }
                                1 => {
                                    // Fetch v4
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _mxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let _pmax = r.read_i32().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    if pidx == 0 {
                                        let lso = *st_w.lso_p0.lock().unwrap();
                                        let mut rec_bytes = Vec::new();
                                        for (base, bytes) in &st_w.batches_p0 {
                                            if *base >= fetch_off {
                                                rec_bytes.extend_from_slice(bytes);
                                            }
                                        }
                                        w.write_i64(2); // hwm = 2
                                        w.write_i64(lso);
                                        w.write_i32(0);
                                        w.write_nullable_bytes(Some(&rec_bytes)).unwrap();
                                    } else {
                                        // Pruned empty partition: earliest=50, hwm=50, lso=50, no records.
                                        w.write_i64(50);
                                        w.write_i64(50);
                                        w.write_i32(0);
                                        w.write_nullable_bytes(Some(&[])).unwrap();
                                    }
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(StreamSourceDef {
        source_id: "src_kip98".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.to_string()],
            topic: shared.topic.clone(),
            partitions: Vec::new(),
            consumer_group: "cg_kip98".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 2000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();

    // Poll #1 with LSO=1 on p0: only offset 0 ("below_lso") is ingested; non-transactional offset 1
    // at base_offset == LSO must be withheld!
    let s1 = db.poll_stream_sources_once().unwrap();
    assert_eq!(s1.spans_ingested, 1);
    let r1 = db
        .query("SELECT name FROM spans ORDER BY start_ns ASC")
        .unwrap();
    assert_eq!(r1.rows.len(), 1);
    assert_eq!(r1.rows[0][0].as_str(), Some("below_lso"));

    // Verify pruned empty partition 1 reports lag == 0 (starting from earliest=50, not 0).
    let sources = db.list_stream_sources(None).unwrap();
    let src = sources
        .iter()
        .find(|v| v.get("source_id").and_then(|s| s.as_str()) == Some("src_kip98"))
        .expect("source listed");
    let pstats = src.get("partition_status").unwrap().as_array().unwrap();
    let p1 = pstats
        .iter()
        .find(|ps| ps.get("partition").and_then(|v| v.as_i64()) == Some(1))
        .expect("partition 1 status");
    assert_eq!(
        p1.get("lag").and_then(|v| v.as_i64()),
        Some(0),
        "pruned empty partition (earliest==hwm==50) must report lag=0: {p1:?}"
    );
    let p0 = pstats
        .iter()
        .find(|ps| ps.get("partition").and_then(|v| v.as_i64()) == Some(0))
        .expect("partition 0 status");
    assert_eq!(
        p0.get("lag").and_then(|v| v.as_i64()),
        Some(1),
        "partition 0 with hwm=2 and next_offset=1 (withheld at LSO) must report lag == 1 (> 0): {p0:?}"
    );
    assert_eq!(
        src.get("lag").and_then(|v| v.as_i64()),
        Some(1),
        "aggregate source lag must report 1 (> 0): {src:?}"
    );

    // Advance LSO to 2 on p0 -> offset 1 ("at_lso") is now consumed!
    *shared.lso_p0.lock().unwrap() = 2;
    let s2 = db.poll_stream_sources_once().unwrap();
    assert_eq!(s2.spans_ingested, 1);
    let r2 = db
        .query("SELECT COUNT(*) FROM spans WHERE name = 'at_lso'")
        .unwrap();
    assert_eq!(r2.rows[0][0].as_i64(), Some(1));

    shared.stop.store(true, Ordering::Release);
    srv.join().unwrap();
}

/// Under KIP-98 `read_committed`, a multi-record non-transactional RecordBatch whose offsets
/// straddle `last_stable_offset` (`base_offset < lso <= batch_last_offset`) delivers only records
/// strictly below `lso` and withholds the remaining records until `lso` advances.
#[test]
fn kafka_read_committed_lso_straddling_non_transactional_batch() {
    use trajectdb::streaming::kafka_nats::KAFKA_API_METADATA;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = TempDirGuard::new("kip98_lso_straddle");
    let mk_rec = |name: &str| KafkaProduceRecord {
        key: None,
        value: Some(
            format!(
                r#"{{"name":"{name}","start_ns":1700000000000000100,"end_ns":1700000000000000200}}"#
            )
            .into_bytes(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    // Single non-transactional RecordBatch containing 4 records at offsets 0, 1, 2, 3.
    let straddle_batch = encode_record_batch_v2_with_codec(
        0,
        &[
            mk_rec("rec_0"),
            mk_rec("rec_1"),
            mk_rec("rec_2"),
            mk_rec("rec_3"),
        ],
        0,
    )
    .unwrap();

    struct StraddleShared {
        topic: String,
        lso: Mutex<i64>,
        batch: Vec<u8>,
        stop: AtomicBool,
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let port = i32::from(addr.port());
    let shared = Arc::new(StraddleShared {
        topic: "kip98-straddle".into(),
        lso: Mutex::new(2), // base_offset(0) < lso(2) <= last_offset(3)
        batch: straddle_batch,
        stop: AtomicBool::new(false),
    });
    let st_srv = Arc::clone(&shared);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !st_srv.stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st_w = Arc::clone(&st_srv);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        while !st_w.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_METADATA => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i8(0);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _m = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let _off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _mxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let _pmax = r.read_i32().unwrap();
                                    let lso = *st_w.lso.lock().unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(4); // hwm = 4
                                    w.write_i64(lso);
                                    w.write_i32(0);
                                    if fetch_off < 4 {
                                        w.write_nullable_bytes(Some(&st_w.batch)).unwrap();
                                    } else {
                                        w.write_nullable_bytes(Some(&[])).unwrap();
                                    }
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.set_allow_private_stream_brokers(true);
    db.register_stream_source(StreamSourceDef {
        source_id: "src_straddle".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.to_string()],
            topic: shared.topic.clone(),
            partitions: Vec::new(),
            consumer_group: "cg_straddle".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 2000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();

    // Poll #1 with LSO=2: only offsets 0 and 1 are delivered; offsets 2 and 3 are withheld.
    let s1 = db.poll_stream_sources_once().unwrap();
    assert_eq!(s1.spans_ingested, 2);
    let r1 = db.query("SELECT name FROM spans ORDER BY name ASC").unwrap();
    let names1: Vec<&str> = r1.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert_eq!(names1, vec!["rec_0", "rec_1"]);

    // Poll #2 with LSO still at 2: zero additional records ingested.
    let s2 = db.poll_stream_sources_once().unwrap();
    assert_eq!(s2.spans_ingested, 0);

    // Advance LSO to 4 -> Poll #3 delivers offsets 2 and 3 with zero duplicates.
    *shared.lso.lock().unwrap() = 4;
    let s3 = db.poll_stream_sources_once().unwrap();
    assert_eq!(s3.spans_ingested, 2);
    let r3 = db.query("SELECT name FROM spans ORDER BY name ASC").unwrap();
    let names3: Vec<&str> = r3.rows.iter().filter_map(|r| r[0].as_str()).collect();
    assert_eq!(names3, vec!["rec_0", "rec_1", "rec_2", "rec_3"]);

    shared.stop.store(true, Ordering::Release);
    srv.join().unwrap();
}

/// An unresponsive Kafka cluster is asked once per broker, not once per partition, and then backs
/// off, so that later poll rounds pass over it immediately and never starve healthy sources.
#[test]
fn kafka_unreachable_source_backs_off_without_starving_healthy_source() {
    use trajectdb::streaming::kafka_nats::KAFKA_API_METADATA;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = TempDirGuard::new("dead_source_backoff");
    let stop = Arc::new(AtomicBool::new(false));

    // Three unresponsive tarpit brokers that accept TCP connections and never reply.
    let mut tarpit_addrs = Vec::new();
    let mut tarpit_handles = Vec::new();
    let tarpit_conns = Arc::new(AtomicUsize::new(0));
    for _ in 0..3 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        tarpit_addrs.push(listener.local_addr().unwrap().to_string());
        let st = Arc::clone(&stop);
        let conns = Arc::clone(&tarpit_conns);
        tarpit_handles.push(thread::spawn(move || {
            let mut held = Vec::new();
            while !st.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        conns.fetch_add(1, Ordering::AcqRel);
                        held.push(sock);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        }));
    }

    // One healthy single-partition Kafka mock broker serving 1 record per poll.
    let mk_rec = |name: &str| KafkaProduceRecord {
        key: None,
        value: Some(
            format!(
                r#"{{"name":"{name}","start_ns":1700000000000000100,"end_ns":1700000000000000200}}"#
            )
            .into_bytes(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let b0 = encode_record_batch_v2_with_codec(0, &[mk_rec("healthy_r0")], 0).unwrap();
    let b1 = encode_record_batch_v2_with_codec(1, &[mk_rec("healthy_r1")], 0).unwrap();

    struct HealthyShared {
        topic: String,
        batches: Mutex<Vec<(i64, Vec<u8>, i64)>>,
        stop: Arc<AtomicBool>,
    }
    let h_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    h_listener.set_nonblocking(true).unwrap();
    let h_addr = h_listener.local_addr().unwrap();
    let h_port = i32::from(h_addr.port());
    let h_shared = Arc::new(HealthyShared {
        topic: "healthy-topic".into(),
        batches: Mutex::new(vec![(0, b0, 1)]),
        stop: Arc::clone(&stop),
    });
    let hs_srv = Arc::clone(&h_shared);
    let h_handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !hs_srv.stop.load(Ordering::Acquire) {
            match h_listener.accept() {
                Ok((mut sock, _)) => {
                    let st_w = Arc::clone(&hs_srv);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
                        while !st_w.stop.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                KAFKA_API_METADATA => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(h_port);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i8(0);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(h_port);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _m = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let _off = r.read_i64().unwrap();
                                    let _meta = r.read_nullable_string().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _mxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let _pmax = r.read_i32().unwrap();
                                    let guard = st_w.batches.lock().unwrap();
                                    let hwm = guard.last().map(|x| x.2).unwrap_or(0);
                                    let mut rec_bytes = Vec::new();
                                    for &(_, ref bytes, end) in guard.iter() {
                                        if end > fetch_off {
                                            rec_bytes.extend_from_slice(bytes);
                                        }
                                    }
                                    drop(guard);
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string(&st_w.topic).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(hwm);
                                    w.write_i64(hwm);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(Some(&rec_bytes)).unwrap();
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let mut cfg = DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let db = TrajectDb::open(cfg).unwrap();
    db.set_allow_private_stream_brokers(true);

    // Register dead 3-broker, 4-partition source BEFORE healthy source.
    db.register_stream_source(StreamSourceDef {
        source_id: "src_a_dead".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: tarpit_addrs,
            topic: "dead-topic".into(),
            partitions: vec![0, 1, 2, 3],
            consumer_group: "cg_dead".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 900,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    })
    .unwrap();
    db.register_stream_source(StreamSourceDef {
        source_id: "src_z_healthy".into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![h_addr.to_string()],
            topic: h_shared.topic.clone(),
            partitions: vec![0],
            consumer_group: "cg_healthy".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 2000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 2,
    })
    .unwrap();

    // Poll #1: the dead source gives each of its three brokers one full try for all four
    // partitions together, and the healthy source still ingests its record in the same round.
    let s1 = db.poll_stream_sources_once().unwrap();
    assert_eq!(s1.spans_ingested, 1, "healthy source must ingest record 0 on poll #1");
    assert_eq!(
        tarpit_conns.load(Ordering::Acquire),
        3,
        "each silent broker must be tried once, not once per partition"
    );

    // Poll #2 (immediately during backoff window): dead source skips immediately and healthy
    // source ingests record 1 with sub-second latency.
    h_shared.batches.lock().unwrap().push((1, b1, 2));
    let t2 = Instant::now();
    let s2 = db.poll_stream_sources_once().unwrap();
    let d2 = t2.elapsed();
    assert_eq!(s2.spans_ingested, 1, "healthy source must ingest record 1 on poll #2");
    assert!(
        d2 < Duration::from_millis(400),
        "backed-off dead source must not delay poll #2 of healthy source, took {d2:?}"
    );

    let sources = db.list_stream_sources(None).unwrap();
    let dead_src = sources
        .iter()
        .find(|v| v.get("source_id").and_then(|x| x.as_str()) == Some("src_a_dead"))
        .expect("dead source listed");
    assert_eq!(dead_src.get("stalled").and_then(|v| v.as_bool()), Some(true));
    assert!(
        dead_src
            .get("last_error")
            .and_then(|v| v.as_str())
            .is_some_and(|m| !m.is_empty())
    );
    let healthy_src = sources
        .iter()
        .find(|v| v.get("source_id").and_then(|x| x.as_str()) == Some("src_z_healthy"))
        .expect("healthy source listed");
    assert_eq!(
        healthy_src.get("stalled").and_then(|v| v.as_bool()),
        Some(false)
    );

    stop.store(true, Ordering::Release);
    h_handle.join().unwrap();
    for h in tarpit_handles {
        let _ = h.join();
    }
}


#[test]
fn kafka_warm_meta_cache_blackout_arms_backoff_and_marks_all_partitions() {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaWireReader, KafkaWireWriter, PayloadFormat,
        StreamSourceDef, StreamSourceKind, KAFKA_API_FIND_COORDINATOR,
    };

    let dir = std::env::temp_dir().join(format!("tdb_kafka_warm_blackout_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(&dir)).expect("open db");
    db.set_allow_private_stream_brokers(true);

    // Cluster A: serves 3 partitions on Poll #1 (warming meta_cache + pooled sockets), then
    // switches to blackhole/tarpit mode on Poll #2 (accepts TCP / holds open sockets silent).
    let blackhole = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let poll_calls_a = Arc::new(AtomicUsize::new(0));
    let committed_a = Arc::new(Mutex::new(HashMap::<i32, i64>::new()));

    let la = TcpListener::bind("127.0.0.1:0").unwrap();
    la.set_nonblocking(true).unwrap();
    let addra = la.local_addr().unwrap();

    let bh_srv = Arc::clone(&blackhole);
    let stop_a = Arc::clone(&stop);
    let calls_a = Arc::clone(&poll_calls_a);
    let comm_a = Arc::clone(&committed_a);
    let port_a = i32::from(addra.port());
    let ha = thread::spawn(move || {
        let mut conns = Vec::new();
        while !stop_a.load(Ordering::Acquire) {
            match la.accept() {
                Ok((mut sock, _)) => {
                    let bh = Arc::clone(&bh_srv);
                    let st = Arc::clone(&stop_a);
                    let ca = Arc::clone(&calls_a);
                    let cm = Arc::clone(&comm_a);
                    conns.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            ca.fetch_add(1, Ordering::AcqRel);
                            if bh.load(Ordering::Acquire) {
                                // Hold socket open silently (tarpit) until test ends.
                                while !st.load(Ordering::Acquire) {
                                    thread::sleep(Duration::from_millis(20));
                                }
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                3 => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_a);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("warm-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(3);
                                    for pidx in 0..3 {
                                        w.write_i16(0);
                                        w.write_i32(pidx);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                    }
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_a);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let cur = cm.lock().unwrap().get(&pidx).copied().unwrap_or(-1);
                                    w.write_i32(1);
                                    w.write_string("warm-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(cur);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("warm-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let payload = format!(
                                        r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"warm_p{}"}}"#,
                                        0x7100 + pidx as u64,
                                        0x8100 + pidx as u64,
                                        pidx
                                    );
                                    let batch = if fetch_off == 0 {
                                        encode_record_batch_v2_with_codec(
                                            0,
                                            &[KafkaProduceRecord { key: None, value: Some(payload.into_bytes()), headers: Vec::new(), timestamp_ms: None }],
                                            0,
                                        )
                                        .unwrap()
                                    } else {
                                        Vec::new()
                                    };
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string("warm-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(1);
                                    w.write_i64(1);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if batch.is_empty() {
                                        None
                                    } else {
                                        Some(&batch)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let off = r.read_i64().unwrap();
                                    cm.lock().unwrap().insert(pidx, off);
                                    w.write_i32(1);
                                    w.write_string("warm-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for c in conns {
            let _ = c.join();
        }
    });

    // Healthy sibling Cluster B
    let lb = TcpListener::bind("127.0.0.1:0").unwrap();
    lb.set_nonblocking(true).unwrap();
    let addrb = lb.local_addr().unwrap();
    let stop_b = Arc::clone(&stop);
    let port_b = i32::from(addrb.port());
    let hb = thread::spawn(move || {
        let mut conns = Vec::new();
        while !stop_b.load(Ordering::Acquire) {
            match lb.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&stop_b);
                    conns.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                3 => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_b);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("healthy-sibling").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_b);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("healthy-sibling").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("healthy-sibling").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let payload = format!(
                                        r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"sibling_ok_{}"}}"#,
                                        0x9200 + fetch_off as u64,
                                        0xa200 + fetch_off as u64,
                                        fetch_off
                                    );
                                    let batch = encode_record_batch_v2_with_codec(
                                        fetch_off,
                                        &[KafkaProduceRecord { key: None, value: Some(payload.into_bytes()), headers: Vec::new(), timestamp_ms: None }],
                                        0,
                                    )
                                    .unwrap();
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string("healthy-sibling").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(fetch_off + 1);
                                    w.write_i64(fetch_off + 1);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(Some(&batch)).unwrap();
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("healthy-sibling").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for c in conns {
            let _ = c.join();
        }
    });

    db.register_stream_source(StreamSourceDef {
        source_id: "src_warm_a".into(),
        tenant_id: "t_warm".into(),
        org_id: None,
        created_ns: 0,
        enabled: true,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addra.to_string()],
            topic: "warm-topic".into(),
            consumer_group: "cg-warm".into(),
            partitions: Vec::new(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 400,
            allow_private_endpoints_for_test: true,
        },
    })
    .unwrap();
    db.register_stream_source(StreamSourceDef {
        source_id: "src_healthy_b".into(),
        tenant_id: "t_warm".into(),
        org_id: None,
        created_ns: 0,
        enabled: true,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addrb.to_string()],
            topic: "healthy-sibling".into(),
            consumer_group: "cg-healthy".into(),
            partitions: vec![0],
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 500,
            allow_private_endpoints_for_test: true,
        },
    })
    .unwrap();

    // Poll #1: healthy — warms meta_cache (3 discovered partitions) & pooled sockets.
    let s1 = db.poll_stream_sources_once().unwrap();
    assert!(s1.errors.is_empty(), "poll #1 should succeed cleanly: {:?}", s1.errors);
    assert_eq!(s1.spans_ingested, 4, "3 partitions on A + 1 on B");

    // Flip Cluster A into blackhole mode while meta_cache is STILL warm (< 30s TTL).
    blackhole.store(true, Ordering::Release);
    let calls_before_p2 = poll_calls_a.load(Ordering::Acquire);
    let t2 = Instant::now();
    let s2 = db.poll_stream_sources_once().unwrap();
    let d2 = t2.elapsed();
    assert!(
        d2 < Duration::from_secs(4),
        "a silent broker must cost the round only one full try (took {d2:?})"
    );
    assert_eq!(
        poll_calls_a.load(Ordering::Acquire) - calls_before_p2,
        3,
        "the three partitions must ask the silent broker at the same time"
    );
    assert!(
        !s2.errors.is_empty(),
        "poll #2 must report error for blackholed source A"
    );
    assert_eq!(s2.spans_ingested, 1, "healthy sibling B must still ingest on poll #2");

    // Poll #3: Cluster A must be skipped immediately via armed backoff (zero extra RPCs to A),
    // and ALL 3 discovered partitions must report stalled in status.
    let calls_before_p3 = poll_calls_a.load(Ordering::Acquire);
    let t3 = Instant::now();
    let s3 = db.poll_stream_sources_once().unwrap();
    let d3 = t3.elapsed();
    assert!(
        d3 < Duration::from_millis(250),
        "poll #3 must skip backed-off source A immediately without delaying B (took {d3:?})"
    );
    assert_eq!(
        poll_calls_a.load(Ordering::Acquire),
        calls_before_p3,
        "backed-off source A must not issue new network RPCs during backoff TTL"
    );
    assert_eq!(s3.spans_ingested, 1, "healthy sibling B must ingest on poll #3");

    let sources = db.list_stream_sources(Some("t_warm")).unwrap();
    let status_a = sources
        .iter()
        .find(|s| s.get("source_id").and_then(|v| v.as_str()) == Some("src_warm_a"))
        .expect("src_warm_a status");
    let pstats = status_a
        .get("partition_status")
        .and_then(|v| v.as_array())
        .expect("partition_status array");
    assert_eq!(pstats.len(), 3, "all 3 discovered partitions reported");
    for ps in pstats {
        assert_eq!(
            ps.get("stalled").and_then(|v| v.as_bool()),
            Some(true),
            "every partition on backed-off source must report stalled=true: {ps:?}"
        );
    }

    stop.store(true, Ordering::Release);
    let _ = ha.join();
    let _ = hb.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kafka_pool_bucket_count_stays_bounded_and_preserves_full_rpc_timeout() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaWireReader, KafkaWireWriter, PayloadFormat,
        StreamSourceDef, StreamSourceKind, KAFKA_API_FIND_COORDINATOR,
    };

    let dir = std::env::temp_dir().join(format!("tdb_kafka_pool_bucket_timeout_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(&dir)).expect("open db");
    db.set_allow_private_stream_brokers(true);

    // 3 configured brokers:
    // - b_dead: refuses connections immediately, so the first configured broker is never usable
    // - b_leader: partition 0 leader (sleeps 350ms before the Fetch reply of the second poll, which
    //   reads from a pooled socket)
    // - b_coord: dedicated group coordinator != partition leader
    let dead_port = free_port();
    let l_leader = TcpListener::bind("127.0.0.1:0").unwrap();
    let l_coord = TcpListener::bind("127.0.0.1:0").unwrap();
    l_leader.set_nonblocking(true).unwrap();
    l_coord.set_nonblocking(true).unwrap();
    let addr_leader = l_leader.local_addr().unwrap();
    let addr_coord = l_coord.local_addr().unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let fetch_calls = Arc::new(AtomicUsize::new(0));
    let leader_accepts = Arc::new(AtomicUsize::new(0));
    let coord_accepts = Arc::new(AtomicUsize::new(0));
    let p_leader = i32::from(addr_leader.port());
    let p_coord = i32::from(addr_coord.port());

    let spawn_node = |listener: TcpListener,
                      is_coord: bool,
                      stop_flag: Arc<AtomicBool>,
                      fcalls: Arc<AtomicUsize>,
                      accepts: Arc<AtomicUsize>| {
        thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut sock, _)) => {
                        accepts.fetch_add(1, Ordering::AcqRel);
                        let st = Arc::clone(&stop_flag);
                        let fc = Arc::clone(&fcalls);
                        workers.push(thread::spawn(move || {
                            let _ = sock.set_nonblocking(false);
                            let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                            while !st.load(Ordering::Acquire) {
                                let mut len_buf = [0u8; 4];
                                match sock.read_exact(&mut len_buf) {
                                    Ok(()) => {}
                                    Err(ref e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                                let frame_len = u32::from_be_bytes(len_buf) as usize;
                                let mut body = vec![0u8; frame_len];
                                if sock.read_exact(&mut body).is_err() {
                                    break;
                                }
                                let mut r = KafkaWireReader::new(&body);
                                let api_key = r.read_i16().unwrap();
                                let _api_ver = r.read_i16().unwrap();
                                let corr_id = r.read_i32().unwrap();
                                let _cid = r.read_nullable_string().unwrap();
                                let mut w = KafkaWireWriter::new();
                                w.write_i32(corr_id);
                                match api_key {
                                    3 => {
                                        w.write_i32(2);
                                        w.write_i32(1);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(p_leader);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_i32(2);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(p_coord);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i16(0);
                                        w.write_string("pool-topic").unwrap();
                                        w.write_i8(0);
                                        w.write_i32(1);
                                        w.write_i16(0);
                                        w.write_i32(0);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                    }
                                    KAFKA_API_FIND_COORDINATOR => {
                                        let _g = r.read_string().unwrap();
                                        w.write_i16(0);
                                        w.write_i32(2);
                                        w.write_string("127.0.0.1").unwrap();
                                        w.write_i32(p_coord);
                                    }
                                    9 => {
                                        let _g = r.read_string().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        w.write_i32(1);
                                        w.write_string("pool-topic").unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i64(-1);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_i16(0);
                                    }
                                    2 => {
                                        let _rep = r.read_i32().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        w.write_i32(1);
                                        w.write_string("pool-topic").unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                        w.write_i64(-1);
                                        w.write_i64(0);
                                    }
                                    1 if !is_coord => {
                                        let _rep = r.read_i32().unwrap();
                                        let _mw = r.read_i32().unwrap();
                                        let _mb = r.read_i32().unwrap();
                                        let _maxb = r.read_i32().unwrap();
                                        let _iso = r.read_i8().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        let fetch_off = r.read_i64().unwrap();
                                        let n = fc.fetch_add(1, Ordering::AcqRel);
                                        if n == 1 {
                                            // Well below the configured 2000ms source timeout.
                                            thread::sleep(Duration::from_millis(350));
                                        }
                                        let payload = format!(
                                            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"pool_span_{}"}}"#,
                                            0xc100 + fetch_off as u64,
                                            0xd100 + fetch_off as u64,
                                            fetch_off
                                        );
                                        let batch = encode_record_batch_v2_with_codec(
                                            fetch_off,
                                            &[KafkaProduceRecord { key: None, value: Some(payload.into_bytes()), headers: Vec::new(), timestamp_ms: None }],
                                            0,
                                        )
                                        .unwrap();
                                        w.write_i32(0);
                                        w.write_i32(1);
                                        w.write_string("pool-topic").unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                        w.write_i64(fetch_off + 1);
                                        w.write_i64(fetch_off + 1);
                                        w.write_i32(0);
                                        w.write_nullable_bytes(Some(&batch)).unwrap();
                                    }
                                    8 => {
                                        let _g = r.read_string().unwrap();
                                        let _gen = r.read_i32().unwrap();
                                        let _mem = r.read_string().unwrap();
                                        let _ret = r.read_i64().unwrap();
                                        let _tc = r.read_array_len().unwrap();
                                        let _tn = r.read_string().unwrap();
                                        let _pc = r.read_array_len().unwrap();
                                        let pidx = r.read_i32().unwrap();
                                        w.write_i32(1);
                                        w.write_string("pool-topic").unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                    }
                                    _ => break,
                                }
                                let resp = w.into_bytes();
                                let mut framed = Vec::with_capacity(4 + resp.len());
                                framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                                framed.extend_from_slice(&resp);
                                if sock.write_all(&framed).is_err() {
                                    break;
                                }
                            }
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        })
    };

    let h_leader = spawn_node(
        l_leader,
        false,
        Arc::clone(&stop),
        Arc::clone(&fetch_calls),
        Arc::clone(&leader_accepts),
    );
    let h_coord = spawn_node(
        l_coord,
        true,
        Arc::clone(&stop),
        Arc::clone(&fetch_calls),
        Arc::clone(&coord_accepts),
    );

    db.register_stream_source(StreamSourceDef {
        source_id: "src_pool_stable".into(),
        tenant_id: "t_pool".into(),
        org_id: None,
        created_ns: 0,
        enabled: true,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![
                format!("127.0.0.1:{dead_port}"),
                addr_leader.to_string(),
                addr_coord.to_string(),
            ],
            topic: "pool-topic".into(),
            consumer_group: "cg-pool".into(),
            partitions: vec![0],
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 2_000,
            allow_private_endpoints_for_test: true,
        },
    })
    .unwrap();

    for round in 0..10 {
        let sum = db.poll_stream_sources_once().unwrap();
        assert!(
            sum.errors.is_empty(),
            "round {round} must succeed with full configured timeout_ms: {:?}",
            sum.errors
        );
        assert_eq!(sum.spans_ingested, 1, "round {round} must ingest 1 span");
        assert!(
            db.kafka_pool_idle_bucket_count() <= 2,
            "pool bucket count must stay bounded to active broker endpoints (got {})",
            db.kafka_pool_idle_bucket_count()
        );
    }
    assert!(
        leader_accepts.load(Ordering::Acquire) <= 2,
        "leader connections must be reused across 10 commits (got {} accepts)",
        leader_accepts.load(Ordering::Acquire)
    );
    assert!(
        coord_accepts.load(Ordering::Acquire) <= 2,
        "separate coordinator connections must be reused across 10 commits (got {} accepts)",
        coord_accepts.load(Ordering::Acquire)
    );
    assert!(db.drop_stream_source("src_pool_stable", "t_pool").unwrap());
    assert_eq!(
        db.kafka_pool_idle_bucket_count(),
        0,
        "dropping a stream source must close and evict its idle pooled connections"
    );

    stop.store(true, Ordering::Release);
    let _ = h_leader.join();
    let _ = h_coord.join();
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn kafka_round_robin_fairness_over_32_partitions_with_unreachable_leader() {
    use std::collections::HashSet;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaWireReader, KafkaWireWriter,
        PayloadFormat, StreamSourceDef, StreamSourceKind, KAFKA_API_FIND_COORDINATOR,
    };

    const NUM_PARTS: i32 = 36;
    let dir = std::env::temp_dir().join(format!(
        "tdb_kafka_rr_36parts_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = trajectdb::TrajectDb::open(cfg).expect("open db");
    db.set_allow_private_stream_brokers(true);

    let stop = Arc::new(AtomicBool::new(false));
    // Unreachable tarpit leader for partition 0: accepts TCP and never replies.
    let l_dead = TcpListener::bind("127.0.0.1:0").unwrap();
    l_dead.set_nonblocking(true).unwrap();
    let addr_dead = l_dead.local_addr().unwrap();
    let stop_dead = Arc::clone(&stop);
    let h_dead = thread::spawn(move || {
        let mut held = Vec::new();
        while !stop_dead.load(Ordering::Acquire) {
            match l_dead.accept() {
                Ok((s, _)) => held.push(s),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    // Healthy leader hosting partitions 1..36 (plus Metadata & group coordinator), with a slow
    // OffsetCommit so the first round is over after its first chunk and MUST defer later
    // partitions, then resume at the cursor on the next round.
    let l_ok = TcpListener::bind("127.0.0.1:0").unwrap();
    l_ok.set_nonblocking(true).unwrap();
    let addr_ok = l_ok.local_addr().unwrap();
    let p_ok = i32::from(addr_ok.port());
    let p_dead = i32::from(addr_dead.port());
    let stop_ok = Arc::clone(&stop);
    let h_ok = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_ok.load(Ordering::Acquire) {
            match l_ok.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&stop_ok);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut len_buf = [0u8; 4];
                            match sock.read_exact(&mut len_buf) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let frame_len = u32::from_be_bytes(len_buf) as usize;
                            let mut body = vec![0u8; frame_len];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _api_ver = r.read_i16().unwrap();
                            let corr_id = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr_id);
                            match api_key {
                                3 => {
                                    w.write_i32(2);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(p_ok);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(2);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(p_dead);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("rr-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(NUM_PARTS);
                                    for pidx in 0..NUM_PARTS {
                                        let ldr = if pidx == 0 { 2 } else { 1 };
                                        w.write_i16(0);
                                        w.write_i32(pidx);
                                        w.write_i32(ldr);
                                        w.write_i32(1);
                                        w.write_i32(ldr);
                                        w.write_i32(1);
                                        w.write_i32(ldr);
                                    }
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(p_ok);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("rr-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("rr-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    // Broker 1 is NOT leader for partition 0 (broker 2 is).
                                    w.write_i16(if pidx == 0 { 6 } else { 0 });
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    if pidx == 0 {
                                        w.write_i32(0);
                                        w.write_i32(1);
                                        w.write_string("rr-topic").unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(6); // NOT_LEADER_OR_FOLLOWER
                                        w.write_i64(0);
                                        w.write_i64(0);
                                        w.write_i32(0);
                                        w.write_nullable_bytes(None).unwrap();
                                    } else {
                                        // Give partitions 1..=15 an endless backlog; their
                                        // OffsetCommit sleeps 320ms (> 300ms round budget, safe
                                        // under the dedicated post-save commit deadline) so a round
                                        // starting at index 0 ALWAYS exhausts its round budget inside
                                        // chunk 0; partition 35 can ONLY advance if the round-robin
                                        // cursor genuinely advances!
                                        let has_msg = pidx <= 15 || fetch_off == 0;
                                        let batch = if has_msg {
                                            let payload = format!(
                                                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"rr_p{}_o{}"}}"#,
                                                0xe0000 + (pidx as u64) * 100 + fetch_off as u64,
                                                0xf0000 + (pidx as u64) * 100 + fetch_off as u64,
                                                pidx,
                                                fetch_off
                                            );
                                            encode_record_batch_v2_with_codec(
                                                fetch_off,
                                                &[KafkaProduceRecord {
                                                    key: None,
                                                    value: Some(payload.into_bytes()),
                                                    headers: Vec::new(),
                                                    timestamp_ms: None,
                                                }],
                                                0,
                                            )
                                            .unwrap()
                                        } else {
                                            Vec::new()
                                        };
                                        let hwm = if pidx <= 15 {
                                            fetch_off + 100
                                        } else {
                                            1
                                        };
                                        w.write_i32(0);
                                        w.write_i32(1);
                                        w.write_string("rr-topic").unwrap();
                                        w.write_i32(1);
                                        w.write_i32(pidx);
                                        w.write_i16(0);
                                        w.write_i64(hwm);
                                        w.write_i64(hwm);
                                        w.write_i32(0);
                                        w.write_nullable_bytes(if batch.is_empty() {
                                            None
                                        } else {
                                            Some(&batch)
                                        })
                                        .unwrap();
                                    }
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    if (1..=15).contains(&pidx) {
                                        thread::sleep(Duration::from_millis(320));
                                    }
                                    w.write_i32(1);
                                    w.write_string("rr-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    db.register_stream_source(StreamSourceDef {
        source_id: "src_rr_36".into(),
        tenant_id: "t_rr".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr_ok.to_string(), addr_dead.to_string()],
            topic: "rr-topic".into(),
            consumer_group: "cg-rr".into(),
            partitions: Vec::new(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 300,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();

    // Round 1: chunk 0..16 (with partition 0's dead leader) takes longer than `timeout_ms`, so
    // chunks 16..36 are deferred and MUST be visibly marked `deferred=true` in partition_status!
    let _ = db.poll_stream_sources_once().unwrap();
    let st1 = db.list_stream_sources(Some("t_rr")).unwrap();
    let src1 = st1
        .iter()
        .find(|s| s.get("source_id").and_then(|v| v.as_str()) == Some("src_rr_36"))
        .unwrap();
    let deferred1 = src1
        .get("deferred_partitions")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    assert!(
        deferred1 > 0,
        "unread partitions beyond chunk 0 must be reported via deferred_partitions after budget stop: {src1:?}"
    );
    let pstats1 = src1.get("partition_status").unwrap().as_array().unwrap();
    assert_eq!(pstats1.len(), NUM_PARTS as usize);
    assert!(
        pstats1
            .iter()
            .any(|p| p.get("partition").and_then(|v| v.as_i64()) == Some(35)
                && p.get("deferred").and_then(|v| v.as_bool()) == Some(true)),
        "partition 35 must report deferred=true when unread in round 1"
    );

    // Subsequent rounds: partition 0's leader is backed off (fails immediately!) and the
    // round-robin cursor resumes at the deferred partitions so EVERY healthy partition 1..36
    // advances cleanly within a few fast rounds!
    for _ in 0..4 {
        let _ = db.poll_stream_sources_once().unwrap();
    }

    let st_final = db.list_stream_sources(Some("t_rr")).unwrap();
    let src_final = st_final
        .iter()
        .find(|s| s.get("source_id").and_then(|v| v.as_str()) == Some("src_rr_36"))
        .unwrap();
    let pstats_final = src_final.get("partition_status").unwrap().as_array().unwrap();
    let mut advanced: HashSet<i64> = HashSet::new();
    for ps in pstats_final {
        let part = ps.get("partition").and_then(|v| v.as_i64()).unwrap();
        if part == 0 {
            assert_eq!(
                ps.get("stalled").and_then(|v| v.as_bool()),
                Some(true),
                "unreachable partition 0 must remain stalled"
            );
        } else if ps
            .get("next_offset")
            .and_then(|v| v.as_i64())
            .is_some_and(|off| off >= 1)
        {
            advanced.insert(part);
        }
    }
    assert_eq!(
        advanced.len(),
        (NUM_PARTS - 1) as usize,
        "all 35 healthy partitions (1..36) must advance via round-robin cursor; missing: {:?}",
        (1..i64::from(NUM_PARTS))
            .filter(|p| !advanced.contains(p))
            .collect::<Vec<_>>()
    );

    stop.store(true, Ordering::Release);
    let _ = h_dead.join();
    let _ = h_ok.join();
    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn kafka_wrong_sasl_password_pauses_only_failing_source_not_healthy_sibling() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaSaslPlain, KafkaWireReader,
        KafkaWireWriter, PayloadFormat, StreamSourceDef, StreamSourceKind,
        KAFKA_API_FIND_COORDINATOR, KAFKA_API_SASL_AUTHENTICATE, KAFKA_API_SASL_HANDSHAKE,
    };

    let dir = std::env::temp_dir().join(format!("tdb_kafka_sasl_isolation_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let kr = trajectdb::KeyRing::new(1, [0x5a; 32]);
    cfg.key_ring = Some(kr);
    let db = trajectdb::TrajectDb::open(cfg).expect("open db");
    db.set_allow_private_stream_brokers(true);

    let stop = Arc::new(AtomicBool::new(false));
    let next_msg_offset = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let port_i32 = i32::from(addr.port());
    let stop_t = Arc::clone(&stop);
    let msg_seq = Arc::clone(&next_msg_offset);
    let server = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_t.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&stop_t);
                    let seq = Arc::clone(&msg_seq);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut lb = [0u8; 4];
                            match sock.read_exact(&mut lb) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let flen = u32::from_be_bytes(lb) as usize;
                            let mut body = vec![0u8; flen];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr);
                            match api_key {
                                KAFKA_API_SASL_HANDSHAKE => {
                                    let _mech = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("PLAIN").unwrap();
                                }
                                KAFKA_API_SASL_AUTHENTICATE => {
                                    let auth = r.read_bytes().unwrap();
                                    if auth == b"\0good_user\0good_pass" {
                                        w.write_i16(0);
                                        w.write_nullable_string(None).unwrap();
                                        w.write_bytes(&[]).unwrap();
                                        w.write_i64(0);
                                    } else {
                                        w.write_i16(58); // SASL_AUTHENTICATION_FAILED
                                        w.write_nullable_string(Some("invalid credentials"))
                                            .unwrap();
                                        w.write_bytes(&[]).unwrap();
                                        w.write_i64(0);
                                    }
                                }
                                3 => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_i32);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("sasl-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_i32);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("sasl-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("sasl-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let avail = seq.load(Ordering::Acquire) as i64;
                                    let batch = if fetch_off < avail {
                                        let payload = format!(
                                            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"ok_r{}"}}"#,
                                            0xa100 + fetch_off as u64,
                                            0xb100 + fetch_off as u64,
                                            fetch_off
                                        );
                                        encode_record_batch_v2_with_codec(
                                            fetch_off,
                                            &[KafkaProduceRecord {
                                                key: None,
                                                value: Some(payload.into_bytes()),
                                                headers: Vec::new(),
                                                timestamp_ms: None,
                                            }],
                                            0,
                                        )
                                        .unwrap()
                                    } else {
                                        Vec::new()
                                    };
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string("sasl-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(avail);
                                    w.write_i64(avail);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if batch.is_empty() {
                                        None
                                    } else {
                                        Some(&batch)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("sasl-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Register source A with a WRONG SASL password first, then healthy source B on the SAME broker!
    db.register_stream_source(StreamSourceDef {
        source_id: "a_bad_sasl".into(),
        tenant_id: "t_sasl".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.to_string()],
            topic: "sasl-topic".into(),
            consumer_group: "cg-bad".into(),
            partitions: vec![0],
            sasl_plain: Some(KafkaSaslPlain {
                username: "good_user".into(),
                password: trajectdb::streaming::SecretString::new("wrong_pass"),
            }),
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();
    db.register_stream_source(StreamSourceDef {
        source_id: "b_good_sasl".into(),
        tenant_id: "t_sasl".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.to_string()],
            topic: "sasl-topic".into(),
            consumer_group: "cg-good".into(),
            partitions: vec![0],
            sasl_plain: Some(KafkaSaslPlain {
                username: "good_user".into(),
                password: trajectdb::streaming::SecretString::new("good_pass"),
            }),
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();

    // Across 3 consecutive rounds, source A fails SASL auth while healthy source B reads a fresh
    // message in EVERY round, and the shared broker address is NEVER marked in broker_failure_backoff!
    for round in 1..=3usize {
        next_msg_offset.store(round, Ordering::Release);
        let summary = db.poll_stream_sources_once().unwrap();
        assert_eq!(
            summary.spans_ingested, 1,
            "healthy source B must read 1 span in round {round} despite source A SASL error: {summary:?}"
        );
        assert!(
            db.kafka_broker_backoff_state(&addr.to_string()).is_none(),
            "SASL login failure on source A must NEVER mark the shared broker address"
        );
    }

    stop.store(true, Ordering::Release);
    let _ = server.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kafka_100_partitions_slow_save_defers_without_marking_broker_and_slow_save_still_commits() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaWireReader, KafkaWireWriter,
        PayloadFormat, StreamSourceDef, StreamSourceKind, KAFKA_API_FIND_COORDINATOR,
    };

    const NUM_PARTS: i32 = 100;
    let dir = std::env::temp_dir().join(format!("tdb_kafka_100p_slow_save_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = trajectdb::TrajectDb::open(cfg).expect("open db");
    db.set_allow_private_stream_brokers(true);

    let stop = Arc::new(AtomicBool::new(false));
    let commits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let port_i32 = i32::from(addr.port());
    let stop_t = Arc::clone(&stop);
    let commits_t = Arc::clone(&commits);
    let server = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_t.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&stop_t);
                    let cm = Arc::clone(&commits_t);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut lb = [0u8; 4];
                            match sock.read_exact(&mut lb) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let flen = u32::from_be_bytes(lb) as usize;
                            let mut body = vec![0u8; flen];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr);
                            match api_key {
                                3 => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_i32);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("hundred-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(NUM_PARTS);
                                    for pidx in 0..NUM_PARTS {
                                        w.write_i16(0);
                                        w.write_i32(pidx);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                    }
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(port_i32);
                                }
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("hundred-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("hundred-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let batch = if fetch_off == 0 {
                                        let payload = format!(
                                            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"p100_{}"}}"#,
                                            0xc100 + pidx as u64,
                                            0xd100 + pidx as u64,
                                            pidx
                                        );
                                        encode_record_batch_v2_with_codec(
                                            0,
                                            &[KafkaProduceRecord {
                                                key: None,
                                                value: Some(payload.into_bytes()),
                                                headers: Vec::new(),
                                                timestamp_ms: None,
                                            }],
                                            0,
                                        )
                                        .unwrap()
                                    } else {
                                        Vec::new()
                                    };
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string("hundred-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(1);
                                    w.write_i64(1);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if batch.is_empty() {
                                        None
                                    } else {
                                        Some(&batch)
                                    })
                                    .unwrap();
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    cm.fetch_add(1, Ordering::AcqRel);
                                    w.write_i32(1);
                                    w.write_string("hundred-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Part A: Save slower than `timeout_ms` (save=420ms > timeout_ms=250ms) on a single-partition
    // source -> OffsetCommit MUST still run on its dedicated post-save deadline and move offset on!
    db.register_stream_source(StreamSourceDef {
        source_id: "src_slow_commit".into(),
        tenant_id: "t_slow".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.to_string()],
            topic: "hundred-topic".into(),
            consumer_group: "cg-slow-commit".into(),
            partitions: vec![0],
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 250,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();
    db.set_stream_ingest_delay_for_test(420);
    let slow_sum = db.poll_stream_sources_once().unwrap();
    assert!(
        slow_sum.errors.is_empty(),
        "save slower than timeout_ms must still commit offset cleanly without error: {slow_sum:?}"
    );
    assert_eq!(slow_sum.spans_ingested, 1);
    assert_eq!(commits.load(Ordering::Acquire), 1);
    let st_slow = db.list_stream_sources(Some("t_slow")).unwrap();
    let p0_off = st_slow[0]
        .get("partition_status")
        .unwrap()
        .as_array()
        .unwrap()[0]
        .get("next_offset")
        .and_then(|v| v.as_i64());
    assert_eq!(p0_off, Some(1), "offset must advance even when save exceeded timeout_ms");
    assert!(db.kafka_broker_backoff_state(&addr.to_string()).is_none());

    // Drop Part A source -> verify dropping last Kafka source closes all pooled connections!
    assert!(db.drop_stream_source("src_slow_commit", "t_slow").unwrap());
    assert_eq!(
        db.kafka_pool_idle_bucket_count(),
        0,
        "dropping the last Kafka source must close all pooled connections immediately"
    );

    // Part B: 100 partitions with a slow save (120ms/batch) and 300ms round budget -> remaining
    // partitions are shown as `deferred`, zero errors, and NO broker is marked!
    db.set_stream_ingest_delay_for_test(120);
    db.register_stream_source(StreamSourceDef {
        source_id: "src_100p".into(),
        tenant_id: "t_100".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr.to_string()],
            topic: "hundred-topic".into(),
            consumer_group: "cg-100p".into(),
            partitions: Vec::new(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 300,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();
    let sum_100 = db.poll_stream_sources_once().unwrap();
    assert!(
        sum_100.errors.is_empty(),
        "round budget expiry over 100 partitions must defer cleanly without errors: {sum_100:?}"
    );
    assert!(
        db.kafka_broker_backoff_state(&addr.to_string()).is_none(),
        "round budget expiry over 100 slow partitions must NEVER mark a healthy broker"
    );
    let st_100 = db.list_stream_sources(Some("t_100")).unwrap();
    let def_cnt = st_100[0]
        .get("deferred_partitions")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    assert!(
        def_cnt > 0,
        "partitions past round budget must be reported as deferred: {:?}",
        st_100[0]
    );
    db.set_stream_ingest_delay_for_test(0);

    stop.store(true, Ordering::Release);
    let _ = server.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kafka_refused_advertised_leader_falls_back_to_configured_broker_and_reuses_uppercase_coordinator_pool() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        encode_record_batch_v2_with_codec, KafkaProduceRecord, KafkaWireReader, KafkaWireWriter,
        PayloadFormat, StreamSourceDef, StreamSourceKind, KAFKA_API_FIND_COORDINATOR,
    };

    let dir = std::env::temp_dir().join(format!("tdb_kafka_portfwd_upper_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = trajectdb::TrajectDb::open(cfg).expect("open db");
    db.set_allow_private_stream_brokers(true);

    // Closed port that refuses TCP immediately (simulates unreachable Docker-advertised leader).
    let refused_port = free_port();
    let refused_addr = format!("127.0.0.1:{refused_port}");

    let stop = Arc::new(AtomicBool::new(false));
    let coord_accepts = Arc::new(AtomicUsize::new(0));
    let avail_msgs = Arc::new(AtomicUsize::new(1));

    // Separate coordinator server advertised with UPPERCASE hostname `LOCALHOST`!
    let l_coord = TcpListener::bind("127.0.0.1:0").unwrap();
    l_coord.set_nonblocking(true).unwrap();
    let coord_port = i32::from(l_coord.local_addr().unwrap().port());
    let stop_c = Arc::clone(&stop);
    let c_acc = Arc::clone(&coord_accepts);
    let h_coord = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match l_coord.accept() {
                Ok((mut sock, _)) => {
                    c_acc.fetch_add(1, Ordering::AcqRel);
                    let st = Arc::clone(&stop_c);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut lb = [0u8; 4];
                            match sock.read_exact(&mut lb) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let flen = u32::from_be_bytes(lb) as usize;
                            let mut body = vec![0u8; flen];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr);
                            match api_key {
                                9 => {
                                    let _g = r.read_string().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("pf-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i64(-1);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i16(0);
                                }
                                8 => {
                                    let _g = r.read_string().unwrap();
                                    let _gen = r.read_i32().unwrap();
                                    let _mem = r.read_string().unwrap();
                                    let _ret = r.read_i64().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("pf-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    // Configured proxy broker: advertises `refused_port` as leader in Metadata, but serves
    // ListOffsets/Fetch directly when reached on its own configured port!
    let l_proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    l_proxy.set_nonblocking(true).unwrap();
    let proxy_addr = l_proxy.local_addr().unwrap();
    let stop_p = Arc::clone(&stop);
    let avail_p = Arc::clone(&avail_msgs);
    let h_proxy = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_p.load(Ordering::Acquire) {
            match l_proxy.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&stop_p);
                    let av = Arc::clone(&avail_p);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut lb = [0u8; 4];
                            match sock.read_exact(&mut lb) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let flen = u32::from_be_bytes(lb) as usize;
                            let mut body = vec![0u8; flen];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr);
                            match api_key {
                                3 => {
                                    // Advertise unreachable refused_port as the partition leader!
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(i32::from(refused_port));
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("pf-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i32(1);
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(2);
                                    // Uppercase host name to verify case-insensitive pool lookup!
                                    w.write_string("LOCALHOST").unwrap();
                                    w.write_i32(coord_port);
                                }
                                2 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    w.write_i32(1);
                                    w.write_string("pf-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(-1);
                                    w.write_i64(0);
                                }
                                1 => {
                                    let _rep = r.read_i32().unwrap();
                                    let _mw = r.read_i32().unwrap();
                                    let _mb = r.read_i32().unwrap();
                                    let _maxb = r.read_i32().unwrap();
                                    let _iso = r.read_i8().unwrap();
                                    let _tc = r.read_array_len().unwrap();
                                    let _tn = r.read_string().unwrap();
                                    let _pc = r.read_array_len().unwrap();
                                    let pidx = r.read_i32().unwrap();
                                    let fetch_off = r.read_i64().unwrap();
                                    let avail = av.load(Ordering::Acquire) as i64;
                                    let batch = if fetch_off < avail {
                                        let payload = format!(
                                            r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"pf_{}"}}"#,
                                            0x7700 + fetch_off as u64,
                                            0x8800 + fetch_off as u64,
                                            fetch_off
                                        );
                                        encode_record_batch_v2_with_codec(
                                            fetch_off,
                                            &[KafkaProduceRecord {
                                                key: None,
                                                value: Some(payload.into_bytes()),
                                                headers: Vec::new(),
                                                timestamp_ms: None,
                                            }],
                                            0,
                                        )
                                        .unwrap()
                                    } else {
                                        Vec::new()
                                    };
                                    w.write_i32(0);
                                    w.write_i32(1);
                                    w.write_string("pf-topic").unwrap();
                                    w.write_i32(1);
                                    w.write_i32(pidx);
                                    w.write_i16(0);
                                    w.write_i64(avail);
                                    w.write_i64(avail);
                                    w.write_i32(0);
                                    w.write_nullable_bytes(if batch.is_empty() {
                                        None
                                    } else {
                                        Some(&batch)
                                    })
                                    .unwrap();
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    db.register_stream_source(StreamSourceDef {
        source_id: "src_portfwd".into(),
        tenant_id: "t_pf".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![proxy_addr.to_string()],
            topic: "pf-topic".into(),
            consumer_group: "cg-pf".into(),
            partitions: vec![0],
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();

    for round in 1..=4usize {
        avail_msgs.store(round, Ordering::Release);
        let sum = db.poll_stream_sources_once().unwrap();
        assert!(
            sum.errors.is_empty(),
            "refused advertised leader must fall back cleanly to configured proxy broker in round {round}: {sum:?}"
        );
        assert_eq!(sum.spans_ingested, 1);
    }
    assert!(
        db.kafka_broker_backoff_state(&refused_addr).is_some(),
        "refused advertised leader must be marked in broker backoff"
    );
    assert!(
        db.kafka_broker_backoff_state(&proxy_addr.to_string()).is_none(),
        "healthy configured proxy broker must stay unmarked"
    );
    assert_eq!(
        coord_accepts.load(Ordering::Acquire),
        1,
        "uppercase coordinator `LOCALHOST` must reuse a single pooled TCP connection across all 4 commits"
    );

    stop.store(true, Ordering::Release);
    let _ = h_coord.join();
    let _ = h_proxy.join();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn kafka_tarpit_backoff_grows_per_round_and_coordinator_failure_never_marks_leader() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use trajectdb::streaming::kafka_nats::{
        KafkaWireReader, KafkaWireWriter, PayloadFormat, StreamSourceDef, StreamSourceKind,
        KAFKA_API_FIND_COORDINATOR,
    };

    let dir = std::env::temp_dir().join(format!("tdb_kafka_tarpit_coord_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let mut cfg = trajectdb::DbConfig::new(&dir);
    cfg.auto_sketch_embeddings = false;
    let db = trajectdb::TrajectDb::open(cfg).expect("open db");
    db.set_allow_private_stream_brokers(true);

    let stop = Arc::new(AtomicBool::new(false));
    // Tarpit broker b3: accepts TCP connections and NEVER answers!
    let l_tarpit = TcpListener::bind("127.0.0.1:0").unwrap();
    l_tarpit.set_nonblocking(true).unwrap();
    let tarpit_addr = l_tarpit.local_addr().unwrap();
    let tarpit_port = i32::from(tarpit_addr.port());
    let stop_t = Arc::clone(&stop);
    let h_tarpit = thread::spawn(move || {
        let mut held = Vec::new();
        while !stop_t.load(Ordering::Acquire) {
            match l_tarpit.accept() {
                Ok((s, _)) => held.push(s),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    // Healthy leader b1 for partitions 0..4 that advertises tarpit b3 as the group coordinator!
    let l_b1 = TcpListener::bind("127.0.0.1:0").unwrap();
    l_b1.set_nonblocking(true).unwrap();
    let b1_addr = l_b1.local_addr().unwrap();
    let b1_port = i32::from(b1_addr.port());
    let stop_b1 = Arc::clone(&stop);
    let h_b1 = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_b1.load(Ordering::Acquire) {
            match l_b1.accept() {
                Ok((mut sock, _)) => {
                    let st = Arc::clone(&stop_b1);
                    workers.push(thread::spawn(move || {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            let mut lb = [0u8; 4];
                            match sock.read_exact(&mut lb) {
                                Ok(()) => {}
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                            let flen = u32::from_be_bytes(lb) as usize;
                            let mut body = vec![0u8; flen];
                            if sock.read_exact(&mut body).is_err() {
                                break;
                            }
                            let mut r = KafkaWireReader::new(&body);
                            let api_key = r.read_i16().unwrap();
                            let _ver = r.read_i16().unwrap();
                            let corr = r.read_i32().unwrap();
                            let _cid = r.read_nullable_string().unwrap();
                            let mut w = KafkaWireWriter::new();
                            w.write_i32(corr);
                            match api_key {
                                3 => {
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(b1_port);
                                    w.write_nullable_string(None).unwrap();
                                    w.write_i32(1);
                                    w.write_i32(1);
                                    w.write_i16(0);
                                    w.write_string("coord-fail-topic").unwrap();
                                    w.write_i8(0);
                                    w.write_i32(4);
                                    for pidx in 0..4 {
                                        w.write_i16(0);
                                        w.write_i32(pidx);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                        w.write_i32(1);
                                    }
                                }
                                KAFKA_API_FIND_COORDINATOR => {
                                    let _g = r.read_string().unwrap();
                                    w.write_i16(0);
                                    w.write_i32(3);
                                    w.write_string("127.0.0.1").unwrap();
                                    w.write_i32(tarpit_port);
                                }
                                _ => break,
                            }
                            let resp = w.into_bytes();
                            let mut framed = Vec::with_capacity(4 + resp.len());
                            framed.extend_from_slice(&(resp.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&resp);
                            if sock.write_all(&framed).is_err() {
                                break;
                            }
                        }
                    }));
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });

    db.register_stream_source(StreamSourceDef {
        source_id: "src_tarpit_coord".into(),
        tenant_id: "t_tp".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![b1_addr.to_string()],
            topic: "coord-fail-topic".into(),
            consumer_group: "cg-tp".into(),
            partitions: vec![0, 1, 2, 3],
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 300,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 0,
    })
    .unwrap();

    // Round 1: all 4 partition threads hit silent coordinator b3 in parallel -> MUST count ONLY
    // 1 failure for b3 (15s pause), and MUST NOT mark healthy leader b1!
    let _ = db.poll_stream_sources_once().unwrap();
    let (f1, rem1) = db
        .kafka_broker_backoff_state(&tarpit_addr.to_string())
        .expect("silent coordinator b3 must be marked after full try");
    assert_eq!(
        f1, 1,
        "4 concurrent threads failing on b3 in round 1 must count as exactly 1 failure"
    );
    assert!(
        rem1 > 10_000 && rem1 <= 15_500,
        "expected ~15s initial pause, got {rem1}ms"
    );
    assert!(
        db.kafka_broker_backoff_state(&b1_addr.to_string()).is_none(),
        "coordinator b3 failure must NEVER mark healthy leader b1"
    );

    // Expire b3's pause and poll round 2 -> b3 accepts TCP again and never answers, so its
    // failure count MUST grow to 2 (~30s pause) instead of resetting on TCP connect!
    db.expire_kafka_broker_backoff_for_test(&tarpit_addr.to_string());
    let _ = db.poll_stream_sources_once().unwrap();
    let (f2, rem2) = db
        .kafka_broker_backoff_state(&tarpit_addr.to_string())
        .expect("silent coordinator b3 must remain marked after round 2");
    assert_eq!(f2, 2, "tarpit b3 failure count must grow from 1 to 2 across rounds");
    assert!(
        rem2 > 25_000 && rem2 <= 30_500,
        "expected ~30s second backoff pause, got {rem2}ms"
    );
    assert!(
        db.kafka_broker_backoff_state(&b1_addr.to_string()).is_none(),
        "healthy leader b1 must remain unmarked after round 2"
    );

    stop.store(true, Ordering::Release);
    let _ = h_tarpit.join();
    let _ = h_b1.join();
    let _ = fs::remove_dir_all(&dir);
}

/// Sends the framed answer to a `Fetch`.
type FetchReply = Box<dyn Fn(&mut TcpStream, &[u8]) -> std::io::Result<()> + Send + Sync>;

/// Fake broker for one topic that serves every connection on its own thread. It leads all
/// partitions and is the group coordinator; consumer groups never have a committed offset.
#[derive(Default)]
struct ScriptedKafka {
    topic: String,
    /// Number of partitions that `Metadata` lists.
    partitions: i32,
    /// Host that `Metadata` names as the leader (port 9092) instead of this broker.
    leader_host: Option<String>,
    /// Port on the loopback interface that `Metadata` names as the leader instead of this broker.
    /// `ListOffsets` and `Fetch` then get `NOT_LEADER_OR_FOLLOWER` here. `0` means this broker.
    leader_port: AtomicUsize,
    /// API key of requests that get no answer on a connection that stays open.
    silent_api: Option<i16>,
    /// `(client address, API key, client ID)` of every request.
    requests: Mutex<Vec<(std::net::SocketAddr, i16, Option<String>)>>,
    /// Close a connection that sends any other request before a SASL login.
    needs_login: bool,
    /// Close a connection that asks for `Metadata`, like a broker that does not serve it.
    without_metadata: bool,
    /// partition -> list of `(base_offset, encoded_record_batch_v2, end_offset_exclusive)`
    batches: Mutex<PartBatchMap>,
    /// `(partition, offset)` of every `OffsetCommit`.
    commits: Mutex<Vec<(i32, i64)>>,
    /// Time that every `OffsetCommit` takes.
    commit_delay: Duration,
    /// How the answer to a `Fetch` is sent; written at once if `None`.
    fetch_reply: Option<FetchReply>,
    stop: AtomicBool,
}

/// A running [`ScriptedKafka`] that stops when it goes out of scope.
struct ScriptedKafkaGuard {
    addr: String,
    state: Arc<ScriptedKafka>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Drop for ScriptedKafkaGuard {
    fn drop(&mut self) {
        self.state.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl ScriptedKafka {
    fn spawn(self) -> ScriptedKafkaGuard {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(self);
        let shared = Arc::clone(&state);
        let thread = thread::spawn(move || {
            thread::scope(|scope| {
                while !shared.stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((sock, _)) => {
                            let shared = &shared;
                            scope.spawn(move || shared.serve(sock, addr.port()));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(5)),
                    }
                }
            });
        });
        ScriptedKafkaGuard {
            addr: addr.to_string(),
            state,
            thread: Some(thread),
        }
    }

    /// Answer the requests of one connection until the client closes it or the test ends.
    fn serve(&self, mut sock: TcpStream, port: u16) {
        use trajectdb::streaming::kafka_nats::{
            KAFKA_API_FETCH, KAFKA_API_LIST_OFFSETS, KAFKA_API_METADATA, KAFKA_API_OFFSET_COMMIT,
            KAFKA_API_OFFSET_FETCH, KAFKA_API_SASL_AUTHENTICATE, KAFKA_API_SASL_HANDSHAKE,
        };

        let _ = sock.set_nonblocking(false);
        let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
        let mut logged_in = !self.needs_login;
        while !self.stop.load(Ordering::Acquire) {
            let mut len_buf = [0u8; 4];
            match sock.read_exact(&mut len_buf) {
                Ok(()) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    continue;
                }
                Err(_) => return,
            }
            let mut body = vec![0u8; u32::from_be_bytes(len_buf) as usize];
            if sock.read_exact(&mut body).is_err() {
                return;
            }
            let mut r = KafkaWireReader::new(&body);
            let api_key = r.read_i16().unwrap();
            let _api_version = r.read_i16().unwrap();
            let corr_id = r.read_i32().unwrap();
            let client_id = r.read_nullable_string().unwrap();
            let Ok(peer) = sock.peer_addr() else { return };
            self.requests.lock().unwrap().push((peer, api_key, client_id));
            if self.silent_api == Some(api_key) {
                continue;
            }
            let moved_to = i32::try_from(self.leader_port.load(Ordering::Acquire)).unwrap();
            let not_leader: i16 = if moved_to == 0 { 0 } else { 6 };
            let mut w = KafkaWireWriter::new();
            w.write_i32(corr_id);
            match api_key {
                KAFKA_API_SASL_HANDSHAKE => {
                    w.write_i16(0);
                    w.write_i32(1);
                    w.write_string("PLAIN").unwrap();
                }
                KAFKA_API_SASL_AUTHENTICATE => {
                    logged_in = true;
                    w.write_i16(0);
                    w.write_nullable_string(None).unwrap();
                    w.write_bytes(&[]).unwrap();
                    w.write_i64(0);
                }
                _ if !logged_in => return,
                KAFKA_API_METADATA if self.without_metadata => return,
                KAFKA_API_METADATA => {
                    let (host, leader_port) = match &self.leader_host {
                        Some(host) => (host.as_str(), 9092),
                        None if moved_to != 0 => ("127.0.0.1", moved_to),
                        None => ("127.0.0.1", i32::from(port)),
                    };
                    w.write_i32(1); // brokers
                    w.write_i32(1); // node_id
                    w.write_string(host).unwrap();
                    w.write_i32(leader_port);
                    w.write_nullable_string(None).unwrap();
                    w.write_i32(1); // controller_id
                    w.write_i32(1); // topics
                    w.write_i16(0);
                    w.write_string(&self.topic).unwrap();
                    w.write_i8(0);
                    w.write_i32(self.partitions);
                    for partition in 0..self.partitions {
                        w.write_i16(0);
                        w.write_i32(partition);
                        // Node 1 is the leader, the only replica and the only in-sync replica.
                        for _ in 0..5 {
                            w.write_i32(1);
                        }
                    }
                }
                KAFKA_API_FIND_COORDINATOR => {
                    w.write_i16(0);
                    w.write_i32(1);
                    w.write_string("127.0.0.1").unwrap();
                    w.write_i32(i32::from(port));
                }
                KAFKA_API_OFFSET_FETCH => {
                    let _group = r.read_string().unwrap();
                    let partition = Self::read_partition(&mut r);
                    self.write_partition(&mut w, partition);
                    w.write_i64(-1);
                    w.write_nullable_string(None).unwrap();
                    w.write_i16(0);
                }
                KAFKA_API_LIST_OFFSETS => {
                    let _replica = r.read_i32().unwrap();
                    let partition = Self::read_partition(&mut r);
                    self.write_partition(&mut w, partition);
                    w.write_i16(not_leader);
                    w.write_i64(-1);
                    w.write_i64(0);
                }
                KAFKA_API_FETCH => {
                    let _replica = r.read_i32().unwrap();
                    let _max_wait_ms = r.read_i32().unwrap();
                    let _min_bytes = r.read_i32().unwrap();
                    let _max_bytes = r.read_i32().unwrap();
                    let _isolation_level = r.read_i8().unwrap();
                    let partition = Self::read_partition(&mut r);
                    let fetch_offset = r.read_i64().unwrap();
                    let mut records = Vec::new();
                    let mut high_watermark = 0i64;
                    if let Some(batches) = self.batches.lock().unwrap().get(&partition) {
                        for (base_offset, bytes, end_offset) in batches {
                            high_watermark = *end_offset;
                            if *base_offset >= fetch_offset {
                                records.extend_from_slice(bytes);
                            }
                        }
                    }
                    w.write_i32(0); // throttle_time_ms
                    self.write_partition(&mut w, partition);
                    w.write_i16(not_leader);
                    w.write_i64(high_watermark);
                    w.write_i64(high_watermark);
                    w.write_i32(0); // aborted transactions
                    w.write_nullable_bytes(Some(&records)).unwrap();
                }
                KAFKA_API_OFFSET_COMMIT => {
                    let _group = r.read_string().unwrap();
                    let _generation = r.read_i32().unwrap();
                    let _member = r.read_string().unwrap();
                    let _retention = r.read_i64().unwrap();
                    let partition = Self::read_partition(&mut r);
                    let offset = r.read_i64().unwrap();
                    thread::sleep(self.commit_delay);
                    self.commits.lock().unwrap().push((partition, offset));
                    self.write_partition(&mut w, partition);
                    w.write_i16(0);
                }
                _ => return,
            }
            let answer = w.into_bytes();
            let mut framed = Vec::with_capacity(4 + answer.len());
            framed.extend_from_slice(&(answer.len() as u32).to_be_bytes());
            framed.extend_from_slice(&answer);
            let sent = match &self.fetch_reply {
                Some(reply) if api_key == KAFKA_API_FETCH => reply(&mut sock, &framed),
                _ => sock.write_all(&framed),
            };
            if sent.is_err() {
                return;
            }
        }
    }

    /// Number of requests with `api_key` so far.
    fn count(&self, api_key: i16) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, key, _)| *key == api_key)
            .count()
    }

    /// Read the one topic of a request and return its one partition.
    fn read_partition(r: &mut KafkaWireReader<'_>) -> i32 {
        let _topics = r.read_array_len().unwrap();
        let _topic = r.read_string().unwrap();
        let _partitions = r.read_array_len().unwrap();
        r.read_i32().unwrap()
    }

    /// Write the header of an answer for one partition of the topic.
    fn write_partition(&self, w: &mut KafkaWireWriter, partition: i32) {
        w.write_i32(1);
        w.write_string(&self.topic).unwrap();
        w.write_i32(1);
        w.write_i32(partition);
    }
}

/// Database in `dir` that may connect to brokers on the loopback interface.
fn open_stream_db(dir: &TempDirGuard, encryption_key: Option<[u8; 32]>) -> trajectdb::TrajectDb {
    let mut cfg = trajectdb::DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    cfg.encryption_key = encryption_key;
    let db = trajectdb::TrajectDb::open(cfg).unwrap();
    db.set_allow_private_stream_brokers(true);
    db
}

fn kafka_source(
    source_id: &str,
    broker: &str,
    topic: &str,
    partitions: Vec<i32>,
    timeout_ms: u64,
) -> StreamSourceDef {
    StreamSourceDef {
        source_id: source_id.into(),
        tenant_id: "t1".into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec![broker.into()],
            topic: topic.into(),
            partitions,
            consumer_group: format!("cg_{source_id}"),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: 1,
    }
}

/// `(base_offset, encoded_record_batch_v2, end_offset_exclusive)` with the span `name` only.
fn one_span_batch(offset: i64, name: &str) -> (i64, Vec<u8>, i64) {
    let record = KafkaProduceRecord {
        key: None,
        value: Some(
            format!(
                r#"{{"name":"{name}","start_ns":1700000000000000100,"end_ns":1700000000000000200}}"#
            )
            .into_bytes(),
        ),
        timestamp_ms: None,
        headers: Vec::new(),
    };
    let batch = encode_record_batch_v2_with_codec(offset, &[record], 0).unwrap();
    (offset, batch, offset + 1)
}

/// Entry of `partition` in the `partition_status` of `source_id`.
fn partition_status(db: &trajectdb::TrajectDb, source_id: &str, partition: i64) -> JsonValue {
    let sources = db.list_stream_sources(None).unwrap();
    let source = sources
        .iter()
        .find(|s| s.get("source_id").and_then(JsonValue::as_str) == Some(source_id))
        .expect("source listed");
    source
        .get("partition_status")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .find(|p| p.get("partition").and_then(JsonValue::as_i64) == Some(partition))
        .expect("partition listed")
        .clone()
}

/// A fetch goes on for as long as data arrives: an answer of 1 MiB in small pieces takes much
/// longer than `timeout_ms`, and still its rows are stored and the offset moves.
#[test]
fn kafka_slow_fetch_of_one_mib_is_stored_and_moves_the_offset() {
    const BATCHES: i64 = 16;
    const RECORDS_PER_BATCH: i64 = 16;
    const RECORDS: i64 = BATCHES * RECORDS_PER_BATCH;

    let padding = "x".repeat(4 * 1024);
    let batches: Vec<(i64, Vec<u8>, i64)> = (0..BATCHES)
        .map(|batch| {
            let base = batch * RECORDS_PER_BATCH;
            let records: Vec<KafkaProduceRecord> = (base..base + RECORDS_PER_BATCH)
                .map(|offset| KafkaProduceRecord {
                    key: None,
                    value: Some(
                        format!(
                            r#"{{"name":"slow_{offset}","start_ns":1700000000000000100,"end_ns":1700000000000000200,"attributes":{{"pad":"{padding}"}}}}"#
                        )
                        .into_bytes(),
                    ),
                    timestamp_ms: None,
                    headers: Vec::new(),
                })
                .collect();
            let bytes = encode_record_batch_v2_with_codec(base, &records, 0).unwrap();
            (base, bytes, base + RECORDS_PER_BATCH)
        })
        .collect();
    let total_bytes: usize = batches.iter().map(|(_, bytes, _)| bytes.len()).sum();
    assert!(total_bytes >= 1024 * 1024, "the answer must have 1 MiB, got {total_bytes}");

    let dir = TempDirGuard::new("kafka_slow_fetch");
    let db = open_stream_db(&dir, None);
    let broker = ScriptedKafka {
        topic: "slow-topic".into(),
        partitions: 1,
        batches: Mutex::new(HashMap::from([(0, batches)])),
        fetch_reply: Some(Box::new(
            |sock: &mut TcpStream, answer: &[u8]| -> std::io::Result<()> {
                for piece in answer.chunks(32 * 1024) {
                    sock.write_all(piece)?;
                    thread::sleep(Duration::from_millis(80));
                }
                Ok(())
            },
        )),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_slow",
        &broker.addr,
        "slow-topic",
        vec![0],
        500,
    ))
    .unwrap();

    let started = Instant::now();
    let summary = db.poll_stream_sources_once().unwrap();
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "the answer must take at least four times as long as timeout_ms"
    );
    assert!(summary.errors.is_empty(), "{summary:?}");
    assert_eq!(summary.spans_ingested, RECORDS as usize);
    assert_eq!(*broker.state.commits.lock().unwrap(), vec![(0, RECORDS)]);
    assert_eq!(
        partition_status(&db, "src_slow", 0)
            .get("next_offset")
            .and_then(JsonValue::as_i64),
        Some(RECORDS)
    );
    let stored = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(stored.rows[0][0].as_i64(), Some(RECORDS));
}

/// A broker that wants a login closes the connection of a source that has none. That stops only
/// this source; the next source on the same broker reads in every round.
#[test]
fn kafka_source_without_login_does_not_stop_the_other_source_of_its_broker() {
    use trajectdb::streaming::SecretString;
    use trajectdb::streaming::kafka_nats::KafkaSaslPlain;

    let dir = TempDirGuard::new("kafka_missing_login");
    let db = open_stream_db(&dir, Some([0x42; 32]));
    let broker = ScriptedKafka {
        topic: "login-topic".into(),
        partitions: 1,
        needs_login: true,
        ..Default::default()
    }
    .spawn();

    // Sources are polled in the order of their ids, so the one without a login comes first.
    let without_login = kafka_source("a_no_login", &broker.addr, "login-topic", vec![0], 1_000);
    let mut with_login = kafka_source("b_login", &broker.addr, "login-topic", vec![0], 1_000);
    if let StreamSourceKind::Kafka { sasl_plain, .. } = &mut with_login.kind {
        *sasl_plain = Some(KafkaSaslPlain {
            username: "reader".into(),
            password: SecretString::new("reader-password"),
        });
    }
    db.register_stream_source(without_login).unwrap();
    db.register_stream_source(with_login).unwrap();

    for round in 0..3i64 {
        broker
            .state
            .batches
            .lock()
            .unwrap()
            .entry(0)
            .or_default()
            .push(one_span_batch(round, &format!("login_r{round}")));
        let summary = db.poll_stream_sources_once().unwrap();
        assert_eq!(
            summary.spans_ingested, 1,
            "the source with a login must read in round {round}: {summary:?}"
        );
        assert!(
            !summary.errors.is_empty()
                && summary
                    .errors
                    .iter()
                    .all(|(source, _)| source.starts_with("a_no_login")),
            "only the source without a login must fail in round {round}: {summary:?}"
        );
        assert!(
            db.kafka_broker_backoff_state(&broker.addr).is_none(),
            "a closed connection must not mark the broker (round {round})"
        );
    }
}

/// An advertised leader whose name does not resolve is marked in the first round, so the second
/// round goes directly to the configured broker.
#[test]
fn kafka_leader_name_that_does_not_resolve_is_marked_and_left_out() {
    const LEADER: &str = "kafka-leader.invalid";

    let dir = TempDirGuard::new("kafka_unresolved_leader");
    let db = open_stream_db(&dir, None);
    let broker = ScriptedKafka {
        topic: "unresolved-topic".into(),
        partitions: 1,
        leader_host: Some(LEADER.into()),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_unresolved",
        &broker.addr,
        "unresolved-topic",
        vec![0],
        1_000,
    ))
    .unwrap();

    for round in 0..2i64 {
        broker
            .state
            .batches
            .lock()
            .unwrap()
            .entry(0)
            .or_default()
            .push(one_span_batch(round, &format!("unresolved_r{round}")));
        let summary = db.poll_stream_sources_once().unwrap();
        assert!(summary.errors.is_empty(), "round {round}: {summary:?}");
        assert_eq!(
            summary.spans_ingested, 1,
            "the configured broker must be read in round {round}"
        );
        let (failures, _) = db
            .kafka_broker_backoff_state(&format!("{LEADER}:9092"))
            .expect("a leader name that does not resolve must be marked");
        assert_eq!(
            failures, 1,
            "the marked leader must not be looked up again in round {round}"
        );
    }
    assert!(db.kafka_broker_backoff_state(&broker.addr).is_none());
}

/// When the pause of a silent broker ends while the poll round is still running, the next source
/// that finds the broker silent starts the pause again with the same count, so the sources behind
/// it do not wait for the broker one after another.
#[test]
fn kafka_pause_that_ends_during_a_round_starts_again_with_the_same_count() {
    let dir = TempDirGuard::new("kafka_pause_renewed");
    let db = open_stream_db(&dir, None);
    // Connections stay in the backlog of this listener and never get an answer.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    silent.set_nonblocking(true).unwrap();
    let silent_addr = silent.local_addr().unwrap().to_string();

    let (hook_db, hook_addr) = (db.clone(), silent_addr.clone());
    let broker = ScriptedKafka {
        topic: "pause-topic".into(),
        partitions: 1,
        batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "between")])])),
        // The pause ends while the healthy source in the middle of the round is read.
        fetch_reply: Some(Box::new(
            move |sock: &mut TcpStream, answer: &[u8]| -> std::io::Result<()> {
                hook_db.expire_kafka_broker_backoff_for_test(&hook_addr);
                sock.write_all(answer)
            },
        )),
        ..Default::default()
    }
    .spawn();

    // Sources are polled in the order of their ids.
    for (source_id, addr) in [
        ("a_silent", &silent_addr),
        ("b_healthy", &broker.addr),
        ("c_silent", &silent_addr),
        ("d_silent", &silent_addr),
    ] {
        db.register_stream_source(kafka_source(source_id, addr, "pause-topic", vec![0], 1_000))
            .unwrap();
    }

    let summary = db.poll_stream_sources_once().unwrap();
    assert_eq!(summary.spans_ingested, 1, "{summary:?}");
    let (failures, pause_ms) = db
        .kafka_broker_backoff_state(&silent_addr)
        .expect("the silent broker must still be paused after the round");
    assert_eq!(failures, 1, "one round counts as one failure");
    assert!(pause_ms > 10_000, "the pause must have started again, {pause_ms}ms left");
    let mut attempts = 0;
    while silent.accept().is_ok() {
        attempts += 1;
    }
    assert_eq!(
        attempts, 2,
        "only the first source and the one after the end of the pause may ask the silent broker"
    );
}

/// A broker that has started to answer is up, even when the rest of the answer never comes. The
/// call fails, but the broker is not marked and the source reads again in the next round.
#[test]
fn kafka_broker_that_started_to_answer_is_not_marked_when_the_rest_is_missing() {
    let dir = TempDirGuard::new("kafka_cut_answer");
    let db = open_stream_db(&dir, None);
    let send_all = Arc::new(AtomicBool::new(false));
    let send_all_reply = Arc::clone(&send_all);
    let broker = ScriptedKafka {
        topic: "cut-topic".into(),
        partitions: 1,
        batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "after_cut")])])),
        fetch_reply: Some(Box::new(
            move |sock: &mut TcpStream, answer: &[u8]| -> std::io::Result<()> {
                let end = if send_all_reply.load(Ordering::Acquire) {
                    answer.len()
                } else {
                    16
                };
                sock.write_all(&answer[..end])
            },
        )),
        ..Default::default()
    }
    .spawn();
    // `timeout_ms` is longer than the least time of a full try, so that the length of the call
    // alone would be enough to mark the broker.
    db.register_stream_source(kafka_source(
        "src_cut",
        &broker.addr,
        "cut-topic",
        vec![0],
        2_000,
    ))
    .unwrap();

    let cut = db.poll_stream_sources_once().unwrap();
    assert_eq!(cut.errors.len(), 1, "{cut:?}");
    assert_eq!(cut.spans_ingested, 0);
    assert!(
        db.kafka_broker_backoff_state(&broker.addr).is_none(),
        "a broker that has sent bytes must not be marked"
    );

    send_all.store(true, Ordering::Release);
    let whole = db.poll_stream_sources_once().unwrap();
    assert!(whole.errors.is_empty(), "{whole:?}");
    assert_eq!(whole.spans_ingested, 1);
}

/// One partition whose answer starts late does not mean that the broker is down when it answers the
/// other partitions meanwhile: these all commit, and the source is read again in the next round.
#[test]
fn kafka_one_late_partition_does_not_mark_a_broker_that_answers_the_others() {
    const PARTITIONS: i32 = 8;

    let dir = TempDirGuard::new("kafka_late_partition");
    let db = open_stream_db(&dir, None);
    let late = Arc::new(AtomicBool::new(true));
    let late_reply = Arc::clone(&late);
    let broker = ScriptedKafka {
        topic: "late-topic".into(),
        partitions: PARTITIONS,
        batches: Mutex::new(
            (0..PARTITIONS)
                .map(|p| (p, vec![one_span_batch(0, &format!("late_p{p}"))]))
                .collect(),
        ),
        // The seven other partitions still commit when the late one has waited for 1.5 seconds.
        commit_delay: Duration::from_millis(300),
        fetch_reply: Some(Box::new(
            move |sock: &mut TcpStream, answer: &[u8]| -> std::io::Result<()> {
                let mut r = KafkaWireReader::new(&answer[4..]);
                let _corr_id = r.read_i32().unwrap();
                let _throttle_time_ms = r.read_i32().unwrap();
                let partition = ScriptedKafka::read_partition(&mut r);
                if partition == 0 && late_reply.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_secs(2));
                }
                sock.write_all(answer)
            },
        )),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_late",
        &broker.addr,
        "late-topic",
        (0..PARTITIONS).collect(),
        1_000,
    ))
    .unwrap();

    let first = db.poll_stream_sources_once().unwrap();
    assert_eq!(first.errors.len(), 1, "only the late partition may fail: {first:?}");
    assert_eq!(first.spans_ingested, PARTITIONS as usize - 1);
    assert!(
        db.kafka_broker_backoff_state(&broker.addr).is_none(),
        "a broker that answers other connections must not be marked"
    );
    let mut commits = broker.state.commits.lock().unwrap().clone();
    commits.sort_unstable();
    let expected: Vec<(i32, i64)> = (1..PARTITIONS).map(|p| (p, 1)).collect();
    assert_eq!(commits, expected, "every other partition must commit its offset");

    late.store(false, Ordering::Release);
    let second = db.poll_stream_sources_once().unwrap();
    assert!(second.errors.is_empty(), "{second:?}");
    assert_eq!(second.spans_ingested, 1, "the late partition must be read in the next round");
}

/// A source that is dropped during a poll round is not read any further: the partition that is
/// being read stores nothing, and the partitions behind it are not asked for.
#[test]
fn kafka_source_dropped_during_a_round_is_not_read_any_further() {
    let dir = TempDirGuard::new("kafka_dropped_source");
    let db = open_stream_db(&dir, None);
    let fetches = Arc::new(AtomicUsize::new(0));
    let (hook_db, hook_fetches) = (db.clone(), Arc::clone(&fetches));
    let broker = ScriptedKafka {
        topic: "dropped-topic".into(),
        partitions: 4,
        // Without `Metadata` the partitions are read one after another.
        without_metadata: true,
        batches: Mutex::new(
            (0..4)
                .map(|p| (p, vec![one_span_batch(0, &format!("dropped_p{p}"))]))
                .collect(),
        ),
        fetch_reply: Some(Box::new(
            move |sock: &mut TcpStream, answer: &[u8]| -> std::io::Result<()> {
                hook_fetches.fetch_add(1, Ordering::AcqRel);
                let _ = hook_db.drop_stream_source("src_dropped", "t1");
                sock.write_all(answer)
            },
        )),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_dropped",
        &broker.addr,
        "dropped-topic",
        vec![0, 1, 2, 3],
        5_000,
    ))
    .unwrap();

    let summary = db.poll_stream_sources_once().unwrap();
    assert!(
        db.list_stream_sources(None).unwrap().is_empty(),
        "the source must be dropped during the round"
    );
    assert_eq!(
        fetches.load(Ordering::Acquire),
        1,
        "no other partition may be read after the source was dropped"
    );
    assert_eq!(summary.spans_ingested, 0, "{summary:?}");
    assert!(broker.state.commits.lock().unwrap().is_empty());
    let stored = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        stored.rows[0][0].as_i64(),
        Some(0),
        "no row of a dropped source may be stored"
    );
}

/// A poll that still waits for the broker of the old registration does not pause the source when
/// it was registered again meanwhile: the next round reads the new broker.
#[test]
fn kafka_source_registered_again_during_a_poll_is_read_in_the_next_round() {
    let dir = TempDirGuard::new("kafka_registered_again");
    let db = open_stream_db(&dir, None);
    // Accepts connections and never answers.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let silent_addr = silent.local_addr().unwrap().to_string();
    let broker = ScriptedKafka {
        topic: "moved-topic".into(),
        partitions: 1,
        batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "moved")])])),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_moved",
        &silent_addr,
        "moved-topic",
        vec![0],
        1_000,
    ))
    .unwrap();

    let poll_db = db.clone();
    let old_poll = thread::spawn(move || poll_db.poll_stream_sources_once());
    let _held = silent.accept().unwrap();
    db.register_stream_source(kafka_source(
        "src_moved",
        &broker.addr,
        "moved-topic",
        vec![0],
        1_000,
    ))
    .unwrap();
    let old = old_poll.join().unwrap().unwrap();
    assert_eq!(old.spans_ingested, 0, "{old:?}");

    let next = db.poll_stream_sources_once().unwrap();
    assert!(next.errors.is_empty(), "{next:?}");
    assert_eq!(next.spans_ingested, 1, "the new broker must be read in the next round");
}

/// Partitions save and commit one after another. The time limit of a commit starts when it is the
/// partition's turn, so the last one still commits when all commits together take longer than the
/// limit of one.
#[test]
fn kafka_partitions_that_wait_for_the_save_lock_all_commit_their_offset() {
    const PARTITIONS: i32 = 7;

    let dir = TempDirGuard::new("kafka_commit_turns");
    let db = open_stream_db(&dir, None);
    let broker = ScriptedKafka {
        topic: "commit-topic".into(),
        partitions: PARTITIONS,
        batches: Mutex::new(
            (0..PARTITIONS)
                .map(|p| (p, vec![one_span_batch(0, &format!("commit_p{p}"))]))
                .collect(),
        ),
        // Seven commits take 7 seconds; one commit may take 5 seconds.
        commit_delay: Duration::from_secs(1),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_commit_turns",
        &broker.addr,
        "commit-topic",
        (0..PARTITIONS).collect(),
        5_000,
    ))
    .unwrap();

    let summary = db.poll_stream_sources_once().unwrap();
    assert!(summary.errors.is_empty(), "{summary:?}");
    assert_eq!(summary.spans_ingested, PARTITIONS as usize);
    let mut commits = broker.state.commits.lock().unwrap().clone();
    commits.sort_unstable();
    let expected: Vec<(i32, i64)> = (0..PARTITIONS).map(|p| (p, 1)).collect();
    assert_eq!(commits, expected, "every partition must commit its offset once");
    for partition in 0..PARTITIONS {
        assert_eq!(
            partition_status(&db, "src_commit_turns", i64::from(partition))
                .get("next_offset")
                .and_then(JsonValue::as_i64),
            Some(1),
            "partition {partition}"
        );
    }
}

/// Each round starts with the first partition that had no turn. A partition without a turn in
/// three rounds in a row is reported as stalled, and no longer after it was read.
#[test]
fn kafka_partition_without_a_turn_for_three_rounds_is_stalled_until_it_is_read() {
    let dir = TempDirGuard::new("kafka_deferred_rounds");
    let db = open_stream_db(&dir, None);
    let state = Arc::new(MockKafkaState {
        topic: "turns-topic".into(),
        part_batches: Mutex::new(
            (0..4)
                .map(|p| (p, vec![one_span_batch(0, &format!("turn_p{p}"))]))
                .collect(),
        ),
        committed: Mutex::new(HashMap::new()),
        fail_offset_commit: AtomicBool::new(false),
        commit_pending: AtomicBool::new(false),
        fail_offset_fetch: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    // This broker does not serve `Metadata`, so the partitions are read one after another.
    let (addr, broker_thread) = spawn_concurrent_mock_kafka(Arc::clone(&state));
    db.register_stream_source(kafka_source(
        "src_turns",
        &addr,
        "turns-topic",
        vec![0, 1, 2, 3],
        200,
    ))
    .unwrap();
    // One save takes three times as long as the round, so each round reads one partition.
    db.set_stream_ingest_delay_for_test(600);

    for round in 1..=4 {
        let summary = db.poll_stream_sources_once().unwrap();
        assert!(summary.errors.is_empty(), "round {round}: {summary:?}");
        assert_eq!(summary.spans_ingested, 1, "round {round} must read one partition");
        // The last of the four partitions waits for three rounds and has its turn in the fourth.
        let last = partition_status(&db, "src_turns", 3);
        assert_eq!(
            last.get("deferred").and_then(JsonValue::as_bool),
            Some(round < 4),
            "round {round}: {last:?}"
        );
        assert_eq!(
            last.get("stalled").and_then(JsonValue::as_bool),
            Some(round == 3),
            "round {round}: {last:?}"
        );
        if round == 3 {
            assert!(
                last.get("last_error")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|e| e.contains("3 poll rounds")),
                "{last:?}"
            );
        }
    }
    let last = partition_status(&db, "src_turns", 3);
    assert_eq!(last.get("next_offset").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(last.get("last_error"), Some(&JsonValue::Null));

    state.stop.store(true, Ordering::Release);
    broker_thread.join().unwrap();
}

/// A catalog file that repeats a partition loads without the repetition, so each batch is read
/// and saved once.
#[test]
fn kafka_catalog_file_with_a_repeated_partition_loads_it_once() {
    use trajectdb::streaming::kafka_nats::OFFSET_STORE_MAGIC;
    use trajectdb::streaming::{load_sealed_envelope, save_sealed_envelope};

    let dir = TempDirGuard::new("kafka_repeated_partition");
    let broker = ScriptedKafka {
        topic: "repeated-topic".into(),
        partitions: 2,
        batches: Mutex::new(
            (0..2)
                .map(|p| (p, vec![one_span_batch(0, &format!("once_p{p}"))]))
                .collect(),
        ),
        ..Default::default()
    }
    .spawn();
    {
        let db = open_stream_db(&dir, None);
        db.register_stream_source(kafka_source(
            "src_repeated",
            &broker.addr,
            "repeated-topic",
            vec![0, 1],
            2_000,
        ))
        .unwrap();
    }

    // Registration removes repeated partitions, so put one into the saved file.
    let path = dir.0.join("streaming").join("stream_sources.tsof");
    let raw = load_sealed_envelope(&path, OFFSET_STORE_MAGIC, b"", None, 1024 * 1024).unwrap();
    let saved = String::from_utf8(raw).unwrap();
    let repeated = saved.replace(r#""partitions":[0,1]"#, r#""partitions":[0,0,1]"#);
    assert_ne!(repeated, saved, "the file must list the registered partitions");
    save_sealed_envelope(
        &path,
        OFFSET_STORE_MAGIC,
        b"",
        repeated.as_bytes(),
        None,
        false,
    )
    .unwrap();

    let db = open_stream_db(&dir, None);
    let sources = db.list_stream_sources(None).unwrap();
    assert_eq!(
        sources[0].get("kind").and_then(|kind| kind.get("partitions")),
        Some(&JsonValue::Array(vec![JsonValue::Int(0), JsonValue::Int(1)]))
    );
    let summary = db.poll_stream_sources_once().unwrap();
    assert!(summary.errors.is_empty(), "{summary:?}");
    assert_eq!(summary.spans_ingested, 2);
    let mut commits = broker.state.commits.lock().unwrap().clone();
    commits.sort_unstable();
    assert_eq!(commits, vec![(0, 1), (1, 1)], "each batch must be saved once");
}

/// A connection whose `Fetch` answer carried a throttle time does not go back to the pool, because
/// the broker may stay silent on it until that time is over.
#[test]
fn kafka_connection_with_a_throttled_fetch_is_not_used_again() {
    let dir = TempDirGuard::new("kafka_throttled_fetch");
    let db = open_stream_db(&dir, None);
    let peers = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&peers);
    let broker = ScriptedKafka {
        topic: "throttled-topic".into(),
        partitions: 1,
        fetch_reply: Some(Box::new(
            move |sock: &mut TcpStream, answer: &[u8]| -> std::io::Result<()> {
                let mut answer = answer.to_vec();
                let mut seen = seen.lock().unwrap();
                if seen.is_empty() {
                    // Length and correlation ID come before the throttle time.
                    answer[8..12].copy_from_slice(&3_000i32.to_be_bytes());
                }
                seen.push(sock.peer_addr()?);
                sock.write_all(&answer)
            },
        )),
        ..Default::default()
    }
    .spawn();
    db.register_stream_source(kafka_source(
        "src_throttled",
        &broker.addr,
        "throttled-topic",
        vec![0],
        1_000,
    ))
    .unwrap();
    for _ in 0..2 {
        let round = db.poll_stream_sources_once().unwrap();
        assert!(round.errors.is_empty(), "{round:?}");
    }
    let peers = peers.lock().unwrap();
    assert_eq!(peers.len(), 2);
    assert_ne!(peers[0], peers[1], "the throttled connection must be closed");
}

/// While the advertised leader is paused, the configured broker is asked instead. When it answers
/// that it is not the leader, the metadata is read again, so a new leader is found at once and not
/// only after the pause or the metadata cache has ended.
#[test]
fn kafka_fallback_broker_that_is_not_the_leader_gets_the_metadata_refreshed() {
    use trajectdb::streaming::kafka_nats::{KAFKA_API_FETCH, KAFKA_API_LIST_OFFSETS};

    // Whether the source has a saved offset decides whether `Fetch` or `ListOffsets` comes first.
    for saved_offset in [false, true] {
        let dir = TempDirGuard::new(&format!("kafka_fallback_refresh_{saved_offset}"));
        let db = open_stream_db(&dir, None);
        let old = ScriptedKafka {
            topic: "moving-topic".into(),
            partitions: 1,
            batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "before_move")])])),
            ..Default::default()
        }
        .spawn();
        let first = i64::from(saved_offset);
        let new = ScriptedKafka {
            topic: "moving-topic".into(),
            partitions: 1,
            batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(first, "after_move")])])),
            ..Default::default()
        }
        .spawn();
        db.register_stream_source(kafka_source(
            "src_moving",
            &old.addr,
            "moving-topic",
            vec![0],
            1_000,
        ))
        .unwrap();
        if saved_offset {
            let round = db.poll_stream_sources_once().unwrap();
            assert_eq!(round.spans_ingested, 1, "{round:?}");
        }

        // The leader moves to a broker that is down, so this source ends at the fallback broker.
        let dead_port = free_port();
        old.state.leader_port.store(usize::from(dead_port), Ordering::Release);
        for _ in 0..2 {
            let round = db.poll_stream_sources_once().unwrap();
            assert_eq!(round.spans_ingested, 0, "{round:?}");
            assert_eq!(round.errors.len(), 1, "{round:?}");
        }
        let api = if saved_offset { KAFKA_API_FETCH } else { KAFKA_API_LIST_OFFSETS };
        let asked = old.state.count(api);
        let round = db.poll_stream_sources_once().unwrap();
        assert_eq!(round.errors.len(), 1, "{round:?}");
        assert_eq!(
            old.state.count(api) - asked,
            2,
            "one refresh per poll, and then the leader is not available"
        );

        // The next leader works, although the pause of the last one is not over.
        let new_port = new.addr.rsplit(':').next().unwrap().parse().unwrap();
        old.state.leader_port.store(new_port, Ordering::Release);
        assert!(
            db.kafka_broker_backoff_state(&format!("127.0.0.1:{dead_port}")).is_some(),
            "the last leader must still be paused"
        );
        let round = db.poll_stream_sources_once().unwrap();
        assert!(round.errors.is_empty(), "saved_offset={saved_offset}: {round:?}");
        assert_eq!(round.spans_ingested, 1, "the new leader must be read at once");
    }
}

/// A direct poll knows no paused brokers, so it finds out by itself that the advertised leader is
/// down. The configured broker that it asks instead is not the leader either. The metadata is read
/// once more, and then the poll ends, whether `ListOffsets` or `Fetch` is asked first.
#[test]
fn kafka_direct_poll_with_an_unreachable_leader_refreshes_the_metadata_once() {
    use trajectdb::streaming::kafka_nats::{
        KAFKA_API_FETCH, KAFKA_API_LIST_OFFSETS, KAFKA_API_METADATA,
    };

    // Whether the source has a saved offset decides whether `ListOffsets` or `Fetch` comes first.
    let asked = [false, true].map(|saved_offset| {
        let broker = ScriptedKafka {
            topic: "direct-topic".into(),
            partitions: 1,
            batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "before_move")])])),
            ..Default::default()
        }
        .spawn();
        let mut catalog = StreamSourceCatalog::new();
        catalog
            .register_source(kafka_source(
                "src_direct",
                &broker.addr,
                "direct-topic",
                vec![0],
                1_000,
            ))
            .unwrap();
        if saved_offset {
            let batch = catalog
                .poll_kafka_with_ingest("src_direct", 0, 65536, None, true, None, None, |_| Ok(()))
                .unwrap();
            assert_eq!(batch.spans.len(), 1);
        }

        broker.state.leader_port.store(usize::from(free_port()), Ordering::Release);
        let apis = [KAFKA_API_METADATA, KAFKA_API_LIST_OFFSETS, KAFKA_API_FETCH];
        let before = apis.map(|api| broker.state.count(api));
        let result = catalog
            .poll_kafka_with_ingest("src_direct", 0, 65536, None, true, None, None, |_| Ok(()));
        assert!(result.is_err(), "saved_offset={saved_offset}: {result:?}");
        let after = apis.map(|api| broker.state.count(api));
        [0, 1, 2].map(|i| after[i] - before[i])
    });
    assert_eq!(
        asked,
        [[2, 2, 0], [2, 0, 2]],
        "Metadata, ListOffsets and Fetch requests without and with a saved offset"
    );
}

/// The same limit holds for the first round that finds the advertised leader down, before that
/// broker is paused.
#[test]
fn kafka_first_round_with_an_unreachable_leader_refreshes_the_metadata_once() {
    use trajectdb::streaming::kafka_nats::{KAFKA_API_FETCH, KAFKA_API_LIST_OFFSETS};

    for saved_offset in [false, true] {
        let dir = TempDirGuard::new(&format!("kafka_first_round_{saved_offset}"));
        let db = open_stream_db(&dir, None);
        let broker = ScriptedKafka {
            topic: "round-topic".into(),
            partitions: 1,
            batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "before_move")])])),
            ..Default::default()
        }
        .spawn();
        db.register_stream_source(kafka_source(
            "src_round",
            &broker.addr,
            "round-topic",
            vec![0],
            1_000,
        ))
        .unwrap();
        if saved_offset {
            let round = db.poll_stream_sources_once().unwrap();
            assert_eq!(round.spans_ingested, 1, "{round:?}");
        }

        let dead_port = free_port();
        broker.state.leader_port.store(usize::from(dead_port), Ordering::Release);
        assert!(db.kafka_broker_backoff_state(&format!("127.0.0.1:{dead_port}")).is_none());
        let api = if saved_offset { KAFKA_API_FETCH } else { KAFKA_API_LIST_OFFSETS };
        let before = broker.state.count(api);
        let round = db.poll_stream_sources_once().unwrap();
        assert_eq!(round.errors.len(), 1, "saved_offset={saved_offset}: {round:?}");
        assert_eq!(broker.state.count(api) - before, 2, "saved_offset={saved_offset}");
    }
}

/// Every request carries the client ID of its own source, also when two sources with the same
/// broker, login and topic are polled in turn over pooled connections.
#[test]
fn kafka_pooled_connections_keep_the_client_id_of_their_source() {
    let dir = TempDirGuard::new("kafka_client_ids");
    let db = open_stream_db(&dir, None);
    let broker = ScriptedKafka {
        topic: "shared-topic".into(),
        partitions: 1,
        batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "shared")])])),
        ..Default::default()
    }
    .spawn();
    for source_id in ["src_a", "src_b"] {
        db.register_stream_source(kafka_source(
            source_id,
            &broker.addr,
            "shared-topic",
            vec![0],
            1_000,
        ))
        .unwrap();
    }
    for _ in 0..3 {
        let round = db.poll_stream_sources_once().unwrap();
        assert!(round.errors.is_empty(), "{round:?}");
    }

    let requests = broker.state.requests.lock().unwrap();
    let mut owner: HashMap<std::net::SocketAddr, &str> = HashMap::new();
    let mut commits: HashMap<&str, usize> = HashMap::new();
    for (peer, api_key, client_id) in requests.iter() {
        let client_id = client_id.as_deref().expect("client ID");
        assert_eq!(
            *owner.entry(*peer).or_insert(client_id),
            client_id,
            "a connection must not be used for two sources"
        );
        if *api_key == trajectdb::streaming::kafka_nats::KAFKA_API_FETCH {
            *commits.entry(client_id).or_default() += 1;
        }
    }
    assert_eq!(
        commits,
        HashMap::from([("trajectdb-src_a", 3), ("trajectdb-src_b", 3)]),
        "each source must fetch under its own client ID in every round"
    );
    assert_eq!(owner.len(), 2, "each source must reuse its one connection");
}

/// Dropping or registering one source again does not end the pause of a broker that another source
/// uses. The pause ends with the last source of the broker.
#[test]
fn kafka_dropped_source_keeps_the_pause_that_another_source_needs() {
    let dir = TempDirGuard::new("kafka_shared_pause");
    let db = open_stream_db(&dir, None);
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let broker = silent.local_addr().unwrap().to_string();
    let source = |id: &str| kafka_source(id, &broker, "paused-topic", vec![0], 1_000);
    for id in ["src_a", "src_b", "src_c"] {
        db.register_stream_source(source(id)).unwrap();
    }
    let _ = db.poll_stream_sources_once().unwrap();
    let paused = || db.kafka_broker_backoff_state(&broker);
    assert!(paused().is_some(), "the silent broker must be paused");

    assert!(db.drop_stream_source("src_a", "t1").unwrap());
    assert!(paused().is_some(), "two live sources still use the broker");
    db.register_stream_source(source("src_b")).unwrap();
    assert!(paused().is_some(), "another live source still uses the broker");

    // A source that is switched off does not need the pause any more.
    let mut disabled = source("src_c");
    disabled.enabled = false;
    db.register_stream_source(disabled).unwrap();
    assert!(paused().is_some(), "src_b still uses the broker");
    assert!(db.drop_stream_source("src_b", "t1").unwrap());
    assert!(paused().is_none(), "no live source uses the broker any more");
}

/// A broker that serves the partition but does not answer `FindCoordinator` stops neither the read
/// nor the commit of an offset: the other configured broker is asked, over one connection that is
/// kept for the calls to the coordinator.
#[test]
fn kafka_coordinator_is_found_through_another_broker_when_the_first_stays_silent() {
    use trajectdb::streaming::kafka_nats::{KAFKA_API_OFFSET_COMMIT, KAFKA_API_OFFSET_FETCH};

    let dir = TempDirGuard::new("kafka_silent_lookup");
    let topic = "lookup-topic";
    let batches = || {
        Mutex::new(HashMap::from([(
            0,
            vec![one_span_batch(0, "lookup_0"), one_span_batch(1, "lookup_1")],
        )]))
    };
    let silent = ScriptedKafka {
        topic: topic.into(),
        partitions: 1,
        batches: batches(),
        silent_api: Some(KAFKA_API_FIND_COORDINATOR),
        ..Default::default()
    }
    .spawn();
    let other = ScriptedKafka {
        topic: topic.into(),
        partitions: 1,
        batches: batches(),
        ..Default::default()
    }
    .spawn();
    let source = || {
        let mut source = kafka_source("src_lookup", &silent.addr, topic, vec![0], 4_000);
        if let StreamSourceKind::Kafka { brokers, .. } = &mut source.kind {
            brokers.push(other.addr.clone());
        }
        source
    };

    // Without a saved offset, the first call to the coordinator is `OffsetFetch`.
    {
        let db = open_stream_db(&dir, None);
        db.register_stream_source(source()).unwrap();
        let round = db.poll_stream_sources_once().unwrap();
        assert!(round.errors.is_empty(), "{round:?}");
        assert_eq!(round.spans_ingested, 2, "{round:?}");
        assert_eq!(other.state.count(KAFKA_API_OFFSET_FETCH), 1);
        assert_eq!(*other.state.commits.lock().unwrap(), vec![(0, 2)]);
        assert!(
            db.kafka_broker_backoff_state(&silent.addr).is_some(),
            "a broker that sent nothing for a full wait is down"
        );
    }

    // After a restart there is a saved offset, and the first such call is `OffsetCommit`. Its time
    // limit must leave room for the other broker.
    for state in [&silent.state, &other.state] {
        let mut batches = state.batches.lock().unwrap();
        batches.get_mut(&0).unwrap().push(one_span_batch(2, "lookup_2"));
    }
    other.state.requests.lock().unwrap().clear();
    let db = open_stream_db(&dir, None);
    let round = db.poll_stream_sources_once().unwrap();
    assert!(round.errors.is_empty(), "{round:?}");
    assert_eq!(round.spans_ingested, 1, "{round:?}");
    assert_eq!(*other.state.commits.lock().unwrap(), vec![(0, 2), (0, 3)]);
    assert!(
        db.kafka_broker_backoff_state(&silent.addr).is_none(),
        "a wait that was cut short for the other broker does not pause the one just read"
    );
    assert_eq!(
        partition_status(&db, "src_lookup", 0)
            .get("next_offset")
            .and_then(JsonValue::as_i64),
        Some(3)
    );
    let requests = other.state.requests.lock().unwrap().clone();
    assert_eq!(
        requests.iter().map(|(_, api_key, _)| *api_key).collect::<Vec<_>>(),
        vec![KAFKA_API_FIND_COORDINATOR, KAFKA_API_OFFSET_COMMIT]
    );
    assert_eq!(
        requests[0].0, requests[1].0,
        "the connection that found the coordinator must be used again"
    );
}

/// When no configured broker answers the lookup of the coordinator during a commit, the brokers are
/// paused, and the partitions behind it do not wait for them again.
#[test]
fn kafka_silent_coordinator_lookup_is_not_waited_for_by_every_partition() {
    let dir = TempDirGuard::new("kafka_all_silent_lookup");
    let topic = "all-silent";
    let brokers: Vec<ScriptedKafkaGuard> = (0..2)
        .map(|_| {
            ScriptedKafka {
                topic: topic.into(),
                partitions: 4,
                batches: Mutex::new(
                    (0..4)
                        .map(|p| (p, vec![one_span_batch(1, &format!("silent_{p}"))]))
                        .collect(),
                ),
                silent_api: Some(KAFKA_API_FIND_COORDINATOR),
                ..Default::default()
            }
            .spawn()
        })
        .collect();
    let mut source =
        kafka_source("src_all_silent", &brokers[0].addr, topic, (0..4).collect(), 4_000);
    if let StreamSourceKind::Kafka { brokers: list, .. } = &mut source.kind {
        list.push(brokers[1].addr.clone());
    }
    // With a saved offset for every partition, the lookup belongs to the commit.
    let mut catalog = StreamSourceCatalog::new();
    catalog.register_source(source).unwrap();
    for partition in 0..4 {
        catalog.checkpoints_mut().commit_offset("src_all_silent", partition, 0, 1, 0);
    }
    let path = dir.0.join("streaming").join("stream_sources.tsof");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    catalog.save_to_path(&path, None).unwrap();

    let db = open_stream_db(&dir, None);
    let round = db.poll_stream_sources_once().unwrap();
    assert_eq!(round.errors.len(), 4, "{round:?}");
    for broker in &brokers {
        // A broker that still answers the fetch of another partition during the first lookup is not
        // down, so a second partition may ask it. By then all fetches are done.
        let lookups = broker.state.count(KAFKA_API_FIND_COORDINATOR);
        assert!(
            (1..=2).contains(&lookups),
            "the brokers must not be asked by every partition, got {lookups} lookups"
        );
        assert!(broker.state.commits.lock().unwrap().is_empty());
        assert!(db.kafka_broker_backoff_state(&broker.addr).is_some());
    }
    for partition in 0..4 {
        assert_eq!(
            partition_status(&db, "src_all_silent", partition)
                .get("next_offset")
                .and_then(JsonValue::as_i64),
            Some(1),
            "an offset that was not committed must not move"
        );
    }
}

/// A slow `OffsetCommit` blocks neither registration and drop of other sources nor the rotation of
/// the encryption key. All of these changes and the committed offset are kept.
#[test]
fn kafka_slow_offset_commit_does_not_block_other_changes() {
    const COMMIT: Duration = Duration::from_secs(4);

    let dir = TempDirGuard::new("kafka_commit_locks");
    let db = open_stream_db(&dir, Some([0x42; 32]));
    let broker = ScriptedKafka {
        topic: "slow-commit".into(),
        partitions: 1,
        batches: Mutex::new(HashMap::from([(0, vec![one_span_batch(0, "slow_commit")])])),
        commit_delay: COMMIT,
        ..Default::default()
    }
    .spawn();
    let idle = |id: &str| {
        let mut source = kafka_source(id, "127.0.0.1:1", "other-topic", vec![0], 1_000);
        source.enabled = false;
        source
    };
    db.register_stream_source(kafka_source(
        "src_slow",
        &broker.addr,
        "slow-commit",
        vec![0],
        5_000,
    ))
    .unwrap();
    db.register_stream_source(idle("src_old")).unwrap();

    thread::scope(|scope| {
        let poll = scope.spawn(|| db.poll_stream_sources_once().unwrap());
        let waiting = Instant::now();
        while broker.state.count(trajectdb::streaming::kafka_nats::KAFKA_API_OFFSET_COMMIT) == 0 {
            assert!(waiting.elapsed() < Duration::from_secs(20), "no commit was sent");
            thread::sleep(Duration::from_millis(5));
        }
        db.register_stream_source(idle("src_new")).unwrap();
        assert!(db.drop_stream_source("src_old", "t1").unwrap());
        db.rotate_encryption_key(2, [0x43; 32]).unwrap();
        assert!(
            broker.state.commits.lock().unwrap().is_empty() && !poll.is_finished(),
            "the changes must not wait for the broker"
        );
        let summary = poll.join().unwrap();
        assert!(summary.errors.is_empty(), "{summary:?}");
        assert_eq!(summary.spans_ingested, 1);
    });
    assert_eq!(*broker.state.commits.lock().unwrap(), vec![(0, 1)]);

    let check = |db: &trajectdb::TrajectDb| {
        let ids: Vec<String> = db
            .list_stream_sources(None)
            .unwrap()
            .iter()
            .filter_map(|s| s.get("source_id")?.as_str().map(str::to_string))
            .collect();
        assert_eq!(ids, ["src_new", "src_slow"]);
        assert_eq!(
            partition_status(db, "src_slow", 0)
                .get("next_offset")
                .and_then(JsonValue::as_i64),
            Some(1)
        );
    };
    check(&db);
    drop(db);
    let mut cfg = trajectdb::DbConfig::new(&dir.0);
    cfg.auto_sketch_embeddings = false;
    let keys = trajectdb::crypto::aead::KeyRing::new(1, [0x42; 32]);
    keys.rotate(2, [0x43; 32]).unwrap();
    cfg.key_ring = Some(keys);
    check(&trajectdb::TrajectDb::open(cfg).unwrap());
}
