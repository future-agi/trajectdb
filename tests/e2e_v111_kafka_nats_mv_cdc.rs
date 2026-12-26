//! End-to-End Integration & Security Verification for TrajectDB v1.11.0:
//! 1. Live Loopback TCP Mock Kafka Broker (ApiVersions, SASL PLAIN, Metadata, ListOffsets,
//!    Fetch v4/v11 with CRC32C RecordBatch v2 & MessageSet v1, OffsetCommit, OffsetFetch,
//!    Produce v3/v7) + KMS-encrypted `TSOF01` crash-restart with 0 duplicates / 0 gaps.
//! 2. Live Loopback TCP Mock NATS JetStream Server (INFO, CONNECT, PING/PONG, SUB, PUB/HPUB,
//!    MSG/HMSG, `$JS.API.CONSUMER.MSG.NEXT`, `+ACK`/`-NAK`) + publish & pull loop.
//! 3. True O(1) `IncrementalRollupEngine` across 50,000 spans and 4 tenants: exact parity
//!    (COUNT, SUM, MIN, MAX, AVG, DDSketch P50/P95/P99 <= 1%, HLL++ <= 3%), strict cross-tenant
//!    isolation, cardinality cap defense, planner acceleration matching, and KMS `TIMV01` recovery.
//! 4. Live `CdcSinkManager`: local HTTP/1.1 webhook server verifying HMAC-SHA256 signature,
//!    exponential-backoff retries + DLQ + replay on HTTP 500, redirect refusal, live Kafka & NATS
//!    CDC delivery, destination-host validation rejection (`169.254.169.254`, `127.0.0.1`, `[::1]`, `[::ffff:169.254.169.254]`),
//!    and zero credential leaks in `Debug`, `to_json()`, and KMS-encrypted `TCDC01` catalog on disk.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::KeyRing;
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, Rng64, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::streaming::cdc_sink::{
    verify_webhook_signature, CdcOp, CdcRecord, CdcSinkDef, CdcSinkManager, CdcSinkTarget,
};
use trajectdb::streaming::incremental_mv::{
    IncrementalRollupEngine, QueryAccelerationCandidate, RollupFilter, RollupMetricRequest,
    RollupMetricSpec, RollupQueryRequest, RollupViewDef,
};
use trajectdb::streaming::kafka_nats::{
    decode_record_batches, encode_message_set_v1, encode_record_batch_v2, KafkaClientConfig,
    KafkaFetchRequest, KafkaProduceRecord, KafkaRecordHeader, KafkaSaslPlain, KafkaWireClient,
    KafkaWireReader, KafkaWireWriter, NatsClientConfig, NatsJetStreamClient, OffsetCheckpointStore,
    PayloadFormat, StreamSourceCatalog, StreamSourceDef, StreamSourceKind, KAFKA_API_API_VERSIONS,
    KAFKA_API_FETCH, KAFKA_API_FIND_COORDINATOR, KAFKA_API_LIST_OFFSETS, KAFKA_API_METADATA,
    KAFKA_API_OFFSET_COMMIT, KAFKA_API_OFFSET_FETCH, KAFKA_API_PRODUCE,
    KAFKA_API_SASL_AUTHENTICATE, KAFKA_API_SASL_HANDSHAKE, KAFKA_OFFSET_EARLIEST,
    KAFKA_OFFSET_LATEST, MAX_KAFKA_FRAME_BYTES,
};
use trajectdb::streaming::{is_forbidden_ssrf_ip, SecretString};
use trajectdb::{DbConfig, TrajectDb};

// ============================================================================
// Test Utilities (TempDir + File Perm Helpers)
// ============================================================================

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v111_t3_{tag}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn test_keyring() -> KeyRing {
    KeyRing::new(1, [0x42u8; 32])
}

#[cfg(unix)]
fn assert_file_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "expected strict 0600 perms on '{}', got {:o}",
        path.display(),
        mode
    );
}

#[cfg(not(unix))]
fn assert_file_mode_0600(_path: &Path) {}

#[allow(clippy::too_many_arguments)]
fn make_test_span(
    tenant: &str,
    org: &str,
    model: &str,
    agent: &str,
    status: SpanStatus,
    start_ns: u64,
    duration_ms: f64,
    cost_usd: f64,
    input_tokens: u64,
    trace_seed: u64,
    user_id: &str,
) -> Span {
    let mut tid = [0u8; 16];
    tid[0..8].copy_from_slice(&trace_seed.to_be_bytes());
    tid[8..16].copy_from_slice(&(trace_seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());
    let sid = SpanId::new_random();
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
    attrs.insert("project_id".into(), JsonValue::String(tenant.to_string()));
    attrs.insert("org_id".into(), JsonValue::String(org.to_string()));
    Span {
        trace_id: TraceId(tid),
        span_id: sid,
        user_id: user_id.to_string(),
        agent_name: agent.to_string(),
        name: "llm.generate".into(),
        kind: SpanKind::Llm,
        provider: "openai".into(),
        model: model.to_string(),
        start_ns,
        end_ns: start_ns.saturating_add((duration_ms * 1_000_000.0) as u64),
        status,
        input_tokens,
        output_tokens: input_tokens / 2,
        cost_usd,
        attributes: attrs,
        ..Default::default()
    }
}

// ============================================================================
// Real Live Loopback Mock Kafka Broker (TCP Binary Wire Protocol)
// ============================================================================

#[derive(Default)]
struct MockKafkaState {
    logs: HashMap<(String, i32), Vec<KafkaProduceRecord>>,
    committed: HashMap<(String, String, i32), i64>,
    expected_sasl: Option<(String, String)>,
    fetch_max_records: Option<usize>,
    force_redeliver_from_zero: bool,
    send_oversized_frame: bool,
}

struct MockKafkaServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockKafkaState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockKafkaServer {
    fn spawn(initial_state: MockKafkaState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(initial_state));
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let s = Arc::clone(&st_bg);
                        let stp = Arc::clone(&stop_bg);
                        let bind_port = addr.port() as i32;
                        workers.push(thread::spawn(move || {
                            handle_mock_kafka_conn(stream, bind_port, s, stp);
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn addr_string(&self) -> String {
        self.addr.to_string()
    }
}

impl Drop for MockKafkaServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_kafka_conn(
    mut stream: TcpStream,
    port: i32,
    state: Arc<Mutex<MockKafkaState>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut authed = { state.lock().unwrap().expected_sasl.is_none() };

    while !stop.load(Ordering::Relaxed) {
        let mut len_buf = [0u8; 4];
        match stream.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
        let frame_len = i32::from_be_bytes(len_buf);
        if frame_len <= 0 || (frame_len as usize) > MAX_KAFKA_FRAME_BYTES {
            break;
        }
        let mut payload = vec![0u8; frame_len as usize];
        if stream.read_exact(&mut payload).is_err() {
            break;
        }

        if state.lock().unwrap().send_oversized_frame {
            let bad_len = (32i32 * 1024 * 1024).to_be_bytes();
            let _ = stream.write_all(&bad_len);
            let _ = stream.flush();
            break;
        }

        let mut r = KafkaWireReader::new(&payload);
        let Ok(api_key) = r.read_i16() else { break };
        let Ok(api_version) = r.read_i16() else { break };
        let Ok(corr_id) = r.read_i32() else { break };
        let Ok(_client_id) = r.read_nullable_string() else { break };

        let mut resp = KafkaWireWriter::new();
        resp.write_i32(corr_id);

        match api_key {
            KAFKA_API_API_VERSIONS => {
                resp.write_i16(0);
                let apis: [(i16, i16, i16); 10] = [
                    (KAFKA_API_PRODUCE, 3, 7),
                    (KAFKA_API_FETCH, 4, 11),
                    (KAFKA_API_LIST_OFFSETS, 1, 1),
                    (KAFKA_API_METADATA, 1, 1),
                    (KAFKA_API_OFFSET_COMMIT, 2, 2),
                    (KAFKA_API_OFFSET_FETCH, 1, 1),
                    (KAFKA_API_FIND_COORDINATOR, 0, 0),
                    (KAFKA_API_SASL_HANDSHAKE, 1, 1),
                    (KAFKA_API_API_VERSIONS, 0, 2),
                    (KAFKA_API_SASL_AUTHENTICATE, 0, 1),
                ];
                resp.write_i32(apis.len() as i32);
                for (k, min_v, max_v) in apis {
                    resp.write_i16(k);
                    resp.write_i16(min_v);
                    resp.write_i16(max_v);
                }
                if api_version >= 1 {
                    resp.write_i32(0);
                }
            }
            KAFKA_API_SASL_HANDSHAKE => {
                let mech = r.read_string().unwrap_or_default();
                let err = if mech == "PLAIN" { 0i16 } else { 33i16 };
                resp.write_i16(err);
                resp.write_i32(1);
                let _ = resp.write_string("PLAIN");
            }
            KAFKA_API_SASL_AUTHENTICATE => {
                let auth_bytes = r.read_bytes().unwrap_or_default();
                let expected = state.lock().unwrap().expected_sasl.clone();
                let ok = match expected {
                    None => true,
                    Some((u, p)) => {
                        let mut exp = Vec::new();
                        exp.push(0);
                        exp.extend_from_slice(u.as_bytes());
                        exp.push(0);
                        exp.extend_from_slice(p.as_bytes());
                        auth_bytes == exp
                    }
                };
                if ok {
                    authed = true;
                    resp.write_i16(0);
                    let _ = resp.write_nullable_string(None);
                    let _ = resp.write_bytes(&[]);
                    if api_version >= 1 {
                        resp.write_i64(0);
                    }
                } else {
                    resp.write_i16(58);
                    let _ = resp.write_nullable_string(Some("invalid credentials"));
                    let _ = resp.write_bytes(&[]);
                    if api_version >= 1 {
                        resp.write_i64(0);
                    }
                }
            }
            KAFKA_API_METADATA => {
                let t_len = r.read_i32().unwrap_or(-1);
                let mut req_topics = Vec::new();
                if t_len > 0 {
                    for _ in 0..t_len {
                        if let Ok(t) = r.read_string() {
                            req_topics.push(t);
                        }
                    }
                }
                let st = state.lock().unwrap();
                if req_topics.is_empty() {
                    let mut uniq = HashSet::new();
                    for (t, _) in st.logs.keys() {
                        uniq.insert(t.clone());
                    }
                    req_topics.extend(uniq);
                }
                resp.write_i32(1);
                resp.write_i32(1);
                let _ = resp.write_string("127.0.0.1");
                resp.write_i32(port);
                let _ = resp.write_nullable_string(Some("rack-0"));
                resp.write_i32(1);
                resp.write_i32(req_topics.len() as i32);
                for t in &req_topics {
                    resp.write_i16(0);
                    let _ = resp.write_string(t);
                    resp.write_u8(0);
                    resp.write_i32(1);
                    resp.write_i16(0);
                    resp.write_i32(0);
                    resp.write_i32(1);
                    resp.write_i32(1);
                    resp.write_i32(1);
                    resp.write_i32(1);
                    resp.write_i32(1);
                }
            }
            KAFKA_API_LIST_OFFSETS => {
                let _replica_id = r.read_i32().unwrap_or(-1);
                let t_n = r.read_array_len().unwrap_or(0);
                let st = state.lock().unwrap();
                resp.write_i32(t_n as i32);
                for _ in 0..t_n {
                    let t_name = r.read_string().unwrap_or_default();
                    let p_n = r.read_array_len().unwrap_or(0);
                    let _ = resp.write_string(&t_name);
                    resp.write_i32(p_n as i32);
                    for _ in 0..p_n {
                        let p_idx = r.read_i32().unwrap_or(0);
                        let ts = r.read_i64().unwrap_or(KAFKA_OFFSET_EARLIEST);
                        let log_len = st
                            .logs
                            .get(&(t_name.clone(), p_idx))
                            .map(|v| v.len() as i64)
                            .unwrap_or(0);
                        let offset = if ts == KAFKA_OFFSET_LATEST { log_len } else { 0 };
                        resp.write_i32(p_idx);
                        resp.write_i16(0);
                        resp.write_i64(0);
                        resp.write_i64(offset);
                    }
                }
            }
            KAFKA_API_PRODUCE => {
                let _tx = r.read_nullable_string().unwrap_or(None);
                let _acks = r.read_i16().unwrap_or(1);
                let _timeout = r.read_i32().unwrap_or(1000);
                let t_n = r.read_array_len().unwrap_or(0);
                let mut st = state.lock().unwrap();
                resp.write_i32(t_n as i32);
                for _ in 0..t_n {
                    let t_name = r.read_string().unwrap_or_default();
                    let p_n = r.read_array_len().unwrap_or(0);
                    let _ = resp.write_string(&t_name);
                    resp.write_i32(p_n as i32);
                    for _ in 0..p_n {
                        let p_idx = r.read_i32().unwrap_or(0);
                        let raw_batch = r.read_nullable_bytes().unwrap_or(None).unwrap_or_default();
                        let (err_code, base_offset) = if !authed {
                            (58i16, -1i64)
                        } else {
                            match decode_record_batches(&raw_batch) {
                                Ok(recs) => {
                                    let log = st.logs.entry((t_name.clone(), p_idx)).or_default();
                                    let base = log.len() as i64;
                                    for rec in recs {
                                        log.push(KafkaProduceRecord {
                                            key: rec.key,
                                            value: rec.value,
                                            timestamp_ms: Some(rec.timestamp_ms),
                                            headers: rec.headers,
                                        });
                                    }
                                    (0i16, base)
                                }
                                Err(_) => (2i16, -1i64),
                            }
                        };
                        resp.write_i32(p_idx);
                        resp.write_i16(err_code);
                        resp.write_i64(base_offset);
                        resp.write_i64(-1);
                        if api_version >= 7 {
                            resp.write_i64(0);
                        }
                    }
                }
                resp.write_i32(0);
            }
            KAFKA_API_FETCH => {
                let _replica_id = r.read_i32().unwrap_or(-1);
                let _max_wait = r.read_i32().unwrap_or(0);
                let _min_bytes = r.read_i32().unwrap_or(0);
                let _max_bytes = r.read_i32().unwrap_or(1024 * 1024);
                let _iso = r.read_i8().unwrap_or(0);
                if api_version >= 11 {
                    let _sess_id = r.read_i32().unwrap_or(0);
                    let _sess_ep = r.read_i32().unwrap_or(-1);
                }
                let t_n = r.read_array_len().unwrap_or(0);
                let st = state.lock().unwrap();
                resp.write_i32(0);
                if api_version >= 11 {
                    resp.write_i16(0);
                    resp.write_i32(0);
                }
                resp.write_i32(t_n as i32);
                for _ in 0..t_n {
                    let t_name = r.read_string().unwrap_or_default();
                    let p_n = r.read_array_len().unwrap_or(0);
                    let _ = resp.write_string(&t_name);
                    resp.write_i32(p_n as i32);
                    for _ in 0..p_n {
                        let p_idx = r.read_i32().unwrap_or(0);
                        if api_version >= 11 {
                            let _cur_ep = r.read_i32().unwrap_or(-1);
                        }
                        let mut fetch_offset = r.read_i64().unwrap_or(0);
                        if api_version >= 11 {
                            let _log_start = r.read_i64().unwrap_or(-1);
                        }
                        let _part_max_bytes = r.read_i32().unwrap_or(1024 * 1024);
                        if st.force_redeliver_from_zero {
                            fetch_offset = 0;
                        }
                        let log = st.logs.get(&(t_name.clone(), p_idx));
                        let hw = log.map(|v| v.len() as i64).unwrap_or(0);
                        let batch_bytes = if !authed {
                            None
                        } else if let Some(recs) = log {
                            let start = (fetch_offset.max(0) as usize).min(recs.len());
                            let end = match st.fetch_max_records {
                                Some(lim) => (start + lim).min(recs.len()),
                                None => recs.len(),
                            };
                            if start < end {
                                Some(
                                    encode_record_batch_v2(start as i64, &recs[start..end])
                                        .unwrap(),
                                )
                            } else {
                                Some(Vec::new())
                            }
                        } else {
                            Some(Vec::new())
                        };
                        resp.write_i32(p_idx);
                        resp.write_i16(if authed { 0 } else { 58 });
                        resp.write_i64(hw);
                        resp.write_i64(hw);
                        if api_version >= 11 {
                            resp.write_i64(0);
                        }
                        resp.write_i32(0);
                        if api_version >= 11 {
                            resp.write_i32(-1);
                        }
                        let _ = resp.write_nullable_bytes(batch_bytes.as_deref());
                    }
                }
            }
            KAFKA_API_FIND_COORDINATOR => {
                let _group = r.read_string().unwrap_or_default();
                resp.write_i16(0);
                resp.write_i32(1);
                let _ = resp.write_string("127.0.0.1");
                resp.write_i32(port);
            }
            KAFKA_API_OFFSET_COMMIT => {
                let group = r.read_string().unwrap_or_default();
                let _gen = r.read_i32().unwrap_or(-1);
                let _member = r.read_string().unwrap_or_default();
                let _ret = r.read_i64().unwrap_or(-1);
                let t_n = r.read_array_len().unwrap_or(0);
                let mut st = state.lock().unwrap();
                resp.write_i32(t_n as i32);
                for _ in 0..t_n {
                    let t_name = r.read_string().unwrap_or_default();
                    let p_n = r.read_array_len().unwrap_or(0);
                    let _ = resp.write_string(&t_name);
                    resp.write_i32(p_n as i32);
                    for _ in 0..p_n {
                        let p_idx = r.read_i32().unwrap_or(0);
                        let off = r.read_i64().unwrap_or(0);
                        let _meta = r.read_nullable_string().unwrap_or(None);
                        st.committed.insert((group.clone(), t_name.clone(), p_idx), off);
                        resp.write_i32(p_idx);
                        resp.write_i16(0);
                    }
                }
            }
            KAFKA_API_OFFSET_FETCH => {
                let group = r.read_string().unwrap_or_default();
                let t_n = r.read_array_len().unwrap_or(0);
                let st = state.lock().unwrap();
                resp.write_i32(t_n as i32);
                for _ in 0..t_n {
                    let t_name = r.read_string().unwrap_or_default();
                    let p_n = r.read_array_len().unwrap_or(0);
                    let _ = resp.write_string(&t_name);
                    resp.write_i32(p_n as i32);
                    for _ in 0..p_n {
                        let p_idx = r.read_i32().unwrap_or(0);
                        let off = st
                            .committed
                            .get(&(group.clone(), t_name.clone(), p_idx))
                            .copied()
                            .unwrap_or(-1);
                        resp.write_i32(p_idx);
                        resp.write_i64(off);
                        let _ = resp.write_nullable_string(None);
                        resp.write_i16(0);
                    }
                }
            }
            _ => break,
        }

        let resp_bytes = resp.into_bytes();
        let len_prefix = (resp_bytes.len() as i32).to_be_bytes();
        if stream.write_all(&len_prefix).is_err()
            || stream.write_all(&resp_bytes).is_err()
            || stream.flush().is_err()
        {
            break;
        }
    }
}

// ============================================================================
// Real Live Loopback Mock NATS JetStream Server (TCP)
// ============================================================================

#[derive(Clone)]
struct JsStoredMsg {
    seq: u64,
    subject: String,
    payload: Vec<u8>,
}

#[derive(Default)]
struct MockNatsState {
    expected_token: Option<String>,
    stream_name: String,
    next_seq: u64,
    pending: VecDeque<JsStoredMsg>,
    in_flight: BTreeMap<u64, (JsStoredMsg, u64)>,
    acked_seqs: Vec<u64>,
    nak_count: usize,
    published_msgs: Vec<JsStoredMsg>,
    consumer_seq: u64,
}

struct MockNatsServer {
    addr: SocketAddr,
    state: Arc<Mutex<MockNatsState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockNatsServer {
    fn spawn(stream_name: &str, expected_token: Option<&str>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(MockNatsState {
            expected_token: expected_token.map(|s| s.to_string()),
            stream_name: stream_name.to_string(),
            next_seq: 1,
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let s = Arc::clone(&st_bg);
                        let stp = Arc::clone(&stop_bg);
                        workers.push(thread::spawn(move || {
                            handle_mock_nats_conn(stream, s, stp);
                        }));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn addr_string(&self) -> String {
        self.addr.to_string()
    }
}

impl Drop for MockNatsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_nats_conn(
    stream: TcpStream,
    state: Arc<Mutex<MockNatsState>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);

    let info = "INFO {\"server_id\":\"mock-nats-js\",\"version\":\"2.10.0\",\"max_payload\":16777216,\"headers\":true,\"jetstream\":true}\r\n";
    if writer.write_all(info.as_bytes()).is_err() || writer.flush().is_err() {
        return;
    }

    let mut subs: HashMap<String, String> = HashMap::new();
    let mut line = String::new();

    while !stop.load(Ordering::Relaxed) {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => break,
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("CONNECT ") {
            let expected_tok = state.lock().unwrap().expected_token.clone();
            if let Some(exp) = expected_tok {
                let got = json::parse(rest).ok().and_then(|v| {
                    v.get("auth_token")
                        .and_then(|x| x.as_str())
                        .map(|s| s.to_string())
                });
                if got.as_deref() != Some(exp.as_str()) {
                    let _ = writer.write_all(b"-ERR 'Authorization Violation'\r\n");
                    let _ = writer.flush();
                    break;
                }
            }
            let _ = writer.write_all(b"PING\r\n");
            let _ = writer.flush();
            continue;
        }
        if trimmed.eq_ignore_ascii_case("PING") {
            let _ = writer.write_all(b"PONG\r\n");
            let _ = writer.flush();
            continue;
        }
        if trimmed.eq_ignore_ascii_case("PONG") {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts.first().copied().unwrap_or("") {
            "SUB" => {
                if parts.len() == 3 {
                    subs.insert(parts[1].to_string(), parts[2].to_string());
                } else if parts.len() == 4 {
                    subs.insert(parts[1].to_string(), parts[3].to_string());
                }
            }
            "UNSUB" => {
                if parts.len() == 2 {
                    let sid = parts[1];
                    subs.retain(|_, v| v != sid);
                } else if parts.len() >= 3 && parts[2].parse::<u64>().ok() == Some(0) {
                    let sid = parts[1];
                    subs.retain(|_, v| v != sid);
                }
            }
            "PUB" | "HPUB" => {
                let is_hpub = parts[0] == "HPUB";
                let (subject, reply_to, hdr_len, total_len) = if !is_hpub {
                    match parts.as_slice() {
                        [_, subj, len] => (*subj, None, 0usize, len.parse::<usize>().unwrap_or(0)),
                        [_, subj, reply, len] => (
                            *subj,
                            Some(*reply),
                            0usize,
                            len.parse::<usize>().unwrap_or(0),
                        ),
                        _ => continue,
                    }
                } else {
                    match parts.as_slice() {
                        [_, subj, hl, tl] => (
                            *subj,
                            None,
                            hl.parse::<usize>().unwrap_or(0),
                            tl.parse::<usize>().unwrap_or(0),
                        ),
                        [_, subj, reply, hl, tl] => (
                            *subj,
                            Some(*reply),
                            hl.parse::<usize>().unwrap_or(0),
                            tl.parse::<usize>().unwrap_or(0),
                        ),
                        _ => continue,
                    }
                };
                let mut raw = vec![0u8; total_len];
                if reader.read_exact(&mut raw).is_err() {
                    break;
                }
                let mut crlf = [0u8; 2];
                if reader.read_exact(&mut crlf).is_err() {
                    break;
                }
                let payload = raw[hdr_len..].to_vec();

                if let Some(rest) = subject.strip_prefix("$JS.API.CONSUMER.MSG.NEXT.") {
                    let mut segs = rest.split('.');
                    let stream_name = segs.next().unwrap_or("TELEMETRY");
                    let consumer = segs.next().unwrap_or("durable");
                    let req_batch = std::str::from_utf8(&payload)
                        .ok()
                        .and_then(|s| json::parse(s).ok())
                        .and_then(|v| v.get("batch").and_then(|x| x.as_u64()))
                        .unwrap_or(1) as usize;
                    let Some(inbox) = reply_to else { continue };
                    let sid = subs.get(inbox).cloned().unwrap_or_else(|| "1".into());
                    let mut st = state.lock().unwrap();
                    let mut delivered = 0usize;
                    while delivered < req_batch {
                        let Some(msg) = st.pending.pop_front() else {
                            break;
                        };
                        st.consumer_seq += 1;
                        let cseq = st.consumer_seq;
                        let pending_rem = st.pending.len();
                        let ack_subj = format!(
                            "$JS.ACK.{stream_name}.{consumer}.1.{}.{cseq}.0.{pending_rem}",
                            msg.seq
                        );
                        let m_line = format!(
                            "MSG {} {} {} {}\r\n",
                            msg.subject,
                            sid,
                            ack_subj,
                            msg.payload.len()
                        );
                        let _ = writer.write_all(m_line.as_bytes());
                        let _ = writer.write_all(&msg.payload);
                        let _ = writer.write_all(b"\r\n");
                        st.in_flight.insert(msg.seq, (msg, 1));
                        delivered += 1;
                    }
                    if delivered < req_batch {
                        let hdr = b"NATS/1.0 404 No Messages\r\n\r\n";
                        let h_line =
                            format!("HMSG {} {} {} {}\r\n", inbox, sid, hdr.len(), hdr.len());
                        let _ = writer.write_all(h_line.as_bytes());
                        let _ = writer.write_all(hdr);
                        let _ = writer.write_all(b"\r\n");
                    }
                    let _ = writer.flush();
                } else if let Some(stream_name) = subject.strip_prefix("$JS.API.STREAM.INFO.") {
                    if let Some(inbox) = reply_to {
                        let sid = subs.get(inbox).cloned().unwrap_or_else(|| "1".into());
                        let (matches_stream, first_seq, last_seq) = {
                            let st = state.lock().unwrap();
                            let last = st.next_seq.saturating_sub(1);
                            let first = if last > 0 { 1 } else { 0 };
                            (st.stream_name == stream_name, first, last)
                        };
                        let resp_json = if matches_stream {
                            format!(
                                r#"{{"type":"io.nats.jetstream.api.v1.stream_info_response","created":"2025-01-01T00:00:00Z","state":{{"first_seq":{first_seq},"last_seq":{last_seq}}}}}"#
                            )
                        } else {
                            r#"{"type":"io.nats.jetstream.api.v1.stream_info_response","error":{"code":404,"description":"stream not found"}}"#
                                .to_string()
                        };
                        let line = format!("MSG {inbox} {sid} {}\r\n", resp_json.len());
                        let _ = writer.write_all(line.as_bytes());
                        let _ = writer.write_all(resp_json.as_bytes());
                        let _ = writer.write_all(b"\r\n");
                        let _ = writer.flush();
                    }
                } else if subject.starts_with("$JS.API.") {
                    // Ignore unhandled JetStream control-plane API subjects rather than
                    // enqueuing them as stream data messages.
                } else if let Some(rest) = subject.strip_prefix("$JS.ACK.") {
                    let segs: Vec<&str> = rest.split('.').collect();
                    if segs.len() >= 4
                        && let Ok(seq) = segs[3].parse::<u64>()
                    {
                        let mut st = state.lock().unwrap();
                        if payload.starts_with(b"+ACK") {
                            st.in_flight.remove(&seq);
                            st.acked_seqs.push(seq);
                        } else if payload.starts_with(b"-NAK") {
                            st.nak_count += 1;
                            if let Some((msg, _)) = st.in_flight.remove(&seq) {
                                st.pending.push_front(msg);
                            }
                        }
                    }
                } else {
                    let mut st = state.lock().unwrap();
                    let seq = st.next_seq;
                    st.next_seq += 1;
                    let msg = JsStoredMsg {
                        seq,
                        subject: subject.to_string(),
                        payload,
                    };
                    st.pending.push_back(msg.clone());
                    st.published_msgs.push(msg);
                    let sname = st.stream_name.clone();
                    drop(st);
                    if let Some(reply) = reply_to {
                        let sid = subs.get(reply).cloned().unwrap_or_else(|| "1".into());
                        let ack_json = format!(
                            "{{\"stream\":\"{sname}\",\"seq\":{seq},\"duplicate\":false}}"
                        );
                        let line = format!("MSG {reply} {sid} {}\r\n", ack_json.len());
                        let _ = writer.write_all(line.as_bytes());
                        let _ = writer.write_all(ack_json.as_bytes());
                        let _ = writer.write_all(b"\r\n");
                        let _ = writer.flush();
                    }
                }
            }
            _ => {}
        }
    }
}

// ============================================================================
// Real Live Local HTTP/1.1 Webhook Server
// ============================================================================

#[derive(Debug, Clone)]
struct CapturedWebhookReq {
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

struct MockWebhookServer {
    addr: SocketAddr,
    status_code: Arc<AtomicU16>,
    requests: Arc<Mutex<Vec<CapturedWebhookReq>>>,
    attempt_counter: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockWebhookServer {
    fn spawn(initial_status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let status_code = Arc::new(AtomicU16::new(initial_status));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let attempt_counter = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let sc_bg = Arc::clone(&status_code);
        let reqs_bg = Arc::clone(&requests);
        let cnt_bg = Arc::clone(&attempt_counter);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 4096];
                        let mut header_end = None;
                        let mut content_len = 0usize;
                        loop {
                            match stream.read(&mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) =
                                            buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr_txt = String::from_utf8_lossy(&buf[..pos]);
                                        for l in hdr_txt.lines().skip(1) {
                                            if let Some((k, v)) = l.split_once(':')
                                                && k.trim().eq_ignore_ascii_case("content-length")
                                            {
                                                content_len =
                                                    v.trim().parse::<usize>().unwrap_or(0);
                                            }
                                        }
                                    }
                                    if let Some(he) = header_end
                                        && buf.len() >= he + content_len
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if let Some(he) = header_end {
                            cnt_bg.fetch_add(1, Ordering::Relaxed);
                            let hdr_txt = String::from_utf8_lossy(&buf[..he - 4]);
                            let mut headers = BTreeMap::new();
                            for l in hdr_txt.lines().skip(1) {
                                if let Some((k, v)) = l.split_once(':') {
                                    headers
                                        .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                                }
                            }
                            let body = buf[he..(he + content_len).min(buf.len())].to_vec();
                            reqs_bg
                                .lock()
                                .unwrap()
                                .push(CapturedWebhookReq { headers, body });

                            let code = sc_bg.load(Ordering::Relaxed);
                            let resp = if code == 302 {
                                "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            } else {
                                let reason = match code {
                                    200 => "OK",
                                    500 => "Internal Server Error",
                                    _ => "Status",
                                };
                                format!(
                                    "HTTP/1.1 {code} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                                )
                            };
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            status_code,
            requests,
            attempt_counter,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/cdc/ingest", self.addr)
    }
}

impl Drop for MockWebhookServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ============================================================================
// TEST 1: Live TCP Kafka Broker (All RPCs, SASL PLAIN, CRC32C, Crash Resume)
// ============================================================================

#[test]
fn test_kafka_live_wire_consume_commit_crash_resume_zero_dups_zero_gaps() {
    let tmp = TempDir::new("kafka_e2e");
    let keyring = test_keyring();
    let sasl_pass = "super-secret-kafka-sasl-pw-9911";

    let server = MockKafkaServer::spawn(MockKafkaState {
        expected_sasl: Some(("traject_svc".into(), sasl_pass.into())),
        fetch_max_records: Some(20),
        ..Default::default()
    });

    let cfg = KafkaClientConfig {
        broker: server.addr_string(),
        client_id: "trajectdb-e2e".into(),
        sasl_plain: Some(KafkaSaslPlain {
            username: "traject_svc".into(),
            password: SecretString::new(sasl_pass),
        }),
        allow_private_endpoints_for_test: true,
        ..Default::default()
    };
    let mut client = KafkaWireClient::connect(&cfg, None).expect("Kafka SASL PLAIN connect");
    let apis = client.api_versions(2).expect("ApiVersions v2");
    assert!(apis.iter().any(|a| a.api_key == KAFKA_API_FETCH && a.max_version >= 11));
    assert!(apis.iter().any(|a| a.api_key == KAFKA_API_PRODUCE && a.max_version >= 7));

    let base_ns = 1_750_000_000_000_000_000u64;
    let make_prod_rec = |i: u64| {
        let sp = make_test_span(
            "tenant_kafka",
            "org_k",
            "gpt-4o",
            "planner",
            SpanStatus::Ok,
            base_ns + i * 1_000_000_000,
            25.0 + (i as f64),
            0.002 * ((i + 1) as f64),
            100 + i,
            10_000 + i,
            "user_k",
        );
        let mut j = sp.to_json();
        if let JsonValue::Object(ref mut m) = j {
            m.insert("attributes".into(), {
                let mut a = BTreeMap::new();
                a.insert("seq_idx".into(), JsonValue::Int(i as i64));
                JsonValue::Object(a)
            });
        }
        KafkaProduceRecord {
            key: Some(format!("span-{i}").into_bytes()),
            value: Some(j.to_canonical_string().into_bytes()),
            timestamp_ms: Some((base_ns / 1_000_000) as i64 + (i as i64) * 1000),
            headers: vec![KafkaRecordHeader {
                key: "source".into(),
                value: Some(b"e2e-test".to_vec()),
            }],
        }
    };

    let batch1: Vec<_> = (0..20).map(make_prod_rec).collect();
    let p1 = client
        .produce("agent-telemetry", 0, 1, 5000, &batch1)
        .expect("Produce v3");
    assert_eq!(p1.base_offset, 0);

    let batch2: Vec<_> = (20..40).map(make_prod_rec).collect();
    let p2 = client
        .produce_with_version(7, "agent-telemetry", 0, 1, 5000, &batch2)
        .expect("Produce v7");
    assert_eq!(p2.base_offset, 20);

    let meta = client
        .metadata(Some(&["agent-telemetry"]))
        .expect("Metadata v1");
    assert_eq!(meta.brokers.len(), 1);
    assert_eq!(meta.topics[0].name, "agent-telemetry");
    assert_eq!(meta.topics[0].partitions[0].leader_id, 1);

    assert_eq!(
        client
            .list_offsets("agent-telemetry", 0, KAFKA_OFFSET_EARLIEST)
            .unwrap(),
        0
    );
    assert_eq!(
        client
            .list_offsets("agent-telemetry", 0, KAFKA_OFFSET_LATEST)
            .unwrap(),
        40
    );

    let mut f11 = KafkaFetchRequest::new("agent-telemetry", 0, 0);
    f11.api_version = 11;
    let resp11 = client.fetch(&f11).expect("Fetch v11");
    assert_eq!(resp11.records.len(), 20);
    assert_eq!(resp11.records[0].offset, 0);
    assert_eq!(resp11.records[19].offset, 19);

    let db = TrajectDb::open(DbConfig::new(tmp.path().join("db"))).expect("open TrajectDb");
    let cp_path = tmp.path().join("kafka_catalog.tsof");

    let mut catalog = StreamSourceCatalog::new();
    catalog
        .register_source(StreamSourceDef {
            source_id: "kafka-prod-1".into(),
            tenant_id: "tenant_kafka".into(),
            org_id: Some("org_k".into()),
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::Kafka {
                brokers: vec![server.addr_string()],
                topic: "agent-telemetry".into(),
                partitions: vec![0],
                consumer_group: "trajectdb-cg-1".into(),
                sasl_plain: Some(KafkaSaslPlain {
                    username: "traject_svc".into(),
                    password: SecretString::new(sasl_pass),
                }),
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 5_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .expect("register Kafka source");

    let cat_json = catalog.to_json().to_canonical_string();
    assert!(!cat_json.contains(sasl_pass), "SASL password leaked in to_json()");
    assert!(cat_json.contains("[REDACTED]"));
    assert!(!format!("{catalog:?}").contains(sasl_pass), "SASL password leaked in Debug");

    let no_kms_err = catalog.save_to_path(&cp_path, None).unwrap_err();
    assert!(matches!(no_kms_err, DbError::PermissionDenied(_)));

    let mut seen_seq_indices = HashSet::new();
    let poll1 = catalog
        .poll_kafka_with_ingest(
            "kafka-prod-1",
            0,
            4 * 1024 * 1024,
            None,
            true,
            Some(&cp_path),
            Some(&keyring),
            |spans| {
                if !spans.is_empty() {
                    db.ingest_spans(spans.to_vec())?;
                }
                Ok(())
            },
        )
        .expect("poll batch 1");
    assert_eq!(poll1.spans.len(), 20);
    assert_eq!(poll1.duplicates_skipped, 0);
    assert_eq!(catalog.checkpoints().next_offset("kafka-prod-1", 0), Some(20));
    for sp in &poll1.spans {
        assert_eq!(sp.tenant_scope(), "tenant_kafka");
        let idx = sp.attributes.get("seq_idx").and_then(|v| v.as_i64()).unwrap();
        assert!(seen_seq_indices.insert(idx), "duplicate span seq_idx={idx}");
    }

    assert_file_mode_0600(&cp_path);
    let raw_disk = fs::read(&cp_path).unwrap();
    assert!(raw_disk.starts_with(b"TSOF01"));
    assert!(
        !String::from_utf8_lossy(&raw_disk).contains(sasl_pass),
        "plaintext SASL password found in encrypted TSOF01 file!"
    );
    assert!(matches!(
        StreamSourceCatalog::load_from_path(&cp_path, None),
        Err(DbError::PermissionDenied(_))
    ));
    let tampered_path = tmp.path().join("tampered.tsof");
    let mut tampered = raw_disk.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    fs::write(&tampered_path, &tampered).unwrap();
    assert!(matches!(
        StreamSourceCatalog::load_from_path(&tampered_path, Some(&keyring)),
        Err(DbError::Corruption(_))
    ));

    drop(catalog);
    let batch3: Vec<_> = (40..50).map(make_prod_rec).collect();
    let p3 = client
        .produce("agent-telemetry", 0, 1, 5000, &batch3)
        .expect("Produce batch 3");
    assert_eq!(p3.base_offset, 40);

    let mut restarted =
        StreamSourceCatalog::load_from_path(&cp_path, Some(&keyring)).expect("reload catalog");
    assert_eq!(restarted.checkpoints().next_offset("kafka-prod-1", 0), Some(20));

    for expected_count in [20usize, 10usize, 0usize] {
        let poll = restarted
            .poll_kafka_with_ingest(
                "kafka-prod-1",
                0,
                4 * 1024 * 1024,
                None,
                true,
                Some(&cp_path),
                Some(&keyring),
                |spans| {
                    if !spans.is_empty() {
                        db.ingest_spans(spans.to_vec())?;
                    }
                    Ok(())
                },
            )
            .expect("poll after restart");
        assert_eq!(poll.spans.len(), expected_count);
        assert_eq!(poll.duplicates_skipped, 0);
        for sp in &poll.spans {
            let idx = sp.attributes.get("seq_idx").and_then(|v| v.as_i64()).unwrap();
            assert!(
                seen_seq_indices.insert(idx),
                "duplicate after restart seq_idx={idx}"
            );
        }
    }

    assert_eq!(seen_seq_indices.len(), 50);
    for i in 0..50i64 {
        assert!(seen_seq_indices.contains(&i), "missing offset {i}");
    }
    assert_eq!(restarted.checkpoints().next_offset("kafka-prod-1", 0), Some(50));

    let broker_offsets = client
        .offset_fetch("trajectdb-cg-1", "agent-telemetry", &[0])
        .expect("OffsetFetch");
    assert_eq!(broker_offsets.get(&0), Some(&50));

    server.state.lock().unwrap().force_redeliver_from_zero = true;
    let dup_poll = restarted
        .poll_kafka_with_ingest(
            "kafka-prod-1",
            0,
            4 * 1024 * 1024,
            None,
            true,
            Some(&cp_path),
            Some(&keyring),
            |spans| {
                assert!(spans.is_empty(), "duplicate redelivery must not emit spans");
                Ok(())
            },
        )
        .expect("dedup poll");
    assert_eq!(dup_poll.spans.len(), 0);
    assert_eq!(dup_poll.duplicates_skipped, 20);

    let stats = db.stats().expect("db stats");
    assert_eq!(stats.total_spans, 50);
}

#[test]
fn test_kafka_record_batch_v2_messageset_v1_crc_frame_cap_and_ssrf() {
    let recs = vec![
        KafkaProduceRecord {
            key: Some(b"k0".to_vec()),
            value: Some(b"{\"name\":\"span0\"}".to_vec()),
            timestamp_ms: Some(1_700_000_000_000),
            headers: vec![KafkaRecordHeader {
                key: "traceparent".into(),
                value: Some(b"00-abc".to_vec()),
            }],
        },
        KafkaProduceRecord {
            key: None,
            value: Some(b"{\"name\":\"span1\"}".to_vec()),
            timestamp_ms: Some(1_700_000_001_500),
            headers: vec![],
        },
    ];
    let mut batch_v2 = encode_record_batch_v2(100, &recs).unwrap();
    let decoded = decode_record_batches(&batch_v2).unwrap();
    assert_eq!(decoded.len(), 2);
    assert_eq!(decoded[0].offset, 100);
    assert_eq!(decoded[1].offset, 101);
    assert_eq!(decoded[1].timestamp_ms, 1_700_000_001_500);
    assert_eq!(decoded[0].headers[0].key, "traceparent");

    let last = batch_v2.len() - 1;
    batch_v2[last] ^= 0x01;
    assert!(matches!(
        decode_record_batches(&batch_v2),
        Err(DbError::Corruption(_))
    ));

    let mut ms_v1 = encode_message_set_v1(500, &recs).unwrap();
    let dec_v1 = decode_record_batches(&ms_v1).unwrap();
    assert_eq!(dec_v1.len(), 2);
    assert_eq!(dec_v1[0].offset, 500);
    assert_eq!(dec_v1[1].offset, 501);
    let last_v1 = ms_v1.len() - 1;
    ms_v1[last_v1] ^= 0x80;
    assert!(matches!(
        decode_record_batches(&ms_v1),
        Err(DbError::Corruption(_))
    ));

    let bad_srv = MockKafkaServer::spawn(MockKafkaState {
        send_oversized_frame: true,
        ..Default::default()
    });
    let mut bad_client = KafkaWireClient::connect(
        &KafkaClientConfig {
            broker: bad_srv.addr_string(),
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let oom_err = bad_client.api_versions(1).unwrap_err();
    assert!(matches!(oom_err, DbError::PayloadTooLarge(_)));

    for blocked in [
        "127.0.0.1:9092",
        "169.254.169.254:9092",
        "[::1]:9092",
        "10.0.0.5:9092",
    ] {
        let err = KafkaWireClient::connect(
            &KafkaClientConfig {
                broker: blocked.into(),
                allow_private_endpoints_for_test: false,
                ..Default::default()
            },
            None,
        )
        .err()
        .expect("SSRF must reject private Kafka broker");
        assert!(
            matches!(err, DbError::PermissionDenied(_)),
            "expected PermissionDenied for {blocked}, got {err:?}"
        );
    }

    let tmp = TempDir::new("offset_store_standalone");
    let kr = test_keyring();
    let path = tmp.path().join("offsets.tsof");
    let mut store = OffsetCheckpointStore::new();
    assert!(store.should_process("s1", 0, 0));
    assert_eq!(store.commit_offset("s1", 0, 41, 42, 12345), 42);
    assert!(!store.should_process("s1", 0, 41));
    assert!(store.should_process("s1", 0, 42));
    store.save_to_path(&path, Some(&kr)).unwrap();
    assert_file_mode_0600(&path);
    let reloaded = OffsetCheckpointStore::load_from_path(&path, Some(&kr)).unwrap();
    assert_eq!(reloaded.next_offset("s1", 0), Some(42));
}

// ============================================================================
// TEST 2: Live TCP Mock NATS JetStream Server (INFO/CONNECT/PING/PUB/PULL/+ACK/-NAK)
// ============================================================================

#[test]
fn test_nats_jetstream_live_publish_pull_ack_nak_and_checkpoint() {
    let tmp = TempDir::new("nats_e2e");
    let keyring = test_keyring();
    let secret_tok = "nats-secret-token-778899";

    let server = MockNatsServer::spawn("TELEMETRY", Some(secret_tok));

    for blocked in ["127.0.0.1:4222", "169.254.169.254:4222", "localhost:4222"] {
        let err = NatsJetStreamClient::connect(
            &NatsClientConfig {
                addr: blocked.into(),
                allow_private_endpoints_for_test: false,
                ..Default::default()
            },
            None,
        )
        .err()
        .expect("SSRF must block private NATS addr");
        assert!(matches!(err, DbError::PermissionDenied(_)));
    }

    let cfg = NatsClientConfig {
        addr: server.addr_string(),
        client_name: "trajectdb-nats-e2e".into(),
        auth_token: Some(SecretString::new(secret_tok)),
        allow_private_endpoints_for_test: true,
        ..Default::default()
    };
    let mut pub_client = NatsJetStreamClient::connect(&cfg, None).expect("NATS connect");
    assert!(pub_client.server_info().jetstream);
    assert!(pub_client.server_info().headers);

    let base_ns = 1_760_000_000_000_000_000u64;
    for i in 0..25u64 {
        let sp = make_test_span(
            "tenant_nats",
            "org_n",
            "claude-sonnet-4",
            "coder",
            SpanStatus::Ok,
            base_ns + i * 1_000_000_000,
            40.0 + (i as f64),
            0.005,
            200 + i,
            50_000 + i,
            "user_n",
        );
        let mut hdrs = BTreeMap::new();
        hdrs.insert("Nats-Msg-Id".into(), format!("msg-{i}"));
        let ack = pub_client
            .jetstream_publish(
                "telemetry.spans.agent",
                Some(&hdrs),
                sp.to_json().to_canonical_string().as_bytes(),
            )
            .expect("JetStream publish");
        assert_eq!(ack.stream, "TELEMETRY");
        assert_eq!(ack.seq, i + 1);
        assert!(!ack.duplicate);
    }

    let pulled_1 = pub_client
        .jetstream_pull_batch("TELEMETRY", "trajectdb-pull", 1, 1_000_000_000, false)
        .expect("pull 1 for NAK test");
    assert_eq!(pulled_1.len(), 1);
    assert_eq!(pulled_1[0].jetstream_meta().unwrap().stream_seq, 1);
    pub_client.nak(&pulled_1[0]).expect("send -NAK");
    pub_client.ping().expect("flush -NAK");
    assert_eq!(server.state.lock().unwrap().nak_count, 1);

    let cp_path = tmp.path().join("nats_catalog.tsof");
    let mut catalog = StreamSourceCatalog::new();
    catalog
        .register_source(StreamSourceDef {
            source_id: "nats-js-1".into(),
            tenant_id: "tenant_nats".into(),
            org_id: Some("org_n".into()),
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::NatsJetStream {
                addr: server.addr_string(),
                stream: "TELEMETRY".into(),
                consumer: "trajectdb-pull".into(),
                subject_filter: Some("telemetry.spans.>".into()),
                auth_token: Some(SecretString::new(secret_tok)),
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 5_000,
                allow_private_endpoints_for_test: true,
            },
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .expect("register NATS source");

    assert!(!catalog.to_json().to_canonical_string().contains(secret_tok));

    let b1 = catalog
        .poll_nats_with_ingest(
            "nats-js-1",
            10,
            1_000_000_000,
            None,
            Some(&cp_path),
            Some(&keyring),
            |_| Ok(()),
        )
        .expect("NATS pull batch 1");
    assert_eq!(b1.spans.len(), 10);
    assert_eq!(b1.acked_count, 10);
    assert_eq!(b1.highest_stream_seq, Some(10));
    assert_eq!(catalog.checkpoints().next_offset("nats-js-1", 0), Some(11));

    assert_file_mode_0600(&cp_path);
    let mut reloaded =
        StreamSourceCatalog::load_from_path(&cp_path, Some(&keyring)).expect("reload NATS catalog");
    let b2 = reloaded
        .poll_nats_with_ingest(
            "nats-js-1",
            20,
            1_000_000_000,
            None,
            Some(&cp_path),
            Some(&keyring),
            |_| Ok(()),
        )
        .expect("NATS pull batch 2");
    assert_eq!(b2.spans.len(), 15);
    assert_eq!(b2.acked_count, 15);
    assert_eq!(b2.highest_stream_seq, Some(25));
    assert_eq!(reloaded.checkpoints().next_offset("nats-js-1", 0), Some(26));

    let b3 = reloaded
        .poll_nats_with_ingest("nats-js-1", 10, 500_000_000, None, None, None, |_| Ok(()))
        .expect("NATS empty pull");
    assert_eq!(b3.spans.len(), 0);
    assert_eq!(server.state.lock().unwrap().acked_seqs.len(), 25);
}

// ============================================================================
// TEST 3: O(1) IncrementalRollupEngine (50,000 Spans, 4 Tenants, Parity, Isolation, Cap, KMS)
// ============================================================================

#[test]
fn test_incremental_rollup_50k_spans_exact_parity_isolation_cap_and_kms_recovery() {
    let tmp = TempDir::new("incremental_mv");
    let keyring = test_keyring();
    let engine = IncrementalRollupEngine::new();

    let tenants = ["tenant_alpha", "tenant_beta", "tenant_gamma", "tenant_delta"];
    let models = ["claude-sonnet-4", "gpt-4o", "gemini-2.5-pro"];
    let agents = ["planner", "coder"];
    let statuses = [SpanStatus::Ok, SpanStatus::Error];
    let bucket_ns = 60_000_000_000u64;

    for &t in &tenants {
        engine
            .create_view(RollupViewDef {
                name: format!("llm_rollup_{t}"),
                tenant_id: t.into(),
                time_bucket_ns: bucket_ns,
                group_by_fields: vec![
                    "org_id".into(),
                    "model".into(),
                    "agent_name".into(),
                    "status".into(),
                ],
                where_filters: vec![],
                metrics: vec![
                    RollupMetricSpec::count(),
                    RollupMetricSpec::sum("cost_usd"),
                    RollupMetricSpec::sum("input_tokens"),
                    RollupMetricSpec::min("duration_ms"),
                    RollupMetricSpec::max("duration_ms"),
                    RollupMetricSpec::avg("duration_ms"),
                    RollupMetricSpec::quantile_ddsketch("duration_ms"),
                    RollupMetricSpec::uniq_hll("trace_id"),
                    RollupMetricSpec::uniq_hll("user_id"),
                ],
                max_groups_per_view: 10_000,
                created_ns: now_unix_nanos(),
            })
            .expect("create rollup view");
    }

    #[derive(Default)]
    struct GroundTruth {
        count: u64,
        sum_cost: f64,
        sum_in_tok: f64,
        min_dur: f64,
        max_dur: f64,
        sum_dur: f64,
        durs: Vec<f64>,
        traces: HashSet<u64>,
        users: HashSet<String>,
    }

    let mut truth: BTreeMap<(String, String, String, String, String), GroundTruth> = BTreeMap::new();
    let mut rng = Rng64::from_seed(0xC0FF_EE11_2026_1110);
    let base_ns = 1_760_000_000_000_000_000u64 - (1_760_000_000_000_000_000u64 % bucket_ns);
    let mut spans = Vec::with_capacity(50_000);

    for i in 0..50_000u64 {
        let t = tenants[(i as usize) % tenants.len()];
        let org = format!("org_{}", (i as usize) % 2);
        let model = models[rng.next_usize(models.len())];
        let agent = agents[rng.next_usize(agents.len())];
        let status = if rng.next_usize(10) == 0 {
            statuses[1]
        } else {
            statuses[0]
        };
        let bucket_idx = (i / (tenants.len() as u64)) % 10;
        let start_ns = base_ns + bucket_idx * bucket_ns + (i % 59) * 1_000_000_000;
        let u = rng.next_f64();
        let dur_ms = (10.0 + u * u * 2490.0).round();
        let cost = 0.001 + (rng.next_usize(50) as f64) * 0.0005;
        let in_tok = 100 + (rng.next_usize(4000) as u64);
        let trace_seed = (i % 3_500) + 1;
        let user_id = format!("u_{}", i % 900);

        let key = (
            t.to_string(),
            org.clone(),
            model.to_string(),
            agent.to_string(),
            status.as_str().to_string(),
        );
        let gt = truth.entry(key).or_insert_with(|| GroundTruth {
            min_dur: f64::INFINITY,
            max_dur: f64::NEG_INFINITY,
            ..Default::default()
        });
        gt.count += 1;
        gt.sum_cost += cost;
        gt.sum_in_tok += in_tok as f64;
        gt.min_dur = gt.min_dur.min(dur_ms);
        gt.max_dur = gt.max_dur.max(dur_ms);
        gt.sum_dur += dur_ms;
        gt.durs.push(dur_ms);
        gt.traces.insert(trace_seed);
        gt.users.insert(user_id.clone());

        spans.push(make_test_span(
            t, &org, model, agent, status, start_ns, dur_ms, cost, in_tok, trace_seed, &user_id,
        ));
    }

    for chunk in spans.chunks(5_000) {
        engine.ingest_batch(chunk).expect("ingest rollup batch");
    }

    let verify_all_tenants = |eng: &IncrementalRollupEngine| {
        for &t in &tenants {
            let res = eng
                .query_rollup(&format!("llm_rollup_{t}"), t, None, &[])
                .expect("query tenant rollup");
            assert!(!res.rows.is_empty());
            let mut matched_groups = 0usize;
            for row in &res.rows {
                let key = (
                    t.to_string(),
                    row.dimensions["org_id"].clone(),
                    row.dimensions["model"].clone(),
                    row.dimensions["agent_name"].clone(),
                    row.dimensions["status"].clone(),
                );
                let gt = truth.get(&key).expect("ground truth group exists");
                matched_groups += 1;

                assert_eq!(row.count("count").unwrap(), gt.count);
                assert!((row.sum("sum_cost_usd").unwrap() - gt.sum_cost).abs() < 1e-6);
                assert!((row.sum("sum_input_tokens").unwrap() - gt.sum_in_tok).abs() < 1e-6);
                assert!((row.min("min_duration_ms").unwrap() - gt.min_dur).abs() < 1e-6);
                assert!((row.max("max_duration_ms").unwrap() - gt.max_dur).abs() < 1e-6);
                let expected_avg = gt.sum_dur / (gt.count as f64);
                assert!((row.avg("avg_duration_ms").unwrap() - expected_avg).abs() < 1e-6);

                let mut sorted = gt.durs.clone();
                sorted.sort_unstable_by(|a, b| a.total_cmp(b));
                for q in [0.50, 0.99] {
                    let rank = ((q * (sorted.len() as f64)).ceil() as usize)
                        .saturating_sub(1)
                        .min(sorted.len() - 1);
                    let exact_q = sorted[rank];
                    let est_q = row.quantile("quantiles_duration_ms", q).unwrap();
                    let rel_err = (est_q - exact_q).abs() / exact_q.max(1.0);
                    assert!(
                        rel_err <= 0.01,
                        "DDSketch q={q} rel_err={rel_err:.4} (> 1%) exact={exact_q} est={est_q}"
                    );
                }

                let exact_traces = gt.traces.len() as f64;
                let est_traces = row.uniq("uniq_trace_id").unwrap() as f64;
                let trace_err = (est_traces - exact_traces).abs() / exact_traces.max(1.0);
                assert!(
                    trace_err <= 0.03,
                    "HLL trace_id err={trace_err:.4} (> 3%) exact={exact_traces} est={est_traces}"
                );
                let exact_users = gt.users.len() as f64;
                let est_users = row.uniq("uniq_user_id").unwrap() as f64;
                let user_err = (est_users - exact_users).abs() / exact_users.max(1.0);
                assert!(
                    user_err <= 0.03,
                    "HLL user_id err={user_err:.4} (> 3%) exact={exact_users} est={est_users}"
                );
            }
            let expected_groups = truth.keys().filter(|k| k.0 == t).count();
            assert_eq!(matched_groups, expected_groups);
        }
    };

    verify_all_tenants(&engine);

    let filtered = engine
        .query_rollup_ex(&RollupQueryRequest {
            view_name: "llm_rollup_tenant_alpha".into(),
            tenant_id: "tenant_alpha".into(),
            time_range: Some((base_ns, base_ns + 2 * bucket_ns)),
            filters: vec![RollupFilter::Eq {
                field: "model".into(),
                value: "gpt-4o".into(),
            }],
            group_by: Some(vec!["model".into()]),
            preserve_time_buckets: false,
            quantiles: vec![0.50, 0.95, 0.99],
        })
        .expect("filtered rollup query");
    assert_eq!(filtered.buckets_scanned, 3);
    assert_eq!(filtered.rows.len(), 1);
    assert_eq!(filtered.rows[0].dimensions["model"], "gpt-4o");

    let accel = engine.can_accelerate_query(&QueryAccelerationCandidate {
        tenant_id: "tenant_alpha".into(),
        group_by_fields: vec!["model".into(), "status".into()],
        filter_fields: vec!["agent_name".into()],
        requested_metrics: vec![
            RollupMetricRequest::Count,
            RollupMetricRequest::Avg("duration_ms".into()),
            RollupMetricRequest::Quantile("duration_ms".into()),
            RollupMetricRequest::CountDistinct("trace_id".into()),
        ],
        requested_bucket_ns: Some(300_000_000_000),
    });
    assert_eq!(
        accel.map(|m| m.view_name),
        Some("llm_rollup_tenant_alpha".into())
    );
    assert!(engine
        .can_accelerate_query(&QueryAccelerationCandidate {
            tenant_id: "tenant_alpha".into(),
            group_by_fields: vec!["model".into()],
            filter_fields: vec![],
            requested_metrics: vec![RollupMetricRequest::Count],
            requested_bucket_ns: Some(45_000_000_000),
        })
        .is_none());

    let cross_err = engine
        .query_rollup("llm_rollup_tenant_alpha", "tenant_beta", None, &[])
        .unwrap_err();
    assert!(matches!(cross_err, DbError::PermissionDenied(_)));

    engine
        .create_view(RollupViewDef {
            name: "bounded_view".into(),
            tenant_id: "tenant_cap".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["user_id".into()],
            where_filters: vec![],
            metrics: vec![RollupMetricSpec::count()],
            max_groups_per_view: 50,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    for i in 0..500u64 {
        let sp = make_test_span(
            "tenant_cap",
            "org",
            "gpt-4o",
            "a",
            SpanStatus::Ok,
            base_ns,
            10.0,
            0.0,
            1,
            i,
            &format!("attacker_user_{i}"),
        );
        engine.ingest_span(&sp).unwrap();
    }
    let existing_sp = make_test_span(
        "tenant_cap",
        "org",
        "gpt-4o",
        "a",
        SpanStatus::Ok,
        base_ns,
        10.0,
        0.0,
        1,
        9999,
        "attacker_user_0",
    );
    engine.ingest_span(&existing_sp).unwrap();
    let cap_stats = engine.view_stats("bounded_view", "tenant_cap").unwrap();
    assert_eq!(cap_stats.active_groups, 50);
    assert_eq!(cap_stats.cardinality_overflow_drops, 450);
    assert_eq!(cap_stats.ingested_spans, 51);

    let snap_path = tmp.path().join("rollups.timv");
    engine
        .save_snapshot(&snap_path, Some(&keyring))
        .expect("save encrypted MV snapshot");
    assert_file_mode_0600(&snap_path);
    assert!(fs::read(&snap_path).unwrap().starts_with(b"TIMV01"));
    assert!(matches!(
        IncrementalRollupEngine::load_snapshot(&snap_path, None),
        Err(DbError::PermissionDenied(_))
    ));

    let recovered = IncrementalRollupEngine::load_snapshot(&snap_path, Some(&keyring))
        .expect("recover MV snapshot");
    verify_all_tenants(&recovered);
    assert_eq!(
        recovered
            .view_stats("bounded_view", "tenant_cap")
            .unwrap()
            .active_groups,
        50
    );
}

// ============================================================================
// TEST 4: Live CDC Sink Manager (Webhook HMAC/Retry/DLQ/destination-host validation, Kafka, NATS, KMS)
// ============================================================================

#[test]
fn test_cdc_sink_webhook_hmac_retry_dlq_replay_ssrf_and_kms_redaction() {
    let tmp = TempDir::new("cdc_webhook");
    let keyring = test_keyring();
    let hmac_secret = "whsec_live_hmac_secret_99887766";
    let bearer_secret = "Bearer super_secret_cdc_bearer_token_4455";

    let webhook = MockWebhookServer::spawn(200);
    let mut mgr = CdcSinkManager::new(100);

    for blocked_url in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/hook",
        "http://[::1]:8080/hook",
        "http://[::ffff:169.254.169.254]:80/meta",
        "http://localhost:8080/hook",
        "http://10.0.0.1/internal",
        "http://192.168.1.5/hook",
    ] {
        let res = mgr.register_sink(CdcSinkDef {
            sink_id: "ssrf-attempt".into(),
            tenant_id: "tenant_a".into(),
            target: CdcSinkTarget::Webhook {
                url: blocked_url.into(),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 1_000,
                max_retries: 0,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: false,
            },
            batch_size: 10,
            enabled: true,
            created_ns: now_unix_nanos(),
        });
        assert!(
            matches!(res, Err(DbError::PermissionDenied(_))),
            "expected SSRF PermissionDenied for {blocked_url}, got {res:?}"
        );
    }
    assert!(is_forbidden_ssrf_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_forbidden_ssrf_ip(
        "64:ff9b::169.254.169.254".parse().unwrap()
    ));
    assert!(!is_forbidden_ssrf_ip("93.184.216.34".parse().unwrap()));

    let mut secret_headers = BTreeMap::new();
    secret_headers.insert("Authorization".into(), SecretString::new(bearer_secret));
    let mut plain_headers = BTreeMap::new();
    plain_headers.insert("X-Env".into(), "production".into());

    mgr.register_sink(CdcSinkDef {
        sink_id: "wh-primary".into(),
        tenant_id: "tenant_a".into(),
        target: CdcSinkTarget::Webhook {
            url: webhook.url(),
            hmac_secret: Some(SecretString::new(hmac_secret)),
            headers: plain_headers,
            secret_headers,
            timeout_ms: 3_000,
            max_retries: 2,
            initial_backoff_ms: 5,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 10,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .expect("register loopback webhook");

    let mgr_json = mgr.to_json().to_canonical_string();
    assert!(!mgr_json.contains(hmac_secret), "HMAC secret leaked in to_json()");
    assert!(
        !mgr_json.contains(bearer_secret),
        "Bearer secret leaked in to_json()"
    );
    let mgr_dbg = format!("{mgr:?}");
    assert!(!mgr_dbg.contains(hmac_secret), "HMAC secret leaked in Debug");
    assert!(
        !mgr_dbg.contains(bearer_secret),
        "Bearer secret leaked in Debug"
    );

    let mut records = Vec::new();
    for seq in 1..=5u64 {
        let sp = make_test_span(
            "tenant_a",
            "org_a",
            "gpt-4o",
            "agent",
            SpanStatus::Ok,
            1_760_000_000_000_000_000 + seq * 1_000_000,
            12.0,
            0.001,
            50,
            seq,
            "u1",
        );
        records.push(CdcRecord::from_span(seq, CdcOp::Insert, &sp));
    }
    let other_tenant_span = make_test_span(
        "tenant_b",
        "org_b",
        "gpt-4o",
        "agent",
        SpanStatus::Ok,
        1_760_000_000_000_000_000,
        10.0,
        0.001,
        10,
        999,
        "u2",
    );
    records.push(CdcRecord::from_span(99, CdcOp::Insert, &other_tenant_span));

    let rep1 = mgr
        .deliver_batch("wh-primary", &records, None)
        .expect("deliver webhook batch 1");
    assert!(rep1.delivered);
    assert_eq!(rep1.records_sent, 5);
    assert_eq!(rep1.attempts, 1);
    assert_eq!(rep1.http_status, Some(200));
    assert_eq!(rep1.last_delivered_seq, 5);
    assert!(!rep1.dlq_enqueued);

    {
        let reqs = webhook.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let sig = reqs[0]
            .headers
            .get("x-trajectdb-signature")
            .expect("X-TrajectDB-Signature header present");
        assert!(sig.starts_with("sha256="));
        assert!(
            verify_webhook_signature(hmac_secret, &reqs[0].body, sig),
            "HMAC-SHA256 signature verification failed"
        );
        assert!(!verify_webhook_signature("wrong-secret", &reqs[0].body, sig));
        assert_eq!(
            reqs[0].headers.get("authorization").map(String::as_str),
            Some(bearer_secret)
        );
        assert!(reqs[0].headers.contains_key("x-trajectdb-delivery-id"));
        let body_json = json::parse(std::str::from_utf8(&reqs[0].body).unwrap()).unwrap();
        assert_eq!(
            body_json.get("record_count").and_then(|v| v.as_u64()),
            Some(5)
        );
    }

    let rep_dup = mgr
        .deliver_batch("wh-primary", &records, None)
        .expect("idempotent redeliver");
    assert_eq!(rep_dup.records_sent, 0);
    assert_eq!(rep_dup.skipped_already_delivered, 5);

    webhook.status_code.store(500, Ordering::Relaxed);
    let before_attempts = webhook.attempt_counter.load(Ordering::Relaxed);
    let batch2: Vec<CdcRecord> = (6..=8u64)
        .map(|seq| {
            let sp = make_test_span(
                "tenant_a",
                "org_a",
                "gpt-4o",
                "agent",
                SpanStatus::Error,
                1_760_000_000_000_000_000 + seq * 1_000_000,
                50.0,
                0.002,
                80,
                seq,
                "u1",
            );
            CdcRecord::from_span(seq, CdcOp::Insert, &sp)
        })
        .collect();
    let rep_fail = mgr
        .deliver_batch("wh-primary", &batch2, None)
        .expect("deliver against HTTP 500");
    assert!(!rep_fail.delivered);
    assert!(rep_fail.dlq_enqueued);
    assert_eq!(rep_fail.attempts, 3);
    assert_eq!(rep_fail.http_status, Some(500));
    assert_eq!(rep_fail.last_delivered_seq, 5);
    assert_eq!(
        webhook.attempt_counter.load(Ordering::Relaxed) - before_attempts,
        3
    );
    assert_eq!(mgr.dlq_for_sink("wh-primary").len(), 1);
    assert_eq!(mgr.dlq_for_sink("wh-primary")[0].records.len(), 3);

    let cat_path = tmp.path().join("cdc_catalog.tcdc");
    assert!(matches!(
        mgr.save_to_path(&cat_path, None),
        Err(DbError::PermissionDenied(_))
    ));
    mgr.save_to_path(&cat_path, Some(&keyring))
        .expect("save encrypted CDC catalog");
    assert_file_mode_0600(&cat_path);
    let disk_bytes = fs::read(&cat_path).unwrap();
    assert!(disk_bytes.starts_with(b"TCDC01"));
    let disk_str = String::from_utf8_lossy(&disk_bytes);
    assert!(!disk_str.contains(hmac_secret), "plaintext HMAC secret on disk!");
    assert!(
        !disk_str.contains(bearer_secret),
        "plaintext Bearer token on disk!"
    );

    let mut reloaded =
        CdcSinkManager::load_from_path(&cat_path, Some(&keyring)).expect("reload CDC catalog");
    assert_eq!(reloaded.dlq_for_sink("wh-primary").len(), 1);
    assert_eq!(reloaded.get_sink("wh-primary").unwrap().last_delivered_seq, 5);

    webhook.status_code.store(200, Ordering::Relaxed);
    let (ok_cnt, rem_cnt) = reloaded.replay_dlq("wh-primary", None).expect("replay DLQ");
    assert_eq!((ok_cnt, rem_cnt), (1, 0));
    assert!(reloaded.dlq_for_sink("wh-primary").is_empty());
    assert_eq!(reloaded.get_sink("wh-primary").unwrap().last_delivered_seq, 8);

    webhook.status_code.store(302, Ordering::Relaxed);
    let sp9 = make_test_span(
        "tenant_a",
        "org_a",
        "gpt-4o",
        "agent",
        SpanStatus::Ok,
        1_760_000_000_009_000_000,
        5.0,
        0.001,
        10,
        9,
        "u1",
    );
    let rep_redir = reloaded
        .deliver_batch(
            "wh-primary",
            &[CdcRecord::from_span(9, CdcOp::Insert, &sp9)],
            None,
        )
        .expect("redirect response handled");
    assert!(!rep_redir.delivered);
    assert_eq!(rep_redir.attempts, 1);
    assert_eq!(rep_redir.http_status, Some(302));
    assert!(rep_redir.dlq_enqueued);
}

#[test]
fn test_cdc_sink_live_kafka_produce_and_nats_publish() {
    let kafka = MockKafkaServer::spawn(MockKafkaState::default());
    let nats = MockNatsServer::spawn("CDC_OUT", None);

    let mut mgr = CdcSinkManager::new(100);
    mgr.register_sink(CdcSinkDef {
        sink_id: "cdc-kafka".into(),
        tenant_id: "tenant_cdc".into(),
        target: CdcSinkTarget::KafkaProduce {
            broker: kafka.addr_string(),
            topic: "cdc-spans".into(),
            partition: 0,
            acks: 1,
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 5_000,
            max_retries: 1,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 100,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    mgr.register_sink(CdcSinkDef {
        sink_id: "cdc-nats".into(),
        tenant_id: "tenant_cdc".into(),
        target: CdcSinkTarget::NatsPublish {
            addr: nats.addr_string(),
            subject: "cdc.spans.out".into(),
            jetstream_ack: true,
            auth_token: None,
            username: None,
            password: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 5_000,
            max_retries: 1,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 100,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let records: Vec<CdcRecord> = (1..=6u64)
        .map(|seq| {
            let sp = make_test_span(
                "tenant_cdc",
                "org_c",
                "claude-opus-4",
                "reviewer",
                SpanStatus::Ok,
                1_760_000_000_000_000_000 + seq * 1_000_000,
                33.0,
                0.01,
                500,
                seq,
                "u_cdc",
            );
            CdcRecord::from_span(seq, CdcOp::Insert, &sp)
        })
        .collect();

    let k_rep = mgr.deliver_batch("cdc-kafka", &records, None).unwrap();
    assert!(k_rep.delivered);
    assert_eq!(k_rep.records_sent, 6);
    assert_eq!(k_rep.last_delivered_seq, 6);

    let mut verify_k = KafkaWireClient::connect(
        &KafkaClientConfig {
            broker: kafka.addr_string(),
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let fetched = verify_k
        .fetch(&KafkaFetchRequest::new("cdc-spans", 0, 0))
        .unwrap();
    assert_eq!(fetched.records.len(), 6);
    assert_eq!(fetched.records[0].offset, 0);
    assert_eq!(fetched.records[5].offset, 5);
    let rec0_json =
        json::parse(std::str::from_utf8(fetched.records[0].value.as_ref().unwrap()).unwrap())
            .unwrap();
    assert_eq!(rec0_json.get("seq").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(rec0_json.get("op").and_then(|v| v.as_str()), Some("INSERT"));

    let n_rep = mgr.deliver_batch("cdc-nats", &records, None).unwrap();
    assert!(n_rep.delivered);
    assert_eq!(n_rep.records_sent, 6);
    assert_eq!(n_rep.last_delivered_seq, 6);

    let mut verify_n = NatsJetStreamClient::connect(
        &NatsClientConfig {
            addr: nats.addr_string(),
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let pulled = verify_n
        .jetstream_pull_batch("CDC_OUT", "verify-consumer", 5, 1_000_000_000, false)
        .unwrap();
    assert_eq!(pulled.len(), 1);
    let n_json = json::parse(std::str::from_utf8(&pulled[0].payload).unwrap()).unwrap();
    assert_eq!(n_json.get("record_count").and_then(|v| v.as_u64()), Some(6));
    assert_eq!(
        n_json.get("sink_id").and_then(|v| v.as_str()),
        Some("cdc-nats")
    );
}

#[test]
fn test_kafka_sasl_rejection_zstd_batch_and_otlp_payload_decoder() {
    use trajectdb::crypto::crc32c::crc32c;
    use trajectdb::streaming::kafka_nats::decode_stream_payload_to_spans;

    // 1. Wrong SASL PLAIN password must be rejected with PermissionDenied
    let server = MockKafkaServer::spawn(MockKafkaState {
        expected_sasl: Some(("svc_user".into(), "correct-pw".into())),
        ..Default::default()
    });
    let err = KafkaWireClient::connect(
        &KafkaClientConfig {
            broker: server.addr_string(),
            sasl_plain: Some(KafkaSaslPlain {
                username: "svc_user".into(),
                password: SecretString::new("wrong-pw"),
            }),
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .err()
    .expect("wrong SASL password must fail");
    assert!(matches!(err, DbError::PermissionDenied(_)));

    // 2. Zstd-compressed Kafka RecordBatch v2 (attributes codec = 4) + CRC32C verification
    let rec = KafkaProduceRecord {
        key: Some(b"zstd-key".to_vec()),
        value: Some(b"{\"name\":\"zstd-span\",\"model\":\"gpt-4o\"}".to_vec()),
        timestamp_ms: Some(1_760_000_000_000),
        headers: vec![],
    };
    let uncompressed = encode_record_batch_v2(77, &[rec]).unwrap();
    // Extract raw encoded records after 61-byte header, Zstd-compress them, rebuild v2 batch with codec=4
    let raw_records = &uncompressed[61..];
    let compressed = zstd::bulk::compress(raw_records, 3).unwrap();
    let mut crc_region = KafkaWireWriter::new();
    crc_region.write_i16(4); // compression = Zstd
    crc_region.write_i32(0); // lastOffsetDelta
    crc_region.write_i64(1_760_000_000_000);
    crc_region.write_i64(1_760_000_000_000);
    crc_region.write_i64(-1);
    crc_region.write_i16(-1);
    crc_region.write_i32(-1);
    crc_region.write_i32(1);
    crc_region.write_raw(&compressed);
    let crc_bytes = crc_region.into_bytes();
    let checksum = crc32c(&crc_bytes);
    let mut zbatch = KafkaWireWriter::new();
    zbatch.write_i64(77);
    zbatch.write_i32((9 + crc_bytes.len()) as i32);
    zbatch.write_i32(0);
    zbatch.write_i8(2);
    zbatch.write_u32(checksum);
    zbatch.write_raw(&crc_bytes);

    let decoded = decode_record_batches(zbatch.as_slice()).expect("decode Zstd RecordBatch v2");
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].offset, 77);
    assert_eq!(decoded[0].key.as_deref(), Some(b"zstd-key".as_slice()));

    // 3. OTLP JSON payload auto-detection + mandatory tenant override
    let otlp_json = br#"{
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "otlp-agent"}}]},
            "scopeSpans": [{
                "spans": [{
                    "traceId": "0102030405060708090a0b0c0d0e0f10",
                    "spanId": "0102030405060708",
                    "name": "chat gpt-4o",
                    "startTimeUnixNano": "1760000000000000000",
                    "endTimeUnixNano": "1760000000050000000",
                    "attributes": [
                        {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o"}},
                        {"key": "tenant_id", "value": {"stringValue": "spoofed_attacker_tenant"}}
                    ]
                }]
            }]
        }]
    }"#;
    let spans = decode_stream_payload_to_spans(
        otlp_json,
        PayloadFormat::Auto,
        "enforced_tenant",
        Some("enforced_org"),
    )
    .expect("decode OTLP JSON");
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].tenant_scope(), "enforced_tenant");
    assert_eq!(
        spans[0].attributes.get("org_id").and_then(|v| v.as_str()),
        Some("enforced_org")
    );
}

#[test]
fn test_nats_auth_rejection_and_injection_defense() {
    let server = MockNatsServer::spawn("SEC", Some("expected-tok"));

    // Wrong token rejected cleanly by server -ERR
    let err = NatsJetStreamClient::connect(
        &NatsClientConfig {
            addr: server.addr_string(),
            auth_token: Some(SecretString::new("wrong-tok")),
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .err()
    .expect("wrong NATS auth_token must fail");
    assert!(matches!(err, DbError::Http(_) | DbError::Io(_)));

    // CRLF / space subject input validation rejected client-side BEFORE writing wire bytes
    let mut client = NatsJetStreamClient::connect(
        &NatsClientConfig {
            addr: server.addr_string(),
            auth_token: Some(SecretString::new("expected-tok")),
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(matches!(
        client.publish("bad\r\nSUB > 99", None, b"x"),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.publish("bad subject", None, b"x"),
        Err(DbError::InvalidArgument(_))
    ));
}

#[test]
fn test_incremental_mv_where_filters_timeseries_and_concurrent_ingest() {
    let engine = Arc::new(IncrementalRollupEngine::new());
    let bucket_ns = 60_000_000_000u64;
    let base_ns = 1_760_000_000_000_000_000u64 - (1_760_000_000_000_000_000u64 % bucket_ns);

    engine
        .create_view(RollupViewDef {
            name: "slow_errors_only".into(),
            tenant_id: "tenant_conc".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["model".into()],
            where_filters: vec![
                RollupFilter::Eq {
                    field: "status".into(),
                    value: "ERROR".into(),
                },
                RollupFilter::Gte {
                    field: "duration_ms".into(),
                    value: 100.0,
                },
            ],
            metrics: vec![
                RollupMetricSpec::count(),
                RollupMetricSpec::sum("cost_usd"),
            ],
            max_groups_per_view: 1_000,
            created_ns: now_unix_nanos(),
        })
        .unwrap();

    // 4 threads concurrently ingesting 400 spans each (half filtered out by where_filters)
    let mut handles = Vec::new();
    for tid in 0..4u64 {
        let eng = Arc::clone(&engine);
        handles.push(thread::spawn(move || {
            let mut batch = Vec::with_capacity(400);
            for i in 0..400u64 {
                let is_err = (i % 2) == 0;
                let dur = if (i % 4) == 0 { 150.0 } else { 50.0 };
                // Only i % 4 == 0 satisfies BOTH status == ERROR AND duration_ms >= 100.0 (100/thread)
                batch.push(make_test_span(
                    "tenant_conc",
                    "org_c",
                    if tid % 2 == 0 { "gpt-4o" } else { "claude-sonnet-4" },
                    "worker",
                    if is_err { SpanStatus::Error } else { SpanStatus::Ok },
                    base_ns + (i % 4) * bucket_ns,
                    dur,
                    0.01,
                    10,
                    tid * 1000 + i,
                    "u",
                ));
            }
            eng.ingest_batch(&batch).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let ts = engine
        .query_rollup_ex(&RollupQueryRequest {
            view_name: "slow_errors_only".into(),
            tenant_id: "tenant_conc".into(),
            time_range: None,
            filters: vec![],
            group_by: None,
            preserve_time_buckets: true,
            quantiles: vec![0.50],
        })
        .unwrap();
    let total_count: u64 = ts.rows.iter().map(|r| r.count("count").unwrap()).sum();
    assert_eq!(total_count, 400); // 100 matching spans * 4 threads
    assert!(ts.rows.iter().all(|r| r.time_bucket_ns.is_some()));

    assert!(engine.drop_view("slow_errors_only", "tenant_conc").unwrap());
    assert!(matches!(
        engine.query_rollup("slow_errors_only", "tenant_conc", None, &[]),
        Err(DbError::NotFound(_))
    ));
}

#[test]
fn test_existing_event_bus_and_trigger_def_preserved() {
    use trajectdb::streaming::{EventBus, TriggerDef};

    let bus = EventBus::new(128);
    let e1 = bus.publish("alerts", r#"{"severity":"high"}"#.into());
    let e2 = bus.publish("metrics", r#"{"ok":true}"#.into());
    assert_eq!(e1.seq_id, 1);
    assert_eq!(e2.seq_id, 2);
    let polled = bus.poll(Some("alerts"), 0, 10);
    assert_eq!(polled.len(), 1);
    assert_eq!(polled[0].channel, "alerts");

    let trig = TriggerDef {
        trigger_name: "err_alert".into(),
        table_name: "spans".into(),
        field_name: "status".into(),
        expected_value: "ERROR".into(),
        notify_channel: "alerts".into(),
        created_ns: now_unix_nanos(),
    };
    let bin = trig.encode_bin();
    let dec = TriggerDef::decode_bin(&bin).unwrap();
    assert_eq!(dec.trigger_name, "err_alert");
    assert_eq!(dec.notify_channel, "alerts");
}

#[test]
fn test_numeric_delivery_uses_bare_bound_tenant() {
    let kafka = MockKafkaServer::spawn(MockKafkaState::default());
    let mut manager = CdcSinkManager::new(10);
    let tenant = 9_007_199_254_740_993_i64;
    manager.register_sink(CdcSinkDef {
        sink_id: "numeric".into(),
        tenant_id: tenant.to_string(),
        target: CdcSinkTarget::KafkaProduce {
            broker: kafka.addr_string(),
            topic: "cdc-spans".into(),
            partition: 0,
            acks: 1,
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 5_000,
            max_retries: 1,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 10,
        enabled: true,
        created_ns: now_unix_nanos(),
    }).unwrap();

    let tmp = TempDir::new("numeric_cdc");
    let db = TrajectDb::open(DbConfig::new(tmp.path())).unwrap();
    db.query("CREATE ROLE source_writer").unwrap();
    db.query("GRANT WRITE ON spans TO source_writer").unwrap();
    db.query(&format!(
        "CREATE POLICY source_scope ON spans FOR source_writer USING (tenant_id = '{tenant}')"
    )).unwrap();
    let mut span = Span::default();
    span.attributes.insert("project_id".into(), JsonValue::String("project-19".into()));
    span.attributes.insert("tenant_id".into(), JsonValue::Int(tenant));
    db.validate_span_write_scope(std::slice::from_mut(&mut span), Some("source_writer")).unwrap();
    let record = CdcRecord::from_span(1, CdcOp::Insert, &span);
    let report = manager.deliver_batch("numeric", &[record], None).unwrap();
    assert_eq!(report.records_sent, 1);
    assert_eq!(report.last_delivered_seq, 1);
    assert!(report.delivered);
}
