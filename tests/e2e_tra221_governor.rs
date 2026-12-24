//! TRA-221: PGwire and Arrow Flight SQL reads must take a permit from the same process-wide
//! query governor as HTTP and ClickHouse TCP, using the lane of the SQL that actually runs.
//!
//! The non-ignored tests below speak the wire protocols directly (no Python), use the default
//! governor caps, hold permits instead of setting env caps, and never wait out the 45 s
//! governor timeout, so they run in CI (`cargo nextest run --all-targets`).
//! Their exact counter deltas rely on the process-wide governor seeing no other traffic: CI's
//! nextest runs each test in its own process, and under plain `cargo test` they take TRA-216's
//! `GOV_TEST_LOCK`, which serializes them only with the other permit-holding governor tests.
//!
//! `cancel_timeout_and_release` serves PGwire from governors the test owns, with a short wait
//! timeout, so it needs neither the lock nor the 45 s timeout.
//!
//! The ignored test drives real Python clients and waits for the real 45 s timeout:
//! TRAJECTDB_MAX_CONCURRENT_QUERIES=2 TRAJECTDB_MAX_HEAVY_CONCURRENT_QUERIES=1 \
//! TRAJECTDB_TEST_PYTHON=/path/to/python \
//! cargo test --test suite_query e2e_tra221_governor::cancel_timeout_and_release_python_clients -- --ignored
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::thread;
use std::time::{Duration, Instant};
use arrow_array::{RecordBatch, StringArray};
use arrow_ipc::writer::{DictionaryTracker, IpcDataGenerator, IpcWriteOptions};
use arrow_schema::{DataType, Field, Schema};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::{AuthenticatedPrincipal, DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::query::executor::set_exact_matches_test_pause_ms;
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
use trajectdb::server::grpc::{
    FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ, FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
    FLIGHT_SQL_CMD_STATEMENT_QUERY, GrpcServerConfig, spawn_grpc_server,
};
use trajectdb::server::http::{HttpRequest, spawn_server};
use trajectdb::server::pgwire::{
    PgWireConfig, PgWireHandle, spawn_pgwire_server, spawn_pgwire_server_with_config,
};
use trajectdb::server::routes::handle_request;
use trajectdb::server::{
    DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT, QueryConcurrencyGovernor, QueryGovernorSnapshot,
    QueryLane, QueryPermit, global_query_governor,
};

const HEAVY: &str = "SELECT count(*) FROM spans WHERE input_text ILIKE '%x%'";
const FAST: &str = "SELECT count(*) FROM spans";

fn seeded_db(tag: &str) -> (PathBuf, TrajectDb) {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra221_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    db.ingest_spans(vec![Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "tra221-span".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_001_000_000,
        output_text: "x marks the spot".into(),
        ..Span::default()
    }])
    .expect("ingest span");
    (dir, db)
}

fn admin_principal() -> AuthenticatedPrincipal {
    AuthenticatedPrincipal {
        actor: "test".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec!["*".into()],
        unscoped_single_tenant: true,
        auth_method: "anonymous",
        forwarding_credential: None,
    }
}

/// Hold every heavy permit the process-wide governor grants.
fn hold_all_heavy_permits() -> Vec<QueryPermit<'static>> {
    let gov = global_query_governor();
    let mut held = Vec::new();
    while let Some(permit) = gov.try_acquire_lane(QueryLane::Heavy) {
        held.push(permit);
    }
    held
}

fn wait_for(what: &str, cond: impl Fn(&QueryGovernorSnapshot) -> bool) -> QueryGovernorSnapshot {
    let start = Instant::now();
    loop {
        let snap = global_query_governor().snapshot();
        if cond(&snap) {
            return snap;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}: {snap:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Exactly one permit was granted, on `lane` only, it was returned, and nothing was rejected.
fn assert_one_permit(
    before: &QueryGovernorSnapshot,
    after: &QueryGovernorSnapshot,
    lane: QueryLane,
    what: &str,
) {
    let (lane_delta, other_delta) = match lane {
        QueryLane::Heavy => (
            after.heavy_acquired_total - before.heavy_acquired_total,
            after.fast_acquired_total - before.fast_acquired_total,
        ),
        QueryLane::Fast => (
            after.fast_acquired_total - before.fast_acquired_total,
            after.heavy_acquired_total - before.heavy_acquired_total,
        ),
    };
    assert_eq!(
        (lane_delta, other_delta),
        (1, 0),
        "{what}: exactly one {lane:?} permit and none on the other lane ({before:?} -> {after:?})"
    );
    assert_eq!(
        after.acquired_total - before.acquired_total,
        1,
        "{what}: acquired_total must rise by exactly 1"
    );
    assert_eq!(
        after.rejected_total, before.rejected_total,
        "{what}: nothing may be rejected"
    );
    assert_eq!(
        (after.active, after.waiting),
        (0, 0),
        "{what}: the permit must be returned"
    );
}

// ── Minimal PGwire v3 client (simple query protocol + CancelRequest) ─────────────────────────

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pg message header");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pg message body");
    }
    (hdr[0], body)
}

/// (SQLSTATE, message) of an ErrorResponse body.
fn pg_error(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let field = body[i];
        i += 1;
        let end = body[i..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
        i += end + 1;
    }
    (code, msg)
}

struct PgSession {
    stream: TcpStream,
    pid: u32,
    secret: u32,
}

impl PgSession {
    fn connect(addr: &str) -> Self {
        let mut stream = TcpStream::connect(addr).expect("connect pgwire");
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut startup = Vec::new();
        startup.extend_from_slice(&196_608u32.to_be_bytes());
        startup.extend_from_slice(b"user\0default\0database\0default\0\0");
        stream
            .write_all(&((startup.len() + 4) as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&startup).unwrap();
        stream.flush().unwrap();
        let mut pid = 0u32;
        let mut secret = 0u32;
        loop {
            let (tag, body) = pg_read_msg(&mut stream);
            match tag {
                b'K' if body.len() >= 8 => {
                    pid = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    secret = u32::from_be_bytes(body[4..8].try_into().unwrap());
                }
                b'E' => panic!("PGwire startup failed: {:?}", pg_error(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        assert!(pid != 0 && secret != 0, "PGwire sent no BackendKeyData");
        Self { stream, pid, secret }
    }

    /// Run one simple-protocol query. Ok(number of DataRows) or Err((SQLSTATE, message)).
    fn simple(&mut self, sql: &str) -> Result<usize, (String, String)> {
        let mut msg = sql.as_bytes().to_vec();
        msg.push(0);
        self.stream.write_all(b"Q").unwrap();
        self.stream
            .write_all(&((msg.len() + 4) as u32).to_be_bytes())
            .unwrap();
        self.stream.write_all(&msg).unwrap();
        self.stream.flush().unwrap();
        let mut rows = 0usize;
        let mut err = None;
        loop {
            let (tag, body) = pg_read_msg(&mut self.stream);
            match tag {
                b'D' => rows += 1,
                b'E' => err = Some(pg_error(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }

    fn send(&mut self, tag: u8, body: &[u8]) {
        self.stream.write_all(&[tag]).unwrap();
        self.stream
            .write_all(&((body.len() + 4) as u32).to_be_bytes())
            .unwrap();
        self.stream.write_all(body).unwrap();
    }

    /// Run one statement through the extended query protocol (Parse, Bind, Execute, Sync) with
    /// text parameters announced as OID 25. Ok(number of DataRows) or Err((SQLSTATE, message)).
    fn extended(&mut self, sql: &str, params: &[&str]) -> Result<usize, (String, String)> {
        let mut parse = vec![0u8]; // unnamed statement
        parse.extend_from_slice(sql.as_bytes());
        parse.extend_from_slice(&[0]);
        parse.extend_from_slice(&(params.len() as u16).to_be_bytes());
        for _ in params {
            parse.extend_from_slice(&25u32.to_be_bytes());
        }
        let mut bind = vec![0u8, 0u8]; // unnamed portal, unnamed statement
        bind.extend_from_slice(&0u16.to_be_bytes()); // every parameter in text format
        bind.extend_from_slice(&(params.len() as u16).to_be_bytes());
        for p in params {
            bind.extend_from_slice(&(p.len() as i32).to_be_bytes());
            bind.extend_from_slice(p.as_bytes());
        }
        bind.extend_from_slice(&0u16.to_be_bytes()); // text results
        let mut execute = vec![0u8]; // unnamed portal
        execute.extend_from_slice(&0u32.to_be_bytes()); // no row limit
        self.send(b'P', &parse);
        self.send(b'B', &bind);
        self.send(b'E', &execute);
        self.send(b'S', &[]);
        self.stream.flush().unwrap();
        let mut rows = 0usize;
        let mut err = None;
        loop {
            let (tag, body) = pg_read_msg(&mut self.stream);
            match tag {
                b'D' => rows += 1,
                b'E' if err.is_none() => err = Some(pg_error(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        match err {
            Some(e) => Err(e),
            None => Ok(rows),
        }
    }
}

fn pg_cancel(addr: &str, pid: u32, secret: u32) {
    let mut s = TcpStream::connect(addr).expect("connect pgwire for CancelRequest");
    let mut msg = Vec::with_capacity(16);
    msg.extend_from_slice(&16u32.to_be_bytes());
    msg.extend_from_slice(&80_877_102u32.to_be_bytes());
    msg.extend_from_slice(&pid.to_be_bytes());
    msg.extend_from_slice(&secret.to_be_bytes());
    s.write_all(&msg).unwrap();
    s.flush().unwrap();
}

// ── Minimal gRPC-over-HTTP/2 client for one Flight SQL GetFlightInfo call ────────────────────

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

fn h2_write_frame(s: &mut TcpStream, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    s.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
}

/// None on EOF or read timeout.
fn h2_read_frame(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload).ok()?;
    }
    Some((hdr[3], hdr[4], sid, payload))
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (data[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn hpack_decode_string(data: &[u8], pos: &mut usize) -> Option<String> {
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        return None;
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec()).ok()?;
    *pos += len;
    Some(s)
}

/// Decodes the literal-name header fields this server emits (enough for `grpc-status`).
fn decode_response_headers(data: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            if hpack_decode_int(data, &mut pos, 7).is_none() {
                break;
            }
            continue;
        }
        let prefix_bits = if (b & 0x40) != 0 { 6 } else { 4 };
        let Some(idx) = hpack_decode_int(data, &mut pos, prefix_bits) else {
            break;
        };
        let name = if idx == 0 {
            hpack_decode_string(data, &mut pos).unwrap_or_default()
        } else {
            String::new()
        };
        let val = hpack_decode_string(data, &mut pos).unwrap_or_default();
        if !name.is_empty() {
            out.insert(name.to_ascii_lowercase(), val);
        }
    }
}

/// One unary gRPC call on a fresh connection. Returns (grpc-status, grpc-message, response
/// messages); grpc-status 99 means no status arrived before `read_timeout`.
fn grpc_unary(
    addr: &str,
    path: &str,
    msg: &[u8],
    read_timeout: Duration,
) -> (u32, String, Vec<Vec<u8>>) {
    grpc_call(addr, path, &[msg.to_vec()], read_timeout)
}

/// One gRPC call on a fresh connection that sends `msgs` as one request stream (all in one DATA
/// frame). Returns (grpc-status, grpc-message, response messages); grpc-status 99 means no
/// status arrived before `read_timeout`.
fn grpc_call(
    addr: &str,
    path: &str,
    msgs: &[Vec<u8>],
    read_timeout: Duration,
) -> (u32, String, Vec<Vec<u8>>) {
    let mut framed = Vec::new();
    for msg in msgs {
        framed.push(0);
        framed.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        framed.extend_from_slice(msg);
    }

    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(read_timeout)).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]);
    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(&mut hdrs, ":path", path);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs);
    h2_write_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &framed);
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut data = Vec::new();
    while let Some((ftype, flags, sid, payload)) = h2_read_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            s.flush().unwrap();
        } else if sid == 1 && ftype == FRAME_HEADERS {
            decode_response_headers(&payload, &mut resp_hdrs);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        } else if sid == 1 && ftype == FRAME_DATA {
            data.extend_from_slice(&payload);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        }
    }
    let status = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(99);
    let message = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= data.len() {
        let len = u32::from_be_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + len > data.len() {
            break;
        }
        msgs.push(data[pos + 5..pos + 5 + len].to_vec());
        pos += 5 + len;
    }
    (status, message, msgs)
}

/// Flight `GetFlightInfo` for a Flight SQL command `Any { type_url, value: cmd }`. Returns
/// (grpc-status, grpc-message); grpc-status 99 means no status arrived before `read_timeout`.
fn flight_get_info(addr: &str, type_url: &str, cmd: &[u8], read_timeout: Duration) -> (u32, String) {
    let mut any = ProtoWriter::new();
    any.write_string(1, type_url);
    any.write_bytes(2, cmd);
    let mut desc = ProtoWriter::new();
    desc.write_varint(1, 2); // FlightDescriptor.DescriptorType::CMD
    desc.write_bytes(2, &any.into_bytes());
    let (status, message, _) = grpc_unary(
        addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &desc.into_bytes(),
        read_timeout,
    );
    (status, message)
}

/// Flight SQL `GetFlightInfo(CommandStatementQuery { query: sql })`. Returns (grpc-status,
/// grpc-message); grpc-status 99 means no status arrived before `read_timeout`.
fn flight_statement_get_info(addr: &str, sql: &str, read_timeout: Duration) -> (u32, String) {
    let mut cmd = ProtoWriter::new();
    cmd.write_string(1, sql);
    flight_get_info(addr, FLIGHT_SQL_CMD_STATEMENT_QUERY, &cmd.into_bytes(), read_timeout)
}

/// The first length-delimited field `field` of a protobuf message, or empty.
fn proto_bytes_field(msg: &[u8], field: u32) -> Vec<u8> {
    let mut r = ProtoReader::new(msg);
    while let Some((f, w)) = r.read_tag().expect("protobuf tag") {
        if f == field && w == WireType::LengthDelimited {
            return r.read_bytes().expect("protobuf bytes").to_vec();
        }
        r.skip(w).expect("protobuf skip");
    }
    Vec::new()
}

/// Flight SQL `DoAction(CreatePreparedStatement { query: sql })`; returns the statement handle.
fn flight_create_prepared_statement(addr: &str, sql: &str) -> Vec<u8> {
    let mut req = ProtoWriter::new();
    req.write_string(1, sql);
    let mut any = ProtoWriter::new();
    any.write_string(1, FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ);
    any.write_bytes(2, &req.into_bytes());
    let mut action = ProtoWriter::new();
    action.write_string(1, "CreatePreparedStatement");
    action.write_bytes(2, &any.into_bytes());
    let (status, msg, results) = grpc_unary(
        addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &action.into_bytes(),
        Duration::from_secs(10),
    );
    assert_eq!(status, 0, "CreatePreparedStatement failed: {msg}");
    let result = results.first().expect("DoAction returned no Result message");
    // Result.body = Any { value = ActionCreatePreparedStatementResult { handle = 1 } }
    let body = proto_bytes_field(result, 1);
    let value = proto_bytes_field(&body, 2);
    let handle = proto_bytes_field(&value, 1);
    assert!(!handle.is_empty(), "CreatePreparedStatement returned no handle");
    handle
}

/// Flight `DoPut` request messages that send `batch` for the Flight SQL command
/// `Any { type_url, value: cmd }`, framed as stock Arrow Flight clients frame them: the
/// descriptor and IPC schema first, then the record batch with `data_body` on field 1000 and
/// buffers aligned to 8 bytes.
fn flight_doput_messages(
    type_url: &str,
    cmd: &[u8],
    schema: &Schema,
    batch: &RecordBatch,
) -> Vec<Vec<u8>> {
    let mut any = ProtoWriter::new();
    any.write_string(1, type_url);
    any.write_bytes(2, cmd);
    let mut desc = ProtoWriter::new();
    desc.write_varint(1, 2); // FlightDescriptor.DescriptorType::CMD
    desc.write_bytes(2, &any.into_bytes());

    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::try_new(8, false, arrow_ipc::MetadataVersion::V5).unwrap();
    let schema_enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    let mut first = ProtoWriter::new();
    first.write_message(1, &desc.into_bytes());
    first.write_bytes(2, &schema_enc.ipc_message);
    let mut out = vec![first.into_bytes()];

    let mut write_ctx = Default::default();
    let (dicts, batch_enc) = ipc_gen
        .encode(batch, &mut tracker, &opts, &mut write_ctx)
        .unwrap();
    assert!(dicts.is_empty(), "a Utf8 parameter batch has no dictionaries");
    let mut data = ProtoWriter::new();
    data.write_bytes(2, &batch_enc.ipc_message);
    data.write_bytes(1000, &batch_enc.arrow_data);
    out.push(data.into_bytes());
    out
}

// ── Tests ─────────────────────────────────────────────────────────────────────────────────────

/// Checks 1, 2 (statement) and 5: each external SQL path takes exactly one permit on the lane
/// of the SQL it runs, and PGwire catalog/SHOW shortcuts take none.
#[test]
fn test_tra221_every_wire_path_takes_exactly_one_permit() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (dir, db) = seeded_db("permits");
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
        .expect("spawn grpc");
    let gov = global_query_governor();
    let mut session = PgSession::connect(&pg.addr);

    let before = gov.snapshot();
    assert_eq!(session.simple("SHOW server_version"), Ok(1));
    let after = gov.snapshot();
    assert_eq!(
        after.acquired_total, before.acquired_total,
        "PGwire SHOW must not take a permit"
    );

    let before = gov.snapshot();
    assert_eq!(session.simple(HEAVY), Ok(1), "PGwire heavy query");
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Heavy, "PGwire simple ILIKE");

    let before = gov.snapshot();
    assert_eq!(session.simple(FAST), Ok(1), "PGwire fast query");
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Fast, "PGwire simple count(*)");

    let before = gov.snapshot();
    let (status, msg) = flight_statement_get_info(&grpc.addr, HEAVY, Duration::from_secs(10));
    assert_eq!(status, 0, "Flight SQL GetFlightInfo failed: {msg}");
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Heavy, "Flight SQL StatementQuery");

    // HTTP and ClickHouse TCP keep exactly one permit each (no double count).
    let before = gov.snapshot();
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/query".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: format!(r#"{{"query":"{HEAVY}"}}"#).into_bytes(),
        },
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Heavy, "HTTP /api/v1/query");

    let before = gov.snapshot();
    let ch = LocalDbClickHouseHandler::new(db.clone());
    let res = ch
        .execute_query(HEAVY, &admin_principal())
        .expect("ClickHouse TCP handler query");
    assert_eq!(res.rows.len(), 1);
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Heavy, "ClickHouse TCP handler");

    drop(session);
    pg.stop();
    grpc.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Check 3 without the 45 s timeout: with every heavy permit held, a PGwire heavy query queues
/// on the heavy lane, and a PG CancelRequest ends that queued wait with 57014 without counting
/// a rejection.
#[test]
fn test_tra221_queued_pgwire_query_on_held_heavy_lane_honours_cancel() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (dir, db) = seeded_db("held");
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    let gov = global_query_governor();

    let held = hold_all_heavy_permits();
    assert_eq!(
        held.len(),
        gov.max_heavy_concurrent(),
        "test must hold every heavy permit"
    );
    let base = gov.snapshot();

    // A queued PGwire query honours CancelRequest and is not charged as a timeout rejection.
    let cancel_session = PgSession::connect(&pg.addr);
    let (pid, secret) = (cancel_session.pid, cancel_session.secret);
    let cancelled = thread::spawn(move || {
        let mut session = cancel_session;
        session.simple(HEAVY)
    });
    wait_for("the PGwire query to queue on the heavy lane", |s| {
        s.heavy_waiting == base.heavy_waiting + 1
    });
    pg_cancel(&pg.addr, pid, secret);
    let res = cancelled.join().unwrap();
    assert_eq!(res.map_err(|(code, _)| code), Err("57014".to_string()));
    let after_cancel = wait_for("the cancelled PGwire query to leave the queue", |s| {
        s.heavy_waiting == base.heavy_waiting
    });
    assert_eq!(after_cancel.heavy_rejected_total, base.heavy_rejected_total);
    assert_eq!(after_cancel.heavy_acquired_total, base.heavy_acquired_total);

    drop(held);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Resets the process-wide exact `WHERE MATCHES` scan pause, also when a test panics.
struct ExactMatchesPause;

impl ExactMatchesPause {
    fn set(ms: u64) -> Self {
        set_exact_matches_test_pause_ms(ms);
        Self
    }
}

impl Drop for ExactMatchesPause {
    fn drop(&mut self) {
        set_exact_matches_test_pause_ms(0);
    }
}

/// TRA-229 acceptance 5: a PG CancelRequest that arrives while the query runs in the engine,
/// after it took its governor permit, returns 57014. The exact `WHERE MATCHES` scan is held in
/// its test pause, which checks the query's cancel flag every 50 ms, so the scan cannot finish
/// before the cancel; without the cancel it would return rows after 15 s. It lives in this file
/// because it observes the process-wide governor and takes TRA-216's `GOV_TEST_LOCK`.
#[test]
fn test_tra229_pgwire_cancel_during_engine_scan_returns_57014() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra229_cancel_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.auto_sketch_embeddings = false;
        TrajectDb::open(cfg).expect("open db")
    };
    {
        let db = open();
        let spans: Vec<Span> = (0..200u64)
            .map(|i| Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: format!("tra229-scan-{i}"),
                start_ns: 1_700_000_000_000_000_000 + i * 1_000,
                end_ns: 1_700_000_000_000_000_500 + i * 1_000,
                output_text: format!("commonhit row {i}"),
                ..Span::default()
            })
            .collect();
        db.ingest_spans(spans).expect("ingest spans");
        db.flush().expect("flush");
    }
    // Remove the completeness stamp so reopening over the saved full-text index runs the exact engine scan.
    let _ = std::fs::remove_file(dir.join("indexes").join("fulltext_complete.version"));
    let db = open();
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    let gov = global_query_governor();
    let pause = ExactMatchesPause::set(15_000);

    let base = gov.snapshot();
    let session = PgSession::connect(&pg.addr);
    let (pid, secret) = (session.pid, session.secret);
    let started = Instant::now();
    let scan = thread::spawn(move || {
        let mut session = session;
        session.simple("SELECT trace_id FROM spans WHERE MATCHES 'commonhit' LIMIT 20")
    });
    // Holding a permit means the query left the governor queue and is running in the engine.
    wait_for("the PGwire scan to take its governor permit", |s| {
        s.acquired_total > base.acquired_total && s.active > base.active
    });
    // Let the scan reach its pause before cancelling, as the TRA-337 tests do.
    thread::sleep(Duration::from_millis(250));
    pg_cancel(&pg.addr, pid, secret);
    let res = scan.join().unwrap();
    let elapsed = started.elapsed();
    drop(pause);
    assert_eq!(
        res.map_err(|(code, _)| code),
        Err("57014".to_string()),
        "a CancelRequest during the engine scan must return query_canceled"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "the scan must end on the cancel, not on its 15 s pause ({elapsed:?})"
    );
    let after = wait_for("the cancelled scan to return its permit", |s| {
        s.active == base.active
    });
    assert_eq!(
        after.rejected_total, base.rejected_total,
        "a cancelled running query is not a governor rejection"
    );

    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Checks 1 and 2 on the paths the first test does not cover: a PGwire extended-protocol
/// statement (Parse/Bind/Execute), a Flight SQL prepared statement whose SQL contains ILIKE, and
/// one whose ILIKE pattern is a parameter bound through DoPut each take exactly one permit, on
/// the lane of the SQL that runs, when executed.
#[test]
fn test_tra221_extended_protocol_and_flight_prepared_statement_take_one_permit() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (dir, db) = seeded_db("prepared");
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
        .expect("spawn grpc");
    let gov = global_query_governor();
    let mut session = PgSession::connect(&pg.addr);

    let before = gov.snapshot();
    assert_eq!(
        session.extended("SELECT count(*) FROM spans WHERE input_text ILIKE $1", &["%x%"]),
        Ok(1),
        "PGwire extended heavy query"
    );
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Heavy, "PGwire extended ILIKE");

    let before = gov.snapshot();
    assert_eq!(session.extended(FAST, &[]), Ok(1), "PGwire extended fast query");
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Fast, "PGwire extended count(*)");

    // Preparing may run a LIMIT 0 schema probe under its own permit; count only the execution.
    let handle = flight_create_prepared_statement(&grpc.addr, HEAVY);
    let mut cmd = ProtoWriter::new();
    cmd.write_bytes(1, &handle);
    let before = gov.snapshot();
    let (status, msg) = flight_get_info(
        &grpc.addr,
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
        &cmd.into_bytes(),
        Duration::from_secs(10),
    );
    assert_eq!(status, 0, "Flight SQL prepared GetFlightInfo failed: {msg}");
    assert_one_permit(&before, &gov.snapshot(), QueryLane::Heavy, "Flight SQL prepared statement");

    // A prepared statement whose ILIKE pattern is a parameter bound through DoPut: executing the
    // bound SQL takes exactly one heavy permit.
    let param_handle = flight_create_prepared_statement(
        &grpc.addr,
        "SELECT count(*) FROM spans WHERE input_text ILIKE ?",
    );
    let mut param_cmd = ProtoWriter::new();
    param_cmd.write_bytes(1, &param_handle);
    let param_cmd = param_cmd.into_bytes();
    let param_schema = Schema::new(vec![Field::new("p1", DataType::Utf8, false)]);
    let param_batch = RecordBatch::try_new(
        Arc::new(param_schema.clone()),
        vec![Arc::new(StringArray::from(vec!["%x%"]))],
    )
    .unwrap();
    let (status, msg, _) = grpc_call(
        &grpc.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &flight_doput_messages(
            FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
            &param_cmd,
            &param_schema,
            &param_batch,
        ),
        Duration::from_secs(10),
    );
    assert_eq!(status, 0, "Flight SQL DoPut parameter bind failed: {msg}");
    let before = gov.snapshot();
    let (status, msg) = flight_get_info(
        &grpc.addr,
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
        &param_cmd,
        Duration::from_secs(10),
    );
    assert_eq!(status, 0, "Flight SQL prepared GetFlightInfo with a bound ILIKE failed: {msg}");
    assert_one_permit(
        &before,
        &gov.snapshot(),
        QueryLane::Heavy,
        "Flight SQL prepared statement with a DoPut-bound ILIKE pattern",
    );

    drop(session);
    pg.stop();
    grpc.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Check 3 without the 45 s timeout. With every heavy permit held, a Flight and a PGwire heavy
/// query queue on the heavy lane. Once the heavy waiter cap is full, one more Flight heavy query
/// (a worker of the bounded gRPC pool) is refused at once with RESOURCE_EXHAUSTED and counted in
/// heavy_rejected_total, while one more PGwire heavy query (its own session thread) queues past
/// the cap without being counted. Releasing the held permits lets every queued query finish.
#[test]
fn test_tra221_queued_queries_finish_on_release_and_flight_rejects_at_waiter_cap() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let (dir, db) = seeded_db("queue");
    let pg = spawn_pgwire_server(db.clone(), "127.0.0.1:0").expect("spawn pgwire");
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
        .expect("spawn grpc");
    let gov = global_query_governor();
    let max_heavy = gov.max_heavy_concurrent();
    assert!(
        max_heavy >= 2,
        "needs a heavy cap of at least 2 (default {}), got {max_heavy}",
        trajectdb::server::DEFAULT_MAX_HEAVY_CONCURRENT_QUERIES
    );

    let held = hold_all_heavy_permits();
    assert_eq!(held.len(), max_heavy, "test must hold every heavy permit");
    let base = gov.snapshot();
    assert_eq!(base.heavy_waiting, 0, "no other heavy query may be queued: {base:?}");

    // A Flight heavy query queues on the held heavy lane.
    let grpc_addr = grpc.addr.clone();
    let queued_flight = thread::spawn(move || {
        flight_statement_get_info(&grpc_addr, HEAVY, Duration::from_secs(30))
    });
    wait_for("the Flight query to queue on the heavy lane", |s| {
        s.heavy_waiting == 1
    });

    // A PGwire heavy query queues behind it.
    let pg_session = PgSession::connect(&pg.addr);
    let queued_pg = thread::spawn(move || {
        let mut session = pg_session;
        session.simple(HEAVY)
    });
    wait_for("the PGwire query to queue on the heavy lane", |s| {
        s.heavy_waiting == 2
    });

    // Fill the rest of the heavy waiter cap with in-process waiters.
    let fillers: Vec<_> = (2..max_heavy)
        .map(|_| {
            thread::spawn(|| {
                global_query_governor()
                    .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(30))
                    .is_some()
            })
        })
        .collect();
    wait_for("the heavy waiter cap to fill", |s| s.heavy_waiting == max_heavy);

    // At the waiter cap, one more Flight heavy query is refused at once, not after 45 s.
    let before = gov.snapshot();
    let (status, msg) = flight_statement_get_info(&grpc.addr, HEAVY, Duration::from_secs(10));
    assert_eq!(
        status, 8,
        "a Flight heavy query at the waiter cap must get RESOURCE_EXHAUSTED: {msg}"
    );
    assert!(msg.contains("too many simultaneous queries"), "grpc-message: {msg}");
    let after = gov.snapshot();
    assert_eq!(after.heavy_rejected_total, before.heavy_rejected_total + 1);
    assert_eq!(after.rejected_total, before.rejected_total + 1);
    assert_eq!(after.heavy_acquired_total, before.heavy_acquired_total);
    assert_eq!(after.heavy_waiting, max_heavy, "the queued queries keep waiting");

    // A PGwire session has its own thread, so its heavy query is not refused at the lane waiter
    // cap: it queues past it and is not counted as rejected. (A queued PGwire query that waits out
    // the governor timeout gets 53000; the governor unit tests cover that timeout with a short
    // timeout, so this test never waits 45 s.)
    let before = gov.snapshot();
    let over_cap_session = PgSession::connect(&pg.addr);
    let queued_over_cap_pg = thread::spawn(move || {
        let mut session = over_cap_session;
        session.simple(HEAVY)
    });
    let after = wait_for("the PGwire query to queue past the waiter cap", |s| {
        s.heavy_waiting == max_heavy + 1
    });
    assert_eq!(
        after.heavy_rejected_total, before.heavy_rejected_total,
        "a PGwire heavy query past the waiter cap must queue, not get 53000"
    );
    assert_eq!(after.rejected_total, before.rejected_total);
    assert_eq!(after.heavy_acquired_total, before.heavy_acquired_total);

    // Releasing the held permits lets every queued query finish.
    drop(held);
    let (status, msg) = queued_flight.join().unwrap();
    assert_eq!(status, 0, "queued Flight query after release: {msg}");
    assert_eq!(queued_pg.join().unwrap(), Ok(1), "queued PGwire query after release");
    assert_eq!(
        queued_over_cap_pg.join().unwrap(),
        Ok(1),
        "PGwire query queued past the waiter cap, after release"
    );
    for filler in fillers {
        assert!(filler.join().unwrap(), "in-process heavy waiter after release");
    }
    let done = wait_for("every queued query to finish", |s| {
        s.heavy_active == 0 && s.heavy_waiting == 0
    });
    assert_eq!(
        done.heavy_acquired_total - base.heavy_acquired_total,
        max_heavy as u64 + 1,
        "each queued query took exactly one heavy permit"
    );
    assert_eq!(
        done.heavy_rejected_total - base.heavy_rejected_total,
        1,
        "only the Flight query at the waiter cap is refused"
    );

    pg.stop();
    grpc.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A PGwire server whose sessions take their permits from `gov` and wait at most `timeout`.
fn spawn_pgwire_with_governor(
    db: &TrajectDb,
    gov: &'static QueryConcurrencyGovernor,
    timeout: Duration,
) -> PgWireHandle {
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.query_governor = Some(gov);
    cfg.query_wait_timeout = timeout;
    spawn_pgwire_server_with_config(db.clone(), cfg).expect("spawn pgwire")
}

fn wait_on(
    gov: &QueryConcurrencyGovernor,
    what: &str,
    cond: impl Fn(&QueryGovernorSnapshot) -> bool,
) -> QueryGovernorSnapshot {
    let start = Instant::now();
    loop {
        let snap = gov.snapshot();
        if cond(&snap) {
            return snap;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}: {snap:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Check 4, cancel and the governor timeout, without the 45 s timeout. The PGwire sessions take
/// permits from governors with heavy cap 1 that this test owns, so no other test's queries show
/// in their counters:
/// - three heavy queries queue behind a held permit, past the heavy waiter limit of 1, and run
///   one at a time once it is released;
/// - a CancelRequest ends a queued query with 57014 and is not counted as rejected;
/// - with a 400 ms wait timeout, a queued query gets 53000 once it has waited that long, and
///   heavy_rejected_total rises by 1.
///
/// The bounded-pool control, a Flight query refused with grpc-status 8 at the waiter cap, is
/// the queued-queries test above.
#[test]
fn cancel_timeout_and_release() {
    let (dir, db) = seeded_db("short_timeout");
    let queue_gov: &'static QueryConcurrencyGovernor =
        Box::leak(Box::new(QueryConcurrencyGovernor::with_lanes(2, 1)));
    let timeout_gov: &'static QueryConcurrencyGovernor =
        Box::leak(Box::new(QueryConcurrencyGovernor::with_lanes(2, 1)));
    let pg = spawn_pgwire_with_governor(&db, queue_gov, Duration::from_secs(30));
    let pg_short = spawn_pgwire_with_governor(&db, timeout_gov, Duration::from_millis(400));

    // Three heavy queries queue behind the held permit and finish one at a time.
    let held = queue_gov
        .try_acquire_lane(QueryLane::Heavy)
        .expect("the only heavy permit");
    let sessions: Vec<PgSession> = (0..3).map(|_| PgSession::connect(&pg.addr)).collect();
    let queued: Vec<_> = sessions
        .into_iter()
        .map(|session| {
            thread::spawn(move || {
                let mut session = session;
                session.simple(HEAVY)
            })
        })
        .collect();
    let base = wait_on(queue_gov, "three PGwire heavy queries to queue", |s| {
        s.heavy_waiting == 3
    });
    assert_eq!(
        base.heavy_rejected_total, 0,
        "PGwire heavy queries past the heavy waiter limit must queue, not get 53000"
    );
    let stop = Arc::new(AtomicBool::new(false));
    // Set after the sampler's first read of heavy_active. The permit is released only after
    // that, so the sampler records the held permit at least once, however late it starts and
    // however fast the queued queries run.
    let sampled = Arc::new(AtomicBool::new(false));
    let sampler = {
        let (stop, sampled) = (Arc::clone(&stop), Arc::clone(&sampled));
        thread::spawn(move || {
            let mut max_active = 0;
            while !stop.load(AtomicOrdering::Acquire) {
                max_active = max_active.max(queue_gov.heavy_active());
                sampled.store(true, AtomicOrdering::Release);
                thread::sleep(Duration::from_millis(1));
            }
            max_active
        })
    };
    let started = Instant::now();
    while !sampled.load(AtomicOrdering::Acquire) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the heavy_active sampler never took its first sample"
        );
        thread::sleep(Duration::from_millis(1));
    }
    drop(held);
    for query in queued {
        assert_eq!(query.join().unwrap(), Ok(1), "a queued PGwire heavy query after release");
    }
    stop.store(true, AtomicOrdering::Release);
    assert_eq!(sampler.join().unwrap(), 1, "heavy cap 1: one heavy query at a time");
    let done = queue_gov.snapshot();
    assert_eq!(done.heavy_acquired_total, 4, "the held permit plus one per query");
    assert_eq!(done.heavy_rejected_total, 0);
    assert_eq!((done.heavy_active, done.heavy_waiting), (0, 0));

    // A queued query ends on CancelRequest with 57014, not counted as rejected.
    let held = queue_gov
        .try_acquire_lane(QueryLane::Heavy)
        .expect("the only heavy permit");
    let before = queue_gov.snapshot();
    let session = PgSession::connect(&pg.addr);
    let (pid, secret) = (session.pid, session.secret);
    let cancelled = thread::spawn(move || {
        let mut session = session;
        session.simple(HEAVY)
    });
    wait_on(queue_gov, "the PGwire query to queue", |s| s.heavy_waiting == 1);
    pg_cancel(&pg.addr, pid, secret);
    assert_eq!(
        cancelled.join().unwrap().map_err(|(code, _)| code),
        Err("57014".to_string())
    );
    let after = wait_on(queue_gov, "the cancelled query to leave the queue", |s| {
        s.heavy_waiting == 0
    });
    assert_eq!(after.heavy_rejected_total, before.heavy_rejected_total);
    assert_eq!(after.heavy_acquired_total, before.heavy_acquired_total);
    drop(held);

    // A queued query that waits out the timeout gets 53000 and is counted as rejected.
    let held = timeout_gov
        .try_acquire_lane(QueryLane::Heavy)
        .expect("the only heavy permit");
    let before = timeout_gov.snapshot();
    let mut session = PgSession::connect(&pg_short.addr);
    let started = Instant::now();
    let res = session.simple(HEAVY);
    let waited = started.elapsed();
    assert_eq!(res.map_err(|(code, _)| code), Err("53000".to_string()));
    assert!(
        waited >= Duration::from_millis(400),
        "the query must wait its full timeout before 53000: {waited:?}"
    );
    let after = timeout_gov.snapshot();
    assert_eq!(after.heavy_rejected_total, before.heavy_rejected_total + 1);
    assert_eq!(after.heavy_acquired_total, before.heavy_acquired_total);
    assert_eq!(after.heavy_waiting, 0);
    // The session stays usable: with the permit free, the same query runs.
    drop(held);
    assert_eq!(session.simple(HEAVY), Ok(1));

    drop(session);
    pg.stop();
    pg_short.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "requires Python clients from tests/support/query_governor.py, waits for a real 45s timeout"]
fn cancel_timeout_and_release_python_clients() {
    let gov = global_query_governor();
    assert_eq!((gov.max_concurrent(), gov.max_heavy_concurrent()), (2, 1));
    let dir = std::env::temp_dir().join(format!("tra221_{}", SpanId::new_random().to_hex()));
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let bind = "127.0.0.1:0";
    let pg = spawn_pgwire_server(db.clone(), bind).unwrap();
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new(bind)).unwrap();
    let http = spawn_server(db.clone(), bind, 2).unwrap();
    let held = gov.try_acquire_lane(QueryLane::Heavy).unwrap();
    let mut checks =
        Command::new(std::env::var("TRAJECTDB_TEST_PYTHON").unwrap_or_else(|_| "python3".into()))
            .arg("tests/support/held_governor.py")
            .args([&pg.addr, &grpc.addr, &http.addr])
            .spawn()
            .unwrap();
    // A Flight query at the heavy waiter cap is refused at once and a queued PGwire query
    // times out. Once both listeners have queued fresh requests, return the slot and expect
    // both to succeed.
    let deadline = Instant::now() + DEFAULT_QUERY_GOVERNOR_WAIT_TIMEOUT + Duration::from_secs(30);
    let mut released = false;
    while checks.try_wait().unwrap().is_none() && Instant::now() < deadline {
        let snapshot = gov.snapshot();
        assert_eq!(snapshot.heavy_active, 1);
        if snapshot.heavy_rejected_total == 2 && snapshot.heavy_waiting == 2 {
            released = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    drop(held);
    let status = checks.wait().unwrap();
    let snapshot = gov.snapshot();
    eprintln!("{snapshot:?}");
    pg.stop();
    grpc.stop();
    http.stop();
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
    assert!(status.success());
    assert!(released);
    assert_eq!(snapshot.heavy_acquired_total, 3);
    assert_eq!(snapshot.heavy_rejected_total, 2);
    assert_eq!((snapshot.heavy_waiting, snapshot.heavy_active), (0, 0));
}
