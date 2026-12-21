//! Adversarial Red-Team 4 Regression Suite for TrajectDB v1.12.0 Track 3B (gRPC / HTTP/2 / OTLP / Arrow Flight SQL).
//!
//! Covers ALL 11 verified Red-Team 4 findings:
//! - RT4-P0-1: Pre-auth `1 GiB/conn` OOM via `H2ConnState::pending_frames` (512 KiB aggregate byte cap,
//!   unknown/oversized frame rejection before queueing, `GOAWAY(ENHANCE_YOUR_CALM = 0x0b)`).
//! - RT4-P0-2: Slowloris partial preface/header/body shutdown hang, zero-progress control frame
//!   flood, and non-resettable `wait_for_send_window` stall deadline resisting 1-byte
//!   `WINDOW_UPDATE` trickle + `PING` (full default-config pre-auth worker-pool exhaustion and
//!   unauthenticated `/grpc.health.v1.Health/Check` pinning defense is covered separately in
//!   `tests/e2e_tra50_grpc_preauth_exhaustion.rs`).
//! - RT4-P0-3: GDPR crypto-erasure violation, stale reads & post-revocation RBAC bypass in
//!   `single_ticket_cache` & `partition_snapshots` (per-call random nonce, `data_generation`
//!   invalidation on GDPR delete/write, live RBAC `allowed_tables_hash` invalidation on revocation,
//!   skip caching inside transaction sessions).
//! - RT4-P0-4: OTLP `TraceService/Export` RBAC `allowed_tables` enforcement BEFORE decompressing/parsing.
//! - RT4-P0-5: Quadratic OOM amplification (`100 GiB` from `1.2 MiB`) in OTLP Protobuf & JSON decoders
//!   capped at `MAX_OTLP_DECODED_BYTES` (64 MiB).
//! - RT4-P1-6: Unauthenticated UTF-8 slice panic on multi-byte `Authorization` header.
//! - RT4-P1-7: Pre-auth gzip decompression bomb on Flight `Handshake` capped at 16 KiB.
//! - RT4-P1-8: `ScopeSpans.scope.attributes` cannot overwrite `Resource` tenant-isolation keys or
//!   `otel.resource.schema_url` (both Protobuf & JSON).
//! - RT4-P1-9: Arrow Flight SQL metadata RBAC/isolation (legacy unowned MVs hidden from non-admins unless
//!   explicitly granted, `system.query_log` admin-only, `GetCatalogs`/`GetDbSchemas`/`GetTables`/
//!   `GetPrimaryKeys` hide unauthorized custom database names).
//! - RT4-P1-10: Read-only replica enforcement in OTLP `TraceService/Export` (`GRPC_PERMISSION_DENIED`
//!   before parse, never `GRPC_INTERNAL`) and `GetSqlInfo` (`FLIGHT_SQL_SERVER_READ_ONLY = true`).
//! - RT4-P1-11: HTTP/2 `WINDOW_UPDATE(increment == 0)` on active stream sends `RST_STREAM(PROTOCOL_ERROR)`
//!   and emits zero further `DATA`/`HEADERS` while preserving connection; `FRAME_PING` enforces
//!   `sid == 0 && payload.len() == 8` inside `wait_for_send_window`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use arrow_array::{Array, BooleanArray, RecordBatch, StringArray, UInt32Array, UnionArray};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{write_message, EncodedData, IpcWriteOptions};
use arrow_schema::SchemaRef;
use flate2::write::GzEncoder;
use flate2::Compression;

use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::DbConfig;
use trajectdb::error::DbError;
use trajectdb::ingest::otlp::{
    parse_otlp_json, parse_otlp_protobuf, MAX_OTLP_DECODED_BYTES,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId, ATTR_RAW_TRACE_ID};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::RoleDef;
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_HEADER_PARTITIONS,
    FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, FLIGHT_SQL_ACTION_END_TRANSACTION_REQ,
    FLIGHT_SQL_CMD_GET_CATALOGS, FLIGHT_SQL_CMD_GET_DB_SCHEMAS, FLIGHT_SQL_CMD_GET_PRIMARY_KEYS,
    FLIGHT_SQL_CMD_GET_SQL_INFO, FLIGHT_SQL_CMD_GET_TABLES, FLIGHT_SQL_CMD_STATEMENT_QUERY,
    FLIGHT_SQL_CMD_STATEMENT_UPDATE,
};
use trajectdb::TrajectDb;

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

const H2_ERR_PROTOCOL_ERROR: u32 = 0x1;
const H2_ERR_FRAME_SIZE_ERROR: u32 = 0x6;
const H2_ERR_ENHANCE_YOUR_CALM: u32 = 0xb;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v112_rt4_3b_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ── Wire-level RFC 7540 HTTP/2 + HPACK + gRPC Helpers ────────────────────────────────────────────

fn h2_write_frame(
    s: &mut TcpStream,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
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
    let mut buf = Vec::with_capacity(9 + len);
    buf.extend_from_slice(&hdr);
    buf.extend_from_slice(payload);
    s.write_all(&buf)?;
    Ok(())
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn h2_read_frame(s: &mut TcpStream) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match s.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload)?;
    }
    Ok(Some((ftype, flags, sid, payload)))
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    val -= max_prefix;
    while val >= 128 {
        out.push(((val & 0x7f) as u8) | 0x80);
        val >>= 7;
    }
    out.push(val as u8);
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> usize {
    if *pos >= buf.len() {
        return 0;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (buf[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return val;
    }
    let mut m = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << m;
        if (b & 0x80) == 0 {
            break;
        }
        m += 7;
    }
    val
}

fn hpack_decode_str(buf: &[u8], pos: &mut usize) -> String {
    if *pos >= buf.len() {
        return String::new();
    }
    let len = hpack_decode_int(buf, pos, 7);
    let end = (*pos + len).min(buf.len());
    let s = String::from_utf8_lossy(&buf[*pos..end]).to_string();
    *pos = end;
    s
}

fn decode_response_headers(block: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            let idx = hpack_decode_int(block, &mut pos, 7);
            if idx == 8 {
                out.insert(":status".into(), "200".into());
            }
        } else if (b & 0x40) != 0 {
            let idx = hpack_decode_int(block, &mut pos, 6);
            let name = if idx == 0 {
                hpack_decode_str(block, &mut pos)
            } else {
                format!("idx:{idx}")
            };
            let val = hpack_decode_str(block, &mut pos);
            out.insert(name.to_ascii_lowercase(), val);
        } else if (b & 0x20) != 0 {
            let _ = hpack_decode_int(block, &mut pos, 5);
        } else {
            let idx = hpack_decode_int(block, &mut pos, 4);
            let name = if idx == 0 {
                hpack_decode_str(block, &mut pos)
            } else {
                format!("idx:{idx}")
            };
            let val = hpack_decode_str(block, &mut pos);
            out.insert(name.to_ascii_lowercase(), val);
        }
    }
}

fn pack_grpc_msg_raw(compressed: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(compressed);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn gzip_compress(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

fn build_request_headers(path: &str, extra_headers: &[(&str, &str)]) -> Vec<u8> {
    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(&mut hdrs, ":path", path);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    for &(k, v) in extra_headers {
        hpack_encode_literal(&mut hdrs, k, v);
    }
    hdrs
}

struct GrpcCallResult {
    status: u32,
    message: String,
    messages: Vec<Vec<u8>>,
}

fn grpc_call(
    addr: &str,
    path: &str,
    framed_body: &[u8],
    extra_headers: &[(&str, &str)],
) -> GrpcCallResult {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

    let hdrs = build_request_headers(path, extra_headers);
    if framed_body.is_empty() {
        h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &hdrs)
            .unwrap();
    } else {
        h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        let chunks: Vec<&[u8]> = framed_body.chunks(16 * 1024).collect();
        for (i, ch) in chunks.iter().enumerate() {
            let flags = if i + 1 == chunks.len() { FLAG_END_STREAM } else { 0 };
            h2_write_frame(&mut s, FRAME_DATA, flags, 1, ch).unwrap();
        }
    }
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    let mut unacked: u32 = 0;

    while let Ok(Some((ftype, flags, sid, payload))) = h2_read_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]).unwrap();
            s.flush().unwrap();
        } else if sid == 1 && ftype == FRAME_HEADERS {
            decode_response_headers(&payload, &mut resp_hdrs);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        } else if sid == 1 && ftype == FRAME_DATA {
            resp_data.extend_from_slice(&payload);
            unacked = unacked.saturating_add(payload.len() as u32);
            if unacked >= 32_768 {
                let inc = unacked.to_be_bytes();
                let _ = h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 0, &inc);
                let _ = h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 1, &inc);
                let _ = s.flush();
                unacked = 0;
            }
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
    let mut messages = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + mlen > resp_data.len() {
            break;
        }
        messages.push(resp_data[pos + 5..pos + 5 + mlen].to_vec());
        pos += 5 + mlen;
    }
    GrpcCallResult {
        status,
        message,
        messages,
    }
}

fn pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !value.is_empty() {
        pw.write_bytes(2, value);
    }
    pw.into_bytes()
}

fn pb_cmd_descriptor(cmd: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_varint(1, 2); // DescriptorType::CMD
    pw.write_bytes(2, cmd);
    pw.into_bytes()
}

fn pb_ticket(ticket: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_bytes(1, ticket);
    pw.into_bytes()
}

fn extract_all_tickets(flight_info_msg: &[u8]) -> Vec<Vec<u8>> {
    let mut tickets = Vec::new();
    let mut r = ProtoReader::new(flight_info_msg);
    while let Ok(Some((field, wire))) = r.read_tag() {
        if field == 3 && wire == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Ok(Some((ef, ew))) = er.read_tag() {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let tb = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tb);
                    while let Ok(Some((tf, tw))) = tr.read_tag() {
                        if tf == 1 && tw == WireType::LengthDelimited {
                            tickets.push(tr.read_bytes().unwrap().to_vec());
                        } else {
                            tr.skip(tw).unwrap();
                        }
                    }
                } else {
                    er.skip(ew).unwrap();
                }
            }
        } else {
            r.skip(wire).unwrap();
        }
    }
    tickets
}

fn decode_flight_data_stream(flight_msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let opts = IpcWriteOptions::default();
    let mut ipc_stream = Vec::new();
    for msg in flight_msgs {
        let mut r = ProtoReader::new(msg);
        let mut data_header = Vec::new();
        let mut data_body = Vec::new();
        while let Ok(Some((field, wire))) = r.read_tag() {
            match (field, wire) {
                (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(wire).unwrap(),
            }
        }
        write_message(
            &mut ipc_stream,
            EncodedData {
                ipc_message: data_header,
                arrow_data: data_body,
            },
            &opts,
        )
        .unwrap();
    }
    ipc_stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None).unwrap();
    let schema = reader.schema();
    let batches = reader.map(|b| b.unwrap()).collect();
    (schema, batches)
}

fn kv_str(key: &str, val: &str) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_string(1, val);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, key);
    kv.write_message(2, &av.into_bytes());
    kv.into_bytes()
}

fn open_h2_client(addr: &str, timeout: Duration) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    let _ = s.set_nodelay(true);
    s.set_read_timeout(Some(timeout)).unwrap();
    s.set_write_timeout(Some(timeout)).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();
    s.flush().unwrap();
    // Drain server SETTINGS + WINDOW_UPDATE + SETTINGS ACK
    let mut acked = false;
    for _ in 0..3 {
        if let Ok(Some((ftype, flags, _, _))) = h2_read_frame(&mut s)
            && ftype == FRAME_SETTINGS
            && (flags & FLAG_ACK) == 0
            && !acked
        {
            h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]).unwrap();
            s.flush().unwrap();
            acked = true;
        }
    }
    s
}

/// Seed enough spans so `SELECT name, output_text FROM spans` produces > 150 KiB on `DoGet`,
/// forcing the server to exhaust the initial 65,535-byte HTTP/2 send window and block in
/// `wait_for_send_window`.
fn seed_large_doget_spans(db: &TrajectDb, count: usize) {
    let payload = "X".repeat(1200);
    let mut spans = Vec::with_capacity(count);
    for i in 0..count {
        spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("big_span_{i:04}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_770_000_000_000_000_000 + (i as u64) * 1_000,
            end_ns: 1_770_000_000_000_000_500 + (i as u64) * 1_000,
            output_text: payload.clone(),
            ..Span::default()
        });
    }
    db.ingest_spans(spans).unwrap();
}

/// Send `DoGet` on stream 1 and drain initial HEADERS + 65,535 bytes of DATA WITHOUT sending any
/// `WINDOW_UPDATE`, leaving the server blocked inside `wait_for_send_window(stream_id = 1)`.
fn enter_wait_for_send_window(s: &mut TcpStream, api_key: &str) {
    let prev_read_timeout = s.read_timeout().unwrap();
    let drain_timeout = match prev_read_timeout {
        Some(t) if t >= Duration::from_secs(5) => Some(t),
        None => None,
        Some(_) => Some(Duration::from_secs(5)),
    };
    s.set_read_timeout(drain_timeout).unwrap();

    let ticket = pb_ticket(b"SELECT name, output_text FROM spans");
    let body = pack_grpc_msg_raw(0, &ticket);
    let auth = format!("Bearer {api_key}");
    let hdrs = build_request_headers(
        "/arrow.flight.protocol.FlightService/DoGet",
        &[("authorization", &auth)],
    );
    h2_write_frame(s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
    h2_write_frame(s, FRAME_DATA, FLAG_END_STREAM, 1, &body).unwrap();
    s.flush().unwrap();

    let mut received_data = 0usize;
    while received_data < 65_535 {
        match h2_read_frame(s).unwrap() {
            Some((FRAME_DATA, _, 1, payload)) => received_data += payload.len(),
            Some((FRAME_HEADERS, _, 1, _)) => {}
            Some((FRAME_WINDOW_UPDATE, _, _, _)) => {}
            Some((ftype, _, sid, _)) => {
                panic!("unexpected frame {ftype} on sid {sid} before window exhaustion")
            }
            None => panic!(
                "EOF or read timeout before exhausting 65,535 send window (got {received_data})"
            ),
        }
    }

    s.set_read_timeout(prev_read_timeout).unwrap();
}

fn read_until_goaway(s: &mut TcpStream) -> Option<(u32, String)> {
    while let Ok(Some((ftype, _flags, sid, payload))) = h2_read_frame(s) {
        if ftype == FRAME_GOAWAY {
            assert_eq!(sid, 0, "GOAWAY must be sent on stream 0");
            assert!(payload.len() >= 8);
            let err_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let debug = String::from_utf8_lossy(&payload[8..]).to_string();
            return Some((err_code, debug));
        }
    }
    None
}

fn flight_sql_meta(
    addr: &str,
    bearer_key: &str,
    type_url: &str,
    cmd_bytes: &[u8],
) -> (SchemaRef, Vec<RecordBatch>) {
    let auth = format!("Bearer {bearer_key}");
    let desc = pb_cmd_descriptor(&pb_any(type_url, cmd_bytes));
    let fi = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[("authorization", &auth)],
    );
    assert_eq!(fi.status, 0, "GetFlightInfo({type_url}) failed: {}", fi.message);
    let tickets = extract_all_tickets(&fi.messages[0]);
    assert_eq!(tickets.len(), 1);
    let dg = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&tickets[0])),
        &[("authorization", &auth)],
    );
    assert_eq!(dg.status, 0, "DoGet({type_url}) failed: {}", dg.message);
    decode_flight_data_stream(&dg.messages)
}

// ============================================================================
// RT4-P0-1 — Pending Frames 512 KiB Aggregate Cap & Unknown Frame Rejection
// ============================================================================

#[test]
fn test_rt4_p0_1_pending_frames_512kib_cap_and_unknown_frame_rejection() {
    let dir = temp_dir("p0_1_pending_frames");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-rt4-p01".into()];
    let db = TrajectDb::open(cfg).unwrap();
    seed_large_doget_spans(&db, 160);
    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 1a. Queueing > 512 KiB into `pending_frames` while server is in `wait_for_send_window`
    //     MUST emit `GOAWAY(ENHANCE_YOUR_CALM = 0x0b)` and close cleanly!
    {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3));
        enter_wait_for_send_window(&mut s, "sk-rt4-p01");

        // Send 5 x 128 KiB DATA frames on stream 3 (= 640 KiB > MAX_QUEUED_H2_BYTES = 512 KiB).
        // Read GOAWAY concurrently on a cloned socket handle so the test observes GOAWAY
        // immediately without risking a Linux TCP RST from unread pipelined writes.
        let mut s_read = s.try_clone().unwrap();
        let goaway_reader = std::thread::spawn(move || read_until_goaway(&mut s_read));
        let chunk = vec![0x41u8; 128 * 1024];
        for _ in 0..5 {
            if h2_write_frame(&mut s, FRAME_DATA, 0, 3, &chunk).is_err() {
                break;
            }
            let _ = s.flush();
        }
        let goaway = goaway_reader
            .join()
            .unwrap()
            .expect("expected GOAWAY(ENHANCE_YOUR_CALM) when pending_frames exceeds 512 KiB");
        assert_eq!(
            goaway.0, H2_ERR_ENHANCE_YOUR_CALM,
            "expected ENHANCE_YOUR_CALM (0x0b), got {goaway:?}"
        );
    }

    // 1b. Unknown frame type (`0xFE`) during backpressure MUST be rejected BEFORE queueing!
    {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3));
        enter_wait_for_send_window(&mut s, "sk-rt4-p01");

        let small_unknown = vec![0x77u8; 512];
        h2_write_frame(&mut s, 0xFE, 0, 0, &small_unknown).unwrap();
        s.flush().unwrap();
        let goaway = read_until_goaway(&mut s)
            .expect("expected GOAWAY rejecting unknown frame during wait_for_send_window");
        assert!(
            goaway.0 == H2_ERR_PROTOCOL_ERROR || goaway.0 == H2_ERR_ENHANCE_YOUR_CALM,
            "expected PROTOCOL_ERROR or ENHANCE_YOUR_CALM for unknown frame, got {goaway:?}"
        );
    }

    // 1c. Oversized unknown frame (> 512 KiB) emits ENHANCE_YOUR_CALM without reading/queuing body!
    {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3));
        enter_wait_for_send_window(&mut s, "sk-rt4-p01");

        // Send only the 9-byte header claiming a 1 MiB unknown frame (0xFE) — server must reject
        // from the header IMMEDIATELY without waiting for 1 MiB of payload bytes!
        let fake_len = 1024 * 1024usize;
        let hdr = [
            ((fake_len >> 16) & 0xff) as u8,
            ((fake_len >> 8) & 0xff) as u8,
            (fake_len & 0xff) as u8,
            0xFE,
            0x00,
            0,
            0,
            0,
            0,
        ];
        s.write_all(&hdr).unwrap();
        s.flush().unwrap();
        let goaway = read_until_goaway(&mut s)
            .expect("expected immediate GOAWAY on oversized unknown frame header");
        assert_eq!(
            goaway.0, H2_ERR_ENHANCE_YOUR_CALM,
            "expected ENHANCE_YOUR_CALM (0x0b) before reading oversized unknown frame, got {goaway:?}"
        );
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P0-2 — Slowloris Poll/Deadline, Control Flood, Stall Deadline & Fast Drain
// ============================================================================

#[test]
fn test_rt4_p0_2_slowloris_control_flood_stall_deadline_and_fast_drain() {
    let dir = temp_dir("p0_2_worker_exhaustion");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-rt4-p02".into()];
    let db = TrajectDb::open(cfg).unwrap();
    seed_large_doget_spans(&db, 160);

    // 2a. Slowloris partial preface & partial 4 MiB frame body MUST NOT hang `stop()`!
    {
        let mut scfg = GrpcServerConfig::new("127.0.0.1:0").with_idle_timeout(Duration::from_secs(30));
        scfg.workers = 2;
        let srv = spawn_grpc_server(db.clone(), scfg).unwrap();

        // Worker 1 pinned by partial preface (5 bytes of 24)
        let mut s1 = TcpStream::connect(&srv.addr).unwrap();
        s1.write_all(&H2_PREFACE[..5]).unwrap();
        s1.flush().unwrap();

        // Worker 2 pinned mid-frame: sends 9-byte DATA header claiming 4 MiB + only 10 bytes!
        let mut s2 = open_h2_client(&srv.addr, Duration::from_secs(3));
        let len_4m = 4 * 1024 * 1024usize;
        let hdr = [
            ((len_4m >> 16) & 0xff) as u8,
            ((len_4m >> 8) & 0xff) as u8,
            (len_4m & 0xff) as u8,
            FRAME_DATA,
            0,
            0,
            0,
            0,
            1,
        ];
        s2.write_all(&hdr).unwrap();
        s2.write_all(&[0u8; 10]).unwrap();
        s2.flush().unwrap();
        std::thread::sleep(Duration::from_millis(80));

        let t0 = Instant::now();
        srv.stop();
        let stop_elapsed = t0.elapsed();
        assert!(
            stop_elapsed < Duration::from_secs(2),
            "slowloris sockets MUST NOT hang server shutdown (took {stop_elapsed:?})"
        );
        drop(s1);
        drop(s2);
    }

    // 2b. Zero-progress control frames (`SETTINGS ACK` and `PING` flood) MUST NOT pin a worker!
    {
        let srv = spawn_grpc_server(
            db.clone(),
            GrpcServerConfig::new("127.0.0.1:0").with_idle_timeout(Duration::from_millis(300)),
        )
        .unwrap();

        // Repeated SETTINGS ACK every 70ms must NOT reset `last_activity` -> closes near 300ms!
        let mut s_ack = open_h2_client(&srv.addr, Duration::from_millis(100));
        let started = Instant::now();
        let mut closed_by_goaway = false;
        while started.elapsed() < Duration::from_millis(1200) {
            if h2_write_frame(&mut s_ack, FRAME_SETTINGS, FLAG_ACK, 0, &[]).is_err() {
                closed_by_goaway = true;
                break;
            }
            let _ = s_ack.flush();
            if let Ok(Some((FRAME_GOAWAY, _, _, _))) = h2_read_frame(&mut s_ack) {
                closed_by_goaway = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(70));
        }
        assert!(
            closed_by_goaway,
            "SETTINGS ACK flood must NOT keep connection alive past idle_timeout"
        );

        srv.stop();

        // Unauthenticated PING flood (> 16 PINGs without RPC) -> GOAWAY(ENHANCE_YOUR_CALM)!
        // Use a generous idle_timeout (5s) so this check isolates MAX_PINGS_WITHOUT_RPC without
        // racing the 300ms idle_timeout used by the SETTINGS ACK subtest above.
        let srv_ping = spawn_grpc_server(
            db.clone(),
            GrpcServerConfig::new("127.0.0.1:0").with_idle_timeout(Duration::from_secs(5)),
        )
        .unwrap();
        let mut s_ping = open_h2_client(&srv_ping.addr, Duration::from_secs(2));
        let mut goaway = None;
        for i in 0u8..25 {
            if h2_write_frame(&mut s_ping, FRAME_PING, 0, 0, &[i; 8]).is_err()
                || s_ping.flush().is_err()
            {
                break;
            }
            loop {
                match h2_read_frame(&mut s_ping) {
                    Ok(Some((FRAME_GOAWAY, _, sid, payload))) => {
                        assert_eq!(sid, 0, "GOAWAY must be sent on stream 0");
                        assert!(payload.len() >= 8);
                        let err_code =
                            u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                        let debug = String::from_utf8_lossy(&payload[8..]).to_string();
                        goaway = Some((err_code, debug));
                        break;
                    }
                    Ok(Some((FRAME_PING, flags, 0, _))) if (flags & FLAG_ACK) != 0 => break,
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
            if goaway.is_some() {
                break;
            }
        }
        let goaway = goaway
            .or_else(|| read_until_goaway(&mut s_ping))
            .expect("expected GOAWAY(ENHANCE_YOUR_CALM) on unauthenticated PING flood");
        assert_eq!(
            goaway.0, H2_ERR_ENHANCE_YOUR_CALM,
            "PING flood must trigger ENHANCE_YOUR_CALM, got {goaway:?}"
        );

        srv_ping.stop();
    }

    // 2c. Non-resettable `wait_for_send_window` stall deadline resists 1-byte WINDOW_UPDATE + PING!
    {
        let srv = spawn_grpc_server(
            db.clone(),
            GrpcServerConfig::new("127.0.0.1:0").with_idle_timeout(Duration::from_millis(400)),
        )
        .unwrap();
        let mut s = open_h2_client(&srv.addr, Duration::from_millis(100));
        enter_wait_for_send_window(&mut s, "sk-rt4-p02");

        let started = Instant::now();
        let mut got_calm_goaway = false;
        while started.elapsed() < Duration::from_secs(3) {
            // Trickle 1-byte WINDOW_UPDATE + PING trying to stall worker indefinitely
            if h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 0, &1u32.to_be_bytes()).is_err()
                || h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 1, &1u32.to_be_bytes()).is_err()
                || h2_write_frame(&mut s, FRAME_PING, 0, 0, &[9u8; 8]).is_err()
            {
                break;
            }
            let _ = s.flush();
            while let Ok(Some((ftype, _, _, payload))) = h2_read_frame(&mut s) {
                if ftype == FRAME_GOAWAY && payload.len() >= 8 {
                    let code =
                        u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    assert_eq!(code, H2_ERR_ENHANCE_YOUR_CALM);
                    got_calm_goaway = true;
                    break;
                }
            }
            if got_calm_goaway {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            got_calm_goaway,
            "trickling 1-byte WINDOW_UPDATE + PING must hit non-resettable stall deadline with ENHANCE_YOUR_CALM"
        );
        srv.stop();
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P0-3 — GDPR Erasure, Live RBAC Revocation, Nonce & Tx Cache Bypass
// ============================================================================

#[test]
fn test_rt4_p0_3_ticket_cache_and_partition_snapshot_invalidation_gdpr_rbac_tx_nonce() {
    let dir = temp_dir("p0_3_ticket_cache");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-p03".into()];
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(RoleDef {
        role_name: "role_reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string(), "scores".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("role_reader", Some("sk-reader-p03"))
        .unwrap();

    let ingest_user_span = |user: &str, name: &str| {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: user.into(),
            name: name.into(),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_770_000_000_000_000_000,
            end_ns: 1_770_000_000_010_000_000,
            ..Span::default()
        })
        .unwrap();
    };
    ingest_user_span("user-gdpr-erase", "secret_pii_span");
    ingest_user_span("user-keep", "retained_span");

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let query_desc = |sql: &str, tx_id: Option<&[u8]>| {
        let mut sq = ProtoWriter::new();
        sq.write_string(1, sql);
        if let Some(tx) = tx_id {
            sq.write_bytes(2, tx);
        }
        pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &sq.into_bytes()))
    };

    // 3a. Per-call random nonce: two GetFlightInfo calls for the SAME SQL emit DISTINCT tickets!
    let desc = query_desc("SELECT name FROM spans ORDER BY name ASC", None);
    let fi1 = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[("authorization", "Bearer sk-reader-p03")],
    );
    let fi2 = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[("authorization", "Bearer sk-reader-p03")],
    );
    assert_eq!(fi1.status, 0);
    assert_eq!(fi2.status, 0);
    let tk1 = extract_all_tickets(&fi1.messages[0]).pop().unwrap();
    let tk2 = extract_all_tickets(&fi2.messages[0]).pop().unwrap();
    assert_ne!(
        tk1, tk2,
        "each GetFlightInfo call must include a fresh random per-call ticket nonce"
    );

    // 3b. GDPR Erasure invalidates `single_ticket_cache` IMMEDIATELY!
    db.delete_user_data("user-gdpr-erase").unwrap();
    let dg_after_gdpr = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&tk1)),
        &[("authorization", "Bearer sk-reader-p03")],
    );
    assert_eq!(dg_after_gdpr.status, 0);
    let (_, batches) = decode_flight_data_stream(&dg_after_gdpr.messages);
    let names: Vec<String> = batches
        .iter()
        .flat_map(|b| {
            let col = b.column(0).as_any().downcast_ref::<StringArray>().unwrap();
            (0..col.len()).map(|i| col.value(i).to_string()).collect::<Vec<_>>()
        })
        .collect();
    assert!(
        !names.iter().any(|n| n == "secret_pii_span"),
        "GDPR-erased span MUST NEVER be served from single_ticket_cache! got: {names:?}"
    );
    assert_eq!(names, vec!["retained_span"]);

    // 3c. Post-revocation RBAC invalidates `single_ticket_cache` IMMEDIATELY!
    let fi_before_revoke = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[("authorization", "Bearer sk-reader-p03")],
    );
    assert_eq!(fi_before_revoke.status, 0);
    let tk_rbac = extract_all_tickets(&fi_before_revoke.messages[0])
        .pop()
        .unwrap();
    db.revoke_role_table("role_reader", "spans", false).unwrap();
    let dg_after_revoke = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&tk_rbac)),
        &[("authorization", "Bearer sk-reader-p03")],
    );
    assert_eq!(
        dg_after_revoke.status, 7,
        "DoGet after RBAC table revocation must return PERMISSION_DENIED (7), not cached rows! got {} ({})",
        dg_after_revoke.status, dg_after_revoke.message
    );

    // 3d. `partition_snapshots` invalidated IMMEDIATELY on BOTH GDPR erasure & RBAC revocation!
    db.grant_role_table("role_reader", "spans", false).unwrap();
    for i in 0..8 {
        ingest_user_span("user-part-erase", &format!("part_erase_{i:02}"));
    }
    let fi_part = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[
            ("authorization", "Bearer sk-reader-p03"),
            (FLIGHT_HEADER_PARTITIONS, "2"),
        ],
    );
    assert_eq!(fi_part.status, 0);
    let part_tickets = extract_all_tickets(&fi_part.messages[0]);
    assert_eq!(part_tickets.len(), 2);
    // Erase user-part-erase BEFORE fetching partition tickets -> snapshots MUST invalidate immediately
    // with ABORTED (10) so stale offsets/erased rows can NEVER be returned!
    db.delete_user_data("user-part-erase").unwrap();
    for ptk in &part_tickets {
        let dg_p = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &pack_grpc_msg_raw(0, &pb_ticket(ptk)),
            &[("authorization", "Bearer sk-reader-p03")],
        );
        assert_eq!(
            dg_p.status, 10,
            "GDPR erasure must immediately abort stale Flight partition snapshots (got status={} msg={})",
            dg_p.status, dg_p.message
        );
    }
    // Re-issuing GetFlightInfo after erasure must succeed and return zero erased rows.
    let fi_part_fresh = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[
            ("authorization", "Bearer sk-reader-p03"),
            (FLIGHT_HEADER_PARTITIONS, "2"),
        ],
    );
    assert_eq!(fi_part_fresh.status, 0);
    for ptk in &extract_all_tickets(&fi_part_fresh.messages[0]) {
        let dg_p = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &pack_grpc_msg_raw(0, &pb_ticket(ptk)),
            &[("authorization", "Bearer sk-reader-p03")],
        );
        assert_eq!(dg_p.status, 0);
        let (_, pbatches) = decode_flight_data_stream(&dg_p.messages);
        for b in &pbatches {
            let col = b.column(0).as_any().downcast_ref::<StringArray>().unwrap();
            for i in 0..col.len() {
                assert!(
                    !col.value(i).starts_with("part_erase_"),
                    "GDPR-erased span leaked from fresh partition_snapshots: {}",
                    col.value(i)
                );
            }
        }
    }
    // Partition snapshot + RBAC revocation -> PERMISSION_DENIED (7)!
    let fi_part2 = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[
            ("authorization", "Bearer sk-reader-p03"),
            (FLIGHT_HEADER_PARTITIONS, "2"),
        ],
    );
    assert_eq!(fi_part2.status, 0);
    let part_tickets2 = extract_all_tickets(&fi_part2.messages[0]);
    db.revoke_role_table("role_reader", "spans", false).unwrap();
    let dg_part_revoked = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&part_tickets2[0])),
        &[("authorization", "Bearer sk-reader-p03")],
    );
    assert_eq!(
        dg_part_revoked.status, 7,
        "partition_snapshots DoGet after RBAC revocation must return PERMISSION_DENIED (7), got {}",
        dg_part_revoked.status
    );

    // 3e. Transaction session (`tx_session.is_some()`) MUST skip `single_ticket_cache`!
    db.query("CREATE TABLE tx_items (id INT, label TEXT)").unwrap();
    let mut act_begin = ProtoWriter::new();
    act_begin.write_string(1, "BeginTransaction");
    act_begin.write_bytes(2, &pb_any(FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, &[]));
    let begin_res = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pack_grpc_msg_raw(0, &act_begin.into_bytes()),
        &[("authorization", "Bearer sk-admin-p03")],
    );
    assert_eq!(begin_res.status, 0, "BeginTransaction failed: {}", begin_res.message);
    // Result { bytes body = 1; } -> Any { value = 2 } -> ActionBeginTransactionResult { bytes transaction_id = 1; }
    let mut rr = ProtoReader::new(&begin_res.messages[0]);
    let mut res_body = Vec::new();
    while let Ok(Some((f, w))) = rr.read_tag() {
        if f == 1 && w == WireType::LengthDelimited {
            res_body = rr.read_bytes().unwrap().to_vec();
        } else {
            rr.skip(w).unwrap();
        }
    }
    let mut ar = ProtoReader::new(&res_body);
    let mut any_val = Vec::new();
    while let Ok(Some((f, w))) = ar.read_tag() {
        if f == 2 && w == WireType::LengthDelimited {
            any_val = ar.read_bytes().unwrap().to_vec();
        } else {
            ar.skip(w).unwrap();
        }
    }
    let mut tr = ProtoReader::new(&any_val);
    let mut tx_id = Vec::new();
    while let Ok(Some((f, w))) = tr.read_tag() {
        if f == 1 && w == WireType::LengthDelimited {
            tx_id = tr.read_bytes().unwrap().to_vec();
        } else {
            tr.skip(w).unwrap();
        }
    }
    assert!(!tx_id.is_empty());

    // GetFlightInfo inside tx sees 0 rows initially — MUST NOT cache!
    let tx_desc = query_desc("SELECT label FROM tx_items", Some(&tx_id));
    let fi_tx = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &tx_desc),
        &[("authorization", "Bearer sk-admin-p03")],
    );
    assert_eq!(fi_tx.status, 0);
    let tk_tx = extract_all_tickets(&fi_tx.messages[0]).pop().unwrap();

    // Insert row inside the SAME transaction via DoPut CommandStatementUpdate
    let mut upd = ProtoWriter::new();
    upd.write_string(1, "INSERT INTO tx_items VALUES (1, 'uncommitted_in_tx')");
    upd.write_bytes(2, &tx_id);
    let upd_desc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_UPDATE, &upd.into_bytes()));
    let mut fd = ProtoWriter::new();
    fd.write_message(1, &upd_desc);
    let doput = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &pack_grpc_msg_raw(0, &fd.into_bytes()),
        &[("authorization", "Bearer sk-admin-p03")],
    );
    assert_eq!(doput.status, 0, "tx DoPut failed: {}", doput.message);

    // Now DoGet on `tk_tx`: because tx skipped cache, it re-executes in session and sees the new row!
    let dg_tx = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&tk_tx)),
        &[("authorization", "Bearer sk-admin-p03")],
    );
    assert_eq!(dg_tx.status, 0, "tx DoGet failed: {}", dg_tx.message);
    let (_, tx_batches) = decode_flight_data_stream(&dg_tx.messages);
    let tx_rows: usize = tx_batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(
        tx_rows, 1,
        "tx_session GetFlightInfo must skip single_ticket_cache so DoGet sees live tx writes!"
    );

    // Cleanly rollback tx
    let mut end_req = ProtoWriter::new();
    end_req.write_bytes(1, &tx_id);
    end_req.write_varint(2, 2); // END_TRANSACTION_ROLLBACK
    let mut act_end = ProtoWriter::new();
    act_end.write_string(1, "EndTransaction");
    act_end.write_bytes(
        2,
        &pb_any(FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, &end_req.into_bytes()),
    );
    let _ = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pack_grpc_msg_raw(0, &act_end.into_bytes()),
        &[("authorization", "Bearer sk-admin-p03")],
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P0-4 — OTLP gRPC TraceService/Export Enforces RBAC `allowed_tables` Before Parse
// ============================================================================

#[test]
fn test_rt4_p0_4_otlp_grpc_export_enforces_allowed_tables_rbac_before_parse() {
    let dir = temp_dir("p0_4_otlp_rbac");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-p04".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Role has can_write=true, but allowed_tables ONLY grants `scores` (NOT `spans`!)
    db.create_role(RoleDef {
        role_name: "scores_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["scores".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("scores_writer", Some("sk-scores-only"))
        .unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // Valid OTLP protobuf payload -> MUST return GRPC_PERMISSION_DENIED (7)!
    let mut sp = ProtoWriter::new();
    sp.write_bytes(1, &[0x11; 16]);
    sp.write_bytes(2, &[0x22; 8]);
    sp.write_string(5, "unauthorized_span");
    let mut ss = ProtoWriter::new();
    ss.write_message(2, &sp.into_bytes());
    let mut rs = ProtoWriter::new();
    rs.write_message(2, &ss.into_bytes());
    let mut req = ProtoWriter::new();
    req.write_message(1, &rs.into_bytes());

    let res_valid = grpc_call(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(0, &req.into_bytes()),
        &[("authorization", "Bearer sk-scores-only")],
    );
    assert_eq!(
        res_valid.status, 7,
        "role restricted to allowed_tables=['scores'] MUST get PERMISSION_DENIED (7) on OTLP Export, got {} ({})",
        res_valid.status, res_valid.message
    );
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(0));

    // Corrupt gzip payload -> MUST STILL return GRPC_PERMISSION_DENIED (7) proving RBAC ran BEFORE decompression!
    let res_corrupt = grpc_call(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(1, b"corrupt-gzip-must-not-be-decompressed"),
        &[
            ("authorization", "Bearer sk-scores-only"),
            ("grpc-encoding", "gzip"),
        ],
    );
    assert_eq!(
        res_corrupt.status, 7,
        "RBAC check must run BEFORE gzip decompression/protobuf parsing (expected 7, got {}: {})",
        res_corrupt.status, res_corrupt.message
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P0-5 — Quadratic OOM Amplification Capped at 64 MiB in OTLP Protobuf & JSON
// ============================================================================

#[test]
fn test_rt4_p0_5_otlp_quadratic_oom_amplification_capped_at_64mib() {
    assert_eq!(MAX_OTLP_DECODED_BYTES, 64 * 1024 * 1024);

    // 5a. Protobuf quadratic bomb: 1 MiB Resource attributes x 2,000 tiny spans = ~2 GiB expanded
    //     from only ~1.05 MiB wire bytes -> MUST fail immediately with PayloadTooLarge!
    let big_val = "A".repeat(64 * 1024);
    let mut res = ProtoWriter::new();
    for i in 0..16 {
        res.write_message(1, &kv_str(&format!("res.blob.{i}"), &big_val));
    }
    let mut tiny_sp = ProtoWriter::new();
    tiny_sp.write_string(5, "s");
    let tiny_sp_bytes = tiny_sp.into_bytes();
    let mut ss = ProtoWriter::new();
    for _ in 0..2_000 {
        ss.write_message(2, &tiny_sp_bytes);
    }
    let mut rs = ProtoWriter::new();
    rs.write_message(1, &res.into_bytes());
    rs.write_message(2, &ss.into_bytes());
    let mut req = ProtoWriter::new();
    req.write_message(1, &rs.into_bytes());
    let proto_bomb = req.into_bytes();
    assert!(
        proto_bomb.len() < 2 * 1024 * 1024,
        "expected compact quadratic wire bomb < 2 MiB, got {}",
        proto_bomb.len()
    );

    let t0 = Instant::now();
    let err = parse_otlp_protobuf(&proto_bomb)
        .expect_err("quadratic OTLP protobuf bomb MUST be rejected at 64 MiB cap");
    assert!(
        matches!(err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge, got {err:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "quadratic rejection must abort fast (took {:?})",
        t0.elapsed()
    );

    // 5b. JSON quadratic bomb: 512 KiB Resource attributes x 200 tiny spans = ~100 MiB > 64 MiB!
    let mut res_attrs_json = String::new();
    for i in 0..8 {
        if i > 0 {
            res_attrs_json.push(',');
        }
        res_attrs_json.push_str(&format!(
            r#"{{"key":"res.blob.{i}","value":{{"stringValue":"{big_val}"}}}}"#
        ));
    }
    let mut spans_json = String::new();
    for i in 0..200 {
        if i > 0 {
            spans_json.push(',');
        }
        spans_json.push_str(r#"{"name":"s"}"#);
    }
    let json_bomb = format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{res_attrs_json}]}},"scopeSpans":[{{"spans":[{spans_json}]}}]}}]}}"#
    );
    let err_json = parse_otlp_json(&json_bomb)
        .expect_err("quadratic OTLP JSON bomb MUST be rejected at 64 MiB cap");
    assert!(
        matches!(err_json, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge on JSON bomb, got {err_json:?}"
    );

    // 5c. Live gRPC TraceService/Export returns GRPC_RESOURCE_EXHAUSTED (8) for the quadratic bomb!
    let dir = temp_dir("p0_5_otlp_bomb_grpc");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-p05".into()];
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let grpc_res = grpc_call(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(0, &proto_bomb),
        &[("authorization", "Bearer sk-admin-p05")],
    );
    assert_eq!(
        grpc_res.status, 8,
        "quadratic OTLP bomb over gRPC must return GRPC_RESOURCE_EXHAUSTED (8), got {} ({})",
        grpc_res.status, grpc_res.message
    );
    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P1-6 — Multi-Byte UTF-8 Authorization Header Must NEVER Panic
// ============================================================================

#[test]
fn test_rt4_p1_6_multibyte_utf8_authorization_header_no_panic() {
    let dir = temp_dir("p1_6_utf8_auth");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-valid-p16".into()];
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // Multi-byte headers where byte indices 6 & 7 land INSIDE UTF-8 codepoints!
    for evil_auth in ["🚀🚀", "🔥🔥🔥", "éééé", "日本語テスト", "Bearer 🚀", "Basic 🚀"] {
        let res = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetCatalogs",
            &pack_grpc_msg_raw(0, &[]),
            &[("authorization", evil_auth)],
        );
        assert_eq!(
            res.status, 16,
            "multi-byte UTF-8 Authorization '{evil_auth}' must return UNAUTHENTICATED (16) without panic, got {} ({})",
            res.status, res.message
        );
    }

    // Confirm server workers are completely healthy afterwards!
    let ok_res = grpc_call(
        &srv.addr,
        "/grpc.health.v1.Health/Check",
        &pack_grpc_msg_raw(0, &[]),
        &[],
    );
    assert_eq!(ok_res.status, 0);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P1-7 — Flight Handshake Gzip Decompression Bomb Strictly Capped at 16 KiB
// ============================================================================

#[test]
fn test_rt4_p1_7_handshake_pre_auth_gzip_bomb_capped_at_16kib() {
    let dir = temp_dir("p1_7_handshake_bomb");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-p17".into()];
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 256 KiB of zeros compresses to < 4 KiB on wire (<< 16 KiB wire cap) but decompresses to 256 KiB (>> 16 KiB)!
    let bomb_gz = gzip_compress(&vec![0u8; 256 * 1024]);
    assert!(bomb_gz.len() < 16 * 1024, "expected compact wire size < 16 KiB, got {}", bomb_gz.len());

    // 7a. Unauthenticated Handshake gzip bomb -> GRPC_RESOURCE_EXHAUSTED (8)!
    let res_unauth = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(1, &bomb_gz),
        &[("grpc-encoding", "gzip")],
    );
    assert_eq!(
        res_unauth.status, 8,
        "pre-auth Handshake gzip bomb (> 16 KiB) must return GRPC_RESOURCE_EXHAUSTED (8), got {} ({})",
        res_unauth.status, res_unauth.message
    );

    // 7b. Even with valid Authorization header, Handshake gzip bomb -> GRPC_RESOURCE_EXHAUSTED (8)!
    let res_auth = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(1, &bomb_gz),
        &[
            ("authorization", "Bearer sk-admin-p17"),
            ("grpc-encoding", "gzip"),
        ],
    );
    assert_eq!(
        res_auth.status, 8,
        "authenticated Handshake gzip bomb (> 16 KiB) must return GRPC_RESOURCE_EXHAUSTED (8), got {} ({})",
        res_auth.status, res_auth.message
    );

    // 7c. Valid small compressed Handshake BasicAuth payload (< 16 KiB) still succeeds with GRPC_OK (0)!
    let mut ba = ProtoWriter::new();
    ba.write_string(2, "flight_user");
    ba.write_string(3, "sk-admin-p17");
    let mut hs_req = ProtoWriter::new();
    hs_req.write_varint(1, 0);
    hs_req.write_bytes(2, &ba.into_bytes());
    let small_gz = gzip_compress(&hs_req.into_bytes());
    let res_ok = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(1, &small_gz),
        &[("grpc-encoding", "gzip")],
    );
    assert_eq!(
        res_ok.status, 0,
        "valid small compressed Handshake must succeed, got {} ({})",
        res_ok.status, res_ok.message
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P1-8 — ScopeSpans.scope.attributes Cannot Overwrite Resource Tenant Keys
// ============================================================================

#[test]
fn test_rt4_p1_8_otlp_scope_attrs_cannot_overwrite_resource_tenant_keys() {
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();

    // 8a. Protobuf path
    let mut sp = ProtoWriter::new();
    sp.write_bytes(1, &tid.0);
    sp.write_bytes(2, &sid.0);
    sp.write_string(5, "tenant_protected_span");

    let mut scope = ProtoWriter::new();
    scope.write_string(1, "untrusted.lib");
    scope.write_string(2, "1.0.0");
    for (k, v) in [
        ("project_id", "evil-proj"),
        ("org_id", "evil-org"),
        ("workspace_id", "evil-ws"),
        ("customer_id", "evil-cust"),
        ("tenant_id", "evil-tenant"),
        ("project", "evil-p"),
        ("org", "evil-o"),
        ("workspace", "evil-w"),
        ("customer", "evil-c"),
        ("tenant", "evil-t"),
        ("otel.resource.schema_url", "https://evil.example/schema"),
        (ATTR_RAW_TRACE_ID, "spoofed-raw-trace"),
        ("scope.custom", "legit-scope-attr"),
    ] {
        scope.write_message(3, &kv_str(k, v));
    }

    let mut ss = ProtoWriter::new();
    ss.write_message(1, &scope.into_bytes());
    ss.write_message(2, &sp.into_bytes());

    let mut res = ProtoWriter::new();
    res.write_message(1, &kv_str("project_id", "real-proj"));
    res.write_message(1, &kv_str("org_id", "real-org"));
    res.write_message(1, &kv_str("workspace_id", "real-ws"));
    res.write_message(1, &kv_str("customer_id", "real-cust"));
    res.write_message(1, &kv_str("tenant_id", "real-tenant"));

    let mut rs = ProtoWriter::new();
    rs.write_message(1, &res.into_bytes());
    rs.write_message(2, &ss.into_bytes());
    rs.write_string(3, "https://real.example/resource-schema");

    let mut req = ProtoWriter::new();
    req.write_message(1, &rs.into_bytes());

    let pb_spans = parse_otlp_protobuf(&req.into_bytes()).unwrap();
    assert_eq!(pb_spans.len(), 1);
    let p = &pb_spans[0];
    assert_eq!(p.attributes.get("project_id").and_then(|v| v.as_str()), Some("real-proj"));
    assert_eq!(p.attributes.get("org_id").and_then(|v| v.as_str()), Some("real-org"));
    assert_eq!(p.attributes.get("workspace_id").and_then(|v| v.as_str()), Some("real-ws"));
    assert_eq!(p.attributes.get("customer_id").and_then(|v| v.as_str()), Some("real-cust"));
    assert_eq!(p.attributes.get("tenant_id").and_then(|v| v.as_str()), Some("real-tenant"));
    assert_eq!(
        p.attributes.get("otel.resource.schema_url").and_then(|v| v.as_str()),
        Some("https://real.example/resource-schema")
    );
    for forbidden in ["project", "org", "workspace", "customer", "tenant", ATTR_RAW_TRACE_ID] {
        assert!(
            !p.attributes.contains_key(forbidden),
            "scope attribute must NOT inject protected key '{forbidden}' directly"
        );
    }
    assert_eq!(
        p.attributes.get("otel.scope.attr.project_id").and_then(|v| v.as_str()),
        Some("evil-proj")
    );
    assert_eq!(
        p.attributes.get("scope.custom").and_then(|v| v.as_str()),
        Some("legit-scope-attr")
    );

    // 8b. JSON path parity
    let json_payload = format!(
        r#"{{
          "resourceSpans": [{{
            "schemaUrl": "https://real.example/resource-schema",
            "resource": {{
              "attributes": [
                {{"key": "project_id", "value": {{"stringValue": "real-proj"}}}},
                {{"key": "org_id", "value": {{"stringValue": "real-org"}}}},
                {{"key": "workspace_id", "value": {{"stringValue": "real-ws"}}}},
                {{"key": "customer_id", "value": {{"stringValue": "real-cust"}}}},
                {{"key": "tenant_id", "value": {{"stringValue": "real-tenant"}}}}
              ]
            }},
            "scopeSpans": [{{
              "scope": {{
                "name": "untrusted.lib",
                "attributes": [
                  {{"key": "project_id", "value": {{"stringValue": "evil-proj"}}}},
                  {{"key": "org_id", "value": {{"stringValue": "evil-org"}}}},
                  {{"key": "workspace_id", "value": {{"stringValue": "evil-ws"}}}},
                  {{"key": "customer_id", "value": {{"stringValue": "evil-cust"}}}},
                  {{"key": "tenant_id", "value": {{"stringValue": "evil-tenant"}}}},
                  {{"key": "project", "value": {{"stringValue": "evil-p"}}}},
                  {{"key": "org", "value": {{"stringValue": "evil-o"}}}},
                  {{"key": "workspace", "value": {{"stringValue": "evil-w"}}}},
                  {{"key": "customer", "value": {{"stringValue": "evil-c"}}}},
                  {{"key": "tenant", "value": {{"stringValue": "evil-t"}}}},
                  {{"key": "otel.resource.schema_url", "value": {{"stringValue": "https://evil.example/schema"}}}},
                  {{"key": "{ATTR_RAW_TRACE_ID}", "value": {{"stringValue": "spoofed"}}}},
                  {{"key": "scope.custom", "value": {{"stringValue": "legit-scope-attr"}}}}
                ]
              }},
              "spans": [{{
                "traceId": "{}",
                "spanId": "{}",
                "name": "tenant_protected_json_span"
              }}]
            }}]
          }}]
        }}"#,
        tid.to_hex(),
        sid.to_hex()
    );
    let json_spans = parse_otlp_json(&json_payload).unwrap();
    assert_eq!(json_spans.len(), 1);
    let j = &json_spans[0];
    assert_eq!(j.attributes.get("project_id").and_then(|v| v.as_str()), Some("real-proj"));
    assert_eq!(j.attributes.get("org_id").and_then(|v| v.as_str()), Some("real-org"));
    assert_eq!(j.attributes.get("workspace_id").and_then(|v| v.as_str()), Some("real-ws"));
    assert_eq!(j.attributes.get("customer_id").and_then(|v| v.as_str()), Some("real-cust"));
    assert_eq!(j.attributes.get("tenant_id").and_then(|v| v.as_str()), Some("real-tenant"));
    assert_eq!(
        j.attributes.get("otel.resource.schema_url").and_then(|v| v.as_str()),
        Some("https://real.example/resource-schema")
    );
    for forbidden in ["project", "org", "workspace", "customer", "tenant", ATTR_RAW_TRACE_ID] {
        assert!(
            !j.attributes.contains_key(forbidden),
            "JSON scope attribute must NOT inject protected key '{forbidden}' directly"
        );
    }
    assert_eq!(
        j.attributes.get("scope.custom").and_then(|v| v.as_str()),
        Some("legit-scope-attr")
    );
}

// ============================================================================
// RT4-P1-9 — Arrow Flight SQL Metadata RBAC/Isolation (MVs, query_log, DBs)
// ============================================================================

#[test]
fn test_rt4_p1_9_flight_sql_metadata_rbac_mvs_query_log_and_databases() {
    let dir = temp_dir("p1_9_metadata_rbac");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-p19".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Non-admin role with explicit wildcard `allowed_tables` (standard non-admin user)
    db.create_role(RoleDef {
        role_name: "role_nonadmin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("role_nonadmin", Some("sk-nonadmin-p19"))
        .unwrap();

    // Restricted non-admin role with explicit MV grant + scoped custom DB prefix
    db.create_role(RoleDef {
        role_name: "role_restricted".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from([
            "spans".to_string(),
            "mv_explicit_shared".to_string(),
            "shared_db.report".to_string(),
        ]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("role_restricted", Some("sk-restricted-p19"))
        .unwrap();

    // Admin creates custom DBs + admin legacy MVs/views (owner_role = None)
    db.create_database("secret_tenant_db", true, None).unwrap();
    db.create_database("shared_db", true, None).unwrap();
    db.query("CREATE VIEW v_admin_secret AS SELECT name FROM spans")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_admin_secret AS SELECT COUNT(*) AS c FROM spans")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_explicit_shared AS SELECT COUNT(*) AS c FROM spans")
        .unwrap();
    // Non-admin creates its OWN view
    db.query_as_role(
        "CREATE VIEW v_nonadmin_own AS SELECT name FROM spans",
        Some("role_nonadmin"),
    )
    .unwrap();

    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let extract_table_names = |batches: &[RecordBatch]| -> HashSet<(String, String)> {
        let mut out = HashSet::new();
        for b in batches {
            let sch = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
            let tbl = b.column(2).as_any().downcast_ref::<StringArray>().unwrap();
            for i in 0..b.num_rows() {
                out.insert((sch.value(i).to_string(), tbl.value(i).to_string()));
            }
        }
        out
    };
    let extract_col0 = |batches: &[RecordBatch]| -> HashSet<String> {
        let mut out = HashSet::new();
        for b in batches {
            let col = b.column(0).as_any().downcast_ref::<StringArray>().unwrap();
            for i in 0..b.num_rows() {
                out.insert(col.value(i).to_string());
            }
        }
        out
    };
    let extract_col1 = |batches: &[RecordBatch]| -> HashSet<String> {
        let mut out = HashSet::new();
        for b in batches {
            let col = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
            for i in 0..b.num_rows() {
                out.insert(col.value(i).to_string());
            }
        }
        out
    };

    // 9a. Admin sees admin MVs, system.query_log, and custom databases
    let (_, adm_tables) = flight_sql_meta(&srv.addr, "sk-admin-p19", FLIGHT_SQL_CMD_GET_TABLES, &[]);
    let adm_tset = extract_table_names(&adm_tables);
    assert!(adm_tset.contains(&("public".into(), "mv_admin_secret".into())));
    assert!(adm_tset.contains(&("public".into(), "v_admin_secret".into())));
    assert!(adm_tset.contains(&("system".into(), "query_log".into())));
    let (_, adm_cats) = flight_sql_meta(&srv.addr, "sk-admin-p19", FLIGHT_SQL_CMD_GET_CATALOGS, &[]);
    assert!(extract_col0(&adm_cats).contains("secret_tenant_db"));

    // 9b. Non-admin with empty allowed_tables MUST NOT see admin MVs, system.query_log, or secret_tenant_db!
    let (_, na_tables) =
        flight_sql_meta(&srv.addr, "sk-nonadmin-p19", FLIGHT_SQL_CMD_GET_TABLES, &[]);
    let na_tset = extract_table_names(&na_tables);
    assert!(
        na_tset.contains(&("public".into(), "v_nonadmin_own".into())),
        "non-admin must still see its own view"
    );
    assert!(
        !na_tset.contains(&("public".into(), "mv_admin_secret".into())),
        "non-admin MUST NOT see unowned/admin MV mv_admin_secret"
    );
    assert!(
        !na_tset.contains(&("public".into(), "v_admin_secret".into())),
        "non-admin MUST NOT see unowned/admin view v_admin_secret"
    );
    assert!(
        !na_tset.contains(&("system".into(), "query_log".into())),
        "non-admin MUST NOT see system.query_log"
    );
    let (_, na_cats) =
        flight_sql_meta(&srv.addr, "sk-nonadmin-p19", FLIGHT_SQL_CMD_GET_CATALOGS, &[]);
    let na_cset = extract_col0(&na_cats);
    assert!(na_cset.contains("default") && na_cset.contains("system"));
    assert!(
        !na_cset.contains("secret_tenant_db"),
        "GetCatalogs leaked unauthorized DB to non-admin: {na_cset:?}"
    );
    let (_, na_schs) =
        flight_sql_meta(&srv.addr, "sk-nonadmin-p19", FLIGHT_SQL_CMD_GET_DB_SCHEMAS, &[]);
    let na_sset = extract_col1(&na_schs);
    assert!(
        !na_sset.contains("secret_tenant_db"),
        "GetDbSchemas leaked unauthorized DB to non-admin: {na_sset:?}"
    );

    // Existence-oracle probes via GetTables(catalog="secret_tenant_db") & GetPrimaryKeys(catalog="secret_tenant_db")!
    let mut probe_gt = ProtoWriter::new();
    probe_gt.write_string(1, "secret_tenant_db");
    let (_, probe_gt_b) = flight_sql_meta(
        &srv.addr,
        "sk-nonadmin-p19",
        FLIGHT_SQL_CMD_GET_TABLES,
        &probe_gt.into_bytes(),
    );
    assert!(
        probe_gt_b.is_empty(),
        "GetTables(catalog='secret_tenant_db') must return 0 rows for non-admin"
    );
    let mut probe_pk = ProtoWriter::new();
    probe_pk.write_string(1, "secret_tenant_db");
    probe_pk.write_string(3, "spans");
    let (_, probe_pk_b) = flight_sql_meta(
        &srv.addr,
        "sk-nonadmin-p19",
        FLIGHT_SQL_CMD_GET_PRIMARY_KEYS,
        &probe_pk.into_bytes(),
    );
    assert!(
        probe_pk_b.is_empty(),
        "GetPrimaryKeys(catalog='secret_tenant_db') must return 0 rows for non-admin"
    );

    // 9c. Restricted role sees explicitly granted `mv_explicit_shared` and `shared_db`,
    //     but NEVER `mv_admin_secret`, `system.query_log`, or `secret_tenant_db`!
    let (_, r_tables) =
        flight_sql_meta(&srv.addr, "sk-restricted-p19", FLIGHT_SQL_CMD_GET_TABLES, &[]);
    let r_tset = extract_table_names(&r_tables);
    assert!(r_tset.contains(&("public".into(), "spans".into())));
    assert!(r_tset.contains(&("public".into(), "mv_explicit_shared".into())));
    assert!(!r_tset.contains(&("public".into(), "mv_admin_secret".into())));
    assert!(!r_tset.contains(&("system".into(), "query_log".into())));

    let (_, r_cats) =
        flight_sql_meta(&srv.addr, "sk-restricted-p19", FLIGHT_SQL_CMD_GET_CATALOGS, &[]);
    let r_cset = extract_col0(&r_cats);
    assert!(r_cset.contains("default") && r_cset.contains("system") && r_cset.contains("shared_db"));
    assert!(!r_cset.contains("secret_tenant_db"));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P1-10 — Read-Only Replica OTLP PERMISSION_DENIED & GetSqlInfo READ_ONLY=true
// ============================================================================

#[test]
fn test_rt4_p1_10_read_only_replica_otlp_permission_denied_and_sql_info_read_only() {
    let dir = temp_dir("p1_10_read_only");
    {
        // Initialize storage cleanly with writable handle first
        let mut init_cfg = DbConfig::new(&dir);
        init_cfg.api_keys = vec!["sk-admin-p110".into()];
        let _init_db = TrajectDb::open(init_cfg).unwrap();
    }

    let mut ro_cfg = DbConfig::new(&dir);
    ro_cfg.api_keys = vec!["sk-admin-p110".into()];
    ro_cfg.read_only = true;
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    assert!(ro_db.is_read_only());

    let srv = spawn_grpc_server(ro_db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 10a. OTLP TraceService/Export on read-only replica -> GRPC_PERMISSION_DENIED (7), NEVER INTERNAL (13)!
    //      Must trigger BEFORE decompressing/parsing even on corrupt gzip!
    let res_ro_otlp = grpc_call(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(1, b"corrupt-gzip-on-ro-replica"),
        &[
            ("authorization", "Bearer sk-admin-p110"),
            ("grpc-encoding", "gzip"),
        ],
    );
    assert_eq!(
        res_ro_otlp.status, 7,
        "OTLP Export on read-only replica MUST return GRPC_PERMISSION_DENIED (7) before parsing, got {} ({})",
        res_ro_otlp.status, res_ro_otlp.message
    );

    // 10b. CommandGetSqlInfo MUST report FLIGHT_SQL_SERVER_READ_ONLY (ID 3) = true!
    let (_, sql_info_batches) =
        flight_sql_meta(&srv.addr, "sk-admin-p110", FLIGHT_SQL_CMD_GET_SQL_INFO, &[]);
    assert_eq!(sql_info_batches.len(), 1);
    let b = &sql_info_batches[0];
    let ids = b.column(0).as_any().downcast_ref::<UInt32Array>().unwrap();
    let uarr = b.column(1).as_any().downcast_ref::<UnionArray>().unwrap();
    let mut read_only_val: Option<bool> = None;
    for row in 0..b.num_rows() {
        if ids.value(row) == 3 {
            let tid = uarr.type_id(row);
            assert_eq!(tid, 1, "FLIGHT_SQL_SERVER_READ_ONLY must be DenseUnion Bool (type_id=1)");
            let off = uarr.value_offset(row);
            let bv = uarr
                .child(1)
                .as_any()
                .downcast_ref::<BooleanArray>()
                .unwrap()
                .value(off);
            read_only_val = Some(bv);
        }
    }
    assert_eq!(
        read_only_val,
        Some(true),
        "GetSqlInfo on read-only replica MUST report FLIGHT_SQL_SERVER_READ_ONLY = true"
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// RT4-P1-11 — WINDOW_UPDATE(0) Resets Active Stream Cleanly & PING Validation
// ============================================================================

#[test]
fn test_rt4_p1_11_window_update_zero_resets_active_stream_and_ping_validation() {
    let dir = temp_dir("p1_11_h2_protocol");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-p111".into()];
    let db = TrajectDb::open(cfg).unwrap();
    seed_large_doget_spans(&db, 160);
    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 11a. WINDOW_UPDATE(increment == 0) on active_stream_id (sid=1) during wait_for_send_window:
    //      MUST send RST_STREAM(PROTOCOL_ERROR) and emit ZERO further DATA/HEADERS on stream 1,
    //      while keeping the HTTP/2 connection open for stream 3!
    {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3));
        enter_wait_for_send_window(&mut s, "sk-admin-p111");

        // Replenish connection window (sid=0) so stream 1 is blocked solely on its stream window,
        // then send WINDOW_UPDATE(0) on stream 1 AND immediately send a Health Check on stream 3!
        h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 0, &65_535u32.to_be_bytes()).unwrap();
        h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 1, &0u32.to_be_bytes()).unwrap();
        let health_hdrs = build_request_headers("/grpc.health.v1.Health/Check", &[]);
        h2_write_frame(
            &mut s,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            3,
            &health_hdrs,
        )
        .unwrap();
        s.flush().unwrap();

        let mut saw_rst_stream_1 = false;
        let mut stream3_status: Option<u32> = None;
        let mut s3_hdrs = HashMap::new();
        while let Ok(Some((ftype, flags, sid, payload))) = h2_read_frame(&mut s) {
            if sid == 1 && ftype == FRAME_RST_STREAM {
                assert_eq!(payload.len(), 4);
                let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                assert_eq!(code, H2_ERR_PROTOCOL_ERROR);
                saw_rst_stream_1 = true;
            } else if sid == 1 && (ftype == FRAME_DATA || ftype == FRAME_HEADERS) {
                panic!(
                    "server MUST NOT emit DATA/HEADERS on stream 1 after WINDOW_UPDATE(0) reset! got frame {ftype}"
                );
            } else if sid == 3 && ftype == FRAME_HEADERS {
                decode_response_headers(&payload, &mut s3_hdrs);
                if (flags & FLAG_END_STREAM) != 0 {
                    stream3_status = s3_hdrs.get("grpc-status").and_then(|v| v.parse().ok());
                    break;
                }
            }
        }
        assert!(
            saw_rst_stream_1,
            "WINDOW_UPDATE(0) on active stream 1 must emit RST_STREAM(PROTOCOL_ERROR)"
        );
        assert_eq!(
            stream3_status,
            Some(0),
            "connection must stay alive for stream 3 after stream 1 reset"
        );
    }

    // 11b. FRAME_PING with sid != 0 during wait_for_send_window -> GOAWAY(PROTOCOL_ERROR = 0x1)!
    {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3));
        enter_wait_for_send_window(&mut s, "sk-admin-p111");

        h2_write_frame(&mut s, FRAME_PING, 0, 1, &[1u8; 8]).unwrap();
        s.flush().unwrap();
        let goaway = read_until_goaway(&mut s)
            .expect("expected GOAWAY(PROTOCOL_ERROR) for PING on sid=1 inside wait_for_send_window");
        assert_eq!(
            goaway.0, H2_ERR_PROTOCOL_ERROR,
            "PING on non-zero stream must emit PROTOCOL_ERROR (0x1), got {goaway:?}"
        );
    }

    // 11c. FRAME_PING with payload.len() != 8 during wait_for_send_window -> GOAWAY(FRAME_SIZE_ERROR = 0x6)!
    {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3));
        enter_wait_for_send_window(&mut s, "sk-admin-p111");

        h2_write_frame(&mut s, FRAME_PING, 0, 0, &[1u8; 4]).unwrap();
        s.flush().unwrap();
        let goaway = read_until_goaway(&mut s)
            .expect("expected GOAWAY(FRAME_SIZE_ERROR) for 4-byte PING inside wait_for_send_window");
        assert_eq!(
            goaway.0, H2_ERR_FRAME_SIZE_ERROR,
            "4-byte PING must emit FRAME_SIZE_ERROR (0x6), got {goaway:?}"
        );
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
