//! End-to-End Parity Suite for TrajectDB v1.12.0 OTLP & Flight SQL:
//! Real Upstream OTLP gRPC (`otelcol`) & Apache Arrow Flight SQL (`DuckDB` / `ADBC` / JDBC) Wire Parity.
//!
//! Covers:
//! 1. HTTP/2 Transport Compliance (`src/server/grpc.rs`):
//!    - Peer `SETTINGS_MAX_FRAME_SIZE = 16_384` enforcement on multi-64 KiB `DoGet` responses
//!    - HTTP/2 connection + stream flow control (`65_535` initial window + `WINDOW_UPDATE` pacing)
//!    - Idle timeout reset on frame activity + clean `GOAWAY(NO_ERROR)` on idle expiry & `begin_drain()`
//!    - `grpc-accept-encoding: gzip, identity` header advertisement
//! 2. OTLP Spec Fidelity (`src/ingest/otlp.rs` & `src/server/grpc.rs`):
//!    - `grpc-encoding: gzip` decompression (valid batch + corrupt gzip + >64 MiB oversized compressed payload rejection)
//!    - `ScopeSpans.scope` (`InstrumentationScope`) + `schema_url` preservation (Protobuf out-of-order & JSON)
//!    - `STATUS_CODE_UNSET (0)` preservation + `Span.kind`, `Span.trace_state`, `Span.links` decoding
//!    - Real Protobuf `ExportTraceServiceResponse.partial_success` (`rejected_spans`, `error_message`)
//! 3. Arrow Flight SQL Spec Compliance (`src/server/grpc.rs`):
//!    - `Authorization: Basic <base64(user:pass)>` & `Handshake` Bearer token response header
//!    - Official `FlightSql.proto` `GetSqlInfo` IDs & DenseUnion variant types
//!    - Full metadata discovery (`GetCatalogs`, `GetDbSchemas`, `GetTables` incl. user DBs, Views, MVs,
//!      System Tables, `GetTableTypes`, `GetXdbcTypeInfo`, `GetPrimaryKeys`, `GetExportedKeys`,
//!      `GetImportedKeys`, `GetCrossReference`)
//!    - Single-partition bounded ticket cache (SQL query executes ONCE across `GetFlightInfo` -> `DoGet`,
//!      evicted on consumption, with strict caller principal isolation!)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use arrow_array::{
    Array, BinaryArray, BooleanArray, Int32Array, ListArray, RecordBatch, StringArray, UInt32Array,
    UnionArray,
};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{write_message, EncodedData, IpcWriteOptions};
use arrow_schema::{DataType, SchemaRef};
use flate2::write::GzEncoder;
use flate2::Compression;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::DbConfig;
use trajectdb::ingest::otlp::parse_otlp_json;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_CMD_GET_CATALOGS,
    FLIGHT_SQL_CMD_GET_CROSS_REFERENCE, FLIGHT_SQL_CMD_GET_DB_SCHEMAS,
    FLIGHT_SQL_CMD_GET_EXPORTED_KEYS, FLIGHT_SQL_CMD_GET_IMPORTED_KEYS,
    FLIGHT_SQL_CMD_GET_PRIMARY_KEYS, FLIGHT_SQL_CMD_GET_SQL_INFO, FLIGHT_SQL_CMD_GET_TABLES,
    FLIGHT_SQL_CMD_GET_TABLE_TYPES, FLIGHT_SQL_CMD_GET_XDBC_TYPE_INFO,
    FLIGHT_SQL_CMD_STATEMENT_QUERY,
};
use trajectdb::TrajectDb;

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v112_3b_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ── Minimal Strict RFC 7540 HTTP/2 Client Helpers ────────────────────────────────────────────────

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
    s.write_all(&hdr)?;
    if !payload.is_empty() {
        s.write_all(payload)?;
    }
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

fn decode_response_headers(data: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            let Some(idx) = hpack_decode_int(data, &mut pos, 7) else {
                break;
            };
            if idx == 8 {
                out.insert(":status".into(), "200".into());
            }
        } else if (b & 0x40) != 0 {
            let Some(idx) = hpack_decode_int(data, &mut pos, 6) else {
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
        } else {
            let Some(idx) = hpack_decode_int(data, &mut pos, 4) else {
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
}

fn pack_grpc_msg_raw(compressed_flag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(compressed_flag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn gzip_compress(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw).unwrap();
    enc.finish().unwrap()
}

struct GrpcCallResult {
    status: u32,
    message: String,
    headers: HashMap<String, String>,
    messages: Vec<Vec<u8>>,
    data_frame_sizes: Vec<usize>,
    window_updates_sent: usize,
    server_window_updates_received: usize,
}

fn grpc_call_full(
    addr: &str,
    path: &str,
    framed_body: &[u8],
    extra_headers: &[(&str, &str)],
    peer_max_frame_size: Option<u32>,
    strict_flow_control: bool,
) -> GrpcCallResult {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();

    let mut settings_payload = Vec::new();
    if let Some(mfs) = peer_max_frame_size {
        settings_payload.extend_from_slice(&5u16.to_be_bytes()); // SETTINGS_MAX_FRAME_SIZE
        settings_payload.extend_from_slice(&mfs.to_be_bytes());
    }
    h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &settings_payload).unwrap();

    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(&mut hdrs, ":path", path);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    for &(k, v) in extra_headers {
        hpack_encode_literal(&mut hdrs, k, v);
    }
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
    let mut data_frame_sizes = Vec::new();
    let mut conn_recv_window: i64 = 65_535;
    let mut stream_recv_window: i64 = 65_535;
    let mut unacked_bytes: u32 = 0;
    let mut window_updates_sent = 0usize;
    let mut server_window_updates_received = 0usize;

    while let Ok(Some((ftype, flags, sid, payload))) = h2_read_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]).unwrap();
            s.flush().unwrap();
        } else if ftype == FRAME_WINDOW_UPDATE {
            server_window_updates_received += 1;
        } else if sid == 1 && ftype == FRAME_HEADERS {
            decode_response_headers(&payload, &mut resp_hdrs);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        } else if sid == 1 && ftype == FRAME_DATA {
            data_frame_sizes.push(payload.len());
            if strict_flow_control {
                conn_recv_window -= payload.len() as i64;
                stream_recv_window -= payload.len() as i64;
                assert!(
                    conn_recv_window >= 0,
                    "server violated HTTP/2 connection flow-control window (remaining={conn_recv_window})"
                );
                assert!(
                    stream_recv_window >= 0,
                    "server violated HTTP/2 stream flow-control window (remaining={stream_recv_window})"
                );
                unacked_bytes += payload.len() as u32;
                if unacked_bytes >= 32_768 || conn_recv_window <= 16_384 {
                    let inc = unacked_bytes;
                    h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 0, &inc.to_be_bytes()).unwrap();
                    h2_write_frame(&mut s, FRAME_WINDOW_UPDATE, 0, 1, &inc.to_be_bytes()).unwrap();
                    s.flush().unwrap();
                    conn_recv_window += inc as i64;
                    stream_recv_window += inc as i64;
                    unacked_bytes = 0;
                    window_updates_sent += 1;
                }
            }
            resp_data.extend_from_slice(&payload);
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
        headers: resp_hdrs,
        messages,
        data_frame_sizes,
        window_updates_sent,
        server_window_updates_received,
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

fn extract_first_ticket(flight_info: &[u8]) -> Vec<u8> {
    let mut r = ProtoReader::new(flight_info);
    while let Some((field, wire)) = r.read_tag().unwrap() {
        if field == 3 && wire == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Some((ef, ew)) = er.read_tag().unwrap() {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let tk_msg = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tk_msg);
                    while let Some((tf, tw)) = tr.read_tag().unwrap() {
                        if tf == 1 && tw == WireType::LengthDelimited {
                            return tr.read_bytes().unwrap().to_vec();
                        }
                        tr.skip(tw).unwrap();
                    }
                } else {
                    er.skip(ew).unwrap();
                }
            }
        } else {
            r.skip(wire).unwrap();
        }
    }
    Vec::new()
}

fn decode_flight_data_stream(msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let opts = IpcWriteOptions::default();
    let mut ipc_stream = Vec::new();
    for msg in msgs {
        let mut r = ProtoReader::new(msg);
        let mut data_header = Vec::new();
        let mut data_body = Vec::new();
        while let Some((f, w)) = r.read_tag().unwrap() {
            match (f, w) {
                (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(w).unwrap(),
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
    ipc_stream.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None).unwrap();
    let schema = reader.schema();
    let batches = reader.map(|b| b.unwrap()).collect();
    (schema, batches)
}

fn decode_ipc_schema(bytes: &[u8]) -> SchemaRef {
    let mut buf = bytes.to_vec();
    buf.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    ArrowIpcStreamReader::try_new(Cursor::new(buf), None)
        .unwrap()
        .schema()
}

fn flight_sql_query_meta(
    addr: &str,
    auth_header: &str,
    type_url: &str,
    cmd_bytes: &[u8],
) -> (SchemaRef, Vec<RecordBatch>) {
    let desc = pb_cmd_descriptor(&pb_any(type_url, cmd_bytes));
    let fi = grpc_call_full(
        addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &desc),
        &[("authorization", auth_header)],
        Some(16_384),
        true,
    );
    assert_eq!(fi.status, 0, "GetFlightInfo({type_url}) failed: {}", fi.message);
    let ticket = extract_first_ticket(&fi.messages[0]);
    assert!(!ticket.is_empty(), "empty ticket for {type_url}");
    let dg = grpc_call_full(
        addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&ticket)),
        &[("authorization", auth_header)],
        Some(16_384),
        true,
    );
    assert_eq!(dg.status, 0, "DoGet({type_url}) failed: {}", dg.message);
    decode_flight_data_stream(&dg.messages)
}

fn kv_str(k: &str, v: &str) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_string(1, v);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, k);
    kv.write_message(2, &av.into_bytes());
    kv.into_bytes()
}

fn queries_total_from_metrics(db: &TrajectDb) -> u64 {
    let txt = db.prometheus_metrics().unwrap();
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("trajectdb_queries_total ")
            && let Ok(v) = rest.trim().parse::<u64>()
        {
            return v;
        }
    }
    panic!("trajectdb_queries_total not found in prometheus_metrics");
}

// ============================================================================
// TEST 1 — HTTP/2 peer_max_frame_size (16 KiB), WINDOW_UPDATE Flow Control,
//          Idle Timeout Reset + Clean GOAWAY on Idle Close & begin_drain()
// ============================================================================

#[test]
fn test_1_h2_max_frame_size_flow_control_idle_timeout_and_clean_goaway() {
    let dir = temp_dir("h2_transport");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-h2-admin".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Seed 220 spans with ~1 KiB output_text each -> > 220 KiB Arrow IPC payload
    // (> 16_384 max frame size AND > 65_535 default HTTP/2 initial window!).
    let payload_1k = "X".repeat(1024);
    let mut batch = Vec::with_capacity(220);
    for i in 0..220usize {
        batch.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("h2_large_span_{i:04}"),
            kind: SpanKind::Llm,
            model: "claude-sonnet-4".into(),
            status: SpanStatus::Ok,
            start_ns: 1_770_000_000_000_000_000 + (i as u64) * 1000,
            end_ns: 1_770_000_000_000_000_500 + (i as u64) * 1000,
            output_text: format!("{i:04}:{payload_1k}"),
            ..Span::default()
        });
    }
    db.ingest_spans(batch).unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 1a. Multi-64 KiB DoGet with strict RFC 7540 peer_max_frame_size = 16_384 & 65_535 window!
    let mut q_cmd = ProtoWriter::new();
    q_cmd.write_string(1, "SELECT name, output_text FROM spans ORDER BY name ASC");
    let fi_desc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &q_cmd.into_bytes()));
    let fi = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &fi_desc),
        &[("authorization", "Bearer sk-h2-admin")],
        Some(16_384),
        true,
    );
    assert_eq!(fi.status, 0, "GetFlightInfo failed: {}", fi.message);
    assert_eq!(
        fi.headers.get("grpc-accept-encoding").map(String::as_str),
        Some("gzip, identity"),
        "server must advertise grpc-accept-encoding: gzip, identity"
    );
    let ticket = extract_first_ticket(&fi.messages[0]);

    let dg = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&ticket)),
        &[("authorization", "Bearer sk-h2-admin")],
        Some(16_384),
        true,
    );
    assert_eq!(dg.status, 0, "DoGet failed: {}", dg.message);
    let total_data_bytes: usize = dg.data_frame_sizes.iter().sum();
    assert!(
        total_data_bytes > 200 * 1024,
        "expected > 200 KiB DoGet payload, got {total_data_bytes} bytes"
    );
    assert!(
        dg.data_frame_sizes.len() >= 13,
        "expected >= 13 DATA frames at 16 KiB limit, got {}",
        dg.data_frame_sizes.len()
    );
    for &fsz in &dg.data_frame_sizes {
        assert!(
            fsz <= 16_384,
            "DATA frame size {fsz} exceeded peer SETTINGS_MAX_FRAME_SIZE=16_384!"
        );
    }
    assert!(
        dg.window_updates_sent >= 3,
        "expected >= 3 WINDOW_UPDATE cycles for > 200 KiB stream, got {}",
        dg.window_updates_sent
    );
    let (_, batches) = decode_flight_data_stream(&dg.messages);
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(total_rows, 220);

    // 1b. Clean GOAWAY(NO_ERROR) on GrpcServerHandle::begin_drain()!
    {
        let mut s = TcpStream::connect(&srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(H2_PREFACE).unwrap();
        h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();
        let mut hdrs = Vec::new();
        hpack_encode_literal(&mut hdrs, ":method", "POST");
        hpack_encode_literal(&mut hdrs, ":scheme", "http");
        hpack_encode_literal(&mut hdrs, ":path", "/grpc.health.v1.Health/Check");
        hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
        h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &hdrs)
            .unwrap();
        s.flush().unwrap();

        // Drain health response on stream 1
        while let Ok(Some((ftype, flags, sid, _))) = h2_read_frame(&mut s) {
            if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
                h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]).unwrap();
                s.flush().unwrap();
            } else if sid == 1 && ftype == FRAME_HEADERS && (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        }

        // Trigger server drain -> must receive clean GOAWAY(NO_ERROR) promptly!
        srv.begin_drain();
        let mut got_clean_goaway = false;
        while let Ok(Some((ftype, _flags, sid, payload))) = h2_read_frame(&mut s) {
            if ftype == FRAME_GOAWAY {
                assert_eq!(sid, 0);
                assert!(payload.len() >= 8);
                let last_sid =
                    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                let err_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                assert_eq!(last_sid, 1, "GOAWAY last_stream_id should be 1");
                assert_eq!(err_code, 0, "GOAWAY on begin_drain() must use NO_ERROR (0)");
                got_clean_goaway = true;
                break;
            }
        }
        assert!(
            got_clean_goaway,
            "persistent HTTP/2 connection did not receive clean GOAWAY on begin_drain()"
        );
    }
    srv.stop();

    // 1c. Idle timeout resets on received frames (PING keeps connection alive past idle_timeout)
    //     and emits clean GOAWAY(NO_ERROR) once truly idle!
    let idle_srv = spawn_grpc_server(
        db.clone(),
        GrpcServerConfig::new("127.0.0.1:0").with_idle_timeout(Duration::from_millis(300)),
    )
    .unwrap();
    {
        let mut s = TcpStream::connect(&idle_srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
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

        // Keep connection alive for > 420ms (> 300ms idle_timeout!) by sending PING every 140ms!
        let started = Instant::now();
        for round in 0u8..3 {
            std::thread::sleep(Duration::from_millis(140));
            let opaque = [round, 1, 2, 3, 4, 5, 6, 7];
            h2_write_frame(&mut s, FRAME_PING, 0, 0, &opaque).unwrap();
            s.flush().unwrap();
            let (ftype, flags, sid, payload) = h2_read_frame(&mut s)
                .unwrap()
                .expect("expected PING ACK while active");
            assert_eq!(ftype, FRAME_PING, "connection dropped prematurely on round {round}");
            assert_eq!(flags & FLAG_ACK, FLAG_ACK);
            assert_eq!(sid, 0);
            assert_eq!(payload, opaque);
        }
        assert!(
            started.elapsed() >= Duration::from_millis(380),
            "connection should have stayed alive past 300ms idle_timeout via PING activity"
        );

        // Now remain idle > 300ms -> server MUST send clean GOAWAY(NO_ERROR)!
        let mut got_idle_goaway = false;
        while let Ok(Some((ftype, _flags, sid, payload))) = h2_read_frame(&mut s) {
            if ftype == FRAME_GOAWAY {
                assert_eq!(sid, 0);
                assert!(payload.len() >= 8);
                let err_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                assert_eq!(err_code, 0, "idle GOAWAY must use NO_ERROR (0)");
                got_idle_goaway = true;
                break;
            }
        }
        assert!(
            got_idle_goaway,
            "idle HTTP/2 connection must receive clean GOAWAY(NO_ERROR) on idle timeout"
        );
    }

    idle_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2 — OTLP gzip + Zip-Bomb Rejection, ScopeSpans.scope & schema_url,
//          STATUS_CODE_UNSET, Span.kind/trace_state/links, ExportTracePartialSuccess
// ============================================================================

#[test]
fn test_2_otlp_gzip_zip_bomb_scope_metadata_unset_status_and_partial_success() {
    let dir = temp_dir("otlp_fidelity");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-otlp-admin".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Create tenant_alpha (RLS: project_id = 'alpha') for partial_success testing!
    db.create_role(RoleDef {
        role_name: "tenant_alpha".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key("tenant_alpha", Some("sk-otlp-alpha"))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "rls_alpha_spans".into(),
        role_name: "tenant_alpha".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "alpha".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 2a. Gzip-compressed OTLP ExportTraceServiceRequest with out-of-order ScopeSpans.scope,
    //     schema_url, STATUS_CODE_UNSET, Span.kind, trace_state, links, & attribute precedence!
    let tid1 = TraceId::new_random();
    let sid1 = SpanId::new_random();
    let sid2 = SpanId::new_random();
    let sid3 = SpanId::new_random();
    let link_tid = TraceId::new_random();
    let link_sid = SpanId::new_random();

    let mut link1 = ProtoWriter::new();
    link1.write_bytes(1, &link_tid.0);
    link1.write_bytes(2, &link_sid.0);
    link1.write_string(3, "vendor=link1");
    link1.write_message(4, &kv_str("link.role", "upstream"));
    let mut link2 = ProtoWriter::new();
    link2.write_bytes(1, &TraceId::new_random().0);
    link2.write_bytes(2, &SpanId::new_random().0);

    // Span 1: omitted Status (-> Unset), kind = 3 (CLIENT), trace_state, 2 links, explicit override.me
    let mut sp1 = ProtoWriter::new();
    sp1.write_bytes(1, &tid1.0);
    sp1.write_bytes(2, &sid1.0);
    sp1.write_string(3, "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE");
    sp1.write_string(5, "otelcol_client_call");
    sp1.write_varint(6, 3); // SPAN_KIND_CLIENT
    sp1.write_fixed64(7, 1_770_000_001_000_000_000);
    sp1.write_fixed64(8, 1_770_000_001_100_000_000);
    sp1.write_message(9, &kv_str("override.me", "from-span"));
    sp1.write_message(13, &link1.into_bytes());
    sp1.write_message(13, &link2.into_bytes());

    // Span 2: explicit Status OK (1), kind = 2 (SERVER)
    let mut st2 = ProtoWriter::new();
    st2.write_string(2, "ok-msg");
    st2.write_varint(3, 1);
    let mut sp2 = ProtoWriter::new();
    sp2.write_bytes(1, &tid1.0);
    sp2.write_bytes(2, &sid2.0);
    sp2.write_string(5, "otelcol_server_ok");
    sp2.write_varint(6, 2); // SPAN_KIND_SERVER
    sp2.write_fixed64(7, 1_770_000_001_200_000_000);
    sp2.write_fixed64(8, 1_770_000_001_300_000_000);
    sp2.write_message(15, &st2.into_bytes());

    // Span 3: explicit Status Error (2)
    let mut st3 = ProtoWriter::new();
    st3.write_string(2, "downstream timeout");
    st3.write_varint(3, 2);
    let mut sp3 = ProtoWriter::new();
    sp3.write_bytes(1, &tid1.0);
    sp3.write_bytes(2, &sid3.0);
    sp3.write_string(5, "otelcol_error_span");
    sp3.write_fixed64(7, 1_770_000_001_400_000_000);
    sp3.write_fixed64(8, 1_770_000_001_500_000_000);
    sp3.write_message(15, &st3.into_bytes());

    let mut scope_msg = ProtoWriter::new();
    scope_msg.write_string(1, "ai.sdk.instrumentation");
    scope_msg.write_string(2, "2.4.1");
    scope_msg.write_message(3, &kv_str("scope.tier", "production"));
    scope_msg.write_message(3, &kv_str("override.me", "from-scope"));

    // Write spans (field 2) BEFORE scope (field 1) & schema_url (field 3) to test out-of-order proto!
    let mut ss = ProtoWriter::new();
    ss.write_message(2, &sp1.into_bytes());
    ss.write_message(2, &sp2.into_bytes());
    ss.write_message(2, &sp3.into_bytes());
    ss.write_message(1, &scope_msg.into_bytes());
    ss.write_string(3, "https://opentelemetry.io/schemas/1.27.0");

    let mut res = ProtoWriter::new();
    res.write_message(1, &kv_str("service.name", "otelcol-gw"));
    res.write_message(1, &kv_str("override.me", "from-resource"));
    let mut rs = ProtoWriter::new();
    rs.write_message(1, &res.into_bytes());
    rs.write_message(2, &ss.into_bytes());
    rs.write_string(3, "https://opentelemetry.io/schemas/1.26.0");

    let mut req = ProtoWriter::new();
    req.write_message(1, &rs.into_bytes());
    let gzipped = gzip_compress(&req.into_bytes());

    let exp_res = grpc_call_full(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(1, &gzipped),
        &[
            ("authorization", "Bearer sk-otlp-admin"),
            ("grpc-encoding", "gzip"),
        ],
        Some(16_384),
        true,
    );
    assert_eq!(exp_res.status, 0, "gzipped OTLP Export failed: {}", exp_res.message);

    let stored = db.get_trace_spans(&tid1).unwrap();
    assert_eq!(stored.len(), 3);
    let by_name: HashMap<&str, &Span> = stored.iter().map(|s| (s.name.as_str(), s)).collect();

    let s1 = by_name["otelcol_client_call"];
    assert_eq!(s1.status, SpanStatus::Unset, "omitted OTLP status must preserve SpanStatus::Unset");
    assert_eq!(
        s1.attributes.get("otel.scope.name").and_then(|v| v.as_str()),
        Some("ai.sdk.instrumentation")
    );
    assert_eq!(
        s1.attributes.get("otel.scope.version").and_then(|v| v.as_str()),
        Some("2.4.1")
    );
    assert_eq!(
        s1.attributes.get("otel.scope.schema_url").and_then(|v| v.as_str()),
        Some("https://opentelemetry.io/schemas/1.27.0")
    );
    assert_eq!(
        s1.attributes.get("otel.resource.schema_url").and_then(|v| v.as_str()),
        Some("https://opentelemetry.io/schemas/1.26.0")
    );
    assert_eq!(
        s1.attributes.get("scope.tier").and_then(|v| v.as_str()),
        Some("production")
    );
    assert_eq!(
        s1.attributes.get("override.me").and_then(|v| v.as_str()),
        Some("from-span"),
        "explicit span attribute must NOT be overwritten by scope or resource attribute"
    );
    assert_eq!(
        s1.attributes.get("otel.span.kind").and_then(|v| v.as_str()),
        Some("CLIENT")
    );
    assert_eq!(
        s1.attributes.get("otel.trace_state").and_then(|v| v.as_str()),
        Some("rojo=00f067aa0ba902b7,congo=t61rcWkgMzE")
    );
    assert_eq!(
        s1.attributes.get("otel.links_count").and_then(|v| v.as_i64()),
        Some(2)
    );

    let s2 = by_name["otelcol_server_ok"];
    assert_eq!(s2.status, SpanStatus::Ok);
    assert_eq!(s2.status_message, "ok-msg");
    assert_eq!(
        s2.attributes.get("otel.span.kind").and_then(|v| v.as_str()),
        Some("SERVER")
    );
    assert_eq!(
        s2.attributes.get("override.me").and_then(|v| v.as_str()),
        Some("from-scope"),
        "scope attribute must override resource attribute when span omits it"
    );

    let s3 = by_name["otelcol_error_span"];
    assert_eq!(s3.status, SpanStatus::Error);
    assert_eq!(s3.status_message, "downstream timeout");

    // 2b. Verify identical fidelity in JSON OTLP decoder (`parse_otlp_json`)!
    let json_otlp = format!(
        r#"{{
          "resourceSpans": [{{
            "schemaUrl": "https://opentelemetry.io/schemas/1.26.0",
            "resource": {{"attributes": [{{"key":"override.me","value":{{"stringValue":"from-resource"}}}}]}},
            "scopeSpans": [{{
              "schemaUrl": "https://opentelemetry.io/schemas/1.27.0",
              "scope": {{
                "name": "ai.sdk.instrumentation",
                "version": "2.4.1",
                "attributes": [
                  {{"key":"scope.tier","value":{{"stringValue":"production"}}}},
                  {{"key":"override.me","value":{{"stringValue":"from-scope"}}}}
                ]
              }},
              "spans": [{{
                "traceId": "{}",
                "spanId": "{}",
                "traceState": "rojo=00f067aa0ba902b7",
                "name": "json_unset_span",
                "kind": "SPAN_KIND_PRODUCER",
                "startTimeUnixNano": "1770000001000000000",
                "endTimeUnixNano": "1770000001100000000",
                "status": {{"code": 0}},
                "attributes": [{{"key":"override.me","value":{{"stringValue":"from-span"}}}}],
                "links": [{{"traceId": "{}", "spanId": "{}"}}]
              }}]
            }}]
          }}]
        }}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
        link_tid.to_hex(),
        link_sid.to_hex()
    );
    let jspans = parse_otlp_json(&json_otlp).unwrap();
    assert_eq!(jspans.len(), 1);
    let js = &jspans[0];
    assert_eq!(js.status, SpanStatus::Unset);
    assert_eq!(
        js.attributes.get("otel.scope.name").and_then(|v| v.as_str()),
        Some("ai.sdk.instrumentation")
    );
    assert_eq!(
        js.attributes.get("otel.scope.version").and_then(|v| v.as_str()),
        Some("2.4.1")
    );
    assert_eq!(
        js.attributes.get("otel.scope.schema_url").and_then(|v| v.as_str()),
        Some("https://opentelemetry.io/schemas/1.27.0")
    );
    assert_eq!(
        js.attributes.get("otel.span.kind").and_then(|v| v.as_str()),
        Some("PRODUCER")
    );
    assert_eq!(
        js.attributes.get("otel.trace_state").and_then(|v| v.as_str()),
        Some("rojo=00f067aa0ba902b7")
    );
    assert_eq!(
        js.attributes.get("otel.links_count").and_then(|v| v.as_i64()),
        Some(1)
    );
    assert_eq!(
        js.attributes.get("override.me").and_then(|v| v.as_str()),
        Some("from-span")
    );

    // 2c. Corrupt gzip payload -> GRPC_INVALID_ARGUMENT (3)!
    let corrupt_res = grpc_call_full(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(1, b"not-valid-gzip-bytes-123456"),
        &[
            ("authorization", "Bearer sk-otlp-admin"),
            ("grpc-encoding", "gzip"),
        ],
        None,
        false,
    );
    assert_eq!(
        corrupt_res.status, 3,
        "corrupt gzip must return GRPC_INVALID_ARGUMENT (3), got {}: {}",
        corrupt_res.status, corrupt_res.message
    );

    // 2d. Gzip oversized compressed payload (66 MiB of zeroes -> ~66 KiB wire payload, exceeds 64 MiB cap!) ->
    //     GRPC_RESOURCE_EXHAUSTED (8)!
    let bomb_gz = {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..66 {
            enc.write_all(&zeros).unwrap();
        }
        enc.finish().unwrap()
    };
    assert!(
        bomb_gz.len() < 1024 * 1024,
        "expected compact zip-bomb wire size (< 1 MiB for 66 MiB decompressed), got {}",
        bomb_gz.len()
    );
    let bomb_res = grpc_call_full(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(1, &bomb_gz),
        &[
            ("authorization", "Bearer sk-otlp-admin"),
            ("grpc-encoding", "gzip"),
        ],
        None,
        false,
    );
    assert_eq!(
        bomb_res.status, 8,
        "gzip zip-bomb (> 64 MiB) must return GRPC_RESOURCE_EXHAUSTED (8), got {}: {}",
        bomb_res.status, bomb_res.message
    );
    assert!(
        bomb_res.server_window_updates_received >= 40,
        "expected server WINDOW_UPDATE replenishment on large multi-frame inbound request, got {}",
        bomb_res.server_window_updates_received
    );

    // 2e. ExportTracePartialSuccess: mixed batch as tenant_alpha (2 valid + 1 cross-tenant 'beta' span)!
    let tid_partial = TraceId::new_random();
    let make_otlp_span = |tid: &[u8; 16], sid: &[u8; 8], name: &str, proj: Option<&str>| {
        let mut pw = ProtoWriter::new();
        pw.write_bytes(1, tid);
        pw.write_bytes(2, sid);
        pw.write_string(5, name);
        pw.write_fixed64(7, 1_770_000_002_000_000_000);
        pw.write_fixed64(8, 1_770_000_002_100_000_000);
        if let Some(p) = proj {
            pw.write_message(9, &kv_str("project_id", p));
        }
        pw.into_bytes()
    };
    let mut ss_mix = ProtoWriter::new();
    ss_mix.write_message(
        2,
        &make_otlp_span(&tid_partial.0, &SpanId::new_random().0, "alpha_ok_1", Some("alpha")),
    );
    ss_mix.write_message(
        2,
        &make_otlp_span(&tid_partial.0, &SpanId::new_random().0, "beta_rejected", Some("beta")),
    );
    ss_mix.write_message(
        2,
        &make_otlp_span(&tid_partial.0, &SpanId::new_random().0, "alpha_autostamp_2", None),
    );
    let mut rs_mix = ProtoWriter::new();
    rs_mix.write_message(2, &ss_mix.into_bytes());
    let mut req_mix = ProtoWriter::new();
    req_mix.write_message(1, &rs_mix.into_bytes());

    let ps_res = grpc_call_full(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(0, &req_mix.into_bytes()),
        &[("authorization", "Bearer sk-otlp-alpha")],
        None,
        false,
    );
    assert_eq!(ps_res.status, 0, "mixed partial batch must return GRPC_OK: {}", ps_res.message);
    assert_eq!(ps_res.messages.len(), 1);
    assert!(
        !ps_res.messages[0].is_empty(),
        "ExportTraceServiceResponse must contain partial_success field 1"
    );
    // Decode ExportTraceServiceResponse { ExportTracePartialSuccess partial_success = 1; }
    let mut resp_r = ProtoReader::new(&ps_res.messages[0]);
    let mut partial_bytes = Vec::new();
    while let Some((f, w)) = resp_r.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            partial_bytes = resp_r.read_bytes().unwrap().to_vec();
        } else {
            resp_r.skip(w).unwrap();
        }
    }
    assert!(!partial_bytes.is_empty(), "missing partial_success submessage");
    let mut ps_r = ProtoReader::new(&partial_bytes);
    let mut rejected_spans = 0i64;
    let mut err_msg = String::new();
    while let Some((f, w)) = ps_r.read_tag().unwrap() {
        match (f, w) {
            (1, WireType::Varint) => rejected_spans = ps_r.read_varint().unwrap() as i64,
            (2, WireType::LengthDelimited) => err_msg = ps_r.read_string().unwrap(),
            _ => ps_r.skip(w).unwrap(),
        }
    }
    assert_eq!(rejected_spans, 1, "expected exactly 1 rejected span in partial_success");
    assert!(
        err_msg.contains("cross-tenant") || err_msg.contains("policy"),
        "expected policy error_message in partial_success, got: {err_msg}"
    );
    // Verify 2 accepted spans were stored and 'beta_rejected' was NOT!
    let stored_mix = db.get_trace_spans(&tid_partial).unwrap();
    let stored_names: HashSet<&str> = stored_mix.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(stored_names.len(), 2);
    assert!(stored_names.contains("alpha_ok_1"));
    assert!(stored_names.contains("alpha_autostamp_2"));
    assert!(!stored_names.contains("beta_rejected"));

    // 100%-rejected batch must still fail closed with GRPC_PERMISSION_DENIED (7)!
    let mut ss_all_bad = ProtoWriter::new();
    ss_all_bad.write_message(
        2,
        &make_otlp_span(
            &TraceId::new_random().0,
            &SpanId::new_random().0,
            "beta_only",
            Some("beta"),
        ),
    );
    let mut rs_all_bad = ProtoWriter::new();
    rs_all_bad.write_message(2, &ss_all_bad.into_bytes());
    let mut req_all_bad = ProtoWriter::new();
    req_all_bad.write_message(1, &rs_all_bad.into_bytes());
    let all_bad_res = grpc_call_full(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &pack_grpc_msg_raw(0, &req_all_bad.into_bytes()),
        &[("authorization", "Bearer sk-otlp-alpha")],
        None,
        false,
    );
    assert_eq!(all_bad_res.status, 7, "100% cross-tenant batch must fail with PERMISSION_DENIED");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 3 — Arrow Flight SQL: Basic Auth + Handshake Bearer Token, Official
//          GetSqlInfo IDs/Types, Full Metadata Discovery (+ 5 new commands),
//          & Single-Partition Single-Execution Ticket Cache + Principal Isolation
// ============================================================================

#[test]
fn test_3_flight_sql_basic_auth_handshake_sql_info_metadata_and_single_exec_cache() {
    let dir = temp_dir("flight_sql_parity");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-v112".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Roles for tenant & principal isolation testing
    for (rname, rkey, proj) in [
        ("role_alpha", "sk-alpha-v112", "alpha"),
        ("role_beta", "sk-beta-v112", "beta"),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.set_role_api_key(rname, Some(rkey)).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("rls_{rname}"),
            role_name: rname.into(),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: proj.into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    // Seed spans, user database, SQL VIEW, and SQL MATERIALIZED VIEW!
    let mut sp_a = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "alpha_flight_span".into(),
        kind: SpanKind::Llm,
        model: "gpt-5".into(),
        status: SpanStatus::Ok,
        start_ns: 1_770_000_003_000_000_000,
        end_ns: 1_770_000_003_500_000_000,
        cost_usd: 0.42,
        ..Span::default()
    };
    sp_a.attributes
        .insert("project_id".into(), JsonValue::String("alpha".into()));
    let mut sp_b = Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "beta_flight_span".into(),
        kind: SpanKind::Llm,
        model: "claude-4".into(),
        status: SpanStatus::Ok,
        start_ns: 1_770_000_003_100_000_000,
        end_ns: 1_770_000_003_600_000_000,
        cost_usd: 0.99,
        ..Span::default()
    };
    sp_b.attributes
        .insert("project_id".into(), JsonValue::String("beta".into()));
    db.ingest_spans(vec![sp_a, sp_b]).unwrap();

    db.create_database("analytics_db", true, None).unwrap();
    db.query("CREATE VIEW v_live_spans AS SELECT name, model FROM spans")
        .unwrap();
    db.query("CREATE MATERIALIZED VIEW mv_model_totals AS SELECT model, COUNT(*) AS cnt FROM spans GROUP BY model")
        .unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 3a. HTTP Basic Auth (`Authorization: Basic base64(user:pass)`) + Handshake Bearer Token!
    let basic_admin = format!("Basic {}", base64_encode(b"duckdb_user:sk-admin-v112"));
    let hs = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(0, &[]),
        &[("authorization", &basic_admin)],
        Some(16_384),
        true,
    );
    assert_eq!(hs.status, 0, "Handshake with Basic auth failed: {}", hs.message);
    let returned_bearer = hs
        .headers
        .get("authorization")
        .expect("Handshake must return `authorization: Bearer <token>` response header")
        .clone();
    assert_eq!(returned_bearer, "Bearer sk-admin-v112");

    // Basic auth with empty password falls back to username as API key (matching HTTP/ClickHouse)!
    let basic_user_only = format!("Basic {}", base64_encode(b"sk-alpha-v112:"));
    let hs_u = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(0, &[]),
        &[("authorization", &basic_user_only)],
        None,
        false,
    );
    assert_eq!(hs_u.status, 0, "Basic user-only handshake failed: {}", hs_u.message);
    assert_eq!(
        hs_u.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-alpha-v112")
    );

    // PyArrow-style HandshakeRequest.payload = BasicAuth { username = 2, password = 3 }
    let mut basic_pb = ProtoWriter::new();
    basic_pb.write_string(2, "pyarrow_user");
    basic_pb.write_string(3, "sk-admin-v112");
    let mut hs_req = ProtoWriter::new();
    hs_req.write_bytes(2, &basic_pb.into_bytes());
    let hs_pb = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(0, &hs_req.into_bytes()),
        &[],
        None,
        false,
    );
    assert_eq!(hs_pb.status, 0, "BasicAuth payload Handshake failed: {}", hs_pb.message);
    assert_eq!(
        hs_pb.headers.get("authorization").map(String::as_str),
        Some("Bearer sk-admin-v112")
    );

    // Invalid Basic credentials -> GRPC_UNAUTHENTICATED (16)!
    let bad_basic = format!("Basic {}", base64_encode(b"attacker:wrong-key"));
    let hs_bad = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/Handshake",
        &pack_grpc_msg_raw(0, &[]),
        &[("authorization", &bad_basic)],
        None,
        false,
    );
    assert_eq!(hs_bad.status, 16, "bad Basic auth must return UNAUTHENTICATED (16)");

    // 3b. Official Apache Arrow Flight SQL `CommandGetSqlInfo` IDs & DenseUnion Variant Types!
    let (_, si_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_SQL_INFO,
        &[],
    );
    assert_eq!(si_batches.len(), 1);
    let info_ids = si_batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<UInt32Array>()
        .unwrap();
    let uarr = si_batches[0]
        .column(1)
        .as_any()
        .downcast_ref::<UnionArray>()
        .unwrap();
    let mut type_by_id: HashMap<u32, i8> = HashMap::new();
    let mut str_infos: HashMap<u32, String> = HashMap::new();
    let mut bool_infos: HashMap<u32, bool> = HashMap::new();
    let mut i32_infos: HashMap<u32, i32> = HashMap::new();
    let mut list_infos: HashMap<u32, usize> = HashMap::new();
    for i in 0..info_ids.len() {
        let id = info_ids.value(i);
        let tid = uarr.type_id(i);
        let off = uarr.value_offset(i);
        type_by_id.insert(id, tid);
        match tid {
            0 => {
                let s = uarr
                    .child(0)
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .unwrap()
                    .value(off);
                str_infos.insert(id, s.to_string());
            }
            1 => {
                let b = uarr
                    .child(1)
                    .as_any()
                    .downcast_ref::<BooleanArray>()
                    .unwrap()
                    .value(off);
                bool_infos.insert(id, b);
            }
            3 => {
                let v = uarr
                    .child(3)
                    .as_any()
                    .downcast_ref::<Int32Array>()
                    .unwrap()
                    .value(off);
                i32_infos.insert(id, v);
            }
            4 => {
                let l = uarr
                    .child(4)
                    .as_any()
                    .downcast_ref::<ListArray>()
                    .unwrap()
                    .value(off)
                    .len();
                list_infos.insert(id, l);
            }
            _ => {}
        }
    }
    assert_eq!(str_infos.get(&0).map(String::as_str), Some("TrajectDB"));
    assert_eq!(str_infos.get(&1).map(String::as_str), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(str_infos.get(&2).map(String::as_str), Some("60.2.0"));
    assert_eq!(bool_infos.get(&3), Some(&false));
    assert_eq!(bool_infos.get(&4), Some(&true));
    assert_eq!(bool_infos.get(&5), Some(&false));
    assert!(!type_by_id.contains_key(&6), "corrupted bool ID 6 must be removed");
    assert_eq!(type_by_id.get(&8), Some(&3), "ID 8 must be Int32 (FLIGHT_SQL_SERVER_TRANSACTION)");
    assert_eq!(i32_infos.get(&8), Some(&1));
    assert_eq!(bool_infos.get(&9), Some(&true), "ID 9 = FLIGHT_SQL_SERVER_CANCEL");
    assert_eq!(bool_infos.get(&10), Some(&true), "ID 10 = FLIGHT_SQL_SERVER_BULK_INGESTION");
    assert_eq!(bool_infos.get(&11), Some(&true), "ID 11 = FLIGHT_SQL_SERVER_INGEST_TRANSACTIONS_SUPPORTED");
    assert_eq!(bool_infos.get(&500), Some(&true), "ID 500 = SQL_DDL_CATALOG");
    assert_eq!(bool_infos.get(&501), Some(&false), "ID 501 = SQL_DDL_SCHEMA");
    assert_eq!(bool_infos.get(&502), Some(&true), "ID 502 = SQL_DDL_TABLE");
    assert_eq!(type_by_id.get(&503), Some(&3), "ID 503 = SQL_IDENTIFIER_CASE (Int32)");
    assert_eq!(str_infos.get(&504).map(String::as_str), Some("\""));
    assert_eq!(type_by_id.get(&505), Some(&3), "ID 505 = SQL_QUOTED_IDENTIFIER_CASE (Int32)");
    assert_eq!(type_by_id.get(&512), Some(&4), "ID 512 = SQL_DATETIME_FUNCTIONS (StrList, NOT Bool!)");
    assert!(*list_infos.get(&512).unwrap_or(&0) >= 2);
    assert_eq!(str_infos.get(&513).map(String::as_str), Some("\\"), "ID 513 = SQL_SEARCH_STRING_ESCAPE");
    assert_eq!(bool_infos.get(&515), Some(&true), "ID 515 = SQL_SUPPORTS_COLUMN_ALIASING");
    assert_eq!(i32_infos.get(&522), Some(&3), "ID 522 = SQL_SUPPORTED_GROUP_BY");
    assert_eq!(bool_infos.get(&563), Some(&true), "ID 563 = SQL_TRANSACTIONS_SUPPORTED");

    // 3c. Complete Metadata Discovery: GetCatalogs, GetDbSchemas, GetTableTypes, GetTables!
    let (_, cat_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_CATALOGS,
        &[],
    );
    let cat_arr = cat_batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let cats: HashSet<String> = (0..cat_arr.len()).map(|i| cat_arr.value(i).to_string()).collect();
    for want in ["trajectdb", "default", "system", "analytics_db"] {
        assert!(cats.contains(want), "GetCatalogs missing '{want}', got {cats:?}");
    }

    let (_, sch_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_DB_SCHEMAS,
        &[],
    );
    let sch_arr = sch_batches[0]
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let schemas: HashSet<String> = (0..sch_arr.len())
        .map(|i| sch_arr.value(i).to_string())
        .collect();
    for want in ["public", "default", "system", "analytics_db"] {
        assert!(schemas.contains(want), "GetDbSchemas missing '{want}', got {schemas:?}");
    }

    let (_, tt_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_TABLE_TYPES,
        &[],
    );
    let tt_arr = tt_batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let ttypes: HashSet<String> = (0..tt_arr.len()).map(|i| tt_arr.value(i).to_string()).collect();
    for want in ["TABLE", "VIEW", "MATERIALIZED VIEW", "SYSTEM TABLE"] {
        assert!(ttypes.contains(want), "GetTableTypes missing '{want}', got {ttypes:?}");
    }

    let mut gt_cmd = ProtoWriter::new();
    gt_cmd.write_varint(5, 1); // include_schema = true
    let (_, tbl_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_TABLES,
        &gt_cmd.into_bytes(),
    );
    let t_sch_col = tbl_batches[0]
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let t_name_col = tbl_batches[0]
        .column(2)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let t_type_col = tbl_batches[0]
        .column(3)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let t_ipc_col = tbl_batches[0]
        .column(4)
        .as_any()
        .downcast_ref::<BinaryArray>()
        .unwrap();
    let mut table_types_map: HashMap<(String, String), String> = HashMap::new();
    for i in 0..t_name_col.len() {
        let decoded_s = decode_ipc_schema(t_ipc_col.value(i));
        assert!(!decoded_s.fields().is_empty());
        table_types_map.insert(
            (t_sch_col.value(i).to_string(), t_name_col.value(i).to_string()),
            t_type_col.value(i).to_string(),
        );
    }
    assert_eq!(
        table_types_map.get(&("public".into(), "spans".into())).map(String::as_str),
        Some("TABLE")
    );
    assert_eq!(
        table_types_map
            .get(&("public".into(), "v_live_spans".into()))
            .map(String::as_str),
        Some("VIEW")
    );
    assert_eq!(
        table_types_map
            .get(&("public".into(), "mv_model_totals".into()))
            .map(String::as_str),
        Some("MATERIALIZED VIEW")
    );
    assert_eq!(
        table_types_map.get(&("system".into(), "tables".into())).map(String::as_str),
        Some("SYSTEM TABLE")
    );

    // 3d. New Metadata Commands: XdbcTypeInfo, PrimaryKeys, ExportedKeys, ImportedKeys, CrossReference!
    let (xdbc_schema, xdbc_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_XDBC_TYPE_INFO,
        &[],
    );
    assert_eq!(xdbc_schema.fields().len(), 19);
    assert_eq!(xdbc_schema.field(0).name(), "type_name");
    assert_eq!(xdbc_schema.field(1).name(), "data_type");
    assert_eq!(xdbc_schema.field(15).name(), "sql_data_type");
    let xdbc_names = xdbc_batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let xdbc_set: HashSet<&str> = (0..xdbc_names.len()).map(|i| xdbc_names.value(i)).collect();
    for want in ["VARCHAR", "BIGINT", "DOUBLE", "BOOLEAN", "TIMESTAMP"] {
        assert!(xdbc_set.contains(want), "GetXdbcTypeInfo missing '{want}'");
    }

    // Filter XdbcTypeInfo by data_type = -5 (BIGINT)
    let mut xdbc_filt = ProtoWriter::new();
    xdbc_filt.write_varint(1, (-5i32) as u64);
    let (_, xdbc_filt_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_XDBC_TYPE_INFO,
        &xdbc_filt.into_bytes(),
    );
    assert_eq!(xdbc_filt_batches[0].num_rows(), 1);
    assert_eq!(
        xdbc_filt_batches[0]
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .value(0),
        "BIGINT"
    );

    // CommandGetPrimaryKeys(table = "spans") -> exact 6-column schema with trace_id (1) & span_id (2)!
    let mut pk_cmd = ProtoWriter::new();
    pk_cmd.write_string(3, "spans");
    let (pk_schema, pk_batches) = flight_sql_query_meta(
        &srv.addr,
        &returned_bearer,
        FLIGHT_SQL_CMD_GET_PRIMARY_KEYS,
        &pk_cmd.into_bytes(),
    );
    let pk_col_names: Vec<&str> = pk_schema.fields().iter().map(|f| f.name().as_str()).collect();
    assert_eq!(
        pk_col_names,
        vec![
            "catalog_name",
            "db_schema_name",
            "table_name",
            "column_name",
            "key_name",
            "key_sequence"
        ]
    );
    assert_eq!(pk_batches.len(), 1);
    assert_eq!(pk_batches[0].num_rows(), 2);
    let pk_cols = pk_batches[0]
        .column(3)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let pk_seqs = pk_batches[0]
        .column(5)
        .as_any()
        .downcast_ref::<Int32Array>()
        .unwrap();
    assert_eq!((pk_cols.value(0), pk_seqs.value(0)), ("trace_id", 1));
    assert_eq!((pk_cols.value(1), pk_seqs.value(1)), ("span_id", 2));

    // CommandGetExportedKeys, CommandGetImportedKeys, CommandGetCrossReference -> exact 13-col FK schema!
    for (url, cmd_bytes) in [
        (FLIGHT_SQL_CMD_GET_EXPORTED_KEYS, {
            let mut pw = ProtoWriter::new();
            pw.write_string(3, "spans");
            pw.into_bytes()
        }),
        (FLIGHT_SQL_CMD_GET_IMPORTED_KEYS, {
            let mut pw = ProtoWriter::new();
            pw.write_string(3, "spans");
            pw.into_bytes()
        }),
        (FLIGHT_SQL_CMD_GET_CROSS_REFERENCE, {
            let mut pw = ProtoWriter::new();
            pw.write_string(3, "traces");
            pw.write_string(6, "spans");
            pw.into_bytes()
        }),
    ] {
        let (fk_schema, fk_batches) = flight_sql_query_meta(&srv.addr, &returned_bearer, url, &cmd_bytes);
        let fk_cols: Vec<&str> = fk_schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(
            fk_cols,
            vec![
                "pk_catalog_name",
                "pk_db_schema_name",
                "pk_table_name",
                "pk_column_name",
                "fk_catalog_name",
                "fk_db_schema_name",
                "fk_table_name",
                "fk_column_name",
                "key_sequence",
                "fk_key_name",
                "pk_key_name",
                "update_rule",
                "delete_rule",
            ],
            "wrong schema for {url}"
        );
        assert_eq!(fk_schema.field(11).data_type(), &DataType::UInt8);
        assert_eq!(fk_schema.field(12).data_type(), &DataType::UInt8);
        assert!(fk_batches.is_empty());
    }

    // 3e. Single-Partition Single-Execution Ticket Cache & Principal Isolation!
    let q_before = queries_total_from_metrics(&db);
    let mut sq = ProtoWriter::new();
    sq.write_string(1, "SELECT name, cost_usd FROM spans ORDER BY name ASC");
    let sq_desc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &sq.into_bytes()));
    let fi_a = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pack_grpc_msg_raw(0, &sq_desc),
        &[("authorization", "Bearer sk-alpha-v112")],
        Some(16_384),
        true,
    );
    assert_eq!(fi_a.status, 0, "GetFlightInfo as alpha failed: {}", fi_a.message);
    let q_after_fi = queries_total_from_metrics(&db);
    assert_eq!(
        q_after_fi,
        q_before + 1,
        "GetFlightInfo must execute SQL query exactly once"
    );
    let ticket_a = extract_first_ticket(&fi_a.messages[0]);

    // Cross-principal replay of ticket_a as role_beta MUST fail closed with PERMISSION_DENIED (7)
    // and MUST NOT consume or execute the cached query!
    let dg_beta_theft = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&ticket_a)),
        &[("authorization", "Bearer sk-beta-v112")],
        Some(16_384),
        true,
    );
    assert_eq!(
        dg_beta_theft.status, 7,
        "cross-principal ticket replay must fail with PERMISSION_DENIED (7)"
    );
    assert_eq!(queries_total_from_metrics(&db), q_after_fi);

    // Legitimate DoGet by role_alpha MUST hit single-execution cache (ZERO second SQL execution!)
    let dg_a_1 = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&ticket_a)),
        &[("authorization", "Bearer sk-alpha-v112")],
        Some(16_384),
        true,
    );
    assert_eq!(dg_a_1.status, 0, "DoGet cache hit failed: {}", dg_a_1.message);
    let q_after_dg1 = queries_total_from_metrics(&db);
    assert_eq!(
        q_after_dg1, q_after_fi,
        "GetFlightInfo -> DoGet MUST execute SQL query ONCE (not twice!)"
    );
    let (_, a_batches) = decode_flight_data_stream(&dg_a_1.messages);
    assert_eq!(a_batches.len(), 1);
    assert_eq!(a_batches[0].num_rows(), 1);
    assert_eq!(
        a_batches[0]
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .value(0),
        "alpha_flight_span"
    );

    // 2nd DoGet on the SAME ticket (after cache eviction on 1st consumption) falls back cleanly!
    let dg_a_2 = grpc_call_full(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pack_grpc_msg_raw(0, &pb_ticket(&ticket_a)),
        &[("authorization", "Bearer sk-alpha-v112")],
        Some(16_384),
        true,
    );
    assert_eq!(dg_a_2.status, 0);
    assert_eq!(
        queries_total_from_metrics(&db),
        q_after_dg1 + 1,
        "post-consumption replay must fall back to executing SQL cleanly"
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
