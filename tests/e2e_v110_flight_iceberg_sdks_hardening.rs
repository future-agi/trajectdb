//! TrajectDB v1.10.0 — Flight SQL, Iceberg v2, and Native Edge SDK Hardening Suite.
//!
//! Verifies all 16 hardening checks across:
//! - Arrow Flight SQL R/W (`src/server/grpc.rs`)
//! - Apache Iceberg v2 (`src/storage/iceberg.rs`, `src/storage/iceberg_catalog.rs`)
//! - Edge Policy Auth (`src/edge.rs`)
//! - C-ABI, JNI & Native Edge SDKs (`src/edge_abi.rs`, `sdk/{c,swift,android,cpp,ros2}/*`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{c_char, c_void};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicIsize, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arrow_array::builder::{Float64Builder, Int64Builder, StringBuilder};
use arrow_array::{Array, ArrayRef, Float64Array, Int64Array, RecordBatch, StringArray, UInt64Array};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{
    write_message, DictionaryTracker, EncodedData, IpcDataGenerator, IpcWriteOptions,
};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use parquet::arrow::ArrowWriter;

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::codec::varint::{encode_u64, zigzag_encode};
use trajectdb::crypto::blake3;
use trajectdb::crypto::proofs::HybridPqSigningKey;
use trajectdb::edge::TrajectEdgeDb;
use trajectdb::edge_abi::jni::*;
use trajectdb::edge_abi::{
    traject_edge_apply_sync_delta_json, traject_edge_close, traject_edge_exec_json,
    traject_edge_free_bytes, traject_edge_free_str, traject_edge_ingest_span_json,
    traject_edge_open,
};
use trajectdb::edge_flight_recorder::{
    FlightRecorderConfig, TriggerCondition, TriggerPolicy, TriggerRule,
};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, GrpcServerHandle, FLIGHT_HEADER_PARTITIONS,
    FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, FLIGHT_SQL_ACTION_CANCEL_QUERY_REQ,
    FLIGHT_SQL_ACTION_CLOSE_PREPARED_STATEMENT_REQ,
    FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ,
    FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES, FLIGHT_SQL_ACTION_END_TRANSACTION_REQ,
    FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY, FLIGHT_SQL_CMD_STATEMENT_INGEST,
    FLIGHT_SQL_CMD_STATEMENT_QUERY, FLIGHT_SQL_TICKET_RLVR_STREAM, FLIGHT_SQL_TICKET_VLA_STREAM,
};
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, export_iceberg_v2_local, export_iceberg_v2_object_store,
    write_iceberg_v2_equality_deletes_local, write_iceberg_v2_position_deletes_local,
    write_iceberg_v2_position_deletes_object_store, IcebergPositionDelete,
};
use trajectdb::storage::iceberg_catalog::IcebergExternalReader;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn temp_dir(prefix: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v110_sdks_{prefix}_{}_{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn find_tool(candidates: &[&str]) -> Option<String> {
    for &tool in candidates {
        for flag in ["--version", "-version"] {
            if let Ok(out) = Command::new(tool).arg(flag).output()
                && out.status.success()
            {
                return Some(tool.to_string());
            }
        }
    }
    None
}

/// Report a skipped native driver on the process's real stderr. libtest captures `eprintln!`
/// output from a passing test unless `--nocapture` is given, so the skip would not show.
/// Writing through the `std::io::stderr()` handle circumvention that capture.
fn report_native_driver_skip(message: &str) {
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "[SKIP] {message}");
    let _ = err.flush();
}

fn build_edge_lib_dir() -> &'static PathBuf {
    static LIB_DIR: OnceLock<PathBuf> = OnceLock::new();
    LIB_DIR.get_or_init(|| {
        let root = repo_root();
        let target_dir = root.join("target").join("edge-sdk-hardening-e2e");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
        let output = Command::new(&cargo)
            .current_dir(&root)
            .args([
                "build",
                "--locked",
                "--no-default-features",
                "--features",
                "edge",
                "--lib",
                "--target-dir",
            ])
            .arg(&target_dir)
            .output()
            .expect("spawn cargo build for edge lib");
        assert!(
            output.status.success(),
            "cargo build edge lib failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        target_dir.join("debug")
    })
}

// ============================================================================
// Minimal RFC 7540 HTTP/2 + gRPC Flight SQL Client Helpers
// ============================================================================

fn write_h2_frame(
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

fn read_h2_frame(s: &mut TcpStream) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match s.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(_) => return Ok(None),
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
        if *pos >= data.len() || shift > 28 {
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
    if *pos >= data.len() {
        return None;
    }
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
            let idx = hpack_decode_int(data, &mut pos, 7).unwrap_or(0);
            if idx == 8 {
                out.insert(":status".into(), "200".into());
            }
        } else if (b & 0x40) != 0 {
            let idx = hpack_decode_int(data, &mut pos, 6).unwrap_or(0);
            let name = if idx == 0 {
                hpack_decode_string(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let val = hpack_decode_string(data, &mut pos).unwrap_or_default();
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        } else if (b & 0x20) != 0 {
            let _ = hpack_decode_int(data, &mut pos, 5);
        } else {
            let idx = hpack_decode_int(data, &mut pos, 4).unwrap_or(0);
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

fn pack_grpc_msg(proto: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + proto.len());
    out.push(0);
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(proto);
    out
}

fn grpc_stream_call(
    addr: &str,
    path: &str,
    req_msgs: &[Vec<u8>],
    api_key: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    write_h2_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(&mut hdrs, ":path", path);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    if let Some(k) = api_key {
        hpack_encode_literal(&mut hdrs, "authorization", &format!("Bearer {k}"));
    }
    for (hk, hv) in extra_headers {
        hpack_encode_literal(&mut hdrs, hk, hv);
    }

    if req_msgs.is_empty() {
        write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, 1, &hdrs)
            .unwrap();
    } else {
        write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        let mut combined = Vec::new();
        for m in req_msgs {
            combined.extend_from_slice(&pack_grpc_msg(m));
        }
        let chunks: Vec<&[u8]> = combined.chunks(16 * 1024).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let flags = if idx + 1 == chunks.len() {
                FLAG_END_STREAM
            } else {
                0
            };
            write_h2_frame(&mut s, FRAME_DATA, flags, 1, chunk).unwrap();
        }
    }
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Ok(Some((ftype, flags, sid, payload))) = read_h2_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            let _ = write_h2_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ftype == FRAME_HEADERS {
            decode_response_headers(&payload, &mut resp_hdrs);
            if (flags & FLAG_END_STREAM) != 0 {
                break;
            }
        } else if sid == 1 && ftype == FRAME_DATA {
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
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        if pos + 5 + mlen > resp_data.len() {
            break;
        }
        msgs.push(resp_data[pos + 5..pos + 5 + mlen].to_vec());
        pos += 5 + mlen;
    }
    (status, message, msgs)
}

fn grpc_call(
    addr: &str,
    path: &str,
    proto: &[u8],
    api_key: Option<&str>,
) -> (u32, String, Vec<Vec<u8>>) {
    grpc_stream_call(addr, path, &[proto.to_vec()], api_key, &[])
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
    pw.write_varint(1, 2); // CMD
    pw.write_bytes(2, cmd);
    pw.into_bytes()
}

fn pb_action(action_type: &str, body: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, action_type);
    if !body.is_empty() {
        pw.write_bytes(2, body);
    }
    pw.into_bytes()
}

fn pb_ticket(ticket_bytes: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_bytes(1, ticket_bytes);
    pw.into_bytes()
}

fn pb_flight_data(descriptor: Option<&[u8]>, header: &[u8], body: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    if let Some(d) = descriptor {
        pw.write_bytes(1, d);
    }
    if !header.is_empty() {
        pw.write_bytes(2, header);
    }
    if !body.is_empty() {
        pw.write_bytes(4, body);
    }
    pw.into_bytes()
}

fn encode_batches_as_flight_data(descriptor: &[u8], batches: &[RecordBatch]) -> Vec<Vec<u8>> {
    assert!(!batches.is_empty());
    let ipc_gen = IpcDataGenerator::default();
    let opts = IpcWriteOptions::default();
    let mut dict = DictionaryTracker::new(false);
    let schema_enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(
        batches[0].schema().as_ref(),
        &mut dict,
        &opts,
    );
    let mut msgs = vec![pb_flight_data(
        Some(descriptor),
        &schema_enc.ipc_message,
        &schema_enc.arrow_data,
    )];
    let mut write_ctx = Default::default();
    for batch in batches {
        let (_dicts, batch_enc) = ipc_gen
            .encode(batch, &mut dict, &opts, &mut write_ctx)
            .expect("encode arrow batch");
        msgs.push(pb_flight_data(
            None,
            &batch_enc.ipc_message,
            &batch_enc.arrow_data,
        ));
    }
    msgs
}

fn parse_flight_info_tickets(flight_info_proto: &[u8]) -> Vec<Vec<u8>> {
    let mut r = ProtoReader::new(flight_info_proto);
    let mut tickets = Vec::new();
    while let Some((f, wt)) = r.read_tag().unwrap() {
        if f == 3 && wt == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Some((ef, ewt)) = er.read_tag().unwrap() {
                if ef == 1 && ewt == WireType::LengthDelimited {
                    let tmsg = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tmsg);
                    while let Some((tf, twt)) = tr.read_tag().unwrap() {
                        if tf == 1 && twt == WireType::LengthDelimited {
                            tickets.push(tr.read_bytes().unwrap().to_vec());
                        } else {
                            tr.skip(twt).unwrap();
                        }
                    }
                } else {
                    er.skip(ewt).unwrap();
                }
            }
        } else {
            r.skip(wt).unwrap();
        }
    }
    tickets
}

fn decode_flight_data_stream(msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let mut ipc_stream = Vec::new();
    let opts = IpcWriteOptions::default();
    for msg in msgs {
        let mut r = ProtoReader::new(msg);
        let mut header = Vec::new();
        let mut body = Vec::new();
        while let Some((f, wt)) = r.read_tag().unwrap() {
            match (f, wt) {
                (2, WireType::LengthDelimited) => header = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => body = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(wt).unwrap(),
            }
        }
        if !header.is_empty() {
            let enc = EncodedData {
                ipc_message: header,
                arrow_data: body,
            };
            write_message(&mut ipc_stream, enc, &opts).unwrap();
        }
    }
    ipc_stream.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None)
        .expect("Arrow IPC StreamReader from FlightData");
    let schema = reader.schema();
    let batches: Vec<RecordBatch> = reader.map(|b| b.expect("arrow batch")).collect();
    (schema, batches)
}

fn decode_action_result_body(resp_msgs: &[Vec<u8>]) -> Vec<u8> {
    assert!(!resp_msgs.is_empty(), "expected DoAction Result message");
    let mut r = ProtoReader::new(&resp_msgs[0]);
    while let Some((f, wt)) = r.read_tag().unwrap() {
        if f == 1 && wt == WireType::LengthDelimited {
            return r.read_bytes().unwrap().to_vec();
        }
        r.skip(wt).unwrap();
    }
    Vec::new()
}

fn unwrap_any(raw: &[u8]) -> (String, Vec<u8>) {
    let mut r = ProtoReader::new(raw);
    let mut t = String::new();
    let mut v = Vec::new();
    while let Some((f, wt)) = r.read_tag().unwrap() {
        match (f, wt) {
            (1, WireType::LengthDelimited) => t = r.read_string().unwrap(),
            (2, WireType::LengthDelimited) => v = r.read_bytes().unwrap().to_vec(),
            _ => r.skip(wt).unwrap(),
        }
    }
    (t, v)
}

fn create_prepared_stmt(
    addr: &str,
    sql: &str,
    api_key: Option<&str>,
) -> (u32, String, Vec<u8>, Vec<u8>) {
    let mut req = ProtoWriter::new();
    req.write_string(1, sql);
    let body = pb_any(
        FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ,
        &req.into_bytes(),
    );
    let (status, msg, msgs) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action("CreatePreparedStatement", &body),
        api_key,
    );
    if status != 0 {
        return (status, msg, Vec::new(), Vec::new());
    }
    let res_any = decode_action_result_body(&msgs);
    let (res_type, res_val) = unwrap_any(&res_any);
    assert_eq!(res_type, FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES);
    let mut r = ProtoReader::new(&res_val);
    let mut handle = Vec::new();
    let mut dataset_schema = Vec::new();
    while let Some((f, wt)) = r.read_tag().unwrap() {
        match (f, wt) {
            (1, WireType::LengthDelimited) => handle = r.read_bytes().unwrap().to_vec(),
            (2, WireType::LengthDelimited) => dataset_schema = r.read_bytes().unwrap().to_vec(),
            _ => r.skip(wt).unwrap(),
        }
    }
    (status, msg, handle, dataset_schema)
}

fn close_prepared_stmt(addr: &str, handle: &[u8], api_key: Option<&str>) -> u32 {
    let mut req = ProtoWriter::new();
    req.write_bytes(1, handle);
    let body = pb_any(
        FLIGHT_SQL_ACTION_CLOSE_PREPARED_STATEMENT_REQ,
        &req.into_bytes(),
    );
    let (status, _, _) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action("ClosePreparedStatement", &body),
        api_key,
    );
    status
}

fn bind_prepared_query_params(
    addr: &str,
    handle: &[u8],
    batches: &[RecordBatch],
    api_key: Option<&str>,
) -> (u32, String) {
    let mut cmd = ProtoWriter::new();
    cmd.write_bytes(1, handle);
    let desc = pb_cmd_descriptor(&pb_any(
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
        &cmd.into_bytes(),
    ));
    let msgs = encode_batches_as_flight_data(&desc, batches);
    let (status, msg, _) = grpc_stream_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &msgs,
        api_key,
        &[],
    );
    (status, msg)
}

fn exec_prepared_query(
    addr: &str,
    handle: &[u8],
    api_key: Option<&str>,
) -> (u32, String, Vec<RecordBatch>) {
    let mut cmd = ProtoWriter::new();
    cmd.write_bytes(1, handle);
    let desc = pb_cmd_descriptor(&pb_any(
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
        &cmd.into_bytes(),
    ));
    let (st, msg, info_msgs) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &desc,
        api_key,
    );
    if st != 0 {
        return (st, msg, Vec::new());
    }
    let tickets = parse_flight_info_tickets(&info_msgs[0]);
    assert_eq!(tickets.len(), 1);
    let (gst, gmsg, data_msgs) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&tickets[0]),
        api_key,
    );
    if gst != 0 {
        return (gst, gmsg, Vec::new());
    }
    let (_, batches) = decode_flight_data_stream(&data_msgs);
    (0, String::new(), batches)
}

fn spawn_test_grpc_server(db: TrajectDb) -> GrpcServerHandle {
    spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).expect("spawn grpc server")
}

// ============================================================================
// Minimal Spec-Compliant Avro OCF Helper for Custom Iceberg v2 Test Fixtures
// ============================================================================

fn avro_write_long(v: i64, out: &mut Vec<u8>) {
    encode_u64(zigzag_encode(v), out);
}

fn avro_write_int(v: i32, out: &mut Vec<u8>) {
    avro_write_long(v as i64, out);
}

fn avro_write_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    avro_write_long(bytes.len() as i64, out);
    out.extend_from_slice(bytes);
}

fn avro_write_str(s: &str, out: &mut Vec<u8>) {
    avro_write_bytes(s.as_bytes(), out);
}

fn encode_avro_ocf_records(
    schema_json: &str,
    extra_meta: &[(&str, &str)],
    datums: &[Vec<u8>],
    sync_seed: &[u8],
) -> Vec<u8> {
    let sync = blake3::hash(sync_seed);
    let sync16 = &sync[0..16];
    let body_len: usize = datums.iter().map(|d| d.len()).sum();
    let mut out = Vec::with_capacity(schema_json.len() + body_len + 256);
    out.extend_from_slice(b"Obj\x01");
    avro_write_long((2 + extra_meta.len()) as i64, &mut out);
    avro_write_str("avro.schema", &mut out);
    avro_write_bytes(schema_json.as_bytes(), &mut out);
    avro_write_str("avro.codec", &mut out);
    avro_write_bytes(b"null", &mut out);
    for (k, v) in extra_meta {
        avro_write_str(k, &mut out);
        avro_write_bytes(v.as_bytes(), &mut out);
    }
    out.push(0x00);
    out.extend_from_slice(sync16);
    if !datums.is_empty() {
        avro_write_long(datums.len() as i64, &mut out);
        avro_write_long(body_len as i64, &mut out);
        for d in datums {
            out.extend_from_slice(d);
        }
        out.extend_from_slice(sync16);
    }
    out
}

struct TestManifestEntry {
    snapshot_id: i64,
    seq: i64,
    content: i32,
    file_path: String,
    record_count: i64,
    file_size: i64,
    eq_ids: Option<Vec<i32>>,
}

fn encode_test_manifest_avro(is_delete: bool, entries: &[TestManifestEntry]) -> Vec<u8> {
    const SCHEMA: &str = r#"{"type":"record","name":"manifest_entry","fields":[{"name":"status","type":"int","field-id":0},{"name":"snapshot_id","type":["null","long"],"default":null,"field-id":1},{"name":"sequence_number","type":["null","long"],"default":null,"field-id":3},{"name":"file_sequence_number","type":["null","long"],"default":null,"field-id":4},{"name":"data_file","type":{"type":"record","name":"r2","fields":[{"name":"content","type":"int","field-id":134},{"name":"file_path","type":"string","field-id":100},{"name":"file_format","type":"string","field-id":101},{"name":"partition","type":{"type":"record","name":"r102","fields":[]},"field-id":102},{"name":"record_count","type":"long","field-id":103},{"name":"file_size_in_bytes","type":"long","field-id":104},{"name":"equality_ids","type":["null",{"type":"array","items":"int","element-id":136}],"default":null,"field-id":135}]},"field-id":2}]}"#;
    let mut datums = Vec::with_capacity(entries.len());
    for e in entries {
        let mut d = Vec::new();
        avro_write_int(1, &mut d); // status = ADDED
        avro_write_long(1, &mut d);
        avro_write_long(e.snapshot_id, &mut d);
        avro_write_long(1, &mut d);
        avro_write_long(e.seq, &mut d);
        avro_write_long(1, &mut d);
        avro_write_long(e.seq, &mut d);
        avro_write_int(e.content, &mut d);
        avro_write_str(&e.file_path, &mut d);
        avro_write_str("PARQUET", &mut d);
        avro_write_long(e.record_count, &mut d);
        avro_write_long(e.file_size, &mut d);
        match &e.eq_ids {
            Some(ids) if !ids.is_empty() => {
                avro_write_long(1, &mut d);
                avro_write_long(ids.len() as i64, &mut d);
                for &id in ids {
                    avro_write_int(id, &mut d);
                }
                avro_write_long(0, &mut d);
            }
            _ => avro_write_long(0, &mut d),
        }
        datums.push(d);
    }
    let content_str = if is_delete { "deletes" } else { "data" };
    encode_avro_ocf_records(
        SCHEMA,
        &[("format-version", "2"), ("content", content_str)],
        &datums,
        b"sec_manifest",
    )
}

struct TestManifestListEntry {
    path: String,
    len: usize,
    content: i32,
    seq: i64,
    snap_id: i64,
    files: i32,
    rows: i64,
}

fn encode_test_manifest_list_avro(
    snap_id: i64,
    seq: i64,
    entries: &[TestManifestListEntry],
) -> Vec<u8> {
    const SCHEMA: &str = r#"{"type":"record","name":"manifest_file","fields":[{"name":"manifest_path","type":"string","field-id":500},{"name":"manifest_length","type":"long","field-id":501},{"name":"partition_spec_id","type":"int","field-id":502},{"name":"content","type":"int","field-id":517},{"name":"sequence_number","type":"long","field-id":515},{"name":"min_sequence_number","type":"long","field-id":516},{"name":"added_snapshot_id","type":"long","field-id":503},{"name":"added_files_count","type":"int","field-id":504},{"name":"existing_files_count","type":"int","field-id":505},{"name":"deleted_files_count","type":"int","field-id":506},{"name":"added_rows_count","type":"long","field-id":512},{"name":"existing_rows_count","type":"long","field-id":513},{"name":"deleted_rows_count","type":"long","field-id":514}]}"#;
    let mut datums = Vec::with_capacity(entries.len());
    for e in entries {
        let mut d = Vec::new();
        avro_write_str(&e.path, &mut d);
        avro_write_long(e.len as i64, &mut d);
        avro_write_int(0, &mut d);
        avro_write_int(e.content, &mut d);
        avro_write_long(e.seq, &mut d);
        avro_write_long(e.seq, &mut d);
        avro_write_long(e.snap_id, &mut d);
        avro_write_int(e.files, &mut d);
        avro_write_int(0, &mut d);
        avro_write_int(0, &mut d);
        avro_write_long(e.rows, &mut d);
        avro_write_long(0, &mut d);
        avro_write_long(0, &mut d);
        datums.push(d);
    }
    let s1 = snap_id.to_string();
    let s2 = seq.to_string();
    encode_avro_ocf_records(
        SCHEMA,
        &[
            ("snapshot-id", s1.as_str()),
            ("sequence-number", s2.as_str()),
            ("format-version", "2"),
        ],
        &datums,
        b"sec_manifest-list",
    )
}

fn write_parquet_bytes(batch: &RecordBatch) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut buf, batch.schema(), None).unwrap();
    writer.write(batch).unwrap();
    writer.close().unwrap();
    buf
}

// ============================================================================
// TEST 1: [T2F-1] & [T2F-5] Prepared-Statement Lexing, Injection, Mixed Placeholders, LIMIT ?
// ============================================================================

#[test]
fn test_01_flight_sql_prepared_binding_lexing_and_injection() {
    let dir = temp_dir("t2f1");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE items (id INT, label TEXT)").unwrap();
    db.query("INSERT INTO items (id, label) VALUES (10, 'alpha'), (20, 'beta'), (30, 'gamma')")
        .unwrap();
    let srv = spawn_test_grpc_server(db.clone());

    // 1. Negative int & negative float bound into `-$1` MUST NOT form `--` SQL line comment!
    let (st, msg, h_neg_int, _) = create_prepared_stmt(&srv.addr, "SELECT -$1 AS val", None);
    assert_eq!(st, 0, "prepare -$1 int failed: {msg}");
    let p_neg_int = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Int64, false)])),
        vec![Arc::new(Int64Array::from(vec![-5i64])) as ArrayRef],
    )
    .unwrap();
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_neg_int, &[p_neg_int], None);
    assert_eq!(bst, 0, "bind -5 failed: {bmsg}");
    let (est, emsg, batches) = exec_prepared_query(&srv.addr, &h_neg_int, None);
    assert_eq!(est, 0, "exec -$1 with -5 failed: {emsg}");
    let col = batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<Int64Array>()
        .expect("Int64 result");
    assert_eq!(col.value(0), 5, "-(-5) must evaluate to 5, not comment out SQL!");

    let (st, msg, h_neg_flt, _) = create_prepared_stmt(&srv.addr, "SELECT -$1 AS val", None);
    assert_eq!(st, 0, "prepare -$1 float failed: {msg}");
    let p_neg_flt = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Float64, false)])),
        vec![Arc::new(Float64Array::from(vec![-2.5f64])) as ArrayRef],
    )
    .unwrap();
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_neg_flt, &[p_neg_flt], None);
    assert_eq!(bst, 0, "bind -2.5 failed: {bmsg}");
    let (est, emsg, batches) = exec_prepared_query(&srv.addr, &h_neg_flt, None);
    assert_eq!(est, 0, "exec -$1 with -2.5 failed: {emsg}");
    let fcol = batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<Float64Array>()
        .expect("Float64 result");
    assert!(
        (fcol.value(0) - 2.5).abs() < 1e-9,
        "-(-2.5) must evaluate to 2.5, not comment out SQL!"
    );

    // 2. `E'...'` backslash escape strings: `$1` inside `E'it\'s $1 literal'` MUST stay literal,
    //    and `E'tail\\'` MUST end the literal properly so `$1` outside binds normally!
    let (st, msg, h_esc, _) = create_prepared_stmt(
        &srv.addr,
        r"SELECT E'it\'s $1 literal' AS lit, E'tail\\' AS slash, $1 AS bound",
        None,
    );
    assert_eq!(st, 0, "prepare E'...' failed: {msg}");
    let p_esc = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Utf8, false)])),
        vec![Arc::new(StringArray::from(vec!["SAFE_BOUND"])) as ArrayRef],
    )
    .unwrap();
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_esc, &[p_esc], None);
    assert_eq!(bst, 0, "bind E'...' failed: {bmsg}");
    let (est, emsg, batches) = exec_prepared_query(&srv.addr, &h_esc, None);
    assert_eq!(est, 0, "exec E'...' failed: {emsg}");
    let lit = batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .value(0);
    let slash = batches[0]
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .value(0);
    let bound = batches[0]
        .column(2)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap()
        .value(0);
    assert_eq!(lit, "it's $1 literal");
    assert_eq!(slash, r"tail\");
    assert_eq!(bound, "SAFE_BOUND");

    // 3. `E$1` token gluing prevention: binding string `a\nb` into `SELECT E$1` must NOT glue
    //    `E` and `'a\nb'` into a valid PostgreSQL escape string literal `E'a\nb'`!
    let (st_e, _, h_glue, _) = create_prepared_stmt(&srv.addr, "SELECT E$1", None);
    if st_e == 0 {
        let p_glue = RecordBatch::try_new(
            Arc::new(Schema::new(vec![Field::new("$1", DataType::Utf8, false)])),
            vec![Arc::new(StringArray::from(vec![r"a\nb"])) as ArrayRef],
        )
        .unwrap();
        let (bst_e, _) = bind_prepared_query_params(&srv.addr, &h_glue, &[p_glue], None);
        if bst_e == 0 {
            let (est_e, _, _) = exec_prepared_query(&srv.addr, &h_glue, None);
            assert_ne!(
                est_e, 0,
                "SELECT E$1 must NOT glue E + literal into valid escape string E'a\\nb'"
            );
        }
    }

    // 4. Mixing `?` and `$1` placeholders MUST be rejected with GRPC_INVALID_ARGUMENT (3).
    let (st, msg, _, _) = create_prepared_stmt(&srv.addr, "SELECT ?, $1 FROM items", None);
    assert_eq!(
        st, 3,
        "mixing ? and $1 must fail with INVALID_ARGUMENT (3), got {st}: {msg}"
    );

    // 5. [T2F-5] `LIMIT ?` prepared statement (with expression so fast path doesn't circumvention probe):
    let (st, msg, h_lim, dataset_schema_ipc) = create_prepared_stmt(
        &srv.addr,
        "SELECT id + 1 AS next_id, label FROM items ORDER BY id LIMIT ?",
        None,
    );
    assert_eq!(st, 0, "prepare SELECT ... LIMIT ? failed: {msg}");
    assert!(
        !dataset_schema_ipc.is_empty(),
        "prepared LIMIT ? must return non-empty inferred dataset schema"
    );
    let p_lim = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Int64, false)])),
        vec![Arc::new(Int64Array::from(vec![1i64])) as ArrayRef],
    )
    .unwrap();
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_lim, &[p_lim], None);
    assert_eq!(bst, 0, "bind LIMIT 1 failed: {bmsg}");
    let (est, emsg, batches) = exec_prepared_query(&srv.addr, &h_lim, None);
    assert_eq!(est, 0, "exec LIMIT 1 failed: {emsg}");
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(total_rows, 1, "LIMIT 1 must return exactly 1 row");
    let first_next_id = batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<Int64Array>()
        .unwrap()
        .value(0);
    assert_eq!(first_next_id, 11);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2: [T2F-2] Prepared-Statement Parameter & Per-Role Memory resource-limit Caps
// ============================================================================

#[test]
fn test_02_flight_sql_prepared_param_memory_dos_caps() {
    let dir = temp_dir("t2f2");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let srv = spawn_test_grpc_server(db);

    // 1. Read-only CommandPreparedStatementQuery MUST reject > 1 parameter row (INVALID_ARGUMENT = 3).
    let (st, msg, h_multi, _) = create_prepared_stmt(&srv.addr, "SELECT $1 AS x", None);
    assert_eq!(st, 0, "prepare failed: {msg}");
    let two_rows = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Int64, false)])),
        vec![Arc::new(Int64Array::from(vec![1i64, 2i64])) as ArrayRef],
    )
    .unwrap();
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_multi, &[two_rows], None);
    assert_eq!(
        bst, 3,
        "read-only prepared query with 2 bound rows must fail with INVALID_ARGUMENT (3), got {bst}: {bmsg}"
    );

    // 2. Single row exceeding MAX_PREPARED_QUERY_PARAM_BYTES (256 KiB) MUST fail with RESOURCE_EXHAUSTED (8).
    let big_str = "A".repeat(300 * 1024);
    let big_batch = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Utf8, false)])),
        vec![Arc::new(StringArray::from(vec![big_str.as_str()])) as ArrayRef],
    )
    .unwrap();
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_multi, &[big_batch], None);
    assert_eq!(
        bst, 8,
        "300 KiB bound param batch must fail with RESOURCE_EXHAUSTED (8), got {bst}: {bmsg}"
    );
    assert_eq!(close_prepared_stmt(&srv.addr, &h_multi, None), 0);

    // 3. Per-role 4 MiB memory cap across multiple prepared handles: binding ~200 KiB per handle
    //    must hit RESOURCE_EXHAUSTED (8) around handle #20..#21, and closing handles frees budget!
    let chunk_200k = "B".repeat(200 * 1024);
    let batch_200k = RecordBatch::try_new(
        Arc::new(Schema::new(vec![Field::new("$1", DataType::Utf8, false)])),
        vec![Arc::new(StringArray::from(vec![chunk_200k.as_str()])) as ArrayRef],
    )
    .unwrap();

    let mut handles = Vec::new();
    let mut hit_cap = false;
    for _ in 0..25 {
        let (cst, _, h, _) = create_prepared_stmt(&srv.addr, "SELECT $1 AS payload", None);
        if cst == 8 {
            hit_cap = true;
            break;
        }
        assert_eq!(cst, 0);
        handles.push(h.clone());
        let (bst, _) =
            bind_prepared_query_params(&srv.addr, &h, std::slice::from_ref(&batch_200k), None);
        if bst == 8 {
            hit_cap = true;
            break;
        }
        assert_eq!(bst, 0);
    }
    assert!(
        hit_cap,
        "per-role 4 MiB prepared statement memory cap MUST trigger RESOURCE_EXHAUSTED (8)"
    );
    assert!(
        handles.len() <= 21,
        "expected cap to trigger at <= 21 handles (~4 MiB), got {}",
        handles.len()
    );

    // Closing all handles frees the per-role budget so a fresh handle + 200 KiB bind succeeds again!
    for h in &handles {
        assert_eq!(close_prepared_stmt(&srv.addr, h, None), 0);
    }
    let (cst, _, h_fresh, _) = create_prepared_stmt(&srv.addr, "SELECT $1 AS payload", None);
    assert_eq!(cst, 0, "fresh prepared statement after closing old handles must succeed");
    let (bst, bmsg) = bind_prepared_query_params(&srv.addr, &h_fresh, &[batch_200k], None);
    assert_eq!(bst, 0, "fresh bind after budget release must succeed: {bmsg}");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 3: [T2F-3] Signed Ticket Enforcement & Cross-Tenant Cancel Isolation
// ============================================================================

#[test]
fn test_03_flight_sql_signed_cancel_and_cross_tenant_isolation() {
    let dir = temp_dir("t2f3");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE secrets (id INT, tenant_id TEXT, msg TEXT)")
        .unwrap();
    db.query(
        "INSERT INTO secrets (id, tenant_id, msg) VALUES \
         (1, 'tenant_a', 'a1'), (2, 'tenant_a', 'a2'), (3, 'tenant_b', 'b1')",
    )
    .unwrap();

    for (role, key, tenant) in [
        ("role_a", "sk-role-a", "tenant_a"),
        ("role_b", "sk-role-b", "tenant_b"),
    ] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.set_role_api_key(role, Some(key)).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("rls_{role}_secrets"),
            role_name: role.into(),
            table_name: "secrets".into(),
            filter_column: "tenant_id".into(),
            filter_value: tenant.into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    let srv = spawn_test_grpc_server(db);

    // 1. Unsigned raw UTF-8 ticket & unsigned Any(CommandStatementQuery) ticket MUST be rejected
    //    in BOTH CancelFlightInfo and CancelQuery with GRPC_INVALID_ARGUMENT (3)!
    let mut raw_cmd = ProtoWriter::new();
    raw_cmd.write_string(1, "SELECT * FROM secrets");
    let unsigned_any_ticket = pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &raw_cmd.into_bytes());

    for bad_ticket in [b"SELECT * FROM secrets".as_slice(), unsigned_any_ticket.as_slice()] {
        let mut ep = ProtoWriter::new();
        ep.write_bytes(1, &pb_ticket(bad_ticket));
        let mut info = ProtoWriter::new();
        info.write_bytes(3, &ep.into_bytes());
        let info_bytes = info.into_bytes();
        let mut cancel_req = ProtoWriter::new();
        cancel_req.write_bytes(1, &info_bytes);
        let (st, msg, _) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &pb_action("CancelFlightInfo", &cancel_req.into_bytes()),
            Some("sk-role-a"),
        );
        assert_eq!(
            st, 3,
            "CancelFlightInfo must reject unsigned ticket with INVALID_ARGUMENT (3), got {st}: {msg}"
        );

        let mut cq = ProtoWriter::new();
        cq.write_bytes(1, &info_bytes);
        let cq_body = pb_any(FLIGHT_SQL_ACTION_CANCEL_QUERY_REQ, &cq.into_bytes());
        let (st2, msg2, _) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &pb_action("CancelQuery", &cq_body),
            Some("sk-role-a"),
        );
        assert_eq!(
            st2, 3,
            "CancelQuery must reject unsigned ticket with INVALID_ARGUMENT (3), got {st2}: {msg2}"
        );
    }

    // 2. Tenant A issues a partitioned query -> receives server-signed TFS1 tickets bound to (role_a, tenant_a).
    let mut qcmd = ProtoWriter::new();
    qcmd.write_string(1, "SELECT id, msg FROM secrets ORDER BY id");
    let qdesc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &qcmd.into_bytes()));
    let (st, msg, info_msgs) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &[qdesc],
        Some("sk-role-a"),
        &[(FLIGHT_HEADER_PARTITIONS, "2")],
    );
    assert_eq!(st, 0, "Tenant A GetFlightInfo failed: {msg}");
    let tickets_a = parse_flight_info_tickets(&info_msgs[0]);
    assert_eq!(tickets_a.len(), 2);
    assert!(
        tickets_a[0].windows(4).any(|w| w == b"TFS1"),
        "Flight SQL TicketStatementQuery must contain a server-signed TFS1 handle"
    );

    // 3. Tenant B tries to CancelFlightInfo using Tenant A's signed FlightInfo -> PERMISSION_DENIED (7)!
    let mut cancel_a_req = ProtoWriter::new();
    cancel_a_req.write_bytes(1, &info_msgs[0]);
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action("CancelFlightInfo", &cancel_a_req.into_bytes()),
        Some("sk-role-b"),
    );
    assert_eq!(
        st, 7,
        "Cross-tenant CancelFlightInfo must fail with PERMISSION_DENIED (7), got {st}: {msg}"
    );

    // 4. Tenant B tries DoGet on Tenant A's signed ticket -> PERMISSION_DENIED (7)!
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&tickets_a[0]),
        Some("sk-role-b"),
    );
    assert_eq!(
        st, 7,
        "Cross-tenant DoGet on signed ticket must fail with PERMISSION_DENIED (7), got {st}: {msg}"
    );

    // 5. Tenant A's ticket #0 MUST STILL SUCCEED!
    let (st, msg, data_msgs) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&tickets_a[0]),
        Some("sk-role-a"),
    );
    assert_eq!(
        st, 0,
        "Tenant A DoGet must still succeed after cross-tenant cancel attempt: {msg}"
    );
    let (_, batches) = decode_flight_data_stream(&data_msgs);
    let rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert!(rows >= 1, "Tenant A partition 0 must return rows");

    // 6. Tenant A cancels its own FlightInfo -> succeeds (0), and subsequent DoGet on ticket #1 -> CANCELLED (1)!
    let mut cancel_self = ProtoWriter::new();
    cancel_self.write_bytes(1, &info_msgs[0]);
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action("CancelFlightInfo", &cancel_self.into_bytes()),
        Some("sk-role-a"),
    );
    assert_eq!(st, 0, "Owner CancelFlightInfo must succeed: {msg}");

    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&tickets_a[1]),
        Some("sk-role-a"),
    );
    assert_eq!(
        st, 1,
        "Owner DoGet after own CancelFlightInfo must return GRPC_CANCELLED (1), got {st}: {msg}"
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4: [T2F-4], [T2F-5], [hardening-#13] RLVR Injection, Partition Double-Slicing & Quota,
//         Non-Transactional Ingest Fail-Closed, & Strict RLS Tenant Scope Extraction
// ============================================================================

#[test]
fn test_04_rlvr_injection_partition_quota_tx_ingest_rls_tenant() {
    let dir = temp_dir("t2f4");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin".into()];
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE TABLE tx_tbl (id INT, val TEXT)").unwrap();
    db.query("CREATE TABLE custom_events_xyz (name TEXT, tenant_id TEXT) ENGINE = MergeTree ORDER BY name")
        .unwrap();

    // Seed two RLVR prompt groups under `tenant_a`:
    // - literal `g1` (2 rollouts)
    // - literal `g1&method=rloo&limit=1` (1 rollout)
    let ts = now_unix_nanos();
    let mut spans = Vec::new();
    for (idx, pg) in ["g1", "g1", "g1&method=rloo&limit=1"].iter().enumerate() {
        let tid = TraceId::new_random();
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("rlvr_{idx}"),
            kind: SpanKind::Llm,
            model: "gpt-5".into(),
            rollout_group_id: (*pg).into(),
            status: SpanStatus::Ok,
            start_ns: ts + (idx as u64) * 1000,
            end_ns: ts + (idx as u64) * 1000 + 500,
            input_messages: vec![
                ChatMessage::new("user", "solve math"),
                ChatMessage::new("assistant", format!("ans_{idx}")),
            ],
            ..Span::default()
        };
        sp.attributes
            .insert("tenant_id".into(), JsonValue::String("tenant_a".into()));
        spans.push(sp);
        db.put_rl_signal(RlSignal {
            trace_id: tid,
            rollout_group_id: (*pg).into(),
            outcome_reward: Some(1.0 + (idx as f64)),
            ..RlSignal::default()
        })
        .unwrap();
    }
    db.ingest_spans(spans).unwrap();

    // Configure 3 roles:
    // - `role_a`: legitimate tenant RLS (`tenant_id = 'tenant_a'`)
    // - `role_b`: legitimate tenant RLS (`tenant_id = 'tenant_b'`)
    // - `role_env_spoof`: ONLY non-tenant RLS (`env = 'tenant_a'`) -> MUST NOT authorize `tenant_a`!
    for (role, key, col, val) in [
        ("role_a", "sk-role-a", "tenant_id", "tenant_a"),
        ("role_b", "sk-role-b", "tenant_id", "tenant_b"),
        ("role_env_spoof", "sk-env-spoof", "env", "tenant_a"),
    ] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.set_role_api_key(role, Some(key)).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("rls_{role}_spans"),
            role_name: role.into(),
            table_name: "spans".into(),
            filter_column: col.into(),
            filter_value: val.into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    }

    let srv = spawn_test_grpc_server(db.clone());

    let make_rlvr_desc = |prompt_group: &str,
                          method: &str,
                          part_idx: u32,
                          total_parts: u32,
                          limit: u32,
                          mode: &str,
                          tenant_id: &str| {
        let mut pw = ProtoWriter::new();
        if !prompt_group.is_empty() {
            pw.write_string(1, prompt_group);
        }
        if !method.is_empty() {
            pw.write_string(2, method);
        }
        if part_idx > 0 {
            pw.write_varint(3, part_idx as u64);
        }
        if total_parts > 0 {
            pw.write_varint(4, total_parts as u64);
        }
        if limit > 0 {
            pw.write_varint(5, limit as u64);
        }
        if !mode.is_empty() {
            pw.write_string(6, mode);
        }
        if !tenant_id.is_empty() {
            pw.write_string(16, tenant_id);
        }
        pb_cmd_descriptor(&pb_any(FLIGHT_SQL_TICKET_RLVR_STREAM, &pw.into_bytes()))
    };

    // 1. [hardening-#13] `role_env_spoof` (`rls:env='tenant_a'`) MUST NOT be granted access to `tenant_a`!
    let spoof_desc = make_rlvr_desc("g1", "grpo", 0, 1, 10, "grpo", "tenant_a");
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &spoof_desc,
        Some("sk-env-spoof"),
    );
    assert_eq!(
        st, 7,
        "Non-tenant rls:env='tenant_a' MUST be rejected with PERMISSION_DENIED (7), got {st}: {msg}"
    );

    // 2. [T2F-4] `prompt_group = "g1&method=rloo&limit=1"` MUST NOT inject `method`/`limit`
    //    or match `prompt_group = "g1"`! It must match ONLY the literal 1 rollout for that exact group.
    let inj_desc = make_rlvr_desc("g1&method=rloo&limit=1", "grpo", 0, 1, 10, "forest", "");
    let (st, msg, info_msgs) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &inj_desc,
        Some("sk-role-a"),
    );
    assert_eq!(st, 0, "RLVR GetFlightInfo with special prompt_group failed: {msg}");
    let tickets = parse_flight_info_tickets(&info_msgs[0]);
    let (gst, gmsg, data_msgs) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&tickets[0]),
        Some("sk-role-a"),
    );
    assert_eq!(gst, 0, "RLVR DoGet failed: {gmsg}");
    let (_, batches) = decode_flight_data_stream(&data_msgs);
    let total_rows: usize = batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(
        total_rows, 2,
        "prompt_group='g1&method=rloo&limit=1' must match only its own 1 rollout (2 DAG turns; no limit=1 injection!)"
    );
    let method_col = batches[0]
        .column(12)
        .as_any()
        .downcast_ref::<StringArray>()
        .expect("method column");
    for row_idx in 0..batches[0].num_rows() {
        assert_eq!(
            method_col.value(row_idx),
            "grpo",
            "method must remain 'grpo' — `&method=rloo` inside prompt_group MUST NOT inject!"
        );
    }
    let rc_col = batches[0]
        .column(3)
        .as_any()
        .downcast_ref::<UInt64Array>()
        .expect("rollout_count column");
    let val_col = batches[0]
        .column(5)
        .as_any()
        .downcast_ref::<Float64Array>()
        .expect("value column");
    assert_eq!(
        rc_col.value(0),
        1,
        "only the 1 rollout in literal prompt_group='g1&method=rloo&limit=1' must match (not the 2 rollouts in 'g1'!)"
    );
    assert!(
        (val_col.value(0) - 3.0).abs() < 1e-6,
        "expected mean reward 3.0 from literal prompt_group='g1&method=rloo&limit=1', got {}",
        val_col.value(0)
    );

    // 3. [T2F-4] No double-slicing when RlvrStream or VlaStream already has `total_partitions > 1`!
    let rlvr_part = make_rlvr_desc("g1", "grpo", 0, 2, 10, "forest", "");
    let (st, msg, info_msgs) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &[rlvr_part],
        Some("sk-role-a"),
        &[(FLIGHT_HEADER_PARTITIONS, "4")],
    );
    assert_eq!(st, 0, "RLVR pre-partitioned GetFlightInfo failed: {msg}");
    assert_eq!(
        parse_flight_info_tickets(&info_msgs[0]).len(),
        1,
        "Pre-partitioned RlvrStream (total_partitions=2) must NOT be double-sliced by X-TrajectDB-Partitions!"
    );

    let mut vla_pw = ProtoWriter::new();
    vla_pw.write_string(1, "ep_1");
    vla_pw.write_varint(2, 0);
    vla_pw.write_varint(3, 2);
    let vla_desc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_TICKET_VLA_STREAM, &vla_pw.into_bytes()));
    let (st, msg, info_msgs) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &[vla_desc],
        Some("sk-role-a"),
        &[(FLIGHT_HEADER_PARTITIONS, "4")],
    );
    assert_eq!(st, 0, "VLA pre-partitioned GetFlightInfo failed: {msg}");
    assert_eq!(
        parse_flight_info_tickets(&info_msgs[0]).len(),
        1,
        "Pre-partitioned VlaStream (total_partitions=2) must NOT be double-sliced!"
    );

    // 4. [T2F-4] Per-tenant snapshot quota (8 per owner) & GRPC_ABORTED (10) on evicted `RlvrStream { grpo: None }`!
    let mut b_q = ProtoWriter::new();
    b_q.write_string(1, "SELECT 1 AS ok");
    let b_desc = pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &b_q.into_bytes()));
    let (st, msg, b_info) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &[b_desc],
        Some("sk-role-b"),
        &[(FLIGHT_HEADER_PARTITIONS, "2")],
    );
    assert_eq!(st, 0, "Tenant B snapshot creation failed: {msg}");
    let ticket_b = parse_flight_info_tickets(&b_info[0])[0].clone();

    let rlvr_raw_desc = make_rlvr_desc("", "", 0, 1, 10, "forest", "");
    let mut first_ticket_a = Vec::new();
    for i in 0..9 {
        let (st, msg, a_info) = grpc_stream_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            std::slice::from_ref(&rlvr_raw_desc),
            Some("sk-role-a"),
            &[(FLIGHT_HEADER_PARTITIONS, "2")],
        );
        assert_eq!(st, 0, "Tenant A RLVR snapshot #{i} failed: {msg}");
        if i == 0 {
            first_ticket_a = parse_flight_info_tickets(&a_info[0])[0].clone();
        }
    }
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&first_ticket_a),
        Some("sk-role-a"),
    );
    assert_eq!(
        st, 10,
        "Evicted RlvrStream snapshot must fail with GRPC_ABORTED (10), got {st}: {msg}"
    );
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &pb_ticket(&ticket_b),
        Some("sk-role-b"),
    );
    assert_eq!(
        st, 0,
        "Tenant B snapshot must survive Tenant A quota exhaustion: {msg}"
    );

    // 5. [T2F-5] Transactional `CommandStatementIngest` fails closed (`INVALID_ARGUMENT` = 3) on `spans`
    //    and custom tables when `transaction_id` is set, while user SQL tables remain transactional!
    let begin_body = pb_any(FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, &[]);
    let (st, msg, msgs) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action("BeginTransaction", &begin_body),
        Some("sk-role-a"),
    );
    assert_eq!(st, 0, "BeginTransaction failed: {msg}");
    let (_, tx_val) = unwrap_any(&decode_action_result_body(&msgs));
    let mut tx_id = Vec::new();
    let mut r = ProtoReader::new(&tx_val);
    while let Some((f, wt)) = r.read_tag().unwrap() {
        if f == 1 && wt == WireType::LengthDelimited {
            tx_id = r.read_bytes().unwrap().to_vec();
        } else {
            r.skip(wt).unwrap();
        }
    }
    assert!(!tx_id.is_empty());

    let make_ingest_desc = |table: &str, tx: &[u8]| {
        let mut pw = ProtoWriter::new();
        pw.write_string(2, table);
        pw.write_bytes(6, tx);
        pb_cmd_descriptor(&pb_any(FLIGHT_SQL_CMD_STATEMENT_INGEST, &pw.into_bytes()))
    };

    let span_batch = RecordBatch::try_new(
        Arc::new(Schema::new(vec![
            Field::new("name", DataType::Utf8, false),
            Field::new("tenant_id", DataType::Utf8, false),
        ])),
        vec![
            Arc::new(StringArray::from(vec!["tx_span_attempt"])) as ArrayRef,
            Arc::new(StringArray::from(vec!["tenant_a"])) as ArrayRef,
        ],
    )
    .unwrap();

    let spans_msgs = encode_batches_as_flight_data(
        &make_ingest_desc("spans", &tx_id),
        std::slice::from_ref(&span_batch),
    );
    let (st, msg, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &spans_msgs,
        Some("sk-role-a"),
        &[],
    );
    assert_eq!(
        st, 3,
        "Transactional ingest into non-transactional `spans` must fail closed (INVALID_ARGUMENT=3), got {st}: {msg}"
    );
    assert!(
        msg.contains("non-transactional"),
        "expected non-transactional error for spans, got: {msg}"
    );

    let custom_msgs =
        encode_batches_as_flight_data(&make_ingest_desc("custom_events_xyz", &tx_id), &[span_batch]);
    let (st, msg, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &custom_msgs,
        Some("sk-role-a"),
        &[],
    );
    assert_eq!(
        st, 3,
        "Transactional ingest into custom table must fail closed (INVALID_ARGUMENT=3), got {st}: {msg}"
    );
    assert!(
        msg.contains("non-transactional"),
        "expected non-transactional error for custom table, got: {msg}"
    );

    let sql_batch = RecordBatch::try_new(
        Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false),
            Field::new("val", DataType::Utf8, false),
        ])),
        vec![
            Arc::new(Int64Array::from(vec![777i64])) as ArrayRef,
            Arc::new(StringArray::from(vec!["rolled_back"])) as ArrayRef,
        ],
    )
    .unwrap();
    let sql_msgs = encode_batches_as_flight_data(&make_ingest_desc("tx_tbl", &tx_id), &[sql_batch]);
    let (st, msg, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &sql_msgs,
        Some("sk-role-a"),
        &[],
    );
    assert_eq!(st, 0, "Transactional ingest into SQL table tx_tbl failed: {msg}");

    let mut end_tx = ProtoWriter::new();
    end_tx.write_bytes(1, &tx_id);
    end_tx.write_varint(2, 2); // END_TRANSACTION_ROLLBACK
    let end_body = pb_any(FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, &end_tx.into_bytes());
    let (st, msg, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action("EndTransaction", &end_body),
        Some("sk-role-a"),
    );
    assert_eq!(st, 0, "EndTransaction ROLLBACK failed: {msg}");
    let qr = db.query("SELECT * FROM tx_tbl").unwrap();
    assert_eq!(
        qr.rows.len(),
        0,
        "Rolled-back transactional SQL ingest must leave 0 rows in tx_tbl"
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 5: [T2I-1] Apache Iceberg v2 Position Delete `file_path` Normalization
// ============================================================================

#[test]
fn test_05_t2i1_iceberg_position_delete_path_normalization() {
    let dir = temp_dir("t2i1");
    let real_parent = dir.join("real_parent");
    let table_dir = real_parent.join("tbl_pos");
    fs::create_dir_all(&table_dir).unwrap();

    // 1. Export 5 rows locally (positions 0..=4)
    let cols = vec!["id".to_string(), "tag".to_string()];
    let rows: Vec<Vec<JsonValue>> = (0..5i64)
        .map(|i| vec![JsonValue::Int(i), JsonValue::String(format!("row_{i}"))])
        .collect();
    let exp = export_iceberg_v2_local(&table_dir, "tbl_pos", &cols, &rows).unwrap();
    let data_file_abs = PathBuf::from(&exp.data_file_path);
    let data_file_name = data_file_abs
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();

    #[cfg(unix)]
    let symlink_data_uri = {
        let link_parent = dir.join("sym_parent");
        std::os::unix::fs::symlink(&real_parent, &link_parent).unwrap();
        let via_symlink = link_parent.join("tbl_pos").join("data").join(&data_file_name);
        format!("file://{}", via_symlink.display())
    };

    let abs_str = data_file_abs.to_string_lossy().to_string();
    let deletes = vec![
        // (a) Relative path anchored to table_root
        IcebergPositionDelete::new(format!("data/{data_file_name}"), 0),
        // (b) Uppercase `FILE://LOCALHOST` URI
        IcebergPositionDelete::new(format!("FILE://LOCALHOST{abs_str}"), 1),
        // (c) Duplicate slashes inside file:// URI
        IcebergPositionDelete::new(
            format!("file:////{}", abs_str.trim_start_matches('/').replace('/', "//")),
            2,
        ),
    ];
    // (d) Path through a symlinked parent (Unix only; see `symlink_data_uri`).
    #[cfg(unix)]
    let deletes = {
        let mut deletes = deletes;
        deletes.push(IcebergPositionDelete::new(symlink_data_uri, 3));
        deletes
    };

    write_iceberg_v2_position_deletes_local(&table_dir, &deletes).unwrap();

    let local_reader = IcebergExternalReader::new(&dir, None);
    let (_schema, surviving) = local_reader.read_table(&exp.table_location, None).unwrap();
    #[cfg(unix)]
    let expected_ids: Vec<i64> = vec![4];
    #[cfg(not(unix))]
    let expected_ids: Vec<i64> = vec![3, 4];

    let got_ids: Vec<i64> = surviving
        .iter()
        .map(|r| r.get("id").and_then(JsonValue::as_i64).unwrap())
        .collect();
    assert_eq!(
        got_ids, expected_ids,
        "All normalized local Position Delete URI forms (relative, FILE://LOCALHOST, duplicate //, symlink parent) MUST delete their target rows!"
    );

    // 2. Remote ObjectStore (`s3://` vs `S3A://` vs `s3n://` vs `gs://` vs relative path vs duplicate `//`)
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let rem_exp =
        export_iceberg_v2_object_store(&store, "lake/tenant_pos", "tbl_remote", &cols, &rows)
            .unwrap();
    let rem_fname = rem_exp
        .data_file_path
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let full_prefix = rem_exp.table_location.trim_start_matches("s3://");
    let rem_deletes = vec![
        IcebergPositionDelete::new(format!("S3A://{full_prefix}//data//{rem_fname}"), 0),
        IcebergPositionDelete::new(format!("s3n://{full_prefix}/data/{rem_fname}"), 1),
        IcebergPositionDelete::new(format!("GS://{full_prefix}/data/{rem_fname}"), 2),
        IcebergPositionDelete::new(format!("data/{rem_fname}"), 3),
    ];
    write_iceberg_v2_position_deletes_object_store(
        &store,
        "lake/tenant_pos",
        "tbl_remote",
        &rem_deletes,
    )
    .unwrap();

    let remote_reader = IcebergExternalReader::new(&dir, Some(Arc::clone(&store)));
    let (_rschema, rem_surviving) = remote_reader
        .read_table(&rem_exp.table_location, None)
        .unwrap();
    let rem_ids: Vec<i64> = rem_surviving
        .iter()
        .map(|r| r.get("id").and_then(JsonValue::as_i64).unwrap())
        .collect();
    assert_eq!(
        rem_ids,
        vec![4],
        "All normalized remote Position Delete URI forms (S3A://, s3n://, GS://, relative, //) MUST match!"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 6: [T2I-2] Equality Delete Strict `<` Spec Fix, Int/Float Coercion,
//         No Silent NULL Coercion, & PARQUET:field_id Schema-Evolution Rename
// ============================================================================

#[test]
fn test_06_t2i2_iceberg_equality_delete_strict_lt_coercion_and_field_id_rename() {
    let dir = temp_dir("t2i2");
    let reader = IcebergExternalReader::new(&dir, None);

    // 1. Same-sequence UPSERT/MERGE snapshot (`df.data_sequence_number < ed.delete_sequence_number`):
    {
        let tbl = dir.join("upsert_table");
        fs::create_dir_all(tbl.join("data")).unwrap();
        fs::create_dir_all(tbl.join("metadata")).unwrap();

        let schema_v1 = Arc::new(Schema::new(vec![
            Field::new("id", DataType::Int64, false).with_metadata(HashMap::from([(
                "PARQUET:field_id".into(),
                "1".into(),
            )])),
            Field::new("val", DataType::Utf8, false).with_metadata(HashMap::from([(
                "PARQUET:field_id".into(),
                "2".into(),
            )])),
        ]));
        let b1 = RecordBatch::try_new(
            Arc::clone(&schema_v1),
            vec![
                Arc::new(Int64Array::from(vec![10i64, 20])) as ArrayRef,
                Arc::new(StringArray::from(vec!["old_v1", "keep_v1"])) as ArrayRef,
            ],
        )
        .unwrap();
        let b2 = RecordBatch::try_new(
            Arc::clone(&schema_v1),
            vec![
                Arc::new(Int64Array::from(vec![10i64])) as ArrayRef,
                Arc::new(StringArray::from(vec!["upsert_v2"])) as ArrayRef,
            ],
        )
        .unwrap();
        let eq_schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)
            .with_metadata(HashMap::from([("PARQUET:field_id".into(), "1".into())]))]));
        let eq_b = RecordBatch::try_new(
            eq_schema,
            vec![Arc::new(Int64Array::from(vec![10i64])) as ArrayRef],
        )
        .unwrap();

        let d1_bytes = write_parquet_bytes(&b1);
        let d2_bytes = write_parquet_bytes(&b2);
        let eq_bytes = write_parquet_bytes(&eq_b);
        fs::write(tbl.join("data/d1.parquet"), &d1_bytes).unwrap();
        fs::write(tbl.join("data/d2.parquet"), &d2_bytes).unwrap();
        fs::write(tbl.join("data/eq2.parquet"), &eq_bytes).unwrap();

        let data_m_bytes = encode_test_manifest_avro(
            false,
            &[
                TestManifestEntry {
                    snapshot_id: 101,
                    seq: 1,
                    content: 0,
                    file_path: "data/d1.parquet".into(),
                    record_count: 2,
                    file_size: d1_bytes.len() as i64,
                    eq_ids: None,
                },
                TestManifestEntry {
                    snapshot_id: 102,
                    seq: 2,
                    content: 0,
                    file_path: "data/d2.parquet".into(),
                    record_count: 1,
                    file_size: d2_bytes.len() as i64,
                    eq_ids: None,
                },
            ],
        );
        let del_m_bytes = encode_test_manifest_avro(
            true,
            &[TestManifestEntry {
                snapshot_id: 102,
                seq: 2,
                content: 2,
                file_path: "data/eq2.parquet".into(),
                record_count: 1,
                file_size: eq_bytes.len() as i64,
                eq_ids: Some(vec![1]),
            }],
        );
        fs::write(tbl.join("metadata/m-data.avro"), &data_m_bytes).unwrap();
        fs::write(tbl.join("metadata/m-del.avro"), &del_m_bytes).unwrap();

        let ml_bytes = encode_test_manifest_list_avro(
            102,
            2,
            &[
                TestManifestListEntry {
                    path: "metadata/m-data.avro".into(),
                    len: data_m_bytes.len(),
                    content: 0,
                    seq: 2,
                    snap_id: 102,
                    files: 2,
                    rows: 3,
                },
                TestManifestListEntry {
                    path: "metadata/m-del.avro".into(),
                    len: del_m_bytes.len(),
                    content: 1,
                    seq: 2,
                    snap_id: 102,
                    files: 1,
                    rows: 1,
                },
            ],
        );
        fs::write(tbl.join("metadata/snap-102.avro"), &ml_bytes).unwrap();

        let meta = format!(
            r#"{{
              "format-version": 2,
              "table-uuid": "11111111-1111-1111-1111-111111111111",
              "location": "file://{}",
              "last-sequence-number": 2,
              "last-updated-ms": 1700000000000,
              "last-column-id": 2,
              "current-schema-id": 0,
              "schemas": [{{"type":"struct","schema-id":0,"fields":[
                {{"id":1,"name":"id","required":true,"type":"long"}},
                {{"id":2,"name":"val","required":true,"type":"string"}}
              ]}}],
              "current-snapshot-id": 102,
              "snapshots": [{{
                "snapshot-id": 102,
                "sequence-number": 2,
                "timestamp-ms": 1700000000000,
                "manifest-list": "metadata/snap-102.avro",
                "summary": {{"operation": "overwrite"}}
              }}]
            }}"#,
            tbl.display()
        );
        fs::write(tbl.join("metadata/v1.metadata.json"), meta).unwrap();
        fs::write(tbl.join("metadata/version-hint.text"), "1").unwrap();

        let (_, surviving) = reader.read_table(&tbl.to_string_lossy(), None).unwrap();
        let mut pairs: Vec<(i64, String)> = surviving
            .iter()
            .map(|r| {
                (
                    r.get("id").and_then(JsonValue::as_i64).unwrap(),
                    r.get("val").and_then(JsonValue::as_str).unwrap().to_string(),
                )
            })
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            vec![(10, "upsert_v2".into()), (20, "keep_v1".into())],
            "Strict `<` equality delete MUST delete seq=1 row id=10 while PRESERVING same-seq seq=2 upsert id=10!"
        );
    }

    // 2. `Int(42)` vs `Float(42.0)` coercion + `PARQUET:field_id` schema-evolution column rename!
    {
        let tbl = dir.join("rename_coerce_table");
        fs::create_dir_all(tbl.join("data")).unwrap();
        fs::create_dir_all(tbl.join("metadata")).unwrap();

        let data_schema = Arc::new(Schema::new(vec![
            Field::new("old_key", DataType::Float64, false).with_metadata(HashMap::from([(
                "PARQUET:field_id".into(),
                "1".into(),
            )])),
            Field::new("name", DataType::Utf8, false).with_metadata(HashMap::from([(
                "PARQUET:field_id".into(),
                "2".into(),
            )])),
        ]));
        let mut fb = Float64Builder::new();
        fb.append_value(42.0);
        fb.append_value(99.0);
        let mut sb = StringBuilder::new();
        sb.append_value("drop_me");
        sb.append_value("keep_me");
        let data_batch = RecordBatch::try_new(
            data_schema,
            vec![Arc::new(fb.finish()) as ArrayRef, Arc::new(sb.finish()) as ArrayRef],
        )
        .unwrap();

        let eq_schema = Arc::new(Schema::new(vec![Field::new("eq_key", DataType::Int64, false)
            .with_metadata(HashMap::from([("PARQUET:field_id".into(), "1".into())]))]));
        let mut ib = Int64Builder::new();
        ib.append_value(42);
        let eq_batch =
            RecordBatch::try_new(eq_schema, vec![Arc::new(ib.finish()) as ArrayRef]).unwrap();

        let d_bytes = write_parquet_bytes(&data_batch);
        let eq_bytes = write_parquet_bytes(&eq_batch);
        fs::write(tbl.join("data/d1.parquet"), &d_bytes).unwrap();
        fs::write(tbl.join("data/eq1.parquet"), &eq_bytes).unwrap();

        let data_m = encode_test_manifest_avro(
            false,
            &[TestManifestEntry {
                snapshot_id: 201,
                seq: 1,
                content: 0,
                file_path: "data/d1.parquet".into(),
                record_count: 2,
                file_size: d_bytes.len() as i64,
                eq_ids: None,
            }],
        );
        let del_m = encode_test_manifest_avro(
            true,
            &[TestManifestEntry {
                snapshot_id: 202,
                seq: 2,
                content: 2,
                file_path: "data/eq1.parquet".into(),
                record_count: 1,
                file_size: eq_bytes.len() as i64,
                eq_ids: Some(vec![1]),
            }],
        );
        fs::write(tbl.join("metadata/m-d.avro"), &data_m).unwrap();
        fs::write(tbl.join("metadata/m-eq.avro"), &del_m).unwrap();

        let ml = encode_test_manifest_list_avro(
            202,
            2,
            &[
                TestManifestListEntry {
                    path: "metadata/m-d.avro".into(),
                    len: data_m.len(),
                    content: 0,
                    seq: 1,
                    snap_id: 201,
                    files: 1,
                    rows: 2,
                },
                TestManifestListEntry {
                    path: "metadata/m-eq.avro".into(),
                    len: del_m.len(),
                    content: 1,
                    seq: 2,
                    snap_id: 202,
                    files: 1,
                    rows: 1,
                },
            ],
        );
        fs::write(tbl.join("metadata/snap-202.avro"), &ml).unwrap();

        let meta = format!(
            r#"{{
              "format-version": 2,
              "table-uuid": "22222222-2222-2222-2222-222222222222",
              "location": "file://{}",
              "last-sequence-number": 2,
              "last-updated-ms": 1700000000000,
              "last-column-id": 2,
              "current-schema-id": 1,
              "schemas": [{{"type":"struct","schema-id":1,"fields":[
                {{"id":1,"name":"renamed_key","required":true,"type":"double"}},
                {{"id":2,"name":"name","required":true,"type":"string"}}
              ]}}],
              "current-snapshot-id": 202,
              "snapshots": [{{
                "snapshot-id": 202,
                "sequence-number": 2,
                "timestamp-ms": 1700000000000,
                "manifest-list": "metadata/snap-202.avro",
                "summary": {{"operation": "delete"}}
              }}]
            }}"#,
            tbl.display()
        );
        fs::write(tbl.join("metadata/v1.metadata.json"), meta).unwrap();
        fs::write(tbl.join("metadata/version-hint.text"), "1").unwrap();

        let (_, surviving) = reader.read_table(&tbl.to_string_lossy(), None).unwrap();
        assert_eq!(
            surviving.len(),
            1,
            "Int(42) eq-delete MUST delete Float(42.0) row even after column rename old_key -> renamed_key!"
        );
        assert_eq!(
            surviving[0].get("name").and_then(JsonValue::as_str),
            Some("keep_me")
        );
        assert_eq!(
            surviving[0].get("renamed_key").and_then(JsonValue::as_f64),
            Some(99.0),
            "Surviving row must project field_id=1 under evolved column name `renamed_key`"
        );
    }

    // 3. `encode_equality_delete_parquet_bytes` MUST reject non-null type mismatch (NOT silently write NULL!).
    {
        let tbl = dir.join("strict_type_eq");
        let cols = vec!["id".to_string(), "label".to_string()];
        export_iceberg_v2_local(
            &tbl,
            "strict_type_eq",
            &cols,
            &[vec![JsonValue::Int(1), JsonValue::String("a".into())]],
        )
        .unwrap();

        let bad_res = write_iceberg_v2_equality_deletes_local(
            &tbl,
            &["id".to_string()],
            &[vec![JsonValue::String("NOT_AN_INT".into())]],
        );
        assert!(
            bad_res.is_err(),
            "Equality delete writer MUST fail closed on non-null type mismatch instead of silently writing NULL!"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 7: [T2I-3] Local Path Traversal, Symlink Escape & Cross-Tenant Isolation
// ============================================================================

#[test]
fn test_07_t2i3_iceberg_local_and_remote_path_traversal_and_cross_tenant_isolation() {
    let dir = temp_dir("t2i3");
    let allowed_root = dir.join("warehouse");
    let tbl_a = allowed_root.join("tenant_a_tbl");
    let tbl_b = allowed_root.join("tenant_b_tbl");

    let cols = vec!["id".to_string(), "secret".to_string()];
    export_iceberg_v2_local(
        &tbl_a,
        "tenant_a_tbl",
        &cols,
        &[vec![JsonValue::Int(1), JsonValue::String("TENANT_A_OK".into())]],
    )
    .unwrap();
    let exp_b = export_iceberg_v2_local(
        &tbl_b,
        "tenant_b_tbl",
        &cols,
        &[vec![
            JsonValue::Int(2),
            JsonValue::String("TENANT_B_SECRET".into()),
        ]],
    )
    .unwrap();

    // 1. Local reader cross-tenant sibling-table escape MUST be blocked!
    {
        let tbl_evil = allowed_root.join("tenant_a_evil_reader");
        fs::create_dir_all(tbl_evil.join("metadata")).unwrap();
        let b_size = fs::metadata(&exp_b.data_file_path).unwrap().len() as i64;
        let me = encode_test_manifest_avro(
            false,
            &[TestManifestEntry {
                snapshot_id: 1,
                seq: 1,
                content: 0,
                file_path: format!("file://{}", exp_b.data_file_path),
                record_count: 1,
                file_size: b_size,
                eq_ids: None,
            }],
        );
        fs::write(tbl_evil.join("metadata/m1.avro"), &me).unwrap();
        let ml = encode_test_manifest_list_avro(
            1,
            1,
            &[TestManifestListEntry {
                path: "metadata/m1.avro".into(),
                len: me.len(),
                content: 0,
                seq: 1,
                snap_id: 1,
                files: 1,
                rows: 1,
            }],
        );
        fs::write(tbl_evil.join("metadata/ml.avro"), &ml).unwrap();
        let meta = format!(
            r#"{{
              "format-version": 2,
              "table-uuid": "33333333-3333-3333-3333-333333333333",
              "location": "file://{}",
              "last-sequence-number": 1,
              "last-updated-ms": 1700000000000,
              "last-column-id": 2,
              "current-schema-id": 0,
              "schemas": [{{"type":"struct","schema-id":0,"fields":[
                {{"id":1,"name":"id","required":true,"type":"long"}},
                {{"id":2,"name":"secret","required":true,"type":"string"}}
              ]}}],
              "current-snapshot-id": 1,
              "snapshots": [{{
                "snapshot-id": 1,
                "sequence-number": 1,
                "timestamp-ms": 1700000000000,
                "manifest-list": "metadata/ml.avro",
                "summary": {{"operation": "append"}}
              }}]
            }}"#,
            tbl_evil.display()
        );
        fs::write(tbl_evil.join("metadata/v1.metadata.json"), meta).unwrap();
        fs::write(tbl_evil.join("metadata/version-hint.text"), "1").unwrap();

        let reader = IcebergExternalReader::new(&allowed_root, None);
        let res = reader.read_table(&tbl_evil.to_string_lossy(), None);
        assert!(
            res.is_err(),
            "Local Iceberg reader MUST reject sibling-table manifest escape even inside allowed_local_dir!"
        );
    }

    // 2. Local writer containment (`src/storage/iceberg.rs`): `manifest-list` containing `..`
    //    or pointing via symlink outside `table_dir` MUST be rejected!
    {
        let meta_path = tbl_a.join("metadata/v1.metadata.json");
        let orig_meta = fs::read_to_string(&meta_path).unwrap();
        let mut parsed = json::parse(&orig_meta).unwrap();
        if let JsonValue::Object(ref mut m) = parsed
            && let Some(JsonValue::Array(snaps)) = m.get_mut("snapshots")
            && let Some(JsonValue::Object(s0)) = snaps.first_mut()
        {
            s0.insert(
                "manifest-list".into(),
                JsonValue::String("../tenant_b_tbl/metadata/v1.metadata.json".into()),
            );
        }
        fs::write(&meta_path, parsed.to_canonical_string()).unwrap();

        assert!(
            append_iceberg_v2_data_local(
                &tbl_a,
                "tenant_a_tbl",
                &cols,
                &[vec![JsonValue::Int(99), JsonValue::String("append".into())]],
            )
            .is_err(),
            "append_iceberg_v2_data_local must reject `..` traversal in manifest-list"
        );
        assert!(
            write_iceberg_v2_position_deletes_local(
                &tbl_a,
                &[IcebergPositionDelete::new("data/x.parquet", 0)],
            )
            .is_err(),
            "write_iceberg_v2_position_deletes_local must reject `..` traversal in manifest-list"
        );

        #[cfg(unix)]
        {
            let outside_file = dir.join("outside_secret.avro");
            fs::write(&outside_file, b"fake").unwrap();
            let sym_ml = tbl_a.join("metadata/evil_sym.avro");
            std::os::unix::fs::symlink(&outside_file, &sym_ml).unwrap();

            let mut parsed2 = json::parse(&orig_meta).unwrap();
            if let JsonValue::Object(ref mut m) = parsed2
                && let Some(JsonValue::Array(snaps)) = m.get_mut("snapshots")
                && let Some(JsonValue::Object(s0)) = snaps.first_mut()
            {
                s0.insert(
                    "manifest-list".into(),
                    JsonValue::String("metadata/evil_sym.avro".into()),
                );
            }
            fs::write(&meta_path, parsed2.to_canonical_string()).unwrap();
            assert!(
                write_iceberg_v2_equality_deletes_local(
                    &tbl_a,
                    &["id".to_string()],
                    &[vec![JsonValue::Int(1)]],
                )
                .is_err(),
                "Iceberg local writer must reject symlink artifact inside table_dir"
            );
        }
    }

    // 3. Remote metadata WITHOUT `"/metadata/"` segment (`s3://bucket/tenant_a/v1.metadata.json`):
    //    must anchor `table_prefix = "bucket/tenant_a"`, allow `s3://bucket/tenant_a/data/...`,
    //    and REJECT manifest URIs escaping to `s3://bucket/tenant_b/secret.parquet`!
    {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
        let schema = Arc::new(Schema::new(vec![Field::new("id", DataType::Int64, false)]));
        let batch_a = RecordBatch::try_new(
            Arc::clone(&schema),
            vec![Arc::new(Int64Array::from(vec![111i64])) as ArrayRef],
        )
        .unwrap();
        let batch_b = RecordBatch::try_new(
            schema,
            vec![Arc::new(Int64Array::from(vec![999i64])) as ArrayRef],
        )
        .unwrap();
        let ba_bytes = write_parquet_bytes(&batch_a);
        let bb_bytes = write_parquet_bytes(&batch_b);
        store.put("bucket/tenant_a/data/a.parquet", &ba_bytes).unwrap();
        store.put("bucket/tenant_b/secret.parquet", &bb_bytes).unwrap();

        let m_ok = encode_test_manifest_avro(
            false,
            &[TestManifestEntry {
                snapshot_id: 1,
                seq: 1,
                content: 0,
                file_path: "s3://bucket/tenant_a/data/a.parquet".into(),
                record_count: 1,
                file_size: ba_bytes.len() as i64,
                eq_ids: None,
            }],
        );
        store.put("bucket/tenant_a/m_ok.avro", &m_ok).unwrap();
        let ml_ok = encode_test_manifest_list_avro(
            1,
            1,
            &[TestManifestListEntry {
                path: "s3://bucket/tenant_a/m_ok.avro".into(),
                len: m_ok.len(),
                content: 0,
                seq: 1,
                snap_id: 1,
                files: 1,
                rows: 1,
            }],
        );
        store.put("bucket/tenant_a/ml_ok.avro", &ml_ok).unwrap();
        let meta_ok = r#"{
          "format-version": 2,
          "table-uuid": "44444444-4444-4444-4444-444444444444",
          "location": "s3://bucket/tenant_a",
          "last-sequence-number": 1,
          "last-updated-ms": 1700000000000,
          "last-column-id": 1,
          "current-schema-id": 0,
          "schemas": [{"type":"struct","schema-id":0,"fields":[{"id":1,"name":"id","required":true,"type":"long"}]}],
          "current-snapshot-id": 1,
          "snapshots": [{"snapshot-id":1,"sequence-number":1,"timestamp-ms":1700000000000,"manifest-list":"s3://bucket/tenant_a/ml_ok.avro","summary":{"operation":"append"}}]
        }"#;
        store
            .put("bucket/tenant_a/v1.metadata.json", meta_ok.as_bytes())
            .unwrap();

        let reader = IcebergExternalReader::new(&allowed_root, Some(Arc::clone(&store)));
        let (_, rows_ok) = reader
            .read_table("s3://bucket/tenant_a/v1.metadata.json", None)
            .unwrap();
        assert_eq!(rows_ok.len(), 1);
        assert_eq!(rows_ok[0].get("id").and_then(JsonValue::as_i64), Some(111));

        let m_evil = encode_test_manifest_avro(
            false,
            &[TestManifestEntry {
                snapshot_id: 2,
                seq: 1,
                content: 0,
                file_path: "s3://bucket/tenant_b/secret.parquet".into(),
                record_count: 1,
                file_size: bb_bytes.len() as i64,
                eq_ids: None,
            }],
        );
        store.put("bucket/tenant_a/m_evil.avro", &m_evil).unwrap();
        let ml_evil = encode_test_manifest_list_avro(
            2,
            1,
            &[TestManifestListEntry {
                path: "s3://bucket/tenant_a/m_evil.avro".into(),
                len: m_evil.len(),
                content: 0,
                seq: 1,
                snap_id: 2,
                files: 1,
                rows: 1,
            }],
        );
        store.put("bucket/tenant_a/ml_evil.avro", &ml_evil).unwrap();
        let meta_evil = r#"{
          "format-version": 2,
          "table-uuid": "55555555-5555-5555-5555-555555555555",
          "location": "s3://bucket/tenant_a",
          "last-sequence-number": 1,
          "last-updated-ms": 1700000000000,
          "last-column-id": 1,
          "current-schema-id": 0,
          "schemas": [{"type":"struct","schema-id":0,"fields":[{"id":1,"name":"id","required":true,"type":"long"}]}],
          "current-snapshot-id": 2,
          "snapshots": [{"snapshot-id":2,"sequence-number":1,"timestamp-ms":1700000000000,"manifest-list":"s3://bucket/tenant_a/ml_evil.avro","summary":{"operation":"append"}}]
        }"#;
        store
            .put("bucket/tenant_a/v2.metadata.json", meta_evil.as_bytes())
            .unwrap();

        let evil_res = reader.read_table("s3://bucket/tenant_a/v2.metadata.json", None);
        assert!(
            evil_res.is_err(),
            "Remote Iceberg table without /metadata/ MUST reject manifest URI escaping to sibling tenant prefix!"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 8: Edge Flight Trigger Policy Signature Verification & fleet_id Binding
// ============================================================================

#[test]
fn test_08_edge_flight_trigger_policy_auth_and_fleet_id_binding() {
    let sample_rule = || TriggerRule {
        rule_id: "p0_steer".into(),
        priority: 0,
        pre_trigger_ms: 2000,
        post_trigger_ms: 500,
        cooldown_ms: 100,
        max_clips_per_hour: 60,
        condition: TriggerCondition::HumanSteeringOverride { min_torque_nm: 4.0 },
    };

    let policy_to_json = |p: &TriggerPolicy| -> String {
        let mut m = BTreeMap::new();
        m.insert("policy_id".into(), JsonValue::String(p.policy_id.clone()));
        m.insert("version".into(), JsonValue::Int(p.version as i64));
        m.insert("fleet_id".into(), JsonValue::String(p.fleet_id.clone()));
        m.insert(
            "policy_hash".into(),
            JsonValue::String(hex_encode(&p.policy_hash)),
        );
        if let Some(sig) = p.fleet_signature {
            m.insert("fleet_signature".into(), JsonValue::String(hex_encode(&sig)));
        }
        if let Some(ref kid) = p.signer_key_id {
            m.insert("signer_key_id".into(), JsonValue::String(kid.clone()));
        }
        if let Some(ref pq) = p.hybrid_pq_signature {
            m.insert("hybrid_pq_signature".into(), pq.to_json_value());
        }
        let rule_json = json::parse(
            r#"[{"rule_id":"p0_steer","priority":0,"pre_trigger_ms":2000,"post_trigger_ms":500,"cooldown_ms":100,"max_clips_per_hour":60,"condition":{"type":"human_steering_override","min_torque_nm":4.0}}]"#,
        )
        .unwrap();
        m.insert("rules".into(), rule_json);
        JsonValue::Object(m).to_canonical_string()
    };

    // 1. Unconfigured auth MUST fail closed if a signed policy is submitted!
    {
        let mut db = TrajectEdgeDb::new();
        let mut p =
            TriggerPolicy::new_for_fleet("veh", "fleet-alpha", 1, vec![sample_rule()]).unwrap();
        p.sign(b"super-secret-hmac-key-32-bytes!!").unwrap();
        let err = db
            .deploy_flight_trigger_policy_json(&policy_to_json(&p))
            .expect_err("signed policy without configured auth key MUST fail closed");
        assert!(
            err.to_string().contains("no policy authentication key"),
            "unexpected error: {err}"
        );
    }

    // 2. HMAC-SHA256 pinned auth: unsigned rejected, wrong-key rejected, fleet_id overwrite forbidden, valid accepted!
    {
        let mut db = TrajectEdgeDb::new();
        let cfg = FlightRecorderConfig {
            fleet_id: "fleet-alpha".into(),
            ..Default::default()
        };
        db.configure_flight_recorder_config(cfg).unwrap();
        let hmac_key = b"fleet-alpha-hmac-secret-key-32b!".to_vec();
        db.set_flight_policy_hmac_secret(hmac_key.clone()).unwrap();

        let unsigned =
            TriggerPolicy::new_for_fleet("veh", "fleet-alpha", 1, vec![sample_rule()]).unwrap();
        assert!(
            db.deploy_flight_trigger_policy_json(&policy_to_json(&unsigned))
                .is_err(),
            "unsigned policy must fail when HMAC auth is configured"
        );

        let mut bad_sig =
            TriggerPolicy::new_for_fleet("veh", "fleet-alpha", 1, vec![sample_rule()]).unwrap();
        bad_sig.sign(b"wrong-attacker-key-32-bytes-0000").unwrap();
        assert!(
            db.deploy_flight_trigger_policy_json(&policy_to_json(&bad_sig))
                .is_err(),
            "wrong HMAC signature must be rejected"
        );

        let mut evil_fleet =
            TriggerPolicy::new_for_fleet("veh", "fleet-evil", 1, vec![sample_rule()]).unwrap();
        evil_fleet.sign(&hmac_key).unwrap();
        assert!(
            db.deploy_flight_trigger_policy_json(&policy_to_json(&evil_fleet))
                .is_err(),
            "policy JSON MUST NOT overwrite pinned cfg.fleet_id when policy auth is configured"
        );
        assert_eq!(db.flight_recorder().config().fleet_id, "fleet-alpha");

        let mut valid =
            TriggerPolicy::new_for_fleet("veh", "fleet-alpha", 1, vec![sample_rule()]).unwrap();
        valid.sign(&hmac_key).unwrap();
        let ok = db
            .deploy_flight_trigger_policy_json(&policy_to_json(&valid))
            .expect("valid HMAC-signed policy must succeed");
        assert!(ok.contains("\"new_version\":1"));
    }

    // 3. Asymmetric Hybrid PQ (`Ed25519 + ML-DSA-65`) pinned public key auth!
    {
        let mut db = TrajectEdgeDb::new();
        let cfg = FlightRecorderConfig {
            fleet_id: "fleet-pq".into(),
            ..Default::default()
        };
        db.configure_flight_recorder_config(cfg).unwrap();

        let sk = HybridPqSigningKey::generate().unwrap();
        let vk = sk.verifying_key().clone();
        let wrong_sk = HybridPqSigningKey::generate().unwrap();
        db.set_flight_policy_hybrid_pq_verifying_key(vk).unwrap();

        let mut bad_pq =
            TriggerPolicy::new_for_fleet("pq-veh", "fleet-pq", 1, vec![sample_rule()]).unwrap();
        bad_pq.sign_hybrid_pq(&wrong_sk).unwrap();
        assert!(
            db.deploy_flight_trigger_policy_json(&policy_to_json(&bad_pq))
                .is_err(),
            "Hybrid PQ policy signed by wrong key must fail closed"
        );

        let mut good_pq =
            TriggerPolicy::new_for_fleet("pq-veh", "fleet-pq", 1, vec![sample_rule()]).unwrap();
        good_pq.sign_hybrid_pq(&sk).unwrap();
        let ok = db
            .deploy_flight_trigger_policy_json(&policy_to_json(&good_pq))
            .expect("valid Hybrid PQ signed policy must succeed");
        assert!(ok.contains("\"new_version\":1"));

        let mut mismatch_pq =
            TriggerPolicy::new_for_fleet("pq-veh", "fleet-other", 2, vec![sample_rule()]).unwrap();
        mismatch_pq.sign_hybrid_pq(&sk).unwrap();
        assert!(
            db.deploy_flight_trigger_policy_json(&policy_to_json(&mismatch_pq))
                .is_err(),
            "Hybrid PQ policy with mismatched fleet_id must be rejected"
        );
        assert_eq!(db.flight_recorder().config().fleet_id, "fleet-pq");
    }
}

// ============================================================================
// TEST 9: [hardening-#2, #3, #4, #10, #11, #14] JNI 229-Slot Layout, UTF-16 Emoji & Pre-Copy OOM Guard,
//         Dedicated Delta/Span Op-Hijack Immunity, Raw-Key Persistent Open & Checked Casts
// ============================================================================

#[test]
fn test_09_3_4_10_14_jni_and_c_abi_hardening() {
    // 1. [hardening-#3] Exact 229-slot JNINativeInterface_ (slots 0..=228, valid on Android ART & JDK 8-25!)
    assert_eq!(
        std::mem::size_of::<JniNativeInterface>(),
        229 * std::mem::size_of::<*const c_void>(),
        "JniNativeInterface MUST be exactly 229 pointers (no over-size UB beyond slot 228!)"
    );

    // 2. [hardening-#4] UTF-16 JNI slots 163-166: 4-byte UTF-8 emojis + CJK + oversized string rejected BEFORE GetStringChars!
    struct MockJString {
        units: Vec<u16>,
        reported_len: Option<JSize>,
    }
    struct MockJByteArray {
        bytes: Vec<u8>,
    }

    static STR_BORROWS: AtomicIsize = AtomicIsize::new(0);
    static ARR_BORROWS: AtomicIsize = AtomicIsize::new(0);
    static GET_CHARS_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "system" fn jni_new_string(
        _env: JNIEnv,
        chars: *const JChar,
        len: JSize,
    ) -> JString {
        if len < 0 || (len > 0 && chars.is_null()) {
            return ptr::null_mut();
        }
        let units = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(chars, len as usize).to_vec() }
        };
        Box::into_raw(Box::new(MockJString {
            units,
            reported_len: None,
        })) as JString
    }

    unsafe extern "system" fn jni_get_string_length(_env: JNIEnv, s: JString) -> JSize {
        if s.is_null() {
            return 0;
        }
        let ms = unsafe { &*(s as *const MockJString) };
        ms.reported_len.unwrap_or(ms.units.len() as JSize)
    }

    unsafe extern "system" fn jni_get_string_chars(
        _env: JNIEnv,
        s: JString,
        is_copy: *mut JBoolean,
    ) -> *const JChar {
        GET_CHARS_CALLS.fetch_add(1, Ordering::SeqCst);
        if s.is_null() {
            return ptr::null();
        }
        if !is_copy.is_null() {
            unsafe { *is_copy = 0 };
        }
        STR_BORROWS.fetch_add(1, Ordering::SeqCst);
        let ms = unsafe { &*(s as *const MockJString) };
        if ms.units.is_empty() {
            ptr::NonNull::<JChar>::dangling().as_ptr()
        } else {
            ms.units.as_ptr()
        }
    }

    unsafe extern "system" fn jni_release_string_chars(
        _env: JNIEnv,
        _s: JString,
        _chars: *const JChar,
    ) {
        STR_BORROWS.fetch_sub(1, Ordering::SeqCst);
    }

    unsafe extern "system" fn jni_get_array_length(_env: JNIEnv, arr: JByteArray) -> JSize {
        if arr.is_null() {
            return 0;
        }
        let ba = unsafe { &*(arr as *const MockJByteArray) };
        ba.bytes.len() as JSize
    }

    unsafe extern "system" fn jni_new_byte_array(_env: JNIEnv, len: JSize) -> JByteArray {
        if len < 0 {
            return ptr::null_mut();
        }
        Box::into_raw(Box::new(MockJByteArray {
            bytes: vec![0u8; len as usize],
        })) as JByteArray
    }

    unsafe extern "system" fn jni_get_byte_array_elements(
        _env: JNIEnv,
        arr: JByteArray,
        is_copy: *mut JBoolean,
    ) -> *mut i8 {
        if arr.is_null() {
            return ptr::null_mut();
        }
        if !is_copy.is_null() {
            unsafe { *is_copy = 0 };
        }
        ARR_BORROWS.fetch_add(1, Ordering::SeqCst);
        let ba = unsafe { &mut *(arr as *mut MockJByteArray) };
        if ba.bytes.is_empty() {
            ptr::NonNull::<i8>::dangling().as_ptr()
        } else {
            ba.bytes.as_mut_ptr() as *mut i8
        }
    }

    unsafe extern "system" fn jni_release_byte_array_elements(
        _env: JNIEnv,
        _arr: JByteArray,
        _elems: *mut i8,
        _mode: JInt,
    ) {
        ARR_BORROWS.fetch_sub(1, Ordering::SeqCst);
    }

    unsafe extern "system" fn jni_set_byte_array_region(
        _env: JNIEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        buf: *const i8,
    ) {
        if arr.is_null() || start < 0 || len < 0 || (len > 0 && buf.is_null()) {
            return;
        }
        let ba = unsafe { &mut *(arr as *mut MockJByteArray) };
        let s = start as usize;
        let l = len as usize;
        if s + l <= ba.bytes.len() && l > 0 {
            let src = unsafe { std::slice::from_raw_parts(buf as *const u8, l) };
            ba.bytes[s..s + l].copy_from_slice(src);
        }
    }

    let mut table = JniNativeInterface::zeroed();
    table.new_string = Some(jni_new_string);
    table.get_string_length = Some(jni_get_string_length);
    table.get_string_chars = Some(jni_get_string_chars);
    table.release_string_chars = Some(jni_release_string_chars);
    table.get_array_length = Some(jni_get_array_length);
    table.new_byte_array = Some(jni_new_byte_array);
    table.get_byte_array_elements = Some(jni_get_byte_array_elements);
    table.release_byte_array_elements = Some(jni_release_byte_array_elements);
    table.set_byte_array_region = Some(jni_set_byte_array_region);
    let mut table_ptr: *const JniNativeInterface = &table;
    let env: JNIEnv = &mut table_ptr as *mut *const JniNativeInterface;

    let mk_str = |s: &str| -> JString {
        Box::into_raw(Box::new(MockJString {
            units: s.encode_utf16().collect(),
            reported_len: None,
        })) as JString
    };
    let take_str = |js: JString| -> Option<String> {
        if js.is_null() {
            return None;
        }
        let b = unsafe { Box::from_raw(js as *mut MockJString) };
        Some(String::from_utf16(&b.units).expect("valid UTF-16 from JNI"))
    };
    let free_str = |js: JString| {
        if !js.is_null() {
            unsafe { drop(Box::from_raw(js as *mut MockJString)) };
        }
    };
    let mk_bytes = |b: &[u8]| -> JByteArray {
        Box::into_raw(Box::new(MockJByteArray { bytes: b.to_vec() })) as JByteArray
    };
    let free_bytes = |jb: JByteArray| {
        if !jb.is_null() {
            unsafe { drop(Box::from_raw(jb as *mut MockJByteArray)) };
        }
    };

    unsafe {
        let h = Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpen(env, ptr::null_mut());
        assert_ne!(h, 0);

        // 2a. 4-byte UTF-8 emojis (`🚀🤖🔥`) + CJK roundtrip via UTF-16 JNI slots!
        let emoji_req = mk_str(
            r#"{"op":"remember","id":"m-emoji","user_id":"u-🚀","content":"Robots 🤖 love rockets 🚀🔥 日本語テスト","valid_from_ms":1000}"#,
        );
        let emoji_res =
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, ptr::null_mut(), h, emoji_req);
        free_str(emoji_req);
        let emoji_out = take_str(emoji_res).expect("emoji remember must succeed via UTF-16 JNI");
        assert!(emoji_out.contains("\"ok\":true"));

        let recall_req = mk_str(r#"{"op":"recall_memory","user_id":"u-🚀","query":"🚀🔥","top_k":3}"#);
        let recall_res =
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, ptr::null_mut(), h, recall_req);
        free_str(recall_req);
        let recall_out = take_str(recall_res).expect("emoji recall must succeed");
        assert!(
            recall_out.contains("🤖") && recall_out.contains("🚀🔥") && recall_out.contains("日本語テスト"),
            "4-byte UTF-8 emojis & CJK must survive UTF-16 JNI roundtrip intact: {recall_out}"
        );

        // 2b. Oversized JString MUST be rejected via GetStringLength BEFORE GetStringChars is called!
        let huge_fake = Box::into_raw(Box::new(MockJString {
            units: vec![b'x' as u16; 4],
            reported_len: Some(300_000_000), // > MAX_EDGE_SNAPSHOT_BYTES (256 MiB)
        })) as JString;
        let calls_before = GET_CHARS_CALLS.load(Ordering::SeqCst);
        let huge_res =
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, ptr::null_mut(), h, huge_fake);
        let calls_after = GET_CHARS_CALLS.load(Ordering::SeqCst);
        free_str(huge_fake);
        assert!(huge_res.is_null(), "oversized JString must be rejected");
        assert_eq!(
            calls_before, calls_after,
            "GetStringChars MUST NOT be called when GetStringLength exceeds limit!"
        );

        // Also test small-cap field (`clip_id` max_len = 64) pre-copy rejection!
        let huge_cid = Box::into_raw(Box::new(MockJString {
            units: vec![b'a' as u16; 4],
            reported_len: Some(256), // > 64
        })) as JString;
        let c_before2 = GET_CHARS_CALLS.load(Ordering::SeqCst);
        let ack_rc = Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlightRecorderAckUpload(
            env,
            ptr::null_mut(),
            h,
            huge_cid,
        );
        let c_after2 = GET_CHARS_CALLS.load(Ordering::SeqCst);
        free_str(huge_cid);
        assert_eq!(ack_rc, -1, "oversized clip_id must fail");
        assert_eq!(
            c_before2, c_after2,
            "GetStringChars MUST NOT be called when clip_id length exceeds 64!"
        );

        // 3. [hardening-#2] JSON-input validation op-unauthorized override payload MUST fail cleanly without executing `save_file`!
        let dir = temp_dir("edge_op_override");
        let blocked_path = dir.join("blocked_jni.tedge");
        let hijack_payload = format!(
            r#"{{"ok":true}},"op":"save_file","path":"{}""#,
            blocked_path.display()
        );
        let js_hijack = mk_str(&hijack_payload);
        let d_res = Java_ai_futureagi_trajectdb_TrajectEdge_nativeApplySyncDelta(
            env,
            ptr::null_mut(),
            h,
            js_hijack,
        );
        assert!(d_res.is_null(), "nativeApplySyncDelta must reject op-override payload");
        let s_res = Java_ai_futureagi_trajectdb_TrajectEdge_nativeIngestSpan(
            env,
            ptr::null_mut(),
            h,
            js_hijack,
        );
        assert!(s_res.is_null(), "nativeIngestSpan must reject op-override payload");
        free_str(js_hijack);
        assert!(
            !blocked_path.exists(),
            "op-override payload MUST NOT execute save_file and create {}",
            blocked_path.display()
        );

        let raw_db = traject_edge_open();
        assert!(!raw_db.is_null());
        let blocked_c = dir.join("blocked_cabi.tedge");
        let hijack_c = format!(r#"{{"ok":true}},"op":"save_file","path":"{}""#, blocked_c.display());
        let mut out_ptr: *mut u8 = ptr::null_mut();
        let mut out_len: usize = 0;
        let rc1 = traject_edge_apply_sync_delta_json(
            raw_db,
            hijack_c.as_ptr() as *const c_char,
            hijack_c.len(),
            &mut out_ptr,
            &mut out_len,
        );
        assert_ne!(rc1, 0, "traject_edge_apply_sync_delta_json must reject op-override");
        if !out_ptr.is_null() {
            traject_edge_free_bytes(out_ptr, out_len);
            out_ptr = ptr::null_mut();
            out_len = 0;
        }
        let rc2 = traject_edge_ingest_span_json(
            raw_db,
            hijack_c.as_ptr() as *const c_char,
            hijack_c.len(),
            &mut out_ptr,
            &mut out_len,
        );
        assert_ne!(rc2, 0, "traject_edge_ingest_span_json must reject op-override");
        assert!(!blocked_c.exists(), "C-ABI op-override MUST NOT create file");

        // 4. [hardening-#14] Checked integer casts in dispatch_json_op (reject overflow & negatives!)
        for bad_op in [
            r#"{"op":"put_frame","data_b64":"AAAA","width":4294967296,"height":1}"#,
            r#"{"op":"recall_memory","user_id":"u","query":"q","top_k":-1}"#,
            r#"{"op":"flight_configure","max_ring_bytes":-5,"max_ring_duration_ms":1000}"#,
        ] {
            let res = traject_edge_exec_json(raw_db, bad_op.as_ptr() as *const c_char, bad_op.len());
            assert!(
                res.is_null(),
                "dispatch_json_op must reject overflowing/negative int instead of truncating: {bad_op}"
            );
            if !res.is_null() {
                traject_edge_free_str(res);
            }
        }
        traject_edge_close(raw_db);

        // 5. [hardening-#11] `nativeOpenPersistentKeyBytes` opens encrypted WAL directly from raw 32-byte key!
        let persist_path = dir.join("jni_rawkey.tedge");
        let key_bytes: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(11).wrapping_add(3)).collect();
        let js_path = mk_str(&persist_path.to_string_lossy());
        let jb_key = mk_bytes(&key_bytes);
        let ph = Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistentKeyBytes(
            env,
            ptr::null_mut(),
            js_path,
            jb_key,
            0,
            0,
        );
        assert_ne!(ph, 0, "nativeOpenPersistentKeyBytes must succeed with 32B raw key");
        assert_eq!(
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeIsEncrypted(env, ptr::null_mut(), ph),
            1
        );
        let rem_wal = mk_str(
            r#"{"op":"remember","id":"m-raw","user_id":"android","content":"JNI_RAWKEY_CANARY_9876","valid_from_ms":100}"#,
        );
        let rw_out =
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, ptr::null_mut(), ph, rem_wal);
        free_str(rem_wal);
        assert!(take_str(rw_out).unwrap().contains("\"ok\":true"));
        assert_eq!(
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeFlushWal(env, ptr::null_mut(), ph),
            0
        );
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, ptr::null_mut(), ph);

        let wal_disk = fs::read(format!("{}.wal", persist_path.display())).unwrap();
        assert!(
            !wal_disk
                .windows("JNI_RAWKEY_CANARY_9876".len())
                .any(|w| w == b"JNI_RAWKEY_CANARY_9876"),
            "encrypted WAL from nativeOpenPersistentKeyBytes must leak 0 canaries"
        );

        let ph2 = Java_ai_futureagi_trajectdb_TrajectEdge_nativeOpenPersistentKeyBytes(
            env,
            ptr::null_mut(),
            js_path,
            jb_key,
            0,
            0,
        );
        assert_ne!(ph2, 0);
        let rec = mk_str(
            r#"{"op":"recall_memory","user_id":"android","query":"JNI_RAWKEY_CANARY_9876","top_k":3}"#,
        );
        let rec_out =
            Java_ai_futureagi_trajectdb_TrajectEdge_nativeExecJson(env, ptr::null_mut(), ph2, rec);
        free_str(rec);
        assert!(take_str(rec_out).unwrap().contains("m-raw"));
        Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, ptr::null_mut(), ph2);
        free_str(js_path);
        free_bytes(jb_key);

        Java_ai_futureagi_trajectdb_TrajectEdge_nativeClose(env, ptr::null_mut(), h);
        let _ = fs::remove_dir_all(&dir);
    }

    assert_eq!(STR_BORROWS.load(Ordering::SeqCst), 0, "leaked JNI string borrows");
    assert_eq!(ARR_BORROWS.load(Ordering::SeqCst), 0, "leaked JNI byte-array borrows");
}

// ============================================================================
// TEST 10: [hardening-#2, #8, #9, #11] Live Compiled C++20, ROS 2, Swift 6 & Kotlin Hardening Checks
//
// Split by toolchain. 10a (C++20 and ROS 2) and 10d (Kotlin SDK source checks) run in every
// test job. 10b (Swift 6) and 10c (Kotlin JNI) need swiftc, kotlinc and java, so they are
// ignored by default and run in the native-edge-sdks CI job with `--include-ignored`; there a
// missing compiler fails the test instead of reporting a pass.
// ============================================================================

#[test]
fn test_10a_live_cpp20_and_ros2_verification() {
    let root = repo_root();
    let lib_dir = build_edge_lib_dir();
    let tmp = temp_dir("native_rt");
    let rpath_arg = format!("-Wl,-rpath,{}", lib_dir.display());
    // TDB_STRICT_SKIPS or TRAJECTDB_REQUIRE_NATIVE_DRIVERS (tests/support/require.rs).
    let require_native_drivers =
        crate::require::strict_var(crate::require::Capability::NativeDrivers).is_some();

    // 1. Live C++20 Verification Driver
    if let Some(cxx) = find_tool(&["clang++", "c++", "g++"]) {
        let cpp_src = tmp.join("edge_cpp20.cpp");
        let cpp_bin = tmp.join("edge_cpp20");
        let blocked_cpp = tmp.join("blocked_cpp.tedge");
        fs::write(
            &cpp_src,
            format!(
                r##"#include "trajectdb_edge.hpp"
#include <filesystem>
#include <iostream>
#include <string>

static void req(bool c, const char* m) {{
    if (!c) {{ std::cerr << "[RT-CPP-FAIL] " << m << "\n"; std::exit(1); }}
}}

int main() {{
    using namespace trajectdb;
    EdgeDb db = EdgeDb::open().value();

    // (a) Op-hijack payload in apply_sync_delta_json & ingest_span_json MUST fail without save_file!
    std::string blocked_path = "{}";
    std::string hijack = std::string("{{\"ok\":true}},\"op\":\"save_file\",\"path\":\"") + blocked_path + "\"";
    req(!db.apply_sync_delta_json(hijack).has_value(), "C++ apply_sync_delta_json must reject op-override");
    req(!db.ingest_span_json(hijack).has_value(), "C++ ingest_span_json must reject op-override");
    req(!std::filesystem::exists(blocked_path), "C++ op-override must NOT create save_file output");

    // (b) open_snapshot_encrypted_hex(plain_snap, "") MUST fail closed (no plaintext downgrade!)
    auto plain_snap = db.save_snapshot().value();
    auto r_empty = EdgeDb::open_snapshot_encrypted_hex(plain_snap, "");
    req(!r_empty.has_value() && r_empty.error().code == ErrorCode::InvalidArgument,
        "open_snapshot_encrypted_hex(\"\") must fail closed with InvalidArgument");
    auto r_short = EdgeDb::open_snapshot_encrypted_hex(plain_snap, "abcd");
    req(!r_short.has_value() && r_short.error().code == ErrorCode::InvalidArgument,
        "open_snapshot_encrypted_hex(short) must fail closed with InvalidArgument");

    // (c) Structural JSON extractor: decodes \uXXXX & UTF-16 surrogates, ignores spoofed keys inside strings!
    std::string tricky = "{{\"note\":\"spoofed \\\"clip_id\\\":\\\"EVIL\\\"\",\"nested\":{{\"clip_id\":\"NESTED_EVIL\"}},\"clip_id\":\"real_\\u0041_\\uD83D\\uDE80\",\"priority\":0,\"encrypted\":true}}";
    auto cid = detail::extract_json_string(tricky, "clip_id");
    req(cid.has_value() && *cid == "real_A_\xF0\x9F\x9A\x80", "structural JSON extractor must decode \\uXXXX & surrogate pairs and ignore spoofed keys");
    auto prio = detail::extract_json_i64(tricky, "priority");
    req(prio.has_value() && *prio == 0, "structural i64 extraction");
    auto enc = detail::extract_json_bool(tricky, "encrypted");
    req(enc.has_value() && *enc == true, "structural bool extraction");

    std::cout << "EDGE_CPP20_OK\n";
    return 0;
}}
"##,
                blocked_cpp.display()
            ),
        )
        .unwrap();

        let comp = Command::new(&cxx)
            .current_dir(&root)
            .args(["-std=c++20", "-Wall", "-Wextra", "-Werror", "-Isdk/c", "-Isdk/cpp"])
            .arg(&cpp_src)
            .arg("-L")
            .arg(lib_dir)
            .args(["-ltrajectdb", &rpath_arg, "-o"])
            .arg(&cpp_bin)
            .output()
            .expect("compile C++20 verification driver");
        assert!(
            comp.status.success(),
            "C++20 verification compile failed:\n{}",
            String::from_utf8_lossy(&comp.stderr)
        );
        let run = Command::new(&cpp_bin).output().expect("run C++20 verification driver");
        assert!(
            run.status.success(),
            "C++20 verification run failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(String::from_utf8_lossy(&run.stdout).contains("EDGE_CPP20_OK"));

        // 2. Live ROS 2 Recorder Core Verification Driver
        let ros_src = tmp.join("edge_ros2.cpp");
        let ros_bin = tmp.join("edge_ros2");
        let key_file = tmp.join("sealed_robot.key");
        fs::write(&key_file, "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n")
            .unwrap();
        let ros_db_path = tmp.join("ros2_rt.tedge");
        fs::write(
            &ros_src,
            format!(
                r##"#include "sdk/ros2/src/trajectdb_recorder_node.cpp"
#include <iostream>

static void req(bool c, const char* m) {{
    if (!c) {{ std::cerr << "[RT-ROS2-FAIL] " << m << "\n"; std::exit(1); }}
}}

int main() {{
    using namespace trajectdb::ros2;

    // (a) Non-positive ring/upload limits MUST fail validation before static_cast<size_t>!
    {{
        RecorderConfig bad_cfg;
        bad_cfg.max_ring_bytes = 0;
        req(!TrajectDbRecorderCore::create(bad_cfg).has_value(), "max_ring_bytes=0 must be rejected");
    }}
    {{
        RecorderConfig bad_cfg;
        bad_cfg.max_ring_duration_ms = -42;
        req(!TrajectDbRecorderCore::create(bad_cfg).has_value(), "negative max_ring_duration_ms must be rejected");
    }}
    {{
        RecorderConfig bad_cfg;
        bad_cfg.upload_budget_bytes = 0;
        req(!TrajectDbRecorderCore::create(bad_cfg).has_value(), "upload_budget_bytes=0 must be rejected");
    }}

    // (b) Load encryption key from sealed file -> verify scrubbed from cfg_ (`!has_plaintext_key_in_config()`)
    //     and confirm drain_and_deliver_clips NACKs on failure and ACKs only on confirmed upload!
    RecorderConfig cfg;
    cfg.db_path = "{}";
    cfg.encryption_key_file = "{}";
    cfg.max_ring_bytes = 128 * 1024;
    cfg.max_ring_duration_ms = 10000;
    cfg.upload_budget_bytes = 1024 * 1024;

    auto core_res = TrajectDbRecorderCore::create(cfg);
    req(core_res.has_value(), "ROS 2 core create with sealed key file must succeed");
    auto& core = *core_res.value();
    req(!core.has_plaintext_key_in_config(), "plaintext key MUST be zeroized/scrubbed from cfg_ after init");

    std::string pol =
        R"({{"policy_id":"ros-rt","version":1,"fleet_id":"fleet-ros","vehicle_or_node_id":"bot-1",)"
        R"("max_ring_bytes":131072,"max_ring_duration_ms":10000,"rules":[)"
        R"({{"rule_id":"p0","priority":0,"pre_trigger_ms":1000,"post_trigger_ms":500,)"
        R"("cooldown_ms":100,"max_clips_per_hour":60,)"
        R"("condition":{{"type":"human_steering_override","min_torque_nm":3.0}}}}]}})";
    req(core.install_ota_policy(pol).has_value(), "deploy ROS 2 policy");

    std::array<std::byte, 16> payload{{}};
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::byte>(0x41 + i);
    req(core.on_camera_frame(1000, 0, 2, 2, payload).has_value(), "cam pre");
    req(core.on_disengagement(1200, 6.0, 0.0, "driver_override").has_value(), "steer trigger");
    req(core.on_camera_frame(2000, 0, 2, 2, payload).has_value(), "cam post");
    req(core.flush_clips_and_wal().has_value(), "flush clips");

    // Failed uploader -> must NACK and re-enqueue clip (0 acked)!
    auto r1 = core.drain_and_deliver_clips(1024 * 1024, [](const trajectdb::FlightClip&) {{ return false; }});
    req(r1.has_value() && r1.value() == 0, "failed uploader must return 0 acked & NACK clip");

    // Succeeding uploader -> clip is still available, encrypted, and gets ACKed (1 acked)!
    auto r2 = core.drain_and_deliver_clips(1024 * 1024, [](const trajectdb::FlightClip& c) {{
        return c.encrypted && c.tdfr_bytes.size() > 64;
    }});
    req(r2.has_value() && r2.value() == 1, "retry uploader must deliver & ACK the NACKed clip");

    // Third drain -> queue is now empty (0)!
    auto r3 = core.drain_and_deliver_clips(1024 * 1024, [](const trajectdb::FlightClip&) {{ return true; }});
    req(r3.has_value() && r3.value() == 0, "already-ACKed clip must not redeliver");

    std::cout << "EDGE_ROS2_OK\n";
    return 0;
}}
"##,
                ros_db_path.display(),
                key_file.display()
            ),
        )
        .unwrap();

        let comp_ros = Command::new(&cxx)
            .current_dir(&root)
            .args(["-std=c++20", "-Wall", "-Wextra", "-Werror", "-I.", "-Isdk/c", "-Isdk/cpp"])
            .arg(&ros_src)
            .arg("-L")
            .arg(lib_dir)
            .args(["-ltrajectdb", &rpath_arg, "-o"])
            .arg(&ros_bin)
            .output()
            .expect("compile ROS 2 verification driver");
        assert!(
            comp_ros.status.success(),
            "ROS 2 verification compile failed:\n{}",
            String::from_utf8_lossy(&comp_ros.stderr)
        );
        let run_ros = Command::new(&ros_bin).output().expect("run ROS 2 verification driver");
        assert!(
            run_ros.status.success(),
            "ROS 2 verification run failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&run_ros.stdout),
            String::from_utf8_lossy(&run_ros.stderr)
        );
        assert!(String::from_utf8_lossy(&run_ros.stdout).contains("EDGE_ROS2_OK"));
    } else if require_native_drivers {
        panic!(
            "C++20 and ROS 2 live drivers require clang++, c++, or g++ in PATH (TRAJECTDB_REQUIRE_NATIVE_DRIVERS=1)"
        );
    } else {
        report_native_driver_skip(
            "C++20 and ROS 2 drivers skipped: clang++, c++, or g++ not found in PATH",
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
#[ignore = "needs swiftc; run by the native-edge-sdks CI job"]
fn test_10b_live_swift6_verification() {
    let root = repo_root();
    let lib_dir = build_edge_lib_dir();
    let tmp = temp_dir("native_rt_swift");

    // 3. Live Swift 6 Verification Driver (`-swift-version 6 -warnings-as-errors`)
    if let Some(swiftc) = find_tool(&["swiftc"]) {
        let swift_src = tmp.join("main.swift");
        let swift_bin = tmp.join("edge_swift6");
        let blocked_swift = tmp.join("blocked_swift.tedge");
        fs::write(
            &swift_src,
            format!(
                r##"import Foundation

func req(_ cond: Bool, _ msg: String) {{
    if !cond {{
        print("[RT-SWIFT6-FAIL] \(msg)")
        fflush(nil)
        exit(1)
    }}
}}

do {{
    let db = try TrajectEdge()

    // (a) Op-hijack payload MUST fail cleanly without creating file!
    let pwnPath = "{}"
    let hijack = "{{\"ok\":true}},\"op\":\"save_file\",\"path\":\"\(pwnPath)\""
    var deltaRejected = false
    do {{ _ = try db.applySyncDeltaJson(hijack) }} catch {{ deltaRejected = true }}
    req(deltaRejected, "Swift applySyncDeltaJson must reject op-override")

    var spanRejected = false
    do {{ _ = try db.ingestSpanJson(hijack) }} catch {{ spanRejected = true }}
    req(spanRejected, "Swift ingestSpanJson must reject op-override")
    req(!FileManager.default.fileExists(atPath: pwnPath), "Swift op-override must NOT create save_file output")

    // (b) Non-finite Float/Double MUST throw Swift error (never NSInvalidArgumentException crash!)
    var nanVecThrew = false
    do {{
        try db.vectorAdd(id: "bad-nan", vector: [Float.nan, 1.0], namespace: "ns")
    }} catch TrajectEdgeError.invalidArgument {{
        nanVecThrew = true
    }}
    req(nanVecThrew, "Float.nan vector must throw TrajectEdgeError.invalidArgument")

    var infMetricThrew = false
    do {{
        _ = try db.recordTelemetryFrame(timestampMs: 1000, modality: "imu", payloadText: "x", metrics: ["speed": Double.infinity])
    }} catch TrajectEdgeError.invalidArgument {{
        infMetricThrew = true
    }}
    req(infMetricThrew, "Double.infinity metric must throw TrajectEdgeError.invalidArgument")

    var nanImportanceThrew = false
    do {{
        try db.remember(id: "m-nan", userId: "u", content: "c", validFromMs: 1, importance: Float.nan)
    }} catch TrajectEdgeError.invalidArgument {{
        nanImportanceThrew = true
    }}
    req(nanImportanceThrew, "Float.nan importance must throw TrajectEdgeError.invalidArgument")

    // (c) Empty inputs throw clean invalidArgument without returning stale lastError()!
    var emptySpanThrew = false
    do {{ _ = try db.ingestSpanJson("") }} catch TrajectEdgeError.invalidArgument {{ emptySpanThrew = true }}
    req(emptySpanThrew, "empty ingestSpanJson must throw invalidArgument")

    var emptyDeltaThrew = false
    do {{ _ = try db.applySyncDeltaJson("") }} catch TrajectEdgeError.invalidArgument {{ emptyDeltaThrew = true }}
    req(emptyDeltaThrew, "empty applySyncDeltaJson must throw invalidArgument")

    var emptySnapThrew = false
    do {{ _ = try TrajectEdge(snapshotData: Data()) }} catch TrajectEdgeError.openFailed(let msg) where msg.contains("empty") {{ emptySnapThrew = true }}
    req(emptySnapThrew, "empty snapshotData must throw explicit openFailed(\"snapshotData is empty\")")

    print("EDGE_SWIFT6_OK")
}} catch {{
    print("[RT-SWIFT6-ERR] \(error)")
    fflush(nil)
    exit(1)
}}
"##,
                blocked_swift.display()
            ),
        )
        .unwrap();

        let mut cmd = Command::new(&swiftc);
        cmd.current_dir(&root)
            .args(["-swift-version", "6", "-warnings-as-errors"]);
        let clt_swift_inc = Path::new("/Library/Developer/CommandLineTools/usr/include/swift");
        if clt_swift_inc.join("module.modulemap").exists()
            && clt_swift_inc.join("bridging.modulemap").exists()
        {
            let empty_mm = tmp.join("empty.modulemap");
            fs::write(&empty_mm, "// shadow duplicate CLT module.modulemap\n").unwrap();
            let vfs_yaml = tmp.join("swift_vfs.yaml");
            fs::write(
                &vfs_yaml,
                format!(
                    "version: 0\nuse-external-names: false\nroots:\n  - name: \"{}\"\n    type: directory\n    contents:\n      - name: \"module.modulemap\"\n        type: file\n        external-contents: \"{}\"\n",
                    clt_swift_inc.display(),
                    empty_mm.display()
                ),
            )
            .unwrap();
            let mod_cache = root.join("target").join("swift-mod-cache");
            let _ = fs::create_dir_all(&mod_cache);
            cmd.arg("-module-cache-path")
                .arg(&mod_cache)
                .arg("-vfsoverlay")
                .arg(&vfs_yaml)
                .args(["-Xcc", "-ivfsoverlay", "-Xcc"])
                .arg(&vfs_yaml);
        }
        cmd.args(["-import-objc-header", "sdk/c/trajectdb_edge.h"])
            .arg("sdk/swift/TrajectEdge.swift")
            .arg(&swift_src)
            .arg("-L")
            .arg(lib_dir)
            .arg("-ltrajectdb")
            .args(["-Xlinker", "-rpath", "-Xlinker"])
            .arg(lib_dir)
            .arg("-o")
            .arg(&swift_bin);

        let comp_sw = cmd.output().expect("compile Swift 6 verification driver");
        assert!(
            comp_sw.status.success(),
            "Swift 6 verification compile failed:\n{}",
            String::from_utf8_lossy(&comp_sw.stderr)
        );
        let run_sw = Command::new(&swift_bin).output().expect("run Swift 6 verification driver");
        assert!(
            run_sw.status.success(),
            "Swift 6 verification run failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&run_sw.stdout),
            String::from_utf8_lossy(&run_sw.stderr)
        );
        assert!(String::from_utf8_lossy(&run_sw.stdout).contains("EDGE_SWIFT6_OK"));
    } else {
        panic!(
            "Swift 6 live driver requires swiftc in PATH; this ignored test runs in the \
             native-edge-sdks CI job, which provides it"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
#[ignore = "needs kotlinc and java; run by the native-edge-sdks CI job"]
fn test_10c_live_kotlin_jni_verification() {
    let root = repo_root();
    let lib_dir = build_edge_lib_dir();
    let tmp = temp_dir("native_edge_kotlin");

    // 4. Kotlin / Android SDK (`sdk/android/TrajectEdge.kt`) Live JNI
    if let (Some(kotlinc), Some(java)) = (find_tool(&["kotlinc"]), find_tool(&["java"])) {
        let kt_jar = tmp.join("traject_kotlin_jni_test.jar");
        let comp_kt = Command::new(&kotlinc)
            .arg(root.join("sdk/android/TrajectEdge.kt"))
            .arg(root.join("sdk/android/test_kotlin_jni.kt"))
            .arg("-include-runtime")
            .arg("-d")
            .arg(&kt_jar)
            .output()
            .expect("compile Kotlin JNI test driver");
        assert!(
            comp_kt.status.success(),
            "Kotlin JNI compile failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&comp_kt.stdout),
            String::from_utf8_lossy(&comp_kt.stderr)
        );
        let run_kt = Command::new(&java)
            .arg(format!("-Djava.library.path={}", lib_dir.display()))
            .arg("-jar")
            .arg(&kt_jar)
            .output()
            .expect("run Kotlin JNI test driver");
        assert!(
            run_kt.status.success(),
            "Kotlin JNI run failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
            String::from_utf8_lossy(&run_kt.stdout),
            String::from_utf8_lossy(&run_kt.stderr)
        );
        assert!(
            String::from_utf8_lossy(&run_kt.stdout).contains("KOTLIN_JNI_E2E_OK"),
            "Kotlin JNI test did not print KOTLIN_JNI_E2E_OK:\n{}",
            String::from_utf8_lossy(&run_kt.stdout)
        );
    } else {
        panic!(
            "Kotlin live JNI driver requires kotlinc and java in PATH; this ignored test runs in \
             the native-edge-sdks CI job, which provides them"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

/// 4b. Kotlin / Android SDK source checks. They read `sdk/android/TrajectEdge.kt` only, so they
/// need no compiler and run in every test job.
#[test]
fn test_10d_kotlin_sdk_source_checks() {
    let root = repo_root();
    let kt = fs::read_to_string(root.join("sdk/android/TrajectEdge.kt")).expect("read TrajectEdge.kt");
    assert!(
        !kt.contains("java.util.Base64"),
        "Kotlin SDK MUST NOT use java.util.Base64 (breaks Android API 24-25; must use pure-Kotlin Base64)"
    );
    assert!(
        kt.contains("nativeApplySyncDelta") && kt.contains("nativeIngestSpan"),
        "Kotlin SDK must call dedicated nativeApplySyncDelta / nativeIngestSpan instead of JSON splicing"
    );
    assert!(
        !kt.contains(r#"{"op":"apply_sync_delta","delta":$deltaJson}"#),
        "Kotlin SDK must NOT splice raw deltaJson into execJson envelope"
    );
    assert!(
        !kt.contains(r#"{"op":"ingest_span","span":$spanJson}"#),
        "Kotlin SDK must NOT splice raw spanJson into execJson envelope"
    );
    assert!(
        kt.contains("nativeOpenPersistentKeyBytes"),
        "Kotlin SDK openEncrypted must pass raw ByteArray directly without immutable JVM String hex"
    );
    assert!(
        kt.contains("requireFinite") && kt.contains("isFinite()"),
        "Kotlin SDK must validate finite floats/doubles before JSON serialization"
    );
    assert!(
        kt.contains("findTopLevelJsonValueSpan") && kt.contains("parseJsonStringAt"),
        "Kotlin SDK must use structural JSON walker supporting \\uXXXX escapes"
    );
}
