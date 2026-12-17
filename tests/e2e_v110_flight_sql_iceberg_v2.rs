//! End-to-End Integration Suite for TrajectDB v1.10.0 Track 2:
//! 1. Full Read/Write Apache Arrow Flight SQL over live HTTP/2 gRPC (`h2c`):
//!    - `DoAction`: `CreatePreparedStatement`, `ClosePreparedStatement`, `CancelFlightInfo`,
//!      `BeginTransaction`, `EndTransaction`, plus `ListActions` & updated `CommandGetSqlInfo`
//!    - `GetFlightInfo` / `GetSchema` / `DoGet`: `CommandPreparedStatementQuery` with bound
//!      parameter batches via `DoPut`, cross-role/cross-tenant handle theft rejection,
//!      multi-partition parallel `FlightEndpoint` fanout (`X-TrajectDB-Partitions: N`) pulled
//!      concurrently across N threads with 0 duplicates and 0 drops, plus `TicketRlvrStream`
//!      and `TicketVlaStream` Arrow IPC streaming
//!    - `DoPut`: `CommandStatementUpdate`, `CommandPreparedStatementUpdate` (SQL-injection-proof
//!      parameter binding), `CommandStatementIngest`, direct high-speed Arrow IPC bulk ingest
//!      into `spans` and custom tables, and strict RBAC + tenant write-scope enforcement
//! 2. Complete Apache Iceberg Format Version 2:
//!    - Spec-compliant Parquet Position Delete Files (`content = 1`, `file_path` field_id `2147483546`,
//!      `pos` field_id `2147483545`) and Equality Delete Files (`content = 2`, `equality_ids`)
//!    - Spec-compliant binary Avro OCF Delete Manifests (`content = 1`) alongside Data Manifests
//!      (`content = 0`) in `manifest-list.avro` + summary metrics (`added-delete-files-count`,
//!      `total-delete-files`)
//!    - External Iceberg v2 reader automatically resolving Position & Equality Deletes with strict
//!      sequence-number ordering (`delete_seq < data_seq` MUST NOT delete newer data files!)
//!      on both local filesystem and S3 `ObjectStore`, including column-projection pushdown
//!    - Iceberg v2 `refs` branches & tags (`set_snapshot_ref`, `remove_snapshot_ref` protecting
//!      `main`), Time-Travel & Branch resolution (`AS OF SNAPSHOT`, `AS OF VERSION 'exp/v2'`,
//!      `AS OF TIMESTAMP`), OCC `409 Conflict` on stale `assert-ref-snapshot-id`, and CoW Branch
//!      Sync helpers (`sync_cow_branch_to_iceberg_ref`, `sync_iceberg_ref_drop`)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use arrow_array::builder::{Float64Builder, Int64Builder, StringBuilder};
use arrow_array::{
    Array, ArrayRef, BooleanArray, Int32Array, Int64Array, RecordBatch, StringArray, UInt32Array,
    UnionArray,
};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{
    write_message, DictionaryTracker, EncodedData, IpcDataGenerator, IpcWriteOptions,
};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_HEADER_PARTITIONS,
    FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, FLIGHT_SQL_ACTION_CLOSE_PREPARED_STATEMENT_REQ,
    FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ,
    FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES, FLIGHT_SQL_ACTION_END_TRANSACTION_REQ,
    FLIGHT_SQL_CMD_GET_SQL_INFO, FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
    FLIGHT_SQL_CMD_PREPARED_STATEMENT_UPDATE, FLIGHT_SQL_CMD_STATEMENT_INGEST,
    FLIGHT_SQL_CMD_STATEMENT_QUERY, FLIGHT_SQL_CMD_STATEMENT_UPDATE,
    FLIGHT_SQL_TICKET_RLVR_STREAM, FLIGHT_SQL_TICKET_VLA_STREAM,
};
use trajectdb::storage::iceberg::{
    append_iceberg_v2_data_local, append_iceberg_v2_data_object_store, export_iceberg_v2_local,
    export_iceberg_v2_object_store, write_iceberg_v2_equality_deletes_local,
    write_iceberg_v2_equality_deletes_object_store, write_iceberg_v2_position_deletes_local,
    write_iceberg_v2_position_deletes_object_store, IcebergPositionDelete,
    ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID, ICEBERG_POS_DELETE_POS_FIELD_ID,
};
use trajectdb::storage::iceberg_catalog::{
    decode_avro_ocf, read_iceberg_table_at_target, read_iceberg_table_rows,
    read_iceberg_table_to_rows, IcebergExternalReader, IcebergReadTarget, IcebergRestCatalog,
    IcebergSnapshotCommit,
};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v110_{prefix}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ============================================================================
// Minimal RFC 7540 HTTP/2 + gRPC Client Helpers (Unary + Client-Streaming DoPut)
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

fn pb_descriptor_cmd(cmd: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_varint(1, 2); // DescriptorType::CMD
    pw.write_bytes(2, cmd);
    pw.into_bytes()
}

fn pb_descriptor_path(parts: &[&str]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_varint(1, 1); // DescriptorType::PATH
    for p in parts {
        pw.write_string(3, p);
    }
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

fn decode_ipc_schema(schema_ipc: &[u8]) -> SchemaRef {
    let mut stream = schema_ipc.to_vec();
    stream.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    ArrowIpcStreamReader::try_new(Cursor::new(stream), None)
        .expect("valid Arrow IPC schema")
        .schema()
}

fn decode_flight_data_stream(flight_msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let opts = IpcWriteOptions::default();
    let mut ipc_stream = Vec::new();
    for msg in flight_msgs {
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
        assert!(!data_header.is_empty(), "FlightData missing data_header");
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

fn encode_doput_flight_data(
    descriptor_bytes: &[u8],
    schema: &Schema,
    batches: &[RecordBatch],
) -> Vec<Vec<u8>> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::default();
    let mut out = Vec::with_capacity(1 + batches.len());

    // Message 0: descriptor + Arrow IPC Schema header
    let schema_enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    let mut fd0 = ProtoWriter::new();
    fd0.write_message(1, descriptor_bytes);
    fd0.write_bytes(2, &schema_enc.ipc_message);
    out.push(fd0.into_bytes());

    let mut write_ctx = Default::default();
    for batch in batches {
        let (dicts, batch_enc) = ipc_gen
            .encode(batch, &mut tracker, &opts, &mut write_ctx)
            .unwrap();
        for d in dicts {
            let mut dfd = ProtoWriter::new();
            dfd.write_bytes(2, &d.ipc_message);
            dfd.write_bytes(4, &d.arrow_data);
            out.push(dfd.into_bytes());
        }
        let mut bfd = ProtoWriter::new();
        bfd.write_bytes(2, &batch_enc.ipc_message);
        bfd.write_bytes(4, &batch_enc.arrow_data);
        out.push(bfd.into_bytes());
    }
    out
}

/// Encode DoPut `FlightData` the way stock Arrow Flight clients do (`TRA-388`): `data_body` on
/// field 1000 as Flight.proto defines it, and IPC buffers padded to 8 bytes (the protocol
/// minimum) instead of the Rust writer's 64-byte default.
fn encode_doput_flight_data_stock(
    descriptor_bytes: &[u8],
    schema: &Schema,
    batches: &[RecordBatch],
) -> Vec<Vec<u8>> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::try_new(8, false, arrow_ipc::MetadataVersion::V5).unwrap();
    let mut out = Vec::with_capacity(1 + batches.len());

    let schema_enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    let mut fd0 = ProtoWriter::new();
    fd0.write_message(1, descriptor_bytes);
    fd0.write_bytes(2, &schema_enc.ipc_message);
    out.push(fd0.into_bytes());

    let mut write_ctx = Default::default();
    for batch in batches {
        let (dicts, batch_enc) = ipc_gen
            .encode(batch, &mut tracker, &opts, &mut write_ctx)
            .unwrap();
        for d in dicts {
            let mut dfd = ProtoWriter::new();
            dfd.write_bytes(2, &d.ipc_message);
            dfd.write_bytes(1000, &d.arrow_data);
            out.push(dfd.into_bytes());
        }
        let mut bfd = ProtoWriter::new();
        bfd.write_bytes(2, &batch_enc.ipc_message);
        bfd.write_bytes(1000, &batch_enc.arrow_data);
        out.push(bfd.into_bytes());
    }
    out
}

fn decode_doput_update_record_count(put_result_msg: &[u8]) -> i64 {
    let mut r = ProtoReader::new(put_result_msg);
    let mut app_meta = Vec::new();
    while let Some((f, w)) = r.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            app_meta = r.read_bytes().unwrap().to_vec();
        } else {
            r.skip(w).unwrap();
        }
    }
    let mut mr = ProtoReader::new(&app_meta);
    let mut count = 0i64;
    while let Some((f, w)) = mr.read_tag().unwrap() {
        if f == 1 && w == WireType::Varint {
            count = mr.read_varint().unwrap() as i64;
        } else {
            mr.skip(w).unwrap();
        }
    }
    count
}

struct DecodedFlightInfoMulti {
    schema_ipc: Vec<u8>,
    endpoints: Vec<(Vec<u8>, Vec<u8>)>, // (ticket, app_metadata)
    total_records: i64,
}

fn decode_flight_info_multi(info_msg: &[u8]) -> DecodedFlightInfoMulti {
    let mut r = ProtoReader::new(info_msg);
    let mut schema_ipc = Vec::new();
    let mut endpoints = Vec::new();
    let mut total_records = -1i64;
    while let Some((f, w)) = r.read_tag().unwrap() {
        match (f, w) {
            (1, WireType::LengthDelimited) => schema_ipc = r.read_bytes().unwrap().to_vec(),
            (3, WireType::LengthDelimited) => {
                let ep = r.read_bytes().unwrap();
                let mut er = ProtoReader::new(ep);
                let mut ticket = Vec::new();
                let mut app_meta = Vec::new();
                while let Some((ef, ew)) = er.read_tag().unwrap() {
                    match (ef, ew) {
                        (1, WireType::LengthDelimited) => {
                            let tb = er.read_bytes().unwrap();
                            let mut tr = ProtoReader::new(tb);
                            while let Some((tf, tw)) = tr.read_tag().unwrap() {
                                if tf == 1 && tw == WireType::LengthDelimited {
                                    ticket = tr.read_bytes().unwrap().to_vec();
                                } else {
                                    tr.skip(tw).unwrap();
                                }
                            }
                        }
                        (4, WireType::LengthDelimited) => {
                            app_meta = er.read_bytes().unwrap().to_vec();
                        }
                        _ => er.skip(ew).unwrap(),
                    }
                }
                endpoints.push((ticket, app_meta));
            }
            (4, WireType::Varint) => total_records = r.read_varint().unwrap() as i64,
            _ => r.skip(w).unwrap(),
        }
    }
    DecodedFlightInfoMulti {
        schema_ipc,
        endpoints,
        total_records,
    }
}

fn parse_any_fields(msg: &[u8]) -> (String, Vec<u8>) {
    let mut r = ProtoReader::new(msg);
    let mut tu = String::new();
    let mut val = Vec::new();
    while let Some((f, w)) = r.read_tag().unwrap() {
        match (f, w) {
            (1, WireType::LengthDelimited) => tu = r.read_string().unwrap(),
            (2, WireType::LengthDelimited) => val = r.read_bytes().unwrap().to_vec(),
            _ => r.skip(w).unwrap(),
        }
    }
    (tu, val)
}

fn decode_action_result_body(res_msg: &[u8]) -> Vec<u8> {
    let mut r = ProtoReader::new(res_msg);
    while let Some((f, w)) = r.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            return r.read_bytes().unwrap().to_vec();
        }
        r.skip(w).unwrap();
    }
    Vec::new()
}

fn decode_create_prepared_result(res_msg: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let body = decode_action_result_body(res_msg);
    let (tu, val) = parse_any_fields(&body);
    assert_eq!(tu, FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES);
    let mut r = ProtoReader::new(&val);
    let mut handle = Vec::new();
    let mut ds_schema = Vec::new();
    let mut param_schema = Vec::new();
    while let Some((f, w)) = r.read_tag().unwrap() {
        match (f, w) {
            (1, WireType::LengthDelimited) => handle = r.read_bytes().unwrap().to_vec(),
            (2, WireType::LengthDelimited) => ds_schema = r.read_bytes().unwrap().to_vec(),
            (3, WireType::LengthDelimited) => param_schema = r.read_bytes().unwrap().to_vec(),
            _ => r.skip(w).unwrap(),
        }
    }
    (handle, ds_schema, param_schema)
}

fn setup_multi_tenant_db(prefix: &str) -> (PathBuf, TrajectDb) {
    let dir = temp_dir(prefix);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin".into()];
    let db = TrajectDb::open(cfg).unwrap();

    for (name, can_write, key, project) in [
        ("tenant_a_writer", true, "sk-a-write", Some("alpha")),
        ("tenant_a_reader", false, "sk-a-read", Some("alpha")),
        ("tenant_b_writer", true, "sk-b-write", Some("beta")),
    ] {
        db.create_role(RoleDef {
            role_name: name.into(),
            is_superuser: false,
            can_write,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        db.set_role_api_key(name, Some(key)).unwrap();
        if let Some(proj) = project {
            db.create_policy(RlsPolicy {
                policy_name: format!("rls_{name}_spans"),
                role_name: name.into(),
                table_name: "spans".into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: now_unix_nanos(),
            })
            .unwrap();
        }
    }
    (dir, db)
}

// ============================================================================
// TEST 1 — Arrow Flight SQL Prepared Statements, Param Binding, Cancel & Theft
// ============================================================================

#[test]
fn test_1_flight_sql_prepared_statements_cancel_and_cross_role_theft_rejection() {
    let (dir, db) = setup_multi_tenant_db("flight_prepared");

    // Seed spans for alpha (3 rows) and beta (2 rows)
    let seed = [
        ("alpha", "gpt-5", 0.050, 1000u64, "a-hi-1"),
        ("alpha", "gpt-5", 0.010, 200u64, "a-lo-2"),
        ("alpha", "claude-4", 0.080, 1200u64, "a-claude-3"),
        ("beta", "gpt-5", 0.090, 1500u64, "b-secret-1"),
        ("beta", "gpt-5", 0.070, 1100u64, "b-secret-2"),
    ];
    let mut spans = Vec::new();
    for (proj, model, cost, toks, name) in seed {
        let mut sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: name.into(),
            kind: SpanKind::Llm,
            model: model.into(),
            status: SpanStatus::Ok,
            start_ns: now_unix_nanos(),
            end_ns: now_unix_nanos() + 1_000_000,
            input_tokens: toks,
            cost_usd: cost,
            ..Span::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String(proj.into()));
        spans.push(sp);
    }
    db.ingest_spans(spans).unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 1a. ListActions advertises full Flight SQL actions
    let (st_la, msg_la, msgs_la) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/ListActions",
        &[],
        Some("sk-a-read"),
    );
    assert_eq!(st_la, 0, "ListActions failed: {msg_la}");
    let action_names: HashSet<String> = msgs_la
        .iter()
        .map(|m| {
            let mut r = ProtoReader::new(m);
            let mut n = String::new();
            while let Some((f, w)) = r.read_tag().unwrap() {
                if f == 1 && w == WireType::LengthDelimited {
                    n = r.read_string().unwrap();
                } else {
                    r.skip(w).unwrap();
                }
            }
            n
        })
        .collect();
    for req in [
        "CreatePreparedStatement",
        "ClosePreparedStatement",
        "CancelFlightInfo",
        "BeginTransaction",
        "EndTransaction",
    ] {
        assert!(action_names.contains(req), "missing action {req}");
    }

    // 1b. CommandGetSqlInfo reports READ_ONLY = false, DDL_TABLE = true, TRANSACTIONS = true!
    let any_si = pb_any(FLIGHT_SQL_CMD_GET_SQL_INFO, &[]);
    let (st_si_fi, _, msgs_si_fi) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &pb_descriptor_cmd(&any_si),
        Some("sk-admin"),
    );
    assert_eq!(st_si_fi, 0);
    let info_si = decode_flight_info_multi(&msgs_si_fi[0]);
    let mut tk_si = ProtoWriter::new();
    tk_si.write_bytes(1, &info_si.endpoints[0].0);
    let (st_si_dg, _, msgs_si_dg) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_si.into_bytes(),
        Some("sk-admin"),
    );
    assert_eq!(st_si_dg, 0);
    let (_, si_batches) = decode_flight_data_stream(&msgs_si_dg);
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
    let mut bool_infos = HashMap::new();
    let mut i32_infos = HashMap::new();
    for i in 0..info_ids.len() {
        match uarr.type_id(i) {
            1 => {
                let b = uarr
                    .child(1)
                    .as_any()
                    .downcast_ref::<BooleanArray>()
                    .unwrap()
                    .value(uarr.value_offset(i));
                bool_infos.insert(info_ids.value(i), b);
            }
            3 => {
                let v = uarr
                    .child(3)
                    .as_any()
                    .downcast_ref::<Int32Array>()
                    .unwrap()
                    .value(uarr.value_offset(i));
                i32_infos.insert(info_ids.value(i), v);
            }
            _ => {}
        }
    }
    assert_eq!(bool_infos.get(&3), Some(&false), "FLIGHT_SQL_SERVER_READ_ONLY must be false");
    assert_eq!(
        i32_infos.get(&8),
        Some(&1),
        "FLIGHT_SQL_SERVER_TRANSACTION (8) must be Int32(1)"
    );
    assert_eq!(bool_infos.get(&9), Some(&true), "FLIGHT_SQL_SERVER_CANCEL (9) must be true");
    assert_eq!(
        bool_infos.get(&10),
        Some(&true),
        "FLIGHT_SQL_SERVER_BULK_INGESTION (10) must be true"
    );
    assert_eq!(
        bool_infos.get(&11),
        Some(&true),
        "FLIGHT_SQL_SERVER_INGEST_TRANSACTIONS_SUPPORTED (11) must be true"
    );
    assert_eq!(bool_infos.get(&502), Some(&true), "SQL_DDL_TABLE must be true");
    assert_eq!(
        bool_infos.get(&563),
        Some(&true),
        "SQL_TRANSACTIONS_SUPPORTED (563) must be true"
    );

    // 1c. CreatePreparedStatement (as read-only tenant_a_reader) with `?` placeholders!
    let mut cps_req = ProtoWriter::new();
    cps_req.write_string(
        1,
        "SELECT name, model, cost_usd FROM spans WHERE model = ? AND cost_usd >= ? ORDER BY name ASC",
    );
    let cps_action = pb_action(
        "CreatePreparedStatement",
        &pb_any(FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ, &cps_req.into_bytes()),
    );
    let (st_cps, msg_cps, msgs_cps) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &cps_action,
        Some("sk-a-read"),
    );
    assert_eq!(st_cps, 0, "CreatePreparedStatement failed: {msg_cps}");
    let (handle_a, ds_schema_bytes, param_schema_bytes) = decode_create_prepared_result(&msgs_cps[0]);
    assert!(!handle_a.is_empty());

    // Verify returned Arrow IPC dataset_schema and parameter_schema!
    let ds_schema = decode_ipc_schema(&ds_schema_bytes);
    let ds_cols: Vec<&str> = ds_schema.fields().iter().map(|f| f.name().as_str()).collect();
    assert_eq!(ds_cols, vec!["name", "model", "cost_usd"]);
    let param_schema = decode_ipc_schema(&param_schema_bytes);
    assert_eq!(param_schema.fields().len(), 2);

    // 1d. GetSchema(CommandPreparedStatementQuery) matches dataset_schema
    let mut psq = ProtoWriter::new();
    psq.write_bytes(1, &handle_a);
    let psq_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
        &psq.into_bytes(),
    ));
    let (st_gs, msg_gs, msgs_gs) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetSchema",
        &psq_desc,
        Some("sk-a-read"),
    );
    assert_eq!(st_gs, 0, "GetSchema on prepared query failed: {msg_gs}");
    let mut gs_r = ProtoReader::new(&msgs_gs[0]);
    let mut gs_bytes = Vec::new();
    while let Some((f, w)) = gs_r.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            gs_bytes = gs_r.read_bytes().unwrap().to_vec();
        } else {
            gs_r.skip(w).unwrap();
        }
    }
    assert_eq!(decode_ipc_schema(&gs_bytes).fields().len(), 3);

    // 1e. Bind parameters via DoPut(CommandPreparedStatementQuery) -> ["gpt-5", 0.02]
    let bind_schema = Arc::new(Schema::new(vec![
        Field::new("p1", DataType::Utf8, false),
        Field::new("p2", DataType::Float64, false),
    ]));
    let mut sb = StringBuilder::new();
    sb.append_value("gpt-5");
    let mut fb = Float64Builder::new();
    fb.append_value(0.02);
    let bind_batch = RecordBatch::try_new(
        Arc::clone(&bind_schema),
        vec![Arc::new(sb.finish()), Arc::new(fb.finish())],
    )
    .unwrap();
    let put_frames = encode_doput_flight_data(&psq_desc, &bind_schema, &[bind_batch]);
    let (st_bind, msg_bind, msgs_bind) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &put_frames,
        Some("sk-a-read"),
        &[],
    );
    assert_eq!(st_bind, 0, "DoPut param bind failed: {msg_bind}");
    assert_eq!(msgs_bind.len(), 1);

    // 1f. GetFlightInfo + DoGet on prepared statement -> ONLY alpha's matching row ("a-hi-1")!
    let (st_fi, msg_fi, msgs_fi) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &psq_desc,
        Some("sk-a-read"),
    );
    assert_eq!(st_fi, 0, "GetFlightInfo(Prepared) failed: {msg_fi}");
    let info_p = decode_flight_info_multi(&msgs_fi[0]);
    assert_eq!(info_p.total_records, 1);

    let mut tk_pb = ProtoWriter::new();
    tk_pb.write_bytes(1, &info_p.endpoints[0].0);
    let (st_dg, msg_dg, msgs_dg) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_pb.into_bytes(),
        Some("sk-a-read"),
    );
    assert_eq!(st_dg, 0, "DoGet(Prepared) failed: {msg_dg}");
    let (_, p_batches) = decode_flight_data_stream(&msgs_dg);
    assert_eq!(p_batches.len(), 1);
    assert_eq!(p_batches[0].num_rows(), 1);
    let name_col = p_batches[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(name_col.value(0), "a-hi-1");

    // 1g. Cross-role / cross-tenant handle theft MUST be rejected with GRPC_PERMISSION_DENIED (7)!
    for rpc in [
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        "/arrow.flight.protocol.FlightService/GetSchema",
    ] {
        let (st_theft, _, _) = grpc_call(&srv.addr, rpc, &psq_desc, Some("sk-b-write"));
        assert_eq!(
            st_theft, 7,
            "Tenant B stealing Tenant A handle on {rpc} must return PERMISSION_DENIED (7), got {st_theft}"
        );
    }
    let (st_theft_put, _, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &put_frames,
        Some("sk-b-write"),
        &[],
    );
    assert_eq!(st_theft_put, 7, "cross-role DoPut bind theft must return PERMISSION_DENIED (7)");

    // Tampered handle HMAC MUST be rejected with PERMISSION_DENIED (7)!
    let mut bad_handle = handle_a.clone();
    *bad_handle.last_mut().unwrap() ^= 0xFF;
    let mut bad_psq = ProtoWriter::new();
    bad_psq.write_bytes(1, &bad_handle);
    let bad_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY,
        &bad_psq.into_bytes(),
    ));
    let (st_tamper, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &bad_desc,
        Some("sk-a-read"),
    );
    assert_eq!(st_tamper, 7, "tampered prepared handle must return PERMISSION_DENIED (7)");

    // 1h. CancelFlightInfo: Tenant B cannot cancel Tenant A's FlightInfo; Tenant A cancels cleanly!
    let mut cfi_req = ProtoWriter::new();
    cfi_req.write_message(1, &msgs_fi[0]);
    let cfi_action = pb_action("CancelFlightInfo", &cfi_req.into_bytes());
    let (st_cancel_b, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &cfi_action,
        Some("sk-b-write"),
    );
    assert_eq!(st_cancel_b, 7, "cross-role CancelFlightInfo must return PERMISSION_DENIED (7)");

    let (st_cancel_a, msg_ca, msgs_ca) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &cfi_action,
        Some("sk-a-read"),
    );
    assert_eq!(st_cancel_a, 0, "CancelFlightInfo failed: {msg_ca}");
    let cancel_body = decode_action_result_body(&msgs_ca[0]);
    let mut cr = ProtoReader::new(&cancel_body);
    let mut cancel_status = 0u64;
    while let Some((f, w)) = cr.read_tag().unwrap() {
        if f == 1 && w == WireType::Varint {
            cancel_status = cr.read_varint().unwrap();
        } else {
            cr.skip(w).unwrap();
        }
    }
    assert_eq!(cancel_status, 1, "CancelFlightInfo must return CANCEL_RESULT_CANCELLED (1)");

    // Subsequent DoGet on cancelled ticket -> GRPC_CANCELLED (1)!
    let mut tk_pb2 = ProtoWriter::new();
    tk_pb2.write_bytes(1, &info_p.endpoints[0].0);
    let (st_after_cancel, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_pb2.into_bytes(),
        Some("sk-a-read"),
    );
    assert_eq!(st_after_cancel, 1, "DoGet on cancelled ticket must return GRPC_CANCELLED (1)");

    // 1i. ClosePreparedStatement: cross-role close rejected (7), owner close succeeds (0), reuse rejected!
    let mut close_req = ProtoWriter::new();
    close_req.write_bytes(1, &handle_a);
    let close_action = pb_action(
        "ClosePreparedStatement",
        &pb_any(FLIGHT_SQL_ACTION_CLOSE_PREPARED_STATEMENT_REQ, &close_req.into_bytes()),
    );
    let (st_cl_b, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &close_action,
        Some("sk-b-write"),
    );
    assert_eq!(st_cl_b, 7, "cross-role ClosePreparedStatement must return PERMISSION_DENIED (7)");

    let (st_cl_a, msg_cl, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &close_action,
        Some("sk-a-read"),
    );
    assert_eq!(st_cl_a, 0, "ClosePreparedStatement failed: {msg_cl}");

    let (st_after_close, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &psq_desc,
        Some("sk-a-read"),
    );
    assert_eq!(st_after_close, 3, "reusing closed handle must return INVALID_ARGUMENT (3)");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2 — Arrow Flight SQL DoPut Updates, Bulk Arrow IPC Ingest, Tx & RBAC
// ============================================================================

#[test]
fn test_2_flight_sql_doput_updates_bulk_ingest_transactions_and_rbac() {
    let (dir, db) = setup_multi_tenant_db("flight_doput");
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // Helper: execute DoPut(CommandStatementUpdate)
    let exec_update = |sql: &str, tx_id: Option<&[u8]>, key: Option<&str>| -> (u32, String, i64) {
        let mut cmd = ProtoWriter::new();
        cmd.write_string(1, sql);
        if let Some(tx) = tx_id {
            cmd.write_bytes(2, tx);
        }
        let desc = pb_descriptor_cmd(&pb_any(FLIGHT_SQL_CMD_STATEMENT_UPDATE, &cmd.into_bytes()));
        let mut fd = ProtoWriter::new();
        fd.write_message(1, &desc);
        let (st, msg, msgs) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoPut",
            &fd.into_bytes(),
            key,
        );
        let cnt = if st == 0 && !msgs.is_empty() {
            decode_doput_update_record_count(&msgs[0])
        } else {
            -1
        };
        (st, msg, cnt)
    };

    // 2a. Strict RBAC & Auth: unauthenticated -> 16, read-only role -> 7!
    let (st_unauth, _, _) = exec_update("CREATE TABLE unauth_t (id INT)", None, None);
    assert_eq!(st_unauth, 16, "unauthenticated DoPut must return UNAUTHENTICATED (16)");
    let (st_ro, _, _) = exec_update("CREATE TABLE ro_t (id INT)", None, Some("sk-a-read"));
    assert_eq!(st_ro, 7, "read-only DoPut must return PERMISSION_DENIED (7)");

    // Read-only role cannot prepare a DML statement or BeginTransaction!
    let mut mut_prep = ProtoWriter::new();
    mut_prep.write_string(1, "DELETE FROM spans WHERE name = $1");
    let (st_ro_prep, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action(
            "CreatePreparedStatement",
            &pb_any(FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ, &mut_prep.into_bytes()),
        ),
        Some("sk-a-read"),
    );
    assert_eq!(st_ro_prep, 7, "read-only role cannot prepare DML");

    let (st_ro_tx, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action(
            "BeginTransaction",
            &pb_any(FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, &[]),
        ),
        Some("sk-a-read"),
    );
    assert_eq!(st_ro_tx, 7, "read-only role cannot BeginTransaction");

    // 2b. CommandStatementUpdate: CREATE TABLE + INSERT + DELETE on custom MergeTree table!
    let (st_ct, msg_ct, _) = exec_update(
        "CREATE TABLE flight_metrics (id Int64, label String, score Float64) ENGINE = MergeTree ORDER BY id",
        None,
        Some("sk-admin"),
    );
    assert_eq!(st_ct, 0, "CREATE TABLE via DoPut failed: {msg_ct}");

    let (st_ins, msg_ins, cnt_ins) = exec_update(
        "INSERT INTO flight_metrics (id, label, score) VALUES (1, 'seed-one', 0.91), (2, 'seed-two', 0.82)",
        None,
        Some("sk-admin"),
    );
    assert_eq!(st_ins, 0, "INSERT via DoPut failed: {msg_ins}");
    assert_eq!(cnt_ins, 2);

    // 2c. CommandPreparedStatementUpdate with streaming Arrow IPC parameter RecordBatch
    //     (including SQL-injection payload string stored verbatim!)
    let mut prep_upd = ProtoWriter::new();
    prep_upd.write_string(
        1,
        "INSERT INTO flight_metrics (id, label, score) VALUES ($1, $2, $3)",
    );
    let (st_pu, msg_pu, msgs_pu) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoAction",
        &pb_action(
            "CreatePreparedStatement",
            &pb_any(FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ, &prep_upd.into_bytes()),
        ),
        Some("sk-admin"),
    );
    assert_eq!(st_pu, 0, "CreatePreparedStatement(INSERT) failed: {msg_pu}");
    let (upd_handle, upd_ds_schema, upd_param_schema_bytes) =
        decode_create_prepared_result(&msgs_pu[0]);
    assert!(upd_ds_schema.is_empty(), "DML prepared statement has empty dataset_schema");
    let upd_param_schema = decode_ipc_schema(&upd_param_schema_bytes);
    assert_eq!(upd_param_schema.fields().len(), 3);
    assert_eq!(upd_param_schema.field(0).name(), "id");

    let mut id_b = Int64Builder::new();
    let mut lbl_b = StringBuilder::new();
    let mut sc_b = Float64Builder::new();
    let tricky = "O'Brien; DROP TABLE flight_metrics; --";
    for (id, lbl, sc) in [(10, tricky, 0.99), (11, "12345", 0.77), (12, "clean", 0.55)] {
        id_b.append_value(id);
        lbl_b.append_value(lbl);
        sc_b.append_value(sc);
    }
    let p_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("label", DataType::Utf8, false),
        Field::new("score", DataType::Float64, false),
    ]));
    let p_batch = RecordBatch::try_new(
        Arc::clone(&p_schema),
        vec![
            Arc::new(id_b.finish()),
            Arc::new(lbl_b.finish()),
            Arc::new(sc_b.finish()),
        ],
    )
    .unwrap();
    let mut cpu_cmd = ProtoWriter::new();
    cpu_cmd.write_bytes(1, &upd_handle);
    let cpu_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_PREPARED_STATEMENT_UPDATE,
        &cpu_cmd.into_bytes(),
    ));
    let cpu_frames = encode_doput_flight_data(&cpu_desc, &p_schema, &[p_batch]);
    let (st_cpu, msg_cpu, msgs_cpu) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &cpu_frames,
        Some("sk-admin"),
        &[],
    );
    assert_eq!(st_cpu, 0, "CommandPreparedStatementUpdate failed: {msg_cpu}");
    assert_eq!(decode_doput_update_record_count(&msgs_cpu[0]), 3);

    // 2d. Direct High-Speed Arrow IPC Bulk Ingest into custom table (`CommandStatementIngest` + `path`)!
    let mut id_b2 = Int64Builder::new();
    let mut lbl_b2 = StringBuilder::new();
    let mut sc_b2 = Float64Builder::new();
    for i in 100..110i64 {
        id_b2.append_value(i);
        lbl_b2.append_value(format!("bulk_{i}"));
        sc_b2.append_value(0.5 + (i as f64) * 0.001);
    }
    let bulk_batch = RecordBatch::try_new(
        Arc::clone(&p_schema),
        vec![
            Arc::new(id_b2.finish()),
            Arc::new(lbl_b2.finish()),
            Arc::new(sc_b2.finish()),
        ],
    )
    .unwrap();
    let mut ing_cmd = ProtoWriter::new();
    ing_cmd.write_string(2, "flight_metrics");
    let ing_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_STATEMENT_INGEST,
        &ing_cmd.into_bytes(),
    ));
    let ing_frames = encode_doput_flight_data(&ing_desc, &p_schema, &[bulk_batch]);
    let (st_ing, msg_ing, msgs_ing) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &ing_frames,
        Some("sk-admin"),
        &[],
    );
    assert_eq!(st_ing, 0, "CommandStatementIngest failed: {msg_ing}");
    assert_eq!(decode_doput_update_record_count(&msgs_ing[0]), 10);

    // Read back all 15 rows via DoGet and verify exact parity & intact SQL-injection string!
    let mut q_cmd = ProtoWriter::new();
    q_cmd.write_string(1, "SELECT id, label, score FROM flight_metrics ORDER BY id ASC");
    let q_desc = pb_descriptor_cmd(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &q_cmd.into_bytes()));
    let (st_qfi, _, msgs_qfi) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &q_desc,
        Some("sk-admin"),
    );
    assert_eq!(st_qfi, 0);
    let q_info = decode_flight_info_multi(&msgs_qfi[0]);
    assert_eq!(q_info.total_records, 15);
    let mut q_tk = ProtoWriter::new();
    q_tk.write_bytes(1, &q_info.endpoints[0].0);
    let (st_qdg, _, msgs_qdg) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &q_tk.into_bytes(),
        Some("sk-admin"),
    );
    assert_eq!(st_qdg, 0);
    let (_, q_batches) = decode_flight_data_stream(&msgs_qdg);
    let got_ids: Vec<i64> = q_batches
        .iter()
        .flat_map(|b| {
            let a = b.column(0).as_any().downcast_ref::<Int64Array>().unwrap();
            (0..a.len()).map(move |i| a.value(i))
        })
        .collect();
    let got_labels: Vec<String> = q_batches
        .iter()
        .flat_map(|b| {
            let a = b.column(1).as_any().downcast_ref::<StringArray>().unwrap();
            (0..a.len()).map(move |i| a.value(i).to_string())
        })
        .collect();
    assert_eq!(got_ids.len(), 15);
    assert_eq!(got_labels[2], tricky, "SQL injection payload must be stored verbatim");
    assert_eq!(got_labels[3], "12345", "numeric string param must remain String");

    // 2e. Direct High-Speed Arrow IPC Bulk Ingest into `spans` via FlightDescriptor::path = ["spans"]!
    let spans_schema = Arc::new(Schema::new(vec![
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("span_id", DataType::Utf8, false),
        Field::new("name", DataType::Utf8, false),
        Field::new("model", DataType::Utf8, false),
        Field::new("project_id", DataType::Utf8, false),
        Field::new("input_tokens", DataType::Int64, false),
        Field::new("cost_usd", DataType::Float64, false),
    ]));
    let build_spans_batch = |start: usize, count: usize, proj: &str| -> RecordBatch {
        let mut tr = StringBuilder::new();
        let mut sp = StringBuilder::new();
        let mut nm = StringBuilder::new();
        let mut md = StringBuilder::new();
        let mut pj = StringBuilder::new();
        let mut tk = Int64Builder::new();
        let mut cs = Float64Builder::new();
        for i in start..(start + count) {
            tr.append_value(format!("tr-bulk-{i:04}"));
            sp.append_value(format!("sp-bulk-{i:04}"));
            nm.append_value(format!("arrow_ingest_{i}"));
            md.append_value("gpt-5");
            pj.append_value(proj);
            tk.append_value((100 + i) as i64);
            cs.append_value(0.01 * ((i + 1) as f64));
        }
        RecordBatch::try_new(
            Arc::clone(&spans_schema),
            vec![
                Arc::new(tr.finish()),
                Arc::new(sp.finish()),
                Arc::new(nm.finish()),
                Arc::new(md.finish()),
                Arc::new(pj.finish()),
                Arc::new(tk.finish()),
                Arc::new(cs.finish()),
            ],
        )
        .unwrap()
    };
    let spans_path_desc = pb_descriptor_path(&["spans"]);
    let b1 = build_spans_batch(0, 12, "alpha");
    let b2 = build_spans_batch(12, 13, "alpha");
    let spans_put_frames = encode_doput_flight_data(&spans_path_desc, &spans_schema, &[b1, b2]);

    // Read-only role rejected!
    let (st_sp_ro, _, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &spans_put_frames,
        Some("sk-a-read"),
        &[],
    );
    assert_eq!(st_sp_ro, 7, "read-only bulk spans ingest must return PERMISSION_DENIED (7)");

    // Cross-tenant write rejected: Tenant B attempting to bulk-ingest project_id="alpha"!
    let (st_sp_cross, _, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &spans_put_frames,
        Some("sk-b-write"),
        &[],
    );
    assert_eq!(
        st_sp_cross, 7,
        "Tenant B bulk-ingesting project_id='alpha' must return PERMISSION_DENIED (7)"
    );

    // Tenant A bulk-ingests 25 spans cleanly!
    let (st_sp_ok, msg_sp_ok, msgs_sp_ok) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &spans_put_frames,
        Some("sk-a-write"),
        &[],
    );
    assert_eq!(st_sp_ok, 0, "bulk Arrow IPC spans ingest failed: {msg_sp_ok}");
    assert_eq!(decode_doput_update_record_count(&msgs_sp_ok[0]), 25);

    // Verify exact 25 spans read back via DoGet!
    let mut sq = ProtoWriter::new();
    sq.write_string(1, "SELECT span_id, input_tokens FROM spans ORDER BY input_tokens ASC");
    let sq_desc = pb_descriptor_cmd(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &sq.into_bytes()));
    let (st_sfi, _, msgs_sfi) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &sq_desc,
        Some("sk-a-read"),
    );
    assert_eq!(st_sfi, 0);
    let s_info = decode_flight_info_multi(&msgs_sfi[0]);
    assert_eq!(s_info.total_records, 25);

    // 2f. Flight SQL Transactions: BeginTransaction -> Insert -> Rollback vs Commit + Theft Rejection!
    let (st_tx_tbl, _, _) = exec_update(
        "CREATE TABLE tx_ledger (id INT, note TEXT)",
        None,
        Some("sk-admin"),
    );
    assert_eq!(st_tx_tbl, 0);

    let begin_tx = |key: &str| -> Vec<u8> {
        let (st, msg, msgs) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &pb_action(
                "BeginTransaction",
                &pb_any(FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, &[]),
            ),
            Some(key),
        );
        assert_eq!(st, 0, "BeginTransaction failed: {msg}");
        let body = decode_action_result_body(&msgs[0]);
        let (_, val) = parse_any_fields(&body);
        let mut r = ProtoReader::new(&val);
        while let Some((f, w)) = r.read_tag().unwrap() {
            if f == 1 && w == WireType::LengthDelimited {
                return r.read_bytes().unwrap().to_vec();
            }
            r.skip(w).unwrap();
        }
        Vec::new()
    };
    let end_tx = |tx: &[u8], action: u64, key: &str| -> u32 {
        let mut req = ProtoWriter::new();
        req.write_bytes(1, tx);
        req.write_varint(2, action);
        let (st, _, _) = grpc_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &pb_action(
                "EndTransaction",
                &pb_any(FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, &req.into_bytes()),
            ),
            Some(key),
        );
        st
    };

    // Rollback transaction
    let tx1 = begin_tx("sk-admin");
    assert!(!tx1.is_empty());
    // Cross-role tx theft MUST return PERMISSION_DENIED (7)!
    assert_eq!(end_tx(&tx1, 1, "sk-b-write"), 7);
    let (st_rb_ins, _, _) = exec_update(
        "INSERT INTO tx_ledger (id, note) VALUES (1, 'rolled_back')",
        Some(&tx1),
        Some("sk-admin"),
    );
    assert_eq!(st_rb_ins, 0);
    assert_eq!(end_tx(&tx1, 2 /* ROLLBACK */, "sk-admin"), 0);
    assert_eq!(db.query("SELECT * FROM tx_ledger").unwrap().rows.len(), 0);

    // Commit transaction
    let tx2 = begin_tx("sk-admin");
    let (st_cm_ins, _, _) = exec_update(
        "INSERT INTO tx_ledger (id, note) VALUES (2, 'committed_ok')",
        Some(&tx2),
        Some("sk-admin"),
    );
    assert_eq!(st_cm_ins, 0);
    assert_eq!(end_tx(&tx2, 1 /* COMMIT */, "sk-admin"), 0);
    let qr_tx = db.query("SELECT id, note FROM tx_ledger").unwrap();
    assert_eq!(qr_tx.rows.len(), 1);
    assert_eq!(qr_tx.rows[0][1].as_str(), Some("committed_ok"));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 3 — Multi-Partition Parallel FlightEndpoint Fanout + RLVR/VLA Streams
// ============================================================================

#[test]
fn test_3_flight_sql_multi_partition_parallel_fanout_and_rlvr_vla_streams() {
    let (dir, db) = setup_multi_tenant_db("flight_fanout");

    // Ingest 137 spans across 2 flushed segments for multi-segment scan testing!
    let total_spans = 137usize;
    let mut batch1 = Vec::new();
    let mut batch2 = Vec::new();
    for i in 0..total_spans {
        let tid = TraceId::new_random();
        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("fanout_span_{i:04}"),
            kind: SpanKind::Llm,
            model: if i % 2 == 0 { "gpt-5" } else { "claude-4" }.into(),
            rollout_group_id: if i < 4 { "rlvr-g1" } else { "" }.into(),
            status: SpanStatus::Ok,
            start_ns: 1_760_000_000_000_000_000 + (i as u64) * 1000,
            end_ns: 1_760_000_000_000_000_000 + (i as u64) * 1000 + 500,
            input_tokens: (i as u64) + 1,
            cost_usd: 0.001 * ((i + 1) as f64),
            input_messages: if i < 4 {
                vec![
                    ChatMessage::new("system", "RLVR_SYS"),
                    ChatMessage::new("assistant", format!("ACTION_{i}")),
                ]
            } else {
                Vec::new()
            },
            ..Span::default()
        };
        sp.attributes
            .insert("project_id".into(), JsonValue::String("alpha".into()));
        if i < 65 {
            batch1.push(sp);
        } else {
            batch2.push(sp);
        }
        if i < 4 {
            db.put_rl_signal(RlSignal {
                trace_id: tid,
                rollout_group_id: "rlvr-g1".into(),
                outcome_reward: Some(if i % 2 == 0 { 1.0 } else { 0.0 }),
                ..RlSignal::default()
            })
            .unwrap();
        }
    }
    db.ingest_spans(batch1).unwrap();
    db.flush().unwrap();
    db.ingest_spans(batch2).unwrap();
    db.flush().unwrap();

    // Seed VLA sensor_frames via engine API
    let sf_json = json::parse(&format!(
        r#"{{"frame_id":"frame-vla-001","trace_id":"{}","embodiment_id":"unitree_g1","episode_id":"ep-1","step_index":0,"timestamp_ns":{}}}"#,
        TraceId::new_random().to_hex(),
        now_unix_nanos()
    ))
    .unwrap();
    let sf_frame = trajectdb::robotics::SensorFrame::from_json(&sf_json).unwrap();
    db.put_sensor_frame(sf_frame).unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 3a. Request 7 parallel partitions via `X-TrajectDB-Partitions: 7`!
    let mut q_cmd = ProtoWriter::new();
    q_cmd.write_string(1, "SELECT name, input_tokens, cost_usd FROM spans ORDER BY input_tokens ASC");
    let q_desc = pb_descriptor_cmd(&pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &q_cmd.into_bytes()));
    let (st_fi, msg_fi, msgs_fi) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &[q_desc],
        Some("sk-a-read"),
        &[(FLIGHT_HEADER_PARTITIONS, "7")],
    );
    assert_eq!(st_fi, 0, "partitioned GetFlightInfo failed: {msg_fi}");
    let info = decode_flight_info_multi(&msgs_fi[0]);
    assert_eq!(decode_ipc_schema(&info.schema_ipc).fields().len(), 3);
    assert_eq!(info.total_records, total_spans as i64);
    assert_eq!(
        info.endpoints.len(),
        7,
        "GetFlightInfo must emit 7 parallel FlightEndpoints"
    );

    // Every endpoint ticket must be distinct!
    let unique_tickets: HashSet<&Vec<u8>> = info.endpoints.iter().map(|(t, _)| t).collect();
    assert_eq!(unique_tickets.len(), 7);

    // Cross-role replay on partition ticket MUST fail with PERMISSION_DENIED (7)!
    let mut replay_tk = ProtoWriter::new();
    replay_tk.write_bytes(1, &info.endpoints[0].0);
    let (st_replay, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &replay_tk.into_bytes(),
        Some("sk-b-write"),
    );
    assert_eq!(st_replay, 7);

    // Pull all 7 partitions CONCURRENTLY across 7 OS threads!
    let mut handles = Vec::new();
    for (p_idx, (ticket, app_meta)) in info.endpoints.into_iter().enumerate() {
        let meta_json = json::parse(std::str::from_utf8(&app_meta).unwrap()).unwrap();
        assert_eq!(
            meta_json.get("partition_idx").and_then(|v| v.as_i64()),
            Some(p_idx as i64)
        );
        assert_eq!(
            meta_json.get("total_partitions").and_then(|v| v.as_i64()),
            Some(7)
        );
        let addr = srv.addr.clone();
        handles.push(thread::spawn(move || {
            let mut tk_pb = ProtoWriter::new();
            tk_pb.write_bytes(1, &ticket);
            let (st, msg, msgs) = grpc_call(
                &addr,
                "/arrow.flight.protocol.FlightService/DoGet",
                &tk_pb.into_bytes(),
                Some("sk-a-read"),
            );
            assert_eq!(st, 0, "parallel DoGet partition {p_idx} failed: {msg}");
            let (_, batches) = decode_flight_data_stream(&msgs);
            let mut rows = Vec::new();
            for b in batches {
                let names = b.column(0).as_any().downcast_ref::<StringArray>().unwrap();
                let toks = b.column(1).as_any().downcast_ref::<Int64Array>().unwrap();
                for i in 0..b.num_rows() {
                    rows.push((names.value(i).to_string(), toks.value(i)));
                }
            }
            rows
        }));
    }

    let mut all_collected = Vec::new();
    for h in handles {
        all_collected.extend(h.join().unwrap());
    }
    assert_eq!(
        all_collected.len(),
        total_spans,
        "union across 7 parallel partitions must have exact {total_spans} rows (0 drops, 0 dupes)"
    );
    let unique_rows: HashSet<(String, i64)> = all_collected.iter().cloned().collect();
    assert_eq!(unique_rows.len(), total_spans, "zero duplicate rows allowed across partitions!");
    for i in 0..total_spans {
        assert!(
            unique_rows.contains(&(format!("fanout_span_{i:04}"), (i as i64) + 1)),
            "missing row {i} across parallel partitions!"
        );
    }

    // 3b. TicketRlvrStream streaming Arrow RecordBatches
    let mut rlvr_pb = ProtoWriter::new();
    rlvr_pb.write_string(1, "rlvr-g1");
    rlvr_pb.write_string(2, "grpo");
    let rlvr_ticket_any = pb_any(FLIGHT_SQL_TICKET_RLVR_STREAM, &rlvr_pb.into_bytes());
    let mut tk_rlvr = ProtoWriter::new();
    tk_rlvr.write_bytes(1, &rlvr_ticket_any);
    let (st_rlvr, msg_rlvr, msgs_rlvr) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_rlvr.into_bytes(),
        Some("sk-a-read"),
    );
    assert_eq!(st_rlvr, 0, "TicketRlvrStream DoGet failed: {msg_rlvr}");
    let (rlvr_schema, rlvr_batches) = decode_flight_data_stream(&msgs_rlvr);
    assert_eq!(rlvr_schema.fields().len(), 14);
    let rlvr_rows: usize = rlvr_batches.iter().map(|b| b.num_rows()).sum();
    assert!(rlvr_rows >= 4, "TicketRlvrStream should yield DAG rollout rows, got {rlvr_rows}");

    // 3c. TicketVlaStream streaming sensor_frames Arrow RecordBatches
    let mut vla_pb = ProtoWriter::new();
    vla_pb.write_string(1, "unitree_g1");
    let vla_ticket_any = pb_any(FLIGHT_SQL_TICKET_VLA_STREAM, &vla_pb.into_bytes());
    let mut tk_vla = ProtoWriter::new();
    tk_vla.write_bytes(1, &vla_ticket_any);
    let (st_vla, msg_vla, msgs_vla) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_vla.into_bytes(),
        Some("sk-admin"),
    );
    assert_eq!(st_vla, 0, "TicketVlaStream DoGet failed: {msg_vla}");
    let (_, vla_batches) = decode_flight_data_stream(&msgs_vla);
    let vla_rows: usize = vla_batches.iter().map(|b| b.num_rows()).sum();
    assert_eq!(vla_rows, 1);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4 — Iceberg v2 Position Deletes (content=1), Equality Deletes (content=2),
//          Exact Sequence-Number Ordering, Avro/Parquet Wire Verification (Local + S3)
// ============================================================================

#[test]
fn test_4_iceberg_v2_position_and_equality_deletes_with_sequence_number_ordering() {
    let dir = temp_dir("iceberg_v2_deletes");
    let tbl_dir = dir.join("spans_v2");

    let cols = vec!["id".into(), "model".into(), "cost_usd".into()];
    let snap1_rows = vec![
        vec![JsonValue::Int(1), JsonValue::String("m1".into()), JsonValue::Float(0.10)],
        vec![JsonValue::Int(2), JsonValue::String("m2".into()), JsonValue::Float(0.20)],
        vec![JsonValue::Int(3), JsonValue::String("m3-old".into()), JsonValue::Float(0.30)],
        vec![JsonValue::Int(4), JsonValue::String("m4".into()), JsonValue::Float(0.40)],
        vec![JsonValue::Int(5), JsonValue::String("m5".into()), JsonValue::Float(0.50)],
        vec![JsonValue::Int(6), JsonValue::String("m6".into()), JsonValue::Float(0.60)],
    ];

    // Snapshot 1 (seq=1): write 6 rows
    let rep1 = export_iceberg_v2_local(&tbl_dir, "spans_v2", &cols, &snap1_rows).unwrap();
    assert_eq!(rep1.sequence_number, 1);

    // Snapshot 2 (seq=2): Position Delete File (content=1) deleting row positions 1 (id=2) & 4 (id=5)
    let pos_del_rep = write_iceberg_v2_position_deletes_local(
        &tbl_dir,
        &[
            IcebergPositionDelete::new(&rep1.data_file_path, 4),
            IcebergPositionDelete::new(&rep1.data_file_path, 1),
        ],
    )
    .unwrap();
    assert_eq!(pos_del_rep.sequence_number, 2);
    assert_eq!(pos_del_rep.delete_content, 1);
    assert_eq!(pos_del_rep.deleted_records, 2);

    // Wire-verify Position Delete Parquet file schema field_ids (2147483546 & 2147483545) & sort order!
    let pos_pq_bytes = fs::read(&pos_del_rep.delete_file_path).unwrap();
    let pos_builder = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(pos_pq_bytes)).unwrap();
    let pq_schema = pos_builder.parquet_schema();
    assert_eq!(pq_schema.num_columns(), 2);
    assert_eq!(pq_schema.column(0).name(), "file_path");
    assert_eq!(
        pq_schema.column(0).self_type().get_basic_info().id(),
        ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID
    );
    assert_eq!(pq_schema.column(1).name(), "pos");
    assert_eq!(
        pq_schema.column(1).self_type().get_basic_info().id(),
        ICEBERG_POS_DELETE_POS_FIELD_ID
    );
    let mut pos_reader = pos_builder.build().unwrap();
    let pos_batch = pos_reader.next().unwrap().unwrap();
    let pos_col = pos_batch.column(1).as_any().downcast_ref::<Int64Array>().unwrap();
    assert_eq!(pos_col.value(0), 1, "position deletes must be sorted ascending by pos");
    assert_eq!(pos_col.value(1), 4);

    // Wire-verify Avro Delete Manifest (`content = "deletes"`, `data_file.content = 1`)
    let pos_dm = decode_avro_ocf(&fs::read(&pos_del_rep.delete_manifest_path).unwrap(), 1024 * 1024)
        .unwrap();
    assert_eq!(pos_dm.metadata.get("content").map(|v| v.as_slice()), Some(b"deletes".as_slice()));
    assert_eq!(pos_dm.metadata.get("format-version").map(|v| v.as_slice()), Some(b"2".as_slice()));
    assert_eq!(
        pos_dm.records[0]
            .get("data_file")
            .and_then(|d| d.get("content"))
            .and_then(|v| v.as_i64()),
        Some(1)
    );

    // Wire-verify Manifest List contains 1 DATA manifest (content=0) + 1 DELETE manifest (content=1)
    let ml2 = decode_avro_ocf(&fs::read(&pos_del_rep.manifest_list_path).unwrap(), 1024 * 1024)
        .unwrap();
    assert_eq!(ml2.records.len(), 2);
    assert_eq!(ml2.records[0].get("content").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(ml2.records[1].get("content").and_then(|v| v.as_i64()), Some(1));

    // Verify v2.metadata.json summary metrics
    let meta2 = json::parse(&fs::read_to_string(&pos_del_rep.metadata_path).unwrap()).unwrap();
    let snap2 = &meta2.get("snapshots").and_then(|v| v.as_array()).unwrap()[1];
    assert_eq!(
        snap2
            .get("summary")
            .and_then(|s| s.get("added-delete-files-count"))
            .and_then(|v| v.as_str()),
        Some("1")
    );
    assert_eq!(
        snap2
            .get("summary")
            .and_then(|s| s.get("total-delete-files"))
            .and_then(|v| v.as_str()),
        Some("1")
    );

    // Snapshot 3 (seq=3): Equality Delete File (content=2, equality_ids=[1]) deleting id=3 & id=6
    let eq_del_rep = write_iceberg_v2_equality_deletes_local(
        &tbl_dir,
        &["id".to_string()],
        &[vec![JsonValue::Int(3)], vec![JsonValue::Int(6)]],
    )
    .unwrap();
    assert_eq!(eq_del_rep.sequence_number, 3);
    assert_eq!(eq_del_rep.delete_content, 2);
    assert_eq!(eq_del_rep.equality_ids, vec![1]);

    // Wire-verify Equality Delete Parquet field_id == 1 and Avro Delete Manifest equality_ids == [1]
    let eq_pq = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(
        fs::read(&eq_del_rep.delete_file_path).unwrap(),
    ))
    .unwrap();
    assert_eq!(eq_pq.parquet_schema().column(0).self_type().get_basic_info().id(), 1);
    let eq_dm = decode_avro_ocf(&fs::read(&eq_del_rep.delete_manifest_path).unwrap(), 1024 * 1024)
        .unwrap();
    assert_eq!(
        eq_dm.records[0]
            .get("data_file")
            .and_then(|d| d.get("content"))
            .and_then(|v| v.as_i64()),
        Some(2)
    );
    assert_eq!(
        eq_dm.records[0]
            .get("data_file")
            .and_then(|d| d.get("equality_ids"))
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_i64()).collect::<Vec<_>>()),
        Some(vec![1])
    );

    // Verify reader at Snapshot 3 returns ONLY surviving rows id=1 and id=4 (ZERO ghosts!)
    let reader = IcebergExternalReader::new(&dir, None);
    let (_, rows3) = reader.read_table(&rep1.table_location, None).unwrap();
    let ids3: Vec<i64> = rows3
        .iter()
        .map(|r| r.get("id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(ids3, vec![1, 4], "pos deletes (2,5) and eq deletes (3,6) must leave ONLY [1,4]");

    // Verify column-projection pushdown EXCLUDING the equality delete column (`id`) STILL filters!
    let (_, proj_rows3) = reader
        .read_table(&rep1.table_location, Some(&["model".into(), "cost_usd".into()]))
        .unwrap();
    let models3: Vec<&str> = proj_rows3
        .iter()
        .map(|r| r.get("model").and_then(|v| v.as_str()).unwrap())
        .collect();
    assert_eq!(models3, vec!["m1", "m4"]);
    assert!(!proj_rows3[0].contains_key("id"), "extra eq key column must be stripped after filtering");

    // Snapshot 4 (seq=4): Re-insert id=3 (SAME key deleted at seq=3!) AND id=7!
    // Per Iceberg v2 spec: delete_seq (3) < data_seq (4) MUST NOT delete newer data file rows!
    let rep4 = append_iceberg_v2_data_local(
        &tbl_dir,
        "spans_v2",
        &cols,
        &[
            vec![JsonValue::Int(3), JsonValue::String("m3-reborn-seq4".into()), JsonValue::Float(0.33)],
            vec![JsonValue::Int(7), JsonValue::String("m7-new".into()), JsonValue::Float(0.70)],
        ],
    )
    .unwrap();
    assert_eq!(rep4.sequence_number, 4);

    let (_, rows4) = read_iceberg_table_to_rows(&rep1.table_location, &dir, None, None).unwrap();
    let pairs4: Vec<(i64, String)> = rows4
        .iter()
        .map(|r| {
            (
                r.get("id").and_then(|v| v.as_i64()).unwrap(),
                r.get("model").and_then(|v| v.as_str()).unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        pairs4,
        vec![
            (1, "m1".into()),
            (4, "m4".into()),
            (3, "m3-reborn-seq4".into()),
            (7, "m7-new".into()),
        ],
        "seq=3 equality delete MUST delete old seq=1 id=3, and MUST NOT delete newer seq=4 id=3!"
    );

    // Time-travel back to Snapshot 1 sees ALL 6 original rows; Snapshot 2 sees [1,3,4,6]!
    let (_, tt1) = read_iceberg_table_rows(
        &rep1.table_location,
        &dir,
        None,
        None,
        &IcebergReadTarget::SnapshotId(rep1.snapshot_id),
    )
    .unwrap();
    assert_eq!(tt1.len(), 6);
    let (_, tt2) = read_iceberg_table_at_target(
        &rep1.table_location,
        &dir,
        None,
        None,
        &IcebergReadTarget::SnapshotId(pos_del_rep.snapshot_id),
    )
    .unwrap();
    let ids_tt2: Vec<i64> = tt2
        .iter()
        .map(|r| r.get("id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(ids_tt2, vec![1, 3, 4, 6]);

    // Remote S3 ObjectStore parity for Position Delete + Equality Delete + Sequence Ordering!
    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let s1 = export_iceberg_v2_object_store(&store, "lake", "remote_v2", &cols, &snap1_rows).unwrap();
    let _s2 = write_iceberg_v2_position_deletes_object_store(
        &store,
        "lake",
        "remote_v2",
        &[IcebergPositionDelete::new(&s1.data_file_path, 1)],
    )
    .unwrap();
    let _s3 = write_iceberg_v2_equality_deletes_object_store(
        &store,
        "lake",
        "remote_v2",
        &["id".to_string()],
        &[vec![JsonValue::Int(3)]],
    )
    .unwrap();
    let _s4 = append_iceberg_v2_data_object_store(
        &store,
        "lake",
        "remote_v2",
        &cols,
        &[vec![
            JsonValue::Int(3),
            JsonValue::String("remote-reborn".into()),
            JsonValue::Float(0.99),
        ]],
    )
    .unwrap();
    let remote_reader = IcebergExternalReader::new(&dir, Some(Arc::clone(&store)));
    let (_, remote_rows) = remote_reader.read_table(&s1.table_location, None).unwrap();
    let remote_pairs: Vec<(i64, String)> = remote_rows
        .iter()
        .map(|r| {
            (
                r.get("id").and_then(|v| v.as_i64()).unwrap(),
                r.get("model").and_then(|v| v.as_str()).unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        remote_pairs,
        vec![
            (1, "m1".into()),
            (4, "m4".into()),
            (5, "m5".into()),
            (6, "m6".into()),
            (3, "remote-reborn".into()),
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 5 — Iceberg v2 `refs` Branches, Tags, Time-Travel, OCC 409 & CoW Sync
// ============================================================================

#[test]
fn test_5_iceberg_v2_refs_branches_tags_timetravel_occ_and_cow_sync() {
    let dir = temp_dir("iceberg_v2_refs");
    let tbl_dir = dir.join("eval_table");
    let cat_dir = dir.join("catalog");

    let cols = vec!["id".into(), "version_tag".into()];

    // Write 3 incremental snapshots with separated wall-clock timestamps
    let r1 = export_iceberg_v2_local(
        &tbl_dir,
        "eval_table",
        &cols,
        &[vec![JsonValue::Int(1), JsonValue::String("v1".into())]],
    )
    .unwrap();
    thread::sleep(Duration::from_millis(15));
    let r2 = append_iceberg_v2_data_local(
        &tbl_dir,
        "eval_table",
        &cols,
        &[vec![JsonValue::Int(2), JsonValue::String("v2".into())]],
    )
    .unwrap();
    thread::sleep(Duration::from_millis(15));
    let r3 = append_iceberg_v2_data_local(
        &tbl_dir,
        "eval_table",
        &cols,
        &[vec![JsonValue::Int(3), JsonValue::String("v3".into())]],
    )
    .unwrap();

    // Register table into IcebergRestCatalog
    let meta3 = json::parse(&fs::read_to_string(&r3.metadata_path).unwrap()).unwrap();
    let snaps_arr = meta3.get("snapshots").and_then(|v| v.as_array()).unwrap();
    let ts1 = snaps_arr[0].get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();
    let ts2 = snaps_arr[1].get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();
    let ts3 = snaps_arr[2].get("timestamp-ms").and_then(|v| v.as_i64()).unwrap();
    assert!(ts1 < ts2 && ts2 < ts3, "timestamps must strictly increase: {ts1}, {ts2}, {ts3}");

    let catalog =
        IcebergRestCatalog::open(&cat_dir, format!("file://{}", dir.display())).unwrap();
    catalog
        .register_exported_table("mlops", "eval_table", &r3, meta3)
        .unwrap();

    // 5a. Set Iceberg v2 branch ref `exp/v2` -> r1.snapshot_id (with retention settings)
    let (st_br, br_res) = catalog.set_snapshot_ref(
        "mlops",
        "eval_table",
        "exp/v2",
        "branch",
        r1.snapshot_id,
        Some(5),
        Some(86_400_000),
    );
    assert_eq!(st_br, 200, "set_snapshot_ref branch failed: {br_res:?}");

    // Set Iceberg v2 immutable tag ref `release/v2.0` -> r2.snapshot_id
    let (st_tag, tag_res) = catalog.set_snapshot_ref(
        "mlops",
        "eval_table",
        "release/v2.0",
        "tag",
        r2.snapshot_id,
        None,
        Some(604_800_000),
    );
    assert_eq!(st_tag, 200, "set_snapshot_ref tag failed: {tag_res:?}");

    // Tag with min_snapshots_to_keep MUST be rejected (400)!
    assert_eq!(
        catalog
            .set_snapshot_ref("mlops", "eval_table", "bad_tag", "tag", r1.snapshot_id, Some(2), None)
            .0,
        400
    );
    // Ref pointing to nonexistent snapshot MUST fail (404)!
    assert_eq!(
        catalog
            .set_snapshot_ref("mlops", "eval_table", "ghost", "branch", 999_999_999, None, None)
            .0,
        404
    );

    // 5b. Time-Travel & Branch/Tag Resolution (`AS OF SNAPSHOT`, `AS OF VERSION`, `AS OF TIMESTAMP`)
    let res_snap1 = catalog
        .resolve_snapshot_for_read("mlops", "eval_table", &IcebergReadTarget::SnapshotId(r1.snapshot_id))
        .unwrap();
    assert_eq!(res_snap1.snapshot_id, r1.snapshot_id);

    let res_branch = catalog
        .resolve_snapshot_for_read("mlops", "eval_table", &IcebergReadTarget::RefName("exp/v2".into()))
        .unwrap();
    assert_eq!(res_branch.snapshot_id, r1.snapshot_id);
    assert_eq!(res_branch.ref_type.as_deref(), Some("branch"));

    let res_tag = catalog
        .resolve_snapshot_for_read(
            "mlops",
            "eval_table",
            &IcebergReadTarget::RefName("release/v2.0".into()),
        )
        .unwrap();
    assert_eq!(res_tag.snapshot_id, r2.snapshot_id);
    assert_eq!(res_tag.ref_type.as_deref(), Some("tag"));

    let res_ts2 = catalog
        .resolve_snapshot_for_read("mlops", "eval_table", &IcebergReadTarget::TimestampMs(ts2))
        .unwrap();
    assert_eq!(res_ts2.snapshot_id, r2.snapshot_id);

    // Verify actual data read at every target matches exact row count!
    let (_, rows_exp) = catalog
        .read_catalog_table_at_target(
            "mlops",
            "eval_table",
            &dir,
            None,
            None,
            &IcebergReadTarget::RefName("exp/v2".into()),
        )
        .unwrap();
    assert_eq!(rows_exp.len(), 1, "AS OF VERSION 'exp/v2' must see 1 row from snap 1");

    let (_, rows_ts2) = catalog
        .read_catalog_table_at_target(
            "mlops",
            "eval_table",
            &dir,
            None,
            None,
            &IcebergReadTarget::TimestampMs(ts2),
        )
        .unwrap();
    assert_eq!(rows_ts2.len(), 2, "AS OF TIMESTAMP ts2 must see 2 rows from snap 2");

    let (_, rows_main) = catalog
        .read_catalog_table_at_target(
            "mlops",
            "eval_table",
            &dir,
            None,
            None,
            &IcebergReadTarget::Current,
        )
        .unwrap();
    assert_eq!(rows_main.len(), 3, "main must still see all 3 rows from snap 3");

    // 5c. Optimistic Concurrency Control (`assert-ref-snapshot-id`) on branch `exp/v2` + tag immutability!
    let mut commit_exp = IcebergSnapshotCommit::append(
        r3.snapshot_id + 100,
        format!("file://{}", r2.manifest_list_path),
    );
    commit_exp.ref_name = Some("exp/v2".into());

    // Wrong expected snapshot on `exp/v2` -> 409 Conflict!
    assert_eq!(
        catalog
            .commit_table_snapshot("mlops", "eval_table", Some(r3.snapshot_id), commit_exp.clone())
            .0,
        409,
        "stale assert-ref-snapshot-id on exp/v2 must return 409 Conflict"
    );

    // Correct expected snapshot `r1.snapshot_id` -> 200 OK; `main` remains untouched at r3!
    let (st_ok, _) = catalog.commit_table_snapshot(
        "mlops",
        "eval_table",
        Some(r1.snapshot_id),
        commit_exp.clone(),
    );
    assert_eq!(st_ok, 200);
    assert_eq!(
        catalog
            .resolve_snapshot_for_read("mlops", "eval_table", &IcebergReadTarget::RefName("exp/v2".into()))
            .unwrap()
            .snapshot_id,
        r3.snapshot_id + 100
    );
    assert_eq!(
        catalog
            .resolve_snapshot_for_read("mlops", "eval_table", &IcebergReadTarget::Current)
            .unwrap()
            .snapshot_id,
        r3.snapshot_id
    );

    // Stale commit re-using old `r1.snapshot_id` -> 409 Conflict!
    let mut commit_stale = IcebergSnapshotCommit::append(
        r3.snapshot_id + 101,
        format!("file://{}", r2.manifest_list_path),
    );
    commit_stale.ref_name = Some("exp/v2".into());
    assert_eq!(
        catalog
            .commit_table_snapshot("mlops", "eval_table", Some(r1.snapshot_id), commit_stale)
            .0,
        409
    );

    // Committing onto immutable tag `release/v2.0` -> 409 Conflict!
    let mut commit_tag = IcebergSnapshotCommit::append(
        r3.snapshot_id + 102,
        format!("file://{}", r2.manifest_list_path),
    );
    commit_tag.ref_name = Some("release/v2.0".into());
    assert_eq!(
        catalog
            .commit_table_snapshot("mlops", "eval_table", Some(r2.snapshot_id), commit_tag)
            .0,
        409
    );

    // 5d. Protected `main` ref CANNOT be removed!
    assert_eq!(
        catalog.remove_snapshot_ref("mlops", "eval_table", "main").0,
        400,
        "remove_snapshot_ref('main') must fail with 400"
    );
    assert_eq!(
        catalog.remove_snapshot_ref("mlops", "eval_table", "exp/v2").0,
        200
    );
    assert!(
        catalog
            .resolve_snapshot_for_read("mlops", "eval_table", &IcebergReadTarget::RefName("exp/v2".into()))
            .is_err()
    );

    // 5e. CoW Branch Sync bridge helpers (`sync_cow_branch_to_iceberg_ref` / `sync_iceberg_ref_drop`)
    let synced = catalog
        .sync_cow_branch_to_iceberg_ref("mlops", "eval_table", "cow/rl-exp-1", Some("main"), None)
        .unwrap();
    assert_eq!(synced, Some(r3.snapshot_id));
    assert_eq!(
        catalog
            .resolve_snapshot_for_read(
                "mlops",
                "eval_table",
                &IcebergReadTarget::RefName("cow/rl-exp-1".into())
            )
            .unwrap()
            .snapshot_id,
        r3.snapshot_id
    );
    assert!(
        catalog
            .sync_iceberg_ref_drop("mlops", "eval_table", "main")
            .is_err(),
        "sync_iceberg_ref_drop must refuse to drop main"
    );
    assert!(catalog
        .sync_iceberg_ref_drop("mlops", "eval_table", "cow/rl-exp-1")
        .unwrap());
    assert!(
        !catalog
            .sync_iceberg_ref_drop("mlops", "eval_table", "cow/rl-exp-1")
            .unwrap(),
        "second drop must be idempotent Ok(false)"
    );

    // 5f. Reopen persistence check: tag `release/v2.0` survives restart!
    drop(catalog);
    let reopened =
        IcebergRestCatalog::open(&cat_dir, format!("file://{}", dir.display())).unwrap();
    assert_eq!(
        reopened
            .resolve_snapshot_for_read(
                "mlops",
                "eval_table",
                &IcebergReadTarget::RefName("release/v2.0".into())
            )
            .unwrap()
            .snapshot_id,
        r2.snapshot_id
    );

    // Keep unused import clean
    let _: Option<ArrayRef> = None;
    let _: Option<BTreeMap<String, JsonValue>> = None;

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 6 — Stock-client DoPut: data_body on field 1000, bodies padded to 8 (TRA-388)
// ============================================================================

#[test]
fn test_6_flight_doput_ingests_stock_field_1000_bodies_padded_to_8_bytes() {
    let (dir, db) = setup_multi_tenant_db("flight_stock_doput");
    db.query(
        "CREATE TABLE stock_flight_ingest (id Int64, label String, score Float64) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("label", DataType::Utf8, false),
        Field::new("score", DataType::Float64, false),
    ]));
    let mut score_b = Float64Builder::new();
    for s in [0.25, 0.5, 0.75] {
        score_b.append_value(s);
    }
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(Int64Array::from(vec![1i64, 2, 3])),
            Arc::new(StringArray::from(vec!["tra388-a", "tra388-b", "tra388-c"])),
            Arc::new(score_b.finish()),
        ],
    )
    .unwrap();
    let mut ing_cmd = ProtoWriter::new();
    ing_cmd.write_string(2, "stock_flight_ingest");
    let ing_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_STATEMENT_INGEST,
        &ing_cmd.into_bytes(),
    ));
    let frames = encode_doput_flight_data_stock(&ing_desc, &schema, &[batch]);

    // The request must look like a stock client's, or this test proves nothing: every body on
    // field 1000 (none on legacy field 4), every body padded to 8, and at least one body whose
    // length is not a multiple of 64, which a 64-byte reframing rejects as "not aligned".
    let mut body_lens = Vec::new();
    for frame in &frames {
        let mut r = ProtoReader::new(frame);
        while let Some((f, w)) = r.read_tag().unwrap() {
            match (f, w) {
                (1000, WireType::LengthDelimited) => {
                    body_lens.push(r.read_bytes().unwrap().len());
                }
                (4, _) => panic!("stock DoPut frames must not carry legacy field 4"),
                _ => r.skip(w).unwrap(),
            }
        }
    }
    assert!(!body_lens.is_empty(), "no field-1000 data_body in the DoPut frames");
    assert!(
        body_lens.iter().all(|n| n.is_multiple_of(8)),
        "IPC bodies must be padded to 8 bytes: {body_lens:?}"
    );
    assert!(
        body_lens.iter().any(|n| !n.is_multiple_of(64)),
        "need a body that is not 64-byte aligned to cover the 8-byte reframing: {body_lens:?}"
    );

    let (st, msg, msgs) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &frames,
        Some("sk-admin"),
        &[],
    );
    assert_eq!(st, 0, "stock-client DoPut (field 1000, 8-byte bodies) failed: {msg}");
    assert_eq!(decode_doput_update_record_count(&msgs[0]), 3);

    let qr = db
        .query("SELECT id, label, score FROM stock_flight_ingest ORDER BY id ASC")
        .unwrap();
    let got: Vec<(i64, String)> = qr
        .rows
        .iter()
        .map(|r| (r[0].as_i64().unwrap(), r[1].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(
        got,
        vec![
            (1, "tra388-a".to_string()),
            (2, "tra388-b".to_string()),
            (3, "tra388-c".to_string()),
        ]
    );
    let scores: Vec<f64> = qr.rows.iter().map(|r| r[2].as_f64().unwrap()).collect();
    assert_eq!(scores.len(), 3);
    for (score, want) in scores.iter().zip([0.25f64, 0.5, 0.75]) {
        assert!((*score - want).abs() < 1e-9, "score {score} != {want}");
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
