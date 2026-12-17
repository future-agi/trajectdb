//! End-to-End Integration Suite for TrajectDB v0.7 Ecosystem, BI Protocols, Rolling Upgrade & Chaos:
//! 1. Live Apache Arrow Flight SQL over HTTP/2 gRPC (`h2c`):
//!    `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables` (with IPC schema),
//!    `CommandGetSqlInfo` (`DenseUnion`), `CommandStatementQuery`, `GetSchema`, `ListFlights`,
//!    signed opaque `TicketStatementQuery`, `DoGet` decoded via `arrow_ipc::reader::StreamReader`,
//!    tamper/mutation rejection, plus legacy raw-SQL Flight & Health check compatibility.
//! 2. Live PGwire v3.0 BI Discovery & Query Compatibility:
//!    RFC 7677 SCRAM-SHA-256 auth, Grafana health checks (`SELECT 1`,
//!    `SELECT current_setting('server_version_num')` -> `150000`), `current_database()`,
//!    `current_schema()`, `current_user`, `SHOW` / `SET` session parameters,
//!    `information_schema.tables`, filtered `information_schema.columns WHERE table_name = 'spans'`,
//!    `pg_catalog.pg_tables`, `pg_catalog.pg_class`, `pg_catalog.pg_namespace`,
//!    and real Grafana dashboard analytical SQL queries.
//! 3. Multi-Format Rolling Upgrade Compatibility (`v0.5/v0.6 -> v0.7`):
//!    Existing `.tseg` segments + hand-crafted legacy `.thnsw` v1/v2 (`THNS`) + `v0.6` `THN3`/`TV01`
//!    exact vectors + hand-crafted legacy raw-LZ4 `.pak` Merkle chunk (`chunks/pack_000001.pak`) +
//!    `v0.6` `TC01`/FastCDC `FM01` blobs all open, query, append, and pass `VERIFY INTEGRITY` with 0 errors.
//! 4. Embedded Crash-Recovery & Compaction Chaos Stress:
//!    4 multi-threaded write + live flush/compaction + un-flushed WAL-drop crash/reopen cycles
//!    verifying 0 lost WAL-committed spans and 0 `VERIFY INTEGRITY` corruptions.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use arrow_array::{
    Array, BinaryArray, BooleanArray, Float64Array, Int64Array, RecordBatch, StringArray,
    UInt32Array, UnionArray,
};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{write_message, EncodedData, IpcWriteOptions};
use arrow_schema::SchemaRef;

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::lz4;
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::codec::varint;
use trajectdb::crypto::blake3::{hmac_sha256, sha256, Blake3Hasher};
use trajectdb::crypto::crc32c::crc32c;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{pbkdf2_hmac_sha256, RoleDef};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_CMD_GET_CATALOGS,
    FLIGHT_SQL_CMD_GET_DB_SCHEMAS, FLIGHT_SQL_CMD_GET_SQL_INFO, FLIGHT_SQL_CMD_GET_TABLES,
    FLIGHT_SQL_CMD_STATEMENT_QUERY, FLIGHT_SQL_TICKET_STATEMENT_QUERY,
};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::vector::{l2_normalize, DistanceMetric, HnswIndex};
use trajectdb::storage::wal::SyncMode;

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v07_e2e_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

// ============================================================================
// Minimal Real HTTP/2 (`h2c`) + gRPC Test Client Helpers
// ============================================================================

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

fn h2_write_frame<W: Write>(
    w: &mut W,
    ftype: u8,
    flags: u8,
    sid: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn h2_read_frame<R: Read>(r: &mut R) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match r.read_exact(&mut hdr) {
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
        r.read_exact(&mut payload)?;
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

fn hpack_decode_str(data: &[u8], pos: &mut usize) -> Option<String> {
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        return None;
    }
    let s = String::from_utf8(data[*pos..*pos + len].to_vec()).ok()?;
    *pos += len;
    Some(s)
}

fn hpack_decode_simple(data: &[u8], out: &mut HashMap<String, String>) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            if let Some(idx) = hpack_decode_int(data, &mut pos, 7) {
                if idx == 8 {
                    out.insert(":status".into(), "200".into());
                }
            } else {
                break;
            }
        } else if (b & 0x40) != 0 {
            let Some(idx) = hpack_decode_int(data, &mut pos, 6) else {
                break;
            };
            let name = if idx == 0 {
                hpack_decode_str(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let Some(val) = hpack_decode_str(data, &mut pos) else {
                break;
            };
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        } else {
            let Some(idx) = hpack_decode_int(data, &mut pos, 4) else {
                break;
            };
            let name = if idx == 0 {
                hpack_decode_str(data, &mut pos).unwrap_or_default()
            } else {
                String::new()
            };
            let Some(val) = hpack_decode_str(data, &mut pos) else {
                break;
            };
            if !name.is_empty() {
                out.insert(name.to_ascii_lowercase(), val);
            }
        }
    }
}

fn grpc_call(
    addr: &str,
    path: &str,
    proto: &[u8],
    api_key: Option<&str>,
) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect grpc h2c");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

    let mut hdrs = Vec::new();
    hpack_encode_literal(&mut hdrs, ":method", "POST");
    hpack_encode_literal(&mut hdrs, ":scheme", "http");
    hpack_encode_literal(&mut hdrs, ":path", path);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    hpack_encode_literal(&mut hdrs, "te", "trailers");
    if let Some(k) = api_key {
        hpack_encode_literal(&mut hdrs, "authorization", &format!("Bearer {k}"));
    }
    h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();

    let mut framed = Vec::with_capacity(5 + proto.len());
    framed.push(0u8);
    framed.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    framed.extend_from_slice(proto);
    h2_write_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &framed).unwrap();
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Ok(Some((ftype, flags, sid, payload))) = h2_read_frame(&mut s) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            let _ = h2_write_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ftype == FRAME_HEADERS {
            hpack_decode_simple(&payload, &mut resp_hdrs);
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
    let grpc_msg = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();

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
    (status, grpc_msg, msgs)
}

fn encode_pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !value.is_empty() {
        pw.write_bytes(2, value);
    }
    pw.into_bytes()
}

fn encode_flight_descriptor_cmd(cmd: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_varint(1, 2); // DescriptorType::CMD
    pw.write_bytes(2, cmd);
    pw.into_bytes()
}

struct DecodedFlightInfo {
    schema_ipc: Vec<u8>,
    ticket: Vec<u8>,
    total_records: i64,
}

fn decode_flight_info(msg: &[u8]) -> DecodedFlightInfo {
    let mut r = ProtoReader::new(msg);
    let mut schema_ipc = Vec::new();
    let mut ticket = Vec::new();
    let mut total_records = -1i64;
    while let Some((field, wire)) = r.read_tag().unwrap() {
        match (field, wire) {
            (1, WireType::LengthDelimited) => schema_ipc = r.read_bytes().unwrap().to_vec(),
            (3, WireType::LengthDelimited) => {
                // FlightEndpoint -> field 1 is Ticket -> field 1 is ticket bytes
                let ep_bytes = r.read_bytes().unwrap();
                let mut er = ProtoReader::new(ep_bytes);
                while let Some((ef, ew)) = er.read_tag().unwrap() {
                    if ef == 1 && ew == WireType::LengthDelimited {
                        let t_bytes = er.read_bytes().unwrap();
                        let mut tr = ProtoReader::new(t_bytes);
                        while let Some((tf, tw)) = tr.read_tag().unwrap() {
                            if tf == 1 && tw == WireType::LengthDelimited {
                                ticket = tr.read_bytes().unwrap().to_vec();
                            } else {
                                tr.skip(tw).unwrap();
                            }
                        }
                    } else {
                        er.skip(ew).unwrap();
                    }
                }
            }
            (4, WireType::Varint) => total_records = r.read_varint().unwrap() as i64,
            _ => r.skip(wire).unwrap(),
        }
    }
    DecodedFlightInfo {
        schema_ipc,
        ticket,
        total_records,
    }
}

/// Reassemble standard Arrow Flight `FlightData` protobuf messages (`data_header` + `data_body`)
/// into an official Apache Arrow IPC Stream and decode via `arrow_ipc::reader::StreamReader`!
fn decode_flight_data_stream(flight_msgs: &[Vec<u8>]) -> (SchemaRef, Vec<RecordBatch>) {
    let opts = IpcWriteOptions::default();
    let mut ipc_stream = Vec::new();
    for msg in flight_msgs {
        let mut r = ProtoReader::new(msg);
        let mut data_header = Vec::new();
        let mut data_body = Vec::new();
        while let Some((field, wire)) = r.read_tag().unwrap() {
            match (field, wire) {
                (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(wire).unwrap(),
            }
        }
        assert!(
            !data_header.is_empty(),
            "FlightData message must carry FlatBuffer IPC data_header"
        );
        write_message(
            &mut ipc_stream,
            EncodedData {
                ipc_message: data_header,
                arrow_data: data_body,
            },
            &opts,
        )
        .expect("re-encapsulate FlightData into Arrow IPC stream");
    }
    // Standard Arrow IPC stream EOS continuation marker
    ipc_stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);

    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None)
        .expect("Arrow IPC StreamReader must decode FlightData stream");
    let schema = reader.schema();
    let mut batches = Vec::new();
    for b in reader {
        batches.push(b.expect("valid Arrow RecordBatch"));
    }
    (schema, batches)
}

fn decode_ipc_schema(schema_ipc: &[u8]) -> SchemaRef {
    let mut buf = schema_ipc.to_vec();
    buf.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    ArrowIpcStreamReader::try_new(Cursor::new(buf), None)
        .expect("decode Arrow IPC schema")
        .schema()
}

fn flight_sql_roundtrip(
    addr: &str,
    api_key: &str,
    type_url: &str,
    cmd_proto: &[u8],
) -> (DecodedFlightInfo, SchemaRef, Vec<RecordBatch>) {
    let any_bytes = encode_pb_any(type_url, cmd_proto);
    let fdesc = encode_flight_descriptor_cmd(&any_bytes);
    let (st_fi, msg_fi, msgs_fi) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &fdesc,
        Some(api_key),
    );
    assert_eq!(st_fi, 0, "GetFlightInfo failed for {type_url}: {msg_fi}");
    assert_eq!(msgs_fi.len(), 1);
    let info = decode_flight_info(&msgs_fi[0]);
    assert!(
        !info.schema_ipc.is_empty(),
        "FlightInfo.schema must be populated for {type_url}"
    );
    assert!(
        !info.ticket.is_empty(),
        "FlightInfo.endpoint[0].ticket must be populated for {type_url}"
    );

    let mut ticket_pb = ProtoWriter::new();
    ticket_pb.write_bytes(1, &info.ticket);
    let (st_dg, msg_dg, msgs_dg) = grpc_call(
        addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &ticket_pb.into_bytes(),
        Some(api_key),
    );
    assert_eq!(st_dg, 0, "DoGet failed for {type_url}: {msg_dg}");
    let (schema, batches) = decode_flight_data_stream(&msgs_dg);
    (info, schema, batches)
}

// ============================================================================
// TEST 1 — Live Apache Arrow Flight SQL over HTTP/2 gRPC (`h2c`)
// ============================================================================

#[test]
fn test_1_live_arrow_flight_sql_over_h2_grpc() {
    let dir = temp_dir("flight_sql");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-flight-v07".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Ingest deterministic spans across 3 models for SQL aggregation verification
    let base_ns = 1_760_000_000_000_000_000u64;
    let seed_rows: &[(&str, f64, u64, u64)] = &[
        ("claude-4-sonnet", 0.015, 400, 120),
        ("claude-4-sonnet", 0.025, 500, 150),
        ("claude-4-sonnet", 0.010, 300, 100),
        ("claude-4-sonnet", 0.030, 600, 200),
        ("claude-4-sonnet", 0.020, 450, 130),
        ("gpt-5", 0.040, 800, 300),
        ("gpt-5", 0.060, 900, 350),
        ("gpt-5", 0.050, 850, 320),
        ("gpt-5", 0.050, 750, 280),
        ("gemini-2.5-pro", 0.008, 350, 110),
        ("gemini-2.5-pro", 0.012, 420, 140),
        ("gemini-2.5-pro", 0.010, 380, 125),
    ];
    let mut spans = Vec::new();
    for (idx, &(model, cost, in_tok, out_tok)) in seed_rows.iter().enumerate() {
        spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("flight_llm_{idx}"),
            kind: SpanKind::Llm,
            model: model.into(),
            provider: "frontier".into(),
            agent_name: "flight_agent".into(),
            user_id: format!("user_{}", idx % 3),
            status: SpanStatus::Ok,
            start_ns: base_ns + (idx as u64) * 1_000_000,
            end_ns: base_ns + (idx as u64) * 1_000_000 + 45_000_000,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cost_usd: cost,
            ..Span::default()
        });
    }
    db.ingest_spans(spans).unwrap();
    db.flush().unwrap();

    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let key = "sk-flight-v07";

    // 1a. CommandGetCatalogs -> ["trajectdb", "default", "system", ...]
    let (info_cat, _sch_cat, batches_cat) =
        flight_sql_roundtrip(&srv.addr, key, FLIGHT_SQL_CMD_GET_CATALOGS, &[]);
    assert!(info_cat.total_records >= 1);
    assert_eq!(batches_cat.len(), 1);
    let cat_col = batches_cat[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(cat_col.value(0), "trajectdb");
    let cats: Vec<&str> = (0..cat_col.len()).map(|i| cat_col.value(i)).collect();
    assert!(cats.contains(&"default"), "GetCatalogs must include 'default': {cats:?}");

    // 1b. CommandGetDbSchemas -> [("trajectdb", "public")]
    let (_info_sch, _sch_sch, batches_sch) =
        flight_sql_roundtrip(&srv.addr, key, FLIGHT_SQL_CMD_GET_DB_SCHEMAS, &[]);
    assert_eq!(batches_sch.len(), 1);
    let sch_cat_col = batches_sch[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let sch_name_col = batches_sch[0]
        .column(1)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    assert_eq!(sch_cat_col.value(0), "trajectdb");
    assert_eq!(sch_name_col.value(0), "public");

    // 1c. CommandGetTables (with include_schema=true) -> verifies ALL v0.6/v0.7 tables + valid Arrow schemas!
    let mut cmd_tables = ProtoWriter::new();
    cmd_tables.write_varint(5, 1); // include_schema = true
    let (_info_tbl, sch_tbl, batches_tbl) = flight_sql_roundtrip(
        &srv.addr,
        key,
        FLIGHT_SQL_CMD_GET_TABLES,
        &cmd_tables.into_bytes(),
    );
    assert_eq!(sch_tbl.fields().len(), 5);
    assert_eq!(batches_tbl.len(), 1);
    let tnames_arr = batches_tbl[0]
        .column(2)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let tschema_arr = batches_tbl[0]
        .column(4)
        .as_any()
        .downcast_ref::<BinaryArray>()
        .unwrap();
    let mut seen_tables = HashSet::new();
    for i in 0..tnames_arr.len() {
        let tn = tnames_arr.value(i).to_string();
        let ipc_bytes = tschema_arr.value(i);
        let decoded_tbl_schema = decode_ipc_schema(ipc_bytes);
        assert!(
            !decoded_tbl_schema.fields().is_empty(),
            "table '{tn}' must include a non-empty Arrow IPC schema"
        );
        seen_tables.insert(tn);
    }
    for req_tbl in [
        "spans",
        "traces",
        "users",
        "conversations",
        "scores",
        "sensor_frames",
        "memories",
        "experiments",
    ] {
        assert!(
            seen_tables.contains(req_tbl),
            "CommandGetTables missing required table '{req_tbl}' (got: {seen_tables:?})"
        );
    }

    // 1d. CommandGetSqlInfo -> verifies DenseUnion with server name "TrajectDB", version, SQL capability!
    let (_info_si, _sch_si, batches_si) =
        flight_sql_roundtrip(&srv.addr, key, FLIGHT_SQL_CMD_GET_SQL_INFO, &[]);
    assert_eq!(batches_si.len(), 1);
    let info_ids = batches_si[0]
        .column(0)
        .as_any()
        .downcast_ref::<UInt32Array>()
        .unwrap();
    let union_vals = batches_si[0]
        .column(1)
        .as_any()
        .downcast_ref::<UnionArray>()
        .unwrap();
    let mut server_name = None;
    let mut server_ver = None;
    let mut sql_supported = None;
    for row_idx in 0..info_ids.len() {
        let id = info_ids.value(row_idx);
        let tid = union_vals.type_id(row_idx);
        let off = union_vals.value_offset(row_idx);
        match (id, tid) {
            (0, 0) => {
                let s = union_vals
                    .child(0)
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .unwrap()
                    .value(off);
                server_name = Some(s.to_string());
            }
            (1, 0) => {
                let s = union_vals
                    .child(0)
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .unwrap()
                    .value(off);
                server_ver = Some(s.to_string());
            }
            (4, 1) => {
                let b = union_vals
                    .child(1)
                    .as_any()
                    .downcast_ref::<BooleanArray>()
                    .unwrap()
                    .value(off);
                sql_supported = Some(b);
            }
            _ => {}
        }
    }
    assert_eq!(server_name.as_deref(), Some("TrajectDB"));
    assert_eq!(server_ver.as_deref(), Some(env!("CARGO_PKG_VERSION")));
    assert_eq!(sql_supported, Some(true));

    // 1e. CommandStatementQuery -> GetFlightInfo + GetSchema + DoGet + exact Arrow RecordBatch verification!
    let sql = "SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost FROM spans GROUP BY model";
    let mut cmd_q = ProtoWriter::new();
    cmd_q.write_string(1, sql);
    let cmd_q_bytes = cmd_q.into_bytes();

    // Check GetSchema returns exact IPC schema
    let any_q = encode_pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &cmd_q_bytes);
    let fdesc_q = encode_flight_descriptor_cmd(&any_q);
    let (st_gs, msg_gs, msgs_gs) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetSchema",
        &fdesc_q,
        Some(key),
    );
    assert_eq!(st_gs, 0, "GetSchema failed: {msg_gs}");
    assert_eq!(msgs_gs.len(), 1);
    let mut sr_r = ProtoReader::new(&msgs_gs[0]);
    let mut gs_schema_bytes = Vec::new();
    while let Some((f, w)) = sr_r.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            gs_schema_bytes = sr_r.read_bytes().unwrap().to_vec();
        } else {
            sr_r.skip(w).unwrap();
        }
    }
    let gs_schema = decode_ipc_schema(&gs_schema_bytes);
    let gs_col_names: Vec<&str> = gs_schema.fields().iter().map(|f| f.name().as_str()).collect();
    assert_eq!(gs_col_names, vec!["model", "cnt", "total_cost"]);

    // Full GetFlightInfo -> DoGet roundtrip!
    let (info_q, schema_q, batches_q) =
        flight_sql_roundtrip(&srv.addr, key, FLIGHT_SQL_CMD_STATEMENT_QUERY, &cmd_q_bytes);
    assert_eq!(info_q.total_records, 3);
    assert_eq!(decode_ipc_schema(&info_q.schema_ipc).fields().len(), 3);
    assert_eq!(schema_q.fields().len(), 3);

    // Verify ticket is standard google.protobuf.Any(TicketStatementQuery)
    let mut tr = ProtoReader::new(&info_q.ticket);
    let mut ticket_type_url = String::new();
    while let Some((f, w)) = tr.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            ticket_type_url = tr.read_string().unwrap();
        } else {
            tr.skip(w).unwrap();
        }
    }
    assert_eq!(ticket_type_url, FLIGHT_SQL_TICKET_STATEMENT_QUERY);

    // Verify exact grouped Arrow values!
    let mut by_model: HashMap<String, (i64, f64)> = HashMap::new();
    for batch in &batches_q {
        let m_col = batch
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let c_col = batch
            .column(1)
            .as_any()
            .downcast_ref::<Int64Array>()
            .unwrap();
        let s_col = batch
            .column(2)
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        for i in 0..batch.num_rows() {
            by_model.insert(m_col.value(i).to_string(), (c_col.value(i), s_col.value(i)));
        }
    }
    assert_eq!(by_model.len(), 3);
    assert_eq!(by_model["claude-4-sonnet"].0, 5);
    assert!((by_model["claude-4-sonnet"].1 - 0.100).abs() < 1e-9);
    assert_eq!(by_model["gpt-5"].0, 4);
    assert!((by_model["gpt-5"].1 - 0.200).abs() < 1e-9);
    assert_eq!(by_model["gemini-2.5-pro"].0, 3);
    assert!((by_model["gemini-2.5-pro"].1 - 0.030).abs() < 1e-9);

    // 1f. ListFlights streams FlightInfo for all tables
    let (st_lf, msg_lf, msgs_lf) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/ListFlights",
        &[],
        Some(key),
    );
    assert_eq!(st_lf, 0, "ListFlights failed: {msg_lf}");
    assert!(
        msgs_lf.len() >= 8,
        "ListFlights should return FlightInfo for all built-in tables, got {}",
        msgs_lf.len()
    );

    // 1g. Security checks: tampered signed ticket rejected, mutating SQL rejected, unauth rejected, Health OK!
    let mut tampered = info_q.ticket.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    let mut bad_tpb = ProtoWriter::new();
    bad_tpb.write_bytes(1, &tampered);
    let (st_tamper, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &bad_tpb.into_bytes(),
        Some(key),
    );
    assert_eq!(st_tamper, 7, "tampered Flight SQL ticket must fail with PERMISSION_DENIED (7)");

    let mut mut_q = ProtoWriter::new();
    mut_q.write_string(1, "CREATE TABLE evil_flight (id INT)");
    let mut_any = encode_pb_any(FLIGHT_SQL_CMD_STATEMENT_QUERY, &mut_q.into_bytes());
    let (st_mut, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &encode_flight_descriptor_cmd(&mut_any),
        Some(key),
    );
    assert_eq!(st_mut, 3, "mutating Flight SQL query must fail with INVALID_ARGUMENT (3)");

    let (st_unauth, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/ListFlights",
        &[],
        None,
    );
    assert_eq!(st_unauth, 16, "missing API key must fail with UNAUTHENTICATED (16)");

    let (st_health, _, _) = grpc_call(&srv.addr, "/grpc.health.v1.Health/Check", &[], None);
    assert_eq!(st_health, 0, "Health/Check must remain SERVING without auth");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// Minimal Real PGwire v3 + SCRAM-SHA-256 Client Helpers
// ============================================================================

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pgwire msg hdr");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pgwire msg body");
    }
    (hdr[0], body)
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    s.write_all(&[tag]).unwrap();
    s.write_all(&len.to_be_bytes()).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
    s.flush().unwrap();
}

fn pg_scram_connect(addr: &str, user: &str, password: &str, database: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(
        format!("user\0{user}\0database\0{database}\0application_name\0grafana-test\0\0").as_bytes(),
    );
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10); // AuthenticationSASL

    let client_nonce = "v07grafananonce987654";
    let c_first_bare = format!("n={user},r={client_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 11); // SASLContinue
    let server_first = std::str::from_utf8(&body[4..]).unwrap().to_string();
    let mut s_nonce = "";
    let mut s_salt_b64 = "";
    let mut s_iter = 4096u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            s_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            s_salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            s_iter = v.parse().unwrap();
        }
    }
    let salt = base64_decode(s_salt_b64).unwrap();
    let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, s_iter);
    let client_key = hmac_sha256(&salted_pw, b"Client Key");
    let stored_key = sha256(&client_key);
    let c_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{c_first_bare},{server_first},{c_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let c_final = format!("{c_final_no_proof},p={}", base64_encode(&proof));
    pg_write_msg(&mut s, b'p', c_final.as_bytes());

    let mut saw_auth_ok = false;
    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'R' if u32::from_be_bytes(b[0..4].try_into().unwrap()) == 0 => saw_auth_ok = true,
            b'Z' => break,
            b'E' => panic!("PGwire SCRAM login error: {}", String::from_utf8_lossy(&b)),
            _ => {}
        }
    }
    assert!(saw_auth_ok);
    s
}

fn pg_simple_query(s: &mut TcpStream, sql: &str) -> (Vec<String>, Vec<Vec<Option<String>>>, String) {
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    pg_write_msg(s, b'Q', &buf);

    let mut cols = Vec::new();
    let mut rows = Vec::new();
    let mut cmd_tag = String::new();
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'T' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2usize;
                for _ in 0..ncols {
                    let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
                    cols.push(String::from_utf8_lossy(&body[pos..pos + nul]).to_string());
                    pos += nul + 1 + 18;
                }
            }
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(None);
                    } else {
                        let ulen = vlen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).to_string(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'C' => {
                cmd_tag = String::from_utf8_lossy(&body)
                    .trim_end_matches('\0')
                    .to_string();
            }
            b'E' => panic!(
                "PGwire error on '{sql}': {}",
                String::from_utf8_lossy(&body)
            ),
            b'Z' => break,
            _ => {}
        }
    }
    (cols, rows, cmd_tag)
}

// ============================================================================
// TEST 2 — Live PGwire v3 BI Discovery & Query Compatibility
// ============================================================================

#[test]
fn test_2_live_pgwire_v3_bi_discovery_and_queries() {
    let dir = temp_dir("pgwire_bi");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.create_role(RoleDef {
        role_name: "grafana_analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("scram-v07-bi-secret".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Seed spans + eval scores for analytical BI queries
    let base_ns = 1_760_100_000_000_000_000u64;
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: tid1,
            span_id: SpanId::new_random(),
            name: "plan_step".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            agent_name: "planner".into(),
            user_id: "alice".into(),
            conversation_id: "conv_1".into(),
            status: SpanStatus::Ok,
            start_ns: base_ns,
            end_ns: base_ns + 120_000_000,
            input_tokens: 500,
            output_tokens: 200,
            cost_usd: 0.02,
            ..Span::default()
        },
        Span {
            trace_id: tid2,
            span_id: SpanId::new_random(),
            name: "code_step".into(),
            kind: SpanKind::Llm,
            model: "gpt-5".into(),
            agent_name: "coder".into(),
            user_id: "bob".into(),
            conversation_id: "conv_2".into(),
            status: SpanStatus::Error,
            start_ns: base_ns + 60_000_000_000,
            end_ns: base_ns + 60_250_000_000,
            input_tokens: 900,
            output_tokens: 300,
            cost_usd: 0.05,
            ..Span::default()
        },
    ])
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_1".into(),
        trace_id: tid1,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.95),
        value_bool: Some(true),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "exact match".into(),
        experiment_id: "exp_v07".into(),
        dataset_item_id: "item_1".into(),
        created_ns: base_ns,
        version_ns: base_ns,
    })
    .unwrap();
    db.put_score(EvalScore {
        score_id: "sc_2".into(),
        trace_id: tid2,
        span_id: None,
        name: "accuracy".into(),
        value_num: Some(0.20),
        value_bool: Some(false),
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "v1".into(),
        rationale: "tool error".into(),
        experiment_id: "exp_v07".into(),
        dataset_item_id: "item_2".into(),
        created_ns: base_ns + 1000,
        version_ns: base_ns + 1000,
    })
    .unwrap();
    db.flush().unwrap();

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();

    let mut s = pg_scram_connect(&pg.addr, "grafana_analyst", "scram-v07-bi-secret", "trajectdb");

    // 2a. Grafana PostgreSQL datasource health checks!
    let (_, r1, _) = pg_simple_query(&mut s, "SELECT 1");
    assert_eq!(r1, vec![vec![Some("1".into())]]);

    let (_, r_ver_num, _) = pg_simple_query(&mut s, "SELECT current_setting('server_version_num')");
    assert_eq!(
        r_ver_num,
        vec![vec![Some("150000".into())]],
        "Grafana server_version_num probe MUST return 150000"
    );

    let (_, r_ver_cast, _) =
        pg_simple_query(&mut s, "SELECT current_setting('server_version_num')::int");
    assert_eq!(r_ver_cast, vec![vec![Some("150000".into())]]);

    // 2b. Session & driver discovery functions + SHOW / SET commands!
    let (_, r_db, _) = pg_simple_query(&mut s, "SELECT current_database()");
    assert_eq!(r_db, vec![vec![Some("trajectdb".into())]]);

    let (_, r_sch, _) = pg_simple_query(&mut s, "SELECT current_schema()");
    assert_eq!(r_sch, vec![vec![Some("public".into())]]);

    let (_, r_usr, _) = pg_simple_query(&mut s, "SELECT current_user");
    assert_eq!(r_usr, vec![vec![Some("grafana_analyst".into())]]);

    let (_, r_multi, _) =
        pg_simple_query(&mut s, "SELECT current_database(), current_schema(), current_user");
    assert_eq!(
        r_multi,
        vec![vec![
            Some("trajectdb".into()),
            Some("public".into()),
            Some("grafana_analyst".into())
        ]]
    );

    let (_, r_sv, _) = pg_simple_query(&mut s, "SHOW server_version");
    assert!(r_sv[0][0].as_deref().unwrap().contains("15.0"));
    assert!(r_sv[0][0].as_deref().unwrap().contains("TrajectDB"));

    let (_, r_scs, _) = pg_simple_query(&mut s, "SHOW standard_conforming_strings");
    assert_eq!(r_scs, vec![vec![Some("on".into())]]);

    let (_, r_tz, _) = pg_simple_query(&mut s, "SHOW TimeZone");
    assert_eq!(r_tz, vec![vec![Some("UTC".into())]]);

    let (_, _, tag_app) = pg_simple_query(&mut s, "SET application_name = 'grafana-prod'");
    assert_eq!(tag_app, "SET");
    let (_, _, tag_efd) = pg_simple_query(&mut s, "SET extra_float_digits = 3");
    assert_eq!(tag_efd, "SET");
    let (_, _, tag_st) = pg_simple_query(&mut s, "SET statement_timeout = '30000'");
    assert_eq!(tag_st, "SET");

    let (_, r_app, _) = pg_simple_query(&mut s, "SHOW application_name");
    assert_eq!(r_app, vec![vec![Some("grafana-prod".into())]]);
    let (_, r_efd, _) = pg_simple_query(&mut s, "SHOW extra_float_digits");
    assert_eq!(r_efd, vec![vec![Some("3".into())]]);
    let (_, r_st, _) = pg_simple_query(&mut s, "SELECT current_setting('statement_timeout')");
    assert_eq!(r_st, vec![vec![Some("30000".into())]]);

    // 2c. information_schema.tables & pg_catalog.pg_tables & pg_class & pg_namespace
    let (t_cols, t_rows, _) = pg_simple_query(&mut s, "SELECT * FROM information_schema.tables");
    let tname_idx = t_cols.iter().position(|c| c == "table_name").unwrap();
    let info_tables: HashSet<String> = t_rows
        .iter()
        .filter_map(|r| r[tname_idx].clone())
        .collect();
    for req_tbl in [
        "spans",
        "traces",
        "users",
        "conversations",
        "scores",
        "sensor_frames",
        "memories",
        "experiments",
    ] {
        assert!(
            info_tables.contains(req_tbl),
            "information_schema.tables missing '{req_tbl}'"
        );
    }

    let (pgt_cols, pgt_rows, _) =
        pg_simple_query(&mut s, "SELECT * FROM pg_catalog.pg_tables WHERE schemaname = 'public'");
    let pgt_name_idx = pgt_cols.iter().position(|c| c == "tablename").unwrap();
    let pg_tables_set: HashSet<String> = pgt_rows
        .iter()
        .filter_map(|r| r[pgt_name_idx].clone())
        .collect();
    for req_tbl in [
        "spans",
        "traces",
        "users",
        "conversations",
        "scores",
        "sensor_frames",
        "memories",
        "experiments",
    ] {
        assert!(
            pg_tables_set.contains(req_tbl),
            "pg_catalog.pg_tables missing '{req_tbl}'"
        );
    }

    let (_, ns_rows, _) = pg_simple_query(&mut s, "SELECT nspname FROM pg_catalog.pg_namespace");
    let ns_set: HashSet<String> = ns_rows.iter().filter_map(|r| r[0].clone()).collect();
    assert!(ns_set.contains("public") && ns_set.contains("pg_catalog") && ns_set.contains("information_schema"));

    let (_, cls_rows, _) = pg_simple_query(&mut s, "SELECT relname FROM pg_catalog.pg_class");
    let cls_set: HashSet<String> = cls_rows.iter().filter_map(|r| r[0].clone()).collect();
    assert!(cls_set.contains("spans") && cls_set.contains("sensor_frames") && cls_set.contains("experiments"));

    // 2d. Filtered information_schema.columns WHERE table_name = 'spans'
    let (c_cols, c_rows, _) = pg_simple_query(
        &mut s,
        "SELECT * FROM information_schema.columns WHERE table_name = 'spans'",
    );
    let ct_idx = c_cols.iter().position(|c| c == "table_name").unwrap();
    let cc_idx = c_cols.iter().position(|c| c == "column_name").unwrap();
    assert!(!c_rows.is_empty());
    assert!(
        c_rows.iter().all(|r| r[ct_idx].as_deref() == Some("spans")),
        "WHERE table_name = 'spans' MUST strictly filter out other tables' columns"
    );
    let span_cols: HashSet<String> = c_rows.iter().filter_map(|r| r[cc_idx].clone()).collect();
    for col in ["trace_id", "span_id", "model", "cost_usd", "duration_ms", "input_tokens", "attributes"] {
        assert!(span_cols.contains(col), "spans columns missing '{col}'");
    }

    // 2e. Real Grafana Dashboard Analytical SQL Queries over PGwire (TRA-324: time-bounded!)
    let dash_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy/grafana/trajectdb-overview-dashboard.json");
    let dash_raw = std::fs::read_to_string(&dash_path).expect("read grafana overview dashboard");
    let dash_json = trajectdb::codec::json::parse(&dash_raw).expect("valid grafana overview dashboard json");
    let mut pg_targets_checked = 0usize;
    for panel in dash_json
        .get("panels")
        .and_then(|v| v.as_array())
        .expect("panels array")
    {
        let title = panel.get("title").and_then(|v| v.as_str()).unwrap_or("");
        let is_all_time = title.to_ascii_lowercase().contains("all-time");
        if let Some(targets) = panel.get("targets").and_then(|v| v.as_array()) {
            for t in targets {
                let ds_type = t
                    .get("datasource")
                    .and_then(|d| d.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ds_type == "postgres" {
                    let sql = t.get("rawSql").and_then(|v| v.as_str()).unwrap_or("");
                    if !is_all_time {
                        assert!(
                            sql.contains("$__unixEpochNanoFilter(start_ns)")
                                || sql.contains("$__unixEpochNanoFilter(created_ns)"),
                            "PGwire panel '{title}' rawSql missing time-range macro: {sql}"
                        );
                    }
                    pg_targets_checked += 1;
                }
            }
        }
    }
    assert_eq!(pg_targets_checked, 13, "expected 13 PGwire targets in overview dashboard");

    let (_, r_model, _) = pg_simple_query(
        &mut s,
        "SELECT model, COUNT(*) AS spans, SUM(cost_usd) AS cost_usd, P95(duration_ms) AS p95_ms FROM spans WHERE start_ns >= 0 AND start_ns <= 9000000000000000000 GROUP BY model ORDER BY cost_usd DESC",
    );
    assert_eq!(r_model.len(), 2);
    assert_eq!(r_model[0][0].as_deref(), Some("gpt-5"));
    assert_eq!(r_model[1][0].as_deref(), Some("claude-4-sonnet"));

    let (_, r_err, _) = pg_simple_query(
        &mut s,
        "SELECT 100.0 * COUNT_IF(status = 'ERROR') / COUNT(*) AS error_rate_pct FROM spans WHERE start_ns >= 0 AND start_ns <= 9000000000000000000",
    );
    let err_pct: f64 = r_err[0][0].as_deref().unwrap().parse().unwrap();
    assert!((err_pct - 50.0).abs() < 1e-6);

    let (_, r_eval, _) = pg_simple_query(
        &mut s,
        "SELECT 100.0 * COUNT_IF(value_bool = true) / COUNT(*) AS eval_pass_rate_pct FROM scores WHERE created_ns >= 0 AND created_ns <= 9000000000000000000",
    );
    let pass_pct: f64 = r_eval[0][0].as_deref().unwrap().parse().unwrap();
    assert!((pass_pct - 50.0).abs() < 1e-6);

    let (_, r_traces, _) = pg_simple_query(
        &mut s,
        "SELECT COUNT(*) AS total_traces FROM traces WHERE start_ns >= 0 AND start_ns <= 9000000000000000000",
    );
    assert_eq!(r_traces[0][0].as_deref(), Some("2"));

    let (_, r_users, _) = pg_simple_query(
        &mut s,
        "SELECT user_id, COUNT(DISTINCT trace_id) AS trace_count, COUNT(*) AS span_count, SUM(cost_usd) AS total_cost_usd FROM spans WHERE user_id IS NOT NULL AND user_id != '' AND start_ns >= 0 AND start_ns <= 9000000000000000000 GROUP BY user_id ORDER BY total_cost_usd DESC",
    );
    assert_eq!(r_users.len(), 2);
    assert_eq!(r_users[0][0].as_deref(), Some("bob"));

    pg_write_msg(&mut s, b'X', &[]);
    drop(s);
    pg.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_2f_grafana_dashboard_sql_bounded_to_selected_range() {
    const MIN_NS: u64 = 60_000_000_000;
    let dir = temp_dir("pgwire_dash_range");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.create_role(RoleDef {
        role_name: "grafana_analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("scram-v07-bi-secret".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 10,000 Ok spans a day ago over 100 traces; 100 Error spans in [now-10min, now-1min],
    // one trace each. Old and recent spans carry distinct models, agents, users, tokens and
    // explicit costs so every panel's in-window value differs from its all-time value.
    let now = now_unix_nanos();
    let day_ago = now - 24 * 60 * MIN_NS;
    let old_traces: Vec<TraceId> = (0..100).map(|_| TraceId::new_random()).collect();
    let mut spans = Vec::with_capacity(10_100);
    for i in 0..10_000u64 {
        let start_ns = day_ago + i * 1_000_000;
        spans.push(Span {
            trace_id: old_traces[(i % 100) as usize],
            span_id: SpanId::new_random(),
            name: "old_ok".into(),
            kind: SpanKind::Llm,
            model: "tra324-old-model".into(),
            agent_name: "tra324-old-agent".into(),
            user_id: "u_old".into(),
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + 1_000_000,
            input_tokens: 1,
            output_tokens: 1,
            cost_usd: 0.001,
            ..Span::default()
        });
    }
    for i in 0..100u64 {
        let start_ns = now - 10 * MIN_NS + i * (9 * MIN_NS / 100);
        spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "recent_error".into(),
            kind: SpanKind::Llm,
            model: "tra324-recent-model".into(),
            agent_name: "tra324-recent-agent".into(),
            user_id: "u_recent".into(),
            status: SpanStatus::Error,
            start_ns,
            end_ns: start_ns + 1_000_000,
            input_tokens: 10,
            output_tokens: 5,
            cost_usd: 0.01,
            ..Span::default()
        });
    }
    db.ingest_spans(spans).unwrap();
    // 50 failing scores a day ago, 10 passing scores 5 minutes ago.
    for i in 0..60u64 {
        let (created_ns, pass) = if i < 50 {
            (day_ago + i, false)
        } else {
            (now - 5 * MIN_NS + i, true)
        };
        db.put_score(EvalScore {
            score_id: format!("dash_sc_{i}"),
            trace_id: TraceId::new_random(),
            span_id: None,
            name: "accuracy".into(),
            value_num: Some(if pass { 1.0 } else { 0.0 }),
            value_bool: Some(pass),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v1".into(),
            rationale: String::new(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns,
            version_ns: created_ns,
        })
        .unwrap();
    }
    db.flush().unwrap();

    // The dashboard's own rawSql, with the Grafana macro expanded to inclusive ns bounds.
    let dash_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("deploy/grafana/trajectdb-overview-dashboard.json");
    let dash_raw = std::fs::read_to_string(&dash_path).expect("read grafana overview dashboard");
    let dash = trajectdb::codec::json::parse(&dash_raw).expect("valid grafana overview dashboard json");
    let panel_sql = |id: i64| -> String {
        dash.get("panels")
            .and_then(|v| v.as_array())
            .expect("panels array")
            .iter()
            .find(|p| p.get("id").and_then(|v| v.as_i64()) == Some(id))
            .and_then(|p| p.get("targets"))
            .and_then(|t| t.as_array())
            .and_then(|t| t.first())
            .and_then(|t| t.get("rawSql"))
            .and_then(|s| s.as_str())
            .unwrap_or_else(|| panic!("panel {id} has no rawSql"))
            .to_string()
    };
    let expand_raw = |sql: &str, from: u64, to: u64| -> String {
        sql.replace(
            "$__unixEpochNanoFilter(start_ns)",
            &format!("start_ns >= {from} AND start_ns <= {to}"),
        )
        .replace(
            "$__unixEpochNanoFilter(created_ns)",
            &format!("created_ns >= {from} AND created_ns <= {to}"),
        )
    };
    let expand = |id: i64, from: u64, to: u64| -> String { expand_raw(&panel_sql(id), from, to) };
    // Every PGwire target of the dashboard, taken from the JSON and expanded the way Grafana
    // does, keyed by panel id. `pg_simple_query` panics on an ErrorResponse, so this also
    // proves that each panel's own SQL runs.
    type PanelRows = (Vec<String>, Vec<Vec<Option<String>>>);
    let run_every_pg_target = |s: &mut TcpStream, from: u64, to: u64| -> HashMap<i64, PanelRows> {
        let mut out = HashMap::new();
        for panel in dash
            .get("panels")
            .and_then(|v| v.as_array())
            .expect("panels array")
        {
            let id = panel.get("id").and_then(|v| v.as_i64()).unwrap_or(-1);
            let Some(targets) = panel.get("targets").and_then(|v| v.as_array()) else {
                continue;
            };
            for t in targets {
                let ds_type = t
                    .get("datasource")
                    .and_then(|d| d.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if ds_type != "postgres" {
                    continue;
                }
                let raw = t
                    .get("rawSql")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| panic!("panel {id} has no rawSql"));
                let sql = expand_raw(raw, from, to);
                assert!(!sql.contains("$__"), "panel {id}: unexpanded Grafana macro in {sql}");
                let (cols, rows, _) = pg_simple_query(s, &sql);
                assert!(
                    out.insert(id, (cols, rows)).is_none(),
                    "panel {id} has more than one PGwire target"
                );
            }
        }
        out
    };
    let cell = |cols: &[String], row: &[Option<String>], name: &str| -> String {
        let idx = cols
            .iter()
            .position(|c| c == name)
            .unwrap_or_else(|| panic!("missing column {name}: {cols:?}"));
        row[idx].clone().unwrap_or_default()
    };
    let first_f64 = |rows: &[Vec<Option<String>>]| -> f64 {
        rows[0][0]
            .as_deref()
            .expect("non-null value")
            .parse()
            .expect("numeric value")
    };
    let col_sum = |cols: &[String], rows: &[Vec<Option<String>>], name: &str| -> f64 {
        let idx = cols
            .iter()
            .position(|c| c == name)
            .unwrap_or_else(|| panic!("missing column {name}: {cols:?}"));
        rows.iter()
            .map(|r| r[idx].as_deref().unwrap_or("0").parse::<f64>().expect("numeric cell"))
            .sum()
    };

    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let mut s = pg_scram_connect(&pg.addr, "grafana_analyst", "scram-v07-bi-secret", "trajectdb");

    // Last hour.
    let (from, to) = (now - 60 * MIN_NS, now);
    let (_, p1, _) = pg_simple_query(&mut s, &expand(1, from, to));
    assert_eq!(p1, vec![vec![Some("100".into())]], "panel 1, last hour");
    let (_, p5, _) = pg_simple_query(&mut s, &expand(5, from, to));
    assert!((first_f64(&p5) - 100.0).abs() < 1e-6, "panel 5, last hour: {p5:?}");
    let (_, p6, _) = pg_simple_query(&mut s, &expand(6, from, to));
    assert!((first_f64(&p6) - 100.0).abs() < 1e-6, "panel 6, last hour: {p6:?}");
    let (c12, p12, _) = pg_simple_query(&mut s, &expand(12, from, to));
    assert!((col_sum(&c12, &p12, "evals") - 10.0).abs() < 1e-6, "panel 12, last hour: {p12:?}");
    let (c7, p7, _) = pg_simple_query(&mut s, &expand(7, from, to));
    assert!((col_sum(&c7, &p7, "spans_per_min") - 100.0).abs() < 1e-6, "panel 7: {p7:?}");
    assert!((col_sum(&c7, &p7, "error_spans") - 100.0).abs() < 1e-6, "panel 7: {p7:?}");
    assert!(p7.len() <= 11, "panel 7 must hold only in-window buckets: {p7:?}");
    let (_, p8, _) = pg_simple_query(&mut s, &expand(8, from, to));
    assert_eq!(p8.len(), p7.len(), "panel 8 buckets must match panel 7: {p8:?}");

    // Positive control: the full range sees every row.
    let (from, to) = (0, now);
    let (_, p1, _) = pg_simple_query(&mut s, &expand(1, from, to));
    assert_eq!(p1, vec![vec![Some("10100".into())]], "panel 1, full range");
    let (_, p5, _) = pg_simple_query(&mut s, &expand(5, from, to));
    assert!(
        (first_f64(&p5) - 100.0 * 100.0 / 10_100.0).abs() < 1e-6,
        "panel 5, full range: {p5:?}"
    );
    let (_, p6, _) = pg_simple_query(&mut s, &expand(6, from, to));
    assert!(
        (first_f64(&p6) - 10.0 * 100.0 / 60.0).abs() < 1e-6,
        "panel 6, full range: {p6:?}"
    );

    // Acceptance check 2 over every target: run all 13 PGwire panels from the JSON at the
    // last hour and at the full range.
    let hour = run_every_pg_target(&mut s, now - 60 * MIN_NS, now);
    let full = run_every_pg_target(&mut s, 0, now);
    let mut ids: Vec<i64> = hour.keys().copied().collect();
    ids.sort_unstable();
    assert_eq!(ids, (1..=13).collect::<Vec<i64>>(), "PGwire panels run at the last hour");
    assert_eq!(full.len(), 13, "PGwire panels run at the full range");

    // Panels 1 and 5 from the loop agree with the per-panel checks above.
    assert_eq!(hour[&1].1, vec![vec![Some("100".into())]], "panel 1 (loop), last hour");
    assert_eq!(full[&1].1, vec![vec![Some("10100".into())]], "panel 1 (loop), full range");
    assert!((first_f64(&hour[&5].1) - 100.0).abs() < 1e-6, "panel 5 (loop), last hour");

    // Panel 2, Total Traces: 100 one-span error traces in the hour, plus 100 old traces.
    assert!((first_f64(&hour[&2].1) - 100.0).abs() < 1e-6, "panel 2, last hour: {:?}", hour[&2]);
    assert!((first_f64(&full[&2].1) - 200.0).abs() < 1e-6, "panel 2, full range: {:?}", full[&2]);

    // Panel 3, Total Token Burn: 100 x (10 + 5) in the hour; 10,000 x (1 + 1) more in total.
    assert!((first_f64(&hour[&3].1) - 1_500.0).abs() < 1e-6, "panel 3, last hour: {:?}", hour[&3]);
    assert!((first_f64(&full[&3].1) - 21_500.0).abs() < 1e-6, "panel 3, full range: {:?}", full[&3]);

    // Panel 4, Total LLM Cost: 100 x 0.01 in the hour; 10,000 x 0.001 more in total.
    assert!((first_f64(&hour[&4].1) - 1.0).abs() < 1e-6, "panel 4, last hour: {:?}", hour[&4]);
    assert!((first_f64(&full[&4].1) - 11.0).abs() < 1e-6, "panel 4, full range: {:?}", full[&4]);

    // Panel 9, by model: only the recent model in the hour; the old model leads on cost overall.
    let (c9, r9) = &hour[&9];
    assert_eq!(r9.len(), 1, "panel 9, last hour: {r9:?}");
    assert_eq!(cell(c9, &r9[0], "model"), "tra324-recent-model", "panel 9, last hour");
    assert!((col_sum(c9, r9, "spans") - 100.0).abs() < 1e-6, "panel 9, last hour: {r9:?}");
    let (c9, r9) = &full[&9];
    assert_eq!(r9.len(), 2, "panel 9, full range: {r9:?}");
    assert_eq!(cell(c9, &r9[0], "model"), "tra324-old-model", "panel 9, full range");

    // Panel 10, Top Failing Models & Agents: the 100 error spans, all inside the hour.
    let (c10, r10) = &hour[&10];
    assert_eq!(r10.len(), 1, "panel 10, last hour: {r10:?}");
    assert_eq!(cell(c10, &r10[0], "model"), "tra324-recent-model", "panel 10, last hour");
    assert_eq!(cell(c10, &r10[0], "agent_name"), "tra324-recent-agent", "panel 10, last hour");
    assert!((col_sum(c10, r10, "error_spans") - 100.0).abs() < 1e-6, "panel 10, last hour: {r10:?}");
    let (c10, r10) = &full[&10];
    assert!((col_sum(c10, r10, "error_spans") - 100.0).abs() < 1e-6, "panel 10, full range: {r10:?}");

    // Panel 11, Top Users (rewritten over spans): only the recent user in the hour.
    let (c11, r11) = &hour[&11];
    assert_eq!(r11.len(), 1, "panel 11, last hour: {r11:?}");
    assert_eq!(cell(c11, &r11[0], "user_id"), "u_recent", "panel 11, last hour");
    assert!((col_sum(c11, r11, "span_count") - 100.0).abs() < 1e-6, "panel 11, last hour: {r11:?}");
    assert!((col_sum(c11, r11, "trace_count") - 100.0).abs() < 1e-6, "panel 11, last hour: {r11:?}");
    let (c11, r11) = &full[&11];
    assert_eq!(r11.len(), 2, "panel 11, full range: {r11:?}");
    assert_eq!(cell(c11, &r11[0], "user_id"), "u_old", "panel 11, full range");

    // Panel 13, Slowest Traces (LIMIT 25 by duration): only the recent one-span error traces in
    // the hour, although each old trace lasts about 9.9 s; over the full range the old traces lead.
    let (c13, r13) = &hour[&13];
    assert_eq!(r13.len(), 25, "panel 13, last hour: {r13:?}");
    for row in r13 {
        assert_eq!(cell(c13, row, "status"), "ERROR", "panel 13, last hour: {row:?}");
        assert_eq!(cell(c13, row, "span_count"), "1", "panel 13, last hour: {row:?}");
    }
    let (c13, r13) = &full[&13];
    assert_eq!(r13.len(), 25, "panel 13, full range: {r13:?}");
    for row in r13 {
        assert_eq!(cell(c13, row, "status"), "OK", "panel 13, full range: {row:?}");
        assert_eq!(cell(c13, row, "span_count"), "100", "panel 13, full range: {row:?}");
    }

    pg_write_msg(&mut s, b'X', &[]);
    drop(s);
    pg.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 3 — Multi-Format Rolling Upgrade Compatibility (`v0.5/v0.6 -> v0.7`)
// ============================================================================

#[test]
fn test_3_multi_format_rolling_upgrade_compat_v05_v06_to_v07() {
    let dir = temp_dir("rolling_upgrade");

    // 3a. Hand-craft a legacy v0.5 pre-TC01 raw-LZ4 Merkle chunk inside `chunks/pack_000001.pak`!
    let chunks_dir = dir.join("chunks");
    fs::create_dir_all(&chunks_dir).unwrap();
    let legacy_merkle_raw =
        b"v0.5 legacy raw-LZ4 merkle chunk prompt prefix repeated repeated ".repeat(24);
    let mut bh = Blake3Hasher::new();
    bh.update(&[0x00]);
    bh.update(&legacy_merkle_raw);
    let legacy_merkle_hash = Hash256(bh.finalize());
    let legacy_merkle_lz4 = lz4::compress(&legacy_merkle_raw);
    let mut pak_entry = Vec::with_capacity(44 + legacy_merkle_lz4.len());
    pak_entry.extend_from_slice(&legacy_merkle_hash.0);
    pak_entry.extend_from_slice(&(legacy_merkle_raw.len() as u32).to_le_bytes());
    pak_entry.extend_from_slice(&(legacy_merkle_lz4.len() as u32).to_le_bytes());
    pak_entry.extend_from_slice(&crc32c(&legacy_merkle_lz4).to_le_bytes());
    pak_entry.extend_from_slice(&legacy_merkle_lz4);
    fs::write(chunks_dir.join("pack_000001.pak"), &pak_entry).unwrap();

    // 3b. Hand-craft a legacy v0.5 `.thnsw` v1/v2 (`THNS` magic header, NO `TV01` exact vector block)
    //     and verify direct HnswIndex::load compatibility AND DB open compatibility!
    let legacy_thnsw_path = dir.join("legacy_v1_v2.thnsw");
    {
        let mut raw = Vec::new();
        varint::encode_u64(4, &mut raw); // dim = 4
        raw.push(DistanceMetric::Cosine as u8);
        varint::encode_u64(0, &mut raw); // max_level
        raw.push(1); // has_entry = true
        varint::encode_u64(0, &mut raw); // entry_point = 0
        varint::encode_u64(1, &mut raw); // num_nodes = 1
        raw.extend_from_slice(&TraceId::new_random().0);
        raw.extend_from_slice(&SpanId::new_random().0);
        raw.extend_from_slice(&0.0f32.to_le_bytes()); // sq_min
        raw.extend_from_slice(&1.0f32.to_le_bytes()); // sq_scale
        raw.extend_from_slice(&[20, 40, 60, 80]); // quantized 4-dim code
        varint::encode_u64(1, &mut raw); // 1 layer
        varint::encode_u64(0, &mut raw); // 0 neighbors
        let comp = lz4::compress(&raw);
        let mut legacy = Vec::with_capacity(8 + comp.len());
        legacy.extend_from_slice(b"THNS");
        legacy.extend_from_slice(&comp);
        let crc = crc32c(&legacy);
        legacy.extend_from_slice(&crc.to_le_bytes());
        fs::write(&legacy_thnsw_path, &legacy).unwrap();

        let loaded_legacy = HnswIndex::load(&legacy_thnsw_path).expect("load legacy THNS v1/v2");
        assert_eq!(loaded_legacy.len(), 1);
        assert!(loaded_legacy.get_exact_vector(0).is_none());
    }

    // 3c. Open TrajectDb over the directory containing legacy `pack_000001.pak`,
    //     write v0.6 `.tseg` columnar spans + `THN3`/`TV01` lossless vectors + `TC01`/`FM01` FastCDC blobs!
    let mut cfg = DbConfig::new(&dir);
    cfg.vector_dim = 64;
    cfg.auto_sketch_embeddings = false;
    cfg.async_secondary_indexing = false;

    let mut v06_emb = (0..64).map(|i| ((i as f32) - 32.0) / 64.0).collect::<Vec<f32>>();
    l2_normalize(&mut v06_emb);
    v06_emb[0] = -0.0f32; // IEEE-754 negative zero sentinel

    let v06_tid = TraceId::new_random();
    let v06_sid = SpanId::new_random();
    let v06_blob = b"v0.6 TC01+FM01 adaptive lossless multimodal payload block ".repeat(2000);
    let v06_blob_hash: Hash256;

    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        // Write spans -> flushed to `.tseg` + `indexes/vectors.thnsw` (`THN3`/`TV01`)
        for i in 0..10u64 {
            let sp = Span {
                trace_id: if i == 0 { v06_tid } else { TraceId::new_random() },
                span_id: if i == 0 { v06_sid } else { SpanId::new_random() },
                name: format!("v06_upgrade_span_{i}"),
                kind: SpanKind::Llm,
                model: "claude-4-sonnet".into(),
                status: SpanStatus::Ok,
                start_ns: 1_750_000_000_000_000_000 + i * 1_000_000,
                end_ns: 1_750_000_000_020_000_000 + i * 1_000_000,
                cost_usd: 0.01,
                embedding: if i == 0 { Some(v06_emb.clone()) } else { None },
                ..Span::default()
            };
            db.ingest_span(sp).unwrap();
        }
        v06_blob_hash = db.put_blob_fastcdc(&v06_blob).unwrap().blob_hash;
        db.flush().unwrap();
    }

    // Verify `.tseg` and `THN3` files exist on disk!
    let tseg_count = fs::read_dir(dir.join("segments"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(".tseg")))
        .count();
    assert!(tseg_count >= 1, "expected persisted .tseg segment on disk");
    let thnsw_bytes = fs::read(dir.join("indexes").join("vectors.thnsw")).unwrap();
    assert_eq!(&thnsw_bytes[..4], b"THN3", "expected THN3 vector index file");

    // 3d. Simulate in-place rolling upgrade to v0.7: reopen mixed directory containing
    //     legacy raw-LZ4 `.pak`, `TC01`/`FM01` chunks, `.tseg` segments, and `THN3` vectors!
    {
        let db_v07 = TrajectDb::open(cfg).unwrap();

        // Append new v0.7 spans on top of upgraded store
        db_v07
            .ingest_span(Span {
                trace_id: TraceId::new_random(),
                span_id: SpanId::new_random(),
                name: "v07_post_upgrade_span".into(),
                kind: SpanKind::Llm,
                model: "gpt-5".into(),
                status: SpanStatus::Ok,
                start_ns: 1_760_000_000_000_000_000,
                end_ns: 1_760_000_000_030_000_000,
                cost_usd: 0.05,
                ..Span::default()
            })
            .unwrap();
        db_v07.flush().unwrap();

        // Query across both v0.6 `.tseg` and v0.7 `.tseg` seamlessly!
        let qr = db_v07
            .query("SELECT COUNT(*) AS cnt, SUM(cost_usd) AS total_cost FROM spans")
            .unwrap();
        assert_eq!(qr.rows[0][0].as_i64(), Some(11));
        assert!((qr.rows[0][1].as_f64().unwrap() - 0.15).abs() < 1e-6);

        // Verify v0.6 THN3/TV01 bit-exact vector survived upgrade!
        let got_vec = db_v07
            .get_exact_vector(v06_tid, v06_sid)
            .unwrap()
            .expect("THN3 exact vector must survive upgrade");
        assert_eq!(got_vec[0].to_bits(), (-0.0f32).to_bits());
        for (a, b) in v06_emb.iter().zip(got_vec.iter()) {
            assert_eq!(a.to_bits(), b.to_bits());
        }

        // Verify v0.6 FastCDC FM01/TC01 blob survived upgrade!
        let got_blob = db_v07
            .get_blob_fastcdc(&v06_blob_hash, 1024 * 1024)
            .unwrap()
            .expect("TC01/FM01 blob must survive upgrade");
        assert_eq!(got_blob, v06_blob);

        // Verify legacy v0.5 raw-LZ4 `.pak` chunk STILL decodes bit-for-bit alongside TC01!
        let merkle_ro = MerkleDagStore::open(&chunks_dir).unwrap();
        assert_eq!(
            merkle_ro.read_blob(legacy_merkle_hash).unwrap(),
            legacy_merkle_raw,
            "legacy v0.5 raw-LZ4 .pak chunk must remain readable after v0.6/v0.7 TC01 writes"
        );

        // Verify deep integrity scrub via API AND SQL `VERIFY INTEGRITY` -> 0 corruptions!
        let scrub_api = db_v07.verify_integrity().unwrap();
        assert!(
            scrub_api.is_healthy(),
            "verify_integrity() failed on mixed v0.5/v0.6/v0.7 store: {:?}",
            scrub_api.corruptions_found
        );
        let scrub_sql = db_v07.query("VERIFY INTEGRITY").unwrap();
        assert_eq!(scrub_sql.rows[0][0].as_bool(), Some(true));
        assert_eq!(scrub_sql.rows[0][4].as_i64(), Some(0));
    }

    // Also test direct TrajectDb open when `indexes/vectors.thnsw` itself is a legacy `THNS` v1/v2 file!
    {
        let leg_dir = dir.join("legacy_thns_db");
        fs::create_dir_all(leg_dir.join("indexes")).unwrap();
        fs::copy(&legacy_thnsw_path, leg_dir.join("indexes").join("vectors.thnsw")).unwrap();
        let mut lcfg = DbConfig::new(&leg_dir);
        lcfg.vector_dim = 4;
        lcfg.auto_sketch_embeddings = false;
        let ldb = TrajectDb::open(lcfg).unwrap();
        let scrub = ldb.verify_integrity().unwrap();
        assert!(
            scrub.is_healthy(),
            "TrajectDb with legacy THNS vectors.thnsw failed VERIFY INTEGRITY: {:?}",
            scrub.corruptions_found
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4 — Embedded Crash-Recovery & Compaction Chaos Stress
// ============================================================================

#[test]
fn test_4_embedded_crash_recovery_and_compaction_chaos_stress() {
    let dir = temp_dir("chaos_crash_compact");
    let oracle_spans: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let oracle_traces: Arc<Mutex<HashSet<String>>> = Arc::new(Mutex::new(HashSet::new()));
    let global_seq = Arc::new(AtomicU64::new(1));

    const CYCLES: usize = 4;
    const WRITER_THREADS: usize = 4;
    const BATCHES_PER_WRITER: usize = 12;
    const SPANS_PER_BATCH: usize = 15;

    for cycle in 0..CYCLES {
        let mut cfg = DbConfig::new(&dir);
        cfg.wal_sync_mode = SyncMode::Always;
        cfg.async_secondary_indexing = false;
        let db = TrajectDb::open(cfg).expect("open TrajectDb in chaos cycle");

        let stop_compact = Arc::new(AtomicBool::new(false));
        let compact_db = db.clone();
        let stop_c = stop_compact.clone();
        let compact_thread = thread::spawn(move || {
            let mut n = 0usize;
            while !stop_c.load(Ordering::Acquire) {
                let _ = compact_db.flush();
                if n.is_multiple_of(2) {
                    let _ = compact_db.compact();
                }
                n += 1;
                thread::sleep(Duration::from_millis(12));
            }
        });

        let mut writer_joins = Vec::with_capacity(WRITER_THREADS);
        for w in 0..WRITER_THREADS {
            let db_w = db.clone();
            let o_sp = oracle_spans.clone();
            let o_tr = oracle_traces.clone();
            let seq = global_seq.clone();
            writer_joins.push(thread::spawn(move || {
                let base_ns = 1_765_000_000_000_000_000u64 + (cycle as u64) * 10_000_000_000;
                for b in 0..BATCHES_PER_WRITER {
                    let mut batch = Vec::with_capacity(SPANS_PER_BATCH);
                    let mut ids = Vec::with_capacity(SPANS_PER_BATCH);
                    for j in 0..SPANS_PER_BATCH {
                        let g = seq.fetch_add(1, Ordering::Relaxed);
                        let tid = TraceId::new_random();
                        let sid = SpanId::new_random();
                        ids.push((sid.to_hex(), tid.to_hex()));
                        batch.push(Span {
                            trace_id: tid,
                            span_id: sid,
                            name: format!("chaos_c{cycle}_w{w}_b{b}_s{j}"),
                            kind: SpanKind::Llm,
                            model: if g.is_multiple_of(2) {
                                "claude-4-sonnet".into()
                            } else {
                                "gpt-5".into()
                            },
                            agent_name: format!("agent_{}", g % 4),
                            user_id: format!("user_{}", g % 25),
                            status: if g.is_multiple_of(11) {
                                SpanStatus::Error
                            } else {
                                SpanStatus::Ok
                            },
                            start_ns: base_ns + g * 100_000,
                            end_ns: base_ns + g * 100_000 + 25_000_000,
                            input_tokens: 100 + (g % 300),
                            output_tokens: 40 + (g % 100),
                            cost_usd: 0.002,
                            ..Span::default()
                        });
                    }
                    db_w.ingest_spans(batch)
                        .expect("WAL-committed ingest_spans must succeed");
                    {
                        let mut sg = o_sp.lock().unwrap();
                        let mut tg = o_tr.lock().unwrap();
                        for (sid, tid) in ids {
                            sg.insert(sid);
                            tg.insert(tid);
                        }
                    }
                }
            }));
        }

        for j in writer_joins {
            j.join().unwrap();
        }
        stop_compact.store(true, Ordering::Release);
        compact_thread.join().unwrap();

        // Simulate ABRUPT mid-flight crash: commit an extra batch strictly to WAL (NO flush!)
        // and immediately drop `TrajectDb` so recovery MUST replay WAL + mount compacted `.tseg`!
        let mut un_flushed = Vec::with_capacity(20);
        let mut un_flushed_ids = Vec::with_capacity(20);
        for k in 0..20u64 {
            let g = global_seq.fetch_add(1, Ordering::Relaxed);
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            un_flushed_ids.push((sid.to_hex(), tid.to_hex()));
            un_flushed.push(Span {
                trace_id: tid,
                span_id: sid,
                name: format!("wal_only_crash_c{cycle}_{k}"),
                kind: SpanKind::Tool,
                model: "gemini-2.5-pro".into(),
                status: SpanStatus::Ok,
                start_ns: 1_766_000_000_000_000_000 + g * 100_000,
                end_ns: 1_766_000_000_000_000_000 + g * 100_000 + 10_000_000,
                cost_usd: 0.001,
                ..Span::default()
            });
        }
        db.ingest_spans(un_flushed).unwrap();
        {
            let mut sg = oracle_spans.lock().unwrap();
            let mut tg = oracle_traces.lock().unwrap();
            for (sid, tid) in un_flushed_ids {
                sg.insert(sid);
                tg.insert(tid);
            }
        }

        // Abrupt drop WITHOUT calling db.flush()!
        drop(db);

        // Reopen immediately after simulated crash & assert zero corruption!
        let mut check_cfg = DbConfig::new(&dir);
        check_cfg.wal_sync_mode = SyncMode::Always;
        let reopened = TrajectDb::open(check_cfg).expect("WAL recovery reopen after crash");
        let mid_cnt = reopened
            .query("SELECT COUNT(*) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap() as usize;
        let expected_so_far = oracle_spans.lock().unwrap().len();
        assert_eq!(
            mid_cnt, expected_so_far,
            "cycle {cycle} WAL crash recovery lost spans: got {mid_cnt}, expected {expected_so_far}"
        );
        let mid_scrub = reopened.verify_integrity().unwrap();
        assert!(
            mid_scrub.is_healthy(),
            "cycle {cycle} VERIFY INTEGRITY failed after crash+compaction: {:?}",
            mid_scrub.corruptions_found
        );
        drop(reopened);
    }

    // Final comprehensive audit across all 4 crash+compaction cycles!
    let final_db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    final_db.flush().unwrap();
    let _ = final_db.compact();

    let qr = final_db.query("SELECT span_id, trace_id FROM spans").unwrap();
    let mut recovered_spans = HashSet::with_capacity(qr.rows.len());
    let mut recovered_traces = HashSet::with_capacity(qr.rows.len());
    for row in &qr.rows {
        recovered_spans.insert(row[0].as_str().unwrap().to_string());
        recovered_traces.insert(row[1].as_str().unwrap().to_string());
    }

    let expected_spans = oracle_spans.lock().unwrap();
    let expected_traces = oracle_traces.lock().unwrap();
    let expected_total = CYCLES * (WRITER_THREADS * BATCHES_PER_WRITER * SPANS_PER_BATCH + 20);
    assert_eq!(expected_spans.len(), expected_total);

    let missing_spans: Vec<&String> = expected_spans.difference(&recovered_spans).collect();
    let missing_traces: Vec<&String> = expected_traces.difference(&recovered_traces).collect();
    assert!(
        missing_spans.is_empty(),
        "CHAOS FAILURE: lost {} WAL-committed spans (sample: {:?})",
        missing_spans.len(),
        &missing_spans[..missing_spans.len().min(5)]
    );
    assert!(
        missing_traces.is_empty(),
        "CHAOS FAILURE: lost {} WAL-committed traces",
        missing_traces.len()
    );

    let final_scrub = final_db.verify_integrity().unwrap();
    assert!(
        final_scrub.is_healthy(),
        "final VERIFY INTEGRITY failed: {:?}",
        final_scrub.corruptions_found
    );
    let sql_scrub = final_db.query("VERIFY INTEGRITY").unwrap();
    assert_eq!(sql_scrub.rows[0][0].as_bool(), Some(true));
    assert_eq!(sql_scrub.rows[0][4].as_i64(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

type PgQueryOutput = (Vec<String>, Vec<Vec<Option<String>>>);

fn pg_simple_query_allow_err(s: &mut TcpStream, sql: &str) -> Result<PgQueryOutput, String> {
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    pg_write_msg(s, b'Q', &buf);

    let mut cols = Vec::new();
    let mut rows = Vec::new();
    let mut err_msg: Option<String> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'T' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2usize;
                for _ in 0..ncols {
                    let nul = body[pos..].iter().position(|&b| b == 0).unwrap();
                    cols.push(String::from_utf8_lossy(&body[pos..pos + nul]).to_string());
                    pos += nul + 1 + 18;
                }
            }
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(None);
                    } else {
                        let ulen = vlen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).to_string(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => err_msg = Some(String::from_utf8_lossy(&body).to_string()),
            b'Z' => break,
            _ => {}
        }
    }
    match err_msg {
        Some(e) => Err(e),
        None => Ok((cols, rows)),
    }
}

// ============================================================================
// TEST 5 — Wave 3 Security Hardening Regression Suite (Findings #10 & #11)
// ============================================================================

#[test]
fn test_5_wave3_security_pgwire_and_flight_sql_hardening() {
    let dir = temp_dir("wave3_sec_hardening");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-admin-w3".into()];
    let db = TrajectDb::open(cfg).unwrap();

    // Create a secret user table AND a restricted role allowed ONLY on `spans`!
    db.query("CREATE TABLE secret_payroll (emp TEXT, salary INT)")
        .unwrap();
    db.create_role(RoleDef {
        role_name: "restricted_bi".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: Some("sk-restricted-bi".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // Ingest a span whose `output_text` literally equals `'pg_class'` to test query-hijack immunity!
    db.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "literal_pg_class_span".into(),
        kind: SpanKind::Llm,
        model: "claude-4-sonnet".into(),
        output_text: "pg_class".into(),
        status: SpanStatus::Ok,
        start_ns: 1_760_200_000_000_000_000,
        end_ns: 1_760_200_000_050_000_000,
        ..Span::default()
    })
    .unwrap();
    db.flush().unwrap();

    // ── Part A: Finding #10 PGwire Hardening ────────────────────────────────────────────────────
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::ScramSha256;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let mut s = pg_scram_connect(&pg.addr, "restricted_bi", "sk-restricted-bi", "trajectdb");

    // 10a. `SELECT FROM pg_class` must return an ErrorResponse (NO slice panic!) & keep connection alive
    let bad_res = pg_simple_query_allow_err(&mut s, "SELECT FROM pg_class");
    assert!(
        bad_res.is_err(),
        "malformed `SELECT FROM pg_class` must return PG error cleanly without panicking"
    );

    // 10b. `SELECT '1234567é' FROM pg_class` must NOT panic on UTF-8 char boundary at byte 9!
    let utf8_res = pg_simple_query_allow_err(&mut s, "SELECT '1234567é' FROM pg_class");
    assert!(
        utf8_res.is_ok(),
        "UTF-8 literal in SELECT list must not panic on char boundary: {utf8_res:?}"
    );

    // 10c. Query with `'pg_class'` inside a WHERE string literal must NOT be hijacked by catalog handler!
    let (h_cols, h_rows, _) =
        pg_simple_query(&mut s, "SELECT name FROM spans WHERE output_text = 'pg_class'");
    assert_eq!(h_cols, vec!["name"]);
    assert_eq!(h_rows, vec![vec![Some("literal_pg_class_span".into())]]);

    // 10d. RBAC `allowed_tables = {"spans"}` strictly hides `secret_payroll` & other tables across ALL catalogs!
    let (it_cols, it_rows, _) = pg_simple_query(&mut s, "SELECT table_name FROM information_schema.tables");
    assert_eq!(it_cols, vec!["table_name"]);
    let it_names: Vec<String> = it_rows.iter().filter_map(|r| r[0].clone()).collect();
    assert_eq!(it_names, vec!["spans".to_string()]);

    let (_, ic_rows, _) = pg_simple_query(&mut s, "SELECT table_name FROM information_schema.columns");
    assert!(!ic_rows.is_empty());
    assert!(
        ic_rows.iter().all(|r| r[0].as_deref() == Some("spans")),
        "restricted role must only see columns of allowed_tables"
    );

    let (_, pgt_rows, _) = pg_simple_query(&mut s, "SELECT tablename FROM pg_catalog.pg_tables");
    let pgt_names: Vec<String> = pgt_rows.iter().filter_map(|r| r[0].clone()).collect();
    assert_eq!(pgt_names, vec!["spans".to_string()]);

    let (_, pgc_rows, _) = pg_simple_query(&mut s, "SELECT relname FROM pg_catalog.pg_class");
    let pgc_names: Vec<String> = pgc_rows.iter().filter_map(|r| r[0].clone()).collect();
    assert_eq!(pgc_names, vec!["spans".to_string()]);

    let (_, pga_rows, _) = pg_simple_query(&mut s, "SELECT attname FROM pg_catalog.pg_attribute");
    let pga_names: HashSet<String> = pga_rows.iter().filter_map(|r| r[0].clone()).collect();
    assert!(pga_names.contains("trace_id"));
    assert!(
        !pga_names.contains("salary"),
        "restricted role must not see secret_payroll columns in pg_attribute"
    );

    // 10e. Oversized LIKE pattern (> 1024 chars) is capped & uses 1D rolling DP (no OOM!)
    let huge_pat = format!("%{}%", "a".repeat(2048));
    let (_, like_rows, _) = pg_simple_query(
        &mut s,
        &format!("SELECT column_name FROM information_schema.columns WHERE column_name LIKE '{huge_pat}'"),
    );
    assert!(like_rows.is_empty());

    pg_write_msg(&mut s, b'X', &[]);
    drop(s);
    pg.stop();

    // ── Part B: Finding #11 Arrow Flight SQL + HPACK Huffman Hardening ──────────────────────────
    let grpc = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 11a. Restricted role `CommandGetTables` returns ONLY `spans` (never `secret_payroll` / `traces`!)
    let mut cmd_t = ProtoWriter::new();
    cmd_t.write_varint(5, 1); // include_schema = true
    let (_, _, r_tbl_batches) = flight_sql_roundtrip(
        &grpc.addr,
        "sk-restricted-bi",
        FLIGHT_SQL_CMD_GET_TABLES,
        &cmd_t.into_bytes(),
    );
    assert_eq!(r_tbl_batches.len(), 1);
    let r_tnames = r_tbl_batches[0]
        .column(2)
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    let r_tlist: Vec<&str> = (0..r_tnames.len()).map(|i| r_tnames.value(i)).collect();
    assert_eq!(r_tlist, vec!["spans"]);

    // 11b. Restricted role `ListFlights` returns ONLY `spans`!
    let (st_lf_r, msg_lf_r, msgs_lf_r) = grpc_call(
        &grpc.addr,
        "/arrow.flight.protocol.FlightService/ListFlights",
        &[],
        Some("sk-restricted-bi"),
    );
    assert_eq!(st_lf_r, 0, "restricted ListFlights failed: {msg_lf_r}");
    assert_eq!(msgs_lf_r.len(), 1, "restricted ListFlights must expose only 1 allowed table");

    // Admin still sees `secret_payroll` + all built-in tables
    let (st_lf_a, _, msgs_lf_a) = grpc_call(
        &grpc.addr,
        "/arrow.flight.protocol.FlightService/ListFlights",
        &[],
        Some("sk-admin-w3"),
    );
    assert_eq!(st_lf_a, 0);
    assert!(msgs_lf_a.len() >= 13);

    // 11c. Oversized `table_name_filter_pattern` (> 1024 chars) returns 0 rows cleanly (no OOM!)
    let mut huge_cmd_t = ProtoWriter::new();
    huge_cmd_t.write_string(3, &format!("%{}%", "z".repeat(4096)));
    let (_, _, huge_batches) = flight_sql_roundtrip(
        &grpc.addr,
        "sk-admin-w3",
        FLIGHT_SQL_CMD_GET_TABLES,
        &huge_cmd_t.into_bytes(),
    );
    assert!(huge_batches.is_empty());

    // 11d. Malformed HPACK Huffman header with 16 consecutive 0xFF bytes (>= 9 unmatched bytes)
    //      must NEVER panic the HTTP/2 worker thread!
    {
        let mut raw_h2 = TcpStream::connect(&grpc.addr).expect("connect raw h2c");
        raw_h2
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        raw_h2.write_all(H2_PREFACE).unwrap();
        h2_write_frame(&mut raw_h2, FRAME_SETTINGS, 0, 0, &[]).unwrap();

        // Literal Header Field without Indexing, new name `x-evil`, Huffman-flagged (0x80) 16-byte 0xFF value
        let mut hpack_bad = Vec::new();
        hpack_bad.push(0x00);
        hpack_encode_int(&mut hpack_bad, 7, 0x00, 6);
        hpack_bad.extend_from_slice(b"x-evil");
        hpack_bad.push(0x80 | 16); // Huffman=1, len=16
        hpack_bad.extend_from_slice(&[0xFF; 16]);
        h2_write_frame(
            &mut raw_h2,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &hpack_bad,
        )
        .unwrap();
        raw_h2.flush().unwrap();
        // Drain briefly; server should handle cleanly without panicking
        let mut drain = [0u8; 256];
        let _ = raw_h2.read(&mut drain);
    }

    // Verify gRPC server is completely alive and serving after malformed Huffman frame!
    let (st_h, _, _) = grpc_call(&grpc.addr, "/grpc.health.v1.Health/Check", &[], None);
    assert_eq!(st_h, 0, "gRPC server must stay healthy after >=9 0xFF Huffman bytes");

    grpc.stop();
    let _ = fs::remove_dir_all(&dir);
}
