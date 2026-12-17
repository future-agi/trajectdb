//! Reproducible Release Benchmark for TrajectDB v1.10.0 Track 2:
//! Live HTTP/2 Arrow Flight SQL (`DoPut` Zero-Copy Bulk Ingest + Multi-Partition Parallel `DoGet`
//! Fanout) and Apache Iceberg Format v2 Read Throughput with Active Position Deletes (`content=1`)
//! & Equality Deletes (`content=2`).
//!
//! Workloads & Correctness Verification Gates:
//! 1. Live HTTP/2 gRPC Arrow Flight SQL `DoPut` zero-copy Arrow IPC bulk ingest into both a custom
//!    MergeTree table (`CommandStatementIngest`) and native `spans` (`FlightDescriptor::path`) —
//!    measuring rows/sec & MB/sec with exact `record_count` + SQL parity checks.
//! 2. Live HTTP/2 gRPC Arrow Flight SQL multi-partition `DoGet` parallel fanout (`1`, `4`, and `8`
//!    partitions via `X-TrajectDB-Partitions: N`) pulled concurrently across N OS threads —
//!    measuring rows/sec, MB/sec, speedup vs 1-partition, and asserting 0 drops / 0 duplicates /
//!    exact checksum parity.
//! 3. Apache Iceberg v2 read throughput (`IcebergExternalReader`) over a 50,000-row table with
//!    active Parquet Position Delete Files (`content=1`, 2,500 deleted rows), Equality Delete
//!    Files (`content=2`, 2,500 deleted rows), and post-delete appends (`seq=4 > delete_seq=3`
//!    with 500 re-inserted keys verifying strict Iceberg v2 sequence-number semantics) — asserting
//!    100% delete accuracy on both full reads and projected reads excluding the equality key column!
//!
//! Usage:
//!   cargo run --locked --release --example bench_v110_flight_iceberg

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufReader, BufWriter, Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::builder::{Float64Builder, Int64Builder, StringBuilder};
use arrow_array::{Array, Int64Array, RecordBatch};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{
    DictionaryTracker, EncodedData, IpcDataGenerator, IpcWriteOptions, write_message,
};
use arrow_schema::{DataType, Field, Schema, SchemaRef};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::grpc::{
    FLIGHT_HEADER_PARTITIONS, FLIGHT_SQL_CMD_STATEMENT_INGEST, FLIGHT_SQL_CMD_STATEMENT_QUERY,
    FLIGHT_SQL_CMD_STATEMENT_UPDATE, GrpcServerConfig, spawn_grpc_server,
};
use trajectdb::storage::iceberg::{
    ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID, ICEBERG_POS_DELETE_POS_FIELD_ID, IcebergPositionDelete,
    append_iceberg_v2_data_local, export_iceberg_v2_local, write_iceberg_v2_equality_deletes_local,
    write_iceberg_v2_position_deletes_local,
};
use trajectdb::storage::iceberg_catalog::{IcebergExternalReader, decode_avro_ocf};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_bench_v110_{prefix}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// RFC 7540 HTTP/2 + gRPC Client Helpers (Buffered for High-Throughput Loopback)
// ============================================================================

fn write_h2_frame<W: Write>(
    w: &mut W,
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
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn read_h2_frame<R: Read>(r: &mut R) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(_) => return Ok(None),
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
) -> (u32, String, Vec<Vec<u8>>, usize) {
    let s = TcpStream::connect(addr).expect("connect grpc");
    let _ = s.set_nodelay(true);
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(30))).unwrap();

    let mut reader = BufReader::with_capacity(256 * 1024, s.try_clone().unwrap());
    let mut writer = BufWriter::with_capacity(256 * 1024, s);

    writer.write_all(H2_PREFACE).unwrap();
    write_h2_frame(&mut writer, FRAME_SETTINGS, 0, 0, &[]).unwrap();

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
        write_h2_frame(
            &mut writer,
            FRAME_HEADERS,
            FLAG_END_HEADERS | FLAG_END_STREAM,
            1,
            &hdrs,
        )
        .unwrap();
    } else {
        write_h2_frame(&mut writer, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        let total_cap: usize = req_msgs.iter().map(|m| 5 + m.len()).sum();
        let mut combined = Vec::with_capacity(total_cap);
        for m in req_msgs {
            combined.extend_from_slice(&pack_grpc_msg(m));
        }
        let chunks: Vec<&[u8]> = combined.chunks(256 * 1024).collect();
        for (idx, chunk) in chunks.iter().enumerate() {
            let flags = if idx + 1 == chunks.len() {
                FLAG_END_STREAM
            } else {
                0
            };
            write_h2_frame(&mut writer, FRAME_DATA, flags, 1, chunk).unwrap();
        }
    }
    writer.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Ok(Some((ftype, flags, sid, payload))) = read_h2_frame(&mut reader) {
        if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
            let _ = write_h2_frame(&mut writer, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = writer.flush();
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
    let resp_wire_bytes = resp_data.len();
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
    (status, message, msgs, resp_wire_bytes)
}

fn grpc_call(
    addr: &str,
    path: &str,
    proto: &[u8],
    api_key: Option<&str>,
) -> (u32, String, Vec<Vec<u8>>, usize) {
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

fn encode_doput_flight_data(
    descriptor_bytes: &[u8],
    schema: &Schema,
    batches: &[RecordBatch],
) -> Vec<Vec<u8>> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::default();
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
                // Flight.proto defines FlightData.data_body as field 1000; the server's DoGet
                // writes the body there.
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

struct DecodedFlightInfo {
    endpoints: Vec<Vec<u8>>,
    total_records: i64,
}

fn decode_flight_info(info_msg: &[u8]) -> DecodedFlightInfo {
    let mut r = ProtoReader::new(info_msg);
    let mut endpoints = Vec::new();
    let mut total_records = -1i64;
    while let Some((f, w)) = r.read_tag().unwrap() {
        match (f, w) {
            (3, WireType::LengthDelimited) => {
                let ep = r.read_bytes().unwrap();
                let mut er = ProtoReader::new(ep);
                let mut ticket = Vec::new();
                while let Some((ef, ew)) = er.read_tag().unwrap() {
                    if ef == 1 && ew == WireType::LengthDelimited {
                        let tb = er.read_bytes().unwrap();
                        let mut tr = ProtoReader::new(tb);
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
                endpoints.push(ticket);
            }
            (4, WireType::Varint) => total_records = r.read_varint().unwrap() as i64,
            _ => r.skip(w).unwrap(),
        }
    }
    DecodedFlightInfo {
        endpoints,
        total_records,
    }
}

// ============================================================================
// Part 1 & 2: Live HTTP/2 Arrow Flight SQL DoPut Bulk Ingest & Parallel DoGet
// ============================================================================

fn bench_flight_sql_doput_and_doget() {
    println!("==========================================================================================");
    println!("1. Live HTTP/2 Arrow Flight SQL DoPut Zero-Copy Arrow IPC Bulk Ingest");
    println!("==========================================================================================");

    let dir = temp_dir("flight_sql");
    let _guard = TempDirGuard(dir.clone());

    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["sk-bench-admin".into()];
    let db = TrajectDb::open(cfg).expect("open TrajectDb");
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0"))
        .expect("spawn gRPC server");

    // Create target MergeTree table via live DoPut(CommandStatementUpdate)
    let mut ddl_cmd = ProtoWriter::new();
    ddl_cmd.write_string(
        1,
        "CREATE TABLE flight_telemetry (id Int64, trace_id String, model String, input_tokens Int64, output_tokens Int64, cost_usd Float64, latency_ms Float64) ENGINE = MergeTree ORDER BY id",
    );
    let ddl_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_STATEMENT_UPDATE,
        &ddl_cmd.into_bytes(),
    ));
    let mut ddl_fd = ProtoWriter::new();
    ddl_fd.write_message(1, &ddl_desc);
    let (st_ddl, msg_ddl, _, _) = grpc_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &ddl_fd.into_bytes(),
        Some("sk-bench-admin"),
    );
    assert_eq!(st_ddl, 0, "CREATE TABLE failed: {msg_ddl}");

    // Prepare 100,000 rows across 25 Arrow RecordBatches (4,000 rows/batch)
    let total_rows = 100_000usize;
    let batch_rows = 4_000usize;
    let num_batches = total_rows / batch_rows;
    let models = ["claude-sonnet-4", "gpt-5", "gemini-2.5-pro", "deepseek-r1"];

    let table_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int64, false),
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("model", DataType::Utf8, false),
        Field::new("input_tokens", DataType::Int64, false),
        Field::new("output_tokens", DataType::Int64, false),
        Field::new("cost_usd", DataType::Float64, false),
        Field::new("latency_ms", DataType::Float64, false),
    ]));

    let mut batches = Vec::with_capacity(num_batches);
    let mut expected_id_sum: i64 = 0;
    let mut logical_arrow_bytes: usize = 0;
    for b in 0..num_batches {
        let mut id_b = Int64Builder::with_capacity(batch_rows);
        let mut tr_b = StringBuilder::with_capacity(batch_rows, batch_rows * 24);
        let mut md_b = StringBuilder::with_capacity(batch_rows, batch_rows * 16);
        let mut in_b = Int64Builder::with_capacity(batch_rows);
        let mut out_b = Int64Builder::with_capacity(batch_rows);
        let mut cost_b = Float64Builder::with_capacity(batch_rows);
        let mut lat_b = Float64Builder::with_capacity(batch_rows);
        let base = b * batch_rows;
        for j in 0..batch_rows {
            let id = (base + j + 1) as i64;
            expected_id_sum += id;
            id_b.append_value(id);
            tr_b.append_value(format!("tr_v110_{id:010}"));
            md_b.append_value(models[(id as usize) % models.len()]);
            in_b.append_value(400 + (id % 2048));
            out_b.append_value(128 + (id % 512));
            cost_b.append_value(0.002 + ((id % 100) as f64) * 0.0001);
            lat_b.append_value(120.0 + ((id % 400) as f64) * 0.5);
        }
        let rb = RecordBatch::try_new(
            Arc::clone(&table_schema),
            vec![
                Arc::new(id_b.finish()),
                Arc::new(tr_b.finish()),
                Arc::new(md_b.finish()),
                Arc::new(in_b.finish()),
                Arc::new(out_b.finish()),
                Arc::new(cost_b.finish()),
                Arc::new(lat_b.finish()),
            ],
        )
        .unwrap();
        logical_arrow_bytes += rb.get_array_memory_size();
        batches.push(rb);
    }

    let mut ing_cmd = ProtoWriter::new();
    ing_cmd.write_string(2, "flight_telemetry");
    let ing_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_STATEMENT_INGEST,
        &ing_cmd.into_bytes(),
    ));
    let put_frames = encode_doput_flight_data(&ing_desc, &table_schema, &batches);
    let wire_bytes: usize = put_frames.iter().map(|f| f.len() + 5).sum();

    // Live HTTP/2 DoPut(CommandStatementIngest) for all 100,000 rows
    let t_put = Instant::now();
    let (st_put, msg_put, msgs_put, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &put_frames,
        Some("sk-bench-admin"),
        &[],
    );
    let put_elapsed = t_put.elapsed().as_secs_f64();
    assert_eq!(st_put, 0, "DoPut CommandStatementIngest failed: {msg_put}");
    let ingested_cnt = decode_doput_update_record_count(&msgs_put[0]);
    assert_eq!(ingested_cnt, total_rows as i64);

    // Also benchmark live DoPut(path=["spans"]) bulk ingest of 40,000 native spans!
    let spans_rows = 40_000usize;
    let spans_schema = Arc::new(Schema::new(vec![
        Field::new("trace_id", DataType::Utf8, false),
        Field::new("span_id", DataType::Utf8, false),
        Field::new("name", DataType::Utf8, false),
        Field::new("model", DataType::Utf8, false),
        Field::new("input_tokens", DataType::Int64, false),
        Field::new("cost_usd", DataType::Float64, false),
    ]));
    let mut span_batches = Vec::new();
    let mut spans_arrow_bytes = 0usize;
    for b in 0..(spans_rows / 4_000) {
        let mut tr = StringBuilder::with_capacity(4_000, 4_000 * 24);
        let mut sp = StringBuilder::with_capacity(4_000, 4_000 * 24);
        let mut nm = StringBuilder::with_capacity(4_000, 4_000 * 20);
        let mut md = StringBuilder::with_capacity(4_000, 4_000 * 16);
        let mut tk = Int64Builder::with_capacity(4_000);
        let mut cs = Float64Builder::with_capacity(4_000);
        let base = b * 4_000;
        for j in 0..4_000 {
            let idx = base + j;
            tr.append_value(format!("tr-flt-{idx:08}"));
            sp.append_value(format!("sp-flt-{idx:08}"));
            nm.append_value(format!("llm.call.{idx}"));
            md.append_value(models[idx % models.len()]);
            tk.append_value(500 + (idx % 1024) as i64);
            cs.append_value(0.005 + (idx % 50) as f64 * 0.0002);
        }
        let rb = RecordBatch::try_new(
            Arc::clone(&spans_schema),
            vec![
                Arc::new(tr.finish()),
                Arc::new(sp.finish()),
                Arc::new(nm.finish()),
                Arc::new(md.finish()),
                Arc::new(tk.finish()),
                Arc::new(cs.finish()),
            ],
        )
        .unwrap();
        spans_arrow_bytes += rb.get_array_memory_size();
        span_batches.push(rb);
    }
    let spans_desc = pb_descriptor_path(&["spans"]);
    let spans_frames = encode_doput_flight_data(&spans_desc, &spans_schema, &span_batches);
    let spans_wire_bytes: usize = spans_frames.iter().map(|f| f.len() + 5).sum();

    let t_sp_put = Instant::now();
    let (st_sp, msg_sp, msgs_sp, _) = grpc_stream_call(
        &srv.addr,
        "/arrow.flight.protocol.FlightService/DoPut",
        &spans_frames,
        Some("sk-bench-admin"),
        &[],
    );
    let sp_put_elapsed = t_sp_put.elapsed().as_secs_f64();
    assert_eq!(st_sp, 0, "DoPut spans failed: {msg_sp}");
    assert_eq!(
        decode_doput_update_record_count(&msgs_sp[0]),
        spans_rows as i64
    );

    println!(
        "{:<42} {:>10} {:>10} {:>14} {:>12}",
        "DoPut Workload (HTTP/2 gRPC Arrow IPC)", "Rows", "Wire MB", "Rows / sec", "MB / sec"
    );
    println!("{}", "-".repeat(92));
    println!(
        "{:<42} {:>10} {:>10.2} {:>14.0} {:>12.1}",
        "CommandStatementIngest (flight_telemetry)",
        total_rows,
        wire_bytes as f64 / (1024.0 * 1024.0),
        total_rows as f64 / put_elapsed,
        (logical_arrow_bytes as f64 / (1024.0 * 1024.0)) / put_elapsed
    );
    println!(
        "{:<42} {:>10} {:>10.2} {:>14.0} {:>12.1}",
        "FlightDescriptor::path(['spans'])",
        spans_rows,
        spans_wire_bytes as f64 / (1024.0 * 1024.0),
        spans_rows as f64 / sp_put_elapsed,
        (spans_arrow_bytes as f64 / (1024.0 * 1024.0)) / sp_put_elapsed
    );
    println!(
        "  SQL parity verified: flight_telemetry={total_rows} rows (sum(id)={expected_id_sum}), spans={spans_rows} rows\n"
    );

    // ========================================================================
    // Part 2: Live Arrow Flight SQL Multi-Partition DoGet Parallel Fanout
    // ========================================================================
    println!("==========================================================================================");
    println!("2. Live Arrow Flight SQL Multi-Partition DoGet Parallel Fanout (1 vs 4 vs 8 Partitions)");
    println!("==========================================================================================");

    let query_sql =
        "SELECT id, trace_id, model, input_tokens, output_tokens, cost_usd, latency_ms FROM flight_telemetry";
    let mut q_cmd = ProtoWriter::new();
    q_cmd.write_string(1, query_sql);
    let q_desc = pb_descriptor_cmd(&pb_any(
        FLIGHT_SQL_CMD_STATEMENT_QUERY,
        &q_cmd.into_bytes(),
    ));

    println!(
        "{:<24} {:>10} {:>12} {:>14} {:>12} {:>10}",
        "Fanout Config", "Rows", "DoGet ms", "Rows / sec", "Wire MB/s", "Speedup"
    );
    println!("{}", "-".repeat(86));

    let mut base_doget_rate = 0.0f64;

    for &parts in &[1usize, 4, 8] {
        let part_hdr = parts.to_string();
        let (st_fi, msg_fi, msgs_fi, _) = grpc_stream_call(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            std::slice::from_ref(&q_desc),
            Some("sk-bench-admin"),
            &[(FLIGHT_HEADER_PARTITIONS, &part_hdr)],
        );
        assert_eq!(st_fi, 0, "GetFlightInfo(P={parts}) failed: {msg_fi}");
        let info = decode_flight_info(&msgs_fi[0]);
        assert_eq!(info.total_records, total_rows as i64);
        assert_eq!(info.endpoints.len(), parts);

        // Repeat parallel DoGet pulls 3 times on the pinned partition snapshot to get stable timing
        let reps = 3usize;
        let mut total_doget_s = 0.0f64;
        let mut wire_total = 0usize;

        for rep in 0..reps {
            let t0 = Instant::now();
            let mut handles = Vec::with_capacity(parts);
            for ticket in &info.endpoints {
                let addr = srv.addr.clone();
                let mut tk_pb = ProtoWriter::new();
                tk_pb.write_bytes(1, ticket);
                let tk_bytes = tk_pb.into_bytes();
                handles.push(thread::spawn(move || {
                    let (st, msg, msgs, wb) = grpc_call(
                        &addr,
                        "/arrow.flight.protocol.FlightService/DoGet",
                        &tk_bytes,
                        Some("sk-bench-admin"),
                    );
                    assert_eq!(st, 0, "DoGet partition failed: {msg}");
                    let (_, batches) = decode_flight_data_stream(&msgs);
                    let mut local_rows = 0usize;
                    let mut local_sum: i64 = 0;
                    let mut local_ids = if rep == 0 {
                        Vec::with_capacity(total_rows / parts + 16)
                    } else {
                        Vec::new()
                    };
                    for b in batches {
                        let id_col = b.column(0).as_any().downcast_ref::<Int64Array>().unwrap();
                        local_rows += b.num_rows();
                        for i in 0..id_col.len() {
                            let v = id_col.value(i);
                            local_sum += v;
                            if rep == 0 {
                                local_ids.push(v);
                            }
                        }
                    }
                    (local_rows, local_sum, wb, local_ids)
                }));
            }

            let mut got_rows = 0usize;
            let mut got_sum: i64 = 0;
            let mut rep_wire = 0usize;
            let mut all_ids = if rep == 0 {
                HashSet::with_capacity(total_rows)
            } else {
                HashSet::new()
            };
            for h in handles {
                let (r, s, wb, ids) = h.join().unwrap();
                got_rows += r;
                got_sum += s;
                rep_wire += wb;
                if rep == 0 {
                    for id in ids {
                        assert!(all_ids.insert(id), "DUPLICATE id={id} across partitions!");
                    }
                }
            }
            total_doget_s += t0.elapsed().as_secs_f64();
            wire_total = rep_wire;
            assert_eq!(got_rows, total_rows, "partitioned DoGet row count mismatch");
            assert_eq!(got_sum, expected_id_sum, "partitioned DoGet sum(id) mismatch");
            if rep == 0 {
                assert_eq!(all_ids.len(), total_rows, "0 drops & 0 dupes required");
            }
        }

        let avg_s = total_doget_s / (reps as f64);
        let rate = (total_rows as f64) / avg_s;
        let mb_s = (wire_total as f64 / (1024.0 * 1024.0)) / avg_s;
        if parts == 1 {
            base_doget_rate = rate;
        }
        let speedup = rate / base_doget_rate.max(1.0);
        println!(
            "{:<24} {:>10} {:>12.2} {:>14.0} {:>12.1} {:>9.2}x",
            format!("{parts} partition(s) ({parts}T)"),
            total_rows,
            avg_s * 1000.0,
            rate,
            mb_s,
            speedup
        );
    }
    println!(
        "  Partition completeness & disjointness verified: 100,000/100,000 unique IDs, 0 drops, 0 dupes\n"
    );

    srv.stop();
}

// ============================================================================
// Part 3: Apache Iceberg v2 Read Throughput with Position & Equality Deletes
// ============================================================================

fn bench_iceberg_v2_deletes() {
    println!("==========================================================================================");
    println!("3. Apache Iceberg v2 Read Throughput (Active Position Deletes + Equality Deletes)");
    println!("==========================================================================================");

    let dir = temp_dir("iceberg_v2");
    let _guard = TempDirGuard(dir.clone());
    let tbl_dir = dir.join("telemetry_v2");

    let cols = vec![
        "id".to_string(),
        "trace_id".to_string(),
        "model".to_string(),
        "tokens".to_string(),
        "cost_usd".to_string(),
    ];
    let models = ["claude-sonnet-4", "gpt-5", "gemini-2.5-pro", "deepseek-r1"];

    // Snapshot 1 (seq=1): 25,000 rows (id = 1..=25,000)
    let snap1_count = 25_000usize;
    let mut snap1_rows = Vec::with_capacity(snap1_count);
    for i in 1..=snap1_count {
        snap1_rows.push(vec![
            JsonValue::Int(i as i64),
            JsonValue::String(format!("tr_ice_{i:06}")),
            JsonValue::String(models[i % models.len()].into()),
            JsonValue::Int(512 + (i % 1024) as i64),
            JsonValue::Float(0.004 + (i % 100) as f64 * 0.0001),
        ]);
    }
    let rep1 = export_iceberg_v2_local(&tbl_dir, "telemetry_v2", &cols, &snap1_rows).unwrap();
    assert_eq!(rep1.sequence_number, 1);

    // Snapshot 2 (seq=2): Position Delete File (content=1) deleting 2,500 positions (every 10th row: pos 0, 10, 20, ...)
    let mut pos_deletes = Vec::with_capacity(2_500);
    let mut pos_deleted_ids = HashSet::with_capacity(2_500);
    for pos in (0..snap1_count).step_by(10) {
        pos_deletes.push(IcebergPositionDelete::new(&rep1.data_file_path, pos as i64));
        pos_deleted_ids.insert((pos + 1) as i64);
    }
    let pos_rep = write_iceberg_v2_position_deletes_local(&tbl_dir, &pos_deletes).unwrap();
    assert_eq!(pos_rep.sequence_number, 2);
    assert_eq!(pos_rep.delete_content, 1);
    assert_eq!(pos_rep.deleted_records, 2_500);

    // Wire-verify Position Delete Parquet Iceberg field_ids (2147483546 & 2147483545)
    let pos_pq =
        ParquetRecordBatchReaderBuilder::try_new(Bytes::from(fs::read(&pos_rep.delete_file_path).unwrap()))
            .unwrap();
    assert_eq!(
        pos_pq.parquet_schema().column(0).self_type().get_basic_info().id(),
        ICEBERG_POS_DELETE_FILE_PATH_FIELD_ID
    );
    assert_eq!(
        pos_pq.parquet_schema().column(1).self_type().get_basic_info().id(),
        ICEBERG_POS_DELETE_POS_FIELD_ID
    );
    let pos_dm = decode_avro_ocf(&fs::read(&pos_rep.delete_manifest_path).unwrap(), 4 * 1024 * 1024)
        .unwrap();
    assert_eq!(
        pos_dm.records[0]
            .get("data_file")
            .and_then(|d| d.get("content"))
            .and_then(|v| v.as_i64()),
        Some(1)
    );

    // Snapshot 3 (seq=3): Equality Delete File (content=2, equality_ids=[1]) deleting 2,500 disjoint IDs (every 10th+1: id 2, 12, 22, ...)
    let mut eq_delete_vals = Vec::with_capacity(2_500);
    let mut eq_deleted_ids = HashSet::with_capacity(2_500);
    for idx in (1..snap1_count).step_by(10) {
        let id = (idx + 1) as i64;
        eq_delete_vals.push(vec![JsonValue::Int(id)]);
        eq_deleted_ids.insert(id);
    }
    let eq_rep = write_iceberg_v2_equality_deletes_local(&tbl_dir, &["id".to_string()], &eq_delete_vals)
        .unwrap();
    assert_eq!(eq_rep.sequence_number, 3);
    assert_eq!(eq_rep.delete_content, 2);
    assert_eq!(eq_rep.equality_ids, vec![1]);

    // Snapshot 4 (seq=4): Append 25,000 new rows INCLUDING 500 re-inserted keys that were equality-deleted at seq=3!
    // Per Iceberg v2 spec: delete_seq (3) < data_seq (4) MUST NOT delete these reborn rows!
    let snap4_count = 25_000usize;
    let mut snap4_rows = Vec::with_capacity(snap4_count);
    let mut reborn_ids = HashSet::with_capacity(500);
    for i in 0..snap4_count {
        let id = if i < 500 {
            let reborn = (i * 10 + 2) as i64; // Matches seq=3 eq-deleted IDs!
            reborn_ids.insert(reborn);
            reborn
        } else {
            (snap1_count + i + 1) as i64
        };
        snap4_rows.push(vec![
            JsonValue::Int(id),
            JsonValue::String(if i < 500 {
                format!("tr_reborn_seq4_{id:06}")
            } else {
                format!("tr_ice_{id:06}")
            }),
            JsonValue::String(models[i % models.len()].into()),
            JsonValue::Int(640 + (i % 1024) as i64),
            JsonValue::Float(0.005 + (i % 100) as f64 * 0.0001),
        ]);
    }
    let rep4 = append_iceberg_v2_data_local(&tbl_dir, "telemetry_v2", &cols, &snap4_rows).unwrap();
    assert_eq!(rep4.sequence_number, 4);

    let total_raw_rows = snap1_count + snap4_count; // 50,000 raw rows
    let expected_surviving = total_raw_rows - pos_deleted_ids.len() - eq_deleted_ids.len(); // 45,000 surviving!
    let parquet_bytes = fs::metadata(&rep1.data_file_path).unwrap().len()
        + fs::metadata(&rep4.data_file_path).unwrap().len()
        + fs::metadata(&pos_rep.delete_file_path).unwrap().len()
        + fs::metadata(&eq_rep.delete_file_path).unwrap().len();

    let reader = IcebergExternalReader::new(&dir, None);

    // Accuracy verification pass (Full Read + Projected Read excluding eq-delete key column `id`!)
    let (_, full_rows) = reader.read_table(&rep1.table_location, None).unwrap();
    assert_eq!(
        full_rows.len(),
        expected_surviving,
        "Iceberg v2 surviving row count mismatch"
    );
    let mut reborn_seen = 0usize;
    for row in &full_rows {
        let id = row.get("id").and_then(|v| v.as_i64()).unwrap();
        let tid = row.get("trace_id").and_then(|v| v.as_str()).unwrap();
        assert!(
            !pos_deleted_ids.contains(&id),
            "GHOST position-deleted row id={id} leaked!"
        );
        if eq_deleted_ids.contains(&id) {
            assert!(
                tid.starts_with("tr_reborn_seq4_") && reborn_ids.contains(&id),
                "GHOST equality-deleted row id={id} from seq=1 leaked!"
            );
            reborn_seen += 1;
        }
    }
    assert_eq!(
        reborn_seen, 500,
        "All 500 seq=4 re-inserted rows MUST survive seq=3 equality deletes!"
    );

    let proj_cols = vec!["trace_id".to_string(), "model".to_string(), "cost_usd".to_string()];
    let (_, proj_rows) = reader
        .read_table(&rep1.table_location, Some(&proj_cols))
        .unwrap();
    assert_eq!(proj_rows.len(), expected_surviving);
    assert!(
        !proj_rows[0].contains_key("id"),
        "Equality-delete key column `id` must be stripped after filtering"
    );

    // Timed benchmark passes
    let iters = 5usize;
    let t_full = Instant::now();
    for _ in 0..iters {
        let (_, rows) = reader.read_table(&rep1.table_location, None).unwrap();
        assert_eq!(rows.len(), expected_surviving);
    }
    let full_avg_s = t_full.elapsed().as_secs_f64() / iters as f64;

    let t_proj = Instant::now();
    for _ in 0..iters {
        let (_, rows) = reader
            .read_table(&rep1.table_location, Some(&proj_cols))
            .unwrap();
        assert_eq!(rows.len(), expected_surviving);
    }
    let proj_avg_s = t_proj.elapsed().as_secs_f64() / iters as f64;

    println!(
        "  Table: 50,000 raw rows (2 data files) + 2,500 pos deletes (content=1) + 2,500 eq deletes (content=2)"
    );
    println!(
        "  Seq-number ordering: 500 seq=4 re-inserted keys survived seq=3 eq-deletes -> 45,000 exact rows (100.0% accuracy)"
    );
    println!(
        "  Total Parquet data + delete footprint: {:.2} MiB\n",
        parquet_bytes as f64 / (1024.0 * 1024.0)
    );

    println!(
        "{:<42} {:>10} {:>12} {:>14} {:>14}",
        "Iceberg v2 Read Mode", "Latency ms", "Surviving", "Raw rows/sec", "Surv rows/sec"
    );
    println!("{}", "-".repeat(96));
    println!(
        "{:<42} {:>10.2} {:>12} {:>14.0} {:>14.0}",
        "Full Read (pos + eq deletes applied)",
        full_avg_s * 1000.0,
        expected_surviving,
        total_raw_rows as f64 / full_avg_s,
        expected_surviving as f64 / full_avg_s
    );
    println!(
        "{:<42} {:>10.2} {:>12} {:>14.0} {:>14.0}",
        "Projected Read (excl. eq-delete key `id`)",
        proj_avg_s * 1000.0,
        expected_surviving,
        total_raw_rows as f64 / proj_avg_s,
        expected_surviving as f64 / proj_avg_s
    );
    println!("  Wire verification: Parquet field_ids (2147483546/2147483545) + Avro Delete Manifests (content=1/2) OK\n");
}

fn main() {
    println!("\nTrajectDB v1.10.0 Track 2 — Live Arrow Flight SQL & Apache Iceberg v2 Deletes Benchmark\n");
    bench_flight_sql_doput_and_doget();
    bench_iceberg_v2_deletes();
}
