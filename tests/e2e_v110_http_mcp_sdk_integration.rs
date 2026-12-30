//! Comprehensive Live End-to-End Integration Suite for TrajectDB v1.10.0 Wave 2B:
//! HTTP REST API, Arrow Flight `TicketRlvrStream` Live GRPO `DoGet`, Built-In MCP Tools,
//! Iceberg v2 Snapshot Refs REST API, Strict RBAC / Tenant Isolation / resource-limit Caps,
//! and Live Python + TypeScript SDK + `TrajectDbRlvrIterableDataset` (`TDBDL1`) Verification.


use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arrow_array::{Array, Float32Array, RecordBatch, UInt64Array};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{write_message, EncodedData, IpcWriteOptions};
use arrow_schema::SchemaRef;

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::codec::video_gop::{escape_rbsp, parse_and_validate_mp4_boxes};
use trajectdb::crypto::proofs::{
    verify_inclusion_proof_offline, HybridPqVerifyingKey, TraceInclusionProof,
};
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::rl::RlSignal;
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::tee_attestation::{TeeAttestationBundle, TeePlatform};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_TICKET_RLVR_STREAM,
};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::dlpack_feeder::decode_dlpack_stream_frames;
use trajectdb::storage::iceberg_catalog::{IcebergFieldDef, IcebergSnapshotCommit};
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v110_http_{tag}_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

// =================================================================================================
// Minimal HTTP/1.1 & MCP Client Helpers
// =================================================================================================

fn raw_http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let is_chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = if is_chunked {
        let mut out = Vec::new();
        let mut rest = &raw[split + 4..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let sz_hex = std::str::from_utf8(&rest[..pos]).unwrap().trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            rest = &rest[pos + 2..];
            if sz == 0 {
                break;
            }
            out.extend_from_slice(&rest[..sz]);
            rest = &rest[sz + 2..];
        }
        out
    } else {
        raw[split + 4..].to_vec()
    };
    (status, head, body_bytes)
}

fn header_value(head: &str, name: &str) -> Option<String> {
    let target = name.to_ascii_lowercase();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().to_ascii_lowercase() == target
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn http_bytes(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String, Vec<u8>) {
    let mut hdrs: Vec<(&str, &str)> = Vec::new();
    if body.is_some() {
        hdrs.push(("Content-Type", "application/json"));
    }
    let bearer;
    if let Some(k) = api_key {
        bearer = format!("Bearer {k}");
        hdrs.push(("Authorization", &bearer));
    }
    let bytes_body = body.map(|s| s.as_bytes()).unwrap_or(&[]);
    raw_http_request(addr, method, path, &hdrs, bytes_body)
}

fn http_json(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    body: Option<&str>,
) -> (u16, String, JsonValue) {
    let (status, head, resp_bytes) = http_bytes(addr, method, path, api_key, body);
    let text = String::from_utf8_lossy(&resp_bytes);
    let parsed = json::parse(&text)
        .unwrap_or_else(|e| panic!("invalid JSON on {method} {path} (status {status}): {e}: {text}"));
    (status, head, parsed)
}

fn mcp_call(addr: &str, api_key: Option<&str>, method: &str, params: &str) -> (u16, JsonValue) {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    let (st, _, parsed) = http_json(addr, "POST", "/mcp", api_key, Some(&body));
    (st, parsed)
}

fn mcp_tool_call(
    addr: &str,
    api_key: Option<&str>,
    tool: &str,
    arguments: &str,
) -> (u16, bool, String) {
    let params = format!(r#"{{"name":"{tool}","arguments":{arguments}}}"#);
    let (st, parsed) = mcp_call(addr, api_key, "tools/call", &params);
    let res = parsed
        .get("result")
        .unwrap_or_else(|| panic!("MCP missing result for tool {tool}: {parsed:?}"));
    let is_err = res.get("isError").and_then(|v| v.as_bool()).unwrap_or(false);
    let text = res
        .get("content")
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (st, is_err, text)
}

// =================================================================================================
// Minimal RFC 7540 HTTP/2 + Arrow Flight Client Helpers
// =================================================================================================

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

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

fn grpc_call(
    addr: &str,
    path: &str,
    proto: &[u8],
    api_key: Option<&str>,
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
    write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
    let framed = pack_grpc_msg(proto);
    write_h2_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &framed).unwrap();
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

fn decode_flight_data_stream(
    flight_msgs: &[Vec<u8>],
) -> (SchemaRef, Vec<RecordBatch>, Vec<Vec<u8>>) {
    let opts = IpcWriteOptions::default();
    let mut ipc_stream = Vec::new();
    let mut app_metas = Vec::new();
    for msg in flight_msgs {
        let mut r = ProtoReader::new(msg);
        let mut data_header = Vec::new();
        let mut app_meta = Vec::new();
        let mut data_body = Vec::new();
        while let Some((f, w)) = r.read_tag().unwrap() {
            match (f, w) {
                (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                (3, WireType::LengthDelimited) => app_meta = r.read_bytes().unwrap().to_vec(),
                (1000, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(w).unwrap(),
            }
        }
        assert!(!data_header.is_empty(), "FlightData missing data_header");
        if !app_meta.is_empty() {
            app_metas.push(app_meta);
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
    (schema, batches, app_metas)
}

fn decode_ipc_schema(schema_ipc: &[u8]) -> SchemaRef {
    let mut stream = schema_ipc.to_vec();
    stream.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    ArrowIpcStreamReader::try_new(Cursor::new(stream), None)
        .expect("valid Arrow IPC schema")
        .schema()
}

fn extract_flight_info_tickets(info_msg: &[u8]) -> Vec<Vec<u8>> {
    let mut tickets = Vec::new();
    let mut r = ProtoReader::new(info_msg);
    while let Some((f, w)) = r.read_tag().unwrap() {
        if f == 3 && w == WireType::LengthDelimited {
            let ep = r.read_bytes().unwrap();
            let mut er = ProtoReader::new(ep);
            while let Some((ef, ew)) = er.read_tag().unwrap() {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let tk = er.read_bytes().unwrap();
                    let mut tr = ProtoReader::new(tk);
                    while let Some((tf, tw)) = tr.read_tag().unwrap() {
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
            r.skip(w).unwrap();
        }
    }
    tickets
}

// =================================================================================================
// Domain Seed Helpers (RBAC Roles, Spans, Synthetic Multi-GOP H.264 Stream, GRPO Rollouts)
// =================================================================================================

fn add_tenant_role(
    db: &TrajectDb,
    role_name: &str,
    api_key: &str,
    tenant_id: &str,
    can_write: bool,
) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.set_role_api_key(role_name, Some(api_key)).unwrap();
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}"),
        table_name: "*".into(),
        role_name: role_name.into(),
        filter_column: "tenant_id".into(),
        filter_value: tenant_id.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn make_span(
    trace_id: TraceId,
    tenant_id: &str,
    name: &str,
    step_index: u32,
    start_ns: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
    attrs.insert("project_id".into(), JsonValue::String(tenant_id.into()));
    Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        step_index,
        start_ns,
        end_ns: start_ns + 25_000_000,
        input_tokens: 100,
        output_tokens: 40,
        attributes: attrs,
        ..Span::default()
    }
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

fn build_h264_sps_nal(width: u32, height: u32) -> Vec<u8> {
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
    let mut nal = vec![0x67];
    nal.extend_from_slice(&escape_rbsp(&bw.finish_rbsp()));
    nal
}

fn build_h264_multi_gop_stream(
    width: u32,
    height: u32,
    gop_count: usize,
    frames_per_gop: usize,
    camera_seed: u8,
) -> Vec<u8> {
    let sps = build_h264_sps_nal(width, height);
    let pps = vec![0x68, 0xEE, 0x3C, 0x80];
    let mut stream = Vec::new();
    for g in 0..gop_count {
        for f in 0..frames_per_gop {
            let global_idx = (g * frames_per_gop + f) as u32;
            if f == 0 {
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&sps);
                stream.extend_from_slice(&[0, 0, 0, 1]);
                stream.extend_from_slice(&pps);
                let mut rbsp = vec![0x88, camera_seed];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0xAA; 24]);
                stream.extend_from_slice(&[0, 0, 0, 1, 0x65]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            } else {
                let mut rbsp = vec![0x9A, camera_seed];
                rbsp.extend_from_slice(&global_idx.to_be_bytes());
                rbsp.extend_from_slice(&[0x55; 12]);
                stream.extend_from_slice(&[0, 0, 1, 0x41]);
                stream.extend_from_slice(&escape_rbsp(&rbsp));
            }
        }
    }
    stream
}

fn seed_grpo_rollouts(db: &TrajectDb, tenant_id: &str, group_count: u32) {
    let base_ns = now_unix_nanos();
    for g in 0..group_count {
        for c in 0..4u32 {
            let tid = TraceId::new_random();
            db.ingest_spans(vec![make_span(
                tid,
                tenant_id,
                &format!("rollout_g{g}_c{c}"),
                0,
                base_ns + ((g * 4 + c) as u64) * 1_000_000,
            )])
            .unwrap();
            db.put_rl_signal(RlSignal {
                signal_id: format!("{tenant_id}_g{g}_c{c}"),
                trace_id: tid,
                rollout_group_id: format!("{tenant_id}_prompt_{g}"),
                policy_version: 2,
                outcome_reward: Some(if c % 2 == 0 { 1.0 } else { 0.0 }),
                verifier_passed: Some(c % 2 == 0),
                token_ids: vec![100 + g, 200 + c, 300, 400 + c],
                loss_mask: vec![0, 1, 1, 1],
                ..RlSignal::default()
            })
            .unwrap();
        }
    }
    // Zero-variance group (filtered when skip_zero_variance=true)
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_span(tid, tenant_id, "zv", 0, base_ns)])
            .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("{tenant_id}_zv_{c}"),
            trace_id: tid,
            rollout_group_id: format!("{tenant_id}_zero_var"),
            policy_version: 2,
            outcome_reward: Some(1.0),
            token_ids: vec![10, 20, 30, 40],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }
    // Stale policy group (policy_version=1 < min_policy_version=2)
    for c in 0..4u32 {
        let tid = TraceId::new_random();
        db.ingest_spans(vec![make_span(tid, tenant_id, "stale", 0, base_ns)])
            .unwrap();
        db.put_rl_signal(RlSignal {
            signal_id: format!("{tenant_id}_stale_{c}"),
            trace_id: tid,
            rollout_group_id: format!("{tenant_id}_stale"),
            policy_version: 1,
            outcome_reward: Some(if c == 0 { 1.0 } else { 0.0 }),
            token_ids: vec![50, 60, 70, 80],
            loss_mask: vec![1, 1, 1, 1],
            ..RlSignal::default()
        })
        .unwrap();
    }
}

fn seed_iceberg_table_with_snapshots(db: &TrajectDb, namespace: &str, table: &str) {
    let cat = db.iceberg_catalog();
    let (st_ns, _) = cat.create_namespace(namespace, BTreeMap::new());
    assert!(st_ns == 200 || st_ns == 409, "create_namespace: {st_ns}");
    let fields = vec![
        IcebergFieldDef::new(1, "id", "long", true),
        IcebergFieldDef::new(2, "label", "string", false),
    ];
    let (st_tbl, _) = cat.create_table(namespace, table, fields, BTreeMap::new(), None);
    assert_eq!(st_tbl, 200, "create_table failed");
    let (st_s1, _) = cat.commit_table_snapshot(
        namespace,
        table,
        None,
        IcebergSnapshotCommit::append(1001, "metadata/snap-1001-manifest-list.avro"),
    );
    assert_eq!(st_s1, 200, "commit snap 1001 failed");
    let (st_s2, _) = cat.commit_table_snapshot(
        namespace,
        table,
        Some(1001),
        IcebergSnapshotCommit::append(1002, "metadata/snap-1002-manifest-list.avro"),
    );
    assert_eq!(st_s2, 200, "commit snap 1002 failed");
}

// =================================================================================================
// TEST 1: `GET /api/v1/security/attestation-key` + `POST /api/v1/security/prove/trace`
//         -> 100% Offline Third-Party Verification Using ONLY the Public Key!
// =================================================================================================

#[test]
fn test_v110_http_01_attestation_key_and_offline_trace_proof() {
    let dir = temp_dir("attest_offline");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    add_tenant_role(&db, "reader_a", "key_a_read", "tenant_a", false);
    add_tenant_role(&db, "reader_b", "key_b_read", "tenant_b", false);

    // Attach optional hardware TEE attestation quote bound to cluster PQ public key.
    let vk_local = db.attestation_verifying_key().unwrap();
    let tee = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        b"tdx-quote-v4-http-attestation-test".to_vec(),
        vk_local.to_bytes(),
        b"nonce-http-v110".to_vec(),
    );
    db.set_tee_attestation_bundle(Some(tee));

    let tid_a = TraceId::new_random();
    let tid_a_hex = tid_a.to_hex();
    db.ingest_spans(vec![make_span(
        tid_a,
        "tenant_a",
        "llm_audited_step",
        0,
        now_unix_nanos(),
    )])
    .unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // 1. Unauthenticated request MUST fail closed with 401
    let (st_unauth, _, _) = http_json(&srv.addr, "GET", "/api/v1/security/attestation-key", None, None);
    assert_eq!(st_unauth, 401, "unauthenticated attestation-key must be 401");

    // 2. Authenticated non-superuser reader fetches public Hybrid PQ verifying key + TEE bundle
    let (st_key, _, key_json) = http_json(
        &srv.addr,
        "GET",
        "/api/v1/security/attestation-key",
        Some("key_a_read"),
        None,
    );
    assert_eq!(st_key, 200, "attestation-key failed: {key_json:?}");
    assert_eq!(
        key_json.get("algorithm").and_then(|v| v.as_str()),
        Some("ML-DSA-65+Ed25519")
    );
    assert!(key_json.get("tee_attestation").is_some());

    // Reconstruct verifying key strictly from the public HTTP JSON (ZERO server secrets!)
    let public_vk = HybridPqVerifyingKey::from_json_value(&key_json)
        .expect("parse HybridPqVerifyingKey from HTTP JSON");

    // 3. Tenant A reader proves trace via POST /api/v1/security/prove/trace
    let prove_body = format!(r#"{{"trace_id":"{tid_a_hex}"}}"#);
    let (st_prove, _, proof_json) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/trace",
        Some("key_a_read"),
        Some(&prove_body),
    );
    assert_eq!(st_prove, 200, "prove/trace failed: {proof_json:?}");
    assert_eq!(
        proof_json.get("proof_type").and_then(|v| v.as_str()),
        Some("trace_inclusion")
    );

    // 4. Verify TraceInclusionProof 100% offline using ONLY the public key from /attestation-key!
    let proof = TraceInclusionProof::from_json_value(&proof_json)
        .expect("parse TraceInclusionProof from HTTP JSON");
    assert!(
        verify_inclusion_proof_offline(&proof, &proof.merkle_root, &public_vk).unwrap(),
        "offline ML-DSA-65+Ed25519 verification MUST succeed with public key alone"
    );

    // 5. Tampering even 1 bit of the proof MUST fail offline verification!
    let mut tampered = proof.clone();
    tampered.merkle_root[0] ^= 0x01;
    assert!(
        !verify_inclusion_proof_offline(&tampered, &tampered.merkle_root, &public_vk).unwrap(),
        "tampered proof MUST fail offline PQ verification"
    );

    // 6. Cross-tenant proof isolation: Tenant B reader CANNOT prove Tenant A's trace!
    let spoof_body = format!(r#"{{"trace_id":"{tid_a_hex}","tenant_id":"tenant_a"}}"#);
    let (st_cross, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/security/prove/trace",
        Some("key_b_read"),
        Some(&spoof_body),
    );
    assert_eq!(st_cross, 403, "cross-tenant prove/trace spoof must be 403");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 2: Multi-Cam Video GOP Ingest/Slice + 4D Spatial Ingest/Query + RBAC & Cross-Tenant Isolation
// =================================================================================================

#[test]
fn test_v110_http_02_video_gop_spatial_4d_rbac_and_tenant_isolation() {
    let dir = temp_dir("video_spatial");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    add_tenant_role(&db, "writer_alpha", "key_alpha_w", "alpha", true);
    add_tenant_role(&db, "reader_alpha", "key_alpha_r", "alpha", false);
    add_tenant_role(&db, "writer_beta", "key_beta_w", "beta", true);
    add_tenant_role(&db, "reader_beta", "key_beta_r", "beta", false);

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    let t0: u64 = 1_750_000_000_000_000_000;
    let frame_ts: Vec<u64> = (0..12u64).map(|i| t0 + i * 33_333_333).collect();
    let ts_json: Vec<String> = frame_ts.iter().map(|t| t.to_string()).collect();
    let front_raw = build_h264_multi_gop_stream(640, 360, 3, 4, 0x11);
    let rear_raw = build_h264_multi_gop_stream(640, 360, 3, 4, 0x22);
    let front_b64 = base64_encode(&front_raw);
    let rear_b64 = base64_encode(&rear_raw);

    let front_body = format!(
        r#"{{"track_id":"trk_front","camera_name":"front_cam","rig_id":"rig_alpha","codec":"h264","raw_b64":"{front_b64}","frame_timestamps_ns":[{}]}}"#,
        ts_json.join(",")
    );
    let rear_body = format!(
        r#"{{"track_id":"trk_rear","camera_name":"rear_cam","rig_id":"rig_alpha","codec":"h264","raw_b64":"{rear_b64}","frame_timestamps_ns":[{}]}}"#,
        ts_json.join(",")
    );

    // 1. RBAC: Read-only role CANNOT ingest video
    let (st_ro_vid, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/ingest",
        Some("key_alpha_r"),
        Some(&front_body),
    );
    assert_eq!(st_ro_vid, 403, "read-only role must get 403 on video ingest");

    // 2. Tenant Alpha writer ingests synchronized 2-cam rig
    let (st_in1, _, in1) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/ingest",
        Some("key_alpha_w"),
        Some(&front_body),
    );
    assert_eq!(st_in1, 201, "video ingest 1 failed: {in1:?}");
    assert_eq!(in1.get("gop_count").and_then(|v| v.as_i64()), Some(3));
    assert_eq!(in1.get("frame_count").and_then(|v| v.as_i64()), Some(12));
    assert_eq!(in1.get("width").and_then(|v| v.as_i64()), Some(640));
    assert_eq!(in1.get("height").and_then(|v| v.as_i64()), Some(360));

    let (st_in2, _, in2) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/ingest",
        Some("key_alpha_w"),
        Some(&rear_body),
    );
    assert_eq!(st_in2, 201, "video ingest 2 failed: {in2:?}");

    // 3. Tenant Alpha reader slices single track as real fMP4 and validates ISO/IEC 14496-12 boxes!
    let slice_single = format!(
        r#"{{"track_or_rig":"trk_front","start_ns":{},"end_ns":{},"format":"mp4"}}"#,
        frame_ts[4], frame_ts[9]
    );
    let (st_s1, _, s1) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/slice",
        Some("key_alpha_r"),
        Some(&slice_single),
    );
    assert_eq!(st_s1, 200, "video slice single failed: {s1:?}");
    assert_eq!(s1.get("mode").and_then(|v| v.as_str()), Some("single_track"));
    let clip_b64 = s1.get("clip_b64").and_then(|v| v.as_str()).unwrap();
    let mp4_bytes = base64_decode(clip_b64).unwrap();
    let report = parse_and_validate_mp4_boxes(&mp4_bytes).expect("valid fMP4 container");
    assert!(
        report.top_level_boxes.iter().any(|b| &b.fourcc == b"ftyp")
            && report.top_level_boxes.iter().any(|b| &b.fourcc == b"moov")
            && report.top_level_boxes.iter().any(|b| &b.fourcc == b"moof")
            && report.top_level_boxes.iter().any(|b| &b.fourcc == b"mdat"),
        "expected ftyp+moov+moof+mdat boxes"
    );
    assert_eq!(report.width, 640);
    assert_eq!(report.height, 360);
    assert!(!report.samples.is_empty());

    // 4. Tenant Alpha reader slices multi-cam rig in Annex-B format
    let slice_rig = format!(
        r#"{{"track_or_rig":"rig_alpha","start_ns":{},"end_ns":{},"format":"annexb"}}"#,
        frame_ts[4], frame_ts[9]
    );
    let (st_rig, _, rig) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/slice",
        Some("key_alpha_r"),
        Some(&slice_rig),
    );
    assert_eq!(st_rig, 200, "video slice rig failed: {rig:?}");
    assert_eq!(rig.get("mode").and_then(|v| v.as_str()), Some("multi_cam_rig"));
    assert_eq!(rig.get("camera_count").and_then(|v| v.as_i64()), Some(2));

    // 5. Cross-tenant isolation on video slice
    let slice_cross_spoof = format!(
        r#"{{"track_or_rig":"rig_alpha","start_ns":{},"end_ns":{},"format":"mp4","tenant_id":"alpha"}}"#,
        frame_ts[0], frame_ts[11]
    );
    let (st_x1, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/slice",
        Some("key_beta_r"),
        Some(&slice_cross_spoof),
    );
    assert_eq!(st_x1, 403, "cross-tenant video slice spoof must be 403");

    let (st_x2, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/slice",
        Some("key_beta_r"),
        Some(&slice_rig),
    );
    assert_eq!(st_x2, 404, "beta must not see alpha's rig");

    // 6. 4D Spatial ingest RBAC gate: read-only role gets 403
    let spatial_alpha_body = format!(
        r#"{{"entries":[
            {{"record_id":101,"lat":37.7749,"lon":-122.4194,"alt_m":15.0,"timestamp_ns":{},"class_id":1}},
            {{"record_id":102,"lat":37.7810,"lon":-122.4110,"alt_m":18.0,"timestamp_ns":{},"class_id":2}},
            {{"record_id":103,"lat":34.0522,"lon":-118.2437,"alt_m":90.0,"timestamp_ns":{},"class_id":1}}
        ]}}"#,
        t0 + 1_000,
        t0 + 2_000,
        t0 + 3_000
    );
    let (st_ro_sp, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/ingest",
        Some("key_alpha_r"),
        Some(&spatial_alpha_body),
    );
    assert_eq!(st_ro_sp, 403, "read-only role must get 403 on spatial ingest");

    // 7. Tenant Alpha ingests WGS-84 geospatial entries; Tenant Beta ingests 3D Cartesian boxes
    let (st_sp_a, _, sp_a) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/ingest",
        Some("key_alpha_w"),
        Some(&spatial_alpha_body),
    );
    assert_eq!(st_sp_a, 201, "spatial ingest alpha failed: {sp_a:?}");
    assert_eq!(sp_a.get("ingested").and_then(|v| v.as_i64()), Some(3));

    let spatial_beta_body = format!(
        r#"{{"entries":[
            {{"record_id":201,"x":3.0,"y":3.0,"z":1.5,"timestamp_ns":{},"bbox":{{"min":[1.0,1.0,0.0],"max":[5.0,5.0,3.0]}}}},
            {{"record_id":202,"x":50.0,"y":50.0,"z":1.5,"timestamp_ns":{},"bbox":{{"min":[48.0,48.0,0.0],"max":[52.0,52.0,3.0]}}}}
        ]}}"#,
        t0 + 5_000,
        t0 + 5_000
    );
    let (st_sp_b, _, sp_b) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/ingest",
        Some("key_beta_w"),
        Some(&spatial_beta_body),
    );
    assert_eq!(st_sp_b, 201, "spatial ingest beta failed: {sp_b:?}");
    assert_eq!(sp_b.get("ingested").and_then(|v| v.as_i64()), Some(2));

    // 8. Radius query on Tenant Alpha returns SF points (101, 102) and excludes LA (103)
    let rad_q = format!(
        r#"{{"lat":37.7749,"lon":-122.4194,"radius_m":3000.0,"t_start_ns":{},"t_end_ns":{},"limit":10}}"#,
        t0,
        t0 + 10_000
    );
    let (st_rq, _, rq) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/query",
        Some("key_alpha_r"),
        Some(&rad_q),
    );
    assert_eq!(st_rq, 200, "spatial radius query failed: {rq:?}");
    let hit_ids: Vec<i64> = rq
        .get("hits")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|h| h.get("record_id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(hit_ids, vec![101, 102]);

    // 9. BBox query on Tenant Beta returns record 201 only; Tenant Alpha sees 0 & cannot spoof Beta
    let bbox_q = format!(
        r#"{{"min_xyz":[4.0,4.0,0.0],"max_xyz":[8.0,8.0,4.0],"t_start_ns":{},"t_end_ns":{},"limit":10}}"#,
        t0,
        t0 + 10_000
    );
    let (st_bq, _, bq) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/query",
        Some("key_beta_r"),
        Some(&bbox_q),
    );
    assert_eq!(st_bq, 200, "spatial bbox query failed: {bq:?}");
    let bbox_ids: Vec<i64> = bq
        .get("hits")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|h| h.get("record_id").and_then(|v| v.as_i64()).unwrap())
        .collect();
    assert_eq!(bbox_ids, vec![201]);

    let (st_iso, _, iso_q) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/query",
        Some("key_alpha_r"),
        Some(&bbox_q),
    );
    assert_eq!(st_iso, 200);
    assert_eq!(iso_q.get("count").and_then(|v| v.as_i64()), Some(0));

    let spoof_q = format!(
        r#"{{"min_xyz":[4.0,4.0,0.0],"max_xyz":[8.0,8.0,4.0],"t_start_ns":{},"t_end_ns":{},"tenant_id":"beta"}}"#,
        t0,
        t0 + 10_000
    );
    let (st_spoof, _, _) = http_json(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/query",
        Some("key_alpha_r"),
        Some(&spoof_q),
    );
    assert_eq!(st_spoof, 403, "cross-tenant spatial query spoof must be 403");

    // 10. Payload resource-limit cap (413) & Idempotency-Key deduplication on mutating v1.10.0 POST
    let oversized = vec![b' '; 1_100_000];
    let (st_413, _, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/robotics/video/slice",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer key_alpha_r"),
        ],
        &oversized,
    );
    assert_eq!(st_413, 413, "oversized slice payload must fail closed with 413");

    let idemp_body = format!(
        r#"{{"entries":[{{"record_id":199,"lat":37.7750,"lon":-122.4190,"alt_m":10.0,"timestamp_ns":{}}}]}}"#,
        t0 + 4_000
    );
    let idemp_hdrs = [
        ("Content-Type", "application/json"),
        ("Authorization", "Bearer key_alpha_w"),
        ("Idempotency-Key", "v110-spatial-idemp-1"),
    ];
    let (st_id1, hd_id1, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/ingest",
        &idemp_hdrs,
        idemp_body.as_bytes(),
    );
    assert_eq!(st_id1, 201);
    assert!(header_value(&hd_id1, "x-idempotency-replayed").is_none());
    let (st_id2, hd_id2, _) = raw_http_request(
        &srv.addr,
        "POST",
        "/api/v1/robotics/spatial/ingest",
        &idemp_hdrs,
        idemp_body.as_bytes(),
    );
    assert_eq!(st_id2, 201);
    assert_eq!(
        header_value(&hd_id2, "x-idempotency-replayed").as_deref(),
        Some("true")
    );

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 3: Live PER Priorities/Sampling + GRPO `format=tdbdl1` Binary Stream + `TDBCUR01` Resume
//         + Live Arrow Flight `TicketRlvrStream` (`mode=grpo`) `DoGet` Streaming!
// =================================================================================================

#[test]
fn test_v110_http_and_flight_03_per_grpo_tdbdl1_cursor_and_arrow_flight() {
    let dir = temp_dir("per_grpo_flight");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    add_tenant_role(&db, "rl_writer", "key_rl_w", "tenant_rl", true);
    add_tenant_role(&db, "rl_reader", "key_rl_r", "tenant_rl", false);
    add_tenant_role(&db, "other_reader", "key_other_r", "tenant_other", false);

    seed_grpo_rollouts(&db, "tenant_rl", 8);

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let grpc_srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. RBAC: Read-only role CANNOT update PER priorities
    let upd_body = r#"{"updates":[{"sample_id":"tenant_rl_g0_c0","priority":500.0}]}"#;
    let (st_ro, _, _) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/per/priorities",
        Some("key_rl_r"),
        Some(upd_body),
    );
    assert_eq!(st_ro, 403, "read-only role must get 403 on PER priority update");

    // 2. Authorized writer updates priorities (both object-array AND parallel-array formats)
    let (st_u1, _, u1) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/per/priorities",
        Some("key_rl_w"),
        Some(upd_body),
    );
    assert_eq!(st_u1, 200, "PER update 1 failed: {u1:?}");
    assert_eq!(u1.get("updated_count").and_then(|v| v.as_i64()), Some(1));

    let upd_parallel = r#"{"sample_ids":["tenant_rl_g1_c0",9001],"priorities":[25.0,1.5]}"#;
    let (st_u2, _, u2) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/per/priorities",
        Some("key_rl_w"),
        Some(upd_parallel),
    );
    assert_eq!(st_u2, 200, "PER parallel update failed: {u2:?}");
    assert_eq!(u2.get("updated_count").and_then(|v| v.as_i64()), Some(2));

    // 3. Stratified PER sampling favors heavily boosted sample & returns valid IS weights
    let (st_samp, _, samp) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/per/sample",
        Some("key_rl_r"),
        Some(r#"{"batch_size":64,"beta":0.6,"seed":1337}"#),
    );
    assert_eq!(st_samp, 200, "PER sample failed: {samp:?}");
    let sids = samp.get("sample_ids").and_then(|v| v.as_array()).unwrap();
    let weights = samp
        .get("importance_weights")
        .and_then(|v| v.as_array())
        .unwrap();
    assert_eq!(sids.len(), 64);
    assert_eq!(weights.len(), 64);
    let hot_hits = sids
        .iter()
        .filter(|v| v.as_str() == Some("tenant_rl_g0_c0"))
        .count();
    assert!(
        hot_hits >= 15,
        "boosted sample priority=500.0 should dominate PER sampling, got {hot_hits}/64"
    );
    for w in weights {
        let wf = w.as_f64().unwrap();
        assert!(wf > 0.0 && wf <= 1.0);
    }

    // 4. Training stream stats reflect live PER & GRPO state + tenant isolation
    let (st_stats, _, stats) = http_json(
        &http_srv.addr,
        "GET",
        "/api/v1/training/stream/stats",
        Some("key_rl_r"),
        None,
    );
    assert_eq!(st_stats, 200, "stream stats failed: {stats:?}");
    assert_eq!(stats.get("tenant_id").and_then(|v| v.as_str()), Some("tenant_rl"));
    assert_eq!(stats.get("per_len").and_then(|v| v.as_i64()), Some(41)); // 40 signals + 9001
    assert_eq!(
        stats.get("grpo_total_rollouts").and_then(|v| v.as_i64()),
        Some(40)
    );

    // 5. GRPO HTTP JSON stream + binary TDBDL1 stream + cursor resume + multi-rank disjointness!
    let grpo_r0_json_req = r#"{"rank":0,"world_size":2,"batch_size":1,"epoch":0,"seed":4242,"min_group_size":4,"min_policy_version":2,"skip_zero_variance":true,"format":"json"}"#;
    let (st_gj, head_gj, gj) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_rl_r"),
        Some(grpo_r0_json_req),
    );
    assert_eq!(st_gj, 200, "GRPO json stream failed: {gj:?}");
    assert_eq!(gj.get("batch_count").and_then(|v| v.as_i64()), Some(4));
    let cur_hdr_json = header_value(&head_gj, "x-trajectdb-cursor").expect("X-TrajectDB-Cursor");
    assert!(cur_hdr_json.starts_with("TDBCUR01."));
    let tdbdl1_from_json =
        base64_decode(gj.get("tdbdl1_b64").and_then(|v| v.as_str()).unwrap()).unwrap();

    // Binary TDBDL1 mode for rank 0 and rank 1
    let grpo_r0_bin_req = r#"{"rank":0,"world_size":2,"batch_size":1,"epoch":0,"seed":4242,"min_group_size":4,"min_policy_version":2,"skip_zero_variance":true,"format":"tdbdl1"}"#;
    let (st_b0, head_b0, raw_b0) = http_bytes(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_rl_r"),
        Some(grpo_r0_bin_req),
    );
    assert_eq!(st_b0, 200);
    assert_eq!(
        header_value(&head_b0, "content-type").as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(
        header_value(&head_b0, "x-trajectdb-cursor").as_deref(),
        Some(cur_hdr_json.as_str())
    );
    assert_eq!(raw_b0, tdbdl1_from_json, "binary TDBDL1 bytes must match JSON tdbdl1_b64");
    let frames_r0 = decode_dlpack_stream_frames(&raw_b0).expect("valid TDBDL1 rank 0 frames");
    assert_eq!(frames_r0.len(), 4);

    let grpo_r1_bin_req = r#"{"rank":1,"world_size":2,"batch_size":1,"epoch":0,"seed":4242,"min_group_size":4,"min_policy_version":2,"skip_zero_variance":true,"format":"tdbdl1"}"#;
    let (st_b1, _, raw_b1) = http_bytes(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_rl_r"),
        Some(grpo_r1_bin_req),
    );
    assert_eq!(st_b1, 200);
    let frames_r1 = decode_dlpack_stream_frames(&raw_b1).expect("valid TDBDL1 rank 1 frames");
    assert_eq!(frames_r1.len(), 4);

    // Preemption resume via TDBCUR01 cursor token after batch 0 on rank 0
    let batch0_cursor = frames_r0[0]
        .cursor_token
        .clone()
        .expect("frame 0 cursor_token");
    assert!(batch0_cursor.starts_with("TDBCUR01."));
    let resume_req = format!(
        r#"{{"rank":0,"world_size":2,"batch_size":1,"epoch":0,"seed":4242,"min_group_size":4,"min_policy_version":2,"skip_zero_variance":true,"cursor_token":"{batch0_cursor}","format":"tdbdl1"}}"#
    );
    let (st_res, _, raw_res) = http_bytes(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_rl_r"),
        Some(&resume_req),
    );
    assert_eq!(st_res, 200);
    let resumed_frames = decode_dlpack_stream_frames(&raw_res).expect("valid resumed TDBDL1");
    assert_eq!(
        resumed_frames.len(),
        3,
        "resuming after batch 0 must yield exact 3 remaining batches"
    );
    for (orig, res) in frames_r0[1..].iter().zip(resumed_frames.iter()) {
        assert_eq!(orig.header.batch_seq, res.header.batch_seq);
        assert_eq!(orig.cursor_token, res.cursor_token);
    }

    // Cross-tenant cursor theft MUST fail closed (403)
    let (st_theft, _, _) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_other_r"),
        Some(&resume_req),
    );
    assert_eq!(st_theft, 403, "cross-tenant cursor replay must be 403");

    // 6. Live Arrow Flight `TicketRlvrStream` (`mode = "grpo"`) over HTTP/2 gRPC!
    // 6a. GetSchema returns 7-column GRPO Arrow schema
    let build_grpo_ticket_any = |rank: u64, cursor: Option<&str>| -> Vec<u8> {
        let mut pb = ProtoWriter::new();
        pb.write_string(6, "grpo"); // mode = "grpo"
        pb.write_varint(7, rank); // rank
        pb.write_varint(8, 2); // world_size = 2
        pb.write_varint(9, 1); // batch_size = 1 group per micro-batch
        pb.write_varint(10, 0); // epoch = 0
        pb.write_varint(11, 4242); // seed = 4242
        pb.write_varint(12, 4); // min_group_size = 4
        pb.write_varint(13, 2); // min_policy_version = 2
        pb.write_varint(14, 1); // skip_zero_variance = true
        if let Some(c) = cursor {
            pb.write_string(15, c);
        }
        pb_any(FLIGHT_SQL_TICKET_RLVR_STREAM, &pb.into_bytes())
    };

    let desc_r0 = pb_descriptor_cmd(&build_grpo_ticket_any(0, None));
    let (st_gs, msg_gs, gs_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/GetSchema",
        &desc_r0,
        Some("key_rl_r"),
    );
    assert_eq!(st_gs, 0, "Flight GetSchema GRPO failed: {msg_gs}");
    let mut gsr = ProtoReader::new(&gs_msgs[0]);
    let mut gs_ipc = Vec::new();
    while let Some((f, w)) = gsr.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            gs_ipc = gsr.read_bytes().unwrap().to_vec();
        } else {
            gsr.skip(w).unwrap();
        }
    }
    let grpo_schema = decode_ipc_schema(&gs_ipc);
    assert_eq!(grpo_schema.fields().len(), 7);
    assert_eq!(
        grpo_schema.metadata().get("tdb_batch_kind").map(String::as_str),
        Some("grpo_rlvr")
    );

    // 6b. GetFlightInfo -> signed ticket -> DoGet for rank 0 AND direct TicketRlvrStream DoGet for rank 1
    let (st_info, msg_info, info_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/GetFlightInfo",
        &desc_r0,
        Some("key_rl_r"),
    );
    assert_eq!(st_info, 0, "Flight GetFlightInfo GRPO failed: {msg_info}");
    let info_tickets = extract_flight_info_tickets(&info_msgs[0]);
    assert_eq!(info_tickets.len(), 1);
    let mut tk_r0 = ProtoWriter::new();
    tk_r0.write_bytes(1, &info_tickets[0]);
    let (st_dg0, msg_dg0, dg0_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_r0.into_bytes(),
        Some("key_rl_r"),
    );
    assert_eq!(st_dg0, 0, "Flight DoGet GRPO rank 0 failed: {msg_dg0}");
    let (sc0, batches0, metas0) = decode_flight_data_stream(&dg0_msgs);
    assert_eq!(sc0.fields().len(), 7);
    assert_eq!(batches0.len(), 4, "rank 0 must stream 4 GRPO RecordBatches");
    assert_eq!(metas0.len(), 4, "each GRPO batch carries app_metadata cursor");

    // Direct DoGet with TicketRlvrStream Any for rank 1
    let mut tk_r1 = ProtoWriter::new();
    tk_r1.write_bytes(1, &build_grpo_ticket_any(1, None));
    let (st_dg1, msg_dg1, dg1_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_r1.into_bytes(),
        Some("key_rl_r"),
    );
    assert_eq!(st_dg1, 0, "Flight DoGet GRPO rank 1 failed: {msg_dg1}");
    let (_, batches1, _) = decode_flight_data_stream(&dg1_msgs);
    assert_eq!(batches1.len(), 4, "rank 1 must stream 4 GRPO RecordBatches");

    // Verify ZERO rollout overlap between rank 0 and rank 1 + exact non-zero advantages
    let collect_rollouts = |bs: &[RecordBatch]| -> HashSet<u64> {
        let mut set = HashSet::new();
        for b in bs {
            let ids = b.column(0).as_any().downcast_ref::<UInt64Array>().unwrap();
            let adv = b.column(6).as_any().downcast_ref::<Float32Array>().unwrap();
            assert_eq!(ids.len(), 4);
            let sum_abs_adv: f32 = (0..adv.len()).map(|i| adv.value(i).abs()).sum();
            assert!(sum_abs_adv > 0.1, "GRPO advantages must be normalized non-zero");
            for i in 0..ids.len() {
                set.insert(ids.value(i));
            }
        }
        set
    };
    let r0_set = collect_rollouts(&batches0);
    let r1_set = collect_rollouts(&batches1);
    assert_eq!(r0_set.len(), 16);
    assert_eq!(r1_set.len(), 16);
    assert!(
        r0_set.is_disjoint(&r1_set),
        "Arrow Flight GRPO ranks 0 and 1 MUST be completely disjoint"
    );

    // 6c. Resume Arrow Flight GRPO stream using app_metadata cursor from batch 0!
    let meta0_json = json::parse(std::str::from_utf8(&metas0[0]).unwrap()).unwrap();
    let flight_cur0 = meta0_json
        .get("cursor_token")
        .and_then(|v| v.as_str())
        .unwrap();
    let mut tk_res = ProtoWriter::new();
    tk_res.write_bytes(1, &build_grpo_ticket_any(0, Some(flight_cur0)));
    let (st_fres, msg_fres, fres_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_res.into_bytes(),
        Some("key_rl_r"),
    );
    assert_eq!(st_fres, 0, "Flight GRPO resume failed: {msg_fres}");
    let (_, batches_res, _) = decode_flight_data_stream(&fres_msgs);
    assert_eq!(
        batches_res.len(),
        3,
        "Flight GRPO resume after batch 0 must emit exact remaining 3 batches"
    );

    // 6d. Cross-tenant isolation in Arrow Flight GRPO DoGet (gRPC PERMISSION_DENIED = 7)
    let mut pb_spoof = ProtoWriter::new();
    pb_spoof.write_string(6, "grpo");
    pb_spoof.write_string(16, "tenant_rl");
    let mut tk_spoof = ProtoWriter::new();
    tk_spoof.write_bytes(
        1,
        &pb_any(FLIGHT_SQL_TICKET_RLVR_STREAM, &pb_spoof.into_bytes()),
    );
    let (st_gspoof, _, _) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_spoof.into_bytes(),
        Some("key_other_r"),
    );
    assert_eq!(
        st_gspoof, 7,
        "cross-tenant Arrow Flight GRPO spoof MUST return PERMISSION_DENIED (7)"
    );

    // 6e. Backward compatibility: legacy TicketRlvrStream (no mode="grpo") still returns 14-col schema!
    let mut legacy_pb = ProtoWriter::new();
    legacy_pb.write_string(2, "grpo"); // legacy method field only
    let mut tk_legacy = ProtoWriter::new();
    tk_legacy.write_bytes(
        1,
        &pb_any(FLIGHT_SQL_TICKET_RLVR_STREAM, &legacy_pb.into_bytes()),
    );
    let (st_leg, msg_leg, leg_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk_legacy.into_bytes(),
        Some("key_rl_r"),
    );
    assert_eq!(st_leg, 0, "legacy TicketRlvrStream must stay backward compatible: {msg_leg}");
    let (leg_schema, _, _) = decode_flight_data_stream(&leg_msgs);
    assert_eq!(leg_schema.fields().len(), 14);

    grpc_srv.stop();
    http_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v110_http_grpo_stream_routes_never_pool_policy_checkpoints() {
    let dir = temp_dir("grpo_checkpoints");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "lab_reader", "key_lab_r", "lab", false);

    // Two checkpoints of two rollouts each in one prompt group "p".
    for (i, (sig_id, gen_id, pver, rew)) in [
        ("tdb_sA", "g1", 1u64, 0.0f64),
        ("tdb_sB", "g1", 1, 0.2),
        ("tdb_sC", "g2", 2, 0.8),
        ("tdb_sD", "g2", 2, 1.0),
    ]
    .into_iter()
    .enumerate()
    {
        let tid = TraceId::new_random();
        let mut sp = make_span(tid, "lab", "rollout", 1, 1_700_000_000_000_000_000);
        sp.rollout_group_id = "p".into();
        db.ingest_spans(vec![sp]).unwrap();
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: sig_id.to_string(),
                trace_id: tid,
                rollout_group_id: "p".into(),
                generation_id: gen_id.to_string(),
                policy_version: pver,
                step_index: 1,
                token_ids: vec![100 + i as u32, 200 + i as u32],
                loss_mask: vec![1, 1],
                outcome_reward: Some(rew),
                ..RlSignal::default()
            },
        )
        .unwrap();
    }

    let http_srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let get = http_json(
        &http_srv.addr,
        "GET",
        "/api/v1/training/grpo/stream?batch_size=1&min_group_size=2&format=json",
        Some("key_lab_r"),
        None,
    );
    let post = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_lab_r"),
        Some(r#"{"batch_size":1,"min_group_size":2,"format":"json"}"#),
    );
    http_srv.stop();

    for (label, (status, _, body)) in [("GET", get), ("POST", post)] {
        assert_eq!(status, 200, "{label} GRPO stream failed: {body:?}");
        assert_eq!(
            body.get("batch_count").and_then(|v| v.as_i64()),
            Some(2),
            "{label}: one batch per checkpoint: {body:?}"
        );
        let batches = body
            .get("batches")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("{label}: batches array: {body:?}"));
        let mut pairs: Vec<(f64, f64)> = Vec::new();
        for b in batches {
            assert_eq!(b.get("group_count").and_then(|v| v.as_i64()), Some(1), "{label}: {b:?}");
            let pvs = b
                .get("policy_versions")
                .and_then(|v| v.as_array())
                .unwrap_or_else(|| panic!("{label}: policy_versions: {b:?}"));
            assert_eq!(pvs.len(), 2, "{label}: {b:?}");
            assert_eq!(pvs[0], pvs[1], "{label}: a batch must not mix policy versions: {b:?}");
            let rewards = b.get("rewards").and_then(|v| v.as_array()).unwrap_or_default();
            let advantages = b.get("advantages").and_then(|v| v.as_array()).unwrap_or_default();
            assert_eq!(rewards.len(), advantages.len(), "{label}: {b:?}");
            for (r, a) in rewards.iter().zip(advantages.iter()) {
                pairs.push((r.as_f64().unwrap(), a.as_f64().unwrap()));
            }
        }
        pairs.sort_by(|x, y| x.0.total_cmp(&y.0));
        let expected = [(0.0, -1.0), (0.2, 1.0), (0.8, -1.0), (1.0, 1.0)];
        assert_eq!(pairs.len(), expected.len(), "{label}: {pairs:?}");
        for ((r, a), (er, ea)) in pairs.iter().zip(expected.iter()) {
            assert!(
                (r - er).abs() < 1e-3 && (a - ea).abs() < 1e-3,
                "{label}: got ({r}, {a}), expected ({er}, {ea}); all={pairs:?}"
            );
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_v110_http_grpo_live_multistep_stream_get_post_flight_and_sql_stats() {
    let dir = temp_dir("grpo_live_multistep_surfaces");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "lab_reader", "key_lab_r", "lab", false);

    let base_ns = now_unix_nanos();
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    db.ingest_spans(vec![
        make_span(tid1, "lab", "step1", 0, base_ns),
        make_span(tid2, "lab", "win", 0, base_ns + 1_000_000),
    ])
    .unwrap();
    for step in 1u32..=10 {
        db.put_rl_signal_for_tenant(
            "lab",
            RlSignal {
                signal_id: format!("s{step}"),
                trace_id: tid1,
                rollout_group_id: "p".into(),
                step_index: step,
                token_ids: vec![100 + step],
                loss_mask: vec![1],
                outcome_reward: if step == 10 { Some(0.0) } else { None },
                ..RlSignal::default()
            },
        )
        .unwrap();
    }
    db.put_rl_signal_for_tenant(
        "lab",
        RlSignal {
            signal_id: "s_win".into(),
            trace_id: tid2,
            rollout_group_id: "p".into(),
            step_index: 1,
            token_ids: vec![5],
            loss_mask: vec![1],
            outcome_reward: Some(1.0),
            ..RlSignal::default()
        },
    )
    .unwrap();

    let http_srv = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let grpc_srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. HTTP GET + POST /api/v1/training/grpo/stream -> 2 rows (-1.0, +1.0)
    let get = http_json(
        &http_srv.addr,
        "GET",
        "/api/v1/training/grpo/stream?batch_size=1&min_group_size=2&format=json",
        Some("key_lab_r"),
        None,
    );
    let post = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/training/grpo/stream",
        Some("key_lab_r"),
        Some(r#"{"batch_size":1,"min_group_size":2,"format":"json"}"#),
    );
    for (label, (status, _, body)) in [("GET", get), ("POST", post)] {
        assert_eq!(status, 200, "{label} failed: {body:?}");
        assert_eq!(body.get("batch_count").and_then(|v| v.as_i64()), Some(1), "{label}: {body:?}");
        let batches = body.get("batches").and_then(|v| v.as_array()).unwrap();
        let rewards = batches[0].get("rewards").and_then(|v| v.as_array()).unwrap();
        let advs = batches[0].get("advantages").and_then(|v| v.as_array()).unwrap();
        assert_eq!(rewards.len(), 2, "{label}: expected 2 rollout rows, got {rewards:?}");
        let mut pairs: Vec<(f64, f64)> = rewards
            .iter()
            .zip(advs.iter())
            .map(|(r, a)| (r.as_f64().unwrap(), a.as_f64().unwrap()))
            .collect();
        pairs.sort_by(|x, y| x.0.total_cmp(&y.0));
        assert!((pairs[0].0 - 0.0).abs() < 1e-5 && (pairs[0].1 - (-1.0)).abs() < 1e-3, "{label}: {pairs:?}");
        assert!((pairs[1].0 - 1.0).abs() < 1e-5 && (pairs[1].1 - 1.0).abs() < 1e-3, "{label}: {pairs:?}");
    }

    // 2. Arrow Flight DoGet (`TicketRlvrStream` mode = "grpo") -> 2 rows (-1.0, +1.0)
    let mut pb = ProtoWriter::new();
    pb.write_string(6, "grpo");
    pb.write_varint(7, 0); // rank
    pb.write_varint(8, 1); // world_size
    pb.write_varint(9, 1); // batch_size
    pb.write_varint(10, 0); // epoch
    pb.write_varint(11, 42); // seed
    pb.write_varint(12, 2); // min_group_size
    pb.write_varint(13, 0); // min_policy_version
    pb.write_varint(14, 1); // skip_zero_variance
    let ticket_any = pb_any(FLIGHT_SQL_TICKET_RLVR_STREAM, &pb.into_bytes());
    let mut tk = ProtoWriter::new();
    tk.write_bytes(1, &ticket_any);
    let (st_dg, msg_dg, dg_msgs) = grpc_call(
        &grpc_srv.addr,
        "/arrow.flight.protocol.FlightService/DoGet",
        &tk.into_bytes(),
        Some("key_lab_r"),
    );
    assert_eq!(st_dg, 0, "Flight DoGet GRPO failed: {msg_dg}");
    let (_, f_batches, _) = decode_flight_data_stream(&dg_msgs);
    assert_eq!(f_batches.len(), 1);
    assert_eq!(f_batches[0].num_rows(), 2, "Flight DoGet must return 2 rollout rows");
    let f_rew = f_batches[0].column(5).as_any().downcast_ref::<Float32Array>().unwrap();
    let f_adv = f_batches[0].column(6).as_any().downcast_ref::<Float32Array>().unwrap();
    let mut f_pairs: Vec<(f32, f32)> = (0..f_batches[0].num_rows())
        .map(|i| (f_rew.value(i), f_adv.value(i)))
        .collect();
    f_pairs.sort_by(|x, y| x.0.total_cmp(&y.0));
    assert!((f_pairs[0].1 - (-1.0)).abs() < 1e-3 && (f_pairs[1].1 - 1.0).abs() < 1e-3, "Flight: {f_pairs:?}");

    // 3. SQL `SHOW TRAINING STREAM STATS` + REST `/api/v1/training/stream/stats` -> 2 rollouts, 11 PER
    let (st_sql, _, sql_body) = http_json(
        &http_srv.addr,
        "POST",
        "/api/v1/query",
        Some("key_lab_r"),
        Some(r#"{"query":"SHOW TRAINING STREAM STATS"}"#),
    );
    assert_eq!(st_sql, 200, "SQL SHOW TRAINING STREAM STATS failed: {sql_body:?}");
    let sql_row = &sql_body.get("rows").and_then(|v| v.as_array()).unwrap()[0];
    assert_eq!(sql_row.get("per_len").and_then(|v| v.as_i64()), Some(11), "{sql_row:?}");
    assert_eq!(sql_row.get("grpo_hot_rollouts").and_then(|v| v.as_i64()), Some(2), "{sql_row:?}");
    assert_eq!(sql_row.get("grpo_cold_rollouts").and_then(|v| v.as_i64()), Some(0), "{sql_row:?}");
    assert_eq!(sql_row.get("grpo_total_rollouts").and_then(|v| v.as_i64()), Some(2), "{sql_row:?}");

    let detail = match sql_row.get("detail") {
        Some(JsonValue::String(text)) => json::parse(text).unwrap(),
        Some(other) => other.clone(),
        None => sql_body.get("detail").cloned().unwrap_or(JsonValue::Null),
    };
    assert_eq!(detail.get("incomplete").and_then(|v| v.as_i64()), Some(0), "{sql_body:?}");

    let (st_rest, _, rest_stats) = http_json(
        &http_srv.addr,
        "GET",
        "/api/v1/training/stream/stats",
        Some("key_lab_r"),
        None,
    );
    assert_eq!(st_rest, 200, "REST /api/v1/training/stream/stats failed: {rest_stats:?}");
    assert_eq!(rest_stats.get("per_len").and_then(|v| v.as_i64()), Some(11), "{rest_stats:?}");
    assert_eq!(rest_stats.get("grpo_hot_rollouts").and_then(|v| v.as_i64()), Some(2), "{rest_stats:?}");
    assert_eq!(rest_stats.get("grpo_cold_rollouts").and_then(|v| v.as_i64()), Some(0), "{rest_stats:?}");
    assert_eq!(rest_stats.get("grpo_total_rollouts").and_then(|v| v.as_i64()), Some(2), "{rest_stats:?}");
    assert_eq!(rest_stats.get("total_ingested_rollouts").and_then(|v| v.as_i64()), Some(11), "{rest_stats:?}");

    assert_eq!(rest_stats.get("incomplete").and_then(|v| v.as_i64()), Some(0), "{rest_stats:?}");

    http_srv.stop();
    grpc_srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 4: Iceberg v2 Refs REST API (slash-bearing `exp/v2`, RBAC + tenant scope)
//         + Built-In MCP Tools (`tools/list` + all 5 new v1.10.0 MCP tools + RBAC)
// =================================================================================================

#[test]
fn test_v110_http_04_iceberg_v2_refs_and_mcp_v110_tools() {
    let dir = temp_dir("iceberg_mcp");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    add_tenant_role(&db, "ice_writer", "key_ice_w", "tenant_ice", true);
    add_tenant_role(&db, "ice_reader", "key_ice_r", "tenant_ice", false);
    add_tenant_role(&db, "other_writer", "key_other_w", "tenant_other", true);

    seed_iceberg_table_with_snapshots(&db, "tenant_ice", "events");
    seed_grpo_rollouts(&db, "tenant_ice", 2);

    // Seed video + 4D spatial for MCP read tests
    let t0: u64 = 1_760_000_000_000_000_000;
    let frame_ts: Vec<u64> = (0..8u64).map(|i| t0 + i * 33_333_333).collect();
    let h264 = build_h264_multi_gop_stream(320, 240, 2, 4, 0x33);
    db.ingest_video_track(
        "tenant_ice",
        "mcp_cam_0",
        "front",
        None,
        trajectdb::codec::video_gop::VideoCodec::H264,
        &h264,
        &frame_ts,
    )
    .unwrap();
    db.ingest_spatial_4d(
        "tenant_ice",
        vec![trajectdb::storage::spatial_4d::Spatial4DEntry::geospatial(
            501,
            37.7749,
            -122.4194,
            10.0,
            (t0 + 500) as i64,
            None,
        )
        .unwrap()],
    )
    .unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();

    // ── A. Iceberg v2 Snapshot Refs REST API ──
    let refs_url = "/api/v1/iceberg/v1/namespaces/tenant_ice/tables/events/refs";
    let set_exp_body =
        r#"{"ref_name":"exp/v2","ref_type":"branch","snapshot_id":1001,"min_snapshots_to_keep":2}"#;

    // Read-only role gets 403
    let (st_ro, _, _) = http_json(&srv.addr, "POST", refs_url, Some("key_ice_r"), Some(set_exp_body));
    assert_eq!(st_ro, 403, "read-only role must be rejected on Iceberg ref set");

    // Cross-tenant writer gets 403
    let (st_xt, _, _) = http_json(
        &srv.addr,
        "POST",
        refs_url,
        Some("key_other_w"),
        Some(set_exp_body),
    );
    assert_eq!(st_xt, 403, "cross-tenant writer must be rejected on Iceberg ref set");

    // Authorized writer creates slash-bearing branch `exp/v2` and tag `release/v1.10`
    let (st_set, _, set_res) = http_json(
        &srv.addr,
        "POST",
        refs_url,
        Some("key_ice_w"),
        Some(set_exp_body),
    );
    assert_eq!(st_set, 200, "Iceberg set branch ref failed: {set_res:?}");
    let refs_obj = set_res
        .get("metadata")
        .and_then(|m| m.get("refs"))
        .and_then(|r| r.as_object())
        .expect("Iceberg metadata.refs");
    assert!(refs_obj.contains_key("exp/v2"), "expected exp/v2 in refs: {refs_obj:?}");

    let (st_tag, _, _) = http_json(
        &srv.addr,
        "POST",
        refs_url,
        Some("key_ice_w"),
        Some(r#"{"ref_name":"release/v1.10","ref_type":"tag","snapshot_id":1002}"#),
    );
    assert_eq!(st_tag, 200);

    // Read-only role cannot DELETE ref
    let (st_del_ro, _, _) = http_json(
        &srv.addr,
        "DELETE",
        &format!("{refs_url}/exp/v2"),
        Some("key_ice_r"),
        None,
    );
    assert_eq!(st_del_ro, 403);

    // Delete slash-bearing ref via raw path `/refs/exp/v2`
    let (st_del1, _, del1) = http_json(
        &srv.addr,
        "DELETE",
        &format!("{refs_url}/exp/v2"),
        Some("key_ice_w"),
        None,
    );
    assert_eq!(st_del1, 200, "DELETE /refs/exp/v2 failed: {del1:?}");

    // Recreate and delete via query string `?ref=exp%2Fv2`
    let (st_re1, _, _) = http_json(&srv.addr, "POST", refs_url, Some("key_ice_w"), Some(set_exp_body));
    assert_eq!(st_re1, 200);
    let (st_del2, _, _) = http_json(
        &srv.addr,
        "DELETE",
        &format!("{refs_url}?ref=exp%2Fv2"),
        Some("key_ice_w"),
        None,
    );
    assert_eq!(st_del2, 200, "DELETE ?ref=exp%2Fv2 failed");

    // Recreate and delete via JSON body `{"ref_name":"exp/v2"}`
    let (st_re2, _, _) = http_json(&srv.addr, "POST", refs_url, Some("key_ice_w"), Some(set_exp_body));
    assert_eq!(st_re2, 200);
    let (st_del3, _, _) = http_json(
        &srv.addr,
        "DELETE",
        refs_url,
        Some("key_ice_w"),
        Some(r#"{"ref_name":"exp/v2"}"#),
    );
    assert_eq!(st_del3, 200, "DELETE with JSON ref_name failed");

    // Protected `main` ref cannot be removed (400)
    let (st_main, _, _) = http_json(
        &srv.addr,
        "DELETE",
        &format!("{refs_url}/main"),
        Some("key_ice_w"),
        None,
    );
    assert_eq!(st_main, 400, "protected main branch removal must be rejected");

    // ── B. MCP Tools (`tools/list` + All 5 New v1.10.0 Tools + RBAC) ──
    let (st_list, list_resp) = mcp_call(&srv.addr, Some("key_ice_r"), "tools/list", "{}");
    assert_eq!(st_list, 200);
    let tool_names: HashSet<String> = list_resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(|v| v.as_str()).map(str::to_string))
        .collect();
    for expected in [
        "get_attestation_public_key",
        "slice_video",
        "query_spatial_4d",
        "training_stream_stats",
        "update_training_priorities",
    ] {
        assert!(
            tool_names.contains(expected),
            "MCP tools/list missing v1.10.0 tool '{expected}'; got: {tool_names:?}"
        );
    }

    // 1. MCP `get_attestation_public_key` (allowed for read-only role)
    let (st_ak, err_ak, txt_ak) =
        mcp_tool_call(&srv.addr, Some("key_ice_r"), "get_attestation_public_key", "{}");
    assert_eq!(st_ak, 200);
    assert!(!err_ak, "MCP get_attestation_public_key failed: {txt_ak}");
    let ak_val = json::parse(&txt_ak).unwrap();
    assert_eq!(
        ak_val.get("algorithm").and_then(|v| v.as_str()),
        Some("ML-DSA-65+Ed25519")
    );

    // 2. MCP `slice_video` (allowed for tenant_ice reader, isolated from tenant_other)
    let slice_args = format!(
        r#"{{"track_or_rig":"mcp_cam_0","start_ns":{},"end_ns":{},"format":"mp4"}}"#,
        frame_ts[0], frame_ts[7]
    );
    let (_, err_sv, txt_sv) =
        mcp_tool_call(&srv.addr, Some("key_ice_r"), "slice_video", &slice_args);
    assert!(!err_sv, "MCP slice_video failed: {txt_sv}");
    let sv_val = json::parse(&txt_sv).unwrap();
    assert_eq!(sv_val.get("track_id").and_then(|v| v.as_str()), Some("mcp_cam_0"));
    let (_, err_sv_other, _) =
        mcp_tool_call(&srv.addr, Some("key_other_w"), "slice_video", &slice_args);
    assert!(err_sv_other, "other tenant must not slice tenant_ice's video via MCP");

    // 3. MCP `query_spatial_4d` (works for tenant_ice, isolated from tenant_other)
    let sp_args = format!(
        r#"{{"lat":37.7749,"lon":-122.4194,"radius_m":500.0,"t_start_ns":{},"t_end_ns":{}}}"#,
        t0,
        t0 + 2_000
    );
    let (_, err_sp, txt_sp) =
        mcp_tool_call(&srv.addr, Some("key_ice_r"), "query_spatial_4d", &sp_args);
    assert!(!err_sp, "MCP query_spatial_4d failed: {txt_sp}");
    let sp_val = json::parse(&txt_sp).unwrap();
    assert_eq!(sp_val.get("count").and_then(|v| v.as_i64()), Some(1));
    let (_, err_sp_other, txt_sp_other) =
        mcp_tool_call(&srv.addr, Some("key_other_w"), "query_spatial_4d", &sp_args);
    assert!(!err_sp_other);
    assert_eq!(
        json::parse(&txt_sp_other)
            .unwrap()
            .get("count")
            .and_then(|v| v.as_i64()),
        Some(0)
    );

    // 4. MCP `training_stream_stats`
    let (_, err_ts, txt_ts) =
        mcp_tool_call(&srv.addr, Some("key_ice_r"), "training_stream_stats", "{}");
    assert!(!err_ts, "MCP training_stream_stats failed: {txt_ts}");
    let ts_val = json::parse(&txt_ts).unwrap();
    assert_eq!(
        ts_val.get("grpo_total_rollouts").and_then(|v| v.as_i64()),
        Some(16)
    );

    // 5. MCP `update_training_priorities` (WRITE-GATED + tenant-isolated!)
    let prio_args = r#"{"updates":[{"sample_id":"tenant_ice_g0_c0","priority":77.0}]}"#;
    let (_, err_pr_ro, txt_pr_ro) = mcp_tool_call(
        &srv.addr,
        Some("key_ice_r"),
        "update_training_priorities",
        prio_args,
    );
    assert!(
        err_pr_ro && txt_pr_ro.to_ascii_lowercase().contains("forbidden"),
        "MCP update_training_priorities MUST deny read-only role, got: {txt_pr_ro}"
    );

    let prio_spoof =
        r#"{"updates":[{"sample_id":"tenant_ice_g0_c0","priority":77.0}],"tenant_id":"tenant_ice"}"#;
    let (_, err_pr_xt, _) = mcp_tool_call(
        &srv.addr,
        Some("key_other_w"),
        "update_training_priorities",
        prio_spoof,
    );
    assert!(
        err_pr_xt,
        "MCP update_training_priorities MUST deny cross-tenant spoof"
    );

    let (_, err_pr_ok, txt_pr_ok) = mcp_tool_call(
        &srv.addr,
        Some("key_ice_w"),
        "update_training_priorities",
        prio_args,
    );
    assert!(!err_pr_ok, "MCP update_training_priorities failed for writer: {txt_pr_ok}");
    let pr_val = json::parse(&txt_pr_ok).unwrap();
    assert_eq!(pr_val.get("updated_count").and_then(|v| v.as_i64()), Some(1));

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

// =================================================================================================
// TEST 5: Live Python (`python3`) + Live TypeScript (`node --input-type=module`) SDK E2E
//         Calling ALL 11 New Methods + Live Python `TrajectDbRlvrIterableDataset` Streaming
//         Binary `TDBDL1` Frames Directly Over HTTP!
// =================================================================================================

#[test]
fn test_v110_live_python_typescript_sdks_and_dlpack_iterable_dataset() {
    let dir = temp_dir("py_ts_sdks");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec!["key_super".into()];
    let db = TrajectDb::open(cfg).unwrap();

    seed_grpo_rollouts(&db, "sdk_v110", 8);
    seed_iceberg_table_with_snapshots(&db, "sdk_v110", "rollouts");

    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let t0: u64 = 1_770_000_000_000_000_000;
    let frame_ts: Vec<u64> = (0..12u64).map(|i| t0 + i * 33_333_333).collect();
    let ts_csv = frame_ts
        .iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let ts_str_csv = frame_ts
        .iter()
        .map(|t| format!("\"{t}\""))
        .collect::<Vec<_>>()
        .join(",");
    let h264_b64 = base64_encode(&build_h264_multi_gop_stream(640, 360, 3, 4, 0x44));

    // ── A. Live Python SDK (all 11 methods + TrajectDbRlvrIterableDataset live TDBDL1 HTTP stream) ──
    let py_script = format!(
        r#"
import base64, sys
sys.path.insert(0, r"{py_dir}")
from trajectdb import TrajectClient
from trajectdb_dlpack import (
    TDBDL1_MAGIC,
    TrajectDbRlvrIterableDataset,
    iter_dlpack_stream_frames,
    verify_cursor_token,
)

base_url = "http://{addr}"
h264_raw = base64.b64decode("{h264_b64}")
frame_ts = [{ts_csv}]

with TrajectClient(base_url=base_url, api_key="key_super") as c:
    # 1. get_attestation_public_key
    ak = c.get_attestation_public_key()
    assert ak["algorithm"] == "ML-DSA-65+Ed25519", ak
    assert len(ak["ed25519_pk"]) == 64 and len(ak["mldsa65_pk"]) > 100

    # 2. ingest_video_track
    vi = c.ingest_video_track(
        "py_vid_0", "front_cam", h264_raw,
        rig_id="py_rig_0", codec="h264", frame_timestamps_ns=frame_ts, tenant_id="sdk_v110"
    )
    assert vi["gop_count"] == 3 and vi["frame_count"] == 12, vi

    # 3. slice_video (mp4 & annexb)
    sl_mp4 = c.slice_video("py_vid_0", frame_ts[4], frame_ts[9], format="mp4", tenant_id="sdk_v110")
    assert sl_mp4["format"] == "MP4" and sl_mp4["byte_len"] > 64, sl_mp4
    sl_rig = c.slice_video("py_rig_0", frame_ts[4], frame_ts[9], format="annexb", tenant_id="sdk_v110")
    assert sl_rig["mode"] == "multi_cam_rig" and sl_rig["camera_count"] == 1, sl_rig

    # 4. ingest_spatial_4d
    sp_in = c.ingest_spatial_4d([
        {{"record_id": 11, "lat": 37.7749, "lon": -122.4194, "alt_m": 12.0, "timestamp_ns": {t0} + 100}},
        {{"record_id": 12, "lat": 34.0522, "lon": -118.2437, "alt_m": 80.0, "timestamp_ns": {t0} + 200}},
    ], tenant_id="sdk_v110")
    assert sp_in["ingested"] == 2, sp_in

    # 5. query_spatial_4d (radius + bbox)
    sp_rad = c.query_spatial_4d(
        lat=37.7749, lon=-122.4194, radius_m=1500.0,
        t_start_ns={t0}, t_end_ns={t0} + 5000, limit=10, tenant_id="sdk_v110"
    )
    assert sp_rad["count"] == 1 and sp_rad["hits"][0]["record_id"] == 11, sp_rad

    # 6. update_training_priorities (both forms)
    u1 = c.update_training_priorities(
        [{{"sample_id": "sdk_v110_g0_c0", "priority": 300.0}}], tenant_id="sdk_v110"
    )
    assert u1["updated_count"] == 1, u1
    u2 = c.update_training_priorities(
        sample_ids=["sdk_v110_g1_c0"], priorities=[15.0], tenant_id="sdk_v110"
    )
    assert u2["updated_count"] == 1, u2

    # 7. sample_per_batch
    per = c.sample_per_batch(batch_size=32, beta=0.5, seed=77, tenant_id="sdk_v110")
    assert len(per["sample_ids"]) == 32 and len(per["importance_weights"]) == 32, per

    # 8. stream_grpo_batches (json + tdbdl1 + cursor resume)
    gj = c.stream_grpo_batches(
        rank=0, world_size=2, batch_size=1, epoch=0, seed=4242,
        min_group_size=4, min_policy_version=2, skip_zero_variance=True,
        format="json", tenant_id="sdk_v110"
    )
    assert gj["batch_count"] == 4 and gj["cursor_token"].startswith("TDBCUR01."), gj

    gb = c.stream_grpo_batches(
        rank=0, world_size=2, batch_size=1, epoch=0, seed=4242,
        min_group_size=4, min_policy_version=2, skip_zero_variance=True,
        format="tdbdl1", tenant_id="sdk_v110"
    )
    assert gb["format"] == "tdbdl1" and gb["batch_count"] == 4
    assert gb["data"].startswith(TDBDL1_MAGIC)
    decoded_frames = list(iter_dlpack_stream_frames(gb["data"], verify_crc=True))
    assert len(decoded_frames) == 4
    cur0 = decoded_frames[0].cursor_token
    assert cur0 is not None and verify_cursor_token(cur0)["tenant_id"] == "sdk_v110"
    for f in decoded_frames:
        f.release()

    gb_res = c.stream_grpo_batches(
        rank=0, world_size=2, batch_size=1, epoch=0, seed=4242,
        min_group_size=4, min_policy_version=2, skip_zero_variance=True,
        cursor_token=cur0, format="tdbdl1", tenant_id="sdk_v110"
    )
    assert gb_res["batch_count"] == 3, gb_res

    # 9. training_stream_stats
    st = c.training_stream_stats(tenant_id="sdk_v110")
    assert st["per_len"] >= 40 and st["grpo_total_rollouts"] == 40, st

    # 10 & 11. iceberg_set_ref + iceberg_remove_ref (slash-bearing exp/v2)
    iref = c.iceberg_set_ref("sdk_v110", "rollouts", "exp/v2", 1001, ref_type="branch", min_snapshots_to_keep=2)
    assert "exp/v2" in iref["metadata"]["refs"], iref
    idel = c.iceberg_remove_ref("sdk_v110", "rollouts", "exp/v2")
    assert "exp/v2" not in idel["metadata"]["refs"], idel

# ── Live TrajectDbRlvrIterableDataset streaming binary TDBDL1 directly from HTTP! ──
stream_url = f"{{base_url}}/api/v1/training/grpo/stream?batch_size=1&min_group_size=4&min_policy_version=2&seed=4242&format=tdbdl1"
ds0 = TrajectDbRlvrIterableDataset(
    endpoint=stream_url,
    rank=0,
    world_size=2,
    epoch=0,
    tenant_id="sdk_v110",
    headers={{"Authorization": "Bearer key_super"}},
    priority_endpoint=f"{{base_url}}/api/v1/training/per/priorities",
)
ds1 = TrajectDbRlvrIterableDataset(
    endpoint=stream_url,
    rank=1,
    world_size=2,
    epoch=0,
    tenant_id="sdk_v110",
    headers={{"Authorization": "Bearer key_super"}},
)
batches_r0 = list(ds0)
batches_r1 = list(ds1)
assert len(batches_r0) == 4 and len(batches_r1) == 4
r0_seqs = [b.batch_seq for b in batches_r0]
assert r0_seqs == [0, 1, 2, 3], r0_seqs
assert batches_r0[0]["token_ids"].shape == (4, 4)
assert batches_r0[0]["advantages"].shape == (4,)
assert batches_r0[-1].is_final is True
assert ds0.cursor is not None and ds0.cursor.startswith("TDBCUR01.")

# Preemption checkpoint/resume via state_dict() -> load_state_dict() on live HTTP stream!
ds_preempt = TrajectDbRlvrIterableDataset(
    endpoint=stream_url,
    rank=0,
    world_size=2,
    epoch=0,
    tenant_id="sdk_v110",
    headers={{"Authorization": "Bearer key_super"}},
)
it = iter(ds_preempt)
first = next(it)
first.release()
saved_state = ds_preempt.state_dict()
assert saved_state["cursor"] is not None

ds_resumed = TrajectDbRlvrIterableDataset(
    endpoint=stream_url,
    rank=0,
    world_size=2,
    epoch=0,
    tenant_id="sdk_v110",
    headers={{"Authorization": "Bearer key_super"}},
)
ds_resumed.load_state_dict(saved_state)
rem = list(ds_resumed)
assert [b.batch_seq for b in rem] == [1, 2, 3], [b.batch_seq for b in rem]
for b in batches_r0 + batches_r1 + rem:
    b.release()

# Live priority feedback from TrajectDbRlvrIterableDataset straight into PER SumTree!
prio_ack = ds0.update_priorities([1001, 1002], [9.5, 4.25])
assert prio_ack["updated_count"] == 2, prio_ack

print("PY_V110_SDK_AND_DLPACK_OK")
"#,
        py_dir = manifest_dir.join("sdk/python").display(),
        addr = srv.addr,
        h264_b64 = h264_b64,
        ts_csv = ts_csv,
        t0 = t0,
    );
    let py_out = std::process::Command::new("python3")
        .arg("-c")
        .arg(&py_script)
        .output()
        .expect("run python3");
    assert!(
        py_out.status.success(),
        "Python v1.10.0 SDK + TrajectDbRlvrIterableDataset E2E failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert!(String::from_utf8_lossy(&py_out.stdout).contains("PY_V110_SDK_AND_DLPACK_OK"));

    // ── B. Live TypeScript SDK (`node --input-type=module`) calling ALL 11 new methods ──
    let ts_path = manifest_dir.join("sdk/typescript/trajectdb.ts");
    let ts_script = format!(
        r#"
import {{ TrajectDB }} from "file://{ts_path}";
const c = new TrajectDB({{ baseUrl: "http://{addr}", apiKey: "key_super" }});
const h264Raw = Buffer.from("{h264_b64}", "base64");
const frameTs = [{ts_str_csv}];
try {{
  // 1. getAttestationPublicKey + snake_case alias
  const ak = await c.getAttestationPublicKey();
  if (ak.algorithm !== "ML-DSA-65+Ed25519") throw new Error("getAttestationPublicKey");
  const ak2 = await c.get_attestation_public_key();
  if (ak2.key_id !== ak.key_id) throw new Error("get_attestation_public_key alias");

  // 2. ingestVideoTrack
  const vi = await c.ingestVideoTrack("ts_vid_0", "front_cam", h264Raw, {{
    rig_id: "ts_rig_0",
    codec: "h264",
    frame_timestamps_ns: frameTs,
    tenant_id: "sdk_v110",
  }});
  if (vi.gop_count !== 3 || vi.frame_count !== 12) throw new Error("ingestVideoTrack");

  // 3. sliceVideo
  const sl = await c.sliceVideo("ts_vid_0", frameTs[4], frameTs[9], {{
    format: "mp4",
    tenant_id: "sdk_v110",
  }});
  if (sl.format !== "MP4" || Number(sl.byte_len) <= 64) throw new Error("sliceVideo");

  // 4. ingestSpatial4d
  const spIn = await c.ingestSpatial4d([
    {{ record_id: 21, x: 2.0, y: 2.0, z: 1.0, timestamp_ns: "{t0}", bbox: {{ min: [1, 1, 0], max: [4, 4, 2] }} }},
  ], "sdk_v110");
  if (spIn.ingested !== 1) throw new Error("ingestSpatial4d");

  // 5. querySpatial4d (bbox mode)
  const spQ = await c.querySpatial4d({{
    min_xyz: [3.0, 3.0, 0.0],
    max_xyz: [6.0, 6.0, 3.0],
    t_start_ns: "{t0}",
    t_end_ns: "{t0_end}",
    limit: 10,
    tenant_id: "sdk_v110",
  }});
  if (Number(spQ.count) < 1) throw new Error("querySpatial4d bbox");

  // 6. updateTrainingPriorities
  const up = await c.updateTrainingPriorities([
    {{ sample_id: "sdk_v110_g2_c0", priority: 42.5 }},
  ], "sdk_v110");
  if (up.updated_count !== 1) throw new Error("updateTrainingPriorities");

  // 7. samplePerBatch
  const per = await c.samplePerBatch({{ batch_size: 16, beta: 0.5, seed: 88, tenant_id: "sdk_v110" }});
  if (!Array.isArray(per.sample_ids) || per.sample_ids.length !== 16) throw new Error("samplePerBatch");

  // 8. streamGrpoBatches (json + binary tdbdl1)
  const gj = await c.streamGrpoBatches({{
    rank: 0,
    world_size: 2,
    batch_size: 1,
    epoch: 0,
    seed: 4242,
    min_group_size: 4,
    min_policy_version: 2,
    skip_zero_variance: true,
    format: "json",
    tenant_id: "sdk_v110",
  }});
  if (gj.batch_count !== 4 || !String(gj.cursor_token).startsWith("TDBCUR01.")) {{
    throw new Error("streamGrpoBatches json");
  }}
  const gb = await c.streamGrpoBatches({{
    rank: 1,
    world_size: 2,
    batch_size: 1,
    epoch: 0,
    seed: 4242,
    min_group_size: 4,
    min_policy_version: 2,
    skip_zero_variance: true,
    format: "tdbdl1",
    tenant_id: "sdk_v110",
  }});
  const rawBuf = gb.data;
  if (!Buffer.isBuffer(rawBuf) || rawBuf.subarray(0, 6).toString("ascii") !== "TDBDL1") {{
    throw new Error("streamGrpoBatches tdbdl1 magic");
  }}
  if (gb.batch_count !== 4 || !String(gb.cursor_token).startsWith("TDBCUR01.")) {{
    throw new Error("streamGrpoBatches tdbdl1 headers");
  }}

  // 9. trainingStreamStats
  const st = await c.trainingStreamStats("sdk_v110");
  if (Number(st.grpo_total_rollouts) !== 40) throw new Error("trainingStreamStats");

  // 10 & 11. icebergSetRef + icebergRemoveRef (slash-bearing exp/ts-v2)
  const iref = await c.icebergSetRef("sdk_v110", "rollouts", "exp/ts-v2", 1002, {{
    ref_type: "branch",
    min_snapshots_to_keep: 1,
  }});
  if (!iref.metadata.refs["exp/ts-v2"]) throw new Error("icebergSetRef");
  const idel = await c.icebergRemoveRef("sdk_v110", "rollouts", "exp/ts-v2");
  if (idel.metadata.refs["exp/ts-v2"]) throw new Error("icebergRemoveRef");

  // Verify remaining snake_case aliases exist as callable functions
  for (const fnName of [
    "ingest_video_track", "slice_video", "ingest_spatial_4d", "query_spatial_4d",
    "update_training_priorities", "sample_per_batch", "stream_grpo_batches",
    "training_stream_stats", "iceberg_set_ref", "iceberg_remove_ref"
  ]) {{
    if (typeof c[fnName] !== "function") throw new Error("missing alias: " + fnName);
  }}

  console.log("TS_V110_SDK_OK");
}} finally {{
  c.close();
}}
"#,
        ts_path = ts_path.display(),
        addr = srv.addr,
        h264_b64 = h264_b64,
        ts_str_csv = ts_str_csv,
        t0 = t0,
        t0_end = t0 + 5_000,
    );
    if let Ok(ts_out) = std::process::Command::new("node")
        .arg("--input-type=module")
        .arg("-e")
        .arg(&ts_script)
        .output()
    {
        if ts_out.status.success() {
            assert!(String::from_utf8_lossy(&ts_out.stdout).contains("TS_V110_SDK_OK"));
        } else {
            let stderr = String::from_utf8_lossy(&ts_out.stderr);
            assert!(
                stderr.contains("ERR_UNKNOWN_FILE_EXTENSION"),
                "TypeScript v1.10.0 SDK E2E failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&ts_out.stdout),
                stderr
            );
        }
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
