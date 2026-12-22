//! OTLP drain, retry idempotency, and disk-full accounting regressions:
//! - a draining OTLP/gRPC server never sends `GOAWAY(ENHANCE_YOUR_CALM)` / `server_overloaded`;
//!   new and existing exports get a prompt `OK` or retryable gRPC `UNAVAILABLE` (14) answer;
//! - an identical OTLP/HTTP (protobuf or JSON) or OTLP/gRPC export retried (across `FLUSH` and
//!   restart) leaves `count()`, `sum(input_tokens)`, and `sum(cost_usd)` unchanged while distinct
//!   spans continue to ingest;
//! - a pre-WAL Merkle write I/O failure increments `trajectdb_wal_errors_total`, the documented
//!   disk-full alert counter.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::cluster::geo_replication::{
    GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
    WanStreamConfig, decode_wan_frame,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::codec::protobuf::ProtoWriter;
use trajectdb::server::grpc::{GrpcServerConfig, spawn_grpc_server};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SyncMode, TraceId, TrajectDb};

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const ENHANCE_YOUR_CALM: u32 = 0xb;
const EXPORT_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";
const HEALTH_PATH: &str = "/grpc.health.v1.Health/Check";

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "tdb_otlp_drain_{tag}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn try_write_frame(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        (len >> 16) as u8,
        (len >> 8) as u8,
        len as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        (sid >> 16) as u8,
        (sid >> 8) as u8,
        sid as u8,
    ];
    s.write_all(&hdr)?;
    s.write_all(payload)
}

fn write_frame(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    try_write_frame(s, ftype, flags, sid, payload).unwrap();
}

/// `None` on EOF, reset, or read timeout.
fn read_frame(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | hdr[2] as usize;
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).ok()?;
    Some((hdr[3], hdr[4], sid, payload))
}

fn hpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    assert!(value.len() < 127);
    out.push(value.len() as u8);
    out.extend_from_slice(value.as_bytes());
}

fn connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    write_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]);
    s
}

fn try_send_grpc_unary(
    s: &mut TcpStream,
    sid: u32,
    path: &str,
    proto: &[u8],
) -> std::io::Result<()> {
    let mut blk = Vec::new();
    hpack_literal(&mut blk, ":method", "POST");
    hpack_literal(&mut blk, ":scheme", "http");
    hpack_literal(&mut blk, ":path", path);
    hpack_literal(&mut blk, ":authority", "127.0.0.1");
    hpack_literal(&mut blk, "content-type", "application/grpc");
    hpack_literal(&mut blk, "te", "trailers");
    try_write_frame(s, FRAME_HEADERS, FLAG_END_HEADERS, sid, &blk)?;
    let mut msg = vec![0u8];
    msg.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    msg.extend_from_slice(proto);
    try_write_frame(s, FRAME_DATA, FLAG_END_STREAM, sid, &msg)?;
    s.flush()
}

fn send_grpc_headers(s: &mut TcpStream, sid: u32, path: &str) {
    let mut blk = Vec::new();
    hpack_literal(&mut blk, ":method", "POST");
    hpack_literal(&mut blk, ":scheme", "http");
    hpack_literal(&mut blk, ":path", path);
    hpack_literal(&mut blk, ":authority", "127.0.0.1");
    hpack_literal(&mut blk, "content-type", "application/grpc");
    hpack_literal(&mut blk, "te", "trailers");
    write_frame(s, FRAME_HEADERS, FLAG_END_HEADERS, sid, &blk);
    s.flush().unwrap();
}

fn send_grpc_data(s: &mut TcpStream, sid: u32, proto: &[u8]) {
    let mut msg = vec![0u8];
    msg.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    msg.extend_from_slice(proto);
    write_frame(s, FRAME_DATA, FLAG_END_STREAM, sid, &msg);
    s.flush().unwrap();
}

fn wait_ping_ack(s: &mut TcpStream) {
    let ping_payload = [1u8, 2, 3, 4, 5, 6, 7, 8];
    write_frame(s, FRAME_PING, 0, 0, &ping_payload);
    s.flush().unwrap();
    while let Some((ftype, flags, _, payload)) = read_frame(s) {
        if ftype == FRAME_SETTINGS && flags & FLAG_ACK == 0 {
            write_frame(s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = s.flush();
        } else if ftype == FRAME_PING && flags & FLAG_ACK != 0 && payload == ping_payload {
            return;
        }
    }
    panic!("did not receive PING ACK from gRPC server");
}

fn send_grpc_unary(s: &mut TcpStream, sid: u32, path: &str, proto: &[u8]) {
    try_send_grpc_unary(s, sid, path, proto).unwrap();
}

struct Outcome {
    /// `grpc-status` seen in a literal-encoded trailer block of stream `sid`.
    grpc_status: Option<u32>,
    data_bytes: Vec<u8>,
    goaway_codes: Vec<u32>,
    goaway_debug: Vec<String>,
}

/// Reads until the stream ends, the peer closes, or the 3s read timeout fires.
fn read_outcome(s: &mut TcpStream, sid: u32) -> Outcome {
    let mut out = Outcome {
        grpc_status: None,
        data_bytes: vec![],
        goaway_codes: vec![],
        goaway_debug: vec![],
    };
    while let Some((ftype, flags, fsid, payload)) = read_frame(s) {
        if ftype == FRAME_SETTINGS && flags & FLAG_ACK == 0 {
            write_frame(s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
            let _ = s.flush();
        } else if ftype == FRAME_GOAWAY && payload.len() >= 8 {
            out.goaway_codes
                .push(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
            out.goaway_debug
                .push(String::from_utf8_lossy(&payload[8..]).into_owned());
        } else if ftype == FRAME_DATA && fsid == sid {
            out.data_bytes.extend_from_slice(&payload);
            if flags & FLAG_END_STREAM != 0 {
                break;
            }
        } else if ftype == FRAME_HEADERS && fsid == sid {
            let needle = b"grpc-status";
            if let Some(p) = payload.windows(needle.len()).position(|w| w == needle) {
                let rest = &payload[p + needle.len()..];
                if rest.len() >= 2 {
                    let n = rest[0] as usize;
                    if rest.len() > n {
                        out.grpc_status = std::str::from_utf8(&rest[1..1 + n])
                            .ok()
                            .and_then(|v| v.parse().ok());
                    }
                }
            }
            if flags & FLAG_END_STREAM != 0 {
                break;
            }
        }
    }
    out
}

fn kv_str(k: &str, v: &str) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_string(1, v);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, k);
    kv.write_message(2, &av.buf);
    kv.buf
}

fn kv_int(k: &str, v: u64) -> Vec<u8> {
    let mut av = ProtoWriter::new();
    av.write_varint(3, v);
    let mut kv = ProtoWriter::new();
    kv.write_string(1, k);
    kv.write_message(2, &av.buf);
    kv.buf
}

/// An `ExportTraceServiceRequest` with `n` chat spans (fixed IDs derived from `seed`).
fn export_request_with_tokens(seed: u8, n: usize, input_tokens: u64) -> Vec<u8> {
    let mut ss = ProtoWriter::new();
    for i in 0..n {
        let mut sp = ProtoWriter::new();
        sp.write_bytes(1, &[seed; 16]);
        sp.write_bytes(2, &[seed, i as u8 + 1, 0, 0, 0, 0, 0, 1]);
        sp.write_string(5, "chat claude-4-sonnet");
        sp.write_fixed64(7, 1_770_000_000_000_000_000 + i as u64);
        sp.write_fixed64(8, 1_770_000_001_000_000_000 + i as u64);
        sp.write_message(9, &kv_str("gen_ai.operation.name", "chat"));
        sp.write_message(9, &kv_str("gen_ai.provider.name", "anthropic"));
        sp.write_message(9, &kv_str("gen_ai.request.model", "claude-4-sonnet"));
        sp.write_message(9, &kv_int("gen_ai.usage.input_tokens", input_tokens));
        sp.write_message(9, &kv_int("gen_ai.usage.output_tokens", 200));
        ss.write_message(2, &sp.into_bytes());
    }
    let mut res = ProtoWriter::new();
    res.write_message(1, &kv_str("service.name", "retry-agent"));
    let mut rs = ProtoWriter::new();
    rs.write_message(1, &res.into_bytes());
    rs.write_message(2, &ss.into_bytes());
    let mut req = ProtoWriter::new();
    req.write_message(1, &rs.into_bytes());
    req.into_bytes()
}

fn export_request(seed: u8, n: usize) -> Vec<u8> {
    export_request_with_tokens(seed, n, 1000)
}

fn export_single_json(
    seed: u8,
    input_tokens: u64,
    output_val: &str,
    custom_tag: &str,
) -> String {
    let tid = TraceId([seed; 16]).to_hex();
    let sid = SpanId([seed, 1, 0, 0, 0, 0, 0, 9]).to_hex();
    format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"corrected-agent"}}}}]}},"scopeSpans":[{{"spans":[{{
          "traceId": "{tid}",
          "spanId": "{sid}",
          "name": "chat claude-4-sonnet",
          "startTimeUnixNano": "1770000020000000000",
          "endTimeUnixNano": "1770000021000000000",
          "attributes": [
            {{"key":"gen_ai.operation.name","value":{{"stringValue":"chat"}}}},
            {{"key":"gen_ai.provider.name","value":{{"stringValue":"anthropic"}}}},
            {{"key":"gen_ai.request.model","value":{{"stringValue":"claude-4-sonnet"}}}},
            {{"key":"gen_ai.usage.input_tokens","value":{{"intValue":"{input_tokens}"}}}},
            {{"key":"gen_ai.usage.output_tokens","value":{{"intValue":"50"}}}},
            {{"key":"output.value","value":{{"stringValue":"{output_val}"}}}},
            {{"key":"custom.tag","value":{{"stringValue":"{custom_tag}"}}}}
          ]
        }}]}}]}}]}}"#
    )
}

fn export_request_json(seed: u8, n: usize, output_prefix: Option<&str>) -> String {
    let tid = TraceId([seed; 16]).to_hex();
    let mut spans = Vec::with_capacity(n);
    for i in 0..n {
        let sid = SpanId([seed, i as u8 + 1, 0, 0, 0, 0, 0, 2]).to_hex();
        let out_attr = match output_prefix {
            Some(pfx) => format!(
                r#",{{"key":"output.value","value":{{"stringValue":"{pfx}-{seed}-{i}"}}}}"#
            ),
            None => String::new(),
        };
        spans.push(format!(
            r#"{{
              "traceId": "{tid}",
              "spanId": "{sid}",
              "name": "chat claude-4-sonnet",
              "startTimeUnixNano": "{}",
              "endTimeUnixNano": "{}",
              "attributes": [
                {{"key":"gen_ai.operation.name","value":{{"stringValue":"chat"}}}},
                {{"key":"gen_ai.provider.name","value":{{"stringValue":"anthropic"}}}},
                {{"key":"gen_ai.request.model","value":{{"stringValue":"claude-4-sonnet"}}}},
                {{"key":"gen_ai.usage.input_tokens","value":{{"intValue":"500"}}}},
                {{"key":"gen_ai.usage.output_tokens","value":{{"intValue":"100"}}}}{out_attr}
              ]
            }}"#,
            1_770_000_010_000_000_000u64 + i as u64,
            1_770_000_011_000_000_000u64 + i as u64
        ));
    }
    format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"retry-agent-json"}}}}]}},"scopeSpans":[{{"spans":[{}]}}]}}]}}"#,
        spans.join(",")
    )
}

fn http_post(addr: &str, path: &str, content_type: &str, body: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn num(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Int(i) => *i as f64,
        JsonValue::Float(f) => *f,
        _ => 0.0,
    }
}

fn totals(db: &TrajectDb) -> (f64, f64, f64) {
    let r = db
        .query("SELECT count(*), sum(input_tokens), sum(cost_usd) FROM spans")
        .unwrap();
    let row = &r.rows[0];
    (num(&row[0]), num(&row[1]), num(&row[2]))
}

fn wal_errors(db: &TrajectDb) -> u64 {
    let text = db.prometheus_metrics().unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix("trajectdb_wal_errors_total "))
        .and_then(|v| v.trim().parse().ok())
        .expect("wal errors metric")
}

#[test]
fn grpc_drain_new_connection_returns_unavailable_never_enhance_your_calm() {
    let dir = temp_dir("new");
    let db = TrajectDb::open_path(&dir).unwrap();
    let srv = spawn_grpc_server(db, GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    srv.begin_drain();

    // New OTLP/gRPC export during drain must get gRPC UNAVAILABLE (14) promptly and never
    // GOAWAY(ENHANCE_YOUR_CALM) / server_overloaded.
    let start = Instant::now();
    let mut s = connect(&srv.addr);
    send_grpc_unary(&mut s, 1, EXPORT_PATH, &export_request(0x71, 1));
    let out = read_outcome(&mut s, 1);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "drain answer must be prompt (took {:?})",
        start.elapsed()
    );
    assert!(
        !out.goaway_codes.contains(&ENHANCE_YOUR_CALM),
        "drain must not look like overload: {:?} {:?}",
        out.goaway_codes,
        out.goaway_debug
    );
    assert!(
        !out.goaway_debug
            .iter()
            .any(|d| d.contains("server_overloaded")),
        "{:?}",
        out.goaway_debug
    );
    assert_eq!(
        out.grpc_status,
        Some(14),
        "new OTLP/gRPC export during drain must receive gRPC UNAVAILABLE (14), got status={:?} goaway={:?} {:?}",
        out.grpc_status,
        out.goaway_codes,
        out.goaway_debug
    );

    // Health check on a new connection during drain reports NOT_SERVING (2) with grpc-status 0.
    let mut hs = connect(&srv.addr);
    send_grpc_unary(&mut hs, 1, HEALTH_PATH, &[]);
    let hout = read_outcome(&mut hs, 1);
    assert_eq!(hout.grpc_status, Some(0));
    assert!(
        hout.data_bytes.ends_with(&[0x08, 0x02]),
        "health check during drain should return NOT_SERVING (2), got {:?}",
        hout.data_bytes
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn grpc_drain_existing_connection_gets_ok_or_unavailable_promptly() {
    let dir = temp_dir("live");
    let db = TrajectDb::open_path(&dir).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let mut s = connect(&srv.addr);
    send_grpc_unary(&mut s, 1, EXPORT_PATH, &export_request(0x72, 1));
    let ok = read_outcome(&mut s, 1);
    assert_eq!(ok.grpc_status, Some(0));

    // Open stream 3 headers and synchronize with PING/ACK so stream 3 is live before drain begins.
    send_grpc_headers(&mut s, 3, EXPORT_PATH);
    wait_ping_ack(&mut s);

    srv.begin_drain();

    let start = Instant::now();
    send_grpc_data(&mut s, 3, &export_request(0x73, 1));
    let out = read_outcome(&mut s, 3);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!out.goaway_codes.contains(&ENHANCE_YOUR_CALM));
    assert!(
        !out.goaway_debug
            .iter()
            .any(|d| d.contains("server_overloaded"))
    );
    assert!(
        matches!(out.grpc_status, Some(0) | Some(14)),
        "in-flight stream during drain must receive explicit OK or UNAVAILABLE, got status={:?} goaway={:?} {:?}",
        out.grpc_status,
        out.goaway_codes,
        out.goaway_debug
    );

    // Burst connection (preface + request in one write) during drain must receive UNAVAILABLE (14)
    // and never ENHANCE_YOUR_CALM / server_overloaded.
    let mut b = connect(&srv.addr);
    send_grpc_unary(&mut b, 1, EXPORT_PATH, &export_request(0x74, 1));
    let out_b = read_outcome(&mut b, 1);
    assert!(!out_b.goaway_codes.contains(&ENHANCE_YOUR_CALM));
    assert!(
        !out_b
            .goaway_debug
            .iter()
            .any(|d| d.contains("server_overloaded"))
    );
    assert_eq!(
        out_b.grpc_status,
        Some(14),
        "burst export during drain must receive UNAVAILABLE (14), got status={:?} goaway={:?} {:?}",
        out_b.grpc_status,
        out_b.goaway_codes,
        out_b.goaway_debug
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(dir);
}

fn assert_totals_eq(got: (f64, f64, f64), exp: (f64, f64, f64), ctx: &str) {
    assert_eq!(got.0, exp.0, "{ctx}: row count");
    assert_eq!(got.1, exp.1, "{ctx}: input_tokens sum");
    assert!(
        (got.2 - exp.2).abs() < 1e-12,
        "{ctx}: cost_usd sum {got:?} vs {exp:?}"
    );
}

#[test]
fn otlp_http_protobuf_and_json_retry_idempotent_across_flush_and_restart() {
    let dir = temp_dir("http");
    let proto_body = export_request(0x41, 10);
    let json_body = export_request_json(0x43, 5, None);
    let before;
    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        for _ in 0..2 {
            let r = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &proto_body);
            assert!(r.contains("200 OK"), "{r}");
            let rj = http_post(
                &h.addr,
                "/v1/traces",
                "application/json",
                json_body.as_bytes(),
            );
            assert!(rj.contains("200 OK"), "{rj}");
        }
        before = totals(&db);
        assert_eq!(before.0, 15.0, "duplicate OTLP/HTTP exports must not add rows");
        assert_eq!(before.1, 12_500.0);
        assert!(before.2 > 0.0, "expected non-zero estimated cost_usd");
        db.flush().unwrap();
        let r = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &proto_body);
        assert!(r.contains("200 OK"), "{r}");
        let rj = http_post(
            &h.addr,
            "/v1/traces",
            "application/json",
            json_body.as_bytes(),
        );
        assert!(rj.contains("200 OK"), "{rj}");
        assert_totals_eq(totals(&db), before, "retry after FLUSH must be a no-op");
        h.stop();
    }
    let db = TrajectDb::open_path(&dir).unwrap();
    assert_totals_eq(totals(&db), before, "restart must not change totals");
    let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let r = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &proto_body);
    assert!(r.contains("200 OK"), "{r}");
    let rj = http_post(
        &h.addr,
        "/v1/traces",
        "application/json",
        json_body.as_bytes(),
    );
    assert!(rj.contains("200 OK"), "{rj}");
    assert_totals_eq(totals(&db), before, "retry after restart must be a no-op");

    // Distinct (trace_id, span_id) spans still ingest normally.
    let fresh = export_request(0x44, 2);
    let rf = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &fresh);
    assert!(rf.contains("200 OK"), "{rf}");
    assert_eq!(totals(&db).0, 17.0);
    h.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn otlp_grpc_retry_is_idempotent_across_flush_and_restart() {
    let dir = temp_dir("grpc");
    let req = export_request(0x42, 10);
    let export = |addr: &str| {
        let mut s = connect(addr);
        send_grpc_unary(&mut s, 1, EXPORT_PATH, &req);
        assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));
    };
    let before;
    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
        export(&srv.addr);
        export(&srv.addr);
        before = totals(&db);
        assert_eq!(before.0, 10.0, "duplicate OTLP/gRPC export must not add rows");
        assert_eq!(before.1, 10_000.0);
        assert!(before.2 > 0.0, "expected non-zero estimated cost_usd");
        db.flush().unwrap();
        export(&srv.addr);
        assert_totals_eq(totals(&db), before, "retry after FLUSH");
        srv.stop();
    }
    let db = TrajectDb::open_path(&dir).unwrap();
    assert_totals_eq(totals(&db), before, "after restart");
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    export(&srv.addr);
    assert_totals_eq(totals(&db), before, "retry after restart");
    srv.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pre_wal_merkle_write_failure_increments_wal_errors_total() {
    let dir = temp_dir("enospc");
    let mut cfg = DbConfig::new(&dir);
    cfg.max_ram_index_entries = 1;
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(wal_errors(&db), 0);

    // Force a real pre-WAL Merkle storage I/O error (EISDIR) when Merkle spills its hot index
    // checkpoint during span ingest with `output_text` (runs strictly before WAL append).
    let blocker = dir
        .join("chunks")
        .join("merkle_idx")
        .join("checkpoint.meta.tmp");
    std::fs::create_dir_all(&blocker).unwrap();

    let spans = (0..2)
        .map(|i| Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: format!("chat-{i}"),
            kind: SpanKind::Llm,
            output_text: format!("assistant output payload {i} requiring a Merkle blob"),
            ..Span::default()
        })
        .collect();
    let err = db
        .ingest_spans(spans)
        .expect_err("pre-WAL Merkle storage write failure must fail the ingest");
    assert!(
        err.http_status() >= 500,
        "expected storage/io server error, got {err}"
    );
    let after_direct = wal_errors(&db);
    assert!(
        after_direct >= 1,
        "pre-WAL Merkle write failure must increment trajectdb_wal_errors_total (got {after_direct})"
    );

    // Same accounting through live OTLP/HTTP ingest with `output.value` -> `output_text`.
    let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let body = export_request_json(0x61, 2, Some("http-merkle-fail"));
    let resp = http_post(&h.addr, "/v1/traces", "application/json", body.as_bytes());
    assert!(
        resp.contains("503 ") || resp.contains("500 "),
        "expected 5xx error on pre-WAL Merkle I/O failure, got: {resp}"
    );
    let after_http = wal_errors(&db);
    assert!(
        after_http > after_direct,
        "OTLP/HTTP pre-WAL Merkle write failure must also increment trajectdb_wal_errors_total ({after_http} <= {after_direct})"
    );

    // Recovery: once storage is writable again, ingest and flush succeed with no new errors.
    std::fs::remove_dir_all(&blocker).unwrap();
    let recover_body = export_request_json(0x62, 2, Some("http-merkle-recover"));
    let recover_resp = http_post(
        &h.addr,
        "/v1/traces",
        "application/json",
        recover_body.as_bytes(),
    );
    assert!(
        recover_resp.contains("200 OK"),
        "expected recovery ingest to succeed, got: {recover_resp}"
    );
    db.flush().unwrap();
    assert_eq!(
        wal_errors(&db),
        after_http,
        "wal_errors_total must stop incrementing after storage recovers"
    );
    assert_eq!(totals(&db).0, 2.0, "recovered batch must be stored");

    h.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn otlp_corrected_payload_same_span_id_is_stored_not_dropped() {
    let dir = temp_dir("corrected");
    let v1 = export_single_json(0x51, 100, "wrong-output", "v1");
    let v2 = export_single_json(0x51, 250, "right-output", "v2");
    let v3 = export_single_json(0x51, 250, "right-output-v3", "v2");
    let v4 = export_single_json(0x51, 250, "right-output-v3", "v4");
    let grpc_v1 = export_request_with_tokens(0x52, 1, 100);
    let grpc_v2 = export_request_with_tokens(0x52, 1, 300);

    let before_restart;
    let before_restart_physical;
    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
        let physical_spans = |db: &TrajectDb| -> usize { db.stats().unwrap().total_spans };

        // Identical retry is deduplicated.
        for _ in 0..2 {
            let r = http_post(&h.addr, "/v1/traces", "application/json", v1.as_bytes());
            assert!(r.contains("200 OK"), "{r}");
        }
        assert_eq!(physical_spans(&db), 1);
        assert_eq!(totals(&db).0, 1.0);
        assert_eq!(totals(&db).1, 100.0);

        // Corrected tokens, output, and attribute with no `_version` must be stored (not dropped),
        // while SQL queries reconcile the unversioned rewrite to the latest row.
        let r2 = http_post(&h.addr, "/v1/traces", "application/json", v2.as_bytes());
        assert!(r2.contains("200 OK"), "{r2}");
        assert_eq!(physical_spans(&db), 2);
        assert_eq!(totals(&db).0, 1.0);
        assert_eq!(totals(&db).1, 250.0);
        let r2_dup = http_post(&h.addr, "/v1/traces", "application/json", v2.as_bytes());
        assert!(r2_dup.contains("200 OK"), "{r2_dup}");
        assert_eq!(physical_spans(&db), 2);
        assert_eq!(totals(&db).0, 1.0);
        assert_eq!(totals(&db).1, 250.0);

        // Output-only change must be stored.
        let r3 = http_post(&h.addr, "/v1/traces", "application/json", v3.as_bytes());
        assert!(r3.contains("200 OK"), "{r3}");
        assert_eq!(physical_spans(&db), 3);
        assert_eq!(totals(&db).0, 1.0);
        assert_eq!(totals(&db).1, 250.0);

        // Attribute-only change must be stored.
        let r4 = http_post(&h.addr, "/v1/traces", "application/json", v4.as_bytes());
        assert!(r4.contains("200 OK"), "{r4}");
        assert_eq!(physical_spans(&db), 4);
        assert_eq!(totals(&db).0, 1.0);
        assert_eq!(totals(&db).1, 250.0);

        let latest = db
            .query("SELECT output_text, attributes['custom.tag'] FROM spans")
            .unwrap()
            .rows;
        assert_eq!(latest.len(), 1);
        assert_eq!(latest[0][0], JsonValue::String("right-output-v3".into()));
        assert_eq!(latest[0][1], JsonValue::String("v4".into()));

        // Same rule over OTLP/gRPC protobuf.
        for _ in 0..2 {
            let mut s = connect(&srv.addr);
            send_grpc_unary(&mut s, 1, EXPORT_PATH, &grpc_v1);
            assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));
        }
        assert_eq!(physical_spans(&db), 5);
        assert_eq!(totals(&db).0, 2.0);
        assert_eq!(totals(&db).1, 350.0);
        let mut s2 = connect(&srv.addr);
        send_grpc_unary(&mut s2, 1, EXPORT_PATH, &grpc_v2);
        assert_eq!(read_outcome(&mut s2, 1).grpc_status, Some(0));
        assert_eq!(physical_spans(&db), 6);
        assert_eq!(totals(&db).0, 2.0);
        assert_eq!(totals(&db).1, 550.0);

        before_restart = totals(&db);
        before_restart_physical = physical_spans(&db);
        db.flush().unwrap();
        h.stop();
        srv.stop();
    }

    // After flush + restart, identical retries of the latest corrected payloads stay deduplicated.
    let db = TrajectDb::open_path(&dir).unwrap();
    let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();
    let r4_retry = http_post(&h.addr, "/v1/traces", "application/json", v4.as_bytes());
    assert!(r4_retry.contains("200 OK"), "{r4_retry}");
    let mut sg = connect(&srv.addr);
    send_grpc_unary(&mut sg, 1, EXPORT_PATH, &grpc_v2);
    assert_eq!(read_outcome(&mut sg, 1).grpc_status, Some(0));
    assert_eq!(
        db.stats().unwrap().total_spans,
        before_restart_physical,
        "identical retry of corrected payload after restart must not append physical rows"
    );
    assert_totals_eq(
        totals(&db),
        before_restart,
        "identical retry of corrected payload after restart must be a no-op",
    );
    h.stop();
    srv.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn otlp_ambiguous_response_retry_does_not_duplicate() {
    let dir = temp_dir("ambiguous");
    let db = TrajectDb::open_path(&dir).unwrap();
    let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // HTTP: send full protobuf request and drop the socket without reading the response.
    let http_body = export_request(0x81, 5);
    {
        let mut s = TcpStream::connect(&h.addr).unwrap();
        let head = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            h.addr,
            http_body.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(&http_body).unwrap();
        s.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while totals(&db).0 < 5.0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Drop `s` without reading the HTTP response (ambiguous client outcome).
    }
    let after_http = totals(&db);
    assert_eq!(after_http.0, 5.0);
    let retry_http = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &http_body);
    assert!(retry_http.contains("200 OK"), "{retry_http}");
    assert_totals_eq(
        totals(&db),
        after_http,
        "HTTP retry after ambiguous response must not duplicate",
    );

    // gRPC: send full export request, wait for commit without reading the response, then retry.
    let grpc_body = export_request(0x82, 5);
    {
        let mut s = connect(&srv.addr);
        send_grpc_unary(&mut s, 1, EXPORT_PATH, &grpc_body);
        let deadline = Instant::now() + Duration::from_secs(2);
        while totals(&db).0 < 10.0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Drop `s` without reading grpc-status (ambiguous client outcome).
    }
    let after_grpc = totals(&db);
    assert_eq!(after_grpc.0, 10.0);
    let mut s_retry = connect(&srv.addr);
    send_grpc_unary(&mut s_retry, 1, EXPORT_PATH, &grpc_body);
    assert_eq!(read_outcome(&mut s_retry, 1).grpc_status, Some(0));
    assert_totals_eq(
        totals(&db),
        after_grpc,
        "gRPC retry after ambiguous response must not duplicate",
    );

    h.stop();
    srv.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn otlp_http_and_grpc_spans_enqueue_to_wan_peer() {
    const EMAIL: &str = "alice.smith@example.com";
    let dir = temp_dir("wan_enqueue");
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_pii_redaction = true;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());

    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("acme", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    let mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db),
            reg,
            WanStreamConfig::new(us),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh.stream().register_peer(eu.clone()).unwrap();
    db.attach_wan_mesh(Arc::clone(&mesh)).unwrap();

    let h = spawn_server((*db).clone(), "127.0.0.1:0", 4).unwrap();
    let srv = spawn_grpc_server((*db).clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 1) OTLP/HTTP protobuf
    let mut proto_span = ProtoWriter::new();
    proto_span.write_bytes(1, &[0x91; 16]);
    proto_span.write_bytes(2, &[0x91, 1, 0, 0, 0, 0, 0, 1]);
    proto_span.write_string(5, "otlp-http-proto-wan");
    proto_span.write_fixed64(7, 1_770_000_100_000_000_000);
    proto_span.write_fixed64(8, 1_770_000_101_000_000_000);
    proto_span.write_message(9, &kv_str("project_id", "acme"));
    proto_span.write_message(9, &kv_str("gen_ai.operation.name", "chat"));
    proto_span.write_message(9, &kv_str("gen_ai.request.model", "claude-4-sonnet"));
    proto_span.write_message(9, &kv_str("output.value", &format!("contact {EMAIL}")));
    let mut ss = ProtoWriter::new();
    ss.write_message(2, &proto_span.into_bytes());
    let mut rs = ProtoWriter::new();
    rs.write_message(2, &ss.into_bytes());
    let mut req_proto = ProtoWriter::new();
    req_proto.write_message(1, &rs.into_bytes());
    let http_proto_body = req_proto.into_bytes();
    let r_proto = http_post(
        &h.addr,
        "/v1/traces",
        "application/x-protobuf",
        &http_proto_body,
    );
    assert!(r_proto.contains("200 OK"), "{r_proto}");

    // 2) OTLP/HTTP JSON
    let json_tid = TraceId([0x92; 16]).to_hex();
    let json_sid = SpanId([0x92, 1, 0, 0, 0, 0, 0, 1]).to_hex();
    let json_body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
          "traceId": "{json_tid}",
          "spanId": "{json_sid}",
          "name": "otlp-http-json-wan",
          "startTimeUnixNano": "1770000102000000000",
          "endTimeUnixNano": "1770000103000000000",
          "attributes": [
            {{"key":"project_id","value":{{"stringValue":"acme"}}}},
            {{"key":"output.value","value":{{"stringValue":"mail {EMAIL}"}}}}
          ]
        }}]}}]}}]}}"#
    );
    let r_json = http_post(&h.addr, "/v1/traces", "application/json", json_body.as_bytes());
    assert!(r_json.contains("200 OK"), "{r_json}");

    // 3) OTLP/gRPC protobuf
    let mut grpc_span = ProtoWriter::new();
    grpc_span.write_bytes(1, &[0x93; 16]);
    grpc_span.write_bytes(2, &[0x93, 1, 0, 0, 0, 0, 0, 1]);
    grpc_span.write_string(5, "otlp-grpc-wan");
    grpc_span.write_fixed64(7, 1_770_000_104_000_000_000);
    grpc_span.write_fixed64(8, 1_770_000_105_000_000_000);
    grpc_span.write_message(9, &kv_str("project_id", "acme"));
    grpc_span.write_message(9, &kv_str("output.value", &format!("ping {EMAIL}")));
    let mut g_ss = ProtoWriter::new();
    g_ss.write_message(2, &grpc_span.into_bytes());
    let mut g_rs = ProtoWriter::new();
    g_rs.write_message(2, &g_ss.into_bytes());
    let mut g_req = ProtoWriter::new();
    g_req.write_message(1, &g_rs.into_bytes());
    let mut s = connect(&srv.addr);
    send_grpc_unary(&mut s, 1, EXPORT_PATH, &g_req.into_bytes());
    assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));

    // 4) Tombstone-only OTLP/HTTP JSON (exercises the no-dedup-shards fast path)
    let tomb_tid = TraceId([0x94; 16]).to_hex();
    let tomb_sid = SpanId([0x94, 1, 0, 0, 0, 0, 0, 1]).to_hex();
    let tomb_body = format!(
        r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
          "traceId": "{tomb_tid}",
          "spanId": "{tomb_sid}",
          "name": "otlp-http-tombstone-wan",
          "startTimeUnixNano": "1770000106000000000",
          "endTimeUnixNano": "1770000107000000000",
          "attributes": [
            {{"key":"project_id","value":{{"stringValue":"acme"}}}},
            {{"key":"is_deleted","value":{{"boolValue":true}}}}
          ]
        }}]}}]}}]}}"#
    );
    let r_tomb = http_post(&h.addr, "/v1/traces", "application/json", tomb_body.as_bytes());
    assert!(r_tomb.contains("200 OK"), "{r_tomb}");

    assert_eq!(
        mesh.stream().enqueue_batches_for_peer(&eu, false).unwrap(),
        1,
        "OTLP exports must enqueue outbound WAN replication batches"
    );
    let batch = mesh.stream().peek_pending_batch(&eu).unwrap().unwrap();
    assert_eq!(
        batch.record_count, 4,
        "all 4 OTLP spans (HTTP proto/json, gRPC, tombstone-only) must reach the WAN frame"
    );
    let (_, payload) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
    let text = String::from_utf8(payload).unwrap();
    for expected in [
        "otlp-http-proto-wan",
        "otlp-http-json-wan",
        "otlp-grpc-wan",
        "otlp-http-tombstone-wan",
    ] {
        assert!(
            text.contains(expected),
            "expected {expected} in WAN payload"
        );
    }
    assert!(
        !text.contains(EMAIL),
        "WAN payload must carry redacted PII, not raw email"
    );
    assert!(
        text.contains("[REDACTED_EMAIL]"),
        "WAN payload must include redaction marker"
    );
    assert!(db.stats().unwrap().pii_redactions_total >= 3);

    h.stop();
    srv.stop();
    drop(mesh);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn otlp_versioned_and_tombstone_spans_enable_lww_read_dedup() {
    let dir = temp_dir("lww_dedup");
    let tid_a = TraceId([0xa1; 16]).to_hex();
    let sid_a = SpanId([0xa1, 1, 0, 0, 0, 0, 0, 1]).to_hex();
    let tid_b = TraceId([0xa2; 16]).to_hex();
    let sid_b = SpanId([0xa2, 1, 0, 0, 0, 0, 0, 1]).to_hex();

    let json_ver = |tid: &str, sid: &str, tokens: u64, out: &str, ver: u64, deleted: bool| {
        format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{
              "traceId": "{tid}",
              "spanId": "{sid}",
              "name": "lww-http-span",
              "startTimeUnixNano": "1770000200000000000",
              "endTimeUnixNano": "1770000201000000000",
              "attributes": [
                {{"key":"gen_ai.operation.name","value":{{"stringValue":"chat"}}}},
                {{"key":"gen_ai.request.model","value":{{"stringValue":"claude-4-sonnet"}}}},
                {{"key":"gen_ai.usage.input_tokens","value":{{"intValue":"{tokens}"}}}},
                {{"key":"output.value","value":{{"stringValue":"{out}"}}}},
                {{"key":"_version","value":{{"intValue":"{ver}"}}}},
                {{"key":"is_deleted","value":{{"boolValue":{deleted}}}}}
              ]
            }}]}}]}}]}}"#
        )
    };

    let grpc_peer_span = |seed: u8, tokens: u64, ver: u64, deleted: Option<u64>| {
        let mut sp = ProtoWriter::new();
        sp.write_bytes(1, &[seed; 16]);
        sp.write_bytes(2, &[seed, 1, 0, 0, 0, 0, 0, 1]);
        sp.write_string(5, "lww-grpc-span");
        sp.write_fixed64(7, 1_770_000_202_000_000_000);
        sp.write_fixed64(8, 1_770_000_203_000_000_000);
        sp.write_message(9, &kv_str("gen_ai.operation.name", "chat"));
        sp.write_message(9, &kv_str("gen_ai.request.model", "claude-4-sonnet"));
        sp.write_message(9, &kv_int("gen_ai.usage.input_tokens", tokens));
        sp.write_message(9, &kv_int("_peerdb_version", ver));
        if let Some(d) = deleted {
            sp.write_message(9, &kv_int("_peerdb_is_deleted", d));
        }
        let mut ss = ProtoWriter::new();
        ss.write_message(2, &sp.into_bytes());
        let mut rs = ProtoWriter::new();
        rs.write_message(2, &ss.into_bytes());
        let mut req = ProtoWriter::new();
        req.write_message(1, &rs.into_bytes());
        req.into_bytes()
    };

    let assert_lww_view = |db: &TrajectDb, stage: &str| {
        let t = totals(db);
        assert_eq!(t.0, 2.0, "{stage}: only winning live rows for A and C must remain");
        assert_eq!(
            t.1, 422.0,
            "{stage}: input_tokens must sum winning versions (200 + 222)"
        );
        let outs = db
            .query("SELECT output_text FROM spans")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| format!("{:?}", r[0]))
            .collect::<Vec<_>>();
        assert!(
            outs.iter().any(|s| s.contains("v2-new")),
            "{stage}: winning version v2-new missing from {outs:?}"
        );
        assert!(
            !outs.iter().any(|s| s.contains("v1-old")),
            "{stage}: stale version v1-old leaked in {outs:?}"
        );
        assert!(
            !outs.iter().any(|s| s.contains("to-delete")),
            "{stage}: tombstoned span leaked in {outs:?}"
        );
    };

    {
        let db = TrajectDb::open_path(&dir).unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        // Span A: _version 1 -> 2 over OTLP/HTTP JSON.
        for body in [
            json_ver(&tid_a, &sid_a, 100, "v1-old", 1, false),
            json_ver(&tid_a, &sid_a, 200, "v2-new", 2, false),
        ] {
            let r = http_post(&h.addr, "/v1/traces", "application/json", body.as_bytes());
            assert!(r.contains("200 OK"), "{r}");
        }

        // Span B: _version 1 -> tombstone-only batch (_version 2, is_deleted=true).
        for body in [
            json_ver(&tid_b, &sid_b, 99, "to-delete", 1, false),
            json_ver(&tid_b, &sid_b, 0, "deleted", 2, true),
        ] {
            let r = http_post(&h.addr, "/v1/traces", "application/json", body.as_bytes());
            assert!(r.contains("200 OK"), "{r}");
        }

        // Span C: _peerdb_version 1 -> 2 over OTLP/gRPC protobuf.
        for req in [
            grpc_peer_span(0xa3, 111, 1, None),
            grpc_peer_span(0xa3, 222, 2, None),
        ] {
            let mut s = connect(&srv.addr);
            send_grpc_unary(&mut s, 1, EXPORT_PATH, &req);
            assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));
        }

        // Span D: live row -> tombstone-only batch (_peerdb_is_deleted=1) over OTLP/gRPC.
        for req in [
            grpc_peer_span(0xa4, 77, 1, None),
            grpc_peer_span(0xa4, 0, 2, Some(1)),
        ] {
            let mut s = connect(&srv.addr);
            send_grpc_unary(&mut s, 1, EXPORT_PATH, &req);
            assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));
        }

        assert_lww_view(&db, "before flush");
        db.flush().unwrap();
        assert_lww_view(&db, "after flush");
        h.stop();
        srv.stop();
    }

    let db = TrajectDb::open_path(&dir).unwrap();
    assert_lww_view(&db, "after restart");
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn otlp_http_and_grpc_retry_idempotent_across_wal_replay_without_flush() {
    let dir = temp_dir("wal_replay");
    let proto_body = export_request(0x71, 6);
    let json_body = export_request_json(0x72, 4, Some("wal-replay"));
    let grpc_body = export_request(0x73, 5);
    let before;
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        let r_proto = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &proto_body);
        assert!(r_proto.contains("200 OK"), "{r_proto}");
        let r_json = http_post(&h.addr, "/v1/traces", "application/json", json_body.as_bytes());
        assert!(r_json.contains("200 OK"), "{r_json}");
        let mut s = connect(&srv.addr);
        send_grpc_unary(&mut s, 1, EXPORT_PATH, &grpc_body);
        assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));

        before = totals(&db);
        assert_eq!(before.0, 15.0);
        assert_eq!(before.1, 13_000.0);
        assert!(before.2 > 0.0, "expected non-zero estimated cost_usd");

        // Confirm no columnar segment was flushed so reopen must replay the WAL.
        let seg_dir = dir.join("segments");
        let seg_count = std::fs::read_dir(&seg_dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("tseg"))
                    .count()
            })
            .unwrap_or(0);
        assert_eq!(seg_count, 0, "expected zero flushed segments before WAL replay");

        h.stop();
        srv.stop();
        // Deliberately drop `db` without calling `db.flush()`.
    }

    let mut cfg = DbConfig::new(&dir);
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).unwrap();
    assert_totals_eq(totals(&db), before, "after WAL replay without flush");

    let h = spawn_server(db.clone(), "127.0.0.1:0", 4).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let r_proto = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &proto_body);
    assert!(r_proto.contains("200 OK"), "{r_proto}");
    let r_json = http_post(&h.addr, "/v1/traces", "application/json", json_body.as_bytes());
    assert!(r_json.contains("200 OK"), "{r_json}");
    let mut s = connect(&srv.addr);
    send_grpc_unary(&mut s, 1, EXPORT_PATH, &grpc_body);
    assert_eq!(read_outcome(&mut s, 1).grpc_status, Some(0));

    assert_totals_eq(
        totals(&db),
        before,
        "identical retries after WAL replay without flush must be no-ops",
    );

    // Distinct new spans continue to ingest normally.
    let fresh = export_request(0x74, 2);
    let rf = http_post(&h.addr, "/v1/traces", "application/x-protobuf", &fresh);
    assert!(rf.contains("200 OK"), "{rf}");
    assert_eq!(totals(&db).0, 17.0);

    h.stop();
    srv.stop();
    let _ = std::fs::remove_dir_all(dir);
}
