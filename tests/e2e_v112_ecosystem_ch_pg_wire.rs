//! End-to-End Integration Tests for TrajectDB v1.12.0 Wire & Transport Compatibility:
//! - HTTP transport request decompression (`gzip`, `deflate`, `zstd`, `413` oversized-payload cap, `400` corrupt, `415` unknown)
//! - HTTP response compression (`Accept-Encoding: gzip | zstd`, `?enable_http_compression=1`, `Vary: Accept-Encoding`, tiny-body skip)
//! - `:8081 /metrics` Prometheus completeness (governor + lock-free `trajectdb_query_duration_seconds` histogram + `trajectdb_component_ready{role="shard"}`)
//! - ClickHouse Native TCP (`:9000`) ZSTD (`0x90`) framing, HTTP `FORMAT Native` (`rev = 0`) codec, Decimal/single-quoted array/escape/whitespace/SETTINGS+FORMAT param fixes, and `begin_drain()`
//! - PGwire (`:5432`) full binary wire encoding & parameter decoding, schema-aware `Describe('S')`, Startup GUCs, `ParameterStatus`, `RESET <param>`, transactions (`'I'`/`'T'`/`'E'`), `pg_catalog`/`information_schema` BI/ORM parity, and `begin_drain()`
//! - Live OIDC JWKS auto-refresh, unknown-`kid` rotation with `>= 10s` refresh cooldown, destination URL validation, and stale-key fallback on IdP outage

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::security::{sign_jwt_hs256, JwkKey, OidcConfig, OidcVerifier};
use trajectdb::server::clickhouse_tcp::{
    clickhouse_cityhash128, decode_clickhouse_compressed_frame, decode_http_native_blocks,
    encode_clickhouse_zstd_frame, encode_http_native_block, read_ch_string, read_varint,
    spawn_clickhouse_tcp_server, strip_trailing_format, substitute_clickhouse_params,
    write_ch_string, write_varint, RowMap, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::{
    spawn_server_with_config, HttpServerConfig, MAX_DECOMPRESSED_HTTP_BODY_BYTES,
};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_v112_track3a_{tag}_{}",
        trajectdb::SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

// ============================================================================
// HTTP Helpers
// ============================================================================

struct RawHttpResp {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn send_raw_http(
    addr: &str,
    method: &str,
    target: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResp {
    let mut s = TcpStream::connect(addr).expect("connect http");
    let _ = s.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    s.flush().unwrap();

    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut headers = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    RawHttpResp {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn raw_deflate_compress(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn gzip_decompress(data: &[u8]) -> Vec<u8> {
    let mut dec = flate2::read::MultiGzDecoder::new(data);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).unwrap();
    out
}

// ============================================================================
// TEST 1: HTTP Compression (gzip/deflate/zstd, 413 oversized compressed payload, 400 corrupt, 415 unknown)
//         + Response Compression + `:8081 /metrics` Completeness & Drain
// ============================================================================

#[test]
fn test_v112_http_compression_zip_bomb_and_health_metrics_completeness() {
    let dir = temp_dir("http_comp_metrics");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.health_bind_addr = Some("127.0.0.1:0".into());
    cfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), cfg).unwrap();
    let health_addr = srv.health_addr.clone().unwrap();

    // 1. Gzip-compressed OTLP/HTTP `/v1/traces` ingest!
    let otlp_payload = r#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"ch-comp-svc"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"1112131415161718","name":"gzip_otlp_span","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000050000000","attributes":[{"key":"gen_ai.request.model","value":{"stringValue":"gpt-5-turbo"}}]}]}]}]}"#;
    let gz_otlp = gzip_compress(otlp_payload.as_bytes());
    let resp = send_raw_http(
        &srv.addr,
        "POST",
        "/v1/traces",
        &[
            ("Content-Type", "application/json"),
            ("Content-Encoding", "gzip"),
        ],
        &gz_otlp,
    );
    assert_eq!(resp.status, 200, "gzip OTLP/HTTP failed: {}", String::from_utf8_lossy(&resp.body));

    // 2. Zstd-compressed ClickHouse HTTP query (clickhouse-connect default `compress=True`!)
    let ch_sql = b"SELECT name, model FROM spans WHERE name = 'gzip_otlp_span' FORMAT JSON";
    let zstd_sql = zstd::stream::encode_all(&ch_sql[..], 3).unwrap();
    let resp_ch = send_raw_http(
        &srv.addr,
        "POST",
        "/",
        &[("Content-Encoding", "zstd")],
        &zstd_sql,
    );
    assert_eq!(resp_ch.status, 200, "zstd CH query failed: {}", String::from_utf8_lossy(&resp_ch.body));
    let ch_body = String::from_utf8_lossy(&resp_ch.body);
    assert!(ch_body.contains("gzip_otlp_span") && ch_body.contains("gpt-5-turbo"));

    // 3. Deflate (both RFC 1950 zlib AND RFC 1951 raw deflate) request decompression!
    let sql_json = br#"{"sql":"SELECT name FROM spans WHERE name = 'gzip_otlp_span'"}"#;
    for (label, payload) in [
        ("zlib", zlib_compress(sql_json)),
        ("raw_deflate", raw_deflate_compress(sql_json)),
    ] {
        let r = send_raw_http(
            &srv.addr,
            "POST",
            "/api/v1/query",
            &[
                ("Content-Type", "application/json"),
                ("Content-Encoding", "deflate"),
            ],
            &payload,
        );
        assert_eq!(r.status, 200, "deflate ({label}) failed: {}", String::from_utf8_lossy(&r.body));
        assert!(String::from_utf8_lossy(&r.body).contains("gzip_otlp_span"));
    }

    // 4. Corrupt compressed streams -> clean 400 Bad Request
    for enc in ["gzip", "deflate", "zstd"] {
        let r = send_raw_http(
            &srv.addr,
            "POST",
            "/api/v1/query",
            &[("Content-Type", "application/json"), ("Content-Encoding", enc)],
            b"definitely-corrupt-not-compressed-bytes!",
        );
        assert_eq!(r.status, 400, "corrupt {enc} must return 400, got {}", r.status);
    }

    // 5. Unknown Content-Encoding -> clean 415 Unsupported Media Type
    let r415 = send_raw_http(
        &srv.addr,
        "POST",
        "/v1/traces",
        &[("Content-Type", "application/json"), ("Content-Encoding", "br")],
        b"{}",
    );
    assert_eq!(r415.status, 415, "unknown Content-Encoding must return 415");

    // 6. Streaming Zstd oversized compressed payload (> 64 MiB uncompressed from ~4 KiB compressed!) -> 413 Payload Too Large!
    let bomb_uncomp = vec![0u8; MAX_DECOMPRESSED_HTTP_BODY_BYTES + 1024 * 1024];
    let bomb_zstd = zstd::stream::encode_all(bomb_uncomp.as_slice(), 1).unwrap();
    drop(bomb_uncomp);
    assert!(bomb_zstd.len() < 128 * 1024, "zip-bomb should compress small on wire");
    let r_bomb = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json"), ("Content-Encoding", "zstd")],
        &bomb_zstd,
    );
    assert_eq!(
        r_bomb.status, 413,
        "zip-bomb exceeding 64 MiB MUST return 413, got {} ({})",
        r_bomb.status,
        String::from_utf8_lossy(&r_bomb.body)
    );

    // 7. Response compression: seed enough data for > 512B response, test gzip, zstd, `?enable_http_compression=1`, & tiny skip
    let tid = TraceId::new_random();
    let seed_spans: Vec<Span> = (0..20)
        .map(|i| Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            name: format!("comp_row_{i}"),
            model: "gpt-5-turbo".into(),
            output_text: "payload_text_".repeat(8),
            ..Span::default()
        })
        .collect();
    db.ingest_spans(seed_spans).unwrap();
    let q_body = br#"{"sql":"SELECT name, model, output_text FROM spans"}"#;

    // 7a. `Accept-Encoding: gzip`
    let r_gz = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json"), ("Accept-Encoding", "gzip")],
        q_body,
    );
    assert_eq!(r_gz.status, 200);
    assert_eq!(r_gz.headers.get("content-encoding").map(String::as_str), Some("gzip"));
    assert!(r_gz
        .headers
        .get("vary")
        .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
    let decoded_gz = String::from_utf8(gzip_decompress(&r_gz.body)).unwrap();
    assert!(decoded_gz.contains("comp_row_19"));

    // 7b. `Accept-Encoding: zstd`
    let r_zs = send_raw_http(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json"), ("Accept-Encoding", "zstd")],
        q_body,
    );
    assert_eq!(r_zs.status, 200);
    assert_eq!(r_zs.headers.get("content-encoding").map(String::as_str), Some("zstd"));
    assert!(r_zs
        .headers
        .get("vary")
        .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
    let decoded_zs =
        String::from_utf8(zstd::stream::decode_all(r_zs.body.as_slice()).unwrap()).unwrap();
    assert!(decoded_zs.contains("comp_row_19"));

    // 7c. `?enable_http_compression=1` without `Accept-Encoding` -> gzip!
    let r_ch_comp = send_raw_http(
        &srv.addr,
        "POST",
        "/?enable_http_compression=1",
        &[],
        b"SELECT name, output_text FROM spans FORMAT JSON",
    );
    assert_eq!(r_ch_comp.status, 200);
    assert_eq!(r_ch_comp.headers.get("content-encoding").map(String::as_str), Some("gzip"));
    let decoded_ch = String::from_utf8(gzip_decompress(&r_ch_comp.body)).unwrap();
    assert!(decoded_ch.contains("comp_row_19"));

    // 7d. Tiny `< 512 B` body skips compression even when `Accept-Encoding: gzip` is sent!
    let r_tiny = send_raw_http(&srv.addr, "GET", "/healthz", &[("Accept-Encoding", "gzip")], &[]);
    assert_eq!(r_tiny.status, 200);
    assert!(!r_tiny.headers.contains_key("content-encoding"));

    // 8. Dedicated `:8081 /metrics` completeness: db metrics + governor + latency histogram + component_ready!
    let m_ready = send_raw_http(&health_addr, "GET", "/metrics", &[], &[]);
    assert_eq!(m_ready.status, 200);
    let m_text = String::from_utf8_lossy(&m_ready.body);
    assert!(
        m_text.contains("trajectdb_query_governor_max_concurrent"),
        ":8081 /metrics missing governor metrics:\n{m_text}"
    );
    assert!(
        m_text.contains("trajectdb_query_duration_seconds_bucket{le=\"0.001\"}"),
        ":8081 /metrics missing latency histogram buckets"
    );
    assert!(
        m_text.contains("trajectdb_query_duration_seconds_bucket{le=\"+Inf\"}"),
        ":8081 /metrics missing +Inf bucket"
    );
    assert!(
        m_text.contains("trajectdb_query_duration_seconds_count "),
        ":8081 /metrics missing histogram count"
    );
    let count_line = m_text
        .lines()
        .find(|l| l.starts_with("trajectdb_query_duration_seconds_count "))
        .unwrap();
    let hist_count: u64 = count_line.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(hist_count >= 3, "expected >= 3 recorded queries in histogram, got {hist_count}");
    assert!(
        m_text.contains("trajectdb_component_ready{role=\"shard\"} 1"),
        ":8081 /metrics must report component_ready=1 before drain"
    );

    // Flip drain -> `trajectdb_component_ready{role="shard"} 0` AND `/readyz -> 503`!
    srv.begin_drain();
    let m_drain = send_raw_http(&health_addr, "GET", "/metrics", &[], &[]);
    assert_eq!(m_drain.status, 200);
    let m_drain_text = String::from_utf8_lossy(&m_drain.body);
    assert!(
        m_drain_text.contains("trajectdb_component_ready{role=\"shard\"} 0"),
        ":8081 /metrics must flip component_ready=0 while draining"
    );
    let r_readyz = send_raw_http(&health_addr, "GET", "/readyz", &[], &[]);
    assert_eq!(r_readyz.status, 503);

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 2: ClickHouse TCP ZSTD (`0x90`), HTTP `FORMAT Native` (`rev = 0`),
//         Param Fixes (`Decimal`, single-quoted arrays, `\'`, whitespace, SETTINGS+FORMAT),
//         & Graceful `begin_drain()`
// ============================================================================

fn ch_hello_client(stream: &mut TcpStream) -> u64 {
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 0).unwrap(); // Client::Hello
    write_ch_string(&mut pkt, "v112-test-client").unwrap();
    write_varint(&mut pkt, 24).unwrap();
    write_varint(&mut pkt, 8).unwrap();
    write_varint(&mut pkt, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "default").unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    stream.write_all(&pkt).unwrap();
    stream.flush().unwrap();

    // Read Server::Hello (0)
    let stype = read_varint(stream).unwrap();
    assert_eq!(stype, 0, "expected Server::Hello");
    let _sname = read_ch_string(stream, 4096).unwrap();
    let _maj = read_varint(stream).unwrap();
    let _min = read_varint(stream).unwrap();
    let rev = read_varint(stream).unwrap();
    if rev >= 54058 {
        let _tz = read_ch_string(stream, 4096).unwrap();
    }
    if rev >= 54372 {
        let _disp = read_ch_string(stream, 4096).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(stream).unwrap();
    }
    // Addendum (rev >= 54458)
    if rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        stream.write_all(&add).unwrap();
        stream.flush().unwrap();
    }
    rev
}

fn ch_send_ping(stream: &mut TcpStream) {
    let mut buf = Vec::new();
    write_varint(&mut buf, 4).unwrap(); // CLIENT_PING
    stream.write_all(&buf).unwrap();
    stream.flush().unwrap();
    assert_eq!(read_varint(stream).unwrap(), 4); // SERVER_PONG
}

#[test]
fn test_v112_clickhouse_zstd_native_codec_params_and_drain() {
    // 1. ZSTD (`0x90`) frame roundtrip + CityHash128 tamper rejection + oversized compressed payload rejection!
    let payload = "TrajectDB ClickHouse ZSTD frame payload! ".repeat(500).into_bytes();
    let mut zframe = encode_clickhouse_zstd_frame(&payload);
    assert_eq!(zframe[16], 0x90, "expected ClickHouse ZSTD method byte 0x90");
    let decoded = decode_clickhouse_compressed_frame(&zframe, 1024 * 1024).unwrap();
    assert_eq!(decoded, payload);

    // 1-byte corruption fails CityHash128!
    zframe[20] ^= 0x42;
    assert!(decode_clickhouse_compressed_frame(&zframe, 1024 * 1024).is_err());

    // Zip-bomb cap: construct valid CityHash128 ZSTD frame exceeding max_bytes!
    let big = vec![0xAAu8; 64 * 1024];
    let big_zframe = encode_clickhouse_zstd_frame(&big);
    assert!(
        decode_clickhouse_compressed_frame(&big_zframe, 4096).is_err(),
        "ZSTD frame exceeding max_bytes must be rejected"
    );

    // Crafted lied-about-declared-size ZSTD frame (claims 10 bytes, expands to 4096 bytes!)
    let lied_zstd = zstd::stream::encode_all(&vec![0u8; 4096][..], 3).unwrap();
    let mut lied_body = Vec::new();
    lied_body.push(0x90u8);
    lied_body.extend_from_slice(&((9 + lied_zstd.len()) as u32).to_le_bytes());
    lied_body.extend_from_slice(&10u32.to_le_bytes()); // lie: claims only 10 bytes!
    lied_body.extend_from_slice(&lied_zstd);
    let (lh0, lh1) = clickhouse_cityhash128(&lied_body);
    let mut lied_frame = Vec::new();
    lied_frame.extend_from_slice(&lh0.to_le_bytes());
    lied_frame.extend_from_slice(&lh1.to_le_bytes());
    lied_frame.extend_from_slice(&lied_body);
    assert!(
        decode_clickhouse_compressed_frame(&lied_frame, 1024 * 1024).is_err(),
        "ZSTD frame expanding beyond declared uncompressed size must fail"
    );

    // 2. Reusable HTTP `FORMAT Native` (`rev = 0`) multi-type & multi-block roundtrip!
    let cols = vec![
        "name".to_string(),
        "tokens".to_string(),
        "cost".to_string(),
        "ok".to_string(),
        "tags".to_string(),
        "nums".to_string(),
        "attrs".to_string(),
        "note".to_string(),
    ];
    let mut r1 = RowMap::new();
    r1.insert("name".into(), JsonValue::String("alpha".into()));
    r1.insert("tokens".into(), JsonValue::Int(420));
    r1.insert("cost".into(), JsonValue::Float(0.0125));
    r1.insert("ok".into(), JsonValue::Bool(true));
    r1.insert(
        "tags".into(),
        JsonValue::Array(vec![JsonValue::String("prod".into()), JsonValue::String("v112".into())]),
    );
    r1.insert(
        "nums".into(),
        JsonValue::Array(vec![JsonValue::Int(10), JsonValue::Int(20)]),
    );
    r1.insert(
        "attrs".into(),
        JsonValue::Object(BTreeMap::from([("env".into(), JsonValue::String("us".into()))])),
    );
    r1.insert("note".into(), JsonValue::String("first".into()));

    let mut r2 = RowMap::new();
    r2.insert("name".into(), JsonValue::String("beta".into()));
    r2.insert("tokens".into(), JsonValue::Int(-7));
    r2.insert("cost".into(), JsonValue::Float(1.5));
    r2.insert("ok".into(), JsonValue::Bool(false));
    r2.insert("tags".into(), JsonValue::Array(vec![]));
    r2.insert("nums".into(), JsonValue::Array(vec![JsonValue::Int(30)]));
    r2.insert("attrs".into(), JsonValue::Object(BTreeMap::new()));
    r2.insert("note".into(), JsonValue::Null);

    let blk1 = encode_http_native_block(&cols, &[r1.clone()]);
    let blk2 = encode_http_native_block(&cols, &[r2.clone()]);
    let mut concat = Vec::new();
    concat.extend_from_slice(&blk1);
    concat.extend_from_slice(&blk2);

    // Note: blk1 has non-nullable `note` (String) and blk2 has nullable `note` (Null -> String "")
    // Single-block roundtrip preserves exact Null via Nullable(String)!
    let both_bytes = encode_http_native_block(&cols, &[r1.clone(), r2.clone()]);
    let (dec_cols, dec_rows) = decode_http_native_blocks(&both_bytes).unwrap();
    assert_eq!(dec_cols, cols);
    assert_eq!(dec_rows.len(), 2);
    assert_eq!(dec_rows[0], r1);
    assert_eq!(dec_rows[1], r2);

    // Multi-block concatenation decodes all rows!
    let (m_cols, m_rows) = decode_http_native_blocks(&concat).unwrap();
    assert_eq!(m_cols, cols);
    assert_eq!(m_rows.len(), 2);

    // 0-row schema header block preserves column names!
    let empty_blk = encode_http_native_block(&cols, &[]);
    let (e_cols, e_rows) = decode_http_native_blocks(&empty_blk).unwrap();
    assert_eq!(e_cols, cols);
    assert!(e_rows.is_empty());

    // 3. Parameter substitution & `strip_trailing_format` upgrades!
    let mut params = BTreeMap::new();
    params.insert("price".into(), "123.4567".into());
    params.insert("tags".into(), "['a, b', 'it\\'s', 'c''d']".into());
    params.insert("empty_tags".into(), "[]".into());
    params.insert("only_empty".into(), "['']".into());
    params.insert("agent".into(), "'planner'".into());

    let q_sub = substitute_clickhouse_params(
        "SELECT * FROM spans WHERE cost_usd <= { price : Decimal(10, 4) } AND model IN { tags : Array(String) } AND agent_name = { agent : String } AND note != 'it\\'s {agent:String}' AND status IN {empty_tags:Array(String)} AND provider IN ({only_empty:Array(String)})",
        &params,
    )
    .unwrap();
    assert_eq!(
        q_sub,
        "SELECT * FROM spans WHERE cost_usd <= 123.4567 AND model IN ('a, b', 'it''s', 'c''d') AND agent_name = 'planner' AND note != 'it\\'s {agent:String}' AND status IN () AND provider IN ('')"
    );

    // Invalid Decimal rejected (SQL literal escaping defense!)
    let mut bad_dec = BTreeMap::new();
    bad_dec.insert("p".into(), "1.0 OR 1=1".into());
    assert!(substitute_clickhouse_params("SELECT {p:Decimal(10, 2)}", &bad_dec).is_err());

    // `strip_trailing_format` handles SETTINGS & comments cleanly around FORMAT, while preserving DDL SETTINGS!
    assert_eq!(
        strip_trailing_format("SELECT 1 FORMAT JSONEachRow /* footer */ ;"),
        "SELECT 1"
    );
    assert_eq!(
        strip_trailing_format("SELECT 1 SETTINGS max_execution_time = 30, readonly = 1 FORMAT Native"),
        "SELECT 1"
    );
    assert_eq!(
        strip_trailing_format("SELECT 1 FORMAT TabSeparated SETTINGS max_threads = 4 /* c */ ;"),
        "SELECT 1"
    );
    let ddl = "CREATE TABLE t (id Int64) ENGINE = MergeTree ORDER BY id SETTINGS index_granularity = 8192";
    assert_eq!(strip_trailing_format(ddl), ddl);

    // 4. Live ClickHouse TCP server: ZSTD (`0x90`) compressed INSERT + `begin_drain()`!
    let dir = temp_dir("ch_tcp_zstd_drain");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ch = spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();

    let mut client_a = TcpStream::connect(ch.addr()).unwrap();
    client_a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    client_a.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let rev = ch_hello_client(&mut client_a);
    ch_send_ping(&mut client_a);

    // Send an INSERT query with compression=1 using a ZSTD (`0x90`) Client::Data block!
    let mut qpkt = Vec::new();
    write_varint(&mut qpkt, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut qpkt, "q-zstd-1").unwrap();
    write_u8_vec(&mut qpkt, 0); // client_info query_kind = 0
    write_ch_string(&mut qpkt, "").unwrap(); // end settings
    if rev >= 54441 {
        write_ch_string(&mut qpkt, "").unwrap(); // interserver secret
    }
    write_varint(&mut qpkt, 2).unwrap(); // stage = Complete
    write_varint(&mut qpkt, 1).unwrap(); // compression = ENABLED
    write_ch_string(&mut qpkt, "INSERT INTO spans (name, model) VALUES").unwrap();
    if rev >= 54459 {
        write_ch_string(&mut qpkt, "").unwrap(); // end parameters
    }
    // External tables empty terminal block (ZSTD-compressed!)
    let mut empty_blk_raw = Vec::new();
    // BlockInfo (rev >= 51903): field 1 = 0, field 2 = -1, field 0 = end
    write_varint(&mut empty_blk_raw, 1).unwrap();
    empty_blk_raw.push(0);
    write_varint(&mut empty_blk_raw, 2).unwrap();
    empty_blk_raw.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut empty_blk_raw, 0).unwrap();
    write_varint(&mut empty_blk_raw, 0).unwrap(); // 0 cols
    write_varint(&mut empty_blk_raw, 0).unwrap(); // 0 rows
    let empty_zstd = encode_clickhouse_zstd_frame(&empty_blk_raw);

    write_varint(&mut qpkt, 2).unwrap(); // CLIENT_DATA (external tables end)
    write_ch_string(&mut qpkt, "").unwrap();
    qpkt.extend_from_slice(&empty_zstd);
    client_a.write_all(&qpkt).unwrap();
    client_a.flush().unwrap();

    // Read sample header Server::Data (1) block from server
    let ptype = read_varint(&mut client_a).unwrap();
    assert_eq!(ptype, 1, "expected Server::Data sample block");
    let _tbl = read_ch_string(&mut client_a, 256).unwrap();
    // Read compressed sample block (16B checksum + 9B hdr + payload)
    let mut hdr25 = [0u8; 25];
    client_a.read_exact(&mut hdr25).unwrap();
    let comp_sz = u32::from_le_bytes(hdr25[17..21].try_into().unwrap()) as usize;
    let mut sample_rest = vec![0u8; comp_sz - 9];
    client_a.read_exact(&mut sample_rest).unwrap();

    // Send 1-row ZSTD (`0x90`) Client::Data block + empty terminal ZSTD block!
    let mut data_raw = Vec::new();
    write_varint(&mut data_raw, 1).unwrap();
    data_raw.push(0);
    write_varint(&mut data_raw, 2).unwrap();
    data_raw.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut data_raw, 0).unwrap();
    write_varint(&mut data_raw, 2).unwrap(); // 2 cols
    write_varint(&mut data_raw, 1).unwrap(); // 1 row
    // col 1: name
    write_ch_string(&mut data_raw, "name").unwrap();
    write_ch_string(&mut data_raw, "String").unwrap();
    if rev >= 54454 {
        data_raw.push(0);
    }
    write_ch_string(&mut data_raw, "zstd_tcp_span").unwrap();
    // col 2: model
    write_ch_string(&mut data_raw, "model").unwrap();
    write_ch_string(&mut data_raw, "String").unwrap();
    if rev >= 54454 {
        data_raw.push(0);
    }
    write_ch_string(&mut data_raw, "claude-opus-4").unwrap();

    let mut ins_pkts = Vec::new();
    write_varint(&mut ins_pkts, 2).unwrap(); // CLIENT_DATA
    write_ch_string(&mut ins_pkts, "").unwrap();
    ins_pkts.extend_from_slice(&encode_clickhouse_zstd_frame(&data_raw));
    write_varint(&mut ins_pkts, 2).unwrap(); // CLIENT_DATA (end)
    write_ch_string(&mut ins_pkts, "").unwrap();
    ins_pkts.extend_from_slice(&empty_zstd);
    client_a.write_all(&ins_pkts).unwrap();
    client_a.flush().unwrap();

    // Drain until SERVER_END_OF_STREAM (5)
    loop {
        let sp = read_varint(&mut client_a).unwrap();
        match sp {
            5 => break, // EndOfStream
            3 => {
                // Progress
                let _ = read_varint(&mut client_a).unwrap();
                let _ = read_varint(&mut client_a).unwrap();
                let _ = read_varint(&mut client_a).unwrap();
                let _ = read_varint(&mut client_a).unwrap();
                let _ = read_varint(&mut client_a).unwrap();
                if rev >= 54460 {
                    let _ = read_varint(&mut client_a).unwrap();
                }
            }
            14 => {
                // ProfileEvents (uncompressed 0-row block with the sample column header)
                let _ = read_ch_string(&mut client_a, 256).unwrap();
                let _ = read_varint(&mut client_a).unwrap(); // field 1
                let mut b1 = [0u8; 1];
                client_a.read_exact(&mut b1).unwrap();
                let _ = read_varint(&mut client_a).unwrap(); // field 2
                let mut b4 = [0u8; 4];
                client_a.read_exact(&mut b4).unwrap();
                let _ = read_varint(&mut client_a).unwrap(); // field 0
                let ncols = read_varint(&mut client_a).unwrap();
                let _ = read_varint(&mut client_a).unwrap(); // 0 rows
                for _ in 0..ncols {
                    let _ = read_ch_string(&mut client_a, 256).unwrap(); // name
                    let _ = read_ch_string(&mut client_a, 256).unwrap(); // type
                    if rev >= 54454 {
                        client_a.read_exact(&mut b1).unwrap();
                    }
                }
            }
            other => panic!("unexpected ClickHouse server packet {other} during ZSTD INSERT"),
        }
    }

    let check = db
        .query("SELECT name, model FROM spans WHERE name = 'zstd_tcp_span'")
        .unwrap();
    assert_eq!(check.rows.len(), 1);
    assert_eq!(check.rows[0][1].as_str(), Some("claude-opus-4"));

    // Graceful Drain (`begin_drain`): stops new connections immediately, existing client_a stays alive!
    assert!(!ch.is_draining());
    ch.begin_drain();
    assert!(ch.is_draining());
    assert!(
        TcpStream::connect_timeout(&ch.addr(), Duration::from_millis(200)).is_err(),
        "new ClickHouse TCP connection must be refused after begin_drain()"
    );
    // Existing connection client_a STILL works!
    ch_send_ping(&mut client_a);
    drop(client_a);
    ch.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_u8_vec(buf: &mut Vec<u8>, b: u8) {
    buf.push(b);
}

// ============================================================================
// PGwire Helpers
// ============================================================================

fn pg_write_msg(stream: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    stream.write_all(&[tag]).unwrap();
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(payload).unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect_with_params(addr: &str, params: &[(&str, &str)]) -> (TcpStream, BTreeMap<String, String>) {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes()); // v3.0
    for (k, v) in params {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let total_len = (payload.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    let mut server_params = BTreeMap::new();
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => {} // AuthOk
            b'S' => {
                let mut parts = body.split(|&b| b == 0);
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    server_params.insert(
                        String::from_utf8_lossy(k).to_string(),
                        String::from_utf8_lossy(v).to_string(),
                    );
                }
            }
            b'K' => {} // BackendKeyData
            b'Z' => break, // ReadyForQuery
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    (s, server_params)
}

struct PgQueryResp {
    cols: Vec<(String, u32, i16)>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
    params: Vec<(String, String)>,
    command_tag: String,
    ready_status: u8,
    error_code: Option<String>,
}

fn pg_parse_row_desc(body: &[u8]) -> Vec<(String, u32, i16)> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let z = body[pos..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        let _tbl_oid = u32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        let _att_num = u16::from_be_bytes(body[pos + 4..pos + 6].try_into().unwrap());
        let typ_oid = u32::from_be_bytes(body[pos + 6..pos + 10].try_into().unwrap());
        let _typlen = i16::from_be_bytes(body[pos + 10..pos + 12].try_into().unwrap());
        let _typmod = i32::from_be_bytes(body[pos + 12..pos + 16].try_into().unwrap());
        let fmt = i16::from_be_bytes(body[pos + 16..pos + 18].try_into().unwrap());
        pos += 18;
        out.push((name, typ_oid, fmt));
    }
    out
}

fn pg_parse_data_row(body: &[u8]) -> Vec<Option<Vec<u8>>> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut row = Vec::with_capacity(n);
    for _ in 0..n {
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            row.push(None);
        } else {
            let ulen = len as usize;
            row.push(Some(body[pos..pos + ulen].to_vec()));
            pos += ulen;
        }
    }
    row
}

fn pg_extract_err_code(body: &[u8]) -> String {
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..].iter().position(|&b| b == 0).unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == b'C' {
            return val;
        }
    }
    String::new()
}

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgQueryResp {
    let mut p = sql.as_bytes().to_vec();
    p.push(0);
    pg_write_msg(stream, b'Q', &p);
    stream.flush().unwrap();
    let mut resp = PgQueryResp {
        cols: Vec::new(),
        rows: Vec::new(),
        params: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'S' => {
                let mut parts = body.split(|&b| b == 0);
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    resp.params.push((
                        String::from_utf8_lossy(k).to_string(),
                        String::from_utf8_lossy(v).to_string(),
                    ));
                }
            }
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => resp.error_code = Some(pg_extract_err_code(&body)),
            b'Z' => {
                resp.ready_status = body[0];
                break;
            }
            _ => {}
        }
    }
    resp
}

fn pg_ext_query(
    stream: &mut TcpStream,
    sql: &str,
    param_oids: &[u32],
    param_fmts: &[i16],
    param_vals: &[Option<&[u8]>],
    result_fmts: &[i16],
) -> PgQueryResp {
    pg_ext_query_with_describe(stream, sql, param_oids, param_fmts, param_vals, result_fmts, true)
}

fn pg_ext_query_with_describe(
    stream: &mut TcpStream,
    sql: &str,
    param_oids: &[u32],
    param_fmts: &[i16],
    param_vals: &[Option<&[u8]>],
    result_fmts: &[i16],
    describe_portal: bool,
) -> PgQueryResp {
    // Parse (unnamed)
    let mut parse = Vec::new();
    parse.push(0); // stmt_name = ""
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
    for &oid in param_oids {
        parse.extend_from_slice(&oid.to_be_bytes());
    }
    pg_write_msg(stream, b'P', &parse);

    // Bind (unnamed)
    let mut bind = Vec::new();
    bind.push(0); // portal = ""
    bind.push(0); // stmt = ""
    bind.extend_from_slice(&(param_fmts.len() as u16).to_be_bytes());
    for &f in param_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    bind.extend_from_slice(&(param_vals.len() as u16).to_be_bytes());
    for pv in param_vals {
        match pv {
            None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                bind.extend_from_slice(bytes);
            }
        }
    }
    bind.extend_from_slice(&(result_fmts.len() as u16).to_be_bytes());
    for &f in result_fmts {
        bind.extend_from_slice(&f.to_be_bytes());
    }
    pg_write_msg(stream, b'B', &bind);

    if describe_portal {
        pg_write_msg(stream, b'D', b"P\0");
    }
    // Execute unlimited
    let mut exec = vec![0u8];
    exec.extend_from_slice(&0u32.to_be_bytes());
    pg_write_msg(stream, b'E', &exec);
    // Sync
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut resp = PgQueryResp {
        cols: Vec::new(),
        rows: Vec::new(),
        params: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'1' | b'2' | b'n' => {}
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'S' => {
                let mut parts = body.split(|&b| b == 0);
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    resp.params.push((
                        String::from_utf8_lossy(k).to_string(),
                        String::from_utf8_lossy(v).to_string(),
                    ));
                }
            }
            b'C' => {
                resp.command_tag =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body)).to_string();
            }
            b'E' => resp.error_code = Some(pg_extract_err_code(&body)),
            b'Z' => {
                resp.ready_status = body[0];
                break;
            }
            _ => {}
        }
    }
    resp
}

fn pg_describe_stmt(stream: &mut TcpStream, stmt_name: &str, sql: &str) -> Vec<(String, u32, i16)> {
    let mut parse = Vec::new();
    parse.extend_from_slice(stmt_name.as_bytes());
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);

    let mut desc = vec![b'S'];
    desc.extend_from_slice(stmt_name.as_bytes());
    desc.push(0);
    pg_write_msg(stream, b'D', &desc);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();

    let mut cols = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'1' | b't' | b'n' => {}
            b'T' => cols = pg_parse_row_desc(&body),
            b'E' => panic!("Describe('S') error: {}", String::from_utf8_lossy(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    cols
}

fn cell_str(cell: &Option<Vec<u8>>) -> Option<String> {
    cell.as_ref().map(|b| String::from_utf8_lossy(b).to_string())
}

fn numbers(db: &TrajectDb, sql: &str) -> Vec<i64> {
    db.query(sql)
        .unwrap_or_else(|err| panic!("{sql}: {err}"))
        .rows
        .iter()
        .map(|row| match &row[0] {
            JsonValue::Int(i) => *i,
            other => panic!("{sql}: expected integer, got {other:?}"),
        })
        .collect()
}

#[test]
fn quoted_numeric_comparisons_and_mutations() {
    let dir = temp_dir("numeric_comparisons");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let values = db.query(
        "SELECT 10 > '9' AS a, 1500.0 >= '500' AS b, 0.5 = '0.5' AS c, \
         '009' < 10 AS d, 9007199254740993 != '9007199254740992' AS e, \
         '60' > '500' AS f, 12 IN ('012', '3') AS g, 10 <= '1e1' AS h",
    ).unwrap();
    assert_eq!(values.rows, vec![vec![JsonValue::Bool(true); 8]]);
    for sql in ["SELECT 1 > 'bad'", "SELECT 1 IN ('1', 'bad')", "SELECT 'NaN' < 10"] {
        assert!(db.query(sql).is_err(), "{sql}");
    }

    for (table, ddl) in [
        ("samples", "(n Int64, threshold String, mark Int64) ENGINE = MergeTree ORDER BY n"),
        ("legacy_samples", "(n INT, threshold TEXT, mark INT)"),
    ] {
        db.query(&format!("CREATE TABLE {table} {ddl}")).unwrap();
        db.query(&format!(
            "INSERT INTO {table} VALUES (60, '500', 0), (450, '500', 0), \
             (1200, '500', 0), (5000, '500', 0)"
        )).unwrap();
        for predicate in ["n >= '500'", "n > threshold", "'500' < n + 1", "n NOT IN ('060', '0450')"] {
            let sql = format!("SELECT n FROM {table} WHERE {predicate} ORDER BY n");
            assert_eq!(numbers(&db, &sql), [1200, 5000], "{sql}");
        }
        let sql = format!("SELECT COUNT(*) FROM {table} HAVING COUNT(*) < '10'");
        assert_eq!(numbers(&db, &sql), [4]);
        db.query(&format!("UPDATE {table} SET mark = 1 WHERE n BETWEEN '500' AND '2000'"))
            .unwrap();
        assert_eq!(numbers(&db, &format!("SELECT mark FROM {table} ORDER BY n")), [0, 0, 1, 0]);
        assert!(db.query(&format!("DELETE FROM {table} WHERE n > 'bad'")).is_err());
        db.query(&format!("UPDATE {table} SET threshold = 'bad' WHERE n = 5000")).unwrap();
        assert!(db.query(&format!("UPDATE {table} SET mark = 2 WHERE n > threshold")).is_err());
        assert!(db.query(&format!("DELETE FROM {table} WHERE n > threshold")).is_err());
        assert_eq!(numbers(&db, &format!("SELECT mark FROM {table} ORDER BY n")), [0, 0, 1, 0]);
        let deleted = db.query(&format!("DELETE FROM {table} WHERE n >= '500'")).unwrap();
        assert_eq!(deleted.rows[0][1], JsonValue::Int(2));
        assert_eq!(numbers(&db, &format!("SELECT n FROM {table} ORDER BY n")), [60, 450]);
    }
    // Exercise the expression VM above its small-batch cutoff, and ensure
    // a user-defined text column is not typed by its name.
    db.query("CREATE TABLE batches (n INT, input_tokens TEXT)").unwrap();
    let tuples = (0..300).map(|i| format!("({i}, '60')")).collect::<Vec<_>>().join(", ");
    db.query(&format!("INSERT INTO batches VALUES {tuples}")).unwrap();
    for bound in ["250", "'250'"] {
        let sql = format!("SELECT COUNT(*) FROM batches WHERE n + 1 >= {bound}");
        assert_eq!(numbers(&db, &sql), [51]);
    }
    assert_eq!(numbers(&db, "SELECT COUNT(*) FROM batches WHERE input_tokens > '500'"), [300]);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn iso_bounds_on_integer_columns_and_expressions() {
    use trajectdb::memory::{MemoryRecord, MemoryTier};

    let dir = temp_dir("iso_numeric");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let midnight = 1_767_225_600_000_000_000u64;
    for valid_from_ns in [midnight - 1, midnight] {
        db.put_memory(MemoryRecord {
            memory_id: valid_from_ns.to_string(),
            tier: MemoryTier::Semantic,
            agent_name: "reader".into(),
            user_id: "u".into(),
            conversation_id: "c".into(),
            content: "test".into(),
            edges: vec![],
            confidence: 1.0,
            salience: 1.0,
            valid_from_ns,
            valid_until_ns: None,
            recorded_ns: valid_from_ns,
            superseded_by: None,
            source_trace_id: None,
            source_span_id: None,
            tags: vec![],
            attributes: BTreeMap::new(),
        }).unwrap();
    }
    for bound in ["'2026-01-01'", "1767225600000000000"] {
        let sql = format!("SELECT valid_from_ns FROM memories WHERE valid_from_ns >= {bound}");
        assert_eq!(numbers(&db, &sql), [midnight as i64], "{sql}");
    }
    db.query("CREATE TABLE epochs (n Int64) ENGINE = MergeTree ORDER BY n").unwrap();
    db.query("INSERT INTO epochs VALUES (1767225599999999999), (1767225600000000000)").unwrap();
    for predicate in [
        "'2026-01-01' <= n",
        "n IN ('2026-01-01 00:00:00')",
        "n BETWEEN '2026-01-01' AND '2026-01-02'",
    ] {
        let sql = format!("SELECT n FROM epochs WHERE {predicate}");
        assert_eq!(numbers(&db, &sql), [midnight as i64], "{sql}");
    }
    assert!(db.query("SELECT n FROM epochs WHERE n > '2026-02-31'").is_err());
    assert_eq!(db.query("SELECT now() > '2000-01-01'").unwrap().rows[0][0], JsonValue::Bool(true));
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dynamic_attribute_comparisons_across_physical_types() {
    let dir = temp_dir("numeric_attribute_segments");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let sample = |input_tokens: u64, value: JsonValue| {
        let start_ns = 1_767_225_600_000_000_000 + input_tokens;
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "sample".into(),
            input_tokens,
            start_ns,
            end_ns: start_ns + 1000,
            attributes: BTreeMap::from([("code".into(), value)]),
            ..Span::default()
        }
    };
    db.ingest_spans(vec![sample(1, JsonValue::Int(12))]).unwrap();
    db.flush().unwrap();
    db.ingest_spans(vec![
        sample(2, JsonValue::String("alice".into())),
        sample(3, JsonValue::String("012".into())),
        sample(4, JsonValue::String("12".into())),
    ]).unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for (predicate, expected) in [
            ("attributes->'code' = '012'", vec![1, 3]),
            ("'alice' != attributes->'code'", vec![1, 3, 4]),
            ("attributes->'code' = 12", vec![1, 3, 4]),
            ("attributes->'code' > 10", vec![1, 3, 4]),
            ("10 < attributes->'code'", vec![1, 3, 4]),
            ("attributes->'code' IN ('alice','012')", vec![1, 2, 3]),
            ("attributes->'code' NOT IN ('a','alice')", vec![1, 3, 4]),
            ("NULLIF(attributes->'code', 'alice') IS NOT NULL", vec![1, 3, 4]),
            ("CASE attributes->'code' WHEN 'alice' THEN 1 ELSE 0 END = 1", vec![2]),
            ("attributes->'code' IS DISTINCT FROM 'alice'", vec![1, 3, 4]),
            ("attributes->'code' IS NOT DISTINCT FROM 'alice'", vec![2]),
            ("attributes->'code' IN ('alice', input_tokens + 11)", vec![1, 2]),
            ("equals(attributes->'code', 'alice')", vec![2]),
        ] {
            let sql = format!("SELECT input_tokens FROM spans WHERE {predicate} ORDER BY input_tokens");
            assert_eq!(numbers(&db, &sql), expected, "{sql}, flushed={flushed}");
            let sql = format!("SELECT count(*) FROM spans WHERE {predicate}");
            assert_eq!(numbers(&db, &sql), [expected.len() as i64], "{sql}, flushed={flushed}");
        }
        for predicate in [
            "attributes->'code' > 'alice'",
            "input_tokens = 'alice'",
            "input_tokens IN ('1', 'alice')",
        ] {
            let sql = format!("SELECT count(*) FROM spans WHERE {predicate}");
            assert!(db.query(&sql).is_err(), "{sql}, flushed={flushed}");
        }
    }
    assert!(db.query("DELETE FROM spans WHERE input_tokens > 'alice'").is_err());
    assert_eq!(numbers(&db, "SELECT input_tokens FROM spans ORDER BY input_tokens"), [1, 2, 3, 4]);
    db.query("DELETE FROM spans WHERE attributes->'code' = 'alice'").unwrap();
    assert_eq!(numbers(&db, "SELECT input_tokens FROM spans ORDER BY input_tokens"), [1, 3, 4]);
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn numeric_span_filters_across_flush_http_pgwire_and_delete() {
    let dir = temp_dir("numeric_spans");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let spans = [60, 450, 1200, 5000].into_iter().map(|input_tokens| {
        let start_ns = 1_767_225_600_000_000_000 + input_tokens;
        Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "sample".into(),
            model: "alpha".into(),
            input_tokens,
            start_ns,
            end_ns: start_ns + 1000,
            attributes: BTreeMap::from([("amount".into(), JsonValue::Int(input_tokens as i64))]),
            ..Span::default()
        }
    }).collect();
    db.ingest_spans(spans).unwrap();
    let all = "SELECT input_tokens FROM spans ORDER BY input_tokens";
    db.query("CREATE TABLE bounds (value_text TEXT)").unwrap();
    db.query("INSERT INTO bounds VALUES ('01200')").unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
        }
        for predicate in ["input_tokens >= '500'", "input_tokens >= 500", "attributes->'amount' > '500'"] {
            let sql = format!("SELECT input_tokens FROM spans WHERE {predicate} ORDER BY input_tokens");
            assert_eq!(numbers(&db, &sql), [1200, 5000], "{sql}, flushed={flushed}");
        }
        assert_eq!(numbers(&db, "SELECT input_tokens FROM spans WHERE input_tokens BETWEEN '500' AND '2000'"), [1200]);
        assert_eq!(numbers(&db, "SELECT input_tokens FROM spans WHERE input_tokens IN ('01200')"), [1200]);
        assert_eq!(numbers(&db, "SELECT input_tokens FROM spans WHERE input_tokens IN (SELECT value_text FROM bounds)"), [1200]);
        assert_eq!(numbers(&db, "SELECT input_tokens FROM spans WHERE attributes->'amount' = '01200'"), [1200]);
        assert_eq!(numbers(&db, "SELECT COUNT(*) FROM spans WHERE attributes->'amount' IN ('060', '0450')"), [2]);
        assert_eq!(numbers(&db, "SELECT COUNT(*) FROM spans WHERE attributes->'amount' = 'bad'"), [0]);
        assert!(db.query("SELECT COUNT(*) FROM spans WHERE attributes->'amount' > 'bad'").is_err());
        assert_eq!(numbers(&db, "SELECT COUNT(*) FROM spans WHERE model = 'alpha' AND start_time >= '2026-01-01 00:00:00'"), [4]);
        assert_eq!(numbers(&db, "SELECT COUNT(*) FROM spans WHERE start_time + INTERVAL 1 HOUR > '2026-01-01 00:59:59'"), [4]);
        assert_eq!(numbers(&db, "SELECT COUNT(*) FROM spans WHERE start_time - INTERVAL 1 HOUR >= '2026-01-01'"), [0]);
        assert!(db.query("SELECT input_tokens FROM spans WHERE input_tokens > 'abc'").is_err());
    }

    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    for bound in ["%(min)s", "{min:UInt64}"] {
        let sql = format!("SELECT input_tokens FROM spans WHERE input_tokens >= {bound} ORDER BY input_tokens FORMAT TabSeparated");
        let resp = send_raw_http(&http.addr, "POST", "/?param_min=500", &[], sql.as_bytes());
        assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
        assert_eq!(String::from_utf8_lossy(&resp.body).trim(), "1200\n5000");
    }
    http.stop();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut stream, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let sql = "SELECT input_tokens FROM spans WHERE input_tokens >= $1 ORDER BY input_tokens";
    let binary = [0, 1, 0, 0, 0, 0, 0, 0, 1, 244]; // one base-10000 digit: 500
    let text = b"500".as_slice();
    for (oid, fmt, raw) in [(1700, 0, text), (1700, 1, &binary[..]), (0, 0, text), (25, 0, text)] {
        let resp = pg_ext_query(&mut stream, sql, &[oid], &[fmt], &[Some(raw)], &[0]);
        assert_eq!(resp.error_code, None, "oid={oid} fmt={fmt}");
        assert_eq!(resp.rows.len(), 2);
        assert_eq!(cell_str(&resp.rows[0][0]).as_deref(), Some("1200"));
        assert_eq!(cell_str(&resp.rows[1][0]).as_deref(), Some("5000"));
    }
    // -0.125 has weight -1, negative sign, scale 3, and one digit 1250.
    let fractional = [0, 1, 255, 255, 64, 0, 0, 3, 4, 226];
    let result = pg_ext_query(
        &mut stream,
        "SELECT 1-$1 AS difference",
        &[1700],
        &[1],
        &[Some(&fractional)],
        &[0],
    );
    assert_eq!(result.error_code, None);
    let difference = cell_str(&result.rows[0][0]).expect("numeric difference");
    assert_eq!(difference.parse::<f64>().expect("decimal"), 1.125);
    // Weight 1: a missing base-10000 group is zero; 12345.678 has
    // three groups (1, 2345, 6780) and a display scale of three.
    let padded = [0, 1, 0, 1, 0, 0, 0, 0, 0, 1];
    let grouped = [0, 3, 0, 1, 0, 0, 0, 3, 0, 1, 9, 41, 26, 124];
    for (raw, expected) in [(&padded[..], 10000.0), (&grouped[..], 12345.678)] {
        let result = pg_ext_query(&mut stream, "SELECT $1 AS amount", &[1700], &[1], &[Some(raw)], &[0]);
        assert_eq!(result.error_code, None);
        let text = cell_str(&result.rows[0][0]).expect("decoded numeric");
        assert_eq!(text.parse::<f64>().expect("decimal"), expected);
    }
    let invalid_digit = [0, 1, 0, 0, 0, 0, 0, 0, 39, 16];
    for (oid, fmt, raw) in [
        (1700, 0, b"bad".as_slice()),
        (1700, 0, b"Infinity".as_slice()),
        (1700, 1, &binary[..9]),
        (1700, 1, &invalid_digit[..]),
        (25, 0, b"bad".as_slice()),
    ] {
        let resp = pg_ext_query(&mut stream, sql, &[oid], &[fmt], &[Some(raw)], &[0]);
        assert_eq!(resp.error_code.as_deref(), Some("22P02"));
    }
    drop(stream);
    pg.stop();
    assert!(db.query("DELETE FROM spans WHERE input_tokens >= 'bad'").is_err());
    let deleted = db.query("DELETE FROM spans WHERE input_tokens >= '500'").unwrap();
    assert_eq!(deleted.rows[0][1], JsonValue::Int(2));
    assert_eq!(numbers(&db, all), [60, 450]);
    drop(db);
    let reopened = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    assert_eq!(numbers(&reopened, all), [60, 450]);
    drop(reopened);
    let _ = std::fs::remove_dir_all(dir);
}

// ============================================================================
// TEST 3: PGwire Full Ecosystem Parity (Binary Mode, Describe('S'), GUCs,
//         Transactions, pg_catalog/information_schema BI/ORM Parity, & Drain)
// ============================================================================

#[test]
fn test_v112_pgwire_binary_describe_gucs_transactions_catalog_and_drain() {
    let dir = temp_dir("pgwire_v112");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    // Seed a rich custom table + user table to verify typed binary mode, Describe('S'), & catalog!
    db.query(
        "CREATE TABLE typed_metrics (
            c_i2 Int16,
            c_i4 Int32,
            c_i8 Int64,
            c_f4 Float32,
            c_f8 Float64,
            c_bool Bool,
            c_uuid UUID,
            c_date Date,
            c_ts DateTime64(6),
            c_json JSON
        ) ENGINE = MergeTree ORDER BY c_i8",
    )
    .unwrap();
    db.query(
        "INSERT INTO typed_metrics (c_i2, c_i4, c_i8, c_f4, c_f8, c_bool, c_uuid, c_date, c_ts, c_json)
         VALUES (42, 100000, 9000000000, 1.5, 3.25, true, '12345678-1234-5678-9abc-def012345678', '2025-01-15', '2025-01-15T12:30:00.500000Z', '{\"k\":\"v\"}')",
    )
    .unwrap();
    db.query("CREATE TABLE orders (order_id BIGINT, amount DOUBLE, is_paid BOOL)")
        .unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();

    // 1. Startup GUCs (`TimeZone`, `search_path`, `application_name`, `options=-c k=v`)!
    let (mut s, startup_params) = pg_connect_with_params(
        &pg.addr,
        &[
            ("user", "trajectdb"),
            ("database", "analytics"),
            ("TimeZone", "America/New_York"),
            ("application_name", "grafana-v11"),
            ("search_path", "public,analytics"),
            ("options", "-c statement_timeout=15000 -c extra_float_digits=2"),
        ],
    );
    assert_eq!(startup_params.get("TimeZone").map(String::as_str), Some("UTC"));
    assert_eq!(startup_params.get("application_name").map(String::as_str), Some("grafana-v11"));

    let st = pg_simple(&mut s, "SHOW statement_timeout");
    assert_eq!(cell_str(&st.rows[0][0]).as_deref(), Some("15000"));
    let efd = pg_simple(&mut s, "SHOW extra_float_digits");
    assert_eq!(cell_str(&efd.rows[0][0]).as_deref(), Some("2"));
    let sp = pg_simple(&mut s, "SHOW search_path");
    assert_eq!(cell_str(&sp.rows[0][0]).as_deref(), Some("public,analytics"));

    // The advertised public schema includes custom tables outside default.
    db.query("CREATE DATABASE wire_db").unwrap();
    db.query("CREATE TABLE wire_db.wire_events (id Int64) ENGINE = MergeTree ORDER BY id").unwrap();
    db.query("INSERT INTO wire_db.wire_events VALUES (7)").unwrap();
    for source in ["public.wire_events", "trajectdb.public.wire_events"] {
        let result = pg_simple(&mut s, &format!("SELECT id FROM {source}"));
        assert!(result.error_code.is_none(), "{source}: {:?}", result.error_code);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(cell_str(&result.rows[0][0]).as_deref(), Some("7"));
    }
    db.query("DROP DATABASE wire_db").unwrap();

    // 2. `SET` emits `ParameterStatus` ('S') + `RESET <single_param>` resets ONLY that param!
    let set_tz = pg_simple(&mut s, "SET TimeZone = 'Europe/London'");
    assert_eq!(set_tz.error_code.as_deref(), Some("22023"));
    assert!(set_tz.params.is_empty());
    let utc = pg_simple(&mut s, "SET TimeZone = 'UTC'");
    assert_eq!(utc.command_tag, "SET");
    assert!(utc.params.iter().any(|(k, v)| k == "TimeZone" && v == "UTC"));
    let rst_st = pg_simple(&mut s, "RESET statement_timeout");
    assert_eq!(rst_st.command_tag, "RESET");
    assert_eq!(
        cell_str(&pg_simple(&mut s, "SHOW statement_timeout").rows[0][0]).as_deref(),
        Some("0")
    );
    // TimeZone stays UTC because non-UTC SET TimeZone was rejected!
    assert_eq!(
        cell_str(&pg_simple(&mut s, "SHOW TimeZone").rows[0][0]).as_deref(),
        Some("UTC")
    );
    let rst_tz = pg_simple(&mut s, "RESET TimeZone");
    assert!(rst_tz.params.iter().any(|(k, v)| k == "TimeZone" && v == "UTC"));

    // 3. Binary Mode (`fmt == 1`): `pg_backend_pid()` returns 4-byte INT4 BE (fixes asyncpg crash!)
    let pid_res = pg_ext_query(&mut s, "SELECT pg_backend_pid()", &[], &[], &[], &[1]);
    assert_eq!(pid_res.cols[0].1, 23, "pg_backend_pid OID must be INT4 (23)");
    assert_eq!(pid_res.cols[0].2, 1, "format must be binary (1)");
    let pid_bytes = pid_res.rows[0][0].as_ref().unwrap();
    assert_eq!(pid_bytes.len(), 4, "INT4 binary MUST be exactly 4 bytes BE");
    assert!(i32::from_be_bytes(pid_bytes.as_slice().try_into().unwrap()) >= 1);

    // 4. Full Binary Wire Encoding across ALL core PG types (`INT2`, `INT4`, `INT8`, `FLOAT4`,
    //    `FLOAT8`, `BOOL`, `UUID`, `DATE`, `TIMESTAMPTZ`, `JSONB`, `OID`)!
    let bin_row = pg_ext_query(
        &mut s,
        "SELECT c_i2, c_i4, c_i8, c_f4, c_f8, c_bool, c_uuid, c_date, c_ts, c_json FROM typed_metrics",
        &[],
        &[],
        &[],
        &[1],
    );
    assert!(bin_row.error_code.is_none(), "typed_metrics binary query failed: {:?}", bin_row.error_code);
    assert_eq!(bin_row.rows.len(), 1);
    let oids: Vec<u32> = bin_row.cols.iter().map(|c| c.1).collect();
    assert_eq!(oids, vec![21, 23, 20, 700, 701, 16, 2950, 1082, 1184, 3802]);
    let r = &bin_row.rows[0];
    assert_eq!(i16::from_be_bytes(r[0].as_ref().unwrap().as_slice().try_into().unwrap()), 42);
    assert_eq!(i32::from_be_bytes(r[1].as_ref().unwrap().as_slice().try_into().unwrap()), 100_000);
    assert_eq!(i64::from_be_bytes(r[2].as_ref().unwrap().as_slice().try_into().unwrap()), 9_000_000_000);
    assert!((f32::from_be_bytes(r[3].as_ref().unwrap().as_slice().try_into().unwrap()) - 1.5).abs() < 1e-6);
    assert!((f64::from_be_bytes(r[4].as_ref().unwrap().as_slice().try_into().unwrap()) - 3.25).abs() < 1e-9);
    assert_eq!(r[5].as_ref().unwrap().as_slice(), &[1u8]);
    let expected_uuid: [u8; 16] = [
        0x12, 0x34, 0x56, 0x78, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78,
    ];
    assert_eq!(r[6].as_ref().unwrap().as_slice(), &expected_uuid);
    // 2025-01-15 minus 2000-01-01 = 9146 days!
    assert_eq!(i32::from_be_bytes(r[7].as_ref().unwrap().as_slice().try_into().unwrap()), 9146);
    // 2025-01-15T12:30:00.500000Z minus 2000-01-01T00:00:00Z = (9146*86400 + 45000)*1_000_000 + 500_000
    let expected_ts_us = (9146i64 * 86_400 + 12 * 3600 + 30 * 60) * 1_000_000 + 500_000;
    assert_eq!(i64::from_be_bytes(r[8].as_ref().unwrap().as_slice().try_into().unwrap()), expected_ts_us);
    // JSONB binary starts with 0x01 version byte + valid JSON UTF-8!
    let jsonb_raw = r[9].as_ref().unwrap();
    assert_eq!(jsonb_raw[0], 1u8);
    assert_eq!(std::str::from_utf8(&jsonb_raw[1..]).unwrap(), "{\"k\":\"v\"}");

    // 5. Binary Parameter Decoding (`OID_UUID`, `OID_INT4`, `OID_DATE`, `OID_TIMESTAMPTZ`, `OID_JSONB`, `_text` array)!
    let i4_param = 100_000i32.to_be_bytes();
    let date_param = 9146i32.to_be_bytes();
    let ts_param = expected_ts_us.to_be_bytes();
    let mut jsonb_param = vec![1u8];
    jsonb_param.extend_from_slice(br#"{"tag":"bin"}"#);
    let p_res = pg_ext_query(
        &mut s,
        "SELECT $1::uuid AS u, $2::int4 AS n, $3::date AS d, $4::timestamptz AS ts, $5::jsonb AS j",
        &[2950, 23, 1082, 1184, 3802],
        &[1],
        &[
            Some(&expected_uuid),
            Some(&i4_param),
            Some(&date_param),
            Some(&ts_param),
            Some(&jsonb_param),
        ],
        &[0],
    );
    assert!(p_res.error_code.is_none(), "binary params failed: {:?}", p_res.error_code);
    assert_eq!(cell_str(&p_res.rows[0][0]).as_deref(), Some("12345678-1234-5678-9abc-def012345678"));
    assert_eq!(cell_str(&p_res.rows[0][1]).as_deref(), Some("100000"));
    assert_eq!(cell_str(&p_res.rows[0][2]).as_deref(), Some("2025-01-15"));
    assert_eq!(cell_str(&p_res.rows[0][3]).as_deref(), Some("2025-01-15 12:30:00.5+00"));
    assert_eq!(cell_str(&p_res.rows[0][4]).as_deref(), Some("{\"tag\":\"bin\"}"));

    // Binary PG `_text` array parameter in catalog `= ANY($1)`!
    let mut arr_bin = Vec::new();
    arr_bin.extend_from_slice(&1i32.to_be_bytes()); // ndim=1
    arr_bin.extend_from_slice(&0i32.to_be_bytes()); // has_null=0
    arr_bin.extend_from_slice(&25u32.to_be_bytes()); // elem_oid=TEXT
    arr_bin.extend_from_slice(&2i32.to_be_bytes()); // dim_len=2
    arr_bin.extend_from_slice(&1i32.to_be_bytes()); // lower_bound=1
    arr_bin.extend_from_slice(&4i32.to_be_bytes());
    arr_bin.extend_from_slice(b"uuid");
    arr_bin.extend_from_slice(&5i32.to_be_bytes());
    arr_bin.extend_from_slice(b"jsonb");
    let arr_q = pg_ext_query(
        &mut s,
        "SELECT oid, typname FROM pg_catalog.pg_type WHERE typname = ANY($1)",
        &[1009], // OID_TEXT_ARRAY
        &[1],
        &[Some(&arr_bin)],
        &[0],
    );
    let found_types: HashSet<String> = arr_q
        .rows
        .iter()
        .filter_map(|row| cell_str(&row[1]))
        .collect();
    assert_eq!(found_types, HashSet::from(["uuid".to_string(), "jsonb".to_string()]));

    // 6. Schema-Aware `Describe('S')`: live table schemas + paren/quote-aware projection!
    let d_custom = pg_describe_stmt(&mut s, "st_custom", "SELECT * FROM typed_metrics");
    let d_names: Vec<&str> = d_custom.iter().map(|c| c.0.as_str()).collect();
    let d_oids: Vec<u32> = d_custom.iter().map(|c| c.1).collect();
    assert_eq!(
        d_names,
        vec!["c_i2", "c_i4", "c_i8", "c_f4", "c_f8", "c_bool", "c_uuid", "c_date", "c_ts", "c_json"]
    );
    assert_eq!(d_oids, vec![21, 23, 20, 700, 701, 16, 2950, 1082, 1184, 3802]);

    let d_expr = pg_describe_stmt(
        &mut s,
        "st_expr",
        "SELECT c_i4, COALESCE(c_f4, 0.0) AS adj_f4, CAST(c_i8 AS TEXT) AS s_id FROM typed_metrics",
    );
    assert_eq!(d_expr.len(), 3);
    assert_eq!(d_expr[0].0, "c_i4");
    assert_eq!(d_expr[0].1, 23);
    assert_eq!(d_expr[1].0, "adj_f4");
    assert_eq!(d_expr[1].1, 700);
    assert_eq!(d_expr[2].0, "s_id");
    assert_eq!(d_expr[2].1, 25);

    // 7. Transactions (`BEGIN READ ONLY`, `START TRANSACTION`, `RELEASE SAVEPOINT`, `END`, `'I'`/`'T'`/`'E'`)!
    let r_beg_ro = pg_simple(&mut s, "BEGIN READ ONLY");
    assert_eq!(r_beg_ro.command_tag, "BEGIN");
    assert_eq!(r_beg_ro.ready_status, b'T');
    assert_eq!(
        cell_str(&pg_simple(&mut s, "SHOW transaction_read_only").rows[0][0]).as_deref(),
        Some("on")
    );
    // Write inside READ ONLY tx -> 25006 & ReadyForQuery = 'E'
    let r_bad_write = pg_simple(&mut s, "INSERT INTO orders (order_id, amount, is_paid) VALUES (1, 9.9, true)");
    assert_eq!(r_bad_write.error_code.as_deref(), Some("25006"));
    assert_eq!(r_bad_write.ready_status, b'E');
    // Subsequent query while aborted -> 25P02 & still 'E'
    let r_aborted = pg_simple(&mut s, "SELECT 1");
    assert_eq!(r_aborted.error_code.as_deref(), Some("25P02"));
    assert_eq!(r_aborted.ready_status, b'E');
    // `ROLLBACK WORK` recovers back to 'I'!
    let r_rb = pg_simple(&mut s, "ROLLBACK WORK");
    assert_eq!(r_rb.command_tag, "ROLLBACK");
    assert_eq!(r_rb.ready_status, b'I');

    let r_st = pg_simple(&mut s, "START TRANSACTION ISOLATION LEVEL SERIALIZABLE");
    assert_eq!(r_st.command_tag, "START TRANSACTION");
    assert_eq!(r_st.ready_status, b'T');
    assert_eq!(pg_simple(&mut s, "SAVEPOINT sp1").command_tag, "SAVEPOINT");
    assert_eq!(pg_simple(&mut s, "RELEASE SAVEPOINT sp1").command_tag, "RELEASE");
    let r_end = pg_simple(&mut s, "END");
    assert_eq!(r_end.command_tag, "COMMIT");
    assert_eq!(r_end.ready_status, b'I');

    // 8. `pg_catalog` & `information_schema` BI/ORM Parity!
    // 8a. `pg_type LEFT JOIN pg_class` routing (asyncpg/psycopg3 pattern!)
    let t_join = pg_simple(
        &mut s,
        "SELECT t.oid, t.typname, t.typelem, t.typarray, ns.nspname FROM pg_catalog.pg_type t LEFT JOIN pg_catalog.pg_namespace ns ON ns.oid = t.typnamespace LEFT JOIN pg_catalog.pg_class c ON c.oid = t.typrelid WHERE t.typname IN ('varchar', 'timestamptz', 'numeric', 'uuid', '_text', '_int4', '_int8')",
    );
    assert!(t_join.error_code.is_none());
    assert_eq!(t_join.cols.len(), 5);
    let t_names: HashSet<String> = t_join.rows.iter().filter_map(|r| cell_str(&r[1])).collect();
    for expected in ["varchar", "timestamptz", "numeric", "uuid", "_text", "_int4", "_int8"] {
        assert!(t_names.contains(expected), "pg_type missing '{expected}': {t_names:?}");
    }

    // 8b. `pg_attribute JOIN pg_class` with `format_type(...)`, `pg_get_expr(...)`, `obj_description(...)`, `::text`, `attnum > 0`, `NOT attisdropped`!
    let attr_q = pg_simple(
        &mut s,
        "SELECT a.attname, format_type(a.atttypid, a.atttypmod) AS formatted_type, pg_get_expr(d.adbin, d.adrelid) AS col_default, obj_description(a.attrelid, 'pg_class') AS tbl_comment, a.attnum::text AS num_txt FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid WHERE c.relname = 'typed_metrics' AND a.attnum > 0 AND NOT a.attisdropped",
    );
    assert!(attr_q.error_code.is_none());
    assert_eq!(attr_q.cols.len(), 5, "must project EXACT 5 columns, never dump raw cols!");
    assert_eq!(attr_q.cols[1].0, "formatted_type");
    assert_eq!(attr_q.cols[2].0, "col_default");
    assert_eq!(attr_q.cols[3].0, "tbl_comment");
    assert_eq!(attr_q.cols[4].0, "num_txt");
    let type_map: BTreeMap<String, String> = attr_q
        .rows
        .iter()
        .map(|r| (cell_str(&r[0]).unwrap(), cell_str(&r[1]).unwrap()))
        .collect();
    assert_eq!(type_map.get("c_i8").map(String::as_str), Some("bigint"));
    assert_eq!(type_map.get("c_f8").map(String::as_str), Some("double precision"));
    assert_eq!(type_map.get("c_ts").map(String::as_str), Some("timestamp with time zone"));
    assert_eq!(type_map.get("c_uuid").map(String::as_str), Some("uuid"));
    assert_eq!(type_map.get("c_json").map(String::as_str), Some("jsonb"));

    // 8c. `information_schema.columns` canonical PG `data_type` & `udt_name` + `NOT LIKE`, `OR`, `= ANY(current_schemas(false))`!
    let ic = pg_simple(
        &mut s,
        "SELECT column_name, data_type, udt_name FROM information_schema.columns WHERE table_name = 'typed_metrics' AND table_schema NOT LIKE 'pg_%' AND table_schema = ANY(current_schemas(false)) AND (column_name = 'c_i8' OR column_name = 'c_ts' OR column_name = 'c_f8')",
    );
    assert_eq!(ic.rows.len(), 3);
    let ic_map: BTreeMap<String, (String, String)> = ic
        .rows
        .iter()
        .map(|r| (cell_str(&r[0]).unwrap(), (cell_str(&r[1]).unwrap(), cell_str(&r[2]).unwrap())))
        .collect();
    assert_eq!(ic_map.get("c_i8"), Some(&("bigint".into(), "int8".into())));
    assert_eq!(ic_map.get("c_f8"), Some(&("double precision".into(), "float8".into())));
    assert_eq!(ic_map.get("c_ts"), Some(&("timestamp with time zone".into(), "timestamptz".into())));

    // 8d. `NOT LIKE 'pg_%'` on `pg_namespace` MUST exclude `pg_catalog`!
    let ns_nl = pg_simple(
        &mut s,
        "SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname NOT LIKE 'pg_%' AND nspname != 'information_schema'",
    );
    assert_eq!(ns_nl.rows.len(), 1);
    assert_eq!(cell_str(&ns_nl.rows[0][0]).as_deref(), Some("public"));

    // 8e. `= ANY(ARRAY['r', 'm'])` on `pg_class`!
    let cls_any = pg_simple(
        &mut s,
        "SELECT relname FROM pg_catalog.pg_class WHERE relkind = ANY(ARRAY['r', 'm']) AND relname = 'typed_metrics'",
    );
    assert_eq!(cls_any.rows.len(), 1);
    assert_eq!(cell_str(&cls_any.rows[0][0]).as_deref(), Some("typed_metrics"));

    // 8f. All new virtual catalog tables query cleanly!
    for cat_sql in [
        "SELECT indexrelid, indrelid, indisprimary FROM pg_catalog.pg_index",
        "SELECT conname, contype FROM pg_catalog.pg_constraint",
        "SELECT adrelid, adnum, adbin FROM pg_catalog.pg_attrdef",
        "SELECT objoid, description FROM pg_catalog.pg_description",
        "SELECT schemaname, viewname FROM pg_catalog.pg_views",
        "SELECT schemaname, matviewname FROM pg_catalog.pg_matviews",
        "SELECT rolname, rolsuper FROM pg_catalog.pg_roles",
        "SELECT usename, usesuper FROM pg_catalog.pg_user",
        "SELECT enumtypid, enumlabel FROM pg_catalog.pg_enum",
        "SELECT rngtypid, rngsubtype FROM pg_catalog.pg_range",
        "SELECT oid, amname FROM pg_catalog.pg_am",
        "SELECT inhrelid, inhparent FROM pg_catalog.pg_inherits",
        "SELECT oid, spcname FROM pg_catalog.pg_tablespace",
    ] {
        let cr = pg_simple(&mut s, cat_sql);
        assert!(cr.error_code.is_none(), "virtual catalog failed for `{cat_sql}`: {:?}", cr.error_code);
    }
    let am_rows = pg_simple(&mut s, "SELECT amname FROM pg_catalog.pg_am WHERE amname = 'btree'");
    assert_eq!(am_rows.rows.len(), 1);
    let ts_rows = pg_simple(&mut s, "SELECT spcname FROM pg_catalog.pg_tablespace WHERE spcname = 'pg_default'");
    assert_eq!(ts_rows.rows.len(), 1);

    // 9. Graceful Drain (`PgWireHandle::begin_drain(&self)`)!
    assert!(!pg.is_draining());
    pg.begin_drain();
    assert!(pg.is_draining());
    let pg_sock: std::net::SocketAddr = pg.addr.parse().unwrap();
    assert!(
        TcpStream::connect_timeout(&pg_sock, Duration::from_millis(200)).is_err(),
        "new PGwire connection must be refused after begin_drain()"
    );
    // Existing session `s` STILL completes queries cleanly!
    let still_ok = pg_simple(&mut s, "SELECT 1");
    assert!(still_ok.error_code.is_none());
    assert_eq!(cell_str(&still_ok.rows[0][0]).as_deref(), Some("1"));

    pg_write_msg(&mut s, b'X', &[]);
    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// TEST 4: Live OIDC JWKS Auto-Refresh, Unknown-`kid` Rotation, Rate-Limit
//         Cooldown Guard, destination-host validation Block, & Stale-Key Fallback on Outage (`P0-5`)
// ============================================================================

fn build_jwks_json(keys: &[(&str, &[u8])]) -> String {
    let arr: Vec<JsonValue> = keys
        .iter()
        .map(|(kid, secret)| {
            let jwk = JwkKey::hs256(Some((*kid).into()), secret);
            let mut m = BTreeMap::new();
            m.insert("kty".into(), JsonValue::String(jwk.kty));
            m.insert("kid".into(), JsonValue::String(jwk.kid.unwrap()));
            m.insert("alg".into(), JsonValue::String("HS256".into()));
            m.insert("use".into(), JsonValue::String("sig".into()));
            m.insert("k".into(), JsonValue::String(jwk.k.unwrap()));
            JsonValue::Object(m)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert("keys".into(), JsonValue::Array(arr));
    JsonValue::Object(root).to_canonical_string()
}

fn make_oidc_claims(sub: &str, exp: i64) -> BTreeMap<String, JsonValue> {
    let mut c = BTreeMap::new();
    c.insert("iss".into(), JsonValue::String("https://idp.v112.example".into()));
    c.insert("aud".into(), JsonValue::String("trajectdb".into()));
    c.insert("sub".into(), JsonValue::String(sub.into()));
    c.insert("role".into(), JsonValue::String("analyst".into()));
    c.insert("exp".into(), JsonValue::Int(exp));
    c
}

#[test]
fn test_v112_oidc_live_jwks_auto_refresh_rotation_cooldown_ssrf_and_outage_fallback() {
    // 1. destination-host validation Guard blocks IMDS, RFC 1918 private, plaintext non-loopback, AND loopback by default!
    for blocked_uri in [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials",
        "https://169.254.169.254/.well-known/jwks.json",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://10.0.0.1/.well-known/jwks.json",
        "https://192.168.1.1/.well-known/jwks.json",
        "http://127.0.0.1:9999/jwks.json",
        "https://127.0.0.1:9999/jwks.json",
    ] {
        let mut cfg = OidcConfig::new("https://idp.v112.example", "trajectdb");
        cfg.jwks_uri = Some(blocked_uri.into());
        let verifier = OidcVerifier::new(Some(cfg)); // allow_loopback_jwks = false by default!
        let err = verifier.refresh_jwks_from_uri().unwrap_err().to_string();
        assert!(
            err.contains("SSRF") || err.contains("refusing plaintext"),
            "expected SSRF/plaintext block for {blocked_uri}, got: {err}"
        );
    }

    // 2. Start local mock JWKS HTTP server serving `kid="k1"` initially!
    let secret_v1 = b"oidc-jwks-rotation-secret-v1-32b!";
    let secret_v2 = b"oidc-jwks-rotation-secret-v2-32b!";
    let served_body = Arc::new(Mutex::new(build_jwks_json(&[("k1", secret_v1)])));
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let jwks_addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let body_srv = served_body.clone();
    let count_srv = fetch_count.clone();
    let stop_srv = stop_flag.clone();
    let srv_join = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if stop_srv.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_buf = [0u8; 1024];
                    let _ = stream.read(&mut req_buf);
                    count_srv.fetch_add(1, Ordering::SeqCst);
                    let body = body_srv.lock().unwrap().clone();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    // Configure OidcVerifier with ONLY `jwks_uri` (empty static `jwks`!) and explicit loopback opt-in
    let mut cfg = OidcConfig::new("https://idp.v112.example", "trajectdb");
    cfg.jwks_uri = Some(format!("http://{jwks_addr}/.well-known/jwks.json"));
    cfg.validate().expect("jwks_uri alone must pass OidcConfig::validate()");
    let verifier = OidcVerifier::new(Some(cfg)).with_allow_loopback_jwks(true);

    // 2a. Initial verification auto-bootstraps `k1` from mock JWKS server!
    let claims = make_oidc_claims("alice@v112.io", 1_900_000_000);
    let jwt_v1 = sign_jwt_hs256(Some("k1"), &claims, secret_v1);
    let verified_v1 = verifier.verify_jwt_at(&jwt_v1, 1_800_000_000).unwrap();
    assert_eq!(verified_v1.sub, "alice@v112.io");
    assert_eq!(verified_v1.kid.as_deref(), Some("k1"));
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    // Repeat verify uses cached `k1` (ZERO extra HTTP fetches!)
    assert!(verifier.verify_jwt_at(&jwt_v1, 1_800_000_000).is_ok());
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);

    // 2b. Live Key Rotation: mock server rotates to `k2`; unknown-`kid` token auto-triggers forced refresh!
    *served_body.lock().unwrap() = build_jwks_json(&[("k2", secret_v2)]);
    let jwt_v2 = sign_jwt_hs256(Some("k2"), &claims, secret_v2);
    let verified_v2 = verifier.verify_jwt_at(&jwt_v2, 1_800_000_000).unwrap();
    assert_eq!(verified_v2.sub, "alice@v112.io");
    assert_eq!(verified_v2.kid.as_deref(), Some("k2"));
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
    // Old `k1` is now evicted!
    assert!(verifier.verify_jwt_at(&jwt_v1, 1_800_000_000).is_err());

    // 2c. resource-limit Guard: flooding 20 random unknown `kid`s within the 10s cooldown MUST trigger 0 extra HTTP fetches!
    for i in 0..20 {
        let bogus_kid = format!("attacker-kid-{i}");
        let bogus_jwt = sign_jwt_hs256(Some(&bogus_kid), &claims, b"wrong-secret");
        assert!(verifier.verify_jwt_at(&bogus_jwt, 1_800_000_000).is_err());
    }
    assert_eq!(
        fetch_count.load(Ordering::SeqCst),
        2,
        "unknown-kid cooldown (>= 10s) MUST prevent outbound JWKS DoS flood!"
    );

    // 2d. IdP Outage Resilience: shut down mock JWKS server -> explicit refresh returns Err,
    //     error count increments, AND last-known-good `k2` stays cached and keeps verifying!
    stop_flag.store(true, Ordering::SeqCst);
    srv_join.join().unwrap();

    assert!(verifier.refresh_jwks_from_uri().is_err());
    let (ok_cnt, err_cnt, last_err) = verifier.jwks_refresh_stats();
    assert_eq!(ok_cnt, 2);
    assert_eq!(err_cnt, 1);
    assert!(last_err.is_some());

    let verified_during_outage = verifier.verify_jwt_at(&jwt_v2, 1_800_000_000).unwrap();
    assert_eq!(verified_during_outage.sub, "alice@v112.io");
    assert_eq!(verified_during_outage.kid.as_deref(), Some("k2"));
}

#[test]
fn pgwire_statement_shape_ignores_layout() {
    let dir = temp_dir("tdb");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for model in ["alpha", "beta", "beta"] {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            model: model.into(),
            name: "request".into(),
            ..Span::default()
        })
        .unwrap();
    }
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let control = pg_simple(
        &mut s,
        "SELECT model, count(*) AS calls FROM spans GROUP BY model ORDER BY model",
    );
    assert_eq!(control.command_tag, "SELECT 2");
    assert_eq!(cell_str(&control.rows[1][1]).as_deref(), Some("2"));
    let plain = pg_simple(&mut s, "SELECT model FROM spans ORDER BY model LIMIT 3");
    assert_eq!(plain.rows.len(), 3);
    let version = pg_simple(&mut s, "SELECT version()");
    assert_eq!(version.rows.len(), 1);

    for (sql, expected) in [
        (
            "SELECT\n model, count(*) AS calls\nFROM spans GROUP BY model ORDER BY model",
            &control,
        ),
        ("SELECT\tmodel FROM spans ORDER BY model LIMIT 3", &plain),
        (
            "/* dashboard */ SELECT model FROM spans ORDER BY model LIMIT 3",
            &plain,
        ),
        (
            "-- remark\nSELECT model FROM spans ORDER BY model LIMIT 3",
            &plain,
        ),
        (
            "SELECT/* inline */model FROM spans ORDER BY model LIMIT 3",
            &plain,
        ),
        (
            "WITH\n t AS (SELECT model FROM spans) SELECT model FROM t ORDER BY model LIMIT 3",
            &plain,
        ),
        ("SELECT\n version()", &version),
    ] {
        let names =
            |cols: &[(String, u32, i16)]| cols.iter().map(|c| c.0.clone()).collect::<Vec<_>>();
        let described = pg_describe_stmt(&mut s, "", sql);
        assert!(
            !described.is_empty(),
            "Describe(S) returned NoData for {sql}"
        );
        if !sql.contains("version()") {
            assert_eq!(
                names(&described),
                names(&expected.cols),
                "Describe(S) {sql}"
            );
        }
        for got in [
            pg_simple(&mut s, sql),
            pg_ext_query(&mut s, sql, &[], &[], &[], &[]),
        ] {
            assert_eq!(got.error_code, None, "{sql}");
            assert_eq!(names(&got.cols), names(&expected.cols), "{sql}");
            assert_eq!(got.rows, expected.rows, "{sql}");
            assert_eq!(got.command_tag, expected.command_tag, "{sql}");
        }
    }
    let alias = "/* client */ SELECT\n model AS \"A  B\" FROM spans LIMIT 1";
    assert_eq!(pg_describe_stmt(&mut s, "", alias)[0].0, "A  B");
    assert_eq!(pg_simple(&mut s, alias).cols[0].0, "A  B");
    let ddl = "CREATE TABLE metrics (x Int64) ENGINE = MergeTree ORDER BY x";
    assert!(pg_describe_stmt(&mut s, "", ddl).is_empty());
    assert_eq!(pg_simple(&mut s, ddl).command_tag, "CREATE TABLE");
    for sql in [
        "INSERT\nINTO metrics VALUES (1)",
        "/* c */ INSERT INTO metrics VALUES (2)",
    ] {
        let inserted = pg_simple(&mut s, sql);
        assert!(inserted.cols.is_empty());
        assert_eq!(inserted.command_tag, "INSERT 0 1", "{sql}");
    }
    let set = pg_simple(&mut s, "SET application_name = 'x'");
    assert!(set.cols.is_empty());
    assert_eq!(set.command_tag, "SET");
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pgwire_parameter_description_matches_binary_bind() {
    fn parameters(s: &mut TcpStream, sql: &str, supplied: &[u32]) -> Vec<u32> {
        let mut parse = vec![0];
        parse.extend_from_slice(sql.as_bytes());
        parse.push(0);
        parse.extend_from_slice(&(supplied.len() as u16).to_be_bytes());
        for oid in supplied {
            parse.extend_from_slice(&oid.to_be_bytes());
        }
        pg_write_msg(s, b'P', &parse);
        pg_write_msg(s, b'D', b"S\0");
        pg_write_msg(s, b'S', &[]);
        s.flush().unwrap();
        let mut descr = None;
        loop {
            let (tag, body) = pg_read_msg(s);
            match tag {
                b't' => {
                    let n = u16::from_be_bytes(body[..2].try_into().unwrap()) as usize;
                    assert_eq!(body.len(), 2 + 4 * n);
                    descr = Some(
                        body[2..]
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .copied()
                            .map(u32::from_be_bytes)
                            .collect(),
                    );
                }
                b'E' => panic!("{sql}: {}", String::from_utf8_lossy(&body)),
                b'Z' => return descr.expect("ParameterDescription"),
                _ => {}
            }
        }
    }
    let dir = temp_dir("tdb");
    let mut cfg = DbConfig::new(&dir);
    cfg.auto_cost_estimation = false;
    let db = TrajectDb::open(cfg).unwrap();
    for (duration, cost) in [(500_000, 0.1), (2_000_000, 0.6), (10_000_000, 0.9)] {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "request".into(),
            model: "gpt-5".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_000_000 + duration,
            cost_usd: cost,
            ..Span::default()
        })
        .unwrap();
    }
    db.query("CREATE TABLE ev (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let sql = "SELECT duration_ns FROM spans WHERE duration_ns > $1 ORDER BY duration_ns";
    for (statement, expected) in [
        (sql, vec![20]),
        ("SELECT cost_usd FROM spans WHERE cost_usd >= $1", vec![701]),
        (
            "SELECT model FROM spans WHERE start_ns >= $1::bigint AND model = $2",
            vec![20, 25],
        ),
        (
            "SELECT id FROM ev WHERE id = $1 AND ts >= $2",
            vec![20, 1184],
        ),
        (
            "SELECT model FROM spans WHERE duration_ns BETWEEN $1 AND $2 AND cost_usd IN ($3,$4)",
            vec![20, 20, 701, 701],
        ),
        (
            "SELECT model FROM spans WHERE $1 < duration_ns LIMIT $2 OFFSET $3",
            vec![20, 20, 20],
        ),
        (
            "INSERT INTO ev (ts,id) VALUES ($1,$2),($3,$4)",
            vec![1184, 20, 1184, 20],
        ),
        (
            "SELECT CAST($1 AS float4), $2::integer, $3::bool, $4",
            vec![700, 23, 16, 25],
        ),
        (
            "SELECT '$7', model FROM spans WHERE model=$1 /* $2::bigint */",
            vec![25],
        ),
        (
            "SELECT model FROM spans WHERE model=$1 AND cost_usd > $1::float8",
            vec![701],
        ),
        // Types Bind cannot decode in binary are announced as text, including the cast form.
        (
            "SELECT $1::time, $2::interval, $3::bytea, CAST($4 AS bytea), $5::time[], $6::bytea[]",
            vec![25, 25, 25, 25, 1009, 1009],
        ),
        // Multi-word cast types are read whole; timetz has no binary decoder, so it is text.
        (
            "SELECT model FROM spans WHERE start_ns >= $1::timestamp with time zone \
             AND end_ns >= $2::timestamp without time zone AND $3::time with time zone IS NOT NULL \
             AND model = $4::character varying AND cost_usd > $5::double precision \
             AND end_ns >= CAST($6 AS timestamp(3) with time zone)",
            vec![1184, 1114, 25, 1043, 701, 1184],
        ),
    ] {
        assert_eq!(parameters(&mut s, statement, &[]), expected, "{statement}");
    }
    // A client-declared type with no binary decoder fails closed instead of binding the raw
    // bytes as a quoted string. The text format of the same type still binds.
    for (oid, payload) in [
        (17u32, &b"\xff\x00"[..]),
        (1083, &[0u8; 8][..]),
        (1186, &[0u8; 16][..]),
    ] {
        assert_eq!(parameters(&mut s, "SELECT $1 AS v", &[oid]), [oid]);
        let r = pg_ext_query(&mut s, "SELECT $1 AS v", &[oid], &[1], &[Some(payload)], &[0]);
        assert_eq!(r.error_code.as_deref(), Some("42883"), "binary OID {oid}");
        assert!(r.rows.is_empty(), "binary OID {oid}");
        assert_eq!(r.ready_status, b'I');
    }
    let text_time = pg_ext_query(&mut s, "SELECT $1 AS v", &[1083], &[0], &[Some(b"12:00:00")], &[0]);
    assert_eq!(text_time.error_code, None);
    assert_eq!(text_time.rows, vec![vec![Some(b"12:00:00".to_vec())]]);
    // The announced text type round-trips through a binary Bind.
    let bytea = pg_ext_query(&mut s, "SELECT $1::bytea AS v", &[], &[1], &[Some(b"abc")], &[0]);
    assert_eq!(bytea.error_code, None);
    assert_eq!(bytea.rows, vec![vec![Some(b"abc".to_vec())]]);
    assert_eq!(parameters(&mut s, sql, &[23]), [23]);
    let cutoff = 1_000_000i64.to_be_bytes();
    for supplied in [&[][..], &[0][..], &[20][..]] {
        let result = pg_ext_query(&mut s, sql, supplied, &[1], &[Some(&cutoff)], &[0]);
        assert_eq!(result.error_code, None);
        let durations: Vec<_> = result
            .rows
            .iter()
            .map(|row| cell_str(&row[0]).unwrap())
            .collect();
        assert_eq!(durations, ["2000000", "10000000"]);
    }
    let cost = 0.5f64.to_be_bytes();
    let result = pg_ext_query(
        &mut s,
        "SELECT model FROM spans WHERE cost_usd > $1 AND model=$2",
        &[],
        &[1],
        &[Some(&cost), Some(b"gpt-5")],
        &[0],
    );
    assert_eq!(result.rows.len(), 2);
    // Multi-word cast types also run, not only Describe: Bind and Execute each form. A binary
    // timestamp is microseconds since 2000-01-01 UTC; every span starts at 2023-11-14 22:13:20 UTC.
    const ALL: &[&str] = &["500000", "2000000", "10000000"];
    const LONG: &[&str] = &["2000000", "10000000"];
    const NO_ROWS: &[&str] = &[];
    let pg_micros = |unix_secs: i64| ((unix_secs - 946_684_800) * 1_000_000).to_be_bytes();
    let before = pg_micros(1_699_920_000); // 2023-11-14 00:00:00 UTC
    let after = pg_micros(1_700_006_400); // 2023-11-15 00:00:00 UTC
    let half = 0.5f64.to_be_bytes();
    for (statement, value_format, value, expected) in [
        (
            "SELECT duration_ns FROM spans WHERE start_ns >= $1::timestamp with time zone ORDER BY duration_ns",
            1i16,
            &before[..],
            ALL,
        ),
        (
            "SELECT duration_ns FROM spans WHERE start_ns >= $1::timestamp with time zone ORDER BY duration_ns",
            1,
            &after[..],
            NO_ROWS,
        ),
        (
            "SELECT duration_ns FROM spans WHERE start_ns >= $1::timestamp without time zone ORDER BY duration_ns",
            1,
            &before[..],
            ALL,
        ),
        (
            "SELECT duration_ns FROM spans WHERE start_ns >= CAST($1 AS timestamp(3) with time zone) ORDER BY duration_ns",
            1,
            &after[..],
            NO_ROWS,
        ),
        (
            "SELECT duration_ns FROM spans WHERE cost_usd > $1::double precision ORDER BY duration_ns",
            1,
            &half[..],
            LONG,
        ),
        (
            "SELECT duration_ns FROM spans WHERE model = $1::character varying ORDER BY duration_ns",
            0,
            &b"gpt-5"[..],
            ALL,
        ),
        (
            "SELECT duration_ns FROM spans WHERE model = CAST($1 AS character varying(16)) ORDER BY duration_ns",
            0,
            &b"gpt-5"[..],
            ALL,
        ),
    ] {
        let r = pg_ext_query(&mut s, statement, &[], &[value_format], &[Some(value)], &[0]);
        assert_eq!(r.error_code, None, "{statement}");
        let got: Vec<String> = r.rows.iter().map(|row| cell_str(&row[0]).unwrap()).collect();
        assert_eq!(got, expected, "{statement}");
    }
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

fn pg_execute_binary(s: &mut TcpStream, stmt: &str, describe: bool) -> PgQueryResp {
    let mut bind = vec![0];
    bind.extend_from_slice(stmt.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 1]);
    pg_write_msg(s, b'B', &bind);
    if describe {
        pg_write_msg(s, b'D', b"P\0");
    }
    pg_write_msg(s, b'E', &[0; 5]);
    pg_write_msg(s, b'S', &[]);
    s.flush().unwrap();
    let mut resp = PgQueryResp {
        cols: Vec::new(),
        rows: Vec::new(),
        params: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
    };
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'E' => resp.error_code = Some(pg_extract_err_code(&body)),
            b'Z' => return resp,
            _ => {}
        }
    }
}

/// Bind text-format parameters, request binary results, Execute without Describe('P').
fn pg_execute_binary_with_text_params(s: &mut TcpStream, stmt: &str, params: &[&str]) -> PgQueryResp {
    let mut bind = vec![0];
    bind.extend_from_slice(stmt.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&0u16.to_be_bytes());
    bind.extend_from_slice(&(params.len() as u16).to_be_bytes());
    for param in params {
        bind.extend_from_slice(&(param.len() as i32).to_be_bytes());
        bind.extend_from_slice(param.as_bytes());
    }
    bind.extend_from_slice(&[0, 1, 0, 1]);
    pg_write_msg(s, b'B', &bind);
    pg_write_msg(s, b'E', &[0; 5]);
    pg_write_msg(s, b'S', &[]);
    s.flush().unwrap();
    let mut resp = PgQueryResp {
        cols: Vec::new(),
        rows: Vec::new(),
        params: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
    };
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'E' => resp.error_code = Some(pg_extract_err_code(&body)),
            b'Z' => return resp,
            _ => {}
        }
    }
}

#[test]
fn pgwire_described_binary_cells_use_the_announced_oids() {
    let dir = temp_dir("tdb");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for length in [500_000, 1_000_000] {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "query".into(),
            agent_name: "agent".into(),
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_000_000_000 + length,
            ..Span::default()
        })
        .unwrap();
    }
    db.query("CREATE TABLE emb (id Int64, v Array(Float32), embedding Vector(2)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO emb VALUES (1,[0.1,0.2],[0.1,0.2])")
        .unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    // One dimension, no NULLs, element type float4, length 2, lower bound 1.
    let mut array = Vec::new();
    for field in [1i32, 0, 700, 2, 1] {
        array.extend_from_slice(&field.to_be_bytes());
    }
    for v in [0.1f32, 0.2] {
        array.extend_from_slice(&4i32.to_be_bytes());
        array.extend_from_slice(&v.to_be_bytes());
    }
    let cases = [
        (
            "SELECT max(duration_ns) AS longest FROM spans",
            vec![20],
            vec![1_000_000i64.to_be_bytes().to_vec()],
        ),
        (
            "SELECT count(*)::integer AS n, count(*)::int4 AS m, count(*)::int AS z FROM spans",
            vec![23, 23, 20],
            vec![
                2i32.to_be_bytes().to_vec(),
                2i32.to_be_bytes().to_vec(),
                2i64.to_be_bytes().to_vec(),
            ],
        ),
        (
            "SELECT duration_ns / 1000000 AS d FROM spans ORDER BY duration_ns DESC LIMIT 1",
            vec![701],
            vec![1f64.to_be_bytes().to_vec()],
        ),
        ("SELECT v FROM emb", vec![1021], vec![array.clone()]),
        ("SELECT embedding FROM emb", vec![1021], vec![array]),
        (
            "SELECT agent_name, count(*) AS spans, avg(duration_ms) AS avg_ms FROM spans GROUP BY agent_name",
            vec![25, 20, 701],
            vec![
                b"agent".to_vec(),
                2i64.to_be_bytes().to_vec(),
                0.75f64.to_be_bytes().to_vec(),
            ],
        ),
    ];
    for (i, (sql, oids, data)) in cases.into_iter().enumerate() {
        let name = format!("s{i}");
        let types = |cols: &[(String, u32, i16)]| cols.iter().map(|c| c.1).collect::<Vec<_>>();
        let stmt = pg_describe_stmt(&mut s, &name, sql);
        let result = pg_execute_binary(&mut s, &name, false);
        assert_eq!(types(&stmt), oids, "Describe(S) {sql}");
        assert!(result.cols.is_empty());
        assert_eq!(result.error_code, None, "{sql}");
        assert_eq!(
            result.rows,
            vec![data.into_iter().map(Some).collect::<Vec<_>>()],
            "{sql}"
        );
        let portal = pg_execute_binary(&mut s, &name, true);
        assert_eq!(types(&portal.cols), oids, "Describe(P) {sql}");
        assert_eq!(portal.rows, result.rows, "{sql}");
        assert_eq!(types(&pg_simple(&mut s, sql).cols), oids, "Simple {sql}");
    }
    let a = pg_simple(&mut s, "SELECT v FROM emb");
    assert_eq!(cell_str(&a.rows[0][0]).as_deref(), Some("{0.1,0.2}"));
    let max = pg_simple(&mut s, "SELECT max(duration_ns) FROM spans");
    assert_eq!(cell_str(&max.rows[0][0]).as_deref(), Some("1000000"));
    pg_describe_stmt(&mut s, "overflow", "SELECT 2147483648::int4 AS n");
    assert_eq!(
        pg_execute_binary(&mut s, "overflow", false).error_code.as_deref(),
        Some("22003")
    );
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// The `_TYPEINFO` subquery of asyncpg's `asyncpg/introspection.py` for servers that report
/// PostgreSQL 14 or later, as of asyncpg 0.32.0. The text is reconstructed from that source, not
/// copied from a pinned file; a run with the real driver checks it. TrajectDB depends only on
/// three parts of it: the statement starts with the CTE `typeinfo_tree(`, the OIDs are bound to
/// `any($1::oid[])`, and the final SELECT returns the 14 columns asserted below.
const ASYNCPG_TYPEINFO: &str = "\
    (
        SELECT
            t.oid                           AS oid,
            ns.nspname                      AS ns,
            t.typname                       AS name,
            t.typtype                       AS kind,
            (CASE WHEN t.typtype = 'd' THEN
                (WITH RECURSIVE typebases(oid, depth) AS (
                    SELECT
                        t2.typbasetype      AS oid,
                        0                   AS depth
                    FROM
                        pg_type t2
                    WHERE
                        t2.oid = t.oid

                    UNION ALL

                    SELECT
                        t2.typbasetype      AS oid,
                        tb.depth + 1        AS depth
                    FROM
                        pg_type t2,
                        typebases tb
                    WHERE
                       tb.oid = t2.oid
                       AND t2.typbasetype != 0
               ) SELECT oid FROM typebases ORDER BY depth DESC LIMIT 1)

               ELSE NULL
            END)                            AS basetype,
            t.typelem                       AS elemtype,
            elem_t.typdelim                 AS elemdelim,
            COALESCE(
                range_t.rngsubtype,
                multirange_t.rngsubtype)    AS range_subtype,
            (CASE WHEN t.typtype = 'c' THEN
                (SELECT
                    array_agg(ia.atttypid ORDER BY ia.attnum)
                FROM
                    pg_attribute ia
                    INNER JOIN pg_class c
                        ON (ia.attrelid = c.oid)
                WHERE
                    ia.attnum > 0 AND NOT ia.attisdropped
                    AND c.reltype = t.oid)

                ELSE NULL
            END)                            AS attrtypoids,
            (CASE WHEN t.typtype = 'c' THEN
                (SELECT
                    array_agg(ia.attname::text ORDER BY ia.attnum)
                FROM
                    pg_attribute ia
                    INNER JOIN pg_class c
                        ON (ia.attrelid = c.oid)
                WHERE
                    ia.attnum > 0 AND NOT ia.attisdropped
                    AND c.reltype = t.oid)

                ELSE NULL
            END)                            AS attrnames
        FROM
            pg_catalog.pg_type AS t
            INNER JOIN pg_catalog.pg_namespace ns ON (
                ns.oid = t.typnamespace)
            LEFT JOIN pg_type elem_t ON (
                t.typlen = -1 AND
                t.typelem != 0 AND
                t.typelem = elem_t.oid
            )
            LEFT JOIN pg_range range_t ON (
                t.oid = range_t.rngtypid
            )
            LEFT JOIN pg_range multirange_t ON (
                t.oid = multirange_t.rngmultitypid
            )
    )
";

/// asyncpg's `INTRO_LOOKUP_TYPES` before `.format(typeinfo=_TYPEINFO)`.
const ASYNCPG_INTRO_LOOKUP_TYPES: &str = "\
WITH RECURSIVE typeinfo_tree(
    oid, ns, name, kind, basetype, elemtype, elemdelim,
    range_subtype, attrtypoids, attrnames, depth)
AS (
    SELECT
        ti.oid, ti.ns, ti.name, ti.kind, ti.basetype,
        ti.elemtype, ti.elemdelim, ti.range_subtype,
        ti.attrtypoids, ti.attrnames, 0
    FROM
        {typeinfo} AS ti
    WHERE
        ti.oid = any($1::oid[])

    UNION ALL

    SELECT
        ti.oid, ti.ns, ti.name, ti.kind, ti.basetype,
        ti.elemtype, ti.elemdelim, ti.range_subtype,
        ti.attrtypoids, ti.attrnames, tt.depth + 1
    FROM
        {typeinfo} ti,
        typeinfo_tree tt
    WHERE
        (tt.elemtype IS NOT NULL AND ti.oid = tt.elemtype)
        OR (tt.attrtypoids IS NOT NULL AND ti.oid = any(tt.attrtypoids))
        OR (tt.range_subtype IS NOT NULL AND ti.oid = tt.range_subtype)
        OR (tt.basetype IS NOT NULL AND ti.oid = tt.basetype)
)

SELECT DISTINCT
    *,
    basetype::regtype::text AS basetype_name,
    elemtype::regtype::text AS elemtype_name,
    range_subtype::regtype::text AS range_subtype_name
FROM
    typeinfo_tree
ORDER BY
    depth DESC
";

/// The introspection statement as asyncpg sends it.
fn asyncpg_intro_lookup_types() -> String {
    ASYNCPG_INTRO_LOOKUP_TYPES.replace("{typeinfo}", ASYNCPG_TYPEINFO)
}

/// Parse and Describe('S') a named statement; returns the ParameterDescription OIDs and the
/// RowDescription.
fn pg_describe_stmt_with_params(
    stream: &mut TcpStream,
    stmt_name: &str,
    sql: &str,
) -> (Vec<u32>, Vec<(String, u32, i16)>) {
    let mut parse = Vec::new();
    parse.extend_from_slice(stmt_name.as_bytes());
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&0u16.to_be_bytes());
    pg_write_msg(stream, b'P', &parse);
    let mut desc = vec![b'S'];
    desc.extend_from_slice(stmt_name.as_bytes());
    desc.push(0);
    pg_write_msg(stream, b'D', &desc);
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    let mut params = Vec::new();
    let mut cols = Vec::new();
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b't' => {
                let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                params = body[2..]
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .take(n)
                    .map(|c| u32::from_be_bytes(*c))
                    .collect();
            }
            b'T' => cols = pg_parse_row_desc(&body),
            b'E' => panic!("Describe('S') error: {}", String::from_utf8_lossy(&body)),
            b'Z' => return (params, cols),
            _ => {}
        }
    }
}

/// Bind one binary parameter, request binary results, optionally Describe('P'), then Execute.
fn pg_execute_binary_param(
    s: &mut TcpStream,
    stmt: &str,
    param: &[u8],
    describe: bool,
) -> PgQueryResp {
    let mut bind = vec![0];
    bind.extend_from_slice(stmt.as_bytes());
    bind.push(0);
    bind.extend_from_slice(&[0, 1, 0, 1, 0, 1]);
    bind.extend_from_slice(&(param.len() as i32).to_be_bytes());
    bind.extend_from_slice(param);
    bind.extend_from_slice(&[0, 1, 0, 1]);
    pg_write_msg(s, b'B', &bind);
    if describe {
        pg_write_msg(s, b'D', b"P\0");
    }
    pg_write_msg(s, b'E', &[0; 5]);
    pg_write_msg(s, b'S', &[]);
    s.flush().unwrap();
    let mut resp = PgQueryResp {
        cols: Vec::new(),
        rows: Vec::new(),
        params: Vec::new(),
        command_tag: String::new(),
        ready_status: b'I',
        error_code: None,
    };
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'T' => resp.cols = pg_parse_row_desc(&body),
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'E' => resp.error_code = Some(pg_extract_err_code(&body)),
            b'Z' => return resp,
            _ => {}
        }
    }
}

/// asyncpg has no built-in codec for `float4[]`, so before it decodes such a column it sends
/// the jit preamble and then its `typeinfo_tree` introspection statement on the same
/// connection, both prepared: Parse, Describe('S'), Bind with binary results, Execute. This
/// replays that order on the raw wire, then decodes the array column with the introspected
/// codec.
#[test]
fn pgwire_answers_asyncpg_type_introspection() {
    let dir = temp_dir("tdb_intro");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE emb (id Int64, v Array(Float32)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO emb VALUES (1,[0.1,0.2])").unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let named = |cols: &[(String, u32, i16)]| {
        cols.iter().map(|c| (c.0.clone(), c.1)).collect::<Vec<_>>()
    };
    let show_jit = |s: &mut TcpStream| cell_str(&pg_simple(s, "SHOW jit").rows[0][0]);
    assert_eq!(show_jit(&mut s).as_deref(), Some("off"));

    // 1. The jit preamble. TrajectDB has no JIT, so jit reads `off` and asyncpg skips its reset.
    let (params, cols) = pg_describe_stmt_with_params(
        &mut s,
        "jit",
        "SELECT\n    current_setting('jit') AS cur,\n    set_config('jit', 'off', false) AS new\n",
    );
    assert!(params.is_empty());
    assert_eq!(named(&cols), [("cur".to_string(), 25), ("new".to_string(), 25)]);
    let jit = pg_execute_binary(&mut s, "jit", false);
    assert_eq!(jit.error_code, None);
    assert!(jit.cols.is_empty());
    assert_eq!(jit.rows, vec![vec![Some(b"off".to_vec()), Some(b"off".to_vec())]]);
    // set_config stores jit for the session, and current_setting and SHOW read it back.
    let on = pg_simple(
        &mut s,
        "SELECT set_config('jit', 'on', false) AS new, current_setting('jit') AS now",
    );
    assert_eq!(on.error_code, None);
    let on_cells: Vec<_> = on.rows[0].iter().map(cell_str).collect();
    assert_eq!(on_cells, [Some("on".to_string()), Some("on".to_string())]);
    assert_eq!(show_jit(&mut s).as_deref(), Some("on"));
    let off = pg_simple(&mut s, "SELECT set_config('jit', 'off', false)");
    assert_eq!(off.error_code, None);
    assert_eq!(off.cols[0].0, "set_config");
    assert_eq!(show_jit(&mut s).as_deref(), Some("off"));
    // When jit was not `off`, asyncpg restores it after introspection with the old value bound
    // to $1. The parameter is described as text, which asyncpg sends in binary as UTF-8 bytes.
    let on_again = pg_simple(&mut s, "SELECT set_config('jit', 'on', false)");
    assert_eq!(on_again.error_code, None);
    let (params, cols) = pg_describe_stmt_with_params(
        &mut s,
        "jit_reset",
        "SELECT\n    set_config('jit', $1, false)\n",
    );
    assert_eq!(params, [25]);
    assert_eq!(named(&cols), [("set_config".to_string(), 25)]);
    let reset = pg_execute_binary_param(&mut s, "jit_reset", b"off", false);
    assert_eq!(reset.error_code, None);
    assert_eq!(reset.rows, vec![vec![Some(b"off".to_vec())]]);
    assert_eq!(show_jit(&mut s).as_deref(), Some("off"));
    // Any other setting is refused, not echoed, and the whole statement changes nothing.
    let other = pg_simple(
        &mut s,
        "SELECT set_config('jit', 'on', false), set_config('work_mem', '1MB', false)",
    );
    assert_eq!(other.error_code.as_deref(), Some("0A000"));
    assert!(other.rows.is_empty());
    assert_eq!(show_jit(&mut s).as_deref(), Some("off"));

    // 2. The introspection statement for float4[] (OID 1021), with the OIDs as a binary oid[].
    let intro_sql = asyncpg_intro_lookup_types();
    let (params, cols) = pg_describe_stmt_with_params(&mut s, "intro", &intro_sql);
    assert_eq!(params, [1028]);
    let expected: Vec<(String, u32)> = [
        ("oid", 26),
        ("ns", 19),
        ("name", 19),
        ("kind", 18),
        ("basetype", 26),
        ("elemtype", 26),
        ("elemdelim", 18),
        ("range_subtype", 26),
        ("attrtypoids", 1028),
        ("attrnames", 1009),
        ("depth", 23),
        ("basetype_name", 25),
        ("elemtype_name", 25),
        ("range_subtype_name", 25),
    ]
    .into_iter()
    .map(|(name, oid)| (name.to_string(), oid))
    .collect();
    assert_eq!(named(&cols), expected);
    // One dimension, no NULLs, element type oid, length 1, lower bound 1; one 4-byte element.
    let mut oids = Vec::new();
    for field in [1i32, 0, 26, 1, 1, 4] {
        oids.extend_from_slice(&field.to_be_bytes());
    }
    oids.extend_from_slice(&1021u32.to_be_bytes());
    let intro = pg_execute_binary_param(&mut s, "intro", &oids, false);
    assert_eq!(intro.error_code, None);
    assert!(intro.cols.is_empty());
    let oid = |v: u32| Some(v.to_be_bytes().to_vec());
    let int4 = |v: i32| Some(v.to_be_bytes().to_vec());
    let text = |v: &str| Some(v.as_bytes().to_vec());
    // ORDER BY depth DESC: the element type float4 (one level deeper) comes first.
    assert_eq!(
        intro.rows,
        vec![
            vec![
                oid(700),
                text("pg_catalog"),
                text("float4"),
                text("b"),
                None,
                oid(0),
                None,
                None,
                None,
                None,
                int4(1),
                None,
                // `0::regtype::text` is `-` in PostgreSQL.
                text("-"),
                None,
            ],
            vec![
                oid(1021),
                text("pg_catalog"),
                text("_float4"),
                text("b"),
                None,
                oid(700),
                text(","),
                None,
                None,
                None,
                int4(0),
                None,
                text("real"),
                None,
            ],
        ]
    );
    // Describe('P') reports the OIDs Describe('S') announced, and the same rows.
    let portal = pg_execute_binary_param(&mut s, "intro", &oids, true);
    assert_eq!(named(&portal.cols), expected);
    assert_eq!(portal.rows, intro.rows);

    // 3. With the float4[] codec built from those rows, the column decodes to [0.1, 0.2].
    let v = pg_describe_stmt(&mut s, "v", "SELECT v FROM emb");
    assert_eq!(v.iter().map(|c| c.1).collect::<Vec<_>>(), [1021]);
    let result = pg_execute_binary(&mut s, "v", false);
    assert_eq!(result.error_code, None);
    let cell = result.rows[0][0].as_deref().expect("a float4[] cell");
    let word = |at: usize| i32::from_be_bytes(cell[at..at + 4].try_into().unwrap());
    // ndim 1, no NULLs, element float4, length 2, lower bound 1.
    assert_eq!((0..5).map(|i| word(4 * i)).collect::<Vec<_>>(), [1, 0, 700, 2, 1]);
    assert_eq!(cell.len(), 20 + 2 * 8, "no trailing or missing bytes");
    for (i, want) in [0.1f32, 0.2].into_iter().enumerate() {
        let at = 20 + 8 * i;
        assert_eq!(word(at), 4);
        let got = f32::from_be_bytes(cell[at + 4..at + 8].try_into().unwrap());
        assert!((got - want).abs() < 1e-6, "element {i}: {got} != {want}");
    }
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pgwire_portal_description_carries_the_executed_shape() {
    let dir = temp_dir("tdb_shape");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE ja (id Int64, a String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE jb (id Int64, b String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO ja VALUES (1, 'x')").unwrap();
    db.query("INSERT INTO jb VALUES (1, 'y')").unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let types = |cols: &[(String, u32, i16)]| cols.iter().map(|c| c.1).collect::<Vec<_>>();
    // Shapes that are not a plain projection. The last element is the outcome of an Execute
    // without Describe('P'): `None` when Describe('S') predicts the executed shape and the rows
    // arrive, 0A000 when it cannot. `SELECT *` over a JOIN of custom tables is expanded over
    // every joined table, so its rows arrive without Describe('P').
    let cases = [
        (
            "SELECT * FROM ja INNER JOIN jb USING (id)",
            vec![20, 25, 25],
            vec![vec![
                Some(1i64.to_be_bytes().to_vec()),
                Some(b"x".to_vec()),
                Some(b"y".to_vec()),
            ]],
            None::<&str>,
        ),
        (
            "DESCRIBE ja",
            vec![25, 25],
            vec![
                vec![Some(b"id".to_vec()), Some(b"Int64".to_vec())],
                vec![Some(b"a".to_vec()), Some(b"String".to_vec())],
            ],
            None,
        ),
        (
            "DESCRIBE TABLE jb",
            vec![25, 25],
            vec![
                vec![Some(b"id".to_vec()), Some(b"Int64".to_vec())],
                vec![Some(b"b".to_vec()), Some(b"String".to_vec())],
            ],
            None,
        ),
    ];
    for (i, (sql, oids, rows, direct_error)) in cases.into_iter().enumerate() {
        let name = format!("shape{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        assert!(!described.is_empty(), "Describe(S) {sql}");
        // Describe('S') then Describe('P'): the client decodes with the portal description,
        // so the executed shape is reported there and every row matches it.
        let portal = pg_execute_binary(&mut s, &name, true);
        assert_eq!(portal.error_code, None, "Describe(P) {sql}");
        assert_eq!(types(&portal.cols), oids, "Describe(P) {sql}");
        assert_eq!(portal.rows, rows, "{sql}");
        // Without Describe('P') the client decodes with Describe('S'): a row of any other
        // width is never sent; a width change is refused with 0A000 instead.
        let direct = pg_execute_binary(&mut s, &name, false);
        assert!(
            direct.rows.iter().all(|row| row.len() == described.len()),
            "Execute {sql}"
        );
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        assert_eq!(direct.error_code.as_deref(), direct_error, "Execute {sql}");
        if direct_error.is_some() {
            assert!(direct.rows.is_empty(), "Execute {sql}");
        } else {
            // Describe('S') announced the executed shape, so the rows decode with it.
            assert_eq!(types(&described), oids, "Describe(S) {sql}");
            assert_eq!(
                described.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(),
                portal.cols.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(),
                "Describe(S) names {sql}"
            );
            assert_eq!(direct.rows, rows, "Execute {sql}");
        }
        assert_eq!(types(&pg_simple(&mut s, sql).cols), oids, "Simple {sql}");
    }
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// `DESCRIBE spans` and `DESCRIBE` of a custom table with an encrypted column. Describe('S')
/// announces two and three text columns, and the rows an Execute sends without Describe('P')
/// decode with that shape and equal the engine's rows.
#[test]
fn pgwire_describe_shapes_for_spans_and_encrypted_columns() {
    let dir = temp_dir("tdb_describe");
    let mut cfg = DbConfig::new(&dir);
    cfg.key_ring = Some(trajectdb::crypto::aead::KeyRing::new(1, [0x29; 32]));
    let db = TrajectDb::open(cfg).unwrap();
    db.query("CREATE ENCRYPTION KEY 'tdb'").unwrap();
    db.query(
        "CREATE TABLE enc224 (id Int64, ssn String ENCRYPTED WITH KEY 'tdb') ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    let encrypted_rows = db.query("DESCRIBE TABLE enc224").unwrap().rows;
    assert!(
        encrypted_rows.iter().any(|row| row.len() == 3
            && row[0].as_str() == Some("ssn")
            && row[2].as_str().is_some_and(|e| e.starts_with("ENCRYPTED"))),
        "the engine reports the encrypted column: {encrypted_rows:?}"
    );
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let types = |cols: &[(String, u32, i16)]| cols.iter().map(|c| c.1).collect::<Vec<_>>();
    let names = |cols: &[(String, u32, i16)]| cols.iter().map(|c| c.0.clone()).collect::<Vec<_>>();
    for (i, (sql, width)) in [("DESCRIBE spans", 2usize), ("DESCRIBE TABLE enc224", 3)]
        .into_iter()
        .enumerate()
    {
        // The engine's rows as PGwire text cells.
        let expected: Vec<Vec<Option<Vec<u8>>>> = db
            .query(sql)
            .unwrap()
            .rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| cell.as_str().map(|v| v.as_bytes().to_vec()))
                    .collect()
            })
            .collect();
        assert!(!expected.is_empty(), "{sql}");
        assert!(
            expected.iter().all(|row| row.len() == width),
            "{sql}: {expected:?}"
        );
        let name = format!("describe{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        assert_eq!(types(&described), vec![25; width], "Describe(S) {sql}");
        // Without Describe('P') the client decodes with Describe('S').
        let direct = pg_execute_binary(&mut s, &name, false);
        assert_eq!(direct.error_code, None, "Execute {sql}");
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        assert_eq!(direct.rows, expected, "Execute {sql}");
        let portal = pg_execute_binary(&mut s, &name, true);
        assert_eq!(portal.error_code, None, "Describe(P) {sql}");
        assert_eq!(names(&portal.cols), names(&described), "Describe(P) names {sql}");
        assert_eq!(types(&portal.cols), types(&described), "Describe(P) {sql}");
        assert_eq!(portal.rows, expected, "Describe(P) {sql}");
        assert_eq!(types(&pg_simple(&mut s, sql).cols), vec![25; width], "Simple {sql}");
    }
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// `SELECT *` over one JOIN of two custom tables in asyncpg order: Parse, Describe('S'), Bind with
/// binary results, Execute, no Describe('P'). Describe('S') lists both tables' columns
/// with the names and order of the executed RowDescription, so the rows arrive and decode with
/// the announced OIDs. A column added between Describe('S') and Execute is still refused with
/// 0A000, as PostgreSQL refuses a result shape that changed after PREPARE.
#[test]
fn pgwire_join_star_is_described_over_every_joined_table() {
    let dir = temp_dir("join_star");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE js_a (id Int64, a String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE js_b (id Int64, b Float64, a_id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE js_c (k Int64, c String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO js_a VALUES (1, 'x'), (2, 'z')").unwrap();
    db.query("INSERT INTO js_b VALUES (1, 0.5, 1)").unwrap();
    db.query("INSERT INTO js_c VALUES (1, 'w')").unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let shape = |cols: &[(String, u32, i16)]| {
        cols.iter().map(|c| (c.0.clone(), c.1)).collect::<Vec<_>>()
    };
    let sorted = |mut rows: Vec<Vec<Option<Vec<u8>>>>| {
        rows.sort();
        rows
    };
    let int8 = |v: i64| Some(v.to_be_bytes().to_vec());
    let text = |v: &str| Some(v.as_bytes().to_vec());
    let float8 = |v: f64| Some(v.to_be_bytes().to_vec());
    // The ON join keeps the left `id` and does not repeat the right one; USING returns `id`
    // once, then the remaining left and right columns. The first FROM table alone has 2
    // columns, so every description below covers the joined tables too.
    let ab_names = ["id", "a", "b", "a_id"];
    let ab_oids = [20u32, 25, 701, 20];
    let cases = [
        (
            "SELECT * FROM js_a JOIN js_b ON js_a.id = js_b.a_id",
            ab_names.to_vec(),
            ab_oids.to_vec(),
            Some(vec![vec![int8(1), text("x"), float8(0.5), int8(1)]]),
        ),
        (
            "SELECT * FROM js_a LEFT JOIN js_b ON js_a.id = js_b.a_id",
            ab_names.to_vec(),
            ab_oids.to_vec(),
            None,
        ),
        (
            "SELECT * FROM js_a INNER JOIN js_b USING (id)",
            ab_names.to_vec(),
            ab_oids.to_vec(),
            Some(vec![vec![int8(1), text("x"), float8(0.5), int8(1)]]),
        ),
        (
            "SELECT * FROM js_a CROSS JOIN js_c",
            vec!["id", "a", "k", "c"],
            vec![20, 25, 20, 25],
            None,
        ),
        (
            "SELECT * FROM js_a AS l JOIN js_c AS r ON l.id = r.k",
            vec!["id", "a", "k", "c"],
            vec![20, 25, 20, 25],
            Some(vec![vec![int8(1), text("x"), int8(1), text("w")]]),
        ),
    ];
    for (i, (sql, names, oids, expected_rows)) in cases.into_iter().enumerate() {
        let width = names.len();
        let expected_shape: Vec<(String, u32)> = names
            .iter()
            .map(|n| n.to_string())
            .zip(oids.iter().copied())
            .collect();
        let name = format!("join_star{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        assert_eq!(shape(&described), expected_shape, "Describe(S) {sql}");
        let direct = pg_execute_binary(&mut s, &name, false);
        assert_eq!(direct.error_code, None, "Execute {sql}");
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        assert!(
            direct.rows.iter().all(|row| row.len() == width),
            "Execute {sql}: {:?}",
            direct.rows
        );
        let portal = pg_execute_binary(&mut s, &name, true);
        assert_eq!(portal.error_code, None, "Describe(P) {sql}");
        assert_eq!(
            shape(&portal.cols),
            shape(&described),
            "Describe(S) must equal the executed RowDescription for {sql}"
        );
        assert_eq!(sorted(direct.rows.clone()), sorted(portal.rows.clone()), "{sql}");
        assert_eq!(
            shape(&pg_simple(&mut s, sql).cols),
            shape(&described),
            "Simple {sql}"
        );
        // Binary cells follow the announced OIDs: int8, text, float8.
        if let Some(expected) = expected_rows {
            assert_eq!(sorted(direct.rows.clone()), sorted(expected), "Execute {sql}");
        } else {
            assert!(!direct.rows.is_empty(), "Execute {sql}");
        }
    }
    // A schema change between Describe('S') and Execute changes the width: refused with 0A000
    // and no rows, never rows of a width the client did not expect.
    let sql = "SELECT * FROM js_a JOIN js_c ON js_a.id = js_c.k";
    assert_eq!(pg_describe_stmt(&mut s, "join_star_altered", sql).len(), 4, "{sql}");
    db.query("ALTER TABLE js_c ADD COLUMN extra String").unwrap();
    let altered = pg_execute_binary(&mut s, "join_star_altered", false);
    assert_eq!(altered.error_code.as_deref(), Some("0A000"), "{sql}");
    assert!(altered.rows.is_empty(), "{sql}");
    assert_eq!(altered.ready_status, b'I', "{sql}");
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

/// `SELECT *` over a chain of joins, and `t.*` over a JOIN, in asyncpg order: Parse,
/// Describe('S'), Bind with binary results, Execute, no Describe('P'). A chain that has an outer
/// join runs in statement order, so Describe('S') lists every joined table with the names and
/// order of the executed RowDescription, with or without `$n` parameters, and `t.*` over a
/// described JOIN gets the executed columns too. Any other `*` or `t.*` over a JOIN arrives only
/// under the announced names: a result whose names differ is refused with 0A000 and no rows,
/// never sent with the OIDs of other columns.
#[test]
fn pgwire_join_star_chains_and_qualified_stars_are_described_or_refused() {
    let dir = temp_dir("join_star_chain");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE js_a (id Int64, a String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE js_b (id Int64, b Float64, a_id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE js_c (k Int64, c String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO js_a VALUES (1, 'x'), (2, 'z')").unwrap();
    db.query("INSERT INTO js_b VALUES (1, 0.5, 1)").unwrap();
    db.query("INSERT INTO js_c VALUES (1, 'w')").unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let shape = |cols: &[(String, u32, i16)]| {
        cols.iter().map(|c| (c.0.clone(), c.1)).collect::<Vec<_>>()
    };
    let names = |cols: &[(String, u32, i16)]| {
        cols.iter().map(|c| c.0.to_ascii_lowercase()).collect::<Vec<_>>()
    };
    let sorted = |mut rows: Vec<Vec<Option<Vec<u8>>>>| {
        rows.sort();
        rows
    };
    // js_b's `id` is already listed from js_a, so it is not repeated.
    let chain_shape: Vec<(String, u32)> = [
        ("id", 20u32),
        ("a", 25),
        ("b", 701),
        ("a_id", 20),
        ("k", 20),
        ("c", 25),
    ]
    .iter()
    .map(|&(name, oid)| (name.to_string(), oid))
    .collect();
    let chains = [
        "SELECT * FROM js_a LEFT JOIN js_b ON js_a.id = js_b.a_id LEFT JOIN js_c ON js_a.id = js_c.k",
        "SELECT * FROM js_a JOIN js_b ON js_a.id = js_b.a_id LEFT JOIN js_c ON js_a.id = js_c.k",
    ];
    for (i, sql) in chains.into_iter().enumerate() {
        let name = format!("chain{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        assert_eq!(shape(&described), chain_shape, "Describe(S) {sql}");
        let direct = pg_execute_binary(&mut s, &name, false);
        assert_eq!(direct.error_code, None, "Execute {sql}");
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        assert!(!direct.rows.is_empty(), "Execute {sql}");
        assert!(
            direct.rows.iter().all(|row| row.len() == chain_shape.len()),
            "Execute {sql}: {:?}",
            direct.rows
        );
        let portal = pg_execute_binary(&mut s, &name, true);
        assert_eq!(portal.error_code, None, "Describe(P) {sql}");
        assert_eq!(
            shape(&portal.cols),
            shape(&described),
            "Describe(S) must equal the executed RowDescription for {sql}"
        );
        assert_eq!(sorted(direct.rows), sorted(portal.rows), "{sql}");
        assert_eq!(names(&pg_simple(&mut s, sql).cols), names(&described), "Simple {sql}");
    }
    // The same chain with a parameter: Describe('S') reads the joins with `$1` read as NULL.
    let sql = "SELECT * FROM js_a LEFT JOIN js_b ON js_a.id = js_b.a_id \
               LEFT JOIN js_c ON js_a.id = js_c.k WHERE js_a.id = $1";
    let described = pg_describe_stmt(&mut s, "chain_param", sql);
    assert_eq!(shape(&described), chain_shape, "Describe(S) {sql}");
    let direct = pg_execute_binary_with_text_params(&mut s, "chain_param", &["1"]);
    assert_eq!(direct.error_code, None, "Execute {sql}");
    assert_eq!(direct.rows.len(), 1, "Execute {sql}: {:?}", direct.rows);
    assert_eq!(direct.rows[0].len(), chain_shape.len(), "Execute {sql}");
    assert_eq!(
        names(&pg_simple(&mut s, &sql.replace("$1", "1")).cols),
        names(&described),
        "Simple {sql}"
    );

    // `t.*` over a JOIN that Describe('S') expands. The executor builds `t.*` from the joined
    // column list with the same duplicate-name rule as `*`, so `l.*, r.*` returns js_b's `id`
    // once, and the rows arrive under the announced names and OIDs.
    let ab_shape: Vec<(String, u32)> = [("id", 20u32), ("a", 25), ("b", 701), ("a_id", 20)]
        .iter()
        .map(|&(name, oid)| (name.to_string(), oid))
        .collect();
    let ac_shape: Vec<(String, u32)> = [("id", 20u32), ("a", 25), ("k", 20), ("c", 25)]
        .iter()
        .map(|&(name, oid)| (name.to_string(), oid))
        .collect();
    let qualified = [
        ("SELECT l.*, r.* FROM js_a AS l JOIN js_b AS r ON l.id = r.a_id", ab_shape.clone()),
        ("SELECT l.*, r.* FROM js_a AS l LEFT JOIN js_b AS r ON l.id = r.a_id", ab_shape.clone()),
        ("SELECT js_a.*, js_c.* FROM js_a JOIN js_c ON js_a.id = js_c.k", ac_shape),
        // `t.*` alone returns the same columns as `*`, not only those of `t`, unlike
        // PostgreSQL and ClickHouse (documented in docs/reference/unsupported-sql.md).
        ("SELECT l.* FROM js_a AS l JOIN js_b AS r ON l.id = r.a_id", ab_shape.clone()),
    ];
    for (i, (sql, expected)) in qualified.into_iter().enumerate() {
        let name = format!("qualified{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        assert_eq!(shape(&described), expected, "Describe(S) {sql}");
        let direct = pg_execute_binary(&mut s, &name, false);
        assert_eq!(direct.error_code, None, "Execute {sql}");
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        assert!(!direct.rows.is_empty(), "Execute {sql}");
        let portal = pg_execute_binary(&mut s, &name, true);
        assert_eq!(portal.error_code, None, "Describe(P) {sql}");
        assert_eq!(
            shape(&portal.cols),
            shape(&described),
            "Describe(S) must equal the executed RowDescription for {sql}"
        );
        assert_eq!(sorted(direct.rows), sorted(portal.rows), "{sql}");
        assert_eq!(names(&pg_simple(&mut s, sql).cols), names(&described), "Simple {sql}");
    }
    let sql = "SELECT l.*, r.* FROM js_a AS l JOIN js_b AS r ON l.id = r.a_id WHERE l.id = $1";
    let described = pg_describe_stmt(&mut s, "qualified_param", sql);
    assert_eq!(shape(&described), ab_shape, "Describe(S) {sql}");
    let direct = pg_execute_binary_with_text_params(&mut s, "qualified_param", &["1"]);
    assert_eq!(direct.error_code, None, "Execute {sql}");
    assert_eq!(direct.rows.len(), 1, "Execute {sql}: {:?}", direct.rows);
    assert_eq!(direct.rows[0].len(), ab_shape.len(), "Execute {sql}");
    // `LIMIT` takes only an integer literal, so with `$1` read as NULL these do not parse;
    // Describe('S') reads the joins with `$1` read as 1. Listed from one table, `x.*, y.*`
    // would be js_a's two columns twice: the executed width with other names and OIDs.
    let limited = [
        ("SELECT * FROM js_a LEFT JOIN js_b ON js_a.id = js_b.a_id LIMIT $1", 2usize),
        ("SELECT x.*, y.* FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id LIMIT $1", 1),
    ];
    for (i, (sql, row_count)) in limited.into_iter().enumerate() {
        let name = format!("limited{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        assert_eq!(shape(&described), ab_shape, "Describe(S) {sql}");
        let direct = pg_execute_binary_with_text_params(&mut s, &name, &["10"]);
        assert_eq!(direct.error_code, None, "Execute {sql}");
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        assert_eq!(direct.rows.len(), row_count, "Execute {sql}: {:?}", direct.rows);
        assert!(
            direct.rows.iter().all(|row| row.len() == ab_shape.len()),
            "Execute {sql}: {:?}",
            direct.rows
        );
        assert_eq!(
            names(&pg_simple(&mut s, &sql.replace("$1", "10")).cols),
            names(&described),
            "Simple {sql}"
        );
    }

    // Two inner joins can be reordered by estimated cost, so `*` and `t.*` over this chain keep
    // a one-table description. The Simple Query RowDescription is the executed shape: Execute
    // without Describe('P') sends the rows only when it carries the announced names, and
    // refuses any other shape with 0A000 and no rows.
    let chain = "FROM js_a AS x JOIN js_b AS y ON x.id = y.a_id JOIN js_c AS z ON x.id = z.k";
    let undescribed = [format!("SELECT * {chain}"), format!("SELECT x.*, y.*, z.* {chain}")];
    for (i, sql) in undescribed.iter().enumerate() {
        let name = format!("undescribed{i}");
        let described = pg_describe_stmt(&mut s, &name, sql);
        let executed = pg_simple(&mut s, sql);
        assert_eq!(executed.error_code, None, "Simple {sql}");
        assert!(!executed.rows.is_empty(), "Simple {sql}");
        let direct = pg_execute_binary(&mut s, &name, false);
        assert_eq!(direct.ready_status, b'I', "Execute {sql}");
        if names(&described) == names(&executed.cols) {
            assert_eq!(direct.error_code, None, "Execute {sql}");
            assert_eq!(direct.rows.len(), executed.rows.len(), "Execute {sql}");
        } else {
            assert_eq!(
                direct.error_code.as_deref(),
                Some("0A000"),
                "Execute {sql}: announced {:?}, executed {:?}",
                names(&described),
                names(&executed.cols)
            );
            assert!(direct.rows.is_empty(), "Execute {sql}");
        }
    }
    // Each of `x.*`, `y.*` and `z.*` names an alias, so each lists js_a's two columns: six
    // columns, `id` and `a` three times. The executed result also has six columns, all with
    // different names. Only the name check stops the rows from being sent with OIDs announced
    // for other columns (int8 for the float8 `b`).
    let sql = format!("SELECT x.*, y.*, z.* {chain}");
    let described = pg_describe_stmt(&mut s, "undescribed_same_width", &sql);
    let executed = pg_simple(&mut s, &sql);
    assert_eq!(described.len(), 6, "{sql}");
    assert_eq!(executed.cols.len(), described.len(), "{sql}");
    assert_ne!(names(&described), names(&executed.cols), "{sql}");
    let direct = pg_execute_binary(&mut s, "undescribed_same_width", false);
    assert_eq!(direct.error_code.as_deref(), Some("0A000"), "Execute {sql}");
    assert!(direct.rows.is_empty(), "Execute {sql}");
    // The same statement with `LIMIT $1`, which parses only with `$1` read as 1: the name check
    // still applies, so the rows are refused, not sent with the OIDs of other columns.
    let sql = format!("SELECT x.*, y.*, z.* {chain} LIMIT $1");
    let described = pg_describe_stmt(&mut s, "undescribed_same_width_limit", &sql);
    let executed = pg_simple(&mut s, &sql.replace("$1", "10"));
    assert_eq!(executed.error_code, None, "Simple {sql}");
    assert!(!executed.rows.is_empty(), "Simple {sql}");
    assert_eq!(described.len(), 6, "{sql}");
    assert_eq!(executed.cols.len(), described.len(), "{sql}");
    assert_ne!(names(&described), names(&executed.cols), "{sql}");
    let direct = pg_execute_binary_with_text_params(&mut s, "undescribed_same_width_limit", &["10"]);
    assert_eq!(direct.error_code.as_deref(), Some("0A000"), "Execute {sql}");
    assert!(direct.rows.is_empty(), "Execute {sql}");
    assert_eq!(direct.ready_status, b'I', "Execute {sql}");
    // A `t.*` over a JOIN that returns no rows has no cell to decode, so Execute succeeds with
    // the announced description.
    let sql = "SELECT l.*, r.* FROM js_a AS l JOIN js_b AS r ON l.id = r.a_id WHERE l.id = 99";
    pg_describe_stmt(&mut s, "qualified_empty", sql);
    let empty = pg_execute_binary(&mut s, "qualified_empty", false);
    assert_eq!(empty.error_code, None, "Execute {sql}");
    assert!(empty.rows.is_empty(), "Execute {sql}");
    assert_eq!(empty.ready_status, b'I', "Execute {sql}");
    drop(s);
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pgwire_sqlstate_is_independent_of_identifier_and_query_protocol() {
    let dir = temp_dir("tdb");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE metrics (n Int64) ENGINE = MergeTree ORDER BY n").unwrap();
    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    for mode in ["simple", "describe", "execute"] {
        let mut run = |sql| match mode {
            "simple" => pg_simple(&mut s, sql),
            _ => pg_ext_query_with_describe(&mut s, sql, &[], &[], &[], &[], mode == "describe"),
        };
        for (sql, state) in [
            ("SELEC BROKEN SYNTAX !!!", "42601"),
            ("SELECT * FROM no_such_table_x", "42P01"),
            ("CHECK TABLE no_such_table_x", "42P01"),
            ("CHECK TABLE cancelled_orders", "42P01"),
            ("CHECK TABLE deadline_alerts", "42P01"),
            ("ROLLBACK TO SAVEPOINT s1", "25P01"),
        ] {
            let r = run(sql);
            assert_eq!(r.error_code.as_deref(), Some(state), "{mode} {sql}");
            assert_eq!(r.ready_status, b'I');
        }
        assert_eq!(run("BEGIN").ready_status, b'T');
        let refused = run("INSERT INTO metrics VALUES (1)");
        assert_eq!(refused.error_code.as_deref(), Some("0A000"));
        assert_eq!(refused.ready_status, b'E');
        assert_eq!(run("ROLLBACK").ready_status, b'I');
        // (psycopg 3 regression): BEGIN / INSERT / ROLLBACK on a MergeTree table over
        // Parse/Bind/Execute must leave no row behind, not only report 0A000.
        assert_eq!(
            run("SELECT COUNT(*) FROM metrics").rows,
            vec![vec![Some(b"0".to_vec())]],
            "{mode}: the refused INSERT left a row in metrics"
        );
        assert_eq!(run("SELECT 1").rows, vec![vec![Some(vec![b'1'])]]);
    }
    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(dir);
}
#[test]
fn coordinator_pgwire_preserves_shard_sqlstates() {
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root = temp_dir("tdb_coord");
    std::fs::create_dir_all(&root).unwrap();
    let listen = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let start = |args: &[&str], addr: &str| {
        let mut server = Server(Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args(args)
            .current_dir(&root)
            .stdout(Stdio::null())
            .spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(45);
        while TcpStream::connect(addr).is_err() {
            assert!(server.0.try_wait().unwrap().is_none(), "server exited before listening on {addr}");
            assert!(Instant::now() < deadline, "server startup timed out on {addr}");
            thread::sleep(Duration::from_millis(25));
        }
        server
    };
    let http = listen();
    let shard = start(&["serve", "--bind", &http, "--data", "data"], &http);
    let pg = listen();
    let coord = start(&[
        "coordinator", "--shards", &format!("0=http://{http}"), "--bind", &listen(), "--pg-bind", &pg,
    ], &pg);
    let (mut s, _) = pg_connect_with_params(&pg, &[("user", "trajectdb")]);
    for (sql, expected) in [
        ("SELEC BROKEN SYNTAX !!!", "42601"),
        ("SELECT * FROM no_such_table_x", "42P01"),
        ("CHECK TABLE cancelled_orders", "42P01"),
        ("CHECK TABLE deadline_alerts", "42P01"),
        // Broadcast DDL returns a multi-shard body; the shard's own code must survive it.
        ("CREATE TABLE !!!", "42601"),
        ("DROP DATABASE no_such_db_x", "3D000"),
    ] {
        let r = pg_simple(&mut s, sql);
        assert_eq!(r.error_code.as_deref(), Some(expected), "{sql}");
        assert_eq!(r.ready_status, b'I');
    }
    assert_eq!(pg_simple(&mut s, "SELECT 1").rows, vec![vec![Some(vec![b'1'])]]);
    drop((s, coord, shard));
    let _ = std::fs::remove_dir_all(root);
}
#[test]
fn pgwire_reports_the_utc_calendar_used_for_day_and_week_boundaries() {
    let dir = temp_dir("tdb");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let ingest = |start_ns| {
        db.ingest_span(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "calendar".into(),
            start_ns,
            end_ns: start_ns + 1_000_000,
            ..Span::default()
        }).unwrap();
    };
    ingest(1_797_019_200_000_000_000); // Dec 11, 2026 20:00 UTC
    ingest(1_797_040_800_000_000_000); // Dec 12, 2026 02:00 UTC
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let group = "SELECT date_trunc('day', start_ns) AS d, count(*) AS c FROM spans GROUP BY d ORDER BY d";
    let days = ["1796947200000000000", "1797033600000000000"];
    let query = |s: &mut TcpStream, sql: &str, extended| {
        if extended {
            pg_ext_query(s, sql, &[], &[], &[], &[])
        } else {
            pg_simple(s, sql)
        }
    };
    for extended in [false, true] {
        for (startup, setter) in [
            (Some(("TimeZone", "Asia/Kolkata")), None),
            (Some(("options", "-c TimeZone=Asia/Kolkata")), None),
            (None, None),
            (None, Some("SET TIME ZONE 'Asia/Kolkata'")),
            (None, Some("SET SESSION TIMEZONE TO 'Asia/Kolkata'")),
            (None, Some("SET TimeZone = 'Asia/Kolkata'")),
            (None, Some("SET LOCAL TIME ZONE 'Asia/Kolkata'")),
            (None, Some("Set Session \"TimeZone\" To 'Asia/Kolkata'")),
            (None, Some("SET TIME ZONE 'Not/A_Zone'")),
        ] {
            let mut params = vec![("user", "trajectdb")];
            params.extend(startup);
            let (mut s, startup) = pg_connect_with_params(&pg.addr, &params);
            assert_eq!(startup["TimeZone"], "UTC");
            if let Some(sql) = setter {
                let r = query(&mut s, sql, extended);
                assert_eq!(r.error_code.as_deref(), Some("22023"), "{sql}");
                assert!(r.params.is_empty());
                assert_eq!(r.ready_status, b'I');
            }
            for sql in [
                "SHOW TimeZone",
                "SELECT current_setting('TimeZone')",
                "SELECT setting FROM pg_catalog.pg_settings WHERE name = 'timezone'",
                "SELECT timezone()",
            ] {
                let r = query(&mut s, sql, extended);
                assert_eq!(r.rows, vec![vec![Some(b"UTC".to_vec())]], "{sql}");
            }
            let r = query(&mut s, group, extended);
            assert_eq!(r.rows.len(), 2);
            let row = query(&mut s, "SELECT date_trunc('day', start_ns) FROM spans ORDER BY start_ns", extended);
            assert_eq!(row.rows.len(), 2);
            for (i, day) in days.iter().enumerate() {
                assert_eq!(r.rows[i], vec![Some(day.as_bytes().to_vec()), Some(vec![b'1'])]);
                assert_eq!(row.rows[i][0], r.rows[i][0]);
            }
            for sql in ["SET TimeZone = 'UTC'", "RESET TimeZone", "RESET ALL", "DISCARD ALL"] {
                let r = query(&mut s, sql, extended);
                assert_eq!(r.error_code, None, "{sql}");
                assert_eq!(query(&mut s, "SHOW TIME ZONE", extended).rows[0][0].as_deref(), Some(b"UTC".as_slice()));
            }
        }
    }
    // Acceptance 6 control: the same GROUP BY over HTTP `/api/v1/query` returns the
    // same two UTC day buckets with count 1 each.
    let http = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let resp = send_raw_http(
        &http.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        format!(r#"{{"query":"{group}"}}"#).as_bytes(),
    );
    let text = String::from_utf8_lossy(&resp.body).into_owned();
    assert_eq!(resp.status, 200, "{text}");
    let parsed = trajectdb::codec::json::parse(&text).unwrap();
    let buckets: Vec<(Option<i64>, Option<i64>)> = parsed
        .get("rows")
        .and_then(JsonValue::as_array)
        .unwrap_or_else(|| panic!("missing rows: {text}"))
        .iter()
        .map(|r| (r.get("d").and_then(JsonValue::as_i64), r.get("c").and_then(JsonValue::as_i64)))
        .collect();
    let expected: Vec<(Option<i64>, Option<i64>)> =
        days.iter().map(|d| (d.parse().ok(), Some(1))).collect();
    assert_eq!(buckets, expected, "{text}");
    http.stop();
    ingest(1_797_192_000_000_000_000); // Sunday, Dec 13, 2026 20:00 UTC
    for extended in [false, true] {
        let (mut s, startup) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb"), ("TimeZone", "Asia/Kolkata")]);
        assert_eq!(startup["TimeZone"], "UTC");
        let r = query(&mut s, "SELECT date_trunc('week', start_ns) FROM spans ORDER BY start_ns DESC LIMIT 1", extended);
        assert_eq!(r.rows, vec![vec![Some(b"1796601600000000000".to_vec())]]);
    }
    pg.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pgwire_numeric_describe_and_binary_results() {
    let dir = temp_dir("tdb");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE costs (id Int64, amount Decimal(18,6), label String) ENGINE = MergeTree ORDER BY id").unwrap();
    db.query("INSERT INTO costs VALUES (1,12.5,'cost'), (2,-0.000001,'κόστος'), (3,0,'zero')").unwrap();
    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let sql = "SELECT id, amount FROM costs ORDER BY id";
    let stmt = pg_describe_stmt(&mut s, "costs", sql);
    assert_eq!((stmt[0].1, stmt[1].1, stmt[1].2), (20, 1700, 0));
    let numeric = |fields: &[i16]| fields.iter().flat_map(|n| n.to_be_bytes()).collect::<Vec<_>>();
    let cells = [
        numeric(&[2, 0, 0, 6, 12, 5000]),
        numeric(&[1, -2, 0x4000, 6, 100]),
        numeric(&[0, 0, 0, 6]),
    ];
    for describe in [false, true] {
        let r = pg_execute_binary(&mut s, "costs", describe);
        assert_eq!(r.error_code, None);
        if describe {
            assert_eq!((r.cols[1].1, r.cols[1].2), (1700, 1));
        } else {
            assert!(r.cols.is_empty());
        }
        assert_eq!(r.rows.len(), 3);
        for (i, cell) in cells.iter().enumerate() {
            assert_eq!(r.rows[i][0], Some((i as i64 + 1).to_be_bytes().to_vec()));
            assert_eq!(r.rows[i][1].as_ref(), Some(cell));
        }
    }
    let no_desc = pg_ext_query(&mut s, "SELECT amount AS price, label FROM costs ORDER BY id", &[], &[], &[], &[1]);
    assert_eq!(no_desc.rows[0][0].as_ref(), Some(&cells[0]));
    assert_eq!(no_desc.rows[1][1].as_deref(), Some("κόστος".as_bytes()));
    for r in [pg_simple(&mut s, sql), pg_ext_query(&mut s, sql, &[], &[], &[], &[])] {
        assert_eq!(r.rows[0][1].as_deref(), Some(b"12.5".as_slice()));
    }
    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pgwire_catalog_like_escape() {
    // an ESCAPE clause on a catalog filter reaches the matcher over the wire, so `#_`
    // is a literal underscore and `axb` is not returned.
    let dir = temp_dir("tdb_catalog");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    for table in ["a_b", "axb"] {
        db.query(&format!("CREATE TABLE {table} (id Int64) ENGINE = MergeTree ORDER BY id"))
            .unwrap();
    }
    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    for filter in ["LIKE 'a#_b' ESCAPE '#'", "ILIKE 'A#_B' ESCAPE '#'"] {
        let sql = format!("SELECT relname FROM pg_catalog.pg_class WHERE relname {filter}");
        let r = pg_simple(&mut s, &sql);
        assert_eq!(r.error_code, None, "{sql}");
        let names: Vec<String> = r.rows.iter().filter_map(|row| cell_str(&row[0])).collect();
        assert_eq!(names, vec!["a_b"], "{sql}");
    }
    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(dir);
}

/// A tableless SELECT whose item is an expression around a cast, such as `4::int4 + 1`, is
/// computed by the SQL engine. It used to be answered by the driver-probe path with the leading
/// literal (`4`, typed text), for asyncpg and psycopg alike.
#[test]
fn pgwire_tableless_cast_expressions_are_computed_not_echoed() {
    let dir = temp_dir("pg-tableless-cast");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
    let one = |r: &PgQueryResp, sql: &str| -> String {
        assert_eq!(r.error_code, None, "{sql}");
        assert_eq!(r.rows.len(), 1, "{sql}");
        cell_str(&r.rows[0][0]).unwrap_or_else(|| panic!("{sql}: NULL"))
    };
    let is_true = |v: &str| matches!(v, "t" | "true" | "1");

    // Controls: a bare literal and a bare cast keep the probe path.
    let sql = "SELECT 4::int4";
    let r = pg_simple(&mut s, sql);
    assert_eq!(one(&r, sql), "4");
    assert_eq!(r.cols[0].1, 23, "{sql} must report int4 (OID 23)");
    let sql = "SELECT 1";
    assert_eq!(one(&pg_simple(&mut s, sql), sql), "1");

    let sql = "SELECT 4::int4 + 1";
    let r = pg_simple(&mut s, sql);
    assert_eq!(one(&r, sql), "5");
    assert_eq!(r.cols[0].1, 23, "{sql} must report int4 (OID 23)");
    for (expr, expected_val, expected_oid) in [
        ("SELECT 4::int4 - 1", "3", 23u32),
        ("SELECT 4::int4 * 2", "8", 23u32),
        ("SELECT 5::int4 % 3", "2", 23u32),
        ("SELECT 1 + 4::int4", "5", 23u32),
        ("SELECT 4::int2 + 1::int2", "5", 21u32),
        ("SELECT 4::int2 + 1", "5", 23u32),
        ("SELECT 4::int4 + 1::int8", "5", 20u32),
        ("SELECT 4::int4 + 3000000000", "3000000004", 20u32),
    ] {
        let r = pg_simple(&mut s, expr);
        assert_eq!(one(&r, expr), expected_val, "{expr}");
        assert_eq!(r.cols[0].1, expected_oid, "{expr} OID mismatch");
    }

    let sql = "SELECT 1.5::float8 * 2";
    let r = pg_simple(&mut s, sql);
    let v: f64 = one(&r, sql).parse().unwrap();
    assert_eq!(v, 3.0, "{sql}");
    assert_eq!(r.cols[0].1, 701, "{sql} must report float8 (OID 701)");
    let sql = "SELECT 5::int4 >= 4";
    let r = pg_simple(&mut s, sql);
    let v = one(&r, sql);
    assert!(is_true(&v), "{sql}: {v}");
    assert_eq!(r.cols[0].1, 16, "{sql} must report bool (OID 16)");
    let sql = "SELECT 'abc'::text = 'abc'";
    let r = pg_simple(&mut s, sql);
    let v = one(&r, sql);
    assert!(is_true(&v), "{sql}: {v}");
    assert_eq!(r.cols[0].1, 16, "{sql} must report bool (OID 16)");

    // Extended protocol with a bound parameter (text & binary result formats), verifying both
    // Describe('S') and Execute RowDescription OIDs match PostgreSQL types.
    let describe_stmt_oids = |stream: &mut TcpStream, sql: &str, param_oids: &[u32]| -> Vec<u32> {
        let mut parse = Vec::new();
        parse.push(0);
        parse.extend_from_slice(sql.as_bytes());
        parse.push(0);
        parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
        for &oid in param_oids {
            parse.extend_from_slice(&oid.to_be_bytes());
        }
        pg_write_msg(stream, b'P', &parse);
        pg_write_msg(stream, b'D', b"S\0");
        pg_write_msg(stream, b'S', &[]);
        stream.flush().unwrap();
        let mut oids = Vec::new();
        loop {
            let (tag, body) = pg_read_msg(stream);
            match tag {
                b'T' => oids = pg_parse_row_desc(&body).into_iter().map(|c| c.1).collect(),
                b'E' => panic!("Describe('S') failed for {sql}: {}", pg_extract_err_code(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        oids
    };

    assert_eq!(
        describe_stmt_oids(&mut s, "SELECT $1::int4 + 1", &[23]),
        vec![23],
        "Describe('S') for SELECT $1::int4 + 1 must report int4 (OID 23)"
    );
    assert_eq!(
        describe_stmt_oids(&mut s, "SELECT $1::numeric + 1", &[1700]),
        vec![1700],
        "Describe('S') for SELECT $1::numeric + 1 must report numeric (OID 1700)"
    );

    let r = pg_ext_query(&mut s, "SELECT $1::int4 + 1", &[23], &[0], &[Some(b"4")], &[0]);
    assert_eq!(one(&r, "SELECT $1::int4 + 1"), "5");
    assert_eq!(r.cols[0].1, 23, "Execute for SELECT $1::int4 + 1 must report int4 (OID 23)");

    // Binary result format for int4 arithmetic returns a 4-byte big-endian int32.
    let r_bin = pg_ext_query(&mut s, "SELECT $1::int4 + 1", &[23], &[0], &[Some(b"4")], &[1]);
    assert_eq!(r_bin.error_code, None);
    assert_eq!(r_bin.cols[0].1, 23);
    assert_eq!(r_bin.rows[0][0].as_deref(), Some(&5i32.to_be_bytes()[..]));

    let r_lit_bin = pg_ext_query(&mut s, "SELECT 4::int4 + 1", &[], &[], &[], &[1]);
    assert_eq!(r_lit_bin.error_code, None);
    assert_eq!(r_lit_bin.cols[0].1, 23);
    assert_eq!(r_lit_bin.rows[0][0].as_deref(), Some(&5i32.to_be_bytes()[..]));

    let r = pg_ext_query(&mut s, "SELECT $1::numeric + 1", &[1700], &[0], &[Some(b"2.5")], &[0]);
    let v: f64 = one(&r, "SELECT $1::numeric + 1").parse().unwrap();
    assert_eq!(v, 3.5);
    assert_eq!(r.cols[0].1, 1700, "Execute for SELECT $1::numeric + 1 must report numeric (OID 1700)");

    // Table-column integer arithmetic stays widened to int8 (OID 20) so Int16/Int32 column
    // products exceeding i16/i32 range keep succeeding in binary extended protocol.
    let ddl = pg_simple(
        &mut s,
        "CREATE TABLE t_int_arith (a Int16, b Int16, c Int32, d Int32) ENGINE = MergeTree ORDER BY a",
    );
    assert_eq!(ddl.error_code, None, "create t_int_arith");
    let ins = pg_simple(
        &mut s,
        "INSERT INTO t_int_arith (a, b, c, d) VALUES (200, 200, 100000, 100000)",
    );
    assert_eq!(ins.error_code, None, "insert t_int_arith");
    assert_eq!(
        describe_stmt_oids(&mut s, "SELECT a * b, c * d FROM t_int_arith", &[]),
        vec![20, 20],
        "table-column Int16/Int32 arithmetic must remain described as int8 (OID 20)"
    );
    let r_tbl_bin = pg_ext_query(
        &mut s,
        "SELECT a * b, c * d FROM t_int_arith",
        &[],
        &[],
        &[],
        &[1, 1],
    );
    assert_eq!(r_tbl_bin.error_code, None, "binary table-column arithmetic must succeed");
    assert_eq!(r_tbl_bin.cols[0].1, 20);
    assert_eq!(r_tbl_bin.cols[1].1, 20);
    assert_eq!(r_tbl_bin.rows[0][0].as_deref(), Some(&40_000i64.to_be_bytes()[..]));
    assert_eq!(
        r_tbl_bin.rows[0][1].as_deref(),
        Some(&10_000_000_000i64.to_be_bytes()[..])
    );

    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(dir);
}

fn pg_extract_err_field(body: &[u8], target: u8) -> String {
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == target {
            return val;
        }
    }
    String::new()
}

#[derive(Debug)]
struct PgStartupError {
    code: String,
    message: String,
    params_before_error: BTreeMap<String, String>,
    saw_auth_ok: bool,
}

fn pg_try_connect_with_params_and_password(
    addr: &str,
    params: &[(&str, &str)],
    cleartext_password: Option<&str>,
) -> std::result::Result<(TcpStream, BTreeMap<String, String>), PgStartupError> {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();

    let mut payload = Vec::new();
    payload.extend_from_slice(&196608u32.to_be_bytes()); // v3.0
    for (k, v) in params {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let total_len = (payload.len() + 4) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&payload).unwrap();
    s.flush().unwrap();

    let mut server_params = BTreeMap::new();
    let mut saw_auth_ok = false;
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'R' => {
                if body.len() >= 4 {
                    let auth_code = u32::from_be_bytes(body[0..4].try_into().unwrap());
                    if auth_code == 0 {
                        saw_auth_ok = true;
                    } else if auth_code == 3 {
                        let pw = cleartext_password
                            .expect("server requested cleartext password but none was supplied");
                        let mut pw_buf = pw.as_bytes().to_vec();
                        pw_buf.push(0);
                        pg_write_msg(&mut s, b'p', &pw_buf);
                        s.flush().unwrap();
                    }
                }
            }
            b'S' => {
                let mut parts = body.split(|&b| b == 0);
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    server_params.insert(
                        String::from_utf8_lossy(k).to_string(),
                        String::from_utf8_lossy(v).to_string(),
                    );
                }
            }
            b'K' => {}
            b'Z' => return Ok((s, server_params)),
            b'E' => {
                // Verify prompt socket close (not a 10s read timeout) with no trailing frames.
                s.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
                let mut extra = [0u8; 1];
                match s.read(&mut extra) {
                    Ok(0) => {}
                    Ok(n) => panic!(
                        "server must close connection after startup ErrorResponse without sending more frames (got {n} bytes)"
                    ),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        panic!("server kept connection open after startup ErrorResponse: {e}");
                    }
                    Err(_) => {}
                }
                return Err(PgStartupError {
                    code: pg_extract_err_code(&body),
                    message: pg_extract_err_field(&body, b'M'),
                    params_before_error: server_params,
                    saw_auth_ok,
                });
            }
            _ => {}
        }
    }
}

fn pg_try_connect_with_params(
    addr: &str,
    params: &[(&str, &str)],
) -> std::result::Result<(TcpStream, BTreeMap<String, String>), PgStartupError> {
    pg_try_connect_with_params_and_password(addr, params, None)
}

#[test]
fn pgwire_rejects_non_utf8_client_encoding_at_startup_and_set() {
    let dir = temp_dir("pg-client-encoding-utf8");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    db.query("CREATE TABLE enc (id UInt32, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO enc VALUES (1, 'café'), (2, 'Äpfel')")
        .unwrap();
    let pg = spawn_pgwire_server_with_config(db, PgWireConfig::new("127.0.0.1:0")).unwrap();

    // 1. Non-UTF-8 StartupMessage parameters (direct and via options=-c) must fail closed
    //    before AuthenticationOk, ParameterStatus, or ReadyForQuery.
    let bad_startups: &[&[(&str, &str)]] = &[
        &[("user", "trajectdb"), ("client_encoding", "LATIN1")],
        &[("user", "trajectdb"), ("client_encoding", "latin1")],
        &[("user", "trajectdb"), ("CLIENT_ENCODING", "WIN1252")],
        &[("user", "trajectdb"), ("client_encoding", "ISO_8859_1")],
        &[("user", "trajectdb"), ("client_encoding", "LATIN9")],
        &[("user", "trajectdb"), ("options", "-c client_encoding=LATIN1")],
        &[("user", "trajectdb"), ("options", "-c client-encoding=LATIN1")],
        &[("user", "trajectdb"), ("options", "--client-encoding=WIN1252")],
        &[
            ("user", "trajectdb"),
            ("client_encoding", "UTF8"),
            ("options", "-c client_encoding=LATIN1"),
        ],
    ];
    for startup_params in bad_startups {
        let Err(err) = pg_try_connect_with_params(&pg.addr, startup_params) else {
            panic!("non-UTF-8 startup must fail: {startup_params:?}");
        };
        assert_eq!(err.code, "22023", "{startup_params:?}: {err:?}");
        assert!(
            err.message.contains("UTF8"),
            "error message must mention UTF8: {err:?}"
        );
        assert!(
            err.params_before_error.is_empty(),
            "must never emit ParameterStatus before rejecting startup encoding: {err:?}"
        );
        assert!(
            !err.saw_auth_ok,
            "must reject startup encoding before AuthenticationOk: {err:?}"
        );
    }

    // 2. UTF-8 and C/POSIX-locale SQL_ASCII startup spellings succeed and canonicalize to UTF8.
    let ok_startups: &[&[(&str, &str)]] = &[
        &[("user", "trajectdb"), ("client_encoding", "UTF8")],
        &[("user", "trajectdb"), ("client_encoding", "utf-8")],
        &[("user", "trajectdb"), ("client_encoding", "UTF_8")],
        &[("user", "trajectdb"), ("client_encoding", "UNICODE")],
        &[("user", "trajectdb"), ("client_encoding", "SQL_ASCII")],
        &[("user", "trajectdb"), ("client_encoding", "sql_ascii")],
        &[("user", "trajectdb"), ("client_encoding", "DEFAULT")],
        &[("user", "trajectdb"), ("options", "-c client_encoding=utf-8")],
        &[("user", "trajectdb"), ("options", "-c client-encoding=SQL_ASCII")],
    ];
    for startup_params in ok_startups {
        let (mut s, reported) = pg_connect_with_params(&pg.addr, startup_params);
        assert_eq!(
            reported.get("client_encoding").map(String::as_str),
            Some("UTF8"),
            "{startup_params:?}"
        );
        for probe in [
            "SHOW client_encoding",
            "SELECT current_setting('client_encoding')",
            "SELECT setting FROM pg_catalog.pg_settings WHERE name = 'client_encoding'",
        ] {
            let r = pg_simple(&mut s, probe);
            assert_eq!(r.error_code, None, "{probe}");
            assert_eq!(
                r.rows,
                vec![vec![Some(b"UTF8".to_vec())]],
                "{startup_params:?} / {probe}"
            );
        }
    }

    // 3. Mid-session SET client_encoding / SET NAMES / set_config rejections across Simple
    //    and Extended protocols, keeping session encoding UTF8 and exact UTF-8 results.
    let run = |s: &mut TcpStream, sql: &str, extended: bool| {
        if extended {
            pg_ext_query(s, sql, &[], &[], &[], &[])
        } else {
            pg_simple(s, sql)
        }
    };
    for extended in [false, true] {
        let (mut s, reported) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb")]);
        assert_eq!(reported.get("client_encoding").map(String::as_str), Some("UTF8"));

        for sql in [
            "SET client_encoding TO 'LATIN1'",
            "SET client_encoding = 'LATIN1'",
            "SET SESSION client_encoding TO 'WIN1252'",
            "SET LOCAL client_encoding = 'ISO_8859_1'",
            "SET \"client_encoding\" = 'LATIN9'",
            "SET client_encoding tO 'LATIN1'",
            "SET client_encoding TO 'a=b'",
            "SET NAMES 'LATIN1'",
            "SET NAMES LATIN1",
            "SET SESSION NAMES 'WIN1252'",
            "SET LOCAL NAMES 'LATIN1'",
            "/* driver */ SET client_encoding = 'LATIN1'",
        ] {
            let r = run(&mut s, sql, extended);
            assert_eq!(r.error_code.as_deref(), Some("22023"), "extended={extended}: {sql}");
            assert!(
                r.params.is_empty(),
                "rejected SET must not emit ParameterStatus: {sql}"
            );
            assert_eq!(r.ready_status, b'I', "extended={extended}: {sql}");
        }

        let sc = run(&mut s, "SELECT set_config('client_encoding', 'LATIN1', false)", extended);
        assert_eq!(sc.error_code.as_deref(), Some("0A000"), "extended={extended}");
        assert!(sc.params.is_empty());
        assert_eq!(sc.ready_status, b'I');

        // Session stays UTF8 and reads exact UTF-8 strings without mojibake.
        assert_eq!(
            run(&mut s, "SHOW client_encoding", extended).rows,
            vec![vec![Some(b"UTF8".to_vec())]]
        );
        assert_eq!(
            run(&mut s, "SELECT s FROM enc WHERE id = 1", extended).rows,
            vec![vec![Some("café".as_bytes().to_vec())]]
        );
        assert_eq!(
            run(&mut s, "SELECT s FROM enc WHERE id = 2", extended).rows,
            vec![vec![Some("Äpfel".as_bytes().to_vec())]]
        );
        assert_eq!(
            run(&mut s, "SELECT count(*) FROM enc WHERE s = 'café'", extended).rows,
            vec![vec![Some(b"1".to_vec())]]
        );

        // Inside an explicit transaction, a rejected SET aborts the transaction cleanly.
        assert_eq!(run(&mut s, "BEGIN", extended).ready_status, b'T');
        let in_tx = run(&mut s, "SET client_encoding TO 'LATIN1'", extended);
        assert_eq!(in_tx.error_code.as_deref(), Some("22023"));
        assert!(in_tx.params.is_empty());
        assert_eq!(in_tx.ready_status, b'E');
        assert_eq!(run(&mut s, "ROLLBACK", extended).ready_status, b'I');
        assert_eq!(
            run(&mut s, "SHOW client_encoding", extended).rows,
            vec![vec![Some(b"UTF8".to_vec())]]
        );

        // UTF-8 / SQL_ASCII SET / bare SET NAMES / RESET spellings succeed and report canonical UTF8.
        for ok_sql in [
            "SET client_encoding TO 'UTF8'",
            "SET client_encoding = 'utf-8'",
            "SET client_encoding TO 'UNICODE'",
            "SET client_encoding TO 'SQL_ASCII'",
            "SET client_encoding TO DEFAULT",
            "SET NAMES",
            "SET NAMES 'UTF8'",
            "SET NAMES 'utf-8'",
            "SET NAMES 'UNICODE'",
            "SET NAMES 'SQL_ASCII'",
            "SET NAMES DEFAULT",
            "RESET client_encoding",
        ] {
            let r = run(&mut s, ok_sql, extended);
            assert_eq!(r.error_code, None, "extended={extended}: {ok_sql}");
            assert!(
                r.params.iter().any(|(k, v)| k == "client_encoding" && v == "UTF8"),
                "expected canonical ParameterStatus(client_encoding=UTF8) for {ok_sql}: {:?}",
                r.params
            );
            assert_eq!(
                run(&mut s, "SHOW client_encoding", extended).rows,
                vec![vec![Some(b"UTF8".to_vec())]]
            );
        }
    }

    // 4. Positive control: UTF-8 INSERT + WHERE + SELECT round-trip `café`, `Äpfel`, `naïve`
    //    without U+FFFD replacement over both Simple and Extended protocols.
    let (mut s, _) = pg_connect_with_params(&pg.addr, &[("user", "trajectdb"), ("client_encoding", "UTF-8")]);
    assert_eq!(pg_simple(&mut s, "INSERT INTO enc VALUES (3, 'naïve')").error_code, None);
    assert_eq!(
        pg_ext_query(
            &mut s,
            "INSERT INTO enc VALUES ($1, $2)",
            &[23, 25],
            &[0, 0],
            &[Some(b"4"), Some("naïve".as_bytes())],
            &[0],
        )
        .error_code,
        None
    );
    assert_eq!(
        pg_simple(&mut s, "SELECT s FROM enc WHERE id = 3").rows,
        vec![vec![Some("naïve".as_bytes().to_vec())]]
    );
    assert_eq!(
        pg_ext_query(
            &mut s,
            "SELECT count(*) FROM enc WHERE s = $1",
            &[25],
            &[0],
            &[Some("naïve".as_bytes())],
            &[0],
        )
        .rows,
        vec![vec![Some(b"2".to_vec())]]
    );
    assert_eq!(
        pg_simple(&mut s, "SELECT s FROM enc ORDER BY id").rows,
        vec![
            vec![Some("café".as_bytes().to_vec())],
            vec![Some("Äpfel".as_bytes().to_vec())],
            vec![Some("naïve".as_bytes().to_vec())],
            vec![Some("naïve".as_bytes().to_vec())],
        ]
    );

    drop(s);
    pg.stop();
    let _ = std::fs::remove_dir_all(dir);

    // 5. Authenticated login refusal: bad password still fails with 28P01 before encoding check,
    //    valid password + LATIN1 fails with 22023 without AuthenticationOk or ParameterStatus,
    //    and valid password + C-locale SQL_ASCII connects cleanly as UTF8.
    let auth_dir = temp_dir("pg-client-encoding-auth");
    let mut auth_db_cfg = DbConfig::new(&auth_dir);
    auth_db_cfg.api_keys = vec!["pg-enc-secret".into()];
    let auth_db = TrajectDb::open(auth_db_cfg).unwrap();
    let mut auth_pg_cfg = PgWireConfig::new("127.0.0.1:0");
    auth_pg_cfg.auth_mode = trajectdb::server::pgwire::PgAuthMode::Cleartext;
    let auth_pg = spawn_pgwire_server_with_config(auth_db, auth_pg_cfg).unwrap();

    let Err(bad_pw_err) = pg_try_connect_with_params_and_password(
        &auth_pg.addr,
        &[("user", "admin"), ("client_encoding", "LATIN1")],
        Some("wrong-key"),
    ) else {
        panic!("wrong password must fail with 28P01");
    };
    assert_eq!(bad_pw_err.code, "28P01", "{bad_pw_err:?}");
    assert!(!bad_pw_err.saw_auth_ok);

    let Err(auth_enc_err) = pg_try_connect_with_params_and_password(
        &auth_pg.addr,
        &[("user", "admin"), ("client_encoding", "LATIN1")],
        Some("pg-enc-secret"),
    ) else {
        panic!("authenticated LATIN1 startup must fail with 22023");
    };
    assert_eq!(auth_enc_err.code, "22023", "{auth_enc_err:?}");
    assert!(auth_enc_err.message.contains("UTF8"), "{auth_enc_err:?}");
    assert!(auth_enc_err.params_before_error.is_empty(), "{auth_enc_err:?}");
    assert!(!auth_enc_err.saw_auth_ok, "{auth_enc_err:?}");

    let (mut auth_s, auth_reported) = pg_try_connect_with_params_and_password(
        &auth_pg.addr,
        &[("user", "admin"), ("client_encoding", "SQL_ASCII")],
        Some("pg-enc-secret"),
    )
    .expect("authenticated C-locale SQL_ASCII startup must succeed");
    assert_eq!(
        auth_reported.get("client_encoding").map(String::as_str),
        Some("UTF8")
    );
    assert_eq!(
        pg_simple(&mut auth_s, "SHOW client_encoding").rows,
        vec![vec![Some(b"UTF8".to_vec())]]
    );
    drop(auth_s);
    auth_pg.stop();
    let _ = std::fs::remove_dir_all(auth_dir);
}

#[test]
fn pgwire_coordinator_rejects_non_utf8_client_encoding_at_startup_and_set() {
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let root = temp_dir("pg_coord_client_encoding");
    std::fs::create_dir_all(&root).unwrap();
    let listen = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    };
    let start = |args: &[&str], addr: &str| {
        let mut server = Server(
            Command::new(env!("CARGO_BIN_EXE_trajectdb"))
                .args(args)
                .current_dir(&root)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(45);
        while TcpStream::connect(addr).is_err() {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "server exited before listening on {addr}"
            );
            assert!(Instant::now() < deadline, "server startup timed out on {addr}");
            thread::sleep(Duration::from_millis(25));
        }
        server
    };
    let http = listen();
    let shard = start(&["serve", "--bind", &http, "--data", "data"], &http);
    let pg = listen();
    let coord = start(
        &[
            "coordinator",
            "--shards",
            &format!("0=http://{http}"),
            "--bind",
            &listen(),
            "--pg-bind",
            &pg,
        ],
        &pg,
    );

    let bad_coord_startups: &[&[(&str, &str)]] = &[
        &[("user", "trajectdb"), ("client_encoding", "LATIN1")],
        &[("user", "trajectdb"), ("options", "-c client_encoding=WIN1252")],
        &[("user", "trajectdb"), ("options", "-c client-encoding=LATIN1")],
    ];
    for bad_startup in bad_coord_startups {
        let Err(err) = pg_try_connect_with_params(&pg, bad_startup) else {
            panic!("coordinator startup must reject {bad_startup:?}");
        };
        assert_eq!(err.code, "22023", "{bad_startup:?}: {err:?}");
        assert!(err.message.contains("UTF8"), "{err:?}");
        assert!(err.params_before_error.is_empty(), "{err:?}");
        assert!(!err.saw_auth_ok, "{err:?}");
    }

    // C/POSIX-locale psql sends SQL_ASCII at startup; coordinator must accept it as UTF8.
    let (mut s_ascii, reported_ascii) =
        pg_connect_with_params(&pg, &[("user", "trajectdb"), ("client_encoding", "SQL_ASCII")]);
    assert_eq!(
        reported_ascii.get("client_encoding").map(String::as_str),
        Some("UTF8")
    );
    assert_eq!(pg_simple(&mut s_ascii, "SELECT 1").rows, vec![vec![Some(vec![b'1'])]]);
    drop(s_ascii);

    let (mut s, reported) =
        pg_connect_with_params(&pg, &[("user", "trajectdb"), ("client_encoding", "UNICODE")]);
    assert_eq!(reported.get("client_encoding").map(String::as_str), Some("UTF8"));

    for bad_sql in ["SET client_encoding TO 'LATIN1'", "SET NAMES 'LATIN1'"] {
        let r = pg_simple(&mut s, bad_sql);
        assert_eq!(r.error_code.as_deref(), Some("22023"), "{bad_sql}");
        assert_eq!(r.ready_status, b'I');
    }
    for ok_sql in [
        "SET client_encoding TO 'UTF8'",
        "SET client_encoding = 'UNICODE'",
        "SET client_encoding = 'SQL_ASCII'",
        "SET NAMES",
        "SET NAMES 'utf-8'",
        "SET NAMES 'SQL_ASCII'",
    ] {
        let r = pg_simple(&mut s, ok_sql);
        assert_eq!(r.error_code, None, "{ok_sql}");
        assert_eq!(r.ready_status, b'I');
    }
    assert_eq!(pg_simple(&mut s, "SELECT 1").rows, vec![vec![Some(vec![b'1'])]]);

    drop((s, coord, shard));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn unclosed_position_chain_keeps_server_alive() {
    use std::collections::HashMap;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;
    use trajectdb::codec::protobuf::ProtoWriter;
    use trajectdb::server::grpc::FLIGHT_SQL_CMD_STATEMENT_QUERY;

    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn write_h2(s: &mut TcpStream, ft: u8, fl: u8, sid: u32, body: &[u8]) {
        let len = body.len() as u32;
        let hdr = [
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
            ft,
            fl,
            ((sid >> 24) & 0x7f) as u8,
            ((sid >> 16) & 0xff) as u8,
            ((sid >> 8) & 0xff) as u8,
            (sid & 0xff) as u8,
        ];
        s.write_all(&hdr).unwrap();
        if !body.is_empty() {
            s.write_all(body).unwrap();
        }
    }

    fn read_h2(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
        let mut hdr = [0u8; 9];
        s.read_exact(&mut hdr).ok()?;
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let mut body = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut body).ok()?;
        }
        let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
        Some((hdr[3], hdr[4], sid, body))
    }

    fn hpack_int(out: &mut Vec<u8>, bits: u8, mask: u8, mut v: usize) {
        let maxp = (1usize << bits) - 1;
        if v < maxp {
            out.push(mask | (v as u8));
        } else {
            out.push(mask | (maxp as u8));
            v -= maxp;
            while v >= 128 {
                out.push(((v & 0x7f) as u8) | 0x80);
                v >>= 7;
            }
            out.push(v as u8);
        }
    }

    fn hpack_lit(out: &mut Vec<u8>, k: &str, v: &str) {
        out.push(0x00);
        hpack_int(out, 7, 0x00, k.len());
        out.extend_from_slice(k.as_bytes());
        hpack_int(out, 7, 0x00, v.len());
        out.extend_from_slice(v.as_bytes());
    }

    fn hpack_dec_int(d: &[u8], pos: &mut usize, bits: u8) -> Option<usize> {
        let mask = ((1u16 << bits) - 1) as u8;
        let mut v = (d.get(*pos)? & mask) as usize;
        *pos += 1;
        if v < mask as usize {
            return Some(v);
        }
        let mut shift = 0u32;
        loop {
            let b = *d.get(*pos)?;
            *pos += 1;
            v += ((b & 0x7f) as usize) << shift;
            if (b & 0x80) == 0 {
                return Some(v);
            }
            shift += 7;
        }
    }

    fn hpack_dec_str(d: &[u8], pos: &mut usize) -> Option<String> {
        let len = hpack_dec_int(d, pos, 7)?;
        let s = String::from_utf8(d.get(*pos..*pos + len)?.to_vec()).ok()?;
        *pos += len;
        Some(s)
    }

    fn decode_h2_hdrs(d: &[u8], out: &mut HashMap<String, String>) {
        let mut pos = 0usize;
        while pos < d.len() {
            let b = d[pos];
            if (b & 0x80) != 0 {
                let _ = hpack_dec_int(d, &mut pos, 7);
            } else if (b & 0x40) != 0 {
                let idx = hpack_dec_int(d, &mut pos, 6).unwrap_or(0);
                let k = if idx == 0 {
                    hpack_dec_str(d, &mut pos).unwrap_or_default()
                } else {
                    String::new()
                };
                let v = hpack_dec_str(d, &mut pos).unwrap_or_default();
                if !k.is_empty() {
                    out.insert(k.to_ascii_lowercase(), v);
                }
            } else if (b & 0x20) != 0 {
                let _ = hpack_dec_int(d, &mut pos, 5);
            } else {
                let idx = hpack_dec_int(d, &mut pos, 4).unwrap_or(0);
                let k = if idx == 0 {
                    hpack_dec_str(d, &mut pos).unwrap_or_default()
                } else {
                    String::new()
                };
                let v = hpack_dec_str(d, &mut pos).unwrap_or_default();
                if !k.is_empty() {
                    out.insert(k.to_ascii_lowercase(), v);
                }
            }
        }
    }

    fn flight_get_flight_info(addr: &str, sql: &str) -> (u32, String) {
        let mut qmsg = ProtoWriter::new();
        qmsg.write_string(1, sql);
        let mut any = ProtoWriter::new();
        any.write_string(1, FLIGHT_SQL_CMD_STATEMENT_QUERY);
        any.write_bytes(2, &qmsg.into_bytes());
        let mut desc = ProtoWriter::new();
        desc.write_varint(1, 2); // CMD
        desc.write_bytes(2, &any.into_bytes());
        let proto = desc.into_bytes();

        let mut s = TcpStream::connect(addr).expect("connect flight grpc");
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        write_h2(&mut s, 0x4, 0, 0, &[]);
        let mut hdrs = Vec::new();
        hpack_lit(&mut hdrs, ":method", "POST");
        hpack_lit(&mut hdrs, ":scheme", "http");
        hpack_lit(&mut hdrs, ":path", "/arrow.flight.protocol.FlightService/GetFlightInfo");
        hpack_lit(&mut hdrs, "content-type", "application/grpc");
        write_h2(&mut s, 0x1, 0x4, 1, &hdrs);

        let mut packed = Vec::with_capacity(5 + proto.len());
        packed.push(0);
        packed.extend_from_slice(&(proto.len() as u32).to_be_bytes());
        packed.extend_from_slice(&proto);
        const MAX_DATA_CHUNK: usize = 16_384;
        let chunks: Vec<&[u8]> = packed.chunks(MAX_DATA_CHUNK).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let flags = if i + 1 == chunks.len() { 0x1 } else { 0x0 };
            write_h2(&mut s, 0x0, flags, 1, chunk);
        }
        s.flush().unwrap();

        let mut rh = HashMap::new();
        while let Some((ft, fl, sid, body)) = read_h2(&mut s) {
            if ft == 0x4 && (fl & 0x1) == 0 {
                write_h2(&mut s, 0x4, 0x1, 0, &[]);
                let _ = s.flush();
            } else if sid == 1 && ft == 0x1 {
                decode_h2_hdrs(&body, &mut rh);
                if (fl & 0x1) != 0 {
                    break;
                }
            } else if sid == 1 && ft == 0x0 && (fl & 0x1) != 0 {
                break;
            }
        }
        let st = rh
            .get("grpc-status")
            .and_then(|v| v.parse().ok())
            .unwrap_or(99);
        let msg = rh.get("grpc-message").cloned().unwrap_or_default();
        (st, msg)
    }

    let root = temp_dir("unclosed_position_server_alive");
    std::fs::create_dir_all(&root).unwrap();
    let listen = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    };
    let http = listen();
    let pg = listen();
    let grpc = listen();

    let mut server = Server(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                root.join("data").to_str().unwrap(),
                "--bind",
                &http,
                "--pg-bind",
                &pg,
                "--grpc-bind",
                &grpc,
                "--workers",
                "2",
            ])
            .env_remove("TRAJECTDB_API_KEYS")
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    );

    let deadline = Instant::now() + Duration::from_secs(45);
    for addr in [&http, &pg, &grpc] {
        while TcpStream::connect(addr).is_err() {
            assert!(
                server.0.try_wait().unwrap().is_none(),
                "server exited before listening on {addr}"
            );
            assert!(Instant::now() < deadline, "server startup timed out on {addr}");
            thread::sleep(Duration::from_millis(25));
        }
    }

    let assert_healthz_ok = |label: &str| {
        let resp = send_raw_http(&http, "GET", "/healthz", &[], b"");
        assert_eq!(
            resp.status, 200,
            "/healthz must return 200 after {label}, got {}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    };
    assert_healthz_ok("startup");

    let bad_sql = format!("SELECT {}", "position(".repeat(200_000));

    // 1. HTTP
    let http_resp = send_raw_http(
        &http,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        bad_sql.as_bytes(),
    );
    assert_eq!(
        http_resp.status, 400,
        "HTTP unclosed position chain must return 400 parse error, got {}: {}",
        http_resp.status,
        String::from_utf8_lossy(&http_resp.body)
    );
    assert_healthz_ok("HTTP unclosed position chain");

    // 2. PGwire
    let (mut pg_stream, _) = pg_connect_with_params(&pg, &[("user", "trajectdb")]);
    let pg_resp = pg_simple(&mut pg_stream, &bad_sql);
    assert!(
        pg_resp.error_code.is_some(),
        "PGwire unclosed position chain must return a SQL parse error, got code={:?} ready={}",
        pg_resp.error_code,
        pg_resp.ready_status as char
    );
    assert_eq!(pg_resp.ready_status, b'I');
    assert_eq!(
        pg_simple(&mut pg_stream, "SELECT 1").rows,
        vec![vec![Some(vec![b'1'])]]
    );
    drop(pg_stream);
    assert_healthz_ok("PGwire unclosed position chain");

    // 3. Arrow Flight SQL (gRPC)
    let (grpc_status, grpc_msg) = flight_get_flight_info(&grpc, &bad_sql);
    assert!(
        grpc_status != 0 && grpc_status != 99,
        "Flight SQL unclosed position chain must return a gRPC parse error status, got status={grpc_status} msg={grpc_msg}"
    );
    assert_healthz_ok("Flight SQL unclosed position chain");

    assert!(
        server.0.try_wait().unwrap().is_none(),
        "server child process must remain alive after all three unclosed position chains"
    );
    drop(server);
    let _ = std::fs::remove_dir_all(root);
}
