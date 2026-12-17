//! E2E regression tests for TRA-100:
//! HTTP request `Content-Encoding` decompression must run ONLY AFTER authentication on all
//! protected paths (including `POST /health` and regardless of `--rate-limit-rps`), spending
//! zero decompression calls on unauthenticated requests.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use flate2::write::GzEncoder;
use flate2::Compression;
use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::server::http::{
    http_body_decompression_call_count, spawn_server_with_config, HttpServerConfig,
    MAX_DECOMPRESSED_HTTP_BODY_BYTES,
};
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_tra100_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).expect("gzip write");
    enc.finish().expect("gzip finish")
}

fn gzip_zero_bomb_over_limit() -> Vec<u8> {
    // 64 MiB + 1 zero byte compresses to ~65 KiB.
    let total = MAX_DECOMPRESSED_HTTP_BODY_BYTES + 1;
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    let chunk = vec![0u8; 64 * 1024];
    let mut rem = total;
    while rem > 0 {
        let take = rem.min(chunk.len());
        enc.write_all(&chunk[..take]).expect("write bomb chunk");
        rem -= take;
    }
    enc.finish().expect("finish bomb")
}

fn send_post_gzip(addr: &str, path: &str, api_key: Option<&str>, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let auth_hdr = match api_key {
        Some(k) => format!("Authorization: Bearer {k}\r\n"),
        None => String::new(),
    };
    let head = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         Content-Encoding: gzip\r\n\
         {auth_hdr}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).expect("write head");
    s.write_all(body).expect("write body");
    s.flush().unwrap();

    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

fn verify_auth_before_decompression(rate_limit_rps: Option<u64>) {
    let dir = temp_dir(if rate_limit_rps.is_some() { "rl" } else { "norl" });
    let mut db_cfg = DbConfig::new(&dir);
    db_cfg.api_keys = vec!["sk-tra100-admin".into()];
    let db = TrajectDb::open(db_cfg).expect("open db");

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 4;
    http_cfg.rate_limit_rps = rate_limit_rps;
    let srv = spawn_server_with_config(db.clone(), http_cfg).expect("spawn server");

    let bomb = gzip_zero_bomb_over_limit();
    let notgzip = b"notgzip";

    let before_unauth = http_body_decompression_call_count();
    for path in ["/api/v1/query", "/health"] {
        let (st_bomb, body_bomb) = send_post_gzip(&srv.addr, path, None, &bomb);
        assert_eq!(
            st_bomb, 401,
            "unauth bomb on {path} (rl={rate_limit_rps:?}) must return 401, got {st_bomb}: {body_bomb}"
        );
        let (st_bad, body_bad) = send_post_gzip(&srv.addr, path, None, notgzip);
        assert_eq!(
            st_bad, 401,
            "unauth notgzip on {path} (rl={rate_limit_rps:?}) must return 401, got {st_bad}: {body_bad}"
        );
    }
    let after_unauth = http_body_decompression_call_count();
    assert_eq!(
        after_unauth, before_unauth,
        "decompress_http_request_body_owned must be called 0 times for unauthenticated requests"
    );

    // Positive control 1: valid key + gzipped valid query returns 200 and increments counter
    let valid_gz = gzip_bytes(br#"{"query":"SELECT 42 AS answer"}"#);
    let (st_ok, body_ok) =
        send_post_gzip(&srv.addr, "/api/v1/query", Some("sk-tra100-admin"), &valid_gz);
    assert_eq!(st_ok, 200, "valid gzipped query failed: {body_ok}");
    assert!(body_ok.contains("42"), "missing query result: {body_ok}");
    assert!(
        http_body_decompression_call_count() > after_unauth,
        "expected decompression counter to increment for authenticated gzip request"
    );

    // Positive control 2: valid key + 64 MiB + 1 byte bomb returns 413
    let (st_413, body_413) =
        send_post_gzip(&srv.addr, "/api/v1/query", Some("sk-tra100-admin"), &bomb);
    assert_eq!(st_413, 413, "authenticated bomb must still return 413, got {st_413}: {body_413}");

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_tra100_auth_before_decompression_with_and_without_rate_limiter() {
    verify_auth_before_decompression(None);
    verify_auth_before_decompression(Some(2000));
}

fn send_req(
    addr: &str,
    method: &str,
    path: &str,
    api_key: Option<&str>,
    content_encoding: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let auth_hdr = api_key
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let ce_hdr = content_encoding
        .map(|ce| format!("Content-Encoding: {ce}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         {ce_hdr}\
         {auth_hdr}\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).expect("write head");
    s.write_all(body).expect("write body");
    s.flush().unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

/// Public probe and UI GETs are served to anonymous callers, so their bodies must be dropped
/// without decoding (a bad or oversized gzip body cannot turn 200 into 400/413). Probe paths
/// skip the limiter only for GET/HEAD; POST /health is limited like any other request.
#[test]
fn test_tra100_public_gets_drop_bodies_undecoded_and_only_get_probes_skip_limiter() {
    let dir = temp_dir("public");
    let mut db_cfg = DbConfig::new(&dir);
    db_cfg.api_keys = vec!["sk-tra100-admin".into()];
    let db = TrajectDb::open(db_cfg).expect("open db");

    let mut http_cfg = HttpServerConfig::new("127.0.0.1:0");
    http_cfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), http_cfg).expect("spawn server");

    let bomb = gzip_zero_bomb_over_limit();
    for path in [
        "/health",
        "/healthz",
        "/readyz",
        "/ping",
        "/metrics",
        "/",
        "/ui",
        "/index.html",
        "/favicon.ico",
    ] {
        let (baseline, base_text) = send_req(&srv.addr, "GET", path, None, None, b"");
        assert!(
            baseline != 0 && baseline != 400 && baseline != 413,
            "baseline GET {path} returned {baseline}: {base_text}"
        );
        for (label, body) in [("notgzip", &b"notgzip"[..]), ("bomb", &bomb[..])] {
            let (st, text) = send_req(&srv.addr, "GET", path, None, Some("gzip"), body);
            assert_eq!(
                st, baseline,
                "anonymous GET {path} with a {label} gzip body must be served undecoded: {text}"
            );
        }
    }

    // Protected routes still authenticate first and decode only for a valid key.
    let (st_unauth, body_unauth) =
        send_req(&srv.addr, "POST", "/api/v1/query", None, Some("gzip"), b"notgzip");
    assert_eq!(st_unauth, 401, "{body_unauth}");
    let (st_bad, body_bad) = send_req(
        &srv.addr,
        "POST",
        "/api/v1/query",
        Some("sk-tra100-admin"),
        Some("gzip"),
        b"notgzip",
    );
    assert_eq!(st_bad, 400, "authenticated corrupt gzip must still be decoded and rejected: {body_bad}");
    srv.stop();

    let mut rl_cfg = HttpServerConfig::new("127.0.0.1:0");
    rl_cfg.workers = 4;
    rl_cfg.rate_limit_rps = Some(1);
    let srv_rl = spawn_server_with_config(db.clone(), rl_cfg).expect("spawn limited server");
    for _ in 0..8 {
        let (st, text) = send_req(&srv_rl.addr, "GET", "/healthz", None, None, b"");
        assert_eq!(st, 200, "GET /healthz is a probe and must not be rate limited: {text}");
    }
    let mut statuses = Vec::new();
    for _ in 0..8 {
        statuses.push(send_req(&srv_rl.addr, "POST", "/health", None, None, b"{}").0);
    }
    assert!(
        statuses.iter().all(|&s| s == 401 || s == 429),
        "unauthenticated POST /health must be 401 or 429: {statuses:?}"
    );
    assert!(
        statuses.contains(&429),
        "POST /health must go through the rate limiter: {statuses:?}"
    );
    srv_rl.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The coordinator also checks credentials before it decodes a body. With API keys it answers a
/// missing or wrong key with 401 and never decodes the body. With OIDC and no API keys it cannot
/// verify a token itself (the shards do), but it answers a request that carries no credential at
/// all with 401 before decoding, and drops the body of an anonymous public UI GET undecoded. An
/// empty ring is enough: every refusal here happens before any shard is contacted.
#[test]
fn test_tra100_coordinator_checks_credentials_before_decompression() {
    let bomb = gzip_zero_bomb_over_limit();
    let notgzip: &[u8] = b"notgzip";

    let keyed = spawn_coordinator_with_config(
        ConsistentHashRing::new(16),
        CoordinatorConfig::new("127.0.0.1:0").with_api_keys(&["sk-tra100-coord".to_string()]),
    )
    .expect("spawn API-key coordinator");
    for path in ["/api/v1/query", "/health", "/"] {
        for key in [None, Some("sk-tra100-wrong")] {
            for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
                let (st, text) = send_post_gzip(&keyed.addr, path, key, body);
                assert_eq!(
                    st, 401,
                    "API-key coordinator, key {key:?}, {label} body on POST {path} must be 401: {text}"
                );
            }
        }
    }
    let (st_413, text_413) =
        send_post_gzip(&keyed.addr, "/api/v1/query", Some("sk-tra100-coord"), &bomb);
    assert_eq!(st_413, 413, "a valid key's bomb must still be decoded and refused: {text_413}");
    keyed.stop();

    let mut oidc_cfg = CoordinatorConfig::new("127.0.0.1:0");
    oidc_cfg.oidc_enabled = true;
    let oidc = spawn_coordinator_with_config(ConsistentHashRing::new(16), oidc_cfg)
        .expect("spawn OIDC coordinator");
    for path in ["/api/v1/query", "/health", "/"] {
        for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
            let (st, text) = send_post_gzip(&oidc.addr, path, None, body);
            assert_eq!(
                st, 401,
                "OIDC coordinator, no credential, {label} body on POST {path} must be 401: {text}"
            );
        }
    }
    // A request that carries a token passes this gate: only a shard can verify a JWT, so the
    // coordinator decodes the body first and refuses the corrupt gzip with 400.
    let (st_tok, text_tok) = send_post_gzip(
        &oidc.addr,
        "/api/v1/query",
        Some("header.payload.signature"),
        notgzip,
    );
    assert_eq!(st_tok, 400, "a request with a token is decoded by the coordinator: {text_tok}");
    // Anonymous public UI GETs are still forwarded, with their body dropped undecoded.
    for path in ["/ui", "/index.html"] {
        let (baseline, base_text) = send_req(&oidc.addr, "GET", path, None, None, b"");
        assert!(
            ![0, 400, 401, 413].contains(&baseline),
            "baseline anonymous GET {path} on the OIDC coordinator returned {baseline}: {base_text}"
        );
        for (label, body) in [("notgzip", notgzip), ("bomb", &bomb[..])] {
            let (st, text) = send_req(&oidc.addr, "GET", path, None, Some("gzip"), body);
            assert_eq!(
                st, baseline,
                "anonymous GET {path} with a {label} gzip body must be served undecoded: {text}"
            );
        }
    }
    oidc.stop();
}
