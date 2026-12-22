//! E2E regression tests for TRA-100:
//! HTTP request `Content-Encoding` decompression must run ONLY AFTER authentication on all
//! protected paths (including `POST /health` and regardless of `--rate-limit-rps`), spending
//! zero decompression calls on unauthenticated requests.
//!
//! The decompression counts are read from each listener's own handle
//! (`ServerHandle::body_decompression_count`, `CoordinatorHandle::body_decompression_count`),
//! so the zero-call windows hold when other tests decode bodies concurrently in the same
//! process (plain `cargo test`) as well as under nextest.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use flate2::write::GzEncoder;
use flate2::Compression;
use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::security::{sign_jwt_hs256, OidcConfig, OidcVerifier};
use trajectdb::server::http::{
    spawn_server_with_config, HttpServerConfig, MAX_DECOMPRESSED_HTTP_BODY_BYTES,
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

    let before_unauth = srv.body_decompression_count();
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
    let after_unauth = srv.body_decompression_count();
    assert_eq!(
        after_unauth, before_unauth,
        "the listener must decode 0 bodies for unauthenticated requests"
    );

    // Positive control 1: valid key + gzipped valid query returns 200 and increments counter
    let valid_gz = gzip_bytes(br#"{"query":"SELECT 42 AS answer"}"#);
    let (st_ok, body_ok) =
        send_post_gzip(&srv.addr, "/api/v1/query", Some("sk-tra100-admin"), &valid_gz);
    assert_eq!(st_ok, 200, "valid gzipped query failed: {body_ok}");
    assert!(body_ok.contains("42"), "missing query result: {body_ok}");
    assert!(
        srv.body_decompression_count() > after_unauth,
        "expected the listener's decompression counter to increment for an authenticated gzip request"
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
/// missing or wrong key with 401 and never decodes the body. With OIDC enabled but no verifier
/// and no API keys it cannot check any credential, so it answers every protected request with
/// 401 before decoding, including one that carries a JWT-shaped token, and drops the body of an
/// anonymous public UI GET undecoded. An empty ring is enough: every refusal here happens before
/// any shard is contacted. The JWT matrix with a real verifier is in
/// `test_tra100_oidc_coordinator_verifies_jwt_before_decompression`.
#[test]
fn test_tra100_coordinator_checks_credentials_before_decompression() {
    let bomb = gzip_zero_bomb_over_limit();
    let notgzip: &[u8] = b"notgzip";

    let keyed = spawn_coordinator_with_config(
        ConsistentHashRing::new(16),
        CoordinatorConfig::new("127.0.0.1:0").with_api_keys(&["sk-tra100-coord".to_string()]),
    )
    .expect("spawn API-key coordinator");
    let keyed_before = keyed.body_decompression_count();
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
    assert_eq!(
        keyed.body_decompression_count(),
        keyed_before,
        "the API-key coordinator must decode 0 bodies for refused requests"
    );
    let (st_413, text_413) =
        send_post_gzip(&keyed.addr, "/api/v1/query", Some("sk-tra100-coord"), &bomb);
    assert_eq!(st_413, 413, "a valid key's bomb must still be decoded and refused: {text_413}");
    assert!(
        keyed.body_decompression_count() > keyed_before,
        "the coordinator's decompression counter must move for an accepted gzip request"
    );
    keyed.stop();

    let mut oidc_cfg = CoordinatorConfig::new("127.0.0.1:0");
    oidc_cfg.oidc_enabled = true;
    let oidc = spawn_coordinator_with_config(ConsistentHashRing::new(16), oidc_cfg)
        .expect("spawn OIDC coordinator");
    let oidc_before = oidc.body_decompression_count();
    for path in ["/api/v1/query", "/health", "/"] {
        for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
            let (st, text) = send_post_gzip(&oidc.addr, path, None, body);
            assert_eq!(
                st, 401,
                "OIDC coordinator, no credential, {label} body on POST {path} must be 401: {text}"
            );
        }
    }
    // Rule change: a token is no longer passed through undecoded-and-unchecked. With no verifier
    // configured, a JWT-shaped token cannot be verified, so it is refused before the body is
    // decoded (this request got 400 from the decoder before the coordinator checked JWTs).
    let (st_tok, text_tok) = send_post_gzip(
        &oidc.addr,
        "/api/v1/query",
        Some("header.payload.signature"),
        notgzip,
    );
    assert_eq!(st_tok, 401, "an unverifiable token must be refused before decoding: {text_tok}");
    assert_eq!(
        oidc.body_decompression_count(),
        oidc_before,
        "the OIDC coordinator must decode 0 bodies for refused requests"
    );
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

const COORD_OIDC_ISSUER: &str = "https://idp.tra100.test";
const COORD_OIDC_AUDIENCE: &str = "trajectdb-tra100";
const COORD_OIDC_SECRET: &str = "tra100-coordinator-hs256-test-secret-0123456789";
const FOREIGN_OIDC_SECRET: &str = "tra100-foreign-hs256-test-secret-9876543210abcd";
const FAR_FUTURE_EXP: i64 = 4_102_444_800;

fn coord_oidc_config() -> OidcConfig {
    let mut cfg = OidcConfig::new(COORD_OIDC_ISSUER, COORD_OIDC_AUDIENCE);
    cfg.hs256_secret = Some(COORD_OIDC_SECRET.into());
    cfg.admin_roles = vec!["platform_admin".into()];
    cfg.write_roles = vec!["member".into()];
    cfg.tenant_claim = "org_id".into();
    cfg.tenant_rls_column = "org_id".into();
    cfg
}

fn mint_jwt(secret: &str, audience: &str, role: &str, exp: i64) -> String {
    mint_jwt_for_tenant(secret, audience, role, exp, None)
}

fn mint_jwt_for_tenant(
    secret: &str,
    audience: &str,
    role: &str,
    exp: i64,
    org_id: Option<&str>,
) -> String {
    let mut claims = BTreeMap::from([
        ("iss".to_string(), JsonValue::String(COORD_OIDC_ISSUER.into())),
        ("aud".to_string(), JsonValue::String(audience.into())),
        ("sub".to_string(), JsonValue::String("tra100-user".into())),
        ("role".to_string(), JsonValue::String(role.into())),
        ("exp".to_string(), JsonValue::Int(exp)),
    ]);
    if let Some(org) = org_id {
        claims.insert("org_id".to_string(), JsonValue::String(org.into()));
    }
    sign_jwt_hs256(None, &claims, secret.as_bytes())
}

/// The three places a client can put a token that the coordinator and the shards both read.
fn credential_headers(carrier: &str, token: &str) -> Vec<(String, String)> {
    match carrier {
        "bearer" => vec![("Authorization".into(), format!("Bearer {token}"))],
        "clickhouse_key" => vec![("X-ClickHouse-Key".into(), token.into())],
        "basic_password" => vec![(
            "Authorization".into(),
            format!("Basic {}", base64_encode(format!("default:{token}").as_bytes())),
        )],
        other => panic!("unknown credential carrier {other}"),
    }
}

fn send_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    content_encoding: Option<&str>,
    body: &[u8],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut extra = String::new();
    for (name, value) in headers {
        extra.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(ce) = content_encoding {
        extra.push_str(&format!("Content-Encoding: {ce}\r\n"));
    }
    let head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Content-Type: application/json\r\n\
         {extra}\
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

/// A coordinator with OIDC and no API keys verifies the caller's credential with its own OIDC
/// verifier before it decodes a body. Every wrong credential, in every place a client can put
/// it, gets 401 (403 for a valid token whose role is not allowed) and costs no decode. A valid
/// admin JWT is decoded and served by a real shard. A coordinator that also has API keys accepts
/// only those keys over HTTP, so a JWT gets 401 there, also before any decode.
#[test]
fn test_tra100_oidc_coordinator_verifies_jwt_before_decompression() {
    let bomb = gzip_zero_bomb_over_limit();
    let notgzip: &[u8] = b"notgzip";

    let dir = temp_dir("oidc_coord");
    let mut db_cfg = DbConfig::new(&dir);
    db_cfg.oidc_config = Some(coord_oidc_config());
    let db = TrajectDb::open(db_cfg).expect("open OIDC shard");
    let mut shard_cfg = HttpServerConfig::new("127.0.0.1:0");
    shard_cfg.workers = 4;
    let shard = spawn_server_with_config(db.clone(), shard_cfg).expect("spawn OIDC shard");
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);

    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
    coord_cfg.workers = 4;
    coord_cfg.oidc_enabled = true;
    coord_cfg.oidc_verifier = Some(Arc::new(OidcVerifier::new(Some(coord_oidc_config()))));
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn OIDC coordinator");

    let wrong_tokens = [
        (
            "foreign signing key",
            mint_jwt(FOREIGN_OIDC_SECRET, COORD_OIDC_AUDIENCE, "platform_admin", FAR_FUTURE_EXP),
        ),
        (
            "expired",
            mint_jwt(COORD_OIDC_SECRET, COORD_OIDC_AUDIENCE, "platform_admin", 1_000_000_000),
        ),
        (
            "wrong audience",
            mint_jwt(COORD_OIDC_SECRET, "some-other-service", "platform_admin", FAR_FUTURE_EXP),
        ),
        ("JWT-shaped garbage", "header.payload.signature".to_string()),
        // Rule change: a coordinator with no API keys cannot check a non-JWT credential, so it
        // refuses it instead of forwarding it to the shards (a shard-only API key included).
        ("non-JWT string", "sk-tra100-shard-only-key".to_string()),
    ];
    let before = coord.body_decompression_count();
    for path in ["/api/v1/query", "/health", "/"] {
        for (what, token) in &wrong_tokens {
            for carrier in ["bearer", "clickhouse_key", "basic_password"] {
                let hdrs = credential_headers(carrier, token);
                for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
                    let (st, text) =
                        send_with_headers(&coord.addr, "POST", path, &hdrs, Some("gzip"), body);
                    assert_eq!(
                        st, 401,
                        "{what} token as {carrier}, {label} body on POST {path} must be 401: {text}"
                    );
                }
            }
        }
        // A bare ClickHouse user name is not a credential the coordinator can verify.
        let bare_user = vec![("X-ClickHouse-User".to_string(), "default".to_string())];
        for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
            let (st, text) =
                send_with_headers(&coord.addr, "POST", path, &bare_user, Some("gzip"), body);
            assert_eq!(st, 401, "bare X-ClickHouse-User, {label} body on POST {path}: {text}");
        }
        // A valid token whose role is neither an admin role nor tenant-scoped is refused as on a
        // shard, also before decoding.
        let viewer = mint_jwt(COORD_OIDC_SECRET, COORD_OIDC_AUDIENCE, "viewer", FAR_FUTURE_EXP);
        let (st, text) = send_with_headers(
            &coord.addr,
            "POST",
            path,
            &credential_headers("bearer", &viewer),
            Some("gzip"),
            &bomb,
        );
        assert_eq!(st, 403, "unscoped non-admin JWT on POST {path} must be 403: {text}");
    }
    assert_eq!(
        coord.body_decompression_count(),
        before,
        "the OIDC coordinator must decode 0 bodies for refused credentials"
    );

    // Positive controls: a valid admin JWT is decoded after verification and served by the shard.
    let admin = mint_jwt(COORD_OIDC_SECRET, COORD_OIDC_AUDIENCE, "platform_admin", FAR_FUTURE_EXP);
    let valid_gz = gzip_bytes(br#"{"query":"SELECT 42 AS answer"}"#);
    for carrier in ["bearer", "clickhouse_key", "basic_password"] {
        let (st, text) = send_with_headers(
            &coord.addr,
            "POST",
            "/api/v1/query",
            &credential_headers(carrier, &admin),
            Some("gzip"),
            &valid_gz,
        );
        assert_eq!(st, 200, "valid admin JWT as {carrier} with a gzip query: {text}");
        assert!(text.contains("42"), "missing query result for {carrier}: {text}");
    }
    assert!(
        coord.body_decompression_count() > before,
        "the coordinator's decompression counter must move for an accepted gzip request"
    );
    let admin_hdrs = credential_headers("bearer", &admin);
    let (st_bad, text_bad) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        notgzip,
    );
    assert_eq!(st_bad, 400, "a verified caller's corrupt gzip is decoded and refused: {text_bad}");
    let (st_413, text_413) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &bomb,
    );
    assert_eq!(st_413, 413, "a verified caller's bomb is decoded and refused: {text_413}");

    // Admin routes on a coordinator with OIDC and no API keys: a valid tenant-scoped JWT passes
    // the credential check but is not a cluster admin, so the admin routes refuse it with 403.
    // An admin JWT passes the admin check (this coordinator has no Multi-Raft router, so the
    // route then fails for that reason instead).
    let tenant = mint_jwt_for_tenant(
        COORD_OIDC_SECRET,
        COORD_OIDC_AUDIENCE,
        "member",
        FAR_FUTURE_EXP,
        Some("acme"),
    );
    let tenant_hdrs = credential_headers("bearer", &tenant);
    for (path, body) in [
        ("/api/v1/admin/delete-by-filter", &br#"{"user_id":"victim"}"#[..]),
        ("/api/v1/admin/epoch-fence", &br#"{"shard_id":0,"new_term":2}"#[..]),
        ("/api/v1/cluster/rebalance", &b"{}"[..]),
    ] {
        let (st, text) = send_with_headers(&coord.addr, "POST", path, &tenant_hdrs, None, body);
        assert_eq!(st, 403, "a tenant-scoped non-admin JWT on POST {path} must be 403: {text}");
    }
    let (st_admin, text_admin) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/admin/delete-by-filter",
        &admin_hdrs,
        None,
        br#"{"user_id":"victim"}"#,
    );
    assert!(
        st_admin != 401 && st_admin != 403,
        "an admin JWT must pass the admin check on delete-by-filter: {st_admin} {text_admin}"
    );
    coord.stop();

    // Mixed mode: with API keys configured the HTTP listener accepts only those keys, so even a
    // valid JWT gets 401 there, before any decode.
    let mut mixed_cfg = CoordinatorConfig::new("127.0.0.1:0")
        .with_api_keys(&["sk-tra100-mixed".to_string()]);
    mixed_cfg.workers = 4;
    mixed_cfg.oidc_enabled = true;
    mixed_cfg.oidc_verifier = Some(Arc::new(OidcVerifier::new(Some(coord_oidc_config()))));
    let mixed = spawn_coordinator_with_config(ConsistentHashRing::new(16), mixed_cfg)
        .expect("spawn mixed-mode coordinator");
    let mixed_before = mixed.body_decompression_count();
    let (st_jwt, text_jwt) = send_with_headers(
        &mixed.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &bomb,
    );
    assert_eq!(st_jwt, 401, "a JWT through a mixed-mode coordinator's HTTP listener: {text_jwt}");
    assert_eq!(
        mixed.body_decompression_count(),
        mixed_before,
        "the mixed-mode coordinator must decode 0 bodies for a refused JWT"
    );
    let (st_key, text_key) =
        send_post_gzip(&mixed.addr, "/api/v1/query", Some("sk-tra100-mixed"), &bomb);
    assert_eq!(st_key, 413, "a valid key's bomb is decoded and refused: {text_key}");
    mixed.stop();

    shard.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A coordinator that took OIDC settings after startup (OIDC active through its verifier,
/// with `oidc_enabled` left false and no API keys) verifies every credential before it decodes
/// the request body, matching a coordinator started with OIDC: missing credentials, bare
/// ClickHouse usernames, non-JWT strings, and invalid JWTs all get 401 (unscoped non-admin
/// JWTs get 403) with zero decompressions, public UI GETs drop bodies undecoded, and only
/// verified JWTs trigger body decompression.
#[test]
fn test_tra100_post_startup_oidc_coordinator_refuses_anonymous_before_decompression() {
    let bomb = gzip_zero_bomb_over_limit();
    let notgzip: &[u8] = b"notgzip";

    let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
    cfg.oidc_verifier = Some(Arc::new(OidcVerifier::new(Some(coord_oidc_config()))));
    let coord = spawn_coordinator_with_config(ConsistentHashRing::new(16), cfg)
        .expect("spawn post-startup OIDC coordinator");
    assert!(
        coord.state().oidc_active(),
        "a configured verifier on a coordinator started without OIDC makes OIDC active"
    );

    let before = coord.body_decompression_count();
    for path in ["/api/v1/query", "/health", "/"] {
        for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
            let (st, text) = send_post_gzip(&coord.addr, path, None, body);
            assert_eq!(
                st, 401,
                "post-startup OIDC coordinator, no credential, {label} body on POST {path} must be 401: {text}"
            );
        }
        // Bare ClickHouse username, non-JWT string, and invalid JWTs must all be rejected before decode.
        let bare_user = vec![("X-ClickHouse-User".to_string(), "x".to_string())];
        let (st_bare, text_bare) = send_with_headers(
            &coord.addr,
            "POST",
            path,
            &bare_user,
            Some("gzip"),
            &bomb,
        );
        assert_eq!(
            st_bare, 401,
            "post-startup OIDC coordinator must reject bare X-ClickHouse-User on POST {path} before decoding: {text_bare}"
        );
        for (what, token) in [
            ("non-JWT", "sk-shard-only-key".to_string()),
            ("garbage JWT", "header.payload.signature".to_string()),
            (
                "foreign signing key",
                mint_jwt(
                    FOREIGN_OIDC_SECRET,
                    COORD_OIDC_AUDIENCE,
                    "platform_admin",
                    FAR_FUTURE_EXP,
                ),
            ),
            (
                "expired JWT",
                mint_jwt(
                    COORD_OIDC_SECRET,
                    COORD_OIDC_AUDIENCE,
                    "platform_admin",
                    1_000_000_000,
                ),
            ),
            (
                "wrong audience",
                mint_jwt(
                    COORD_OIDC_SECRET,
                    "other-service",
                    "platform_admin",
                    FAR_FUTURE_EXP,
                ),
            ),
        ] {
            let hdrs = credential_headers("bearer", &token);
            for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
                let (st, text) =
                    send_with_headers(&coord.addr, "POST", path, &hdrs, Some("gzip"), body);
                assert_eq!(
                    st, 401,
                    "post-startup OIDC coordinator, {what}, {label} body on POST {path} must be 401: {text}"
                );
            }
        }
        let viewer = mint_jwt(
            COORD_OIDC_SECRET,
            COORD_OIDC_AUDIENCE,
            "viewer",
            FAR_FUTURE_EXP,
        );
        let (st_403, text_403) = send_with_headers(
            &coord.addr,
            "POST",
            path,
            &credential_headers("bearer", &viewer),
            Some("gzip"),
            &bomb,
        );
        assert_eq!(
            st_403, 403,
            "post-startup OIDC coordinator must reject unscoped non-admin JWT on POST {path} with 403 before decode: {text_403}"
        );
    }
    // Public UI GETs drop compressed bodies undecoded even when carrying a credential.
    for path in ["/ui", "/index.html"] {
        let bare_user = vec![("X-ClickHouse-User".to_string(), "x".to_string())];
        let (st, text) = send_with_headers(&coord.addr, "GET", path, &bare_user, Some("gzip"), &bomb);
        assert!(
            ![0, 400, 401, 413].contains(&st),
            "public GET {path} with credential and gzip bomb must drop body undecoded: {st} {text}"
        );
    }
    assert_eq!(
        coord.body_decompression_count(),
        before,
        "post-startup OIDC coordinator must decode 0 bodies for refused requests and public GETs"
    );

    // Positive control: a verified admin JWT passes auth and triggers body decompression.
    let admin = mint_jwt(
        COORD_OIDC_SECRET,
        COORD_OIDC_AUDIENCE,
        "platform_admin",
        FAR_FUTURE_EXP,
    );
    let admin_hdrs = credential_headers("bearer", &admin);
    let (st_413, text_413) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &bomb,
    );
    assert_eq!(
        st_413, 413,
        "a verified admin JWT bomb on a post-startup OIDC coordinator is decoded and refused: {text_413}"
    );
    let (st_400, text_400) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        notgzip,
    );
    assert_eq!(
        st_400, 400,
        "a verified admin JWT corrupt gzip on a post-startup OIDC coordinator is decoded and refused: {text_400}"
    );
    assert_eq!(
        coord.body_decompression_count(),
        before + 2,
        "only verified JWT requests should increment the coordinator decompression counter"
    );
    coord.stop();
}

/// Enabling OIDC live after startup via `POST /api/v1/security/oidc` on both a standalone HTTP
/// listener and a coordinator listener immediately activates auth-before-decompression on those
/// running listeners without requiring a restart, and resetting back to startup settings when
/// startup had no OIDC restores the pre-OIDC state.
#[test]
fn test_post_startup_live_oidc_enablement_activates_auth_before_decode_without_restart() {
    let bomb = gzip_zero_bomb_over_limit();
    let notgzip: &[u8] = b"notgzip";
    let valid_gz = gzip_bytes(br#"{"query":"SELECT 42 AS answer"}"#);

    let oidc_cfg = coord_oidc_config();
    let mut cfg_obj = match oidc_cfg.to_public_json() {
        JsonValue::Object(m) => m,
        other => panic!("expected JSON object: {other:?}"),
    };
    cfg_obj.remove("jwks_count");
    cfg_obj.remove("has_hs256_secret");
    cfg_obj.insert(
        "hs256_secret".into(),
        JsonValue::String(COORD_OIDC_SECRET.into()),
    );
    let post_oidc_body = JsonValue::Object(cfg_obj).to_canonical_string();

    // 1. Live standalone server started without OIDC or API keys.
    let standalone_dir = temp_dir("post_oidc_standalone");
    let standalone_db = TrajectDb::open(DbConfig::new(&standalone_dir)).expect("open standalone");
    let mut standalone_http = HttpServerConfig::new("127.0.0.1:0");
    standalone_http.workers = 4;
    let standalone =
        spawn_server_with_config(standalone_db.clone(), standalone_http).expect("spawn standalone");

    // Configure OIDC live without restarting the standalone listener.
    let (st_cfg, body_cfg) = send_req(
        &standalone.addr,
        "POST",
        "/api/v1/security/oidc",
        None,
        None,
        post_oidc_body.as_bytes(),
    );
    assert_eq!(
        st_cfg, 200,
        "live POST /api/v1/security/oidc on standalone server failed: {body_cfg}"
    );

    let before_standalone = standalone.body_decompression_count();
    for (hdrs, expected) in [
        (vec![], 401),
        (vec![("X-ClickHouse-User".into(), "x".into())], 401),
        (credential_headers("bearer", "invalid.jwt.value"), 401),
        (
            credential_headers(
                "bearer",
                &mint_jwt(
                    FOREIGN_OIDC_SECRET,
                    COORD_OIDC_AUDIENCE,
                    "platform_admin",
                    FAR_FUTURE_EXP,
                ),
            ),
            401,
        ),
        (
            credential_headers(
                "bearer",
                &mint_jwt(
                    COORD_OIDC_SECRET,
                    COORD_OIDC_AUDIENCE,
                    "viewer",
                    FAR_FUTURE_EXP,
                ),
            ),
            403,
        ),
    ] {
        for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
            let (st, text) = send_with_headers(
                &standalone.addr,
                "POST",
                "/api/v1/query",
                &hdrs,
                Some("gzip"),
                body,
            );
            assert_eq!(
                st, expected,
                "standalone post-startup OIDC must refuse {label} before decode: {text}"
            );
        }
    }
    assert_eq!(
        standalone.body_decompression_count(),
        before_standalone,
        "standalone listener must decode 0 bodies for rejected requests after live OIDC enablement"
    );

    let admin_jwt = mint_jwt(
        COORD_OIDC_SECRET,
        COORD_OIDC_AUDIENCE,
        "platform_admin",
        FAR_FUTURE_EXP,
    );
    let admin_hdrs = credential_headers("bearer", &admin_jwt);
    let (st_ok, body_ok) = send_with_headers(
        &standalone.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &valid_gz,
    );
    assert_eq!(st_ok, 200, "valid admin JWT gzip query on standalone failed: {body_ok}");
    assert!(body_ok.contains("42"), "missing query result: {body_ok}");
    let (st_413, body_413) = send_with_headers(
        &standalone.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &bomb,
    );
    assert_eq!(st_413, 413, "verified bomb must still return 413: {body_413}");
    assert_eq!(standalone.body_decompression_count(), before_standalone + 2);
    standalone.stop();
    drop(standalone_db);
    let _ = std::fs::remove_dir_all(&standalone_dir);

    // 2. Live coordinator started without OIDC (backed by a shard with an admin API key).
    let shard_dir = temp_dir("post_oidc_coord_shard");
    let mut shard_db_cfg = DbConfig::new(&shard_dir);
    shard_db_cfg.api_keys = vec!["sk-post-oidc-shard-admin".into()];
    let shard_db = TrajectDb::open(shard_db_cfg).expect("open shard");
    let mut shard_http = HttpServerConfig::new("127.0.0.1:0");
    shard_http.workers = 4;
    let shard = spawn_server_with_config(shard_db.clone(), shard_http).expect("spawn shard");
    let mut ring = ConsistentHashRing::new(16);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);

    let coord_verifier = Arc::new(OidcVerifier::new(None));
    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
    coord_cfg.workers = 4;
    coord_cfg.oidc_enabled = false;
    coord_cfg.oidc_verifier = Some(Arc::clone(&coord_verifier));
    let coord = spawn_coordinator_with_config(ring, coord_cfg).expect("spawn coordinator");
    assert!(
        !coord.state().oidc_active(),
        "coordinator starts without OIDC active"
    );

    // Enable OIDC live via POST /api/v1/security/oidc using the shard admin key (no restart).
    let (st_post, body_post) = send_req(
        &coord.addr,
        "POST",
        "/api/v1/security/oidc",
        Some("sk-post-oidc-shard-admin"),
        None,
        post_oidc_body.as_bytes(),
    );
    assert_eq!(
        st_post, 200,
        "live POST /api/v1/security/oidc through coordinator failed: {body_post}"
    );
    assert!(coord.state().oidc_active());
    assert!(coord_verifier.is_configured());

    // Immediately after the POST (no restart), every missing/invalid/non-JWT credential is refused
    // before decompression, with zero decode calls on the coordinator listener.
    let before_coord = coord.body_decompression_count();
    for (hdrs, expected) in [
        (vec![], 401),
        (vec![("X-ClickHouse-User".into(), "x".into())], 401),
        (credential_headers("bearer", "sk-post-oidc-shard-admin"), 401),
        (credential_headers("bearer", "not.a.jwt"), 401),
        (
            credential_headers(
                "bearer",
                &mint_jwt(
                    FOREIGN_OIDC_SECRET,
                    COORD_OIDC_AUDIENCE,
                    "platform_admin",
                    FAR_FUTURE_EXP,
                ),
            ),
            401,
        ),
        (
            credential_headers(
                "bearer",
                &mint_jwt(
                    COORD_OIDC_SECRET,
                    COORD_OIDC_AUDIENCE,
                    "viewer",
                    FAR_FUTURE_EXP,
                ),
            ),
            403,
        ),
    ] {
        for (label, body) in [("bomb", &bomb[..]), ("notgzip", notgzip)] {
            let (st, text) = send_with_headers(
                &coord.addr,
                "POST",
                "/api/v1/query",
                &hdrs,
                Some("gzip"),
                body,
            );
            assert_eq!(
                st, expected,
                "coordinator post-startup OIDC must refuse {label} before decode: {text}"
            );
        }
    }
    assert_eq!(
        coord.body_decompression_count(),
        before_coord,
        "coordinator must decode 0 bodies for rejected requests after live OIDC enablement"
    );

    // Positive controls: valid admin JWT is decoded and served by the shard.
    let (st_q, body_q) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &valid_gz,
    );
    assert_eq!(st_q, 200, "valid admin JWT gzip query through coordinator failed: {body_q}");
    assert!(body_q.contains("42"), "missing query result: {body_q}");
    let (st_bomb, body_bomb) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/query",
        &admin_hdrs,
        Some("gzip"),
        &bomb,
    );
    assert_eq!(st_bomb, 413, "verified admin JWT bomb must return 413: {body_bomb}");
    assert_eq!(coord.body_decompression_count(), before_coord + 2);

    // Resetting back to startup turns OIDC off again on a coordinator started without OIDC.
    let (st_reset, body_reset) = send_with_headers(
        &coord.addr,
        "POST",
        "/api/v1/security/oidc",
        &admin_hdrs,
        None,
        br#"{"reset_to_startup":true}"#,
    );
    assert_eq!(st_reset, 200, "reset_to_startup through coordinator failed: {body_reset}");
    assert!(!coord.state().oidc_active());
    assert!(!coord_verifier.is_configured());

    coord.stop();
    shard.stop();
    drop(shard_db);
    let _ = std::fs::remove_dir_all(&shard_dir);
}
