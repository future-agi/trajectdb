//! End-to-End Integration Suite for MCP protocol revision 2026-07-28 over `POST /mcp`.
//!
//! Covers the stateless per-request-metadata revision (`server/discover`, required
//! `MCP-Protocol-Version` / `Mcp-Method` / `Mcp-Name` headers, `_meta` validation, result
//! envelopes, modern HTTP error statuses) and verifies that legacy `2024-11-05` handshake
//! clients keep their existing behavior.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::RoleDef;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

const MODERN_VERSION: &str = "2026-07-28";
const LEGACY_VERSION: &str = "2024-11-05";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";

const PINNED_TOOL_ORDER: &[&str] = &[
    "trajectdb_query_sql",
    "trajectdb_recall_memory",
    "trajectdb_store_memory",
    "trajectdb_mcp_tool_analytics",
    "trajectdb_mine_rl",
    "trajectdb_autocomplete",
    "discover_causal_forks",
    "scan_merkle_pii",
    "search_merkle_bm25",
    "simulate_kv_routing",
    "analyze_drift",
    "detect_changepoints",
    "rehydrate_trajectory",
    "analyze_compaction",
    "mine_scenarios",
    "prove_trace",
    "prove_erasure",
    "manage_branch",
    "manage_continuous_alert",
    "get_attestation_public_key",
    "slice_video",
    "query_spatial_4d",
    "training_stream_stats",
    "update_training_priorities",
    "verify_compliance",
    "manage_rollup_view",
    "query_external_lake",
    "manage_geo_residency",
    "list_streaming_pipelines",
];

fn temp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "trajectdb_mcp_2026_{tag}_{}_{seq}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn add_role(
    db: &TrajectDb,
    role_name: &str,
    api_key: &str,
    is_superuser: bool,
    can_admin: bool,
    can_write: bool,
) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser,
        can_write,
        can_admin,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(api_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn raw_http(
    addr: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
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

fn parse_body(status: u16, body: &[u8]) -> JsonValue {
    let text = String::from_utf8_lossy(body);
    json::parse(&text).unwrap_or_else(|e| {
        panic!("invalid JSON response (status {status}): {e}: {text}");
    })
}

fn modern_meta(version: &str) -> String {
    format!(
        r#""_meta":{{"io.modelcontextprotocol/protocolVersion":"{version}","io.modelcontextprotocol/clientInfo":{{"name":"mcp-2026-test","version":"1.0.0"}},"io.modelcontextprotocol/clientCapabilities":{{}}}}"#
    )
}

fn rpc_body(id: u64, method: &str, params_extra: &str, version: &str) -> String {
    let meta = modern_meta(version);
    let params = if params_extra.trim().is_empty() {
        format!("{{{meta}}}")
    } else {
        format!("{{{params_extra},{meta}}}")
    };
    format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{params}}}"#)
}

fn modern_post(
    addr: &str,
    api_key: Option<&str>,
    method: &str,
    params_extra: &str,
    name_header: Option<&str>,
) -> (u16, JsonValue) {
    let body = rpc_body(1, method, params_extra, MODERN_VERSION);
    let bearer = api_key.map(|k| format!("Bearer {k}"));
    let mut headers: Vec<(&str, &str)> = vec![
        ("Content-Type", "application/json"),
        ("MCP-Protocol-Version", MODERN_VERSION),
        ("Mcp-Method", method),
    ];
    if let Some(name) = name_header {
        headers.push(("Mcp-Name", name));
    }
    if let Some(ref b) = bearer {
        headers.push(("Authorization", b));
    }
    let (st, _, bytes) = raw_http(addr, "/mcp", &headers, body.as_bytes());
    (st, parse_body(st, &bytes))
}

fn legacy_post(
    addr: &str,
    api_key: Option<&str>,
    body: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, JsonValue) {
    let bearer = api_key.map(|k| format!("Bearer {k}"));
    let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
    if let Some(ref b) = bearer {
        headers.push(("Authorization", b));
    }
    headers.extend_from_slice(extra_headers);
    let (st, _, bytes) = raw_http(addr, "/mcp", &headers, body.as_bytes());
    (st, parse_body(st, &bytes))
}

fn spawn_test_server(tag: &str) -> (trajectdb::server::http::ServerHandle, PathBuf) {
    let dir = temp_dir(tag);
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    add_role(&db, "mcp_writer", "key_writer", false, false, true);
    add_role(&db, "mcp_super", "key_super", true, true, true);
    let srv = spawn_server(db, "127.0.0.1:0", 4).unwrap();
    (srv, dir)
}

fn error_code(resp: &JsonValue) -> i64 {
    resp.get("error")
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_i64())
        .unwrap_or_else(|| panic!("expected JSON-RPC error, got: {resp:?}"))
}

fn assert_server_info(result: &JsonValue) {
    let info = result
        .get("_meta")
        .and_then(|m| m.get(SERVER_INFO_KEY))
        .unwrap_or_else(|| panic!("result missing _meta[{SERVER_INFO_KEY}]: {result:?}"));
    assert_eq!(info.get("name").and_then(|v| v.as_str()), Some("trajectdb"));
    assert!(
        info.get("version")
            .and_then(|v| v.as_str())
            .is_some_and(|v| !v.is_empty()),
        "serverInfo.version missing: {info:?}"
    );
}

fn assert_complete_result(result: &JsonValue) {
    assert_eq!(
        result.get("resultType").and_then(|v| v.as_str()),
        Some("complete"),
        "2026-07-28 result must carry resultType: complete: {result:?}"
    );
    assert_server_info(result);
}

fn assert_cache_hints(result: &JsonValue) {
    let ttl = result
        .get("ttlMs")
        .and_then(|v| v.as_i64())
        .unwrap_or_else(|| panic!("result missing ttlMs: {result:?}"));
    assert!(ttl >= 0, "ttlMs must be non-negative: {ttl}");
    assert_eq!(
        result.get("cacheScope").and_then(|v| v.as_str()),
        Some("public"),
        "tools/list and server/discover advertise cacheScope public: {result:?}"
    );
}

#[test]
fn test_mcp_protocol_2026_07_28_discover_list_and_call() {
    let (srv, dir) = spawn_test_server("modern_basic");

    // 1. server/discover advertises versions, capabilities, identity and cache hints.
    let (st, resp) = modern_post(&srv.addr, Some("key_writer"), "server/discover", "", None);
    assert_eq!(st, 200, "modern server/discover failed: {resp:?}");
    assert_eq!(resp.get("jsonrpc").and_then(|v| v.as_str()), Some("2.0"));
    let result = resp.get("result").expect("discover result");
    assert_complete_result(result);
    let versions = result
        .get("supportedVersions")
        .and_then(|v| v.as_array())
        .expect("supportedVersions array");
    assert!(
        versions
            .iter()
            .any(|v| v.as_str() == Some(MODERN_VERSION)),
        "supportedVersions must include {MODERN_VERSION}: {versions:?}"
    );
    assert!(
        result
            .get("capabilities")
            .and_then(|c| c.get("tools"))
            .and_then(|t| t.as_object())
            .is_some(),
        "capabilities.tools must be an object: {result:?}"
    );
    assert_cache_hints(result);

    // 2. tools/list returns the pinned deterministic manifest order plus modern result fields.
    let (st, resp) = modern_post(&srv.addr, Some("key_writer"), "tools/list", "", None);
    assert_eq!(st, 200, "modern tools/list failed: {resp:?}");
    let result = resp.get("result").expect("tools/list result");
    assert_complete_result(result);
    assert_cache_hints(result);
    let tools = result
        .get("tools")
        .and_then(|v| v.as_array())
        .expect("tools array");
    let names: Vec<&str> = tools
        .iter()
        .map(|t| t.get("name").and_then(|n| n.as_str()).expect("tool name"))
        .collect();
    assert_eq!(
        names, PINNED_TOOL_ORDER,
        "tools/list order must stay deterministic"
    );

    // 3. tools/call executes under the caller's role and carries modern result fields.
    let (st, resp) = modern_post(
        &srv.addr,
        Some("key_writer"),
        "tools/call",
        r#""name":"trajectdb_query_sql","arguments":{"query":"SELECT 1 AS n"}"#,
        Some("trajectdb_query_sql"),
    );
    assert_eq!(st, 200, "modern tools/call failed: {resp:?}");
    let result = resp.get("result").expect("tools/call result");
    assert_complete_result(result);
    assert_eq!(
        result.get("isError").and_then(|v| v.as_bool()),
        Some(false),
        "query tool must succeed: {result:?}"
    );
    assert!(
        result
            .get("content")
            .and_then(|c| c.as_array())
            .is_some_and(|a| !a.is_empty()),
        "tools/call result must include content: {result:?}"
    );

    // 4. Base64 sentinel-encoded Mcp-Name is decoded before comparison.
    let encoded_name = format!("=?base64?{}?=", base64_encode(b"trajectdb_query_sql"));
    let (st, resp) = modern_post(
        &srv.addr,
        Some("key_writer"),
        "tools/call",
        r#""name":"trajectdb_query_sql","arguments":{"query":"SELECT 2 AS n"}"#,
        Some(&encoded_name),
    );
    assert_eq!(
        st, 200,
        "base64-encoded Mcp-Name must validate against body name: {resp:?}"
    );
    assert_complete_result(resp.get("result").unwrap());

    // 5. Unknown method, legacy-only method and unknown tool are HTTP 404 with -32601.
    for (method, params, name) in [
        ("resources/list", "", None),
        ("ping", "", None),
        ("initialize", "", None),
        (
            "tools/call",
            r#""name":"no_such_tool","arguments":{}"#,
            Some("no_such_tool"),
        ),
    ] {
        let (st, resp) = modern_post(&srv.addr, Some("key_writer"), method, params, name);
        assert_eq!(st, 404, "modern {method} must use HTTP 404: {resp:?}");
        assert_eq!(error_code(&resp), -32601, "{method}: {resp:?}");
    }

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mcp_protocol_legacy_requests_unchanged() {
    let (srv, dir) = spawn_test_server("legacy");

    // Legacy initialize keeps advertising 2024-11-05 with no 2026-07-28 envelope fields.
    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        &[],
    );
    assert_eq!(st, 200);
    let result = resp.get("result").expect("initialize result");
    assert_eq!(
        result.get("protocolVersion").and_then(|v| v.as_str()),
        Some(LEGACY_VERSION)
    );
    assert!(result.get("resultType").is_none());
    assert!(result.get("_meta").is_none());

    // notifications/initialized keeps HTTP 202 + JSON body.
    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":2,"method":"notifications/initialized","params":{}}"#,
        &[],
    );
    assert_eq!(st, 202);
    assert_eq!(resp.get("ok").and_then(|v| v.as_bool()), Some(true));

    // ping, tools/list and tools/call keep their legacy shapes and HTTP 200.
    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":3,"method":"ping","params":{}}"#,
        &[],
    );
    assert_eq!(st, 200);
    let result = resp.get("result").expect("ping result");
    assert_eq!(result.as_object().map(|o| o.len()), Some(0));

    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}"#,
        &[],
    );
    assert_eq!(st, 200);
    let result = resp.get("result").expect("tools/list result");
    assert!(result.get("resultType").is_none());
    assert!(result.get("ttlMs").is_none());
    assert!(result.get("cacheScope").is_none());
    assert!(result.get("_meta").is_none());
    let names: Vec<&str> = result
        .get("tools")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .map(|t| t.get("name").and_then(|n| n.as_str()).unwrap())
        .collect();
    assert_eq!(names, PINNED_TOOL_ORDER);

    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"SELECT 3 AS n"}}}"#,
        &[],
    );
    assert_eq!(st, 200);
    let result = resp.get("result").expect("tools/call result");
    assert!(result.get("resultType").is_none());
    assert!(result.get("_meta").is_none());
    assert_eq!(result.get("isError").and_then(|v| v.as_bool()), Some(false));

    // Legacy errors stay inside HTTP 200 envelopes.
    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":6,"method":"unknown/method","params":{}}"#,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(error_code(&resp), -32601);

    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"no_such_tool","arguments":{}}}"#,
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(error_code(&resp), -32601);

    let (st, resp) = legacy_post(&srv.addr, Some("key_writer"), "{not json", &[]);
    assert_eq!(st, 200);
    assert_eq!(error_code(&resp), -32700);

    // Legacy clients that send the old Streamable HTTP version header keep legacy behavior.
    let (st, resp) = legacy_post(
        &srv.addr,
        Some("key_writer"),
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/list","params":{}}"#,
        &[("MCP-Protocol-Version", "2025-11-25")],
    );
    assert_eq!(st, 200, "legacy version header must stay legacy: {resp:?}");
    assert!(resp.get("result").and_then(|r| r.get("resultType")).is_none());

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mcp_protocol_2026_07_28_header_and_meta_validation() {
    let (srv, dir) = spawn_test_server("validation");
    let auth = "Bearer key_writer";

    // 1. Unsupported protocol version -> 400 -32022 with supported/requested data.
    let bad_version = "1900-01-01";
    let body = rpc_body(1, "tools/list", "", bad_version);
    let (st, _, bytes) = raw_http(
        &srv.addr,
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth),
            ("MCP-Protocol-Version", bad_version),
            ("Mcp-Method", "tools/list"),
        ],
        body.as_bytes(),
    );
    assert_eq!(st, 400);
    let resp = parse_body(st, &bytes);
    assert_eq!(error_code(&resp), -32022, "{resp:?}");
    let err = resp.get("error").unwrap();
    let data = err.get("data").expect("UnsupportedProtocolVersion data");
    assert_eq!(
        data.get("requested").and_then(|v| v.as_str()),
        Some(bad_version)
    );
    let supported = data
        .get("supported")
        .and_then(|v| v.as_array())
        .expect("supported array");
    assert!(supported.iter().any(|v| v.as_str() == Some(MODERN_VERSION)));

    // Header declares unsupported version while body has no _meta -> still rejected.
    let (st, _, bytes) = raw_http(
        &srv.addr,
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth),
            ("MCP-Protocol-Version", bad_version),
            ("Mcp-Method", "tools/list"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(st, 400);
    let resp = parse_body(st, &bytes);
    assert_eq!(error_code(&resp), -32022, "{resp:?}");

    // 2. Header/body mismatches and missing headers -> 400 -32020.
    type HeaderPair = (&'static str, &'static str);
    let mismatches: Vec<(Vec<HeaderPair>, String)> = vec![
        // Missing each required header.
        (
            vec![("Mcp-Method", "tools/list")],
            rpc_body(1, "tools/list", "", MODERN_VERSION),
        ),
        (
            vec![("MCP-Protocol-Version", MODERN_VERSION)],
            rpc_body(1, "tools/list", "", MODERN_VERSION),
        ),
        // Header version disagrees with params._meta.
        (
            vec![
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", "tools/list"),
            ],
            rpc_body(1, "tools/list", "", "2025-11-25"),
        ),
        // Mcp-Method disagrees with body method.
        (
            vec![
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", "tools/list"),
            ],
            rpc_body(1, "server/discover", "", MODERN_VERSION),
        ),
        // tools/call missing Mcp-Name.
        (
            vec![
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", "tools/call"),
            ],
            rpc_body(
                1,
                "tools/call",
                r#""name":"trajectdb_query_sql","arguments":{}"#,
                MODERN_VERSION,
            ),
        ),
        // Mcp-Name disagrees with params.name.
        (
            vec![
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", "tools/call"),
                ("Mcp-Name", "wrong_tool"),
            ],
            rpc_body(
                1,
                "tools/call",
                r#""name":"trajectdb_query_sql","arguments":{}"#,
                MODERN_VERSION,
            ),
        ),
        // Empty Mcp-Method header is malformed.
        (
            vec![
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", ""),
            ],
            rpc_body(1, "tools/list", "", MODERN_VERSION),
        ),
        // Malformed Base64 sentinel in Mcp-Name.
        (
            vec![
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", "tools/call"),
                ("Mcp-Name", "=?base64?%%%?="),
            ],
            rpc_body(
                1,
                "tools/call",
                r#""name":"trajectdb_query_sql","arguments":{}"#,
                MODERN_VERSION,
            ),
        ),
        // Modern _meta with no protocol headers at all -> missing headers.
        (vec![], rpc_body(1, "tools/list", "", MODERN_VERSION)),
        // Header-only modern marker with no _meta but missing Mcp-Method.
        (
            vec![("MCP-Protocol-Version", MODERN_VERSION)],
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#.into(),
        ),
    ];
    for (extra, body) in mismatches {
        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("Authorization", auth),
        ];
        headers.extend(extra.iter().copied());
        let (st, _, bytes) = raw_http(&srv.addr, "/mcp", &headers, body.as_bytes());
        assert_eq!(
            st, 400,
            "expected HTTP 400 for headers {extra:?} body {body}: {}",
            String::from_utf8_lossy(&bytes)
        );
        let resp = parse_body(st, &bytes);
        assert_eq!(
            error_code(&resp),
            -32020,
            "expected HeaderMismatch for headers {extra:?} body {body}: {resp:?}"
        );
        assert!(
            resp.get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .is_some(),
            "HeaderMismatch must include a message: {resp:?}"
        );
    }

    // 3. Required _meta fields missing or invalid -> 400 -32602 Invalid params.
    let invalid_meta_bodies = [
        // No _meta at all.
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#.to_string(),
        // Missing protocolVersion.
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{}}}}"#.to_string(),
        // Missing clientCapabilities.
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#.to_string(),
        // clientCapabilities must be an object.
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":[]}}}"#.to_string(),
    ];
    for body in invalid_meta_bodies {
        let (st, _, bytes) = raw_http(
            &srv.addr,
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Authorization", auth),
                ("MCP-Protocol-Version", MODERN_VERSION),
                ("Mcp-Method", "tools/list"),
            ],
            body.as_bytes(),
        );
        assert_eq!(st, 400, "expected 400 for body {body}");
        let resp = parse_body(st, &bytes);
        assert_eq!(error_code(&resp), -32602, "body {body}: {resp:?}");
    }

    // 4. Parse error: HTTP 400 when modern headers identify the request, HTTP 200 otherwise.
    let (st, _, bytes) = raw_http(
        &srv.addr,
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth),
            ("MCP-Protocol-Version", MODERN_VERSION),
            ("Mcp-Method", "tools/list"),
        ],
        b"{not json",
    );
    assert_eq!(st, 400);
    assert_eq!(error_code(&parse_body(st, &bytes)), -32700);

    // 5. A header-only request naming the modern version but a legacy method fails closed
    //    instead of being served as legacy.
    let (st, _, bytes) = raw_http(
        &srv.addr,
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth),
            ("MCP-Protocol-Version", MODERN_VERSION),
            ("Mcp-Method", "initialize"),
        ],
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
    );
    assert_eq!(st, 400, "modern-declared initialize must not fall back to legacy");
    let resp = parse_body(st, &bytes);
    assert_eq!(error_code(&resp), -32602, "{resp:?}");

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mcp_protocol_2026_07_28_fail_closed_auth_and_rbac() {
    let (srv, dir) = spawn_test_server("fail_closed");

    // Unauthenticated modern requests fail with 401 before any protocol validation, even when
    // the declared protocol version is unsupported.
    let bad_body = rpc_body(1, "tools/list", "", "1900-01-01");
    for headers in [
        vec![
            ("Content-Type", "application/json"),
            ("MCP-Protocol-Version", "1900-01-01"),
            ("Mcp-Method", "tools/list"),
        ],
        vec![
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer key_wrong"),
            ("MCP-Protocol-Version", "1900-01-01"),
            ("Mcp-Method", "tools/list"),
        ],
        vec![
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer key_wrong"),
            ("MCP-Protocol-Version", MODERN_VERSION),
            ("Mcp-Method", "tools/list"),
        ],
    ] {
        let (st, _, bytes) = raw_http(&srv.addr, "/mcp", &headers, bad_body.as_bytes());
        assert_eq!(
            st,
            401,
            "auth must precede protocol version handling: {}",
            String::from_utf8_lossy(&bytes)
        );
    }

    // A valid non-superuser caller is still bound by per-tool RBAC on the modern path: the
    // superuser-only tool is denied even though the request envelope is valid.
    let (st, resp) = modern_post(
        &srv.addr,
        Some("key_writer"),
        "tools/call",
        r#""name":"list_streaming_pipelines","arguments":{}"#,
        Some("list_streaming_pipelines"),
    );
    assert_eq!(st, 200, "{resp:?}");
    let result = resp.get("result").expect("list_streaming_pipelines result");
    let is_error = result
        .get("isError")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let text = result
        .get("content")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(|t| t.as_str())
        .unwrap_or("");
    assert!(
        is_error && text.contains("superuser privilege required"),
        "modern tools/call must enforce tool RBAC: {resp:?}"
    );

    // The superuser role can invoke the same modern tool.
    let (st, resp) = modern_post(
        &srv.addr,
        Some("key_super"),
        "tools/call",
        r#""name":"list_streaming_pipelines","arguments":{}"#,
        Some("list_streaming_pipelines"),
    );
    assert_eq!(st, 200, "{resp:?}");
    let result = resp.get("result").expect("superuser result");
    assert_eq!(result.get("isError").and_then(|v| v.as_bool()), Some(false));
    assert_complete_result(result);

    srv.stop();
    let _ = fs::remove_dir_all(&dir);
}
