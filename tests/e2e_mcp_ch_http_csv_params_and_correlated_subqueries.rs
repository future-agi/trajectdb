//! End-to-end integration tests for:
//! 1. Coordinator MCP `tools/list` vs `tools/call` parity (admin and tenant-scoped keys) and
//!    consistent HTTP POST JSON-RPC 2.0 transport documentation.
//! 2. ClickHouse HTTP `FORMAT CSV` / `CSVWithNames` NULL (`\N` / `format_csv_null_representation`)
//!    vs empty-string (`""`) encoding and round-trip parsing.
//! 3. ClickHouse HTTP `param_*` TabSeparated unescaping (`\'`, `\\`, `\t`, `\n`, `\r`, `\0`,
//!    backslash-escaped raw control bytes, and scientific-notation Decimal values).
//! 4. ClickHouse HTTP `Array(T)` parameter rendering as `[...]` in function/expression positions
//!    while preserving tuple/list syntax after `IN` / `NOT IN` / `GLOBAL IN`.
//! 5. ClickHouse HTTP JSON formats `output_format_json_quote_64bit_integers` (default on, toggleable
//!    on/off via query param or inline `SETTINGS`, leaving `/api/v1/query` untouched).
//! 6. Equality-correlated `NOT EXISTS`, `EXISTS`, `IN`, and scalar subqueries over `spans`
//!    decorrelating to linear `O(N)` execution with exact `LEFT JOIN` / `GROUP BY` parity.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// Run a Python verification script requiring `module`.
///
/// Resolution order:
/// 1. `TRAJECTDB_TEST_PYTHON` / `TRAJECTDB_PY_VENV` (when set in the environment) or `python3` on
///    `PATH` if `module` is already importable.
/// 2. `uv run --with <uv_pkg> python3` when `uv_pkg` is provided and `uv` is on `PATH` (used in
///    CI where `rust-gate.yml` installs `uv`).
/// 3. Otherwise delegates to [`crate::require::require_or_skip`], which panics under
///    `TDB_STRICT_SKIPS=1` (CI) and prints a visible `[SKIP]` line locally — never silently skips.
fn run_python_with_module(
    module: &str,
    uv_pkg: Option<&str>,
    capability: crate::require::Capability,
    script: &str,
    args: &[&str],
) -> Option<Output> {
    let mut candidates = Vec::new();
    for var in ["TRAJECTDB_TEST_PYTHON", "TRAJECTDB_PY_VENV"] {
        if let Ok(p) = std::env::var(var)
            && !p.trim().is_empty()
        {
            candidates.push(p);
        }
    }
    candidates.push("python3".to_string());
    for py in candidates {
        let ok = Command::new(&py)
            .args(["-c", &format!("import {module}")])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            let mut cmd = Command::new(&py);
            cmd.arg("-c").arg(script).args(args);
            return Some(cmd.output().expect("run python3 verification"));
        }
    }
    if let Some(pkg) = uv_pkg {
        let has_uv = Command::new("uv")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if has_uv {
            let mut cmd = Command::new("uv");
            cmd.args(["run", "--with", pkg, "python3", "-c", script])
                .args(args);
            return Some(cmd.output().expect("run uv python3 verification"));
        }
    }
    crate::require::require_or_skip(
        capability,
        &format!("python module '{module}' (and fallback launcher) not available"),
    );
    None
}

/// Resolve a `NODE_PATH` that can `require('@clickhouse/client')`, installing into a per-call
/// isolated temp directory via `npm` on demand when `node` + `npm` are available on `PATH` (safe
/// under parallel multi-process `cargo nextest` execution). Delegates to
/// [`crate::require::require_or_skip`] when unavailable (panics under `TDB_STRICT_SKIPS=1`).
fn run_node_with_ch_client(script: &str, args: &[&str]) -> Option<Output> {
    let node_can_require = |node_path: Option<&str>| -> bool {
        let mut cmd = Command::new("node");
        if let Some(np) = node_path {
            cmd.env("NODE_PATH", np);
        }
        cmd.args(["-e", "require('@clickhouse/client')"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    };

    if node_can_require(None) {
        let mut cmd = Command::new("node");
        cmd.arg("-e").arg(script).args(args);
        return Some(cmd.output().expect("run node @clickhouse/client verification"));
    }

    let has_node = Command::new("node")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let has_npm = Command::new("npm")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if has_node && has_npm {
        let mut last_err = String::new();
        for attempt in 0..2 {
            let tmp_js = TempDirGuard::new(&format!("ch_js_client_{attempt}"));
            let pkg_json = tmp_js.0.join("package.json");
            let _ = std::fs::write(&pkg_json, r#"{"name":"tdb-e2e-ch","private":true}"#);
            let npm_cache = tmp_js.0.join("npm-cache");
            let nm_dir = tmp_js.0.join("node_modules");
            let nm_str = nm_dir.to_string_lossy().into_owned();
            let inst = Command::new("npm")
                .current_dir(&tmp_js.0)
                .env("npm_config_cache", &npm_cache)
                .args([
                    "install",
                    "--no-audit",
                    "--no-fund",
                    "@clickhouse/client@1.11.1",
                ])
                .output();
            match inst {
                Ok(o) if o.status.success() && node_can_require(Some(&nm_str)) => {
                    let mut cmd = Command::new("node");
                    cmd.env("NODE_PATH", &nm_str)
                        .arg("-e")
                        .arg(script)
                        .args(args);
                    return Some(cmd.output().expect("run node @clickhouse/client verification"));
                }
                Ok(o) => {
                    last_err = format!(
                        "npm install exited {:?}: stdout={} stderr={}",
                        o.status.code(),
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                }
                Err(e) => {
                    last_err = format!("failed to spawn npm: {e}");
                }
            }
        }
        crate::require::require_or_skip(
            crate::require::Capability::Node,
            &format!("failed to provision '@clickhouse/client' via npm ({last_err})"),
        );
        return None;
    }

    crate::require::require_or_skip(
        crate::require::Capability::Node,
        "node/npm with '@clickhouse/client' not available",
    );
    None
}

use trajectdb::cluster::apply_level::ApplyLevelScope;
use trajectdb::cluster::coordinator::{CoordinatorConfig, spawn_coordinator_with_config};
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{AuthenticatedPrincipal, TrajectDb};
use trajectdb::server::http::{HttpRequest, HttpServerConfig, spawn_server_with_config};
use trajectdb::server::routes::handle_request_with_principal;
use trajectdb::streaming::NetworkEndpointPolicy;
use trajectdb::streaming::pg_cdc::{PgCdcSink, RemoteHttpTrajectDbSink};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < raw.len() {
        let Some(rel) = raw[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&raw[i..i + rel])
            .unwrap_or("0")
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let Ok(sz) = usize::from_str_radix(size_str, 16) else {
            break;
        };
        i += rel + 2;
        if sz == 0 {
            break;
        }
        let end = (i + sz).min(raw.len());
        out.extend_from_slice(&raw[i..end]);
        i = (end + 2).min(raw.len());
    }
    out
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(5))
        .expect("connect tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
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
    let _ = stream.read_to_end(&mut raw);
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response header separator");
    let hdr_text = std::str::from_utf8(&raw[..split]).unwrap();
    let status = hdr_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = hdr_text.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    let body_bytes = if is_chunked {
        decode_chunked_body(&raw[split + 4..])
    } else {
        raw[split + 4..].to_vec()
    };
    (status, String::from_utf8_lossy(&body_bytes).into_owned())
}

/// ClickHouse CSV row parser distinguishing unquoted `null_repr` (`None`) from quoted strings
/// (`Some(...)`, including `""` -> `Some("")`) and unquoted scalars (`Some(...)`).
fn parse_ch_csv_records(input: &str, null_repr: &str) -> Vec<Vec<Option<String>>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut chars = input.chars().peekable();
    while chars.peek().is_some() {
        if chars.peek() == Some(&'"') {
            chars.next();
            let mut val = String::new();
            while let Some(c) = chars.next() {
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        chars.next();
                        val.push('"');
                    } else {
                        break;
                    }
                } else {
                    val.push(c);
                }
            }
            row.push(Some(val));
            match chars.peek() {
                Some(',') => {
                    chars.next();
                }
                Some('\r') => {
                    chars.next();
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    rows.push(std::mem::take(&mut row));
                }
                Some('\n') => {
                    chars.next();
                    rows.push(std::mem::take(&mut row));
                }
                _ => {}
            }
        } else {
            let mut val = String::new();
            let mut end_row = false;
            while let Some(c) = chars.next() {
                match c {
                    ',' => break,
                    '\r' => {
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        end_row = true;
                        break;
                    }
                    '\n' => {
                        end_row = true;
                        break;
                    }
                    other => val.push(other),
                }
            }
            if val == null_repr {
                row.push(None);
            } else {
                row.push(Some(val));
            }
            if end_row {
                rows.push(std::mem::take(&mut row));
            }
        }
    }
    if !row.is_empty() {
        rows.push(row);
    }
    rows
}

#[test]
fn coordinator_mcp_tools_list_matches_callable_tools_with_admin_and_tenant_keys() {
    let tmp = TempDirGuard::new("coord_mcp_parity");
    let admin_key = "k_admin_coord_mcp";
    let tenant_key = "k_tenant_a_coord_mcp";

    let open_shard = |name: &str| {
        let mut cfg = DbConfig::new(tmp.0.join(name));
        cfg.api_keys = vec![admin_key.into()];
        let db = TrajectDb::open(cfg).unwrap();
        db.query(&format!("CREATE ROLE tenant_a_role API_KEY '{tenant_key}'"))
            .unwrap();
        db.query("GRANT SELECT ON spans TO tenant_a_role").unwrap();
        db.query("GRANT SELECT, INSERT ON memories TO tenant_a_role")
            .unwrap();
        db.query(
            "CREATE POLICY p_tenant_a ON spans FOR tenant_a_role USING (project_id = 'proj_a')",
        )
        .unwrap();
        db.query(
            "CREATE POLICY p_mem_a ON memories FOR tenant_a_role USING (project_id = 'proj_a')",
        )
        .unwrap();
        spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap()
    };

    let s0 = open_shard("shard0");
    let s1 = open_shard("shard1");

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", s0.addr)]);
    ring.add_shard(1, vec![format!("http://{}", s1.addr)]);

    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    let admin_hash = trajectdb::crypto::blake3::hash(admin_key.as_bytes());
    let tenant_hash = trajectdb::crypto::blake3::hash(tenant_key.as_bytes());
    ccfg.api_key_hashes = vec![admin_hash, tenant_hash];
    ccfg.admin_api_key_hashes = vec![admin_hash];
    let coord = spawn_coordinator_with_config(ring, ccfg).unwrap();

    // Seed spans for two different tenants through the coordinator.
    let batch = r#"[
        {"trace_id":"00000000000000000000000000000011","span_id":"0000000000000011","name":"tool_a","kind":"MCP","tool_name":"search_a","duration_ms":12.0,"cost_usd":0.01,"attributes":{"project_id":"proj_a"}},
        {"trace_id":"00000000000000000000000000000022","span_id":"0000000000000022","name":"tool_b","kind":"MCP","tool_name":"search_b","duration_ms":18.0,"cost_usd":0.02,"attributes":{"project_id":"proj_b"}}
    ]"#;
    let (st, resp) = http_call(
        &coord.addr,
        "POST",
        "/api/v1/spans/batch",
        &[("Authorization", &format!("Bearer {admin_key}"))],
        batch.as_bytes(),
    );
    assert!((200..300).contains(&st), "seed spans failed: {st} {resp}");

    let minimal_args_for = |name: &str, tenant_scoped: bool| -> String {
        match name {
            "trajectdb_query_sql" => {
                r#"{"query":"SELECT name, tool_name FROM spans ORDER BY name"}"#.into()
            }
            "trajectdb_mcp_tool_analytics" => r#"{"min_calls":1,"limit":10}"#.into(),
            "trajectdb_store_memory" => {
                if tenant_scoped {
                    r#"{"user_id":"alice","content":"tenant a note","tier":"EPISODIC","attributes":{"project_id":"proj_a"}}"#.into()
                } else {
                    r#"{"user_id":"alice","content":"admin note","tier":"EPISODIC"}"#.into()
                }
            }
            "trajectdb_recall_memory" => r#"{"user_id":"alice","query":"note","limit":5}"#.into(),
            "trajectdb_mine_rl" => r#"{"mode":"dpo","min_margin":0.1}"#.into(),
            other => panic!("unexpected tool in coordinator tools/list: {other}"),
        }
    };

    let check_listed_tools = |coord_addr: &str, expected_tools: &[&str]| {
        let list_req = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let (st, body) = http_call(
            coord_addr,
            "POST",
            "/mcp",
            &[("Authorization", &format!("Bearer {admin_key}"))],
            list_req,
        );
        assert_eq!(st, 200, "tools/list failed: {body}");
        let list_json = json::parse(&body).unwrap();
        let tools = list_json
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .expect("result.tools array");
        let tool_names: Vec<String> = tools
            .iter()
            .map(|t| t.get("name").unwrap().as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            tool_names.len(),
            expected_tools.len(),
            "coordinator tools/list must advertise exact {} tools: {tool_names:?}",
            expected_tools.len()
        );
        for expected in expected_tools {
            assert!(
                tool_names.iter().any(|n| n == expected),
                "missing expected coordinator tool {expected}: {tool_names:?}"
            );
        }

        // Every listed tool succeeds with admin key (zero -32601, isError == false).
        for (idx, name) in tool_names.iter().enumerate() {
            let args = minimal_args_for(name, false);
            let call_body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#,
                idx + 10
            );
            let (st, resp) = http_call(
                coord_addr,
                "POST",
                "/mcp",
                &[("Authorization", &format!("Bearer {admin_key}"))],
                call_body.as_bytes(),
            );
            assert_eq!(st, 200, "admin tools/call {name} HTTP {st}: {resp}");
            let parsed = json::parse(&resp).unwrap();
            assert!(
                parsed.get("error").is_none(),
                "admin tools/call {name} returned JSON-RPC error: {resp}"
            );
            assert_eq!(
                parsed
                    .get("result")
                    .and_then(|r| r.get("isError"))
                    .and_then(|v| v.as_bool()),
                Some(false),
                "admin tools/call {name} failed: {resp}"
            );
        }

        // Every listed tool on tenant-scoped key produces ZERO -32601 unknown-tool errors and
        // enforces strict tenant RLS & RBAC.
        for (idx, name) in tool_names.iter().enumerate() {
            let args = minimal_args_for(name, true);
            let call_body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{name}","arguments":{args}}}}}"#,
                idx + 100
            );
            let (st, resp) = http_call(
                coord_addr,
                "POST",
                "/mcp",
                &[("Authorization", &format!("Bearer {tenant_key}"))],
                call_body.as_bytes(),
            );
            assert_eq!(st, 200, "tenant tools/call {name} HTTP {st}: {resp}");
            let parsed = json::parse(&resp).unwrap();
            assert!(
                parsed.get("error").is_none(),
                "tenant tools/call {name} must not return -32601 JSON-RPC error: {resp}"
            );
            let is_err = parsed
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(|v| v.as_bool())
                .unwrap();
            let text = parsed
                .get("result")
                .and_then(|r| r.get("content"))
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|o| o.get("text"))
                .and_then(|t| t.as_str())
                .unwrap_or("");
            match name.as_str() {
                "trajectdb_query_sql" | "trajectdb_mcp_tool_analytics" => {
                    assert!(!is_err, "tenant {name} should succeed: {resp}");
                    assert!(text.contains("search_a"), "tenant {name} missing proj_a row: {text}");
                    assert!(
                        !text.contains("search_b"),
                        "tenant {name} leaked proj_b row: {text}"
                    );
                }
                "trajectdb_store_memory" => {
                    assert!(!is_err, "tenant store_memory in own scope should succeed: {resp}");
                }
                "trajectdb_recall_memory" | "trajectdb_mine_rl" => {
                    assert!(
                        is_err,
                        "admin-only tool {name} must fail-closed for tenant-scoped key: {resp}"
                    );
                }
                other => panic!("unexpected tool {other}"),
            }
        }
    };

    // 1–3. Two-shard coordinator omits `trajectdb_mine_rl` from `tools/list` (4 tools) and refuses
    //      direct calls so prompt groups are never scored per shard.
    check_listed_tools(
        &coord.addr,
        &[
            "trajectdb_query_sql",
            "trajectdb_recall_memory",
            "trajectdb_store_memory",
            "trajectdb_mcp_tool_analytics",
        ],
    );
    for (label, key) in [("admin", admin_key), ("tenant", tenant_key)] {
        let (st, resp) = http_call(
            &coord.addr,
            "POST",
            "/mcp",
            &[("Authorization", &format!("Bearer {key}"))],
            br#"{"jsonrpc":"2.0","id":777,"method":"tools/call","params":{"name":"trajectdb_mine_rl","arguments":{"mode":"dpo","min_margin":0.1}}}"#,
        );
        assert_eq!(st, 200, "2-shard {label} direct trajectdb_mine_rl HTTP {st}: {resp}");
        let parsed = json::parse(&resp).unwrap();
        assert!(parsed.get("error").is_none(), "expected tool error, not JSON-RPC error: {resp}");
        let res = parsed.get("result").expect("result");
        assert_eq!(
            res.get("isError").and_then(|v| v.as_bool()),
            Some(true),
            "2-shard {label} direct trajectdb_mine_rl must be refused: {resp}"
        );
        let text = res
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|o| o.get("text"))
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let inner = json::parse(text)
            .unwrap_or_else(|e| panic!("refusal body not JSON ({e}): {text}"));
        assert_eq!(
            inner.get("route_class").and_then(|v| v.as_str()),
            Some("refused"),
            "2-shard {label} direct trajectdb_mine_rl missing route_class=refused: {text}"
        );
    }

    // 3b. One-shard coordinator keeps all 5 tools: admin succeeds on `trajectdb_mine_rl`, tenant
    //     fails closed.
    let s_single = open_shard("shard_single");
    let mut ring1 = ConsistentHashRing::new(64);
    ring1.add_shard(0, vec![format!("http://{}", s_single.addr)]);
    let mut ccfg1 = CoordinatorConfig::new("127.0.0.1:0");
    ccfg1.api_key_hashes = vec![admin_hash, tenant_hash];
    ccfg1.admin_api_key_hashes = vec![admin_hash];
    let coord1 = spawn_coordinator_with_config(ring1, ccfg1).unwrap();
    let (st, resp) = http_call(
        &coord1.addr,
        "POST",
        "/api/v1/spans/batch",
        &[("Authorization", &format!("Bearer {admin_key}"))],
        batch.as_bytes(),
    );
    assert!((200..300).contains(&st), "seed 1-shard spans failed: {st} {resp}");
    check_listed_tools(
        &coord1.addr,
        &[
            "trajectdb_query_sql",
            "trajectdb_recall_memory",
            "trajectdb_store_memory",
            "trajectdb_mcp_tool_analytics",
            "trajectdb_mine_rl",
        ],
    );
    coord1.stop();
    s_single.stop();

    // 4. Unlisted single-node tool returns JSON-RPC -32601.
    let (st, resp) = http_call(
        &coord.addr,
        "POST",
        "/mcp",
        &[("Authorization", &format!("Bearer {admin_key}"))],
        br#"{"jsonrpc":"2.0","id":999,"method":"tools/call","params":{"name":"verify_compliance","arguments":{}}}"#,
    );
    assert_eq!(st, 200);
    let err_doc = json::parse(&resp).unwrap();
    assert_eq!(
        err_doc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|c| c.as_i64()),
        Some(-32601),
        "unlisted tool must return -32601: {resp}"
    );

    // 5. Docs consistency: deploy guide and MCP reference both describe plain JSON-RPC POST
    //    with zero conflicting "Streamable HTTP" transport claims.
    let deploy_doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/DEPLOY_ANY_CLOUD.md"
    ))
    .unwrap();
    let mcp_doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/docs/reference/mcp.md"
    ))
    .unwrap();
    assert!(
        !deploy_doc.contains("Streamable HTTP"),
        "docs/DEPLOY_ANY_CLOUD.md must not claim Streamable HTTP"
    );
    assert!(
        !mcp_doc.contains("Streamable HTTP"),
        "docs/reference/mcp.md must not claim Streamable HTTP"
    );
    assert!(
        deploy_doc.contains("JSON-RPC 2.0 over HTTP POST"),
        "docs/DEPLOY_ANY_CLOUD.md should document JSON-RPC 2.0 over HTTP POST"
    );

    coord.stop();
    s0.stop();
    s1.stop();
}

#[test]
fn clickhouse_http_csv_distinguishes_null_and_empty_string() {
    let tmp = TempDirGuard::new("ch_http_csv_null");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    db.query("CREATE TABLE t_csv (id Int64, s Nullable(String), n Nullable(Int64)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_csv VALUES (1, NULL, NULL), (2, '', 0), (3, 'x', 5), (4, 'a,\"b\"\nc', 9)")
        .unwrap();
    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // 1. FORMAT CSV exact bytes for rows 1..=3.
    let (st, csv) = http_call(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, s, n FROM t_csv WHERE id <= 3 ORDER BY id ASC FORMAT CSV",
    );
    assert_eq!(st, 200, "CSV failed: {csv}");
    assert_eq!(csv, "1,\\N,\\N\n2,\"\",0\n3,\"x\",5\n");

    // 2. FORMAT CSVWithNames exact bytes.
    let (st, csv_names) = http_call(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, s, n FROM t_csv WHERE id <= 3 ORDER BY id ASC FORMAT CSVWithNames",
    );
    assert_eq!(st, 200, "CSVWithNames failed: {csv_names}");
    assert_eq!(csv_names, "id,s,n\n1,\\N,\\N\n2,\"\",0\n3,\"x\",5\n");

    // 3. Round-trip parse including embedded comma, double-quote, and newline.
    let (st, csv_all) = http_call(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, s, n FROM t_csv ORDER BY id ASC FORMAT CSV",
    );
    assert_eq!(st, 200, "CSV all failed: {csv_all}");
    let parsed = parse_ch_csv_records(&csv_all, "\\N");
    assert_eq!(
        parsed,
        vec![
            vec![Some("1".into()), None, None],
            vec![Some("2".into()), Some(String::new()), Some("0".into())],
            vec![Some("3".into()), Some("x".into()), Some("5".into())],
            vec![Some("4".into()), Some("a,\"b\"\nc".into()), Some("9".into())],
        ]
    );

    // 4. Custom `format_csv_null_representation` query parameter.
    let (st, csv_custom_null) = http_call(
        &srv.addr,
        "POST",
        "/?format_csv_null_representation=NULL",
        &[],
        b"SELECT id, s, n FROM t_csv WHERE id <= 3 ORDER BY id ASC FORMAT CSV",
    );
    assert_eq!(st, 200, "custom null repr CSV failed: {csv_custom_null}");
    assert_eq!(csv_custom_null, "1,NULL,NULL\n2,\"\",0\n3,\"x\",5\n");
    let parsed_custom = parse_ch_csv_records(&csv_custom_null, "NULL");
    assert_eq!(parsed_custom[0], vec![Some("1".into()), None, None]);
    assert_eq!(
        parsed_custom[1],
        vec![Some("2".into()), Some(String::new()), Some("0".into())]
    );

    // 5. Coordinator FORMAT CSV & CSVWithNames parity.
    let mut ring = ConsistentHashRing::new(32);
    ring.add_shard(0, vec![format!("http://{}", srv.addr)]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let (st, coord_csv) = http_call(
        &coord.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, s, n FROM t_csv WHERE id <= 3 ORDER BY id ASC FORMAT CSVWithNames",
    );
    assert_eq!(st, 200, "coordinator CSVWithNames failed: {coord_csv}");
    assert_eq!(coord_csv, "id,s,n\n1,\\N,\\N\n2,\"\",0\n3,\"x\",5\n");

    // 6. Real external DuckDB CSV oracle verification (both FORMAT CSV and CSVWithNames).
    let (st, csv_all_names) = http_call(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, s, n FROM t_csv ORDER BY id ASC FORMAT CSVWithNames",
    );
    assert_eq!(st, 200, "CSVWithNames all failed: {csv_all_names}");
    let p_csv = tmp.0.join("out_no_hdr.csv");
    let p_csv_hdr = tmp.0.join("out_with_hdr.csv");
    std::fs::write(&p_csv, &csv_all).unwrap();
    std::fs::write(&p_csv_hdr, &csv_all_names).unwrap();
    let duckdb_script = r#"
import sys, duckdb
p_csv, p_hdr = sys.argv[1], sys.argv[2]
expected = [(1, None, None), (2, "", 0), (3, "x", 5), (4, 'a,"b"\nc', 9)]
r1 = duckdb.sql(f"SELECT * FROM read_csv('{p_csv}', header=false, nullstr='\\N', columns={{'id':'BIGINT','s':'VARCHAR','n':'BIGINT'}})").fetchall()
assert r1 == expected, f"CSV mismatch: {r1!r} != {expected!r}"
r2 = duckdb.sql(f"SELECT id, s, n FROM read_csv('{p_hdr}', header=true, nullstr='\\N', columns={{'id':'BIGINT','s':'VARCHAR','n':'BIGINT'}})").fetchall()
assert r2 == expected, f"CSVWithNames mismatch: {r2!r} != {expected!r}"
print("duckdb_csv_ok")
"#;
    if let Some(out) = run_python_with_module(
        "duckdb",
        None,
        crate::require::Capability::DuckDb,
        duckdb_script,
        &[p_csv.to_str().unwrap(), p_csv_hdr.to_str().unwrap()],
    ) {
        assert!(
            out.status.success(),
            "DuckDB CSV oracle failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    coord.stop();
    srv.stop();
}

#[test]
fn clickhouse_http_param_tsv_unescaping_and_array_literals() {
    let tmp = TempDirGuard::new("ch_http_params_arr");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    db.query("CREATE TABLE pt (id UInt32, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    // Insert rows via standard SQL containing plain, apostrophe, backslash, tab, newline, CR, backtick.
    db.query("INSERT INTO pt VALUES (1, 'plain')").unwrap();
    db.query("INSERT INTO pt VALUES (2, 'it''s')").unwrap();
    db.query("INSERT INTO pt VALUES (3, 'back\\slash')").unwrap();
    db.query("INSERT INTO pt VALUES (4, 'a\tb')").unwrap();
    db.query("INSERT INTO pt VALUES (5, 'a\nb')").unwrap();
    db.query("INSERT INTO pt VALUES (6, 'a\rb')").unwrap();
    db.query("INSERT INTO pt VALUES (7, 'a`b')").unwrap();

    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let mut ring = ConsistentHashRing::new(32);
    ring.add_shard(0, vec![format!("http://{}", srv.addr)]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    // Part A: ClickHouse HTTP `param_*` TSV unescaping on both standalone and coordinator,
    // covering both standard TSV (`\t`, `\n`, `\r`) and clickhouse-connect (`\` + raw 0x09/0x0A/0x0D/`).
    let cases = [
        ("plain", "1"),
        ("it%5C%27s", "2"),
        ("back%5C%5Cslash", "3"),
        ("a%5Ctb", "4"),
        ("a%5C%09b", "4"),
        ("a%5Cnb", "5"),
        ("a%5C%0Ab", "5"),
        ("a%5Crb", "6"),
        ("a%5C%0Db", "6"),
        ("a%5C%60b", "7"),
    ];
    for target_addr in [&srv.addr, &coord.addr] {
        for (encoded_wire, want_id) in cases {
            let path = format!("/?param_v={encoded_wire}");
            let (st, body) = http_call(
                target_addr,
                "POST",
                &path,
                &[],
                b"SELECT id FROM pt WHERE s = {v:String} FORMAT TabSeparated",
            );
            assert_eq!(st, 200, "param_v={encoded_wire} on {target_addr} failed: {body}");
            assert_eq!(
                body.trim(),
                want_id,
                "param_v={encoded_wire} on {target_addr} expected id {want_id}, got {body:?}"
            );
        }
        // Non-matching control must return empty.
        let (st, empty) = http_call(
            target_addr,
            "POST",
            "/?param_v=no%5C%27match",
            &[],
            b"SELECT id FROM pt WHERE s = {v:String} FORMAT TabSeparated",
        );
        assert_eq!(st, 200);
        assert!(empty.trim().is_empty(), "non-matching control returned: {empty:?}");

        // Parameter value containing SQL keywords stays quoted as literal string data.
        let (st, literal_kw_body) = http_call(
            target_addr,
            "POST",
            "/?param_v=it%5C%27s%20OR%201%3D1--",
            &[],
            b"SELECT id FROM pt WHERE s = {v:String} FORMAT TabSeparated",
        );
        assert_eq!(st, 200);
        assert!(
            literal_kw_body.trim().is_empty(),
            "quoted literal parameter must match 0 rows: {literal_kw_body:?}"
        );

        // Nullable(String) preserves `\N` as SQL NULL.
        let (st, null_body) = http_call(
            target_addr,
            "POST",
            "/?param_v=%5CN",
            &[],
            b"SELECT {v:Nullable(String)} IS NULL FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "Nullable \\N failed: {null_body}");
        assert!(
            matches!(null_body.trim(), "1" | "true"),
            "Nullable \\N must bind as NULL, got {null_body:?}"
        );

        // Scientific-notation Decimal parameter compatibility (e.g. `1e3`, `-2.5e-2`)
        // alongside strict rejection of non-numeric/non-finite inputs.
        let (st, dec_pos) = http_call(
            target_addr,
            "POST",
            "/?param_d=1e3",
            &[],
            b"SELECT {d:Decimal(10, 2)} FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "Decimal 1e3 on {target_addr} failed: {dec_pos}");
        let parsed_pos: f64 = dec_pos.trim().parse().expect("parse decimal 1e3 output");
        assert!(
            (parsed_pos - 1000.0).abs() < 1e-9,
            "Decimal 1e3 on {target_addr} expected 1000, got {dec_pos:?}"
        );

        let (st, dec_neg) = http_call(
            target_addr,
            "POST",
            "/?param_d=-2.5e-2",
            &[],
            b"SELECT {d:Decimal(10, 4)} FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "Decimal -2.5e-2 on {target_addr} failed: {dec_neg}");
        let parsed_neg: f64 = dec_neg.trim().parse().expect("parse decimal -2.5e-2 output");
        assert!(
            (parsed_neg - (-0.025)).abs() < 1e-9,
            "Decimal -2.5e-2 on {target_addr} expected -0.025, got {dec_neg:?}"
        );

        for bad_dec in ["1.0%20OR%201%3D1", "NaN", "inf"] {
            let (st, err_body) = http_call(
                target_addr,
                "POST",
                &format!("/?param_d={bad_dec}"),
                &[],
                b"SELECT {d:Decimal(10, 2)} FORMAT TabSeparated",
            );
            assert_eq!(
                st, 400,
                "invalid Decimal param_d={bad_dec} on {target_addr} must return 400, got {st}: {err_body}"
            );
        }
    }

    // Part B: `Array(T)` parameters render as array literal `[...]` in functions/expressions
    // while keeping tuple/list syntax after `IN` / `NOT IN` / `GLOBAL IN`.
    for target_addr in [&srv.addr, &coord.addr] {
        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B1,2%5D",
            &[],
            b"SELECT count() FROM pt WHERE has({p:Array(UInt32)}, id) FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "has(Array) failed on {target_addr}: {body}");
        assert_eq!(body.trim(), "2", "has([1,2], id) count on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B1,2,3%5D",
            &[],
            b"SELECT arraySum({p:Array(Int64)}) FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "arraySum(Array) failed on {target_addr}: {body}");
        assert_eq!(body.trim(), "6", "arraySum([1,2,3]) on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B10,20%5D",
            &[],
            b"SELECT length({p:Array(Int64)}) FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "length(Array) failed on {target_addr}: {body}");
        assert_eq!(body.trim(), "2", "length([10,20]) on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B7,8,9%5D",
            &[],
            b"SELECT arrayJoin({p:Array(Int64)}) AS x ORDER BY x ASC FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "arrayJoin(Array) failed on {target_addr}: {body}");
        assert_eq!(body, "7\n8\n9\n", "arrayJoin([7,8,9]) on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B1,3%5D",
            &[],
            b"SELECT id FROM pt WHERE id IN {p:Array(UInt32)} ORDER BY id ASC FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "id IN Array failed on {target_addr}: {body}");
        assert_eq!(body, "1\n3\n", "id IN [1,3] on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B2,4%5D",
            &[],
            b"SELECT id FROM pt WHERE id IN ({p:Array(UInt32)}) ORDER BY id ASC FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "id IN (Array) failed on {target_addr}: {body}");
        assert_eq!(body, "2\n4\n", "id IN ([2,4]) on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B1,2,3,4%5D",
            &[],
            b"SELECT id FROM pt WHERE id NOT IN {p:Array(UInt32)} ORDER BY id ASC FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "id NOT IN Array failed on {target_addr}: {body}");
        assert_eq!(body, "5\n6\n7\n", "id NOT IN [1,2,3,4] on {target_addr}");

        let (st, body) = http_call(
            target_addr,
            "POST",
            "/?param_p=%5B%5D",
            &[],
            b"SELECT length({p:Array(Int64)}) FORMAT TabSeparated",
        );
        assert_eq!(st, 200, "empty array length failed on {target_addr}: {body}");
        assert_eq!(body.trim(), "0");
    }

    // Part C: Real Python `clickhouse-connect` client end-to-end verification against
    // both standalone and coordinator for escaped strings, arrays, and Decimal exponents.
    let cc_script = r#"
import sys, clickhouse_connect
for addr in sys.argv[1:]:
    host, port = addr.rsplit(":", 1)
    client = clickhouse_connect.get_client(host=host, port=int(port), username="default", password="")
    cases = [
        ("plain", 1),
        ("it's", 2),
        ("back\\slash", 3),
        ("a\tb", 4),
        ("a\nb", 5),
        ("a\rb", 6),
        ("a`b", 7),
    ]
    for val, want in cases:
        rows = client.query("SELECT id FROM pt WHERE s = {v:String}", parameters={"v": val}).result_rows
        assert rows == [(want,)], f"{addr} param {val!r}: got {rows!r}, want [({want},)]"
    empty = client.query("SELECT id FROM pt WHERE s = {v:String}", parameters={"v": "no'match"}).result_rows
    assert empty == [], f"{addr} non-matching control returned {empty!r}"
    r_has = client.query("SELECT count() FROM pt WHERE has({p:Array(UInt32)}, id)", parameters={"p": [1, 2]}).result_rows
    assert r_has == [(2,)], f"{addr} has(Array) got {r_has!r}"
    r_sum = client.query("SELECT arraySum({p:Array(Int64)})", parameters={"p": [1, 2, 3]}).result_rows
    assert r_sum == [(6,)], f"{addr} arraySum got {r_sum!r}"
    r_len = client.query("SELECT length({p:Array(Int64)})", parameters={"p": [10, 20]}).result_rows
    assert r_len == [(2,)], f"{addr} length got {r_len!r}"
    aj = [r[0] for r in client.query("SELECT arrayJoin({p:Array(Int64)}) AS x ORDER BY x ASC", parameters={"p": [7, 8, 9]}).result_rows]
    assert aj == [7, 8, 9], f"{addr} arrayJoin got {aj!r}"
    in_rows = [r[0] for r in client.query("SELECT id FROM pt WHERE id IN {p:Array(UInt32)} ORDER BY id ASC", parameters={"p": [1, 3]}).result_rows]
    assert in_rows == [1, 3], f"{addr} IN got {in_rows!r}"
    dec_val = float(client.query("SELECT {d:Decimal(10, 2)}", parameters={"d": "1e3"}).result_rows[0][0])
    assert abs(dec_val - 1000.0) < 1e-9, f"{addr} Decimal 1e3 got {dec_val!r}"
    client.close()
print("clickhouse_connect_ok")
"#;
    if let Some(out) = run_python_with_module(
        "clickhouse_connect",
        Some("clickhouse-connect"),
        crate::require::Capability::Uv,
        cc_script,
        &[&srv.addr, &coord.addr],
    ) {
        assert!(
            out.status.success(),
            "clickhouse-connect verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Part D: Real Node.js `@clickhouse/client` verification for string parameter escaping.
    let js_params_script = r#"
const { createClient } = require('@clickhouse/client');
(async () => {
  for (const addr of process.argv.slice(1)) {
    const client = createClient({ url: `http://${addr}` });
    const cases = [
      ['plain', '1'],
      ["it's", '2'],
      ['back\\slash', '3'],
      ['a\tb', '4'],
      ['a\nb', '5'],
      ['a\rb', '6'],
      ['a`b', '7'],
    ];
    for (const [val, want] of cases) {
      const rs = await client.query({
        query: 'SELECT id FROM pt WHERE s = {v:String}',
        query_params: { v: val },
        format: 'JSONEachRow',
      });
      const rows = await rs.json();
      if (rows.length !== 1 || String(rows[0].id) !== want) {
        throw new Error(`${addr} @clickhouse/client param ${JSON.stringify(val)}: got ${JSON.stringify(rows)}`);
      }
    }
    const rsArr = await client.query({
      query: 'SELECT count() AS c FROM pt WHERE has({p:Array(UInt32)}, id)',
      query_params: { p: [1, 2] },
      format: 'JSONEachRow',
    });
    const arrRows = await rsArr.json();
    if (String(arrRows[0].c) !== '2') {
      throw new Error(`${addr} @clickhouse/client has(Array): got ${JSON.stringify(arrRows)}`);
    }
    await client.close();
  }
  console.log('clickhouse_js_params_ok');
})().catch((e) => { console.error(e); process.exit(1); });
"#;
    if let Some(out) = run_node_with_ch_client(js_params_script, &[&srv.addr, &coord.addr]) {
        assert!(
            out.status.success(),
            "@clickhouse/client param verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    coord.stop();
    srv.stop();
}

#[test]
fn clickhouse_http_json_quotes_64bit_integers_by_default_and_honours_setting() {
    let tmp = TempDirGuard::new("ch_http_quote64");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    db.query("CREATE TABLE i64_tbl (id Int32, v Int64, u UInt64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO i64_tbl VALUES \
         (1, 9007199254740993, 9007199254740993), \
         (2, -9007199254740995, 42), \
         (3, 1234567890123456789, 1234567890123456789)",
    )
    .unwrap();
    let srv = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let mut ring = ConsistentHashRing::new(32);
    ring.add_shard(0, vec![format!("http://{}", srv.addr)]);
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();

    let expected_v = [
        (1i64, 9007199254740993i64, "9007199254740993"),
        (2, -9007199254740995, "-9007199254740995"),
        (3, 1234567890123456789, "1234567890123456789"),
    ];

    for target_addr in [&srv.addr, &coord.addr] {
        for (path, want_quoted) in [
            ("/", true),
            ("/?output_format_json_quote_64bit_integers=1", true),
            ("/?output_format_json_quote_64bit_integers=0", false),
        ] {
            // 1. FORMAT JSON
            let (st, body) = http_call(
                target_addr,
                "POST",
                path,
                &[],
                b"SELECT id, v, u FROM i64_tbl ORDER BY id ASC FORMAT JSON",
            );
            assert_eq!(st, 200, "JSON {path} on {target_addr} failed: {body}");
            let doc = json::parse(&body).unwrap();
            let rows = doc.get("data").unwrap().as_array().unwrap();
            assert_eq!(rows.len(), 3);
            for (row, &(exp_id, exp_i, exp_s)) in rows.iter().zip(&expected_v) {
                // Int32 stays bare JSON integer regardless of 64-bit quoting.
                assert_eq!(row.get("id"), Some(&JsonValue::Int(exp_id)));
                if want_quoted {
                    assert_eq!(
                        row.get("v"),
                        Some(&JsonValue::String(exp_s.into())),
                        "FORMAT JSON {path} on {target_addr} must quote Int64: {body}"
                    );
                    assert!(
                        matches!(row.get("u"), Some(JsonValue::String(_))),
                        "FORMAT JSON {path} on {target_addr} must quote UInt64: {body}"
                    );
                } else {
                    assert_eq!(
                        row.get("v"),
                        Some(&JsonValue::Int(exp_i)),
                        "FORMAT JSON {path} on {target_addr} must emit bare Int64: {body}"
                    );
                    assert!(
                        matches!(row.get("u"), Some(JsonValue::Int(_))),
                        "FORMAT JSON {path} on {target_addr} must emit bare UInt64: {body}"
                    );
                }
            }

            // 2. FORMAT JSONEachRow
            let (st, body) = http_call(
                target_addr,
                "POST",
                path,
                &[],
                b"SELECT id, v FROM i64_tbl ORDER BY id ASC FORMAT JSONEachRow",
            );
            assert_eq!(st, 200, "JSONEachRow {path} on {target_addr} failed: {body}");
            let lines: Vec<&str> = body.lines().collect();
            assert_eq!(lines.len(), 3);
            for (line, &(exp_id, exp_i, exp_s)) in lines.iter().zip(&expected_v) {
                let obj = json::parse(line).unwrap();
                assert_eq!(obj.get("id"), Some(&JsonValue::Int(exp_id)));
                if want_quoted {
                    assert_eq!(obj.get("v"), Some(&JsonValue::String(exp_s.into())));
                    assert!(line.contains(&format!("\"{exp_s}\"")), "raw bytes: {line}");
                } else {
                    assert_eq!(obj.get("v"), Some(&JsonValue::Int(exp_i)));
                    assert!(!line.contains(&format!("\"{exp_s}\"")), "raw bytes: {line}");
                }
            }

            // 3. FORMAT JSONCompactEachRow
            let (st, body) = http_call(
                target_addr,
                "POST",
                path,
                &[],
                b"SELECT id, v FROM i64_tbl ORDER BY id ASC FORMAT JSONCompactEachRow",
            );
            assert_eq!(st, 200, "JSONCompactEachRow {path} on {target_addr} failed: {body}");
            let lines: Vec<&str> = body.lines().collect();
            assert_eq!(lines.len(), 3);
            for (line, &(exp_id, exp_i, exp_s)) in lines.iter().zip(&expected_v) {
                let arr = json::parse(line).unwrap();
                let elems = arr.as_array().unwrap();
                assert_eq!(elems[0], JsonValue::Int(exp_id));
                if want_quoted {
                    assert_eq!(elems[1], JsonValue::String(exp_s.into()));
                } else {
                    assert_eq!(elems[1], JsonValue::Int(exp_i));
                }
            }

            // 4. FORMAT JSONCompact
            let (st, body) = http_call(
                target_addr,
                "POST",
                path,
                &[],
                b"SELECT id, v FROM i64_tbl ORDER BY id ASC FORMAT JSONCompact",
            );
            assert_eq!(st, 200, "JSONCompact {path} on {target_addr} failed: {body}");
            let doc = json::parse(&body).unwrap();
            let rows = doc.get("data").unwrap().as_array().unwrap();
            for (row, &(exp_id, exp_i, exp_s)) in rows.iter().zip(&expected_v) {
                let elems = row.as_array().unwrap();
                assert_eq!(elems[0], JsonValue::Int(exp_id));
                if want_quoted {
                    assert_eq!(elems[1], JsonValue::String(exp_s.into()));
                } else {
                    assert_eq!(elems[1], JsonValue::Int(exp_i));
                }
            }
        }
    }

    // Inline SETTINGS override works too.
    let (st, body) = http_call(
        &srv.addr,
        "POST",
        "/",
        &[],
        b"SELECT id, v FROM i64_tbl WHERE id = 1 FORMAT JSONEachRow SETTINGS output_format_json_quote_64bit_integers = 0",
    );
    assert_eq!(st, 200, "inline SETTINGS failed: {body}");
    let obj = json::parse(body.trim()).unwrap();
    assert_eq!(obj.get("v"), Some(&JsonValue::Int(9007199254740993)));

    // Native REST `/api/v1/query` MUST remain unquoted JSON integers.
    let (st, rest_body) = http_call(
        &srv.addr,
        "POST",
        "/api/v1/query",
        &[("Content-Type", "application/json")],
        br#"{"query":"SELECT id, v FROM i64_tbl WHERE id = 1"}"#,
    );
    assert_eq!(st, 200, "REST /api/v1/query failed: {rest_body}");
    let rest_doc = json::parse(&rest_body).unwrap();
    let rest_row = &rest_doc.get("rows").unwrap().as_array().unwrap()[0];
    assert_eq!(
        rest_row.get("v"),
        Some(&JsonValue::Int(9007199254740993)),
        "/api/v1/query must keep numeric Int64 values untouched: {rest_body}"
    );

    // Real Node.js `@clickhouse/client` verification that 64-bit integers survive JS JSON.parse
    // verbatim as exact strings by default (no IEEE-754 rounding).
    let js_q64_script = r#"
const { createClient } = require('@clickhouse/client');
(async () => {
  const want = ['9007199254740993', '-9007199254740995', '1234567890123456789'];
  for (const addr of process.argv.slice(1)) {
    const client = createClient({ url: `http://${addr}` });
    const rs = await client.query({
      query: 'SELECT id, v, u FROM i64_tbl ORDER BY id ASC',
      format: 'JSONEachRow',
    });
    const rows = await rs.json();
    if (rows.length !== 3) throw new Error(`${addr}: expected 3 rows, got ${rows.length}`);
    for (let i = 0; i < 3; i++) {
      if (typeof rows[i].v !== 'string' || rows[i].v !== want[i]) {
        throw new Error(`${addr} row ${i}: expected string ${want[i]}, got ${typeof rows[i].v} ${rows[i].v}`);
      }
      if (typeof rows[i].id !== 'number') {
        throw new Error(`${addr} row ${i}: expected number id, got ${typeof rows[i].id}`);
      }
    }
    const rsUnquoted = await client.query({
      query: 'SELECT id, v FROM i64_tbl WHERE id = 1',
      format: 'JSONEachRow',
      clickhouse_settings: { output_format_json_quote_64bit_integers: 0 },
    });
    const unq = await rsUnquoted.json();
    if (typeof unq[0].v !== 'number') {
      throw new Error(`${addr} setting=0: expected number, got ${typeof unq[0].v}`);
    }
    await client.close();
  }
  console.log('clickhouse_js_quote64_ok');
})().catch((e) => { console.error(e); process.exit(1); });
"#;
    if let Some(out) = run_node_with_ch_client(js_q64_script, &[&srv.addr, &coord.addr]) {
        assert!(
            out.status.success(),
            "@clickhouse/client quote64 verification failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Regression: RemoteHttpTrajectDbSink (PG CDC) explicitly requests unquoted 64-bit integers
    // on its internal JSONEachRow read-backs so Int64 PK parity and shared-destination TRUNCATE
    // keep exact numeric JsonValue::Int values on both standalone and coordinator.
    for target_addr in [&srv.addr, &coord.addr] {
        let sink = RemoteHttpTrajectDbSink::from_url(
            &format!("http://{target_addr}"),
            None,
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap();
        let tbl = if target_addr == &srv.addr {
            "cdc_i64_parity_standalone"
        } else {
            "cdc_i64_parity_coord"
        };
        sink.execute_ddl(&format!(
            "CREATE TABLE {tbl} (\
                id Int64, \
                src String, \
                amount Int64, \
                _peerdb_version Int64, \
                _peerdb_is_deleted UInt8\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY id"
        ))
        .unwrap();
        let mk_row = |id: i64, src: &str, amount: i64, ver: i64, del: i64| {
            let mut r = BTreeMap::new();
            r.insert("id".into(), JsonValue::Int(id));
            r.insert("src".into(), JsonValue::String(src.into()));
            r.insert("amount".into(), JsonValue::Int(amount));
            r.insert("_peerdb_version".into(), JsonValue::Int(ver));
            r.insert("_peerdb_is_deleted".into(), JsonValue::Int(del));
            r
        };
        sink.insert_rows(
            tbl,
            vec![
                mk_row(101, "src_a", 5000, 1, 0),
                mk_row(102, "src_a", 6000, 1, 0),
                mk_row(201, "src_b", 7000, 1, 0),
                mk_row(202, "src_b", 8000, 1, 0),
            ],
            &format!("seed-{tbl}"),
        )
        .unwrap();

        let fetched = sink
            .fetch_latest_row_by_pk(tbl, &[("id".into(), JsonValue::Int(101))])
            .unwrap()
            .expect("row 101 must be found with matching Int64 PK");
        assert_eq!(fetched.get("id"), Some(&JsonValue::Int(101)));
        assert_eq!(fetched.get("amount"), Some(&JsonValue::Int(5000)));
        assert_eq!(sink.count_live_rows(tbl, "_peerdb_is_deleted").unwrap(), 4);

        let live = sink
            .fetch_live_rows_for_parity(
                tbl,
                &["id".into(), "src".into(), "amount".into()],
                "_peerdb_is_deleted",
            )
            .unwrap();
        assert_eq!(live.len(), 4);
        assert!(
            live.iter().all(|r| matches!(r.get("id"), Some(JsonValue::Int(_)))),
            "fetch_live_rows_for_parity must decode Int64 PKs as JsonValue::Int, got: {live:?}"
        );

        // Simulate shared-destination TRUNCATE of src_a only: tombstoning src_a IDs leaves src_b intact.
        let src_a_tombstones: Vec<_> = live
            .iter()
            .filter(|r| r.get("src") == Some(&JsonValue::String("src_a".into())))
            .map(|r| {
                let id = r.get("id").and_then(JsonValue::as_i64).unwrap();
                mk_row(id, "src_a", 0, 2, 1)
            })
            .collect();
        assert_eq!(src_a_tombstones.len(), 2);
        sink.insert_rows(tbl, src_a_tombstones, &format!("trunc-a-{tbl}"))
            .unwrap();

        assert_eq!(sink.count_live_rows(tbl, "_peerdb_is_deleted").unwrap(), 2);
        let remaining = sink
            .fetch_live_rows_for_parity(
                tbl,
                &["id".into(), "src".into(), "amount".into()],
                "_peerdb_is_deleted",
            )
            .unwrap();
        let rem_ids: Vec<i64> = remaining
            .iter()
            .filter_map(|r| r.get("id").and_then(JsonValue::as_i64))
            .collect();
        assert_eq!(rem_ids, vec![201, 202]);
    }

    coord.stop();
    srv.stop();
}

#[test]
fn correlated_subqueries_over_spans_decorrelate_linearly_with_exact_parity() {
    let tmp = TempDirGuard::new("corr_spans_decorr");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // Seed a 16,000-span tree (2,000 traces x 8 spans: 1 root + 3 mid + 4 leaf spans)
    // across 16 user buckets u0..u15 (1,000 spans per bucket) and verify N = 1000, 2000, 4000, 16000.
    let mut batch = Vec::with_capacity(16_000);
    for t in 0u64..2_000 {
        let tid = TraceId::from_hex(&format!("{:032x}", t + 1)).unwrap();
        let sid = |local: u64| {
            SpanId::from_hex(&format!("{:016x}", (t + 1) * 16 + local)).unwrap()
        };
        let root_id = sid(1);
        let mid_ids = [sid(2), sid(3), sid(4)];
        let leaf_ids = [sid(5), sid(6), sid(7), sid(8)];

        let make_span = |span_id: SpanId, parent: Option<SpanId>, dur_ms: u64, bucket: u64| Span {
            trace_id: tid,
            span_id,
            parent_span_id: parent,
            name: format!("span_{bucket}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000 + dur_ms * 1_000_000,
            end_ns: 1_700_000_000_000_000_000 + (dur_ms + 10) * 1_000_000,
            model: format!("m{}", bucket % 4),
            user_id: format!("u{}", t / 125), // 16 buckets of 1,000 spans each
            ..Span::default()
        };

        batch.push(make_span(root_id, None, 10, t));
        for (i, &mid) in mid_ids.iter().enumerate() {
            batch.push(make_span(mid, Some(root_id), 20 + i as u64, t));
        }
        // mid_ids[0] has 2 leaves, mid_ids[1] has 2 leaves, mid_ids[2] has 0 leaves (5 leaves/trace total).
        batch.push(make_span(leaf_ids[0], Some(mid_ids[0]), 30, t));
        batch.push(make_span(leaf_ids[1], Some(mid_ids[0]), 31, t));
        batch.push(make_span(leaf_ids[2], Some(mid_ids[1]), 32, t));
        batch.push(make_span(leaf_ids[3], Some(mid_ids[1]), 33, t));
    }
    db.ingest_spans(batch).unwrap();

    let buckets_in = |n_buckets: usize| -> String {
        (0..n_buckets)
            .map(|i| format!("'u{i}'"))
            .collect::<Vec<_>>()
            .join(",")
    };

    // Check N = 1000, 2000, 4000, 16000: exact parity vs LEFT JOIN / GROUP BY AND linear scaling.
    let mut ne_times_ms = Vec::new();
    let mut sc_times_ms = Vec::new();
    for (n_buckets, expected_total, expected_leaves) in [
        (1usize, 1_000i64, 625i64),
        (2, 2_000, 1_250),
        (4, 4_000, 2_500),
        (16, 16_000, 10_000),
    ] {
        let label = format!("N={expected_total}");
        let filter = buckets_in(n_buckets);

        // 1. Correlated NOT EXISTS vs LEFT JOIN ... IS NULL control (scaling BOTH outer and inner with N).
        let not_exists_sql = format!(
            "SELECT COUNT(*) FROM spans s \
             WHERE s.user_id IN ({filter}) \
               AND NOT EXISTS (SELECT 1 FROM spans c WHERE c.user_id IN ({filter}) AND c.parent_span_id = s.span_id)"
        );
        let left_join_sql = format!(
            "SELECT COUNT(*) FROM spans s \
             LEFT JOIN spans c ON c.parent_span_id = s.span_id AND c.user_id IN ({filter}) \
             WHERE s.user_id IN ({filter}) AND c.span_id IS NULL"
        );
        let t0 = Instant::now();
        let ne_res = db.query(&not_exists_sql).unwrap();
        let ne_elapsed = t0.elapsed();
        let lj_res = db.query(&left_join_sql).unwrap();
        assert_eq!(
            ne_res.rows[0][0].as_i64(),
            Some(expected_leaves),
            "{label} NOT EXISTS count mismatch"
        );
        assert_eq!(
            ne_res.rows, lj_res.rows,
            "{label} NOT EXISTS must equal LEFT JOIN control"
        );
        assert!(
            ne_elapsed < Duration::from_secs(5),
            "{label} NOT EXISTS took {ne_elapsed:?} (expected linear decorrelation)"
        );
        ne_times_ms.push(ne_elapsed.as_secs_f64() * 1000.0);

        // 2. Correlated scalar COUNT(*) subquery in SELECT vs LEFT JOIN ... GROUP BY control
        //    (scaling BOTH outer and inner with N).
        let scalar_sql = format!(
            "SELECT s.span_id, (SELECT COUNT(*) FROM spans c WHERE c.user_id IN ({filter}) AND c.parent_span_id = s.span_id) AS child_cnt \
             FROM spans s \
             WHERE s.user_id IN ({filter}) \
             ORDER BY s.span_id ASC"
        );
        let group_ctrl_sql = format!(
            "SELECT s.span_id, COUNT(c.span_id) AS child_cnt \
             FROM spans s \
             LEFT JOIN spans c ON c.parent_span_id = s.span_id AND c.user_id IN ({filter}) \
             WHERE s.user_id IN ({filter}) \
             GROUP BY s.span_id \
             ORDER BY s.span_id ASC"
        );
        let t1 = Instant::now();
        let sc_res = db.query(&scalar_sql).unwrap();
        let sc_elapsed = t1.elapsed();
        let ctrl_res = db.query(&group_ctrl_sql).unwrap();
        assert_eq!(sc_res.rows.len() as i64, expected_total);
        assert_eq!(
            sc_res.rows, ctrl_res.rows,
            "{label} correlated scalar COUNT(*) must match LEFT JOIN GROUP BY row-for-row"
        );
        assert!(
            sc_elapsed < Duration::from_secs(5),
            "{label} correlated scalar COUNT(*) took {sc_elapsed:?} (expected linear decorrelation)"
        );
        sc_times_ms.push(sc_elapsed.as_secs_f64() * 1000.0);
    }

    // Verify sub-quadratic scaling between N=1,000 and N=16,000 (quadratic would be ~256x).
    let ne_ratio = ne_times_ms[3] / ne_times_ms[0].max(10.0);
    let sc_ratio = sc_times_ms[3] / sc_times_ms[0].max(10.0);
    eprintln!(
        "correlated_subquery_timings_ms: NOT_EXISTS={ne_times_ms:?} (16k/1k={ne_ratio:.2}x), SCALAR={sc_times_ms:?} (16k/1k={sc_ratio:.2}x)"
    );
    assert!(
        ne_ratio < 40.0,
        "NOT EXISTS scaling looks super-linear: times_ms={ne_times_ms:?}, ratio={ne_ratio:.2}x"
    );
    assert!(
        sc_ratio < 40.0,
        "scalar subquery scaling looks super-linear: times_ms={sc_times_ms:?}, ratio={sc_ratio:.2}x"
    );

    // 3. Exact row-by-row parity between correlated NOT EXISTS and LEFT JOIN IS NULL on a subset.
    let ne_rows = db
        .query(
            "SELECT s.span_id FROM spans s \
             WHERE s.user_id = 'u0' \
               AND NOT EXISTS (SELECT 1 FROM spans c WHERE c.parent_span_id = s.span_id) \
             ORDER BY s.span_id ASC",
        )
        .unwrap();
    let lj_rows = db
        .query(
            "SELECT s.span_id FROM spans s \
             LEFT JOIN spans c ON c.parent_span_id = s.span_id \
             WHERE s.user_id = 'u0' AND c.span_id IS NULL \
             ORDER BY s.span_id ASC",
        )
        .unwrap();
    assert_eq!(ne_rows.rows, lj_rows.rows);

    // 4. Correlated scalar subquery inside WHERE (`(SELECT COUNT(*) ...) = 0`), EXISTS, IN, NOT IN, HAVING.
    let where_scalar = db
        .query(
            "SELECT COUNT(*) FROM spans s \
             WHERE s.user_id = 'u0' \
               AND (SELECT COUNT(*) FROM spans c WHERE c.parent_span_id = s.span_id) = 0",
        )
        .unwrap();
    assert_eq!(where_scalar.rows[0][0].as_i64(), Some(625));

    let exists_res = db
        .query(
            "SELECT COUNT(*) FROM spans s \
             WHERE s.user_id = 'u0' \
               AND EXISTS (SELECT 1 FROM spans c WHERE c.parent_span_id = s.span_id)",
        )
        .unwrap();
    assert_eq!(exists_res.rows[0][0].as_i64(), Some(375));

    let in_res = db
        .query(
            "SELECT COUNT(*) FROM spans s \
             WHERE s.user_id = 'u0' \
               AND s.span_id IN (SELECT c.parent_span_id FROM spans c WHERE c.trace_id = s.trace_id)",
        )
        .unwrap();
    assert_eq!(in_res.rows[0][0].as_i64(), Some(375));

    let not_in_res = db
        .query(
            "SELECT COUNT(*) FROM spans s \
             WHERE s.user_id = 'u0' \
               AND s.span_id NOT IN (SELECT c.parent_span_id FROM spans c WHERE c.trace_id = s.trace_id AND c.parent_span_id IS NOT NULL)",
        )
        .unwrap();
    assert_eq!(not_in_res.rows[0][0].as_i64(), Some(625));

    let having_res = db
        .query(
            "SELECT s.trace_id, COUNT(*) AS cnt FROM spans s \
             WHERE s.user_id = 'u0' \
             GROUP BY s.trace_id \
             HAVING (SELECT COUNT(*) FROM spans c WHERE c.trace_id = s.trace_id AND c.parent_span_id IS NULL) = 1",
        )
        .unwrap();
    assert_eq!(having_res.rows.len(), 125);

    // 5. Dashed & uppercase trace_id correlation matches canonical 32-hex spans.trace_id
    //    identically to LEFT JOIN / SQL `=` semantics.
    db.query("CREATE TABLE fb_trace (id Int64, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO fb_trace VALUES \
         (1, '00000000-0000-0000-0000-000000000001'), \
         (2, '00000000000000000000000000000002'), \
         (3, '00000000-0000-0000-0000-00000000000A'), \
         (4, 'ffffffff-ffff-ffff-ffff-ffffffffffff')",
    )
    .unwrap();
    let fb_ne = db
        .query(
            "SELECT f.id FROM fb_trace f \
             WHERE NOT EXISTS (SELECT 1 FROM spans s WHERE s.trace_id = f.trace_id) \
             ORDER BY f.id ASC",
        )
        .unwrap();
    let fb_lj = db
        .query(
            "SELECT f.id FROM fb_trace f \
             LEFT JOIN spans s ON s.trace_id = f.trace_id \
             WHERE s.span_id IS NULL \
             ORDER BY f.id ASC",
        )
        .unwrap();
    assert_eq!(fb_ne.rows, vec![vec![JsonValue::Int(4)]]);
    assert_eq!(fb_ne.rows, fb_lj.rows);

    let fb_sc = db
        .query(
            "SELECT f.id, (SELECT COUNT(*) FROM spans s WHERE s.trace_id = f.trace_id) AS n \
             FROM fb_trace f ORDER BY f.id ASC",
        )
        .unwrap();
    assert_eq!(
        fb_sc.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(8)],
            vec![JsonValue::Int(2), JsonValue::Int(8)],
            vec![JsonValue::Int(3), JsonValue::Int(8)],
            vec![JsonValue::Int(4), JsonValue::Int(0)],
        ]
    );

    // 6. Mixed-type correlation (String vs Int64) falls back cleanly to SQL `=` coercion.
    db.query("CREATE TABLE mix_s (id Int64, k String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE mix_i (id Int64, k Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO mix_s VALUES (1, '500'), (2, '600')")
        .unwrap();
    db.query("INSERT INTO mix_i VALUES (10, 500)").unwrap();
    let mix_ex = db
        .query(
            "SELECT s.id FROM mix_s s \
             WHERE EXISTS (SELECT 1 FROM mix_i i WHERE i.k = s.k) \
             ORDER BY s.id ASC",
        )
        .unwrap();
    assert_eq!(mix_ex.rows, vec![vec![JsonValue::Int(1)]]);

    // 7. Empty outer query must not trigger an eager error from inner table evaluation.
    db.query("CREATE TABLE empty_outer (id Int64, k String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE bad_inner (id Int64, k String, v String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO bad_inner VALUES (1, 'a', 'not_an_int')")
        .unwrap();
    let empty_out_res = db
        .query(
            "SELECT o.id FROM empty_outer o \
             WHERE EXISTS (SELECT 1 FROM bad_inner i WHERE i.k = o.k AND CAST(i.v AS Int64) = 1)",
        )
        .unwrap();
    assert!(empty_out_res.rows.is_empty());

    // 8. Non-aggregate correlated scalar subquery returns error ONLY when a matched key has >1 row.
    let err_res = db.query(
        "SELECT s.span_id, (SELECT c.span_id FROM spans c WHERE c.parent_span_id = s.span_id) AS only_child \
         FROM spans s WHERE s.user_id = 'u0'",
    );
    assert!(
        err_res.is_err(),
        "non-aggregate correlated scalar subquery with multiple children must error"
    );

    // Selective LIMIT 5 non-aggregate correlated scalar subquery (child -> parent lookup) succeeds.
    let parent_name_res = db
        .query(
            "SELECT s.span_id, (SELECT p.name FROM spans p WHERE p.span_id = s.parent_span_id) AS pname \
             FROM spans s WHERE s.user_id = 'u0' AND s.parent_span_id IS NULL ORDER BY s.span_id ASC LIMIT 5",
        )
        .unwrap();
    assert_eq!(parent_name_res.rows.len(), 5);
    assert!(parent_name_res.rows.iter().all(|r| r[1] == JsonValue::Null));

    // 9. Untyped attribute-backed span column (`project_id = 42` as Int) matched against String
    //    column (`pid = '42'`) falls back cleanly to SQL `=` numeric-text coercion.
    let mut attr_span = Span {
        trace_id: TraceId::from_hex("0000000000000000000000000000bb01").unwrap(),
        span_id: SpanId::from_hex("000000000000bb01").unwrap(),
        name: "int_project_span".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_010_000_000,
        ..Span::default()
    };
    attr_span
        .attributes
        .insert("project_id".into(), JsonValue::Int(42));
    db.ingest_spans(vec![attr_span]).unwrap();
    db.query("CREATE TABLE projects_mix (pid String) ENGINE = MergeTree ORDER BY pid")
        .unwrap();
    db.query("INSERT INTO projects_mix VALUES ('42'), ('99')")
        .unwrap();
    let proj_ex = db
        .query(
            "SELECT p.pid FROM projects_mix p \
             WHERE EXISTS (SELECT 1 FROM spans s WHERE s.project_id = p.pid) \
             ORDER BY p.pid ASC",
        )
        .unwrap();
    assert_eq!(proj_ex.rows, vec![vec![JsonValue::String("42".into())]]);
    let proj_ne = db
        .query(
            "SELECT p.pid FROM projects_mix p \
             WHERE NOT EXISTS (SELECT 1 FROM spans s WHERE s.project_id = p.pid) \
             ORDER BY p.pid ASC",
        )
        .unwrap();
    assert_eq!(proj_ne.rows, vec![vec![JsonValue::String("99".into())]]);

    // 10. Mixed canonical + dashed raw trace_id spellings for the SAME 16-byte trace ID:
    //     correlated scalar COUNT(*) must sum ALL 5 spans (3 canonical + 2 dashed), never overwrite.
    let mut mixed_spans = Vec::new();
    let shared_tid = TraceId::from_hex("0000000000000000000000000000cc01").unwrap();
    for i in 1u64..=3 {
        mixed_spans.push(Span {
            trace_id: shared_tid,
            span_id: SpanId::from_hex(&format!("000000000000cc0{i}")).unwrap(),
            name: format!("canon_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        });
    }
    for i in 4u64..=5 {
        let mut sp = Span {
            trace_id: shared_tid,
            span_id: SpanId::from_hex(&format!("000000000000cc0{i}")).unwrap(),
            name: format!("dashed_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        };
        sp.set_raw_ids(Some("00000000-0000-0000-0000-00000000cc01"), None, None);
        mixed_spans.push(sp);
    }
    db.ingest_spans(mixed_spans).unwrap();
    db.query("CREATE TABLE fb_mixed_tid (id Int64, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(
        "INSERT INTO fb_mixed_tid VALUES \
         (1, '0000000000000000000000000000cc01'), \
         (2, '00000000-0000-0000-0000-00000000cc01')",
    )
    .unwrap();
    let mixed_cnt = db
        .query(
            "SELECT f.id, (SELECT COUNT(*) FROM spans s WHERE s.trace_id = f.trace_id) AS cnt \
             FROM fb_mixed_tid f ORDER BY f.id ASC",
        )
        .unwrap();
    assert_eq!(
        mixed_cnt.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(5)],
            vec![JsonValue::Int(2), JsonValue::Int(5)],
        ],
        "mixed canonical + dashed trace_id correlated COUNT(*) must combine all 5 spans"
    );

    // 11. Tight max_query_memory_bytes on a selective outer query with a large inner `spans` table:
    //     full-inner `SELECT DISTINCT trace_id FROM spans` cannot fit in the query memory budget,
    //     so eager decorrelation hits its soft cap and falls back cleanly to per-row evaluation
    //     instead of failing with ResourceExhausted.
    let tmp_tight = TempDirGuard::new("corr_tight_mem");
    let mut tight_cfg = DbConfig::new(&tmp_tight.0);
    tight_cfg.max_query_memory_bytes = 128 * 1024; // 128 KiB total -> 64 KiB decorrelation soft cap
    let tight_db = TrajectDb::open(tight_cfg).unwrap();
    tight_db
        .query("CREATE TABLE sel_outer (id Int64, trace_id String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    tight_db
        .query("INSERT INTO sel_outer VALUES (1, '00000000000000000000000000000001'), (2, 'ffffffffffffffffffffffffffffffff')")
        .unwrap();
    let mut tight_spans = Vec::with_capacity(4_000);
    for i in 1u64..=4_000 {
        tight_spans.push(Span {
            trace_id: TraceId::from_hex(&format!("{i:032x}")).unwrap(),
            span_id: SpanId::from_hex(&format!("{i:016x}")).unwrap(),
            name: format!("s_{i}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns: 1_700_000_000_000_000_000,
            end_ns: 1_700_000_000_010_000_000,
            ..Span::default()
        });
    }
    tight_db.ingest_spans(tight_spans).unwrap();
    tight_db.flush().unwrap();
    // Prove the full-inner distinct key set genuinely exceeds max_query_memory_bytes.
    assert!(
        tight_db.query("SELECT DISTINCT trace_id FROM spans").is_err(),
        "full-inner DISTINCT over 4,000 traces should exceed tight 128 KiB budget"
    );
    let tight_res = tight_db
        .query(
            "SELECT o.id FROM sel_outer o \
             WHERE o.id = 1 \
               AND EXISTS (SELECT 1 FROM spans s WHERE s.trace_id = o.trace_id)",
        )
        .unwrap();
    assert_eq!(
        tight_res.rows,
        vec![vec![JsonValue::Int(1)]],
        "selective outer query must succeed via per-row fallback when eager decorrelation exceeds soft memory cap"
    );
}

#[test]
fn clickhouse_http_param_binding_respects_apply_level_gate() {
    let tmp = TempDirGuard::new("ch_param_apply_level");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    db.query("CREATE TABLE lvl_str (id Int64, s String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE lvl_num (id Int64, n Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE lvl_dec (id Int64, d Float64) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let admin = || AuthenticatedPrincipal {
        actor: "apply_test".into(),
        resolved_role: None,
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec![],
        unscoped_single_tenant: true,
        auth_method: "apply_test",
        forwarding_credential: None,
    };

    let run_ch_http = |query: &str, body: &str| {
        let req = HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: query.into(),
            headers: Default::default(),
            body: body.as_bytes().to_vec(),
        };
        handle_request_with_principal(&db, &req, admin())
    };

    // 1. Level-1 replicated apply preserves legacy (pre-level-2) parameter binding:
    //    - String `{v:String}` and `%(v)s` do NOT run TSV unescaping (`it\'s` stays literal `it\'s`).
    //    - `Array(T)` after `(` renders as legacy tuple/list (not `[...]`), so `arraySum((1, 2, 3))` = 0.
    //    - `Decimal` rejects scientific-notation exponent `1e3` with HTTP 400.
    {
        let _lvl1 = ApplyLevelScope::enter(1);

        let r_str = run_ch_http(
            "param_v=it%5C%27s",
            "INSERT INTO lvl_str VALUES (1, {v:String})",
        );
        assert_eq!(r_str.status, 200, "lvl1 string insert failed: {}", String::from_utf8_lossy(&r_str.body));

        let r_py = run_ch_http(
            "param_v=a%5Ctb",
            "INSERT INTO lvl_str VALUES (2, %(v)s)",
        );
        assert_eq!(r_py.status, 200, "lvl1 %(v)s insert failed: {}", String::from_utf8_lossy(&r_py.body));

        let r_arr = run_ch_http(
            "param_p=%5B1,2,3%5D",
            "INSERT INTO lvl_num VALUES (1, arraySum({p:Array(Int64)}))",
        );
        assert_eq!(r_arr.status, 200, "lvl1 array insert failed: {}", String::from_utf8_lossy(&r_arr.body));

        let r_dec = run_ch_http(
            "param_d=1e3",
            "INSERT INTO lvl_dec VALUES (1, {d:Decimal(10, 2)})",
        );
        assert_eq!(
            r_dec.status, 400,
            "lvl1 Decimal exponent must be rejected with 400: status={} body={}",
            r_dec.status,
            String::from_utf8_lossy(&r_dec.body)
        );
    }

    // 2. Level-2 replicated apply enables the new ClickHouse HTTP parameter binding:
    //    - String `{v:String}` and `%(v)s` run TSV unescaping (`it\'s` -> `it's`, `a\tb` -> `a\tb`).
    //    - `Array(T)` after `(` renders as `[1, 2, 3]`, so `arraySum([1, 2, 3])` = 6.
    //    - `Decimal` accepts finite scientific-notation exponent `1e3` -> `1000`.
    {
        let _lvl2 = ApplyLevelScope::enter(2);

        let r_str = run_ch_http(
            "param_v=it%5C%27s",
            "INSERT INTO lvl_str VALUES (10, {v:String})",
        );
        assert_eq!(r_str.status, 200, "lvl2 string insert failed: {}", String::from_utf8_lossy(&r_str.body));

        let r_py = run_ch_http(
            "param_v=a%5Ctb",
            "INSERT INTO lvl_str VALUES (20, %(v)s)",
        );
        assert_eq!(r_py.status, 200, "lvl2 %(v)s insert failed: {}", String::from_utf8_lossy(&r_py.body));

        let r_arr = run_ch_http(
            "param_p=%5B1,2,3%5D",
            "INSERT INTO lvl_num VALUES (10, arraySum({p:Array(Int64)}))",
        );
        assert_eq!(r_arr.status, 200, "lvl2 array insert failed: {}", String::from_utf8_lossy(&r_arr.body));

        let r_dec = run_ch_http(
            "param_d=1e3",
            "INSERT INTO lvl_dec VALUES (10, {d:Decimal(10, 2)})",
        );
        assert_eq!(r_dec.status, 200, "lvl2 Decimal exponent failed: {}", String::from_utf8_lossy(&r_dec.body));
    }

    // 3. Direct single-node request (outside any ApplyLevelScope) matches level 2.
    let r_direct = run_ch_http(
        "param_d=1e3",
        "INSERT INTO lvl_dec VALUES (20, {d:Decimal(10, 2)})",
    );
    assert_eq!(r_direct.status, 200);

    // Verify stored rows distinguish level 1 (legacy) from level 2 (new) cleanly.
    let str_rows = db
        .query("SELECT id, s FROM lvl_str ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        str_rows.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::String(r"it\'s".into())],
            vec![JsonValue::Int(2), JsonValue::String(r"a\tb".into())],
            vec![JsonValue::Int(10), JsonValue::String("it's".into())],
            vec![JsonValue::Int(20), JsonValue::String("a\tb".into())],
        ]
    );

    let num_rows = db
        .query("SELECT id, n FROM lvl_num ORDER BY id ASC")
        .unwrap();
    assert_eq!(
        num_rows.rows,
        vec![
            vec![JsonValue::Int(1), JsonValue::Int(0)],
            vec![JsonValue::Int(10), JsonValue::Int(6)],
        ]
    );

    let dec_rows = db
        .query("SELECT id, d FROM lvl_dec ORDER BY id ASC")
        .unwrap();
    assert_eq!(dec_rows.rows.len(), 2);
    assert_eq!(dec_rows.rows[0][0], JsonValue::Int(10));
    assert_eq!(dec_rows.rows[0][1].as_f64(), Some(1000.0));
    assert_eq!(dec_rows.rows[1][0], JsonValue::Int(20));
    assert_eq!(dec_rows.rows[1][1].as_f64(), Some(1000.0));
}

#[test]
fn custom_table_fast_agg_preserves_decorrelated_having_and_projections() {
    let tmp = TempDirGuard::new("fast_agg_decorr_having");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE TABLE outer_g (k Int64, v Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("CREATE TABLE inner_g (k Int64, tag Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query(
        "INSERT INTO outer_g VALUES \
         (1, 10), (1, 20), (1, 30), \
         (2, 40), (2, 50), \
         (3, 60), \
         (4, 70), (4, 80)",
    )
    .unwrap();
    // k=1: 2 inner rows (tag 1, 9); k=2: 2 inner rows (tag 20, 21); k=3: 0 inner rows; k=4: 1 inner row (tag 4).
    db.query(
        "INSERT INTO inner_g VALUES \
         (1, 1), (1, 9), \
         (2, 20), (2, 21), \
         (4, 4)",
    )
    .unwrap();

    for stage in ["memtable", "flushed"] {
        if stage == "flushed" {
            db.custom_tables().flush_table("outer_g").unwrap();
            db.custom_tables().flush_table("inner_g").unwrap();
        }

        // 1. Decorrelated HAVING EXISTS through custom-table fast-aggregate path.
        let exists_res = db
            .query(
                "SELECT k, count(*) AS cnt FROM outer_g \
                 GROUP BY k \
                 HAVING EXISTS (SELECT 1 FROM inner_g s WHERE s.k = outer_g.k) \
                 ORDER BY k ASC",
            )
            .unwrap();
        assert_eq!(
            exists_res.rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(3)],
                vec![JsonValue::Int(2), JsonValue::Int(2)],
                vec![JsonValue::Int(4), JsonValue::Int(2)],
            ],
            "HAVING EXISTS mismatch ({stage})"
        );

        // 2. Decorrelated HAVING NOT EXISTS through custom-table fast-aggregate path.
        let not_exists_res = db
            .query(
                "SELECT k, count(*) AS cnt FROM outer_g \
                 GROUP BY k \
                 HAVING NOT EXISTS (SELECT 1 FROM inner_g s WHERE s.k = outer_g.k) \
                 ORDER BY k ASC",
            )
            .unwrap();
        assert_eq!(
            not_exists_res.rows,
            vec![vec![JsonValue::Int(3), JsonValue::Int(1)]],
            "HAVING NOT EXISTS mismatch ({stage})"
        );

        // 3. Decorrelated scalar aggregate comparison in HAVING.
        let scalar_having_res = db
            .query(
                "SELECT k, count(*) AS cnt FROM outer_g \
                 GROUP BY k \
                 HAVING count(*) > (SELECT count(*) FROM inner_g s WHERE s.k = outer_g.k) \
                 ORDER BY k ASC",
            )
            .unwrap();
        assert_eq!(
            scalar_having_res.rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(3)],
                vec![JsonValue::Int(3), JsonValue::Int(1)],
                vec![JsonValue::Int(4), JsonValue::Int(2)],
            ],
            "HAVING scalar agg mismatch ({stage})"
        );

        // 4. Decorrelated IN subquery in HAVING.
        let in_having_res = db
            .query(
                "SELECT k, count(*) AS cnt FROM outer_g \
                 GROUP BY k \
                 HAVING k IN (SELECT s.tag FROM inner_g s WHERE s.k = outer_g.k) \
                 ORDER BY k ASC",
            )
            .unwrap();
        assert_eq!(
            in_having_res.rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(3)],
                vec![JsonValue::Int(4), JsonValue::Int(2)],
            ],
            "HAVING IN mismatch ({stage})"
        );

        // 5. Decorrelated scalar aggregate in SELECT derived projection.
        let proj_res = db
            .query(
                "SELECT k, count(*) AS cnt, \
                        (SELECT count(*) FROM inner_g s WHERE s.k = outer_g.k) AS sc \
                 FROM outer_g \
                 GROUP BY k \
                 ORDER BY k ASC",
            )
            .unwrap();
        assert_eq!(
            proj_res.rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::Int(3), JsonValue::Int(2)],
                vec![JsonValue::Int(2), JsonValue::Int(2), JsonValue::Int(2)],
                vec![JsonValue::Int(3), JsonValue::Int(1), JsonValue::Int(0)],
                vec![JsonValue::Int(4), JsonValue::Int(2), JsonValue::Int(1)],
            ],
            "derived projection scalar subquery mismatch ({stage})"
        );

        // 6. Non-aggregate scalar subquery returning >1 row must surface error cleanly
        //    through BOTH HAVING and derived projection contexts.
        let err_having = db.query(
            "SELECT k, count(*) AS cnt FROM outer_g \
             GROUP BY k \
             HAVING (SELECT s.tag FROM inner_g s WHERE s.k = outer_g.k) > 0",
        );
        assert!(
            err_having
                .as_ref()
                .is_err_and(|e| e.to_string().contains("more than one row")),
            "expected multi-row scalar error in HAVING ({stage}), got {err_having:?}"
        );

        let err_proj = db.query(
            "SELECT k, count(*) AS cnt, \
                    (SELECT s.tag FROM inner_g s WHERE s.k = outer_g.k) AS sc \
             FROM outer_g \
             GROUP BY k",
        );
        assert!(
            err_proj
                .as_ref()
                .is_err_and(|e| e.to_string().contains("more than one row")),
            "expected multi-row scalar error in projection ({stage}), got {err_proj:?}"
        );
    }
}
