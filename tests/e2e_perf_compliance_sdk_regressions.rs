//! W22 Regression & Integration Suite covering:
//! - `PROVE TRACE` multi-tenant & `project_id` resolution + RLS isolation
//! - `--health-bind` non-blocking probe reactor under 300 idle TCP connections
//! - HTTP/1.1 keep-alive multiplexing without worker thread starvation when clients > `--workers`
//! - `trajectdb verify-compliance --bundle <path> --public-key <path>` offline verification + EPIPE safety
//! - `scripts/build_edge_targets.sh` WASM size-budget alignment with shipped artifact
//! - Python embedded SDK `libtrajectdb` discovery + TypeScript SDK prebuilt `dist/` import

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::proofs::{verify_inclusion_proof_offline, TraceInclusionProof};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::model::span::Span;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};

fn temp_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_w22_{label}_{}_{}",
        std::process::id(),
        ts
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn make_span(trace_hex: &str, name: &str, tenant_attr: Option<(&str, &str)>) -> Span {
    let mut m = BTreeMap::new();
    m.insert("trace_id".into(), JsonValue::String(trace_hex.to_string()));
    m.insert("name".into(), JsonValue::String(name.to_string()));
    m.insert("kind".into(), JsonValue::String("LLM".into()));
    m.insert("model".into(), JsonValue::String("claude-sonnet-4".into()));
    m.insert("provider".into(), JsonValue::String("anthropic".into()));
    m.insert("input_tokens".into(), JsonValue::Int(120));
    m.insert("output_tokens".into(), JsonValue::Int(45));
    m.insert("cost_usd".into(), JsonValue::Float(0.012));
    if let Some((k, v)) = tenant_attr {
        let mut attrs = BTreeMap::new();
        attrs.insert(k.to_string(), JsonValue::String(v.to_string()));
        m.insert("attributes".into(), JsonValue::Object(attrs));
    }
    Span::from_json(&JsonValue::Object(m)).expect("valid test span JSON")
}

fn http_request_raw(addr: &str, raw_req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect to HTTP server");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(raw_req.as_bytes()).unwrap();
    s.flush().unwrap();
    let mut buf = String::new();
    s.read_to_string(&mut buf).unwrap();
    let status = buf
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = buf
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body)
}

fn http_keepalive_exchange(
    reader: &mut BufReader<TcpStream>,
    raw_req: &str,
) -> (u16, String) {
    reader.get_mut().write_all(raw_req.as_bytes()).unwrap();
    reader.get_mut().flush().unwrap();

    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);

    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse::<usize>().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).unwrap();
    }
    (status, String::from_utf8_lossy(&body).into_owned())
}

// ── 1. PROVE TRACE honors caller's tenant / project_id without hardcoding 'default' ────

#[test]
fn test_prove_trace_honors_project_id_and_rls_tenant_isolation() {
    let dir = temp_dir("ome1681_prove_trace");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();

    let trace_acme = "aabbccddeeff00112233445566778899";
    let trace_beta = "11112222333344445555666677778888";
    let trace_default = "99990000111122223333444455556666";
    let trace_shared = "deadbeefdeadbeefdeadbeefdeadbeef";

    db.ingest_span(make_span(
        trace_acme,
        "acme_quickstart",
        Some(("project_id", "acme_prod")),
    ))
    .unwrap();
    db.ingest_span(make_span(
        trace_beta,
        "beta_run",
        Some(("tenant_id", "beta_corp")),
    ))
    .unwrap();
    db.ingest_span(make_span(trace_default, "default_run", None))
        .unwrap();
    db.ingest_span(make_span(
        trace_shared,
        "shared_acme",
        Some(("project_id", "acme_prod")),
    ))
    .unwrap();
    db.ingest_span(make_span(
        trace_shared,
        "shared_beta",
        Some(("tenant_id", "beta_corp")),
    ))
    .unwrap();
    db.flush().unwrap();

    let vk = db.attestation_verifying_key().unwrap();

    // 1a. Quickstart bare PROVE TRACE resolves `project_id = 'acme_prod'` (not hardcoded `'default'`)
    let res = db
        .query(&format!("PROVE TRACE '{trace_acme}'"))
        .expect("bare PROVE TRACE on project_id span must succeed");
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][2].as_str(), Some("acme_prod"));
    let proof_json = res.rows[0][7].as_str().unwrap();
    let proof = TraceInclusionProof::from_json(proof_json).unwrap();
    assert_eq!(proof.tenant_id, "acme_prod");
    assert!(verify_inclusion_proof_offline(&proof, &proof.merkle_root, &vk).unwrap());

    // Optional `FOR TENANT` syntax also works cleanly
    let res_for = db
        .query(&format!("PROVE TRACE '{trace_acme}' FOR TENANT 'acme_prod'"))
        .expect("PROVE TRACE ... FOR TENANT must succeed");
    assert_eq!(res_for.rows[0][2].as_str(), Some("acme_prod"));

    // Explicit wrong tenant fails closed with NotFound naming the searched tenant and a TENANT hint
    let wrong_tenant_err = db
        .query(&format!("PROVE TRACE '{trace_acme}' TENANT 'beta_corp'"))
        .expect_err("wrong explicit tenant must fail with NotFound");
    assert!(
        matches!(wrong_tenant_err, DbError::NotFound(_)),
        "expected NotFound for wrong explicit tenant, got: {wrong_tenant_err:?}"
    );
    let wrong_tenant_msg = format!("{wrong_tenant_err}");
    assert!(
        wrong_tenant_msg.contains("beta_corp") && wrong_tenant_msg.contains("TENANT"),
        "not-found error must name searched tenant and include TENANT hint, got: {wrong_tenant_msg}"
    );

    // Unscoped missing trace fails with NotFound naming tenant search scope and TENANT hint
    let missing_err = db
        .query("PROVE TRACE '00000000000000000000000000000000'")
        .expect_err("missing trace must fail with NotFound");
    assert!(matches!(missing_err, DbError::NotFound(_)));
    let missing_msg = format!("{missing_err}");
    assert!(
        missing_msg.contains("tenant") && missing_msg.contains("TENANT"),
        "unscoped not-found error must name tenant scope and TENANT hint, got: {missing_msg}"
    );

    // Bare PROVE TRACE on unattributed span still resolves `'default'`
    let res_def = db
        .query(&format!("PROVE TRACE '{trace_default}'"))
        .expect("bare PROVE TRACE on default span must succeed");
    assert_eq!(res_def.rows[0][2].as_str(), Some("default"));

    // Unscoped bare PROVE TRACE on ambiguous trace existing in 2 tenants fails closed!
    let amb_err = db
        .query(&format!("PROVE TRACE '{trace_shared}'"))
        .expect_err("ambiguous multi-tenant trace must fail closed without explicit TENANT");
    assert!(
        matches!(amb_err, DbError::InvalidArgument(_)),
        "expected InvalidArgument on ambiguous trace, got: {amb_err:?}"
    );
    let res_disambig = db
        .query(&format!("PROVE TRACE '{trace_shared}' TENANT 'beta_corp'"))
        .expect("explicit TENANT disambiguates multi-tenant trace");
    assert_eq!(res_disambig.rows[0][2].as_str(), Some("beta_corp"));

    // 1b. Multi-tenant RBAC + RLS roles: bare PROVE TRACE uses ONLY caller's authorized tenant scope
    let make_role = |name: &str| RoleDef {
        role_name: name.to_string(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    };
    let make_policy = |pname: &str, role: &str, col: &str, val: &str| RlsPolicy {
        policy_name: pname.to_string(),
        table_name: "spans".to_string(),
        role_name: role.to_string(),
        filter_column: col.to_string(),
        filter_value: val.to_string(),
        created_ns: now_unix_nanos(),
    };
    db.create_role(make_role("acme_reader")).unwrap();
    db.create_role(make_role("beta_reader")).unwrap();
    db.create_role(make_role("multi_reader")).unwrap();
    db.create_policy(make_policy("p_acme", "acme_reader", "project_id", "acme_prod"))
        .unwrap();
    db.create_policy(make_policy("p_beta", "beta_reader", "tenant_id", "beta_corp"))
        .unwrap();
    db.create_policy(make_policy("p_multi_a", "multi_reader", "project_id", "acme_prod"))
        .unwrap();
    db.create_policy(make_policy("p_multi_b", "multi_reader", "tenant_id", "beta_corp"))
        .unwrap();

    // `acme_reader` proves its own trace (including shared trace ID!) without TENANT clause
    let r_acme = db
        .query_as_role(&format!("PROVE TRACE '{trace_acme}'"), Some("acme_reader"))
        .unwrap();
    assert_eq!(r_acme.rows[0][2].as_str(), Some("acme_prod"));
    let r_acme_shared = db
        .query_as_role(&format!("PROVE TRACE '{trace_shared}'"), Some("acme_reader"))
        .unwrap();
    assert_eq!(r_acme_shared.rows[0][2].as_str(), Some("acme_prod"));

    // `acme_reader` CANNOT see `beta_corp`'s trace (bare -> NotFound naming only authorized tenant, explicit -> PermissionDenied)
    let rls_not_found = db
        .query_as_role(&format!("PROVE TRACE '{trace_beta}'"), Some("acme_reader"))
        .expect_err("RLS role must not see another tenant's trace");
    assert!(matches!(rls_not_found, DbError::NotFound(_)));
    let rls_nf_msg = format!("{rls_not_found}");
    assert!(
        rls_nf_msg.contains("acme_prod")
            && rls_nf_msg.contains("TENANT")
            && !rls_nf_msg.contains("beta_corp"),
        "RLS not-found must name authorized tenant + TENANT hint without leaking unauthorized tenant, got: {rls_nf_msg}"
    );
    assert!(matches!(
        db.query_as_role(
            &format!("PROVE TRACE '{trace_beta}' TENANT 'beta_corp'"),
            Some("acme_reader")
        ),
        Err(DbError::PermissionDenied(_))
    ));

    // `multi_reader` authorized for both tenants resolves `beta_corp` automatically
    let r_multi = db
        .query_as_role(&format!("PROVE TRACE '{trace_beta}'"), Some("multi_reader"))
        .unwrap();
    assert_eq!(r_multi.rows[0][2].as_str(), Some("beta_corp"));

    // 1c. Live HTTP `POST /api/v1/security/prove/trace` & `POST /api/v1/query`
    let handle = spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let body_bare = format!("{{\"trace_id\":\"{trace_acme}\"}}");
    let req_bare = format!(
        "POST /api/v1/security/prove/trace HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        handle.addr,
        body_bare.len(),
        body_bare
    );
    let (st, resp_body) = http_request_raw(&handle.addr, &req_bare);
    assert_eq!(st, 200, "bare HTTP prove/trace must succeed, got: {resp_body}");
    let parsed = json::parse(&resp_body).unwrap();
    assert_eq!(parsed.get("tenant_id").and_then(|v| v.as_str()), Some("acme_prod"));

    // X-TrajectDB-Tenant header disambiguates shared trace on HTTP prove/trace
    let body_shared = format!("{{\"trace_id\":\"{trace_shared}\"}}");
    let req_hdr = format!(
        "POST /api/v1/security/prove/trace HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nX-TrajectDB-Tenant: beta_corp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        handle.addr,
        body_shared.len(),
        body_shared
    );
    let (st_hdr, resp_hdr) = http_request_raw(&handle.addr, &req_hdr);
    assert_eq!(st_hdr, 200, "header-scoped prove/trace failed: {resp_hdr}");
    let parsed_hdr = json::parse(&resp_hdr).unwrap();
    assert_eq!(
        parsed_hdr.get("tenant_id").and_then(|v| v.as_str()),
        Some("beta_corp")
    );

    // SQL via POST /api/v1/query
    let body_sql = format!("{{\"sql\":\"PROVE TRACE '{trace_acme}'\"}}");
    let req_sql = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        handle.addr,
        body_sql.len(),
        body_sql
    );
    let (st_sql, resp_sql) = http_request_raw(&handle.addr, &req_sql);
    assert_eq!(st_sql, 200, "SQL PROVE TRACE over HTTP failed: {resp_sql}");
    assert!(resp_sql.contains("acme_prod"), "expected acme_prod in SQL proof response: {resp_sql}");

    handle.stop();
    let _ = fs::remove_dir_all(&dir);
}

// ── 2. --health-bind survives idle TCP flood (in-process + 300-socket subprocess) ───

#[test]
fn test_health_bind_survives_300_idle_tcp_connections() {
    let dir = temp_dir("ome1685_health_flood");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 4;
    cfg.health_bind_addr = Some("127.0.0.1:0".into());
    let handle = spawn_server_with_config(db, cfg).unwrap();
    let h_addr = handle.health_addr.clone().expect("health_addr must be set");

    // Hold 48 idle TCP connections in-process (3x the old 16-connection total-outage cliff and
    // 12x the old 4-worker cliff, safe even under macOS default `ulimit -n 256`!).
    let mut idle_sockets: Vec<TcpStream> = Vec::with_capacity(48);
    for _ in 0..48 {
        if let Ok(s) = TcpStream::connect(&h_addr) {
            idle_sockets.push(s);
        }
    }
    assert!(
        idle_sockets.len() >= 32,
        "expected >=32 in-process idle connections established, got {}",
        idle_sockets.len()
    );
    thread::sleep(Duration::from_millis(50));

    // Probe /healthz and /readyz 40 times while idle sockets sit open:
    // 100% must succeed within < 1s each!
    for i in 0..40 {
        let path = if i % 2 == 0 { "/healthz" } else { "/readyz" };
        let t0 = Instant::now();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {h_addr}\r\n\r\n");
        let (st, body) = http_request_raw(&h_addr, &req);
        let elapsed = t0.elapsed();
        assert_eq!(st, 200, "probe {i} ({path}) failed under idle flood: {body}");
        assert!(
            elapsed < Duration::from_secs(1),
            "probe {i} ({path}) latency {elapsed:?} exceeded 1s under idle flood!"
        );
    }

    // /metrics also succeeds cleanly on the decoupled health port
    let (st_m, body_m) = http_request_raw(
        &h_addr,
        &format!("GET /metrics HTTP/1.1\r\nHost: {h_addr}\r\n\r\n"),
    );
    assert_eq!(st_m, 200, "/metrics failed under idle flood: {body_m}");
    assert!(body_m.contains("trajectdb_component_ready"));

    // Draining flips /readyz -> 503 immediately while /healthz stays 200
    handle.begin_drain();
    let (st_r, _) = http_request_raw(
        &h_addr,
        &format!("GET /readyz HTTP/1.1\r\nHost: {h_addr}\r\n\r\n"),
    );
    assert_eq!(st_r, 503, "/readyz must return 503 during drain");
    let (st_h, _) = http_request_raw(
        &h_addr,
        &format!("GET /healthz HTTP/1.1\r\nHost: {h_addr}\r\n\r\n"),
    );
    assert_eq!(st_h, 200, "/healthz must remain 200 during drain");

    drop(idle_sockets);
    let stop_start = Instant::now();
    handle.stop();
    assert!(
        stop_start.elapsed() < Duration::from_secs(2),
        "ServerHandle::stop() hung during health reactor shutdown!"
    );

    // Subprocess verification of exact acceptance target: 300 simultaneous idle TCP connections
    // held against `trajectdb serve --health-bind` while probing `/healthz` and `/readyz`!
    #[cfg(unix)]
    if Command::new("python3").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let sub_dir = temp_dir("ome1685_300_sub");
        // Reserve two free loopback ports cleanly
        let l1 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let main_port = l1.local_addr().unwrap().port();
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let health_port = l2.local_addr().unwrap().port();
        drop(l1);
        drop(l2);

        let py_script = format!(
            r#"import os, resource, socket, subprocess, sys, time
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
target = 4096 if hard == resource.RLIM_INFINITY else min(4096, hard)
if soft < target:
    resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))

srv = subprocess.Popen(
    [{bin:?}, "serve", "--data", {data:?}, "--bind", "127.0.0.1:{main_port}", "--health-bind", "127.0.0.1:{health_port}", "--workers", "4"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
try:
    # Wait until the server is ready, not only listening: the early health listener answers
    # /healthz 200 while the database is still opening, and /readyz 503 until it is open.
    ready = False
    for _ in range(300):
        try:
            with socket.create_connection(("127.0.0.1", {health_port}), timeout=0.5) as s:
                s.sendall(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
                if b"200 OK" in s.recv(1024):
                    ready = True
                    break
        except OSError:
            pass
        if srv.poll() is not None:
            break
        time.sleep(0.05)
    if not ready:
        srv.terminate()
        out, err = srv.communicate(timeout=5)
        raise AssertionError(f"server health port did not become ready (rc={{srv.returncode}}): stdout={{out!r}} stderr={{err!r}}")

    # Open 300 simultaneous idle TCP connections against --health-bind!
    idle = []
    for _ in range(300):
        s = socket.create_connection(("127.0.0.1", {health_port}), timeout=1.0)
        idle.append(s)
    time.sleep(0.05)

    ok = 0
    max_ms = 0.0
    for i in range(40):
        path = "/healthz" if i % 2 == 0 else "/readyz"
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", {health_port}), timeout=1.0) as p:
            p.settimeout(1.0)
            p.sendall(f"GET {{path}} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
            data = p.recv(4096)
        ms = (time.monotonic() - t0) * 1000.0
        max_ms = max(max_ms, ms)
        if b"HTTP/1.1 200 OK" in data and ms < 1000.0:
            ok += 1

    for s in idle:
        try:
            s.close()
        except OSError:
            pass
    assert ok == 40, f"only {{ok}}/40 probes succeeded under 300 idle sockets (max_ms={{max_ms:.1f}})"
    print(f"OME1685_300_OK {{ok}}/40 max_ms={{max_ms:.1f}}")
finally:
    srv.terminate()
    try:
        srv.wait(timeout=5)
    except subprocess.TimeoutExpired:
        srv.kill()
"#,
            bin = bin,
            data = sub_dir.to_str().unwrap(),
            main_port = main_port,
            health_port = health_port,
        );

        let py_out = Command::new("python3")
            .args(["-c", &py_script])
            .output()
            .unwrap();
        assert!(
            py_out.status.success(),
            "300-idle-connection --health-bind test failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&py_out.stdout),
            String::from_utf8_lossy(&py_out.stderr)
        );
        assert!(String::from_utf8_lossy(&py_out.stdout).contains("OME1685_300_OK 40/40"));
        let _ = fs::remove_dir_all(&sub_dir);
    } else {
        // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
        crate::require::require_or_skip(
            crate::require::Capability::Python3,
            "python3 is not on PATH, so the 300-idle-connection --health-bind check did not run",
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

// ── 3. Keep-alive clients > --workers never pin workers or stall up to 30s ────────────

#[test]
fn test_keepalive_clients_exceeding_workers_never_starve() {
    let dir = temp_dir("ome1679_keepalive_fair");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 4; // Deliberately tiny pool: 32 keep-alive clients = 8x workers!
    let handle = spawn_server_with_config(db, cfg).unwrap();
    let addr = handle.addr.clone();

    // 1. Open 16 persistent keep-alive clients that send 1 request and then sit IDLE!
    //    Before keep-alive multiplexing, just 4 idle keep-alive sockets pinned ALL 4 workers for 30 seconds!
    let mut idle_keepalives: Vec<BufReader<TcpStream>> = Vec::with_capacity(16);
    for _ in 0..16 {
        let s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut br = BufReader::new(s);
        let req = format!(
            "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: keep-alive\r\n\r\n"
        );
        let (st, _) = http_keepalive_exchange(&mut br, &req);
        assert_eq!(st, 200);
        idle_keepalives.push(br);
    }

    // 2. While all 16 idle keep-alive clients remain open, run 16 concurrent active keep-alive
    //    clients (total 32 persistent clients on 4 workers), each sending 15 sequential requests
    //    (mix of span writes + reads) on a single persistent keep-alive socket!
    let max_ms = Arc::new(AtomicUsize::new(0));
    let mut joins = Vec::new();
    for cid in 0..16usize {
        let addr_c = addr.clone();
        let max_ms_c = max_ms.clone();
        joins.push(thread::spawn(move || {
            let s = TcpStream::connect(&addr_c).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut br = BufReader::new(s);
            for iter in 0..15usize {
                let t0 = Instant::now();
                let (st, body) = if iter % 3 == 0 {
                    let tid = format!("{:016x}{:016x}", cid + 1, iter + 1);
                    let payload = format!(
                        "{{\"spans\":[{{\"trace_id\":\"{tid}\",\"name\":\"ka_write\",\"kind\":\"LLM\",\"model\":\"gpt-4o\",\"cost_usd\":0.001}}]}}"
                    );
                    let req = format!(
                        "POST /api/v1/spans HTTP/1.1\r\nHost: {addr_c}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    http_keepalive_exchange(&mut br, &req)
                } else {
                    let req = format!(
                        "GET /healthz HTTP/1.1\r\nHost: {addr_c}\r\nConnection: keep-alive\r\n\r\n"
                    );
                    http_keepalive_exchange(&mut br, &req)
                };
                let ms = t0.elapsed().as_millis() as usize;
                max_ms_c.fetch_max(ms, Ordering::Relaxed);
                assert!(
                    st == 200 || st == 201,
                    "active keep-alive client {cid} iter {iter} failed: status={st}, body={body}"
                );
            }
        }));
    }

    for j in joins {
        j.join().expect("active keep-alive client panicked");
    }

    let observed_max_ms = max_ms.load(Ordering::Relaxed);
    assert!(
        observed_max_ms < 1000,
        "keep-alive starvation detected! max request latency was {observed_max_ms} ms (>= 1000 ms) with 32 clients on 4 workers"
    );

    // 3. Prove the 16 previously-idle keep-alive sockets are STILL alive and reusable via the mux!
    for (idx, br) in idle_keepalives.iter_mut().enumerate() {
        let req = format!(
            "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        );
        let (st, _) = http_keepalive_exchange(br, &req);
        assert_eq!(st, 200, "idle keep-alive client {idx} failed on 2nd request");
    }
    drop(idle_keepalives);

    // 4. Graceful stop must NOT wait 30s for idle timeout!
    let stop_start = Instant::now();
    handle.stop();
    assert!(
        stop_start.elapsed() < Duration::from_secs(2),
        "ServerHandle::stop() took {:?} — keep-alive multiplexer did not wake promptly!",
        stop_start.elapsed()
    );
    let _ = fs::remove_dir_all(&dir);
}

// ── 4. Offline `trajectdb verify-compliance --bundle` + EPIPE pipe safety ────────────

#[test]
fn test_cli_verify_compliance_offline_bundle_tamper_wrong_key_and_epipe() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir_a = temp_dir("ome1677_srv_a");
    let dir_b = temp_dir("ome1677_srv_b");
    let out_dir = temp_dir("ome1677_artifacts");

    // Generate genuine signed compliance bundle + attestation key from Server A,
    // plus an independent attestation key from Server B, then DROP both DBs (100% offline!).
    let (raw_bundle_json, envelope_json, pk_a_json, pk_b_json) = {
        let db_a = TrajectDb::open(DbConfig::new(&dir_a)).unwrap();
        let bundle = db_a.verify_compliance().unwrap();
        let pk_a = db_a.attestation_public_key_json().unwrap().to_canonical_string();
        let raw_b = bundle.to_json();

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "all_passed".into(),
            JsonValue::Bool(bundle.crypto_self_test.all_passed),
        );
        env_map.insert(
            "signature_scheme".into(),
            JsonValue::String("ML-DSA-65+Ed25519".into()),
        );
        env_map.insert("bundle".into(), bundle.to_json_value());
        let env_str = JsonValue::Object(env_map).to_canonical_string();

        let db_b = TrajectDb::open(DbConfig::new(&dir_b)).unwrap();
        let pk_b = db_b.attestation_public_key_json().unwrap().to_canonical_string();

        (raw_b, env_str, pk_a, pk_b)
    };

    let raw_bundle_path = out_dir.join("raw_compliance_bundle.json");
    let env_bundle_path = out_dir.join("report_envelope.json");
    let pk_a_path = out_dir.join("attestation_pk_a.json");
    let pk_b_path = out_dir.join("attestation_pk_b.json");
    let tampered_path = out_dir.join("tampered_bundle.json");

    fs::write(&raw_bundle_path, &raw_bundle_json).unwrap();
    fs::write(&env_bundle_path, &envelope_json).unwrap();
    fs::write(&pk_a_path, &pk_a_json).unwrap();
    fs::write(&pk_b_path, &pk_b_json).unwrap();

    // Tamper with a single character in bundle_id inside the signed bundle!
    let tampered_json = raw_bundle_json.replacen("\"bundle_id\":\"", "\"bundle_id\":\"X", 1);
    assert_ne!(tampered_json, raw_bundle_json);
    fs::write(&tampered_path, &tampered_json).unwrap();

    // 4a. Offline verification of raw ComplianceEvidenceBundle passes with exit 0!
    let ok_raw = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            raw_bundle_path.to_str().unwrap(),
            "--public-key",
            pk_a_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout_raw = String::from_utf8_lossy(&ok_raw.stdout);
    let stderr_raw = String::from_utf8_lossy(&ok_raw.stderr);
    assert!(
        ok_raw.status.success(),
        "offline verify-compliance --bundle (raw) failed: stdout={stdout_raw}\nstderr={stderr_raw}"
    );
    assert!(stdout_raw.contains("offline (--bundle)"));
    assert!(stdout_raw.contains("Status:             PASS"));

    // 4b. Offline verification of saved /api/v1/security/compliance-report envelope with --json passes!
    let ok_env = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            env_bundle_path.to_str().unwrap(),
            "--public-key",
            pk_a_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    let stdout_env = String::from_utf8_lossy(&ok_env.stdout);
    assert!(
        ok_env.status.success(),
        "offline verify-compliance --bundle (envelope) failed: {}",
        String::from_utf8_lossy(&ok_env.stderr)
    );
    let parsed_out = json::parse(stdout_env.trim()).unwrap();
    assert_eq!(parsed_out.get("all_passed").and_then(|v| v.as_bool()), Some(true));

    // 4c. Inline JSON --public-key also passes offline!
    let ok_inline = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            raw_bundle_path.to_str().unwrap(),
            "--public-key",
            &pk_a_json,
        ])
        .output()
        .unwrap();
    assert!(
        ok_inline.status.success(),
        "offline verify-compliance with inline --public-key failed: {}",
        String::from_utf8_lossy(&ok_inline.stderr)
    );

    // 4d. Tampered bundle MUST fail closed (exit != 0)!
    let bad_tamper = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            tampered_path.to_str().unwrap(),
            "--public-key",
            pk_a_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !bad_tamper.status.success(),
        "tampered compliance bundle MUST be rejected!"
    );

    // 4d-2. Tampered unsigned top-level envelope fields MUST fail closed (exit != 0)!
    for (label, key, bad_val) in [
        ("signature_scheme", "signature_scheme", JsonValue::String("NONE-UNSIGNED".into())),
        ("bundle_id", "bundle_id", JsonValue::String("forged-bundle-id".into())),
        ("controls_count", "controls_count", JsonValue::Int(999)),
        ("forged_claim", "forged_claim", JsonValue::Bool(true)),
    ] {
        let mut tampered_env = json::parse(&envelope_json).unwrap();
        if let JsonValue::Object(ref mut m) = tampered_env {
            m.insert(key.into(), bad_val);
        }
        let bad_env_path = out_dir.join(format!("tampered_env_{label}.json"));
        fs::write(&bad_env_path, tampered_env.to_canonical_string()).unwrap();
        let bad_env_out = Command::new(bin)
            .args([
                "verify-compliance",
                "--bundle",
                bad_env_path.to_str().unwrap(),
                "--public-key",
                pk_a_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(
            !bad_env_out.status.success(),
            "tampered envelope top-level field '{label}' MUST be rejected! stdout={}",
            String::from_utf8_lossy(&bad_env_out.stdout)
        );
        let err_s = String::from_utf8_lossy(&bad_env_out.stderr);
        assert!(
            err_s.contains(key),
            "rejection stderr for tampered '{label}' should name '{key}', got: {err_s}"
        );
    }

    // 4e. Wrong server's public key MUST fail closed (exit != 0)!
    let bad_key = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            raw_bundle_path.to_str().unwrap(),
            "--public-key",
            pk_b_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !bad_key.status.success(),
        "wrong server public key MUST be rejected!"
    );

    // 4f. Missing --public-key in offline --bundle mode MUST fail closed!
    let missing_pk = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            raw_bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !missing_pk.status.success(),
        "offline --bundle without --public-key MUST fail closed!"
    );

    // 4g. EPIPE / broken pipe (simulating `| head -n 1`) MUST NOT panic (exit 0, not exit 101)!
    let mut child = Command::new(bin)
        .args([
            "verify-compliance",
            "--bundle",
            raw_bundle_path.to_str().unwrap(),
            "--public-key",
            pk_a_path.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut out = child.stdout.take().unwrap();
        let mut tiny = [0u8; 16];
        let _ = out.read(&mut tiny);
        // Drop read end of stdout immediately -> child receives EPIPE on subsequent lines!
    }
    let status = child.wait().unwrap();
    let mut err_text = String::new();
    if let Some(mut se) = child.stderr.take() {
        let _ = se.read_to_string(&mut err_text);
    }
    assert!(
        status.success(),
        "piping verify-compliance output must exit 0 cleanly on EPIPE, got {:?}, stderr: {err_text}",
        status.code()
    );
    assert!(
        !err_text.contains("panicked"),
        "verify-compliance panicked on EPIPE: {err_text}"
    );

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    let _ = fs::remove_dir_all(&out_dir);
}

// ── 5. WASM build script budget matches shipped artifact & rejects bloat ─────────────

#[test]
fn test_wasm_budget_script_accepts_shipped_and_rejects_oversized() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("scripts/build_edge_targets.sh");
    assert!(script.is_file(), "missing scripts/build_edge_targets.sh");

    for rel in ["sdk/wasm/trajectdb.wasm", "docs/playground/trajectdb.wasm"] {
        let wasm_path = manifest_dir.join(rel);
        let out = Command::new("bash")
            .arg(&script)
            .arg("--check-wasm")
            .arg(&wasm_path)
            .current_dir(&manifest_dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "build_edge_targets.sh --check-wasm failed on shipped {rel}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Synthetic oversized file (> 600 KiB raw) MUST still be rejected by budget check!
    let tmp = temp_dir("ome1693_oversize");
    let big_wasm = tmp.join("oversized.wasm");
    let mut bytes = vec![0u8; 620 * 1024];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 3)) & 0xff) as u8;
    }
    fs::write(&big_wasm, &bytes).unwrap();
    let bad = Command::new("bash")
        .arg(&script)
        .arg("--check-wasm")
        .arg(&big_wasm)
        .current_dir(&manifest_dir)
        .output()
        .unwrap();
    assert!(
        !bad.status.success(),
        "oversized WASM artifact MUST fail budget check!"
    );
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("exceeds"),
        "expected budget exceeded message, got: {stderr}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

// ── 6. Python embedded SDK library discovery & TypeScript SDK dist/ import ───────────

#[test]
fn test_python_embedded_lib_discovery_and_typescript_sdk_dist() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // 6a. TypeScript SDK ships built dist/trajectdb.js + dist/trajectdb.d.ts + prepare script
    let ts_dir = manifest_dir.join("sdk/typescript");
    assert!(
        ts_dir.join("dist/trajectdb.js").is_file(),
        "sdk/typescript/dist/trajectdb.js must exist for repo installs"
    );
    assert!(
        ts_dir.join("dist/trajectdb.d.ts").is_file(),
        "sdk/typescript/dist/trajectdb.d.ts must exist for repo installs"
    );
    let pkg_json = fs::read_to_string(ts_dir.join("package.json")).unwrap();
    assert!(
        pkg_json.contains("\"prepare\""),
        "sdk/typescript/package.json must declare a prepare script"
    );

    if Command::new("node").arg("--version").output().is_ok_and(|o| o.status.success()) {
        // Simulate a clean consumer project importing `@future-agi/trajectdb` from another directory!
        let consumer = temp_dir("ome1689_ts_consumer");
        let pkg_target = consumer.join("node_modules/@future-agi");
        fs::create_dir_all(&pkg_target).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&ts_dir, pkg_target.join("trajectdb")).unwrap();
        fs::write(
            consumer.join("package.json"),
            r#"{"name":"consumer","type":"module"}"#,
        )
        .unwrap();
        let node_out = Command::new("node")
            .args([
                "--input-type=module",
                "-e",
                r#"import { TrajectClient, newTraceId } from "@future-agi/trajectdb"; const id = newTraceId(); if (id.length !== 32) process.exit(2); const c = new TrajectClient({ baseUrl: "http://127.0.0.1:4318" }); console.log("TS_OK", id);"#,
            ])
            .current_dir(&consumer)
            .output()
            .unwrap();
        assert!(
            node_out.status.success(),
            "Node import of @future-agi/trajectdb failed: stdout={} stderr={}",
            String::from_utf8_lossy(&node_out.stdout),
            String::from_utf8_lossy(&node_out.stderr)
        );
        assert!(String::from_utf8_lossy(&node_out.stdout).contains("TS_OK"));
        let _ = fs::remove_dir_all(&consumer);
    } else {
        // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
        crate::require::require_or_skip(
            crate::require::Capability::Node,
            "node is not on PATH, so the TypeScript SDK consumer import check did not run",
        );
    }

    // 6b. Python SDK native library discovery across bundled wheel, build-meta, and TRAJECTDB_LIB_PATH
    if Command::new("python3").arg("--version").output().is_ok_and(|o| o.status.success()) {
        let py_work = temp_dir("ome1689_py_discovery");
        let fake_site = py_work.join("site_packages");
        let fake_repo = py_work.join("repo");
        let fake_cwd = py_work.join("consumer_cwd");
        fs::create_dir_all(&fake_site).unwrap();
        fs::create_dir_all(fake_repo.join("target/release")).unwrap();
        fs::create_dir_all(&fake_cwd).unwrap();

        fs::copy(
            manifest_dir.join("sdk/python/trajectdb.py"),
            fake_site.join("trajectdb.py"),
        )
        .unwrap();

        let lib_name = if cfg!(target_os = "macos") {
            "libtrajectdb.dylib"
        } else if cfg!(target_os = "windows") {
            "trajectdb.dll"
        } else {
            "libtrajectdb.so"
        };
        let fake_repo_lib = fake_repo.join("target/release").join(lib_name);
        fs::write(&fake_repo_lib, b"stub").unwrap();

        // plant a native library in the consumer's working directory and in its
        // Cargo-style target dirs. An installed module must never resolve any of them; cases 0-3
        // all run from this directory.
        for dir in [
            fake_cwd.clone(),
            fake_cwd.join("target/release"),
            fake_cwd.join("target/edge"),
            fake_cwd.join("target/debug"),
        ] {
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(lib_name), b"cwd").unwrap();
        }
        let canon_cwd = fs::canonicalize(&fake_cwd).unwrap();

        // Case 0: only the module is installed (no bundled library, no build metadata) and
        // TRAJECTDB_LIB_PATH is unset. The loader must either raise, or return a library from
        // outside the working directory (a system dir, or next to a `trajectdb` binary on PATH).
        // `cargo test` exports the dynamic-linker path with this crate's target dirs, where the
        // real cdylib can sit ahead of the system dirs; the snippet drops those variables after
        // python has started, so a cwd entry placed anywhere in the search is still reached.
        let check0 = Command::new("python3")
            .args([
                "-c",
                r#"import os
for key in ("LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH"):
    os.environ.pop(key, None)
import trajectdb
try:
    print(trajectdb._find_native_library())
except trajectdb.TrajectEmbeddedError as exc:
    print("NOT_FOUND", exc)"#,
            ])
            .env("PYTHONPATH", &fake_site)
            .env_remove("TRAJECTDB_LIB_PATH")
            .current_dir(&fake_cwd)
            .output()
            .unwrap();
        assert!(
            check0.status.success(),
            "python discovery test 0 failed: {}",
            String::from_utf8_lossy(&check0.stderr)
        );
        let stdout0 = String::from_utf8_lossy(&check0.stdout);
        let out0 = stdout0.trim();
        if let Some(reason) = out0.strip_prefix("NOT_FOUND") {
            assert!(
                reason.contains("TRAJECTDB_LIB_PATH"),
                "not-found error must point at TRAJECTDB_LIB_PATH, got: {out0}"
            );
        } else {
            let found0 = fs::canonicalize(out0)
                .unwrap_or_else(|e| panic!("loader returned a missing path {out0:?}: {e}"));
            assert!(
                !found0.starts_with(&canon_cwd),
                "loader resolved a library from the working directory: {}",
                found0.display()
            );
        }

        fs::write(
            fake_site.join("_trajectdb_build_meta.py"),
            format!(
                "SOURCE_REPO_ROOT = {:?}\nBUNDLED_LIB_NAME = None\n",
                fake_repo.to_str().unwrap()
            ),
        )
        .unwrap();

        // Case 1: Installed in isolated site-packages + run from unrelated consumer_cwd ->
        //         discovers libtrajectdb via `_trajectdb_build_meta.SOURCE_REPO_ROOT`!
        let check1 = Command::new("python3")
            .args([
                "-c",
                "import trajectdb; print(trajectdb._find_native_library())",
            ])
            .env("PYTHONPATH", &fake_site)
            .env_remove("TRAJECTDB_LIB_PATH")
            .current_dir(&fake_cwd)
            .output()
            .unwrap();
        assert!(
            check1.status.success(),
            "python discovery test 1 failed: {}",
            String::from_utf8_lossy(&check1.stderr)
        );
        let found1 = PathBuf::from(String::from_utf8_lossy(&check1.stdout).trim());
        assert!(
            !fs::canonicalize(&found1).unwrap().starts_with(&canon_cwd),
            "loader resolved a library from the working directory: {}",
            found1.display()
        );
        assert_eq!(
            fs::canonicalize(&found1).unwrap(),
            fs::canonicalize(&fake_repo_lib).unwrap(),
            "expected _trajectdb_build_meta discovery to locate repo target/release/{lib_name}"
        );

        // Case 2: Bundled wheel `_trajectdb_native/<lib>` takes precedence over repo path!
        let bundled_dir = fake_site.join("_trajectdb_native");
        fs::create_dir_all(&bundled_dir).unwrap();
        let bundled_lib = bundled_dir.join(lib_name);
        fs::write(&bundled_lib, b"bundled").unwrap();
        let check2 = Command::new("python3")
            .args([
                "-c",
                "import trajectdb; print(trajectdb._find_native_library())",
            ])
            .env("PYTHONPATH", &fake_site)
            .env_remove("TRAJECTDB_LIB_PATH")
            .current_dir(&fake_cwd)
            .output()
            .unwrap();
        assert!(check2.status.success());
        let found2 = PathBuf::from(String::from_utf8_lossy(&check2.stdout).trim());
        assert_eq!(
            fs::canonicalize(&found2).unwrap(),
            fs::canonicalize(&bundled_lib).unwrap(),
            "expected bundled _trajectdb_native/{lib_name} to take precedence"
        );

        // Case 3: Directory-valued TRAJECTDB_LIB_PATH resolves library inside directory!
        let env_dir = py_work.join("custom_lib_dir");
        fs::create_dir_all(&env_dir).unwrap();
        let env_lib = env_dir.join(lib_name);
        fs::write(&env_lib, b"env_dir").unwrap();
        let check3 = Command::new("python3")
            .args([
                "-c",
                "import trajectdb; print(trajectdb._find_native_library())",
            ])
            .env("PYTHONPATH", &fake_site)
            .env("TRAJECTDB_LIB_PATH", &env_dir)
            .current_dir(&fake_cwd)
            .output()
            .unwrap();
        assert!(check3.status.success());
        let found3 = PathBuf::from(String::from_utf8_lossy(&check3.stdout).trim());
        assert_eq!(
            fs::canonicalize(&found3).unwrap(),
            fs::canonicalize(&env_lib).unwrap(),
            "expected directory TRAJECTDB_LIB_PATH to resolve {lib_name}"
        );

        // Case 4: Verify `setup.py` exists and is valid Python syntax!
        let syntax_ok = Command::new("python3")
            .args(["-m", "py_compile", "sdk/python/setup.py", "sdk/python/trajectdb.py"])
            .current_dir(&manifest_dir)
            .output()
            .unwrap();
        assert!(
            syntax_ok.status.success(),
            "py_compile failed: {}",
            String::from_utf8_lossy(&syntax_ok.stderr)
        );

        // Clean any __pycache__ produced by py_compile inside sdk/python? (already gitignored)
        let _ = fs::remove_dir_all(&py_work);

        // Case 5: If a real cdylib exists in target/debug or target/release, run real `trajectdb.open(":memory:")`!
        let real_cdylib = [
            manifest_dir.join("target/release").join(lib_name),
            manifest_dir.join("target/debug").join(lib_name),
        ]
        .into_iter()
        .find(|p: &PathBuf| Path::new(p).is_file());
        if let Some(cdylib) = real_cdylib {
            let real_cwd = temp_dir("ome1689_real_embedded");
            let real_site = real_cwd.join("site");
            fs::create_dir_all(real_site.join("_trajectdb_native")).unwrap();
            fs::copy(
                manifest_dir.join("sdk/python/trajectdb.py"),
                real_site.join("trajectdb.py"),
            )
            .unwrap();
            fs::copy(&cdylib, real_site.join("_trajectdb_native").join(lib_name)).unwrap();

            let real_run = Command::new("python3")
                .args([
                    "-c",
                    r#"import trajectdb
with trajectdb.open("./agent_runs.tdb") as db:
    db.ingest_spans([{"trace_id": "0"*31 + "1", "name": "plan_patch", "kind": "LLM", "model": "claude-sonnet-4", "cost_usd": 0.012}])
    rows = db.query("SELECT model, COUNT(*) AS n, SUMKAHAN(cost_usd) AS cost FROM spans GROUP BY model")
    row0 = rows["rows"][0]
    if isinstance(row0, dict):
        assert row0["model"] == "claude-sonnet-4", rows
        assert row0["n"] == 1, rows
    else:
        assert row0[0] == "claude-sonnet-4", rows
        assert row0[1] == 1, rows
    print("PY_EMBEDDED_OK", row0)"#,
                ])
                .env("PYTHONPATH", &real_site)
                .env_remove("TRAJECTDB_LIB_PATH")
                .current_dir(&real_cwd)
                .output()
                .unwrap();
            assert!(
                real_run.status.success(),
                "real embedded Python snippet failed: stdout={} stderr={}",
                String::from_utf8_lossy(&real_run.stdout),
                String::from_utf8_lossy(&real_run.stderr)
            );
            assert!(String::from_utf8_lossy(&real_run.stdout).contains("PY_EMBEDDED_OK"));
            let _ = fs::remove_dir_all(&real_cwd);
        }
    } else {
        // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
        crate::require::require_or_skip(
            crate::require::Capability::Python3,
            "python3 is not on PATH, so the Python SDK library discovery checks did not run",
        );
    }
}
