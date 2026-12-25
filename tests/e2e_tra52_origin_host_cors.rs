use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra52_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn wait_ready(addr: &str, timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let req = format!(
                "GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            );
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                let _ = s.read_to_string(&mut buf);
                if buf.starts_with("HTTP/1.1 200") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    panic!("server at {addr} did not become ready within {:?}", timeout);
}

fn raw_http(
    addr: &str,
    method: &str,
    target: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    s.write_all(req.as_bytes()).unwrap();
    s.flush().unwrap();

    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

fn header_value(head: &str, name_lower: &str) -> Option<String> {
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name_lower)
        {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn verify_no_auth_origin_and_host_defense(mode_label: &str, addr: &str, port: u16) {
    let default_host = format!("127.0.0.1:{port}");

    // 1. Positive control: CREATE TABLE with no Origin and default Host succeeds.
    //    (Note: ACAO header checks are intentionally run AFTER the CSRF exploit assertions so
    //    the pre-fix baseline fails directly on the CSRF exploit, not merely on wildcard ACAO!)
    let (st, ctrl_head, body) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[("Content-Type", "text/plain")],
        "CREATE TABLE csrf_ok (id UInt64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "{mode_label}: control CREATE TABLE failed: {body}");

    // Confirm csrf_ok is listed.
    let (st, _, show_body) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[("Content-Type", "text/plain")],
        "SHOW TABLES",
    );
    assert_eq!(st, 200, "{mode_label}: SHOW TABLES failed: {show_body}");
    assert!(
        show_body.contains("csrf_ok"),
        "{mode_label}: csrf_ok missing from SHOW TABLES: {show_body}"
    );

    // 2. Foreign Origin (`https://evil.example`) via CORS-simple text/plain POST / -> 403, no ACAO, table absent.
    let (st, head, body) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[
            ("Origin", "https://evil.example"),
            ("Content-Type", "text/plain"),
        ],
        "CREATE TABLE csrf_probe (id UInt64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(
        st, 403,
        "{mode_label}: foreign Origin https://evil.example text/plain POST must be 403, got {st} ({body})"
    );
    assert!(
        header_value(&head, "access-control-allow-origin").is_none(),
        "{mode_label}: foreign Origin response must carry no ACAO header, head={head}"
    );

    // 3. Foreign Origin OPTIONS preflight -> 403 (NOT 204), no ACAO.
    let (st, head, _) = raw_http(
        addr,
        "OPTIONS",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "https://evil.example"),
            ("Access-Control-Request-Method", "POST"),
        ],
        "",
    );
    assert_eq!(
        st, 403,
        "{mode_label}: foreign Origin OPTIONS must be rejected with 403, got {st}"
    );
    assert!(
        header_value(&head, "access-control-allow-origin").is_none(),
        "{mode_label}: foreign Origin OPTIONS must not emit ACAO: {head}"
    );

    // 4. Foreign Origin JSON POST /api/v1/query -> 403.
    let (st, head, _) = raw_http(
        addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "https://evil.example"),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"CREATE TABLE csrf_probe_json (id UInt64) ENGINE = MergeTree ORDER BY id"}"#,
    );
    assert_eq!(st, 403, "{mode_label}: foreign Origin JSON POST must be 403");
    assert!(header_value(&head, "access-control-allow-origin").is_none());

    // 5. Foreign Origin DELETE -> 403.
    let (st, head, _) = raw_http(
        addr,
        "DELETE",
        "/api/v1/spans/nonexistent",
        &default_host,
        &[("Origin", "https://evil.example")],
        "",
    );
    assert_eq!(st, 403, "{mode_label}: foreign Origin DELETE must be 403");
    assert!(header_value(&head, "access-control-allow-origin").is_none());

    // 6a. Foreign Origin GET /?query=CREATE+TABLE... -> 403, no state change.
    let (st, head, _) = raw_http(
        addr,
        "GET",
        "/?query=CREATE%20TABLE%20csrf_probe_get%20(id%20UInt64)%20ENGINE%20%3D%20MergeTree%20ORDER%20BY%20id",
        &default_host,
        &[("Origin", "https://evil.example")],
        "",
    );
    assert_eq!(st, 403, "{mode_label}: foreign Origin GET /?query= must be 403");
    assert!(header_value(&head, "access-control-allow-origin").is_none());

    // 6b. No-Origin browser `<img src=".../?query=CREATE TABLE csrf_img...">` CSRF with
    //     `Sec-Fetch-Site: cross-site` & `Sec-Fetch-Mode: no-cors` -> 403, table absent!
    let (st, head, body) = raw_http(
        addr,
        "GET",
        "/?query=CREATE%20TABLE%20csrf_img%20(id%20UInt64)%20ENGINE%20%3D%20MergeTree%20ORDER%20BY%20id",
        &default_host,
        &[
            ("Sec-Fetch-Site", "cross-site"),
            ("Sec-Fetch-Mode", "no-cors"),
        ],
        "",
    );
    assert_eq!(
        st, 403,
        "{mode_label}: no-Origin cross-site GET /?query= must be 403, got {st} ({body})"
    );
    assert!(header_value(&head, "access-control-allow-origin").is_none());

    // 6c. Even bare no-Origin, no-Sec-Fetch-Site `GET /?query=CREATE TABLE ...` is read-only -> 405!
    let (st, _, body) = raw_http(
        addr,
        "GET",
        "/?query=CREATE%20TABLE%20csrf_get_bare%20(id%20UInt64)%20ENGINE%20%3D%20MergeTree%20ORDER%20BY%20id",
        &default_host,
        &[],
        "",
    );
    assert_eq!(
        st, 405,
        "{mode_label}: mutating GET /?query= must be rejected with 405, got {st} ({body})"
    );

    // 6d. Positive control: read-only `GET /?query=SELECT+1` still succeeds (200)!
    let (st, _, body) = raw_http(addr, "GET", "/?query=SELECT%201", &default_host, &[], "");
    assert_eq!(st, 200, "{mode_label}: read-only GET /?query=SELECT 1 must succeed: {body}");

    // 6e. No-Origin mutating POST with `Sec-Fetch-Site: same-site` -> 403!
    let (st, _, body) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[
            ("Sec-Fetch-Site", "same-site"),
            ("Content-Type", "text/plain"),
        ],
        "CREATE TABLE csrf_samesite (id UInt64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(
        st, 403,
        "{mode_label}: no-Origin Sec-Fetch-Site: same-site POST must be 403, got {st} ({body})"
    );

    // 7. Sandboxed `Origin: null` and foreign localhost port -> 403.
    let (st, _, _) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[("Origin", "null"), ("Content-Type", "text/plain")],
        "SELECT 1",
    );
    assert_eq!(st, 403, "{mode_label}: Origin: null must be 403");
    let other_port = if port == 9999 { 9998 } else { 9999 };
    let (st, _, _) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[
            ("Origin", &format!("http://127.0.0.1:{other_port}")),
            ("Content-Type", "text/plain"),
        ],
        "SELECT 1",
    );
    assert_eq!(st, 403, "{mode_label}: different local port Origin must be 403");

    // 8. Foreign Host (`evil.example:8080`, DNS rebinding) without Origin -> exact 403, table absent.
    for bad_host in ["evil.example:8080", "rebind.evil.example"] {
        let (st, head, body) = raw_http(
            addr,
            "POST",
            "/",
            bad_host,
            &[("Content-Type", "text/plain")],
            "CREATE TABLE csrf_probe2 (id UInt64) ENGINE = MergeTree ORDER BY id",
        );
        assert_eq!(
            st, 403,
            "{mode_label}: foreign Host '{bad_host}' must be 403, got {st} ({body})"
        );
        assert!(header_value(&head, "access-control-allow-origin").is_none());
    }

    // Verify none of the CSRF / DNS-rebinding probe tables exist.
    let (st, _, show_body) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[("Content-Type", "text/plain")],
        "SHOW TABLES",
    );
    assert_eq!(st, 200);
    for forbidden in [
        "csrf_probe",
        "csrf_probe2",
        "csrf_probe_json",
        "csrf_probe_get",
        "csrf_img",
        "csrf_get_bare",
        "csrf_samesite",
    ] {
        assert!(
            !show_body.contains(forbidden),
            "{mode_label}: forbidden table '{forbidden}' must be absent, got: {show_body}"
        );
    }

    // Confirm control response emitted NO wildcard or unsolicited ACAO header.
    assert_ne!(
        header_value(&ctrl_head, "access-control-allow-origin").as_deref(),
        Some("*"),
        "{mode_label}: must not emit wildcard ACAO"
    );
    assert!(
        header_value(&ctrl_head, "access-control-allow-origin").is_none(),
        "{mode_label}: must not emit ACAO when no Origin is sent"
    );

    // 9. Same-origin requests (`Origin: http://127.0.0.1:<port>` and `http://localhost:<port>`)
    //    including state-changing DDL (`CREATE TABLE csrf_same` via JSON `/api/v1/query`, matching
    //    the built-in `/ui`) and built-in UI (`GET /ui`) still succeed!
    let (st, head, body) = raw_http(
        addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", &format!("http://127.0.0.1:{port}")),
            ("Content-Type", "application/json"),
        ],
        r#"{"sql":"CREATE TABLE csrf_same (id UInt64) ENGINE = MergeTree ORDER BY id"}"#,
    );
    assert_eq!(st, 200, "{mode_label}: same-origin 127.0.0.1 CREATE TABLE failed: {body}");
    assert_ne!(
        header_value(&head, "access-control-allow-origin").as_deref(),
        Some("*")
    );
    let (st_st, _, body_st) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[("Content-Type", "text/plain")],
        "SHOW TABLES",
    );
    assert_eq!(st_st, 200);
    assert!(
        body_st.contains("csrf_same"),
        "{mode_label}: same-origin CREATE TABLE csrf_same must appear in SHOW TABLES: {body_st}"
    );

    // 9b. Foreign Origin carrying the SAME port (`http://evil.example:<port>`) MUST return 403
    //     even with non-simple `Content-Type: application/json`!
    let (st_fp, head_fp, body_fp) = raw_http(
        addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", &format!("http://evil.example:{port}")),
            ("Content-Type", "application/json"),
        ],
        r#"{"sql":"CREATE TABLE csrf_same_port_evil (id UInt64) ENGINE = MergeTree ORDER BY id"}"#,
    );
    assert_eq!(
        st_fp, 403,
        "{mode_label}: foreign Origin with matching port MUST return 403, got {st_fp}: {body_fp}"
    );
    assert!(header_value(&head_fp, "access-control-allow-origin").is_none());

    // 9c. Mutating `GET /api/v1/query?query=CREATE...`: 405 bare, 403 with foreign Origin or Sec-Fetch-Site: cross-site!
    let get_api_path = "/api/v1/query?query=CREATE%20TABLE%20csrf_get_api%20(id%20UInt64)%20ENGINE%20=%20MergeTree%20ORDER%20BY%20id";
    let (st_ga_bare, _, body_ga_bare) = raw_http(addr, "GET", get_api_path, &default_host, &[], "");
    assert_eq!(
        st_ga_bare, 405,
        "{mode_label}: bare mutating GET /api/v1/query must return 405, got {st_ga_bare}: {body_ga_bare}"
    );
    let (st_ga_orig, _, body_ga_orig) = raw_http(
        addr,
        "GET",
        get_api_path,
        &default_host,
        &[("Origin", "http://evil.example")],
        "",
    );
    assert_eq!(
        st_ga_orig, 403,
        "{mode_label}: foreign-Origin GET /api/v1/query must return 403, got {st_ga_orig}: {body_ga_orig}"
    );
    let (st_ga_sfs, _, body_ga_sfs) = raw_http(
        addr,
        "GET",
        get_api_path,
        &default_host,
        &[("Sec-Fetch-Site", "cross-site")],
        "",
    );
    assert_eq!(
        st_ga_sfs, 403,
        "{mode_label}: cross-site Sec-Fetch-Site GET /api/v1/query must return 403, got {st_ga_sfs}: {body_ga_sfs}"
    );

    let (st, head, body) = raw_http(
        addr,
        "POST",
        "/",
        &format!("localhost:{port}"),
        &[
            ("Origin", &format!("http://localhost:{port}")),
            ("Content-Type", "text/plain"),
        ],
        "SELECT 2",
    );
    assert_eq!(st, 200, "{mode_label}: same-origin localhost failed: {body}");
    assert_ne!(
        header_value(&head, "access-control-allow-origin").as_deref(),
        Some("*")
    );

    // 10. Browser-write rule from the server's own origin: a same-origin `text/plain`
    //     `CREATE TABLE` on `POST /` is refused, and the table is not created, while the same
    //     statement as JSON succeeds (checked in step 9) and a same-origin `text/plain` read
    //     passes (checked above).
    verify_same_origin_text_plain_write_refused(
        mode_label,
        addr,
        &default_host,
        port,
        "csrf_same_text",
        false,
    );
    let (st, _, show_body) = raw_http(
        addr,
        "POST",
        "/",
        &default_host,
        &[("Content-Type", "text/plain")],
        "SHOW TABLES",
    );
    assert_eq!(st, 200, "{mode_label}: SHOW TABLES failed: {show_body}");
    assert!(
        !show_body.contains("csrf_same_text"),
        "{mode_label}: same-origin text/plain CREATE must not create a table: {show_body}"
    );

    let (st, _, ui_body) = raw_http(addr, "GET", "/ui", &default_host, &[], "");
    assert_eq!(st, 200, "{mode_label}: built-in UI GET /ui failed");
    assert!(!ui_body.is_empty());
}

/// A same-origin (`Origin: http://127.0.0.1:<port>`) `text/plain` `CREATE TABLE` on `POST /`
/// carries no proof of intent beyond `Origin`, so it gets `403` from the browser-write rule.
fn verify_same_origin_text_plain_write_refused(
    label: &str,
    addr: &str,
    host: &str,
    port: u16,
    table: &str,
    expect_no_acao: bool,
) {
    let (st, head, body) = raw_http(
        addr,
        "POST",
        "/",
        host,
        &[
            ("Origin", &format!("http://127.0.0.1:{port}")),
            ("Content-Type", "text/plain"),
        ],
        &format!("CREATE TABLE {table} (id UInt64) ENGINE = MergeTree ORDER BY id"),
    );
    assert_eq!(
        st, 403,
        "{label}: same-origin text/plain CREATE TABLE on POST / must be 403, got {st}: {body}"
    );
    assert!(
        body.contains("non-simple Content-Type"),
        "{label}: same-origin text/plain CREATE must be refused by the browser-write rule: {body}"
    );
    // A standalone node in no-auth loopback mode echoes the exact serving same-origin on every
    // validated response, including this 403; a coordinator echoes only allow-listed origins, so
    // `expect_no_acao` is set for it. Either way the value is never `*` and never a foreign origin.
    let own_origin = format!("http://127.0.0.1:{port}");
    let acao = header_value(&head, "access-control-allow-origin");
    if expect_no_acao {
        assert!(acao.is_none(), "{label}: 403 must carry no ACAO, got {acao:?}");
    } else {
        assert!(
            acao.is_none() || acao.as_deref() == Some(own_origin.as_str()),
            "{label}: 403 may carry no ACAO or only the request's own origin {own_origin}, got {acao:?}"
        );
    }
}

#[test]
fn test_tra52_serve_and_quickstart_block_foreign_origin_and_host() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // A. Shipped `trajectdb serve` with no keys on loopback
    {
        let dir = TempDir::new("serve");
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &addr,
                "--workers",
                "4",
            ])
            .env_remove("TRAJECTDB_API_KEYS")
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve");
        let _guard = ChildGuard(child);
        wait_ready(&addr, Duration::from_secs(15));
        verify_no_auth_origin_and_host_defense("serve", &addr, port);
    }

    // B. Shipped `trajectdb quickstart` with no keys on loopback
    {
        let dir = TempDir::new("quickstart");
        let port = free_port();
        let pg_port = free_port();
        let addr = format!("127.0.0.1:{port}");
        let pg_addr = format!("127.0.0.1:{pg_port}");
        let child = Command::new(bin)
            .args([
                "quickstart",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &addr,
                "--pg-bind",
                &pg_addr,
                "--no-seed",
            ])
            .env_remove("TRAJECTDB_API_KEYS")
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb quickstart");
        let _guard = ChildGuard(child);
        wait_ready(&addr, Duration::from_secs(15));
        verify_no_auth_origin_and_host_defense("quickstart", &addr, port);
    }
}

#[test]
fn test_tra52_auth_mode_enforces_origin_and_echoes_only_allowlisted_origins() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = TempDir::new("allowlist");
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let default_host = format!("127.0.0.1:{port}");

    let child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.0.to_str().unwrap(),
            "--bind",
            &addr,
            "--workers",
            "4",
            "--cors-allowed-origins",
            "https://console.example.com,*",
            "--allowed-hosts",
            "proxy.internal",
        ])
        .env("TRAJECTDB_API_KEYS", "admin:secret_key_52")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve with allowlist");
    let _guard = ChildGuard(child);
    wait_ready(&addr, Duration::from_secs(15));

    // Even WITH valid Bearer token, foreign Origin is rejected (403) and '*' in config is ignored!
    let (st, head, _) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "http://evil.example"),
            ("Authorization", "Bearer secret_key_52"),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st, 403, "foreign Origin must be rejected in auth mode too");
    assert!(header_value(&head, "access-control-allow-origin").is_none());

    // Explicitly allow-listed origin gets 204 on OPTIONS and echoes ONLY that exact origin + Vary: Origin.
    let (st, head, _) = raw_http(
        &addr,
        "OPTIONS",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "https://console.example.com"),
            ("Access-Control-Request-Method", "POST"),
        ],
        "",
    );
    assert_eq!(st, 204, "allow-listed OPTIONS must return 204");
    assert_eq!(
        header_value(&head, "access-control-allow-origin").as_deref(),
        Some("https://console.example.com")
    );
    assert_eq!(header_value(&head, "vary").as_deref(), Some("Origin"));

    // Explicitly allow-listed origin succeeds on authenticated POST and echoes exact origin.
    let (st, head, body) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "https://console.example.com"),
            ("Authorization", "Bearer secret_key_52"),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"SELECT 42 AS v"}"#,
    );
    assert_eq!(st, 200, "allow-listed POST failed: {body}");
    assert_eq!(
        header_value(&head, "access-control-allow-origin").as_deref(),
        Some("https://console.example.com")
    );

    // The browser-write rule (docs/interfaces/http-rest-api.md#browser-writes) binds allow-listed
    // origins too: a CORS-simple `text/plain` POST carrying the allow-listed Origin is refused with
    // 403 before authentication (it would otherwise be 401 for missing credentials), and the same
    // request with a non-safelisted `Authorization` header passes the check and runs.
    let (st, _, body) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "https://console.example.com"),
            ("Content-Type", "text/plain"),
        ],
        r#"{"query":"SELECT 43 AS v"}"#,
    );
    assert_eq!(
        st, 403,
        "allow-listed Origin text/plain POST without a custom header must be 403, got {st}: {body}"
    );
    assert!(
        body.contains("non-simple Content-Type"),
        "allow-listed Origin text/plain POST must be refused by the browser-write rule: {body}"
    );
    let (st, _, body) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        &default_host,
        &[
            ("Origin", "https://console.example.com"),
            ("Authorization", "Bearer secret_key_52"),
            ("Content-Type", "text/plain"),
        ],
        r#"{"query":"SELECT 44 AS v"}"#,
    );
    assert_eq!(
        st, 200,
        "allow-listed Origin text/plain POST with Authorization must pass: {body}"
    );

    // Explicitly allowed Host (`proxy.internal`) works, while unconfigured Host is still rejected.
    let (st, _, _) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        "proxy.internal",
        &[
            ("Authorization", "Bearer secret_key_52"),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st, 200, "configured --allowed-hosts entry must be accepted");

    let (st, _, _) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        "rebind.evil.example",
        &[
            ("Authorization", "Bearer secret_key_52"),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st, 403, "unconfigured Host on loopback must be rejected");
}

#[test]
fn test_tra52_studio_proxy_with_origin_succeeds_without_403_regression() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let studio_script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("studio/server.py");
    assert!(
        studio_script.exists(),
        "expected studio/server.py at {}",
        studio_script.display()
    );

    let dir = TempDir::new("studio_proxy");
    let db_port = free_port();
    let studio_port = free_port();
    let db_addr = format!("127.0.0.1:{db_port}");
    let studio_addr = format!("127.0.0.1:{studio_port}");
    let studio_secret = "tra52-studio-test-secret-xyz";

    let db_child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.0.to_str().unwrap(),
            "--bind",
            &db_addr,
            "--workers",
            "2",
            "--scrub-interval-secs",
            "0",
        ])
        .env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");
    let _db_guard = ChildGuard(db_child);
    wait_ready(&db_addr, Duration::from_secs(15));

    let studio_child = Command::new("python3")
        .args([
            studio_script.to_str().unwrap(),
            "--target",
            &format!("http://{db_addr}"),
            "--host",
            "127.0.0.1",
            "--port",
            &studio_port.to_string(),
        ])
        .env("TRAJECTDB_STUDIO_SECRET", studio_secret)
        .env("HOME", dir.0.to_str().unwrap())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn studio/server.py");
    let _studio_guard = ChildGuard(studio_child);

    // Wait for Studio listener to accept HTTP requests.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut studio_up = false;
    while Instant::now() < deadline {
        if let Ok(s) = TcpStream::connect(&studio_addr) {
            drop(s);
            studio_up = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    assert!(studio_up, "studio/server.py did not start on {studio_addr}");

    // Send POST /proxy/api/v1/query bearing browser `Origin: http://127.0.0.1:<studio_port>`
    // (different port from `trajectdb serve`!): Studio strips `Origin` via its strict header
    // allowlist, so `trajectdb serve` returns 200 with zero 403 regression!
    let (st, _, body) = raw_http(
        &studio_addr,
        "POST",
        "/proxy/api/v1/query",
        &studio_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{studio_port}")),
            ("X-Studio-Secret", studio_secret),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"SELECT 1 AS ok"}"#,
    );
    assert_eq!(
        st, 200,
        "Studio /proxy/api/v1/query with Origin: http://127.0.0.1:{studio_port} must return 200 (no 403 regression), got {st}: {body}"
    );
    assert!(
        body.contains("1"),
        "expected SELECT 1 result from Studio proxy, got: {body}"
    );
}

#[test]
fn test_tra52_coordinator_enforces_origin_and_loopback_host() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = TempDir::new("coord_origin_host");
    let shard_port = free_port();
    let shard_addr = format!("127.0.0.1:{shard_port}");
    let coord_port = free_port();
    let coord_addr = format!("127.0.0.1:{coord_port}");

    let shard_child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.0.to_str().unwrap(),
            "--bind",
            &shard_addr,
            "--workers",
            "2",
        ])
        .env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shard serve");
    let _shard_guard = ChildGuard(shard_child);
    wait_ready(&shard_addr, Duration::from_secs(15));

    let coord_child = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--shards",
            &format!("0=http://{shard_addr}"),
            "--workers",
            "4",
        ])
        .env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    let _coord_guard = ChildGuard(coord_child);
    wait_ready(&coord_addr, Duration::from_secs(15));

    // Foreign Origin -> 403, no ACAO
    let (st_orig, head_orig, body_orig) = raw_http(
        &coord_addr,
        "POST",
        "/",
        &coord_addr,
        &[("Origin", "http://evil.example"), ("Content-Type", "text/plain")],
        "CREATE TABLE coord_csrf (id UInt64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st_orig, 403, "coordinator foreign Origin must be 403: {body_orig}");
    assert!(header_value(&head_orig, "access-control-allow-origin").is_none());

    // Foreign Host on loopback coordinator -> 403
    let (st_host, _, body_host) = raw_http(
        &coord_addr,
        "POST",
        "/",
        "rebind.evil.example",
        &[("Content-Type", "text/plain")],
        "SELECT 1",
    );
    assert_eq!(st_host, 403, "coordinator foreign Host must be 403: {body_host}");

    // Foreign OPTIONS -> 403
    let (st_opt, _, _) = raw_http(
        &coord_addr,
        "OPTIONS",
        "/api/v1/query",
        &coord_addr,
        &[("Origin", "http://evil.example")],
        "",
    );
    assert_eq!(st_opt, 403, "coordinator foreign OPTIONS must be 403");

    // Same-origin POST -> 200
    let (st_ok, head_ok, body_ok) = raw_http(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &coord_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{coord_port}")),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st_ok, 200, "coordinator same-origin POST failed: {body_ok}");
    assert_ne!(
        header_value(&head_ok, "access-control-allow-origin").as_deref(),
        Some("*")
    );

    // The coordinator applies the standalone browser-write rule: a same-origin `text/plain`
    // `CREATE TABLE` on `POST /` gets 403 and reaches no shard.
    verify_same_origin_text_plain_write_refused(
        "coordinator",
        &coord_addr,
        &coord_addr,
        coord_port,
        "coord_same_text",
        true,
    );
    let (st_show, _, show_body) = raw_http(
        &shard_addr,
        "POST",
        "/",
        &shard_addr,
        &[("Content-Type", "text/plain")],
        "SHOW TABLES",
    );
    assert_eq!(st_show, 200, "shard SHOW TABLES failed: {show_body}");
    assert!(
        !show_body.contains("coord_same_text"),
        "coordinator same-origin text/plain CREATE must not reach a shard: {show_body}"
    );

    // A same-origin `text/plain` read-only statement on `POST /` passes the rule.
    let (st_sel, _, body_sel) = raw_http(
        &coord_addr,
        "POST",
        "/",
        &coord_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{coord_port}")),
            ("Content-Type", "text/plain"),
        ],
        "SELECT 1",
    );
    assert_eq!(
        st_sel, 200,
        "coordinator same-origin text/plain SELECT on POST / must pass: {body_sel}"
    );

    // The same write with a non-simple `Content-Type` or a custom header is not refused by the rule.
    let (st_json, _, body_json) = raw_http(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &coord_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{coord_port}")),
            ("Content-Type", "application/json"),
        ],
        r#"{"query":"CREATE TABLE coord_same_json (id UInt64) ENGINE = MergeTree ORDER BY id"}"#,
    );
    assert!(
        !body_json.contains("non-simple Content-Type"),
        "coordinator same-origin JSON CREATE must not be refused by the browser-write rule, got {st_json}: {body_json}"
    );
    assert_eq!(
        st_json, 200,
        "coordinator same-origin JSON CREATE must succeed, got {st_json}: {body_json}"
    );
    let (st_show_json, _, show_json_body) = raw_http(
        &shard_addr,
        "POST",
        "/",
        &shard_addr,
        &[("Content-Type", "text/plain")],
        "SHOW TABLES",
    );
    assert_eq!(st_show_json, 200, "shard SHOW TABLES failed: {show_json_body}");
    assert!(
        show_json_body.contains("coord_same_json"),
        "coordinator same-origin JSON CREATE must reach the shard: {show_json_body}"
    );
    let (st_xrw, _, body_xrw) = raw_http(
        &coord_addr,
        "POST",
        "/",
        &coord_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{coord_port}")),
            ("Content-Type", "text/plain"),
            ("X-Requested-With", "XMLHttpRequest"),
        ],
        "CREATE TABLE coord_same_xrw (id UInt64) ENGINE = MergeTree ORDER BY id",
    );
    assert!(
        !body_xrw.contains("non-simple Content-Type"),
        "coordinator same-origin write with X-Requested-With must not be refused by the browser-write rule, got {st_xrw}: {body_xrw}"
    );

    // `Sec-Fetch-Mode: no-cors` on a state-changing request is refused with or without `Origin`.
    let (st_nc, _, body_nc) = raw_http(
        &coord_addr,
        "POST",
        "/",
        &coord_addr,
        &[("Sec-Fetch-Mode", "no-cors"), ("Content-Type", "text/plain")],
        "CREATE TABLE coord_no_cors (id UInt64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(
        st_nc, 403,
        "coordinator no-cors state-changing request must be 403, got {st_nc}: {body_nc}"
    );
}

#[test]
fn browser_sql_needs_login_before_parse() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = TempDir::new("browser_sql_login_first");
    let mut big_write = String::from("CREATE TABLE t_unauth (");
    big_write.push_str(&",".repeat(1024 * 1024));
    big_write.push(')');

    // 1. Standalone node with API key configured: matching Origin + `text/plain` + no credentials
    //    on `POST /` must fail authentication (401) before any read-only SQL body parse (not 403).
    let shard_port = free_port();
    let shard_addr = format!("127.0.0.1:{shard_port}");
    let shard_child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.0.join("shard").to_str().unwrap(),
            "--bind",
            &shard_addr,
            "--workers",
            "2",
        ])
        .env("TRAJECTDB_API_KEYS", "admin:secret_login_first")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn auth shard");
    let _shard_guard = ChildGuard(shard_child);
    wait_ready(&shard_addr, Duration::from_secs(15));

    let (st_standalone, _, body_standalone) = raw_http(
        &shard_addr,
        "POST",
        "/",
        &shard_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{shard_port}")),
            ("Content-Type", "text/plain"),
        ],
        &big_write,
    );
    assert_eq!(
        st_standalone, 401,
        "standalone same-origin text/plain POST / without credentials must return 401 before SQL parse, got {st_standalone}: {body_standalone}"
    );

    // Foreign Origin still returns 403 before authentication.
    let (st_foreign, _, body_foreign) = raw_http(
        &shard_addr,
        "POST",
        "/",
        &shard_addr,
        &[
            ("Origin", "https://foreign.example"),
            ("Content-Type", "text/plain"),
        ],
        "SELECT 1",
    );
    assert_eq!(
        st_foreign, 403,
        "foreign Origin must still return 403 before login, got {st_foreign}: {body_foreign}"
    );

    // 2. API-key-only coordinator: matching Origin + `text/plain` + no credentials on `POST /` -> 401.
    let key_coord_port = free_port();
    let key_coord_addr = format!("127.0.0.1:{key_coord_port}");
    let key_coord_child = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &key_coord_addr,
            "--shards",
            &format!("0=http://{shard_addr}"),
            "--workers",
            "2",
        ])
        .env("TRAJECTDB_API_KEYS", "admin:secret_login_first")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn key-only coordinator");
    let _key_coord_guard = ChildGuard(key_coord_child);
    wait_ready(&key_coord_addr, Duration::from_secs(15));

    let (st_key_coord, _, body_key_coord) = raw_http(
        &key_coord_addr,
        "POST",
        "/",
        &key_coord_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{key_coord_port}")),
            ("Content-Type", "text/plain"),
        ],
        &big_write,
    );
    assert_eq!(
        st_key_coord, 401,
        "key-only coordinator same-origin text/plain POST / without credentials must return 401, got {st_key_coord}: {body_key_coord}"
    );

    // 3. OIDC-only coordinator: matching Origin + `text/plain` + no credentials on `POST /` -> 401.
    let jwks_path = dir.0.join("oidc_jwks.json");
    std::fs::write(
        &jwks_path,
        r#"{"keys":[{"kty":"oct","kid":"test-oct","k":"YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY"}]}"#,
    )
    .expect("write static JWKS");
    let oidc_coord_port = free_port();
    let oidc_coord_addr = format!("127.0.0.1:{oidc_coord_port}");
    let oidc_coord_child = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &oidc_coord_addr,
            "--shards",
            &format!("0=http://{shard_addr}"),
            "--workers",
            "2",
            "--oidc-issuer",
            "https://idp.example.test",
            "--oidc-audience",
            "trajectdb-test",
            "--oidc-jwks-file",
            jwks_path.to_str().unwrap(),
        ])
        .env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn OIDC-only coordinator");
    let _oidc_coord_guard = ChildGuard(oidc_coord_child);
    wait_ready(&oidc_coord_addr, Duration::from_secs(15));

    let (st_oidc_coord, _, body_oidc_coord) = raw_http(
        &oidc_coord_addr,
        "POST",
        "/",
        &oidc_coord_addr,
        &[
            ("Origin", &format!("http://127.0.0.1:{oidc_coord_port}")),
            ("Content-Type", "text/plain"),
        ],
        &big_write,
    );
    assert_eq!(
        st_oidc_coord, 401,
        "OIDC-only coordinator same-origin text/plain POST / without credentials must return 401, got {st_oidc_coord}: {body_oidc_coord}"
    );
}
