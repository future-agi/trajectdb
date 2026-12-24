use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::storage::scrubber::scrub_directory;

static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tdb_qa1210_{label}_{}_{}",
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn raw_http_full(
    addr: &str,
    method: &str,
    target: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("HTTP status code");
    let body_str = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, head, body_str)
}

fn raw_http(
    addr: &str,
    method: &str,
    target: &str,
    host: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let (st, _head, body) = raw_http_full(addr, method, target, host, extra_headers, body);
    (st, body)
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then_some(v.trim())
    })
}

#[test]
fn test_loopback_cross_site_csrf_and_get_readonly_protection() {
    let dir = temp_dir("csrf");
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    // Default copy_allowed_dir must stay confined to <data>/exports!
    assert_eq!(
        db.copy_allowed_dir().unwrap(),
        dir.join("exports"),
        "default copy_allowed_dir must be <data>/exports"
    );
    db.query("CREATE TABLE csrf_victim (id Int64, msg String) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("INSERT INTO csrf_victim (id, msg) VALUES (1, 'keep-me')")
        .unwrap();

    let server =
        spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = server.addr.to_string();
    let serving_origin = format!("http://{addr}");

    // 1. Simple GET DDL/DML must be rejected with 405 on BOTH `/?query=` AND `/api/v1/query?query=`
    let (st, _) = raw_http(
        &addr,
        "GET",
        "/?query=DROP%20TABLE%20csrf_victim",
        &addr,
        &[],
        "",
    );
    assert_eq!(st, 405, "GET /?query=DROP TABLE must be rejected as read-only");

    let (st, _) = raw_http(
        &addr,
        "GET",
        "/api/v1/query?query=DROP%20TABLE%20csrf_victim",
        &addr,
        &[],
        "",
    );
    assert_eq!(st, 405, "GET /api/v1/query?query=DROP TABLE must be rejected as read-only");

    let (st, _) = raw_http(
        &addr,
        "GET",
        "/?query=INSERT%20INTO%20csrf_victim%20VALUES%20(99,%20'bad')",
        &addr,
        &[],
        "",
    );
    assert_eq!(st, 405, "GET INSERT DML must be rejected as read-only");

    // 2. Multi-statement GET `SELECT 1; DROP TABLE` must also be rejected with 405
    let (st, _) = raw_http(
        &addr,
        "GET",
        "/?query=SELECT%201%3B%20DROP%20TABLE%20csrf_victim",
        &addr,
        &[],
        "",
    );
    assert_eq!(st, 405, "multi-statement GET must be rejected");

    // 3. Cross-site GET `SELECT` with `Sec-Fetch-Site: cross-site` or `same-site` (distinct port) -> 403, NO ACAO
    for sfs in ["cross-site", "same-site"] {
        let (st, head, _) = raw_http_full(
            &addr,
            "GET",
            "/?query=SELECT%20count()%20FROM%20csrf_victim",
            &addr,
            &[("Sec-Fetch-Site", sfs)],
            "",
        );
        assert_eq!(st, 403, "GET SQL with Sec-Fetch-Site: {sfs} must be blocked");
        assert!(
            header_value(&head, "Access-Control-Allow-Origin").is_none(),
            "blocked GET must not emit ACAO: {head}"
        );
    }

    // 4. Unrelated loopback origins (`http://localhost:8000`, `http://127.0.0.1:8000`,
    //    `http://localhost:3000`) MUST NOT read data, MUST NOT receive ACAO, and MUST NOT mutate!
    for bad_origin in [
        "http://localhost:8000",
        "http://127.0.0.1:8000",
        "http://localhost:3000",
        "http://10.20.0.123:8000",
        "https://evil.example",
        "null",
    ] {
        // 4a. Read via ClickHouse HTTP GET -> 403, no ACAO
        let (st, head, _) = raw_http_full(
            &addr,
            "GET",
            "/?query=SELECT%20count()%20FROM%20csrf_victim",
            &addr,
            &[("Origin", bad_origin)],
            "",
        );
        assert_eq!(st, 403, "GET SQL from disallowed origin '{bad_origin}' must be 403");
        assert!(
            header_value(&head, "Access-Control-Allow-Origin").is_none(),
            "disallowed origin '{bad_origin}' MUST NOT receive ACAO: {head}"
        );

        // 4b. Read via REST `/api/v1/stats` -> 403, no ACAO
        let (st, head, _) = raw_http_full(
            &addr,
            "GET",
            "/api/v1/stats",
            &addr,
            &[("Origin", bad_origin)],
            "",
        );
        assert_eq!(st, 403, "GET /api/v1/stats from disallowed origin '{bad_origin}' must be 403");
        assert!(
            header_value(&head, "Access-Control-Allow-Origin").is_none(),
            "disallowed origin '{bad_origin}' MUST NOT receive ACAO on /api/v1/stats: {head}"
        );

        // 4c. Preflight OPTIONS -> 403, no ACAO
        let (st, head, _) = raw_http_full(
            &addr,
            "OPTIONS",
            "/api/v1/query",
            &addr,
            &[("Origin", bad_origin)],
            "",
        );
        assert_eq!(st, 403, "OPTIONS preflight from disallowed origin '{bad_origin}' must be 403");
        assert!(
            header_value(&head, "Access-Control-Allow-Origin").is_none(),
            "disallowed OPTIONS preflight '{bad_origin}' MUST NOT receive ACAO: {head}"
        );

        // 4d. Simple POST INSERT (`text/plain`, `no-cors`) -> 403, no ACAO
        let (st, head, _) = raw_http_full(
            &addr,
            "POST",
            "/?query=INSERT%20INTO%20csrf_victim%20FORMAT%20JSONEachRow",
            &addr,
            &[
                ("Origin", bad_origin),
                ("Sec-Fetch-Mode", "no-cors"),
                ("Content-Type", "text/plain"),
            ],
            "{\"id\":2,\"msg\":\"pwned\"}\n",
        );
        assert_eq!(st, 403, "POST INSERT from disallowed origin '{bad_origin}' must be 403");
        assert!(header_value(&head, "Access-Control-Allow-Origin").is_none());

        // 4e. JSON POST DROP TABLE -> 403, no ACAO
        let (st, head, _) = raw_http_full(
            &addr,
            "POST",
            "/api/v1/query",
            &addr,
            &[
                ("Origin", bad_origin),
                ("Content-Type", "application/json"),
            ],
            "{\"query\":\"DROP TABLE csrf_victim\"}",
        );
        assert_eq!(st, 403, "JSON POST DROP from disallowed origin '{bad_origin}' must be 403");
        assert!(header_value(&head, "Access-Control-Allow-Origin").is_none());

        // 4f. Admin backup POST -> 403, no ACAO
        let evil_bk = dir.join("evil-backup-should-not-exist");
        let (st, head, _) = raw_http_full(
            &addr,
            "POST",
            "/api/v1/admin/backup",
            &addr,
            &[
                ("Origin", bad_origin),
                ("Content-Type", "text/plain"),
            ],
            &format!("{{\"out\":\"{}\"}}", evil_bk.display()),
        );
        assert_eq!(st, 403, "admin backup POST from '{bad_origin}' must be 403");
        assert!(header_value(&head, "Access-Control-Allow-Origin").is_none());
        assert!(!evil_bk.exists(), "blocked backup path must not be created");
    }

    // 5. Same-origin simple POST (`text/plain` or `no-cors` without custom header) -> 403!
    let (st, _) = raw_http(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20csrf_victim%20FORMAT%20JSONEachRow",
        &addr,
        &[
            ("Origin", &serving_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "text/plain"),
        ],
        "{\"id\":9,\"msg\":\"simple-write\"}\n",
    );
    assert_eq!(
        st, 403,
        "browser-Origin simple text/plain write without custom header must be rejected"
    );

    let (st, _) = raw_http(
        &addr,
        "POST",
        "/api/v1/query",
        &addr,
        &[
            ("Origin", &serving_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Mode", "no-cors"),
            ("Content-Type", "application/json"),
        ],
        "{\"query\":\"SELECT 1\"}",
    );
    assert_eq!(st, 403, "Sec-Fetch-Mode: no-cors write must be rejected");

    // 6. DNS-rebinding foreign Host header on reads, UI, writes, and OPTIONS -> 403
    for (method, target) in [
        ("GET", "/?query=SELECT%20count()%20FROM%20csrf_victim"),
        ("GET", "/api/v1/stats"),
        ("GET", "/"),
        ("POST", "/?query=DROP%20TABLE%20csrf_victim"),
        ("OPTIONS", "/api/v1/query"),
    ] {
        let (st, _) = raw_http(&addr, method, target, "attacker.example:4318", &[], "");
        assert_eq!(
            st, 403,
            "foreign Host header on {method} {target} must be rejected with 403"
        );
    }

    // 7. Legitimate curl/SDK/CLI loopback requests (NO Origin header) succeed cleanly!
    let (st, head, body) = raw_http_full(
        &addr,
        "GET",
        "/?query=SELECT%20count()%20FROM%20csrf_victim",
        &addr,
        &[],
        "",
    );
    assert_eq!(st, 200, "legitimate loopback GET SELECT must succeed: {body}");
    assert_eq!(body.trim(), "1", "victim table must still hold only its 1 original row");
    assert!(header_value(&head, "Access-Control-Allow-Origin").is_none());

    let (st, body) = raw_http(
        &addr,
        "POST",
        "/?query=INSERT%20INTO%20csrf_victim%20FORMAT%20JSONEachRow",
        &addr,
        &[("Content-Type", "text/plain")],
        "{\"id\":2,\"msg\":\"legit-sdk\"}\n",
    );
    assert_eq!(st, 200, "legitimate non-browser curl/SDK text/plain POST must succeed: {body}");

    // 8. Legitimate same-origin Observatory UI JSON POST succeeds (`200`)!
    let (st, head, body) = raw_http_full(
        &addr,
        "POST",
        "/api/v1/query",
        &addr,
        &[
            ("Origin", &serving_origin),
            ("Sec-Fetch-Site", "same-origin"),
            ("Content-Type", "application/json"),
        ],
        "{\"query\":\"SELECT count() AS n FROM csrf_victim\"}",
    );
    assert_eq!(st, 200, "same-origin JSON POST must succeed: {body}");
    assert_eq!(
        header_value(&head, "Access-Control-Allow-Origin"),
        Some(serving_origin.as_str())
    );
    assert!(body.contains("2"), "expected 2 rows after legit SDK insert: {body}");

    drop(server);

    // 9. Explicit `--cors-allow-origin` allowlist permits ONLY allowlisted origins (still rejects localhost:8000!)
    let allow_cfg = HttpServerConfig::new("127.0.0.1:0")
        .with_cors_allow_origins(vec!["http://localhost:3000".into()]);
    let allow_srv = spawn_server_with_config(db.clone(), allow_cfg).unwrap();
    let allow_addr = allow_srv.addr.to_string();

    // 9a. Allowlisted origin OPTIONS preflight -> 204 with exact ACAO
    let (st, head, _) = raw_http_full(
        &allow_addr,
        "OPTIONS",
        "/api/v1/query",
        &allow_addr,
        &[("Origin", "http://localhost:3000")],
        "",
    );
    assert_eq!(st, 204, "allowlisted OPTIONS preflight must return 204");
    assert_eq!(
        header_value(&head, "Access-Control-Allow-Origin"),
        Some("http://localhost:3000")
    );
    assert_eq!(header_value(&head, "Vary"), Some("Origin"));

    // 9b. Allowlisted origin GET SELECT -> 200 with exact ACAO
    let (st, head, body) = raw_http_full(
        &allow_addr,
        "GET",
        "/?query=SELECT%20msg%20FROM%20csrf_victim%20WHERE%20id=1",
        &allow_addr,
        &[
            ("Origin", "http://localhost:3000"),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        "",
    );
    assert_eq!(st, 200, "allowlisted origin GET SELECT must succeed: {body}");
    assert_eq!(body.trim(), "keep-me");
    assert_eq!(
        header_value(&head, "Access-Control-Allow-Origin"),
        Some("http://localhost:3000")
    );

    // 9c. Allowlisted origin non-simple JSON POST -> 200 with exact ACAO
    let (st, head, body) = raw_http_full(
        &allow_addr,
        "POST",
        "/api/v1/query",
        &allow_addr,
        &[
            ("Origin", "http://localhost:3000"),
            ("Sec-Fetch-Site", "cross-site"),
            ("Content-Type", "application/json"),
        ],
        "{\"query\":\"SELECT count() AS c FROM csrf_victim\"}",
    );
    assert_eq!(st, 200, "allowlisted origin JSON POST must succeed: {body}");
    assert_eq!(
        header_value(&head, "Access-Control-Allow-Origin"),
        Some("http://localhost:3000")
    );

    // 9d. Allowlisted origin text/plain POST WITH custom header -> 200; WITHOUT custom header -> 403!
    let (st, _) = raw_http(
        &allow_addr,
        "POST",
        "/?query=INSERT%20INTO%20csrf_victim%20FORMAT%20JSONEachRow",
        &allow_addr,
        &[
            ("Origin", "http://localhost:3000"),
            ("Content-Type", "text/plain"),
        ],
        "{\"id\":3,\"msg\":\"no-header\"}\n",
    );
    assert_eq!(st, 403, "allowlisted origin simple text/plain write without custom header must be 403");

    let (st, head, body) = raw_http_full(
        &allow_addr,
        "POST",
        "/?query=INSERT%20INTO%20csrf_victim%20FORMAT%20JSONEachRow",
        &allow_addr,
        &[
            ("Origin", "http://localhost:3000"),
            ("Content-Type", "text/plain"),
            ("X-Requested-With", "TrajectDB-WebApp"),
        ],
        "{\"id\":3,\"msg\":\"allowlisted-write\"}\n",
    );
    assert_eq!(st, 200, "allowlisted origin write with custom header must succeed: {body}");
    assert_eq!(
        header_value(&head, "Access-Control-Allow-Origin"),
        Some("http://localhost:3000")
    );

    // 9e. Unlisted localhost:8000 is STILL rejected with 403 and NO ACAO even when localhost:3000 is allowlisted!
    let (st, head, _) = raw_http_full(
        &allow_addr,
        "GET",
        "/?query=SELECT%20count()%20FROM%20csrf_victim",
        &allow_addr,
        &[("Origin", "http://localhost:8000")],
        "",
    );
    assert_eq!(st, 403, "unlisted http://localhost:8000 must still be 403");
    assert!(header_value(&head, "Access-Control-Allow-Origin").is_none());

    // 10. CLI `--cors-allow-origin` help parity & wildcard rejection
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let help_out = Command::new(bin)
        .args(["serve", "--help"])
        .output()
        .expect("run trajectdb serve --help");
    assert!(help_out.status.success());
    assert!(
        String::from_utf8_lossy(&help_out.stdout).contains("--cors-allow-origin"),
        "serve --help must document --cors-allow-origin"
    );

    let wild_out = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--cors-allow-origin",
            "*",
        ])
        .output()
        .expect("run trajectdb serve --cors-allow-origin *");
    assert!(!wild_out.status.success(), "wildcard --cors-allow-origin '*' must fail");
    assert!(
        String::from_utf8_lossy(&wild_out.stderr).contains("wildcard"),
        "expected wildcard rejection error, got: {}",
        String::from_utf8_lossy(&wild_out.stderr)
    );

    drop(allow_srv);
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_corrupted_ctseg_segment_fails_queries_integrity_compliance_and_scrub() {
    let dir = temp_dir("ctseg_tamper");
    {
        let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
        db.query("CREATE TABLE ledger (id Int64, amount Float64) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        db.query("INSERT INTO ledger (id, amount) VALUES (1, 1.5), (2, 2.5), (3, 3.5)")
            .unwrap();
        db.flush().unwrap();
        db.custom_tables().flush_all().unwrap();

        let res = db.query("SELECT SUM(amount) FROM ledger").unwrap();
        assert_eq!(res.rows.len(), 1);
        assert!(db.verify_integrity().unwrap().is_healthy());
        assert!(db.verify_compliance().is_ok());
    }

    let seg_path = dir
        .join("custom_tables")
        .join("ledger")
        .join("seg_000001.ctseg");
    assert!(seg_path.exists(), "expected flushed seg_000001.ctseg");

    // Flip a byte in the middle of seg_000001.ctseg (exact qa-1210 tamper scenario!)
    let mut bytes = fs::read(&seg_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    fs::write(&seg_path, &bytes).unwrap();

    // 1. Offline scrub BEFORE reopen MUST detect corruption
    let pre_scrub = scrub_directory(&dir);
    assert!(
        !pre_scrub.is_healthy(),
        "offline scrub must detect corrupted .ctseg before restart"
    );

    // 2. Reopen DB: `the engine fails closed on `TrajectDb::open` with `DbError::Corruption`
    //    without silently quarantining the tampered `.ctseg` file!
    let open_err = match TrajectDb::open(DbConfig::new(&dir)) {
        Ok(_) => panic!("TrajectDb::open must fail closed on tampered .ctseg segment"),
        Err(e) => e,
    };
    assert!(
        matches!(open_err, DbError::Corruption(_)),
        "expected DbError::Corruption on reopen, got {open_err:?}"
    );
    assert!(
        seg_path.exists(),
        "fail-closed reopen must not silently rename/quarantine seg_000001.ctseg"
    );

    let post_scrub = scrub_directory(&dir);
    assert!(
        !post_scrub.is_healthy(),
        "offline scrub must still detect corruption after fail-closed reopen attempt"
    );

    // 3. Also verify that if a table has a pre-existing quarantined `.corrupt.` artifact on disk,
    //    SELECT / COUNT / verify_integrity / verify_compliance ALL fail loudly (never silently 0/NULL)!
    let dir2 = temp_dir("ctseg_quarantine_surface");
    {
        let db = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
        db.query("CREATE TABLE ledger (id Int64, amount Float64) ENGINE = MergeTree() ORDER BY id")
            .unwrap();
        db.query("INSERT INTO ledger (id, amount) VALUES (1, 1.5), (2, 2.5), (3, 3.5)")
            .unwrap();
        db.flush().unwrap();
        db.custom_tables().flush_all().unwrap();
    }
    let marker = dir2
        .join("custom_tables")
        .join("ledger")
        .join("seg_000001.ctseg.corrupt.12345");
    fs::write(&marker, b"prior-corrupt-artifact").unwrap();
    let db2 = TrajectDb::open(DbConfig::new(&dir2)).unwrap();
    for sql in [
        "SELECT SUM(amount) FROM ledger",
        "SELECT COUNT(*) FROM ledger",
        "SELECT id, amount FROM ledger",
    ] {
        let err = db2
            .query(sql)
            .expect_err(&format!("query `{sql}` must return Corruption, not 0/NULL"));
        assert!(
            matches!(err, DbError::Corruption(_)),
            "expected DbError::Corruption for `{sql}`, got {err:?}"
        );
    }
    let integrity = db2.verify_integrity().unwrap();
    assert!(
        !integrity.is_healthy(),
        "VERIFY INTEGRITY must report healthy=false on quarantined .ctseg (got {integrity:?})"
    );
    assert!(
        !integrity.corruptions_found.is_empty(),
        "VERIFY INTEGRITY must report >= 1 corruption"
    );
    let comp_err = db2
        .verify_compliance()
        .expect_err("VERIFY COMPLIANCE must refuse to attest over tampered custom table");
    assert!(
        matches!(comp_err, DbError::Corruption(_)),
        "expected DbError::Corruption from verify_compliance, got {comp_err:?}"
    );
    drop(db2);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_nvme_cache_gb_flag_parity() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // 1. Both `reader --help` and `serve --help` document `--nvme-cache-gb`
    for sub in ["reader", "serve"] {
        let out = Command::new(bin)
            .args([sub, "--help"])
            .output()
            .expect("run trajectdb --help");
        assert!(out.status.success(), "{sub} --help exited non-zero");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("--nvme-cache-gb"),
            "{sub} --help must document --nvme-cache-gb"
        );
    }

    // 2. `trajectdb reader --nvme-cache-gb 16` must NOT fail with `unknown flag`
    //    (omit --object-store-dir so it exits cleanly right after arg parsing!)
    let out = Command::new(bin)
        .args(["reader", "--nvme-cache-gb", "16"])
        .output()
        .expect("run trajectdb reader --nvme-cache-gb 16");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("unknown flag"),
        "reader must accept --nvme-cache-gb 16 without unknown flag error, got stderr: {stderr}"
    );

    // 3. Invalid `--nvme-cache-gb 0` must return a clear validation error, not `unknown flag`
    let obj_dir = temp_dir("nvme_cli_obj");
    let out_zero = Command::new(bin)
        .args([
            "reader",
            "--object-store-dir",
            obj_dir.to_str().unwrap(),
            "--nvme-cache-gb",
            "0",
        ])
        .output()
        .expect("run trajectdb reader --nvme-cache-gb 0");
    let _ = fs::remove_dir_all(&obj_dir);
    assert!(!out_zero.status.success());
    let stderr_zero = String::from_utf8_lossy(&out_zero.stderr);
    assert!(
        stderr_zero.contains("--nvme-cache-gb must be greater than 0"),
        "expected validation error for --nvme-cache-gb 0, got: {stderr_zero}"
    );
}

#[test]
fn default_auth_off_server_refuses_admin_backup_fail_closed() {
    let dir = temp_dir("ome1829_admin_backup_auth");
    let db = TrajectDb::open_path(&dir).expect("open db");
    let srv =
        spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).expect("spawn server");
    let addr = srv.addr.clone();

    // 1. Default auth-off server: no credentials -> 401, writes nothing
    let (st, body) = raw_http(
        &addr,
        "POST",
        "/api/v1/admin/backup",
        &addr,
        &[("Content-Type", "application/json")],
        r#"{"out":"noauth-inside"}"#,
    );
    assert_eq!(st, 401, "auth-off admin backup without creds must return 401, got: {body}");
    assert!(!dir.join("backups").join("noauth-inside").exists());

    // 2. Bogus Bearer and X-API-Key headers on auth-off server -> 401, writes nothing
    for hdr in [("Authorization", "Bearer bogus"), ("X-API-Key", "bogus")] {
        let (st, body) = raw_http(
            &addr,
            "POST",
            "/api/v1/admin/backup",
            &addr,
            &[("Content-Type", "application/json"), hdr],
            r#"{"out":"bogus-inside"}"#,
        );
        assert_eq!(st, 401, "auth-off admin backup with bogus {hdr:?} must return 401, got: {body}");
    }
    assert!(!dir.join("backups").join("bogus-inside").exists());

    // 3. Cross-site Origin still gets 403
    let (st, body) = raw_http(
        &addr,
        "POST",
        "/api/v1/admin/backup",
        &addr,
        &[
            ("Origin", "https://evil.example"),
            ("Content-Type", "application/json"),
        ],
        r#"{"out":"csrf-inside"}"#,
    );
    assert_eq!(st, 403, "cross-site Origin must still return 403, got: {body}");
    assert!(!dir.join("backups").join("csrf-inside").exists());

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_backup_url_rejects_relative_path_and_verify_names_abs_path() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let client_dir = temp_dir("ome1830_client_cwd");
    let server_dir = temp_dir("ome1830_server_data");
    let restored_dir = temp_dir("ome1830_restored");

    // 0. `trajectdb backup --help` documents server-side <data_dir>/backups/<NAME> semantics
    let out_help = Command::new(bin)
        .args(["backup", "--help"])
        .output()
        .expect("run trajectdb backup --help");
    assert!(out_help.status.success());
    let help_stdout = String::from_utf8_lossy(&out_help.stdout);
    assert!(
        help_stdout.contains("<data_dir>/backups/<NAME>")
            && help_stdout.contains("plain backup name"),
        "backup --help must explain server-side <data_dir>/backups/<NAME> rule, got: {help_stdout}"
    );

    // 1. `backup --url ... --out ./trajectdb_backup` from another cwd MUST fail cleanly naming the rule
    let out = Command::new(bin)
        .current_dir(&client_dir)
        .args([
            "backup",
            "--url",
            "http://127.0.0.1:1",
            "--out",
            "./trajectdb_backup",
        ])
        .output()
        .expect("run trajectdb backup --url --out ./trajectdb_backup");
    assert!(!out.status.success(), "relative --out in --url mode must exit non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("<data_dir>/backups/<name>") && stderr.contains("plain backup name"),
        "expected clear server-side backup path rule, got: {stderr}"
    );

    // 2. `verify-backup --backup ./trajectdb_backup` MUST name the absolute path checked + hint
    let out_v = Command::new(bin)
        .current_dir(&client_dir)
        .args(["verify-backup", "--backup", "./trajectdb_backup"])
        .output()
        .expect("run trajectdb verify-backup --backup ./trajectdb_backup");
    assert!(!out_v.status.success());
    let stderr_v = String::from_utf8_lossy(&out_v.stderr);
    assert!(
        stderr_v.contains("BACKUP_MANIFEST.json missing at")
            && stderr_v.contains("trajectdb_backup")
            && stderr_v.contains("backup --url"),
        "verify-backup error must include absolute path checked and server hint, got: {stderr_v}"
    );

    // 3. Authenticated online backup from a DIFFERENT client cwd with plain name `--out snap-01`
    //    succeeds, prints server-side backup_dir hint, and verify-backup + restore pass cleanly.
    let mut cfg = trajectdb::DbConfig::new(&server_dir);
    let admin_key = "test-admin-backup-key-synthetic-0001";
    cfg.api_keys = vec![admin_key.to_string()];
    let db = TrajectDb::open(cfg).expect("open auth db");
    let srv =
        spawn_server_with_config(db, HttpServerConfig::new("127.0.0.1:0")).expect("spawn server");
    let url = format!("http://{}", srv.addr);

    // 2b. Direct HTTP POST /api/v1/admin/backup with relative "./trajectdb_backup" MUST return 400
    //     and MUST NOT silently re-root under <data_dir>/backups/trajectdb_backup.
    let (st_rel, body_rel) = raw_http(
        &srv.addr,
        "POST",
        "/api/v1/admin/backup",
        &srv.addr,
        &[
            ("Content-Type", "application/json"),
            ("X-API-Key", admin_key),
        ],
        r#"{"out":"./trajectdb_backup"}"#,
    );
    assert_eq!(
        st_rel,
        400,
        "direct POST /api/v1/admin/backup with relative './trajectdb_backup' must return 400, got {st_rel}: {body_rel}"
    );
    assert!(
        !server_dir.join("backups").join("trajectdb_backup").exists(),
        "rejected relative backup path must not create server backup directory"
    );

    let out_ok = Command::new(bin)
        .current_dir(&client_dir)
        .args([
            "backup",
            "--url",
            &url,
            "--api-key",
            admin_key,
            "--out",
            "snap-01",
        ])
        .output()
        .expect("run authenticated trajectdb backup --url --out snap-01");
    assert!(
        out_ok.status.success(),
        "authenticated online backup with plain name must succeed: stderr={}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let stdout_ok = String::from_utf8_lossy(&out_ok.stdout);
    let expected_backup_dir = server_dir.join("backups").join("snap-01");
    assert!(
        stdout_ok.contains("Note: backup written on the server at")
            && stdout_ok.contains(&expected_backup_dir.to_string_lossy().into_owned()),
        "online backup must print server-side backup_dir hint, got: {stdout_ok}"
    );
    assert!(
        !client_dir.join("snap-01").exists(),
        "online backup must not write into client cwd"
    );

    let out_ver = Command::new(bin)
        .current_dir(&client_dir)
        .args([
            "verify-backup",
            "--backup",
            expected_backup_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-backup on printed server path");
    assert!(
        out_ver.status.success(),
        "verify-backup on server path must succeed: {}",
        String::from_utf8_lossy(&out_ver.stderr)
    );

    let out_res = Command::new(bin)
        .current_dir(&client_dir)
        .args([
            "restore",
            "--backup",
            expected_backup_dir.to_str().unwrap(),
            "--data-dir",
            restored_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run restore on printed server path");
    assert!(
        out_res.status.success(),
        "restore from verified server path must succeed: {}",
        String::from_utf8_lossy(&out_res.stderr)
    );

    drop(srv);
    let _ = fs::remove_dir_all(&client_dir);
    let _ = fs::remove_dir_all(&server_dir);
    let _ = fs::remove_dir_all(&restored_dir);
}

#[test]
fn serve_bind_conflict_error_names_flag_and_address() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = temp_dir("ome1780_bind_clash");
    // 1. Occupy an ephemeral loopback TCP port so `trajectdb serve --bind <addr>` hits AddrInUse
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let clash_addr = occupied.local_addr().unwrap().to_string();

    let out = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--bind",
            &clash_addr,
            "--grpc-bind",
            "127.0.0.1:0",
            "--pg-bind",
            "127.0.0.1:0",
            "--clickhouse-tcp-port",
            "0",
        ])
        .output()
        .expect("run trajectdb serve with occupied --bind port");

    assert!(!out.status.success(), "serve must exit non-zero on --bind port clash");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--bind")
            && stderr.contains(&clash_addr)
            && stderr.contains("OpenTelemetry collector"),
        "bind error must name --bind flag, address '{clash_addr}', and OTLP hint, got: {stderr}"
    );

    // 2. Also verify `--grpc-bind` collision names `--grpc-bind`, address, and OTLP hint
    let dir2 = temp_dir("ome1780_grpc_clash");
    let out_grpc = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir2.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--grpc-bind",
            &clash_addr,
            "--pg-bind",
            "127.0.0.1:0",
            "--clickhouse-tcp-port",
            "0",
        ])
        .output()
        .expect("run trajectdb serve with occupied --grpc-bind port");
    drop(occupied);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);

    assert!(
        !out_grpc.status.success(),
        "serve must exit non-zero on --grpc-bind port clash"
    );
    let stderr_g = String::from_utf8_lossy(&out_grpc.stderr);
    assert!(
        stderr_g.contains("--grpc-bind")
            && stderr_g.contains(&clash_addr)
            && stderr_g.contains("OpenTelemetry collector"),
        "gRPC bind error must name --grpc-bind flag, address '{clash_addr}', and OTLP hint, got: {stderr_g}"
    );
}
