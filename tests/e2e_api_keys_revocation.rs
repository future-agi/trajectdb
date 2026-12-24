//! `Standalone E2E tests against the shipped `trajectdb serve` and `trajectdb reader`
//! binaries (using ONLY Rust imports that predate the fix so the file compiles and runs
//! verbatim on the pre-fix baseline, failing on `200 != 401` before the fix and passing after):
//! 1. Exact ticket curl repro: emptying `--api-keys-file` or dropping the flag revokes `OLDKEY_1`
//!    (401) and keeps auth latched fail-closed (anonymous 401).
//! 2. Comment-only `--api-keys-file` (with no-OIDC `SHOW ROLES` assert!) and OIDC-only migration
//!    revoke CLI roles (`admin`, `reader`) while preserving SQL-created roles (`sqlrole`, `sql_admin`).
//! 3. Real pre-upgrade OLD-format (no `"origin"` field) upgrade test across empty file, dropped
//!    flag, OIDC-only, and non-empty new key file: legacy `admin` is revoked in all 4 modes,
//!    unlisted legacy keyed roles (`ops`) are revoked when the CLI key list is non-empty, and
//!    custom-named legacy `sqlrole` is preserved on empty CLI boots.
//! 4. Shipped `trajectdb reader` on a real file-backed `--object-store-dir`: revokes removed CLI
//!    keys on HTTP and PGwire (`28P01`), preserves `SQLKEY_1`, AND reconciles newly mounted
//!    remote `eval_lsm` SSTs loaded later by the background tailer!

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::blake3::{hmac_sha256, sha256};
use trajectdb::security::enterprise::sign_jwt_hs256;
use trajectdb::security::pbkdf2_hmac_sha256;
use trajectdb::storage::wal::WalRecordType;
use trajectdb::{DbConfig, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);
impl ChildGuard {
    fn stop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn free_loopback_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

fn http_req(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &str,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(format!("127.0.0.1:{port}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let auth_hdr = match bearer {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, resp_body))
}

fn wait_for_healthz(port: u16, child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(ref mut c) = child.0
            && let Ok(Some(st)) = c.try_wait()
        {
            let mut err_buf = String::new();
            if let Some(ref mut stderr) = c.stderr {
                let _ = stderr.read_to_string(&mut err_buf);
            }
            panic!("trajectdb exited early with {st}: {err_buf}");
        }
        if let Ok((200, _)) = http_req(port, "GET", "/healthz", None, "") {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for /healthz on port {port}");
}

fn spawn_serve(data_dir: &Path, port: u16, extra_args: &[&str]) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut cmd = Command::new(bin);
    cmd.env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .env_remove("TRAJECTDB_OIDC_ISSUER")
        .env_remove("TRAJECTDB_OIDC_AUDIENCE")
        .env_remove("TRAJECTDB_OIDC_HS256_SECRET")
        .args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--workers",
            "2",
            "--scrub-interval-secs",
            "0",
        ])
        .args(extra_args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut guard = ChildGuard(Some(cmd.spawn().expect("spawn trajectdb serve")));
    wait_for_healthz(port, &mut guard);
    guard
}

fn spawn_reader(obj_dir: &Path, port: u16, pg_port: u16, extra_args: &[&str]) -> ChildGuard {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    // A reader with auth configured needs a durable audit location.
    let reader_data = obj_dir
        .parent()
        .expect("object store dir has a parent")
        .join(format!("reader_data_{port}"));
    let mut cmd = Command::new(bin);
    cmd.env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .env_remove("TRAJECTDB_OIDC_ISSUER")
        .env_remove("TRAJECTDB_OIDC_AUDIENCE")
        .env_remove("TRAJECTDB_OIDC_HS256_SECRET")
        .env_remove("TRAJECTDB_AUDIT_LOG_PATH")
        .args([
            "reader",
            "--data",
            reader_data.to_str().unwrap(),
            "--object-store-dir",
            obj_dir.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{port}"),
            "--pg-bind",
            &format!("127.0.0.1:{pg_port}"),
            "--manifest-poll-ms",
            "100",
            "--workers",
            "2",
        ])
        .args(extra_args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut guard = ChildGuard(Some(cmd.spawn().expect("spawn trajectdb reader")));
    wait_for_healthz(port, &mut guard);
    guard
}

fn parse_show_roles_names(body: &str) -> Vec<String> {
    let parsed = json::parse(body).expect("parse SHOW ROLES json");
    parsed
        .get("rows")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|row| {
            row.as_object()
                .and_then(|o| o.get("role_name"))
                .or_else(|| row.as_array()?.first())
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect()
}

fn pg_read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).expect("read pg hdr");
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        s.read_exact(&mut body).expect("read pg body");
    }
    (hdr[0], body)
}

fn pg_write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
    let len = (payload.len() + 4) as u32;
    s.write_all(&[tag]).unwrap();
    s.write_all(&len.to_be_bytes()).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
    s.flush().unwrap();
}

fn parse_pg_error_code(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut i = 0;
    while i < body.len() && body[i] != 0 {
        let field = body[i];
        i += 1;
        let end = body[i..].iter().position(|&b| b == 0).unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
        i += end + 1;
    }
    (code, msg)
}

fn pg_scram_try_connect(port: u16, user: &str, password: &str) -> Result<(), (String, String)> {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    if !user.is_empty() {
        startup.extend_from_slice(format!("user\0{user}\0").as_bytes());
    }
    startup.extend_from_slice(b"database\0default\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let (tag, body) = pg_read_msg(&mut s);
    if tag == b'E' {
        return Err(parse_pg_error_code(&body));
    }
    assert_eq!(tag, b'R', "expected AuthenticationSASL");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    let c_nonce = "tra26scramnonce123456";
    let c_first_bare = format!("n={user},r={c_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    let (tag, body) = pg_read_msg(&mut s);
    if tag == b'E' {
        return Err(parse_pg_error_code(&body));
    }
    assert_eq!(tag, b'R');
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 11);
    let server_first = std::str::from_utf8(&body[4..]).unwrap().to_string();
    let mut s_nonce = "";
    let mut s_salt_b64 = "";
    let mut s_iter = 4096u32;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            s_nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            s_salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            s_iter = v.parse().unwrap();
        }
    }
    let salt = base64_decode(s_salt_b64).unwrap();
    let salted_pw = pbkdf2_hmac_sha256(password.as_bytes(), &salt, s_iter);
    let client_key = hmac_sha256(&salted_pw, b"Client Key");
    let stored_key = sha256(&client_key);
    let c_final_no_proof = format!("c=biws,r={s_nonce}");
    let auth_msg = format!("{c_first_bare},{server_first},{c_final_no_proof}");
    let client_sig = hmac_sha256(&stored_key, auth_msg.as_bytes());
    let mut proof = [0u8; 32];
    for i in 0..32 {
        proof[i] = client_key[i] ^ client_sig[i];
    }
    let c_final = format!("{c_final_no_proof},p={}", base64_encode(&proof));
    pg_write_msg(&mut s, b'p', c_final.as_bytes());

    loop {
        let (t, b) = pg_read_msg(&mut s);
        match t {
            b'Z' => return Ok(()),
            b'E' => return Err(parse_pg_error_code(&b)),
            _ => {}
        }
    }
}

#[test]
fn exact_curl_repro_empty_file_and_dropped_flag_return_401() {
    let tmp = DirGuard::new("tra26_curl_repro");
    let data_dir = tmp.0.join("data");
    let keys_file = tmp.0.join("k.txt");

    // Boot #1: single unnamed key -> superuser role `admin`
    fs::write(&keys_file, "OLDKEY_1\n").unwrap();
    let p1 = free_loopback_port();
    let mut s1 = spawn_serve(
        &data_dir,
        p1,
        &["--api-keys-file", keys_file.to_str().unwrap()],
    );
    let (st1, body1) = http_req(
        p1,
        "POST",
        "/api/v1/query",
        Some("OLDKEY_1"),
        r#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(st1, 200, "Boot #1 OLDKEY_1 must succeed: {body1}");
    assert!(body1.contains("admin"), "Boot #1 SHOW ROLES must list admin: {body1}");
    s1.stop();

    // Boot #2: empty `--api-keys-file` (`: > k.txt`) -> OLDKEY_1 MUST return 401 (and anonymous 401!)
    fs::write(&keys_file, "").unwrap();
    let p2 = free_loopback_port();
    let mut s2 = spawn_serve(
        &data_dir,
        p2,
        &["--api-keys-file", keys_file.to_str().unwrap()],
    );
    let (st2_old, body2_old) = http_req(
        p2,
        "POST",
        "/api/v1/query",
        Some("OLDKEY_1"),
        r#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(
        st2_old, 401,
        "Boot #2 empty file MUST reject OLDKEY_1 with 401, got {st2_old}: {body2_old}"
    );
    let (st2_anon, _) =
        http_req(p2, "POST", "/api/v1/query", None, r#"{"query":"SHOW ROLES"}"#).unwrap();
    assert_eq!(
        st2_anon, 401,
        "Boot #2 empty file MUST NOT revert to anonymous admin, got {st2_anon}"
    );
    s2.stop();

    // Boot #3: drop `--api-keys-file` flag completely -> MUST STILL return 401!
    let p3 = free_loopback_port();
    let mut s3 = spawn_serve(&data_dir, p3, &[]);
    let (st3_old, body3_old) = http_req(
        p3,
        "POST",
        "/api/v1/query",
        Some("OLDKEY_1"),
        r#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(
        st3_old, 401,
        "Boot #3 dropped flag MUST reject OLDKEY_1 with 401, got {st3_old}: {body3_old}"
    );
    s3.stop();
}

#[test]
fn acceptance_empty_comment_and_oidc_migration_revoke_cli_and_preserve_sqlrole() {
    let tmp = DirGuard::new("tra26_acceptance");
    let data_dir = tmp.0.join("data");
    let keys_file = tmp.0.join("keys.txt");

    // Step 1: Boot with `OLDKEY_1` + `reader:OLDRO_1`, and create `sqlrole` & `sql_admin` via SQL
    fs::write(&keys_file, "OLDKEY_1\nreader:OLDRO_1\n").unwrap();
    let p1 = free_loopback_port();
    let mut s1 = spawn_serve(
        &data_dir,
        p1,
        &["--api-keys-file", keys_file.to_str().unwrap()],
    );
    assert_eq!(
        http_req(
            p1,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"CREATE ROLE sqlrole API_KEY 'SQLKEY_1'"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(
            p1,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"GRANT SELECT ON spans TO sqlrole"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(
            p1,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"CREATE ROLE sql_admin SUPERUSER API_KEY 'SQLADM_1'"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(
            p1,
            "POST",
            "/api/v1/query",
            Some("OLDRO_1"),
            r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
        )
        .unwrap()
        .0,
        200
    );
    s1.stop();

    // Step 2a: Reopen with comment-only `--api-keys-file` (NO OIDC) + verify SHOW ROLES!
    fs::write(&keys_file, "# all CLI keys revoked\n   \n# second comment\n").unwrap();
    let p2 = free_loopback_port();
    let mut s2 = spawn_serve(
        &data_dir,
        p2,
        &["--api-keys-file", keys_file.to_str().unwrap()],
    );
    assert_eq!(
        http_req(p2, "POST", "/api/v1/query", Some("OLDKEY_1"), r#"{"query":"SHOW ROLES"}"#)
            .unwrap()
            .0,
        401,
        "OLDKEY_1 MUST be rejected (401) with comment-only file"
    );
    assert_eq!(
        http_req(
            p2,
            "POST",
            "/api/v1/query",
            Some("OLDRO_1"),
            r#"{"query":"SELECT COUNT(*) FROM spans"}"#
        )
        .unwrap()
        .0,
        401,
        "OLDRO_1 MUST be rejected (401) with comment-only file"
    );
    let (st_sql, body_sql) = http_req(
        p2,
        "POST",
        "/api/v1/query",
        Some("SQLKEY_1"),
        r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
    )
    .unwrap();
    assert_eq!(st_sql, 200, "SQLKEY_1 MUST still authenticate: {body_sql}");

    // Acceptance 3 (no-OIDC path): SHOW ROLES as SQL superuser MUST NOT list revoked `admin`/`reader`!
    let (st_no_oidc_roles, body_no_oidc_roles) = http_req(
        p2,
        "POST",
        "/api/v1/query",
        Some("SQLADM_1"),
        r#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(st_no_oidc_roles, 200, "no-OIDC SHOW ROLES failed: {body_no_oidc_roles}");
    let no_oidc_names = parse_show_roles_names(&body_no_oidc_roles);
    assert!(
        !no_oidc_names.iter().any(|r| r == "admin" || r == "reader"),
        "no-OIDC SHOW ROLES must not list revoked admin/reader, got: {no_oidc_names:?}"
    );
    assert!(
        no_oidc_names.iter().any(|r| r == "sqlrole")
            && no_oidc_names.iter().any(|r| r == "sql_admin"),
        "no-OIDC SHOW ROLES must preserve sqlrole & sql_admin, got: {no_oidc_names:?}"
    );
    s2.stop();

    // Step 2b: Re-add CLI keys, then migrate to OIDC-only (drop `--api-keys-file` + add `--oidc-*`)
    fs::write(&keys_file, "OLDKEY_1\nreader:OLDRO_1\n").unwrap();
    let p3 = free_loopback_port();
    let mut s3 = spawn_serve(
        &data_dir,
        p3,
        &["--api-keys-file", keys_file.to_str().unwrap()],
    );
    assert_eq!(
        http_req(p3, "POST", "/api/v1/query", Some("OLDKEY_1"), r#"{"query":"SHOW ROLES"}"#)
            .unwrap()
            .0,
        200
    );
    s3.stop();

    let oidc_secret = "tra26-oidc-migration-hs256-secret-32bytes!";
    let p4 = free_loopback_port();
    let mut s4 = spawn_serve(
        &data_dir,
        p4,
        &[
            "--oidc-issuer",
            "https://idp.tra26.test",
            "--oidc-audience",
            "trajectdb",
            "--oidc-hs256-secret",
            oidc_secret,
            "--oidc-admin-roles",
            "platform_admin",
        ],
    );
    assert_eq!(
        http_req(p4, "POST", "/api/v1/query", Some("OLDKEY_1"), r#"{"query":"SHOW ROLES"}"#)
            .unwrap()
            .0,
        401,
        "OIDC-only migration MUST reject OLDKEY_1 with 401"
    );
    assert_eq!(
        http_req(
            p4,
            "POST",
            "/api/v1/query",
            Some("OLDRO_1"),
            r#"{"query":"SELECT COUNT(*) FROM spans"}"#
        )
        .unwrap()
        .0,
        401,
        "OIDC-only migration MUST reject OLDRO_1 with 401"
    );
    assert_eq!(
        http_req(
            p4,
            "POST",
            "/api/v1/query",
            Some("SQLKEY_1"),
            r#"{"query":"SELECT COUNT(*) FROM spans"}"#
        )
        .unwrap()
        .0,
        200,
        "OIDC-only migration MUST preserve SQLKEY_1"
    );

    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = BTreeMap::new();
    claims.insert("iss".into(), JsonValue::String("https://idp.tra26.test".into()));
    claims.insert("aud".into(), JsonValue::String("trajectdb".into()));
    claims.insert("sub".into(), JsonValue::String("ops@tra26.test".into()));
    claims.insert("role".into(), JsonValue::String("platform_admin".into()));
    claims.insert("exp".into(), JsonValue::Int(now_s + 600));
    let admin_jwt = sign_jwt_hs256(None, &claims, oidc_secret.as_bytes());

    let (st_roles, body_roles) = http_req(
        p4,
        "POST",
        "/api/v1/query",
        Some(&admin_jwt),
        r#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(st_roles, 200, "OIDC admin SHOW ROLES failed: {body_roles}");
    let role_names = parse_show_roles_names(&body_roles);
    assert!(
        !role_names.iter().any(|r| r == "admin" || r == "reader"),
        "SHOW ROLES must no longer list revoked CLI roles admin/reader, got: {role_names:?}"
    );
    assert!(
        role_names.iter().any(|r| r == "sqlrole"),
        "SHOW ROLES must still list SQL-created sqlrole, got: {role_names:?}"
    );
    s4.stop();
}

#[test]
fn pre_upgrade_legacy_admin_revoked_and_nonempty_list_revokes_unlisted_legacy() {
    let seed_old_dir = |label: &str| -> (DirGuard, PathBuf) {
        let tmp = DirGuard::new(label);
        let data_dir = tmp.0.join("data");
        {
            let _db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
        }
        // Write authentic pre-origin OLD-format RolePut WAL records (NO `"origin"`, NO `"table_acl_v"`,
        // hashed with OLD `b3$<hex>|SCRAM` format via `ensure_hashed_api_key`):
        // - `admin` (CLI bare key superuser `OLDKEY_1`)
        // - `superuser` (CLI named superuser `OLDSU_1`)
        // - `root` (CLI named superuser `OLDROOT_1`)
        // - `reader` (CLI built-in readonly `OLDRO_1`)
        // - `user_1` (CLI bare key non-admin `OLDUSER_1`)
        // - `ops` (custom-named non-superuser legacy role `OLDOPS_1`)
        // - `sqlrole` (pre-upgrade SQL role `SQLKEY_1`)
        let wal_dir = data_dir.join("wal");
        let (mut wal, _, _) = trajectdb::storage::wal::WriteAheadLog::open(
            &wal_dir,
            64 * 1024 * 1024,
            trajectdb::storage::wal::SyncMode::Always,
        )
        .unwrap();
        let entries: [(&str, &str, bool, bool, bool, u64); 7] = [
            ("admin", "OLDKEY_1", true, true, true, 1000),
            ("superuser", "OLDSU_1", true, true, true, 1001),
            ("root", "OLDROOT_1", true, true, true, 1002),
            ("reader", "OLDRO_1", false, false, false, 1003),
            ("user_1", "OLDUSER_1", false, true, false, 1004),
            ("ops", "OLDOPS_1", false, false, false, 1005),
            ("sqlrole", "SQLKEY_1", false, false, false, 1006),
        ];
        for (name, raw_key, is_su, can_w, can_a, ts) in entries {
            let hashed = trajectdb::security::ensure_hashed_api_key(raw_key);
            let raw = format!(
                r#"{{"allowed_tables":[],"api_key_hash":"{hashed}","can_admin":{can_a},"can_write":{can_w},"created_ns":{ts},"is_superuser":{is_su},"role_name":"{name}"}}"#
            );
            wal.append(WalRecordType::RolePut, raw.as_bytes()).unwrap();
        }
        (tmp, data_dir)
    };

    // Case 1: Boot with empty `--api-keys-file` (`: > k.txt`) ->
    // ALL Legacy superusers (`admin`, `superuser`, `root`), `user_1`, and `reader` MUST return 401;
    // custom-named non-superuser `sqlrole` preserved (200)!
    {
        let (tmp, data_dir) = seed_old_dir("tra26_upg_empty");
        let empty_keys = tmp.0.join("empty.txt");
        fs::write(&empty_keys, "").unwrap();
        let port = free_loopback_port();
        let mut s = spawn_serve(&data_dir, port, &["--api-keys-file", empty_keys.to_str().unwrap()]);
        for (label, key) in [
            ("admin", "OLDKEY_1"),
            ("superuser", "OLDSU_1"),
            ("root", "OLDROOT_1"),
            ("reader", "OLDRO_1"),
            ("user_1", "OLDUSER_1"),
        ] {
            assert_eq!(
                http_req(port, "POST", "/api/v1/query", Some(key), r#"{"query":"SELECT 1"}"#)
                    .unwrap()
                    .0,
                401,
                "upgrade + empty file MUST revoke legacy {label} ({key})"
            );
        }
        assert_eq!(
            http_req(port, "POST", "/api/v1/query", Some("SQLKEY_1"), r#"{"query":"SELECT COUNT(*) FROM spans"}"#)
                .unwrap()
                .0,
            200,
            "upgrade + empty file MUST preserve custom-named non-superuser legacy sqlrole"
        );
        s.stop();
    }

    // Case 2: Boot with `--api-keys-file` flag DROPPED (no OIDC) ->
    // ALL Legacy superusers (`admin`, `superuser`, `root`), `user_1`, and `reader` MUST return 401;
    // `sqlrole` preserved (200)!
    {
        let (_tmp, data_dir) = seed_old_dir("tra26_upg_dropped");
        let port = free_loopback_port();
        let mut s = spawn_serve(&data_dir, port, &[]);
        for (label, key) in [
            ("admin", "OLDKEY_1"),
            ("superuser", "OLDSU_1"),
            ("root", "OLDROOT_1"),
            ("reader", "OLDRO_1"),
            ("user_1", "OLDUSER_1"),
        ] {
            assert_eq!(
                http_req(port, "POST", "/api/v1/query", Some(key), r#"{"query":"SELECT 1"}"#)
                    .unwrap()
                    .0,
                401,
                "upgrade + dropped flag MUST revoke legacy {label} ({key})"
            );
        }
        assert_eq!(
            http_req(port, "POST", "/api/v1/query", Some("SQLKEY_1"), r#"{"query":"SELECT COUNT(*) FROM spans"}"#)
                .unwrap()
                .0,
            200,
            "upgrade + dropped flag MUST preserve custom-named non-superuser legacy sqlrole"
        );
        s.stop();
    }

    // Case 3: Boot with flag dropped + OIDC -> ALL Legacy superusers + reader MUST return 401; OIDC JWT returns 200!
    {
        let (_tmp, data_dir) = seed_old_dir("tra26_upg_oidc");
        let oidc_secret = "tra26-upgrade-oidc-hs256-secret-32bytes!";
        let port = free_loopback_port();
        let mut s = spawn_serve(
            &data_dir,
            port,
            &[
                "--oidc-issuer",
                "https://idp.tra26upg.test",
                "--oidc-audience",
                "trajectdb",
                "--oidc-hs256-secret",
                oidc_secret,
                "--oidc-admin-roles",
                "platform_admin",
            ],
        );
        for (label, key) in [
            ("admin", "OLDKEY_1"),
            ("superuser", "OLDSU_1"),
            ("root", "OLDROOT_1"),
            ("reader", "OLDRO_1"),
            ("user_1", "OLDUSER_1"),
        ] {
            assert_eq!(
                http_req(port, "POST", "/api/v1/query", Some(key), r#"{"query":"SELECT 1"}"#)
                    .unwrap()
                    .0,
                401,
                "upgrade + OIDC-only MUST revoke legacy {label} ({key})"
            );
        }
        let now_s = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let mut claims = BTreeMap::new();
        claims.insert("iss".into(), JsonValue::String("https://idp.tra26upg.test".into()));
        claims.insert("aud".into(), JsonValue::String("trajectdb".into()));
        claims.insert("sub".into(), JsonValue::String("ops@tra26upg.test".into()));
        claims.insert("role".into(), JsonValue::String("platform_admin".into()));
        claims.insert("exp".into(), JsonValue::Int(now_s + 600));
        let jwt = sign_jwt_hs256(None, &claims, oidc_secret.as_bytes());
        assert_eq!(
            http_req(port, "POST", "/api/v1/query", Some(&jwt), r#"{"query":"SHOW ROLES"}"#)
                .unwrap()
                .0,
            200
        );
        s.stop();
    }

    // Case 4: Boot with NON-EMPTY new `--api-keys-file` (`NEWKEY_1`) -> ALL unlisted Legacy keyed
    // roles (including `superuser`, `root`, `reader`, AND custom-named `ops`!) MUST be revoked (401)!
    {
        let (tmp, data_dir) = seed_old_dir("tra26_upg_nonempty");
        let new_keys = tmp.0.join("new.txt");
        fs::write(&new_keys, "NEWKEY_1\n").unwrap();
        let port = free_loopback_port();
        let mut s = spawn_serve(&data_dir, port, &["--api-keys-file", new_keys.to_str().unwrap()]);
        assert_eq!(
            http_req(port, "POST", "/api/v1/query", Some("NEWKEY_1"), r#"{"query":"SHOW ROLES"}"#)
                .unwrap()
                .0,
            200
        );
        for (label, key) in [
            ("admin", "OLDKEY_1"),
            ("superuser", "OLDSU_1"),
            ("root", "OLDROOT_1"),
            ("reader", "OLDRO_1"),
            ("ops", "OLDOPS_1"),
        ] {
            assert_eq!(
                http_req(port, "POST", "/api/v1/query", Some(key), r#"{"query":"SELECT 1"}"#)
                    .unwrap()
                    .0,
                401,
                "non-empty CLI key list MUST revoke unlisted Legacy role {label} ({key})"
            );
        }
        s.stop();
    }
}

#[test]
fn shipped_reader_object_store_revocation_and_tailer_reconcile() {
    let tmp = DirGuard::new("tra26_shipped_reader");
    let primary_dir = tmp.0.join("primary_data");
    let obj_dir = tmp.0.join("obj_store");
    let keys_file = tmp.0.join("primary_keys.txt");
    let empty_keys = tmp.0.join("reader_empty_keys.txt");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::write(&keys_file, "OLDKEY_1\nreader:OLDRO_1\n").unwrap();
    fs::write(&empty_keys, "").unwrap();

    // 1. Boot primary `trajectdb serve --object-store-dir ... --object-store-primary`
    let p_primary = free_loopback_port();
    let mut primary = spawn_serve(
        &primary_dir,
        p_primary,
        &[
            "--object-store-dir",
            obj_dir.to_str().unwrap(),
            "--object-store-primary",
            "--api-keys-file",
            keys_file.to_str().unwrap(),
        ],
    );
    assert_eq!(
        http_req(
            p_primary,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"CREATE ROLE sqlrole API_KEY 'SQLKEY_1'"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(
            p_primary,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"GRANT SELECT ON spans TO sqlrole"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(p_primary, "POST", "/api/v1/admin/flush", Some("OLDKEY_1"), "{}")
            .unwrap()
            .0,
        200
    );

    // 2. Boot shipped `trajectdb reader` on the SAME object store with an EMPTY `--api-keys-file`!
    let p_reader = free_loopback_port();
    let p_reader_pg = free_loopback_port();
    let mut reader = spawn_reader(
        &obj_dir,
        p_reader,
        p_reader_pg,
        &["--api-keys-file", empty_keys.to_str().unwrap()],
    );

    // OLDKEY_1 and OLDRO_1 MUST return 401 on HTTP and 28P01 on PGwire; SQLKEY_1 MUST return 200!
    assert_eq!(
        http_req(p_reader, "POST", "/api/v1/query", Some("OLDKEY_1"), r#"{"query":"SELECT 1"}"#)
            .unwrap()
            .0,
        401,
        "shipped reader with empty keys MUST reject OLDKEY_1 (401)"
    );
    assert_eq!(
        http_req(p_reader, "POST", "/api/v1/query", Some("OLDRO_1"), r#"{"query":"SELECT 1"}"#)
            .unwrap()
            .0,
        401,
        "shipped reader with empty keys MUST reject OLDRO_1 (401)"
    );
    let (st_sql, body_sql) = http_req(
        p_reader,
        "POST",
        "/api/v1/query",
        Some("SQLKEY_1"),
        r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
    )
    .unwrap();
    assert_eq!(st_sql, 200, "shipped reader MUST preserve SQLKEY_1: {body_sql}");

    let pg_old_adm = pg_scram_try_connect(p_reader_pg, "admin", "OLDKEY_1")
        .expect_err("shipped reader PGwire MUST reject revoked OLDKEY_1");
    assert_eq!(pg_old_adm.0, "28P01");
    let pg_old_ro = pg_scram_try_connect(p_reader_pg, "reader", "OLDRO_1")
        .expect_err("shipped reader PGwire MUST reject revoked OLDRO_1");
    assert_eq!(pg_old_ro.0, "28P01");
    // Positive PGwire check on reader: preserved SQL role `sqlrole` MUST authenticate cleanly!
    pg_scram_try_connect(p_reader_pg, "sqlrole", "SQLKEY_1")
        .expect("shipped reader PGwire MUST allow preserved SQL role sqlrole");

    // 3. Dynamic tailer reconciliation: restart primary with a NEW CLI key `latecli:LATEKEY_1`,
    //    create a new SQL role `latesql:LATESQL_1` + grant spans, and flush to the object store!
    primary.stop();
    fs::write(&keys_file, "OLDKEY_1\nreader:OLDRO_1\nlatecli:LATEKEY_1\n").unwrap();
    let p_primary2 = free_loopback_port();
    let mut primary2 = spawn_serve(
        &primary_dir,
        p_primary2,
        &[
            "--object-store-dir",
            obj_dir.to_str().unwrap(),
            "--object-store-primary",
            "--api-keys-file",
            keys_file.to_str().unwrap(),
        ],
    );
    assert_eq!(
        http_req(
            p_primary2,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"CREATE ROLE latesql API_KEY 'LATESQL_1'"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(
            p_primary2,
            "POST",
            "/api/v1/query",
            Some("OLDKEY_1"),
            r#"{"query":"GRANT SELECT ON spans TO latesql"}"#,
        )
        .unwrap()
        .0,
        200
    );
    assert_eq!(
        http_req(p_primary2, "POST", "/api/v1/admin/flush", Some("OLDKEY_1"), "{}")
            .unwrap()
            .0,
        200
    );

    // Wait for `reader` background tailer to mount the newly flushed remote Eval LSM SST
    // (observable when `LATESQL_1` transitions to HTTP 200!).
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_late_sql = false;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_req(
            p_reader,
            "POST",
            "/api/v1/query",
            Some("LATESQL_1"),
            r#"{"query":"SELECT COUNT(*) FROM spans"}"#,
        ) {
            saw_late_sql = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(saw_late_sql, "reader tailer did not mount newly flushed latesql role within 10s");

    // Once the new Eval LSM SST is mounted, the late CLI role `LATEKEY_1` MUST be reconciled & 401!
    assert_eq!(
        http_req(p_reader, "POST", "/api/v1/query", Some("LATEKEY_1"), r#"{"query":"SELECT 1"}"#)
            .unwrap()
            .0,
        401,
        "reader tailer MUST reconcile newly mounted CLI role latecli (expected 401)"
    );
    assert_eq!(
        http_req(p_reader, "POST", "/api/v1/query", Some("OLDKEY_1"), r#"{"query":"SELECT 1"}"#)
            .unwrap()
            .0,
        401,
        "reader tailer MUST keep OLDKEY_1 revoked (401) after mounting new SST"
    );

    reader.stop();
    primary2.stop();
}
