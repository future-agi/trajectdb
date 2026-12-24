//! `Standalone E2E tests (only imports & CLI flags that predate the fix) proving:
//! 1. Against the shipped `trajectdb serve` binary with `--api-keys-file` registering local roles
//!    `admin:K1` (superuser) and `ingestor:K2` (write-capable) and OIDC configured with
//!    `admin_roles=[]` and `write_roles=[]`:
//!    - A verified OIDC JWT with `role="admin"` and NO tenant claim MUST return HTTP 403 on
//!      `POST /api/v1/query` with `CREATE ROLE pwn SUPERUSER API_KEY 'x'`, and `SHOW ROLES` as
//!      `K1` must NOT list `pwn`.
//!    - A verified OIDC JWT with `role="ingestor"` and NO tenant claim MUST return HTTP 403 on
//!      both `INSERT` via `POST /api/v1/query` and `POST /api/v1/blobs`.
//!    - Control: reconfiguring OIDC with `admin_roles=["admin"]` grants admin to the exact same
//!      `role="admin"` no-tenant JWT.
//! 2. Against the shipped `trajectdb coordinator` binary (`OidcAwareClickHouseHandler` at
//!    `src/bin/trajectdb.rs:1608-1615`) with OIDC configured and empty `--oidc-admin-roles`:
//!    - Passing a no-tenant `role="admin"` JWT as password over ClickHouse Native TCP returns
//!      ClickHouse exception `Code: 516` and over PGwire returns SQLSTATE `28P01`.
//!    - Control: with `--oidc-admin-roles admin`, the exact same JWT succeeds on both ClickHouse
//!      Native TCP and PGwire!

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::security::enterprise::sign_jwt_hs256;
use trajectdb::server::clickhouse_tcp::{read_ch_string, read_varint, write_ch_string, write_varint};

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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let auth_hdr = match bearer {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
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

fn wait_for_ports(ports: &[u16], child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(ref mut c) = child.0
            && let Ok(Some(st)) = c.try_wait()
        {
            let mut err_buf = String::new();
            if let Some(ref mut se) = c.stderr {
                let _ = se.read_to_string(&mut err_buf);
            }
            panic!("child process exited early ({st}): {err_buf}");
        }
        if ports
            .iter()
            .all(|p| TcpStream::connect(format!("127.0.0.1:{p}")).is_ok())
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for ports {ports:?}");
}

fn mint_jwt(
    issuer: &str,
    audience: &str,
    secret: &str,
    sub: &str,
    role: &str,
    tenant: Option<&str>,
) -> String {
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut claims = BTreeMap::new();
    claims.insert("iss".into(), JsonValue::String(issuer.into()));
    claims.insert("aud".into(), JsonValue::String(audience.into()));
    claims.insert("sub".into(), JsonValue::String(sub.into()));
    claims.insert("role".into(), JsonValue::String(role.into()));
    claims.insert("exp".into(), JsonValue::Int(now_s + 600));
    if let Some(t) = tenant {
        claims.insert("tenant_id".into(), JsonValue::String(t.into()));
    }
    sign_jwt_hs256(None, &claims, secret.as_bytes())
}

fn ch_tcp_try_select_1(port: u16, password: &str) -> Result<(), (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    let rev = 54405u64;
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "tra54-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, rev).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, password).unwrap();
    writer.flush().unwrap();

    let read_exc = |r: &mut BufReader<TcpStream>| -> (i32, String) {
        let mut cbuf = [0u8; 4];
        r.read_exact(&mut cbuf).unwrap();
        let code = i32::from_le_bytes(cbuf);
        let _name = read_ch_string(r, 4096).unwrap();
        let msg = read_ch_string(r, 8192).unwrap();
        let _stack = read_ch_string(r, 16384).unwrap();
        let mut has_nested = [0u8; 1];
        let _ = r.read_exact(&mut has_nested);
        (code, msg)
    };

    let pkt = read_varint(&mut reader).unwrap();
    if pkt == 2 {
        return Err(read_exc(&mut reader));
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _sname = read_ch_string(&mut reader, 4096).unwrap();
    let _maj = read_varint(&mut reader).unwrap();
    let _min = read_varint(&mut reader).unwrap();
    let srev = read_varint(&mut reader).unwrap();
    let used_rev = rev.min(srev);
    if used_rev >= 54058 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54372 {
        let _ = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54401 {
        let _ = read_varint(&mut reader).unwrap();
    }

    // Send `SELECT 1`
    write_varint(&mut writer, 1).unwrap();
    write_ch_string(&mut writer, "tra54-q").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "tester").unwrap();
    write_ch_string(&mut writer, "tra54-q").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1u8]).unwrap();
    write_ch_string(&mut writer, "os_user").unwrap();
    write_ch_string(&mut writer, "localhost").unwrap();
    write_ch_string(&mut writer, "tra54-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "quota-1").unwrap();
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 2).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "SELECT 1").unwrap();
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    loop {
        let spkt = read_varint(&mut reader).unwrap();
        match spkt {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(()),
            1 => {
                let _tname = read_ch_string(&mut reader, 4096).unwrap();
                loop {
                    let field = read_varint(&mut reader).unwrap();
                    if field == 0 {
                        break;
                    }
                    match field {
                        1 => {
                            let mut b = [0u8; 1];
                            reader.read_exact(&mut b).unwrap();
                        }
                        2 => {
                            let mut b = [0u8; 4];
                            reader.read_exact(&mut b).unwrap();
                        }
                        _ => break,
                    }
                }
                let ncols = read_varint(&mut reader).unwrap() as usize;
                let nrows = read_varint(&mut reader).unwrap() as usize;
                for _ in 0..ncols {
                    let _cname = read_ch_string(&mut reader, 4096).unwrap();
                    let ctype = read_ch_string(&mut reader, 4096).unwrap();
                    for _ in 0..nrows {
                        match ctype.as_str() {
                            "Bool" | "UInt8" | "Int8" => {
                                let mut b = [0u8; 1];
                                reader.read_exact(&mut b).unwrap();
                            }
                            "Int64" | "UInt64" | "Float64" => {
                                let mut b = [0u8; 8];
                                reader.read_exact(&mut b).unwrap();
                            }
                            _ => {
                                let _ = read_ch_string(&mut reader, 65536).unwrap();
                            }
                        }
                    }
                }
            }
            3 => {
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
            }
            6 => {
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                reader.read_exact(&mut b).unwrap();
            }
            other => {
                return Err((
                    -1,
                    format!("unexpected ClickHouse TCP server packet type {other}"),
                ));
            }
        }
    }
}

fn pg_cleartext_try_connect(port: u16, user: &str, password: &str) -> Result<(), (String, String)> {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(format!("user\0{user}\0database\0default\0\0").as_bytes());
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let read_msg = |st: &mut TcpStream| -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        st.read_exact(&mut hdr).expect("read pg hdr");
        let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        if !body.is_empty() {
            st.read_exact(&mut body).expect("read pg body");
        }
        (hdr[0], body)
    };
    let parse_err = |body: &[u8]| -> (String, String) {
        let (mut code, mut msg) = (String::new(), String::new());
        let mut i = 0;
        while i < body.len() && body[i] != 0 {
            let f = body[i];
            i += 1;
            let end = body[i..].iter().position(|&b| b == 0).unwrap_or(body.len() - i);
            let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
            if f == b'C' {
                code = val;
            } else if f == b'M' {
                msg = val;
            }
            i += end + 1;
        }
        (code, msg)
    };

    let (tag, body) = read_msg(&mut s);
    if tag == b'E' {
        return Err(parse_err(&body));
    }
    assert_eq!(tag, b'R', "expected AuthenticationCleartextPassword");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 3);

    let mut pw_buf = password.as_bytes().to_vec();
    pw_buf.push(0);
    s.write_all(b"p").unwrap();
    s.write_all(&((pw_buf.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&pw_buf).unwrap();
    s.flush().unwrap();

    loop {
        let (t, b) = read_msg(&mut s);
        match t {
            b'Z' => return Ok(()),
            b'E' => return Err(parse_err(&b)),
            _ => {}
        }
    }
}

fn clear_oidc_env(cmd: &mut Command) -> &mut Command {
    for (k, _) in std::env::vars() {
        if k.starts_with("TRAJECTDB_OIDC_")
            || k == "TRAJECTDB_API_KEYS"
            || k == "TRAJECTDB_API_KEYS_FILE"
        {
            cmd.env_remove(k);
        }
    }
    cmd
}

#[test]
fn oidc_no_tenant_jwt_cannot_inherit_local_admin_or_ingestor_roles() {
    let tmp = DirGuard::new("tra54_oidc_no_tenant");
    let data_dir = tmp.0.join("data");
    let keys_file = tmp.0.join("keys.txt");
    fs::write(&keys_file, "admin:K1\ningestor:K2\n").unwrap();

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut cmd = Command::new(bin);
    clear_oidc_env(&mut cmd);
    let mut srv = ChildGuard(Some(
        cmd.args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &addr,
                "--api-keys-file",
                keys_file.to_str().unwrap(),
                "--workers",
                "2",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    ));
    wait_for_ports(&[port], &mut srv);

    // Create a custom table as admin `K1` for the ingestor INSERT probe
    let (st_ct, body_ct) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some("K1"),
        "application/json",
        br#"{"query":"CREATE TABLE events (id Int64, msg String) ENGINE = MergeTree ORDER BY id"}"#,
    )
    .unwrap();
    assert_eq!(st_ct, 200, "CREATE TABLE events failed: {body_ct}");

    let issuer = "https://idp.tra54.test";
    let audience = "trajectdb-api";
    let secret = "tra54-hs256-super-secret-signing-key-32bytes!";

    // Configure OIDC via POST /api/v1/security/oidc as K1 with `admin_roles: []`, `write_roles: []`
    let oidc_cfg_empty = format!(
        r#"{{"issuer":"{issuer}","audience":"{audience}","hs256_secret":"{secret}","admin_roles":[],"write_roles":[]}}"#
    );
    let (st_cfg, body_cfg) = http_req(
        &addr,
        "POST",
        "/api/v1/security/oidc",
        Some("K1"),
        "application/json",
        oidc_cfg_empty.as_bytes(),
    )
    .unwrap();
    assert_eq!(st_cfg, 200, "POST /api/v1/security/oidc failed: {body_cfg}");

    // 1. role="admin" with NO tenant claim MUST return HTTP 403 on CREATE ROLE pwn, and `pwn` absent!
    let jwt_admin_notenant = mint_jwt(issuer, audience, secret, "bob", "admin", None);
    let (st_pwn, body_pwn) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_admin_notenant),
        "application/json",
        br#"{"query":"CREATE ROLE pwn SUPERUSER API_KEY 'x'"}"#,
    )
    .unwrap();
    assert_eq!(
        st_pwn, 403,
        "role=admin no-tenant JWT CREATE ROLE pwn MUST return 403, got {st_pwn}: {body_pwn}"
    );
    let (st_roles, body_roles) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some("K1"),
        "application/json",
        br#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(st_roles, 200, "SHOW ROLES as K1 failed: {body_roles}");
    assert!(
        !body_roles.contains("pwn"),
        "SHOW ROLES as K1 MUST NOT contain escalated role 'pwn': {body_roles}"
    );

    // 2. role="ingestor" with NO tenant claim MUST return HTTP 403 on INSERT and POST /api/v1/blobs
    let jwt_ingestor_notenant = mint_jwt(issuer, audience, secret, "carol", "ingestor", None);
    let (st_ins, body_ins) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_ingestor_notenant),
        "application/json",
        br#"{"query":"INSERT INTO events VALUES (1, 'pwned')"}"#,
    )
    .unwrap();
    assert_eq!(
        st_ins, 403,
        "role=ingestor no-tenant JWT INSERT MUST return 403, got {st_ins}: {body_ins}"
    );
    let (st_blob, body_blob) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some(&jwt_ingestor_notenant),
        "application/json",
        br#"{"data_b64":"aGk="}"#,
    )
    .unwrap();
    assert_eq!(
        st_blob, 403,
        "role=ingestor no-tenant JWT POST /api/v1/blobs MUST return 403, got {st_blob}: {body_blob}"
    );

    // Also verify tenant-scoped role="admin" with `admin_roles=[]` stays strictly non-admin read-only
    let jwt_admin_scoped = mint_jwt(issuer, audience, secret, "dave", "admin", Some("tenant_a"));
    let (st_scoped_sel, body_scoped_sel) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_admin_scoped),
        "application/json",
        br#"{"query":"SELECT COUNT(*) FROM spans"}"#,
    )
    .unwrap();
    assert_eq!(
        st_scoped_sel, 200,
        "tenant-scoped OIDC JWT must execute read-only SELECT: {body_scoped_sel}"
    );
    let (st_scoped_ddl, body_scoped_ddl) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_admin_scoped),
        "application/json",
        br#"{"query":"SHOW ROLES"}"#,
    )
    .unwrap();
    assert_eq!(
        st_scoped_ddl, 403,
        "tenant-scoped role=admin with admin_roles=[] must get 403 on SHOW ROLES, got {st_scoped_ddl}: {body_scoped_ddl}"
    );
    let (st_scoped_ins, body_scoped_ins) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_admin_scoped),
        "application/json",
        br#"{"query":"INSERT INTO events VALUES (2, 'denied')"}"#,
    )
    .unwrap();
    assert_eq!(
        st_scoped_ins, 403,
        "tenant-scoped role=admin with write_roles=[] must get 403 on INSERT, got {st_scoped_ins}: {body_scoped_ins}"
    );

    // 3. Control: configure OIDC with `admin_roles: ["admin"]` -> exact same `role=admin` token IS superuser!
    let oidc_cfg_admin = format!(
        r#"{{"issuer":"{issuer}","audience":"{audience}","hs256_secret":"{secret}","admin_roles":["admin"],"write_roles":[]}}"#
    );
    let (st_cfg2, body_cfg2) = http_req(
        &addr,
        "POST",
        "/api/v1/security/oidc",
        Some("K1"),
        "application/json",
        oidc_cfg_admin.as_bytes(),
    )
    .unwrap();
    assert_eq!(st_cfg2, 200, "reconfigure OIDC with admin_roles failed: {body_cfg2}");

    let (st_ctrl_oidc, body_ctrl_oidc) = http_req(
        &addr,
        "GET",
        "/api/v1/security/oidc",
        Some(&jwt_admin_notenant),
        "application/json",
        b"",
    )
    .unwrap();
    assert_eq!(
        st_ctrl_oidc, 200,
        "Control allowlisted role=admin MUST succeed on superuser-only GET /api/v1/security/oidc, got {st_ctrl_oidc}: {body_ctrl_oidc}"
    );
    let (st_ctrl_cr, body_ctrl_cr) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_admin_notenant),
        "application/json",
        br#"{"query":"CREATE ROLE tra54_ctrl_ok API_KEY 'k_ctrl_ok'"}"#,
    )
    .unwrap();
    assert_eq!(
        st_ctrl_cr, 200,
        "Control allowlisted role=admin MUST succeed on superuser CREATE ROLE, got {st_ctrl_cr}: {body_ctrl_cr}"
    );
    let (st_ctrl_dr, _) = http_req(
        &addr,
        "POST",
        "/api/v1/query",
        Some(&jwt_admin_notenant),
        "application/json",
        br#"{"query":"DROP ROLE tra54_ctrl_ok"}"#,
    )
    .unwrap();
    assert_eq!(st_ctrl_dr, 200);

    // Also verify allowlisted admin_roles token WITH a tenant claim is scoped/downgraded (NOT superuser!)
    let (st_downgraded, body_downgraded) = http_req(
        &addr,
        "GET",
        "/api/v1/security/oidc",
        Some(&jwt_admin_scoped),
        "application/json",
        b"",
    )
    .unwrap();
    assert_eq!(
        st_downgraded, 403,
        "allowlisted admin_roles JWT WITH tenant claim must be downgraded (403 on /api/v1/security/oidc), got {st_downgraded}: {body_downgraded}"
    );

    srv.stop();
}

#[test]
fn coordinator_oidc_ch_tcp_and_pgwire_rejects_unscoped_admin_jwt() {
    let tmp = DirGuard::new("tra54_coord_oidc");
    let shard_dir = tmp.0.join("shard0");
    let shard_port = free_port();
    let shard_addr = format!("127.0.0.1:{shard_port}");

    let issuer = "https://idp.tra54coord.test";
    let audience = "trajectdb-coord";
    let secret = "tra54-coord-hs256-super-secret-key-32bytes!";
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    // Boot 1 backing shard with the same OIDC config
    let mut shard_cmd = Command::new(bin);
    clear_oidc_env(&mut shard_cmd);
    let mut shard = ChildGuard(Some(
        shard_cmd.args([
                "serve",
                "--data",
                shard_dir.to_str().unwrap(),
                "--bind",
                &shard_addr,
                "--oidc-issuer",
                issuer,
                "--oidc-audience",
                audience,
                "--oidc-hs256-secret",
                secret,
                "--oidc-admin-roles",
                "admin",
                "--workers",
                "2",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard"),
    ));
    wait_for_ports(&[shard_port], &mut shard);

    let jwt_admin_notenant = mint_jwt(issuer, audience, secret, "eve", "admin", None);
    // A complete OIDC settings body equal to the shard's startup flags.
    let oidc_body = format!(
        r#"{{"issuer":"{issuer}","audience":"{audience}","hs256_secret":"{secret}","admin_roles":["admin"],"write_roles":[]}}"#
    );

    // 1. Coordinator with EMPTY `--oidc-admin-roles`: CH TCP MUST return Code 516 and PGwire 28P01!
    {
        let c_http = free_port();
        let c_ch = free_port();
        let c_pg = free_port();
        let mut c1_cmd = Command::new(bin);
        clear_oidc_env(&mut c1_cmd);
        let mut coord = ChildGuard(Some(
            c1_cmd.args([
                    "coordinator",
                    "--bind",
                    &format!("127.0.0.1:{c_http}"),
                    "--shards",
                    &format!("http://{shard_addr}"),
                    "--clickhouse-tcp-port",
                    &c_ch.to_string(),
                    "--pg-bind",
                    &format!("127.0.0.1:{c_pg}"),
                    "--pg-require-password",
                    "--oidc-issuer",
                    issuer,
                    "--oidc-audience",
                    audience,
                    "--oidc-hs256-secret",
                    secret,
                    "--workers",
                    "2",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator empty admin_roles"),
        ));
        wait_for_ports(&[c_http, c_ch, c_pg], &mut coord);

        let (ch_code, ch_msg) = ch_tcp_try_select_1(c_ch, &jwt_admin_notenant)
            .expect_err("Coordinator CH TCP MUST reject no-tenant role=admin JWT when admin_roles is empty");
        assert_eq!(
            ch_code, 516,
            "expected ClickHouse Code 516 on Coordinator CH TCP, got {ch_code}: {ch_msg}"
        );

        let (pg_code, pg_msg) = pg_cleartext_try_connect(c_pg, "admin", &jwt_admin_notenant)
            .expect_err("Coordinator PGwire MUST reject no-tenant role=admin JWT when admin_roles is empty");
        assert_eq!(
            pg_code, "28P01",
            "expected PGwire SQLSTATE 28P01 on Coordinator PGwire, got {pg_code}: {pg_msg}"
        );

        // This coordinator started with OIDC and no API keys, so its HTTP listener checks the
        // JWT with its own verifier before anything else. Its admin_roles is empty, so the
        // shard superuser's role=admin JWT is not a superuser here: the POST gets the
        // coordinator's 403, not the memory-only refusal (which describes how this coordinator
        // stores its settings), and no shard changes. The 400 refusal for a caller that is a
        // superuser on this kind of coordinator is checked in block 2.
        let (st_post, body_post) = http_req(
            &format!("127.0.0.1:{c_http}"),
            "POST",
            "/api/v1/security/oidc",
            Some(&jwt_admin_notenant),
            "application/json",
            oidc_body.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            st_post, 403,
            "coordinator with empty --oidc-admin-roles must refuse POST /api/v1/security/oidc from a non-allowlisted role=admin JWT with its own 403, got {st_post}: {body_post}"
        );
        assert!(body_post.contains("not allowlisted in admin_roles"), "{body_post}");
        assert!(!body_post.contains("--state-dir"), "{body_post}");
        let (st_get, body_get) = http_req(
            &shard_addr,
            "GET",
            "/api/v1/security/oidc",
            Some(&jwt_admin_notenant),
            "application/json",
            b"",
        )
        .unwrap();
        assert_eq!(st_get, 200, "{body_get}");
        assert!(body_get.contains(r#""source":"startup""#), "{body_get}");
        coord.stop();
    }

    // 2. Control: Coordinator WITH `--oidc-admin-roles admin` -> BOTH CH TCP and PGwire succeed!
    {
        let c_http = free_port();
        let c_ch = free_port();
        let c_pg = free_port();
        let mut c2_cmd = Command::new(bin);
        clear_oidc_env(&mut c2_cmd);
        let mut coord = ChildGuard(Some(
            c2_cmd.args([
                    "coordinator",
                    "--bind",
                    &format!("127.0.0.1:{c_http}"),
                    "--shards",
                    &format!("http://{shard_addr}"),
                    "--clickhouse-tcp-port",
                    &c_ch.to_string(),
                    "--pg-bind",
                    &format!("127.0.0.1:{c_pg}"),
                    "--pg-require-password",
                    "--oidc-issuer",
                    issuer,
                    "--oidc-audience",
                    audience,
                    "--oidc-hs256-secret",
                    secret,
                    "--oidc-admin-roles",
                    "admin",
                    "--workers",
                    "2",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator allowlisted admin_roles"),
        ));
        wait_for_ports(&[c_http, c_ch, c_pg], &mut coord);

        ch_tcp_try_select_1(c_ch, &jwt_admin_notenant)
            .expect("Control: Coordinator CH TCP with --oidc-admin-roles admin must succeed");
        pg_cleartext_try_connect(c_pg, "admin", &jwt_admin_notenant)
            .expect("Control: Coordinator PGwire with --oidc-admin-roles admin must succeed");
        // Tenant-scoped token with admin role also connects on coordinator CH TCP/PGwire cleanly
        // (and shard enforces tenant-scoped non-superuser role!).
        let jwt_admin_tenant = mint_jwt(issuer, audience, secret, "frank", "admin", Some("tenant_a"));
        ch_tcp_try_select_1(c_ch, &jwt_admin_tenant)
            .expect("Coordinator CH TCP tenant-scoped admin token should execute SELECT 1");

        // This coordinator was started with OIDC flags and without --state-dir or --raft-dir,
        // so it cannot keep an OIDC change across a restart. The role=admin JWT is allowlisted
        // in its admin_roles, so the caller passes its own JWT check as a superuser, and the
        // POST is refused with 400 before any shard changes.
        let (st_post, body_post) = http_req(
            &format!("127.0.0.1:{c_http}"),
            "POST",
            "/api/v1/security/oidc",
            Some(&jwt_admin_notenant),
            "application/json",
            oidc_body.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            st_post, 400,
            "coordinator without --state-dir must refuse POST /api/v1/security/oidc, got {st_post}: {body_post}"
        );
        assert!(body_post.contains("--state-dir"), "{body_post}");
        assert!(body_post.contains("No shard was changed"), "{body_post}");
        let (st_get, body_get) = http_req(
            &shard_addr,
            "GET",
            "/api/v1/security/oidc",
            Some(&jwt_admin_notenant),
            "application/json",
            b"",
        )
        .unwrap();
        assert_eq!(st_get, 200, "{body_get}");
        assert!(body_get.contains(r#""source":"startup""#), "{body_get}");
        coord.stop();
    }

    // 3. Control: the same POST through a coordinator started with --state-dir reaches the
    // shard, and the coordinator saves its own copy in that directory. Without a key ring a
    // symmetric secret is saved only to an owner-only POSIX file, so this runs on Unix.
    if cfg!(unix) {
        let c_http = free_port();
        let state_dir = tmp.0.join("coord_state");
        fs::create_dir_all(&state_dir).unwrap();
        let mut c3_cmd = Command::new(bin);
        clear_oidc_env(&mut c3_cmd);
        let mut coord = ChildGuard(Some(
            c3_cmd
                .args([
                    "coordinator",
                    "--bind",
                    &format!("127.0.0.1:{c_http}"),
                    "--shards",
                    &format!("http://{shard_addr}"),
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--oidc-issuer",
                    issuer,
                    "--oidc-audience",
                    audience,
                    "--oidc-hs256-secret",
                    secret,
                    "--oidc-admin-roles",
                    "admin",
                    "--workers",
                    "2",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator with --state-dir"),
        ));
        wait_for_ports(&[c_http], &mut coord);

        let (st_post, body_post) = http_req(
            &format!("127.0.0.1:{c_http}"),
            "POST",
            "/api/v1/security/oidc",
            Some(&jwt_admin_notenant),
            "application/json",
            oidc_body.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            st_post, 200,
            "coordinator with --state-dir must accept POST /api/v1/security/oidc, got {st_post}: {body_post}"
        );
        assert!(
            state_dir.join("oidc_settings.bin").exists(),
            "coordinator must save its OIDC settings under --state-dir"
        );
        let (st_get, body_get) = http_req(
            &shard_addr,
            "GET",
            "/api/v1/security/oidc",
            Some(&jwt_admin_notenant),
            "application/json",
            b"",
        )
        .unwrap();
        assert_eq!(st_get, 200, "{body_get}");
        assert!(body_get.contains(r#""source":"saved""#), "{body_get}");
        coord.stop();
    }

    shard.stop();
}
