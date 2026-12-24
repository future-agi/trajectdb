//! `Standalone E2E tests against the shipped `trajectdb serve` and `trajectdb reader`
//! binaries proving:
//! - With `TRAJECTDB_API_KEYS='adminkey,userkey'` (and a 5-bare-key variant `'k0,k1,k2,k3,k4'`):
//!   1. Over PGwire SCRAM-SHA-256 with password `userkey` (and `k1..k4`) and every admin alias in
//!      `{"postgres", "admin", "root", "trajectdb", ""}`, SCRAM fails (`28P01`) or resolves to
//!      non-superuser `user_N` with `SHOW is_superuser` == `off` and denies `SHOW ROLES` and
//!      `CREATE ROLE x SUPERUSER` (`42501`).
//!   2. Connecting as `-U user_N` with password `userkey` (`k1..k4`) succeeds with
//!      `SELECT current_user` == `user_N`, `SHOW is_superuser` == `off`, and denies `SHOW ROLES`
//!      and `CREATE ROLE x SUPERUSER` (`42501`).
//!   3. Over HTTP `/api/v1/query` and ClickHouse Native TCP (`--clickhouse-tcp-port`), `userkey`
//!      (and `k1..k4`) succeeds on `SELECT 1` and denies `SHOW ROLES` and `CREATE ROLE x SUPERUSER`
//!      (HTTP `403` with `"permission denied"`, ClickHouse `Code: 497`, never `516`).
//!   4. `adminkey` (`k0`) remains superuser (`is_superuser=on`, `pg_roles.rolsuper=t`,
//!      `pg_user.usesuper=t`) on PGwire, and succeeds on `SHOW ROLES` + `CREATE ROLE ... SUPERUSER`
//!      + `DROP ROLE` on HTTP and ClickHouse Native TCP!

use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::crypto::blake3::{hmac_sha256, sha256};
use trajectdb::security::pbkdf2_hmac_sha256;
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
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn http_query(port: u16, bearer: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let txt = String::from_utf8_lossy(&raw).to_string();
    let st = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let b = txt.split_once("\r\n\r\n").map(|(_, x)| x.to_string()).unwrap_or_default();
    (st, b)
}

fn wait_ready(http_port: u16, pg_port: u16, ch_port: u16, child: &mut ChildGuard) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(ref mut c) = child.0
            && let Ok(Some(st)) = c.try_wait()
        {
            let mut err_buf = String::new();
            if let Some(ref mut se) = c.stderr {
                let _ = se.read_to_string(&mut err_buf);
            }
            panic!("trajectdb serve exited early ({st}): {err_buf}");
        }
        let http_ok = TcpStream::connect(format!("127.0.0.1:{http_port}")).is_ok();
        let pg_ok = TcpStream::connect(format!("127.0.0.1:{pg_port}")).is_ok();
        let ch_ok = TcpStream::connect(format!("127.0.0.1:{ch_port}")).is_ok();
        if http_ok && pg_ok && ch_ok {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for HTTP/PGwire/CH-TCP listeners");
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

fn pg_scram_try_connect(port: u16, user: &str, password: &str) -> Result<TcpStream, (String, String)> {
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
    assert_eq!(tag, b'R', "expected AuthenticationSASL");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    let c_nonce = "tra58scramnonce123456";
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
            b'Z' => return Ok(s),
            b'E' => return Err(parse_pg_error_code(&b)),
            _ => {}
        }
    }
}

fn pg_query(s: &mut TcpStream, sql: &str) -> Result<Vec<Vec<Option<String>>>, (String, String)> {
    let mut buf = sql.as_bytes().to_vec();
    buf.push(0);
    pg_write_msg(s, b'Q', &buf);
    let mut rows = Vec::new();
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = pg_read_msg(s);
        match tag {
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(None);
                    } else {
                        let ulen = vlen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).to_string(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => err = Some(parse_pg_error_code(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

fn drain_ch_column(reader: &mut BufReader<TcpStream>, ctype: &str, nrows: usize) {
    if nrows == 0 {
        return;
    }
    if let Some(inner) = ctype
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).unwrap(); // KeysSerializationVersion (i64)
        reader.read_exact(&mut hdr).unwrap(); // serialization_type (u64)
        let key_type = u64::from_le_bytes(hdr) & 0xff;
        let key_width = match key_type {
            0 => 1usize,
            1 => 2,
            2 => 4,
            3 => 8,
            other => panic!("unexpected LowCardinality key_type {other}"),
        };
        reader.read_exact(&mut hdr).unwrap();
        let dict_len = u64::from_le_bytes(hdr) as usize;
        let dict_inner = inner
            .strip_prefix("Nullable(")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(inner);
        drain_ch_column(reader, dict_inner, dict_len);
        reader.read_exact(&mut hdr).unwrap();
        let keys_len = u64::from_le_bytes(hdr) as usize;
        let mut idx_buf = vec![0u8; keys_len * key_width];
        reader.read_exact(&mut idx_buf).unwrap();
        return;
    }
    if let Some(inner) = ctype
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut nulls = vec![0u8; nrows];
        reader.read_exact(&mut nulls).unwrap();
        drain_ch_column(reader, inner, nrows);
        return;
    }
    for _ in 0..nrows {
        match ctype {
            "Bool" | "UInt8" | "Int8" => {
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
            }
            "Int16" | "UInt16" => {
                let mut b = [0u8; 2];
                reader.read_exact(&mut b).unwrap();
            }
            "Int32" | "UInt32" | "Float32" => {
                let mut b = [0u8; 4];
                reader.read_exact(&mut b).unwrap();
            }
            "Int64" | "UInt64" | "Float64" => {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
            }
            _ => {
                let _ = read_ch_string(reader, 65536).unwrap();
            }
        }
    }
}

fn ch_tcp_query(port: u16, password: &str, sql: &str) -> Result<(), (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = BufWriter::new(stream);

    // Client::Hello (rev 54405 — avoids newer addendum complexity)
    let rev = 54405u64;
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "tra58-ch-client").unwrap();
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

    // Client::Query (1)
    write_varint(&mut writer, 1).unwrap();
    write_ch_string(&mut writer, "tra58-q").unwrap();
    writer.write_all(&[1u8]).unwrap(); // INITIAL_QUERY
    write_ch_string(&mut writer, "tester").unwrap();
    write_ch_string(&mut writer, "tra58-q").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1u8]).unwrap(); // TCP
    write_ch_string(&mut writer, "os_user").unwrap();
    write_ch_string(&mut writer, "localhost").unwrap();
    write_ch_string(&mut writer, "tra58-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "quota-1").unwrap();
    if used_rev >= 54401 {
        write_varint(&mut writer, 0).unwrap();
    }
    write_ch_string(&mut writer, "").unwrap(); // end settings
    write_varint(&mut writer, 2).unwrap(); // COMPLETE
    write_varint(&mut writer, 0).unwrap(); // uncompressed
    write_ch_string(&mut writer, sql).unwrap();
    // Empty Client::Data block (2)
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap(); // end block info
    write_varint(&mut writer, 0).unwrap(); // ncols
    write_varint(&mut writer, 0).unwrap(); // nrows
    writer.flush().unwrap();

    loop {
        let spkt = read_varint(&mut reader).unwrap();
        match spkt {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(()), // EndOfStream
            1 => {
                // Server::Data — drain simple header + rows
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
                    drain_ch_column(&mut reader, &ctype, nrows);
                }
            }
            3 => {
                // Progress
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                if used_rev >= 54420 {
                    let _ = read_varint(&mut reader).unwrap();
                    let _ = read_varint(&mut reader).unwrap();
                }
            }
            6 => {
                // ProfileInfo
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
                    format!("unexpected ClickHouse TCP server packet tag {other}"),
                ));
            }
        }
    }
}

fn verify_bare_key_matrix(env_keys: &str, admin_key: &str, non_admin_keys: &[(&str, &str)]) {
    let tmp = DirGuard::new("tra58_bare_keys");
    let http_port = free_port();
    let pg_port = free_port();
    let ch_port = free_port();

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut guard = ChildGuard(Some(
        Command::new(bin)
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .env("TRAJECTDB_API_KEYS", env_keys)
            .args([
                "serve",
                "--data",
                tmp.0.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{http_port}"),
                "--pg-bind",
                &format!("127.0.0.1:{pg_port}"),
                "--clickhouse-tcp-port",
                &format!("{ch_port}"),
                "--workers",
                "4",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve"),
    ));
    wait_ready(http_port, pg_port, ch_port, &mut guard);

    // 1. Every non-admin bare key (`user_1..user_4`) MUST NOT escalate on PGwire SCRAM under any admin alias!
    for &(role_name, key) in non_admin_keys {
        for alias in ["postgres", "admin", "root", "trajectdb", ""] {
            match pg_scram_try_connect(pg_port, alias, key) {
                Err((code, _)) => {
                    assert_eq!(
                        code, "28P01",
                        "expected 28P01 auth failure for non-admin key {role_name} under alias '{alias}'"
                    );
                }
                Ok(mut conn) => {
                    let su = pg_query(&mut conn, "SHOW is_superuser").unwrap();
                    assert_eq!(
                        su[0][0].as_deref(),
                        Some("off"),
                        "non-admin key {role_name} under alias '{alias}' MUST NOT have is_superuser=on!"
                    );
                    let r_err = pg_query(&mut conn, "SHOW ROLES").unwrap_err();
                    assert_eq!(r_err.0, "42501");
                    let c_err = pg_query(&mut conn, "CREATE ROLE esc_probe SUPERUSER").unwrap_err();
                    assert_eq!(c_err.0, "42501");
                }
            }
        }

        // Direct login as `-U user_N` with `key` succeeds as non-superuser `user_N` and denies admin DDL/SHOW ROLES!
        let mut uconn = pg_scram_try_connect(pg_port, role_name, key)
            .unwrap_or_else(|e| panic!("PGwire SCRAM as {role_name} failed: {e:?}"));
        let cur_u = pg_query(&mut uconn, "SELECT current_user").unwrap();
        assert_eq!(
            cur_u[0][0].as_deref(),
            Some(role_name),
            "PGwire current_user must equal {role_name}, got: {cur_u:?}"
        );
        let su = pg_query(&mut uconn, "SHOW is_superuser").unwrap();
        assert_eq!(su[0][0].as_deref(), Some("off"));
        let r_err = pg_query(&mut uconn, "SHOW ROLES").unwrap_err();
        assert_eq!(r_err.0, "42501", "SHOW ROLES as {role_name} must fail with 42501");
        let c_err = pg_query(&mut uconn, "CREATE ROLE esc_probe SUPERUSER").unwrap_err();
        assert_eq!(
            c_err.0, "42501",
            "CREATE ROLE SUPERUSER as {role_name} must fail with 42501"
        );

        // HTTP `/api/v1/query`: SELECT 1 returns 200; SHOW ROLES & CREATE ROLE return exact 403 + "permission denied"
        let (st_sel, body_sel) = http_query(http_port, key, "SELECT 1");
        assert_eq!(st_sel, 200, "HTTP SELECT 1 as {role_name} must return 200: {body_sel}");
        let (st_r, body_r) = http_query(http_port, key, "SHOW ROLES");
        assert_eq!(
            st_r, 403,
            "HTTP SHOW ROLES as {role_name} must return 403, got {st_r}: {body_r}"
        );
        assert!(
            body_r.to_ascii_lowercase().contains("permission denied"),
            "HTTP SHOW ROLES denial body must mention 'permission denied', got: {body_r}"
        );
        let (st_c, body_c) = http_query(http_port, key, "CREATE ROLE esc_http SUPERUSER");
        assert_eq!(
            st_c, 403,
            "HTTP CREATE ROLE as {role_name} must return 403, got {st_c}: {body_c}"
        );
        assert!(
            body_c.to_ascii_lowercase().contains("permission denied"),
            "HTTP CREATE ROLE denial body must mention 'permission denied', got: {body_c}"
        );

        // ClickHouse Native TCP: SELECT 1 succeeds; SHOW ROLES & CREATE ROLE fail with Code 497 (ACCESS_DENIED, not 516!)
        ch_tcp_query(ch_port, key, "SELECT 1")
            .unwrap_or_else(|e| panic!("CH TCP SELECT 1 as {role_name} must succeed, got: {e:?}"));
        let (ch_r_code, ch_r_msg) = ch_tcp_query(ch_port, key, "SHOW ROLES")
            .expect_err("CH TCP SHOW ROLES as non-admin must be denied");
        assert_eq!(
            ch_r_code, 497,
            "CH TCP SHOW ROLES as {role_name} must fail with Code 497 (not 516), got {ch_r_code}: {ch_r_msg}"
        );
        let (ch_c_code, ch_c_msg) = ch_tcp_query(ch_port, key, "CREATE ROLE esc_ch SUPERUSER")
            .expect_err("CH TCP CREATE ROLE as non-admin must be denied");
        assert_eq!(
            ch_c_code, 497,
            "CH TCP CREATE ROLE as {role_name} must fail with Code 497 (not 516), got {ch_c_code}: {ch_c_msg}"
        );
    }

    // 2. First bare key (`adminkey`) IS superuser across PGwire (all 5 aliases + pg_roles/pg_user),
    //    HTTP, and ClickHouse TCP!
    for alias in ["postgres", "admin", "root", "trajectdb", ""] {
        let mut aconn = pg_scram_try_connect(pg_port, alias, admin_key)
            .unwrap_or_else(|e| panic!("admin PGwire SCRAM as '{alias}' failed: {e:?}"));
        let su = pg_query(&mut aconn, "SHOW is_superuser").unwrap();
        assert_eq!(
            su[0][0].as_deref(),
            Some("on"),
            "adminkey under '{alias}' MUST report is_superuser=on"
        );
        if alias == "admin" {
            let pr = pg_query(&mut aconn, "SELECT rolsuper FROM pg_roles WHERE rolname = 'admin'")
                .unwrap();
            assert_eq!(
                pr[0][0].as_deref(),
                Some("t"),
                "pg_roles.rolsuper for -U admin MUST be 't', got: {pr:?}"
            );
            let pu = pg_query(&mut aconn, "SELECT usesuper FROM pg_user").unwrap();
            assert_eq!(
                pu[0][0].as_deref(),
                Some("t"),
                "pg_user.usesuper for -U admin MUST be 't', got: {pu:?}"
            );
        }
        let roles = pg_query(&mut aconn, "SHOW ROLES").expect("admin SHOW ROLES");
        assert!(
            !roles.iter().any(|r| r.first().and_then(|v| v.as_deref()) == Some("esc_probe")),
            "no escalated role should exist"
        );
    }
    let (st_adm, body_adm) = http_query(http_port, admin_key, "SHOW ROLES");
    assert_eq!(st_adm, 200, "admin HTTP SHOW ROLES failed: {body_adm}");
    let (st_cr_h, body_cr_h) = http_query(http_port, admin_key, "CREATE ROLE tra58_p SUPERUSER");
    assert_eq!(st_cr_h, 200, "admin HTTP CREATE ROLE tra58_p failed: {body_cr_h}");
    let (st_dr_h, body_dr_h) = http_query(http_port, admin_key, "DROP ROLE tra58_p");
    assert_eq!(st_dr_h, 200, "admin HTTP DROP ROLE tra58_p failed: {body_dr_h}");

    ch_tcp_query(ch_port, admin_key, "SHOW ROLES").expect("admin CH TCP SHOW ROLES");
    ch_tcp_query(ch_port, admin_key, "CREATE ROLE tra58_p SUPERUSER")
        .expect("admin CH TCP CREATE ROLE tra58_p");
    ch_tcp_query(ch_port, admin_key, "DROP ROLE tra58_p").expect("admin CH TCP DROP ROLE tra58_p");

    guard.stop();
}

#[test]
fn two_bare_keys_and_five_bare_keys_consistent_across_pgwire_http_chtcp() {
    verify_bare_key_matrix("adminkey,userkey", "adminkey", &[("user_1", "userkey")]);
    verify_bare_key_matrix(
        "k0,k1,k2,k3,k4",
        "k0",
        &[
            ("user_1", "k1"),
            ("user_2", "k2"),
            ("user_3", "k3"),
            ("user_4", "k4"),
        ],
    );
}

#[test]
fn named_admin_key_pgwire_scram_aliases_and_direct_user() {
    let tmp = DirGuard::new("tra58_named_admin");
    let http_port = free_port();
    let pg_port = free_port();
    let ch_port = free_port();

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut guard = ChildGuard(Some(
        Command::new(bin)
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .env("TRAJECTDB_API_KEYS", "admin:K1")
            .args([
                "serve",
                "--data",
                tmp.0.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{http_port}"),
                "--pg-bind",
                &format!("127.0.0.1:{pg_port}"),
                "--clickhouse-tcp-port",
                &format!("{ch_port}"),
                "--workers",
                "4",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve"),
    ));
    wait_ready(http_port, pg_port, ch_port, &mut guard);

    // Named `admin:K1` does not populate bare-key aliases: postgres/root/trajectdb must fail with 28P01.
    for alias in ["postgres", "root", "trajectdb", ""] {
        let (code, _) = pg_scram_try_connect(pg_port, alias, "K1").expect_err(&format!(
            "named admin:K1 under bare alias '{alias}' must fail with 28P01"
        ));
        assert_eq!(code, "28P01");
    }

    // Direct `-U admin` succeeds with superuser privileges.
    let mut aconn =
        pg_scram_try_connect(pg_port, "admin", "K1").expect("named admin:K1 as -U admin");
    assert_eq!(
        pg_query(&mut aconn, "SHOW is_superuser").unwrap()[0][0].as_deref(),
        Some("on")
    );
    assert_eq!(
        pg_query(
            &mut aconn,
            "SELECT rolsuper FROM pg_roles WHERE rolname = 'admin'"
        )
        .unwrap()[0][0]
            .as_deref(),
        Some("t")
    );
    pg_query(&mut aconn, "SHOW ROLES").expect("named admin SHOW ROLES");

    guard.stop();
}

fn verify_reader_bare_key_matrix(env_keys: &str, admin_key: &str, non_admin_keys: &[(&str, &str)]) {
    let tmp = DirGuard::new("tra58_reader_bare_keys");
    let obj_dir = tmp.0.join("obj");
    let data_dir = tmp.0.join("reader_data");
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&data_dir).unwrap();
    let http_port = free_port();
    let pg_port = free_port();
    let ch_port = free_port();

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut guard = ChildGuard(Some(
        Command::new(bin)
            .env_remove("TRAJECTDB_API_KEYS_FILE")
            .env("TRAJECTDB_API_KEYS", env_keys)
            .args([
                "reader",
                "--data",
                data_dir.to_str().unwrap(),
                "--object-store-dir",
                obj_dir.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{http_port}"),
                "--pg-bind",
                &format!("127.0.0.1:{pg_port}"),
                "--clickhouse-tcp-port",
                &format!("{ch_port}"),
                "--workers",
                "4",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb reader"),
    ));
    wait_ready(http_port, pg_port, ch_port, &mut guard);

    for &(role_name, key) in non_admin_keys {
        for alias in ["postgres", "admin", "root", "trajectdb", ""] {
            let (code, _) = pg_scram_try_connect(pg_port, alias, key)
                .expect_err("reader PGwire MUST reject non-admin key under admin alias");
            assert_eq!(code, "28P01");
        }
        let mut uconn = pg_scram_try_connect(pg_port, role_name, key)
            .unwrap_or_else(|e| panic!("reader PGwire SCRAM as {role_name} failed: {e:?}"));
        assert_eq!(
            pg_query(&mut uconn, "SELECT current_user").unwrap()[0][0].as_deref(),
            Some(role_name)
        );
        assert_eq!(
            pg_query(&mut uconn, "SHOW is_superuser").unwrap()[0][0].as_deref(),
            Some("off")
        );
        assert_eq!(pg_query(&mut uconn, "SHOW ROLES").unwrap_err().0, "42501");

        assert_eq!(http_query(http_port, key, "SELECT 1").0, 200);
        let (st_r, body_r) = http_query(http_port, key, "SHOW ROLES");
        assert_eq!(
            st_r, 403,
            "reader HTTP SHOW ROLES as {role_name} must be 403: {body_r}"
        );
        assert!(body_r.to_ascii_lowercase().contains("permission denied"));
        ch_tcp_query(ch_port, key, "SELECT 1").expect("reader CH TCP SELECT 1");
        assert_eq!(
            ch_tcp_query(ch_port, key, "SHOW ROLES").unwrap_err().0,
            497
        );
    }

    // Admin bare key is superuser on reader PGwire (all 5 aliases + pg_roles.rolsuper='t'), HTTP, CH TCP
    for alias in ["postgres", "admin", "root", "trajectdb", ""] {
        let mut aconn = pg_scram_try_connect(pg_port, alias, admin_key)
            .unwrap_or_else(|e| panic!("reader admin PGwire SCRAM as '{alias}' failed: {e:?}"));
        assert_eq!(
            pg_query(&mut aconn, "SHOW is_superuser").unwrap()[0][0].as_deref(),
            Some("on")
        );
        if alias == "admin" {
            assert_eq!(
                pg_query(
                    &mut aconn,
                    "SELECT rolsuper FROM pg_roles WHERE rolname = 'admin'"
                )
                .unwrap()[0][0]
                    .as_deref(),
                Some("t")
            );
        }
        pg_query(&mut aconn, "SHOW ROLES").expect("reader admin SHOW ROLES");
    }
    assert_eq!(http_query(http_port, admin_key, "SHOW ROLES").0, 200);
    ch_tcp_query(ch_port, admin_key, "SHOW ROLES").expect("reader admin CH TCP SHOW ROLES");

    guard.stop();
}

#[test]
fn shipped_reader_bare_keys_consistent_across_pgwire_http_chtcp() {
    verify_reader_bare_key_matrix("adminkey,userkey", "adminkey", &[("user_1", "userkey")]);
    verify_reader_bare_key_matrix(
        "k0,k1,k2,k3,k4",
        "k0",
        &[
            ("user_1", "k1"),
            ("user_2", "k2"),
            ("user_3", "k3"),
            ("user_4", "k4"),
        ],
    );
}
