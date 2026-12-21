//! Integration tests covering:
//! 1. Runtime `DROP ROLE admin` revoking the first bare `--api-keys-file` credential across HTTP,
//!    ClickHouse HTTP, PGwire SCRAM (all aliases), ClickHouse Native TCP, and MCP.
//! 2. ClickHouse Native TCP, ClickHouse HTTP (with and without `session_id`), and stateless HTTP
//!    refusing `SET ROLE` and `RESET ROLE` instead of acknowledging them without effect.
//! 3. RLS-bound non-superuser `can_admin` roles being scoped or refused on whole-store trace
//!    deletion, shard export/import/prune, WAL replication, SSE stream, query logs, and kill query.
//! 4. `POST /api/v1/blobs` reporting deterministic FastCDC `chunk_count` independently across
//!    tenants for non-owner uploads.
//! 5. Branch catalog tenant scoping preserving the RLS column name and isolating RLS values from
//!    the unscoped admin `default` namespace.
//! 6. `currentUser()` / `current_user()` (including wrapped expressions and `HAVING`) returning
//!    the authenticated caller's role in global aggregate queries without `GROUP BY`.

use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::blake3::{hmac_sha256, sha256};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::{pbkdf2_hmac_sha256, RlsPolicy, RoleDef};
use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, write_ch_string, write_varint, CH_ERR_ACCESS_DENIED,
    CH_ERR_AUTHENTICATION_FAILED,
};
use trajectdb::server::http::spawn_server;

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

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let payload = body.unwrap_or("");
    let auth_hdr = bearer
        .map(|k| format!("Authorization: Bearer {k}\r\n"))
        .unwrap_or_default();
    let ct_hdr = if body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}{ct_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let txt = String::from_utf8_lossy(&raw).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = txt
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

fn http_sql(addr: &str, bearer: Option<&str>, sql: &str) -> (u16, String) {
    let body = JsonValue::Object(std::collections::BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(sql.to_string()),
    )]))
    .to_canonical_string();
    http_req(addr, "POST", "/api/v1/query", bearer, Some(&body))
}

fn wait_ports(ports: &[u16], child: &mut ChildGuard) {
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
        if ports
            .iter()
            .all(|p| TcpStream::connect(format!("127.0.0.1:{p}")).is_ok())
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for server ports {ports:?}");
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

fn parse_pg_error(body: &[u8]) -> (String, String) {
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

fn pg_scram_connect(port: u16, user: &str, password: &str) -> Result<TcpStream, (String, String)> {
    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    if !user.is_empty() {
        startup.extend_from_slice(format!("user\0{user}\0").as_bytes());
    }
    startup.extend_from_slice(b"database\0default\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    let (tag, body) = pg_read_msg(&mut s);
    assert_eq!(tag, b'R', "expected AuthenticationSASL");
    assert_eq!(u32::from_be_bytes(body[0..4].try_into().unwrap()), 10);

    let c_nonce = "scramtestnonce0123456789";
    let c_first_bare = format!("n={user},r={c_nonce}");
    let c_first = format!("n,,{c_first_bare}");
    let mut sasl_init = Vec::new();
    sasl_init.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl_init.extend_from_slice(&(c_first.len() as u32).to_be_bytes());
    sasl_init.extend_from_slice(c_first.as_bytes());
    pg_write_msg(&mut s, b'p', &sasl_init);

    let (tag, body) = pg_read_msg(&mut s);
    if tag == b'E' {
        return Err(parse_pg_error(&body));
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
            b'E' => return Err(parse_pg_error(&b)),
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
            b'E' => err = Some(parse_pg_error(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

fn read_ch_column_strings(
    reader: &mut BufReader<TcpStream>,
    ctype: &str,
    nrows: usize,
) -> Vec<String> {
    if nrows == 0 {
        return Vec::new();
    }
    if let Some(inner) = ctype
        .strip_prefix("LowCardinality(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut hdr = [0u8; 8];
        reader.read_exact(&mut hdr).unwrap();
        reader.read_exact(&mut hdr).unwrap();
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
        let dict = read_ch_column_strings(reader, dict_inner, dict_len);
        reader.read_exact(&mut hdr).unwrap();
        let keys_len = u64::from_le_bytes(hdr) as usize;
        let mut idx_buf = vec![0u8; keys_len * key_width];
        reader.read_exact(&mut idx_buf).unwrap();
        return (0..keys_len)
            .map(|i| {
                let off = i * key_width;
                let idx = match key_width {
                    1 => idx_buf[off] as usize,
                    2 => u16::from_le_bytes(idx_buf[off..off + 2].try_into().unwrap()) as usize,
                    4 => u32::from_le_bytes(idx_buf[off..off + 4].try_into().unwrap()) as usize,
                    _ => u64::from_le_bytes(idx_buf[off..off + 8].try_into().unwrap()) as usize,
                };
                dict.get(idx).cloned().unwrap_or_default()
            })
            .collect();
    }
    if let Some(inner) = ctype
        .strip_prefix("Nullable(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let mut nulls = vec![0u8; nrows];
        reader.read_exact(&mut nulls).unwrap();
        let vals = read_ch_column_strings(reader, inner, nrows);
        return vals
            .into_iter()
            .zip(nulls)
            .map(|(v, n)| if n != 0 { "NULL".into() } else { v })
            .collect();
    }
    match ctype {
        "String" => (0..nrows)
            .map(|_| read_ch_string(reader, 1024 * 1024).unwrap())
            .collect(),
        "Int64" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
                i64::from_le_bytes(b).to_string()
            })
            .collect(),
        "UInt64" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
                u64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Float64" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 8];
                reader.read_exact(&mut b).unwrap();
                f64::from_le_bytes(b).to_string()
            })
            .collect(),
        "Bool" | "UInt8" | "Int8" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
                b[0].to_string()
            })
            .collect(),
        "Int32" | "UInt32" | "Float32" => (0..nrows)
            .map(|_| {
                let mut b = [0u8; 4];
                reader.read_exact(&mut b).unwrap();
                i32::from_le_bytes(b).to_string()
            })
            .collect(),
        other => panic!("unsupported ClickHouse test column type {other}"),
    }
}

fn read_ch_exc(reader: &mut BufReader<TcpStream>) -> (i32, String) {
    let mut cbuf = [0u8; 4];
    reader.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let _name = read_ch_string(reader, 4096).unwrap();
    let msg = read_ch_string(reader, 65536).unwrap();
    let _stack = read_ch_string(reader, 65536).unwrap();
    let mut nested = [0u8; 1];
    reader.read_exact(&mut nested).unwrap();
    (code, msg)
}

fn ch_tcp_query(port: u16, password: &str, sql: &str) -> Result<Vec<Vec<String>>, (i32, String)> {
    let stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut writer = BufWriter::new(stream.try_clone().unwrap());
    let mut reader = BufReader::new(stream);

    // Client::Hello (0)
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, "test-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, 54428).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, password).unwrap();
    writer.flush().unwrap();

    let pkt = read_varint(&mut reader).unwrap();
    if pkt == 2 {
        return Err(read_ch_exc(&mut reader));
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _srv_name = read_ch_string(&mut reader, 4096).unwrap();
    let _maj = read_varint(&mut reader).unwrap();
    let _min = read_varint(&mut reader).unwrap();
    let used_rev = read_varint(&mut reader).unwrap();
    if used_rev >= 54058 {
        let _tz = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54372 {
        let _dn = read_ch_string(&mut reader, 4096).unwrap();
    }
    if used_rev >= 54401 {
        let _patch = read_varint(&mut reader).unwrap();
    }

    // Client::Query (1)
    write_varint(&mut writer, 1).unwrap();
    write_ch_string(&mut writer, "q-1").unwrap();
    // ClientInfo: query_kind=1 (InitialQuery)
    writer.write_all(&[1]).unwrap();
    write_ch_string(&mut writer, "default").unwrap();
    write_ch_string(&mut writer, "q-1").unwrap();
    write_ch_string(&mut writer, "127.0.0.1:0").unwrap();
    writer.write_all(&[1]).unwrap(); // TCP
    write_ch_string(&mut writer, "os").unwrap();
    write_ch_string(&mut writer, "host").unwrap();
    write_ch_string(&mut writer, "test-ch-client").unwrap();
    write_varint(&mut writer, 24).unwrap();
    write_varint(&mut writer, 8).unwrap();
    write_varint(&mut writer, used_rev).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    // Empty settings
    write_ch_string(&mut writer, "").unwrap();
    // Stage Complete (2), Compression Disable (0)
    write_varint(&mut writer, 2).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_ch_string(&mut writer, sql).unwrap();
    // Empty Client::Data block (2)
    write_varint(&mut writer, 2).unwrap();
    write_ch_string(&mut writer, "").unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    write_varint(&mut writer, 0).unwrap();
    writer.flush().unwrap();

    let mut all_rows: Vec<Vec<String>> = Vec::new();
    loop {
        let spkt = read_varint(&mut reader).unwrap();
        match spkt {
            2 => return Err(read_ch_exc(&mut reader)),
            5 => return Ok(all_rows),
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
                let mut cols = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let _cname = read_ch_string(&mut reader, 4096).unwrap();
                    let ctype = read_ch_string(&mut reader, 4096).unwrap();
                    cols.push(read_ch_column_strings(&mut reader, &ctype, nrows));
                }
                for r in 0..nrows {
                    all_rows.push(cols.iter().map(|c| c[r].clone()).collect());
                }
            }
            3 => {
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                let _ = read_varint(&mut reader).unwrap();
                if used_rev >= 54420 {
                    let _ = read_varint(&mut reader).unwrap();
                    let _ = read_varint(&mut reader).unwrap();
                }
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
                return Err((-1, format!("unexpected packet {other}")));
            }
        }
    }
}

fn spawn_serve(
    data_dir: &std::path::Path,
    keys_file: Option<&std::path::Path>,
) -> (ChildGuard, u16, u16, u16) {
    let http_port = free_port();
    let pg_port = free_port();
    let ch_port = free_port();
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let mut cmd = Command::new(bin);
    cmd.env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEYS_FILE")
        .args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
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
        ]);
    if let Some(kf) = keys_file {
        cmd.args(["--api-keys-file", kf.to_str().unwrap()]);
    }
    let mut guard = ChildGuard(Some(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn trajectdb serve"),
    ));
    wait_ports(&[http_port, pg_port, ch_port], &mut guard);
    (guard, http_port, pg_port, ch_port)
}

fn make_span(tid: TraceId, project: &str, name: &str, org: Option<&str>) -> Span {
    let t = now_ns();
    let mut sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        start_ns: t,
        end_ns: t + 1_000,
        output_text: format!("out-{project}-{name}"),
        ..Span::default()
    };
    sp.attributes
        .insert("project_id".into(), JsonValue::String(project.into()));
    if let Some(o) = org {
        sp.attributes
            .insert("org_id".into(), JsonValue::String(o.into()));
    }
    sp
}

// =============================================================================
// 1. Runtime DROP ROLE admin revokes first bare --api-keys-file key everywhere
// =============================================================================

#[test]
fn bare_admin_key_revoked_after_drop_role_admin() {
    for named in [false, true] {
        let dir = DirGuard::new(if named { "drop_named_adm" } else { "drop_bare_adm" });
        let keys_path = dir.0.join("keys.txt");
        let k1 = "first-admin-key-0123456789";
        let k2 = "ops-key-0123456789";
        let kb = "boss-key-0123456789";
        let first_line = if named {
            format!("admin:{k1}")
        } else {
            k1.to_string()
        };
        fs::write(&keys_path, format!("{first_line}\nops:{k2}\n")).unwrap();

        let (mut srv, http_port, pg_port, ch_port) = spawn_serve(&dir.0, Some(&keys_path));
        let addr = format!("127.0.0.1:{http_port}");

        // Before DROP ROLE admin: K1 creates superuser boss.
        let (st, body) = http_sql(
            &addr,
            Some(k1),
            &format!("CREATE ROLE boss SUPERUSER API_KEY '{kb}'"),
        );
        assert_eq!(st, 200, "CREATE ROLE boss failed (named={named}): {body}");

        // As boss, drop admin role.
        let (st, body) = http_sql(&addr, Some(kb), "DROP ROLE admin");
        assert_eq!(st, 200, "DROP ROLE admin failed (named={named}): {body}");

        // HTTP /api/v1/query must reject K1 with 401.
        let (st, body) = http_sql(&addr, Some(k1), "SELECT currentUser() AS u");
        assert_eq!(
            st, 401,
            "HTTP must reject dropped admin key (named={named}): {body}"
        );
        let (st, body) = http_sql(
            &addr,
            Some(k1),
            "CREATE ROLE ghost SUPERUSER API_KEY 'ghost-key-0123456789'",
        );
        assert_eq!(
            st, 401,
            "dropped admin key must not create SUPERUSER role (named={named}): {body}"
        );

        // ClickHouse HTTP must reject K1 with 401.
        let (st, body) = http_req(
            &addr,
            "GET",
            "/?query=SELECT%20currentUser()",
            Some(k1),
            None,
        );
        assert_eq!(
            st, 401,
            "ClickHouse HTTP must reject dropped admin key (named={named}): {body}"
        );

        // MCP must reject K1 with 401.
        let mcp_body = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"sql":"SELECT currentUser()"}}}"#;
        let (st, body) = http_req(&addr, "POST", "/mcp", Some(k1), Some(mcp_body));
        assert_eq!(
            st, 401,
            "MCP must reject dropped admin key (named={named}): {body}"
        );

        // PGwire SCRAM must reject K1 with 28P01 across every alias.
        for alias in ["admin", "postgres", "root", "trajectdb", ""] {
            let (code, msg) = pg_scram_connect(pg_port, alias, k1).expect_err(&format!(
                "PGwire must reject dropped admin key under alias '{alias}' (named={named})"
            ));
            assert_eq!(
                code, "28P01",
                "expected 28P01 under alias '{alias}' (named={named}), got {code}: {msg}"
            );
        }

        // ClickHouse Native TCP must reject K1 with authentication error (Code 516).
        let (code, msg) = ch_tcp_query(ch_port, k1, "SELECT currentUser()")
            .expect_err("ClickHouse Native TCP must reject dropped admin key");
        assert_eq!(
            code, CH_ERR_AUTHENTICATION_FAILED,
            "expected CH auth error 516 (named={named}), got {code}: {msg}"
        );

        // Control: boss still authenticates and ghost was never created.
        let (st, body) = http_sql(&addr, Some(kb), "SHOW ROLES");
        assert_eq!(st, 200, "boss SHOW ROLES failed: {body}");
        assert!(
            !body.contains("\"ghost\""),
            "ghost role must not exist: {body}"
        );

        srv.stop();
    }
}

// =============================================================================
// 2. ClickHouse Native TCP and ClickHouse HTTP refuse SET ROLE / RESET ROLE
// =============================================================================

#[test]
fn clickhouse_native_and_http_refuse_set_role_and_reset_role() {
    for keyed in [true, false] {
        let dir = DirGuard::new(if keyed { "ch_setrole_keyed" } else { "ch_setrole_open" });
        let keys_path = dir.0.join("keys.txt");
        let admin_key = "ch-setrole-admin-0123456789";
        let kf = if keyed {
            fs::write(&keys_path, format!("admin:{admin_key}\n")).unwrap();
            Some(keys_path.as_path())
        } else {
            None
        };
        let (mut srv, http_port, _pg_port, ch_port) = spawn_serve(&dir.0, kf);
        let addr = format!("127.0.0.1:{http_port}");
        let auth = keyed.then_some(admin_key);
        let ch_pw = if keyed { admin_key } else { "" };

        assert_eq!(
            http_sql(
                &addr,
                auth,
                "CREATE TABLE t2 (id Int64, project_id String) ENGINE = MergeTree ORDER BY id"
            )
            .0,
            200
        );
        assert_eq!(http_sql(&addr, auth, "CREATE ROLE tenant_a").0, 200);
        assert_eq!(
            http_sql(&addr, auth, "GRANT SELECT ON spans TO tenant_a").0,
            200
        );
        assert_eq!(
            http_sql(
                &addr,
                auth,
                "CREATE POLICY pa ON spans FOR tenant_a USING (project_id = 'tenA')"
            )
            .0,
            200
        );

        // On ClickHouse Native TCP, SET ROLE (existing or unknown), RESET ROLE, and EXPLAIN
        // wrappers must return an exception rather than succeeding without switching roles.
        for stmt in [
            "SET ROLE tenant_a",
            "SET ROLE no_such_role_xyz",
            "RESET ROLE",
            "EXPLAIN ANALYZE SET ROLE tenant_a",
        ] {
            let err = ch_tcp_query(ch_port, ch_pw, stmt).expect_err(&format!(
                "ClickHouse Native TCP must refuse `{stmt}` (keyed={keyed})"
            ));
            assert_ne!(
                err.0, 0,
                "expected non-zero ClickHouse error for `{stmt}`, got {err:?}"
            );
        }

        // On ClickHouse HTTP (with and without session_id), SET ROLE and RESET ROLE must also fail.
        for path in [
            "/?session_id=s1",
            "/",
        ] {
            for stmt in ["SET ROLE tenant_a", "SET ROLE no_such_role_xyz", "RESET ROLE"] {
                let (st, body) = http_req(&addr, "POST", path, auth, Some(stmt));
                assert!(
                    st >= 400,
                    "ClickHouse HTTP `{path}` must refuse `{stmt}` (keyed={keyed}), got {st}: {body}"
                );
            }
        }

        // Stateless HTTP /api/v1/query must also refuse SET ROLE / RESET ROLE.
        for stmt in ["SET ROLE tenant_a", "RESET ROLE"] {
            let (st, body) = http_sql(&addr, auth, stmt);
            assert_eq!(
                st, 400,
                "HTTP /api/v1/query must refuse `{stmt}` (keyed={keyed}), got {st}: {body}"
            );
        }

        // Non-superuser role receives ACCESS_DENIED (Code 497) on ClickHouse Native TCP.
        if keyed {
            let tk = "tenant-k-0123456789";
            assert_eq!(
                http_sql(
                    &addr,
                    auth,
                    &format!("CREATE ROLE tenant_k API_KEY '{tk}'")
                )
                .0,
                200
            );
            let (code, msg) = ch_tcp_query(ch_port, tk, "SET ROLE admin")
                .expect_err("non-superuser SET ROLE must be denied");
            assert_eq!(code, CH_ERR_ACCESS_DENIED, "got {code}: {msg}");
        }

        srv.stop();
    }
}

// =============================================================================
// 3. RLS-bound non-superuser can_admin role on whole-store routes & telemetry
// =============================================================================

#[test]
fn rls_bound_admin_role_enforces_tenant_scope_on_whole_store_routes() {
    let dir = DirGuard::new("rls_bound_admin");
    let su_key = "su-key-0123456789";
    let tadmin_key = "tadmin-key-0123456789";
    let uadmin_key = "uadmin-key-0123456789";
    let ta_key = "ta-key-0123456789";
    let tb_key = "tb-key-0123456789";

    let tid_a = TraceId::new_random();
    let tid_b = TraceId::new_random();

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
        db.create_role(RoleDef {
            role_name: "tadmin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_ns(),
        })
        .unwrap();
        db.set_role_api_key("tadmin", Some(tadmin_key)).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "tadmin_spans_rls".into(),
            table_name: "spans".into(),
            role_name: "tadmin".into(),
            filter_column: "project_id".into(),
            filter_value: "A".into(),
            created_ns: now_ns(),
        })
        .unwrap();

        db.create_role(RoleDef {
            role_name: "uadmin".into(),
            is_superuser: false,
            can_write: true,
            can_admin: true,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: None,
            created_ns: now_ns(),
        })
        .unwrap();
        db.set_role_api_key("uadmin", Some(uadmin_key)).unwrap();

        for (rname, rkey, proj) in [("ta", ta_key, "A"), ("tb", tb_key, "B")] {
            db.create_role(RoleDef {
                role_name: rname.into(),
                is_superuser: false,
                can_write: true,
                can_admin: false,
                allowed_tables: HashSet::from(["*".into()]),
                api_key: None,
                created_ns: now_ns(),
            })
            .unwrap();
            db.set_role_api_key(rname, Some(rkey)).unwrap();
            db.create_policy(RlsPolicy {
                policy_name: format!("pol_{rname}"),
                table_name: "spans".into(),
                role_name: rname.into(),
                filter_column: "project_id".into(),
                filter_value: proj.into(),
                created_ns: now_ns(),
            })
            .unwrap();
        }

        let mut sp_a = make_span(tid_a, "A", "span-a", None);
        sp_a.status = SpanStatus::Error;
        let mut sp_b = make_span(tid_b, "B", "span-b-secret", None);
        sp_b.status = SpanStatus::Error;
        db.ingest_spans(vec![sp_a, sp_b]).unwrap();
        db.flush().unwrap();
    }

    let keys_path = dir.0.join("keys.txt");
    fs::write(&keys_path, format!("admin:{su_key}\n")).unwrap();
    let (mut srv, http_port, pg_port, ch_port) = spawn_serve(&dir.0, Some(&keys_path));
    let addr = format!("127.0.0.1:{http_port}");

    // Run a query as tenant B so B's SQL text is recorded in query_log.
    assert_eq!(
        http_sql(
            &addr,
            Some(tb_key),
            "SELECT count() FROM spans WHERE name != 'TENANT_B_QUERY_MARKER'"
        )
        .0,
        200
    );

    // Control: tadmin sees only tenant A rows via SQL.
    let (st, body) = http_sql(
        &addr,
        Some(tadmin_key),
        "SELECT project_id, count() FROM spans GROUP BY project_id",
    );
    assert_eq!(st, 200, "tadmin SQL read failed: {body}");
    assert!(body.contains("\"A\""), "expected tenant A row: {body}");
    assert!(!body.contains("\"B\""), "must not see tenant B row: {body}");

    // 1. Cross-tenant trace delete, PURGE TRACE, and shard/prune_traces MUST be rejected (403).
    let (st, body) = http_req(
        &addr,
        "DELETE",
        &format!("/api/v1/traces/{}", tid_b.to_hex()),
        Some(tadmin_key),
        None,
    );
    assert_eq!(st, 403, "DELETE foreign trace must return 403: {body}");

    let (st, body) = http_sql(
        &addr,
        Some(tadmin_key),
        &format!("PURGE TRACE '{}'", tid_b.to_hex()),
    );
    assert_eq!(st, 403, "PURGE TRACE foreign trace must return 403: {body}");

    let prune_body = format!(r#"{{"trace_ids":["{}"]}}"#, tid_b.to_hex());
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/internal/shard/prune_traces",
        Some(tadmin_key),
        Some(&prune_body),
    );
    assert_eq!(st, 403, "shard/prune_traces must return 403: {body}");

    // 2. Cross-tenant shard/import MUST be rejected (403).
    let import_span = make_span(TraceId::new_random(), "B", "imported-by-tadmin", None)
        .to_internal_json()
        .to_canonical_string();
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/internal/shard/import",
        Some(tadmin_key),
        Some(&format!("[{import_span}]")),
    );
    assert_eq!(st, 403, "shard/import must return 403: {body}");

    // 3. Whole-store reads (shard/export, export_scores, replication/wal, stream, GET foreign trace) -> 403.
    for path in [
        "/api/v1/internal/shard/export?offset=0&limit=100",
        "/api/v1/internal/shard/export_scores",
        "/api/v1/replication/wal?from_lsn=0&limit=100",
        "/api/v1/stream?channel=errs",
        &format!("/api/v1/traces/{}", tid_b.to_hex()),
        &format!("/api/v1/traces/{}/spans", tid_b.to_hex()),
        "/api/v1/admin/queries",
        "/api/v1/audit/logs",
    ] {
        let (st, body) = http_req(&addr, "GET", path, Some(tadmin_key), None);
        assert_eq!(st, 403, "tadmin GET {path} must return 403: {body}");
    }

    // 4. Whole-store telemetry SQL & KILL QUERY denied across HTTP, PGwire, and CH Native TCP.
    for sql in [
        "SHOW QUERIES",
        "SHOW PROCESSES",
        "SELECT query FROM system.query_log",
        "SELECT sql FROM query_log",
        "SELECT query FROM system.processes",
        "KILL QUERY WHERE query_id = 'nonexistent-qid'",
    ] {
        let (st, body) = http_sql(&addr, Some(tadmin_key), sql);
        assert_eq!(st, 403, "tadmin HTTP `{sql}` must return 403: {body}");
        let (code, msg) = ch_tcp_query(ch_port, tadmin_key, sql)
            .expect_err(&format!("tadmin CH TCP `{sql}` must be denied"));
        assert_eq!(code, CH_ERR_ACCESS_DENIED, "tadmin CH TCP `{sql}`: {code}: {msg}");
    }
    let mut pg_ta = pg_scram_connect(pg_port, "tadmin", tadmin_key).unwrap();
    let pg_err = pg_query(&mut pg_ta, "SELECT query FROM system.query_log").unwrap_err();
    assert_eq!(pg_err.0, "42501", "tadmin PGwire system.query_log: {pg_err:?}");

    // Control: tenant B's span count is untouched (still exactly 1).
    let (st, body) = http_sql(
        &addr,
        Some(tb_key),
        "SELECT count() AS c FROM spans",
    );
    assert_eq!(st, 200);
    let parsed = json::parse(&body).unwrap();
    assert_eq!(
        parsed
            .get("rows")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("c"))
            .and_then(|v| v.as_i64()),
        Some(1),
        "tenant B row count must remain 1: {body}"
    );

    // Control: tadmin CAN delete its own tenant A trace.
    let (st, body) = http_req(
        &addr,
        "DELETE",
        &format!("/api/v1/traces/{}", tid_a.to_hex()),
        Some(tadmin_key),
        None,
    );
    assert_eq!(st, 200, "tadmin own-tenant trace delete must succeed: {body}");

    // Control: unscoped uadmin retains full whole-store admin access.
    for path in [
        "/api/v1/internal/shard/export?offset=0&limit=100",
        "/api/v1/internal/shard/export_scores",
        "/api/v1/replication/wal?from_lsn=0&limit=100",
        "/api/v1/stream?channel=errs&format=json",
        "/api/v1/admin/queries",
        "/api/v1/audit/logs",
    ] {
        let (st, body) = http_req(&addr, "GET", path, Some(uadmin_key), None);
        assert_eq!(st, 200, "unscoped uadmin GET {path} must succeed: {body}");
    }
    assert_eq!(
        http_sql(&addr, Some(uadmin_key), "SELECT query FROM system.query_log").0,
        200
    );

    srv.stop();
}

// =============================================================================
// 4. POST /api/v1/blobs reports identical chunk_count across tenants
// =============================================================================

#[test]
fn blob_upload_chunk_count_independent_across_tenants() {
    let dir = DirGuard::new("blob_chunk_count");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    for (rname, rkey, proj) in [
        ("ta", "blob-ta-key-0123456789", "pA"),
        ("tb", "blob-tb-key-0123456789", "pB"),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(rkey.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: "project_id".into(),
            filter_value: proj.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let addr = srv.addr.clone();

    // Deterministic 240 KiB pseudo-random payload (> 16 KiB FastCDC threshold -> multi-chunk).
    let mut payload = vec![0u8; 240_000];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut payload {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        *b = (state >> 56) as u8;
    }
    let expected_chunks = trajectdb::storage::merkle_dag::fastcdc_chunk_count(&payload) as i64;
    assert!(
        expected_chunks > 1,
        "240 KiB random payload must split into > 1 FastCDC chunks, got {expected_chunks}"
    );
    let body = format!(r#"{{"data_b64":"{}"}}"#, base64_encode(&payload));

    // Tenant A first upload.
    let (st_a, resp_a) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-ta-key-0123456789"),
        Some(&body),
    );
    assert_eq!(st_a, 201, "tenant A upload failed: {resp_a}");
    let va = json::parse(&resp_a).unwrap();

    // Tenant B first upload of the exact same bytes MUST match field-for-field.
    let (st_b, resp_b) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-tb-key-0123456789"),
        Some(&body),
    );
    assert_eq!(st_b, 201, "tenant B upload failed: {resp_b}");
    let vb = json::parse(&resp_b).unwrap();

    assert_eq!(
        va, vb,
        "first upload reply for tenant B must match tenant A field-for-field"
    );
    assert_eq!(
        vb.get("chunk_count").and_then(|v| v.as_i64()),
        Some(expected_chunks)
    );
    assert_eq!(vb.get("deduped_chunks").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(
        vb.get("stored_bytes").and_then(|v| v.as_i64()),
        Some(payload.len() as i64)
    );

    // Tenant B's own second upload (already owned) still reports physical dedup.
    let (st_b2, resp_b2) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-tb-key-0123456789"),
        Some(&body),
    );
    assert_eq!(st_b2, 201, "tenant B re-upload failed: {resp_b2}");
    let vb2 = json::parse(&resp_b2).unwrap();
    assert!(
        vb2.get("deduped_chunks").and_then(|v| v.as_i64()).unwrap_or(0) > 0,
        "tenant B own re-upload should report dedup: {resp_b2}"
    );

    // Empty blob (0 bytes) also matches field-for-field (chunk_count == 0).
    let empty_body = r#"{"data_b64":""}"#;
    let (_, ea) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-ta-key-0123456789"),
        Some(empty_body),
    );
    let (_, eb) = http_req(
        &addr,
        "POST",
        "/api/v1/blobs",
        Some("blob-tb-key-0123456789"),
        Some(empty_body),
    );
    assert_eq!(json::parse(&ea).unwrap(), json::parse(&eb).unwrap());

    srv.stop();
}

// =============================================================================
// 5. Branch tenant scope preserves RLS column and isolates `default`
// =============================================================================

#[test]
fn branch_tenant_scope_preserves_rls_column_and_isolates_default() {
    let dir = DirGuard::new("branch_rls_col_scope");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();

    db.create_role(RoleDef {
        role_name: "su".into(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("br-su-key-0123456789".into()),
        created_ns: now_ns(),
    })
    .unwrap();

    for (rname, rkey, col, val) in [
        ("ta", "br-ta-key-0123456789", "project_id", "t-A"),
        ("tb", "br-tb-key-0123456789", "project_id", "t-B"),
        ("tc", "br-tc-key-0123456789", "org_id", "t-A"),
        ("td", "br-td-key-0123456789", "project_id", "default"),
    ] {
        db.create_role(RoleDef {
            role_name: rname.into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::from(["*".into()]),
            api_key: Some(rkey.into()),
            created_ns: now_ns(),
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{rname}"),
            table_name: "spans".into(),
            role_name: rname.into(),
            filter_column: col.into(),
            filter_value: val.into(),
            created_ns: now_ns(),
        })
        .unwrap();
    }

    db.ingest_spans(vec![
        make_span(TraceId::new_random(), "t-A", "sa", Some("orgA")),
        make_span(TraceId::new_random(), "t-B", "sb", Some("orgB")),
        make_span(TraceId::new_random(), "default", "sd", Some("orgD")),
    ])
    .unwrap();
    db.flush().unwrap();

    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let addr = srv.addr.clone();

    // ta (project_id = 't-A') creates branch a1; su creates unscoped adm_unscoped.
    let (st, body) = http_sql(
        &addr,
        Some("br-ta-key-0123456789"),
        "CREATE BRANCH a1 DESCRIPTION 'A private branch'",
    );
    assert_eq!(st, 200, "ta CREATE BRANCH a1 failed: {body}");

    let (st, body) = http_sql(
        &addr,
        Some("br-su-key-0123456789"),
        "CREATE BRANCH adm_unscoped DESCRIPTION 'operator branch'",
    );
    assert_eq!(st, 200, "su CREATE BRANCH adm_unscoped failed: {body}");

    // tc (org_id = 't-A') must NOT see, diff, merge, or fork ta's branch a1.
    let (st, body) = http_sql(&addr, Some("br-tc-key-0123456789"), "SHOW BRANCHES");
    assert_eq!(st, 200);
    assert!(!body.contains("a1"), "tc SHOW BRANCHES must not list a1: {body}");

    let (st, body) = http_req(
        &addr,
        "GET",
        "/api/v1/branches",
        Some("br-tc-key-0123456789"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(json::parse(&body).unwrap().get("count").and_then(|v| v.as_i64()), Some(0));

    for sql in [
        "DIFF BRANCH main VS a1",
        "MERGE BRANCH a1 INTO main",
        "CREATE BRANCH tc_fork FROM a1",
    ] {
        let (st, body) = http_sql(&addr, Some("br-tc-key-0123456789"), sql);
        assert!(st >= 400, "tc `{sql}` must fail, got {st}: {body}");
    }
    let (st, body) = http_req(
        &addr,
        "POST",
        "/api/v1/branches",
        Some("br-tc-key-0123456789"),
        Some(r#"{"name":"tc_rest","parent":"a1"}"#),
    );
    assert!(st >= 400, "tc REST fork of a1 must fail, got {st}: {body}");

    // ta's branch list remains strictly ['a1'].
    let (st, body) = http_req(
        &addr,
        "GET",
        "/api/v1/branches",
        Some("br-ta-key-0123456789"),
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(json::parse(&body).unwrap().get("count").and_then(|v| v.as_i64()), Some(1));

    // td (project_id = 'default') must NOT see or fork unscoped admin branch adm_unscoped.
    let (st, body) = http_sql(&addr, Some("br-td-key-0123456789"), "SHOW BRANCHES");
    assert_eq!(st, 200);
    assert!(
        !body.contains("adm_unscoped"),
        "td SHOW BRANCHES must not list adm_unscoped: {body}"
    );
    let (st, body) = http_sql(
        &addr,
        Some("br-td-key-0123456789"),
        "CREATE BRANCH td_fork FROM adm_unscoped",
    );
    assert!(st >= 400, "td fork of adm_unscoped must fail, got {st}: {body}");

    // Control: tb (project_id = 't-B') gets 403 on explicit TENANT 't-A' and 'project_id=t-A'.
    for bad_t in ["t-A", "project_id=t-A"] {
        let (st, body) = http_sql(
            &addr,
            Some("br-tb-key-0123456789"),
            &format!("SHOW BRANCHES TENANT '{bad_t}'"),
        );
        assert_eq!(st, 403, "tb explicit TENANT '{bad_t}' must return 403: {body}");
    }

    srv.stop();
}

// =============================================================================
// 6. currentUser() / current_user() in global aggregates without GROUP BY
// =============================================================================

#[test]
fn current_user_in_global_aggregate_returns_authenticated_role() {
    let dir = DirGuard::new("current_user_global_agg");
    let keys_path = dir.0.join("keys.txt");
    let admin_key = "cu-admin-key-0123456789";
    let ops_key = "cu-ops-key-0123456789";
    fs::write(&keys_path, format!("admin:{admin_key}\nops:{ops_key}\n")).unwrap();

    let (mut srv, http_port, pg_port, ch_port) = spawn_serve(&dir.0, Some(&keys_path));
    let addr = format!("127.0.0.1:{http_port}");

    assert_eq!(
        http_sql(
            &addr,
            Some(admin_key),
            "CREATE TABLE t1 (id Int64) ENGINE = MergeTree ORDER BY id"
        )
        .0,
        200
    );
    assert_eq!(
        http_sql(&addr, Some(admin_key), "INSERT INTO t1 VALUES (1), (2)").0,
        200
    );

    let cases = [
        ("SELECT currentUser() AS u, count() AS n FROM t1", "ops", "n", "2"),
        ("SELECT current_user() AS u, max(id) AS m FROM t1", "ops", "m", "2"),
        (
            "SELECT upper(currentUser()) AS u, count() AS n FROM t1",
            "OPS",
            "n",
            "2",
        ),
        (
            "SELECT currentUser() AS u, count() AS n FROM t1 HAVING currentUser() = 'ops'",
            "ops",
            "n",
            "2",
        ),
    ];

    let mut pg_ops = pg_scram_connect(pg_port, "ops", ops_key).unwrap();
    for (sql, exp_user, agg_col, exp_num) in cases {
        // HTTP /api/v1/query
        let (st, body) = http_sql(&addr, Some(ops_key), sql);
        assert_eq!(st, 200, "HTTP `{sql}` failed: {body}");
        let v = json::parse(&body).unwrap();
        let row = &v
            .get("rows")
            .and_then(|r| r.as_array())
            .unwrap()[0];
        assert_eq!(
            row.get("u").and_then(|x| x.as_str()),
            Some(exp_user),
            "HTTP `{sql}` wrong user: {body}"
        );
        assert_eq!(
            row.get(agg_col)
                .and_then(|x| x.as_i64())
                .map(|n| n.to_string())
                .as_deref(),
            Some(exp_num),
            "HTTP `{sql}` wrong agg: {body}"
        );

        // PGwire
        let pg_rows = pg_query(&mut pg_ops, sql).unwrap();
        assert_eq!(
            pg_rows[0][0].as_deref(),
            Some(exp_user),
            "PGwire `{sql}` wrong user: {pg_rows:?}"
        );
        assert_eq!(
            pg_rows[0][1].as_deref(),
            Some(exp_num),
            "PGwire `{sql}` wrong agg: {pg_rows:?}"
        );

        // ClickHouse Native TCP
        let ch_rows = ch_tcp_query(ch_port, ops_key, sql).unwrap();
        assert_eq!(
            ch_rows[0][0], exp_user,
            "ClickHouse TCP `{sql}` wrong user: {ch_rows:?}"
        );
        assert_eq!(
            ch_rows[0][1], exp_num,
            "ClickHouse TCP `{sql}` wrong agg: {ch_rows:?}"
        );
    }

    // HAVING negative control: currentUser() = 'default' must yield 0 rows for ops.
    let (st, body) = http_sql(
        &addr,
        Some(ops_key),
        "SELECT currentUser() AS u, count() AS n FROM t1 HAVING currentUser() = 'default'",
    );
    assert_eq!(st, 200, "HTTP HAVING negative control failed: {body}");
    assert_eq!(
        json::parse(&body)
            .unwrap()
            .get("rows")
            .and_then(|r| r.as_array())
            .unwrap()
            .len(),
        0,
        "HAVING currentUser() = 'default' must match 0 rows for ops: {body}"
    );

    srv.stop();
}
