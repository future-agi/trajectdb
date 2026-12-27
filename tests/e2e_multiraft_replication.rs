//! E2E tests against the shipped `trajectdb` binary (`serve` + `coordinator`).
//!
//! Uses only shipped binary CLI flags and APIs present on the pre-fix baseline so this test file
//! compiles and runs directly on both the pre-fix baseline (failing on the single-replica bug) and
//! the fix commit (passing).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn kill_now(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

/// Serialize heavy multi-process cluster tests and track allocated ports so parallel
/// `cargo test --locked` never hits ephemeral-port TOCTOU collisions or 12s startup starvation.
static CLUSTER_TEST_LOCK: Mutex<()> = Mutex::new(());
static USED_PORTS: Mutex<Option<HashSet<u16>>> = Mutex::new(None);

fn free_port() -> u16 {
    let mut used = USED_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let set = used.get_or_insert_with(HashSet::new);
    for _ in 0..256 {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let p = l.local_addr().expect("local_addr").port();
        if set.insert(p) {
            return p;
        }
    }
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local_addr").port()
}

fn make_temp_dir(prefix: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    p.push(format!(
        "trajectdb_v129_{prefix}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&p).expect("create temp dir");
    p
}

fn wait_until<F>(timeout: Duration, desc: &str, mut pred: F)
where
    F: FnMut() -> bool,
{
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return;
        }
        thread::sleep(Duration::from_millis(40));
    }
    panic!("timed out after {:?} waiting for: {desc}", timeout);
}

fn http_req_raw(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid socket addr"),
        Duration::from_secs(3),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let body_bytes = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body_bytes.len()
    );
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_ct && !body_bytes.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes)?;
    }
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "missing HTTP header end")
        })?;
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut content_type = "application/json; charset=utf-8".to_string();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-type")
        {
            content_type = v.trim().to_string();
        }
    }
    let mut resp_body = raw[header_end + 4..].to_vec();
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        resp_body = decode_chunked(&resp_body);
    }
    Ok((status, content_type, resp_body))
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> std::io::Result<(u16, String)> {
    let (st, _ct, bytes) = http_req_raw(addr, method, path, headers, body)?;
    Ok((st, String::from_utf8_lossy(&bytes).into_owned()))
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(rel) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = String::from_utf8_lossy(&data[pos..pos + rel]);
        let sz = usize::from_str_radix(sz_str.split(';').next().unwrap_or("").trim(), 16)
            .unwrap_or(0);
        pos += rel + 2;
        if sz == 0 || pos + sz > data.len() {
            break;
        }
        out.extend_from_slice(&data[pos..pos + sz]);
        pos += sz + 2;
    }
    out
}

fn sql_query_count(addr: &str, headers: &[(&str, &str)], sql: &str) -> Result<i64, String> {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(m).to_canonical_string();
    let (st, resp) = http_req(addr, "POST", "/api/v1/query", headers, Some(body.as_bytes()))
        .map_err(|e| format!("connect/io error: {e}"))?;
    if st != 200 {
        return Err(format!("HTTP {st}: {resp}"));
    }
    let val = json::parse(&resp).map_err(|e| format!("bad JSON '{resp}': {e}"))?;
    let rows = val
        .get("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("missing rows in '{resp}'"))?;
    let first = rows
        .first()
        .ok_or_else(|| format!("empty rows in '{resp}'"))?;
    let cell = match first {
        JsonValue::Array(a) => a.first(),
        JsonValue::Object(map) => map.values().next(),
        _ => None,
    }
    .ok_or_else(|| format!("missing cell in '{resp}'"))?;
    cell.as_i64()
        .or_else(|| cell.as_u64().map(|u| u as i64))
        .or_else(|| cell.as_f64().map(|f| f as i64))
        .ok_or_else(|| format!("non-numeric count cell {cell:?} in '{resp}'"))
}

fn sql_exec(addr: &str, headers: &[(&str, &str)], sql: &str) -> (u16, String) {
    let mut m = BTreeMap::new();
    m.insert("query".into(), JsonValue::String(sql.into()));
    let body = JsonValue::Object(m).to_canonical_string();
    http_req(addr, "POST", "/api/v1/query", headers, Some(body.as_bytes()))
        .expect("sql_exec http")
}


fn pg_simple_query_expect_ok(addr: &str, user: &str, sql: &str) {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid pg addr"),
        Duration::from_secs(3),
    )
    .expect("connect pgwire");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    let mut startup_body = Vec::new();
    startup_body.extend_from_slice(&196608i32.to_be_bytes());
    startup_body.extend_from_slice(b"user\0");
    startup_body.extend_from_slice(user.as_bytes());
    startup_body.push(0);
    startup_body.extend_from_slice(b"database\0default\0\0");
    let len = (startup_body.len() + 4) as i32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&startup_body).unwrap();
    stream.flush().unwrap();

    let mut buf = [0u8; 4096];
    let mut startup_buf = Vec::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        startup_buf.extend_from_slice(&buf[..n]);
        if startup_buf
            .windows(6)
            .any(|w| w[0] == b'Z' && w[1..5] == 5i32.to_be_bytes())
        {
            break;
        }
    }

    let mut qmsg = Vec::new();
    qmsg.push(b'Q');
    let qlen = (sql.len() + 5) as i32;
    qmsg.extend_from_slice(&qlen.to_be_bytes());
    qmsg.extend_from_slice(sql.as_bytes());
    qmsg.push(0);
    stream.write_all(&qmsg).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let qstart = Instant::now();
    while qstart.elapsed() < Duration::from_secs(5) {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(6).any(|w| w[0] == b'Z' && w[1..5] == 5i32.to_be_bytes()) {
            break;
        }
    }
    assert!(
        resp.first() != Some(&b'E') && resp.windows(7).any(|w| w == b"SELECT "),
        "expected PG read-only SELECT positive control to succeed, got: {:?}",
        String::from_utf8_lossy(&resp)
    );
}

fn ch_write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn ch_write_str(out: &mut Vec<u8>, s: &str) {
    ch_write_varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn ch_read_varint(s: &mut TcpStream) -> std::io::Result<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        s.read_exact(&mut b)?;
        res |= ((b[0] & 0x7f) as u64) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(res);
        }
        shift += 7;
        if shift >= 64 {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "varint overflow"));
        }
    }
}

fn ch_read_str(s: &mut TcpStream) -> std::io::Result<String> {
    let len = ch_read_varint(s)? as usize;
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Minimal ClickHouse Native TCP ClientHello + ClientQuery probe against the live `trajectdb serve` binary.
fn ch_tcp_query_on_binary(addr: &str, sql: &str) -> Result<(), String> {
    let mut s = TcpStream::connect_timeout(
        &addr.parse().expect("valid ch addr"),
        Duration::from_secs(3),
    )
    .map_err(|e| format!("connect ch tcp: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // ClientHello (protocol rev 54453 -> no extra addendum needed)
    let client_rev: u64 = 54453;
    let mut hello = Vec::new();
    ch_write_varint(&mut hello, 0); // Client::Hello
    ch_write_str(&mut hello, "tdb-probe");
    ch_write_varint(&mut hello, 24);
    ch_write_varint(&mut hello, 8);
    ch_write_varint(&mut hello, client_rev);
    ch_write_str(&mut hello, "default");
    ch_write_str(&mut hello, "default");
    ch_write_str(&mut hello, "");
    s.write_all(&hello).map_err(|e| format!("write hello: {e}"))?;
    s.flush().map_err(|e| format!("flush hello: {e}"))?;

    let stype = ch_read_varint(&mut s).map_err(|e| format!("read server hello type: {e}"))?;
    if stype != 0 {
        return Err(format!("expected Server::Hello (0), got {stype}"));
    }
    let _sname = ch_read_str(&mut s).map_err(|e| format!("read sname: {e}"))?;
    let _maj = ch_read_varint(&mut s).map_err(|e| format!("read maj: {e}"))?;
    let _min = ch_read_varint(&mut s).map_err(|e| format!("read min: {e}"))?;
    let srev = ch_read_varint(&mut s).map_err(|e| format!("read srev: {e}"))?;
    let rev = srev.min(client_rev);
    if rev >= 54058 {
        let _ = ch_read_str(&mut s);
    }
    if rev >= 54372 {
        let _ = ch_read_str(&mut s);
    }
    if rev >= 54401 {
        let _ = ch_read_varint(&mut s);
    }

    // ClientQuery (packet type 1)
    let mut q = Vec::new();
    ch_write_varint(&mut q, 1); // CLIENT_QUERY
    ch_write_str(&mut q, "q-tdb");
    q.push(0); // ClientInfo::query_kind = NO_QUERY
    ch_write_str(&mut q, ""); // empty settings terminator
    if rev >= 54441 {
        ch_write_str(&mut q, ""); // interserver secret
    }
    ch_write_varint(&mut q, 2); // stage = Complete
    ch_write_varint(&mut q, 0); // compression = None
    ch_write_str(&mut q, sql);
    // Empty ClientData block (packet type 2 + empty table name + BlockInfo + 0 cols + 0 rows)
    ch_write_varint(&mut q, 2);
    ch_write_str(&mut q, "");
    ch_write_varint(&mut q, 1);
    q.push(0);
    ch_write_varint(&mut q, 2);
    q.extend_from_slice(&(-1i32).to_le_bytes());
    ch_write_varint(&mut q, 0);
    ch_write_varint(&mut q, 0);
    ch_write_varint(&mut q, 0);
    s.write_all(&q).map_err(|e| format!("write query: {e}"))?;
    s.flush().map_err(|e| format!("flush query: {e}"))?;

    // Drain server response packets until Server::EndOfStream (5) or Server::Exception (2)
    let mut raw_resp = Vec::new();
    let mut tmp = [0u8; 4096];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        match s.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                raw_resp.extend_from_slice(&tmp[..n]);
                let txt = String::from_utf8_lossy(&raw_resp);
                if txt.contains("multi-raft") || txt.contains("DB::Exception") || txt.contains("READONLY") {
                    return Err(txt.into_owned());
                }
                // Packet type 5 (EndOfStream) is the final single byte in a clean response
                if raw_resp.last() == Some(&5u8) {
                    return Ok(());
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock || e.kind() == std::io::ErrorKind::TimedOut => break,
            Err(e) => return Err(format!("read query resp: {e}")),
        }
    }
    let txt = String::from_utf8_lossy(&raw_resp).into_owned();
    if txt.contains("multi-raft") || txt.contains("Exception") {
        Err(txt)
    } else if raw_resp.contains(&5u8) {
        Ok(())
    } else {
        Err(format!("unexpected ClickHouse TCP response: {txt:?}"))
    }
}
fn raft_commit_index(raft_addr: &str, shard_id: u32) -> Option<(String, u64, u64)> {
    let (st, body) = http_req(
        raft_addr,
        "GET",
        &format!("/raft/group/{shard_id}/status"),
        &[],
        None,
    )
    .ok()?;
    if st != 200 {
        return None;
    }
    let v = json::parse(&body).ok()?;
    let role = v.get("role")?.as_str()?.to_string();
    let commit_index = v.get("commit_index")?.as_u64()?;
    let applied_index = v.get("last_applied")?.as_u64()?;
    Some((role, commit_index, applied_index))
}

fn max_raft_commit_index(raft_addrs: &[String], shard_id: u32) -> u64 {
    raft_addrs
        .iter()
        .filter_map(|a| raft_commit_index(a, shard_id).map(|(_, ci, _)| ci))
        .max()
        .unwrap_or(0)
}

fn wait_all_replicas_applied(raft_addrs: &[String], shard_id: u32, target_commit: u64) {
    wait_until(
        Duration::from_secs(10),
        &format!("all replicas applied >= {target_commit}"),
        || {
            raft_addrs.iter().all(|a| {
                raft_commit_index(a, shard_id)
                    .is_some_and(|(_, ci, ai)| ci >= target_commit && ai >= target_commit)
            })
        },
    );
}

fn base64url_encode_nopad(data: &[u8]) -> String {
    trajectdb::codec::base64::base64_encode(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

fn build_hs256_jwt(secret: &str, issuer: &str, audience: &str, sub: &str, roles: &[&str]) -> String {
    use trajectdb::crypto::blake3::hmac_sha256;

    let hdr = r#"{"alg":"HS256","typ":"JWT"}"#;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut claims = BTreeMap::new();
    claims.insert("iss".into(), JsonValue::String(issuer.into()));
    claims.insert("aud".into(), JsonValue::String(audience.into()));
    claims.insert("sub".into(), JsonValue::String(sub.into()));
    claims.insert("iat".into(), JsonValue::Int(now_s - 5));
    claims.insert("exp".into(), JsonValue::Int(now_s + 3600));
    if let Some(first_role) = roles.first() {
        claims.insert("role".into(), JsonValue::String((*first_role).into()));
    }
    claims.insert(
        "roles".into(),
        JsonValue::Array(roles.iter().map(|r| JsonValue::String((*r).into())).collect()),
    );
    let payload = JsonValue::Object(claims).to_canonical_string();
    let signing_input = format!(
        "{}.{}",
        base64url_encode_nopad(hdr.as_bytes()),
        base64url_encode_nopad(payload.as_bytes())
    );
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode_nopad(&sig))
}

fn make_otlp_json_batch(prefix: &str, count: usize) -> Vec<u8> {
    let mut spans = Vec::with_capacity(count);
    let base_ns = 1_760_000_000_000_000_000u64;
    for i in 0..count {
        let tid = format!("{:032x}", 0xA000_0000_0000_0000u128 + (i as u128) + 1);
        let sid = format!("{:016x}", 0xB000_0000_0000_0000u64 + (i as u64) + 1);
        spans.push(format!(
            r#"{{"traceId":"{tid}","spanId":"{sid}","name":"{prefix}_span_{i}","startTimeUnixNano":"{}","endTimeUnixNano":"{}","attributes":[{{"key":"user.id","value":{{"stringValue":"u_otlp_{i}"}}}}]}}"#,
            base_ns + (i as u64) * 1_000_000,
            base_ns + (i as u64) * 1_000_000 + 500_000
        ));
    }
    format!(
        r#"{{"resourceSpans":[{{"resource":{{"attributes":[{{"key":"service.name","value":{{"stringValue":"tdb-test"}}}}]}},"scopeSpans":[{{"spans":[{}]}}]}}]}}"#,
        spans.join(",")
    )
    .into_bytes()
}

/// Minimal PostgreSQL v3 startup + SimpleQuery probe checking that direct writes on a
/// Multi-Raft replica's PG wire listener are rejected with an ErrorResponse ('E')!
fn pg_simple_query_expect_error(addr: &str, user: &str, sql: &str) -> String {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid pg addr"),
        Duration::from_secs(3),
    )
    .expect("connect pgwire");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // StartupMessage: protocol 3.0 (196608) + user + database + \0
    let mut startup_body = Vec::new();
    startup_body.extend_from_slice(&196608i32.to_be_bytes());
    startup_body.extend_from_slice(b"user\0");
    startup_body.extend_from_slice(user.as_bytes());
    startup_body.push(0);
    startup_body.extend_from_slice(b"database\0default\0\0");
    let len = (startup_body.len() + 4) as i32;
    stream.write_all(&len.to_be_bytes()).unwrap();
    stream.write_all(&startup_body).unwrap();
    stream.flush().unwrap();

    // Read until ReadyForQuery ('Z', len=5, state byte) across any number of TCP reads
    let mut buf = [0u8; 4096];
    let mut startup_buf = Vec::new();
    let mut ready = false;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        startup_buf.extend_from_slice(&buf[..n]);
        if startup_buf
            .windows(6)
            .any(|w| w[0] == b'Z' && w[1..5] == 5i32.to_be_bytes())
        {
            ready = true;
            break;
        }
    }
    assert!(
        ready,
        "pgwire startup did not reach ReadyForQuery; received {} bytes: {:?}",
        startup_buf.len(),
        String::from_utf8_lossy(&startup_buf)
    );

    // Send SimpleQuery ('Q')
    let mut qmsg = Vec::new();
    qmsg.push(b'Q');
    let qlen = (sql.len() + 5) as i32;
    qmsg.extend_from_slice(&qlen.to_be_bytes());
    qmsg.extend_from_slice(sql.as_bytes());
    qmsg.push(0);
    stream.write_all(&qmsg).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    for _ in 0..10 {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        if resp.windows(6).any(|w| w[0] == b'Z' && w[1..5] == 5i32.to_be_bytes()) {
            break;
        }
    }
    let text = String::from_utf8_lossy(&resp).into_owned();
    assert!(
        resp.first() == Some(&b'E') || text.contains("25006") || text.contains("multi-raft"),
        "expected PG ErrorResponse rejecting direct write on Multi-Raft replica, got: {text:?}"
    );
    text
}

/// Minimal HTTP/2 cleartext (h2c) prior-knowledge OTLP/gRPC Export probe verifying that direct
/// gRPC OTLP writes on a Multi-Raft replica's gRPC listener fail with gRPC UNAVAILABLE (14)!
fn grpc_otlp_export_expect_rejected(addr: &str, auth_header: Option<&str>) {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid grpc addr"),
        Duration::from_secs(3),
    )
    .expect("connect grpc");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // HTTP/2 connection preface + empty client SETTINGS frame
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .unwrap();
    stream.write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]).unwrap();

    // Encode minimal literal-without-indexing HPACK headers for stream 1 (with RFC 7541 7-bit string length)
    fn enc_hpack_str(out: &mut Vec<u8>, s: &str) {
        let mut n = s.len();
        if n < 127 {
            out.push(n as u8);
        } else {
            out.push(127u8);
            n -= 127;
            while n >= 128 {
                out.push(((n & 0x7f) as u8) | 0x80);
                n >>= 7;
            }
            out.push(n as u8);
        }
        out.extend_from_slice(s.as_bytes());
    }
    fn enc_hdr(out: &mut Vec<u8>, name: &str, val: &str) {
        out.push(0x00); // literal header field without indexing, new name
        enc_hpack_str(out, name);
        enc_hpack_str(out, val);
    }
    let mut hpack = Vec::new();
    enc_hdr(&mut hpack, ":method", "POST");
    enc_hdr(&mut hpack, ":scheme", "http");
    enc_hdr(
        &mut hpack,
        ":path",
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
    );
    enc_hdr(&mut hpack, "content-type", "application/grpc");
    if let Some(auth) = auth_header {
        enc_hdr(&mut hpack, "authorization", auth);
    }
    // HEADERS frame (type=1, flags=END_HEADERS(0x04), stream=1)
    let hlen = hpack.len() as u32;
    stream
        .write_all(&[
            ((hlen >> 16) & 0xff) as u8,
            ((hlen >> 8) & 0xff) as u8,
            (hlen & 0xff) as u8,
            0x01,
            0x04,
            0,
            0,
            0,
            1,
        ])
        .unwrap();
    stream.write_all(&hpack).unwrap();
    // DATA frame with empty gRPC message (5 bytes: 0, 0,0,0,0) + END_STREAM(0x01)
    stream
        .write_all(&[0, 0, 5, 0x00, 0x01, 0, 0, 0, 1, 0, 0, 0, 0, 0])
        .unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&buf[..n]);
                let txt = String::from_utf8_lossy(&resp);
                if txt.contains("multi-raft") || txt.contains("grpc-status") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let txt = String::from_utf8_lossy(&resp);
    assert!(
        txt.contains("multi-raft") || txt.contains("14") || txt.contains("UNAVAILABLE"),
        "expected gRPC OTLP direct write on Multi-Raft replica to be rejected, got: {txt:?}"
    );
}

fn run_tdb_auth_mode_suite(mode: &str) {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(&format!("tdb_{mode}"));

    let http_ports = [free_port(), free_port(), free_port()];
    let raft_ports = [free_port(), free_port(), free_port()];
    let coord_port = free_port();
    let pg_port0 = free_port();
    let grpc_port0 = free_port();
    let ch_port0 = free_port();

    let http_addrs: Vec<String> = http_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let raft_addrs: Vec<String> = raft_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let coord_addr = format!("127.0.0.1:{coord_port}");

    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let multi_raft_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0],
        raft_addrs[0],
        http_addrs[1],
        raft_addrs[1],
        http_addrs[2],
        raft_addrs[2]
    );

    let keys_file = dir.join("api_keys.json");
    let writer_key = "tdb_writer_secret_key_01";
    let admin_key = "tdb_admin_secret_key_01";
    let oidc_secret = "tdb-oidc-hs256-super-secret-32-bytes!";
    let oidc_issuer = "https://idp.tdb.local";
    let oidc_aud = "trajectdb-tdb";

    let mut extra_serve_args: Vec<String> = Vec::new();
    let mut extra_coord_args: Vec<String> = Vec::new();
    let caller_auth_header: String;
    let admin_auth_header: String;

    match mode {
        "api_key" => {
            fs::write(
                &keys_file,
                format!("admin:{admin_key}\nwriter_role:{writer_key}\n"),
            )
            .unwrap();
            extra_serve_args.extend(["--api-keys-file".into(), keys_file.to_str().unwrap().into()]);
            extra_coord_args.extend(["--api-keys-file".into(), keys_file.to_str().unwrap().into()]);
            caller_auth_header = format!("Bearer {writer_key}");
            admin_auth_header = format!("Bearer {admin_key}");
        }
        "admin" => {
            fs::write(&keys_file, format!("admin:{admin_key}\n")).unwrap();
            extra_serve_args.extend(["--api-keys-file".into(), keys_file.to_str().unwrap().into()]);
            extra_coord_args.extend(["--api-keys-file".into(), keys_file.to_str().unwrap().into()]);
            caller_auth_header = format!("Bearer {admin_key}");
            admin_auth_header = format!("Bearer {admin_key}");
        }
        "oidc" => {
            let oidc_flags: Vec<String> = vec![
                "--oidc-issuer".into(),
                oidc_issuer.into(),
                "--oidc-audience".into(),
                oidc_aud.into(),
                "--oidc-hs256-secret".into(),
                oidc_secret.into(),
                "--oidc-admin-roles".into(),
                "platform_admin".into(),
                "--oidc-write-roles".into(),
                "writer".into(),
            ];
            extra_serve_args.extend(oidc_flags.clone());
            extra_coord_args.extend(oidc_flags);
            let jwt = build_hs256_jwt(
                oidc_secret,
                oidc_issuer,
                oidc_aud,
                "alice@tdb.local",
                &["platform_admin", "writer"],
            );
            caller_auth_header = format!("Bearer {jwt}");
            admin_auth_header = format!("Bearer {jwt}");
        }
        other => panic!("unexpected mode {other}"),
    }

    // Also used to restart a replica after a SIGKILL, with the same data directory and ports.
    let spawn_replica = |idx: usize| -> ChildGuard {
        let node_id = (idx + 1) as u64;
        let data_dir = dir.join(format!("node_{node_id}"));
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--node-id",
            &format!("tdb-{mode}-n{node_id}"),
            "--bind",
            &http_addrs[idx],
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--wal-fsync-every",
            "1",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id.to_string(),
            "--multi-raft-bind",
            &raft_addrs[idx],
            "--multi-raft-peers",
            &peers_spec,
            "--multi-raft-heartbeat-ms",
            "100",
            "--multi-raft-election-timeout-ms",
            "1000",
        ]);
        if idx == 0 {
            // Expose PG, gRPC, and ClickHouse TCP listeners on replica 0 to verify direct write rejection across all auth modes!
            cmd.args([
                "--pg-bind",
                &format!("127.0.0.1:{pg_port0}"),
                "--grpc-bind",
                &format!("127.0.0.1:{grpc_port0}"),
                "--clickhouse-tcp-port",
                &ch_port0.to_string(),
            ]);
        }
        cmd.args(&extra_serve_args);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        ChildGuard::new(cmd.spawn().expect("spawn serve"))
    };
    let mut shard_procs: Vec<ChildGuard> = (0..3usize).map(&spawn_replica).collect();

    let mut coord_cmd = Command::new(bin);
    coord_cmd.args([
        "coordinator",
        "--bind",
        &coord_addr,
        "--workers",
        "8",
        "--drain-secs",
        "0",
        "--multi-raft-shards",
        &multi_raft_spec,
    ]);
    coord_cmd.args(&extra_coord_args);
    coord_cmd.stdout(Stdio::null()).stderr(Stdio::null());
    let _coord = ChildGuard::new(coord_cmd.spawn().expect("spawn coordinator"));

    wait_until(
        Duration::from_secs(12),
        &format!("[{mode}] all 3 replicas + coordinator healthy"),
        || {
            http_addrs
                .iter()
                .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
                && http_req(&coord_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        },
    );

    // Wait for Multi-Raft leader election + initial no-op commit
    wait_until(
        Duration::from_secs(12),
        &format!("[{mode}] Multi-Raft leader elected"),
        || {
            raft_addrs
                .iter()
                .any(|a| raft_commit_index(a, 0).is_some_and(|(r, ci, _)| r.eq_ignore_ascii_case("LEADER") && ci >= 1))
        },
    );

    let caller_hdrs = [("Authorization", caller_auth_header.as_str())];
    let admin_hdrs = [("Authorization", admin_auth_header.as_str())];

    // Verify unauthenticated write fails closed (401) in every auth mode!
    let (unauth_st, _) = http_req(
        &coord_addr,
        "POST",
        "/v1/traces",
        &[],
        Some(&make_otlp_json_batch("unauth", 1)),
    )
    .expect("unauth OTLP req");
    assert_eq!(
        unauth_st, 401,
        "[{mode}] unauthenticated OTLP write must be rejected with 401"
    );

    // 1. OTLP POST /v1/traces with 10 spans -> must commit via Raft & advance commit_index!
    let ci_before_otlp = max_raft_commit_index(&raft_addrs, 0);
    let otlp_body = make_otlp_json_batch(&format!("otlp_{mode}"), 10);
    let (st, resp) = http_req(&coord_addr, "POST", "/v1/traces", &caller_hdrs, Some(&otlp_body))
        .expect("OTLP POST");
    assert_eq!(st, 200, "[{mode}] POST /v1/traces failed: {resp}");
    let ci_after_otlp = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_otlp > ci_before_otlp,
        "[{mode}] commit_index MUST advance on /v1/traces ({ci_before_otlp} -> {ci_after_otlp})"
    );
    wait_all_replicas_applied(&raft_addrs, 0, ci_after_otlp);
    for (i, addr) in http_addrs.iter().enumerate() {
        let cnt = sql_query_count(addr, &admin_hdrs, "SELECT count() FROM spans")
            .unwrap_or_else(|e| panic!("[{mode}] replica {i} spans count err: {e}"));
        assert_eq!(cnt, 10, "[{mode}] replica {i} must hold all 10 OTLP spans locally");
    }

    // 2. Keyed writes: /api/v1/annotations + /api/v1/memories (plus multimodal/robotics/rl/voice!)
    let sample_tid = format!("{:032x}", 0xA000_0000_0000_0001u128);
    let ci_before_ann = max_raft_commit_index(&raft_addrs, 0);
    for k in 0..2 {
        let ann_body = format!(
            r#"{{"trace_id":"{sample_tid}","name":"human_review_{k}","label":"pass","score":0.95,"comment":"great_{k}","annotator":"reviewer"}}"#
        );
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/annotations",
            &caller_hdrs,
            Some(ann_body.as_bytes()),
        )
        .expect("POST annotations");
        assert!(
            (200..300).contains(&st),
            "[{mode}] POST /api/v1/annotations failed HTTP {st}: {resp}"
        );
    }
    let ci_after_ann = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_ann > ci_before_ann,
        "[{mode}] commit_index MUST advance on /api/v1/annotations"
    );

    let ci_before_mem = max_raft_commit_index(&raft_addrs, 0);
    for k in 0..2 {
        let mem_body = format!(
            r#"{{"user_id":"user_mem_1","content":"important memory item {k}","tier":"semantic"}}"#
        );
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/memories",
            &caller_hdrs,
            Some(mem_body.as_bytes()),
        )
        .expect("POST memories");
        assert!(
            (200..300).contains(&st),
            "[{mode}] POST /api/v1/memories failed HTTP {st}: {resp}"
        );
    }
    let ci_after_mem = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_mem > ci_before_mem,
        "[{mode}] commit_index MUST advance on /api/v1/memories"
    );

    // Extra keyed write endpoints: robotics/frames, rl/signals, computer-use, voice/sessions, voice/turns
    let extra_keyed = [
        (
            "/api/v1/robotics/frames",
            format!(r#"{{"trace_id":"{sample_tid}","embodiment_id":"arm_0","episode_id":"ep_1"}}"#),
        ),
        (
            "/api/v1/rl/signals",
            format!(r#"{{"trace_id":"{sample_tid}","reward":1.0,"advantage":0.5}}"#),
        ),
        (
            "/api/v1/computer-use",
            format!(r#"{{"trace_id":"{sample_tid}","action_type":"click","x":10,"y":20}}"#),
        ),
        (
            "/api/v1/voice/sessions",
            format!(r#"{{"trace_id":"{sample_tid}","session_id":"vs_1","user_id":"user_mem_1"}}"#),
        ),
        (
            "/api/v1/voice/turns",
            format!(r#"{{"trace_id":"{sample_tid}","session_id":"vs_1","speaker":"user","transcript":"hello"}}"#),
        ),
        (
            "/api/v1/media",
            format!(r#"{{"trace_id":"{sample_tid}","user_id":"user_mem_1","modality":"SCREENSHOT","mime_type":"image/png","data_text":"hello_media"}}"#),
        ),
        (
            "/api/v1/memories",
            r#"{"id":"mem_only_id_1","user_id":"user_mem_1","content":"only id deterministic"}"#.to_string(),
        ),
        (
            "/api/v1/media/tracks",
            format!(r#"{{"trace_id":"{sample_tid}","user_id":"user_mem_1","modality":"AUDIO","mime_type":"audio/wav"}}"#),
        ),
        // Bodies that name their row only through `id`: the coordinator must promote it into
        // the field each parser reads, or every replica picks its own random id.
        (
            "/api/v1/robotics/frames",
            format!(r#"{{"id":"frm_only_id_1","trace_id":"{sample_tid}","embodiment_id":"arm_0","episode_id":"ep_1"}}"#),
        ),
        (
            "/api/v1/rl/signals",
            format!(r#"{{"id":"rl_only_id_1","trace_id":"{sample_tid}","reward":1.0,"advantage":0.5}}"#),
        ),
        (
            "/api/v1/computer-use",
            format!(r#"{{"id":"act_only_id_1","trace_id":"{sample_tid}","action_type":"click","x":10,"y":20}}"#),
        ),
        (
            "/api/v1/voice/sessions",
            format!(r#"{{"id":"vs_only_id_1","trace_id":"{sample_tid}","user_id":"user_mem_1"}}"#),
        ),
        (
            "/api/v1/voice/turns",
            format!(r#"{{"id":"vt_only_id_1","trace_id":"{sample_tid}","session_id":"vs_1","speaker":"user","transcript":"hello again"}}"#),
        ),
    ];
    for (ep, payload) in &extra_keyed {
        let ci_pre = max_raft_commit_index(&raft_addrs, 0);
        let (st, resp) = http_req(&coord_addr, "POST", ep, &caller_hdrs, Some(payload.as_bytes()))
            .expect("extra keyed POST");
        assert!(
            (200..300).contains(&st),
            "[{mode}] POST {ep} failed HTTP {st}: {resp}"
        );
        let ci_post = max_raft_commit_index(&raft_addrs, 0);
        assert!(ci_post > ci_pre, "[{mode}] commit_index MUST advance on {ep}");
    }

    // A raw image that names its trace is recorded as a media asset row on every replica, with
    // the same asset_id and timestamp_ns (compared with the other media_assets rows below).
    let ci_pre_img = max_raft_commit_index(&raft_addrs, 0);
    let owned_image = format!(
        r#"{{"trace_id":"{sample_tid}","width":2,"height":1,"pixel_format":"rgb8","pixels_b64":"{}"}}"#,
        trajectdb::codec::base64::base64_encode(&[11u8, 22, 33, 44, 55, 66])
    );
    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/media/image",
        &admin_hdrs,
        Some(owned_image.as_bytes()),
    )
    .expect("owned image POST");
    assert!(
        (200..300).contains(&st),
        "[{mode}] POST /api/v1/media/image with a trace_id failed HTTP {st}: {resp}"
    );
    assert!(
        max_raft_commit_index(&raft_addrs, 0) > ci_pre_img,
        "[{mode}] commit_index MUST advance on /api/v1/media/image"
    );

    // 3. CREATE TABLE + INSERT (SQL + ClickHouse HTTP POST / via coordinator!)
    let ddl_hdrs = if mode == "api_key" {
        // Non-admin writer_role may not own DDL unless granted; test DDL with admin_hdrs AND
        // INSERT with caller_hdrs (in OIDC mode, caller_hdrs IS OIDC Bearer!).
        &admin_hdrs
    } else {
        &caller_hdrs
    };
    let ci_before_ddl = max_raft_commit_index(&raft_addrs, 0);
    let (st, resp) = sql_exec(
        &coord_addr,
        ddl_hdrs,
        "CREATE TABLE t_replicated (id Int64, label String) ENGINE=MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "[{mode}] CREATE TABLE failed: {resp}");
    let ci_after_ddl = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_ddl > ci_before_ddl,
        "[{mode}] commit_index MUST advance on CREATE TABLE"
    );

    let ci_before_ins = max_raft_commit_index(&raft_addrs, 0);
    let (st, resp) = sql_exec(
        &coord_addr,
        &caller_hdrs,
        "INSERT INTO t_replicated (id, label) VALUES (1, 'one'), (2, 'two'), (3, 'three')",
    );
    assert_eq!(st, 200, "[{mode}] INSERT INTO t_replicated failed: {resp}");
    let ci_after_ins = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_ins > ci_before_ins,
        "[{mode}] commit_index MUST advance on INSERT"
    );

    // ClickHouse HTTP POST / INSERT via the coordinator MUST replicate via Raft!
    let ci_before_ch = max_raft_commit_index(&raft_addrs, 0);
    let (st_ch, resp_ch) = http_req(
        &coord_addr,
        "POST",
        "/?query=INSERT%20INTO%20t_replicated%20FORMAT%20JSONEachRow",
        &caller_hdrs,
        Some(b"{\"id\":4,\"label\":\"ch_http_four\"}\n"),
    )
    .expect("coordinator ClickHouse HTTP INSERT");
    assert_eq!(
        st_ch, 200,
        "[{mode}] coordinator ClickHouse HTTP INSERT failed ({st_ch}): {resp_ch}"
    );
    let ci_after_ch = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_ch > ci_before_ch,
        "[{mode}] commit_index MUST advance on coordinator ClickHouse HTTP INSERT"
    );

    // MCP `trajectdb_store_memory` and `trajectdb_query_sql` INSERT through coordinator MUST replicate via Raft!
    let ci_before_mcp_mem = max_raft_commit_index(&raft_addrs, 0);
    let mcp_mem_body = br#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"trajectdb_store_memory","arguments":{"user_id":"user_mem_1","content":"mcp stored memory"}}}"#;
    let (st_mm, resp_mm) = http_req(&coord_addr, "POST", "/mcp", &caller_hdrs, Some(mcp_mem_body))
        .expect("coord MCP store_memory");
    assert_eq!(st_mm, 200, "[{mode}] coord MCP store_memory failed: {resp_mm}");
    assert!(
        max_raft_commit_index(&raft_addrs, 0) > ci_before_mcp_mem,
        "[{mode}] commit_index MUST advance on coord MCP trajectdb_store_memory"
    );

    let ci_before_mcp_sql = max_raft_commit_index(&raft_addrs, 0);
    let mcp_sql_body = br#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"INSERT INTO t_replicated (id, label) VALUES (5, 'mcp_five')"}}}"#;
    let (st_ms, resp_ms) = http_req(&coord_addr, "POST", "/mcp", &caller_hdrs, Some(mcp_sql_body))
        .expect("coord MCP query_sql INSERT");
    assert_eq!(st_ms, 200, "[{mode}] coord MCP query_sql INSERT failed: {resp_ms}");
    assert!(
        !resp_ms.contains("\"isError\":true"),
        "[{mode}] coord MCP query_sql INSERT returned tool error: {resp_ms}"
    );
    assert!(
        max_raft_commit_index(&raft_addrs, 0) > ci_before_mcp_sql,
        "[{mode}] commit_index MUST advance on coord MCP trajectdb_query_sql INSERT"
    );

    // 4. Migrations via POST /api/v1/admin/migrations/record -> MUST replicate via Raft!
    let ci_before_mig = max_raft_commit_index(&raft_addrs, 0);
    let mig_body = r#"{"version":"20261212_001","name":"create_t_mig","statements":["CREATE TABLE t_mig (k Int64) ENGINE=MergeTree ORDER BY k"]}"#;
    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &admin_hdrs,
        Some(mig_body.as_bytes()),
    )
    .expect("POST migration");
    assert_eq!(
        st, 200,
        "[{mode}] POST /api/v1/admin/migrations/record failed: {resp}"
    );
    let ci_after_mig = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after_mig > ci_before_mig,
        "[{mode}] commit_index MUST advance on /api/v1/admin/migrations/record"
    );

    // Verify ALL 3 replicas hold identical row counts locally across EVERY table!
    wait_all_replicas_applied(&raft_addrs, 0, ci_after_mig);
    for (i, addr) in http_addrs.iter().enumerate() {
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM spans").unwrap(),
            10,
            "[{mode}] replica {i} spans count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM scores").unwrap(),
            2,
            "[{mode}] replica {i} annotations/scores count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM memories").unwrap(),
            4,
            "[{mode}] replica {i} memories count"
        );
        // One row with a coordinator-stamped id and one sent with only `id`, per table.
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM sensor_frames").unwrap(),
            2,
            "[{mode}] replica {i} sensor_frames count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM rl_signals").unwrap(),
            2,
            "[{mode}] replica {i} rl_signals count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM computer_actions").unwrap(),
            2,
            "[{mode}] replica {i} computer_actions count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM voice_sessions").unwrap(),
            2,
            "[{mode}] replica {i} voice_sessions count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM voice_turns").unwrap(),
            2,
            "[{mode}] replica {i} voice_turns count"
        );
        // The id sent as `id` is the stored id on every replica, not a per-replica random one.
        for (table, id_col, id) in [
            ("sensor_frames", "frame_id", "frm_only_id_1"),
            ("rl_signals", "signal_id", "rl_only_id_1"),
            ("computer_actions", "action_id", "act_only_id_1"),
            ("voice_sessions", "session_id", "vs_only_id_1"),
            ("voice_turns", "turn_id", "vt_only_id_1"),
        ] {
            let sql = format!("SELECT count() FROM {table} WHERE {id_col} = '{id}'");
            assert_eq!(
                sql_query_count(addr, &admin_hdrs, &sql).unwrap(),
                1,
                "[{mode}] replica {i} must store the id-only {table} row under {id_col} = {id}"
            );
        }
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM media_assets").unwrap(),
            2,
            "[{mode}] replica {i} media_assets count (one media upload, one owned image)"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM t_replicated").unwrap(),
            5,
            "[{mode}] replica {i} t_replicated count"
        );
        assert_eq!(
            sql_query_count(addr, &admin_hdrs, "SELECT count() FROM t_mig").unwrap(),
            0,
            "[{mode}] replica {i} migrated table t_mig must exist"
        );
    }

    // Verify deterministic IDs & timestamps across ALL 3 replicas (media asset_id + timestamp_ns,
    // and memory submitted with ONLY `id` -> identical `memory_id` and `recorded_ns` on every replica)!
    let fetch_rows_canonical = |addr: &str, sql: &str| -> String {
        let (st, resp) = sql_exec(addr, &admin_hdrs, sql);
        assert_eq!(st, 200, "[{mode}] deterministic check SQL `{sql}` failed on {addr}: {resp}");
        let v = json::parse(&resp).unwrap();
        v.get("rows").cloned().unwrap_or(JsonValue::Null).to_canonical_string()
    };
    let media_r0 = fetch_rows_canonical(
        &http_addrs[0],
        "SELECT asset_id, timestamp_ns FROM media_assets ORDER BY asset_id",
    );
    // `recorded_ns` is not a column of the `memories` table, so read it (with `valid_from_ns`)
    // from the stored record that recall returns on each replica.
    let fetch_mem_times = |addr: &str| -> (i64, i64) {
        let (st, resp) = http_req(
            addr,
            "POST",
            "/api/v1/memories/recall",
            &admin_hdrs,
            Some(br#"{"query":"only id deterministic","user_id":"user_mem_1","limit":50}"#),
        )
        .expect("memories recall");
        assert_eq!(st, 200, "[{mode}] memory recall failed on {addr}: {resp}");
        let hits: Vec<JsonValue> = json::parse(&resp)
            .ok()
            .and_then(|v| v.as_array().map(<[JsonValue]>::to_vec))
            .unwrap_or_default();
        let mem = hits
            .iter()
            .filter_map(|h| h.get("memory"))
            .find(|m| m.get("memory_id").and_then(|x| x.as_str()) == Some("mem_only_id_1"))
            .unwrap_or_else(|| panic!("[{mode}] mem_only_id_1 missing from recall on {addr}: {resp}"));
        let ns = |key: &str| {
            mem.get(key)
                .and_then(|x| x.as_i64())
                .filter(|n| *n > 0)
                .unwrap_or_else(|| panic!("[{mode}] {key} missing on {addr}: {resp}"))
        };
        (ns("recorded_ns"), ns("valid_from_ns"))
    };
    let mem_r0 = fetch_mem_times(&http_addrs[0]);
    for (i, addr) in http_addrs.iter().enumerate().skip(1) {
        let media_ri = fetch_rows_canonical(
            addr,
            "SELECT asset_id, timestamp_ns FROM media_assets ORDER BY asset_id",
        );
        assert_eq!(
            media_ri, media_r0,
            "[{mode}] replica {i} media_assets diverged from replica 0! r0={media_r0} r{i}={media_ri}"
        );
        let mem_ri = fetch_mem_times(addr);
        assert_eq!(
            mem_ri, mem_r0,
            "[{mode}] replica {i} memory (id-only) recorded_ns/valid_from_ns diverged from replica 0"
        );
    }

    // 5. Direct writes to replica 0's OWN listeners MUST be rejected (HTTP 503, PG error, gRPC error)!
    let direct_otlp = make_otlp_json_batch("direct_illegal", 1);
    let (st_dir_otlp, body_dir_otlp) = http_req(
        &http_addrs[0],
        "POST",
        "/v1/traces",
        &admin_hdrs,
        Some(&direct_otlp),
    )
    .expect("direct OTLP");
    assert_eq!(
        st_dir_otlp, 503,
        "[{mode}] direct OTLP write to replica 0 MUST be rejected with 503, got {st_dir_otlp}: {body_dir_otlp}"
    );
    let (st_dir_span, _) = http_req(
        &http_addrs[0],
        "POST",
        "/api/v1/spans",
        &admin_hdrs,
        Some(br#"{"name":"illegal"}"#),
    )
    .expect("direct span");
    assert_eq!(
        st_dir_span, 503,
        "[{mode}] direct /api/v1/spans write to replica 0 MUST be rejected with 503"
    );
    let (st_dir_ddl, _) = sql_exec(
        &http_addrs[0],
        &admin_hdrs,
        "CREATE TABLE illegal_local (x Int64) ENGINE=MergeTree ORDER BY x",
    );
    assert_eq!(
        st_dir_ddl, 503,
        "[{mode}] direct SQL DDL write to replica 0 MUST be rejected with 503"
    );
    let (st_dir_ch, _) = http_req(
        &http_addrs[0],
        "POST",
        "/",
        &admin_hdrs,
        Some(b"INSERT INTO t_replicated FORMAT JSONEachRow\n{\"id\":99,\"label\":\"bad\"}\n"),
    )
    .expect("direct CH HTTP");
    assert_eq!(
        st_dir_ch, 503,
        "[{mode}] direct ClickHouse HTTP INSERT to replica 0 MUST be rejected with 503"
    );
    // Verify replica 0 still has exact count == 10 spans and 4 t_replicated rows!
    assert_eq!(
        sql_query_count(&http_addrs[0], &admin_hdrs, "SELECT count() FROM spans").unwrap(),
        10
    );
    assert_eq!(
        sql_query_count(&http_addrs[0], &admin_hdrs, "SELECT count() FROM t_replicated").unwrap(),
        5
    );

    // Also verify authenticated direct writes on replica 0's gRPC OTLP listener are rejected with UNAVAILABLE (14)!
    grpc_otlp_export_expect_rejected(&format!("127.0.0.1:{grpc_port0}"), Some(&admin_auth_header));
    assert_eq!(
        sql_query_count(&http_addrs[0], &admin_hdrs, "SELECT count() FROM spans").unwrap(),
        10
    );

    // 6a. Write 1 more OTLP span and IMMEDIATELY SIGKILL a FOLLOWER right after the ACK. The
    //     coordinator must still return every acknowledged row. Never pick replica 0, which also
    //     owns the PG / gRPC / ClickHouse TCP ports. Then restart the follower and let it catch up,
    //     so the leader kill below still leaves a quorum of two.
    let follower_otlp = br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"tdb-test"}}]},"scopeSpans":[{"spans":[{"traceId":"a00000000000000000000000000000fe","spanId":"b0000000000000fe","name":"right_before_follower_sigkill","startTimeUnixNano":"1760000000098000000","endTimeUnixNano":"1760000000098500000","attributes":[{"key":"user.id","value":{"stringValue":"u_otlp_follower_sigkill"}}]}]}]}]}"#;
    let (st_fol, resp_fol) = http_req(
        &coord_addr,
        "POST",
        "/v1/traces",
        &caller_hdrs,
        Some(follower_otlp),
    )
    .expect("extra OTLP before follower SIGKILL");
    assert_eq!(st_fol, 200, "[{mode}] pre-follower-SIGKILL OTLP failed: {resp_fol}");
    let ci_fol = max_raft_commit_index(&raft_addrs, 0);
    let leader_before = raft_addrs
        .iter()
        .position(|a| raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")));
    let follower_idx = if leader_before == Some(1) { 2 } else { 1 };
    shard_procs[follower_idx].kill_now();
    wait_until(
        Duration::from_secs(10),
        &format!("[{mode}] coordinator sees all 11 spans after immediate follower SIGKILL"),
        || {
            sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM spans")
                .is_ok_and(|c| c == 11)
        },
    );
    shard_procs[follower_idx] = spawn_replica(follower_idx);
    wait_until(
        Duration::from_secs(30),
        &format!("[{mode}] restarted follower {follower_idx} applies up to {ci_fol}"),
        || {
            raft_commit_index(&raft_addrs[follower_idx], 0)
                .is_some_and(|(_, ci, ai)| ci >= ci_fol && ai >= ci_fol)
        },
    );

    // 6b. Write 1 more OTLP span with a fresh unique trace_id/span_id via coordinator and IMMEDIATELY
    //    SIGKILL the current leader right after ACK (WITHOUT waiting for followers first!), verifying zero data loss!
    let extra_otlp = br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"tdb-test"}}]},"scopeSpans":[{"spans":[{"traceId":"a00000000000000000000000000000ff","spanId":"b0000000000000ff","name":"right_before_sigkill","startTimeUnixNano":"1760000000099000000","endTimeUnixNano":"1760000000099500000","attributes":[{"key":"user.id","value":{"stringValue":"u_otlp_sigkill"}}]}]}]}]}"#;
    let (st_extra, resp_extra) = http_req(
        &coord_addr,
        "POST",
        "/v1/traces",
        &caller_hdrs,
        Some(extra_otlp),
    )
    .expect("extra OTLP before SIGKILL");
    assert_eq!(st_extra, 200, "[{mode}] pre-SIGKILL OTLP failed: {resp_extra}");

    let leader_idx = raft_addrs
        .iter()
        .position(|a| raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")))
        .unwrap_or(0);
    shard_procs[leader_idx].kill_now();

    // Wait for a surviving replica to become leader
    wait_until(
        Duration::from_secs(10),
        &format!("[{mode}] surviving Multi-Raft quorum elects new leader after SIGKILL"),
        || {
            raft_addrs.iter().enumerate().any(|(idx, a)| {
                idx != leader_idx
                    && raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER"))
            })
        },
    );

    // Every acknowledged row (including the spans ACKed right before each SIGKILL!) MUST remain readable!
    wait_until(
        Duration::from_secs(10),
        &format!("[{mode}] coordinator sees all 12 spans after immediate leader SIGKILL"),
        || {
            sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM spans")
                .is_ok_and(|c| c == 12)
        },
    );
    assert_eq!(
        sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM scores").unwrap(),
        2,
        "[{mode}] coordinator annotations/scores count after leader SIGKILL"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM memories").unwrap(),
        4,
        "[{mode}] coordinator memories count after leader SIGKILL"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM media_assets").unwrap(),
        2,
        "[{mode}] coordinator media_assets count after leader SIGKILL"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM t_replicated").unwrap(),
        5,
        "[{mode}] coordinator t_replicated count after leader SIGKILL"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &admin_hdrs, "SELECT count() FROM t_mig").unwrap(),
        0,
        "[{mode}] coordinator t_mig exists after leader SIGKILL"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_01_multiraft_all_writes_replicated_across_auth_modes_and_sigkill() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    run_tdb_auth_mode_suite("api_key");
    run_tdb_auth_mode_suite("oidc");
    run_tdb_auth_mode_suite("admin");
}

#[test]
fn test_02_replica_pgwire_and_ch_tcp_reject_direct_writes() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_pg_ch_guard");
    let http_port = free_port();
    let raft_port = free_port();
    let pg_port = free_port();
    let grpc_port = free_port();
    let ch_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let raft_addr = format!("127.0.0.1:{raft_port}");

    let child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--node-id",
            "tdb-pg-guard",
            "--bind",
            &http_addr,
            "--pg-bind",
            &format!("127.0.0.1:{pg_port}"),
            "--grpc-bind",
            &format!("127.0.0.1:{grpc_port}"),
            "--clickhouse-tcp-port",
            &ch_port.to_string(),
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            "1",
            "--multi-raft-bind",
            &raft_addr,
            "--multi-raft-peers",
            &format!("1={raft_addr}"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve with all listeners");
    let _guard = ChildGuard::new(child);

    wait_until(Duration::from_secs(10), "replica healthy and pg/grpc listening", || {
        http_req(&http_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
            && TcpStream::connect(format!("127.0.0.1:{pg_port}")).is_ok()
            && TcpStream::connect(format!("127.0.0.1:{grpc_port}")).is_ok()
    });

    // Positive control: PG wire read-only SELECT succeeds on the Multi-Raft replica
    pg_simple_query_expect_ok(&format!("127.0.0.1:{pg_port}"), "postgres", "SELECT 1");

    // PG wire direct writes (CREATE, PURGE TRACE, RENAME TABLE, APPLY) MUST fail closed with 25006 / multi-raft!
    for pg_write in [
        "CREATE TABLE pg_illegal (id INT)",
        "PURGE TRACE '00000000000000000000000000000001'",
        "RENAME TABLE spans TO spans_pwned",
        "APPLY POLICY p_bad",
    ] {
        let err_txt = pg_simple_query_expect_error(
            &format!("127.0.0.1:{pg_port}"),
            "postgres",
            pg_write,
        );
        assert!(
            err_txt.contains("25006") || err_txt.contains("multi-raft"),
            "expected PG write guard error for `{pg_write}`, got {err_txt:?}"
        );
    }
    // Writes the PG keyword list does not name are refused by the parser allow-list, before the
    // engine runs them (the replica guard's own message, not an engine error).
    let tape = dir.join("tdb_pg_guard.ttape");
    let backup = dir.join("tdb_pg_guard_backup");
    for pg_write in [
        "SHRED ENCRYPTION KEY IF EXISTS k_tdb_pg".to_string(),
        format!("ARCHIVE TO TAPE '{}'", tape.display()),
        format!("RESTORE FROM TAPE '{}'", tape.display()),
        format!("BACKUP TO '{}'", backup.display()),
    ] {
        let err_txt = pg_simple_query_expect_error(
            &format!("127.0.0.1:{pg_port}"),
            "postgres",
            &pg_write,
        );
        assert!(
            err_txt.contains("multi-raft"),
            "expected the PG Multi-Raft replica guard to refuse `{pg_write}`, got {err_txt:?}"
        );
    }
    assert!(!tape.exists(), "PG ARCHIVE TO TAPE must not run on a Multi-Raft replica");
    assert!(!backup.exists(), "PG BACKUP TO must not run on a Multi-Raft replica");

    // /mcp `trajectdb_query_sql` mutating SQL MUST fail closed with 503 while read-only SELECT succeeds!
    let mcp_ro = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"sql":"SELECT 1"}}}"#;
    let (st_mcp_ro, body_mcp_ro) = http_req(
        &http_addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        Some(mcp_ro),
    )
    .expect("mcp ro");
    assert_eq!(st_mcp_ro, 200, "MCP read-only SELECT must succeed on replica: {body_mcp_ro}");

    let mcp_wr = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"sql":"CREATE TABLE mcp_illegal (x Int64) ENGINE=MergeTree ORDER BY x"}}}"#;
    let (st_mcp_wr, body_mcp_wr) = http_req(
        &http_addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        Some(mcp_wr),
    )
    .expect("mcp wr");
    assert_eq!(
        st_mcp_wr, 503,
        "MCP trajectdb_query_sql DDL/INSERT MUST be rejected with 503 on replica, got {st_mcp_wr}: {body_mcp_wr}"
    );
    let mcp_wr_query_key = br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"INSERT INTO spans (trace_id, span_id, name) VALUES ('00000000000000000000000000000001','0000000000000001','bad')"}}}"#;
    let (st_mcp_wr_q, body_mcp_wr_q) = http_req(
        &http_addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        Some(mcp_wr_query_key),
    )
    .expect("mcp wr query key");
    assert_eq!(
        st_mcp_wr_q, 503,
        "MCP trajectdb_query_sql (query arg) INSERT MUST be rejected with 503 on replica, got {st_mcp_wr_q}: {body_mcp_wr_q}"
    );
    // Both keys: the handler runs `query`, so the guard must classify `query`, not `sql`.
    let mcp_two_keys = br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"sql":"SELECT 1","query":"CREATE TABLE mcp_two_keys (x Int64) ENGINE=MergeTree ORDER BY x"}}}"#;
    let (st_mcp_2k, body_mcp_2k) = http_req(
        &http_addr,
        "POST",
        "/mcp",
        &[("Content-Type", "application/json")],
        Some(mcp_two_keys),
    )
    .expect("mcp two keys");
    assert_eq!(
        st_mcp_2k, 503,
        "MCP trajectdb_query_sql with a read in `sql` and a write in `query` MUST be rejected with 503 on replica, got {st_mcp_2k}: {body_mcp_2k}"
    );

    // ClickHouse HTTP: the handler joins `?query=` with the body, and strips a trailing
    // `FORMAT <fmt>` before it runs the SQL. The guard must see the same text.
    let (st_ch_split, body_ch_split) = http_req(
        &http_addr,
        "POST",
        "/?query=%2F*x*%2F",
        &[("Content-Type", "text/plain")],
        Some(b"CREATE TABLE ch_split_illegal (x Int64) ENGINE=MergeTree ORDER BY x"),
    )
    .expect("ch http query+body split");
    assert_eq!(
        st_ch_split, 503,
        "ClickHouse HTTP write split across ?query= and the body MUST be rejected with 503 on replica, got {st_ch_split}: {body_ch_split}"
    );
    let ch_backup = dir.join("tdb_ch_guard_backup");
    for ch_body in [
        "SHRED ENCRYPTION KEY IF EXISTS k_tdb_ch FORMAT JSON".to_string(),
        format!("BACKUP TO '{}' FORMAT JSON", ch_backup.display()),
    ] {
        let (st_ch_fmt, body_ch_fmt) = http_req(
            &http_addr,
            "POST",
            "/",
            &[("Content-Type", "text/plain")],
            Some(ch_body.as_bytes()),
        )
        .expect("ch http trailing FORMAT");
        assert_eq!(
            st_ch_fmt, 503,
            "ClickHouse HTTP `{ch_body}` MUST be rejected with 503 on replica, got {st_ch_fmt}: {body_ch_fmt}"
        );
    }
    assert!(!ch_backup.exists(), "ClickHouse HTTP BACKUP TO must not run on a Multi-Raft replica");

    // gRPC OTLP direct write MUST fail closed with UNAVAILABLE (14)!
    grpc_otlp_export_expect_rejected(&format!("127.0.0.1:{grpc_port}"), None);

    // Wait for ClickHouse Native TCP listener on the shipped serve binary too
    wait_until(Duration::from_secs(5), "clickhouse tcp listening", || {
        TcpStream::connect(format!("127.0.0.1:{ch_port}")).is_ok()
    });
    // Positive control: ClickHouse Native TCP read-only SELECT succeeds on the replica
    let ch_ok = ch_tcp_query_on_binary(&format!("127.0.0.1:{ch_port}"), "SELECT 1");
    assert!(
        ch_ok.is_ok(),
        "expected read-only ClickHouse Native TCP SELECT 1 to succeed on replica, got: {ch_ok:?}"
    );
    // Negative check: ClickHouse Native TCP direct DDL write MUST be rejected!
    let ch_err = ch_tcp_query_on_binary(
        &format!("127.0.0.1:{ch_port}"),
        "CREATE TABLE ch_tcp_illegal (x Int64) ENGINE=MergeTree ORDER BY x",
    )
    .expect_err("expected direct ClickHouse Native TCP write on Multi-Raft replica to fail");
    assert!(
        ch_err.to_ascii_lowercase().contains("multi-raft") || ch_err.contains("READONLY"),
        "expected Multi-Raft guard error on ClickHouse Native TCP, got: {ch_err:?}"
    );

    // HTTP positive control + negative check on guarded serve node
    let (st_ro, _) = sql_exec(&http_addr, &[], "SELECT count() FROM spans");
    assert_eq!(st_ro, 200, "read-only SELECT must remain permitted on replica");
    let (st_wr, _) = sql_exec(&http_addr, &[], "CREATE TABLE blocked (x Int64) ENGINE=MergeTree ORDER BY x");
    assert_eq!(st_wr, 503, "direct DDL must be rejected with 503 on replica");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_03_open_shards_admin_key_write_and_nonadmin_rejected() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_open_shards_admin");

    let http_ports = [free_port(), free_port(), free_port()];
    let raft_ports = [free_port(), free_port(), free_port()];
    let coord_port = free_port();
    let http_addrs: Vec<String> = http_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let raft_addrs: Vec<String> = raft_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let coord_addr = format!("127.0.0.1:{coord_port}");

    let admin_key = "tdb_open_admin_k";
    let user_key = "tdb_open_user_k";
    let coord_keys = dir.join("coord_keys.json");
    fs::write(
        &coord_keys,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"writer","api_key":"{user_key}","is_admin":false,"can_write":true}}
]"#
        ),
    )
    .unwrap();

    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    // Shards are OPEN (no --api-keys-file), coordinator HAS --api-keys-file!
    let mut shards = Vec::new();
    for i in 0..3usize {
        let nid = i + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &http_addrs[i],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft_addrs[i],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn open shard");
        shards.push(ChildGuard::new(child));
    }

    let coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
            "--api-keys-file",
            coord_keys.to_str().unwrap(),
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coord");
    let _cg = ChildGuard::new(coord);

    for addr in &http_addrs {
        wait_until(Duration::from_secs(10), "open shard healthy", || {
            http_req(addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
    }
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    wait_until(Duration::from_secs(10), "raft leader elected", || {
        raft_addrs
            .iter()
            .any(|a| raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")))
    });

    let admin_hdr = format!("Bearer {admin_key}");
    let user_hdr = format!("Bearer {user_key}");
    let ann_body = br#"{"trace_id":"00000000000000000000000000001501","name":"quality","value":0.95,"rationale":"admin ok"}"#;

    // 1. Coordinator-authenticated ADMIN POST /api/v1/annotations onto open shards MUST succeed (200/201)!
    let (st_adm, resp_adm) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/annotations",
        &[("Authorization", &admin_hdr), ("Content-Type", "application/json")],
        Some(ann_body),
    )
    .expect("admin annotation");
    assert!(
        st_adm == 200 || st_adm == 201,
        "admin POST /api/v1/annotations on open shards MUST succeed, got {st_adm}: {resp_adm}"
    );
    let ci = max_raft_commit_index(&raft_addrs, 0);
    wait_all_replicas_applied(&raft_addrs, 0, ci);
    for (i, addr) in http_addrs.iter().enumerate() {
        assert_eq!(
            sql_query_count(addr, &[], "SELECT count() FROM scores").unwrap(),
            1,
            "open replica {i} must hold admin annotation"
        );
    }

    // 2. Non-admin key forwarded to open shards MUST STILL fail closed with 403!
    let (st_usr, resp_usr) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/annotations",
        &[("Authorization", &user_hdr), ("Content-Type", "application/json")],
        Some(ann_body),
    )
    .expect("non-admin annotation");
    assert_eq!(
        st_usr, 403,
        "non-admin credential forwarded to open shards MUST fail closed with 403, got {st_usr}: {resp_usr}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_04_follower_snapshot_catchup_replicates_keyed_tables() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftNodeConfig, ProposeOutcome};
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::memory::MemoryRecord;
    use trajectdb::model::eval::EvalScore;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::Span;
    use trajectdb::multimodal::MediaAsset;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("tdb_snap_keyed");
    let ports = [free_port(), free_port(), free_port()];
    let addrs: Vec<String> = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let mut all_peers = HashMap::new();
    for (i, a) in addrs.iter().enumerate() {
        all_peers.insert((i + 1) as u64, a.clone());
    }

    let dbs: Vec<Arc<TrajectDb>> = (1..=3)
        .map(|i| Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{i}")))).unwrap()))
        .collect();

    let spawn_node = |idx: usize, db: Arc<TrajectDb>| -> Arc<MultiRaftClusterNode> {
        let nid = (idx + 1) as u64;
        let mut cfg = MultiRaftNodeConfig::new(nid, &addrs[idx], dir.join(format!("raft_{nid}")));
        cfg.heartbeat_ms = 100;
        cfg.election_timeout_ms = 1000;
        cfg.snapshot_threshold = 0;
        let mut remote = all_peers.clone();
        remote.remove(&nid);
        let node = MultiRaftClusterNode::spawn(cfg).expect("spawn raft node");
        node.add_shard(0, remote, db, None).expect("add shard");
        node
    };

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = vec![
        Some(spawn_node(0, dbs[0].clone())),
        Some(spawn_node(1, dbs[1].clone())),
        Some(spawn_node(2, dbs[2].clone())),
    ];

    let mut leader_idx = 0usize;
    wait_until(Duration::from_secs(10), "initial leader", || {
        for (i, n_opt) in nodes.iter().enumerate() {
            if let Some(n) = n_opt
                && n.shard_status(0)
                    .map(|s| s.role == RaftRole::Leader)
                    .unwrap_or(false)
            {
                leader_idx = i;
                return true;
            }
        }
        false
    });

    // Stop a follower so it MUST catch up via InstallSnapshot
    let lag_idx = (leader_idx + 1) % 3;
    if let Some(lag) = nodes[lag_idx].take() {
        lag.stop();
    }

    // Seed keyed tables directly on leader (simulating applied LocalHttpWrite entries) + propose a
    // span batch through quorum so Raft log advances, then force snapshot compaction!
    let tid = TraceId::parse_flexible("000000000000000000000000000015aa").unwrap();
    let sid = SpanId::parse_flexible("00000000000015aa").unwrap();
    let mut mem = MemoryRecord::from_json(
        &json::parse(r#"{"memory_id":"mem_snap_1","user_id":"u1","content":"snapshotted memory"}"#)
            .unwrap(),
    )
    .unwrap();
    mem.recorded_ns = 1_760_000_000_000_000_000;
    dbs[leader_idx].put_memory(mem).unwrap();

    let media = MediaAsset::from_json(
        &json::parse(&format!(
            r#"{{"asset_id":"media_snap_1","trace_id":"{}","user_id":"u1","modality":"SCREENSHOT","mime_type":"image/png"}}"#,
            tid.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    dbs[leader_idx].put_media_blob(b"pngbytes", media).unwrap();

    let score = EvalScore::from_json(
        &json::parse(&format!(
            r#"{{"score_id":"sc_snap_1","trace_id":"{}","name":"acc","value":0.99}}"#,
            tid.to_hex()
        ))
        .unwrap(),
    )
    .unwrap();
    dbs[leader_idx].put_scores(vec![score]).unwrap();

    let sp = Span {
        trace_id: tid,
        span_id: sid,
        name: "snap_span".into(),
        ..Default::default()
    };
    let out = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .propose_span_batch_quorum(0, vec![sp], Duration::from_secs(10))
        .expect("propose span");
    assert!(matches!(out, ProposeOutcome::Committed(_)));

    let snap_idx = nodes[leader_idx]
        .as_ref()
        .unwrap()
        .force_compact_snapshot(0)
        .expect("force_compact_snapshot");
    assert!(snap_idx > 0);

    // Restart lagging follower and verify spans + memories + media + scores ALL arrived via snapshot!
    // Wait for `last_applied >= snap_idx` so multi-chunk InstallSnapshot finishes importing keyed tables
    // (memories/media_assets/scores) before asserting them.
    nodes[lag_idx] = Some(spawn_node(lag_idx, dbs[lag_idx].clone()));
    wait_until(Duration::from_secs(15), "lagging follower installs keyed-table snapshot", || {
        let applied_ok = nodes[lag_idx]
            .as_ref()
            .and_then(|n| n.shard_status(0).ok())
            .is_some_and(|s| s.last_applied >= snap_idx);
        applied_ok
            && dbs[lag_idx]
                .query("SELECT count() FROM spans WHERE name = 'snap_span'")
                .is_ok_and(|r| r.rows[0][0] == JsonValue::Int(1))
    });
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT count() FROM memories WHERE memory_id = 'mem_snap_1'")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(1),
        "lagging follower MUST receive memories via InstallSnapshot!"
    );
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT count() FROM media_assets WHERE asset_id = 'media_snap_1'")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(1),
        "lagging follower MUST receive media_assets via InstallSnapshot!"
    );
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT count() FROM scores WHERE name = 'acc'")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(1),
        "lagging follower MUST receive scores/annotations via InstallSnapshot!"
    );

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_05_open_shards_clickhouse_default_user_insert() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_open_ch_default");

    let http_ports = [free_port(), free_port(), free_port()];
    let raft_ports = [free_port(), free_port(), free_port()];
    let coord_port = free_port();
    let coord_ch_port = free_port();
    let http_addrs: Vec<String> = http_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let raft_addrs: Vec<String> = raft_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let coord_addr = format!("127.0.0.1:{coord_port}");

    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    let mut shards = Vec::new();
    for i in 0..3usize {
        let nid = i + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &http_addrs[i],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft_addrs[i],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn open shard");
        shards.push(ChildGuard::new(child));
    }

    let coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--clickhouse-tcp-port",
            &coord_ch_port.to_string(),
            "--multi-raft-shards",
            &mr_spec,
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn open coord");
    let _cg = ChildGuard::new(coord);

    for addr in &http_addrs {
        wait_until(Duration::from_secs(10), "open shard healthy", || {
            http_req(addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
    }
    wait_until(Duration::from_secs(10), "coord ready + CH TCP listening", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
            && TcpStream::connect(format!("127.0.0.1:{coord_ch_port}")).is_ok()
    });
    wait_until(Duration::from_secs(10), "raft leader elected", || {
        raft_addrs
            .iter()
            .any(|a| raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")))
    });

    let (st_ddl, resp_ddl) = sql_exec(
        &coord_addr,
        &[],
        "CREATE TABLE t_open_ch (id Int64, label String) ENGINE=MergeTree ORDER BY id",
    );
    assert_eq!(st_ddl, 200, "open cluster DDL failed: {resp_ddl}");

    // ClickHouse HTTP with ?user=default and X-ClickHouse-User: default MUST NOT 403!
    let (st_http, resp_http) = http_req(
        &coord_addr,
        "POST",
        "/?user=default&query=INSERT%20INTO%20t_open_ch%20FORMAT%20JSONEachRow",
        &[("X-ClickHouse-User", "default")],
        Some(b"{\"id\":1,\"label\":\"ch_http_default\"}\n"),
    )
    .expect("open CH HTTP user=default");
    assert_eq!(
        st_http, 200,
        "open cluster CH HTTP ?user=default INSERT MUST succeed (not 403): {resp_http}"
    );

    // ClickHouse Native TCP as default user MUST also succeed & replicate!
    ch_tcp_query_on_binary(
        &format!("127.0.0.1:{coord_ch_port}"),
        "INSERT INTO t_open_ch (id, label) VALUES (2, 'ch_tcp_default')",
    )
    .expect("open cluster CH Native TCP INSERT as default MUST succeed");

    let ci = max_raft_commit_index(&raft_addrs, 0);
    wait_all_replicas_applied(&raft_addrs, 0, ci);
    for (i, addr) in http_addrs.iter().enumerate() {
        assert_eq!(
            sql_query_count(addr, &[], "SELECT count() FROM t_open_ch").unwrap(),
            2,
            "open replica {i} must hold both CH HTTP and CH TCP rows"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_06_follower_catches_up_after_4096_log_entries() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    use std::collections::HashMap;
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{MultiRaftClusterNode, MultiRaftNodeConfig, ProposeOutcome};
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::memory::MemoryRecord;
    use trajectdb::model::ids::{SpanId, TraceId};
    use trajectdb::model::span::Span;
    use trajectdb::{DbConfig, TrajectDb};

    let dir = make_temp_dir("tdb_4096_snap");
    let ports = [free_port(), free_port(), free_port()];
    let addrs: Vec<String> = ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let mut all_peers = HashMap::new();
    for (i, a) in addrs.iter().enumerate() {
        all_peers.insert((i + 1) as u64, a.clone());
    }

    let dbs: Vec<Arc<TrajectDb>> = (1..=3)
        .map(|i| Arc::new(TrajectDb::open(DbConfig::new(dir.join(format!("db_{i}")))).unwrap()))
        .collect();

    let spawn_node = |idx: usize, db: Arc<TrajectDb>| -> Arc<MultiRaftClusterNode> {
        let nid = (idx + 1) as u64;
        // Default snapshot_threshold is 4_096 entries; do NOT override it!
        let mut cfg = MultiRaftNodeConfig::new(nid, &addrs[idx], dir.join(format!("raft_{nid}")));
        cfg.heartbeat_ms = 40;
        cfg.election_timeout_ms = 1_200;
        assert_eq!(cfg.snapshot_threshold, 4_096);
        let mut remote = all_peers.clone();
        remote.remove(&nid);
        let node = MultiRaftClusterNode::spawn(cfg).expect("spawn raft node");
        node.add_shard(0, remote, db, None).expect("add shard");
        node
    };

    let mut nodes: Vec<Option<Arc<MultiRaftClusterNode>>> = vec![
        Some(spawn_node(0, dbs[0].clone())),
        Some(spawn_node(1, dbs[1].clone())),
        Some(spawn_node(2, dbs[2].clone())),
    ];

    let mut leader_idx = 0usize;
    wait_until(Duration::from_secs(10), "initial leader", || {
        for (i, n_opt) in nodes.iter().enumerate() {
            if let Some(n) = n_opt
                && n.shard_status(0)
                    .map(|s| s.role == RaftRole::Leader)
                    .unwrap_or(false)
            {
                leader_idx = i;
                return true;
            }
        }
        false
    });

    // Stop follower so it misses > 4,096 Raft log entries and MUST catch up via auto snapshot!
    let lag_idx = (leader_idx + 1) % 3;
    if let Some(lag) = nodes[lag_idx].take() {
        lag.stop();
    }

    let mut mem = MemoryRecord::from_json(
        &json::parse(r#"{"memory_id":"mem_4096_snap","user_id":"u4096","content":"auto compacted"}"#)
            .unwrap(),
    )
    .unwrap();
    mem.recorded_ns = 1_760_000_000_000_000_000;
    dbs[leader_idx].put_memory(mem).unwrap();

    // Propose 4,160 single-span Raft entries in parallel threads so auto-compaction triggers!
    let surviving_nodes: Vec<Arc<MultiRaftClusterNode>> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| if i != leader_idx && i != lag_idx { n.as_ref().cloned() } else { None })
        .chain(std::iter::once(nodes[leader_idx].as_ref().unwrap().clone()))
        .collect();
    std::thread::scope(|sc| {
        let workers = 4usize;
        let per_w = 1_040usize; // 4 * 1,040 = 4,160 > 4,096
        for w in 0..workers {
            let cands = &surviving_nodes;
            sc.spawn(move || {
                for j in 0..per_w {
                    let seq = (w * per_w + j + 1) as u64;
                    let tid = TraceId::parse_flexible(&format!("{seq:032x}")).unwrap();
                    let sid = SpanId::parse_flexible(&format!("{seq:016x}")).unwrap();
                    let sp = Span {
                        trace_id: tid,
                        span_id: sid,
                        name: "snap_4096".into(),
                        ..Default::default()
                    };
                    let mut committed = false;
                    for _attempt in 0..20 {
                        for cand in cands {
                            if let Ok(ProposeOutcome::Committed(_)) = cand.propose_span_batch_quorum(
                                0,
                                vec![sp.clone()],
                                Duration::from_secs(15),
                            ) {
                                committed = true;
                                break;
                            }
                        }
                        if committed {
                            break;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    assert!(committed, "failed to commit entry {seq} across 20 attempts");
                }
            });
        }
    });

    // Wait for automatic snapshot compaction to advance leader snapshot_index > 0
    wait_until(Duration::from_secs(15), "leader auto snapshot compaction > 0", || {
        surviving_nodes.iter().any(|n| {
            n.shard_status(0)
                .map(|s| s.snapshot_index > 0)
                .unwrap_or(false)
        })
    });

    nodes[lag_idx] = Some(spawn_node(lag_idx, dbs[lag_idx].clone()));
    wait_until(Duration::from_secs(30), "lagging follower catches up all 4160 spans", || {
        dbs[lag_idx]
            .query("SELECT count() FROM spans")
            .is_ok_and(|r| r.rows[0][0] == JsonValue::Int(4160))
    });
    assert_eq!(
        dbs[lag_idx]
            .query("SELECT count() FROM memories WHERE memory_id = 'mem_4096_snap'")
            .unwrap()
            .rows[0][0],
        JsonValue::Int(1),
        "lagging follower > 4096 entries MUST receive keyed-table memory via auto InstallSnapshot"
    );

    for n in nodes.into_iter().flatten() {
        n.stop();
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_07_partial_migration_rollback_across_two_shards() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_mig_rollback");

    // 2 Multi-Raft shards (shard 0 and shard 1), 3 replicas each.
    let mut s0_http = Vec::new();
    let mut s0_raft = Vec::new();
    let mut s1_http = Vec::new();
    let mut s1_raft = Vec::new();
    for _ in 0..3 {
        s0_http.push(format!("127.0.0.1:{}", free_port()));
        s0_raft.push(format!("127.0.0.1:{}", free_port()));
        s1_http.push(format!("127.0.0.1:{}", free_port()));
        s1_raft.push(format!("127.0.0.1:{}", free_port()));
    }
    let coord_addr = format!("127.0.0.1:{}", free_port());

    let admin_key = "tdb_rb_admin";
    let keys_path = dir.join("keys.txt");
    fs::write(&keys_path, format!("admin:{admin_key}\n")).unwrap();

    let mut procs = Vec::new();
    for (sid, (https, rafts)) in [(&s0_http, &s0_raft), (&s1_http, &s1_raft)]
        .into_iter()
        .enumerate()
    {
        let peers_spec = format!("1={},2={},3={}", rafts[0], rafts[1], rafts[2]);
        for i in 0..3usize {
            let nid = i + 1;
            let c = Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    dir.join(format!("s{sid}_n{nid}")).to_str().unwrap(),
                    "--bind",
                    &https[i],
                    "--api-keys-file",
                    keys_path.to_str().unwrap(),
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--multi-raft-shard-id",
                    &sid.to_string(),
                    "--multi-raft-node-id",
                    &nid.to_string(),
                    "--multi-raft-bind",
                    &rafts[i],
                    "--multi-raft-peers",
                    &peers_spec,
                    "--multi-raft-heartbeat-ms",
                    "60",
                    "--multi-raft-election-timeout-ms",
                    "600",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard replica");
            procs.push(ChildGuard::new(c));
        }
    }

    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{},1=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        s0_http[0], s0_raft[0], s0_http[1], s0_raft[1], s0_http[2], s0_raft[2],
        s1_http[0], s1_raft[0], s1_http[1], s1_raft[1], s1_http[2], s1_raft[2],
    );
    let coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
            "--api-keys-file",
            keys_path.to_str().unwrap(),
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coord");
    let _cg = ChildGuard::new(coord);

    for addr in s0_http.iter().chain(s1_http.iter()) {
        wait_until(Duration::from_secs(10), "shard healthy", || {
            http_req(addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
    }
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    for (sid, rafts) in [&s0_raft, &s1_raft].into_iter().enumerate() {
        wait_until(Duration::from_secs(10), &format!("shard {sid} leader"), || {
            rafts
                .iter()
                .any(|a| raft_commit_index(a, sid as u32).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")))
        });
    }

    // Pre-create `t_conflict` ONLY on shard 1 via direct Multi-Raft ExecuteDdl so shard 0 succeeds
    // and shard 1 fails during the 2-statement migration!
    let admin_auth = format!("Bearer {admin_key}");
    let hdrs = [("Authorization", admin_auth.as_str()), ("Content-Type", "application/json")];
    let wait_shard_leader = |raft_addrs: &[String], shard_id: u32, deadline: Instant| -> usize {
        loop {
            if let Some((idx, _)) = raft_addrs.iter().enumerate().find(|(_, a)| {
                raft_commit_index(a, shard_id)
                    .is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER"))
            }) {
                return idx;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for shard {shard_id} leader"
            );
            thread::sleep(Duration::from_millis(40));
        }
    };
    let propose_idempotent_on_leader =
        |raft_addrs: &[String], shard_id: u32, prop: &[u8], what: &str| {
            let deadline = Instant::now() + Duration::from_secs(10);
            let path = format!("/raft/group/{shard_id}/propose");
            loop {
                let leader_idx = wait_shard_leader(raft_addrs, shard_id, deadline);
                let (st, resp) =
                    http_req(&raft_addrs[leader_idx], "POST", &path, &[], Some(prop)).expect(what);
                if st == 500
                    && resp.contains("leader stepped down before proposal index")
                    && Instant::now() < deadline
                {
                    thread::sleep(Duration::from_millis(40));
                    continue;
                }
                assert_eq!(st, 200, "{what} failed: {resp}");
                return;
            }
        };
    // Role-less proposals state the administrator they are issued for (`admin_assertion`), as the
    // coordinator does after verifying an admin key.
    let ddl_prop = br#"{"cmd":{"op":"execute_ddl","sql":"CREATE TABLE IF NOT EXISTS t_conflict (k Int64) ENGINE=MergeTree ORDER BY k","caller_role":null},"admin_assertion":{"actor":"api_key_role:admin","reason":"test setup"},"timeout_ms":5000}"#;
    propose_idempotent_on_leader(&s1_raft, 1, ddl_prop, "precreate conflict on shard 1");
    let ci1 = max_raft_commit_index(&s1_raft, 1);
    wait_all_replicas_applied(&s1_raft, 1, ci1);

    // pre-create and populate `t_keep` ONLY on shard 0. The migration names it with
    // `CREATE TABLE IF NOT EXISTS`, so shard 0's rollback must leave the table and its row alone.
    let t_keep_ddl_prop = br#"{"cmd":{"op":"execute_ddl","sql":"CREATE TABLE IF NOT EXISTS t_keep (k Int64) ENGINE=MergeTree ORDER BY k","caller_role":null},"admin_assertion":{"actor":"api_key_role:admin","reason":"test setup"},"timeout_ms":5000}"#;
    propose_idempotent_on_leader(&s0_raft, 0, t_keep_ddl_prop, "precreate t_keep on shard 0");
    let ci0_tbl = max_raft_commit_index(&s0_raft, 0);
    wait_all_replicas_applied(&s0_raft, 0, ci0_tbl);

    let t_keep_insert_prop = br#"{"cmd":{"op":"insert_custom_rows","table":"t_keep","rows_json":"[{\"k\":7}]","caller_role":null},"admin_assertion":{"actor":"api_key_role:admin","reason":"test setup"},"timeout_ms":5000}"#;
    {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut pre_attempt_ci = ci0_tbl;
        let mut check_absent = false;
        loop {
            let leader_idx = wait_shard_leader(&s0_raft, 0, deadline);
            if check_absent {
                // Wait for the new leader to commit and apply its current-term no-op so any
                // prior-term insert that survived election is visible before retrying.
                let mut leader_ready = false;
                while Instant::now() < deadline {
                    match raft_commit_index(&s0_raft[leader_idx], 0) {
                        Some((role, ci, ai))
                            if role.eq_ignore_ascii_case("LEADER")
                                && ci > pre_attempt_ci
                                && ai >= ci =>
                        {
                            pre_attempt_ci = ci;
                            leader_ready = true;
                            break;
                        }
                        Some((role, _, _)) if !role.eq_ignore_ascii_case("LEADER") => break,
                        _ => thread::sleep(Duration::from_millis(40)),
                    }
                }
                if !leader_ready {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for shard 0 leader to apply after step-down"
                    );
                    continue;
                }
                let count =
                    sql_query_count(&s0_http[leader_idx], &hdrs, "SELECT count() FROM t_keep")
                        .expect("check t_keep row before retrying insert");
                if count > 0 {
                    assert_eq!(
                        count, 1,
                        "t_keep should contain exactly one row after leader step-down"
                    );
                    break;
                }
            }
            let (st, resp) = http_req(
                &s0_raft[leader_idx],
                "POST",
                "/raft/group/0/propose",
                &[],
                Some(t_keep_insert_prop),
            )
            .expect("populate t_keep on shard 0");
            if st == 500
                && resp.contains("leader stepped down before proposal index")
                && Instant::now() < deadline
            {
                check_absent = true;
                thread::sleep(Duration::from_millis(40));
                continue;
            }
            assert_eq!(st, 200, "populate t_keep on shard 0 failed: {resp}");
            break;
        }
    }
    let ci0_pre = max_raft_commit_index(&s0_raft, 0);
    wait_all_replicas_applied(&s0_raft, 0, ci0_pre);

    // Run migration that succeeds on shard 0 (`t_keep` no-op + `t_rb_ok` + `t_conflict`) and
    // fails on shard 1!
    let mig_body = br#"{"version":"20261213_rb","name":"rb_test","statements":["CREATE TABLE IF NOT EXISTS t_keep (k Int64) ENGINE=MergeTree ORDER BY k","CREATE TABLE t_rb_ok (k Int64) ENGINE=MergeTree ORDER BY k","CREATE TABLE t_conflict (k Int64) ENGINE=MergeTree ORDER BY k"]}"#;
    let (st_mig, resp_mig) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &hdrs,
        Some(mig_body),
    )
    .expect("migration request");
    assert!(
        !(200..300).contains(&st_mig),
        "partial migration failure MUST NOT return 2xx: {st_mig} {resp_mig}"
    );
    // Shard 1 drops the table it created itself and reports it in `rolled_back_inverses`, so the
    // coordinator rolls back shard 0 only and leaves shard 1 alone.
    assert!(
        resp_mig.contains("\"rolled_back_shards\":[0]")
            || resp_mig.contains("\"rolled_back_shards\": [0]"),
        "expected only shard 0 to be rolled back by the coordinator on shard 1 failure, got: {resp_mig}"
    );

    let ci0 = max_raft_commit_index(&s0_raft, 0);
    wait_all_replicas_applied(&s0_raft, 0, ci0);
    for (i, addr) in s0_http.iter().enumerate() {
        let (st_q, body_q) = sql_exec(addr, &hdrs, "SELECT count() FROM t_rb_ok");
        assert_ne!(
            st_q, 200,
            "rolled-back table t_rb_ok MUST NOT exist on shard 0 replica {i}: {body_q}"
        );
        assert_eq!(
            sql_query_count(addr, &hdrs, "SELECT count() FROM t_keep"),
            Ok(1),
            "pre-existing t_keep and its row MUST survive rollback on shard 0 replica {i}"
        );
        let (st_m, body_m) = http_req(addr, "GET", "/api/v1/admin/migrations", &hdrs, None).unwrap();
        assert_eq!(st_m, 200);
        assert!(
            !body_m.contains("20261213_rb"),
            "rolled-back migration version MUST NOT remain recorded on shard 0 replica {i}: {body_m}"
        );
    }

    // shard 1 FAILED on `t_conflict` after creating `t_rb_ok` in autocommit. Every
    // replica of shard 1 drops what it created while applying the entry, and the coordinator
    // sends a rollback through shard 1's Raft log only for inverses the shard could not run, so
    // no replica of shard 1 keeps `t_rb_ok` with no migration record.
    let ci1_after = max_raft_commit_index(&s1_raft, 1);
    wait_all_replicas_applied(&s1_raft, 1, ci1_after);
    for (i, addr) in s1_http.iter().enumerate() {
        let (st_q, body_q) = sql_exec(addr, &hdrs, "SELECT count() FROM t_rb_ok");
        assert_ne!(
            st_q, 200,
            "failed shard 1 replica {i} MUST NOT keep t_rb_ok: {body_q}"
        );
        let (st_c, body_c) = sql_exec(addr, &hdrs, "SELECT count() FROM t_conflict");
        assert_eq!(
            st_c, 200,
            "pre-existing t_conflict MUST survive on shard 1 replica {i}: {body_c}"
        );
        let (st_m, body_m) = http_req(addr, "GET", "/api/v1/admin/migrations", &hdrs, None).unwrap();
        assert_eq!(st_m, 200);
        assert!(
            !body_m.contains("20261213_rb"),
            "failed shard 1 replica {i} MUST hold no record of the failed migration: {body_m}"
        );
    }

    // A role-less proposal without an `admin_assertion` is still accepted in this release (an
    // earlier coordinator sends none), and the leader counts it in
    // `trajectdb_multi_raft_roleless_without_assertion_total`.
    let roleless_without_assertion = |http_addr: &str| -> Option<u64> {
        let (st, body) = http_req(http_addr, "GET", "/metrics", &hdrs, None).ok()?;
        if st != 200 {
            return None;
        }
        body.lines()
            .find_map(|l| l.strip_prefix("trajectdb_multi_raft_roleless_without_assertion_total "))
            .and_then(|v| v.trim().parse::<u64>().ok())
    };
    let bare_prop = br#"{"cmd":{"op":"execute_ddl","sql":"CREATE TABLE IF NOT EXISTS t_no_assertion (k Int64) ENGINE=MergeTree ORDER BY k","caller_role":null},"timeout_ms":5000}"#;
    let deadline = Instant::now() + Duration::from_secs(10);
    let (leader_idx, before) = loop {
        let leader_idx = wait_shard_leader(&s1_raft, 1, deadline);
        let before = roleless_without_assertion(&s1_http[leader_idx])
            .expect("shard 1 leader exports the role-less proposal counter");
        let (st_bare, resp_bare) = http_req(
            &s1_raft[leader_idx],
            "POST",
            "/raft/group/1/propose",
            &[],
            Some(bare_prop),
        )
        .expect("role-less proposal without an assertion");
        if st_bare == 500
            && resp_bare.contains("leader stepped down before proposal index")
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(40));
            continue;
        }
        assert_eq!(
            st_bare, 200,
            "a role-less proposal without admin_assertion is accepted in this release: {resp_bare}"
        );
        break (leader_idx, before);
    };
    let after = roleless_without_assertion(&s1_http[leader_idx])
        .expect("shard 1 leader exports the role-less proposal counter");
    assert!(
        after > before,
        "the leader counts the unasserted role-less proposal (before={before}, after={after})"
    );
    let ci1_bare = max_raft_commit_index(&s1_raft, 1);
    wait_all_replicas_applied(&s1_raft, 1, ci1_bare);
    for (i, addr) in s1_http.iter().enumerate() {
        let (st_q, body_q) = sql_exec(addr, &hdrs, "SELECT count() FROM t_no_assertion");
        assert_eq!(
            st_q, 200,
            "the unasserted role-less DDL applies on shard 1 replica {i}: {body_q}"
        );
    }

    // A view, materialized view and dictionary created under a qualified `default.` name. Inside
    // Raft apply each shard reports their inverses with the joined name quoted whole, which DROP
    // cannot parse; the coordinator quotes each part before it proposes the rollback. Shard 0
    // applies all four statements and shard 1 fails on `t_conflict` (which it still holds), so
    // both shards must be rolled back and the three objects must be gone from every replica.
    //
    // A control dictionary created the same way, by a migration that succeeds on both shards,
    // must be found by the same name probe, so the probe below cannot pass only because a
    // qualified name is stored under a spelling it does not look for.
    let ctl_body = br#"{"version":"20261216_ctl","name":"qualified_ctl","statements":["CREATE DICTIONARY default.d_ctl (id String, label String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED())"]}"#;
    let (st_ctl, resp_ctl) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &hdrs,
        Some(ctl_body),
    )
    .expect("control dictionary migration request");
    assert!(
        (200..300).contains(&st_ctl),
        "the control dictionary migration MUST succeed: {st_ctl} {resp_ctl}"
    );
    let qual_body = br#"{"version":"20261216_qual","name":"qualified_rb","statements":["CREATE VIEW default.v_q AS SELECT count() AS n FROM spans","CREATE MATERIALIZED VIEW default.chmv_q ENGINE = AggregatingMergeTree() ORDER BY model AS SELECT model, countState() AS c FROM spans GROUP BY model","CREATE DICTIONARY default.d_q (id String, label String DEFAULT '') PRIMARY KEY id LAYOUT(HASHED())","CREATE TABLE t_conflict (k Int64) ENGINE=MergeTree ORDER BY k"]}"#;
    let (st_q, resp_q) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &hdrs,
        Some(qual_body),
    )
    .expect("qualified-name migration request");
    assert!(
        !(200..300).contains(&st_q),
        "the qualified-name migration fails on shard 1, so it MUST NOT return 2xx: {st_q} {resp_q}"
    );
    assert!(
        resp_q.contains("\"rolled_back_shards\":[0,1]")
            || resp_q.contains("\"rolled_back_shards\": [0, 1]"),
        "both shards MUST be rolled back through their Raft logs, got: {resp_q}"
    );
    for (sid, (https, rafts)) in [(&s0_http, &s0_raft), (&s1_http, &s1_raft)]
        .into_iter()
        .enumerate()
    {
        let ci = max_raft_commit_index(rafts, sid as u32);
        wait_all_replicas_applied(rafts, sid as u32, ci);
        for (i, addr) in https.iter().enumerate() {
            for probe in ["SELECT count() FROM v_q", "SELECT count() FROM chmv_q"] {
                let (st_p, body_p) = sql_exec(addr, &hdrs, probe);
                assert_ne!(
                    st_p, 200,
                    "rolled-back qualified object MUST be gone on shard {sid} replica {i} ({probe}): {body_p}"
                );
            }
            // `dictGet` on a dictionary that does not exist answers NULL with HTTP 200, so the
            // dictionary is looked up by name instead, stored unqualified or qualified. The
            // control dictionary, which was not rolled back, is found by the same probe.
            let ctl_probe =
                "SELECT count() FROM system.dictionaries WHERE name IN ('d_ctl', 'default.d_ctl')";
            assert_eq!(
                sql_query_count(addr, &hdrs, ctl_probe),
                Ok(1),
                "control dictionary d_ctl MUST be found on shard {sid} replica {i} ({ctl_probe})"
            );
            let dict_probe =
                "SELECT count() FROM system.dictionaries WHERE name IN ('d_q', 'default.d_q')";
            assert_eq!(
                sql_query_count(addr, &hdrs, dict_probe),
                Ok(0),
                "rolled-back qualified dictionary d_q MUST be gone on shard {sid} replica {i} ({dict_probe})"
            );
            let (st_m, body_m) =
                http_req(addr, "GET", "/api/v1/admin/migrations", &hdrs, None).unwrap();
            assert_eq!(st_m, 200);
            assert!(
                !body_m.contains("20261216_qual"),
                "shard {sid} replica {i} MUST hold no record of the rolled-back migration: {body_m}"
            );
        }
    }
    // The pre-existing table on shard 1 is untouched.
    for (i, addr) in s1_http.iter().enumerate() {
        let (st_c, body_c) = sql_exec(addr, &hdrs, "SELECT count() FROM t_conflict");
        assert_eq!(st_c, 200, "t_conflict MUST survive on shard 1 replica {i}: {body_c}");
    }

    let _ = fs::remove_dir_all(&dir);
}

/// A migration statement that fails with a query execution error (an unknown function) is
/// recorded as the outcome of its log entry on every replica. The caller gets the error, no
/// replica halts, and a later write applies on all three replicas.
#[test]
fn test_07b_deterministic_migration_failure_does_not_halt_replicas() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_mig_det_fail");

    let mut http = Vec::new();
    let mut raft = Vec::new();
    for _ in 0..3 {
        http.push(format!("127.0.0.1:{}", free_port()));
        raft.push(format!("127.0.0.1:{}", free_port()));
    }
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let admin_key = "tdb_det_admin";
    let keys_path = dir.join("keys.txt");
    fs::write(&keys_path, format!("admin:{admin_key}\n")).unwrap();

    let peers_spec = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    let mut procs = Vec::new();
    for i in 0..3usize {
        let nid = i + 1;
        let c = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s0_n{nid}")).to_str().unwrap(),
                "--bind",
                &http[i],
                "--api-keys-file",
                keys_path.to_str().unwrap(),
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft[i],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard replica");
        procs.push(ChildGuard::new(c));
    }
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http[0], raft[0], http[1], raft[1], http[2], raft[2],
    );
    let coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
            "--api-keys-file",
            keys_path.to_str().unwrap(),
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coord");
    let _cg = ChildGuard::new(coord);

    for addr in &http {
        wait_until(Duration::from_secs(10), "shard healthy", || {
            http_req(addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
    }
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    wait_until(Duration::from_secs(10), "shard 0 leader", || {
        raft.iter().any(|a| {
            raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER"))
        })
    });

    let admin_auth = format!("Bearer {admin_key}");
    let hdrs = [("Authorization", admin_auth.as_str()), ("Content-Type", "application/json")];
    let mig_body = br#"{"version":"20261215_det_fail","name":"det_fail","statements":["CREATE TABLE t_det_created (k Int64) ENGINE=MergeTree ORDER BY k","SELECT tdb_e2e_no_such_fn(1)"]}"#;
    let (st_mig, resp_mig) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &hdrs,
        Some(mig_body),
    )
    .expect("migration request");
    assert!(
        !(200..300).contains(&st_mig),
        "a failing migration must not return 2xx: {st_mig} {resp_mig}"
    );
    assert!(
        resp_mig.to_ascii_lowercase().contains("tdb_e2e_no_such_fn"),
        "the caller must see the statement error: {resp_mig}"
    );

    // A later write through the same shard log.
    let (st_ddl, resp_ddl) = sql_exec(
        &coord_addr,
        &hdrs,
        "CREATE TABLE t_det_after (k Int64) ENGINE=MergeTree ORDER BY k",
    );
    assert_eq!(st_ddl, 200, "later DDL failed: {resp_ddl}");

    let ci = max_raft_commit_index(&raft, 0);
    wait_all_replicas_applied(&raft, 0, ci);
    for (i, addr) in http.iter().enumerate() {
        let (st_c, body_c) = sql_exec(addr, &hdrs, "SELECT count() FROM t_det_created");
        assert_ne!(
            st_c, 200,
            "replica {i} must drop the table the failed migration created: {body_c}"
        );
        assert_eq!(
            sql_query_count(addr, &hdrs, "SELECT count() FROM t_det_after"),
            Ok(0),
            "replica {i} must apply the write after the failed migration"
        );
        let (st_m, body_m) =
            http_req(addr, "GET", "/api/v1/admin/migrations", &hdrs, None).unwrap();
        assert_eq!(st_m, 200);
        assert!(
            !body_m.contains("20261215_det_fail"),
            "replica {i} must not record the failed migration: {body_m}"
        );
        let (st_r, body_r) = http_req(addr, "GET", "/readyz", &[], None).unwrap();
        assert_eq!(st_r, 200, "replica {i} must not halt apply: {body_r}");
    }

    drop(procs);
    let _ = fs::remove_dir_all(&dir);
}

/// A score the coordinator forwards for the Multi-Raft group to replay as an HTTP body
/// (an OIDC caller, which does not take the direct quorum propose) must store one `created_ns`
/// on every replica. A body with no timestamp used to let each voter stamp its own clock.
#[test]
fn test_08_replayed_score_body_has_one_created_ns_on_every_replica() {
    fn first_cell_text(addr: &str, headers: &[(&str, &str)], sql: &str) -> String {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(sql.into()));
        let body = JsonValue::Object(m).to_canonical_string();
        let (st, resp) = http_req(addr, "POST", "/api/v1/query", headers, Some(body.as_bytes()))
            .unwrap_or_else(|e| panic!("{sql} on {addr}: {e}"));
        assert_eq!(st, 200, "{sql} on {addr}: {resp}");
        let val = json::parse(&resp).unwrap_or_else(|e| panic!("bad JSON ({e}): {resp}"));
        let rows = val
            .get("rows")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("missing rows: {resp}"));
        assert_eq!(rows.len(), 1, "{sql} on {addr} must return exactly one row: {resp}");
        let cell = match &rows[0] {
            JsonValue::Array(a) => a.first(),
            JsonValue::Object(map) => map.values().next(),
            _ => None,
        }
        .unwrap_or_else(|| panic!("missing cell: {resp}"));
        cell.to_canonical_string()
    }

    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_score_created_ns");

    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    let oidc_secret = "tdb-oidc-hs256-super-secret-32-bytes!";
    let oidc_issuer = "https://idp.tdb.local";
    let oidc_aud = "trajectdb-tdb";
    let oidc_flags = [
        "--oidc-issuer",
        oidc_issuer,
        "--oidc-audience",
        oidc_aud,
        "--oidc-hs256-secret",
        oidc_secret,
        "--oidc-admin-roles",
        "platform_admin",
        "--oidc-write-roles",
        "writer",
    ];

    let mut shards = Vec::new();
    for (i, (http_addr, raft_addr)) in http_addrs.iter().zip(&raft_addrs).enumerate() {
        let nid = i + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                http_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                raft_addr,
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC replica");
        shards.push(ChildGuard::new(child));
    }
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &mr_spec,
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC coordinator"),
    );

    wait_until(Duration::from_secs(12), "3 OIDC replicas + coordinator healthy", || {
        http_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
            && http_req(&coord_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    wait_until(Duration::from_secs(12), "Multi-Raft leader elected", || {
        raft_addrs.iter().any(|a| {
            raft_commit_index(a, 0)
                .is_some_and(|(r, ci, _)| r.eq_ignore_ascii_case("LEADER") && ci >= 1)
        })
    });

    let jwt = build_hs256_jwt(
        oidc_secret,
        oidc_issuer,
        oidc_aud,
        "alice@tdb.local",
        &["platform_admin", "writer"],
    );
    let auth = format!("Bearer {jwt}");
    let hdrs = [("Authorization", auth.as_str())];

    // No created_ns, created_at, version_ns or other timestamp: the time comes from a clock.
    let body = br#"{"trace_id":"00000000000000000000000000003831","name":"tdb_clock","value":0.5}"#;
    let ci_before = max_raft_commit_index(&raft_addrs, 0);
    let (st, resp) = http_req(&coord_addr, "POST", "/api/v1/scores", &hdrs, Some(body))
        .expect("POST /api/v1/scores");
    assert!(
        (200..300).contains(&st),
        "POST /api/v1/scores through the coordinator failed HTTP {st}: {resp}"
    );
    let ci_after = max_raft_commit_index(&raft_addrs, 0);
    assert!(
        ci_after > ci_before,
        "the score must commit through the Raft log ({ci_before} -> {ci_after})"
    );
    wait_all_replicas_applied(&raft_addrs, 0, ci_after);

    let sql = "SELECT created_ns FROM scores WHERE name = 'tdb_clock'";
    let created: Vec<String> = http_addrs
        .iter()
        .map(|addr| first_cell_text(addr, &hdrs, sql))
        .collect();
    assert!(
        !matches!(created[0].as_str(), "0" | "null" | "\"\"" | "\"0\""),
        "created_ns must be set: {created:?}"
    );
    assert!(
        created.iter().all(|c| c == &created[0]),
        "every replica must store the coordinator's created_ns, not its own clock: {created:?}"
    );

    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}

/// SQL errors reach a PGwire client of a Multi-Raft coordinator with the SQLSTATE of
/// the error, not the generic 42000: a DDL statement that does not parse (refused by the shard
/// leader before it is proposed) and a routed INSERT whose VALUES row does not match its column
/// list both return 42601 over Simple Query.
#[test]
fn test_08_multiraft_coordinator_pgwire_sqlstates() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_mr_coord_pg");

    let http_ports = [free_port(), free_port(), free_port()];
    let raft_ports = [free_port(), free_port(), free_port()];
    let coord_port = free_port();
    let coord_pg_port = free_port();
    let http_addrs: Vec<String> = http_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let raft_addrs: Vec<String> = raft_ports.iter().map(|p| format!("127.0.0.1:{p}")).collect();
    let coord_addr = format!("127.0.0.1:{coord_port}");
    let coord_pg_addr = format!("127.0.0.1:{coord_pg_port}");

    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    let mut shards = Vec::new();
    for i in 0..3usize {
        let nid = i + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &http_addrs[i],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft_addrs[i],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn open shard");
        shards.push(ChildGuard::new(child));
    }

    let coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--pg-bind",
            &coord_pg_addr,
            "--multi-raft-shards",
            &mr_spec,
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coord with PGwire");
    let _cg = ChildGuard::new(coord);

    for addr in &http_addrs {
        wait_until(Duration::from_secs(10), "open shard healthy", || {
            http_req(addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
    }
    wait_until(Duration::from_secs(10), "coord ready + PGwire listening", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
            && TcpStream::connect(&coord_pg_addr).is_ok()
    });
    wait_until(Duration::from_secs(10), "raft leader elected", || {
        raft_addrs
            .iter()
            .any(|a| raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")))
    });

    for sql in [
        "CREATE TABLE !!!",
        "INSERT INTO t_tdb_cols (id, label) VALUES (1)",
    ] {
        let err_txt = pg_simple_query_expect_error(&coord_pg_addr, "postgres", sql);
        assert!(
            err_txt.contains("C42601"),
            "Multi-Raft coordinator PGwire `{sql}` must return SQLSTATE 42601, got {err_txt:?}"
        );
    }
    // A missing table or database is a definite answer from the shard leader: 42P01 / 3D000
    // at once, not a retry until the 30 s proposal deadline.
    for (sql, code) in [
        ("DROP TABLE no_such_table_drop", "C42P01"),
        ("DROP DATABASE no_such_db_drop", "C3D000"),
    ] {
        let started = Instant::now();
        let err_txt = pg_simple_query_expect_error(&coord_pg_addr, "postgres", sql);
        assert!(
            err_txt.contains(code),
            "Multi-Raft coordinator PGwire `{sql}` must return SQLSTATE {code}, got {err_txt:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "`{sql}` must fail within 2 s, took {:?}",
            started.elapsed()
        );
    }
    pg_simple_query_expect_ok(
        &coord_pg_addr,
        "postgres",
        "DROP TABLE IF EXISTS no_such_table_drop",
    );
    // Positive control: a read on the same listener still succeeds.
    pg_simple_query_expect_ok(&coord_pg_addr, "postgres", "SELECT 1");

    let _ = fs::remove_dir_all(&dir);
}

/// Compaction statements sent through the coordinator leave identical rows on all three voters
/// of a shard, on both log paths: the direct DDL proposal of an open cluster (`ExecuteDdl`) and
/// the replayed HTTP request the coordinator uses for OIDC callers (`ApplyLocalHttpWrite`).
/// `OPTIMIZE TABLE ... FINAL` keeps the winning `ReplacingMergeTree` delete row, so a late
/// lower-version row stays hidden on every voter; `FINAL CLEANUP` then drops the key on every
/// voter; and a TTL table loses the same expired row on every voter.
#[test]
fn test_09_multiraft_compaction_leaves_identical_rows_on_every_voter() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for oidc in [false, true] {
        run_compaction_on_three_voters(oidc);
    }
}

fn run_compaction_on_three_voters(oidc: bool) {
    fn rows_of(addr: &str, headers: &[(&str, &str)], sql: &str) -> Vec<JsonValue> {
        let mut m = BTreeMap::new();
        m.insert("query".into(), JsonValue::String(sql.into()));
        let body = JsonValue::Object(m).to_canonical_string();
        let (st, resp) = http_req(addr, "POST", "/api/v1/query", headers, Some(body.as_bytes()))
            .unwrap_or_else(|e| panic!("{sql} on {addr}: {e}"));
        assert_eq!(st, 200, "{sql} on {addr}: {resp}");
        let val = json::parse(&resp).unwrap_or_else(|e| panic!("bad JSON ({e}): {resp}"));
        val.get("rows")
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("missing rows: {resp}"))
            .to_vec()
    }

    let label = if oidc { "OIDC caller" } else { "open cluster" };
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(if oidc { "compaction_voters_oidc" } else { "compaction_voters_open" });
    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    let oidc_secret = "compaction-voters-hs256-secret-32-bytes!";
    let oidc_issuer = "https://idp.compaction.local";
    let oidc_aud = "trajectdb-compaction";
    let oidc_flag_list = [
        "--oidc-issuer",
        oidc_issuer,
        "--oidc-audience",
        oidc_aud,
        "--oidc-hs256-secret",
        oidc_secret,
        "--oidc-admin-roles",
        "platform_admin",
        "--oidc-write-roles",
        "writer",
    ];
    let oidc_flags: &[&str] = if oidc { &oidc_flag_list } else { &[] };

    let mut shards = Vec::new();
    for (i, (http_addr, raft_addr)) in http_addrs.iter().zip(&raft_addrs).enumerate() {
        let nid = i + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                http_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                raft_addr,
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn replica");
        shards.push(ChildGuard::new(child));
    }
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &mr_spec,
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    );

    wait_until(Duration::from_secs(12), "3 replicas + coordinator healthy", || {
        http_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
            && http_req(&coord_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    wait_until(Duration::from_secs(12), "Multi-Raft leader elected", || {
        raft_addrs.iter().any(|a| {
            raft_commit_index(a, 0)
                .is_some_and(|(r, ci, _)| r.eq_ignore_ascii_case("LEADER") && ci >= 1)
        })
    });

    let jwt = build_hs256_jwt(
        oidc_secret,
        oidc_issuer,
        oidc_aud,
        "ops@compaction.local",
        &["platform_admin", "writer"],
    );
    let auth = format!("Bearer {jwt}");
    let auth_hdr = [("Authorization", auth.as_str())];
    let hdrs: &[(&str, &str)] = if oidc { &auth_hdr } else { &[] };

    let run_all = |stmts: &[String]| {
        for sql in stmts {
            let (st, resp) = sql_exec(&coord_addr, hdrs, sql);
            assert!(
                (200..300).contains(&st),
                "{label}: `{sql}` through the coordinator: HTTP {st}: {resp}"
            );
        }
        wait_all_replicas_applied(&raft_addrs, 0, max_raft_commit_index(&raft_addrs, 0));
    };
    // The rows `sql` returns, after checking that every voter returns the same ones.
    let same_on_every_voter = |sql: &str| -> Vec<JsonValue> {
        let per_voter: Vec<Vec<JsonValue>> =
            http_addrs.iter().map(|a| rows_of(a, hdrs, sql)).collect();
        let texts: Vec<String> = per_voter
            .iter()
            .map(|rows| JsonValue::Array(rows.clone()).to_canonical_string())
            .collect();
        assert!(
            texts.iter().all(|t| t == &texts[0]),
            "{label}: `{sql}` differs across voters: {texts:?}"
        );
        per_voter[0].clone()
    };

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let old_ts = now_secs - 5 * 86_400;
    run_all(&[
        "CREATE TABLE cdc (id Int64, ver UInt64, is_deleted UInt8) \
         ENGINE = ReplacingMergeTree(ver, is_deleted) ORDER BY id \
         SETTINGS allow_experimental_replacing_merge_with_cleanup = 1"
            .to_string(),
        "CREATE TABLE ev (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY"
            .to_string(),
        "INSERT INTO cdc VALUES (1, 9, 0), (2, 1, 0)".to_string(),
        "INSERT INTO cdc VALUES (1, 10, 1)".to_string(),
        format!("INSERT INTO ev VALUES (1, {old_ts}), (2, {now_secs})"),
        "OPTIMIZE TABLE cdc FINAL".to_string(),
        "OPTIMIZE TABLE ev FINAL".to_string(),
        // A late CDC row with a lower version than the delete.
        "INSERT INTO cdc VALUES (1, 8, 0)".to_string(),
    ]);
    // SQL reads of a ReplacingMergeTree resolve versions with or without FINAL, so the rows each
    // voter stores (segments plus memtable, no resolution) are read from `system.tables`.
    let stored_sql = "SELECT total_rows FROM system.tables WHERE name = 'cdc'";
    let stored_on_every_voter = || -> Vec<i64> {
        http_addrs
            .iter()
            .map(|a| {
                sql_query_count(a, hdrs, stored_sql)
                    .unwrap_or_else(|e| panic!("{label}: stored rows of cdc on {a}: {e}"))
            })
            .collect()
    };
    let stored = stored_on_every_voter();
    assert_eq!(
        stored,
        vec![3; http_addrs.len()],
        "{label}: every voter keeps the delete row beside the late row"
    );
    let live = same_on_every_voter("SELECT id FROM cdc FINAL ORDER BY id");
    assert_eq!(live.len(), 1, "{label}: key 1 stays deleted under FINAL: {live:?}");
    let ev = same_on_every_voter("SELECT id FROM ev ORDER BY id");
    assert_eq!(ev.len(), 1, "{label}: the expired row is gone on every voter: {ev:?}");

    run_all(&["OPTIMIZE TABLE cdc FINAL CLEANUP".to_string()]);
    let cleaned = same_on_every_voter("SELECT id, ver, is_deleted FROM cdc ORDER BY id, ver");
    assert_eq!(cleaned.len(), 1, "{label}: CLEANUP drops key 1 on every voter: {cleaned:?}");
    let stored = stored_on_every_voter();
    assert_eq!(
        stored,
        vec![1; http_addrs.len()],
        "{label}: CLEANUP leaves only the row of key 2 on every voter"
    );

    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}

/// A follower that restarts around a committed `DROP TABLE` applies it from the log without an
/// error, and every replica ends with the same catalog. The follower is stopped before one
/// `DROP` and restarted after it commits. Another follower is killed right after a second `DROP`
/// returns, while its apply of that entry may still be running, and restarted.
#[test]
fn test_09_multiraft_follower_restart_around_drop_table_keeps_catalogs_identical() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("mr_drop_follower_restart");

    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );
    let spawn_shard = |i: usize| -> ChildGuard {
        let nid = (i + 1).to_string();
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &http_addrs[i],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid,
                "--multi-raft-bind",
                &raft_addrs[i],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn open shard");
        ChildGuard::new(child)
    };
    let wait_healthy = |i: usize| {
        wait_until(Duration::from_secs(10), "open shard healthy", || {
            http_req(&http_addrs[i], "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
    };

    let mut shards: Vec<ChildGuard> = (0..3).map(spawn_shard).collect();
    let coord = Command::new(bin)
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--multi-raft-shards",
            &mr_spec,
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn Multi-Raft coordinator");
    let _cg = ChildGuard::new(coord);

    for i in 0..3 {
        wait_healthy(i);
    }
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    wait_until(Duration::from_secs(10), "raft leader elected", || {
        raft_addrs
            .iter()
            .any(|a| raft_commit_index(a, 0).is_some_and(|(r, _, _)| r.eq_ignore_ascii_case("LEADER")))
    });

    for table in ["kept_next_to_drops", "dropped_while_stopped", "dropped_before_kill"] {
        let (st, body) = sql_exec(
            &coord_addr,
            &[],
            &format!("CREATE TABLE {table} (id Int64) ENGINE=MergeTree ORDER BY id"),
        );
        assert_eq!(st, 200, "CREATE TABLE {table} failed: {body}");
    }
    let ci = max_raft_commit_index(&raft_addrs, 0);
    wait_all_replicas_applied(&raft_addrs, 0, ci);

    let follower = || -> usize {
        let mut found = None;
        wait_until(Duration::from_secs(10), "a follower is known", || {
            found = (0..3).find(|&i| {
                raft_commit_index(&raft_addrs[i], 0)
                    .is_some_and(|(r, _, _)| !r.eq_ignore_ascii_case("LEADER"))
            });
            found.is_some()
        });
        found.expect("a follower is known")
    };
    let assert_same_catalogs = |dropped: &[&str], label: &str| {
        let ci = max_raft_commit_index(&raft_addrs, 0);
        wait_all_replicas_applied(&raft_addrs, 0, ci);
        for (i, addr) in http_addrs.iter().enumerate() {
            assert_eq!(
                sql_query_count(addr, &[], "SELECT count() FROM kept_next_to_drops"),
                Ok(0),
                "{label}: replica {i} must still list the table that was not dropped"
            );
            for table in dropped {
                let (st, body) = sql_exec(addr, &[], &format!("SELECT count() FROM {table}"));
                assert_ne!(
                    st, 200,
                    "{label}: replica {i} must not list the dropped table {table}: {body}"
                );
            }
        }
    };

    // The follower is down while the DROP commits on the other two replicas, then replays it.
    let f = follower();
    shards[f].kill_now();
    let (st, body) = sql_exec(&coord_addr, &[], "DROP TABLE dropped_while_stopped");
    assert_eq!(st, 200, "DROP TABLE with one follower down must commit: {body}");
    shards[f] = spawn_shard(f);
    wait_healthy(f);
    assert_same_catalogs(&["dropped_while_stopped"], "follower stopped before the DROP");

    // The follower is killed right after the DROP returns, while it may still be applying it.
    let f = follower();
    let (st, body) = sql_exec(&coord_addr, &[], "DROP TABLE dropped_before_kill");
    shards[f].kill_now();
    assert_eq!(st, 200, "DROP TABLE must commit: {body}");
    shards[f] = spawn_shard(f);
    wait_healthy(f);
    assert_same_catalogs(
        &["dropped_while_stopped", "dropped_before_kill"],
        "follower killed right after the DROP",
    );

    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}



fn build_hs256_tenant_jwt(
    secret: &str,
    issuer: &str,
    audience: &str,
    sub: &str,
    roles: &[&str],
    tenant_id: Option<&str>,
) -> String {
    use trajectdb::crypto::blake3::hmac_sha256;

    let hdr = r#"{"alg":"HS256","typ":"JWT"}"#;
    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut claims = BTreeMap::new();
    claims.insert("iss".into(), JsonValue::String(issuer.into()));
    claims.insert("aud".into(), JsonValue::String(audience.into()));
    claims.insert("sub".into(), JsonValue::String(sub.into()));
    claims.insert("iat".into(), JsonValue::Int(now_s - 5));
    claims.insert("exp".into(), JsonValue::Int(now_s + 3600));
    if let Some(first_role) = roles.first() {
        claims.insert("role".into(), JsonValue::String((*first_role).into()));
    }
    claims.insert(
        "roles".into(),
        JsonValue::Array(roles.iter().map(|r| JsonValue::String((*r).into())).collect()),
    );
    if let Some(tid) = tenant_id {
        claims.insert("tenant_id".into(), JsonValue::String(tid.into()));
    }
    let payload = JsonValue::Object(claims).to_canonical_string();
    let signing_input = format!(
        "{}.{}",
        base64url_encode_nopad(hdr.as_bytes()),
        base64url_encode_nopad(payload.as_bytes())
    );
    let sig = hmac_sha256(secret.as_bytes(), signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode_nopad(&sig))
}

fn expected_oidc_role_and_policy(
    role_ident: &str,
    can_write: bool,
    col_norm: &str,
    tenant: &str,
) -> (String, String) {
    let mut h = trajectdb::crypto::blake3::Blake3Hasher::new();
    h.update(b"trajectdb-oidc-role-v1:");
    h.update(role_ident.as_bytes());
    h.update(b":");
    h.update(if can_write { b"rw" } else { b"ro" });
    h.update(b":");
    h.update(col_norm.as_bytes());
    h.update(b":");
    h.update(tenant.as_bytes());
    let short = trajectdb::codec::base64::hex_encode(&h.finalize())[..12].to_string();
    (format!("oidc_{role_ident}_{short}"), format!("oidc_rls_{short}"))
}

fn raft_group_status_json(raft_addr: &str, shard_id: u32) -> Option<JsonValue> {
    let (st, body) = http_req(
        raft_addr,
        "GET",
        &format!("/raft/group/{shard_id}/status"),
        &[],
        None,
    )
    .ok()?;
    if st != 200 {
        return None;
    }
    json::parse(&body).ok()
}

fn query_sorted_rows(addr: &str, headers: &[(&str, &str)], sql: &str) -> Vec<String> {
    let (st, body) = sql_exec(addr, headers, sql);
    assert_eq!(st, 200, "SQL `{sql}` on {addr} failed HTTP {st}: {body}");
    let v = json::parse(&body).expect("parse SQL JSON response");
    let mut rows: Vec<String> = v
        .get("rows")
        .and_then(|r| r.as_array())
        .expect("rows array")
        .iter()
        .map(JsonValue::to_canonical_string)
        .collect();
    rows.sort();
    rows
}

#[test]
fn test_10_oidc_role_in_log_entry_level3_all_scenarios() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_oidc_log_entry_l3");

    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    let oidc_secret = "tdb-oidc-l3-hs256-super-secret-32-bytes!";
    let oidc_issuer = "https://idp.oidc-l3.local";
    let oidc_aud = "trajectdb-oidc-l3";
    let oidc_flags = [
        "--oidc-issuer",
        oidc_issuer,
        "--oidc-audience",
        oidc_aud,
        "--oidc-hs256-secret",
        oidc_secret,
        "--oidc-admin-roles",
        "platform_admin",
        "--oidc-write-roles",
        "writer",
        "--oidc-tenant-column",
        "tenant_id",
    ];

    let spawn_shard = |idx: usize| -> ChildGuard {
        let nid = idx + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &http_addrs[idx],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft_addrs[idx],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC shard");
        ChildGuard::new(child)
    };

    let mut shards: Vec<ChildGuard> = (0..3).map(&spawn_shard).collect();
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &mr_spec,
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC coordinator"),
    );

    let wait_cluster_ready_l3 = || {
        wait_until(
            Duration::from_secs(15),
            "3 OIDC replicas + coordinator healthy",
            || {
                http_addrs
                    .iter()
                    .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
                    && http_req(&coord_addr, "GET", "/health", &[], None)
                        .is_ok_and(|(c, _)| c == 200)
            },
        );
        wait_until(
            Duration::from_secs(15),
            "Multi-Raft leader elected and all 3 replicas at apply level 3",
            || {
                let mut has_leader = false;
                for ra in &raft_addrs {
                    let Some(st) = raft_group_status_json(ra, 0) else {
                        return false;
                    };
                    if st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                        && st.get("commit_index").and_then(JsonValue::as_i64).unwrap_or(0) >= 1
                    {
                        has_leader = true;
                    }
                    if st.get("apply_level").and_then(JsonValue::as_i64) != Some(3) {
                        return false;
                    }
                }
                has_leader
            },
        );
    };
    wait_cluster_ready_l3();

    let admin_jwt = build_hs256_tenant_jwt(
        oidc_secret,
        oidc_issuer,
        oidc_aud,
        "admin@oidc-l3.local",
        &["platform_admin"],
        None,
    );
    let admin_auth = format!("Bearer {admin_jwt}");
    let admin_hdrs = [("Authorization", admin_auth.as_str())];

    let tenant_auth = |sub: &str, tenant: &str| -> String {
        format!(
            "Bearer {}",
            build_hs256_tenant_jwt(
                oidc_secret,
                oidc_issuer,
                oidc_aud,
                sub,
                &["writer"],
                Some(tenant),
            )
        )
    };

    let current_leader_idx = || -> (usize, u64) {
        let mut found = None;
        wait_until(Duration::from_secs(10), "leader known", || {
            found = raft_addrs.iter().enumerate().find_map(|(i, ra)| {
                let st = raft_group_status_json(ra, 0)?;
                if st.get("role").and_then(JsonValue::as_str) == Some("LEADER") {
                    let term = st.get("current_term").and_then(JsonValue::as_i64)? as u64;
                    Some((i, term))
                } else {
                    None
                }
            });
            found.is_some()
        });
        found.expect("leader")
    };

    let assert_all_identical = |label: &str, check_mv: bool| {
        let ci = max_raft_commit_index(&raft_addrs, 0);
        wait_all_replicas_applied(&raft_addrs, 0, ci);
        for (i, (ha, ra)) in http_addrs.iter().zip(&raft_addrs).enumerate() {
            let (rz, rz_body) = http_req(ha, "GET", "/readyz", &[], None).expect("readyz");
            assert_eq!(rz, 200, "{label}: replica {i} halted (/readyz={rz}): {rz_body}");
            let st = raft_group_status_json(ra, 0).expect("status");
            assert!(
                st.get("last_apply_error").is_none(),
                "{label}: replica {i} has last_apply_error: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("apply_error_count").and_then(JsonValue::as_i64),
                Some(0),
                "{label}: replica {i} must have zero apply errors: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("snapshot_index").and_then(JsonValue::as_i64),
                Some(0),
                "{label}: replica {i} must not require a snapshot/full copy: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("apply_level").and_then(JsonValue::as_i64),
                Some(3),
                "{label}: replica {i} must stay at apply level 3"
            );
        }
        let mut queries = vec![
            "SHOW ROLES",
            "SHOW POLICIES",
            "SELECT trace_id, name FROM spans ORDER BY trace_id, name",
            "SELECT trace_id, name, value FROM scores ORDER BY trace_id, name",
            "SELECT id, tenant_id, note FROM oidc_items ORDER BY id",
        ];
        if check_mv {
            queries.push("SELECT id, note FROM mv_customer ORDER BY id");
        }
        for sql in queries {
            let rows_per_node: Vec<Vec<String>> = http_addrs
                .iter()
                .map(|addr| query_sorted_rows(addr, &admin_hdrs, sql))
                .collect();
            assert!(
                rows_per_node.iter().all(|r| r == &rows_per_node[0]),
                "{label}: `{sql}` diverged across replicas: {rows_per_node:?}"
            );
        }
    };

    // Setup custom table and seed one span for `beta`'s trace (as admin, before `beta` signs in).
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        "CREATE TABLE oidc_items (id Int64, tenant_id String, note String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "CREATE TABLE oidc_items failed: {body}");
    let beta_trace = "0000000000000000000000000000b37a";
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &admin_hdrs,
        Some(
            format!(
                r#"{{"trace_id":"{beta_trace}","span_id":"000000000000b371","name":"seed_beta","attributes":{{"tenant_id":"beta"}}}}"#
            )
            .as_bytes(),
        ),
    )
    .expect("seed beta span");
    assert!(st == 200 || st == 201, "seed beta span failed HTTP {st}: {body}");

    // Case 1: First write of `acme` (span), `beta` (score), `o'neil=x` (SQL insert) -> 200.
    let acme_auth = tenant_auth("acme@oidc-l3.local", "acme");
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[("Authorization", acme_auth.as_str())],
        Some(
            br#"{"trace_id":"0000000000000000000000000000ac01","span_id":"000000000000ac01","name":"acme_first","attributes":{"tenant_id":"acme"}}"#,
        ),
    )
    .expect("acme first span");
    assert!(st == 200 || st == 201, "acme first span failed HTTP {st}: {body}");

    let beta_auth = tenant_auth("beta@oidc-l3.local", "beta");
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("Authorization", beta_auth.as_str())],
        Some(
            format!(r#"{{"trace_id":"{beta_trace}","name":"beta_first","value":0.9}}"#).as_bytes(),
        ),
    )
    .expect("beta first score");
    assert!(
        st == 200 || st == 201,
        "beta first score failed HTTP {st}: {body}"
    );

    let oneil_auth = tenant_auth("oneil@oidc-l3.local", "o'neil=x");
    let (st, body) = sql_exec(
        &coord_addr,
        &[("Authorization", oneil_auth.as_str())],
        "INSERT INTO oidc_items (id, tenant_id, note) VALUES (1, 'o''neil=x', 'first_sql')",
    );
    assert_eq!(st, 200, "o'neil=x SQL insert failed HTTP {st}: {body}");
    assert_all_identical("case1_first_writes", false);

    // Case 2: Read on leader -> GRANT INSERT ON spans -> span 200;
    // REVOKE ALL ON * -> read on leader -> GRANT INSERT ON spans -> span 200, score 403 and log_len unchanged.
    let (gamma_role, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", "gamma");
    let gamma_auth = tenant_auth("gamma@oidc-l3.local", "gamma");
    let (leader_idx, _) = current_leader_idx();
    let (st, body) = sql_exec(
        &http_addrs[leader_idx],
        &[("Authorization", gamma_auth.as_str())],
        "SELECT 1",
    );
    assert_eq!(st, 200, "gamma read on leader failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("GRANT INSERT ON spans TO {gamma_role}"),
    );
    assert_eq!(st, 200, "GRANT INSERT ON spans to gamma failed: {body}");
    let gamma_trace = "00000000000000000000000000009a01";
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[("Authorization", gamma_auth.as_str())],
        Some(
            format!(
                r#"{{"trace_id":"{gamma_trace}","span_id":"0000000000009a01","name":"gamma_span_1","attributes":{{"tenant_id":"gamma"}}}}"#
            )
            .as_bytes(),
        ),
    )
    .expect("gamma span 1");
    assert!(st == 200 || st == 201, "gamma span 1 failed HTTP {st}: {body}");
    assert_all_identical("case2a_grant_span", false);

    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("REVOKE ALL ON * FROM {gamma_role}"),
    );
    assert_eq!(st, 200, "REVOKE ALL ON * from gamma failed: {body}");
    let ci = max_raft_commit_index(&raft_addrs, 0);
    wait_all_replicas_applied(&raft_addrs, 0, ci);
    let (leader_idx, _) = current_leader_idx();
    let _ = sql_exec(
        &http_addrs[leader_idx],
        &[("Authorization", gamma_auth.as_str())],
        "SELECT 1",
    );
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("GRANT INSERT ON spans TO {gamma_role}"),
    );
    assert_eq!(st, 200, "second GRANT INSERT ON spans to gamma failed: {body}");
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[("Authorization", gamma_auth.as_str())],
        Some(
            format!(
                r#"{{"trace_id":"{gamma_trace}","span_id":"0000000000009a02","name":"gamma_span_2","attributes":{{"tenant_id":"gamma"}}}}"#
            )
            .as_bytes(),
        ),
    )
    .expect("gamma span 2");
    assert!(st == 200 || st == 201, "gamma span 2 after revoke+grant failed HTTP {st}: {body}");
    let (leader_idx, _) = current_leader_idx();
    let log_len_before = raft_group_status_json(&raft_addrs[leader_idx], 0)
        .unwrap()
        .get("log_len")
        .and_then(JsonValue::as_i64)
        .unwrap();
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/scores",
        &[("Authorization", gamma_auth.as_str())],
        Some(
            format!(r#"{{"trace_id":"{gamma_trace}","name":"gamma_denied_score","value":0.1}}"#)
                .as_bytes(),
        ),
    )
    .expect("gamma denied score");
    assert_eq!(st, 403, "gamma score must be 403 after narrow span grant: {body}");
    let log_len_after = raft_group_status_json(&raft_addrs[leader_idx], 0)
        .unwrap()
        .get("log_len")
        .and_then(JsonValue::as_i64)
        .unwrap();
    assert_eq!(
        log_len_after, log_len_before,
        "denied score must not append anything to the Raft log"
    );
    assert_all_identical("case2b_revoke_read_grant", false);

    // Case 3: Read on A, move lead to B, REVOKE -> error & log_len unchanged; then span -> 200.
    let (delta_role, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", "delta");
    let delta_auth = tenant_auth("delta@oidc-l3.local", "delta");
    let (a_idx, term_a) = current_leader_idx();
    let (st, body) = sql_exec(
        &http_addrs[a_idx],
        &[("Authorization", delta_auth.as_str())],
        "SELECT 1",
    );
    assert_eq!(st, 200, "delta read on leader A failed: {body}");
    // Stop leader A so one of the other replicas (B, which never saw delta's read) wins leadership,
    // then bring A back up as a follower.
    shards[a_idx].kill_now();
    let mut elected_b = None;
    wait_until(Duration::from_secs(12), "another replica B becomes leader", || {
        elected_b = (0..3).find(|&i| {
            i != a_idx
                && raft_group_status_json(&raft_addrs[i], 0).is_some_and(|st| {
                    st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                        && st.get("current_term").and_then(JsonValue::as_i64).unwrap_or(0) as u64
                            > term_a
                })
        });
        elected_b.is_some()
    });
    let b_idx = elected_b.expect("leader B");
    shards[a_idx] = spawn_shard(a_idx);
    wait_until(Duration::from_secs(12), "restarted A healthy", || {
        http_req(&http_addrs[a_idx], "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    let ci = max_raft_commit_index(&raft_addrs, 0);
    wait_all_replicas_applied(&raft_addrs, 0, ci);
    let log_len_before = raft_group_status_json(&raft_addrs[b_idx], 0)
        .unwrap()
        .get("log_len")
        .and_then(JsonValue::as_i64)
        .unwrap();
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("REVOKE ALL ON * FROM {delta_role}"),
    );
    assert!(
        !(200..300).contains(&st),
        "REVOKE on leader B without delta role must fail, got HTTP {st}: {body}"
    );
    assert!(
        body.contains(&format!("role '{delta_role}' not found")),
        "REVOKE refusal must preserve NotFound message: {body}"
    );
    let log_len_after = raft_group_status_json(&raft_addrs[b_idx], 0)
        .unwrap()
        .get("log_len")
        .and_then(JsonValue::as_i64)
        .unwrap();
    assert_eq!(
        log_len_after, log_len_before,
        "refused REVOKE must not append anything to the Raft log"
    );
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[("Authorization", delta_auth.as_str())],
        Some(
            br#"{"trace_id":"0000000000000000000000000000de01","span_id":"000000000000de01","name":"delta_span","attributes":{"tenant_id":"delta"}}"#,
        ),
    )
    .expect("delta span");
    assert!(st == 200 || st == 201, "delta span after failed revoke must succeed HTTP {st}: {body}");
    assert_all_identical("case3_move_leader_revoke_then_span", false);

    // Case 4: Migration 1 PREPARE g AS GRANT INSERT ON spans TO oidc_writer_<h>,
    // customer reads on leader, Migration 2 EXECUTE g -> identical on all.
    let (eps_role, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", "epsilon");
    let eps_auth = tenant_auth("epsilon@oidc-l3.local", "epsilon");
    let mig1 = format!(
        r#"{{"version":"oidc_m1","statements":["PREPARE g AS GRANT INSERT ON spans TO {eps_role}"]}}"#
    );
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &admin_hdrs,
        Some(mig1.as_bytes()),
    )
    .expect("migration 1");
    assert_eq!(st, 200, "migration 1 PREPARE failed: {body}");
    let (leader_idx, _) = current_leader_idx();
    let (st, body) = sql_exec(
        &http_addrs[leader_idx],
        &[("Authorization", eps_auth.as_str())],
        "SELECT 1",
    );
    assert_eq!(st, 200, "epsilon read on leader failed: {body}");
    let mig2 = r#"{"version":"oidc_m2","statements":["EXECUTE g"]}"#;
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &admin_hdrs,
        Some(mig2.as_bytes()),
    )
    .expect("migration 2");
    assert_eq!(st, 200, "migration 2 EXECUTE failed: {body}");
    assert_all_identical("case4_migration_prepare_execute", false);

    // Case 5: Customer owns a materialized view -> DROP ROLE -> customer reads on leader ->
    // admin runs REFRESH -> identical rows on all.
    let (zeta_role, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", "zeta");
    let zeta_auth = tenant_auth("zeta@oidc-l3.local", "zeta");
    let (st, body) = sql_exec(
        &coord_addr,
        &[("Authorization", zeta_auth.as_str())],
        "INSERT INTO oidc_items (id, tenant_id, note) VALUES (10, 'zeta', 'v1')",
    );
    assert_eq!(st, 200, "zeta insert v1 failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &[("Authorization", zeta_auth.as_str())],
        "CREATE MATERIALIZED VIEW mv_customer AS SELECT id, note FROM oidc_items ORDER BY id",
    );
    assert_eq!(st, 200, "zeta CREATE MATERIALIZED VIEW failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        "INSERT INTO oidc_items (id, tenant_id, note) VALUES (11, 'other', 'hidden'), (12, 'zeta', 'v2')",
    );
    assert_eq!(st, 200, "admin insert for mv refresh failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("DROP ROLE {zeta_role}"),
    );
    assert_eq!(st, 200, "DROP ROLE zeta failed: {body}");
    let ci = max_raft_commit_index(&raft_addrs, 0);
    wait_all_replicas_applied(&raft_addrs, 0, ci);
    let (leader_idx, _) = current_leader_idx();
    let (st, body) = sql_exec(
        &http_addrs[leader_idx],
        &[("Authorization", zeta_auth.as_str())],
        "SELECT 1",
    );
    assert_eq!(st, 200, "zeta read on leader after DROP ROLE failed: {body}");
    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, "REFRESH MATERIALIZED VIEW mv_customer");
    assert_eq!(st, 200, "admin REFRESH MATERIALIZED VIEW failed: {body}");
    assert_all_identical("case5_mv_drop_read_refresh", true);
    let mv_rows = query_sorted_rows(
        &http_addrs[0],
        &admin_hdrs,
        "SELECT id, note FROM mv_customer ORDER BY id",
    );
    assert_eq!(
        mv_rows,
        vec![r#"{"id":10,"note":"v1"}"#.to_string(), r#"{"id":12,"note":"v2"}"#.to_string()],
        "refreshed MV must contain only zeta's rows"
    );

    // Case 6: CREATE ROLE oidc_ops by hand -> GRANT for it; DROP POLICY then DROP ROLE of a customer -> 200 at level 3.
    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, "CREATE ROLE oidc_ops");
    assert_eq!(st, 200, "CREATE ROLE oidc_ops failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        "GRANT INSERT ON spans TO oidc_ops",
    );
    assert_eq!(st, 200, "GRANT INSERT ON spans TO oidc_ops failed: {body}");
    let (eta_role, eta_pol) = expected_oidc_role_and_policy("writer", true, "tenant_id", "eta");
    let eta_auth = tenant_auth("eta@oidc-l3.local", "eta");
    let (leader_idx, _) = current_leader_idx();
    let (st, body) = sql_exec(
        &http_addrs[leader_idx],
        &[("Authorization", eta_auth.as_str())],
        "SELECT 1",
    );
    assert_eq!(st, 200, "eta read on leader failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("DROP POLICY {eta_pol}"),
    );
    assert_eq!(st, 200, "DROP POLICY eta failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("DROP ROLE {eta_role}"),
    );
    assert_eq!(st, 200, "DROP ROLE eta failed: {body}");
    assert_all_identical("case6_manual_oidc_ops_and_drop_customer", true);
    let roles0 = query_sorted_rows(&http_addrs[0], &admin_hdrs, "SHOW ROLES");
    assert!(
        roles0.iter().any(|r| r.contains("\"oidc_ops\"")),
        "oidc_ops must exist: {roles0:?}"
    );
    assert!(
        !roles0.iter().any(|r| r.contains(&eta_role)),
        "dropped eta role must be absent: {roles0:?}"
    );
    let pols0 = query_sorted_rows(&http_addrs[0], &admin_hdrs, "SHOW POLICIES");
    assert!(
        !pols0.iter().any(|r| r.contains(&eta_pol)),
        "dropped eta policy must be absent: {pols0:?}"
    );

    // Restart all 3 servers and verify roles, policies, and rows survive identically.
    for s in &mut shards {
        s.kill_now();
    }
    shards.clear();
    shards = (0..3).map(&spawn_shard).collect();
    wait_cluster_ready_l3();
    assert_all_identical("after_restart", true);

    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}


/// Helper for level-3 `policy-only-on-leader` E2E tests: spawns a 3-server Multi-Raft shard with
/// identical `--oidc-*` flags and a coordinator, waiting until all 3 replicas adopt apply level 3.
struct PolicyOnLeaderCluster {
    dir: PathBuf,
    http_addrs: Vec<String>,
    raft_addrs: Vec<String>,
    coord_addr: String,
    oidc_secret: String,
    oidc_issuer: String,
    oidc_aud: String,
    shards: Vec<ChildGuard>,
    _coord: ChildGuard,
}

impl PolicyOnLeaderCluster {
    fn spawn(label: &str) -> Self {
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let dir = make_temp_dir(label);
        let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
        let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
        let coord_addr = format!("127.0.0.1:{}", free_port());
        let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
        let mr_spec = format!(
            "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
            http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
        );
        let oidc_secret = format!("tdb-pol-l3-{label}-hs256-secret-32-bytes!");
        let oidc_issuer = format!("https://idp.{label}.local");
        let oidc_aud = format!("trajectdb-{label}");

        let spawn_one = |idx: usize| -> ChildGuard {
            let nid = idx + 1;
            let child = Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    dir.join(format!("s{nid}")).to_str().unwrap(),
                    "--bind",
                    &http_addrs[idx],
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--wal-fsync-every",
                    "1",
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    &nid.to_string(),
                    "--multi-raft-bind",
                    &raft_addrs[idx],
                    "--multi-raft-peers",
                    &peers_spec,
                    "--multi-raft-heartbeat-ms",
                    "100",
                    "--multi-raft-election-timeout-ms",
                    "1000",
                    "--oidc-issuer",
                    &oidc_issuer,
                    "--oidc-audience",
                    &oidc_aud,
                    "--oidc-hs256-secret",
                    &oidc_secret,
                    "--oidc-admin-roles",
                    "platform_admin",
                    "--oidc-write-roles",
                    "writer",
                    "--oidc-tenant-column",
                    "tenant_id",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn OIDC shard");
            ChildGuard::new(child)
        };

        let shards: Vec<ChildGuard> = (0..3).map(&spawn_one).collect();
        let coord = ChildGuard::new(
            Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    &coord_addr,
                    "--workers",
                    "8",
                    "--drain-secs",
                    "0",
                    "--multi-raft-shards",
                    &mr_spec,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn OIDC coordinator"),
        );

        let cluster = Self {
            dir,
            http_addrs,
            raft_addrs,
            coord_addr,
            oidc_secret,
            oidc_issuer,
            oidc_aud,
            shards,
            _coord: coord,
        };
        cluster.wait_ready_l3();
        cluster
    }

    fn restart_shard(&mut self, idx: usize) {
        self.shards[idx].kill_now();
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let nid = idx + 1;
        let peers_spec = format!(
            "1={},2={},3={}",
            self.raft_addrs[0], self.raft_addrs[1], self.raft_addrs[2]
        );
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                self.dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &self.http_addrs[idx],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &self.raft_addrs[idx],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
                "--oidc-issuer",
                &self.oidc_issuer,
                "--oidc-audience",
                &self.oidc_aud,
                "--oidc-hs256-secret",
                &self.oidc_secret,
                "--oidc-admin-roles",
                "platform_admin",
                "--oidc-write-roles",
                "writer",
                "--oidc-tenant-column",
                "tenant_id",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("respawn shard");
        self.shards[idx] = ChildGuard::new(child);
    }

    fn wait_ready_l3(&self) {
        wait_until(
            Duration::from_secs(20),
            "3 OIDC shards + coordinator healthy",
            || {
                self.http_addrs
                    .iter()
                    .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
                    && http_req(&self.coord_addr, "GET", "/health", &[], None)
                        .is_ok_and(|(c, _)| c == 200)
            },
        );
        wait_until(
            Duration::from_secs(20),
            "Multi-Raft leader elected and all 3 replicas at apply level 3",
            || {
                let mut has_leader = false;
                for ra in &self.raft_addrs {
                    let Some(st) = raft_group_status_json(ra, 0) else {
                        return false;
                    };
                    if st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                        && st.get("commit_index").and_then(JsonValue::as_i64).unwrap_or(0) >= 1
                    {
                        has_leader = true;
                    }
                    if st.get("apply_level").and_then(JsonValue::as_i64) != Some(3) {
                        return false;
                    }
                }
                has_leader
            },
        );
    }

    fn admin_auth(&self) -> String {
        format!(
            "Bearer {}",
            build_hs256_tenant_jwt(
                &self.oidc_secret,
                &self.oidc_issuer,
                &self.oidc_aud,
                "admin@pol.local",
                &["platform_admin"],
                None,
            )
        )
    }

    fn tenant_auth(&self, sub: &str, tenant: &str) -> String {
        format!(
            "Bearer {}",
            build_hs256_tenant_jwt(
                &self.oidc_secret,
                &self.oidc_issuer,
                &self.oidc_aud,
                sub,
                &["writer"],
                Some(tenant),
            )
        )
    }

    fn leader_idx(&self) -> usize {
        let mut found = None;
        wait_until(Duration::from_secs(15), "leader known", || {
            found = self.raft_addrs.iter().enumerate().find_map(|(i, ra)| {
                let st = raft_group_status_json(ra, 0)?;
                (st.get("role").and_then(JsonValue::as_str) == Some("LEADER")).then_some(i)
            });
            found.is_some()
        });
        found.unwrap()
    }

    fn follower_indices(&self) -> Vec<usize> {
        let li = self.leader_idx();
        (0..3).filter(|&i| i != li).collect()
    }

    fn assert_healthy_no_stop(&self, label: &str) {
        let ci = max_raft_commit_index(&self.raft_addrs, 0);
        wait_all_replicas_applied(&self.raft_addrs, 0, ci);
        let mut err_counts = Vec::new();
        for (i, (ha, ra)) in self.http_addrs.iter().zip(&self.raft_addrs).enumerate() {
            let (rz, rz_body) = http_req(ha, "GET", "/readyz", &[], None).expect("readyz");
            assert_eq!(rz, 200, "{label}: replica {i} halted (/readyz={rz}): {rz_body}");
            let st = raft_group_status_json(ra, 0).expect("status");
            assert!(
                st.get("last_apply_error").is_none(),
                "{label}: replica {i} has last_apply_error: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("snapshot_index").and_then(JsonValue::as_i64),
                Some(0),
                "{label}: replica {i} triggered snapshot repair: {}",
                st.to_canonical_string()
            );
            err_counts.push(
                st.get("apply_error_count")
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(-1),
            );
        }
        assert!(
            err_counts.iter().all(|&c| c == err_counts[0]),
            "{label}: apply_error_count diverged across replicas: {err_counts:?}"
        );
    }

    fn propose_execute_ddl(&self, sql: &str, caller_role: &str) -> (u16, String) {
        let mut cmd = BTreeMap::new();
        cmd.insert("op".into(), JsonValue::String("execute_ddl".into()));
        cmd.insert("sql".into(), JsonValue::String(sql.into()));
        cmd.insert("caller_role".into(), JsonValue::String(caller_role.into()));
        let mut req = BTreeMap::new();
        req.insert("cmd".into(), JsonValue::Object(cmd));
        req.insert("timeout_ms".into(), JsonValue::Int(10_000));
        let body = JsonValue::Object(req).to_canonical_string();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let li = self.leader_idx();
            let (st, resp) = http_req(
                &self.raft_addrs[li],
                "POST",
                "/raft/group/0/propose",
                &[],
                Some(body.as_bytes()),
            )
            .expect("propose ExecuteDdl");
            if st == 503 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            return (st, resp);
        }
    }

    fn mcp_query(&self, headers: &[(&str, &str)], sql: &str) -> (u16, bool, String) {
        let mut args = BTreeMap::new();
        args.insert("query".into(), JsonValue::String(sql.into()));
        let mut params = BTreeMap::new();
        params.insert("name".into(), JsonValue::String("trajectdb_query_sql".into()));
        params.insert("arguments".into(), JsonValue::Object(args));
        let mut body = BTreeMap::new();
        body.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
        body.insert("id".into(), JsonValue::Int(1));
        body.insert("method".into(), JsonValue::String("tools/call".into()));
        body.insert("params".into(), JsonValue::Object(params));
        let payload = JsonValue::Object(body).to_canonical_string();
        let (st, resp) = http_req(
            &self.coord_addr,
            "POST",
            "/mcp",
            headers,
            Some(payload.as_bytes()),
        )
        .expect("mcp post");
        let parsed = json::parse(&resp).ok();
        assert!(
            parsed.as_ref().and_then(|v| v.get("error")).is_none(),
            "unexpected JSON-RPC transport/guard error from /mcp: {resp}"
        );
        let is_error = parsed
            .as_ref()
            .and_then(|v| v.get("result")?.get("isError")?.as_bool())
            .unwrap_or(false);
        (st, is_error, resp)
    }


    fn propose_http_write(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut hdr_map = BTreeMap::new();
        let default_ct = if path == "/" {
            "text/plain"
        } else {
            "application/json"
        };
        hdr_map.insert("content-type".into(), JsonValue::String(default_ct.into()));
        for (k, v) in headers {
            hdr_map.insert(k.to_ascii_lowercase(), JsonValue::String((*v).into()));
        }
        let mut cmd = BTreeMap::new();
        cmd.insert("op".into(), JsonValue::String("apply_local_http_write".into()));
        cmd.insert("method".into(), JsonValue::String(method.into()));
        cmd.insert("path".into(), JsonValue::String(path.into()));
        cmd.insert("query".into(), JsonValue::String(String::new()));
        cmd.insert(
            "body_b64".into(),
            JsonValue::String(trajectdb::codec::base64::base64_encode(body)),
        );
        cmd.insert("headers".into(), JsonValue::Object(hdr_map));
        let mut req = BTreeMap::new();
        req.insert("cmd".into(), JsonValue::Object(cmd));
        req.insert("timeout_ms".into(), JsonValue::Int(10_000));
        let payload = JsonValue::Object(req).to_canonical_string();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let li = self.leader_idx();
            let (st, resp) = http_req(
                &self.raft_addrs[li],
                "POST",
                "/raft/group/0/propose",
                &[],
                Some(payload.as_bytes()),
            )
            .expect("propose ApplyLocalHttpWrite");
            if st == 503 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
            if st == 200
                && let Ok(v) = json::parse(&resp)
                && let Some(hs) = v.get("http_status").and_then(JsonValue::as_i64)
            {
                let hb = v
                    .get("http_body_b64")
                    .and_then(JsonValue::as_str)
                    .and_then(|s| trajectdb::codec::base64::base64_decode(s).ok())
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                return (hs as u16, hb);
            }
            return (st, resp);
        }
    }

    fn normalized_branches(&self, shard_idx: usize, admin_hdrs: &[(&str, &str)]) -> Vec<String> {
        query_sorted_rows(&self.http_addrs[shard_idx], admin_hdrs, "SHOW BRANCHES")
            .into_iter()
            .map(|r| {
                if let Ok(JsonValue::Object(mut obj)) = json::parse(&r) {
                    obj.remove("fork_seq");
                    JsonValue::Object(obj).to_canonical_string()
                } else {
                    r
                }
            })
            .collect()
    }

    fn normalized_views(&self, shard_idx: usize, admin_hdrs: &[(&str, &str)]) -> Vec<String> {
        let mut rows: Vec<String> = query_sorted_rows(&self.http_addrs[shard_idx], admin_hdrs, "SHOW VIEWS")
            .into_iter()
            .map(|r| {
                if let Ok(JsonValue::Object(mut obj)) = json::parse(&r) {
                    obj.remove("last_refreshed_ns");
                    JsonValue::Object(obj).to_canonical_string()
                } else {
                    r
                }
            })
            .collect();
        rows.sort();
        rows
    }

    fn sign_in_read_on(&self, shard_idx: usize, tenant_auth: &str) {
        let (st, body) = sql_exec(
            &self.http_addrs[shard_idx],
            &[("Authorization", tenant_auth)],
            "SELECT 1",
        );
        assert_eq!(st, 200, "OIDC read sign-in on shard {shard_idx} failed: {body}");
    }
}

impl Drop for PolicyOnLeaderCluster {
    fn drop(&mut self) {
        for s in &mut self.shards {
            s.kill_now();
        }
        self._coord.kill_now();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn test_11_policy_only_on_leader_matrix_and_mixed_case_role() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    #[derive(Clone, Copy)]
    enum Placement {
        LeaderOnly,
        OneFollowerOnly,
        LeaderAndOneFollower,
        BothFollowers,
        LoggedOtherRole,
    }

    let cases = [
        ("leader_only", Placement::LeaderOnly, true),
        ("one_follower_only", Placement::OneFollowerOnly, false),
        ("leader_and_one_follower", Placement::LeaderAndOneFollower, true),
        ("both_followers", Placement::BothFollowers, false),
        ("logged_other_role", Placement::LoggedOtherRole, true),
    ];

    for (tag, placement, expect_refused) in cases {
        let cluster = PolicyOnLeaderCluster::spawn(&format!("pol_{tag}"));
        let admin_auth = cluster.admin_auth();
        let admin_hdrs = [("Authorization", admin_auth.as_str())];

        // Admin sets up Writer (mixed-case name on `leader_only` to verify case-insensitive
        // caller_role matching too), grants, table `t`, seed span, and branch `b1`.
        let role_name = if matches!(placement, Placement::LeaderOnly) {
            "Writer"
        } else {
            "w"
        };
        let caller_low = role_name.to_ascii_lowercase();
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &admin_hdrs,
            &format!("CREATE ROLE {role_name} WRITE API_KEY 'k_w'"),
        );
        assert_eq!(st, 200, "{tag}: CREATE ROLE failed: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &admin_hdrs,
            &format!("GRANT ALL ON * TO {role_name}"),
        );
        assert_eq!(st, 200, "{tag}: GRANT ALL failed: {b}");
        let (st, b) = sql_exec(&cluster.coord_addr, &admin_hdrs, "CREATE BRANCH b1");
        assert_eq!(st, 200, "{tag}: CREATE BRANCH b1 failed: {b}");
        let w_hdrs = [("X-Api-Key", "k_w")];
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            "CREATE TABLE t (id String) ENGINE = MergeTree ORDER BY id",
        );
        assert_eq!(st, 200, "{tag}: CREATE TABLE t failed: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            "CREATE TABLE t_plain (id String) ENGINE = MergeTree ORDER BY id",
        );
        assert_eq!(st, 200, "{tag}: CREATE TABLE t_plain failed: {b}");

        let seed_tid = "0102030405060708090a0b0c0d0e0f10";
        let (st, b) = http_req(
            &cluster.coord_addr,
            "POST",
            "/api/v1/spans",
            &admin_hdrs,
            Some(
                format!(
                    r#"{{"trace_id":"{seed_tid}","span_id":"0102030405060708","name":"seed"}}"#
                )
                .as_bytes(),
            ),
        )
        .expect("seed span");
        assert!(st == 200 || st == 201, "{tag}: seed span failed {st}: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            &format!(
                "INSERT INTO t (id) VALUES ('{seed_tid}'), ('keep_row')"
            ),
        );
        assert_eq!(st, 200, "{tag}: seed t failed: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            &format!(
                "INSERT INTO t_plain (id) VALUES ('{seed_tid}'), ('keep_row')"
            ),
        );
        assert_eq!(st, 200, "{tag}: seed t_plain failed: {b}");

        // Prepare statements as `w` BEFORE the policy is placed so EXECUTE forms work cleanly.
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            "PREPARE p_branch AS CREATE BRANCH alt_exec",
        );
        assert_eq!(st, 200, "{tag}: PREPARE p_branch failed: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            "PREPARE p_mv AS CREATE MATERIALIZED VIEW mv_exec ENGINE = AggregatingMergeTree ORDER BY user_id AS SELECT user_id, count() AS n FROM spans GROUP BY user_id",
        );
        assert_eq!(st, 200, "{tag}: PREPARE p_mv failed: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            "PREPARE p_del_br AS DELETE FROM t WHERE id IN (SELECT trace_id FROM spans BRANCH b1)",
        );
        assert_eq!(st, 200, "{tag}: PREPARE p_del_br failed: {b}");
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            "PREPARE p_del_plain AS DELETE FROM t_plain WHERE id IN (SELECT trace_id FROM spans)",
        );
        assert_eq!(st, 200, "{tag}: PREPARE p_del_plain failed: {b}");

        cluster.assert_healthy_no_stop(&format!("{tag}_before_policy"));

        // Place policy according to matrix case.
        let li = cluster.leader_idx();
        let followers = cluster.follower_indices();
        let acme_auth = cluster.tenant_auth("acme@pol.local", "acme");
        match placement {
            Placement::LeaderOnly => {
                cluster.sign_in_read_on(li, &acme_auth);
            }
            Placement::OneFollowerOnly => {
                cluster.sign_in_read_on(followers[0], &acme_auth);
            }
            Placement::LeaderAndOneFollower => {
                cluster.sign_in_read_on(li, &acme_auth);
                cluster.sign_in_read_on(followers[0], &acme_auth);
            }
            Placement::BothFollowers => {
                cluster.sign_in_read_on(followers[0], &acme_auth);
                cluster.sign_in_read_on(followers[1], &acme_auth);
            }
            Placement::LoggedOtherRole => {
                let (st, b) = sql_exec(
                    &cluster.coord_addr,
                    &admin_hdrs,
                    "CREATE ROLE other_r WRITE API_KEY 'k_other'",
                );
                assert_eq!(st, 200, "{tag}: CREATE ROLE other_r failed: {b}");
                let (st, b) = sql_exec(
                    &cluster.coord_addr,
                    &admin_hdrs,
                    "CREATE POLICY p_other ON spans FOR other_r USING (tenant_id = 'acme')",
                );
                assert_eq!(st, 200, "{tag}: CREATE POLICY p_other failed: {b}");
            }
        }

        // Case 1: All 8 REST ingest routes by `w`.
        let rest_cases: [(&str, String); 8] = [
            (
                "/api/v1/computer-use",
                format!(r#"{{"trace_id":"{seed_tid}","action_type":"click","x":1,"y":2}}"#),
            ),
            (
                "/api/v1/rl/signals",
                format!(r#"{{"trace_id":"{seed_tid}","signal_id":"sig_{tag}","outcome_reward":1.0}}"#),
            ),
            (
                "/api/v1/robotics/frames",
                format!(r#"{{"trace_id":"{seed_tid}","frame_id":"rf_{tag}"}}"#),
            ),
            (
                "/api/v1/robotics/plans",
                format!(r#"{{"trace_id":"{seed_tid}","plan_id":"pl_{tag}","steps":["a"]}}"#),
            ),
            (
                "/api/v1/voice/sessions",
                format!(r#"{{"trace_id":"{seed_tid}","session_id":"vs_{tag}"}}"#),
            ),
            (
                "/api/v1/voice/turns",
                format!(r#"{{"trace_id":"{seed_tid}","turn_id":"vt_{tag}","spoken_text":"hi"}}"#),
            ),
            (
                "/api/v1/media",
                format!(
                    r#"{{"trace_id":"{seed_tid}","modality":"audio","mime_type":"audio/wav","data_base64":"{}"}}"#,
                    trajectdb::codec::base64::base64_encode(b"RIFFWAVE")
                ),
            ),
            (
                "/api/v1/media/tracks",
                format!(
                    r#"{{"trace_id":"{seed_tid}","track_id":"trk_{tag}","modality":"audio","codec":"pcm16","sample_rate_hz":16000}}"#
                ),
            ),
        ];
        for (path, body) in &rest_cases {
            let (st, resp) = http_req(
                &cluster.coord_addr,
                "POST",
                path,
                &w_hdrs,
                Some(body.as_bytes()),
            )
            .expect("rest write");
            if expect_refused {
                assert_eq!(st, 403, "{tag} REST {path} expected 403, got {st}: {resp}");
            } else {
                assert!(
                    (200..300).contains(&st),
                    "{tag} REST {path} expected 2xx, got {st}: {resp}"
                );
            }
        }

        // Case 2: CREATE BRANCH alt across `/api/v1/query`, `POST /`, EXECUTE, ExecuteDdl, MCP.
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "CREATE BRANCH alt_q");
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE BRANCH /api/v1/query: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE BRANCH /api/v1/query: {st} {b}");
        }
        let (st, b) = http_req(
            &cluster.coord_addr,
            "POST",
            "/",
            &w_hdrs,
            Some(b"CREATE BRANCH alt_ch"),
        )
        .expect("POST /");
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE BRANCH POST /: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE BRANCH POST /: {st} {b}");
        }
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "EXECUTE p_branch");
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE BRANCH EXECUTE: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE BRANCH EXECUTE: {st} {b}");
        }
        let (st, b) = cluster.propose_execute_ddl("CREATE BRANCH alt_ddl", &caller_low);
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE BRANCH ExecuteDdl: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE BRANCH ExecuteDdl: {st} {b}");
        }
        let (st, is_err, b) = cluster.mcp_query(&w_hdrs, "CREATE BRANCH alt_mcp");
        assert_eq!(st, 200, "{tag} CREATE BRANCH MCP HTTP status: {st} {b}");
        assert_eq!(is_err, expect_refused, "{tag} CREATE BRANCH MCP isError: {b}");
        // Direct-to-leader `POST /` (sent directly to the shard leader without coordinator rewrite).
        let (st, b) =
            cluster.propose_http_write("POST", "/", &w_hdrs, b"CREATE BRANCH alt_ch_dir");
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE BRANCH direct POST /: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE BRANCH direct POST /: {st} {b}");
        }


        // Case 3: CREATE MATERIALIZED VIEW across `/api/v1/query`, `POST /`, EXECUTE, ExecuteDdl, MCP.
        let mv_sql = |name: &str| {
            format!(
                "CREATE MATERIALIZED VIEW {name} ENGINE = AggregatingMergeTree ORDER BY user_id AS SELECT user_id, count() AS n FROM spans GROUP BY user_id"
            )
        };
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, &mv_sql("mv_q"));
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE MV /api/v1/query: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE MV /api/v1/query: {st} {b}");
        }
        let (st, b) = http_req(
            &cluster.coord_addr,
            "POST",
            "/",
            &w_hdrs,
            Some(mv_sql("mv_ch").as_bytes()),
        )
        .expect("POST / mv");
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE MV POST /: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE MV POST /: {st} {b}");
        }
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "EXECUTE p_mv");
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE MV EXECUTE: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE MV EXECUTE: {st} {b}");
        }
        let (st, b) = cluster.propose_execute_ddl(&mv_sql("mv_ddl"), &caller_low);
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE MV ExecuteDdl: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE MV ExecuteDdl: {st} {b}");
        }
        let (st, is_err, b) = cluster.mcp_query(&w_hdrs, &mv_sql("mv_mcp"));
        assert_eq!(st, 200, "{tag} CREATE MV MCP HTTP status: {st} {b}");
        assert_eq!(is_err, expect_refused, "{tag} CREATE MV MCP isError: {b}");
        let (st, b) = cluster.propose_http_write(
            "POST",
            "/",
            &w_hdrs,
            mv_sql("mv_ch_dir").as_bytes(),
        );
        if expect_refused {
            assert_eq!(st, 403, "{tag} CREATE MV direct POST /: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} CREATE MV direct POST /: {st} {b}");
        }


        // Case 4: DELETE FROM t WHERE id IN (SELECT trace_id FROM spans) with X-TrajectDB-Branch: b1
        // over HTTP, and `FROM spans BRANCH b1` over `POST /`, EXECUTE, ExecuteDdl, MCP.
        let w_branch_hdrs = [("X-Api-Key", "k_w"), ("X-TrajectDB-Branch", "b1")];
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_branch_hdrs,
            "DELETE FROM t WHERE id IN (SELECT trace_id FROM spans)",
        );
        if expect_refused {
            assert_eq!(st, 403, "{tag} Case 4 HTTP header: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} Case 4 HTTP header: {st} {b}");
        }
        let del_br_sql = "DELETE FROM t WHERE id IN (SELECT trace_id FROM spans BRANCH b1)";
        let (st, b) = http_req(
            &cluster.coord_addr,
            "POST",
            "/",
            &w_hdrs,
            Some(del_br_sql.as_bytes()),
        )
        .expect("POST / del branch");
        if expect_refused {
            assert_eq!(st, 403, "{tag} Case 4 POST / BRANCH b1: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} Case 4 POST / BRANCH b1: {st} {b}");
        }
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "EXECUTE p_del_br");
        if expect_refused {
            assert_eq!(st, 403, "{tag} Case 4 EXECUTE BRANCH b1: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} Case 4 EXECUTE BRANCH b1: {st} {b}");
        }
        let (st, b) = cluster.propose_execute_ddl(del_br_sql, &caller_low);
        if expect_refused {
            assert_eq!(st, 403, "{tag} Case 4 ExecuteDdl BRANCH b1: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} Case 4 ExecuteDdl BRANCH b1: {st} {b}");
        }
        let (st, is_err, b) = cluster.mcp_query(&w_hdrs, del_br_sql);
        assert_eq!(st, 200, "{tag} Case 4 MCP BRANCH b1 HTTP status: {st} {b}");
        assert_eq!(is_err, expect_refused, "{tag} Case 4 MCP BRANCH b1 isError: {b}");
        let (st, b) = cluster.propose_http_write("POST", "/", &w_hdrs, del_br_sql.as_bytes());
        if expect_refused {
            assert_eq!(st, 403, "{tag} Case 4 direct POST / BRANCH b1: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} Case 4 direct POST / BRANCH b1: {st} {b}");
        }


        // Compare `t` directly across all 3 servers BEFORE any plain DELETEs run!
        cluster.assert_healthy_no_stop(&format!("{tag}_after_case4_branch_deletes"));
        let t_per_node: Vec<Vec<String>> = (0..3)
            .map(|idx| {
                query_sorted_rows(&cluster.http_addrs[idx], &admin_hdrs, "SELECT id FROM t ORDER BY id")
            })
            .collect();
        assert!(
            t_per_node.iter().all(|r| r == &t_per_node[0]),
            "{tag}: `t` diverged right after branch-scoped DELETEs: {t_per_node:?}"
        );
        let expected_t_rows = if expect_refused { 2 } else { 1 };
        assert_eq!(
            t_per_node[0].len(),
            expected_t_rows,
            "{tag}: expected {expected_t_rows} row(s) in `t` right after branch-scoped DELETEs, got {:?}",
            t_per_node[0]
        );
        assert_eq!(
            t_per_node[0].iter().any(|r| r.contains(seed_tid)),
            expect_refused,
            "{tag}: seed row presence in `t` must match expect_refused={expect_refused}: {:?}",
            t_per_node[0]
        );

        // Must pass before and after (on separate table `t_plain` so `t` stays untouched):
        // EXECUTE with the header (prepared SQL has no BRANCH), plain ExecuteDdl, and plain MCP
        // stay 200; MCP with X-TrajectDB-Branch through the coordinator forwards the header to
        // `/api/v1/query` and matches `expect_refused`.
        let (st, b) = sql_exec(&cluster.coord_addr, &w_branch_hdrs, "EXECUTE p_del_plain");
        assert_eq!(st, 200, "{tag} Case 4 header EXECUTE must stay 200: {st} {b}");
        let (st, b) = cluster.propose_execute_ddl(
            "DELETE FROM t_plain WHERE id IN (SELECT trace_id FROM spans)",
            &caller_low,
        );
        assert_eq!(st, 200, "{tag} Case 4 plain ExecuteDdl must stay 200: {st} {b}");
        let (st, is_err, b) = cluster.mcp_query(
            &w_hdrs,
            "DELETE FROM t_plain WHERE id IN (SELECT trace_id FROM spans)",
        );
        assert_eq!(st, 200, "{tag} Case 4 plain MCP HTTP status: {st} {b}");
        assert!(!is_err, "{tag} Case 4 plain MCP must stay non-error: {b}");
        let (st, is_err, b) = cluster.mcp_query(
            &w_branch_hdrs,
            "DELETE FROM t WHERE id IN (SELECT trace_id FROM spans)",
        );
        assert_eq!(st, 200, "{tag} Case 4 header MCP HTTP status: {st} {b}");
        assert_eq!(
            is_err, expect_refused,
            "{tag} Case 4 header MCP via coordinator isError: {b}"
        );

        // Extra statements: DIFF BRANCH main VS b1, PROVE TRACE, EXPLAIN CREATE BRANCH x, PROMOTE TO DATASET.
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "DIFF BRANCH main VS b1");
        if expect_refused {
            assert_eq!(st, 403, "{tag} DIFF BRANCH: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} DIFF BRANCH: {st} {b}");
        }
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_hdrs,
            &format!("PROVE TRACE '{seed_tid}'"),
        );
        if expect_refused {
            assert_eq!(st, 403, "{tag} PROVE TRACE: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} PROVE TRACE: {st} {b}");
        }
        let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "EXPLAIN CREATE BRANCH x");
        if expect_refused {
            assert_eq!(st, 403, "{tag} EXPLAIN CREATE BRANCH x: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} EXPLAIN CREATE BRANCH x: {st} {b}");
        }
        let (st, b) = sql_exec(
            &cluster.coord_addr,
            &w_branch_hdrs,
            "PROMOTE TO DATASET 'ds_pol' FROM TRACES",
        );
        if expect_refused {
            assert_eq!(st, 403, "{tag} PROMOTE TO DATASET with branch header: {st} {b}");
        } else {
            assert_eq!(st, 200, "{tag} PROMOTE TO DATASET with branch header: {st} {b}");
        }

        // Verify zero stops and identical data across all 3 servers!
        cluster.assert_healthy_no_stop(&format!("{tag}_after_ops"));

        for query in [
            "SHOW BRANCHES",
            "SHOW VIEWS",
            "SELECT id FROM t ORDER BY id",
            "SELECT id FROM t_plain ORDER BY id",
            "SELECT trace_id, action_type FROM computer_actions ORDER BY trace_id",
            "SELECT signal_id FROM rl_signals ORDER BY signal_id",
            "SELECT frame_id FROM sensor_frames ORDER BY frame_id",
            "SELECT trace_id FROM media_assets ORDER BY trace_id",
            "SELECT session_id FROM voice_sessions ORDER BY session_id",
            "SELECT turn_id FROM voice_turns ORDER BY turn_id",
            "SELECT track_id FROM media_tracks ORDER BY track_id",
        ] {
            let per_node: Vec<Vec<String>> = (0..3)
                .map(|idx| {
                    if query == "SHOW BRANCHES" {
                        cluster.normalized_branches(idx, &admin_hdrs)
                    } else if query == "SHOW VIEWS" {
                        cluster.normalized_views(idx, &admin_hdrs)
                    } else {
                        query_sorted_rows(&cluster.http_addrs[idx], &admin_hdrs, query)
                    }
                })
                .collect();
            assert!(
                per_node.iter().all(|r| r == &per_node[0]),
                "{tag}: `{query}` diverged across replicas: {per_node:?}"
            );
            if expect_refused {
                if query == "SHOW BRANCHES" {
                    assert!(
                        !per_node[0].iter().any(|r| r.contains("alt_")),
                        "{tag}: refused alt_* branch stored: {:?}",
                        per_node[0]
                    );
                } else if query == "SHOW VIEWS" {
                    assert!(
                        !per_node[0].iter().any(|r| r.contains("mv_")),
                        "{tag}: refused mv_* view stored: {:?}",
                        per_node[0]
                    );
                } else if query == "SELECT id FROM t ORDER BY id" {
                    assert_eq!(
                        per_node[0].len(),
                        2,
                        "{tag}: refused DELETEs must leave both rows in `t`: {:?}",
                        per_node[0]
                    );
                } else if query == "SELECT id FROM t_plain ORDER BY id" {
                    assert_eq!(
                        per_node[0].len(),
                        1,
                        "{tag}: plain DELETEs must remove seed_tid from `t_plain`: {:?}",
                        per_node[0]
                    );
                } else {
                    assert!(
                        per_node[0].is_empty(),
                        "{tag}: refused REST row stored for `{query}`: {:?}",
                        per_node[0]
                    );
                }
            } else if query == "SHOW BRANCHES" {
                for bn in [
                    "alt_q",
                    "alt_ch",
                    "alt_ch_dir",
                    "alt_exec",
                    "alt_ddl",
                    "alt_mcp",
                ] {
                    assert!(
                        per_node[0].iter().any(|r| r.contains(bn)),
                        "{tag}: expected branch {bn} everywhere: {:?}",
                        per_node[0]
                    );
                }
            } else if query == "SHOW VIEWS" {
                for mvn in [
                    "mv_q",
                    "mv_ch",
                    "mv_ch_dir",
                    "mv_exec",
                    "mv_ddl",
                    "mv_mcp",
                ] {
                    assert!(
                        per_node[0].iter().any(|r| r.contains(mvn)),
                        "{tag}: expected MV {mvn} everywhere: {:?}",
                        per_node[0]
                    );
                }
            } else if query == "SELECT id FROM t ORDER BY id"
                || query == "SELECT id FROM t_plain ORDER BY id"
            {
                assert_eq!(
                    per_node[0].len(),
                    1,
                    "{tag}: allowed DELETEs must leave only keep_row in `{query}`: {:?}",
                    per_node[0]
                );
            } else {
                assert!(
                    !per_node[0].is_empty(),
                    "{tag}: expected REST row everywhere for `{query}`"
                );
            }
        }
    }
}

#[test]
fn test_12_policy_only_on_leader_failover_restart_migrations_and_redrop_oidc() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut cluster = PolicyOnLeaderCluster::spawn("pol_edge");
    let admin_auth = cluster.admin_auth();
    let admin_hdrs = [("Authorization", admin_auth.as_str())];

    let (st, b) = sql_exec(&cluster.coord_addr, &admin_hdrs, "CREATE ROLE w WRITE API_KEY 'k_w'");
    assert_eq!(st, 200, "CREATE ROLE w: {b}");
    let (st, b) = sql_exec(&cluster.coord_addr, &admin_hdrs, "GRANT ALL ON * TO w");
    assert_eq!(st, 200, "GRANT ALL w: {b}");
    let (st, b) = sql_exec(&cluster.coord_addr, &admin_hdrs, "CREATE BRANCH b1");
    assert_eq!(st, 200, "CREATE BRANCH b1: {b}");
    let w_hdrs = [("X-Api-Key", "k_w")];

    // 1. `w` owns `m` (`CREATE MATERIALIZED VIEW m AS SELECT trace_id FROM spans BRANCH b1`).
    //    Migrations `["DROP POLICY p", "REFRESH MATERIALIZED VIEW m"]` -> 200,
    //    `["CREATE POLICY p ...", "REFRESH MATERIALIZED VIEW m"]` -> 403,
    //    and `inverse_sqls: ["REFRESH MATERIALIZED VIEW m"]` with policy on leader only -> followers keep going.
    let (st, b) = sql_exec(
        &cluster.coord_addr,
        &w_hdrs,
        "CREATE MATERIALIZED VIEW m AS SELECT trace_id FROM spans BRANCH b1",
    );
    assert_eq!(st, 200, "w CREATE MATERIALIZED VIEW m failed: {b}");
    let (st, b) = sql_exec(
        &cluster.coord_addr,
        &admin_hdrs,
        "CREATE ROLE p_owner WRITE API_KEY 'k_powner'",
    );
    assert_eq!(st, 200, "CREATE ROLE p_owner: {b}");
    let (st, b) = sql_exec(
        &cluster.coord_addr,
        &admin_hdrs,
        "CREATE POLICY p ON spans FOR p_owner USING (tenant_id = 'acme')",
    );
    assert_eq!(st, 200, "CREATE POLICY p: {b}");

    let mig_drop_refresh =
        r#"{"version":"pol_m1","statements":["DROP POLICY p","REFRESH MATERIALIZED VIEW m"]}"#;
    let (st, b) = http_req(
        &cluster.coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &admin_hdrs,
        Some(mig_drop_refresh.as_bytes()),
    )
    .expect("mig_drop_refresh");
    assert_eq!(st, 200, "migration DROP POLICY + REFRESH expected 200, got {st}: {b}");
    cluster.assert_healthy_no_stop("after_mig_drop_refresh");

    let mig_create_refresh = r#"{"version":"pol_m2","statements":["CREATE POLICY p ON spans FOR p_owner USING (tenant_id = 'acme')","REFRESH MATERIALIZED VIEW m"]}"#;
    let (st, b) = http_req(
        &cluster.coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &admin_hdrs,
        Some(mig_create_refresh.as_bytes()),
    )
    .expect("mig_create_refresh");
    assert_eq!(st, 403, "migration CREATE POLICY + REFRESH expected 403, got {st}: {b}");
    cluster.assert_healthy_no_stop("after_mig_create_refresh");

    // Clean up durable `p`, then place an OIDC policy on the leader ONLY and verify via SHOW POLICIES.
    let (st, b) = sql_exec(&cluster.coord_addr, &admin_hdrs, "DROP POLICY p");
    assert_eq!(st, 200, "DROP POLICY p failed: {st} {b}");
    cluster.assert_healthy_no_stop("after_drop_policy_p");
    let old_leader = cluster.leader_idx();
    let followers = cluster.follower_indices();
    let acme_auth = cluster.tenant_auth("acme@pol.local", "acme");
    cluster.sign_in_read_on(old_leader, &acme_auth);
    let leader_pols = query_sorted_rows(&cluster.http_addrs[old_leader], &admin_hdrs, "SHOW POLICIES");
    assert_eq!(
        leader_pols.len(),
        1,
        "leader must hold exactly 1 OIDC policy: {leader_pols:?}"
    );
    for &fi in &followers {
        let f_pols = query_sorted_rows(&cluster.http_addrs[fi], &admin_hdrs, "SHOW POLICIES");
        assert!(
            f_pols.is_empty(),
            "follower {fi} must hold 0 policies before failover test: {f_pols:?}"
        );
    }

    // 2. Leader is lost after commit: take `f_down` offline before the refused write commits on
    //    `old_leader` + `f_alive`, kill `old_leader` immediately so `f_down` NEVER hears from
    //    `old_leader`, then bring `f_down` back while `old_leader` is STILL dead. Neither
    //    `f_alive` nor `f_down` holds any policy or leader refusal record; `f_down` must apply
    //    the entry solely from `any_policy: some_not_caller` without halting or snapshot copy!
    let f_alive = followers[0];
    let f_down = followers[1];
    cluster.shards[f_down].kill_now();
    let (st, b) = sql_exec(&cluster.coord_addr, &w_hdrs, "CREATE BRANCH alt_before_kill");
    assert_eq!(st, 403, "refused CREATE BRANCH before leader kill: {st} {b}");
    let refused_ci = raft_group_status_json(&cluster.raft_addrs[old_leader], 0)
        .and_then(|v| v.get("commit_index").and_then(JsonValue::as_i64))
        .expect("leader commit_index after refused CREATE BRANCH");
    assert!(refused_ci > 0, "expected positive commit_index");

    // Kill the old leader BEFORE bringing `f_down` back so `old_leader` can never send a
    // shared refusal to `f_down`.
    cluster.shards[old_leader].kill_now();
    cluster.restart_shard(f_down);
    let failover_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let st_a = raft_group_status_json(&cluster.raft_addrs[f_alive], 0);
        let st_d = raft_group_status_json(&cluster.raft_addrs[f_down], 0);
        if let (Some(a), Some(d)) = (st_a.as_ref(), st_d.as_ref()) {
            let has_leader = a.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                || d.get("role").and_then(JsonValue::as_str) == Some("LEADER");
            let a_ok = a.get("last_applied").and_then(JsonValue::as_i64).unwrap_or(0) >= refused_ci;
            let d_ok = d.get("last_applied").and_then(JsonValue::as_i64).unwrap_or(0) >= refused_ci;
            if has_leader && a_ok && d_ok {
                break;
            }
        }
        assert!(
            Instant::now() < failover_deadline,
            "timed out waiting for f_alive({f_alive}) + f_down({f_down}) to elect leader and apply refused_ci={refused_ci}; st_a={st_a:?}, st_d={st_d:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
    for (label, idx) in [("f_alive", f_alive), ("f_down", f_down)] {
        let (rz, rz_body) =
            http_req(&cluster.http_addrs[idx], "GET", "/readyz", &[], None).expect("readyz");
        assert_eq!(
            rz, 200,
            "{label} halted (/readyz={rz}) applying refused entry with old_leader dead: {rz_body}"
        );
        let st = raft_group_status_json(&cluster.raft_addrs[idx], 0).expect("survivor status");
        assert!(
            st.get("last_apply_error").is_none(),
            "{label} has last_apply_error with old_leader dead: {}",
            st.to_canonical_string()
        );
        assert_eq!(
            st.get("snapshot_index").and_then(JsonValue::as_i64),
            Some(0),
            "{label} triggered snapshot copy applying refused entry with old_leader dead: {}",
            st.to_canonical_string()
        );
    }

    // Now also restart `old_leader` and verify all 3 servers are healthy at level 3.
    cluster.restart_shard(old_leader);
    cluster.wait_ready_l3();
    cluster.assert_healthy_no_stop("after_leader_kill_and_follower_restart");

    // Verify `alt_before_kill` is absent everywhere.
    for addr in &cluster.http_addrs {
        let rows = query_sorted_rows(addr, &admin_hdrs, "SHOW BRANCHES");
        assert!(
            !rows.iter().any(|r| r.contains("alt_before_kill")),
            "refused branch must not exist after failover/restart: {rows:?}"
        );
    }

    // 3. A customer whose policy an admin dropped signs in again and creates a branch,
    //    by REST and MCP: 200 everywhere (together with level-3 OIDC role propagation).
    let (cust_role, cust_pol) = expected_oidc_role_and_policy("writer", true, "tenant_id", "beta");
    let beta_auth = cluster.tenant_auth("beta@pol.local", "beta");
    let li = cluster.leader_idx();
    cluster.sign_in_read_on(li, &beta_auth);
    // Replicate one write so all replicas hold beta's role+policy, then admin drops beta's policy.
    let (st, b) = http_req(
        &cluster.coord_addr,
        "POST",
        "/api/v1/spans",
        &[("Authorization", beta_auth.as_str())],
        Some(br#"{"trace_id":"0000000000000000000000000000be01","span_id":"000000000000be01","name":"beta_seed","attributes":{"tenant_id":"beta"}}"#),
    )
    .expect("beta seed span");
    assert!(st == 200 || st == 201, "beta seed span {st}: {b}");
    let (st, b) = sql_exec(
        &cluster.coord_addr,
        &admin_hdrs,
        &format!("DROP POLICY {cust_pol}"),
    );
    assert_eq!(st, 200, "DROP POLICY {cust_pol} failed: {b}");
    cluster.assert_healthy_no_stop(&format!("after_drop_policy_{cust_role}"));

    // Customer signs in again (on leader) and creates a branch by REST and by MCP -> 200 everywhere!
    let li = cluster.leader_idx();
    cluster.sign_in_read_on(li, &beta_auth);
    let beta_hdrs = [("Authorization", beta_auth.as_str())];
    let (st, b) = http_req(
        &cluster.coord_addr,
        "POST",
        "/api/v1/branches",
        &beta_hdrs,
        Some(br#"{"name":"beta_rest_br"}"#),
    )
    .expect("beta REST create branch");
    assert!(
        st == 200 || st == 201,
        "beta REST CREATE BRANCH after re-signin failed {st}: {b}"
    );
    let (st, is_err, b) = cluster.mcp_query(&beta_hdrs, "CREATE BRANCH beta_mcp_br");
    assert_eq!(st, 200, "beta MCP CREATE BRANCH HTTP status: {st} {b}");
    assert!(!is_err, "beta MCP CREATE BRANCH after re-signin must succeed: {b}");
    cluster.assert_healthy_no_stop("after_beta_resignin_rest_and_mcp");

    let branches_per_node: Vec<Vec<String>> = (0..3)
        .map(|idx| cluster.normalized_branches(idx, &admin_hdrs))
        .collect();
    assert!(
        branches_per_node.iter().all(|r| r == &branches_per_node[0]),
        "branches diverged across replicas after beta re-signin: {branches_per_node:?}"
    );
    assert!(
        branches_per_node[0].iter().any(|r| r.contains("beta_rest_br"))
            && branches_per_node[0].iter().any(|r| r.contains("beta_mcp_br")),
        "both beta branches must exist everywhere: {:?}",
        branches_per_node[0]
    );

    // 4. Rollback `inverse_sqls: ["REFRESH MATERIALIZED VIEW m"]` with the policy on the leader
    //    only (using a clean cluster with no durable policies on the two followers): the two
    //    followers go on applying without stopping, as today (migrations carry no `any_policy`).
    drop(cluster);
    let rb_cluster = PolicyOnLeaderCluster::spawn("pol_rb");
    let rb_admin_auth = rb_cluster.admin_auth();
    let rb_admin_hdrs = [("Authorization", rb_admin_auth.as_str())];
    let (st, b) = sql_exec(&rb_cluster.coord_addr, &rb_admin_hdrs, "CREATE ROLE w WRITE API_KEY 'k_w'");
    assert_eq!(st, 200, "rb CREATE ROLE w: {b}");
    let (st, b) = sql_exec(&rb_cluster.coord_addr, &rb_admin_hdrs, "GRANT ALL ON * TO w");
    assert_eq!(st, 200, "rb GRANT ALL w: {b}");
    let (st, b) = sql_exec(&rb_cluster.coord_addr, &rb_admin_hdrs, "CREATE BRANCH b1");
    assert_eq!(st, 200, "rb CREATE BRANCH b1: {b}");
    let (st, b) = sql_exec(
        &rb_cluster.coord_addr,
        &w_hdrs,
        "CREATE MATERIALIZED VIEW m AS SELECT trace_id FROM spans BRANCH b1",
    );
    assert_eq!(st, 200, "rb CREATE MV m: {b}");
    let (st, b) = http_req(
        &rb_cluster.coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &rb_admin_hdrs,
        Some(br#"{"version":"pol_rb_v1","statements":["SELECT 1"]}"#),
    )
    .expect("rb record v1");
    assert_eq!(st, 200, "rb record v1: {b}");
    rb_cluster.assert_healthy_no_stop("rb_before_leader_policy");

    let rb_li = rb_cluster.leader_idx();
    let rb_followers = rb_cluster.follower_indices();
    let rb_acme_auth = rb_cluster.tenant_auth("acme@pol.local", "acme");
    rb_cluster.sign_in_read_on(rb_li, &rb_acme_auth);
    let ci_before_rb = max_raft_commit_index(&rb_cluster.raft_addrs, 0);

    let rollback_body = r#"{"version":"pol_rb_v1","inverse_sqls":["REFRESH MATERIALIZED VIEW m"]}"#;
    // The rollback may halt the leader (500 permission_denied on inverse) and time out the HTTP
    // call, while committing the entry to the log; the two followers (without the policy) must
    // apply the entry and keep going without stopping!
    let _ = http_req(
        &rb_cluster.coord_addr,
        "POST",
        "/api/v1/admin/migrations/rollback",
        &rb_admin_hdrs,
        Some(rollback_body.as_bytes()),
    );
    wait_until(
        Duration::from_secs(15),
        "both followers applied the rollback entry without stopping",
        || {
            rb_followers.iter().all(|&fi| {
                let Some(st) = raft_group_status_json(&rb_cluster.raft_addrs[fi], 0) else {
                    return false;
                };
                let applied = st.get("last_applied").and_then(JsonValue::as_i64).unwrap_or(0) as u64;
                applied > ci_before_rb
            })
        },
    );
    for &fi in &rb_followers {
        let (rz, rz_body) = http_req(&rb_cluster.http_addrs[fi], "GET", "/readyz", &[], None)
            .expect("follower readyz");
        assert_eq!(rz, 200, "follower {fi} must keep going on rollback refresh: {rz_body}");
        let st = raft_group_status_json(&rb_cluster.raft_addrs[fi], 0).expect("follower status");
        assert!(
            st.get("last_apply_error").is_none(),
            "follower {fi} must have no apply error: {}",
            st.to_canonical_string()
        );
        assert_eq!(
            st.get("apply_error_count").and_then(JsonValue::as_i64),
            Some(0),
            "follower {fi} must have zero apply errors: {}",
            st.to_canonical_string()
        );
    }
}

#[test]
fn test_11_create_role_over_signin_role_level3_lockout_and_regrant() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_create_role_over_signin_l3");

    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    let oidc_secret = "tdb-create-role-l3-hs256-secret-32b!";
    let oidc_issuer = "https://idp.cr-l3.local";
    let oidc_aud = "trajectdb-cr-l3";
    let oidc_flags = [
        "--oidc-issuer",
        oidc_issuer,
        "--oidc-audience",
        oidc_aud,
        "--oidc-hs256-secret",
        oidc_secret,
        "--oidc-admin-roles",
        "platform_admin",
        "--oidc-write-roles",
        "writer",
        "--oidc-tenant-column",
        "tenant_id",
    ];

    let spawn_shard = |idx: usize| -> ChildGuard {
        let nid = idx + 1;
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(format!("s{nid}")).to_str().unwrap(),
                "--bind",
                &http_addrs[idx],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft_addrs[idx],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC shard");
        ChildGuard(Some(child))
    };

    let shards: Vec<ChildGuard> = (0..3).map(spawn_shard).collect();
    let coord = ChildGuard(Some(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &mr_spec,
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC coordinator"),
    ));

    wait_until(Duration::from_secs(15), "3 OIDC replicas + coordinator healthy", || {
        http_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
            && http_req(&coord_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    wait_until(
        Duration::from_secs(15),
        "leader elected and all 3 replicas at apply level 3",
        || {
            let mut has_leader = false;
            for ra in &raft_addrs {
                let Some(st) = raft_group_status_json(ra, 0) else {
                    return false;
                };
                if st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                    && st.get("commit_index").and_then(JsonValue::as_i64).unwrap_or(0) >= 1
                {
                    has_leader = true;
                }
                if st.get("apply_level").and_then(JsonValue::as_i64) != Some(3) {
                    return false;
                }
            }
            has_leader
        },
    );

    let admin_jwt = build_hs256_tenant_jwt(
        oidc_secret,
        oidc_issuer,
        oidc_aud,
        "admin@cr-l3.local",
        &["platform_admin"],
        None,
    );
    let admin_auth = format!("Bearer {admin_jwt}");
    let admin_hdrs = [("Authorization", admin_auth.as_str())];

    let tenant_auth = |tenant: &str| -> String {
        format!(
            "Bearer {}",
            build_hs256_tenant_jwt(
                oidc_secret,
                oidc_issuer,
                oidc_aud,
                &format!("{tenant}@cr-l3.local"),
                &["writer"],
                Some(tenant),
            )
        )
    };

    let current_leader_idx = || -> (usize, u64) {
        let mut found = None;
        wait_until(Duration::from_secs(10), "leader known", || {
            found = raft_addrs.iter().enumerate().find_map(|(i, ra)| {
                let st = raft_group_status_json(ra, 0)?;
                if st.get("role").and_then(JsonValue::as_str) == Some("LEADER") {
                    let term = st.get("current_term").and_then(JsonValue::as_i64)? as u64;
                    Some((i, term))
                } else {
                    None
                }
            });
            found.is_some()
        });
        found.expect("leader")
    };

    let transfer_lead_to = |target_idx: usize| {
        wait_until(
            Duration::from_secs(15),
            "target replica becomes leader",
            || {
                if let Some(st) = raft_group_status_json(&raft_addrs[target_idx], 0)
                    && st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                {
                    return true;
                }
                if let Some((cur_idx, cur_term)) = raft_addrs.iter().enumerate().find_map(|(i, ra)| {
                    let st = raft_group_status_json(ra, 0)?;
                    if st.get("role").and_then(JsonValue::as_str) == Some("LEADER") {
                        let term = st.get("current_term").and_then(JsonValue::as_i64)? as u64;
                        Some((i, term))
                    } else {
                        None
                    }
                }) {
                    let body = format!(
                        r#"{{"term":{},"from_leader_id":{},"target_node_id":{}}}"#,
                        cur_term,
                        cur_idx + 1,
                        target_idx + 1
                    );
                    let _ = http_req(
                        &raft_addrs[target_idx],
                        "POST",
                        "/raft/group/0/timeout_now",
                        &[("Content-Type", "application/json")],
                        Some(body.as_bytes()),
                    );
                }
                false
            },
        );
        let ci = max_raft_commit_index(&raft_addrs, 0);
        wait_all_replicas_applied(&raft_addrs, 0, ci);
    };

    let assert_roles_equal_and_healthy = |label: &str| {
        let ci = max_raft_commit_index(&raft_addrs, 0);
        wait_all_replicas_applied(&raft_addrs, 0, ci);
        for (i, (ha, ra)) in http_addrs.iter().zip(&raft_addrs).enumerate() {
            let (rz, rz_body) = http_req(ha, "GET", "/readyz", &[], None).expect("readyz");
            assert_eq!(rz, 200, "{label}: replica {i} halted (/readyz={rz}): {rz_body}");
            let st = raft_group_status_json(ra, 0).expect("status");
            assert!(
                st.get("last_apply_error").is_none(),
                "{label}: replica {i} has last_apply_error: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("apply_error_count").and_then(JsonValue::as_i64),
                Some(0),
                "{label}: replica {i} apply_error_count != 0: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("apply_level").and_then(JsonValue::as_i64),
                Some(3),
                "{label}: replica {i} must stay at level 3"
            );
        }
        let roles_per_node: Vec<Vec<String>> = http_addrs
            .iter()
            .map(|addr| query_sorted_rows(addr, &admin_hdrs, "SHOW ROLES"))
            .collect();
        assert!(
            roles_per_node.iter().all(|r| r == &roles_per_node[0]),
            "{label}: SHOW ROLES diverged across replicas: {roles_per_node:?}"
        );
    };

    // Cover all four initial placements of the sign-in role: B only, A only, both, nowhere.
    let placements: [(&str, &str, bool, bool, u32); 4] = [
        ("b_only", "lock_b", false, true, 1),
        ("a_only", "lock_a", true, false, 2),
        ("both_ab", "lock_both", true, true, 3),
        ("nowhere", "lock_none", false, false, 4),
    ];

    for (label, tenant, seed_a, seed_b, seq) in placements {
        let (a_idx, _) = current_leader_idx();
        let b_idx = (a_idx + 1) % 3;
        let auth = tenant_auth(tenant);
        let (role_name, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", tenant);

        if seed_a {
            let (st, body) = sql_exec(
                &http_addrs[a_idx],
                &[("Authorization", auth.as_str())],
                "SELECT count(*) FROM spans",
            );
            assert_eq!(st, 200, "{label}: initial read on A failed: {body}");
        }
        if seed_b {
            let (st, body) = sql_exec(
                &http_addrs[b_idx],
                &[("Authorization", auth.as_str())],
                "SELECT count(*) FROM spans",
            );
            assert_eq!(st, 200, "{label}: initial read on B failed: {body}");
        }

        // Admin runs CREATE ROLE <role> without grants.
        let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("CREATE ROLE {role_name}"));
        assert_eq!(st, 200, "{label}: CREATE ROLE failed: {body}");
        assert_roles_equal_and_healthy(&format!("{label}_after_create"));

        // Read and span get 403 on every node while A leads.
        for (i, ha) in http_addrs.iter().enumerate() {
            let (st, body) = sql_exec(
                ha,
                &[("Authorization", auth.as_str())],
                "SELECT count(*) FROM spans",
            );
            assert_eq!(st, 403, "{label}: read on replica {i} must be 403, got {st}: {body}");
        }
        let denied_span = format!(
            r#"{{"trace_id":"0000000000000000000000000000d{seq:03x}","span_id":"000000000000d{seq:03x}","name":"denied_{label}","attributes":{{"tenant_id":"{tenant}"}}}}"#
        );
        let (st, body) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[("Authorization", auth.as_str())],
            Some(denied_span.as_bytes()),
        )
        .expect("denied span under A");
        assert_eq!(st, 403, "{label}: span while A leads must be 403, got {st}: {body}");

        // Move leadership to B and verify read and span still get 403 and nobody stops.
        transfer_lead_to(b_idx);
        let (st, body) = sql_exec(
            &http_addrs[b_idx],
            &[("Authorization", auth.as_str())],
            "SELECT count(*) FROM spans",
        );
        assert_eq!(st, 403, "{label}: read when B leads must be 403, got {st}: {body}");
        let (st, body) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[("Authorization", auth.as_str())],
            Some(denied_span.as_bytes()),
        )
        .expect("denied span under B");
        assert_eq!(st, 403, "{label}: span when B leads must be 403, got {st}: {body}");
        assert_roles_equal_and_healthy(&format!("{label}_when_b_leads"));

        // Re-grant INSERT ON spans -> span is stored everywhere.
        let (st, body) = sql_exec(
            &coord_addr,
            &admin_hdrs,
            &format!("GRANT INSERT ON spans TO {role_name}"),
        );
        assert_eq!(st, 200, "{label}: GRANT INSERT ON spans failed: {body}");
        assert_roles_equal_and_healthy(&format!("{label}_after_grant"));

        let trace_hex = format!("0000000000000000000000000000a{seq:03x}");
        let span_hex = format!("000000000000a{seq:03x}");
        let ok_span = format!(
            r#"{{"trace_id":"{trace_hex}","span_id":"{span_hex}","name":"ok_{label}","attributes":{{"tenant_id":"{tenant}"}}}}"#
        );
        let (st, body) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[("Authorization", auth.as_str())],
            Some(ok_span.as_bytes()),
        )
        .expect("allowed span after grant");
        assert!(
            st == 200 || st == 201,
            "{label}: span after GRANT INSERT ON spans failed HTTP {st}: {body}"
        );
        assert_roles_equal_and_healthy(&format!("{label}_after_span"));

        for (i, ha) in http_addrs.iter().enumerate() {
            let rows = query_sorted_rows(
                ha,
                &admin_hdrs,
                &format!("SELECT name FROM spans WHERE trace_id = '{trace_hex}'"),
            );
            assert_eq!(
                rows,
                vec![format!(r#"{{"name":"ok_{label}"}}"#)],
                "{label}: span missing on replica {i}: {rows:?}"
            );
        }
    }

    drop(coord);
    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_12_create_role_over_signin_role_level2_and_step5_upgrade() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_create_role_over_signin_l2_step5");

    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    // Pre-seed all 3 shard directories at apply level 2 so TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1
    // holds the cluster at level 2.
    for nid in 1..=3 {
        let shard0 = dir.join(format!("s{nid}")).join("multi_raft").join("shard_0");
        fs::create_dir_all(&shard0).expect("create shard_0 dir");
        fs::write(
            shard0.join("apply_level.state"),
            trajectdb::cluster::apply_level::encode_apply_level_state(2),
        )
        .expect("write apply_level.state = 2");
    }

    let oidc_secret = "tdb-create-role-l2-hs256-secret-32b!";
    let oidc_issuer = "https://idp.cr-l2.local";
    let oidc_aud = "trajectdb-cr-l2";
    let oidc_flags = [
        "--oidc-issuer",
        oidc_issuer,
        "--oidc-audience",
        oidc_aud,
        "--oidc-hs256-secret",
        oidc_secret,
        "--oidc-admin-roles",
        "platform_admin",
        "--oidc-write-roles",
        "writer",
        "--oidc-tenant-column",
        "tenant_id",
    ];

    let spawn_shard = |idx: usize, preserve_downgrade: bool| -> ChildGuard {
        let nid = idx + 1;
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            dir.join(format!("s{nid}")).to_str().unwrap(),
            "--bind",
            &http_addrs[idx],
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--wal-fsync-every",
            "1",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &nid.to_string(),
            "--multi-raft-bind",
            &raft_addrs[idx],
            "--multi-raft-peers",
            &peers_spec,
            "--multi-raft-heartbeat-ms",
            "100",
            "--multi-raft-election-timeout-ms",
            "1000",
        ])
        .args(oidc_flags)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        if preserve_downgrade {
            cmd.env("TRAJECTDB_RAFT_PRESERVE_DOWNGRADE", "1");
        } else {
            cmd.env_remove("TRAJECTDB_RAFT_PRESERVE_DOWNGRADE");
        }
        ChildGuard(Some(cmd.spawn().expect("spawn OIDC shard")))
    };

    let mut shards: Vec<ChildGuard> = (0..3).map(|i| spawn_shard(i, true)).collect();
    let coord = ChildGuard(Some(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &mr_spec,
            ])
            .args(oidc_flags)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn OIDC coordinator"),
    ));

    let wait_cluster_at_level = |want_level: i64| {
        wait_until(Duration::from_secs(15), "3 OIDC replicas + coordinator healthy", || {
            http_addrs
                .iter()
                .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
                && http_req(&coord_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
        });
        wait_until(Duration::from_secs(15), "leader elected at expected apply level", || {
            let mut has_leader = false;
            for ra in &raft_addrs {
                let Some(st) = raft_group_status_json(ra, 0) else {
                    return false;
                };
                if st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                    && st.get("commit_index").and_then(JsonValue::as_i64).unwrap_or(0) >= 1
                {
                    has_leader = true;
                }
                if st.get("apply_level").and_then(JsonValue::as_i64) != Some(want_level) {
                    return false;
                }
            }
            has_leader
        });
    };
    wait_cluster_at_level(2);

    let admin_jwt = build_hs256_tenant_jwt(
        oidc_secret,
        oidc_issuer,
        oidc_aud,
        "admin@cr-l2.local",
        &["platform_admin"],
        None,
    );
    let admin_auth = format!("Bearer {admin_jwt}");
    let admin_hdrs = [("Authorization", admin_auth.as_str())];

    let tenant_auth = |tenant: &str| -> String {
        format!(
            "Bearer {}",
            build_hs256_tenant_jwt(
                oidc_secret,
                oidc_issuer,
                oidc_aud,
                &format!("{tenant}@cr-l2.local"),
                &["writer"],
                Some(tenant),
            )
        )
    };

    let current_leader_idx = || -> usize {
        let mut found = None;
        wait_until(Duration::from_secs(10), "leader known", || {
            found = raft_addrs.iter().enumerate().find_map(|(i, ra)| {
                let st = raft_group_status_json(ra, 0)?;
                (st.get("role").and_then(JsonValue::as_str) == Some("LEADER")).then_some(i)
            });
            found.is_some()
        });
        found.expect("leader")
    };

    let transfer_lead_to = |target_idx: usize| {
        wait_until(
            Duration::from_secs(15),
            "target replica becomes leader",
            || {
                if let Some(st) = raft_group_status_json(&raft_addrs[target_idx], 0)
                    && st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                {
                    return true;
                }
                if let Some((cur_idx, cur_term)) = raft_addrs.iter().enumerate().find_map(|(i, ra)| {
                    let st = raft_group_status_json(ra, 0)?;
                    if st.get("role").and_then(JsonValue::as_str) == Some("LEADER") {
                        let term = st.get("current_term").and_then(JsonValue::as_i64)? as u64;
                        Some((i, term))
                    } else {
                        None
                    }
                }) {
                    let body = format!(
                        r#"{{"term":{},"from_leader_id":{},"target_node_id":{}}}"#,
                        cur_term,
                        cur_idx + 1,
                        target_idx + 1
                    );
                    let _ = http_req(
                        &raft_addrs[target_idx],
                        "POST",
                        "/raft/group/0/timeout_now",
                        &[("Content-Type", "application/json")],
                        Some(body.as_bytes()),
                    );
                }
                false
            },
        );
        let ci = max_raft_commit_index(&raft_addrs, 0);
        wait_all_replicas_applied(&raft_addrs, 0, ci);
    };

    let assert_roles_equal_and_not_halted = |label: &str, want_level: i64| {
        let ci = max_raft_commit_index(&raft_addrs, 0);
        wait_all_replicas_applied(&raft_addrs, 0, ci);
        for (i, (ha, ra)) in http_addrs.iter().zip(&raft_addrs).enumerate() {
            let (rz, rz_body) = http_req(ha, "GET", "/readyz", &[], None).expect("readyz");
            assert_eq!(rz, 200, "{label}: replica {i} halted (/readyz={rz}): {rz_body}");
            let st = raft_group_status_json(ra, 0).expect("status");
            assert!(
                st.get("last_apply_error").is_none(),
                "{label}: replica {i} halted with last_apply_error: {}",
                st.to_canonical_string()
            );
            assert_eq!(
                st.get("apply_level").and_then(JsonValue::as_i64),
                Some(want_level),
                "{label}: replica {i} unexpected apply_level"
            );
        }
        let roles_per_node: Vec<Vec<String>> = http_addrs
            .iter()
            .map(|addr| query_sorted_rows(addr, &admin_hdrs, "SHOW ROLES"))
            .collect();
        assert!(
            roles_per_node.iter().all(|r| r == &roles_per_node[0]),
            "{label}: SHOW ROLES diverged across replicas: {roles_per_node:?}"
        );
    };

    // Case 1 (Level 2, role on B only): step 1 (`CREATE ROLE`, then `REVOKE ALL ON *`),
    // then acme reads on B -> 403, SHOW ROLES equal, nobody stops.
    let a_idx = current_leader_idx();
    let b_idx = (a_idx + 1) % 3;
    let c_idx = (a_idx + 2) % 3;
    let acme_auth = tenant_auth("acme");
    let (acme_role, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", "acme");

    let (st, body) = sql_exec(
        &http_addrs[b_idx],
        &[("Authorization", acme_auth.as_str())],
        "SELECT count(*) FROM spans",
    );
    assert_eq!(st, 200, "level-2 acme initial read on B failed: {body}");

    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("CREATE ROLE {acme_role}"));
    assert_eq!(st, 200, "level-2 CREATE ROLE acme failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("REVOKE ALL ON * FROM {acme_role}"),
    );
    assert_eq!(st, 200, "level-2 REVOKE ALL ON * acme failed: {body}");
    assert_roles_equal_and_not_halted("l2_step1_acme", 2);

    for attempt in 1..=2 {
        let (st, body) = sql_exec(
            &http_addrs[b_idx],
            &[("Authorization", acme_auth.as_str())],
            "SELECT count(*) FROM spans",
        );
        assert_eq!(
            st, 403,
            "level-2 acme read #{attempt} on B must be 403 after step 1, got {st}: {body}"
        );
    }

    // Case 2: Produce `SqlManaged` on A and C, `OidcScoped` on B, all with `GRANT INSERT ON spans`,
    // for two tenants (`mixed` for solo `CREATE ROLE` with A leading then B leading, and `mixed_step5`
    // for Step 5 recovery).
    let mixed_auth = tenant_auth("mixed");
    let (mixed_role, _) = expected_oidc_role_and_policy("writer", true, "tenant_id", "mixed");
    let step5_auth = tenant_auth("mixed_step5");
    let (step5_role, _) =
        expected_oidc_role_and_policy("writer", true, "tenant_id", "mixed_step5");

    for (label, auth, role_name) in [
        ("mixed", &mixed_auth, &mixed_role),
        ("mixed_step5", &step5_auth, &step5_role),
    ] {
        let (st, body) = sql_exec(
            &http_addrs[b_idx],
            &[("Authorization", auth.as_str())],
            "SELECT count(*) FROM spans",
        );
        assert_eq!(st, 200, "level-2 {label} initial read on B failed: {body}");

        let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("CREATE ROLE {role_name}"));
        assert_eq!(st, 200, "level-2 CREATE ROLE {label} failed: {body}");
        let (st, body) = sql_exec(
            &coord_addr,
            &admin_hdrs,
            &format!("REVOKE ALL ON * FROM {role_name}"),
        );
        assert_eq!(st, 200, "level-2 REVOKE ALL ON * {label} failed: {body}");
        let (st, body) = sql_exec(
            &coord_addr,
            &admin_hdrs,
            &format!("GRANT INSERT ON spans TO {role_name}"),
        );
        assert_eq!(st, 200, "level-2 GRANT INSERT ON spans {label} failed: {body}");
    }
    assert_roles_equal_and_not_halted("l2_mixed_pre_upgrade", 2);

    // Stop shards, verify exact mixed origins (`SqlManaged` on A & C, `OidcScoped` on B, all with
    // `GRANT INSERT ON spans`), then restart without TRAJECTDB_RAFT_PRESERVE_DOWNGRADE to adopt level 3.
    for s in &mut shards {
        s.kill_now();
    }
    shards.clear();

    for (idx, want_origin) in [
        (a_idx, trajectdb::security::RoleOrigin::SqlManaged),
        (b_idx, trajectdb::security::RoleOrigin::OidcScoped),
        (c_idx, trajectdb::security::RoleOrigin::SqlManaged),
    ] {
        let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(
            dir.join(format!("s{}", idx + 1)),
        ))
        .expect("open stopped shard DB to verify mixed role origins");
        let roles = db.list_roles_with_origin().expect("list roles");
        for role_name in [&mixed_role, &step5_role] {
            let (role, origin) = roles
                .iter()
                .find(|(r, _)| r.role_name.eq_ignore_ascii_case(role_name))
                .expect("mixed role must exist");
            assert_eq!(*origin, want_origin, "replica {idx} role {role_name} origin mismatch");
            assert!(
                role.allows_write("spans"),
                "replica {idx} role {role_name} must have GRANT INSERT ON spans"
            );
        }
        drop(db);
    }

    shards = (0..3).map(|i| spawn_shard(i, false)).collect();
    wait_cluster_at_level(3);

    // Case 2a (Level 3, mixed state, A leads): ONLY `CREATE ROLE <mixed_role>` is refused before
    // append, nothing changes anywhere, SHOW ROLES stays equal, /readyz stays 200, and a span of
    // customer `mixed` is accepted alike whichever replica leads.
    transfer_lead_to(a_idx);
    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("CREATE ROLE {mixed_role}"));
    assert_eq!(
        st, 400,
        "A leads solo CREATE ROLE mixed must be refused with 400, got {st}: {body}"
    );
    assert!(
        body.contains("already exists"),
        "A leads solo CREATE ROLE mixed must say already exists: {body}"
    );
    assert_roles_equal_and_not_halted("l3_mixed_a_leads_refused", 3);

    for (seq, leader_idx) in [a_idx, b_idx, c_idx].into_iter().enumerate() {
        transfer_lead_to(leader_idx);
        let trace_hex = format!("0000000000000000000000000000a0{seq:02x}");
        let span_hex = format!("000000000000a0{seq:02x}");
        let (st, body) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[("Authorization", mixed_auth.as_str())],
            Some(
                format!(
                    r#"{{"trace_id":"{trace_hex}","span_id":"{span_hex}","name":"mixed_kept_{seq}","attributes":{{"tenant_id":"mixed"}}}}"#
                )
                .as_bytes(),
            ),
        )
        .expect("mixed span after A-led refusal");
        assert!(
            st == 200 || st == 201,
            "mixed span with leader={leader_idx} after A-led refusal must succeed, got HTTP {st}: {body}"
        );
        assert_roles_equal_and_not_halted(&format!("l3_mixed_kept_leader_{leader_idx}"), 3);
        for (i, ha) in http_addrs.iter().enumerate() {
            let rows = query_sorted_rows(
                ha,
                &admin_hdrs,
                &format!("SELECT name FROM spans WHERE trace_id = '{trace_hex}'"),
            );
            assert_eq!(
                rows,
                vec![format!(r#"{{"name":"mixed_kept_{seq}"}}"#)],
                "kept span missing on replica {i} (leader={leader_idx}): {rows:?}"
            );
        }
    }

    // Case 2b (Level 3, mixed state, B leads): ONLY `CREATE ROLE <mixed_role>` carries the leader's
    // OidcScoped role, succeeds (200), empties `mixed` on all 3 replicas alike, keeps SHOW ROLES
    // equal and /readyz 200, and a span of customer `mixed` is refused with 403 on all 3 alike.
    transfer_lead_to(b_idx);
    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("CREATE ROLE {mixed_role}"));
    assert_eq!(
        st, 200,
        "B leads solo CREATE ROLE mixed must succeed, got {st}: {body}"
    );
    assert_roles_equal_and_not_halted("l3_mixed_b_leads_emptied", 3);

    for (seq, leader_idx) in [b_idx, a_idx, c_idx].into_iter().enumerate() {
        transfer_lead_to(leader_idx);
        let trace_hex = format!("0000000000000000000000000000b0{seq:02x}");
        let span_hex = format!("000000000000b0{seq:02x}");
        let (st, body) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[("Authorization", mixed_auth.as_str())],
            Some(
                format!(
                    r#"{{"trace_id":"{trace_hex}","span_id":"{span_hex}","name":"mixed_denied_{seq}","attributes":{{"tenant_id":"mixed"}}}}"#
                )
                .as_bytes(),
            ),
        )
        .expect("mixed span after B-led CREATE ROLE");
        assert_eq!(
            st, 403,
            "mixed span with leader={leader_idx} after B-led CREATE ROLE must be refused with 403, got HTTP {st}: {body}"
        );
        let (rst, rbody) = sql_exec(
            &http_addrs[leader_idx],
            &[("Authorization", mixed_auth.as_str())],
            "SELECT count(*) FROM spans",
        );
        assert_eq!(
            rst, 403,
            "mixed read on replica {leader_idx} after B-led CREATE ROLE must be 403, got {rst}: {rbody}"
        );
        assert_roles_equal_and_not_halted(&format!("l3_mixed_denied_leader_{leader_idx}"), 3);
    }

    // Step 5 at level 3 on `mixed_step5`: DROP ROLE, CREATE ROLE, GRANT INSERT ON spans.
    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("DROP ROLE {step5_role}"));
    assert_eq!(st, 200, "step 5 DROP ROLE mixed_step5 failed: {body}");
    let (st, body) = sql_exec(&coord_addr, &admin_hdrs, &format!("CREATE ROLE {step5_role}"));
    assert_eq!(st, 200, "step 5 CREATE ROLE mixed_step5 failed: {body}");
    let (st, body) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        &format!("GRANT INSERT ON spans TO {step5_role}"),
    );
    assert_eq!(st, 200, "step 5 GRANT INSERT ON spans mixed_step5 failed: {body}");
    assert_roles_equal_and_not_halted("l3_after_step5", 3);

    let mixed_trace = "000000000000000000000000000057e5";
    let (st, body) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[("Authorization", step5_auth.as_str())],
        Some(
            format!(
                r#"{{"trace_id":"{mixed_trace}","span_id":"00000000000057e5","name":"step5_ok","attributes":{{"tenant_id":"mixed_step5"}}}}"#
            )
            .as_bytes(),
        ),
    )
    .expect("mixed_step5 span after step 5");
    assert!(
        st == 200 || st == 201,
        "mixed_step5 span after step 5 failed HTTP {st}: {body}"
    );
    assert_roles_equal_and_not_halted("l3_after_step5_span", 3);

    for (i, ha) in http_addrs.iter().enumerate() {
        let rows = query_sorted_rows(
            ha,
            &admin_hdrs,
            &format!("SELECT name FROM spans WHERE trace_id = '{mixed_trace}'"),
        );
        assert_eq!(
            rows,
            vec![r#"{"name":"step5_ok"}"#.to_string()],
            "step 5 span missing on replica {i}: {rows:?}"
        );
    }

    drop(coord);
    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}

/// E2E test for leader pre-append query trial at apply level 2:
/// three `trajectdb serve` replicas pinned at apply level 2 with `--max-query-memory-mb 1` behind
/// a `trajectdb coordinator`. A heavy replicated `DELETE` whose subquery exceeds 1 MiB is refused
/// by the shard leader before appending to the Raft log (coordinator returns HTTP 429), all three
/// servers stay ready (`/readyz` 200, zero apply errors), and a subsequent `INSERT` applies across
/// all three replicas.
#[test]
fn e2e_leader_trial_refuses_heavy_delete_at_level_2_and_servers_stay_ready() {
    let _lock = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("leader_trial_l2");
    let http_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let raft_addrs: Vec<String> = (0..3).map(|_| format!("127.0.0.1:{}", free_port())).collect();
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let peers_spec = format!("1={},2={},3={}", raft_addrs[0], raft_addrs[1], raft_addrs[2]);
    let mr_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0], raft_addrs[0], http_addrs[1], raft_addrs[1], http_addrs[2], raft_addrs[2]
    );

    // Pre-pin every server's shard 0 to apply level 2 and keep it there via
    // `TRAJECTDB_RAFT_PRESERVE_DOWNGRADE=1`.
    let mut shards: Vec<ChildGuard> = Vec::with_capacity(3);
    for idx in 0..3usize {
        let nid = idx + 1;
        let data_dir = dir.join(format!("s{nid}"));
        let shard_dir = data_dir.join("multi_raft").join("shard_0");
        fs::create_dir_all(&shard_dir).expect("create shard_0 dir");
        fs::write(
            shard_dir.join(trajectdb::cluster::apply_level::APPLY_LEVEL_STATE_FILE),
            trajectdb::cluster::apply_level::encode_apply_level_state(2),
        )
        .expect("write level 2 apply_level.state");
        let child = Command::new(bin)
            .env("TRAJECTDB_RAFT_PRESERVE_DOWNGRADE", "1")
            .args([
                "serve",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &http_addrs[idx],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
                "--max-query-memory-mb",
                "1",
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                &nid.to_string(),
                "--multi-raft-bind",
                &raft_addrs[idx],
                "--multi-raft-peers",
                &peers_spec,
                "--multi-raft-heartbeat-ms",
                "100",
                "--multi-raft-election-timeout-ms",
                "1000",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn level-2 shard");
        shards.push(ChildGuard::new(child));
    }

    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--workers",
                "8",
                "--drain-secs",
                "0",
                "--multi-raft-shards",
                &mr_spec,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    );

    // Wait for coordinator and all 3 servers to be ready at apply level 2 with an elected leader.
    wait_until(
        Duration::from_secs(20),
        "3 servers ready at apply level 2 with elected leader",
        || {
            if http_req(&coord_addr, "GET", "/readyz", &[], None)
                .ok().map(|(st, _)| st)
                != Some(200)
            {
                return false;
            }
            let mut has_leader = false;
            for idx in 0..3usize {
                if http_req(&http_addrs[idx], "GET", "/readyz", &[], None)
                    .ok().map(|(st, _)| st)
                    != Some(200)
                {
                    return false;
                }
                let Some(st) = raft_group_status_json(&raft_addrs[idx], 0) else {
                    return false;
                };
                if st.get("apply_level").and_then(JsonValue::as_i64) != Some(2) {
                    return false;
                }
                if st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                    && st.get("commit_index").and_then(JsonValue::as_i64).unwrap_or(0) >= 1
                {
                    has_leader = true;
                }
            }
            has_leader
        },
    );

    // Create target table and seed a row via coordinator.
    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        "CREATE TABLE t_lt (trace_id String) ENGINE = MergeTree ORDER BY trace_id",
    );
    assert_eq!(st, 200, "CREATE TABLE t_lt: {b}");
    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        "INSERT INTO t_lt (trace_id) VALUES ('keep_row')",
    );
    assert_eq!(st, 200, "initial INSERT: {b}");

    // Ingest 4,500 spans with model = 'x' (4,500 * 256B = 1.15 MiB > 1 MiB limit), each its own trace.
    const TOTAL_SPANS: usize = 4_500;
    const BATCH: usize = 500;
    for batch_start in (0..TOTAL_SPANS).step_by(BATCH) {
        let mut items = Vec::with_capacity(BATCH);
        for i in batch_start..(batch_start + BATCH).min(TOTAL_SPANS) {
            let tid = format!("aa0000000000000000000000{:08x}", i + 1);
            let sid = format!("{:016x}", i + 1);
            let start_ns = 1_700_000_000_000_000_000u64 + (i as u64) * 1_000;
            let mut m = BTreeMap::new();
            m.insert("trace_id".into(), JsonValue::String(tid));
            m.insert("span_id".into(), JsonValue::String(sid));
            m.insert("name".into(), JsonValue::String(format!("sp_{i}")));
            m.insert("model".into(), JsonValue::String("x".into()));
            m.insert("start_ns".into(), JsonValue::Int(start_ns as i64));
            m.insert("end_ns".into(), JsonValue::Int((start_ns + 500) as i64));
            items.push(JsonValue::Object(m));
        }
        let body = JsonValue::Array(items).to_canonical_string();
        let (st, resp) = http_req(&coord_addr, "POST", "/api/v1/spans", &[], Some(body.as_bytes()))
            .expect("POST /api/v1/spans");
        assert!(st == 200 || st == 201, "span ingest batch {batch_start}: HTTP {st}: {resp}");
    }

    // Flush every replica so spans are flushed to columnar segments.
    for addr in &http_addrs {
        let (st, resp) = http_req(addr, "POST", "/api/v1/admin/flush", &[], None)
            .expect("flush replica");
        assert_eq!(st, 200, "flush {addr}: {resp}");
    }

    // Wait for all 3 replicas to apply the latest commit index.
    let target_ci = max_raft_commit_index(&raft_addrs, 0);
    wait_until(Duration::from_secs(15), "all 3 replicas caught up before heavy DELETE", || {
        raft_addrs.iter().all(|a| {
            raft_group_status_json(a, 0)
                .and_then(|st| st.get("last_applied").and_then(JsonValue::as_i64))
                .unwrap_or(0) as u64
                >= target_ci
        })
    });

    // Issue the heavy replicated DELETE through the coordinator: must be refused with HTTP 429
    // before anything is written to the Raft log.
    let (st_del, body_del) = sql_exec(
        &coord_addr,
        &[],
        "DELETE FROM t_lt WHERE trace_id IN (SELECT trace_id FROM spans WHERE model = 'x')",
    );
    assert_eq!(
        st_del, 429,
        "coordinator must answer HTTP 429 on leader-trial refusal: {body_del}"
    );
    assert!(
        body_del.contains("refused before the log, this attempt wrote nothing on this shard:"),
        "expected leader-trial refusal text in 429 body: {body_del}"
    );

    // Subsequent INSERT succeeds and replicates to all 3 replicas.
    let (st_ins, body_ins) = sql_exec(
        &coord_addr,
        &[],
        "INSERT INTO t_lt (trace_id) VALUES ('after_refusal')",
    );
    assert_eq!(st_ins, 200, "INSERT after refusal must succeed: {body_ins}");

    let post_ci = max_raft_commit_index(&raft_addrs, 0);
    wait_until(Duration::from_secs(15), "all 3 replicas apply post-refusal INSERT", || {
        raft_addrs.iter().all(|a| {
            raft_group_status_json(a, 0)
                .and_then(|st| st.get("last_applied").and_then(JsonValue::as_i64))
                .unwrap_or(0) as u64
                >= post_ci
        })
    });

    // All three servers remain ready at apply level 2 with zero apply errors and hold both rows.
    for idx in 0..3usize {
        let (rz, rz_body) =
            http_req(&http_addrs[idx], "GET", "/readyz", &[], None).expect("readyz");
        assert_eq!(rz, 200, "server {idx} must stay ready: {rz_body}");
        let st = raft_group_status_json(&raft_addrs[idx], 0).expect("raft status");
        assert_eq!(st.get("apply_level").and_then(JsonValue::as_i64), Some(2));
        assert_eq!(
            st.get("apply_error_count").and_then(JsonValue::as_i64),
            Some(0),
            "server {idx} must have 0 apply errors: {}",
            st.to_canonical_string()
        );
        assert!(
            st.get("last_apply_error").is_none(),
            "server {idx} must have no last_apply_error: {}",
            st.to_canonical_string()
        );
        let (qst, qbody) = sql_exec(&http_addrs[idx], &[], "SELECT trace_id FROM t_lt ORDER BY trace_id");
        assert_eq!(qst, 200, "server {idx} SELECT t_lt: {qbody}");
        assert!(
            qbody.contains("keep_row") && qbody.contains("after_refusal"),
            "server {idx} missing expected rows: {qbody}"
        );
    }

    drop(_coord);
    drop(shards);
    let _ = fs::remove_dir_all(&dir);
}
