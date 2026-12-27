//! End-to-end wire protocol hardening tests:
//! 1. PGwire SCRAM-SHA-256 returns deterministic salt + i=4096 for unknown roles.
//! 2. Open-mode HTTP rate limiter falls back to peer IP so X-API-Key header rotation cannot circumvention limits.
//! 3. ClickHouse Native TCP enforces MIN_TCP_PROTOCOL_VERSION (54405): rejects 54404, accepts 54405.
//! 4. HTTP 413 body reports the 96 MiB MAX_BODY_BYTES limit.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::clickhouse_tcp::{
    MIN_TCP_PROTOCOL_VERSION, spawn_clickhouse_tcp_server,
};
use trajectdb::server::http::spawn_server;
use trajectdb::server::pgwire::spawn_pgwire_server;

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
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

fn temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trajectdb_e2e_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn pg_scram_first_salt_and_iters(addr: &str, user: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // StartupMessage (v3.0): user=<user>\0database=default\0\0
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0default\0\0");
    let total_len = (4 + body.len()) as u32;
    s.write_all(&total_len.to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
    s.flush().unwrap();

    // Read AuthenticationSASL ('R', auth_type=10)
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], b'R', "expected Authentication message");
    let plen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload = vec![0u8; plen - 4];
    s.read_exact(&mut payload).unwrap();
    let auth_type = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    assert_eq!(auth_type, 10, "expected AuthenticationSASL (10)");

    // Send SASLInitialResponse ('p'): "SCRAM-SHA-256\0" + i32(len) + "n,,n=,r=abc"
    let client_first = b"n,,n=,r=abc";
    let mut sasl = Vec::new();
    sasl.extend_from_slice(b"SCRAM-SHA-256\0");
    sasl.extend_from_slice(&(client_first.len() as i32).to_be_bytes());
    sasl.extend_from_slice(client_first);
    let mut msg = Vec::with_capacity(5 + sasl.len());
    msg.push(b'p');
    msg.extend_from_slice(&((4 + sasl.len()) as u32).to_be_bytes());
    msg.extend_from_slice(&sasl);
    s.write_all(&msg).unwrap();
    s.flush().unwrap();

    // Read AuthenticationSASLContinue ('R', auth_type=11)
    s.read_exact(&mut hdr).unwrap();
    assert_eq!(hdr[0], b'R', "expected AuthenticationSASLContinue");
    let plen2 = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut payload2 = vec![0u8; plen2 - 4];
    s.read_exact(&mut payload2).unwrap();
    let auth_type2 = u32::from_be_bytes([payload2[0], payload2[1], payload2[2], payload2[3]]);
    assert_eq!(auth_type2, 11, "expected AuthenticationSASLContinue (11)");

    let server_first = String::from_utf8(payload2[4..].to_vec()).unwrap();
    let mut salt = None;
    let mut iters = None;
    for part in server_first.split(',') {
        if let Some(v) = part.strip_prefix("s=") {
            salt = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = Some(v.to_string());
        }
    }
    (
        salt.expect("missing s= in server-first"),
        iters.expect("missing i= in server-first"),
    )
}

#[test]
fn scram_salt_is_deterministic_for_unknown_roles() {
    let dir = DirGuard(temp_dir("scram_salt"));
    let mut cfg = DbConfig::new(&dir.0);
    cfg.api_keys = vec!["alice-key-1".into()];
    let db = TrajectDb::open(cfg).unwrap();
    let pg = spawn_pgwire_server(db, "127.0.0.1:0").unwrap();

    let (s1, i1) = pg_scram_first_salt_and_iters(&pg.addr, "nosuch_xyz");
    let (s2, i2) = pg_scram_first_salt_and_iters(&pg.addr, "nosuch_xyz");
    let (s3, i3) = pg_scram_first_salt_and_iters(&pg.addr, "NOSUCH_XYZ");
    let (s_other, i_other) = pg_scram_first_salt_and_iters(&pg.addr, "different_unknown");

    assert_eq!(i1, "4096");
    assert_eq!(i2, "4096");
    assert_eq!(i3, "4096");
    assert_eq!(i_other, "4096");
    assert_eq!(
        s1, s2,
        "unknown role SCRAM salt must be deterministic across handshakes"
    );
    assert_eq!(
        s1, s3,
        "unknown role SCRAM salt must be case-insensitive on role name"
    );
    assert_ne!(
        s1, s_other,
        "distinct unknown role names must derive distinct salts"
    );

    pg.stop();
}

#[test]
fn open_mode_rate_limit_blocks_api_key_header_rotation() {
    let dir = DirGuard(temp_dir("open_rl"));
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.0.to_str().unwrap(),
            "--bind",
            &addr,
            "--rate-limit-rps",
            "1",
        ])
        .env_remove("TRAJECTDB_API_KEYS")
        .env_remove("TRAJECTDB_API_KEY")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn trajectdb serve");
    let _guard = ChildGuard(child);

    // Wait for /healthz
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(mut s) = TcpStream::connect(&addr) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            if resp.starts_with("HTTP/1.1 200") {
                break;
            }
        }
        assert!(Instant::now() < deadline, "server did not become ready");
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut ok_count = 0usize;
    let mut rl_count = 0usize;
    for i in 1..=20 {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nX-API-Key: k{i}\r\nContent-Length: 8\r\nConnection: close\r\n\r\nSELECT 1"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let status: u16 = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        if status == 200 {
            ok_count += 1;
        } else if status == 429 {
            rl_count += 1;
        }
    }

    assert!(
        ok_count <= 5,
        "open-mode rate limit bypassed via X-API-Key rotation: got {ok_count} x 200 and {rl_count} x 429"
    );
    assert!(
        rl_count >= 15,
        "expected >= 15 HTTP 429 responses under rate-limit-rps=1, got {rl_count} (ok={ok_count})"
    );
}

fn write_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_ch_str(buf: &mut Vec<u8>, s: &str) {
    write_varint(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
}

fn read_varint<R: Read>(r: &mut R) -> std::io::Result<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        res |= ((b[0] & 0x7f) as u64) << shift;
        if b[0] & 0x80 == 0 {
            return Ok(res);
        }
        shift += 7;
    }
}

fn read_ch_str<R: Read>(r: &mut R) -> std::io::Result<String> {
    let len = read_varint(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn send_ch_hello(addr: std::net::SocketAddr, rev: u64) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut hello = Vec::new();
    write_varint(&mut hello, 0); // CLIENT_HELLO
    write_ch_str(&mut hello, "tdb-test");
    write_varint(&mut hello, 24);
    write_varint(&mut hello, 8);
    write_varint(&mut hello, rev);
    write_ch_str(&mut hello, "default");
    write_ch_str(&mut hello, "default");
    write_ch_str(&mut hello, "");
    s.write_all(&hello).unwrap();
    s.flush().unwrap();
    s
}

#[test]
fn clickhouse_tcp_enforces_min_protocol_revision() {
    let dir = DirGuard(temp_dir("ch_min_rev"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let handle = spawn_clickhouse_tcp_server("127.0.0.1:0", db).unwrap();
    let addr = handle.addr();

    // 1. Below minimum (54404): must receive Server::Exception (packet 2) and closed socket.
    let mut s_old = send_ch_hello(addr, MIN_TCP_PROTOCOL_VERSION - 1);
    let pkt = read_varint(&mut s_old).expect("expected Server::Exception packet");
    assert_eq!(pkt, 2, "rev 54404 must return Server::Exception (2), got {pkt}");
    let mut code_buf = [0u8; 4];
    s_old.read_exact(&mut code_buf).unwrap();
    let _name = read_ch_str(&mut s_old).unwrap();
    let msg = read_ch_str(&mut s_old).unwrap();
    assert!(
        msg.contains("54405"),
        "exception message must mention minimum revision 54405, got: {msg}"
    );
    let _stack = read_ch_str(&mut s_old).unwrap();
    let mut nested = [0u8; 1];
    s_old.read_exact(&mut nested).unwrap();
    let mut eof = [0u8; 1];
    let n = s_old.read(&mut eof).unwrap_or(0);
    assert_eq!(n, 0, "connection must be closed after unsupported revision exception");

    // 2. Exact minimum (54405): must receive Server::Hello (packet 0).
    let mut s_ok = send_ch_hello(addr, MIN_TCP_PROTOCOL_VERSION);
    let pkt_ok = read_varint(&mut s_ok).expect("expected Server::Hello packet");
    assert_eq!(pkt_ok, 0, "rev 54405 must return Server::Hello (0), got {pkt_ok}");

    handle.stop();
}

#[test]
fn http_413_reports_96_mib_limit() {
    let dir = DirGuard(temp_dir("http_413"));
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let srv = spawn_server(db, "127.0.0.1:0", 2).unwrap();

    let mut s = TcpStream::connect(&srv.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let over_96_mib = 97usize * 1024 * 1024;
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: {over_96_mib}\r\nConnection: close\r\n\r\n",
        srv.addr
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = s.read_to_string(&mut resp);
    assert!(
        resp.starts_with("HTTP/1.1 413"),
        "expected HTTP 413 for >96 MiB Content-Length, got: {resp}"
    );
    assert!(
        resp.contains("96 MiB"),
        "413 body must report 96 MiB limit, got: {resp}"
    );
    assert!(
        !resp.contains("32 MiB"),
        "413 body must not report stale 32 MiB limit, got: {resp}"
    );

    srv.stop();
}
