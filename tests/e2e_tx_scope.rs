//! Standalone regression suite (public API that predates the fix + shipped binary):
//! - Shipped `trajectdb serve` PGwire + Arrow Flight SQL:
//!   - Ticket repro (`ENGINE=MergeTree`, `CREATE TABLE IF NOT EXISTS`, `DELETE FROM spans`,
//!     `ALTER TABLE spans DELETE`, `PURGE TRACE` -> `SQLSTATE 0A000`, zero mutations).
//!   - Exact `BEGIN; INSERT A; SAVEPOINT s; INSERT B; ROLLBACK TO SAVEPOINT s; COMMIT;` on BOTH
//!     PGwire and Arrow Flight SQL (`BeginTransaction` / `EndTransaction(COMMIT)`).
//!   - Gap probes: `CREATE TABLE traces (id INTEGER)` and `REPLAY` refused inside `BEGIN`;
//!     `PREPARE` refused inside `BEGIN`, while `EXECUTE` delegates to its inner
//!     statement (prepared `SELECT` and relational `INSERT` work; prepared custom `INSERT` -> `0A000`).
//!   - Transaction-less Flight SQL `BEGIN` refused with `0A000` (no `__default__` lockout).
//! - Stateless HTTP (`/api/v1/query` & ClickHouse HTTP `/`) refuses `BEGIN` with `0A000`, cannot
//!   lock out other sessions, and ClickHouse HTTP `INSERT ... FORMAT JSONEachRow` works cleanly.
//! - ClickHouse Native TCP (`:9000`) isolates each connection in its own session, refuses streaming
//!   Native `INSERT` inside an active tx with `0A000`, never locks out other connections/HTTP, and
//!   rolls back uncommitted relational writes on disconnect.
//! - Failed or unclosed migrations roll back their isolated session and never lock out writes.

use super::clickhouse_native;

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_e2e_{prefix}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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

fn send_http(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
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

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf);
            if String::from_utf8_lossy(&buf).contains("200") {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("trajectdb serve at {addr} did not become ready within 20s");
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0postgres\0database\0default\0\0");
    let len = (body.len() + 4) as u32;
    s.write_all(&len.to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
    s.flush().unwrap();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut payload = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut payload).unwrap();
        }
        if tag == b'Z' {
            break;
        }
        assert_ne!(tag, b'E', "PG startup error: {}", String::from_utf8_lossy(&payload));
    }
    s
}

fn pg_query(s: &mut TcpStream, sql: &str) -> (Option<String>, String, Vec<Vec<String>>) {
    let mut msg = Vec::with_capacity(sql.len() + 6);
    msg.push(b'Q');
    msg.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    msg.extend_from_slice(sql.as_bytes());
    msg.push(0);
    s.write_all(&msg).unwrap();
    s.flush().unwrap();

    let mut err_code: Option<String> = None;
    let mut err_msg = String::new();
    let mut rows: Vec<Vec<String>> = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut body = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut body).unwrap();
        }
        match tag {
            b'D' => {
                let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(n);
                for _ in 0..n {
                    let flen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if flen < 0 {
                        row.push("NULL".into());
                    } else {
                        let u = flen as usize;
                        row.push(String::from_utf8_lossy(&body[pos..pos + u]).to_string());
                        pos += u;
                    }
                }
                rows.push(row);
            }
            b'E' => {
                let mut pos = 0usize;
                while pos < body.len() && body[pos] != 0 {
                    let f = body[pos];
                    pos += 1;
                    let z = body[pos..]
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(body.len() - pos);
                    let v = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
                    pos += z + 1;
                    if f == b'C' {
                        err_code = Some(v);
                    } else if f == b'M' {
                        err_msg = v;
                    }
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    (err_code, err_msg, rows)
}

// Minimal std-only protobuf writer (no crate internals needed)
fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            break;
        }
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
}
fn pb_tag_varint(out: &mut Vec<u8>, field: u32, v: u64) {
    pb_varint(out, (field as u64) << 3);
    pb_varint(out, v);
}
fn pb_tag_bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    pb_varint(out, ((field as u64) << 3) | 2);
    pb_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}
fn pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    pb_tag_bytes(&mut out, 1, type_url.as_bytes());
    pb_tag_bytes(&mut out, 2, value);
    out
}
fn pb_read_len_field(buf: &[u8], want_field: u32) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let read_vi = |b: &[u8], p: &mut usize| -> Option<u64> {
        let mut v = 0u64;
        let mut sh = 0u32;
        loop {
            let byte = *b.get(*p)?;
            *p += 1;
            v |= ((byte & 0x7f) as u64) << sh;
            if (byte & 0x80) == 0 {
                return Some(v);
            }
            sh += 7;
        }
    };
    while pos < buf.len() {
        let tag = read_vi(buf, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wt = tag & 7;
        match wt {
            0 => {
                let _ = read_vi(buf, &mut pos)?;
            }
            2 => {
                let l = read_vi(buf, &mut pos)? as usize;
                let sl = buf.get(pos..pos + l)?;
                pos += l;
                if fnum == want_field {
                    return Some(sl.to_vec());
                }
            }
            _ => return None,
        }
    }
    None
}

// Minimal HTTP/2 + gRPC helper for Arrow Flight SQL
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_write(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let l = payload.len();
    let hdr = [
        ((l >> 16) & 0xff) as u8,
        ((l >> 8) & 0xff) as u8,
        (l & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    s.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
}
fn h2_read(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let l = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let mut buf = vec![0u8; l];
    if l > 0 {
        s.read_exact(&mut buf).ok()?;
    }
    Some((
        hdr[3],
        hdr[4],
        u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]),
        buf,
    ))
}
fn hpack_int(out: &mut Vec<u8>, bits: u8, mask: u8, mut v: usize) {
    let maxp = (1usize << bits) - 1;
    if v < maxp {
        out.push(mask | (v as u8));
    } else {
        out.push(mask | (maxp as u8));
        v -= maxp;
        while v >= 128 {
            out.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
}
fn hpack_lit(out: &mut Vec<u8>, k: &str, v: &str) {
    out.push(0x00);
    hpack_int(out, 7, 0, k.len());
    out.extend_from_slice(k.as_bytes());
    hpack_int(out, 7, 0, v.len());
    out.extend_from_slice(v.as_bytes());
}
fn hpack_dec_int(d: &[u8], p: &mut usize, bits: u8) -> Option<usize> {
    let mask = ((1u16 << bits) - 1) as u8;
    let mut v = (d.get(*p)? & mask) as usize;
    *p += 1;
    if v < mask as usize {
        return Some(v);
    }
    let mut sh = 0u32;
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v += ((b & 0x7f) as usize) << sh;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh += 7;
    }
}
fn hpack_dec_str(d: &[u8], p: &mut usize) -> Option<String> {
    let l = hpack_dec_int(d, p, 7)?;
    let s = String::from_utf8(d.get(*p..*p + l)?.to_vec()).ok()?;
    *p += l;
    Some(s)
}
fn flight_grpc_call(addr: &str, path: &str, proto: &[u8]) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect flight grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write(&mut s, 0x4, 0, 0, &[]);

    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(&mut hdrs, ":path", path);
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    h2_write(&mut s, 0x1, 0x4, 1, &hdrs);

    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0);
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(proto);
    h2_write(&mut s, 0x0, 0x1, 1, &frame);
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Some((ft, fl, sid, pl)) = h2_read(&mut s) {
        if ft == 0x4 && (fl & 0x1) == 0 {
            h2_write(&mut s, 0x4, 0x1, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ft == 0x1 {
            let mut pos = 0usize;
            while pos < pl.len() {
                let b = pl[pos];
                if (b & 0x80) != 0 {
                    let _ = hpack_dec_int(&pl, &mut pos, 7);
                } else {
                    let bits = if (b & 0x40) != 0 {
                        6
                    } else if (b & 0x20) != 0 {
                        5
                    } else {
                        4
                    };
                    let idx = hpack_dec_int(&pl, &mut pos, bits).unwrap_or(0);
                    if bits == 5 {
                        continue;
                    }
                    let k = if idx == 0 {
                        hpack_dec_str(&pl, &mut pos).unwrap_or_default()
                    } else {
                        String::new()
                    };
                    let v = hpack_dec_str(&pl, &mut pos).unwrap_or_default();
                    if !k.is_empty() {
                        resp_hdrs.insert(k.to_ascii_lowercase(), v);
                    }
                }
            }
            if (fl & 0x1) != 0 {
                break;
            }
        } else if sid == 1 && ft == 0x0 {
            resp_data.extend_from_slice(&pl);
            if (fl & 0x1) != 0 {
                break;
            }
        }
    }
    let st = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    let msg = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut p = 0usize;
    while p + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[p + 1..p + 5].try_into().unwrap()) as usize;
        p += 5;
        if p + mlen <= resp_data.len() {
            msgs.push(resp_data[p..p + mlen].to_vec());
        }
        p += mlen;
    }
    (st, msg, msgs)
}

fn flight_begin_tx(addr: &str) -> Vec<u8> {
    let any = pb_any(
        "type.googleapis.com/arrow.flight.protocol.sql.ActionBeginTransactionRequest",
        &[],
    );
    let mut act = Vec::new();
    pb_tag_bytes(&mut act, 1, b"BeginTransaction");
    pb_tag_bytes(&mut act, 2, &any);
    let (st, msg, msgs) = flight_grpc_call(addr, "/arrow.flight.protocol.FlightService/DoAction", &act);
    assert_eq!(st, 0, "BeginTransaction failed: {msg}");
    let body = pb_read_len_field(&msgs[0], 1).expect("Result.body");
    let any_val = pb_read_len_field(&body, 2).expect("Any.value");
    pb_read_len_field(&any_val, 1).expect("transaction_id")
}

fn flight_end_tx(addr: &str, tx_id: &[u8], action: u64) -> (u32, String) {
    let mut req = Vec::new();
    pb_tag_bytes(&mut req, 1, tx_id);
    pb_tag_varint(&mut req, 2, action); // 1 = COMMIT, 2 = ROLLBACK
    let any = pb_any(
        "type.googleapis.com/arrow.flight.protocol.sql.ActionEndTransactionRequest",
        &req,
    );
    let mut act = Vec::new();
    pb_tag_bytes(&mut act, 1, b"EndTransaction");
    pb_tag_bytes(&mut act, 2, &any);
    let (st, msg, _) = flight_grpc_call(addr, "/arrow.flight.protocol.FlightService/DoAction", &act);
    (st, msg)
}

fn flight_stmt_update(addr: &str, sql: &str, tx_id: Option<&[u8]>) -> (u32, String) {
    let mut cmd = Vec::new();
    pb_tag_bytes(&mut cmd, 1, sql.as_bytes());
    if let Some(tid) = tx_id {
        pb_tag_bytes(&mut cmd, 2, tid);
    }
    let any = pb_any(
        "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementUpdate",
        &cmd,
    );
    let mut fd = Vec::new();
    pb_tag_varint(&mut fd, 1, 2); // CMD
    pb_tag_bytes(&mut fd, 2, &any);
    let mut fdata = Vec::new();
    pb_tag_bytes(&mut fdata, 1, &fd);
    let (st, msg, _) = flight_grpc_call(addr, "/arrow.flight.protocol.FlightService/DoPut", &fdata);
    (st, msg)
}

// Minimal ClickHouse Native TCP client helpers
fn ch_write_varint(w: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            w.push(v as u8);
            break;
        }
        w.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
}
fn ch_write_str(w: &mut Vec<u8>, s: &str) {
    ch_write_varint(w, s.len() as u64);
    w.extend_from_slice(s.as_bytes());
}
fn ch_read_varint(r: &mut TcpStream) -> u64 {
    let mut v = 0u64;
    let mut sh = 0u32;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).unwrap();
        v |= ((b[0] & 0x7f) as u64) << sh;
        if (b[0] & 0x80) == 0 {
            return v;
        }
        sh += 7;
    }
}
fn ch_read_str(r: &mut TcpStream) -> String {
    let n = ch_read_varint(r) as usize;
    let mut buf = vec![0u8; n];
    if n > 0 {
        r.read_exact(&mut buf).unwrap();
    }
    String::from_utf8_lossy(&buf).to_string()
}

fn ch_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect clickhouse tcp");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    // Client::Hello (0), rev 54453 (pre-addendum for clean minimal handshake)
    let mut hello = Vec::new();
    ch_write_varint(&mut hello, 0); // CLIENT_HELLO
    ch_write_str(&mut hello, "tdb-test");
    ch_write_varint(&mut hello, 24);
    ch_write_varint(&mut hello, 8);
    ch_write_varint(&mut hello, 54453);
    ch_write_str(&mut hello, "default");
    ch_write_str(&mut hello, "default");
    ch_write_str(&mut hello, "");
    s.write_all(&hello).unwrap();
    s.flush().unwrap();
    // Server::Hello (0)
    let pkt = ch_read_varint(&mut s);
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _srv_name = ch_read_str(&mut s);
    let _maj = ch_read_varint(&mut s);
    let _min = ch_read_varint(&mut s);
    let srv_rev = ch_read_varint(&mut s);
    if srv_rev >= 54058 {
        let _tz = ch_read_str(&mut s);
    }
    if srv_rev >= 54372 {
        let _disp = ch_read_str(&mut s);
    }
    if srv_rev >= 54401 {
        let _patch = ch_read_varint(&mut s);
    }
    s
}
fn ch_send_query(s: &mut TcpStream, sql: &str) -> Result<(), String> {
    let mut pkt = Vec::new();
    ch_write_varint(&mut pkt, 1); // CLIENT_QUERY
    ch_write_str(&mut pkt, "q1"); // query_id
    pkt.push(0); // ClientInfo: NO_QUERY (compact)
    // Settings (empty)
    ch_write_str(&mut pkt, "");
    // Interserver secret (rev >= 54441)
    ch_write_str(&mut pkt, "");
    // Stage = Complete (2), Compression = Disable (0)
    ch_write_varint(&mut pkt, 2);
    ch_write_varint(&mut pkt, 0);
    // SQL
    ch_write_str(&mut pkt, sql);
    // Empty Client::Data (2) block (temp table "", BlockInfo {0}, 0 cols, 0 rows)
    ch_write_varint(&mut pkt, 2);
    ch_write_str(&mut pkt, "");
    ch_write_varint(&mut pkt, 0); // BlockInfo end
    ch_write_varint(&mut pkt, 0); // num_cols
    ch_write_varint(&mut pkt, 0); // num_rows
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    // Read packets until Server::EndOfStream (5) or Server::Exception (2)
    let is_insert = sql.trim_end().to_ascii_uppercase().ends_with("VALUES");
    let mut sent_insert_data = false;
    loop {
        let ptype = ch_read_varint(s);
        match ptype {
            5 => return Ok(()), // SERVER_END_OF_STREAM
            2 => {
                // SERVER_EXCEPTION
                let mut code_b = [0u8; 4];
                s.read_exact(&mut code_b).unwrap();
                let _name = ch_read_str(s);
                let msg = ch_read_str(s);
                let _stack = ch_read_str(s);
                let mut nested = [0u8; 1];
                s.read_exact(&mut nested).unwrap();
                return Err(msg);
            }
            1 => {
                // SERVER_DATA (skip empty sample block / result block)
                let _tmp = ch_read_str(s);
                // BlockInfo
                loop {
                    let f = ch_read_varint(s);
                    if f == 0 {
                        break;
                    }
                    match f {
                        1 => {
                            let mut b = [0u8; 1];
                            s.read_exact(&mut b).unwrap();
                        }
                        2 => {
                            let mut b = [0u8; 4];
                            s.read_exact(&mut b).unwrap();
                        }
                        _ => break,
                    }
                }
                let ncols = ch_read_varint(s) as usize;
                let nrows = ch_read_varint(s) as usize;
                let mut first_sample: Option<(String, String)> = None;
                for _ in 0..ncols {
                    let cn = ch_read_str(s);
                    let ct = ch_read_str(s);
                    if first_sample.is_none() {
                        first_sample = Some((cn, ct.clone()));
                    }
                    if nrows > 0 {
                        match ct.as_str() {
                            "Int64" | "UInt64" | "Float64" => {
                                let mut b = vec![0u8; nrows * 8];
                                s.read_exact(&mut b).unwrap();
                            }
                            "Int32" | "UInt32" => {
                                let mut b = vec![0u8; nrows * 4];
                                s.read_exact(&mut b).unwrap();
                            }
                            "UInt8" | "Int8" | "Bool" => {
                                let mut b = vec![0u8; nrows];
                                s.read_exact(&mut b).unwrap();
                            }
                            "String" => {
                                for _ in 0..nrows {
                                    let _ = ch_read_str(s);
                                }
                            }
                            "LowCardinality(String)" | "LowCardinality(Nullable(String))" => {
                                clickhouse_native::read_dictionary_strings(s, nrows);
                            }
                            _ => panic!("unexpected col type {ct} with {nrows} rows"),
                        }
                    }
                }
                if is_insert && !sent_insert_data {
                    sent_insert_data = true;
                    let (col_name, col_type) =
                        first_sample.unwrap_or_else(|| ("id".to_string(), "Int64".to_string()));
                    // Send a 1-row Data block (id=777 matching sample column type) + empty terminal Data block
                    let mut d = Vec::new();
                    ch_write_varint(&mut d, 2); // CLIENT_DATA
                    ch_write_str(&mut d, "");
                    ch_write_varint(&mut d, 0); // BlockInfo end
                    ch_write_varint(&mut d, 1); // 1 col
                    ch_write_varint(&mut d, 1); // 1 row
                    ch_write_str(&mut d, &col_name);
                    ch_write_str(&mut d, &col_type);
                    match col_type.as_str() {
                        "Int32" | "UInt32" => d.extend_from_slice(&777i32.to_le_bytes()),
                        _ => d.extend_from_slice(&777i64.to_le_bytes()),
                    }
                    // Terminal empty Client::Data
                    ch_write_varint(&mut d, 2);
                    ch_write_str(&mut d, "");
                    ch_write_varint(&mut d, 0);
                    ch_write_varint(&mut d, 0);
                    ch_write_varint(&mut d, 0);
                    s.write_all(&d).unwrap();
                    s.flush().unwrap();
                }
            }
            3 => {
                // SERVER_PROGRESS: 3 varints (rev 54453 has read_rows, read_bytes, total_rows_to_read, written_rows, written_bytes)
                for _ in 0..5 {
                    let _ = ch_read_varint(s);
                }
            }
            6 => {
                // SERVER_PROFILE_INFO
                let _ = ch_read_varint(s);
                let _ = ch_read_varint(s);
                let _ = ch_read_varint(s);
                let mut b = [0u8; 1];
                s.read_exact(&mut b).unwrap();
                let _ = ch_read_varint(s);
                s.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected ClickHouse server packet {other}"),
        }
    }
}

#[test]
fn shipped_binary_pgwire_and_flight_sql_savepoint_commit_and_repro() {
    let dir = TempDirGuard::new("bin_pg_flight");
    let http_port = free_port();
    let pg_port = free_port();
    let grpc_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let pg_addr = format!("127.0.0.1:{pg_port}");
    let grpc_addr = format!("127.0.0.1:{grpc_port}");

    let _srv = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--pg-bind",
                &pg_addr,
                "--grpc-bind",
                &grpc_addr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    );
    wait_ready(&http_addr);

    // Seed 1 span + 1 score via HTTP so spans & scores exist for DELETE / PURGE TRACE / REPLAY
    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let span_json = format!(r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"seed_span"}}]"#);
    let (st, r) = send_http(&http_addr, "POST", "/api/v1/spans", span_json.as_bytes());
    assert!(st == 200 || st == 201, "seed span failed ({st}): {r}");
    let score_json = format!(r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"acc","value":0.95}}]"#);
    let (st, r) = send_http(&http_addr, "POST", "/api/v1/scores", score_json.as_bytes());
    assert!(st == 200 || st == 201, "seed score failed ({st}): {r}");

    // ---- 1. PGwire ticket repro + ROLLBACK control + COMMIT savepoint flow + gap probes ----
    let exports_dir = dir.0.join("exports");
    fs::create_dir_all(&exports_dir).unwrap();
    let copy_pg_path = exports_dir.join("copy_pg.jsonl");
    fs::write(&copy_pg_path, "{\"id\":500,\"tag\":\"copied\"}\n").unwrap();

    let mut pg = pg_connect(&pg_addr);
    assert_eq!(pg_query(&mut pg, "CREATE TABLE t_ct (id Int64) ENGINE = MergeTree() ORDER BY id").0, None);
    // Use PostgreSQL `INTEGER` so `IF NOT EXISTS` alone is what creates a custom table.
    assert_eq!(pg_query(&mut pg, "CREATE TABLE IF NOT EXISTS p_ct (id INTEGER)").0, None);
    assert_eq!(pg_query(&mut pg, "CREATE TABLE rel_pg (id INTEGER, tag TEXT)").0, None);

    // Plain relational control: BEGIN; write; ROLLBACK leaves 0 rows.
    assert_eq!(pg_query(&mut pg, "BEGIN").0, None);
    assert_eq!(pg_query(&mut pg, "INSERT INTO rel_pg (id, tag) VALUES (90, 'rb')").0, None);
    assert_eq!(pg_query(&mut pg, "ROLLBACK").0, None);
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM rel_pg").2[0][0], "0");

    // Exact savepoint-with-COMMIT flow on PGwire: A survives, B rolled back!
    assert_eq!(pg_query(&mut pg, "BEGIN").0, None);
    assert_eq!(pg_query(&mut pg, "INSERT INTO rel_pg (id, tag) VALUES (1, 'A')").0, None);
    assert_eq!(pg_query(&mut pg, "SAVEPOINT s").0, None);
    assert_eq!(pg_query(&mut pg, "INSERT INTO rel_pg (id, tag) VALUES (2, 'B')").0, None);
    assert_eq!(pg_query(&mut pg, "ROLLBACK TO SAVEPOINT s").0, None);
    assert_eq!(pg_query(&mut pg, "COMMIT").0, None);
    let (e, _, rows) = pg_query(&mut pg, "SELECT id, tag FROM rel_pg ORDER BY id");
    assert_eq!(e, None);
    assert_eq!(rows, vec![vec!["1".to_string(), "A".to_string()]]);

    // Ticket repro + gap probes (CREATE TABLE traces, REPLAY, PREPARE, COPY) inside BEGIN -> 0A000!
    let pg_bad_writes = [
        "INSERT INTO t_ct VALUES (1)".to_string(),
        "INSERT INTO p_ct VALUES (1)".to_string(),
        "DELETE FROM spans WHERE name = 'seed_span'".to_string(),
        "ALTER TABLE spans DELETE WHERE name = 'seed_span'".to_string(),
        format!("PURGE TRACE '{tid}'"),
        "CREATE TABLE traces (id INTEGER)".to_string(),
        format!("REPLAY '{tid}' FROM STEP 0"),
        "PREPARE p_in_tx AS SELECT 1".to_string(),
        format!("COPY rel_pg FROM '{}' FORMAT JSONL", copy_pg_path.display()),
    ];
    for bad_sql in &pg_bad_writes {
        assert_eq!(pg_query(&mut pg, "BEGIN").0, None);
        let (code, msg, _) = pg_query(&mut pg, bad_sql);
        assert_eq!(
            code.as_deref(),
            Some("0A000"),
            "PGwire MUST refuse `{bad_sql}` inside BEGIN with 0A000, got code={code:?} msg={msg}"
        );
        assert_eq!(pg_query(&mut pg, "ROLLBACK").0, None);
    }

    // Verify SAVEPOINT recovery after each 0A000 refusal: A commits, B + non-tx write do not!
    for (idx, bad_sql) in pg_bad_writes.iter().enumerate() {
        let keep_id = 10 + idx as i64;
        let drop_id = 100 + idx as i64;
        assert_eq!(pg_query(&mut pg, "BEGIN").0, None);
        assert_eq!(
            pg_query(&mut pg, &format!("INSERT INTO rel_pg (id, tag) VALUES ({keep_id}, 'keep')")).0,
            None
        );
        assert_eq!(pg_query(&mut pg, "SAVEPOINT s").0, None);
        assert_eq!(
            pg_query(&mut pg, &format!("INSERT INTO rel_pg (id, tag) VALUES ({drop_id}, 'drop')")).0,
            None
        );
        let (code, msg, _) = pg_query(&mut pg, bad_sql);
        assert_eq!(code.as_deref(), Some("0A000"), "expected 0A000 for `{bad_sql}`, got {msg}");
        assert_eq!(pg_query(&mut pg, "ROLLBACK TO SAVEPOINT s").0, None);
        assert_eq!(pg_query(&mut pg, "COMMIT").0, None);
    }
    let expected_rel_count = (1 + pg_bad_writes.len()).to_string();

    // Verify EXECUTE delegates inside BEGIN: prepared SELECT & rel INSERT succeed; prepared custom INSERT -> 0A000!
    assert_eq!(pg_query(&mut pg, "PREPARE q_sel AS SELECT COUNT(*) FROM rel_pg").0, None);
    assert_eq!(pg_query(&mut pg, "PREPARE q_rel AS INSERT INTO rel_pg (id, tag) VALUES (99, 'prep')").0, None);
    assert_eq!(pg_query(&mut pg, "PREPARE q_ct AS INSERT INTO t_ct VALUES (99)").0, None);
    assert_eq!(pg_query(&mut pg, "BEGIN").0, None);
    let (e_sel, _, r_sel) = pg_query(&mut pg, "EXECUTE q_sel");
    assert_eq!(e_sel, None);
    assert_eq!(r_sel[0][0], expected_rel_count);
    assert_eq!(pg_query(&mut pg, "EXECUTE q_rel").0, None);
    // PGwire acknowledges DEALLOCATE at the wire layer without error inside BEGIN.
    assert_eq!(pg_query(&mut pg, "DEALLOCATE p_nonexistent").0, None);
    let (e_ct, _, _) = pg_query(&mut pg, "EXECUTE q_ct");
    assert_eq!(e_ct.as_deref(), Some("0A000"), "EXECUTE of custom-table INSERT inside tx MUST fail 0A000");
    assert_eq!(pg_query(&mut pg, "ROLLBACK").0, None);
    // Prepared rel INSERT was rolled back; t_ct, p_ct, spans, scores, traces all untouched!
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM rel_pg").2[0][0], expected_rel_count);
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM t_ct").2[0][0], "0");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM p_ct").2[0][0], "0");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM spans").2[0][0], "1");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM scores").2[0][0], "1");
    let (_, _, tr_cols) = pg_query(&mut pg, "DESCRIBE traces");
    assert!(
        !tr_cols.iter().any(|r| r.first().map(|s| s.as_str()) == Some("id")),
        "custom `traces (id INTEGER)` table must NOT have been created inside rolled-back BEGIN: {tr_cols:?}"
    );

    // ---- 2. Arrow Flight SQL EndTransaction(ROLLBACK) + savepoint-with-COMMIT + refusals ----
    assert_eq!(pg_query(&mut pg, "CREATE TABLE rel_fl (id INTEGER, tag TEXT)").0, None);
    let fl_bad_writes = [
        "INSERT INTO t_ct VALUES (2)".to_string(),
        "INSERT INTO p_ct VALUES (2)".to_string(),
        "CREATE TABLE traces (id INTEGER)".to_string(),
        "DELETE FROM spans WHERE name = 'seed_span'".to_string(),
        "ALTER TABLE spans DELETE WHERE name = 'seed_span'".to_string(),
        format!("PURGE TRACE '{tid}'"),
        format!("REPLAY '{tid}' FROM STEP 0"),
        "DEALLOCATE q_sel".to_string(),
        format!("COPY rel_fl FROM '{}' FORMAT JSONL", copy_pg_path.display()),
    ];

    // 2a. Explicit Arrow Flight SQL `EndTransaction(ROLLBACK)` (`action = 2`):
    let fl_rb = flight_begin_tx(&grpc_addr);
    assert_eq!(
        flight_stmt_update(&grpc_addr, "INSERT INTO rel_fl (id, tag) VALUES (99, 'rolled_back')", Some(&fl_rb)).0,
        0
    );
    for bad_sql in &fl_bad_writes {
        let (st, msg) = flight_stmt_update(&grpc_addr, bad_sql, Some(&fl_rb));
        assert_ne!(st, 0, "Flight SQL tx MUST refuse `{bad_sql}`");
        assert!(msg.contains("0A000"), "Flight SQL error must include 0A000, got: {msg}");
    }
    let (rb_st, rb_msg) = flight_end_tx(&grpc_addr, &fl_rb, 2); // ROLLBACK
    assert_eq!(rb_st, 0, "Flight ROLLBACK failed: {rb_msg}");
    assert_eq!(
        pg_query(&mut pg, "SELECT COUNT(*) FROM rel_fl").2[0][0],
        "0",
        "Flight EndTransaction(ROLLBACK) must discard staged relational rows"
    );
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM t_ct").2[0][0], "0");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM p_ct").2[0][0], "0");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM spans").2[0][0], "1");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM scores").2[0][0], "1");

    // 2b. Arrow Flight SQL `SAVEPOINT` + `ROLLBACK TO SAVEPOINT` + `EndTransaction(COMMIT)` (`action = 1`):
    let fl_tx = flight_begin_tx(&grpc_addr);
    assert_eq!(
        flight_stmt_update(&grpc_addr, "INSERT INTO rel_fl (id, tag) VALUES (1, 'A')", Some(&fl_tx)).0,
        0
    );
    assert_eq!(flight_stmt_update(&grpc_addr, "SAVEPOINT s", Some(&fl_tx)).0, 0);
    assert_eq!(
        flight_stmt_update(&grpc_addr, "INSERT INTO rel_fl (id, tag) VALUES (2, 'B')", Some(&fl_tx)).0,
        0
    );
    for bad_sql in &fl_bad_writes {
        let (st, msg) = flight_stmt_update(&grpc_addr, bad_sql, Some(&fl_tx));
        assert_ne!(st, 0, "Flight SQL tx MUST refuse `{bad_sql}`");
        assert!(msg.contains("0A000"), "Flight SQL error must include 0A000, got: {msg}");
    }
    assert_eq!(flight_stmt_update(&grpc_addr, "ROLLBACK TO SAVEPOINT s", Some(&fl_tx)).0, 0);
    let (end_st, end_msg) = flight_end_tx(&grpc_addr, &fl_tx, 1); // COMMIT
    assert_eq!(end_st, 0, "Flight COMMIT failed: {end_msg}");
    let (e_fl, _, rows_fl) = pg_query(&mut pg, "SELECT id, tag FROM rel_fl ORDER BY id");
    assert_eq!(e_fl, None);
    assert_eq!(rows_fl, vec![vec!["1".to_string(), "A".to_string()]]);
    // Verify full recounts on custom tables, spans, and scores after Flight SQL refusals + COMMIT!
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM t_ct").2[0][0], "0");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM p_ct").2[0][0], "0");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM spans").2[0][0], "1");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM scores").2[0][0], "1");

    // Transaction-less Flight SQL `BEGIN` MUST be refused (no `__default__` lockout!)
    let (st_beg, msg_beg) = flight_stmt_update(&grpc_addr, "BEGIN", None);
    assert_ne!(st_beg, 0, "stateless Flight BEGIN must fail");
    assert!(msg_beg.contains("0A000"), "expected 0A000, got: {msg_beg}");
    // Subsequent non-tx custom write via Flight MUST still succeed!
    let (st_ok, msg_ok) = flight_stmt_update(&grpc_addr, "INSERT INTO t_ct VALUES (55)", None);
    assert_eq!(st_ok, 0, "non-tx Flight custom write after refused BEGIN failed: {msg_ok}");
    assert_eq!(pg_query(&mut pg, "SELECT COUNT(*) FROM t_ct").2[0][0], "1");
}

#[test]
fn shipped_binary_stateless_http_and_ch_tcp_isolation() {
    let dir = TempDirGuard::new("bin_http_chtcp");
    let http_port = free_port();
    let ch_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let ch_addr = format!("127.0.0.1:{ch_port}");

    let _srv = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--clickhouse-tcp-port",
                &ch_port.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    );
    wait_ready(&http_addr);

    let sql_http = |sql: &str| -> (u16, String) {
        let body = format!(r#"{{"sql":{}}}"#, JsonValue::String(sql.into()).to_canonical_string());
        send_http(&http_addr, "POST", "/api/v1/query", body.as_bytes())
    };
    assert_eq!(sql_http("CREATE TABLE ct_http (id Int64) ENGINE = MergeTree() ORDER BY id").0, 200);
    assert_eq!(sql_http("CREATE TABLE rel_ch (id INTEGER)").0, 200);

    // 1. Stateless HTTP `/api/v1/query` & ClickHouse HTTP `/` refuse `BEGIN` with 0A000!
    let (st1, b1) = sql_http("BEGIN");
    assert_eq!(st1, 400, "HTTP /api/v1/query BEGIN must return 400, got {st1}: {b1}");
    assert!(b1.contains("0A000"), "expected 0A000, got: {b1}");

    let (st2, b2) = send_http(&http_addr, "POST", "/?query=BEGIN", b"");
    assert_eq!(st2, 400, "CH HTTP BEGIN must return 400, got {st2}: {b2}");
    assert!(b2.contains("0A000"), "expected 0A000, got: {b2}");

    // 1b. MCP `trajectdb_query_sql` MUST run statelessly and refuse `BEGIN` with 0A000 (never lock out `__default__`!)
    let mcp_begin = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"BEGIN"}}}"#;
    let (st_mcp, b_mcp) = send_http(&http_addr, "POST", "/mcp", mcp_begin);
    assert_eq!(st_mcp, 200, "MCP JSON-RPC envelope must return 200: {b_mcp}");
    assert!(
        b_mcp.contains("0A000") && b_mcp.contains(r#""isError":true"#),
        "MCP trajectdb_query_sql BEGIN must fail with 0A000 (not open __default__ tx), got: {b_mcp}"
    );
    let mcp_ins = br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"INSERT INTO ct_http VALUES (5)"}}}"#;
    let (st_mcp_ins, b_mcp_ins) = send_http(&http_addr, "POST", "/mcp", mcp_ins);
    assert_eq!(st_mcp_ins, 200, "MCP custom insert failed: {b_mcp_ins}");
    assert!(
        b_mcp_ins.contains(r#""isError":false"#),
        "MCP custom write after refused BEGIN must succeed (no __default__ lockout), got: {b_mcp_ins}"
    );

    // CH HTTP `INSERT ... FORMAT JSONEachRow` works cleanly (zero false tx or lockout)
    let (st3, b3) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20ct_http%20FORMAT%20JSONEachRow",
        b"{\"id\":10}\n",
    );
    assert_eq!(st3, 200, "CH HTTP insert failed ({st3}): {b3}");

    // 2. ClickHouse Native TCP `:9000` per-connection isolation + native INSERT guard + disconnect rollback!
    {
        let mut ch1 = ch_connect(&ch_addr);
        ch_send_query(&mut ch1, "BEGIN").expect("CH TCP conn1 BEGIN");
        ch_send_query(&mut ch1, "INSERT INTO rel_ch (id) VALUES (42)")
            .expect("CH TCP conn1 relational INSERT inside tx");

        // Conn1 open tx MUST NOT lock out HTTP or a second CH TCP connection!
        let (st_http, b_http) = sql_http("INSERT INTO ct_http VALUES (20)");
        assert_eq!(st_http, 200, "CH TCP conn1 BEGIN locked out HTTP custom write: {b_http}");
        let mut ch2 = ch_connect(&ch_addr);
        ch_send_query(&mut ch2, "INSERT INTO ct_http VALUES (30)")
            .expect("CH TCP conn1 BEGIN locked out conn2 custom write");

        // Conn1 streaming Native INSERT inside its active tx MUST fail with 0A000!
        let err = ch_send_query(&mut ch1, "INSERT INTO ct_http (id) VALUES")
            .expect_err("CH TCP streaming Native INSERT inside active tx MUST be refused");
        assert!(err.contains("0A000"), "expected 0A000, got: {err}");
        // Drop ch1 WITHOUT COMMIT -> disconnect must roll back rel_ch row 42!
    }
    std::thread::sleep(Duration::from_millis(150));

    let first_int = |body: &str| -> i64 {
        let j = json::parse(body).unwrap_or_else(|e| panic!("invalid JSON `{body}`: {e}"));
        let r0 = &j.get("rows").unwrap().as_array().unwrap()[0];
        if let Some(arr) = r0.as_array() {
            arr[0].as_i64().unwrap()
        } else {
            r0.get("c").unwrap().as_i64().unwrap()
        }
    };
    let (st_rel, b_rel) = sql_http("SELECT COUNT(*) AS c FROM rel_ch");
    assert_eq!(st_rel, 200, "{b_rel}");
    assert_eq!(
        first_int(&b_rel),
        0,
        "disconnected CH TCP tx must roll back uncommitted rel_ch row: {b_rel}"
    );
    let (st_ct, b_ct) = sql_http("SELECT COUNT(*) AS c FROM ct_http");
    assert_eq!(st_ct, 200, "{b_ct}");
    assert_eq!(
        first_int(&b_ct),
        4,
        "expected exactly 4 committed ct_http rows (5, 10, 20, 30): {b_ct}"
    );
}

#[test]
fn inprocess_ch_tcp_session_state_mcp_isolation_and_grant_oracle() {
    let dir = TempDirGuard::new("inproc_session_oracle");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query("CREATE TABLE rel_s (id INTEGER)").unwrap();
    db.query("CREATE TABLE secret_ct (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE allowed_rel (id INTEGER)").unwrap();

    let ch_srv = trajectdb::server::clickhouse_tcp::spawn_clickhouse_tcp_server(
        "127.0.0.1:0",
        db.clone(),
    )
    .expect("spawn ch tcp");
    let http_srv = trajectdb::server::http::spawn_server(db.clone(), "127.0.0.1:0", 2)
        .expect("spawn http");

    // 1. CH TCP session-state assertion: `in_transaction_in("chtcp-1")` MUST be true while open
    //    and false after socket drop (not merely a stateless read that can never fail!).
    {
        let mut ch1 = ch_connect(&ch_srv.addr_string());
        ch_send_query(&mut ch1, "BEGIN").expect("CH TCP BEGIN");
        ch_send_query(&mut ch1, "INSERT INTO rel_s (id) VALUES (77)")
            .expect("CH TCP relational INSERT in tx");
        assert!(
            db.in_transaction_in("chtcp-1"),
            "CH TCP conn1 MUST hold an active transaction in session chtcp-1"
        );
        assert!(
            !db.in_transaction(),
            "CH TCP conn1 BEGIN MUST NOT open a transaction on __default__"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while db.in_transaction_in("chtcp-1") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !db.in_transaction_in("chtcp-1"),
        "dropping CH TCP socket MUST roll back and clear chtcp-1 transaction state"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM rel_s").unwrap().rows[0][0].as_i64(),
        Some(0),
        "rolled-back CH TCP insert must leave 0 rows in rel_s"
    );

    // 2. MCP `trajectdb_query_sql` MUST NOT open `__default__` tx even for `BEGIN READ ONLY`!
    for beg_sql in ["BEGIN", "BEGIN READ ONLY"] {
        let req_body = format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"trajectdb_query_sql","arguments":{{"query":"{beg_sql}"}}}}}}"#
        );
        let (st, resp) = send_http(&http_srv.addr, "POST", "/mcp", req_body.as_bytes());
        assert_eq!(st, 200);
        assert!(
            resp.contains("0A000") && resp.contains(r#""isError":true"#),
            "MCP `{beg_sql}` must fail with 0A000, got: {resp}"
        );
        assert!(
            !db.in_transaction(),
            "MCP `{beg_sql}` MUST NOT leave __default__ in an active transaction!"
        );
    }

    // 3a. ClickHouse Native STREAMING relational insert (trailing `VALUES` + Data block) MUST use
    //     the caller's session (`clickhouse_tcp.rs` `execute_local_insert_in_session`), NOT `__default__`!
    //     Open a `__default__` tx via Rust API, send a true streaming Native INSERT (`VALUES` +
    //     CLIENT_DATA block `id=777`) on `ch2`, then roll back `__default__`: row 777 MUST survive!
    db.query("BEGIN").expect("open __default__ tx");
    assert!(db.in_transaction());
    {
        let mut ch2 = ch_connect(&ch_srv.addr_string());
        ch_send_query(&mut ch2, "INSERT INTO rel_s (id) VALUES")
            .expect("CH TCP streaming relational INSERT in isolated session must succeed");
    }
    db.query("ROLLBACK").expect("rollback __default__ tx");
    assert!(!db.in_transaction());
    assert_eq!(
        db.query("SELECT id FROM rel_s").unwrap().rows,
        vec![vec![JsonValue::Int(777)]],
        "CH TCP streaming relational INSERT must NOT have been captured by __default__ tx"
    );

    // 3b. Uncommitted DDL on `__default__` (`BEGIN; DROP TABLE rel_s;`) MUST NOT break CH TCP
    //     streaming target resolution (`resolve_local_insert_target` stateless DESCRIBE)!
    db.query("BEGIN").expect("open __default__ tx for uncommitted DROP");
    db.query("DROP TABLE rel_s").expect("stage DROP TABLE rel_s on __default__");
    {
        let mut ch3 = ch_connect(&ch_srv.addr_string());
        ch_send_query(&mut ch3, "INSERT INTO rel_s (id) VALUES")
            .expect("CH TCP streaming relational INSERT must ignore uncommitted DROP on __default__");
    }
    db.query("ROLLBACK").expect("rollback uncommitted DROP on __default__");
    assert_eq!(
        db.query("SELECT COUNT(*) FROM rel_s").unwrap().rows[0][0].as_i64(),
        Some(2),
        "both committed streaming relational rows must survive __default__ rollback"
    );

    // 3c. `COPY ... FROM` and `COPY ... TO` MUST use the caller's session (`executor.rs`),
    //     NOT `__default__`! While `__default__` stages an uncommitted row `999`, running
    //     `COPY rel_s FROM` + `COPY rel_s TO` in `"copy-sess"` must commit imported row `202`
    //     (surviving `__default__` ROLLBACK) and export ONLY committed rows (never dirty `999`)!
    let exports_dir = dir.0.join("exports");
    fs::create_dir_all(&exports_dir).unwrap();
    let copy_in = exports_dir.join("copy_in.jsonl");
    let copy_out = exports_dir.join("copy_out.jsonl");
    fs::write(&copy_in, "{\"id\":202}\n").unwrap();

    db.query("BEGIN").expect("open __default__ tx for COPY isolation");
    db.query("INSERT INTO rel_s (id) VALUES (999)")
        .expect("stage dirty row 999 on __default__");
    db.query_in_session(
        &format!("COPY rel_s FROM '{}' FORMAT JSONL", copy_in.display()),
        None,
        "copy-sess",
    )
    .expect("COPY FROM in isolated non-tx session must succeed");
    db.query_in_session(
        &format!("COPY rel_s TO '{}' FORMAT JSONL", copy_out.display()),
        None,
        "copy-sess",
    )
    .expect("COPY TO in isolated non-tx session must succeed");
    let exported = fs::read_to_string(&copy_out).expect("read exported JSONL");
    assert!(
        exported.contains("202") && exported.contains("777") && !exported.contains("999"),
        "COPY TO in isolated session must export committed rows without dirty __default__ row 999, got: {exported}"
    );
    db.query("ROLLBACK").expect("rollback __default__ dirty row 999");
    assert_eq!(
        db.query("SELECT id FROM rel_s ORDER BY id").unwrap().rows,
        vec![
            vec![JsonValue::Int(202)],
            vec![JsonValue::Int(777)],
            vec![JsonValue::Int(777)],
        ],
        "COPY FROM row 202 must survive __default__ rollback and dirty row 999 must be gone"
    );

    // 4. Table-grant existence oracle check: a non-admin write role granted ONLY `allowed_rel`
    //    inside an active tx MUST get `permission denied` (NEVER `0A000`) when targeting an
    //    ungranted custom table `secret_ct`, matching its error for a nonexistent table!
    db.query("CREATE ROLE tdb_writer").unwrap();
    db.query("GRANT INSERT ON allowed_rel TO tdb_writer").unwrap();
    db.query_in_session("BEGIN", Some("tdb_writer"), "oracle-sess")
        .expect("tdb_writer BEGIN");
    let err_secret = db
        .query_in_session(
            "INSERT INTO secret_ct VALUES (1)",
            Some("tdb_writer"),
            "oracle-sess",
        )
        .expect_err("ungranted custom table must fail");
    let err_missing = db
        .query_in_session(
            "INSERT INTO no_such_table_xyz VALUES (1)",
            Some("tdb_writer"),
            "oracle-sess",
        )
        .expect_err("ungranted missing table must fail");
    let s_secret = err_secret.to_string().to_ascii_lowercase();
    let s_missing = err_missing.to_string().to_ascii_lowercase();
    assert!(
        s_secret.contains("permission denied") && !s_secret.contains("0a000"),
        "table-grant check MUST run before tx-scope guard (no existence oracle), got: {err_secret}"
    );
    assert!(
        s_missing.contains("permission denied") && !s_missing.contains("0a000"),
        "expected permission denied on nonexistent ungranted table, got: {err_missing}"
    );
    db.query_in_session("ROLLBACK", Some("tdb_writer"), "oracle-sess")
        .unwrap();

    ch_srv.stop();
    http_srv.stop();
}

#[test]
fn failed_migration_rolls_back_and_does_not_lock_out_writes() {
    let dir = TempDirGuard::new("mig_rollback");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query("CREATE TABLE ct_m (id Int64) ENGINE = MergeTree() ORDER BY id").unwrap();
    db.query("CREATE TABLE rel_m (id INTEGER)").unwrap();

    // Seed a dummy span so `db` is fully initialized
    let sp_json = json::parse(&format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"s"}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex()
    ))
    .unwrap();
    let sp = Span::from_json(&sp_json).unwrap();
    db.ingest_span(sp).unwrap();

    // Positive control: a committed migration persists its row and clears tx state.
    let mig_dir = dir.0.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(
        mig_dir.join("0000_ok.sql"),
        "BEGIN;\nINSERT INTO rel_m (id) VALUES (7);\nCOMMIT;\n",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None)
        .expect("valid migration must succeed");
    assert!(!db.in_transaction(), "__default__ must not be in tx after valid migration");
    assert_eq!(
        db.query("SELECT COUNT(*) FROM rel_m").unwrap().rows[0][0].as_i64(),
        Some(1),
        "committed migration must persist 1 row"
    );

    // Migration 1: opens BEGIN, inserts into rel_m, then fails on a nonexistent table.
    // Keep 0000_ok.sql in the plan so the migration history check passes and the
    // runner actually executes the failing transaction.
    fs::write(
        mig_dir.join("0001_bad.sql"),
        "BEGIN;\nINSERT INTO rel_m (id) VALUES (1);\nSELECT * FROM no_such_table_tdb;\nCOMMIT;\n",
    )
    .unwrap();
    let err = db
        .apply_migrations_dir(&mig_dir, None)
        .expect_err("bad migration must fail");
    let message = err.to_string();
    assert!(
        message.contains("0001_bad") && message.contains("no_such_table_tdb"),
        "expected the failing query to run, got {err}"
    );

    // Verify rollback happened in BOTH `__default__` and the dedicated `"__migration__"` session,
    // AND prove a subsequent migration in `"__migration__"` can open `BEGIN ... COMMIT` cleanly
    // without seeing leaked tx state or staged row 1!
    assert!(!db.in_transaction(), "failed migration must leave __default__ out of tx");
    assert!(
        !db.in_transaction_in("__migration__"),
        "failed migration must roll back and clear __migration__ transaction state"
    );
    let c = db.query("SELECT COUNT(*) FROM rel_m").unwrap();
    assert_eq!(c.rows[0][0].as_i64(), Some(1), "failed migration must roll back rel_m row 1");
    db.query("INSERT INTO ct_m VALUES (99)")
        .expect("failed migration MUST NOT lock out subsequent custom-table writes");
    assert_eq!(db.query("SELECT COUNT(*) FROM ct_m").unwrap().rows[0][0].as_i64(), Some(1));

    fs::remove_file(mig_dir.join("0001_bad.sql")).unwrap();
    fs::write(
        mig_dir.join("0001_recover.sql"),
        "BEGIN;\nINSERT INTO rel_m (id) VALUES (8);\nCOMMIT;\n",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None)
        .expect("recovery migration after failed tx migration must succeed");
    assert!(!db.in_transaction_in("__migration__"));
    assert_eq!(
        db.query("SELECT id FROM rel_m ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(7)], vec![JsonValue::Int(8)]],
        "recovery migration must commit row 8 without resurrecting rolled-back row 1"
    );

    // Migration 2: leaves BEGIN open without COMMIT -> must error, roll back `"__migration__"`, and not lock out!
    fs::write(
        mig_dir.join("0002_unclosed.sql"),
        "BEGIN;\nINSERT INTO rel_m (id) VALUES (2);\n",
    )
    .unwrap();
    let err2 = db
        .apply_migrations_dir(&mig_dir, None)
        .expect_err("unclosed tx migration must fail");
    assert!(
        err2.to_string().contains("uncommitted transaction"),
        "expected uncommitted transaction error, got: {err2}"
    );
    assert!(!db.in_transaction(), "unclosed migration must leave __default__ out of tx");
    assert!(
        !db.in_transaction_in("__migration__"),
        "unclosed migration must roll back and clear __migration__ transaction state"
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM rel_m").unwrap().rows[0][0].as_i64(),
        Some(2),
        "unclosed migration must roll back rel_m row 2"
    );
    db.query("INSERT INTO ct_m VALUES (100)")
        .expect("unclosed migration MUST NOT lock out subsequent writes");

    fs::remove_file(mig_dir.join("0002_unclosed.sql")).unwrap();
    fs::write(
        mig_dir.join("0002_recover.sql"),
        "BEGIN;\nINSERT INTO rel_m (id) VALUES (9);\nCOMMIT;\n",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None)
        .expect("recovery migration after unclosed tx migration must succeed");

    // Also prove migrations run isolated even while `__default__` actively holds an open transaction!
    db.query("BEGIN").expect("open __default__ tx during migration");
    db.query("INSERT INTO rel_m (id) VALUES (999)")
        .expect("stage row 999 on __default__");
    fs::write(
        mig_dir.join("0003_while_default_tx.sql"),
        "BEGIN;\nINSERT INTO rel_m (id) VALUES (10);\nCOMMIT;\n",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None)
        .expect("migration must succeed independently while __default__ holds an open tx");
    db.query("ROLLBACK").expect("rollback __default__ row 999");

    // Verify across reopen from disk that rolled-back migration rows were never committed to WAL!
    drop(db);
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    assert_eq!(
        db2.query("SELECT id FROM rel_m ORDER BY id").unwrap().rows,
        vec![
            vec![JsonValue::Int(7)],
            vec![JsonValue::Int(8)],
            vec![JsonValue::Int(9)],
            vec![JsonValue::Int(10)],
        ],
        "reopened DB must contain ONLY the committed migration rows"
    );
}

fn find_psql_bin() -> Option<String> {
    for candidate in ["/opt/homebrew/bin/psql", "/usr/local/bin/psql", "/usr/bin/psql", "psql"] {
        if Command::new(candidate)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success())
        {
            return Some(candidate.to_string());
        }
    }
    None
}

/// `Err` when `TRA23_PYTHON` names an interpreter that cannot import `pyarrow.flight`. CI points
/// that variable at the pinned test venv (`tests/python/requirements-ci.txt`), so the Flight SQL
/// leg then fails instead of falling back to `uv run --with pyarrow`, whose pyarrow version is
/// not pinned. With no interpreter named, `python3` and then `uv` are tried as before.
fn named_python_provides_pyarrow(
    named_python: Option<&str>,
    imports_pyarrow_flight: bool,
) -> Result<(), String> {
    match named_python {
        Some(python) if !imports_pyarrow_flight => Err(format!(
            "TRA23_PYTHON={python} cannot import pyarrow.flight; install \
             tests/python/requirements-ci.txt into that interpreter, or unset TRA23_PYTHON to \
             use python3 or uv"
        )),
        _ => Ok(()),
    }
}

#[test]
fn named_python_without_pyarrow_fails_instead_of_using_unpinned_uv() {
    assert_eq!(named_python_provides_pyarrow(None, false), Ok(()));
    assert_eq!(named_python_provides_pyarrow(None, true), Ok(()));
    assert_eq!(
        named_python_provides_pyarrow(Some("/venv/bin/python3"), true),
        Ok(())
    );
    let err = named_python_provides_pyarrow(Some("/venv/bin/python3"), false).unwrap_err();
    assert!(
        err.contains("TRA23_PYTHON=/venv/bin/python3") && err.contains("pyarrow.flight"),
        "{err}"
    );
}

fn run_psql_script(pg_port: u16, queries: &[&str], expected_states: &[&str]) -> Vec<String> {
    let psql = find_psql_bin().expect("psql client binary must be installed");
    let mut script = String::new();
    for q in queries {
        script.push_str(q);
        script.push_str(";\n\\echo __state__ :SQLSTATE\n");
    }
    let conn = format!("host=127.0.0.1 port={pg_port} user=postgres dbname=default sslmode=disable");
    let out = Command::new(psql)
        .args(["-XqAt", "-d", &conn])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            child.wait_with_output()
        })
        .expect("invoke psql");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "psql exited with {}: stdout={stdout} stderr={stderr}",
        out.status
    );
    let mut states = Vec::new();
    let mut data = Vec::new();
    for line in stdout.lines() {
        if let Some(code) = line.strip_prefix("__state__ ") {
            states.push(code.trim().to_string());
        } else {
            data.push(line.to_string());
        }
    }
    let exp: Vec<String> = expected_states.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(
        states, exp,
        "unexpected psql SQLSTATE sequence for {queries:?}: stderr={stderr}"
    );
    data
}

#[test]
fn live_psql_and_pyarrow_flight_driver_tx_scope() {
    let dir = TempDirGuard::new("live_psql_pyarrow");
    let http_port = free_port();
    let pg_port = free_port();
    let grpc_port = free_port();
    let ch_port = free_port();
    let http_addr = format!("127.0.0.1:{http_port}");
    let pg_addr = format!("127.0.0.1:{pg_port}");
    let grpc_addr = format!("127.0.0.1:{grpc_port}");

    let _srv = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--data",
                dir.0.to_str().unwrap(),
                "--bind",
                &http_addr,
                "--pg-bind",
                &pg_addr,
                "--grpc-bind",
                &grpc_addr,
                "--clickhouse-tcp-port",
                &ch_port.to_string(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn trajectdb serve"),
    );
    wait_ready(&http_addr);

    let tid = TraceId::new_random().to_hex();
    let sid = SpanId::new_random().to_hex();
    let span_json = format!(r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"psql_span"}}]"#);
    let (st, r) = send_http(&http_addr, "POST", "/api/v1/spans", span_json.as_bytes());
    assert!(st == 200 || st == 201, "seed span failed ({st}): {r}");
    let score_json = format!(r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"q","value":0.8}}]"#);
    let (st, r) = send_http(&http_addr, "POST", "/api/v1/scores", score_json.as_bytes());
    assert!(st == 200 || st == 201, "seed score failed ({st}): {r}");

    // 1. Real `psql` client checks across MergeTree, IF NOT EXISTS (INTEGER), spans, scores, and relational control.
    run_psql_script(
        pg_port,
        &[
            "CREATE TABLE custom_t (id Int64) ENGINE = MergeTree ORDER BY id",
            "CREATE TABLE IF NOT EXISTS conditional_t (id INTEGER)",
            "CREATE TABLE relational_t (id INTEGER)",
            "INSERT INTO custom_t VALUES (10)",
            "INSERT INTO conditional_t VALUES (20)",
        ],
        &["00000"; 5],
    );
    run_psql_script(
        pg_port,
        &["BEGIN", "INSERT INTO relational_t VALUES (90)", "ROLLBACK"],
        &["00000", "00000", "00000"],
    );

    let writes = [
        "INSERT INTO custom_t VALUES (11)".to_string(),
        "INSERT INTO conditional_t VALUES (21)".to_string(),
        "UPDATE custom_t SET id = 12 WHERE id = 10".to_string(),
        "DELETE FROM custom_t WHERE id = 10".to_string(),
        format!("DELETE FROM spans WHERE trace_id = '{tid}'"),
        format!("ALTER TABLE spans DELETE WHERE trace_id = '{tid}'"),
        format!("PURGE TRACE '{tid}'"),
    ];
    let recount = |expected_ids: &[i64]| {
        let out = run_psql_script(
            pg_port,
            &[
                "SELECT id FROM custom_t",
                "SELECT id FROM conditional_t",
                "SELECT count(*) FROM spans",
                "SELECT count(*) FROM scores",
                "SELECT id FROM relational_t ORDER BY id",
            ],
            &["00000"; 5],
        );
        let mut want = vec![
            "10".to_string(),
            "20".to_string(),
            "1".to_string(),
            "1".to_string(),
        ];
        for id in expected_ids {
            want.push(id.to_string());
        }
        assert_eq!(out, want);
    };
    recount(&[]);

    let mut committed_ids = Vec::new();
    for (i, w) in writes.iter().enumerate() {
        run_psql_script(pg_port, &["BEGIN", w, "ROLLBACK"], &["00000", "0A000", "00000"]);
        recount(&committed_ids);

        let ins_a = format!("INSERT INTO relational_t VALUES ({i})");
        let ins_b = format!("INSERT INTO relational_t VALUES ({})", 1000 + i);
        run_psql_script(
            pg_port,
            &[
                "BEGIN",
                &ins_a,
                "SAVEPOINT s",
                &ins_b,
                w,
                "ROLLBACK TO SAVEPOINT s",
                "COMMIT",
            ],
            &["00000", "00000", "00000", "00000", "0A000", "00000", "00000"],
        );
        committed_ids.push(i as i64);
        recount(&committed_ids);
    }

    // 2. Real `pyarrow.flight.FlightClient` + `clickhouse_driver.Client` driver verification
    //    (uses `TRA23_PYTHON`, which must import pyarrow.flight itself, else a preinstalled
    //    `python3`, else `uv run --with pyarrow`).
    let py_script = format!(
        r#"
import pyarrow as pa
import pyarrow.flight as flight

def vi(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7f) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)

def f_bytes(num, b):
    return vi((num << 3) | 2) + vi(len(b)) + b

def f_varint(num, v):
    return vi((num << 3) | 0) + vi(v)

def pb_any(type_url, val):
    return f_bytes(1, type_url.encode()) + f_bytes(2, val)

def read_len_field(buf, want):
    p = 0
    def rvi():
        nonlocal p
        v, sh = 0, 0
        while True:
            b = buf[p]; p += 1
            v |= (b & 0x7f) << sh
            if (b & 0x80) == 0:
                return v
            sh += 7
    while p < len(buf):
        tag = rvi()
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            rvi()
        elif wt == 2:
            ln = rvi()
            sl = buf[p:p+ln]; p += ln
            if fn == want:
                return sl
        else:
            raise AssertionError(f"unexpected wire type {{wt}}")
    raise AssertionError(f"missing field {{want}}")

def begin_tx(client):
    body = pb_any("type.googleapis.com/arrow.flight.protocol.sql.ActionBeginTransactionRequest", b"")
    res = list(client.do_action(flight.Action("BeginTransaction", body)))
    any_val = read_len_field(res[0].body.to_pybytes(), 2)
    return read_len_field(any_val, 1)

def end_tx(client, tx, commit):
    req = f_bytes(1, tx) + f_varint(2, 1 if commit else 2)
    body = pb_any("type.googleapis.com/arrow.flight.protocol.sql.ActionEndTransactionRequest", req)
    list(client.do_action(flight.Action("EndTransaction", body)))

def stmt_update(client, sql, tx=b""):
    cmd = f_bytes(1, sql.encode()) + (f_bytes(2, tx) if tx else b"")
    any_cmd = pb_any("type.googleapis.com/arrow.flight.protocol.sql.CommandStatementUpdate", cmd)
    desc = flight.FlightDescriptor.for_command(any_cmd)
    writer, reader = client.do_put(desc, pa.schema([]), flight.FlightCallOptions(timeout=10))
    try:
        writer.done_writing()
        meta = reader.read()
    finally:
        writer.close()

writes = [
    "INSERT INTO custom_t VALUES (31)",
    "INSERT INTO conditional_t VALUES (41)",
    "UPDATE custom_t SET id = 99 WHERE id = 10",
    "DELETE FROM custom_t WHERE id = 10",
    "DELETE FROM spans WHERE trace_id = '{tid}'",
    "ALTER TABLE spans DELETE WHERE trace_id = '{tid}'",
    "PURGE TRACE '{tid}'",
]

with flight.FlightClient("grpc://127.0.0.1:{grpc_port}") as client:
    tx = begin_tx(client)
    stmt_update(client, "INSERT INTO relational_t VALUES (700)", tx)
    for w in writes:
        try:
            stmt_update(client, w, tx)
            raise AssertionError(f"expected 0A000 for {{w}}")
        except pa.ArrowException as exc:
            assert "0A000" in str(exc), f"expected 0A000 in {{exc}}"
    end_tx(client, tx, commit=False)

    tx2 = begin_tx(client)
    stmt_update(client, "INSERT INTO relational_t VALUES (500)", tx2)
    stmt_update(client, "SAVEPOINT s", tx2)
    stmt_update(client, "INSERT INTO relational_t VALUES (501)", tx2)
    for w in writes:
        try:
            stmt_update(client, w, tx2)
            raise AssertionError(f"expected 0A000 for {{w}}")
        except pa.ArrowException as exc:
            assert "0A000" in str(exc), f"expected 0A000 in {{exc}}"
    stmt_update(client, "ROLLBACK TO SAVEPOINT s", tx2)
    end_tx(client, tx2, commit=True)

print("PYARROW_FLIGHT_TX_OK")
"#
    );

    let custom_py = std::env::var("TRA23_PYTHON")
        .ok()
        .filter(|python| !python.is_empty());
    let py_bin = custom_py.as_deref().unwrap_or("python3");
    let has_direct_pyarrow = Command::new(py_bin)
        .args(["-c", "import pyarrow.flight"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if let Err(msg) = named_python_provides_pyarrow(custom_py.as_deref(), has_direct_pyarrow) {
        panic!("{msg}");
    }
    let has_uv = !has_direct_pyarrow
        && Command::new("uv")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());

    if has_direct_pyarrow || has_uv {
        let out = if has_direct_pyarrow {
            Command::new(py_bin)
                .args(["-c", &py_script])
                .output()
                .expect("run python3 pyarrow.flight check")
        } else {
            Command::new("uv")
                .args(["run", "--with", "pyarrow", "python3", "-c", &py_script])
                .output()
                .expect("run uv pyarrow.flight check")
        };
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success() && stdout.contains("PYARROW_FLIGHT_TX_OK"),
            "pyarrow.flight check failed: stdout={stdout} stderr={stderr}"
        );
        committed_ids.push(500);
        recount(&committed_ids);
    } else {
        // Panics under TDB_STRICT_SKIPS=1 or TRA23_REQUIRE_PYARROW=1; otherwise prints a skip line.
        crate::require::require_or_skip(
            crate::require::Capability::PyArrowFlight,
            "neither pyarrow nor uv was available for the Flight SQL transaction leg",
        );
    }
}

#[test]
fn prepared_registry_wire_sessions_release_and_isolate_templates() {
    let dir = TempDirGuard::new("prepared_connections");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).unwrap();
    let pg = trajectdb::server::pgwire::spawn_pgwire_server(db.clone(), "127.0.0.1:0").unwrap();
    {
        let mut first = pg_connect(&pg.addr);
        assert_eq!(pg_query(&mut first, "PREPARE work AS SELECT 42").0, None);
        assert_eq!(pg_query(&mut first, "EXECUTE work").2[0][0], "42");
        assert_eq!(pg_query(&mut first, "DEALLOCATE work").0, None);
        assert!(pg_query(&mut first, "EXECUTE work").0.is_some());
        assert_eq!(pg_query(&mut first, "PREPARE work AS SELECT 7").0, None);
    }
    let mut next = pg_connect(&pg.addr);
    assert!(pg_query(&mut next, "EXECUTE work").0.is_some());
    drop(next);
    pg.stop();

    let ch = trajectdb::server::clickhouse_tcp::spawn_clickhouse_tcp_server("127.0.0.1:0", db.clone()).unwrap();
    {
        let mut first = ch_connect(&ch.addr_string());
        ch_send_query(&mut first, "PREPARE work AS SELECT 7").unwrap();
        ch_send_query(&mut first, "EXECUTE work").unwrap();
    }
    let mut next = ch_connect(&ch.addr_string());
    assert!(ch_send_query(&mut next, "EXECUTE work").is_err());
    drop(next);
    ch.stop();

    let http = trajectdb::server::http::spawn_server(db, "127.0.0.1:0", 2).unwrap();
    for path in ["/", "/api/v1/query"] {
        let query = |session: &str, sql: &str| {
            let body = if path == "/" { sql.to_owned() } else { format!(r#"{{"query":"{sql}"}}"#) };
            send_http(&http.addr, "POST", &format!("{path}?session_id={session}"), body.as_bytes())
        };
        assert_eq!(query("first", "PREPARE work AS SELECT 42").0, 200);
        assert_eq!(query("first", "EXECUTE work").0, 200);
        assert_ne!(query("second", "EXECUTE work").0, 200);
        assert_eq!(query("first", "DEALLOCATE work").0, 200);
        assert_ne!(query("first", "EXECUTE work").0, 200);
    }
    http.stop();
}
