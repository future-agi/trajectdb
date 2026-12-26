//! Standalone shipped-binary E2E verification:
//! ClickHouse Native TCP (:9000) and HTTP `FORMAT Native` must fail closed with
//! explicit invalid-UTF-8 errors (storing 0 rows) on non-UTF-8 `FixedString(N)`
//! and `String` payloads, while accepting valid UTF-8 `FixedString(4)` payloads
//! on both TCP and HTTP. A rejected Native TCP INSERT keeps the connection open;
//! read and framing errors close it.
//!
//! The Rust harness builds with just `std` and `CARGO_BIN_EXE_trajectdb`, including
//! on the pre-fix baseline. The real-client case needs clickhouse-driver, lz4
//! and clickhouse-cityhash in the uv cache (as in CI) or local Python.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::ports::{
    ManagedChild, reserve_bound_ports, retry_on_addr_in_use, wait_ready_or_addr_in_use,
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

fn send_http(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    s.write_all(&req).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn http_health_ok(addr: &str) -> bool {
    if let Ok(mut s) = TcpStream::connect(addr) {
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
        let _ = s.write_all(
            b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let mut buf = [0u8; 64];
        if let Ok(n) = s.read(&mut buf)
            && n > 0
            && String::from_utf8_lossy(&buf[..n]).contains("200")
        {
            return true;
        }
    }
    false
}

fn write_varint<W: Write>(w: &mut W, mut v: u64) -> io::Result<()> {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        w.write_all(&[b])?;
        if v == 0 {
            break;
        }
    }
    Ok(())
}

fn read_varint<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        out |= ((b[0] & 0x7f) as u64) << shift;
        if b[0] & 0x80 == 0 {
            return Ok(out);
        }
        shift += 7;
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "varint too long"))
}

fn write_ch_string<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    write_varint(w, s.len() as u64)?;
    w.write_all(s.as_bytes())
}

fn read_ch_string<R: Read>(r: &mut R, max: usize) -> io::Result<String> {
    let len = read_varint(r)? as usize;
    if len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "string too long"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn write_empty_block<W: Write>(w: &mut W) {
    write_varint(w, 1).unwrap();
    w.write_all(&[0]).unwrap();
    write_varint(w, 2).unwrap();
    w.write_all(&(-1i32).to_le_bytes()).unwrap();
    write_varint(w, 0).unwrap();
    write_varint(w, 0).unwrap();
    write_varint(w, 0).unwrap();
}

fn skip_block_info<R: Read>(r: &mut R) {
    loop {
        match read_varint(r).unwrap() {
            0 => break,
            1 => {
                let mut b = [0u8; 1];
                r.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected BlockInfo field {other}"),
        }
    }
}

/// Skip a Server::ProfileEvents payload: an uncompressed 0-row block that carries the
/// ClickHouse sample column header (name, type and, from rev 54454, a custom-serialization byte).
fn skip_profile_events_block<R: Read>(r: &mut R, rev: u64) {
    let _tbl = read_ch_string(r, 256).unwrap();
    skip_block_info(r);
    let ncols = read_varint(r).unwrap();
    let _nrows = read_varint(r).unwrap();
    for _ in 0..ncols {
        let _name = read_ch_string(r, 4096).unwrap();
        let _ty = read_ch_string(r, 4096).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            r.read_exact(&mut cs).unwrap();
        }
    }
}

fn ch_tcp_connect(addr: &str) -> (TcpStream, u64) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap(); // CLIENT_HELLO
    write_ch_string(&mut hello, "tdb-client").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 8).unwrap();
    write_varint(&mut hello, 54460).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "").unwrap();
    s.write_all(&hello).unwrap();
    s.flush().unwrap();

    let ptype = read_varint(&mut s).unwrap();
    assert_eq!(ptype, 0, "expected Server::Hello");
    let _srv_name = read_ch_string(&mut s, 256).unwrap();
    let _maj = read_varint(&mut s).unwrap();
    let _min = read_varint(&mut s).unwrap();
    let srv_rev = read_varint(&mut s).unwrap();
    if srv_rev >= 54058 {
        let _tz = read_ch_string(&mut s, 256).unwrap();
    }
    if srv_rev >= 54372 {
        let _disp = read_ch_string(&mut s, 256).unwrap();
    }
    if srv_rev >= 54401 {
        let _patch = read_varint(&mut s).unwrap();
    }
    if srv_rev >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        s.write_all(&add).unwrap();
        s.flush().unwrap();
    }
    (s, srv_rev)
}

fn ch_tcp_insert_raw_single_col_blocks(
    addr: &str,
    table: &str,
    col_name: &str,
    col_type: &str,
    blocks: &[(usize, &[u8])],
) -> Result<(), String> {
    let (mut s, rev) = ch_tcp_connect(addr);
    ch_tcp_insert_blocks_on(&mut s, rev, table, col_name, col_type, blocks)
}

/// Run one raw single-column INSERT on an open connection and read its result packets.
fn ch_tcp_insert_blocks_on(
    mut s: &mut TcpStream,
    rev: u64,
    table: &str,
    col_name: &str,
    col_type: &str,
    blocks: &[(usize, &[u8])],
) -> Result<(), String> {
    let sql = format!("INSERT INTO {table} ({col_name}) VALUES");
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut pkt, "q-tdb").unwrap();
    pkt.push(0);
    write_ch_string(&mut pkt, "").unwrap();
    if rev >= 54441 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_varint(&mut pkt, 0).unwrap();
    write_ch_string(&mut pkt, &sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    write_empty_block(&mut pkt);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    // Sample Server::Data block
    let pt = read_varint(&mut s).map_err(|e| format!("sample read: {e}"))?;
    assert_eq!(pt, 1, "expected sample Server::Data");
    let _tbl = read_ch_string(&mut s, 256).unwrap();
    skip_block_info(&mut s);
    let sncols = read_varint(&mut s).unwrap() as usize;
    let _snrows = read_varint(&mut s).unwrap();
    for _ in 0..sncols {
        let _cn = read_ch_string(&mut s, 4096).unwrap();
        let _ct = read_ch_string(&mut s, 4096).unwrap();
        if rev >= 54454 {
            let mut b = [0u8; 1];
            s.read_exact(&mut b).unwrap();
        }
    }

    // Send all data blocks + empty terminal block
    let mut dpkt = Vec::new();
    for &(nrows, raw_col_data) in blocks {
        write_varint(&mut dpkt, 2).unwrap();
        write_ch_string(&mut dpkt, "").unwrap();
        write_varint(&mut dpkt, 1).unwrap();
        dpkt.push(0);
        write_varint(&mut dpkt, 2).unwrap();
        dpkt.extend_from_slice(&(-1i32).to_le_bytes());
        write_varint(&mut dpkt, 0).unwrap();
        write_varint(&mut dpkt, 1).unwrap();
        write_varint(&mut dpkt, nrows as u64).unwrap();
        write_ch_string(&mut dpkt, col_name).unwrap();
        write_ch_string(&mut dpkt, col_type).unwrap();
        if rev >= 54454 {
            dpkt.push(0);
        }
        dpkt.extend_from_slice(raw_col_data);
    }

    write_varint(&mut dpkt, 2).unwrap();
    write_ch_string(&mut dpkt, "").unwrap();
    write_empty_block(&mut dpkt);
    s.write_all(&dpkt).unwrap();
    s.flush().unwrap();

    loop {
        let pt = read_varint(&mut s).map_err(|e| format!("resp ptype: {e}"))?;
        match pt {
            5 => return Ok(()),
            2 => {
                let mut code = [0u8; 4];
                s.read_exact(&mut code).unwrap();
                let code_num = i32::from_le_bytes(code);
                let name = read_ch_string(&mut s, 4096).unwrap();
                let msg = read_ch_string(&mut s, 16384).unwrap();
                let _stack = read_ch_string(&mut s, 16384).unwrap();
                let mut nested = [0u8; 1];
                s.read_exact(&mut nested).unwrap();
                return Err(format!("Code {code_num} {name}: {msg}"));
            }
            3 => {
                for _ in 0..3 {
                    let _ = read_varint(&mut s).unwrap();
                }
                if rev >= 54420 {
                    let _ = read_varint(&mut s).unwrap();
                    let _ = read_varint(&mut s).unwrap();
                }
                if rev >= 54460 {
                    let _ = read_varint(&mut s).unwrap();
                }
            }
            14 => skip_profile_events_block(&mut s, rev),
            other => return Err(format!("unexpected packet {other}")),
        }
    }
}

fn ch_tcp_insert_raw_single_col(
    addr: &str,
    table: &str,
    col_name: &str,
    col_type: &str,
    nrows: usize,
    raw_col_data: &[u8],
) -> Result<(), String> {
    ch_tcp_insert_raw_single_col_blocks(addr, table, col_name, col_type, &[(nrows, raw_col_data)])
}

fn ch_tcp_select_single_string_col(addr: &str, sql: &str) -> Result<Vec<String>, String> {
    let (mut s, rev) = ch_tcp_connect(addr);
    ch_tcp_select_on(&mut s, rev, sql)
}

/// Run a one-column String/FixedString SELECT on an open connection.
fn ch_tcp_select_on(mut s: &mut TcpStream, rev: u64, sql: &str) -> Result<Vec<String>, String> {
    let mut pkt = Vec::new();
    write_varint(&mut pkt, 1).unwrap(); // CLIENT_QUERY
    write_ch_string(&mut pkt, "q-tdb-sel").unwrap();
    pkt.push(0);
    write_ch_string(&mut pkt, "").unwrap();
    if rev >= 54441 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_varint(&mut pkt, 0).unwrap();
    write_ch_string(&mut pkt, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut pkt, "").unwrap();
    }
    write_varint(&mut pkt, 2).unwrap();
    write_ch_string(&mut pkt, "").unwrap();
    write_empty_block(&mut pkt);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();

    let mut rows_out = Vec::new();
    loop {
        let pt = read_varint(&mut s).map_err(|e| format!("sel ptype: {e}"))?;
        match pt {
            1 => {
                let _tbl = read_ch_string(&mut s, 256).unwrap();
                skip_block_info(&mut s);
                let ncols = read_varint(&mut s).unwrap() as usize;
                let nrows = read_varint(&mut s).unwrap() as usize;
                for c in 0..ncols {
                    let _cn = read_ch_string(&mut s, 4096).unwrap();
                    let ct = read_ch_string(&mut s, 4096).unwrap();
                    if rev >= 54454 {
                        let mut b = [0u8; 1];
                        s.read_exact(&mut b).unwrap();
                    }
                    if nrows > 0 {
                        assert_eq!(c, 0, "helper expects 1-column SELECT");
                        if let Some(n_str) =
                            ct.strip_prefix("FixedString(").and_then(|x| x.strip_suffix(')'))
                        {
                            let width: usize = n_str.parse().unwrap();
                            for _ in 0..nrows {
                                let mut buf = vec![0u8; width];
                                s.read_exact(&mut buf).unwrap();
                                while buf.last() == Some(&0) {
                                    buf.pop();
                                }
                                rows_out.push(String::from_utf8(buf).unwrap());
                            }
                        } else {
                            for _ in 0..nrows {
                                rows_out.push(read_ch_string(&mut s, 65536).unwrap());
                            }
                        }
                    }
                }
            }
            5 => return Ok(rows_out),
            2 => {
                let mut code = [0u8; 4];
                s.read_exact(&mut code).unwrap();
                let name = read_ch_string(&mut s, 4096).unwrap();
                let msg = read_ch_string(&mut s, 16384).unwrap();
                let _stack = read_ch_string(&mut s, 16384).unwrap();
                let mut nested = [0u8; 1];
                s.read_exact(&mut nested).unwrap();
                return Err(format!("{name}: {msg}"));
            }
            3 => {
                for _ in 0..3 {
                    let _ = read_varint(&mut s).unwrap();
                }
                if rev >= 54420 {
                    let _ = read_varint(&mut s).unwrap();
                    let _ = read_varint(&mut s).unwrap();
                }
                if rev >= 54460 {
                    let _ = read_varint(&mut s).unwrap();
                }
            }
            6 => {
                // Server::ProfileInfo
                for _ in 0..3 {
                    let _ = read_varint(&mut s).unwrap();
                }
                let mut b = [0u8; 2];
                s.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut s).unwrap();
            }
            14 => skip_profile_events_block(&mut s, rev),
            other => return Err(format!("unexpected SELECT packet {other}")),
        }
    }
}

fn build_http_native_block(col_name: &str, col_type: &str, nrows: usize, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_varint(&mut out, 1).unwrap();
    write_varint(&mut out, nrows as u64).unwrap();
    write_ch_string(&mut out, col_name).unwrap();
    write_ch_string(&mut out, col_type).unwrap();
    out.extend_from_slice(data);
    out
}

fn ch_http_sql(addr: &str, sql: &str) -> (u16, String) {
    send_http(addr, "POST", "/", sql.as_bytes())
}

fn start_server(g: &DirGuard) -> (ManagedChild, String, u16) {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    retry_on_addr_in_use(4, "clickhouse_native_utf8 serve", |attempt| {
        let bound = reserve_bound_ports(2);
        let http_port = bound[0].0;
        let tcp_port = bound[1].0;
        let http_addr = format!("127.0.0.1:{http_port}");
        let tcp_port_str = tcp_port.to_string();
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            g.0.to_str().unwrap(),
            "--bind",
            &http_addr,
            "--clickhouse-tcp-port",
            &tcp_port_str,
        ]);
        let stderr_path = g.0.join(format!("serve_try{attempt}.stderr"));
        drop(bound);
        let mut children = vec![
            ManagedChild::spawn("clickhouse_native_utf8_serve", &mut cmd, stderr_path)
                .expect("spawn trajectdb serve"),
        ];
        wait_ready_or_addr_in_use(
            Duration::from_secs(15),
            &format!("trajectdb serve on {http_addr}"),
            &mut children,
            || http_health_ok(&http_addr),
        )?;
        Ok((children.pop().unwrap(), http_addr, tcp_port))
    })
}

#[test]
fn shipped_binary_native_tcp_and_http_reject_non_utf8_and_accept_valid_utf8() {
    let g = DirGuard(temp_dir("shipped_bin"));
    let (_guard, http_addr, tcp_port) = start_server(&g);
    let tcp_addr = format!("127.0.0.1:{tcp_port}");

    for ddl in [
        "CREATE TABLE h4 (k FixedString(4)) ENGINE = MergeTree ORDER BY k",
        "CREATE TABLE h16 (k FixedString(16)) ENGINE = MergeTree ORDER BY k",
        "CREATE TABLE s_tbl (v String) ENGINE = MergeTree ORDER BY v",
    ] {
        let (st, body) = ch_http_sql(&http_addr, ddl);
        assert_eq!(st, 200, "DDL failed ({ddl}): {body}");
    }

    // 1. Non-UTF-8 FixedString(4) `\xff\xfeA\x00` over HTTP FORMAT Native AND Native TCP
    let fs4_bad = b"\xff\xfeA\x00";
    let http_fs4 = build_http_native_block("k", "FixedString(4)", 1, fs4_bad);
    let (st_h4, body_h4) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20h4%20FORMAT%20Native",
        &http_fs4,
    );
    println!("tdb HTTP FixedString(4) status={st_h4} body={body_h4:?}");
    assert!(
        st_h4 == 400
            && body_h4.starts_with("Code: 271.")
            && body_h4.contains("invalid UTF-8 in FixedString(4)"),
        "expected invalid UTF-8 in FixedString(4) over HTTP, got {st_h4}: {body_h4}"
    );
    let (st_c, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h4");
    assert_eq!(st_c, 200);
    assert_eq!(body_c.trim(), "0", "h4 must have 0 rows after HTTP reject");

    let tcp_h4 = ch_tcp_insert_raw_single_col(&tcp_addr, "h4", "k", "FixedString(4)", 1, fs4_bad);
    println!("tdb TCP FixedString(4) result={tcp_h4:?}");
    let tcp_h4_err = tcp_h4.expect_err("TCP Native non-UTF-8 FixedString(4) must fail closed");
    assert!(
        tcp_h4_err.starts_with("Code 271 ") && tcp_h4_err.contains("invalid UTF-8 in FixedString(4)"),
        "unexpected TCP FixedString(4) error: {tcp_h4_err}"
    );
    let (_, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h4");
    assert_eq!(body_c.trim(), "0", "h4 must have 0 rows after TCP reject");

    // 2. Non-UTF-8 FixedString(16) (all 256 byte values + trailing NUL + all NUL)
    let mut fs16_all_bytes = Vec::with_capacity(18 * 16);
    for b in 0u16..=255u16 {
        fs16_all_bytes.push(b as u8);
    }
    fs16_all_bytes.extend_from_slice(b"abcdefghijklmno\x00");
    fs16_all_bytes.extend_from_slice(&[0u8; 16]);

    let http_fs16 = build_http_native_block("k", "FixedString(16)", 18, &fs16_all_bytes);
    let (st_h16, body_h16) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20h16%20FORMAT%20Native",
        &http_fs16,
    );
    println!("tdb HTTP FixedString(16) status={st_h16} body={body_h16:?}");
    assert!(
        st_h16 == 400
            && body_h16.starts_with("Code: 271.")
            && body_h16.contains("invalid UTF-8 in FixedString(16)"),
        "expected invalid UTF-8 in FixedString(16) over HTTP, got {st_h16}: {body_h16}"
    );
    let (_, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h16");
    assert_eq!(body_c.trim(), "0");

    let tcp_h16 = ch_tcp_insert_raw_single_col(
        &tcp_addr,
        "h16",
        "k",
        "FixedString(16)",
        18,
        &fs16_all_bytes,
    );
    println!("tdb TCP FixedString(16) result={tcp_h16:?}");
    let tcp_h16_err = tcp_h16.expect_err("TCP Native non-UTF-8 FixedString(16) must fail closed");
    assert!(
        tcp_h16_err.starts_with("Code 271 ") && tcp_h16_err.contains("invalid UTF-8 in FixedString(16)"),
        "unexpected TCP FixedString(16) error: {tcp_h16_err}"
    );
    let (_, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h16");
    assert_eq!(body_c.trim(), "0");

    // 3. Non-UTF-8 String over HTTP and TCP
    let mut str_bad = Vec::new();
    write_varint(&mut str_bad, 2).unwrap();
    str_bad.extend_from_slice(&[0xff, 0xfe]);
    write_varint(&mut str_bad, 256).unwrap();
    for b in 0u16..=255u16 {
        str_bad.push(b as u8);
    }

    let http_str = build_http_native_block("v", "String", 2, &str_bad);
    let (st_s, body_s) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20s_tbl%20FORMAT%20Native",
        &http_str,
    );
    println!("tdb HTTP String status={st_s} body={body_s:?}");
    assert!(
        st_s == 400
            && body_s.starts_with("Code: 271.")
            && body_s.contains("invalid UTF-8"),
        "expected invalid UTF-8 over HTTP String, got {st_s}: {body_s}"
    );
    let (_, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM s_tbl");
    assert_eq!(body_c.trim(), "0");

    let tcp_s = ch_tcp_insert_raw_single_col(&tcp_addr, "s_tbl", "v", "String", 2, &str_bad);
    println!("tdb TCP String result={tcp_s:?}");
    let tcp_s_err = tcp_s.expect_err("TCP Native non-UTF-8 String must fail closed");
    assert!(
        tcp_s_err.starts_with("Code 271 ") && tcp_s_err.contains("invalid UTF-8"),
        "unexpected TCP String error: {tcp_s_err}"
    );
    let (_, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM s_tbl");
    assert_eq!(body_c.trim(), "0");

    // 4. Positive controls on BOTH Native TCP and HTTP FORMAT Native
    // Note: trailing NUL padding in FixedString(4) is stripped on decode, storing "ok" / "hi".
    let tcp_ok = ch_tcp_insert_raw_single_col(&tcp_addr, "h4", "k", "FixedString(4)", 1, b"ok\x00\x00");
    assert!(
        tcp_ok.is_ok(),
        "TCP Native positive control FixedString(4) ok\\0\\0 failed: {tcp_ok:?}"
    );
    let (_, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h4");
    assert_eq!(body_c.trim(), "1", "TCP positive control must insert 1 row");
    let (_, body_k) = ch_http_sql(&http_addr, "SELECT k FROM h4");
    assert_eq!(body_k.trim(), "ok", "trailing NUL padding stripped on read");

    let http_ok = build_http_native_block("k", "FixedString(4)", 1, b"hi\x00\x00");
    let (st_ok, body_ok) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20h4%20FORMAT%20Native",
        &http_ok,
    );
    assert_eq!(st_ok, 200, "HTTP positive control failed: {body_ok}");
    let (_, body_c2) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h4");
    assert_eq!(body_c2.trim(), "2", "HTTP positive control must insert 2nd row");
    // Restore exact value assertions on BOTH HTTP SQL AND Native TCP SELECT round-trip!
    let (_, body_vals) = ch_http_sql(&http_addr, "SELECT k FROM h4 ORDER BY k ASC");
    assert_eq!(
        body_vals.trim(),
        "hi\nok",
        "HTTP positive control must store exact UTF-8 value 'hi' alongside 'ok'"
    );
    let tcp_vals = ch_tcp_select_single_string_col(&tcp_addr, "SELECT k FROM h4 ORDER BY k ASC")
        .expect("Native TCP SELECT round-trip failed");
    assert_eq!(
        tcp_vals,
        vec!["hi".to_string(), "ok".to_string()],
        "Native TCP SELECT round-trip must return exact UTF-8 values ['hi', 'ok']"
    );
}

// Observe the text transports separately from the Native binary column tests.
// Log only (do not pin lossy URL decoding or SQL text escape bytes, which are
// tracked independently from Native binary column validation).
#[test]
fn text_decoding_controls() {
    let g = DirGuard(temp_dir("text_decoding"));
    let (_guard, http_addr, _) = start_server(&g);
    let (status, body) = ch_http_sql(
        &http_addr,
        "CREATE TABLE s_tbl (v String) ENGINE=MergeTree ORDER BY v",
    );
    assert_eq!(status, 200, "{body}");
    let (status_url, body_url) = send_http(
        &http_addr,
        "POST",
        "/?query=INSERT%20INTO%20s_tbl%20VALUES%20('%FF%FE')",
        b"",
    );
    let (status_hex, hex_url) = ch_http_sql(&http_addr, "SELECT hex(v) FROM s_tbl");
    println!(
        "tdb text_probe url_insert status={status_url} body={body_url:?} stored_hex_status={status_hex} stored_hex={:?}",
        hex_url.trim()
    );

    let (status_esc, hex_esc) = ch_http_sql(&http_addr, r"SELECT hex('\xFF\xFE')");
    println!(
        "tdb text_probe sql_hex_escape status={status_esc} hex={:?}",
        hex_esc.trim()
    );
}

#[test]
fn tcp_single_and_two_block_atomic_reject_no_partial_commit() {
    let g = DirGuard(temp_dir("tcp_twoblock"));
    let (_guard, http_addr, tcp_port) = start_server(&g);
    let tcp_addr = format!("127.0.0.1:{tcp_port}");

    let (st_ddl, b_ddl) = ch_http_sql(
        &http_addr,
        "CREATE TABLE h4_two (k FixedString(4)) ENGINE = MergeTree ORDER BY k",
    );
    assert_eq!(st_ddl, 200, "DDL h4_two failed: {b_ddl}");

    // 1. Standalone TCP single-block invalid UTF-8 check (proves TCP path fails with Ok(()) on the pre-fix baseline!)
    let tcp_single = ch_tcp_insert_raw_single_col(
        &tcp_addr,
        "h4_two",
        "k",
        "FixedString(4)",
        1,
        b"\xff\xfeA\x00",
    );
    let err_single = tcp_single.expect_err("TCP single-block non-UTF-8 FixedString(4) must fail closed");
    assert!(
        err_single.starts_with("Code 271 ") && err_single.contains("invalid UTF-8 in FixedString(4)"),
        "unexpected TCP single-block error: {err_single}"
    );
    assert_eq!(ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h4_two").1.trim(), "0");

    // 2. Two-block TCP INSERT: block 1 valid UTF-8 ("good"), block 2 invalid UTF-8 ("\xff\xfeA\x00").
    //    MUST return exception AND leave count() == 0 (atomic reject, zero partial commit!).
    let tcp_two = ch_tcp_insert_raw_single_col_blocks(
        &tcp_addr,
        "h4_two",
        "k",
        "FixedString(4)",
        &[(1, b"good"), (1, b"\xff\xfeA\x00")],
    );
    let err_two = tcp_two.expect_err("TCP two-block INSERT with invalid block 2 must fail closed");
    assert!(
        err_two.starts_with("Code 271 ") && err_two.contains("invalid UTF-8 in FixedString(4)"),
        "unexpected TCP two-block error: {err_two}"
    );
    let (st_c, body_c) = ch_http_sql(&http_addr, "SELECT COUNT(*) FROM h4_two");
    assert_eq!(st_c, 200);
    assert_eq!(
        body_c.trim(),
        "0",
        "two-block TCP INSERT must be atomic (block 1 'good' must NOT be partially committed)"
    );

    // 3. Positive control: two valid blocks commit both rows and round-trip over Native TCP SELECT!
    ch_tcp_insert_raw_single_col_blocks(
        &tcp_addr,
        "h4_two",
        "k",
        "FixedString(4)",
        &[(1, b"aa\x00\x00"), (1, b"bb\x00\x00")],
    )
    .expect("two valid TCP blocks must succeed");
    let vals = ch_tcp_select_single_string_col(&tcp_addr, "SELECT k FROM h4_two ORDER BY k ASC")
        .expect("Native TCP SELECT on h4_two failed");
    assert_eq!(vals, vec!["aa".to_string(), "bb".to_string()]);
}

// After a rejected INSERT the server drains the remaining data blocks, sends Exception 271 and
// keeps the session, so the next query runs on the same socket. Read and framing errors still
// close the connection.
#[test]
fn tcp_rejected_insert_keeps_the_connection() {
    let g = DirGuard(temp_dir("tcp_keepalive"));
    let (_guard, http_addr, tcp_port) = start_server(&g);
    let tcp_addr = format!("127.0.0.1:{tcp_port}");
    for ddl in [
        "CREATE TABLE keep4 (k FixedString(4)) ENGINE = MergeTree ORDER BY k",
        "CREATE TABLE keep_s (v String) ENGINE = MergeTree ORDER BY v",
    ] {
        let (st, body) = ch_http_sql(&http_addr, ddl);
        assert_eq!(st, 200, "DDL failed ({ddl}): {body}");
    }
    let count = |table: &str| {
        let (st, body) = ch_http_sql(&http_addr, &format!("SELECT COUNT(*) FROM {table}"));
        assert_eq!(st, 200, "count {table}: {body}");
        body.trim().to_string()
    };

    let (mut s, rev) = ch_tcp_connect(&tcp_addr);
    let alive = |s: &mut TcpStream, step: &str| {
        let vals = ch_tcp_select_on(s, rev, "SELECT 'alive' AS v")
            .unwrap_or_else(|e| panic!("{step}: SELECT on the same connection failed: {e}"));
        assert_eq!(vals, vec!["alive".to_string()], "{step}");
    };

    // 1. One invalid block, then the empty block.
    let err = ch_tcp_insert_blocks_on(
        &mut s,
        rev,
        "keep4",
        "k",
        "FixedString(4)",
        &[(1, b"\xff\xfeA\x00")],
    )
    .expect_err("invalid FixedString(4) must be rejected");
    assert!(
        err.starts_with("Code 271 ") && err.contains("invalid UTF-8 in FixedString(4)"),
        "unexpected error: {err}"
    );
    alive(&mut s, "single invalid block");
    assert_eq!(count("keep4"), "0");

    // 2. Valid, invalid, valid, then the empty block: nothing is stored.
    let err = ch_tcp_insert_blocks_on(
        &mut s,
        rev,
        "keep4",
        "k",
        "FixedString(4)",
        &[(1, b"good"), (1, b"\xff\xfeA\x00"), (1, b"fine")],
    )
    .expect_err("an INSERT with an invalid middle block must be rejected");
    assert!(
        err.starts_with("Code 271 ") && err.contains("invalid UTF-8 in FixedString(4)"),
        "unexpected error: {err}"
    );
    alive(&mut s, "invalid middle block");
    assert_eq!(count("keep4"), "0", "no block of a rejected INSERT may be stored");

    // 3. String column, two invalid blocks.
    let mut str_bad = Vec::new();
    write_varint(&mut str_bad, 2).unwrap();
    str_bad.extend_from_slice(&[0xff, 0xfe]);
    let err = ch_tcp_insert_blocks_on(
        &mut s,
        rev,
        "keep_s",
        "v",
        "String",
        &[(1, &str_bad), (1, &str_bad)],
    )
    .expect_err("invalid String must be rejected");
    assert!(
        err.starts_with("Code 271 ") && err.contains("invalid UTF-8"),
        "unexpected error: {err}"
    );
    alive(&mut s, "invalid String blocks");
    assert_eq!(count("keep_s"), "0");

    // 4. The same session then inserts and reads valid rows.
    ch_tcp_insert_blocks_on(&mut s, rev, "keep4", "k", "FixedString(4)", &[(1, b"ok\x00\x00")])
        .expect("valid INSERT after rejected INSERTs");
    let vals = ch_tcp_select_on(&mut s, rev, "SELECT k FROM keep4").expect("SELECT k");
    assert_eq!(vals, vec!["ok".to_string()]);

    // 5. A String length over the decode cap is a framing error: the connection closes.
    let mut huge_len = Vec::new();
    write_varint(&mut huge_len, 1u64 << 40).unwrap();
    let res = ch_tcp_insert_blocks_on(&mut s, rev, "keep_s", "v", "String", &[(1, &huge_len)]);
    assert!(res.is_err(), "oversized String length must fail: {res:?}");
    let mut buf = [0u8; 1];
    let after = s.read(&mut buf);
    assert!(
        !matches!(after, Ok(n) if n > 0),
        "connection must be closed after a framing error, read {after:?}"
    );
    assert_eq!(count("keep_s"), "0");
    assert_eq!(count("keep4"), "1");
}

#[test]
fn real_driver_rejects_invalid_utf8_plain_and_lz4() {
    let dir = DirGuard(temp_dir("driver"));
    let (_guard, http_addr, port) = start_server(&dir);
    // CI prewarms these packages. Use that cache or a local Python installation.
    let mut python = if Command::new("uv").arg("--version").output().is_ok() {
        let mut uv = Command::new("uv");
        uv.args([
            "run", "--offline", "--with", "clickhouse-driver", "--with", "lz4",
            "--with", "clickhouse-cityhash", "python3",
        ]);
        uv
    } else {
        Command::new("python3")
    };

    let script = r#"
import http.client
import sys
from clickhouse_driver import Client
from clickhouse_driver.errors import ServerException

def execute(sql, data=None, *, block_size=1000, types=False):
    # Each read uses a fresh connection, including the count after a rejected insert.
    client = Client(host='127.0.0.1', port=int(sys.argv[1]), compression=compression,
                    connect_timeout=5, send_receive_timeout=10,
                    settings={'strings_as_bytes': True, 'insert_block_size': block_size})
    try:
        return client.execute(sql, data, with_column_types=types)
    finally:
        client.disconnect()

all_bytes = bytes(range(256))
chunks = [all_bytes[i:i+16] for i in range(0, 256, 16)]
bad4 = b'\xff\xfeA\x00'
cases = [
    ('fixed4', 4, [bad4], 1000),
    ('fixed16', 16, chunks + [b'abcdefghijklmno\x00', bytes(16)], 1000),
    ('string', 0, [b'\xff\xfe', all_bytes], 1000),
    ('two_blocks', 4, [b'good', bad4], 1),
]
for mode, compression in [('plain', False), ('lz4', 'lz4')]:
    for case, width, invalid, block_size in cases:
        table = f'tdb_{mode}_{case}'
        typ = f'FixedString({width})' if width else 'String'
        execute(f'CREATE TABLE {table} (k {typ}) ENGINE = MergeTree ORDER BY k')
        insert = f'INSERT INTO {table} (k) VALUES'
        try:
            execute(insert, [(v,) for v in invalid], block_size=block_size)
        except ServerException as exc:
            assert exc.code == 271 and 'invalid UTF-8' in exc.message, (table, exc)
        else:
            raise AssertionError(f'{table} accepted invalid UTF-8')
        count = execute(f'SELECT count() FROM {table}')
        assert count == [(0,)], (table, count)

        # Check both the declared type and raw bytes. Never trim FixedString padding.
        valid = [b'ok', 'é'.encode('utf-8')]
        assert execute(insert, [(v,) for v in valid], block_size=1) == 2
        rows, columns = execute(f'SELECT k FROM {table} ORDER BY k', types=True)
        assert columns == [('k', typ)], (table, columns)
        assert rows == [(v.ljust(width, b'\0'),) for v in valid], (table, rows)
        print(f'tdb clickhouse_driver {mode} {case} code=271 count=0 {typ} roundtrip=ok')

def native_http(path, body):
    conn = http.client.HTTPConnection(sys.argv[2], timeout=10)
    try:
        conn.request("POST", path, body)
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()

# Check the bytes returned over HTTP as well as TCP, including all-NUL
# padding. The compatibility spellings have no fixed wire width.
compression = False
for i, ddl in enumerate(['CHAR(4)', 'BINARY(4)', 'BLOB', 'VARBINARY(4)', 'FixedString(4)']):
    table = f'tdb_alias_{i}'
    execute(f'CREATE TABLE {table} (k {ddl}) ENGINE = MergeTree ORDER BY k')
    fixed = ddl == 'FixedString(4)'
    typ = 'FixedString(4)' if fixed else 'String'
    header = bytes([1, 1, 1]) + b'k' + bytes([len(typ)]) + typ.encode()
    # A valid first block must not be stored if the next block is invalid.
    path = f'/?query=INSERT%20INTO%20{table}%20FORMAT%20Native'
    good = header + (b'ok\0\0' if fixed else b'\x02ok')
    bad = header + (bad4 if fixed else b'\x02\xff\xfe')
    code, body = native_http(path, good + bad)
    assert code == 400 and body.startswith(b'Code: 271.') and b'invalid UTF-8' in body, (ddl, body)
    assert execute(f'SELECT count() FROM {table}') == [(0,)]
    empty = header + (bytes(4) if fixed else bytes(1))
    code, body = native_http(path, good + empty)
    assert code == 200, (ddl, body)
    sql = f'SELECT k FROM {table} ORDER BY k'
    rows, columns = execute(sql, types=True)
    assert columns == [('k', typ)], (ddl, columns)
    expected_rows = [(bytes(4),), (b'ok\0\0',)] if fixed else [(b'',), (b'ok',)]
    assert rows == expected_rows, (ddl, rows)
    code, body = native_http('/', (sql + ' FORMAT Native').encode())
    expected = b'\x01\x02' + header[2:] + empty[len(header):] + good[len(header):]
    assert (code, body) == (200, expected), (ddl, code, body)
    print(f'tdb http_native {ddl} type={typ} code=271 rejected_count=0 valid_count=2')
"#;
    let out = python
        .args(["-c", script, &port.to_string(), &http_addr])
        .env_remove("PYTHONOPTIMIZE")
        .output()
        .expect("start Python clickhouse_driver");
    let stdout = String::from_utf8_lossy(&out.stdout);
    print!("{stdout}");
    assert!(
        out.status.success(),
        "clickhouse_driver failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(stdout.lines().filter(|s| s.starts_with("tdb ")).count(), 13);
}
