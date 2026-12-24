//! E2E Tests for TrajectDB v0.10:
//! 1. Deterministic Hardening Binary Fuzzing Suite for ClickHouse Native TCP (`:9000`):
//!    - 5,000+ hardening & mutated binary frames across BOTH direct internal decoders AND
//!      a live `ClickHouseTcpServer` (zero new crates; deterministic SplitMix64 + XorShift64* PRNG).
//!    - Covers truncated streams, 10-byte overflowing LEB128 varints, huge length prefixes
//!      (`u64::MAX`), invalid UTF-8 in Hello/Query/Column names, deep nested types
//!      (`Array(Array(...))` depth 17..200), `FixedString(0)` / `FixedString(9999999)`,
//!      corrupted LZ4 headers & flipped CityHash128 bytes, bogus `uncompressed_size`,
//!      huge/non-monotonic Array/Map offsets, infinite `BlockInfo` loops, random packet
//!      types `0..=255`, non-ASCII ISO-like date strings, and rapid connect/reset storms.
//!    - Asserts ZERO panics, ZERO leaked connection slots (`active_connections() == 0`),
//!      ZERO OOMs, ZERO hangs, and healthy `SELECT 1` immediately after every fuzz wave.
//! 2. Live Protocol Schema-Evolution E2E (ClickHouse HTTP + live Python `clickhouse-driver` TCP `:9000`):
//!    - Custom table `ReplacingMergeTree` lifecycle: `CREATE TABLE` -> TCP `INSERT` ->
//!      `ALTER TABLE ADD COLUMN ... DEFAULT ...` -> TCP `INSERT` -> `RENAME COLUMN` ->
//!      `ALTER TABLE UPDATE ... WHERE` -> HTTP & TCP `SELECT` + 0-row `FORMAT JSON`/`JSONCompact` `meta`.
//!    - Flexible `JSON` / `Dynamic` / undeclared extra columns over HTTP `INSERT` ->
//!      promoted via `ALTER TABLE ADD COLUMN` -> verified over HTTP (`meta` types + values)
//!      AND live Python `clickhouse-driver` TCP (wire `String` serialization & roundtrip).

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::server::clickhouse_tcp::{
    clickhouse_cityhash128, decode_clickhouse_lz4_frame, decode_raw_client_block_for_fuzz,
    encode_clickhouse_lz4_frame, parse_iso8601_timestamp_ns, read_ch_bytes, read_ch_string,
    read_varint, spawn_clickhouse_tcp_server, spawn_clickhouse_tcp_server_with_config,
    substitute_clickhouse_params, write_ch_bytes, write_ch_string, write_varint, ChType,
    ClickHouseTcpConfig, ClickHouseTcpHandle, MAX_ELEMENTS_PER_BLOCK, MAX_FIXED_STRING_BYTES,
    MAX_TYPE_NESTING_DEPTH, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, TrajectDb};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v10_tcp_fuzz_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        nanos
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct TempDb {
    dir: PathBuf,
    db: TrajectDb,
}

impl TempDb {
    fn open(label: &str) -> Self {
        let dir = temp_dir(label);
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open trajectdb");
        Self { dir, db }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ============================================================================
// Deterministic PRNG (SplitMix64 + XorShift64*, zero external crates)
// ============================================================================

#[derive(Clone)]
struct DetRng {
    state: u64,
}

impl DetRng {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let s = z ^ (z >> 31);
        Self {
            state: if s == 0 { 0xdead_beef_cafe_babe } else { s },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }

    fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            let n = 1 + self.gen_range(32);
            out.resize(n, 0);
            self.fill_bytes(&mut out);
            return out;
        }
        let ops = 1 + self.gen_range(6);
        for _ in 0..ops {
            match self.gen_range(5) {
                0 => {
                    // Bit flip
                    let idx = self.gen_range(out.len());
                    let bit = 1u8 << (self.gen_range(8) as u8);
                    out[idx] ^= bit;
                }
                1 => {
                    // Byte overwrite with hardening boundary value
                    const INTERESTING: [u8; 10] =
                        [0x00, 0x01, 0x7f, 0x80, 0x81, 0x82, 0xfe, 0xff, b'(', b')'];
                    let idx = self.gen_range(out.len());
                    out[idx] = INTERESTING[self.gen_range(INTERESTING.len())];
                }
                2 => {
                    // Truncate
                    let new_len = self.gen_range(out.len());
                    out.truncate(new_len);
                    if out.is_empty() {
                        break;
                    }
                }
                3 => {
                    // Append random suffix
                    let extra = 1 + self.gen_range(24);
                    let start = out.len();
                    out.resize(start + extra, 0);
                    self.fill_bytes(&mut out[start..]);
                }
                _ => {
                    // Insert invalid UTF-8 / varint continuation bytes
                    let idx = self.gen_range(out.len());
                    out.insert(idx, 0xff);
                }
            }
        }
        out
    }
}

// ============================================================================
// HTTP & Live Python clickhouse-driver Helpers
// ============================================================================

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("http connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().contains("transfer-encoding: chunked"));
    let decoded = if is_chunked {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };
    (status, decoded)
}

fn decode_chunked(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((len_hex, after)) = rest.split_once("\r\n") {
        let len = usize::from_str_radix(len_hex.trim(), 16).unwrap_or(0);
        if len == 0 {
            break;
        }
        if after.len() >= len {
            out.push_str(&after[..len]);
            rest = after[len..].strip_prefix("\r\n").unwrap_or(&after[len..]);
        } else {
            out.push_str(after);
            break;
        }
    }
    out
}

/// Run a live Python `clickhouse-driver` script over Native TCP `:9000`.
/// Prefers `uv run --with clickhouse-driver --with lz4 --with clickhouse-cityhash python3`,
/// falls back to system `python3` if preinstalled, and skips cleanly (returning `false`)
/// ONLY on minimal offline hosts where neither is available.
fn run_python_clickhouse_driver(py_script: &str) -> bool {
    let has_uv = Command::new("uv")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());

    let output = if has_uv {
        Command::new("uv")
            .args([
                "run",
                "--with",
                "clickhouse-driver",
                "--with",
                "lz4",
                "--with",
                "clickhouse-cityhash",
                "python3",
                "-c",
                py_script,
            ])
            .output()
            .expect("run uv python3 with clickhouse-driver")
    } else {
        let has_py_driver = Command::new("python3")
            .args(["-c", "import clickhouse_driver, lz4, clickhouse_cityhash"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !has_py_driver {
            // Panics under TDB_STRICT_SKIPS=1 (CI); otherwise prints a skip line.
            crate::require::require_or_skip(
                crate::require::Capability::ClickHouseDriver,
                "neither `uv` nor `python3` with clickhouse_driver/lz4/clickhouse_cityhash found in PATH",
            );
            return false;
        }
        Command::new("python3")
            .args(["-c", py_script])
            .output()
            .expect("run python3 with clickhouse-driver")
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "live clickhouse_driver script failed!\nstatus={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        stdout,
        stderr
    );
    true
}

// ============================================================================
// Minimal Native TCP Wire Builders & Health Probe (`SELECT 1`)
// ============================================================================

fn build_client_hello(rev: u64, database: &str, user: &str, password: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    write_varint(&mut buf, 0).unwrap(); // Client::Hello
    write_ch_string(&mut buf, "trajectdb-fuzzer").unwrap();
    write_varint(&mut buf, 24).unwrap();
    write_varint(&mut buf, 8).unwrap();
    write_varint(&mut buf, rev).unwrap();
    write_ch_string(&mut buf, database).unwrap();
    write_ch_string(&mut buf, user).unwrap();
    write_ch_string(&mut buf, password).unwrap();
    buf
}

fn build_client_query_packet(rev: u64, sql: &str, compression: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    write_varint(&mut buf, 1).unwrap(); // Client::Query
    write_ch_string(&mut buf, "fuzz-q").unwrap(); // query_id
    if rev >= 54032 {
        buf.push(0u8); // query_kind = 0 (skip ClientInfo body)
    }
    write_ch_string(&mut buf, "").unwrap(); // empty settings terminator
    if rev >= 54441 {
        write_ch_string(&mut buf, "").unwrap(); // interserver_secret
    }
    write_varint(&mut buf, 2).unwrap(); // stage = Complete
    write_varint(&mut buf, u64::from(compression)).unwrap();
    write_ch_string(&mut buf, sql).unwrap();
    if rev >= 54459 {
        write_ch_string(&mut buf, "").unwrap(); // empty parameters terminator
    }
    // Empty external tables terminator block (Client::Data)
    write_varint(&mut buf, 2).unwrap();
    if rev >= 50264 {
        write_ch_string(&mut buf, "").unwrap(); // temp table name
    }
    let mut empty_blk = Vec::new();
    if rev >= 51903 {
        write_varint(&mut empty_blk, 0).unwrap(); // empty BlockInfo terminator
    }
    write_varint(&mut empty_blk, 0).unwrap(); // 0 cols
    write_varint(&mut empty_blk, 0).unwrap(); // 0 rows
    if compression {
        buf.extend_from_slice(&encode_clickhouse_lz4_frame(&empty_blk));
    } else {
        buf.extend_from_slice(&empty_blk);
    }
    buf
}

fn read_server_hello<R: Read>(r: &mut R) -> std::io::Result<u64> {
    let pkt = read_varint(r)?;
    assert_eq!(pkt, 0, "expected Server::Hello (0), got {pkt}");
    let _name = read_ch_string(r, 4096)?;
    let _maj = read_varint(r)?;
    let _min = read_varint(r)?;
    let rev = read_varint(r)?;
    if rev >= 54058 {
        let _tz = read_ch_string(r, 4096)?;
    }
    if rev >= 54372 {
        let _disp = read_ch_string(r, 4096)?;
    }
    if rev >= 54401 {
        let _patch = read_varint(r)?;
    }
    Ok(rev)
}

/// Verify server is completely healthy by executing a full Native TCP handshake + `SELECT 1`
/// and receiving `Server::Data` + `Server::EndOfStream`.
fn assert_server_healthy_select_1(addr: SocketAddr, label: &str) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .unwrap_or_else(|e| panic!("health check connect failed ({label}): {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let rev = SERVER_TCP_PROTOCOL_VERSION;
    let hello = build_client_hello(rev, "default", "default", "");
    stream.write_all(&hello).unwrap();
    stream.flush().unwrap();

    let negotiated = read_server_hello(&mut stream).expect("health check Server::Hello");
    if negotiated >= 54458 {
        let mut add = Vec::new();
        write_ch_string(&mut add, "").unwrap();
        stream.write_all(&add).unwrap();
        stream.flush().unwrap();
    }

    let q = build_client_query_packet(negotiated, "SELECT 1", false);
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();

    // Drain packets until Server::EndOfStream (5)
    let mut saw_data = false;
    let mut saw_eos = false;
    for _ in 0..32 {
        let pkt = read_varint(&mut stream).expect("health check read packet");
        match pkt {
            1 => {
                // Server::Data (uncompressed)
                if negotiated >= 50264 {
                    let _tbl = read_ch_string(&mut stream, 256).unwrap();
                }
                if negotiated >= 51903 {
                    loop {
                        let f = read_varint(&mut stream).unwrap();
                        match f {
                            0 => break,
                            1 => {
                                let mut b = [0u8; 1];
                                stream.read_exact(&mut b).unwrap();
                            }
                            2 => {
                                let mut b = [0u8; 4];
                                stream.read_exact(&mut b).unwrap();
                            }
                            other => panic!("unexpected BlockInfo field {other}"),
                        }
                    }
                }
                let ncols = read_varint(&mut stream).unwrap();
                let nrows = read_varint(&mut stream).unwrap();
                for _ in 0..ncols {
                    let _cname = read_ch_string(&mut stream, 256).unwrap();
                    let _ctype = read_ch_string(&mut stream, 256).unwrap();
                    if negotiated >= 54454 {
                        let mut b = [0u8; 1];
                        stream.read_exact(&mut b).unwrap();
                    }
                    if nrows > 0 {
                        // Int64 = 8 bytes * nrows
                        let mut data = vec![0u8; (nrows as usize) * 8];
                        stream.read_exact(&mut data).unwrap();
                        let val = i64::from_le_bytes(data[0..8].try_into().unwrap());
                        assert_eq!(val, 1, "SELECT 1 returned {val}");
                        saw_data = true;
                    }
                }
            }
            3 => {
                // Server::Progress
                let _r = read_varint(&mut stream).unwrap();
                let _b = read_varint(&mut stream).unwrap();
                if negotiated >= 51554 {
                    let _tr = read_varint(&mut stream).unwrap();
                }
                if negotiated >= 54420 {
                    let _wr = read_varint(&mut stream).unwrap();
                    let _wb = read_varint(&mut stream).unwrap();
                }
                if negotiated >= 54460 {
                    let _el = read_varint(&mut stream).unwrap();
                }
            }
            6 => {
                // Server::ProfileInfo
                let _rows = read_varint(&mut stream).unwrap();
                let _blocks = read_varint(&mut stream).unwrap();
                let _bytes = read_varint(&mut stream).unwrap();
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).unwrap();
                let _rbl = read_varint(&mut stream).unwrap();
                stream.read_exact(&mut b).unwrap();
            }
            5 => {
                saw_eos = true;
                break;
            }
            2 => {
                let mut code_b = [0u8; 4];
                stream.read_exact(&mut code_b).unwrap();
                let _name = read_ch_string(&mut stream, 4096).unwrap();
                let msg = read_ch_string(&mut stream, 4096).unwrap();
                panic!("health check SELECT 1 received Server::Exception: {msg}");
            }
            other => panic!("unexpected packet {other} during health check SELECT 1"),
        }
    }
    assert!(saw_data && saw_eos, "SELECT 1 must return data=1 and EndOfStream");
}

fn wait_for_zero_active_conns(handle: &ClickHouseTcpHandle, wave_label: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while handle.active_connections() > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        handle.panic_count(),
        0,
        "ClickHouse TCP server-thread panic detected after {wave_label}: panic_count={}",
        handle.panic_count()
    );
    assert_eq!(
        handle.active_connections(),
        0,
        "leaked ClickHouse TCP connection slots after {wave_label}: active={}",
        handle.active_connections()
    );
}

#[cfg(target_os = "linux")]
fn current_rss_bytes() -> Option<usize> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: usize = statm.split_whitespace().nth(1)?.parse().ok()?;
    // Linux page size is 4096 bytes on x86_64/arm64 standard kernels; read via /proc/self/status VmRSS for exact KiB.
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(kb_str) = rest.split_whitespace().next()
                && let Ok(kb) = kb_str.parse::<usize>()
            {
                return Some(kb * 1024);
            }
        }
    }
    Some(resident_pages * 4096)
}

#[cfg(not(target_os = "linux"))]
fn current_rss_bytes() -> Option<usize> {
    None
}

fn send_raw_bytes_and_close(addr: SocketAddr, payload: &[u8]) {
    if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        let _ = s.set_write_timeout(Some(Duration::from_millis(300)));
        let _ = s.set_read_timeout(Some(Duration::from_millis(150)));
        let _ = s.write_all(payload);
        let _ = s.flush();
        let _ = s.shutdown(Shutdown::Write);
        let mut sink = [0u8; 512];
        let _ = s.read(&mut sink);
        let _ = s.shutdown(Shutdown::Both);
    }
}

// ============================================================================
// Test 1: Direct Internal Decoder Fuzzing (4,000+ Hardening Binary Frames)
// ============================================================================

#[test]
fn fuzz_clickhouse_tcp_direct_decoders_4000_frames() {
    let mut rng = DetRng::new(0x5452_414a_4543_5410);
    let mut total_cases = 0usize;

    // 1. LEB128 Varints: 10-byte overflowing, truncated, and mutated (500 cases)
    let bad_varints: &[&[u8]] = &[
        &[],
        &[0x80],
        &[0xff, 0xff],
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02], // > 64 bits
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f], // > 64 bits
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01], // 11 bytes
        &[0xff; 16],
    ];
    for sample in bad_varints {
        let mut c = Cursor::new(*sample);
        assert!(read_varint(&mut c).is_err(), "bad varint must fail: {sample:?}");
        total_cases += 1;
    }
    // u64::MAX valid 10-byte varint must succeed cleanly
    let mut max_v = Vec::new();
    write_varint(&mut max_v, u64::MAX).unwrap();
    assert_eq!(read_varint(&mut Cursor::new(&max_v)).unwrap(), u64::MAX);
    for _ in 0..500 {
        let len = rng.gen_range(16);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = read_varint(&mut Cursor::new(&buf));
        total_cases += 1;
    }

    // 2. Huge length prefixes (u64::MAX, multi-MB truncated) & invalid UTF-8 strings (500 cases)
    for huge_len in [
        u64::MAX,
        u64::MAX / 2,
        1u64 << 40,
        (16 * 1024 * 1024 + 1) as u64,
        (64 * 1024 * 1024) as u64,
    ] {
        let mut buf = Vec::new();
        write_varint(&mut buf, huge_len).unwrap();
        buf.extend_from_slice(b"tiny");
        assert!(read_ch_bytes(&mut Cursor::new(&buf), 16 * 1024 * 1024).is_err());
        assert!(read_ch_string(&mut Cursor::new(&buf), 16 * 1024 * 1024).is_err());
        total_cases += 2;
    }
    // Truncated 10 MiB claim within cap: must NOT OOM and must fail immediately with EOF!
    {
        let mut buf = Vec::new();
        write_varint(&mut buf, 10 * 1024 * 1024).unwrap();
        buf.extend_from_slice(b"short");
        let err = read_ch_bytes(&mut Cursor::new(&buf), 16 * 1024 * 1024).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        total_cases += 1;
    }
    // Invalid UTF-8 byte sequences
    let invalid_utf8: &[&[u8]] = &[
        &[0xff],
        &[0xfe, 0xff],
        &[0xc0, 0xaf],                   // overlong '/'
        &[0xed, 0xa0, 0x80],             // UTF-16 surrogate
        &[0xe2, 0x82],                   // truncated 3-byte char
        &[0xf0, 0x90, 0x80],             // truncated 4-byte char
        b"valid_prefix\xffinvalid_tail",
    ];
    for seq in invalid_utf8 {
        let mut buf = Vec::new();
        write_ch_bytes(&mut buf, seq).unwrap();
        assert!(read_ch_string(&mut Cursor::new(&buf), 4096).is_err());
        total_cases += 1;
    }
    for _ in 0..480 {
        let len = rng.gen_range(64);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = read_ch_string(&mut Cursor::new(&buf), 65_536);
        total_cases += 1;
    }

    // 3. ChType::parse: deep nested types (depth 17..200), FixedString(0)/huge, random mutations (600 cases)
    for depth in [17usize, 18, 32, 64, 128, 200] {
        let deep_arr = format!("{}String{}", "Array(".repeat(depth), ")".repeat(depth));
        assert!(
            ChType::parse(&deep_arr).is_err(),
            "depth {depth} Array must be rejected (limit {MAX_TYPE_NESTING_DEPTH})"
        );
        let deep_null = format!("{}Int64{}", "Nullable(".repeat(depth), ")".repeat(depth));
        assert!(ChType::parse(&deep_null).is_err());
        let deep_map = format!(
            "{}String{}",
            "Map(String, ".repeat(depth),
            ")".repeat(depth)
        );
        assert!(ChType::parse(&deep_map).is_err());
        total_cases += 3;
    }
    for bad_fixed in [
        "FixedString(0)",
        "FixedString(-1)",
        "FixedString(65537)",
        "FixedString(9999999)",
        "FixedString(18446744073709551615)",
        "FixedString(abc)",
        "FixedString()",
    ] {
        assert!(
            ChType::parse(bad_fixed).is_err(),
            "bad FixedString '{bad_fixed}' must be rejected (max {MAX_FIXED_STRING_BYTES})"
        );
        total_cases += 1;
    }
    let type_seeds = [
        "Array(Nullable(LowCardinality(String)))",
        "Map(String, Array(Tuple(Int64, Float64)))",
        "Enum8('a' = 1, 'b' = -128)",
        "Enum16('x' = 32767)",
        "Decimal(38, 12)",
        "DateTime64(9, 'UTC')",
        "FixedString(16)",
    ];
    for i in 0..570 {
        let seed = type_seeds[i % type_seeds.len()].as_bytes();
        let mutated = rng.mutate_bytes(seed);
        let s = String::from_utf8_lossy(&mutated);
        let _ = ChType::parse(&s);
        total_cases += 1;
    }

    // 4. LZ4 + CityHash128 compressed frame fuzzing (700 cases)
    let sample_payload = b"ClickHouse compressed payload with repeated repeated repeated tokens 1234567890!";
    let valid_frame = encode_clickhouse_lz4_frame(sample_payload);
    assert_eq!(
        decode_clickhouse_lz4_frame(&valid_frame, 1024 * 1024).unwrap(),
        sample_payload
    );
    // Flip every single bit position in CityHash128 (bytes 0..16) -> MUST reject!
    for byte_idx in 0..16 {
        let mut flipped = valid_frame.clone();
        flipped[byte_idx] ^= 0x01;
        assert!(
            decode_clickhouse_lz4_frame(&flipped, 1024 * 1024).is_err(),
            "flipped CityHash128 byte {byte_idx} must fail"
        );
        total_cases += 1;
    }
    // Valid CityHash128 over bogus headers & oversized compressed payload / corrupted LZ4 streams
    let crafted_bodies: Vec<Vec<u8>> = vec![
        // comp_size < 9
        vec![0x82, 5, 0, 0, 0, 10, 0, 0, 0],
        // huge comp_size = u32::MAX (must fail cap, zero OOM!)
        vec![0x82, 0xff, 0xff, 0xff, 0xff, 10, 0, 0, 0],
        // bogus uncompressed_size = u32::MAX (must fail cap, zero OOM!)
        vec![0x82, 12, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00],
        // bogus uncompressed_size > max_bytes (256 KiB cap)
        vec![0x82, 12, 0, 0, 0, 0x00, 0x00, 0x10, 0x00, 0x10, b'a', 0x00],
        // unknown compression method 0x99
        vec![0x99, 10, 0, 0, 0, 1, 0, 0, 0, b'x'],
        // COMPRESSION_METHOD_NONE with mismatched uncompressed_size
        vec![0x02, 12, 0, 0, 0, 99, 0, 0, 0, b'a', b'b', b'c'],
        // Valid header + checksum but corrupted LZ4 back-reference offset = 0
        vec![0x82, 14, 0, 0, 0, 32, 0, 0, 0, 0x10, b'A', 0x00, 0x00, 0xff],
        // Valid header + checksum but truncated literal length
        vec![0x82, 12, 0, 0, 0, 64, 0, 0, 0, 0xf0, 0xff, 0xff],
    ];
    for body in &crafted_bodies {
        let (h0, h1) = clickhouse_cityhash128(body);
        let mut frame = Vec::with_capacity(16 + body.len());
        frame.extend_from_slice(&h0.to_le_bytes());
        frame.extend_from_slice(&h1.to_le_bytes());
        frame.extend_from_slice(body);
        assert!(decode_clickhouse_lz4_frame(&frame, 256 * 1024).is_err());
        total_cases += 1;
    }
    // 675 mutated & randomly generated compressed frames (both bad and re-signed CityHash128!)
    for i in 0..675 {
        let mut f = if i % 3 == 0 {
            rng.mutate_bytes(&valid_frame)
        } else if i % 3 == 1 {
            // Re-sign random LZ4 body with VALID CityHash128 so we deeply exercise LZ4 decompressor!
            let plen = rng.gen_range(64);
            let mut body = Vec::with_capacity(9 + plen);
            body.push(if rng.gen_range(4) == 0 { 0x02 } else { 0x82 });
            body.extend_from_slice(&((9 + plen) as u32).to_le_bytes());
            let uncomp = (rng.next_u64() % (128 * 1024)) as u32;
            body.extend_from_slice(&uncomp.to_le_bytes());
            let start = body.len();
            body.resize(start + plen, 0);
            rng.fill_bytes(&mut body[start..]);
            let (h0, h1) = clickhouse_cityhash128(&body);
            let mut frame = Vec::with_capacity(16 + body.len());
            frame.extend_from_slice(&h0.to_le_bytes());
            frame.extend_from_slice(&h1.to_le_bytes());
            frame.extend_from_slice(&body);
            frame
        } else {
            let len = rng.gen_range(128);
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            buf
        };
        if i % 7 == 0 && !f.is_empty() {
            let cut = rng.gen_range(f.len());
            f.truncate(cut);
        }
        let _ = decode_clickhouse_lz4_frame(&f, 256 * 1024);
        total_cases += 1;
    }

    // 5. Raw Client::Data block decoder fuzzing (1,200 cases)
    // 5a. Infinite BlockInfo loop (field 1 repeated 40 times without terminator 0)
    {
        let mut blk = Vec::new();
        write_ch_string(&mut blk, "").unwrap(); // temp table
        for _ in 0..40 {
            write_varint(&mut blk, 1).unwrap();
            blk.push(0);
        }
        assert!(
            decode_raw_client_block_for_fuzz(&blk, SERVER_TCP_PROTOCOL_VERSION, false, 1024 * 1024)
                .is_err()
        );
        total_cases += 1;
    }
    // 5b. Huge Array / Map offsets (`u64::MAX`, `MAX_ELEMENTS_PER_BLOCK + 1`) & non-monotonic offsets
    for col_type in ["Array(String)", "Map(String, String)"] {
        for bad_offsets in [
            vec![u64::MAX],
            vec![(MAX_ELEMENTS_PER_BLOCK as u64) + 1],
            vec![5u64, 2u64], // non-monotonic!
        ] {
            let mut blk = Vec::new();
            write_ch_string(&mut blk, "").unwrap(); // temp table
            write_varint(&mut blk, 0).unwrap(); // BlockInfo end
            write_varint(&mut blk, 1).unwrap(); // 1 col
            write_varint(&mut blk, bad_offsets.len() as u64).unwrap(); // n_rows
            write_ch_string(&mut blk, "c").unwrap();
            write_ch_string(&mut blk, col_type).unwrap();
            blk.push(0u8); // has_custom_serialization = false
            for off in &bad_offsets {
                blk.extend_from_slice(&off.to_le_bytes());
            }
            assert!(
                decode_raw_client_block_for_fuzz(
                    &blk,
                    SERVER_TCP_PROTOCOL_VERSION,
                    false,
                    1024 * 1024
                )
                .is_err(),
                "bad offsets {bad_offsets:?} for {col_type} must fail"
            );
            total_cases += 1;
        }
    }
    // 5c. Build a valid 2-column block seed and mutate it 1,190 times (compressed & uncompressed)
    let mut valid_blk_body = Vec::new();
    write_varint(&mut valid_blk_body, 0).unwrap(); // BlockInfo end
    write_varint(&mut valid_blk_body, 2).unwrap(); // 2 cols
    write_varint(&mut valid_blk_body, 2).unwrap(); // 2 rows
    write_ch_string(&mut valid_blk_body, "id").unwrap();
    write_ch_string(&mut valid_blk_body, "UInt64").unwrap();
    valid_blk_body.push(0);
    valid_blk_body.extend_from_slice(&1u64.to_le_bytes());
    valid_blk_body.extend_from_slice(&2u64.to_le_bytes());
    write_ch_string(&mut valid_blk_body, "tags").unwrap();
    write_ch_string(&mut valid_blk_body, "Array(String)").unwrap();
    valid_blk_body.push(0);
    valid_blk_body.extend_from_slice(&1u64.to_le_bytes());
    valid_blk_body.extend_from_slice(&2u64.to_le_bytes());
    write_ch_string(&mut valid_blk_body, "a").unwrap();
    write_ch_string(&mut valid_blk_body, "b").unwrap();

    let mut valid_uncomp_pkt = Vec::new();
    write_ch_string(&mut valid_uncomp_pkt, "").unwrap();
    valid_uncomp_pkt.extend_from_slice(&valid_blk_body);
    assert_eq!(
        decode_raw_client_block_for_fuzz(
            &valid_uncomp_pkt,
            SERVER_TCP_PROTOCOL_VERSION,
            false,
            1024 * 1024
        )
        .unwrap(),
        (2, 2)
    );

    let mut valid_comp_pkt = Vec::new();
    write_ch_string(&mut valid_comp_pkt, "").unwrap();
    valid_comp_pkt.extend_from_slice(&encode_clickhouse_lz4_frame(&valid_blk_body));
    assert_eq!(
        decode_raw_client_block_for_fuzz(
            &valid_comp_pkt,
            SERVER_TCP_PROTOCOL_VERSION,
            true,
            1024 * 1024
        )
        .unwrap(),
        (2, 2)
    );

    for i in 0..1190 {
        let compressed = (i & 1) == 1;
        let rev = if i % 5 == 0 {
            54405
        } else {
            SERVER_TCP_PROTOCOL_VERSION
        };
        let payload = if i % 4 == 0 {
            let len = rng.gen_range(96);
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            b
        } else if compressed {
            let mut_body = rng.mutate_bytes(&valid_blk_body);
            let mut p = Vec::new();
            write_ch_string(&mut p, "").unwrap();
            p.extend_from_slice(&encode_clickhouse_lz4_frame(&mut_body));
            p
        } else {
            rng.mutate_bytes(&valid_uncomp_pkt)
        };
        let _ = decode_raw_client_block_for_fuzz(&payload, rev, compressed, 256 * 1024);
        total_cases += 1;
    }

    // 6. Non-ASCII ISO-like date strings (500 cases)
    let iso_adversarial = [
        "éé-éé-ééTéé:éé:ééééé",
        "😀😀😀😀-01-01T00:00:00Z",
        "2026-01-01T00:00:00😀",
        "2026-é1-01T00:00:00",
        "2026-01-01T00:00:é0",
        "2026-01-01 00:00:00.9999999999999999999",
        "9999-12-31T23:59:59.999999999Z",
        "-999-01-01T00:00:00",
        "0000-00-00T99:99:99",
        "2026-13-45T24:61:62",
        "日本語のタイムスタンプ2026-01-01",
    ];
    for s in iso_adversarial {
        let _ = parse_iso8601_timestamp_ns(s);
        total_cases += 1;
    }
    for _ in 0..490 {
        let len = rng.gen_range(40);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let s = String::from_utf8_lossy(&raw);
        let _ = parse_iso8601_timestamp_ns(&s);
        total_cases += 1;
    }

    // 7. Parameter substitution deep nesting & fuzzing (100 cases)
    {
        let mut params = BTreeMap::new();
        params.insert("x".into(), "[1,2]".into());
        let deep_param_ty = format!("{}Int64{}", "Array(".repeat(40), ")".repeat(40));
        let sql = format!("SELECT {{x:{deep_param_ty}}}");
        assert!(
            substitute_clickhouse_params(&sql, &params).is_err(),
            "deeply nested param type must fail cleanly without stack overflow"
        );
        total_cases += 1;
    }
    for _ in 0..99 {
        let len = rng.gen_range(80);
        let mut raw = vec![0u8; len];
        rng.fill_bytes(&mut raw);
        let sql = String::from_utf8_lossy(&raw);
        let mut params = BTreeMap::new();
        params.insert("a".into(), "'val''1'".into());
        let _ = substitute_clickhouse_params(&sql, &params);
        total_cases += 1;
    }

    assert!(
        total_cases >= 4000,
        "expected >= 4000 direct decoder fuzz cases, ran {total_cases}"
    );
}

// ============================================================================
// Test 2: Live ClickHouseTcpServer Hardening Binary Fuzzing (1,500+ Frames)
// ============================================================================

#[test]
fn fuzz_clickhouse_tcp_live_server_1500_frames_zero_panics_zero_leaks() {
    let tdb = TempDb::open("live_fuzz");
    tdb.db
        .query("CREATE TABLE fuzz_events (id UInt64, name String, tags Array(String)) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    let mut cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
    cfg.max_connections = 64;
    cfg.handshake_timeout = Duration::from_secs(2);
    cfg.read_timeout = Duration::from_secs(2);
    cfg.write_timeout = Duration::from_secs(2);
    cfg.idle_timeout = Duration::from_secs(3);
    cfg.max_packet_bytes = 2 * 1024 * 1024;
    cfg.max_query_decoded_bytes = 2 * 1024 * 1024;

    let handle = spawn_clickhouse_tcp_server_with_config(tdb.db.clone(), cfg)
        .expect("spawn ClickHouse TCP server");
    let addr = handle.addr();

    let mut rng = DetRng::new(0xf00d_cafe_2026_0010);
    let mut live_frames_sent = 0usize;

    // Baseline health check
    assert_server_healthy_select_1(addr, "baseline");
    wait_for_zero_active_conns(&handle, "baseline");

    // ------------------------------------------------------------------------
    // Wave 1: Pre-login & Handshake Chaos (450 live TCP frames)
    // - Random packet types 0..=255 as first byte
    // - 10-byte overflowing LEB128 varints
    // - Huge length prefixes (u64::MAX) in Client::Hello
    // - Invalid UTF-8 bytes in client_name / database / user / password / quota_key
    // - Random truncated handshake streams
    // ------------------------------------------------------------------------
    // 1a. All packet types 0..=255
    for pkt_type in 0u8..=255u8 {
        let mut frame = vec![pkt_type];
        if pkt_type == 0 {
            // Invalid UTF-8 inside Hello client_name
            write_ch_bytes(&mut frame, &[0xff, 0xfe, 0xc0, 0xaf]).unwrap();
        } else {
            let tail_len = rng.gen_range(24);
            let start = frame.len();
            frame.resize(start + tail_len, 0);
            rng.fill_bytes(&mut frame[start..]);
        }
        send_raw_bytes_and_close(addr, &frame);
        live_frames_sent += 1;
    }
    // 1b. Crafted handshake bombs + 190 mutated Hello streams
    let valid_hello = build_client_hello(SERVER_TCP_PROTOCOL_VERSION, "default", "default", "");
    let handshake_bombs: Vec<Vec<u8>> = vec![
        // 10-byte overflowing varint
        vec![0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
        // 11-byte varint
        vec![0xff; 11],
        // Client::Hello with huge u64::MAX client_name length
        {
            let mut b = vec![0u8];
            write_varint(&mut b, u64::MAX).unwrap();
            b.extend_from_slice(b"abc");
            b
        },
        // Client::Hello with invalid UTF-8 in database / user / password
        {
            let mut b = vec![0u8];
            write_ch_string(&mut b, "cli").unwrap();
            write_varint(&mut b, 24).unwrap();
            write_varint(&mut b, 8).unwrap();
            write_varint(&mut b, SERVER_TCP_PROTOCOL_VERSION).unwrap();
            write_ch_bytes(&mut b, &[0xed, 0xa0, 0x80]).unwrap();
            b
        },
        // Valid Hello followed by invalid UTF-8 Addendum quota_key
        {
            let mut b = valid_hello.clone();
            write_ch_bytes(&mut b, &[0xff, 0xff]).unwrap();
            b
        },
    ];
    for bomb in &handshake_bombs {
        send_raw_bytes_and_close(addr, bomb);
        live_frames_sent += 1;
    }
    for _ in 0..190 {
        let mut_frame = rng.mutate_bytes(&valid_hello);
        send_raw_bytes_and_close(addr, &mut_frame);
        live_frames_sent += 1;
    }

    wait_for_zero_active_conns(&handle, "wave-1-handshake");
    assert_server_healthy_select_1(addr, "wave-1-handshake");
    wait_for_zero_active_conns(&handle, "wave-1-post-health");

    // ------------------------------------------------------------------------
    // Wave 2: Authenticated Session & Query Packet Chaos (400 live TCP frames)
    // - Reuse authenticated connections to blast random packet types, corrupted
    //   Client::Query packets, invalid UTF-8 SQL, huge TablesStatusRequest counts,
    //   unexpected Client::Data outside INSERT, etc.
    // ------------------------------------------------------------------------
    let rev = SERVER_TCP_PROTOCOL_VERSION;
    let mut prefix = build_client_hello(rev, "default", "default", "");
    write_ch_string(&mut prefix, "").unwrap(); // Addendum quota_key

    let post_hello_bombs: Vec<Vec<u8>> = vec![
        // Huge TablesStatusRequest count = u64::MAX
        {
            let mut b = prefix.clone();
            write_varint(&mut b, 5).unwrap(); // Client::TablesStatusRequest
            write_varint(&mut b, u64::MAX).unwrap();
            b
        },
        // Unexpected Client::Data outside INSERT
        {
            let mut b = prefix.clone();
            write_varint(&mut b, 2).unwrap();
            write_ch_string(&mut b, "").unwrap();
            b
        },
        // Client::Query with invalid UTF-8 SQL
        {
            let mut b = prefix.clone();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "q1").unwrap();
            b.push(0); // query_kind = 0
            write_ch_string(&mut b, "").unwrap(); // settings end
            write_ch_string(&mut b, "").unwrap(); // secret
            write_varint(&mut b, 2).unwrap(); // stage
            write_varint(&mut b, 0).unwrap(); // compression = 0
            write_ch_bytes(&mut b, &[0x53, 0x45, 0x4c, 0xff, 0xfe]).unwrap(); // invalid UTF-8 SQL
            b
        },
        // Client::Query with huge query length prefix (u64::MAX)
        {
            let mut b = prefix.clone();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "q2").unwrap();
            b.push(0);
            write_ch_string(&mut b, "").unwrap();
            write_ch_string(&mut b, "").unwrap();
            write_varint(&mut b, 2).unwrap();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, u64::MAX).unwrap();
            b
        },
        // Non-ASCII ISO-like date string inside SQL
        {
            let mut b = prefix.clone();
            b.extend_from_slice(&build_client_query_packet(
                rev,
                "SELECT 'éé-éé-ééTéé:éé:ééééé' AS start_time",
                false,
            ));
            b
        },
    ];
    for bomb in &post_hello_bombs {
        send_raw_bytes_and_close(addr, bomb);
        live_frames_sent += 1;
    }
    let valid_q = build_client_query_packet(rev, "SELECT 1", false);
    for i in 0..395 {
        let mut payload = prefix.clone();
        if i % 3 == 0 {
            // Random packet type 0..=255 + random bytes
            payload.push((i % 256) as u8);
            let extra = rng.gen_range(40);
            let start = payload.len();
            payload.resize(start + extra, 0);
            rng.fill_bytes(&mut payload[start..]);
        } else {
            payload.extend_from_slice(&rng.mutate_bytes(&valid_q));
        }
        send_raw_bytes_and_close(addr, &payload);
        live_frames_sent += 1;
    }

    wait_for_zero_active_conns(&handle, "wave-2-post-hello");
    assert_server_healthy_select_1(addr, "wave-2-post-hello");
    wait_for_zero_active_conns(&handle, "wave-2-post-health");

    // ------------------------------------------------------------------------
    // Wave 3: Streaming INSERT Binary Block Fuzzing (450 live TCP frames,
    // both uncompressed AND LZ4 compressed!)
    // - Deep nested Array(Array(...)) depth 17..60
    // - FixedString(0) & FixedString(9999999)
    // - Corrupted LZ4 compressed headers & flipped CityHash128 bytes
    // - Bogus uncompressed_size & huge Array/Map offsets
    // - Invalid UTF-8 column names
    // ------------------------------------------------------------------------
    let insert_uncomp = build_client_query_packet(rev, "INSERT INTO fuzz_events VALUES", false);
    let insert_comp = build_client_query_packet(rev, "INSERT INTO fuzz_events VALUES", true);

    let adversarial_block_bodies: Vec<Vec<u8>> = vec![
        // Deep nested Array depth 25
        {
            let mut b = Vec::new();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "deep").unwrap();
            let ty = format!("{}String{}", "Array(".repeat(25), ")".repeat(25));
            write_ch_string(&mut b, &ty).unwrap();
            b.push(0);
            b
        },
        // FixedString(0)
        {
            let mut b = Vec::new();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "fs0").unwrap();
            write_ch_string(&mut b, "FixedString(0)").unwrap();
            b.push(0);
            b
        },
        // FixedString(9999999)
        {
            let mut b = Vec::new();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "fsbig").unwrap();
            write_ch_string(&mut b, "FixedString(9999999)").unwrap();
            b.push(0);
            b
        },
        // Invalid UTF-8 column name
        {
            let mut b = Vec::new();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_ch_bytes(&mut b, &[0xff, 0xfe, 0xfd]).unwrap();
            write_ch_string(&mut b, "String").unwrap();
            b.push(0);
            b
        },
        // Huge Array offset = u64::MAX
        {
            let mut b = Vec::new();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "tags").unwrap();
            write_ch_string(&mut b, "Array(String)").unwrap();
            b.push(0);
            b.extend_from_slice(&u64::MAX.to_le_bytes());
            b
        },
        // Huge Map offset = u64::MAX
        {
            let mut b = Vec::new();
            write_varint(&mut b, 0).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_varint(&mut b, 1).unwrap();
            write_ch_string(&mut b, "attrs").unwrap();
            write_ch_string(&mut b, "Map(String, String)").unwrap();
            b.push(0);
            b.extend_from_slice(&u64::MAX.to_le_bytes());
            b
        },
        // Infinite BlockInfo loop
        {
            let mut b = Vec::new();
            for _ in 0..32 {
                write_varint(&mut b, 1).unwrap();
                b.push(0);
            }
            b
        },
    ];

    for (idx, body) in adversarial_block_bodies.iter().enumerate() {
        for compressed in [false, true] {
            let mut payload = prefix.clone();
            payload.extend_from_slice(if compressed {
                &insert_comp
            } else {
                &insert_uncomp
            });
            write_varint(&mut payload, 2).unwrap(); // Client::Data
            write_ch_string(&mut payload, "").unwrap();
            if compressed {
                let mut frame = encode_clickhouse_lz4_frame(body);
                if idx % 2 == 1 {
                    frame[0] ^= 0x80; // flip CityHash128 byte on alternating frames
                }
                payload.extend_from_slice(&frame);
            } else {
                payload.extend_from_slice(body);
            }
            send_raw_bytes_and_close(addr, &payload);
            live_frames_sent += 1;
        }
    }

    for i in 0..436 {
        let compressed = (i & 1) == 1;
        let mut payload = prefix.clone();
        payload.extend_from_slice(if compressed {
            &insert_comp
        } else {
            &insert_uncomp
        });
        write_varint(&mut payload, 2).unwrap(); // Client::Data
        write_ch_string(&mut payload, "").unwrap();
        let seed_body = &adversarial_block_bodies[i % adversarial_block_bodies.len()];
        let mutated_body = rng.mutate_bytes(seed_body);
        if compressed {
            let mut frame = encode_clickhouse_lz4_frame(&mutated_body);
            if i % 3 == 0 {
                frame = rng.mutate_bytes(&frame);
            }
            payload.extend_from_slice(&frame);
        } else {
            payload.extend_from_slice(&mutated_body);
        }
        send_raw_bytes_and_close(addr, &payload);
        live_frames_sent += 1;
    }

    wait_for_zero_active_conns(&handle, "wave-3-insert-blocks");
    assert_server_healthy_select_1(addr, "wave-3-insert-blocks");
    wait_for_zero_active_conns(&handle, "wave-3-post-health");

    // ------------------------------------------------------------------------
    // Wave 4: Rapid Concurrent Connect / Reset Storm (250 frames across 8 threads)
    // ------------------------------------------------------------------------
    let mut workers = Vec::new();
    for tid in 0..8usize {
        let seed = 0x1000_0000u64 + (tid as u64) * 9973;
        workers.push(thread::spawn(move || {
            let mut trng = DetRng::new(seed);
            let mut sent = 0usize;
            for j in 0..32usize {
                if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                    let _ = s.set_nodelay(true);
                    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
                    if j % 4 != 0 {
                        let n = 1 + trng.gen_range(48);
                        let mut junk = vec![0u8; n];
                        trng.fill_bytes(&mut junk);
                        let _ = s.write_all(&junk);
                    }
                    // Abrupt close / reset without reading response
                    let _ = s.shutdown(Shutdown::Both);
                    sent += 1;
                }
            }
            sent
        }));
    }
    for w in workers {
        live_frames_sent += w.join().expect("storm worker thread panicked");
    }

    assert!(
        live_frames_sent >= 1500,
        "expected >= 1500 live TCP fuzz frames, sent {live_frames_sent}"
    );
    // Allow OS listen backlog (somaxconn) to finish draining storm sockets into accept()
    thread::sleep(Duration::from_millis(50));
    wait_for_zero_active_conns(&handle, "wave-4-connect-reset-storm");
    assert_server_healthy_select_1(addr, "wave-4-connect-reset-storm");
    wait_for_zero_active_conns(&handle, "wave-4-post-health");
    handle.stop();

    // ------------------------------------------------------------------------
    // Wave 5: Production Default Caps (64 MiB max_packet_bytes / max_query_decoded_bytes,
    // default max_connections = 256) Concurrent Large-Length-Prefix Memory Bound Check
    // ------------------------------------------------------------------------
    let prod_cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
    let prod_max_conns = prod_cfg.max_connections;
    let prod_handle = spawn_clickhouse_tcp_server_with_config(tdb.db.clone(), prod_cfg)
        .expect("spawn production-cap ClickHouse TCP server");
    let prod_addr = prod_handle.addr();
    assert_server_healthy_select_1(prod_addr, "wave-5-prod-baseline");
    wait_for_zero_active_conns(&prod_handle, "wave-5-prod-baseline");

    let rss_before = current_rss_bytes();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(prod_max_conns));
    let mut prod_workers = Vec::with_capacity(prod_max_conns);
    for idx in 0..prod_max_conns {
        let b = barrier.clone();
        let hello = valid_hello.clone();
        prod_workers.push(thread::spawn(move || {
            let mut frame = Vec::new();
            match idx % 4 {
                0 => {
                    // Client::Hello with 64 MiB length prefix and only 16 bytes of payload
                    frame.push(0u8);
                    write_varint(&mut frame, 64 * 1024 * 1024).unwrap();
                    frame.extend_from_slice(&[b'A'; 16]);
                }
                1 => {
                    // Client::Hello with u64::MAX length prefix
                    frame.push(0u8);
                    write_varint(&mut frame, u64::MAX).unwrap();
                    frame.extend_from_slice(&[b'B'; 16]);
                }
                _ => {
                    // Valid Hello + Client::Query with a SQL string length prefix of 63 MiB
                    // (under the 64 MiB cap, truncated) or 64 MiB + 1 (over the cap)
                    frame.extend_from_slice(&hello);
                    write_ch_string(&mut frame, "").unwrap(); // Addendum quota_key (rev >= REV_ADDENDUM), as wave 2 does
                    frame.push(1u8); // CLIENT_QUERY
                    write_ch_string(&mut frame, "q-big").unwrap();
                    frame.push(0u8); // client_info kind = 0
                    write_varint(&mut frame, 0).unwrap(); // empty settings
                    write_ch_string(&mut frame, "").unwrap(); // interserver secret
                    write_varint(&mut frame, 2).unwrap(); // stage = Complete
                    write_varint(&mut frame, 0).unwrap(); // compression = 0
                    let sql_len: u64 = if idx % 4 == 2 {
                        63 * 1024 * 1024
                    } else {
                        64 * 1024 * 1024 + 1
                    };
                    write_varint(&mut frame, sql_len).unwrap(); // 63 MiB (under cap, truncated) or 64 MiB + 1 (over cap)
                    frame.extend_from_slice(b"SELECT 1");
                }
            }
            b.wait();
            send_raw_bytes_and_close(prod_addr, &frame);
        }));
    }
    for w in prod_workers {
        w.join().expect("prod-cap worker panicked");
    }
    wait_for_zero_active_conns(&prod_handle, "wave-5-prod-64mib-caps");
    assert_server_healthy_select_1(prod_addr, "wave-5-prod-64mib-caps");
    wait_for_zero_active_conns(&prod_handle, "wave-5-prod-post-health");

    if let (Some(before), Some(after)) = (rss_before, current_rss_bytes()) {
        let delta_bytes = after.saturating_sub(before);
        // Residual (leak) check only: it runs after every connection has closed, and RSS
        // misses untouched zeroed pages. The bound on heap requested while the connections
        // are held open is tests/e2e_ch_tcp_memory_bound.rs.
        assert!(
            delta_bytes < 128 * 1024 * 1024,
            "production 64 MiB cap wave exceeded RSS growth bound: before={} MiB, after={} MiB, delta={} MiB",
            before / (1024 * 1024),
            after / (1024 * 1024),
            delta_bytes / (1024 * 1024)
        );
    }
    prod_handle.stop();
}

// ============================================================================
// Test 3: Live Protocol Schema-Evolution E2E on Custom Tables (HTTP + TCP :9000)
// ============================================================================

#[test]
fn e2e_v10_custom_table_schema_evolution_http_and_tcp() {
    let tdb = TempDb::open("custom_schema_evo");
    let http_handle = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp_handle =
        spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let http_addr = http_handle.addr.to_string();
    let tcp_port = tcp_handle.addr().port();

    // 1. CREATE TABLE via ClickHouse HTTP
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "CREATE TABLE events (id UInt64, msg String, _version UInt64) ENGINE = ReplacingMergeTree(_version) ORDER BY id",
    );
    assert_eq!(st, 200, "CREATE TABLE failed: {body}");

    // 2. Insert initial row via HTTP (and also verify TCP INSERT below)
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "INSERT INTO events FORMAT JSONEachRow\n{\"id\": 1, \"msg\": \"first\", \"_version\": 1}\n",
    );
    assert_eq!(st, 200, "initial HTTP insert failed: {body}");

    // 3. Live Python clickhouse-driver full schema-evolution workflow over Native TCP `:9000`
    let py = format!(
        r#"
from clickhouse_driver import Client

client = Client(host='127.0.0.1', port={tcp_port}, compression='lz4')

# TCP INSERT initial row before ALTER TABLE
client.execute(
    'INSERT INTO events (id, msg, _version) VALUES',
    [(2, 'second_tcp', 1)]
)

# ALTER TABLE ADD COLUMN region String DEFAULT 'us-east'
client.execute("ALTER TABLE events ADD COLUMN region String DEFAULT 'us-east'")

# TCP INSERT including newly added column `region` (dynamic describe_insert_target reflection!)
client.execute(
    'INSERT INTO events (id, msg, _version, region) VALUES',
    [(3, 'third_tcp', 1, 'ap-south')]
)

# Verify old rows defaulted to 'us-east' and new row has 'ap-south'
rows_pre = client.execute('SELECT id, msg, region FROM events FINAL ORDER BY id')
assert rows_pre == [
    (1, 'first', 'us-east'),
    (2, 'second_tcp', 'us-east'),
    (3, 'third_tcp', 'ap-south'),
], f'unexpected rows_pre: {{rows_pre}}'

# ALTER TABLE RENAME COLUMN region TO aws_region
client.execute('ALTER TABLE events RENAME COLUMN region TO aws_region')

# TCP INSERT using renamed column `aws_region`
client.execute(
    'INSERT INTO events (id, msg, _version, aws_region) VALUES',
    [(4, 'fourth_tcp', 1, 'us-west')]
)

# ALTER TABLE UPDATE aws_region = 'eu-west' WHERE id = 1
client.execute("ALTER TABLE events UPDATE aws_region = 'eu-west' WHERE id = 1")

# Verify old, updated, and new rows via TCP SELECT (with column types!)
rows_final, col_types = client.execute(
    'SELECT id, msg, aws_region FROM events FINAL ORDER BY id',
    with_column_types=True,
)
assert rows_final == [
    (1, 'first', 'eu-west'),
    (2, 'second_tcp', 'us-east'),
    (3, 'third_tcp', 'ap-south'),
    (4, 'fourth_tcp', 'us-west'),
], f'unexpected rows_final: {{rows_final}}'
assert [c[0] for c in col_types] == ['id', 'msg', 'aws_region'], f'bad col_types: {{col_types}}'

# 0-row schema check over TCP
empty_rows, empty_types = client.execute(
    'SELECT id, aws_region FROM events WHERE 1 = 0',
    with_column_types=True,
)
assert empty_rows == []
assert empty_types == [('id', 'UInt64'), ('aws_region', 'String')], f'bad empty_types: {{empty_types}}'
print('CUSTOM_TABLE_TCP_SCHEMA_EVO_OK')
"#
    );

    let ran_py = run_python_clickhouse_driver(&py);
    if !ran_py {
        // Fallback HTTP-only path if neither uv nor clickhouse_driver is installed
        let (st, body) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            "ALTER TABLE events ADD COLUMN region String DEFAULT 'us-east'",
        );
        assert_eq!(st, 200, "ADD COLUMN failed: {body}");
        let (st, body) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            "INSERT INTO events FORMAT JSONEachRow\n{\"id\": 3, \"msg\": \"third_http\", \"_version\": 1, \"region\": \"ap-south\"}\n",
        );
        assert_eq!(st, 200, "insert with region failed: {body}");
        let (st, body) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            "ALTER TABLE events RENAME COLUMN region TO aws_region",
        );
        assert_eq!(st, 200, "RENAME COLUMN failed: {body}");
        let (st, body) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            "ALTER TABLE events UPDATE aws_region = 'eu-west' WHERE id = 1",
        );
        assert_eq!(st, 200, "ALTER TABLE UPDATE failed: {body}");
    }

    // Verify via ClickHouse HTTP FORMAT JSON & FORMAT JSONCompact (including 0-row meta!)
    let (st, json_body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "SELECT id, aws_region FROM events FINAL WHERE id = 1 FORMAT JSON",
    );
    assert_eq!(st, 200, "HTTP FORMAT JSON failed: {json_body}");
    let parsed = json::parse(&json_body).expect("parse FORMAT JSON");
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 1);
    assert_eq!(
        data[0].get("aws_region").and_then(|v| v.as_str()),
        Some("eu-west")
    );

    let (st, empty_compact) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "SELECT id, aws_region FROM events WHERE 1 = 0 FORMAT JSONCompact",
    );
    assert_eq!(st, 200, "HTTP 0-row JSONCompact failed: {empty_compact}");
    let parsed_empty = json::parse(&empty_compact).expect("parse JSONCompact");
    let meta = parsed_empty.get("meta").and_then(|v| v.as_array()).unwrap();
    assert_eq!(meta.len(), 2);
    assert_eq!(meta[0].get("name").and_then(|v| v.as_str()), Some("id"));
    assert_eq!(meta[0].get("type").and_then(|v| v.as_str()), Some("UInt64"));
    assert_eq!(
        meta[1].get("name").and_then(|v| v.as_str()),
        Some("aws_region")
    );
    assert_eq!(meta[1].get("type").and_then(|v| v.as_str()), Some("String"));

    wait_for_zero_active_conns(&tcp_handle, "custom-table-schema-evo");
}

// ============================================================================
// Test 4: Flexible JSON / Dynamic / Undeclared Extra Column Promotion (HTTP + TCP)
// ============================================================================

#[test]
fn e2e_v10_flexible_json_dynamic_and_extra_column_promotion_http_and_tcp() {
    let tdb = TempDb::open("flex_json_dyn");
    let http_handle = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp_handle =
        spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let http_addr = http_handle.addr.to_string();
    let tcp_port = tcp_handle.addr().port();

    // 1. CREATE TABLE with JSON & Dynamic columns
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "CREATE TABLE flex_logs (id UInt64, payload JSON, dyn Dynamic) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "CREATE TABLE flex_logs failed: {body}");

    // 2. Verify 0-row FORMAT JSON & FORMAT JSONCompact emit accurate `JSON` and `Dynamic` meta types!
    for fmt in ["JSON", "JSONCompact"] {
        let (st, resp) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            &format!("SELECT id, payload, dyn FROM flex_logs WHERE 1 = 0 FORMAT {fmt}"),
        );
        assert_eq!(st, 200, "0-row FORMAT {fmt} failed: {resp}");
        let parsed = json::parse(&resp).expect("parse 0-row json");
        let meta = parsed.get("meta").and_then(|v| v.as_array()).unwrap();
        assert_eq!(meta.len(), 3);
        assert_eq!(meta[0].get("type").and_then(|v| v.as_str()), Some("UInt64"));
        assert_eq!(meta[1].get("type").and_then(|v| v.as_str()), Some("JSON"));
        assert_eq!(
            meta[2].get("type").and_then(|v| v.as_str()),
            Some("Dynamic")
        );
    }

    // 3. HTTP INSERT with nested JSON object, Dynamic values, AND undeclared extra column `env`!
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        concat!(
            "INSERT INTO flex_logs FORMAT JSONEachRow\n",
            "{\"id\": 1, \"payload\": {\"model\": \"gpt-4o\", \"meta\": {\"tier\": 1}}, \"dyn\": 42, \"env\": \"prod\"}\n",
            "{\"id\": 2, \"payload\": {\"model\": \"claude\", \"meta\": {\"tier\": 2}}, \"dyn\": \"hello\", \"env\": \"canary\"}\n"
        ),
    );
    assert_eq!(st, 200, "HTTP flexible INSERT failed: {body}");

    // Verify HTTP SELECT returns structured JSON objects AND accurate `meta`
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "SELECT id, payload, dyn, env FROM flex_logs ORDER BY id FORMAT JSON",
    );
    assert_eq!(st, 200, "HTTP SELECT flex_logs failed: {body}");
    let parsed = json::parse(&body).expect("parse flex_logs JSON");
    let meta = parsed.get("meta").and_then(|v| v.as_array()).unwrap();
    assert_eq!(meta[1].get("type").and_then(|v| v.as_str()), Some("JSON"));
    assert_eq!(
        meta[2].get("type").and_then(|v| v.as_str()),
        Some("Dynamic")
    );
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 2);
    assert_eq!(
        data[0]
            .get("payload")
            .and_then(|p| p.get("model"))
            .and_then(|v| v.as_str()),
        Some("gpt-4o")
    );
    assert_eq!(data[0].get("dyn"), Some(&JsonValue::Int(42)));
    assert_eq!(data[0].get("env").and_then(|v| v.as_str()), Some("prod"));
    assert_eq!(data[1].get("env").and_then(|v| v.as_str()), Some("canary"));

    // 4. Promote undeclared extra column `env` via `ALTER TABLE ADD COLUMN`!
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "ALTER TABLE flex_logs ADD COLUMN env String DEFAULT 'staging'",
    );
    assert_eq!(st, 200, "promote extra column failed: {body}");

    // 5. Verify via live Python clickhouse-driver TCP `:9000`:
    //    - JSON & Dynamic serialize cleanly as ClickHouse String on the wire
    //    - Promoted `env` column preserves historical values ('prod', 'canary') AND accepts TCP INSERT!
    let py = format!(
        r#"
import json
from clickhouse_driver import Client

client = Client(host='127.0.0.1', port={tcp_port})

# 0-row TCP query maps JSON / Dynamic cleanly to String on the binary wire
empty_rows, empty_types = client.execute(
    'SELECT id, payload, dyn, env FROM flex_logs WHERE 1 = 0',
    with_column_types=True,
)
assert empty_rows == []
assert empty_types == [
    ('id', 'UInt64'),
    ('payload', 'String'),
    ('dyn', 'String'),
    ('env', 'String'),
], f'unexpected empty_types: {{empty_types}}'

# TCP INSERT with JSON string + Dynamic value + promoted `env` column
client.execute(
    'INSERT INTO flex_logs (id, payload, dyn, env) VALUES',
    [(3, json.dumps({{'model': 'gemini', 'meta': {{'tier': 3}}}}), 'tcp_dyn', 'dev')]
)

# TCP INSERT omitting `env` (should default to 'staging')
client.execute(
    'INSERT INTO flex_logs (id, payload, dyn) VALUES',
    [(4, json.dumps({{'model': 'llama'}}), '99')]
)

rows, col_types = client.execute(
    'SELECT id, payload, dyn, env FROM flex_logs ORDER BY id',
    with_column_types=True,
)
assert [c[1] for c in col_types] == ['UInt64', 'String', 'String', 'String'], f'bad col_types: {{col_types}}'
assert len(rows) == 4, f'expected 4 rows, got {{rows}}'
assert rows[0][0] == 1 and json.loads(rows[0][1])['model'] == 'gpt-4o' and rows[0][2] == '42' and rows[0][3] == 'prod'
assert rows[1][0] == 2 and json.loads(rows[1][1])['model'] == 'claude' and rows[1][2] == 'hello' and rows[1][3] == 'canary'
assert rows[2][0] == 3 and json.loads(rows[2][1])['model'] == 'gemini' and rows[2][2] == 'tcp_dyn' and rows[2][3] == 'dev'
assert rows[3][0] == 4 and json.loads(rows[3][1])['model'] == 'llama' and rows[3][3] == 'staging'
print('FLEX_JSON_DYNAMIC_PROMOTE_TCP_OK')
"#
    );

    let ran_py = run_python_clickhouse_driver(&py);
    if ran_py {
        // Verify row inserted over TCP is stored as structured JSON object when read over HTTP!
        let (st, body) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            "SELECT id, payload, env FROM flex_logs WHERE id = 3 FORMAT JSON",
        );
        assert_eq!(st, 200, "HTTP verify TCP JSON row failed: {body}");
        let parsed = json::parse(&body).unwrap();
        let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
        assert_eq!(data.len(), 1);
        assert_eq!(
            data[0]
                .get("payload")
                .and_then(|p| p.get("model"))
                .and_then(|v| v.as_str()),
            Some("gemini")
        );
        assert_eq!(data[0].get("env").and_then(|v| v.as_str()), Some("dev"));
    }

    wait_for_zero_active_conns(&tcp_handle, "flex-json-dynamic-promote");
}

// ============================================================================
// Test 5: `spans` Built-in Table Extension Columns (HTTP REST + CH HTTP + TCP `:9000`)
// ============================================================================

#[test]
fn e2e_v10_spans_extension_columns_http_and_tcp() {
    let tdb = TempDb::open("spans_ext_proto");
    let http_handle = spawn_server(tdb.db.clone(), "127.0.0.1:0", 4).expect("spawn http");
    let tcp_handle =
        spawn_clickhouse_tcp_server("127.0.0.1:0", tdb.db.clone()).expect("spawn ch tcp");
    let http_addr = http_handle.addr.to_string();
    let tcp_port = tcp_handle.addr().port();

    // 1. Ingest a baseline historical span BEFORE adding the extension column
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/api/v1/spans",
        &[],
        r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","span_id":"1111111111111111","name":"legacy_span","start_ns":1000,"end_ns":2000}"#,
    );
    assert!(st == 200 || st == 201, "baseline span ingest failed ({st}): {body}");

    // 2. ALTER TABLE spans ADD COLUMN prompt_version String DEFAULT 'v1' + prompt_score Float64 DEFAULT 0.5
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "ALTER TABLE spans ADD COLUMN prompt_version String DEFAULT 'v1'",
    );
    assert_eq!(st, 200, "ALTER TABLE spans ADD COLUMN prompt_version failed: {body}");

    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "ALTER TABLE spans ADD COLUMN prompt_score Float64 DEFAULT 0.5",
    );
    assert_eq!(st, 200, "ALTER TABLE spans ADD COLUMN prompt_score failed: {body}");

    // 3. Verify 0-row FORMAT JSON & FORMAT JSONCompact emit accurate `meta` types for added spans columns!
    for fmt in ["JSON", "JSONCompact"] {
        let (st, resp) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            &format!(
                "SELECT span_id, prompt_version, prompt_score FROM spans WHERE 1 = 0 FORMAT {fmt}"
            ),
        );
        assert_eq!(st, 200, "spans 0-row FORMAT {fmt} failed: {resp}");
        let parsed = json::parse(&resp).expect("parse spans 0-row json");
        let meta = parsed.get("meta").and_then(|v| v.as_array()).unwrap();
        assert_eq!(meta.len(), 3);
        assert_eq!(
            meta[1].get("name").and_then(|v| v.as_str()),
            Some("prompt_version")
        );
        assert_eq!(meta[1].get("type").and_then(|v| v.as_str()), Some("String"));
        assert_eq!(
            meta[2].get("name").and_then(|v| v.as_str()),
            Some("prompt_score")
        );
        assert_eq!(
            meta[2].get("type").and_then(|v| v.as_str()),
            Some("Float64")
        );
    }

    // 4. Insert via REST `POST /api/v1/spans` passing declared extension columns at top-level!
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/api/v1/spans",
        &[],
        r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","span_id":"2222222222222222","name":"rest_span","start_ns":3000,"end_ns":4000,"prompt_version":"v2","prompt_score":"0.91"}"#,
    );
    assert!(st == 200 || st == 201, "POST /api/v1/spans with ext cols failed ({st}): {body}");

    // 5. Insert via ClickHouse HTTP `INSERT INTO spans FORMAT JSONEachRow` with extension columns!
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "INSERT INTO spans FORMAT JSONEachRow\n{\"trace_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"span_id\":\"3333333333333333\",\"name\":\"ch_http_span\",\"start_ns\":5000,\"end_ns\":6000,\"prompt_version\":\"v3\",\"prompt_score\":0.88}\n",
    );
    assert_eq!(st, 200, "CH HTTP INSERT INTO spans with ext cols failed: {body}");

    // 6. Insert & query via live Python `clickhouse-driver` over Native TCP `:9000`
    //    AND test `RENAME COLUMN prompt_version TO prompt_rev` across REST + CH HTTP + TCP!
    let py = format!(
        r#"
from clickhouse_driver import Client

client = Client(host='127.0.0.1', port={tcp_port})

# Native TCP INSERT into spans including dynamically added columns!
client.execute(
    'INSERT INTO spans (trace_id, span_id, name, start_ns, end_ns, prompt_version, prompt_score) VALUES',
    [('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '4444444444444444', 'tcp_span', 7000, 8000, 'v4', 0.99)]
)

rows, col_types = client.execute(
    'SELECT name, prompt_version, prompt_score FROM spans ORDER BY start_ns',
    with_column_types=True,
)
assert [c[0] for c in col_types] == ['name', 'prompt_version', 'prompt_score'], f'bad col_types: {{col_types}}'
assert len(rows) == 4, f'expected 4 spans, got {{rows}}'
assert rows[0][0] == 'legacy_span' and rows[0][1] == 'v1' and abs(rows[0][2] - 0.5) < 1e-6, f'row0: {{rows[0]}}'
assert rows[1][0] == 'rest_span' and rows[1][1] == 'v2' and abs(rows[1][2] - 0.91) < 1e-6, f'row1: {{rows[1]}}'
assert rows[2][0] == 'ch_http_span' and rows[2][1] == 'v3' and abs(rows[2][2] - 0.88) < 1e-6, f'row2: {{rows[2]}}'
assert rows[3][0] == 'tcp_span' and rows[3][1] == 'v4' and abs(rows[3][2] - 0.99) < 1e-6, f'row3: {{rows[3]}}'

# RENAME COLUMN prompt_version TO prompt_rev -> TCP INSERT using renamed column maps to stable attr_key!
client.execute('ALTER TABLE spans RENAME COLUMN prompt_version TO prompt_rev')
client.execute(
    'INSERT INTO spans (trace_id, span_id, name, start_ns, end_ns, prompt_rev, prompt_score) VALUES',
    [('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '5555555555555555', 'tcp_renamed_span', 9000, 10000, 'v5', 0.77)]
)
rows_renamed = client.execute(
    'SELECT name, prompt_rev FROM spans ORDER BY start_ns'
)
assert rows_renamed == [
    ('legacy_span', 'v1'),
    ('rest_span', 'v2'),
    ('ch_http_span', 'v3'),
    ('tcp_span', 'v4'),
    ('tcp_renamed_span', 'v5'),
], f'unexpected rows_renamed: {{rows_renamed}}'
print('SPANS_EXT_TCP_OK')
"#
    );

    let ran_py = run_python_clickhouse_driver(&py);
    if !ran_py {
        // Fallback HTTP-only rename if uv/clickhouse_driver absent
        let (st, body) = http_req(
            &http_addr,
            "POST",
            "/",
            &[],
            "ALTER TABLE spans RENAME COLUMN prompt_version TO prompt_rev",
        );
        assert_eq!(st, 200, "RENAME COLUMN on spans failed: {body}");
    }

    // 7. Insert via REST `POST /api/v1/spans` AND ClickHouse HTTP using the RENAMED column `prompt_rev`!
    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/api/v1/spans",
        &[],
        r#"{"trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","span_id":"6666666666666666","name":"rest_renamed_span","start_ns":11000,"end_ns":12000,"prompt_rev":"v6"}"#,
    );
    assert!(st == 200 || st == 201, "REST insert with renamed ext col failed ({st}): {body}");

    let (st, body) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "INSERT INTO spans FORMAT JSONEachRow\n{\"trace_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"span_id\":\"7777777777777777\",\"name\":\"ch_http_renamed_span\",\"start_ns\":13000,\"end_ns\":14000,\"prompt_rev\":\"v7\"}\n",
    );
    assert_eq!(st, 200, "CH HTTP insert with renamed ext col failed: {body}");

    // Verify all rows + renamed `prompt_rev` meta over ClickHouse HTTP FORMAT JSON!
    let (st, resp) = http_req(
        &http_addr,
        "POST",
        "/",
        &[],
        "SELECT name, prompt_rev FROM spans WHERE name IN ('legacy_span', 'rest_renamed_span', 'ch_http_renamed_span') ORDER BY start_ns FORMAT JSON",
    );
    assert_eq!(st, 200, "HTTP verify renamed spans ext failed: {resp}");
    let parsed = json::parse(&resp).unwrap();
    let meta = parsed.get("meta").and_then(|v| v.as_array()).unwrap();
    assert_eq!(meta[1].get("name").and_then(|v| v.as_str()), Some("prompt_rev"));
    assert_eq!(meta[1].get("type").and_then(|v| v.as_str()), Some("String"));
    let data = parsed.get("data").and_then(|v| v.as_array()).unwrap();
    assert_eq!(data.len(), 3);
    assert_eq!(data[0].get("prompt_rev").and_then(|v| v.as_str()), Some("v1"));
    assert_eq!(data[1].get("prompt_rev").and_then(|v| v.as_str()), Some("v6"));
    assert_eq!(data[2].get("prompt_rev").and_then(|v| v.as_str()), Some("v7"));

    wait_for_zero_active_conns(&tcp_handle, "spans-ext-proto");
}
