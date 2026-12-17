//! End-to-End Real-Binary Tests for TrajectDB v1.12.0 Wave 2C:
//! 1. CLI `--help`, Helm-matched flags, invalid-flag & non-loopback security guardrails (`reader` & `coordinator`).
//! 2. Live multi-process **Writer (`trajectdb serve --object-store-primary`) -> Stateless Cold Reader
//!    (`trajectdb reader --object-store ... --nvme-cache-dir ... --manifest-poll-ms 100`) ->
//!    Distributed Coordinator (`trajectdb coordinator --shards ... --reader-endpoints ... --read-routing-policy prefer-readers`)**:
//!    - Ingest BOTH `spans` AND custom tables (`traces`, `end_users`) into Writer + flush.
//!    - Reader serves BOTH `spans` AND `traces`/`end_users` over HTTP AND ClickHouse Native TCP (`:9000` protocol)
//!      with zero local `.tseg`/`.ctseg` segment files, and rejects ALL writes cleanly with HTTP `403`
//!      (and `X-ClickHouse-Exception-Code: 497` on `/`).
//!    - Live background manifest tailing picks up newly flushed `spans` AND `traces` without restarting Reader.
//!    - Coordinator routes `SELECT`s to Reader (incrementing `trajectdb_reader_routed_queries_total`),
//!      routes `X-TrajectDB-Read-Preference: primary` to Writer, serves PGwire (`--pg-bind`),
//!      and seamlessly fails back to Writer when Reader receives POSIX `SIGTERM` (`/readyz` -> `503`,
//!      `trajectdb_component_ready{role="reader"} 0`) with **0 failed requests**!
//! 3. Live ClickHouse HTTP `?database=analytics` & `X-ClickHouse-Database: analytics` -> `SELECT currentDatabase()`
//!    and DB-scoped `CREATE TABLE` / `system.tables` end-to-end through the real `trajectdb` binary!

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use trajectdb::model::ids::SpanId;

// Tests 2 and 3 are Unix-only (`#[cfg(unix)]` below), so the helpers and imports that only they
// use are too. Test 1 runs on every target.
#[cfg(unix)]
use std::collections::{BTreeMap, HashMap};
#[cfg(unix)]
use std::io::{BufReader, BufWriter, Read, Write};
#[cfg(unix)]
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::process::{Child, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use trajectdb::codec::json::{self, JsonValue};
#[cfg(unix)]
use trajectdb::model::ids::TraceId;

const TRAJECTDB_BIN: &str = env!("CARGO_BIN_EXE_trajectdb");

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(unix)]
fn send_sigterm(pid: u32) {
    unsafe {
        let _ = kill(pid as i32, 15);
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v112_w2c_{label}_{}_{}",
            std::process::id(),
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
struct ChildGuard {
    name: &'static str,
    child: Option<Child>,
}

#[cfg(unix)]
impl ChildGuard {
    fn spawn(name: &'static str, mut cmd: Command) -> Self {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {name}: {e}"));
        Self {
            name,
            child: Some(child),
        }
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().expect("child still running").id()
    }

    #[cfg(unix)]
    fn send_sigterm(&self) {
        if let Some(ref c) = self.child {
            send_sigterm(c.id());
        }
    }

    fn wait_exit_within(&mut self, timeout: Duration) -> std::process::ExitStatus {
        let child = self.child.as_mut().expect("child present");
        let deadline = Instant::now() + timeout;
        loop {
            match child.try_wait().expect("try_wait child") {
                Some(status) => {
                    let c = self.child.take().unwrap();
                    let out = c.wait_with_output().ok();
                    if !status.success()
                        && let Some(o) = out
                    {
                        eprintln!(
                            "[{}] exited with {:?}\nstdout:\n{}\nstderr:\n{}",
                            self.name,
                            status,
                            String::from_utf8_lossy(&o.stdout),
                            String::from_utf8_lossy(&o.stderr)
                        );
                    }
                    return status;
                }
                None => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let c = self.child.take().unwrap();
                        let out = c.wait_with_output().ok();
                        let stderr = out
                            .as_ref()
                            .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
                            .unwrap_or_default();
                        panic!(
                            "timed out waiting for {} to exit cleanly; stderr:\n{stderr}",
                            self.name
                        );
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }

    #[cfg(unix)]
    fn sigterm_and_assert_clean_exit(&mut self, timeout: Duration) {
        self.send_sigterm();
        let status = self.wait_exit_within(timeout);
        assert!(
            status.success(),
            "{} expected clean exit code 0 on SIGTERM, got {:?}",
            self.name,
            status
        );
    }
}

#[cfg(unix)]
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

#[cfg(unix)]
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

#[cfg(unix)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

#[cfg(unix)]
fn try_http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<HttpResp, String> {
    let sock: SocketAddr = addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?;
    let mut stream =
        TcpStream::connect_timeout(&sock, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    stream.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| e.to_string())?;
    }
    stream.flush().map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response ({} bytes)", raw.len()))?;
    let hdr_str = String::from_utf8_lossy(&raw[..sep]);
    let mut lines = hdr_str.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status line: {hdr_str}"))?;
    let mut hdr_map = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            hdr_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_bytes = &raw[sep + 4..];
    let decoded_body = if hdr_map
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    Ok(HttpResp {
        status,
        headers: hdr_map,
        body: String::from_utf8_lossy(&decoded_body).to_string(),
    })
}

#[cfg(unix)]
fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let sz_str = std::str::from_utf8(&data[..pos]).map_err(|e| e.to_string())?.trim();
        let sz_hex = sz_str.split(';').next().unwrap_or(sz_str).trim();
        let sz = usize::from_str_radix(sz_hex, 16).map_err(|e| e.to_string())?;
        data = &data[pos + 2..];
        if sz == 0 {
            break;
        }
        if data.len() < sz {
            return Err("truncated chunked body".into());
        }
        out.extend_from_slice(&data[..sz]);
        data = &data[sz..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

#[cfg(unix)]
fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    try_http_req(addr, method, path, headers, body)
        .unwrap_or_else(|e| panic!("HTTP {method} {addr}{path} failed: {e}"))
}

#[cfg(unix)]
fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(30));
    }
    panic!("timed out after {:?} waiting for: {desc}", timeout);
}

#[cfg(unix)]
fn parse_prom_counter(metrics_text: &str, metric_name: &str) -> u64 {
    for line in metrics_text.lines() {
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix(metric_name)
            && rest.starts_with(' ')
            && let Ok(v) = rest.trim().parse::<f64>()
        {
            return v as u64;
        }
    }
    0
}

#[cfg(unix)]
fn query_single_i64(addr: &str, sql: &str, headers: &[(&str, &str)]) -> Result<i64, String> {
    let mut payload = BTreeMap::new();
    payload.insert("query".into(), JsonValue::String(sql.to_string()));
    let body = JsonValue::Object(payload).to_canonical_string();
    let mut hdrs = vec![("Content-Type", "application/json")];
    hdrs.extend_from_slice(headers);
    let resp = try_http_req(addr, "POST", "/api/v1/query", &hdrs, body.as_bytes())?;
    if resp.status != 200 {
        return Err(format!("HTTP {}: {}", resp.status, resp.body));
    }
    let val = json::parse(&resp.body).map_err(|e| format!("bad JSON: {e} body={}", resp.body))?;
    let rows = val
        .get("rows")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("missing rows in {}", resp.body))?;
    let first_row = rows
        .first()
        .ok_or_else(|| format!("empty result in {}", resp.body))?;
    let first = match first_row {
        JsonValue::Array(arr) => arr
            .first()
            .ok_or_else(|| format!("empty row array in {}", resp.body))?,
        JsonValue::Object(map) => map
            .values()
            .next()
            .ok_or_else(|| format!("empty row object in {}", resp.body))?,
        other => other,
    };
    match first {
        JsonValue::Int(i) => Ok(*i),
        JsonValue::Float(f) => Ok(*f as i64),
        JsonValue::String(s) => s
            .parse::<i64>()
            .map_err(|_| format!("non-int string cell '{s}'")),
        other => Err(format!("unexpected cell {other:?}")),
    }
}

#[cfg(unix)]
fn collect_files_with_ext(root: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_files_with_ext(&p, exts, out);
        } else if let Some(ext) = p.extension().and_then(|s| s.to_str())
            && exts.iter().any(|e| e.eq_ignore_ascii_case(ext))
        {
            out.push(p);
        }
    }
}

// ── Minimal Pure-Rust ClickHouse Native TCP Client Helper ────────────────────────────────────────

#[cfg(unix)]
fn write_varint<W: Write>(w: &mut W, mut v: u64) -> std::io::Result<()> {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        w.write_all(&[b])?;
        if v == 0 {
            return Ok(());
        }
    }
}

#[cfg(unix)]
fn read_varint<R: Read>(r: &mut R) -> std::io::Result<u64> {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        out |= u64::from(b[0] & 0x7F) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(out);
        }
        shift += 7;
    }
}

#[cfg(unix)]
fn write_ch_str<W: Write>(w: &mut W, s: &str) -> std::io::Result<()> {
    write_varint(w, s.len() as u64)?;
    w.write_all(s.as_bytes())
}

#[cfg(unix)]
fn read_ch_str<R: Read>(r: &mut R) -> std::io::Result<String> {
    let len = read_varint(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

#[cfg(unix)]
fn ch_tcp_select_rows(addr: SocketAddr, sql: &str) -> Result<Vec<Vec<String>>, (i32, String)> {
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| (-1, format!("connect failed: {e}")))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let mut w = BufWriter::new(stream);

    let client_rev = 54460u64;
    write_varint(&mut w, 0).unwrap(); // Client::Hello
    write_ch_str(&mut w, "trajectdb-e2e-ch").unwrap();
    write_varint(&mut w, 24).unwrap();
    write_varint(&mut w, 8).unwrap();
    write_varint(&mut w, client_rev).unwrap();
    write_ch_str(&mut w, "default").unwrap();
    write_ch_str(&mut w, "default").unwrap();
    write_ch_str(&mut w, "").unwrap();
    w.flush().unwrap();

    let pkt = read_varint(&mut r).unwrap();
    if pkt == 2 {
        return Err(read_ch_exception(&mut r));
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _srv_name = read_ch_str(&mut r).unwrap();
    let _maj = read_varint(&mut r).unwrap();
    let _min = read_varint(&mut r).unwrap();
    let srv_rev = read_varint(&mut r).unwrap();
    let rev = client_rev.min(srv_rev);
    if rev >= 54058 {
        let _tz = read_ch_str(&mut r).unwrap();
    }
    if rev >= 54372 {
        let _dn = read_ch_str(&mut r).unwrap();
    }
    if rev >= 54401 {
        let _patch = read_varint(&mut r).unwrap();
    }
    if rev >= 54458 {
        write_ch_str(&mut w, "").unwrap();
        w.flush().unwrap();
    }

    // Client::Query
    write_varint(&mut w, 1).unwrap();
    write_ch_str(&mut w, "e2e-q1").unwrap();
    if rev >= 54032 {
        w.write_all(&[1u8]).unwrap();
        write_ch_str(&mut w, "default").unwrap();
        write_ch_str(&mut w, "e2e-q1").unwrap();
        write_ch_str(&mut w, "127.0.0.1:0").unwrap();
        if rev >= 54449 {
            w.write_all(&1_700_000_000_000_000u64.to_le_bytes()).unwrap();
        }
        w.write_all(&[1u8]).unwrap();
        write_ch_str(&mut w, "tester").unwrap();
        write_ch_str(&mut w, "localhost").unwrap();
        write_ch_str(&mut w, "e2e").unwrap();
        write_varint(&mut w, 24).unwrap();
        write_varint(&mut w, 8).unwrap();
        write_varint(&mut w, rev).unwrap();
        if rev >= 54060 {
            write_ch_str(&mut w, "").unwrap();
        }
        if rev >= 54448 {
            write_varint(&mut w, 0).unwrap();
        }
        if rev >= 54401 {
            write_varint(&mut w, 0).unwrap();
        }
        if rev >= 54442 {
            w.write_all(&[0u8]).unwrap();
        }
        if rev >= 54453 {
            write_varint(&mut w, 0).unwrap();
            write_varint(&mut w, 0).unwrap();
            write_varint(&mut w, 0).unwrap();
        }
    }
    write_ch_str(&mut w, "").unwrap(); // empty settings
    if rev >= 54441 {
        write_ch_str(&mut w, "").unwrap();
    }
    write_varint(&mut w, 2).unwrap(); // COMPLETE
    write_varint(&mut w, 0).unwrap(); // uncompressed
    write_ch_str(&mut w, sql).unwrap();
    if rev >= 54459 {
        write_ch_str(&mut w, "").unwrap(); // empty params
    }
    // Empty external tables Client::Data block
    write_varint(&mut w, 2).unwrap();
    if rev >= 50264 {
        write_ch_str(&mut w, "").unwrap();
    }
    if rev >= 51903 {
        write_varint(&mut w, 1).unwrap();
        w.write_all(&[0u8]).unwrap();
        write_varint(&mut w, 2).unwrap();
        w.write_all(&(-1i32).to_le_bytes()).unwrap();
        write_varint(&mut w, 0).unwrap();
    }
    write_varint(&mut w, 0).unwrap();
    write_varint(&mut w, 0).unwrap();
    w.flush().unwrap();

    let mut all_rows = Vec::new();
    loop {
        let p = read_varint(&mut r).unwrap();
        match p {
            1 => {
                let blk_rows = read_ch_block_rows(&mut r, rev);
                all_rows.extend(blk_rows);
            }
            2 => return Err(read_ch_exception(&mut r)),
            3 => {
                let _ = read_varint(&mut r).unwrap();
                let _ = read_varint(&mut r).unwrap();
                if rev >= 51554 {
                    let _ = read_varint(&mut r).unwrap();
                }
                if rev >= 54420 {
                    let _ = read_varint(&mut r).unwrap();
                    let _ = read_varint(&mut r).unwrap();
                }
                if rev >= 54460 {
                    let _ = read_varint(&mut r).unwrap();
                }
            }
            5 => break,
            6 => {
                let _ = read_varint(&mut r).unwrap();
                let _ = read_varint(&mut r).unwrap();
                let _ = read_varint(&mut r).unwrap();
                let mut b = [0u8; 1];
                r.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut r).unwrap();
                r.read_exact(&mut b).unwrap();
            }
            14 => {
                let _ = read_ch_block_rows(&mut r, rev);
            }
            other => panic!("unexpected CH server packet {other}"),
        }
    }
    Ok(all_rows)
}

#[cfg(unix)]
fn read_ch_exception<R: Read>(r: &mut R) -> (i32, String) {
    let mut cbuf = [0u8; 4];
    r.read_exact(&mut cbuf).unwrap();
    let code = i32::from_le_bytes(cbuf);
    let _name = read_ch_str(r).unwrap();
    let msg = read_ch_str(r).unwrap();
    let _stack = read_ch_str(r).unwrap();
    let mut nested = [0u8; 1];
    r.read_exact(&mut nested).unwrap();
    if nested[0] != 0 {
        let _ = read_ch_exception(r);
    }
    (code, msg)
}

#[cfg(unix)]
fn read_ch_block_rows<R: Read>(r: &mut R, rev: u64) -> Vec<Vec<String>> {
    if rev >= 50264 {
        let _tbl = read_ch_str(r).unwrap();
    }
    if rev >= 51903 {
        loop {
            let f = read_varint(r).unwrap();
            match f {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    r.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    r.read_exact(&mut b).unwrap();
                }
                _ => panic!("unknown block info field {f}"),
            }
        }
    }
    let n_cols = read_varint(r).unwrap() as usize;
    let n_rows = read_varint(r).unwrap() as usize;
    let mut col_data: Vec<Vec<String>> = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let _name = read_ch_str(r).unwrap();
        let ty = read_ch_str(r).unwrap();
        if rev >= 54454 {
            let mut cs = [0u8; 1];
            r.read_exact(&mut cs).unwrap();
        }
        let vals = if n_rows > 0 {
            decode_ch_col_strings(r, &ty, n_rows)
        } else {
            Vec::new()
        };
        col_data.push(vals);
    }
    let mut rows = Vec::with_capacity(n_rows);
    for r_idx in 0..n_rows {
        let mut row = Vec::with_capacity(n_cols);
        for c in &col_data {
            row.push(c[r_idx].clone());
        }
        rows.push(row);
    }
    rows
}

#[cfg(unix)]
fn decode_ch_col_strings<R: Read>(r: &mut R, ty: &str, n_rows: usize) -> Vec<String> {
    if let Some(inner) = ty.strip_prefix("Nullable(").and_then(|s| s.strip_suffix(')')) {
        let mut nulls = vec![0u8; n_rows];
        r.read_exact(&mut nulls).unwrap();
        let mut vals = decode_ch_col_strings(r, inner, n_rows);
        for (v, &n) in vals.iter_mut().zip(nulls.iter()) {
            if n != 0 {
                *v = "NULL".into();
            }
        }
        return vals;
    }
    let mut out = Vec::with_capacity(n_rows);
    match ty {
        "String" => {
            for _ in 0..n_rows {
                out.push(read_ch_str(r).unwrap());
            }
        }
        "Int64" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                out.push(i64::from_le_bytes(b).to_string());
            }
        }
        "UInt64" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                out.push(u64::from_le_bytes(b).to_string());
            }
        }
        "Float64" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                out.push(format!("{}", f64::from_le_bytes(b)));
            }
        }
        "UInt8" | "Bool" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 1];
                r.read_exact(&mut b).unwrap();
                out.push(b[0].to_string());
            }
        }
        "Int32" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).unwrap();
                out.push(i32::from_le_bytes(b).to_string());
            }
        }
        "UInt32" => {
            for _ in 0..n_rows {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).unwrap();
                out.push(u32::from_le_bytes(b).to_string());
            }
        }
        other => panic!("unsupported CH column type in e2e helper: {other}"),
    }
    out
}

// ── Minimal Pure-Rust PGwire v3.0 SimpleQuery Client Helper ──────────────────────────────────────

#[cfg(unix)]
fn pgwire_simple_query(addr: SocketAddr, sql: &str) -> Vec<Vec<String>> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("pg connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();

    // StartupMessage (v3.0 = 196608)
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0default\0database\0default\0\0");
    let slen = (startup.len() + 4) as u32;
    s.write_all(&slen.to_be_bytes()).unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    // Read until ReadyForQuery ('Z')
    loop {
        let mut tag = [0u8; 1];
        let mut lbuf = [0u8; 4];
        s.read_exact(&mut tag).unwrap();
        s.read_exact(&mut lbuf).unwrap();
        let len = u32::from_be_bytes(lbuf) as usize;
        let mut payload = vec![0u8; len - 4];
        s.read_exact(&mut payload).unwrap();
        if tag[0] == b'Z' {
            break;
        }
        if tag[0] == b'E' {
            panic!("PG startup error: {}", String::from_utf8_lossy(&payload));
        }
    }

    // Send SimpleQuery ('Q')
    let mut q = sql.as_bytes().to_vec();
    q.push(0);
    s.write_all(b"Q").unwrap();
    s.write_all(&((q.len() + 4) as u32).to_be_bytes()).unwrap();
    s.write_all(&q).unwrap();
    s.flush().unwrap();

    let mut rows = Vec::new();
    loop {
        let mut tag = [0u8; 1];
        let mut lbuf = [0u8; 4];
        s.read_exact(&mut tag).unwrap();
        s.read_exact(&mut lbuf).unwrap();
        let len = u32::from_be_bytes(lbuf) as usize;
        let mut payload = vec![0u8; len - 4];
        s.read_exact(&mut payload).unwrap();
        match tag[0] {
            b'D' => {
                let ncols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let clen = i32::from_be_bytes(payload[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if clen < 0 {
                        row.push("NULL".into());
                    } else {
                        let n = clen as usize;
                        row.push(String::from_utf8_lossy(&payload[pos..pos + n]).to_string());
                        pos += n;
                    }
                }
                rows.push(row);
            }
            b'E' => panic!("PG query error: {}", String::from_utf8_lossy(&payload)),
            b'Z' => break,
            _ => {}
        }
    }

    // Terminate ('X')
    let _ = s.write_all(&[b'X', 0, 0, 0, 4]);
    let _ = s.flush();
    rows
}

// ============================================================================
// TEST 1: CLI --help, Helm-Matched Flags, Invalid Flag & Non-Loopback Security
// ============================================================================

#[test]
fn test_01_cli_help_helm_flags_and_security_guardrails() {
    // 1. `trajectdb reader --help` advertises EVERY Helm & Track 2 flag verbatim
    let out_reader = Command::new(TRAJECTDB_BIN)
        .args(["reader", "--help"])
        .output()
        .expect("run trajectdb reader --help");
    assert!(
        out_reader.status.success(),
        "reader --help failed: {}",
        String::from_utf8_lossy(&out_reader.stderr)
    );
    let reader_help = String::from_utf8_lossy(&out_reader.stdout);
    for flag in [
        "--object-store",
        "--object-store-prefix",
        "--nvme-cache-dir",
        "--nvme-cache-mb",
        "--nvme-cache-max-mb",
        "--block-cache-mb",
        "--manifest-poll-ms",
        "--sync-interval-secs",
        "--bind",
        "--health-bind",
        "--clickhouse-tcp-port",
        "--pg-bind",
        "--tls-cert",
        "--tls-key",
        "--tls-client-ca",
        "--api-keys-file",
        "--oidc-issuer",
        "--oidc-audience",
        "--oidc-jwks-file",
        "--oidc-jwks-uri",
        "--kms-key-file",
        "--drain-secs",
        "--allow-insecure-bind",
    ] {
        assert!(
            reader_help.contains(flag),
            "reader --help missing expected flag '{flag}'\nHelp:\n{reader_help}"
        );
    }

    // 2. `trajectdb coordinator --help` advertises EVERY Helm & Track 2 flag verbatim
    let out_coord = Command::new(TRAJECTDB_BIN)
        .args(["coordinator", "--help"])
        .output()
        .expect("run trajectdb coordinator --help");
    assert!(
        out_coord.status.success(),
        "coordinator --help failed: {}",
        String::from_utf8_lossy(&out_coord.stderr)
    );
    let coord_help = String::from_utf8_lossy(&out_coord.stdout);
    for flag in [
        "--reader-endpoints",
        "--readers-headless-dns",
        "--read-routing-policy",
        "--broadcast-dimension-tables",
        "--pg-bind",
        "--oidc-issuer",
        "--oidc-audience",
        "--oidc-jwks-file",
        "--oidc-jwks-uri",
        "--kms-key-file",
        "--clickhouse-tcp-port",
        "--drain-secs",
        "--allow-insecure-bind",
    ] {
        assert!(
            coord_help.contains(flag),
            "coordinator --help missing expected flag '{flag}'\nHelp:\n{coord_help}"
        );
    }

    // 3. Reject unknown flags strictly on BOTH `reader` and `coordinator`
    let bad_reader = Command::new(TRAJECTDB_BIN)
        .args(["reader", "--nonexistent-flag-xyz"])
        .output()
        .expect("run bad reader flag");
    assert!(!bad_reader.status.success());
    assert!(
        String::from_utf8_lossy(&bad_reader.stderr).contains("unknown flag"),
        "expected unknown flag error, got: {}",
        String::from_utf8_lossy(&bad_reader.stderr)
    );

    let bad_coord = Command::new(TRAJECTDB_BIN)
        .args(["coordinator", "--nonexistent-flag-xyz"])
        .output()
        .expect("run bad coordinator flag");
    assert!(!bad_coord.status.success());
    assert!(
        String::from_utf8_lossy(&bad_coord.stderr).contains("unknown flag"),
        "expected unknown flag error, got: {}",
        String::from_utf8_lossy(&bad_coord.stderr)
    );

    // 4. Reject non-loopback insecure bind without TLS+auth or `--allow-insecure-bind`
    let obj_tmp = TempDirGuard::new("sec_obj");
    let insecure_reader = Command::new(TRAJECTDB_BIN)
        .args([
            "reader",
            "--object-store",
            &format!("file://{}", obj_tmp.path().display()),
            "--bind",
            "0.0.0.0:14391",
        ])
        .output()
        .expect("run insecure reader");
    assert!(
        !insecure_reader.status.success(),
        "insecure non-loopback reader MUST fail closed"
    );
    let r_err = String::from_utf8_lossy(&insecure_reader.stderr);
    assert!(
        r_err.contains("TLS") && r_err.contains("--allow-insecure-bind"),
        "unexpected reader security error: {r_err}"
    );

    let insecure_coord = Command::new(TRAJECTDB_BIN)
        .args([
            "coordinator",
            "--shards",
            "0=http://127.0.0.1:4318",
            "--bind",
            "0.0.0.0:14392",
        ])
        .output()
        .expect("run insecure coordinator");
    assert!(
        !insecure_coord.status.success(),
        "insecure non-loopback coordinator MUST fail closed"
    );
    let c_err = String::from_utf8_lossy(&insecure_coord.stderr);
    assert!(
        c_err.contains("TLS") && c_err.contains("--allow-insecure-bind"),
        "unexpected coordinator security error: {c_err}"
    );

    // 5. Reject invalid `--read-routing-policy` and missing `--object-store` on `reader`
    let bad_policy = Command::new(TRAJECTDB_BIN)
        .args([
            "coordinator",
            "--shards",
            "0=http://127.0.0.1:4318",
            "--bind",
            "127.0.0.1:14393",
            "--read-routing-policy",
            "totally_invalid_policy",
        ])
        .output()
        .expect("run bad routing policy");
    assert!(!bad_policy.status.success());
    assert!(
        String::from_utf8_lossy(&bad_policy.stderr).contains("ReadRoutingPolicy"),
        "expected ReadRoutingPolicy error, got: {}",
        String::from_utf8_lossy(&bad_policy.stderr)
    );

    let missing_store = Command::new(TRAJECTDB_BIN)
        .args(["reader", "--bind", "127.0.0.1:14394"])
        .output()
        .expect("run reader without object store");
    assert!(!missing_store.status.success());
    assert!(
        String::from_utf8_lossy(&missing_store.stderr).contains("object store"),
        "expected missing object store error, got: {}",
        String::from_utf8_lossy(&missing_store.stderr)
    );
}

// ============================================================================
// TEST 2: Live Writer -> Stateless Reader -> Coordinator + Zero-Drop SIGTERM Drain
// ============================================================================

#[cfg(unix)]
#[test]
fn test_02_live_writer_reader_coordinator_separation_and_zero_drop_drain() {
    let root = TempDirGuard::new("wrc_e2e");
    let writer_dir = root.path().join("writer_data");
    let obj_dir = root.path().join("object_store");
    let nvme_dir = root.path().join("reader_nvme_cache");
    let reader_scratch = root.path().join("reader_scratch");
    fs::create_dir_all(&writer_dir).unwrap();
    fs::create_dir_all(&obj_dir).unwrap();
    fs::create_dir_all(&nvme_dir).unwrap();
    fs::create_dir_all(&reader_scratch).unwrap();

    let w_http_port = free_port();
    let w_health_port = free_port();
    let r_http_port = free_port();
    let r_health_port = free_port();
    let r_ch_tcp_port = free_port();
    let c_http_port = free_port();
    let c_health_port = free_port();
    let c_pg_port = free_port();

    let w_http = format!("127.0.0.1:{w_http_port}");
    let w_health = format!("127.0.0.1:{w_health_port}");
    let r_http = format!("127.0.0.1:{r_http_port}");
    let r_health = format!("127.0.0.1:{r_health_port}");
    let c_http = format!("127.0.0.1:{c_http_port}");
    let c_health = format!("127.0.0.1:{c_health_port}");
    let c_pg = format!("127.0.0.1:{c_pg_port}");
    let obj_uri = format!("file://{}", obj_dir.display());
    let prefix = "prod/shard-0";

    // 1. Spawn REAL Writer (`trajectdb serve --object-store file://... --object-store-primary`)
    let mut w_cmd = Command::new(TRAJECTDB_BIN);
    w_cmd.args([
        "serve",
        "--data",
        writer_dir.to_str().unwrap(),
        "--object-store",
        &obj_uri,
        "--object-store-prefix",
        prefix,
        "--object-store-primary",
        "--bind",
        &w_http,
        "--health-bind",
        &w_health,
        "--workers",
        "8",
        "--drain-secs",
        "1",
    ]);
    let mut writer = ChildGuard::spawn("writer", w_cmd);
    wait_until(Duration::from_secs(15), "writer /readyz == 200", || {
        try_http_req(&w_health, "GET", "/readyz", &[], &[]).is_ok_and(|r| r.status == 200)
    });

    // 2. Ingest Batch 1: BOTH `spans` AND custom tables (`traces`, `end_users`) into Writer + flush!
    let make_span_json = |i: u64| {
        let tid = TraceId::new_random().to_hex();
        let sid = SpanId::new_random().to_hex();
        format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"llm_call_{i}","kind":"Llm","provider":"anthropic","model":"claude-4-sonnet","user_id":"user_{}","start_ns":{},"end_ns":{},"input_tokens":120,"output_tokens":45,"cost_usd":0.0042,"attributes":{{"project_id":"proj_alpha"}}}}"#,
            i % 2,
            1_740_000_000_000_000_000u64 + i * 1_000_000,
            1_740_000_000_000_000_000u64 + i * 1_000_000 + 50_000_000,
        )
    };
    let batch1_spans = format!(
        "[{}]",
        (0..4).map(make_span_json).collect::<Vec<_>>().join(",")
    );
    let r_ing = http_req(
        &w_http,
        "POST",
        "/api/v1/spans",
        &[("Content-Type", "application/json")],
        batch1_spans.as_bytes(),
    );
    assert!(
        matches!(r_ing.status, 200 | 201),
        "writer ingest spans failed (status={}): {}",
        r_ing.status,
        r_ing.body
    );

    let r_ct_traces = http_req(
        &w_http,
        "POST",
        "/",
        &[],
        b"CREATE TABLE traces (trace_id String, project_id String, status String, total_cost Float64) ENGINE = MergeTree ORDER BY trace_id",
    );
    assert_eq!(
        r_ct_traces.status, 200,
        "CREATE TABLE traces failed: {}",
        r_ct_traces.body
    );

    let r_ct_users = http_req(
        &w_http,
        "POST",
        "/",
        &[],
        b"CREATE TABLE end_users (user_id String, plan String, org String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(
        r_ct_users.status, 200,
        "CREATE TABLE end_users failed: {}",
        r_ct_users.body
    );

    let r_ins_traces = http_req(
        &w_http,
        "POST",
        "/",
        &[],
        concat!(
            "INSERT INTO traces FORMAT JSONEachRow\n",
            "{\"trace_id\":\"tr-001\",\"project_id\":\"proj_alpha\",\"status\":\"ok\",\"total_cost\":0.15}\n",
            "{\"trace_id\":\"tr-002\",\"project_id\":\"proj_alpha\",\"status\":\"error\",\"total_cost\":0.42}\n",
        )
        .as_bytes(),
    );
    assert_eq!(
        r_ins_traces.status, 200,
        "INSERT INTO traces failed: {}",
        r_ins_traces.body
    );

    let r_ins_users = http_req(
        &w_http,
        "POST",
        "/",
        &[],
        concat!(
            "INSERT INTO end_users FORMAT JSONEachRow\n",
            "{\"user_id\":\"user_0\",\"plan\":\"enterprise\",\"org\":\"acme\"}\n",
            "{\"user_id\":\"user_1\",\"plan\":\"pro\",\"org\":\"beta\"}\n",
        )
        .as_bytes(),
    );
    assert_eq!(
        r_ins_users.status, 200,
        "INSERT INTO end_users failed: {}",
        r_ins_users.body
    );

    let r_flush1 = http_req(&w_http, "POST", "/api/v1/admin/flush", &[], &[]);
    assert_eq!(r_flush1.status, 200, "writer flush 1 failed: {}", r_flush1.body);

    // 3. Spawn REAL Stateless Reader (`trajectdb reader`) with NVMe cache + ClickHouse Native TCP
    let mut r_cmd = Command::new(TRAJECTDB_BIN);
    r_cmd.args([
        "reader",
        "--data",
        reader_scratch.to_str().unwrap(),
        "--object-store",
        &obj_uri,
        "--object-store-prefix",
        prefix,
        "--nvme-cache-dir",
        nvme_dir.to_str().unwrap(),
        "--nvme-cache-max-mb",
        "64",
        "--block-cache-mb",
        "32",
        "--manifest-poll-ms",
        "100",
        "--bind",
        &r_http,
        "--health-bind",
        &r_health,
        "--clickhouse-tcp-port",
        &r_ch_tcp_port.to_string(),
        "--workers",
        "8",
        "--drain-secs",
        "2",
    ]);
    let mut reader = ChildGuard::spawn("reader", r_cmd);
    wait_until(Duration::from_secs(15), "reader /readyz == 200", || {
        try_http_req(&r_health, "GET", "/readyz", &[], &[]).is_ok_and(|r| r.status == 200)
            && try_http_req(&r_http, "GET", "/readyz", &[], &[]).is_ok_and(|r| r.status == 200)
    });

    // Verify Reader dedicated `--health-bind` `/metrics` emits `trajectdb_component_ready{role="reader"} 1`!
    let r_metrics = http_req(&r_health, "GET", "/metrics", &[], &[]);
    assert_eq!(r_metrics.status, 200);
    assert!(
        r_metrics
            .body
            .contains(r#"trajectdb_component_ready{role="reader"} 1"#),
        "reader /metrics missing trajectdb_component_ready{{role=\"reader\"}} 1:\n{}",
        r_metrics.body
    );

    // Verify Reader serves BOTH `spans` AND custom tables (`traces`, `end_users`) over HTTP!
    assert_eq!(query_single_i64(&r_http, "SELECT count() FROM spans", &[]).unwrap(), 4);
    assert_eq!(query_single_i64(&r_http, "SELECT count() FROM traces", &[]).unwrap(), 2);
    assert_eq!(query_single_i64(&r_http, "SELECT count() FROM end_users", &[]).unwrap(), 2);

    // Verify Reader serves BOTH `spans` AND custom tables (`traces`, `end_users`) over ClickHouse Native TCP!
    let r_ch_addr: SocketAddr = format!("127.0.0.1:{r_ch_tcp_port}").parse().unwrap();
    let ch_spans = ch_tcp_select_rows(r_ch_addr, "SELECT count() FROM spans")
        .expect("CH TCP SELECT count() FROM spans on reader");
    assert_eq!(ch_spans, vec![vec!["4".to_string()]]);
    let ch_traces = ch_tcp_select_rows(
        r_ch_addr,
        "SELECT trace_id, status FROM traces ORDER BY trace_id ASC",
    )
    .expect("CH TCP SELECT traces on reader");
    assert_eq!(
        ch_traces,
        vec![
            vec!["tr-001".to_string(), "ok".to_string()],
            vec!["tr-002".to_string(), "error".to_string()],
        ]
    );
    let ch_users = ch_tcp_select_rows(
        r_ch_addr,
        "SELECT user_id, plan FROM end_users ORDER BY user_id ASC",
    )
    .expect("CH TCP SELECT end_users on reader");
    assert_eq!(
        ch_users,
        vec![
            vec!["user_0".to_string(), "enterprise".to_string()],
            vec!["user_1".to_string(), "pro".to_string()],
        ]
    );

    // Verify ZERO local `.tseg`/`.ctseg` files in Reader's scratch/NVMe dirs (truly stateless!)
    let mut local_segs = Vec::new();
    collect_files_with_ext(&reader_scratch, &["tseg", "ctseg"], &mut local_segs);
    collect_files_with_ext(&nvme_dir, &["tseg", "ctseg"], &mut local_segs);
    assert!(
        local_segs.is_empty(),
        "stateless reader must have ZERO local .tseg/.ctseg files, found: {local_segs:?}"
    );

    // Verify Reader rejects ALL writes cleanly with HTTP 403 (and `X-ClickHouse-Exception-Code: 497` on `/`)!
    let ro_spans = http_req(
        &r_http,
        "POST",
        "/api/v1/spans",
        &[("Content-Type", "application/json")],
        format!("[{}]", make_span_json(99)).as_bytes(),
    );
    assert_eq!(ro_spans.status, 403, "reader must reject POST /api/v1/spans with 403: {}", ro_spans.body);

    let ro_otlp = http_req(
        &r_http,
        "POST",
        "/v1/traces",
        &[("Content-Type", "application/json")],
        br#"{"resourceSpans":[]}"#,
    );
    assert_eq!(ro_otlp.status, 403, "reader must reject OTLP POST /v1/traces with 403: {}", ro_otlp.body);

    let ro_ch_ins_spans = http_req(
        &r_http,
        "POST",
        "/",
        &[],
        format!("INSERT INTO spans FORMAT JSONEachRow\n{}\n", make_span_json(100)).as_bytes(),
    );
    assert_eq!(ro_ch_ins_spans.status, 403, "reader must reject CH INSERT spans with 403: {}", ro_ch_ins_spans.body);
    assert_eq!(
        ro_ch_ins_spans
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497"),
        "expected X-ClickHouse-Exception-Code: 497, headers={:?}",
        ro_ch_ins_spans.headers
    );

    let ro_ch_ins_traces = http_req(
        &r_http,
        "POST",
        "/",
        &[],
        b"INSERT INTO traces FORMAT JSONEachRow\n{\"trace_id\":\"tr-ro\",\"project_id\":\"p\",\"status\":\"ok\",\"total_cost\":0.1}\n",
    );
    assert_eq!(ro_ch_ins_traces.status, 403);
    assert_eq!(
        ro_ch_ins_traces
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    let ro_ch_ddl = http_req(
        &r_http,
        "POST",
        "/",
        &[],
        b"CREATE TABLE forbidden_on_reader (id Int64) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(ro_ch_ddl.status, 403);
    assert_eq!(
        ro_ch_ddl
            .headers
            .get("x-clickhouse-exception-code")
            .map(String::as_str),
        Some("497")
    );

    // Verify live background manifest tailing picks up newly flushed `spans` AND `traces`!
    let batch2_spans = format!(
        "[{}]",
        (4..6).map(make_span_json).collect::<Vec<_>>().join(",")
    );
    let r_ing2 = http_req(
        &w_http,
        "POST",
        "/api/v1/spans",
        &[("Content-Type", "application/json")],
        batch2_spans.as_bytes(),
    );
    assert!(
        matches!(r_ing2.status, 200 | 201),
        "writer ingest batch2 failed (status={}): {}",
        r_ing2.status,
        r_ing2.body
    );
    assert_eq!(
        http_req(
            &w_http,
            "POST",
            "/",
            &[],
            b"INSERT INTO traces FORMAT JSONEachRow\n{\"trace_id\":\"tr-003\",\"project_id\":\"proj_alpha\",\"status\":\"ok\",\"total_cost\":0.99}\n"
        )
        .status,
        200
    );
    assert_eq!(http_req(&w_http, "POST", "/api/v1/admin/flush", &[], &[]).status, 200);

    wait_until(
        Duration::from_secs(10),
        "reader manifest tailer observes spans=6 and traces=3",
        || {
            query_single_i64(&r_http, "SELECT count() FROM spans", &[]).ok() == Some(6)
                && query_single_i64(&r_http, "SELECT count() FROM traces", &[]).ok() == Some(3)
        },
    );

    // 4. Spawn REAL Coordinator (`trajectdb coordinator --shards ... --reader-endpoints ... --read-routing-policy prefer-readers`)
    let mut c_cmd = Command::new(TRAJECTDB_BIN);
    c_cmd.args([
        "coordinator",
        "--bind",
        &c_http,
        "--health-bind",
        &c_health,
        "--pg-bind",
        &c_pg,
        "--shards",
        &format!("0=http://{w_http}"),
        "--reader-endpoints",
        &format!("http://{r_http}"),
        "--read-routing-policy",
        "prefer-readers",
        "--broadcast-dimension-tables",
        "end_users",
        "--health-probe-interval-ms",
        "200",
        "--workers",
        "8",
        "--drain-secs",
        "1",
    ]);
    let mut coordinator = ChildGuard::spawn("coordinator", c_cmd);
    wait_until(Duration::from_secs(15), "coordinator /readyz == 200", || {
        try_http_req(&c_health, "GET", "/readyz", &[], &[]).is_ok_and(|r| r.status == 200)
    });

    // Verify Coordinator routes SELECTs to Reader (incrementing `trajectdb_reader_routed_queries_total`)!
    assert_eq!(query_single_i64(&c_http, "SELECT count() FROM spans", &[]).unwrap(), 6);
    assert_eq!(query_single_i64(&c_http, "SELECT count() FROM traces", &[]).unwrap(), 3);
    assert_eq!(query_single_i64(&c_http, "SELECT count() FROM end_users", &[]).unwrap(), 2);

    let c_metrics_1 = http_req(&c_health, "GET", "/metrics", &[], &[]);
    assert_eq!(c_metrics_1.status, 200);
    let routed_after_reads =
        parse_prom_counter(&c_metrics_1.body, "trajectdb_reader_routed_queries_total");
    assert!(
        routed_after_reads >= 3,
        "expected trajectdb_reader_routed_queries_total >= 3, got {routed_after_reads}\nmetrics:\n{}",
        c_metrics_1.body
    );

    // Verify Coordinator PGwire (`--pg-bind`) executes distributed SQL cleanly!
    let pg_rows = pgwire_simple_query(c_pg.parse().unwrap(), "SELECT count() FROM spans");
    assert_eq!(pg_rows, vec![vec!["6".to_string()]]);

    let routed_before_primary = parse_prom_counter(
        &http_req(&c_health, "GET", "/metrics", &[], &[]).body,
        "trajectdb_reader_routed_queries_total",
    );

    // Verify `X-TrajectDB-Read-Preference: primary` bypasses Reader and routes directly to Writer!
    assert_eq!(
        query_single_i64(
            &c_http,
            "SELECT count() FROM spans",
            &[("X-TrajectDB-Read-Preference", "primary")]
        )
        .unwrap(),
        6
    );
    let routed_after_primary = parse_prom_counter(
        &http_req(&c_health, "GET", "/metrics", &[], &[]).body,
        "trajectdb_reader_routed_queries_total",
    );
    assert_eq!(
        routed_after_primary, routed_before_primary,
        "X-TrajectDB-Read-Preference: primary must NOT increment trajectdb_reader_routed_queries_total"
    );

    // 5. ZERO-DROP SIGTERM Failover & Drain Test:
    // Continuously query Coordinator while Reader receives SIGTERM, flips /readyz -> 503, drains 2s, and exits!
    let stop_load = Arc::new(AtomicBool::new(false));
    let ok_queries = Arc::new(AtomicUsize::new(0));
    let failed_queries = Arc::new(AtomicUsize::new(0));
    let failure_samples: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let load_stop = stop_load.clone();
    let load_ok = ok_queries.clone();
    let load_fail = failed_queries.clone();
    let load_errs = failure_samples.clone();
    let load_addr = c_http.clone();
    let load_thread = thread::spawn(move || {
        while !load_stop.load(Ordering::Acquire) {
            match query_single_i64(&load_addr, "SELECT count() FROM spans", &[]) {
                Ok(6) => {
                    load_ok.fetch_add(1, Ordering::Relaxed);
                }
                Ok(other) => {
                    load_fail.fetch_add(1, Ordering::Relaxed);
                    load_errs
                        .lock()
                        .unwrap()
                        .push(format!("unexpected count {other}"));
                }
                Err(e) => {
                    load_fail.fetch_add(1, Ordering::Relaxed);
                    load_errs.lock().unwrap().push(e);
                }
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    wait_until(Duration::from_secs(5), "background load started", || {
        ok_queries.load(Ordering::Relaxed) >= 5
    });

    // Send POSIX SIGTERM to Reader!
    let reader_pid = reader.pid();
    send_sigterm(reader_pid);

    // Verify Reader immediately enters draining state (`/readyz` -> 503 AND `role="reader" 0`)!
    wait_until(
        Duration::from_secs(2),
        "reader /readyz flips to 503 during graceful drain",
        || {
            let h503 = try_http_req(&r_health, "GET", "/readyz", &[], &[])
                .is_ok_and(|r| r.status == 503);
            let m503 = try_http_req(&r_http, "GET", "/readyz", &[], &[])
                .is_ok_and(|r| r.status == 503);
            h503 && m503
        },
    );
    let r_drain_metrics = http_req(&r_health, "GET", "/metrics", &[], &[]);
    assert!(
        r_drain_metrics
            .body
            .contains(r#"trajectdb_component_ready{role="reader"} 0"#),
        "draining reader /metrics must report trajectdb_component_ready{{role=\"reader\"}} 0:\n{}",
        r_drain_metrics.body
    );

    // Wait for Reader to finish its 2s drain window and exit cleanly with code 0!
    let r_exit = reader.wait_exit_within(Duration::from_secs(10));
    assert!(
        r_exit.success(),
        "reader expected clean exit code 0 on SIGTERM, got {r_exit:?}"
    );

    // Keep querying Coordinator after Reader is completely dead to prove seamless Writer fallback!
    let ok_at_reader_exit = ok_queries.load(Ordering::Relaxed);
    wait_until(
        Duration::from_secs(5),
        "post-reader-exit fallback queries succeed via writer",
        || ok_queries.load(Ordering::Relaxed) >= ok_at_reader_exit + 8,
    );

    stop_load.store(true, Ordering::SeqCst);
    load_thread.join().expect("join load thread");

    let total_ok = ok_queries.load(Ordering::Relaxed);
    let total_fail = failed_queries.load(Ordering::Relaxed);
    let errs = failure_samples.lock().unwrap().clone();
    assert_eq!(
        total_fail, 0,
        "ZERO-DROP FAILOVER VIOLATED: {total_fail} failed out of {} queries! Errors: {errs:?}",
        total_ok + total_fail
    );
    assert!(total_ok >= 15, "expected >= 15 continuous queries, got {total_ok}");

    // Cleanly SIGTERM Coordinator and Writer and verify both exit with code 0!
    coordinator.sigterm_and_assert_clean_exit(Duration::from_secs(10));
    writer.sigterm_and_assert_clean_exit(Duration::from_secs(10));
}

// ============================================================================
// TEST 3: Live ClickHouse HTTP `?database=analytics` -> `SELECT currentDatabase()`
// ============================================================================

#[cfg(unix)]
#[test]
fn test_03_clickhouse_http_database_context_end_to_end() {
    let root = TempDirGuard::new("ch_db_ctx");
    let data_dir = root.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let mut cmd = Command::new(TRAJECTDB_BIN);
    cmd.args([
        "serve",
        "--data",
        data_dir.to_str().unwrap(),
        "--bind",
        &addr,
        "--workers",
        "4",
        "--drain-secs",
        "0",
    ]);
    let mut srv = ChildGuard::spawn("serve-db-ctx", cmd);
    wait_until(Duration::from_secs(15), "serve /readyz == 200", || {
        try_http_req(&addr, "GET", "/readyz", &[], &[]).is_ok_and(|r| r.status == 200)
    });

    // 1. Create database `analytics`
    let r_mkdb = http_req(&addr, "POST", "/", &[], b"CREATE DATABASE analytics");
    assert_eq!(r_mkdb.status, 200, "CREATE DATABASE failed: {}", r_mkdb.body);

    // 2. `?database=analytics` -> `SELECT currentDatabase()` returns `"analytics\n"` via engine!
    let r_cur_db = http_req(
        &addr,
        "POST",
        "/?database=analytics",
        &[],
        b"SELECT currentDatabase()",
    );
    assert_eq!(r_cur_db.status, 200, "currentDatabase() failed: {}", r_cur_db.body);
    assert_eq!(r_cur_db.body, "analytics\n");

    // 3. `X-ClickHouse-Database: analytics` -> `SELECT currentDatabase(), current_database()`
    let r_hdr_db = http_req(
        &addr,
        "POST",
        "/",
        &[("X-ClickHouse-Database", "analytics")],
        b"SELECT currentDatabase(), current_database()",
    );
    assert_eq!(r_hdr_db.status, 200, "X-ClickHouse-Database failed: {}", r_hdr_db.body);
    assert_eq!(r_hdr_db.body, "analytics\tanalytics\n");

    // 4. DB-scoped CREATE TABLE + INSERT + `WHERE database = currentDatabase()`!
    let r_ct = http_req(
        &addr,
        "POST",
        "/?database=analytics",
        &[],
        b"CREATE TABLE analytics_events (id Int64, msg String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(r_ct.status, 200, "CREATE TABLE failed: {}", r_ct.body);

    let r_ins = http_req(
        &addr,
        "POST",
        "/?database=analytics",
        &[],
        b"INSERT INTO analytics_events FORMAT JSONEachRow\n{\"id\":1,\"msg\":\"hello\"}\n",
    );
    assert_eq!(r_ins.status, 200, "INSERT failed: {}", r_ins.body);

    // An explicit qualifier wins over the HTTP database, including on the byte-oriented insert path.
    let wrong_db = http_req(
        &addr,
        "POST",
        "/?database=analytics",
        &[],
        b"INSERT INTO default.analytics_events FORMAT JSONEachRow\n{\"id\":2,\"msg\":\"wrong\"}\n",
    );
    assert_eq!(wrong_db.status, 400, "{}", wrong_db.body);

    let r_sys = http_req(
        &addr,
        "POST",
        "/?database=analytics",
        &[],
        b"SELECT name FROM system.tables WHERE database = currentDatabase()",
    );
    assert_eq!(r_sys.status, 200, "system.tables failed: {}", r_sys.body);
    assert_eq!(r_sys.body, "analytics_events\n");

    let r_sel = http_req(
        &addr,
        "POST",
        "/?database=analytics",
        &[],
        b"SELECT id, msg FROM analytics_events",
    );
    assert_eq!(r_sel.status, 200, "SELECT failed: {}", r_sel.body);
    assert_eq!(r_sel.body, "1\thello\n");

    srv.sigterm_and_assert_clean_exit(Duration::from_secs(10));
}
