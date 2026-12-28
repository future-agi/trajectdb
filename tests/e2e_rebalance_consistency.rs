//! E2E tests against the shipped `trajectdb` binary (`serve` + `coordinator`).
//!
//! The coordinator's rebalance state dir is passed through the `TRAJECTDB_STATE_DIR` env var, and
//! the quiescence-timeout case sends `quiescence_timeout_ms` in the rebalance body. Both were
//! added by the fix and do not exist on the pre-fix baseline 8391143878dd, so a run of
//! this file against that baseline is not a like-for-like before/after comparison. The Raft
//! control-plane cases run one Raft node and one coordinator, so they do not cover sibling
//! coordinators.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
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

static CLUSTER_TEST_LOCK: Mutex<()> = Mutex::new(());
static USED_PORTS: Mutex<Option<std::collections::HashSet<u16>>> = Mutex::new(None);

fn free_port() -> u16 {
    let mut used = USED_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    let set = used.get_or_insert_with(std::collections::HashSet::new);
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
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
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

// ──: Controllable Fault-Injecting HTTP Reverse Proxy ──────────────────────────────────────

#[derive(Clone, Default)]
struct ProxyFaultConfig {
    /// Return HTTP 500 on `POST /api/v1/internal/shard/prune_traces`
    fail_prune_500: bool,
    /// Forward only the first half of `trace_ids` on `prune_traces` so shard returns partial count
    partial_prune_half: bool,
    /// Fail `POST /api/v1/admin/flush` starting on the Nth flush call (1-indexed)
    fail_flush_from_call: Option<usize>,
    /// Fail `GET /api/v1/internal/shard/export` once `export_fail_armed` is true
    fail_export_when_armed: bool,
    /// Hold `POST /api/v1/spans/batch` until `release_held_writes` is true
    hold_span_writes: bool,
    /// Pause `GET /api/v1/internal/shard/export` until `release_held_export` is true
    hold_export: bool,
    /// Pause `POST /api/v1/admin/flush` until `release_held_flush` is true
    hold_flush: bool,
    /// Pause `POST /api/v1/internal/shard/prune_traces` until `release_held_prune` is true
    hold_prune: bool,
    /// Return HTTP 500 on `POST /api/v1/query` containing `CREATE POLICY`
    fail_create_policy_500: bool,
    /// Pause `POST /api/v1/admin/migrations/record` until `release_held_migration` is true
    hold_migration_record: bool,
    /// Hold `GET /api/v1/admin/migrations` open without answering until
    /// `release_held_migrations_get` is true, then close the connection without writing a reply.
    hold_migrations_get: bool,
}

struct FaultProxy {
    listen_addr: String,
    cfg: Arc<Mutex<ProxyFaultConfig>>,
    stop: Arc<AtomicBool>,
    flush_calls: Arc<AtomicUsize>,
    export_fail_armed: Arc<AtomicBool>,
    held_writes_waiting: Arc<AtomicUsize>,
    release_held_writes: Arc<AtomicBool>,
    held_export_waiting: Arc<AtomicUsize>,
    release_held_export: Arc<AtomicBool>,
    held_flush_waiting: Arc<AtomicUsize>,
    release_held_flush: Arc<AtomicBool>,
    held_prune_waiting: Arc<AtomicUsize>,
    release_held_prune: Arc<AtomicBool>,
    held_migration_waiting: Arc<AtomicUsize>,
    release_held_migration: Arc<AtomicBool>,
    held_migrations_get_waiting: Arc<AtomicUsize>,
    release_held_migrations_get: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl FaultProxy {
    fn spawn(upstream: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let listen_addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();

        let cfg = Arc::new(Mutex::new(ProxyFaultConfig::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let flush_calls = Arc::new(AtomicUsize::new(0));
        let export_fail_armed = Arc::new(AtomicBool::new(false));
        let held_writes_waiting = Arc::new(AtomicUsize::new(0));
        let release_held_writes = Arc::new(AtomicBool::new(false));
        let held_export_waiting = Arc::new(AtomicUsize::new(0));
        let release_held_export = Arc::new(AtomicBool::new(false));
        let held_flush_waiting = Arc::new(AtomicUsize::new(0));
        let release_held_flush = Arc::new(AtomicBool::new(false));
        let held_prune_waiting = Arc::new(AtomicUsize::new(0));
        let release_held_prune = Arc::new(AtomicBool::new(false));
        let held_migration_waiting = Arc::new(AtomicUsize::new(0));
        let release_held_migration = Arc::new(AtomicBool::new(false));
        let held_migrations_get_waiting = Arc::new(AtomicUsize::new(0));
        let release_held_migrations_get = Arc::new(AtomicBool::new(false));

        let c_cfg = cfg.clone();
        let c_stop = stop.clone();
        let c_fc = flush_calls.clone();
        let c_efa = export_fail_armed.clone();
        let c_hww = held_writes_waiting.clone();
        let c_rhw = release_held_writes.clone();
        let c_hew = held_export_waiting.clone();
        let c_rhe = release_held_export.clone();
        let c_hfw = held_flush_waiting.clone();
        let c_rhf = release_held_flush.clone();
        let c_hpw = held_prune_waiting.clone();
        let c_rhp = release_held_prune.clone();
        let c_hmw = held_migration_waiting.clone();
        let c_rhm = release_held_migration.clone();
        let c_hmgw = held_migrations_get_waiting.clone();
        let c_rhmg = release_held_migrations_get.clone();

        let join = thread::spawn(move || {
            while !c_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let up = upstream.clone();
                        let cfg = c_cfg.clone();
                        let stop = c_stop.clone();
                        let fc = c_fc.clone();
                        let efa = c_efa.clone();
                        let hww = c_hww.clone();
                        let rhw = c_rhw.clone();
                        let hew = c_hew.clone();
                        let rhe = c_rhe.clone();
                        let hfw = c_hfw.clone();
                        let rhf = c_rhf.clone();
                        let hpw = c_hpw.clone();
                        let rhp = c_rhp.clone();
                        let hmw = c_hmw.clone();
                        let rhm = c_rhm.clone();
                        let hmgw = c_hmgw.clone();
                        let rhmg = c_rhmg.clone();
                        thread::spawn(move || {
                            let _ = handle_proxy_conn(
                                stream, &up, &cfg, &stop, &fc, &efa, &hww, &rhw, &hew, &rhe, &hfw,
                                &rhf, &hpw, &rhp, &hmw, &rhm, &hmgw, &rhmg,
                            );
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            listen_addr,
            cfg,
            stop,
            flush_calls,
            export_fail_armed,
            held_writes_waiting,
            release_held_writes,
            held_export_waiting,
            release_held_export,
            held_flush_waiting,
            release_held_flush,
            held_prune_waiting,
            release_held_prune,
            held_migration_waiting,
            release_held_migration,
            held_migrations_get_waiting,
            release_held_migrations_get,
            join: Some(join),
        }
    }

    fn reset(&self) {
        *self.cfg.lock().unwrap() = ProxyFaultConfig::default();
        self.flush_calls.store(0, Ordering::Release);
        self.export_fail_armed.store(false, Ordering::Release);
        self.release_held_writes.store(true, Ordering::Release);
        self.release_held_export.store(true, Ordering::Release);
        self.release_held_flush.store(true, Ordering::Release);
        self.release_held_prune.store(true, Ordering::Release);
        self.release_held_migration.store(true, Ordering::Release);
        self.release_held_migrations_get.store(true, Ordering::Release);
        thread::sleep(Duration::from_millis(30));
        self.release_held_writes.store(false, Ordering::Release);
        self.release_held_export.store(false, Ordering::Release);
        self.release_held_flush.store(false, Ordering::Release);
        self.release_held_prune.store(false, Ordering::Release);
        self.release_held_migration.store(false, Ordering::Release);
        self.release_held_migrations_get.store(false, Ordering::Release);
    }
}

impl Drop for FaultProxy {
    fn drop(&mut self) {
        self.reset();
        self.stop.store(true, Ordering::Release);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_proxy_conn(
    stream: TcpStream,
    upstream: &str,
    cfg: &Arc<Mutex<ProxyFaultConfig>>,
    stop: &Arc<AtomicBool>,
    flush_calls: &Arc<AtomicUsize>,
    export_fail_armed: &Arc<AtomicBool>,
    held_writes_waiting: &Arc<AtomicUsize>,
    release_held_writes: &Arc<AtomicBool>,
    held_export_waiting: &Arc<AtomicUsize>,
    release_held_export: &Arc<AtomicBool>,
    held_flush_waiting: &Arc<AtomicUsize>,
    release_held_flush: &Arc<AtomicBool>,
    held_prune_waiting: &Arc<AtomicUsize>,
    release_held_prune: &Arc<AtomicBool>,
    held_migration_waiting: &Arc<AtomicUsize>,
    release_held_migration: &Arc<AtomicBool>,
    held_migrations_get_waiting: &Arc<AtomicUsize>,
    release_held_migrations_get: &Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line)?;
        if n == 0 {
            break;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            break;
        }
        let method = parts[0].to_string();
        let path = parts[1].to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut content_len = 0usize;
        let mut conn_close = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let t = line.trim_end_matches(['\r', '\n']);
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vv.parse().unwrap_or(0);
                } else if kl == "connection" && vv.eq_ignore_ascii_case("close") {
                    conn_close = true;
                }
                headers.push((k.trim().to_string(), vv));
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body)?;
        }

        let snap = cfg.lock().unwrap().clone();
        let bare = path.split('?').next().unwrap_or(&path);

        // Hold gates for phase-synchronized tests
        if snap.hold_span_writes && method == "POST" && bare == "/api/v1/spans/batch" {
            held_writes_waiting.fetch_add(1, Ordering::AcqRel);
            while !release_held_writes.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            held_writes_waiting.fetch_sub(1, Ordering::AcqRel);
        }
        if snap.hold_export
            && method == "GET"
            && bare == "/api/v1/internal/shard/export"
            && !path.contains("preflight")
        {
            held_export_waiting.fetch_add(1, Ordering::AcqRel);
            while !release_held_export.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            held_export_waiting.fetch_sub(1, Ordering::AcqRel);
        }
        if snap.hold_flush && method == "POST" && bare == "/api/v1/admin/flush" {
            held_flush_waiting.fetch_add(1, Ordering::AcqRel);
            while !release_held_flush.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            held_flush_waiting.fetch_sub(1, Ordering::AcqRel);
        }
        if snap.hold_prune && method == "POST" && bare == "/api/v1/internal/shard/prune_traces" {
            held_prune_waiting.fetch_add(1, Ordering::AcqRel);
            while !release_held_prune.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            held_prune_waiting.fetch_sub(1, Ordering::AcqRel);
        }
        if snap.hold_migration_record
            && method == "POST"
            && bare == "/api/v1/admin/migrations/record"
        {
            held_migration_waiting.fetch_add(1, Ordering::AcqRel);
            while !release_held_migration.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            held_migration_waiting.fetch_sub(1, Ordering::AcqRel);
        }
        if snap.hold_migrations_get
            && method == "GET"
            && bare == "/api/v1/admin/migrations"
        {
            held_migrations_get_waiting.fetch_add(1, Ordering::AcqRel);
            while !release_held_migrations_get.load(Ordering::Acquire)
                && !stop.load(Ordering::Acquire)
            {
                thread::sleep(Duration::from_millis(10));
            }
            held_migrations_get_waiting.fetch_sub(1, Ordering::AcqRel);
            break;
        }

        // Re-read config after any hold gate!
        let snap = cfg.lock().unwrap().clone();

        // Fault 0: CREATE POLICY SQL HTTP 500
        if snap.fail_create_policy_500
            && method == "POST"
            && bare == "/api/v1/query"
            && String::from_utf8_lossy(&body)
                .to_ascii_uppercase()
                .contains("CREATE POLICY")
        {
            let err_b = br#"{"error":"injected CREATE POLICY HTTP 500"}"#;
            write!(
                writer,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                err_b.len()
            )?;
            writer.write_all(err_b)?;
            writer.flush()?;
            break;
        }

        // Fault 1: prune_traces HTTP 500
        if snap.fail_prune_500 && method == "POST" && bare == "/api/v1/internal/shard/prune_traces" {
            let err_b = br#"{"error":"injected prune_traces HTTP 500"}"#;
            write!(
                writer,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                err_b.len()
            )?;
            writer.write_all(err_b)?;
            writer.flush()?;
            break;
        }

        // Fault 2: flush failure from Nth call
        if method == "POST" && bare == "/api/v1/admin/flush" {
            let call_n = flush_calls.fetch_add(1, Ordering::AcqRel) + 1;
            if snap.fail_flush_from_call.is_some_and(|n| call_n >= n) {
                let err_b = br#"{"error":"injected flush HTTP 500"}"#;
                write!(
                    writer,
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_b.len()
                )?;
                writer.write_all(err_b)?;
                writer.flush()?;
                break;
            }
        }

        // Fault 3: final delta export failure (when armed after pre-cutover flush!)
        if snap.fail_export_when_armed
            && export_fail_armed.load(Ordering::Acquire)
            && method == "GET"
            && bare == "/api/v1/internal/shard/export"
            && !path.contains("preflight")
        {
            let err_b = br#"{"error":"injected post-cutover final delta export HTTP 500"}"#;
            write!(
                writer,
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                err_b.len()
            )?;
            writer.write_all(err_b)?;
            writer.flush()?;
            break;
        }

        // Fault 4: partial prune (forward only first half of trace_ids!)
        if snap.partial_prune_half
            && method == "POST"
            && bare == "/api/v1/internal/shard/prune_traces"
            && let Ok(mut v) = json::parse(&String::from_utf8_lossy(&body))
            && let JsonValue::Object(ref mut map) = v
            && let Some(JsonValue::Array(arr)) = map.get_mut("trace_ids")
            && arr.len() > 1
        {
            let half = arr.len() / 2;
            arr.truncate(half);
            body = v.to_canonical_string().into_bytes();
        }

        // Forward to upstream shard
        let fwd_hdrs: Vec<(&str, &str)> = headers
            .iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("host")
                    && !k.eq_ignore_ascii_case("content-length")
                    && !k.eq_ignore_ascii_case("connection")
            })
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let (st, resp_ct, resp_bytes) = http_req_raw(
            upstream,
            &method,
            &path,
            &fwd_hdrs,
            if body.is_empty() { None } else { Some(&body) },
        )?;
        let conn_hdr = if conn_close { "close" } else { "keep-alive" };
        write!(
            writer,
            "HTTP/1.1 {st} OK\r\nContent-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            resp_bytes.len()
        )?;
        writer.write_all(&resp_bytes)?;
        writer.flush()?;
        if conn_close {
            break;
        }
    }
    Ok(())
}

fn spawn_plain_shard(bin: &str, dir: &Path, node_id: &str, addr: &str) -> ChildGuard {
    let child = Command::new(bin)
        .args([
            "serve",
            "--data",
            dir.to_str().unwrap(),
            "--node-id",
            node_id,
            "--bind",
            addr,
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--wal-fsync-every",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn plain shard");
    ChildGuard::new(child)
}

fn spawn_rebalance_coordinator(
    bin: &str,
    coord_addr: &str,
    shards_spec: &str,
    state_dir: &Path,
    raft_mode: Option<(u16, &Path)>,
) -> ChildGuard {
    let mut cmd = Command::new(bin);
    cmd.args([
        "coordinator",
        "--bind",
        coord_addr,
        "--shards",
        shards_spec,
        "--workers",
        "8",
        "--drain-secs",
        "0",
    ]);
    cmd.env("TRAJECTDB_STATE_DIR", state_dir);
    if let Some((raft_port, raft_dir)) = raft_mode {
        let rbind = format!("127.0.0.1:{raft_port}");
        cmd.args([
            "--raft-id",
            "1",
            "--raft-bind",
            &rbind,
            "--raft-peers",
            &format!("1={rbind}"),
            "--raft-dir",
            raft_dir.to_str().unwrap(),
        ]);
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    ChildGuard::new(cmd.spawn().expect("spawn coordinator"))
}

fn ingest_n_spans(coord_addr: &str, n: usize, user_prefix: &str, trace_base: u128) {
    let mut batch = Vec::with_capacity(n);
    for i in 0..n {
        let tid = format!("{:032x}", trace_base + (i as u128));
        let sid = format!("{:016x}", 0x1000_0000_0000_0000u64 + (i as u64) + 1);
        batch.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"sp_{i}","user_id":"{user_prefix}","start_ns":{},"end_ns":{}}}"#,
            1_760_000_000_000_000_000u64 + (i as u64) * 1000,
            1_760_000_000_000_000_500u64 + (i as u64) * 1000
        ));
    }
    let payload = format!("[{}]", batch.join(","));
    let (st, resp) = http_req(
        coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(payload.as_bytes()),
    )
    .expect("ingest batch");
    assert!(
        (200..300).contains(&st),
        "ingest_n_spans failed HTTP {st}: {resp}"
    );
}

#[derive(Clone, Copy)]
enum PostCutoverFault {
    Prune500,
    PartialPrune,
    FinalFlush500,
    FinalDeltaExport500,
    QuiescenceTimeout,
}

fn run_tdb_post_cutover_fault_scenario(fault: PostCutoverFault, use_raft: bool) {
    let label = match fault {
        PostCutoverFault::Prune500 => "prune_500",
        PostCutoverFault::PartialPrune => "partial_prune",
        PostCutoverFault::FinalFlush500 => "final_flush_500",
        PostCutoverFault::FinalDeltaExport500 => "final_delta_500",
        PostCutoverFault::QuiescenceTimeout => "quiescence_timeout",
    };
    let mode = if use_raft { "raft" } else { "standalone" };
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(&format!("tdb_{mode}_{label}"));

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();

    wait_until(Duration::from_secs(10), "all 4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let proxy3 = FaultProxy::spawn(shard_addrs[3].clone());

    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let raft_dir = dir.join("coord_raft");
    let raft_port = free_port();
    let raft_opt = if use_raft {
        Some((raft_port, raft_dir.as_path()))
    } else {
        None
    };

    let mut coord_proc =
        spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, raft_opt);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Ingest N = 120 spans across 120 distinct traces so every shard (0,1,2) migrates ~10 traces to shard 3!
    const N: i64 = 120;
    ingest_n_spans(&coord_addr, N as usize, "u_init", 0xC000_0000_0000_0001u128);
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        N
    );

    // Configure fault injection BEFORE triggering rebalance
    let mut slow_writer_handle: Option<thread::JoinHandle<()>> = None;
    match fault {
        PostCutoverFault::Prune500 => {
            proxy0.cfg.lock().unwrap().fail_prune_500 = true;
        }
        PostCutoverFault::PartialPrune => {
            proxy0.cfg.lock().unwrap().partial_prune_half = true;
        }
        PostCutoverFault::FinalFlush500 => {
            // Flush #1 is pre-cutover Verifying flush (must succeed); flush #2 is post-cutover final flush!
            proxy3.cfg.lock().unwrap().fail_flush_from_call = Some(2);
        }
        PostCutoverFault::FinalDeltaExport500 => {
            // Arm export failure on proxy0 right after proxy3 sees Verifying flush #1!
            proxy0.cfg.lock().unwrap().fail_export_when_armed = true;
            let fc3 = proxy3.flush_calls.clone();
            let arm0 = proxy0.export_fail_armed.clone();
            let stop_arm = proxy0.stop.clone();
            thread::spawn(move || {
                while !stop_arm.load(Ordering::Acquire) {
                    if fc3.load(Ordering::Acquire) >= 1 {
                        arm0.store(true, Ordering::Release);
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            });
        }
        PostCutoverFault::QuiescenceTimeout => {
            // Pause rebalance right inside VERIFYING (AFTER pre-migration quiescence & backfill,
            // BEFORE cutover!), park a pre-cutover in-flight write at proxy0, then release
            // VERIFYING flush so cutover runs and post-cutover quiescence times out in PRUNING!
            proxy3.cfg.lock().unwrap().hold_flush = true;
            proxy0.cfg.lock().unwrap().hold_span_writes = true;
        }
    }

    // Start 100ms continuous coordinator COUNT sampler (strict: EVERY query MUST return HTTP 200!).
    let sampler_stop = Arc::new(AtomicBool::new(false));
    let sampler_samples: Arc<Mutex<Vec<i64>>> = Arc::new(Mutex::new(Vec::new()));
    let sampler_errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let s_stop = sampler_stop.clone();
    let s_samples = sampler_samples.clone();
    let s_errors = sampler_errors.clone();
    let s_addr = coord_addr.clone();
    let sampler = thread::spawn(move || {
        while !s_stop.load(Ordering::Acquire) {
            match sql_query_count(&s_addr, &[], "SELECT count() FROM spans") {
                Ok(c) => s_samples.lock().unwrap().push(c),
                Err(e) => s_errors.lock().unwrap().push(e),
            }
            thread::sleep(Duration::from_millis(100));
        }
    });

    // Trigger rebalance to add shard 3 (with short quiescence timeout ONLY for QuiescenceTimeout fault)
    let rebal_body = if matches!(fault, PostCutoverFault::QuiescenceTimeout) {
        format!(
            r#"{{"shard_id":3,"endpoints":["http://{}"],"quiescence_timeout_ms":250}}"#,
            proxy3.listen_addr
        )
    } else {
        format!(
            r#"{{"shard_id":3,"endpoints":["http://{}"]}}"#,
            proxy3.listen_addr
        )
    };
    let (rebal_st, rebal_resp) = if matches!(fault, PostCutoverFault::QuiescenceTimeout) {
        let ca_rb = coord_addr.clone();
        let rb_body = rebal_body.clone();
        let rb_handle = thread::spawn(move || {
            http_req(
                &ca_rb,
                "POST",
                "/api/v1/cluster/rebalance",
                &[],
                Some(rb_body.as_bytes()),
            )
            .expect("POST rebalance")
        });
        wait_until(
            Duration::from_secs(10),
            "rebalance paused in VERIFYING for QuiescenceTimeout",
            || proxy3.held_flush_waiting.load(Ordering::Acquire) >= 1,
        );
        // Launch a pre-cutover write routed to shard 0 in BOTH 3-shard and 4-shard rings
        // (so it is NOT dual-written to shard 3 and stays parked at proxy0 at count == N)!
        let mut ring3 = trajectdb::ConsistentHashRing::new(128);
        let mut ring4 = trajectdb::ConsistentHashRing::new(128);
        for s in 0..3u32 {
            ring3.add_shard(s, vec![format!("s{s}")]);
            ring4.add_shard(s, vec![format!("s{s}")]);
        }
        ring4.add_shard(3, vec!["s3".into()]);
        let mut tid_s0 = String::new();
        for k in 1..1000u128 {
            let cand = format!("{:032x}", 0xD000_0000_0000_0000u128 + k);
            if ring3.route(&cand).map(|sg| sg.shard_id) == Some(0)
                && ring4.route(&cand).map(|sg| sg.shard_id) == Some(0)
            {
                tid_s0 = cand;
                break;
            }
        }
        assert!(!tid_s0.is_empty());
        let ca_w = coord_addr.clone();
        slow_writer_handle = Some(thread::spawn(move || {
            let payload = format!(
                r#"[{{"trace_id":"{tid_s0}","span_id":"{:016x}","name":"slow_inflight","user_id":"u_slow"}}]"#,
                0x9999_0000_0000_0001u64
            );
            let (status, body) = http_req(
                &ca_w,
                "POST",
                "/api/v1/spans/batch",
                &[],
                Some(payload.as_bytes()),
            )
            .expect("in-flight write response");
            assert!(
                (200..300).contains(&status),
                "in-flight write HTTP {status}: {body}"
            );
        }));
        wait_until(
            Duration::from_secs(5),
            "slow pre-cutover write parked at proxy0",
            || proxy0.held_writes_waiting.load(Ordering::Acquire) >= 1,
        );
        // Release VERIFYING flush -> cutover executes -> post-cutover quiescence times out!
        proxy3.release_held_flush.store(true, Ordering::Release);
        proxy3.cfg.lock().unwrap().hold_flush = false;
        rb_handle.join().expect("rebalance handle joined")
    } else {
        http_req(
            &coord_addr,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(rebal_body.as_bytes()),
        )
        .expect("POST rebalance")
    };
    assert!(
        rebal_st == 502 || rebal_st == 503,
        "[{mode}/{label}] expected post-cutover failure HTTP 502/503, got {rebal_st}: {rebal_resp}"
    );
    assert!(
        rebal_resp.contains("PRUNING") && !rebal_resp.contains("ABORTED"),
        "[{mode}/{label}] post-cutover failure MUST remain in PRUNING (roll-forward), NOT ABORTED: {rebal_resp}"
    );

    // Sample after failure while still in PRUNING
    thread::sleep(Duration::from_millis(250));
    // Join before examining the final sample, including a request still
    // waiting on a shard when the observation interval ended. Stopping here
    // also keeps the K post-cutover writes below out of the N-only samples.
    sampler_stop.store(true, Ordering::Release);
    sampler.join().expect("coordinator sampler must complete");
    {
        let errs = sampler_errors.lock().unwrap();
        assert!(
            errs.is_empty(),
            "[{mode}/{label}] sampler observed non-200 / error responses while coordinator was up: {errs:?}"
        );
        let samples = sampler_samples.lock().unwrap();
        assert!(
            !samples.is_empty(),
            "[{mode}/{label}] sampler must record >= 1 sample"
        );
        for &c in samples.iter() {
            assert_eq!(
                c, N,
                "[{mode}/{label}] ZERO double-counting allowed during/after post-cutover failure (expected {N}, got {c})"
            );
        }
    }

    // Release slow writer if QuiescenceTimeout (adds +1 span -> expected N + 1 before K)
    let extra_from_slow = if let Some(h) = slow_writer_handle {
        proxy0.release_held_writes.store(true, Ordering::Release);
        proxy0.cfg.lock().unwrap().hold_span_writes = false;
        h.join().expect("slow writer must be acknowledged");
        1i64
    } else {
        0i64
    };

    // Write K = 10 post-cutover spans through coordinator (must NEVER disappear across restart!)
    const K: i64 = 10;
    const POST_CUTOVER_TRACE_BASE: u128 = 0xE000_0000_0000_0001;
    ingest_n_spans(
        &coord_addr,
        K as usize,
        "u_post_cutover",
        POST_CUTOVER_TRACE_BASE,
    );
    let expected_total = N + extra_from_slow + K;
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        expected_total,
        "[{mode}/{label}] count after post-cutover writes before restart"
    );

    // Restart coordinator while fault is STILL active (except quiescence which already released)!
    coord_proc.kill_now();
    let coord_proc_2 =
        spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, raft_opt);
    wait_until(Duration::from_secs(10), "restarted coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    // Sample multiple times immediately after restart: MUST equal expected_total (0 duplicates, 0 lost writes!)
    for _ in 0..4 {
        let got = sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap();
        assert_eq!(
            got, expected_total,
            "[{mode}/{label}] count after coordinator restart MUST equal {expected_total}, got {got}"
        );
        thread::sleep(Duration::from_millis(100));
    }

    // A total alone could hide a lost write offset by a duplicate. Verify
    // each acknowledged post-cutover trace independently after restart.
    for i in 0..K as u128 {
        let tid = format!("{:032x}", POST_CUTOVER_TRACE_BASE + i);
        let query = format!("SELECT count() FROM spans WHERE trace_id = '{tid}'");
        assert_eq!(
            sql_query_count(&coord_addr, &[], &query).unwrap(),
            1,
            "[{mode}/{label}] post-cutover trace {tid} after restart"
        );
    }

    // Heal injected faults -> automatic background roll-forward worker MUST finish pruning -> COMMITTED!
    proxy0.reset();
    proxy3.reset();
    wait_until(
        Duration::from_secs(15),
        &format!("[{mode}/{label}] background roll-forward reaches COMMITTED"),
        || {
            http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
                .is_ok_and(|(c, b)| c == 200 && b.contains("\"phase\":\"COMMITTED\""))
        },
    );

    // Final verification: coordinator COUNT == expected_total AND sum of raw local shard counts == expected_total!
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        expected_total,
        "[{mode}/{label}] final coordinator count after COMMITTED"
    );
    let raw_local_sum: i64 = shard_addrs
        .iter()
        .map(|a| sql_query_count(a, &[], "SELECT count() FROM spans").unwrap())
        .sum();
    assert_eq!(
        raw_local_sum, expected_total,
        "[{mode}/{label}] sum of local shard raw span counts MUST equal {expected_total} (zero leftover duplicates on sources!)"
    );

    drop(coord_proc_2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_03_post_cutover_failures_and_restart_standalone_and_raft() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for &use_raft in &[false, true] {
        run_tdb_post_cutover_fault_scenario(PostCutoverFault::Prune500, use_raft);
        run_tdb_post_cutover_fault_scenario(PostCutoverFault::PartialPrune, use_raft);
        run_tdb_post_cutover_fault_scenario(PostCutoverFault::FinalFlush500, use_raft);
        run_tdb_post_cutover_fault_scenario(PostCutoverFault::FinalDeltaExport500, use_raft);
        run_tdb_post_cutover_fault_scenario(PostCutoverFault::QuiescenceTimeout, use_raft);
    }
}

fn run_tdb_deletes_across_phases(abort_before_cutover: bool, use_raft: bool) {
    let mode = if use_raft { "raft" } else { "standalone" };
    let outcome = if abort_before_cutover { "aborted" } else { "committed" };
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(&format!("tdb_del_{mode}_{outcome}"));

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();
    wait_until(Duration::from_secs(10), "4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let proxy3 = FaultProxy::spawn(shard_addrs[3].clone());

    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let raft_dir = dir.join("coord_raft");
    let raft_port = free_port();
    let raft_opt = if use_raft {
        Some((raft_port, raft_dir.as_path()))
    } else {
        None
    };

    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, raft_opt);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Ingest spans for distinct predicates that we will delete across phases:
    // - Backfilling phase: u_bf_from (DELETE FROM), u_bf_user (DELETE USER), tid_bf_purge (PURGE), tid_bf_rest (DELETE /api/v1/traces/<tid>)
    // - Verifying phase:   u_vr_from (DELETE FROM), u_vr_user (DELETE USER), tid_vr_purge (PURGE), tid_vr_rest (DELETE /api/v1/traces/<tid>)
    // - Pruning phase:     u_pr_from (DELETE FROM), u_pr_user (DELETE USER), tid_pr_purge (PURGE), tid_pr_rest (DELETE /api/v1/traces/<tid>)
    // Plus 20 keeper spans (`u_keep`) that must survive!
    ingest_n_spans(&coord_addr, 20, "u_keep", 0xF000_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 24, "u_bf_from", 0xF100_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 24, "u_bf_user", 0xF200_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 24, "u_vr_from", 0xF300_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 24, "u_vr_user", 0xF400_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 24, "u_pr_from", 0xF500_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 24, "u_pr_user", 0xF600_0000_0000_0001u128);

    // Find traces that DEFINITELY migrate to shard 3 in the 4-shard target ring so resurrection would trigger!
    let mut ring4 = trajectdb::ConsistentHashRing::new(128);
    for s in 0..4u32 {
        ring4.add_shard(s, vec![format!("s{s}")]);
    }
    let mut mig_tids: Vec<String> = Vec::new();
    for k in 1..2000u128 {
        let cand = format!("{:032x}", 0xFA00_0000_0000_0000u128 + k);
        if ring4.route(&cand).map(|sg| sg.shard_id) == Some(3) {
            mig_tids.push(cand);
            if mig_tids.len() == 6 {
                break;
            }
        }
    }
    assert_eq!(mig_tids.len(), 6);
    for (idx, tid) in mig_tids.iter().enumerate() {
        let payload = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{:016x}","name":"mig_del_{idx}","user_id":"u_mig_tid_{idx}"}}]"#,
            0x7000_0000_0000_0001u64 + (idx as u64)
        );
        let (st, resp) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &[],
            Some(payload.as_bytes()),
        )
        .unwrap();
        assert!((200..300).contains(&st), "ingest mig tid failed: {resp}");
    }

    // Pause rebalance inside BACKFILLING (hold export on proxy0), VERIFYING (hold flush on proxy3),
    // and (if !abort_before_cutover) PRUNING (hold prune on proxy0)!
    proxy0.cfg.lock().unwrap().hold_export = true;
    proxy3.cfg.lock().unwrap().hold_flush = true;
    if abort_before_cutover {
        proxy3.cfg.lock().unwrap().fail_flush_from_call = Some(1);
    } else {
        proxy0.cfg.lock().unwrap().hold_prune = true;
    }

    let ca_bg = coord_addr.clone();
    let p3_addr = proxy3.listen_addr.clone();
    let rebal_thread = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":3,"endpoints":["http://{p3_addr}"]}}"#);
        http_req(
            &ca_bg,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
        .expect("bg rebalance http")
    });

    // Phase: BACKFILLING (paused right at shard 0 export!)
    wait_until(Duration::from_secs(10), "rebalance paused in BACKFILLING", || {
        proxy0.held_export_waiting.load(Ordering::Acquire) >= 1
    });
    // Release export briefly? No, hold_export holds inside export -> notice backfill holds
    // `migration_mutation_lock` during export_page! So to avoid blocking our delete test on the
    // held proxy, let's release export AFTER verifying status == BACKFILLING, OR wait:
    // Because backfill acquires `migration_mutation_lock` BEFORE calling export, if proxy0 holds
    // export forever, `DELETE` would wait for `migration_mutation_lock` until export returns —
    // which is EXACTLY the linearizability guarantee! So launch the 4 BACKFILLING deletes in
    // parallel threads WHILE status == BACKFILLING, then release proxy0 export so they race live!
    let status_bf = http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
        .unwrap()
        .1;
    assert!(
        status_bf.contains("BACKFILLING"),
        "expected BACKFILLING status, got {status_bf}"
    );
    let ca_d = coord_addr.clone();
    let t_bf_purge = mig_tids[0].clone();
    let t_bf_rest = mig_tids[1].clone();
    let bf_del_thread = thread::spawn(move || {
        let (s1, b1) = sql_exec(&ca_d, &[], "DELETE FROM spans WHERE user_id = 'u_bf_from'");
        assert_eq!(s1, 200, "BACKFILLING DELETE FROM failed: {b1}");
        let (s2, b2) = sql_exec(&ca_d, &[], "DELETE USER 'u_bf_user'");
        assert_eq!(s2, 200, "BACKFILLING DELETE USER failed: {b2}");
        let (s3, b3) = sql_exec(&ca_d, &[], &format!("PURGE TRACE '{t_bf_purge}'"));
        assert_eq!(s3, 200, "BACKFILLING PURGE TRACE failed: {b3}");
        let (s4, b4) = http_req(
            &ca_d,
            "DELETE",
            &format!("/api/v1/traces/{t_bf_rest}"),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(s4, 200, "BACKFILLING DELETE /api/v1/traces failed: {b4}");
    });
    thread::sleep(Duration::from_millis(60));
    proxy0.release_held_export.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_export = false;
    bf_del_thread.join().expect("BACKFILLING deletes finished");

    // Phase: VERIFYING (paused right at target shard 3 flush — `migration_mutation_lock` is NOT held here!)
    wait_until(Duration::from_secs(10), "rebalance paused in VERIFYING", || {
        proxy3.held_flush_waiting.load(Ordering::Acquire) >= 1
    });
    let (s1, b1) = sql_exec(&coord_addr, &[], "DELETE FROM spans WHERE user_id = 'u_vr_from'");
    assert_eq!(s1, 200, "VERIFYING DELETE FROM failed: {b1}");
    let (s2, b2) = sql_exec(&coord_addr, &[], "DELETE USER 'u_vr_user'");
    assert_eq!(s2, 200, "VERIFYING DELETE USER failed: {b2}");
    let (s3, b3) = sql_exec(&coord_addr, &[], &format!("PURGE TRACE '{}'", mig_tids[2]));
    assert_eq!(s3, 200, "VERIFYING PURGE TRACE failed: {b3}");
    let (s4, b4) = http_req(
        &coord_addr,
        "DELETE",
        &format!("/api/v1/traces/{}", mig_tids[3]),
        &[],
        None,
    )
    .unwrap();
    assert_eq!(s4, 200, "VERIFYING DELETE /api/v1/traces failed: {b4}");

    // Release VERIFYING flush gate
    proxy3.release_held_flush.store(true, Ordering::Release);
    proxy3.cfg.lock().unwrap().hold_flush = false;

    if !abort_before_cutover {
        // Phase: PRUNING (paused right at shard 0 prune_traces!)
        wait_until(Duration::from_secs(10), "rebalance paused in PRUNING", || {
            proxy0.held_prune_waiting.load(Ordering::Acquire) >= 1
        });
        let (s1, b1) = sql_exec(&coord_addr, &[], "DELETE FROM spans WHERE user_id = 'u_pr_from'");
        assert_eq!(s1, 200, "PRUNING DELETE FROM failed: {b1}");
        let (s2, b2) = sql_exec(&coord_addr, &[], "DELETE USER 'u_pr_user'");
        assert_eq!(s2, 200, "PRUNING DELETE USER failed: {b2}");
        let (s3, b3) = sql_exec(&coord_addr, &[], &format!("PURGE TRACE '{}'", mig_tids[4]));
        assert_eq!(s3, 200, "PRUNING PURGE TRACE failed: {b3}");
        let (s4, b4) = http_req(
            &coord_addr,
            "DELETE",
            &format!("/api/v1/traces/{}", mig_tids[5]),
            &[],
            None,
        )
        .unwrap();
        assert_eq!(s4, 200, "PRUNING DELETE /api/v1/traces failed: {b4}");

        proxy0.release_held_prune.store(true, Ordering::Release);
        proxy0.cfg.lock().unwrap().hold_prune = false;
    }

    let (final_st, final_body) = rebal_thread.join().expect("rebalance finished");
    if abort_before_cutover {
        assert_eq!(final_st, 502, "[{mode}/{outcome}] expected pre-cutover abort 502, got {final_st}: {final_body}");
        let st_body = http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
            .unwrap()
            .1;
        assert!(st_body.contains("ABORTED"), "expected ABORTED status, got {st_body}");
    } else {
        assert_eq!(final_st, 200, "[{mode}/{outcome}] expected COMMITTED 200, got {final_st}: {final_body}");
        assert!(final_body.contains("COMMITTED"), "expected COMMITTED body, got {final_body}");
    }

    // Query EVERY SINGLE SHARD LOCALLY (shard 0, 1, 2, 3) and assert 0 matching rows for every deleted predicate!
    let mut deleted_users = vec!["u_bf_from", "u_bf_user", "u_vr_from", "u_vr_user"];
    let mut deleted_tids = vec![&mig_tids[0], &mig_tids[1], &mig_tids[2], &mig_tids[3]];
    if !abort_before_cutover {
        deleted_users.extend(["u_pr_from", "u_pr_user"]);
        deleted_tids.extend([&mig_tids[4], &mig_tids[5]]);
    }
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        for u in &deleted_users {
            let cnt = sql_query_count(
                saddr,
                &[],
                &format!("SELECT count() FROM spans WHERE user_id = '{u}'"),
            )
            .unwrap();
            assert_eq!(
                cnt, 0,
                "[{mode}/{outcome}] shard {sid} MUST have 0 rows for deleted user '{u}', found {cnt} (row resurrection!)"
            );
        }
        for tid in &deleted_tids {
            let cnt = sql_query_count(
                saddr,
                &[],
                &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'"),
            )
            .unwrap();
            assert_eq!(
                cnt, 0,
                "[{mode}/{outcome}] shard {sid} MUST have 0 rows for deleted trace '{tid}', found {cnt}"
            );
        }
    }
    // Keeper spans MUST remain intact (20)!
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans WHERE user_id = 'u_keep'").unwrap(),
        20,
        "[{mode}/{outcome}] keeper spans must stay intact"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_04_deletes_in_every_phase_zero_resurrection() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for &use_raft in &[false, true] {
        run_tdb_deletes_across_phases(false, use_raft);
        run_tdb_deletes_across_phases(true, use_raft);
    }
}

/// Variants (e) & (f): Verify ALL read paths during `PRUNING` AND after `COMMITTED` with
/// `prune_source: false` (SQL COUNT, Arrow Flight pure scan, `/api/v1/stats`, shuffle `users`,
/// unmigrated `checkpoints` table NOT hidden, vector search, and hybrid BM25 search).
#[test]
fn test_05_all_read_paths_during_pruning_and_prune_source_false() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_read_paths");

    let shard_addrs: Vec<String> = (0..5)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..5)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();
    wait_until(Duration::from_secs(10), "all 5 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, None);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Pick 60 traces (many migrating to shard 3 in 4-shard ring, and many to shard 4 in 5-shard ring)
    // and attach a unit vector embedding + distinctive name for BM25 hybrid search!
    const N: usize = 60;
    let mut batch = Vec::with_capacity(N);
    let mut ring4 = trajectdb::ConsistentHashRing::new(128);
    for s in 0..4u32 {
        ring4.add_shard(s, vec![format!("s{s}")]);
    }
    let mut migrating_tid = String::new();
    for i in 0..N {
        let tid = format!("{:032x}", 0xAB00_0000_0000_0001u128 + (i as u128));
        if migrating_tid.is_empty() && ring4.route(&tid).map(|sg| sg.shard_id) == Some(3) {
            migrating_tid = tid.clone();
        }
        let sid = format!("{:016x}", 0x5000_0000_0000_0001u64 + (i as u64));
        batch.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"tdb_search_span_{i}","user_id":"u_readpath","start_ns":{},"end_ns":{},"embedding":[1.0,0.0,0.0,0.0]}}"#,
            1_760_000_000_000_000_000u64 + (i as u64) * 1000,
            1_760_000_000_000_000_500u64 + (i as u64) * 1000,
        ));
    }
    assert!(!migrating_tid.is_empty(), "must find a trace migrating to shard 3");
    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(format!("[{}]", batch.join(",")).as_bytes()),
    )
    .unwrap();
    assert!((200..300).contains(&st), "ingest spans failed {st}: {resp}");

    // Insert 1 unmigrated `media_assets` row on the migrating trace!
    let media_body = format!(
        r#"{{"trace_id":"{migrating_tid}","media_type":"text","mime_type":"text/plain","data_text":"tdb_unmigrated_media"}}"#
    );
    let (mst, mresp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/media",
        &[],
        Some(media_body.as_bytes()),
    )
    .unwrap();
    assert!((200..300).contains(&mst), "ingest media failed {mst}: {mresp}");

    // Helper asserting ALL 6 read paths return exact counts with ZERO duplicates and ZERO hidden rows!
    let assert_all_read_paths = |stage: &str| {
        // 1. Standard SQL COUNT
        let sql_cnt = sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap();
        assert_eq!(sql_cnt, N as i64, "[{stage}] SQL count() mismatch");

        // 2. Arrow Flight pure scan (`SELECT trace_id, span_id FROM spans`)
        let (fst, _fct, fbytes) = http_req_raw(
            &coord_addr,
            "POST",
            "/api/v1/flight/query",
            &[],
            Some(br#"{"query":"SELECT trace_id, span_id FROM spans"}"#),
        )
        .unwrap();
        assert_eq!(fst, 200, "[{stage}] flight pure scan failed HTTP {fst}");
        let (_fcols, frows) = trajectdb::cluster::shuffle::decode_arrow_ipc_to_rows(&fbytes)
            .expect("decode flight Arrow IPC");
        assert_eq!(
            frows.len(),
            N,
            "[{stage}] Flight pure scan MUST return exactly {N} rows (got {})",
            frows.len()
        );

        // 3. `/api/v1/stats`
        let (sst, sbody) = http_req(&coord_addr, "GET", "/api/v1/stats", &[], None).unwrap();
        assert_eq!(sst, 200, "[{stage}] /api/v1/stats failed: {sbody}");
        let sv = json::parse(&sbody).unwrap();
        let total_spans = sv.get("total_spans").and_then(|v| v.as_i64()).unwrap_or(-1);
        let total_traces = sv.get("total_traces").and_then(|v| v.as_i64()).unwrap_or(-1);
        assert_eq!(
            total_spans, N as i64,
            "[{stage}] /api/v1/stats total_spans MUST equal {N}, got {total_spans}: {sbody}"
        );
        assert_eq!(
            total_traces, N as i64,
            "[{stage}] /api/v1/stats total_traces MUST equal {N}, got {total_traces}: {sbody}"
        );

        // 4. Shuffle `users` rollup
        let user_spans = sql_query_count(
            &coord_addr,
            &[],
            "SELECT span_count FROM users WHERE user_id = 'u_readpath'",
        )
        .unwrap();
        assert_eq!(
            user_spans, N as i64,
            "[{stage}] shuffle `users` span_count MUST equal {N}, got {user_spans}"
        );

        // 5. Unmigrated `media_assets` table MUST remain visible (NEVER hidden during PRUNING!)
        let media_cnt =
            sql_query_count(&coord_addr, &[], "SELECT count() FROM media_assets").unwrap();
        assert_eq!(
            media_cnt, 1,
            "[{stage}] unmigrated media_assets table MUST remain visible (count=1, got {media_cnt})"
        );

        // 6. Vector search MUST NOT return duplicate `(trace_id, span_id)` pairs
        let (vst, vbody) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/vectors/search",
            &[],
            Some(br#"{"vector":[1.0,0.0,0.0,0.0],"k":100}"#),
        )
        .unwrap();
        assert_eq!(vst, 200, "[{stage}] vector search failed: {vbody}");
        let vv = json::parse(&vbody).unwrap();
        let vhits = vv.get("hits").and_then(|v| v.as_array()).unwrap();
        let mut seen_vec_ids = std::collections::HashSet::new();
        for h in vhits {
            let tid = h.get("trace_id").and_then(|v| v.as_str()).unwrap_or("");
            let sid = h.get("span_id").and_then(|v| v.as_str()).unwrap_or("");
            assert!(
                seen_vec_ids.insert((tid.to_string(), sid.to_string())),
                "[{stage}] vector search returned duplicate span ({tid}, {sid})!"
            );
        }

        // 7. Hybrid BM25 search MUST NOT return duplicate spans
        let (hst, hbody) = sql_exec(
            &coord_addr,
            &[],
            "SELECT trace_id, span_id FROM spans ORDER BY bm25(name, 'tdb_search_span') DESC LIMIT 200",
        );
        assert_eq!(hst, 200, "[{stage}] hybrid search failed: {hbody}");
        let hv = json::parse(&hbody).unwrap();
        let hrows = hv.get("rows").and_then(|v| v.as_array()).unwrap();
        assert_eq!(
            hrows.len(),
            N,
            "[{stage}] hybrid search MUST return exactly {N} unique rows, got {}",
            hrows.len()
        );
    };

    // Hold cluster in `PRUNING` via proxy0 fail_prune_500 and verify ALL read paths!
    proxy0.cfg.lock().unwrap().fail_prune_500 = true;
    let rebal3 = format!(r#"{{"shard_id":3,"endpoints":["http://{}"]}}"#, shard_addrs[3]);
    let (rst3, rbody3) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(rebal3.as_bytes()),
    )
    .unwrap();
    assert!(rst3 == 502 || rst3 == 503, "expected PRUNING 502/503, got {rst3}: {rbody3}");
    assert_all_read_paths("PRUNING_shard3");

    // Heal proxy0 -> waits for COMMITTED
    proxy0.reset();
    wait_until(Duration::from_secs(15), "shard 3 COMMITTED", || {
        http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
            .is_ok_and(|(c, b)| c == 200 && b.contains("\"phase\":\"COMMITTED\""))
    });
    assert_all_read_paths("COMMITTED_shard3");

    // Variant (e): Rebalance to shard 4 with `prune_source: false` -> verify NO double-count after COMMITTED!
    let rebal4 = format!(
        r#"{{"shard_id":4,"endpoints":["http://{}"],"prune_source":false}}"#,
        shard_addrs[4]
    );
    let (rst4, rbody4) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(rebal4.as_bytes()),
    )
    .unwrap();
    assert_eq!(rst4, 200, "prune_source=false rebalance failed {rst4}: {rbody4}");
    assert!(rbody4.contains("\"phase\":\"COMMITTED\""), "expected COMMITTED: {rbody4}");
    assert_all_read_paths("COMMITTED_prune_source_false_shard4");

    let _ = fs::remove_dir_all(&dir);
}

/// Variants (a), (b), & (d): Standalone coordinator with NO `TRAJECTDB_STATE_DIR` / `--state-dir`,
/// `--api-keys-file` enabled on ALL shards & coordinator, continuous concurrent writers across
/// cutover, coordinator kill+restart mid-PRUNING, and automatic roll-forward to `COMMITTED`
/// upon heal WITHOUT any manual re-POST!
#[test]
fn test_06_standalone_default_state_dir_apikeys_auto_rollforward_and_concurrent_writers() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_standalone_auth");
    let keys_file = dir.join("api_keys.txt");
    let admin_key = "tdb-admin-rollforward-secret";
    fs::write(&keys_file, format!("admin:{admin_key}\n")).unwrap();
    let auth_hdr = format!("Bearer {admin_key}");
    let auth_headers = [("Authorization", auth_hdr.as_str())];

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            let child = Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    dir.join(format!("shard_{i}")).to_str().unwrap(),
                    "--node-id",
                    &format!("s{i}"),
                    "--bind",
                    &shard_addrs[i],
                    "--api-keys-file",
                    keys_file.to_str().unwrap(),
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                    "--wal-fsync-every",
                    "1",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn auth shard");
            ChildGuard::new(child)
        })
        .collect();
    wait_until(Duration::from_secs(10), "4 auth shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());

    let spawn_coord_no_state_dir = || {
        let mut cmd = Command::new(bin);
        cmd.args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--shards",
            &shards_spec,
            "--api-keys-file",
            keys_file.to_str().unwrap(),
            "--workers",
            "8",
            "--drain-secs",
            "0",
        ]);
        // Explicitly do NOT set TRAJECTDB_STATE_DIR or --state-dir!
        cmd.env_remove("TRAJECTDB_STATE_DIR");
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        ChildGuard::new(cmd.spawn().expect("spawn standalone auth coord"))
    };

    let mut coord_proc = spawn_coord_no_state_dir();
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Seed 60 spans
    let mut seed_batch = Vec::new();
    for i in 0..60usize {
        let tid = format!("{:032x}", 0xCC00_0000_0000_0001u128 + (i as u128));
        let sid = format!("{:016x}", 0x6000_0000_0000_0001u64 + (i as u64));
        seed_batch.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"seed_{i}","user_id":"u_auth"}}"#
        ));
    }
    let (st, resp) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &auth_headers,
        Some(format!("[{}]", seed_batch.join(",")).as_bytes()),
    )
    .unwrap();
    assert!((200..300).contains(&st), "seed failed {st}: {resp}");

    // Start concurrent writer across cutover (variant d)
    let writer_stop = Arc::new(AtomicBool::new(false));
    let written_ok = Arc::new(AtomicUsize::new(0));
    let ws = writer_stop.clone();
    let wok = written_ok.clone();
    let ca_w = coord_addr.clone();
    let ah_w = auth_hdr.clone();
    let writer = thread::spawn(move || {
        let mut seq = 0usize;
        while !ws.load(Ordering::Acquire) {
            seq += 1;
            let tid = format!("{:032x}", 0xCD00_0000_0000_0000u128 + (seq as u128));
            let sid = format!("{:016x}", 0x6100_0000_0000_0000u64 + (seq as u64));
            let payload = format!(
                r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"live_{seq}","user_id":"u_live"}}]"#
            );
            if let Ok((code, _)) = http_req(
                &ca_w,
                "POST",
                "/api/v1/spans/batch",
                &[("Authorization", ah_w.as_str())],
                Some(payload.as_bytes()),
            ) && (200..300).contains(&code)
            {
                wok.fetch_add(1, Ordering::AcqRel);
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    // Inject prune 500 on proxy0 and trigger rebalance
    proxy0.cfg.lock().unwrap().fail_prune_500 = true;
    let rebal = format!(r#"{{"shard_id":3,"endpoints":["http://{}"]}}"#, shard_addrs[3]);
    let (rst, rbody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &auth_headers,
        Some(rebal.as_bytes()),
    )
    .unwrap();
    assert!(rst == 502 || rst == 503, "expected PRUNING 502/503, got {rst}: {rbody}");

    writer_stop.store(true, Ordering::Release);
    writer.join().unwrap();
    let expected_total = 60i64 + (written_ok.load(Ordering::Acquire) as i64);
    assert!(
        expected_total > 60,
        "concurrent writer should have committed >= 1 live span across cutover"
    );

    // Kill and restart standalone coordinator with NO state dir flag/env -> must auto-recover & auto-auth!
    coord_proc.kill_now();
    let coord_proc_2 = spawn_coord_no_state_dir();
    wait_until(Duration::from_secs(10), "restarted coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Immediately after restart (while still PRUNING): exact count!
    assert_eq!(
        sql_query_count(&coord_addr, &auth_headers, "SELECT count() FROM spans").unwrap(),
        expected_total,
        "restarted standalone coordinator (default state dir) MUST preserve PRUNING exclusion & exact count"
    );

    // Heal proxy0 -> WITHOUT any manual re-POST, background roll-forward MUST authenticate with
    // `--api-keys-file` admin key and reach COMMITTED!
    proxy0.reset();
    wait_until(
        Duration::from_secs(15),
        "auto roll-forward reaches COMMITTED with --api-keys-file and zero manual re-POST",
        || {
            http_req(
                &coord_addr,
                "GET",
                "/api/v1/cluster/rebalance/status",
                &auth_headers,
                None,
            )
            .is_ok_and(|(c, b)| c == 200 && b.contains("\"phase\":\"COMMITTED\""))
        },
    );
    assert_eq!(
        sql_query_count(&coord_addr, &auth_headers, "SELECT count() FROM spans").unwrap(),
        expected_total
    );
    let raw_sum: i64 = shard_addrs
        .iter()
        .map(|a| sql_query_count(a, &auth_headers, "SELECT count() FROM spans").unwrap())
        .sum();
    assert_eq!(raw_sum, expected_total, "zero leftover source duplicates");

    drop(coord_proc_2);
    let _ = fs::remove_dir_all(&dir);
}

/// Variant (h): Live rebalance on a `--multi-raft-shards` cluster using `multi_raft_replicas`!
#[test]
fn test_07_multi_raft_shards_rebalance_commit() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("tdb_multiraft_rebal");

    let s0_http = format!("127.0.0.1:{}", free_port());
    let s0_raft = format!("127.0.0.1:{}", free_port());
    let s1_http = format!("127.0.0.1:{}", free_port());
    let s1_raft = format!("127.0.0.1:{}", free_port());
    let tok = "tdb-mr-peer-tok";

    let spawn_mr_shard = |name: &str, shard_id: u32, node_id: u64, http: &str, raft: &str| {
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(name).to_str().unwrap(),
                "--node-id",
                name,
                "--bind",
                http,
                "--multi-raft-shard-id",
                &shard_id.to_string(),
                "--multi-raft-node-id",
                &node_id.to_string(),
                "--multi-raft-bind",
                raft,
                "--multi-raft-peers",
                &format!("{node_id}={raft}"),
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "150",
                "--raft-peer-token",
                tok,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr shard");
        ChildGuard::new(child)
    };

    let _s0 = spawn_mr_shard("mr_s0", 0, 1, &s0_http, &s0_raft);
    let _s1 = spawn_mr_shard("mr_s1", 1, 2, &s1_http, &s1_raft);
    wait_until(Duration::from_secs(10), "mr shards healthy", || {
        [&s0_http, &s1_http]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{s0_http}|{s0_raft}");
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &mr_spec,
                "--raft-peer-token",
                tok,
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr coord"),
    );
    wait_until(Duration::from_secs(10), "mr coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    ingest_n_spans(&coord_addr, 30, "u_mr", 0xDD00_0000_0000_0001u128);
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        30
    );

    // Without `multi_raft_replicas`, fail closed with 400!
    let bad_body = format!(r#"{{"shard_id":1,"endpoints":["http://{s1_http}"]}}"#);
    let (bst, _) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(bad_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(bst, 400, "missing multi_raft_replicas must fail closed 400");

    // With `multi_raft_replicas`, rebalance commits cleanly across Multi-Raft!
    let ok_body = format!(
        r#"{{"shard_id":1,"endpoints":["http://{s1_http}"],"multi_raft_replicas":["2@http://{s1_http}|{s1_raft}"]}}"#
    );
    let (ost, obody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(ok_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(ost, 200, "Multi-Raft rebalance failed {ost}: {obody}");
    assert!(obody.contains("\"phase\":\"COMMITTED\""), "expected COMMITTED: {obody}");
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        30
    );
    let s0_cnt = sql_query_count(&s0_http, &[], "SELECT count() FROM spans").unwrap();
    let s1_cnt = sql_query_count(&s1_http, &[], "SELECT count() FROM spans").unwrap();
    assert_eq!(s0_cnt + s1_cnt, 30, "Multi-Raft rebalance must leave 0 duplicates");
    assert!(s1_cnt > 0, "Multi-Raft target shard 1 must receive migrated traces");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_08_prune_source_false_chained_migration_and_fanouts() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = make_temp_dir("tdb_fanouts");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let s2_addr = format!("127.0.0.1:{}", free_port());
    let s3_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord_state = dir.join("coord_state");

    let _s0 = spawn_plain_shard(bin, &dir.join("s0"), "s0", &s0_addr);
    let _s1 = spawn_plain_shard(bin, &dir.join("s1"), "s1", &s1_addr);
    let _s2 = spawn_plain_shard(bin, &dir.join("s2"), "s2", &s2_addr);
    let _s3 = spawn_plain_shard(bin, &dir.join("s3"), "s3", &s3_addr);
    wait_until(Duration::from_secs(10), "4 shards healthy", || {
        [&s0_addr, &s1_addr, &s2_addr, &s3_addr]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let mut coord = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{s0_addr},1=http://{s1_addr}"),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Ingest 20 traces with spans (ERROR status, model, output_text), human annotations (scores),
    // memories with source_trace_id, and rl_signals!
    let base_tid = 0xAA18_0000_0000_0001u128;
    for i in 0..20u128 {
        let tid = format!("{:032x}", base_tid + i);
        let sid = format!("{:016x}", 0x1000u64 + i as u64);
        let span_json = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"tdb_op","kind":"LLM","status":"ERROR","status_message":"tdb token needle failure","start_ns":{},"end_ns":{},"user_id":"user_{}","model":"tdb-model-{}","output_text":"tdb unique haystack alpha beta","cost_usd":0.01}}]"#,
            1_700_000_000_000_000_000u64 + (i as u64) * 1_000,
            1_700_000_000_000_000_500u64 + (i as u64) * 1_000,
            i % 4,
            i % 5
        );
        let (c, b) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &[],
            Some(span_json.as_bytes()),
        )
        .unwrap();
        assert!(c == 200 || c == 201 || c == 202, "span ingest {c}: {b}");

        let ann_json = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"tdb_human_eval","score":0.9,"label":"pass","source":"HUMAN","evaluator_version":"ann_1","comment":"human note {i}"}}"#
        );
        let (ac, ab) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/scores",
            &[],
            Some(ann_json.as_bytes()),
        )
        .unwrap();
        assert!(ac == 200 || ac == 201, "score ingest {ac}: {ab}");

        let sig_json = format!(
            r#"{{"signal_id":"sig_{i}","trace_id":"{tid}","rollout_group_id":"grp_{}","generation_id":"gen_1","step_index":0,"outcome_reward":{},"verifier":"unit"}}"#,
            i / 2,
            if i % 2 == 0 { 0.9 } else { 0.1 }
        );
        let (rc, rb) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/rl/signals",
            &[],
            Some(sig_json.as_bytes()),
        )
        .unwrap();
        assert!(rc == 200 || rc == 201, "rl_signal ingest {rc}: {rb}");
    }

    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        20
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM scores").unwrap(),
        20
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM rl_signals").unwrap(),
        20
    );

    // Rebalance #1 with `prune_source: false` -> shard 2 added while sources keep unpruned copies!
    let r1 = format!(r#"{{"shard_id":2,"endpoints":["http://{s2_addr}"],"prune_source":false}}"#);
    let (r1c, r1b) =
        http_req(&coord_addr, "POST", "/api/v1/cluster/rebalance", &[], Some(r1.as_bytes())).unwrap();
    assert_eq!(r1c, 200, "rebalance #1 failed: {r1b}");
    assert!(r1b.contains("\"phase\":\"COMMITTED\""), "{r1b}");

    // Verify all read & fanout endpoints do NOT double-count after prune_source: false!
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        20
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM scores").unwrap(),
        20
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM rl_signals").unwrap(),
        20
    );

    let (sc, sb) = http_req(&coord_addr, "GET", "/api/v1/stats", &[], None).unwrap();
    assert_eq!(sc, 200, "/api/v1/stats failed: {sb}");
    let sv = json::parse(&sb).unwrap();
    assert_eq!(sv.get("total_spans").and_then(|x| x.as_i64()), Some(20));
    assert_eq!(sv.get("total_traces").and_then(|x| x.as_i64()), Some(20));
    assert_eq!(sv.get("eval_scores_count").and_then(|x| x.as_i64()), Some(20));

    let (anc, anb) = http_req(&coord_addr, "GET", "/api/v1/annotations?limit=100", &[], None).unwrap();
    assert_eq!(anc, 200, "/api/v1/annotations failed: {anb}");
    let an_arr = json::parse(&anb).unwrap();
    let an_len = an_arr.as_array().map(|a| a.len()).unwrap_or(0);
    assert_eq!(an_len, 20, "annotations must not double-count across unpruned sources: {anb}");

    let (cc, cb) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/failures/cluster",
        &[],
        Some(br#"{"k":10}"#),
    )
    .unwrap();
    assert_eq!(cc, 200, "/api/v1/failures/cluster failed: {cb}");
    let c_arr = json::parse(&cb).unwrap();
    let clust_total: i64 = c_arr
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.get("count").and_then(|n| n.as_i64()))
        .sum();
    assert_eq!(clust_total, 20, "cluster sum must equal 20, not >20: {cb}");

    // Chained rebalance #2 (`prune_source: false`) -> shard 3 added on top of retained #1!
    let r2 = format!(r#"{{"shard_id":3,"endpoints":["http://{s3_addr}"],"prune_source":false}}"#);
    let (r2c, r2b) =
        http_req(&coord_addr, "POST", "/api/v1/cluster/rebalance", &[], Some(r2.as_bytes())).unwrap();
    assert_eq!(r2c, 200, "rebalance #2 failed: {r2b}");
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        20,
        "chained rebalance #2 must still exclude both M1 and M2 unpruned source copies"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM scores").unwrap(),
        20
    );

    // Restart coordinator and verify persisted retained_exclusions.json keeps counts at 20!
    coord.kill_now();
    let _coord2 = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{s0_addr},1=http://{s1_addr}"),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord2 ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        20,
        "restarted coordinator must retain chained prune_source=false exclusions"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM scores").unwrap(),
        20
    );

    // Also verify `DELETE /* comment */ FROM spans` classifies as cluster-broadcast DML
    // and removes migrated traces cleanly across all shards (including retained unpruned sources)!
    let del_tid = format!("{:032x}", base_tid);
    let (dc, db) = sql_exec(
        &coord_addr,
        &[],
        &format!("DELETE /* inline comment */ FROM spans WHERE trace_id = '{del_tid}'"),
    );
    assert_eq!(dc, 200, "commented DELETE failed {dc}: {db}");
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        19,
        "commented DELETE must remove trace across active + retained unpruned shards"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_09_restart_in_preparing_auto_abort_and_explicit_abort() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = make_temp_dir("tdb_abort");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord_state = dir.join("coord_state");

    let _s0 = spawn_plain_shard(bin, &dir.join("s0"), "s0", &s0_addr);
    let _s1 = spawn_plain_shard(bin, &dir.join("s1"), "s1", &s1_addr);
    wait_until(Duration::from_secs(10), "shards healthy", || {
        [&s0_addr, &s1_addr]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy = FaultProxy::spawn(s0_addr.clone());
    let mut coord = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{}", proxy.listen_addr),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    for i in 0..10u128 {
        let tid = format!("{:032x}", 0xBB18_0000_0000_0001u128 + i);
        let sid = format!("{:016x}", 0x2000u64 + i as u64);
        let body = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"abort_op","start_ns":1700000000000000000,"end_ns":1700000000000001000,"user_id":"u_ab"}}]"#
        );
        let (c, _) = http_req(&coord_addr, "POST", "/api/v1/spans/batch", &[], Some(body.as_bytes())).unwrap();
        assert!(c == 200 || c == 201 || c == 202);
    }

    // Hold export so rebalance pauses in `Backfilling`!
    proxy.cfg.lock().unwrap().hold_export = true;
    let ca_bg = coord_addr.clone();
    let s1_bg = s1_addr.clone();
    let bg_reb = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":1,"endpoints":["http://{s1_bg}"]}}"#);
        http_req(&ca_bg, "POST", "/api/v1/cluster/rebalance", &[], Some(body.as_bytes()))
    });
    wait_until(Duration::from_secs(10), "export held in Backfilling", || {
        proxy.held_export_waiting.load(Ordering::Acquire) > 0
    });

    // Part A: Explicit operator abort via POST /api/v1/cluster/rebalance/abort!
    let (ac, ab) = http_req(&coord_addr, "POST", "/api/v1/cluster/rebalance/abort", &[], Some(b"{}")).unwrap();
    assert_eq!(ac, 200, "abort endpoint failed: {ab}");
    assert!(ab.contains("\"phase\":\"ABORTED\""), "{ab}");
    proxy.release_held_export.store(true, Ordering::Release);
    let _ = bg_reb.join();
    proxy.reset();

    assert_eq!(
        sql_query_count(&s1_addr, &[], "SELECT count() FROM spans").unwrap(),
        0,
        "aborted target shard 1 must be wiped clean"
    );

    // Part B: Kill coordinator mid-Backfilling and restart -> startup auto-aborts and unsticks!
    proxy.cfg.lock().unwrap().hold_export = true;
    let ca_bg2 = coord_addr.clone();
    let s1_bg2 = s1_addr.clone();
    let _bg_reb2 = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":1,"endpoints":["http://{s1_bg2}"]}}"#);
        http_req(&ca_bg2, "POST", "/api/v1/cluster/rebalance", &[], Some(body.as_bytes()))
    });
    wait_until(Duration::from_secs(10), "export held before crash", || {
        proxy.held_export_waiting.load(Ordering::Acquire) > 0
    });
    coord.kill_now();
    proxy.reset();

    let _coord2 = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{}", proxy.listen_addr),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord2 ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });
    let (stc, stb) = http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None).unwrap();
    assert_eq!(stc, 200);
    assert!(
        stb.contains("\"phase\":\"ABORTED\"") && stb.contains("\"dual_write_active\":false"),
        "restart in pre-cutover Backfilling must auto-abort instead of staying stuck: {stb}"
    );

    // Subsequent rebalance succeeds cleanly!
    let ok_body = format!(r#"{{"shard_id":1,"endpoints":["http://{s1_addr}"]}}"#);
    let (rc, rb) =
        http_req(&coord_addr, "POST", "/api/v1/cluster/rebalance", &[], Some(ok_body.as_bytes())).unwrap();
    assert_eq!(rc, 200, "rebalance after auto-abort must succeed: {rb}");
    assert!(rb.contains("\"phase\":\"COMMITTED\""), "{rb}");
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        10
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_10_stats_cold_segments_and_aux_prune_target_ring_filter() {
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::engine::{DbConfig, TrajectDb};
    use trajectdb::model::ids::TraceId;
    use trajectdb::model::rl::RlSignal;
    use trajectdb::model::span::Span;
    use trajectdb::query::executor::RebalanceExcludeFilter;
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
    use trajectdb::storage::tiering::RetentionPolicy;

    let dir = make_temp_dir("tdb_cold_aux");
    let data_dir = dir.join("db");
    let cold_dir = dir.join("cold_obj");
    fs::create_dir_all(&cold_dir).unwrap();

    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&cold_dir).expect("cold store"));
    let mut cfg = DbConfig::new(&data_dir);
    cfg.span_memtable_flush_rows = 4;
    cfg.cold_store = Some(store.clone());
    let db = TrajectDb::open(cfg).expect("open db");
    db.set_retention_policy(RetentionPolicy {
        cold_after_secs: Some(1),
        ..Default::default()
    })
    .unwrap();

    let mut ring = ConsistentHashRing::new(128);
    ring.add_shard(0, vec!["shard:0".into()]);
    ring.add_shard(1, vec!["shard:1".into()]);
    let hdr = RebalanceExcludeFilter::encode_header(1, &ring);
    let filter = RebalanceExcludeFilter::parse_header(&hdr).expect("parse filter");

    let base_ns = 1_700_000_000_000_000_000u64;
    let mut tids_keep = 0usize;
    let mut tids_migrated = Vec::new();
    for i in 0..8u128 {
        let tid_hex = format!("{:032x}", 0xCC18_0000_0000_0001u128 + i);
        let sid_hex = format!("{:016x}", 0x3000 + i as u64);
        let tid = TraceId::parse_flexible(&tid_hex).unwrap();
        let sp_json = json::parse(&format!(
            r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"cold_op","start_ns":{},"end_ns":{},"user_id":"u_cold"}}"#,
            base_ns + (i as u64) * 1_000,
            base_ns + (i as u64) * 1_000 + 100
        ))
        .unwrap();
        let sp = Span::from_json(&sp_json).unwrap();
        db.ingest_spans(vec![sp]).unwrap();

        let sig_json = json::parse(&format!(
            r#"{{"signal_id":"rsig_{i}","trace_id":"{tid_hex}","rollout_group_id":"grp","generation_id":"gen","step_index":0,"outcome_reward":0.5}}"#
        ))
        .unwrap();
        db.put_rl_signal(RlSignal::from_json(&sig_json).unwrap())
            .unwrap();
        if filter.should_exclude_trace_id(&tid) {
            tids_migrated.push(tid);
        } else {
            tids_keep += 1;
        }
    }
    assert!(!tids_migrated.is_empty() && tids_keep > 0);
    db.flush().unwrap();
    // Pass `None` as `cold_store` so `apply_retention` uses `cfg.cold_store` (attached remote mount)!
    let _rep = db
        .apply_retention(None, None, Some(base_ns + 100_000_000_000))
        .unwrap();

    let st_unfiltered = db.stats_with_rebalance_filter(None).unwrap();
    assert_eq!(st_unfiltered.total_spans, 8);
    let st_filtered = db.stats_with_rebalance_filter(Some(&filter)).unwrap();
    assert_eq!(
        st_filtered.total_spans, tids_keep,
        "cold remote segments must be filtered by RebalanceExcludeFilter instead of using full live_row_count"
    );

    // Verify `purge_trace_aux_batch` works when explicitly invoked AND `collect_excluded_eval_trace_ids`
    // collects orphan scores without touching unmigrated `rl_signals`!
    assert!(db.collect_excluded_eval_trace_ids(&filter).unwrap().is_empty());
    let aux_del = db.purge_trace_aux_batch(&tids_migrated).unwrap();
    assert_eq!(aux_del, tids_migrated.len());
    let st_after = db.stats_with_rebalance_filter(None).unwrap();
    assert_eq!(st_after.rl_signals_count, tids_keep);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_11_raft_restart_in_preparing_auto_abort_and_subsequent_rebalance() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = make_temp_dir("raft_prepare_restart");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let raft_port = free_port();
    let coord_state = dir.join("coord_state");
    let raft_dir = dir.join("raft_state");

    let _s0 = spawn_plain_shard(bin, &dir.join("s0"), "s0", &s0_addr);
    let _s1 = spawn_plain_shard(bin, &dir.join("s1"), "s1", &s1_addr);
    wait_until(Duration::from_secs(10), "shards healthy", || {
        [&s0_addr, &s1_addr]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy = FaultProxy::spawn(s0_addr.clone());
    let mut coord = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{}", proxy.listen_addr),
        &coord_state,
        Some((raft_port, &raft_dir)),
    );
    wait_until(Duration::from_secs(15), "raft coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    ingest_n_spans(&coord_addr, 12, "u_raft_restart", 0xDD18_0000_0000_0001u128);
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        12
    );

    // Hold export so the Raft rebalance pauses pre-cutover after publishing `rebalance.dual_write`.
    proxy.cfg.lock().unwrap().hold_export = true;
    let ca_bg = coord_addr.clone();
    let s1_bg = s1_addr.clone();
    let bg_reb = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":1,"endpoints":["http://{s1_bg}"]}}"#);
        http_req(
            &ca_bg,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
    });
    wait_until(Duration::from_secs(15), "raft rebalance held pre-cutover", || {
        proxy.held_export_waiting.load(Ordering::Acquire) > 0
    });

    // Abruptly terminate the Raft coordinator pre-cutover, then restart with the same state dirs.
    coord.kill_now();
    proxy.reset();
    let _ = bg_reb.join();

    let _coord2 = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{}", proxy.listen_addr),
        &coord_state,
        Some((raft_port, &raft_dir)),
    );
    wait_until(Duration::from_secs(15), "restarted raft coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Startup recovery + background Raft metadata cleanup must settle in ABORTED (never wedged
    // in PREPARING) and wipe any partial rows on the unused target shard.
    wait_until(
        Duration::from_secs(15),
        "restarted raft coord settles in ABORTED with dual_write_active=false",
        || {
            http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
                .is_ok_and(|(c, b)| {
                    c == 200
                        && b.contains("\"phase\":\"ABORTED\"")
                        && b.contains("\"dual_write_active\":false")
                })
        },
    );
    // Confirm the migration stays ABORTED across multiple 50 ms Raft catalog sync ticks.
    thread::sleep(Duration::from_millis(300));
    let (stc, stb) =
        http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None).unwrap();
    assert_eq!(stc, 200);
    assert!(
        stb.contains("\"phase\":\"ABORTED\"") && stb.contains("\"dual_write_active\":false"),
        "restarted Raft coordinator must stay ABORTED rather than reverting to PREPARING: {stb}"
    );
    wait_until(Duration::from_secs(15), "unused target shard wiped clean", || {
        sql_query_count(&s1_addr, &[], "SELECT count() FROM spans").ok() == Some(0)
    });

    // A fresh rebalance request must succeed immediately without an explicit operator abort.
    let ok_body = format!(r#"{{"shard_id":1,"endpoints":["http://{s1_addr}"]}}"#);
    let (rc, rb) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(ok_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        rc, 200,
        "subsequent Raft rebalance after pre-cutover restart must not return 409: {rb}"
    );
    assert!(rb.contains("\"phase\":\"COMMITTED\""), "{rb}");
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans").unwrap(),
        12
    );

    let _ = fs::remove_dir_all(&dir);
}

fn spawn_keyed_shard(
    bin: &str,
    data_dir: &Path,
    node_id: &str,
    bind: &str,
    keys_file: &Path,
) -> ChildGuard {
    let child = Command::new(bin)
        .args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--node-id",
            node_id,
            "--bind",
            bind,
            "--api-keys-file",
            keys_file.to_str().unwrap(),
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn keyed shard");
    ChildGuard::new(child)
}

fn spawn_keyed_coordinator(
    bin: &str,
    bind: &str,
    shards_spec: &str,
    state_dir: &Path,
    keys_file: &Path,
    extra_args: &[&str],
) -> ChildGuard {
    let mut cmd = Command::new(bin);
    cmd.args([
        "coordinator",
        "--bind",
        bind,
        "--shards",
        shards_spec,
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--api-keys-file",
        keys_file.to_str().unwrap(),
        "--workers",
        "8",
        "--drain-secs",
        "0",
    ]);
    cmd.args(extra_args);
    let child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn keyed coordinator");
    ChildGuard::new(child)
}

fn wait_healthz(addr: &str) {
    wait_until(Duration::from_secs(15), &format!("healthz {addr}"), || {
        http_req(addr, "GET", "/healthz", &[], None)
            .map(|(st, _)| st == 200)
            .unwrap_or(false)
    });
}

fn http_req_with_status_and_headers(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> std::io::Result<(u16, String, String)> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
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
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let resp = String::from_utf8_lossy(&raw).to_string();
    let (head, body_part) = resp.split_once("\r\n\r\n").unwrap_or((resp.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, head.to_string(), body_part.to_string()))
}

#[test]
fn rebalance_refuses_missing_policy() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_policy_parity");
    let keys_file = dir.join("keys.txt");
    let admin_key = "adm_key_rebal_policy_0001";
    let reader_key = "acme_key_rebal_policy_0002";
    fs::write(
        &keys_file,
        format!("admin:{admin_key}\nacme_reader:{reader_key}\n"),
    )
    .unwrap();
    let admin_hdr = format!("Bearer {admin_key}");
    let reader_hdr = format!("Bearer {reader_key}");
    let admin_hdrs = [("Authorization", admin_hdr.as_str())];
    let reader_hdrs = [("Authorization", reader_hdr.as_str())];

    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let s2_addr = format!("127.0.0.1:{}", free_port());
    let s3_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());

    let _s0 = spawn_keyed_shard(bin, &dir.join("s0"), "s0", &s0_addr, &keys_file);
    let _s1 = spawn_keyed_shard(bin, &dir.join("s1"), "s1", &s1_addr, &keys_file);
    let _s2 = spawn_keyed_shard(bin, &dir.join("s2"), "s2", &s2_addr, &keys_file);
    let _s3 = spawn_keyed_shard(bin, &dir.join("s3"), "s3", &s3_addr, &keys_file);
    for a in [&s0_addr, &s1_addr, &s2_addr, &s3_addr] {
        wait_healthz(a);
    }

    let shards_spec = format!("0=http://{s0_addr},1=http://{s1_addr},2=http://{s2_addr}");
    let _coord = spawn_keyed_coordinator(
        bin,
        &coord_addr,
        &shards_spec,
        &dir.join("coord_state"),
        &keys_file,
        &[],
    );
    wait_healthz(&coord_addr);

    // Define row policy on shards 0..=2 through the coordinator; fresh shard 3 does not have it yet.
    let policy_sql = "CREATE POLICY p ON spans FOR acme_reader USING (project_id = acme)";
    let (pst, pbody) = sql_exec(&coord_addr, &admin_hdrs, policy_sql);
    assert_eq!(pst, 200, "CREATE POLICY failed: {pbody}");

    // Find a globex trace ID that moves to shard 3 under the 4-shard ring, plus an acme span.
    let mut ring3 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring3.add_shard(0, vec![format!("http://{s0_addr}")]);
    ring3.add_shard(1, vec![format!("http://{s1_addr}")]);
    ring3.add_shard(2, vec![format!("http://{s2_addr}")]);
    let mut ring4 = ring3.clone();
    ring4.add_shard(3, vec![format!("http://{s3_addr}")]);

    let mut moving_globex_tid = None;
    let mut acme_tid = None;
    for i in 1u128..2000 {
        let tid = format!("{:032x}", 0xaaaa_0000_0000_0000u128 + i);
        let key = trajectdb::cluster::sharding::canonical_shard_key(&tid);
        if moving_globex_tid.is_none() && ring4.route(&key).map(|s| s.shard_id) == Some(3) {
            moving_globex_tid = Some(tid);
        } else if acme_tid.is_none() && ring4.route(&key).map(|s| s.shard_id) != Some(3) {
            acme_tid = Some(tid);
        }
        if moving_globex_tid.is_some() && acme_tid.is_some() {
            break;
        }
    }
    let moving_globex_tid = moving_globex_tid.expect("found moving trace_id for shard 3");
    let acme_tid = acme_tid.expect("found acme trace_id");

    let spans_body = format!(
        r#"[{{"trace_id":"{acme_tid}","span_id":"0000000000000001","name":"a1","project_id":"acme","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}},{{"trace_id":"{moving_globex_tid}","span_id":"0000000000000002","name":"g1","project_id":"globex","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}]"#
    );
    let (ist, ibody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &admin_hdrs,
        Some(spans_body.as_bytes()),
    )
    .unwrap();
    assert!(ist == 200 || ist == 201, "ingest spans failed ({ist}): {ibody}");

    // Rebalance onto shard 3 without policy `p` must be refused with HTTP 409 naming `policy p`.
    let rebal_body = format!(r#"{{"shard_id":3,"endpoints":["http://{s3_addr}"]}}"#);
    let (rc, rb) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &admin_hdrs,
        Some(rebal_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        rc, 409,
        "rebalance onto shard missing policy `p` must return 409, got {rc}: {rb}"
    );
    assert!(
        rb.contains("policy 'p'"),
        "409 refusal must name missing policy 'p': {rb}"
    );

    // Create the matching policy directly on shard 3, then retry rebalance -> 200.
    let (pst3, pbody3) = sql_exec(&s3_addr, &admin_hdrs, policy_sql);
    assert_eq!(pst3, 200, "CREATE POLICY on shard 3 failed: {pbody3}");

    let (rc2, rb2) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &admin_hdrs,
        Some(rebal_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        rc2, 200,
        "rebalance after policy parity must succeed: {rc2} {rb2}"
    );
    assert!(rb2.contains("\"phase\":\"COMMITTED\""), "{rb2}");

    // Query as acme_reader: only `acme` rows are visible, never `globex`.
    let (qst, qbody) = sql_exec(
        &coord_addr,
        &reader_hdrs,
        "SELECT project_id, count() FROM spans GROUP BY project_id",
    );
    assert_eq!(qst, 200, "acme_reader query failed: {qbody}");
    assert!(qbody.contains("acme"), "expected acme row: {qbody}");
    assert!(
        !qbody.contains("globex"),
        "acme_reader must only observe acme rows after rebalance: {qbody}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_policy_broadcast_aborts() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_failed_policy_broadcast");
    let keys_file = dir.join("keys.txt");
    let admin_key = "adm_key_rebal_bcast_0001";
    let reader_key = "acme_key_rebal_bcast_0002";
    fs::write(
        &keys_file,
        format!("admin:{admin_key}\nacme_reader:{reader_key}\n"),
    )
    .unwrap();
    let admin_hdr = format!("Bearer {admin_key}");
    let reader_hdr = format!("Bearer {reader_key}");
    let admin_hdrs = [("Authorization", admin_hdr.as_str())];
    let reader_hdrs = [("Authorization", reader_hdr.as_str())];

    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let s2_addr = format!("127.0.0.1:{}", free_port());
    let s3_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());

    let _s0 = spawn_keyed_shard(bin, &dir.join("s0"), "s0", &s0_addr, &keys_file);
    let _s1 = spawn_keyed_shard(bin, &dir.join("s1"), "s1", &s1_addr, &keys_file);
    let _s2 = spawn_keyed_shard(bin, &dir.join("s2"), "s2", &s2_addr, &keys_file);
    let _s3 = spawn_keyed_shard(bin, &dir.join("s3"), "s3", &s3_addr, &keys_file);
    for a in [&s0_addr, &s1_addr, &s2_addr, &s3_addr] {
        wait_healthz(a);
    }

    let proxy0 = FaultProxy::spawn(s0_addr.clone());
    let proxy3 = FaultProxy::spawn(s3_addr.clone());
    let shards_spec = format!(
        "0=http://{},1=http://{s1_addr},2=http://{s2_addr}",
        proxy0.listen_addr
    );
    let _coord = spawn_keyed_coordinator(
        bin,
        &coord_addr,
        &shards_spec,
        &dir.join("coord_state"),
        &keys_file,
        &[],
    );
    wait_healthz(&coord_addr);

    let mut ring3 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring3.add_shard(0, vec![format!("http://{}", proxy0.listen_addr)]);
    ring3.add_shard(1, vec![format!("http://{s1_addr}")]);
    ring3.add_shard(2, vec![format!("http://{s2_addr}")]);
    let mut ring4 = ring3.clone();
    ring4.add_shard(3, vec![format!("http://{}", proxy3.listen_addr)]);

    // Seed a moving span on shard 0 so backfill export hits proxy0.
    let mut mov_tid = None;
    for i in 1u128..10000 {
        let tid = format!("{:032x}", 0xeeee_0000_0000_0000u128 + i);
        let k = trajectdb::cluster::sharding::canonical_shard_key(&tid);
        if ring3.route(&k).map(|s| s.shard_id) == Some(0)
            && ring4.route(&k).map(|s| s.shard_id) == Some(3)
        {
            mov_tid = Some(tid);
            break;
        }
    }
    let mov_tid = mov_tid.expect("moving trace from s0->s3");
    let spans_body = format!(
        r#"[{{"trace_id":"{mov_tid}","span_id":"0000000000000001","name":"m","project_id":"globex","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}]"#
    );
    let (ist, ib) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &admin_hdrs,
        Some(spans_body.as_bytes()),
    )
    .unwrap();
    assert!(ist == 200 || ist == 201, "seed span failed: {ib}");

    // Hold export on proxy0 and inject HTTP 500 on CREATE POLICY reaching target proxy3.
    proxy0.cfg.lock().unwrap().hold_export = true;
    proxy3.cfg.lock().unwrap().fail_create_policy_500 = true;

    let coord_bg = coord_addr.clone();
    let p3_bg = proxy3.listen_addr.clone();
    let adm_bg = admin_hdr.clone();
    let rebal_handle = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":3,"endpoints":["http://{p3_bg}"]}}"#);
        http_req(
            &coord_bg,
            "POST",
            "/api/v1/cluster/rebalance",
            &[("Authorization", adm_bg.as_str())],
            Some(body.as_bytes()),
        )
    });
    wait_until(Duration::from_secs(15), "proxy0 export held", || {
        proxy0.held_export_waiting.load(Ordering::Acquire) > 0
    });

    // While a rebalance is in flight, POST /api/v1/admin/migrations/record must refuse unrecorded migrations with 409.
    let mig_body = br#"{"version":"0001_rls","sql":"CREATE POLICY p_mig ON spans FOR acme_reader USING (project_id = acme)"}"#;
    let (mst, _mhdrs, mbody) = http_req_with_status_and_headers(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &admin_hdrs,
        Some(mig_body),
    )
    .unwrap();
    assert_eq!(
        mst, 409,
        "POST /api/v1/admin/migrations/record must return 409 during rebalance, got {mst}: {mbody}"
    );
    assert!(
        mbody.contains("a shard is being added"),
        "409 response must carry pre-cutover rebalance guidance: {mbody}"
    );

    // Broadcast CREATE POLICY during backfill: succeeds on sources 0..=2, fails with 500 on target proxy3.
    let (_pst, _pb) = sql_exec(
        &coord_addr,
        &admin_hdrs,
        "CREATE POLICY p_mid ON spans FOR acme_reader USING (project_id = acme)",
    );

    // Release export; post-flush access check must detect missing p_mid on target and abort with 409.
    proxy0.release_held_export.store(true, Ordering::Release);
    let (rc, rb) = rebal_handle.join().expect("rebal thread").expect("rebal http");
    assert_eq!(rc, 409, "rebalance must abort with 409 after failed target policy broadcast, got {rc}: {rb}");
    assert!(rb.contains("policy 'p_mid'"), "admin 409 refusal must name policy 'p_mid': {rb}");

    // A non-admin read key reading GET /api/v1/cluster/rebalance/status must see only a neutral
    // difference count and must NEVER see the policy name or role name.
    let (st_code, st_body) = http_req(
        &coord_addr,
        "GET",
        "/api/v1/cluster/rebalance/status",
        &reader_hdrs,
        None,
    )
    .unwrap();
    assert_eq!(st_code, 200, "rebalance status query failed: {st_body}");
    assert!(
        st_body.contains("inventory check refused"),
        "rebalance status must carry neutral refusal reason: {st_body}"
    );
    assert!(
        !st_body.contains("p_mid"),
        "non-admin rebalance status must never expose policy name p_mid: {st_body}"
    );
    assert!(
        !st_body.contains("acme_reader"),
        "non-admin rebalance status must never expose role name acme_reader: {st_body}"
    );

    // Topology must remain at 3 shards.
    let (tst, tb) = http_req(&coord_addr, "GET", "/api/v1/cluster/topology", &admin_hdrs, None).unwrap();
    assert_eq!(tst, 200, "topology query failed: {tb}");
    let tv = trajectdb::codec::json::parse(&tb).expect("parse topology");
    assert_eq!(tv.get("shard_count").and_then(|v| v.as_u64()), Some(3), "{tb}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rebalance_multi_raft_shard_with_policy() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_mr_policy");

    let keys_file = dir.join("keys.txt");
    let admin_key = "adm_key_mr_policy_0001";
    let reader_key = "acme_key_mr_policy_0002";
    fs::write(
        &keys_file,
        format!("admin:{admin_key}\nacme_reader:{reader_key}\n"),
    )
    .unwrap();
    let admin_hdr = format!("Bearer {admin_key}");
    let reader_hdr = format!("Bearer {reader_key}");
    let admin_hdrs = [("Authorization", admin_hdr.as_str())];
    let reader_hdrs = [("Authorization", reader_hdr.as_str())];

    let s0_http = format!("127.0.0.1:{}", free_port());
    let s0_raft = format!("127.0.0.1:{}", free_port());
    let s1_http = format!("127.0.0.1:{}", free_port());
    let s1_raft = format!("127.0.0.1:{}", free_port());
    let tok = "mr-policy-peer-tok";

    let spawn_mr_shard = |name: &str, shard_id: u32, node_id: u64, http: &str, raft: &str| {
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(name).to_str().unwrap(),
                "--node-id",
                name,
                "--bind",
                http,
                "--api-keys-file",
                keys_file.to_str().unwrap(),
                "--multi-raft-shard-id",
                &shard_id.to_string(),
                "--multi-raft-node-id",
                &node_id.to_string(),
                "--multi-raft-bind",
                raft,
                "--multi-raft-peers",
                &format!("{node_id}={raft}"),
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "150",
                "--raft-peer-token",
                tok,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr keyed shard");
        ChildGuard::new(child)
    };

    let _s0 = spawn_mr_shard("mr_p0", 0, 1, &s0_http, &s0_raft);
    let _s1 = spawn_mr_shard("mr_p1", 1, 2, &s1_http, &s1_raft);
    for a in [&s0_http, &s1_http] {
        wait_healthz(a);
    }

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec_0 = format!("0=1@http://{s0_http}|{s0_raft}");
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--state-dir",
                dir.join("coord_state").to_str().unwrap(),
                "--api-keys-file",
                keys_file.to_str().unwrap(),
                "--multi-raft-shards",
                &mr_spec_0,
                "--raft-peer-token",
                tok,
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr coord"),
    );
    wait_until(Duration::from_secs(15), "mr coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Create RLS policy on shard group 0 through the live coordinator.
    let policy_sql = "CREATE POLICY p ON spans FOR acme_reader USING (project_id = acme)";
    let (pst, pbody) = sql_exec(&coord_addr, &admin_hdrs, policy_sql);
    assert_eq!(pst, 200, "CREATE POLICY on shard 0 failed: {pbody}");

    // Seed an acme span and a moving globex span targeting shard 1.
    let mut ring2 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring2.add_shard(0, vec![format!("http://{s0_http}")]);
    ring2.add_shard(1, vec![format!("http://{s1_http}")]);
    let mut moving_globex_tid = None;
    let mut acme_tid = None;
    for i in 1u128..2000 {
        let tid = format!("{:032x}", 0xdddd_0000_0000_0000u128 + i);
        let key = trajectdb::cluster::sharding::canonical_shard_key(&tid);
        if moving_globex_tid.is_none() && ring2.route(&key).map(|s| s.shard_id) == Some(1) {
            moving_globex_tid = Some(tid);
        } else if acme_tid.is_none() && ring2.route(&key).map(|s| s.shard_id) == Some(0) {
            acme_tid = Some(tid);
        }
        if moving_globex_tid.is_some() && acme_tid.is_some() {
            break;
        }
    }
    let moving_globex_tid = moving_globex_tid.expect("moving globex tid");
    let acme_tid = acme_tid.expect("acme tid");
    let spans_body = format!(
        r#"[{{"trace_id":"{acme_tid}","span_id":"0000000000000001","name":"a1","project_id":"acme","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}},{{"trace_id":"{moving_globex_tid}","span_id":"0000000000000002","name":"g1","project_id":"globex","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}]"#
    );
    let (ist, ibody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &admin_hdrs,
        Some(spans_body.as_bytes()),
    )
    .unwrap();
    assert!(ist == 200 || ist == 201, "ingest spans failed ({ist}): {ibody}");

    // Attempting to add Multi-Raft shard 1 before provisioning policy `p` must refuse with 409
    // naming policy p and pointing the operator to a temporary coordinator.
    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":["http://{s1_http}"],"multi_raft_replicas":["2@http://{s1_http}|{s1_raft}"]}}"#
    );
    let (rc, rb) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &admin_hdrs,
        Some(rebal_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(rc, 409, "Multi-Raft rebalance without policy `p` must return 409, got {rc}: {rb}");
    assert!(rb.contains("policy 'p'"), "409 refusal must name policy 'p': {rb}");
    assert!(
        rb.contains("temporary coordinator"),
        "Multi-Raft 409 refusal must explain temporary coordinator workflow: {rb}"
    );

    // Start a second, temporary coordinator listing ONLY the new shard group 1 to provision policy `p`.
    {
        let temp_coord_addr = format!("127.0.0.1:{}", free_port());
        let mr_spec_1 = format!("1=2@http://{s1_http}|{s1_raft}");
        let _temp_coord = ChildGuard::new(
            Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    &temp_coord_addr,
                    "--state-dir",
                    dir.join("temp_coord_state").to_str().unwrap(),
                    "--api-keys-file",
                    keys_file.to_str().unwrap(),
                    "--multi-raft-shards",
                    &mr_spec_1,
                    "--raft-peer-token",
                    tok,
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn temporary mr coord"),
        );
        wait_until(Duration::from_secs(15), "temp mr coord ready", || {
            http_req(&temp_coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
        });
        let (pst1, pbody1) = sql_exec(&temp_coord_addr, &admin_hdrs, policy_sql);
        assert_eq!(pst1, 200, "CREATE POLICY via temporary coordinator failed: {pbody1}");
    }

    // Retry rebalance on the live coordinator -> 200 COMMITTED, and acme_reader sees only acme.
    let (rc2, rb2) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &admin_hdrs,
        Some(rebal_body.as_bytes()),
    )
    .unwrap();
    assert_eq!(rc2, 200, "Multi-Raft rebalance after policy parity failed {rc2}: {rb2}");
    assert!(rb2.contains("\"phase\":\"COMMITTED\""), "{rb2}");

    let (qst, qbody) = sql_exec(
        &coord_addr,
        &reader_hdrs,
        "SELECT project_id, count() FROM spans GROUP BY project_id",
    );
    assert_eq!(qst, 200, "acme_reader query failed: {qbody}");
    assert!(qbody.contains("acme"), "expected acme row: {qbody}");
    assert!(
        !qbody.contains("globex"),
        "acme_reader must only observe acme rows after Multi-Raft rebalance: {qbody}"
    );

    let _ = fs::remove_dir_all(&dir);
}

fn post_migration_record(coord_addr: &str, version: &str, statements: &[&str]) -> (u16, String) {
    let mut obj = BTreeMap::new();
    obj.insert("version".into(), JsonValue::String(version.into()));
    obj.insert(
        "statements".into(),
        JsonValue::Array(
            statements
                .iter()
                .map(|s| JsonValue::String((*s).into()))
                .collect(),
        ),
    );
    let body = JsonValue::Object(obj).to_canonical_string();
    http_req(
        coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        &[],
        Some(body.as_bytes()),
    )
    .expect("POST /api/v1/admin/migrations/record")
}

fn shard_lists_migration_version(shard_addr: &str, version: &str) -> bool {
    let (st, body) = http_req(shard_addr, "GET", "/api/v1/admin/migrations", &[], None)
        .expect("GET /api/v1/admin/migrations");
    assert_eq!(st, 200, "GET /api/v1/admin/migrations on {shard_addr}: {body}");
    let val = json::parse(&body).expect("parse migrations JSON");
    val.get("migrations")
        .and_then(|m| m.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|r| r.get("version").and_then(|v| v.as_str()) == Some(version))
        })
}

fn shard_has_table(shard_addr: &str, table_name: &str) -> bool {
    let (st, body) = sql_exec(shard_addr, &[], "SHOW TABLES");
    assert_eq!(st, 200, "SHOW TABLES on {shard_addr}: {body}");
    let val = json::parse(&body).expect("parse SHOW TABLES JSON");
    val.get("rows")
        .and_then(|r| r.as_array())
        .is_some_and(|rows| {
            rows.iter().any(|row| match row {
                JsonValue::Array(a) => a
                    .first()
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(table_name)),
                JsonValue::Object(m) => m
                    .get("table_name")
                    .or_else(|| m.get("name"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(table_name)),
                _ => false,
            })
        })
}

fn rebalance_status_phase_and_id(coord_addr: &str) -> (String, String) {
    let (st, body) = http_req(coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
        .expect("GET /api/v1/cluster/rebalance/status");
    assert_eq!(st, 200, "rebalance status HTTP {st}: {body}");
    let val = json::parse(&body).expect("parse rebalance status");
    let phase = val
        .get("phase")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mig_id = val
        .get("migration_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    (phase, mig_id)
}

#[test]
fn test_12_migrations_refused_during_rebalance_phases_and_recorded_repeat_allowed() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_mig_refusal");

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();
    wait_until(Duration::from_secs(10), "all 4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let proxy3 = FaultProxy::spawn(shard_addrs[3].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, None);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Ingest 300 one-span traces of user `u1` plus one trace of `u_purge` that routes to shard 3.
    ingest_n_spans(&coord_addr, 300, "u1", 0xAA10_0000_0000_0001u128);
    let mut ring4 = trajectdb::ConsistentHashRing::new(128);
    for s in 0..4u32 {
        ring4.add_shard(s, vec![format!("s{s}")]);
    }
    let mut purge_tid = String::new();
    for i in 0..500u128 {
        let tid = format!("{:032x}", 0xAA20_0000_0000_0001u128 + i);
        if ring4.route(&tid).map(|sg| sg.shard_id) == Some(3) {
            purge_tid = tid;
            break;
        }
    }
    assert!(!purge_tid.is_empty(), "must find a trace routing to shard 3");
    let purge_batch = format!(
        r#"[{{"trace_id":"{purge_tid}","span_id":"{:016x}","name":"purge_sp","user_id":"u_purge","start_ns":1760000000000000000,"end_ns":1760000000000000500}}]"#,
        0x9900_0000_0000_0001u64
    );
    let (pst, pbody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(purge_batch.as_bytes()),
    )
    .unwrap();
    assert!((200..300).contains(&pst), "ingest purge_tid failed {pst}: {pbody}");

    // Record version 800 BEFORE the move so we can verify the already-recorded repeat exception.
    let (pre_st, pre_body) = post_migration_record(
        &coord_addr,
        "800",
        &["CREATE TABLE pre_move_t (id Int64) ENGINE=MergeTree ORDER BY id"],
    );
    assert_eq!(pre_st, 200, "pre-move migration 800 failed: {pre_body}");
    assert!(pre_body.contains(r#""replicas_acked":3"#), "{pre_body}");
    assert!(
        json::parse(&pre_body).unwrap().get("not_sent_to").is_none(),
        "pre-move migration must omit not_sent_to: {pre_body}"
    );

    let delete_user_sql = "DELETE USER 'u1'";
    let purge_trace_sql = format!("PURGE TRACE '{purge_tid}'");
    let create_table_sql = "CREATE TABLE during_move_t (id Int64) ENGINE=MergeTree ORDER BY id";

    let assert_refused_in_phase = |expected_phase: &str, expected_mig_id: &str| {
        for (ver, sql) in [
            ("900", delete_user_sql),
            ("901", purge_trace_sql.as_str()),
            ("902", create_table_sql),
        ] {
            let (st, body) = post_migration_record(&coord_addr, ver, &[sql]);
            assert_eq!(
                st, 409,
                "version {ver} in {expected_phase} must return 409, got {st}: {body}"
            );
            assert!(
                body.contains("no migration was run"),
                "409 body in {expected_phase} must say no migration was run: {body}"
            );
            assert!(
                body.contains(expected_phase),
                "409 body must name phase {expected_phase}: {body}"
            );
            assert!(
                !expected_mig_id.is_empty() && body.contains(expected_mig_id),
                "409 body must name migration_id {expected_mig_id}: {body}"
            );
            assert!(
                body.contains("if the move cannot be finished, see scale-out.md"),
                "409 body in {expected_phase} must reference scale-out.md: {body}"
            );
            if expected_phase == "PRUNING" {
                assert!(
                    body.contains(
                        "wait until the clean-up has finished; if other shards already list this version, leave out its DELETE statements"
                    ),
                    "409 body in PRUNING must carry post-cutover guidance: {body}"
                );
            } else {
                assert!(
                    body.contains(
                        "a shard is being added; wait until the rebalance has finished or abort it, then send the migration"
                    ),
                    "409 body in {expected_phase} must carry pre-cutover guidance: {body}"
                );
            }
            for (sid, saddr) in shard_addrs.iter().enumerate() {
                assert!(
                    !shard_lists_migration_version(saddr, ver),
                    "shard {sid} must NOT list refused version {ver} during {expected_phase}"
                );
            }
        }
    };

    // Pause in BACKFILLING at shard 0 export, VERIFYING at shard 3 flush, and PRUNING at shard 0 prune.
    proxy0.cfg.lock().unwrap().hold_export = true;
    proxy3.cfg.lock().unwrap().hold_flush = true;
    proxy0.cfg.lock().unwrap().hold_prune = true;

    let ca_bg = coord_addr.clone();
    let p3_addr = proxy3.listen_addr.clone();
    let rebal_thread = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":3,"endpoints":["http://{p3_addr}"]}}"#);
        http_req(
            &ca_bg,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
        .expect("POST rebalance")
    });

    // 1. BACKFILLING: fresh migrations return 409; version 800 recorded before the move returns 200.
    wait_until(Duration::from_secs(10), "rebalance held in BACKFILLING", || {
        proxy0.held_export_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "BACKFILLING"
    });
    let (_, mig_id) = rebalance_status_phase_and_id(&coord_addr);
    assert!(!mig_id.is_empty(), "expected non-empty migration_id");
    assert_refused_in_phase("BACKFILLING", &mig_id);
    let (rep_bf_st, rep_bf_body) = post_migration_record(
        &coord_addr,
        "800",
        &["CREATE TABLE pre_move_t (id Int64) ENGINE=MergeTree ORDER BY id"],
    );
    assert_eq!(
        rep_bf_st, 200,
        "pre-move recorded version 800 must still return 200 in BACKFILLING: {rep_bf_body}"
    );
    let expected_new_ep = format!("http://{}", proxy3.listen_addr);
    assert_eq!(
        json::parse(&rep_bf_body)
            .unwrap()
            .get("not_sent_to")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>()),
        Some(vec![expected_new_ep.as_str()]),
        "BACKFILLING repeat must report new shard in not_sent_to: {rep_bf_body}"
    );

    // Advance BACKFILLING -> VERIFYING.
    proxy0.release_held_export.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_export = false;

    // 2. VERIFYING: fresh migrations return 409; version 800 recorded before the move returns 200.
    wait_until(Duration::from_secs(10), "rebalance held in VERIFYING", || {
        proxy3.held_flush_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "VERIFYING"
    });
    assert_refused_in_phase("VERIFYING", &mig_id);
    let (rep_vr_st, rep_vr_body) = post_migration_record(
        &coord_addr,
        "800",
        &["CREATE TABLE pre_move_t (id Int64) ENGINE=MergeTree ORDER BY id"],
    );
    assert_eq!(
        rep_vr_st, 200,
        "pre-move recorded version 800 must still return 200 in VERIFYING: {rep_vr_body}"
    );
    assert_eq!(
        json::parse(&rep_vr_body)
            .unwrap()
            .get("not_sent_to")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>()),
        Some(vec![expected_new_ep.as_str()]),
        "VERIFYING repeat must report new shard in not_sent_to: {rep_vr_body}"
    );

    // Advance VERIFYING -> PRUNING.
    proxy3.release_held_flush.store(true, Ordering::Release);
    proxy3.cfg.lock().unwrap().hold_flush = false;

    // 3. PRUNING: fresh migrations return 409 and no shard lists 900/901/902.
    wait_until(Duration::from_secs(10), "rebalance held in PRUNING", || {
        proxy0.held_prune_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "PRUNING"
    });
    assert_refused_in_phase("PRUNING", &mig_id);

    // Release PRUNING -> COMMITTED.
    proxy0.release_held_prune.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_prune = false;

    let (rebal_st, rebal_body) = rebal_thread.join().expect("rebalance joined");
    assert_eq!(rebal_st, 200, "rebalance failed {rebal_st}: {rebal_body}");
    assert!(
        rebal_body.contains(r#""phase":"COMMITTED""#),
        "expected COMMITTED: {rebal_body}"
    );

    // Confirm shard 3 actually received migrated rows of `u1` and `purge_tid` before erasing.
    assert!(
        sql_query_count(&shard_addrs[3], &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
            .unwrap()
            > 0,
        "shard 3 must hold migrated u1 rows before post-commit erasure"
    );
    assert_eq!(
        sql_query_count(
            &shard_addrs[3],
            &[],
            &format!("SELECT count() FROM spans WHERE trace_id = '{purge_tid}'")
        )
        .unwrap(),
        1,
        "shard 3 must hold migrated purge_tid before post-commit purge"
    );

    // 4. After COMMITTED: 900 (DELETE USER), 901 (PURGE TRACE), 902 (CREATE TABLE) all succeed 4/4.
    let (st900, b900) = post_migration_record(&coord_addr, "900", &[delete_user_sql]);
    assert_eq!(st900, 200, "post-commit 900 failed: {b900}");
    let v900 = json::parse(&b900).unwrap();
    assert_eq!(v900.get("replicas_acked").and_then(|v| v.as_i64()), Some(4), "{b900}");
    assert_eq!(v900.get("total_replicas").and_then(|v| v.as_i64()), Some(4), "{b900}");
    assert!(v900.get("not_sent_to").is_none(), "post-commit must omit not_sent_to: {b900}");
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
            .unwrap(),
        0
    );
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        assert!(shard_lists_migration_version(saddr, "900"), "shard {sid} missing 900");
        assert_eq!(
            sql_query_count(saddr, &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
                .unwrap(),
            0,
            "shard {sid} must have 0 rows of u1 after COMMITTED migration 900"
        );
    }

    let (st901, b901) = post_migration_record(&coord_addr, "901", &[purge_trace_sql.as_str()]);
    assert_eq!(st901, 200, "post-commit 901 failed: {b901}");
    let v901 = json::parse(&b901).unwrap();
    assert_eq!(v901.get("replicas_acked").and_then(|v| v.as_i64()), Some(4), "{b901}");
    assert_eq!(v901.get("total_replicas").and_then(|v| v.as_i64()), Some(4), "{b901}");
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        assert!(shard_lists_migration_version(saddr, "901"), "shard {sid} missing 901");
        assert_eq!(
            sql_query_count(
                saddr,
                &[],
                &format!("SELECT count() FROM spans WHERE trace_id = '{purge_tid}'")
            )
            .unwrap(),
            0,
            "shard {sid} must have 0 rows of purged trace after migration 901"
        );
    }

    let (st902, b902) = post_migration_record(&coord_addr, "902", &[create_table_sql]);
    assert_eq!(st902, 200, "post-commit 902 failed: {b902}");
    let v902 = json::parse(&b902).unwrap();
    assert_eq!(v902.get("replicas_acked").and_then(|v| v.as_i64()), Some(4), "{b902}");
    assert_eq!(v902.get("total_replicas").and_then(|v| v.as_i64()), Some(4), "{b902}");
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        assert!(shard_lists_migration_version(saddr, "902"), "shard {sid} missing 902");
        assert!(
            shard_has_table(saddr, "during_move_t"),
            "shard {sid} must have table during_move_t after migration 902"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_13_multiraft_migrations_refused_during_rebalance_and_applied_after_commit() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_mr_mig_refusal");

    let s0_http = format!("127.0.0.1:{}", free_port());
    let s0_raft = format!("127.0.0.1:{}", free_port());
    let s1_http = format!("127.0.0.1:{}", free_port());
    let s1_raft = format!("127.0.0.1:{}", free_port());
    let tok = "mr-mig-refusal-tok";

    let spawn_mr_shard = |name: &str, shard_id: u32, node_id: u64, http: &str, raft: &str| {
        let child = Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join(name).to_str().unwrap(),
                "--node-id",
                name,
                "--bind",
                http,
                "--multi-raft-shard-id",
                &shard_id.to_string(),
                "--multi-raft-node-id",
                &node_id.to_string(),
                "--multi-raft-bind",
                raft,
                "--multi-raft-peers",
                &format!("{node_id}={raft}"),
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "150",
                "--raft-peer-token",
                tok,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr shard");
        ChildGuard::new(child)
    };

    let _s0 = spawn_mr_shard("mr_s0", 0, 1, &s0_http, &s0_raft);
    let _s1 = spawn_mr_shard("mr_s1", 1, 2, &s1_http, &s1_raft);
    wait_until(Duration::from_secs(10), "mr shards healthy", || {
        [&s0_http, &s1_http]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy1 = FaultProxy::spawn(s1_http.clone());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{s0_http}|{s0_raft}");
    let _coord = ChildGuard::new(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &mr_spec,
                "--raft-peer-token",
                tok,
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr coord"),
    );
    wait_until(Duration::from_secs(10), "mr coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    ingest_n_spans(&coord_addr, 60, "u1", 0xBB10_0000_0000_0001u128);
    let mut ring2 = trajectdb::ConsistentHashRing::new(128);
    for s in 0..2u32 {
        ring2.add_shard(s, vec![format!("s{s}")]);
    }
    let mut purge_tid = String::new();
    for i in 0..500u128 {
        let tid = format!("{:032x}", 0xBB20_0000_0000_0001u128 + i);
        if ring2.route(&tid).map(|sg| sg.shard_id) == Some(1) {
            purge_tid = tid;
            break;
        }
    }
    assert!(!purge_tid.is_empty(), "must find a trace routing to shard 1");
    let purge_batch = format!(
        r#"[{{"trace_id":"{purge_tid}","span_id":"{:016x}","name":"mr_purge_sp","user_id":"u_purge","start_ns":1760000000000000000,"end_ns":1760000000000000500}}]"#,
        0x8800_0000_0000_0001u64
    );
    let (pst, pbody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(purge_batch.as_bytes()),
    )
    .unwrap();
    assert!((200..300).contains(&pst), "mr ingest purge_tid failed {pst}: {pbody}");

    // Pre-move migration 800 to test the already-recorded exception in Multi-Raft mode.
    let (pre_st, pre_body) = post_migration_record(
        &coord_addr,
        "800",
        &["CREATE TABLE mr_pre_t (id Int64) ENGINE=MergeTree ORDER BY id"],
    );
    assert_eq!(pre_st, 200, "mr pre-move 800 failed: {pre_body}");
    assert!(
        json::parse(&pre_body).unwrap().get("not_sent_to").is_none(),
        "mr pre-move migration must omit not_sent_to: {pre_body}"
    );

    proxy1.cfg.lock().unwrap().hold_flush = true;
    let ca_bg = coord_addr.clone();
    let p1_addr = proxy1.listen_addr.clone();
    let s1_h = s1_http.clone();
    let s1_r = s1_raft.clone();
    let rebal_thread = thread::spawn(move || {
        let ok_body = format!(
            r#"{{"shard_id":1,"endpoints":["http://{p1_addr}"],"multi_raft_replicas":["2@http://{s1_h}|{s1_r}"]}}"#
        );
        http_req(
            &ca_bg,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(ok_body.as_bytes()),
        )
        .expect("POST mr rebalance")
    });

    wait_until(Duration::from_secs(10), "mr rebalance held in VERIFYING", || {
        proxy1.held_flush_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "VERIFYING"
    });
    let (_, mig_id) = rebalance_status_phase_and_id(&coord_addr);
    assert!(!mig_id.is_empty());

    // Pre-move recorded version 800 returns 200 during VERIFYING with `not_sent_to` naming shard 1.
    let (rep_st, rep_body) = post_migration_record(
        &coord_addr,
        "800",
        &["CREATE TABLE mr_pre_t (id Int64) ENGINE=MergeTree ORDER BY id"],
    );
    assert_eq!(rep_st, 200, "mr pre-move repeat 800 failed: {rep_body}");
    let expected_mr_new_ep = format!("http://{}", proxy1.listen_addr);
    assert_eq!(
        json::parse(&rep_body)
            .unwrap()
            .get("not_sent_to")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|e| e.as_str()).collect::<Vec<_>>()),
        Some(vec![expected_mr_new_ep.as_str()]),
        "mr VERIFYING repeat must report new shard in not_sent_to: {rep_body}"
    );

    // Fresh migrations (DELETE USER, PURGE TRACE, CREATE TABLE) return 409 during VERIFYING.
    let purge_sql = format!("PURGE TRACE '{purge_tid}'");
    let create_sql = "CREATE TABLE mr_during_t (id Int64) ENGINE=MergeTree ORDER BY id";
    for (ver, sql) in [
        ("900", "DELETE USER 'u1'"),
        ("901", purge_sql.as_str()),
        ("902", create_sql),
    ] {
        let (st, body) = post_migration_record(&coord_addr, ver, &[sql]);
        assert_eq!(st, 409, "mr version {ver} must return 409, got {st}: {body}");
        assert!(body.contains("no migration was run"), "{body}");
        assert!(
            body.contains(
                "a shard is being added; wait until the rebalance has finished or abort it, then send the migration"
            ),
            "{body}"
        );
        assert!(body.contains("if the move cannot be finished, see scale-out.md"), "{body}");
        assert!(body.contains("VERIFYING"), "{body}");
        assert!(body.contains(&mig_id), "{body}");
        assert!(!shard_lists_migration_version(&s0_http, ver), "mr s0 listed {ver}");
        assert!(!shard_lists_migration_version(&s1_http, ver), "mr s1 listed {ver}");
    }

    // Release VERIFYING flush -> COMMITTED.
    proxy1.release_held_flush.store(true, Ordering::Release);
    proxy1.cfg.lock().unwrap().hold_flush = false;
    let (ost, obody) = rebal_thread.join().expect("mr rebalance joined");
    assert_eq!(ost, 200, "mr rebalance failed {ost}: {obody}");
    assert!(obody.contains(r#""phase":"COMMITTED""#), "{obody}");
    assert!(
        sql_query_count(&s1_http, &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
            .unwrap()
            > 0,
        "mr s1 must have migrated u1 rows before post-commit erasure"
    );

    // After COMMITTED: all three migrations apply across both Multi-Raft shards.
    let (st900, b900) = post_migration_record(&coord_addr, "900", &["DELETE USER 'u1'"]);
    assert_eq!(st900, 200, "mr post-commit 900 failed: {b900}");
    let v900 = json::parse(&b900).unwrap();
    assert_eq!(v900.get("replicas_acked").and_then(|v| v.as_i64()), Some(2), "{b900}");
    assert_eq!(v900.get("total_replicas").and_then(|v| v.as_i64()), Some(2), "{b900}");
    assert!(v900.get("not_sent_to").is_none(), "mr post-commit must omit not_sent_to: {b900}");
    for (sid, saddr) in [&s0_http, &s1_http].iter().enumerate() {
        assert!(shard_lists_migration_version(saddr, "900"), "mr shard {sid} missing 900");
        assert_eq!(
            sql_query_count(saddr, &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
                .unwrap(),
            0,
            "mr shard {sid} must have 0 rows of u1"
        );
    }

    let (st901, b901) = post_migration_record(&coord_addr, "901", &[purge_sql.as_str()]);
    assert_eq!(st901, 200, "mr post-commit 901 failed: {b901}");
    for (sid, saddr) in [&s0_http, &s1_http].iter().enumerate() {
        assert_eq!(
            sql_query_count(
                saddr,
                &[],
                &format!("SELECT count() FROM spans WHERE trace_id = '{purge_tid}'")
            )
            .unwrap(),
            0,
            "mr shard {sid} must have 0 rows of purged trace"
        );
    }

    let (st902, b902) = post_migration_record(&coord_addr, "902", &[create_sql]);
    assert_eq!(st902, 200, "mr post-commit 902 failed: {b902}");
    for (sid, saddr) in [&s0_http, &s1_http].iter().enumerate() {
        assert!(
            shard_has_table(saddr, "mr_during_t"),
            "mr shard {sid} must have mr_during_t"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_14_in_flight_migration_holds_rebalance_in_preparing_and_times_out_after_15s() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_mig_preparing_wait");

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();
    wait_until(Duration::from_secs(10), "all 4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, None);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    ingest_n_spans(&coord_addr, 60, "u_timeout", 0xCC10_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 120, "u1", 0xCC20_0000_0000_0001u128);
    ingest_n_spans(&coord_addr, 60, "u_keep", 0xCC30_0000_0000_0001u128);

    // Sub-case A: hold a migration at shard 0 for over 15 seconds -> rebalance returns 503, ABORTED.
    proxy0.cfg.lock().unwrap().hold_migration_record = true;
    let ca_mig_a = coord_addr.clone();
    let mig_a = thread::spawn(move || {
        post_migration_record(&ca_mig_a, "910", &["DELETE USER 'u_timeout'"])
    });
    wait_until(
        Duration::from_secs(5),
        "migration 910 held at shard 0 proxy",
        || proxy0.held_migration_waiting.load(Ordering::Acquire) >= 1,
    );

    let rebal_start = Instant::now();
    let ca_rb_a = coord_addr.clone();
    let s3_a = shard_addrs[3].clone();
    let rebal_a = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":3,"endpoints":["http://{s3_a}"]}}"#);
        http_req(
            &ca_rb_a,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
        .expect("POST rebalance timeout case")
    });

    wait_until(Duration::from_secs(5), "rebalance waiting in PREPARING", || {
        rebalance_status_phase_and_id(&coord_addr).0 == "PREPARING"
    });
    let (rb_a_st, rb_a_body) = rebal_a.join().expect("rebalance timeout joined");
    let elapsed = rebal_start.elapsed();
    assert_eq!(
        rb_a_st, 503,
        "rebalance blocked >15s by in-flight migration must return 503, got {rb_a_st}: {rb_a_body}"
    );
    assert!(
        elapsed >= Duration::from_secs(14),
        "rebalance must wait for the 15 s pre-migration quiescence timeout (elapsed {elapsed:?})"
    );
    assert_eq!(
        rebalance_status_phase_and_id(&coord_addr).0,
        "ABORTED",
        "timed-out rebalance must settle in ABORTED"
    );

    // Release migration 910 and reset proxy0.
    proxy0.release_held_migration.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_migration_record = false;
    let (mig_a_st, mig_a_body) = mig_a.join().expect("migration 910 joined");
    assert_eq!(mig_a_st, 200, "released migration 910 failed: {mig_a_body}");
    proxy0.reset();

    // Sub-case B: hold migration 911 (DELETE USER u1) at shard 0, start rebalance -> stays in
    // PREPARING until released, then completes COMMITTED with 0 rows of u1 on every shard.
    proxy0.cfg.lock().unwrap().hold_migration_record = true;
    let ca_mig_b = coord_addr.clone();
    let mig_b = thread::spawn(move || {
        post_migration_record(&ca_mig_b, "911", &["DELETE USER 'u1'"])
    });
    wait_until(
        Duration::from_secs(5),
        "migration 911 held at shard 0 proxy",
        || proxy0.held_migration_waiting.load(Ordering::Acquire) >= 1,
    );

    let ca_rb_b = coord_addr.clone();
    let s3_b = shard_addrs[3].clone();
    let rebal_b = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":3,"endpoints":["http://{s3_b}"]}}"#);
        http_req(
            &ca_rb_b,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
        .expect("POST rebalance release case")
    });

    wait_until(Duration::from_secs(5), "rebalance enters PREPARING", || {
        rebalance_status_phase_and_id(&coord_addr).0 == "PREPARING"
    });
    thread::sleep(Duration::from_millis(600));
    assert_eq!(
        rebalance_status_phase_and_id(&coord_addr).0,
        "PREPARING",
        "rebalance must remain in PREPARING until the held migration finishes"
    );

    proxy0.release_held_migration.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_migration_record = false;

    let (mig_b_st, mig_b_body) = mig_b.join().expect("migration 911 joined");
    assert_eq!(mig_b_st, 200, "migration 911 failed: {mig_b_body}");
    let (rb_b_st, rb_b_body) = rebal_b.join().expect("rebalance release joined");
    assert_eq!(rb_b_st, 200, "rebalance after migration release failed: {rb_b_body}");
    assert!(rb_b_body.contains(r#""phase":"COMMITTED""#), "{rb_b_body}");

    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
            .unwrap(),
        0
    );
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        assert_eq!(
            sql_query_count(saddr, &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
                .unwrap(),
            0,
            "shard {sid} must have 0 rows of u1 after held migration released before backfill"
        );
    }
    assert!(
        sql_query_count(
            &shard_addrs[3],
            &[],
            "SELECT count() FROM spans WHERE user_id = 'u_keep'"
        )
        .unwrap()
            > 0,
        "shard 3 must receive keeper spans from backfill"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_15_unresponsive_replica_during_backfilling_does_not_block_rebalance() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_mig_unresponsive_replica");

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let _shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();
    wait_until(Duration::from_secs(10), "all 4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, None);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    ingest_n_spans(&coord_addr, 120, "u1", 0xDD10_0000_0000_0001u128);

    // Pause rebalance in BACKFILLING and make shard 0 hang forever on GET /api/v1/admin/migrations.
    {
        let mut c = proxy0.cfg.lock().unwrap();
        c.hold_export = true;
        c.hold_migrations_get = true;
    }

    let ca_rb = coord_addr.clone();
    let s3_addr = shard_addrs[3].clone();
    let rebal_thread = thread::spawn(move || {
        let body = format!(
            r#"{{"shard_id":3,"endpoints":["http://{s3_addr}"],"quiescence_timeout_ms":5000}}"#
        );
        http_req(
            &ca_rb,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
        .expect("POST rebalance")
    });

    wait_until(Duration::from_secs(10), "rebalance held in BACKFILLING", || {
        proxy0.held_export_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "BACKFILLING"
    });
    let (_, mig_id) = rebalance_status_phase_and_id(&coord_addr);
    assert!(!mig_id.is_empty());

    // Start a migration request during BACKFILLING; its history probe hangs on shard 0.
    let ca_mig = coord_addr.clone();
    let mig_thread = thread::spawn(move || {
        post_migration_record(&ca_mig, "960", &["DELETE USER 'u1'"])
    });
    wait_until(
        Duration::from_secs(5),
        "migration history probe hanging on unresponsive shard 0",
        || proxy0.held_migrations_get_waiting.load(Ordering::Acquire) >= 1,
    );

    // Release BACKFILLING export WHILE the history probe is still unanswered. Because the
    // coordinator dropped its write-epoch guard before probing shard histories, the rebalance
    // must advance through cutover + quiescence drain and reach COMMITTED well within budget.
    let resume_start = Instant::now();
    proxy0.release_held_export.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_export = false;

    let (rb_st, rb_body) = rebal_thread.join().expect("rebalance joined");
    let elapsed = resume_start.elapsed();
    assert_eq!(
        rb_st, 200,
        "rebalance must commit even while migration history probe hangs (elapsed {elapsed:?}): {rb_body}"
    );
    assert!(rb_body.contains(r#""phase":"COMMITTED""#), "{rb_body}");
    assert!(
        proxy0.held_migrations_get_waiting.load(Ordering::Acquire) >= 1,
        "history probe must still be hanging on shard 0 when rebalance commits"
    );

    // Now drop the unresponsive connection (returning EOF); the migration thread must still
    // refuse with 409 (using its pre-cutover snapshot) and never broadcast to the stale 3-shard ring.
    proxy0
        .release_held_migrations_get
        .store(true, Ordering::Release);
    let (mig_st, mig_body) = mig_thread.join().expect("migration joined");
    assert_eq!(
        mig_st, 409,
        "hanging migration probe that started in BACKFILLING must still refuse with 409: {mig_body}"
    );
    assert!(mig_body.contains("no migration was run"), "{mig_body}");
    assert!(mig_body.contains("BACKFILLING"), "{mig_body}");
    assert!(mig_body.contains(&mig_id), "{mig_body}");
    assert!(
        mig_body.contains("if the move cannot be finished, see scale-out.md"),
        "{mig_body}"
    );
    for (sid, saddr) in shard_addrs.iter().enumerate() {
        assert!(
            !shard_lists_migration_version(saddr, "960"),
            "shard {sid} must not list refused version 960"
        );
    }
    assert!(
        sql_query_count(&shard_addrs[3], &[], "SELECT count() FROM spans WHERE user_id = 'u1'")
            .unwrap()
            > 0,
        "shard 3 must hold migrated u1 rows"
    );

    let _ = fs::remove_dir_all(&dir);
}

// ── Two-Coordinator Rebalance Erasure Consistency Tests ──────────────────────────────────────────

fn http_req_raw_timeout(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Duration,
) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid socket addr"),
        Duration::from_secs(5),
    )?;
    stream.set_read_timeout(Some(read_timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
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

fn http_req_timeout(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    read_timeout: Duration,
) -> std::io::Result<(u16, String)> {
    let (st, _ct, bytes) = http_req_raw_timeout(addr, method, path, headers, body, read_timeout)?;
    Ok((st, String::from_utf8_lossy(&bytes).into_owned()))
}

struct GateRule {
    id: &'static str,
    method: &'static str,
    bare_path: &'static str,
    query_contains: Option<String>,
    query_excludes: Vec<String>,
    target_occurrences: Option<std::collections::HashSet<usize>>,
    synthetic_response: Option<(u16, String)>,
    matched_count: usize,
    armed: bool,
}

struct HeldGateRequest {
    rule_id: &'static str,
    path: String,
    body: Vec<u8>,
    released: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

struct RecordedGateRequest {
    method: String,
    path: String,
    status: u16,
}

#[derive(Default)]
struct GateProxyInner {
    rules: Vec<GateRule>,
    held: Vec<HeldGateRequest>,
    started: Vec<(String, String)>,
    recorded: Vec<RecordedGateRequest>,
}

struct GateProxy {
    listen_addr: String,
    state: Arc<(Mutex<GateProxyInner>, std::sync::Condvar)>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl GateProxy {
    fn spawn(upstream: String) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind gate proxy");
        let listen_addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();

        let state = Arc::new((Mutex::new(GateProxyInner::default()), std::sync::Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = state.clone();
        let stop_bg = stop.clone();

        let join = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let up = upstream.clone();
                        let st = st_bg.clone();
                        let sp = stop_bg.clone();
                        thread::spawn(move || {
                            let _ = handle_gate_proxy_conn(stream, &up, &st, &sp);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            listen_addr,
            state,
            stop,
            join: Some(join),
        }
    }

    fn add_rule(
        &self,
        id: &'static str,
        method: &'static str,
        bare_path: &'static str,
        query_contains: Option<&str>,
        query_excludes: &[&str],
        target_occurrences: Option<&[usize]>,
    ) {
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap();
        g.rules.push(GateRule {
            id,
            method,
            bare_path,
            query_contains: query_contains.map(str::to_string),
            query_excludes: query_excludes.iter().map(|s| (*s).to_string()).collect(),
            target_occurrences: target_occurrences.map(|s| s.iter().copied().collect()),
            synthetic_response: None,
            matched_count: 0,
            armed: true,
        });
        cv.notify_all();
    }

    fn add_synthetic_status_rule(
        &self,
        id: &'static str,
        method: &'static str,
        bare_path: &'static str,
        target_occurrences: &[usize],
        status: u16,
        body: &str,
    ) {
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap();
        g.rules.push(GateRule {
            id,
            method,
            bare_path,
            query_contains: None,
            query_excludes: Vec::new(),
            target_occurrences: Some(target_occurrences.iter().copied().collect()),
            synthetic_response: Some((status, body.to_string())),
            matched_count: 0,
            armed: true,
        });
        cv.notify_all();
    }

    fn disarm(&self, rule_id: &str) {
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap();
        for r in &mut g.rules {
            if r.id == rule_id {
                r.armed = false;
            }
        }
        cv.notify_all();
    }

    fn wait_for_held(&self, rule_id: &str, timeout: Duration) -> (String, Vec<u8>) {
        let (lock, cv) = &*self.state;
        let deadline = Instant::now() + timeout;
        let mut g = lock.lock().unwrap();
        loop {
            if let Some(item) = g.held.iter().find(|h| h.rule_id == rule_id) {
                return (item.path.clone(), item.body.clone());
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out after {timeout:?} waiting for GateProxy rule '{rule_id}'"
            );
            let (ng, _) = cv.wait_timeout(g, rem).unwrap();
            g = ng;
        }
    }

    fn release_one(&self, rule_id: &str) {
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap();
        if let Some(pos) = g.held.iter().position(|h| h.rule_id == rule_id) {
            let item = g.held.remove(pos);
            let (rl, rcv) = &*item.released;
            *rl.lock().unwrap() = true;
            rcv.notify_all();
            cv.notify_all();
        }
    }

    fn release_all_and_disarm(&self) {
        let (lock, cv) = &*self.state;
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        for r in &mut g.rules {
            r.armed = false;
        }
        for item in g.held.drain(..) {
            let (rl, rcv) = &*item.released;
            *rl.lock().unwrap_or_else(|e| e.into_inner()) = true;
            rcv.notify_all();
        }
        cv.notify_all();
    }

    fn count_started(&self, method: &str, bare_path: &str) -> usize {
        let (lock, _) = &*self.state;
        let g = lock.lock().unwrap();
        g.started
            .iter()
            .filter(|(m, p)| m == method && p.split('?').next().unwrap_or(p) == bare_path)
            .count()
    }

    fn count_recorded_status(&self, method: &str, bare_path: &str, status: u16) -> usize {
        let (lock, _) = &*self.state;
        let g = lock.lock().unwrap();
        g.recorded
            .iter()
            .filter(|r| {
                r.method == method
                    && r.path.split('?').next().unwrap_or(&r.path) == bare_path
                    && r.status == status
            })
            .count()
    }

    fn wait_for_recorded_status(
        &self,
        method: &str,
        bare_path: &str,
        status: u16,
        min_count: usize,
        timeout: Duration,
    ) {
        let (lock, cv) = &*self.state;
        let deadline = Instant::now() + timeout;
        let mut g = lock.lock().unwrap();
        loop {
            let cnt = g
                .recorded
                .iter()
                .filter(|r| {
                    r.method == method
                        && r.path.split('?').next().unwrap_or(&r.path) == bare_path
                        && r.status == status
                })
                .count();
            if cnt >= min_count {
                return;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(
                !rem.is_zero(),
                "timed out after {timeout:?} waiting for {min_count}x {method} {bare_path} HTTP {status} (got {cnt})"
            );
            let (ng, _) = cv.wait_timeout(g, rem).unwrap();
            g = ng;
        }
    }
}

impl Drop for GateProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.release_all_and_disarm();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_gate_proxy_conn(
    stream: TcpStream,
    upstream: &str,
    state: &Arc<(Mutex<GateProxyInner>, std::sync::Condvar)>,
    stop: &Arc<AtomicBool>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);

    loop {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let mut req_line = String::new();
        let n = reader.read_line(&mut req_line)?;
        if n == 0 {
            break;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            break;
        }
        let method = parts[0].to_string();
        let path = parts[1].to_string();
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut content_len = 0usize;
        let mut conn_close = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let t = line.trim_end_matches(['\r', '\n']);
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vv = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vv.parse().unwrap_or(0);
                } else if kl == "connection" && vv.eq_ignore_ascii_case("close") {
                    conn_close = true;
                }
                headers.push((k.trim().to_string(), vv));
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body)?;
        }

        let bare = path.split('?').next().unwrap_or(&path);
        let query = path.split_once('?').map(|(_, q)| q).unwrap_or("");
        let (hold_gate, synthetic_reply) = {
            let (lock, cv) = &**state;
            let mut g = lock.lock().unwrap();
            g.started.push((method.clone(), path.clone()));
            let mut matched_rule_id: Option<&'static str> = None;
            let mut matched_synth: Option<(u16, String)> = None;
            for r in &mut g.rules {
                if !r.armed || r.method != method || r.bare_path != bare {
                    continue;
                }
                if let Some(ref must) = r.query_contains
                    && !query.contains(must.as_str())
                {
                    continue;
                }
                if r.query_excludes.iter().any(|ex| query.contains(ex.as_str())) {
                    continue;
                }
                r.matched_count += 1;
                let should_trigger = r
                    .target_occurrences
                    .as_ref()
                    .is_none_or(|occ| occ.contains(&r.matched_count));
                if should_trigger {
                    if let Some(ref synth) = r.synthetic_response {
                        matched_synth = Some(synth.clone());
                    } else {
                        matched_rule_id = Some(r.id);
                    }
                    break;
                }
            }
            if let Some(synth) = matched_synth {
                (None, Some(synth))
            } else if let Some(rule_id) = matched_rule_id {
                let gate = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
                g.held.push(HeldGateRequest {
                    rule_id,
                    path: path.clone(),
                    body: body.clone(),
                    released: gate.clone(),
                });
                cv.notify_all();
                (Some(gate), None)
            } else {
                (None, None)
            }
        };

        if let Some(gate) = hold_gate {
            let (rl, rcv) = &*gate;
            let mut done = rl.lock().unwrap();
            while !*done && !stop.load(Ordering::Acquire) {
                let (nd, _) = rcv.wait_timeout(done, Duration::from_millis(50)).unwrap();
                done = nd;
            }
        }

        let (st, resp_ct, resp_bytes) = if let Some((code, body_str)) = synthetic_reply {
            (code, "application/json; charset=utf-8".to_string(), body_str.into_bytes())
        } else {
            let fwd_hdrs: Vec<(&str, &str)> = headers
                .iter()
                .filter(|(k, _)| {
                    !k.eq_ignore_ascii_case("host")
                        && !k.eq_ignore_ascii_case("content-length")
                        && !k.eq_ignore_ascii_case("connection")
                })
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            http_req_raw_timeout(
                upstream,
                &method,
                &path,
                &fwd_hdrs,
                if body.is_empty() { None } else { Some(&body) },
                Duration::from_secs(60),
            )?
        };
        {
            let (lock, cv) = &**state;
            let mut g = lock.lock().unwrap();
            g.recorded.push(RecordedGateRequest {
                method: method.clone(),
                path: path.clone(),
                status: st,
            });
            cv.notify_all();
        }
        let conn_hdr = if conn_close { "close" } else { "keep-alive" };
        write!(
            writer,
            "HTTP/1.1 {st} OK\r\nContent-Type: {resp_ct}\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n",
            resp_bytes.len()
        )?;
        writer.write_all(&resp_bytes)?;
        writer.flush()?;
        if conn_close {
            break;
        }
    }
    Ok(())
}

struct TwoCoordCluster {
    dir: PathBuf,
    _raft: ChildGuard,
    _shards: Vec<ChildGuard>,
    shard_addrs: Vec<String>,
    proxy0: Option<GateProxy>,
    proxy1: Option<GateProxy>,
    proxy3: GateProxy,
    _coord_a: ChildGuard,
    _coord_b: ChildGuard,
    coord_a: String,
    coord_b: String,
}

impl TwoCoordCluster {
    fn spawn(
        prefix: &str,
        use_proxy0: bool,
        api_keys_file: Option<&Path>,
        pre_init_shard: Option<&dyn Fn(&Path)>,
    ) -> Self {
        Self::spawn_with_proxies(prefix, use_proxy0, false, api_keys_file, pre_init_shard)
    }

    fn spawn_with_proxies(
        prefix: &str,
        use_proxy0: bool,
        use_proxy1: bool,
        api_keys_file: Option<&Path>,
        pre_init_shard: Option<&dyn Fn(&Path)>,
    ) -> Self {
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let dir = make_temp_dir(prefix);

        let raft_rpc_addr = format!("127.0.0.1:{}", free_port());
        let raft_http_addr = format!("127.0.0.1:{}", free_port());
        let raft = ChildGuard::new(
            Command::new(bin)
                .args([
                    "raft",
                    "--id",
                    "1",
                    "--bind",
                    &raft_rpc_addr,
                    "--health-bind",
                    &raft_http_addr,
                    "--data",
                    dir.join("raft1").to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn raft"),
        );
        wait_until(Duration::from_secs(15), "raft control plane ready", || {
            http_req(&raft_http_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
        });

        let mut shard_addrs = Vec::new();
        let mut shards = Vec::new();
        for i in 0..4usize {
            let sdir = dir.join(format!("shard_{i}"));
            if let Some(init_fn) = pre_init_shard {
                init_fn(&sdir);
            }
            let addr = format!("127.0.0.1:{}", free_port());
            let mut cmd = Command::new(bin);
            cmd.args([
                "serve",
                "--data",
                sdir.to_str().unwrap(),
                "--node-id",
                &format!("s{i}"),
                "--bind",
                &addr,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
            ]);
            if let Some(kf) = api_keys_file {
                cmd.args(["--api-keys-file", kf.to_str().unwrap()]);
            }
            shards.push(ChildGuard::new(
                cmd.stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn shard"),
            ));
            shard_addrs.push(addr);
        }
        wait_until(Duration::from_secs(15), "4 shards healthy", || {
            shard_addrs
                .iter()
                .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
        });

        let proxy0 = use_proxy0.then(|| GateProxy::spawn(shard_addrs[0].clone()));
        let proxy1 = use_proxy1.then(|| GateProxy::spawn(shard_addrs[1].clone()));
        let proxy3 = GateProxy::spawn(shard_addrs[3].clone());
        let s0_ep = proxy0
            .as_ref()
            .map(|p| p.listen_addr.as_str())
            .unwrap_or(shard_addrs[0].as_str());
        let s1_ep = proxy1
            .as_ref()
            .map(|p| p.listen_addr.as_str())
            .unwrap_or(shard_addrs[1].as_str());
        let shards_spec = format!(
            "0=http://{s0_ep},1=http://{s1_ep},2=http://{s2}",
            s2 = shard_addrs[2]
        );
        let raft_ep_url = format!("http://{raft_http_addr}");

        let spawn_coord = |tag: &str| {
            let bind = format!("127.0.0.1:{}", free_port());
            let sdir = dir.join(format!("coord_{tag}"));
            let child = Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    &bind,
                    "--shards",
                    &shards_spec,
                    "--raft-endpoints",
                    &raft_ep_url,
                    "--state-dir",
                    sdir.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator");
            wait_until(Duration::from_secs(15), "coordinator ready", || {
                http_req(&bind, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
            });
            (bind, ChildGuard::new(child))
        };

        let (coord_a, coord_a_guard) = spawn_coord("a");
        let (coord_b, coord_b_guard) = spawn_coord("b");

        Self {
            dir,
            _raft: raft,
            _shards: shards,
            shard_addrs,
            proxy0,
            proxy1,
            proxy3,
            _coord_a: coord_a_guard,
            _coord_b: coord_b_guard,
            coord_a,
            coord_b,
        }
    }

    fn start_rebalance(&self, auth_hdr: Option<String>) -> thread::JoinHandle<(u16, String)> {
        let coord_a = self.coord_a.clone();
        let body = format!(
            r#"{{"shard_id":3,"endpoints":["http://{}"]}}"#,
            self.proxy3.listen_addr
        );
        thread::spawn(move || {
            let mut hdrs = Vec::new();
            if let Some(ref h) = auth_hdr {
                hdrs.push(("Authorization", h.as_str()));
            }
            http_req_timeout(
                &coord_a,
                "POST",
                "/api/v1/cluster/rebalance",
                &hdrs,
                Some(body.as_bytes()),
                Duration::from_secs(120),
            )
            .expect("rebalance request")
        })
    }

    fn wait_coord_b_status(&self, needle: &str) {
        let coord_b = self.coord_b.clone();
        wait_until(
            Duration::from_secs(15),
            &format!("coord B status contains {needle}"),
            || {
                http_req(&coord_b, "GET", "/api/v1/cluster/rebalance/status", &[], None)
                    .is_ok_and(|(c, b)| c == 200 && b.contains(needle))
            },
        );
    }
}

impl Drop for TwoCoordCluster {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn build_ring(num_shards: u32) -> trajectdb::ConsistentHashRing {
    let mut ring = trajectdb::ConsistentHashRing::new(128);
    for s in 0..num_shards {
        ring.add_shard(s, vec![format!("s{s}")]);
    }
    ring
}

fn collect_trace_ids_matching(
    base: u128,
    count: usize,
    ring3_shard: Option<u32>,
    ring4_shard: Option<u32>,
) -> Vec<String> {
    let r3 = build_ring(3);
    let r4 = build_ring(4);
    let mut out = Vec::with_capacity(count);
    let mut k = 1u128;
    while out.len() < count {
        let tid = format!("{:032x}", base + k);
        k += 1;
        if let Some(s3) = ring3_shard
            && r3.route(&tid).map(|sg| sg.shard_id) != Some(s3)
        {
            continue;
        }
        if let Some(s4) = ring4_shard
            && r4.route(&tid).map(|sg| sg.shard_id) != Some(s4)
        {
            continue;
        }
        out.push(tid);
    }
    out
}

fn ingest_span_batches(
    addr: &str,
    headers: &[(&str, &str)],
    items: &[(String, String, Option<&str>)],
    span_id_base: u64,
) {
    for (chunk_idx, chunk) in items.chunks(500).enumerate() {
        let mut payload = String::from("[");
        for (i, (tid, user_id, project_id)) in chunk.iter().enumerate() {
            if i > 0 {
                payload.push(',');
            }
            let seq = (chunk_idx * 500 + i) as u64;
            let sid = format!("{:016x}", span_id_base + seq);
            let ts = 1_700_000_000_000_000_000u64 + seq;
            if let Some(proj) = project_id {
                payload.push_str(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"sp_{seq}","user_id":"{user_id}","start_ns":{ts},"end_ns":{},"attributes":{{"project_id":"{proj}"}}}}"#,
                    ts + 1_000
                ));
            } else {
                payload.push_str(&format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"sp_{seq}","user_id":"{user_id}","start_ns":{ts},"end_ns":{}}}"#,
                    ts + 1_000
                ));
            }
        }
        payload.push(']');
        let (st, resp) = http_req_timeout(
            addr,
            "POST",
            "/api/v1/spans/batch",
            headers,
            Some(payload.as_bytes()),
            Duration::from_secs(60),
        )
        .expect("span batch ingest");
        assert!((200..300).contains(&st), "span batch ingest HTTP {st}: {resp}");
    }
}

/// Test 1: With two coordinators, hold `POST /api/v1/internal/shard/import` at the new shard and
/// run all four erasure statements (`DELETE USER`, `PURGE TRACE`, `DELETE FROM spans`,
/// `DELETE /api/v1/traces/<id>`) plus `PURGE TRACE` as an admin with a row policy on every shard
/// through Coordinator B for traces present in the held import -> 0 rows after COMMITTED.
/// Repeat with 3,000 traces of `u1` on shard 0 with the second import held -> 0 rows.
#[test]
fn test_12_two_coordinators_erasure_during_held_import_zero_resurrection() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Part A: All four erasure statements + RLS-bound admin PURGE TRACE on every shard.
    {
        let su_key = "rebal-su-admin-key-0123456789";
        let scoped_key = "rebal-scoped-admin-key-987654";
        let key_dir = make_temp_dir("rebal_erasure_keys");
        let keys_file = key_dir.join("api_keys.txt");
        fs::write(&keys_file, format!("admin:{su_key}\n")).unwrap();

        let pre_init = |sdir: &Path| {
            let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(sdir)).unwrap();
            db.create_role(trajectdb::security::RoleDef {
                role_name: "scoped_admin".into(),
                is_superuser: false,
                can_write: true,
                can_admin: true,
                allowed_tables: std::collections::HashSet::from(["*".into()]),
                api_key: None,
                created_ns: 1_700_000_000_000_000_000,
            })
            .unwrap();
            db.set_role_api_key("scoped_admin", Some(scoped_key)).unwrap();
            db.query("CREATE POLICY p_scoped ON spans FOR scoped_admin USING (project_id = 'proj_a')")
                .unwrap();
            db.flush().unwrap();
        };

        let cluster = TwoCoordCluster::spawn(
            "two_coord_all_four_erasure",
            false,
            Some(&keys_file),
            Some(&pre_init),
        );
        let su_auth = format!("Bearer {su_key}");
        let su_hdrs = [("Authorization", su_auth.as_str())];
        let scoped_auth = format!("Bearer {scoped_key}");
        let scoped_hdrs = [("Authorization", scoped_auth.as_str())];

        // 300 traces of u1 (1 span each) + 4 specific traces on shard 0 moving to shard 3 + 20 keepers.
        let mut batch: Vec<(String, String, Option<&str>)> = Vec::new();
        for k in 1..=300u128 {
            batch.push((
                format!("{:032x}", 0x1100_0000_0000_0000u128 + k),
                "u1".into(),
                Some("proj_a"),
            ));
        }
        let target_tids =
            collect_trace_ids_matching(0x1200_0000_0000_0000u128, 4, Some(0), Some(3));
        let tid_purge = target_tids[0].clone();
        let tid_del_spans = target_tids[1].clone();
        let tid_del_rest = target_tids[2].clone();
        let tid_purge_rls = target_tids[3].clone();
        batch.push((tid_purge.clone(), "u_purge".into(), Some("proj_a")));
        batch.push((tid_del_spans.clone(), "u_del_spans".into(), Some("proj_a")));
        batch.push((tid_del_rest.clone(), "u_del_rest".into(), Some("proj_a")));
        batch.push((tid_purge_rls.clone(), "u_purge_rls".into(), Some("proj_a")));
        for k in 1..=20u128 {
            batch.push((
                format!("{:032x}", 0x1300_0000_0000_0000u128 + k),
                "u_keep".into(),
                Some("proj_a"),
            ));
        }
        ingest_span_batches(&cluster.coord_a, &su_hdrs, &batch, 0x1000_0001);

        // Hold the first 5 imports on shard 3 (one per erasure mechanism).
        cluster.proxy3.add_rule(
            "hold_import",
            "POST",
            "/api/v1/internal/shard/import",
            None,
            &[],
            Some(&[1, 2, 3, 4, 5]),
        );

        let rebal = cluster.start_rebalance(Some(su_auth.clone()));
        cluster.wait_coord_b_status("\"dual_write_active\":true");

        // 1. DELETE USER 'u1'
        let (_p1, body1) = cluster
            .proxy3
            .wait_for_held("hold_import", Duration::from_secs(20));
        assert!(
            String::from_utf8_lossy(&body1).contains("\"u1\""),
            "held import #1 must contain u1 rows"
        );
        let (st1, resp1) = sql_exec(&cluster.coord_b, &su_hdrs, "DELETE USER 'u1'");
        assert_eq!(st1, 200, "DELETE USER failed on B: {resp1}");
        assert!(
            resp1.contains("OK (4/4 shards)") && resp1.contains("\"shards_queried\":4"),
            "DELETE USER during active migration must report OK (4/4 shards): {resp1}"
        );
        cluster.proxy3.release_one("hold_import");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/internal/shard/import",
            409,
            1,
            Duration::from_secs(20),
        );

        // 2. PURGE TRACE
        let (_p2, body2) = cluster
            .proxy3
            .wait_for_held("hold_import", Duration::from_secs(20));
        assert!(
            String::from_utf8_lossy(&body2).contains(&tid_purge),
            "held import #2 must contain tid_purge {tid_purge}"
        );
        let (st2, resp2) = sql_exec(
            &cluster.coord_b,
            &su_hdrs,
            &format!("PURGE TRACE '{tid_purge}'"),
        );
        assert_eq!(st2, 200, "PURGE TRACE failed on B: {resp2}");
        assert!(
            resp2.contains("OK (4/4 shards)") && resp2.contains("\"shards_queried\":4"),
            "PURGE TRACE during active migration must report OK (4/4 shards): {resp2}"
        );
        cluster.proxy3.release_one("hold_import");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/internal/shard/import",
            409,
            2,
            Duration::from_secs(20),
        );

        // 3. DELETE FROM spans
        let (_p3, body3) = cluster
            .proxy3
            .wait_for_held("hold_import", Duration::from_secs(20));
        assert!(
            String::from_utf8_lossy(&body3).contains(&tid_del_spans),
            "held import #3 must contain tid_del_spans {tid_del_spans}"
        );
        let (st3, resp3) = sql_exec(
            &cluster.coord_b,
            &su_hdrs,
            &format!("DELETE FROM spans WHERE trace_id = '{tid_del_spans}'"),
        );
        assert_eq!(st3, 200, "DELETE FROM spans failed on B: {resp3}");
        assert!(
            resp3.contains("OK (4/4 shards)") && resp3.contains("\"shards_queried\":4"),
            "DELETE FROM spans during active migration must report OK (4/4 shards): {resp3}"
        );
        cluster.proxy3.release_one("hold_import");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/internal/shard/import",
            409,
            3,
            Duration::from_secs(20),
        );

        // 4. DELETE /api/v1/traces/<id>
        let (_p4, body4) = cluster
            .proxy3
            .wait_for_held("hold_import", Duration::from_secs(20));
        assert!(
            String::from_utf8_lossy(&body4).contains(&tid_del_rest),
            "held import #4 must contain tid_del_rest {tid_del_rest}"
        );
        let (st4, resp4) = http_req(
            &cluster.coord_b,
            "DELETE",
            &format!("/api/v1/traces/{tid_del_rest}"),
            &su_hdrs,
            None,
        )
        .unwrap();
        assert_eq!(st4, 200, "DELETE /api/v1/traces failed on B: {resp4}");
        cluster.proxy3.release_one("hold_import");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/internal/shard/import",
            409,
            4,
            Duration::from_secs(20),
        );

        // 5. PURGE TRACE as RLS-bound admin (`scoped_admin` with row policy on every shard)
        let (_p5, body5) = cluster
            .proxy3
            .wait_for_held("hold_import", Duration::from_secs(20));
        assert!(
            String::from_utf8_lossy(&body5).contains(&tid_purge_rls),
            "held import #5 must contain tid_purge_rls {tid_purge_rls}"
        );
        let (st5, resp5) = sql_exec(
            &cluster.coord_b,
            &scoped_hdrs,
            &format!("PURGE TRACE '{tid_purge_rls}'"),
        );
        assert_eq!(st5, 200, "RLS-bound admin PURGE TRACE failed on B: {resp5}");
        assert!(
            resp5.contains("OK (4/4 shards)") && resp5.contains("\"shards_queried\":4"),
            "RLS-bound admin PURGE TRACE during active migration must report OK (4/4 shards): {resp5}"
        );
        cluster.proxy3.disarm("hold_import");
        cluster.proxy3.release_one("hold_import");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/internal/shard/import",
            409,
            5,
            Duration::from_secs(20),
        );

        let (rc, rb) = rebal.join().expect("rebalance join");
        assert_eq!(rc, 200, "rebalance must COMMIT, got {rc}: {rb}");
        assert!(rb.contains("COMMITTED"), "expected COMMITTED: {rb}");

        for sql in [
            "SELECT count(*) FROM spans WHERE user_id = 'u1'".to_string(),
            format!("SELECT count(*) FROM spans WHERE trace_id = '{tid_purge}'"),
            format!("SELECT count(*) FROM spans WHERE trace_id = '{tid_del_spans}'"),
            format!("SELECT count(*) FROM spans WHERE trace_id = '{tid_del_rest}'"),
            format!("SELECT count(*) FROM spans WHERE trace_id = '{tid_purge_rls}'"),
        ] {
            assert_eq!(
                sql_query_count(&cluster.coord_a, &su_hdrs, &sql).unwrap(),
                0,
                "coord A must return 0 for {sql}"
            );
            assert_eq!(
                sql_query_count(&cluster.coord_b, &su_hdrs, &sql).unwrap(),
                0,
                "coord B must return 0 for {sql}"
            );
            for (sid, saddr) in cluster.shard_addrs.iter().enumerate() {
                assert_eq!(
                    sql_query_count(saddr, &su_hdrs, &sql).unwrap(),
                    0,
                    "shard {sid} must return 0 for {sql}"
                );
            }
        }
        assert_eq!(
            sql_query_count(
                &cluster.coord_a,
                &su_hdrs,
                "SELECT count(*) FROM spans WHERE user_id = 'u_keep'"
            )
            .unwrap(),
            20
        );
        let _ = fs::remove_dir_all(&key_dir);
    }

    // Part B: 3,000 traces of u1 on shard 0, second import held -> 0 rows after COMMITTED.
    {
        let cluster = TwoCoordCluster::spawn("two_coord_3000_second_import", false, None, None);
        let u1_tids = collect_trace_ids_matching(0x1400_0000_0000_0000u128, 3_000, Some(0), None);
        let mut batch: Vec<(String, String, Option<&str>)> = u1_tids
            .into_iter()
            .map(|tid| (tid, "u1".into(), None))
            .collect();
        for k in 1..=10u128 {
            batch.push((
                format!("{:032x}", 0x1500_0000_0000_0000u128 + k),
                "u_keep".into(),
                None,
            ));
        }
        ingest_span_batches(&cluster.coord_a, &[], &batch, 0x2000_0001);
        assert_eq!(
            sql_query_count(
                &cluster.shard_addrs[0],
                &[],
                "SELECT count(*) FROM spans WHERE user_id = 'u1'"
            )
            .unwrap(),
            3_000
        );

        // Let import #1 succeed, hold import #2.
        cluster.proxy3.add_rule(
            "hold_second_import",
            "POST",
            "/api/v1/internal/shard/import",
            None,
            &[],
            Some(&[2]),
        );

        let rebal = cluster.start_rebalance(None);
        cluster.wait_coord_b_status("\"dual_write_active\":true");

        let (_path, body) = cluster
            .proxy3
            .wait_for_held("hold_second_import", Duration::from_secs(30));
        assert!(
            String::from_utf8_lossy(&body).contains("\"u1\""),
            "held second import must carry u1 spans"
        );
        assert_eq!(
            cluster.proxy3.count_recorded_status("POST", "/api/v1/internal/shard/import", 201),
            1,
            "first import must already have landed on shard 3"
        );

        let (st, resp) = sql_exec(&cluster.coord_b, &[], "DELETE USER 'u1'");
        assert_eq!(st, 200, "DELETE USER 'u1' on B failed: {resp}");

        cluster.proxy3.disarm("hold_second_import");
        cluster.proxy3.release_one("hold_second_import");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/internal/shard/import",
            409,
            1,
            Duration::from_secs(30),
        );

        let (rc, rb) = rebal.join().expect("rebalance join");
        assert_eq!(rc, 200, "3000-trace rebalance must COMMIT, got {rc}: {rb}");
        assert!(rb.contains("COMMITTED"), "{rb}");

        for (sid, saddr) in cluster.shard_addrs.iter().enumerate() {
            assert_eq!(
                sql_query_count(saddr, &[], "SELECT count(*) FROM spans WHERE user_id = 'u1'")
                    .unwrap(),
                0,
                "shard {sid} must have 0 u1 spans"
            );
        }
        assert_eq!(
            sql_query_count(
                &cluster.coord_a,
                &[],
                "SELECT count(*) FROM spans WHERE user_id = 'u1'"
            )
            .unwrap(),
            0
        );
        assert_eq!(
            sql_query_count(
                &cluster.coord_a,
                &[],
                "SELECT count(*) FROM spans WHERE user_id = 'u_keep'"
            )
            .unwrap(),
            10
        );
    }
}

/// Test 2: Hold `POST /api/v1/scores` at the new shard; send `PURGE TRACE` then `DELETE USER` to
/// Coordinator B -> 0 erased scores after COMMITTED. Then hold `POST /api/v1/scores`, abort the
/// rebalance, and release -> no further score import is sent.
#[test]
fn test_13_two_coordinators_held_score_import_erasure_and_abort() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let post_scores = |coord: &str, items: &[(String, &str, f64)]| {
        for (idx, (tid, sc_id, val)) in items.iter().enumerate() {
            let body = format!(
                r#"{{"score_id":"{sc_id}","trace_id":"{tid}","name":"quality","value_num":{val},"source":"API","version_ns":{}}}"#,
                1_700_000_100_000_000_000u64 + idx as u64
            );
            let (st, resp) =
                http_req(coord, "POST", "/api/v1/scores", &[], Some(body.as_bytes())).unwrap();
            assert!((200..300).contains(&st), "POST /api/v1/scores failed {st}: {resp}");
        }
    };

    // Part A: Hold POST /api/v1/scores; send PURGE TRACE, then DELETE USER, to B -> 0 erased scores.
    {
        let cluster = TwoCoordCluster::spawn("two_coord_scores_erasure", false, None, None);
        let tids = collect_trace_ids_matching(0x2100_0000_0000_0000u128, 4, Some(0), Some(3));
        let tid_purge = tids[0].clone();
        let tid_u1_a = tids[1].clone();
        let tid_u1_b = tids[2].clone();
        let tid_keep = tids[3].clone();

        ingest_span_batches(
            &cluster.coord_a,
            &[],
            &[
                (tid_purge.clone(), "u_sc_purge".into(), None),
                (tid_u1_a.clone(), "u_sc_user".into(), None),
                (tid_u1_b.clone(), "u_sc_user".into(), None),
                (tid_keep.clone(), "u_sc_keep".into(), None),
            ],
            0x3000_0001,
        );
        post_scores(
            &cluster.coord_a,
            &[
                (tid_purge.clone(), "sc_purge_1", 0.1),
                (tid_u1_a.clone(), "sc_user_1", 0.2),
                (tid_u1_b.clone(), "sc_user_2", 0.3),
                (tid_keep.clone(), "sc_keep_1", 0.9),
            ],
        );

        // Hold first two score imports on shard 3 (first for PURGE TRACE, second for DELETE USER).
        cluster.proxy3.add_rule(
            "hold_scores",
            "POST",
            "/api/v1/scores",
            None,
            &[],
            Some(&[1, 2]),
        );

        let rebal = cluster.start_rebalance(None);
        cluster.wait_coord_b_status("\"dual_write_active\":true");

        let (_p1, body1) = cluster
            .proxy3
            .wait_for_held("hold_scores", Duration::from_secs(20));
        assert!(
            String::from_utf8_lossy(&body1).contains("sc_purge_1"),
            "held score batch #1 must contain sc_purge_1"
        );
        let (st1, resp1) = sql_exec(
            &cluster.coord_b,
            &[],
            &format!("PURGE TRACE '{tid_purge}'"),
        );
        assert_eq!(st1, 200, "PURGE TRACE failed on B: {resp1}");
        cluster.proxy3.release_one("hold_scores");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/scores",
            409,
            1,
            Duration::from_secs(20),
        );

        let (_p2, body2) = cluster
            .proxy3
            .wait_for_held("hold_scores", Duration::from_secs(20));
        let b2_str = String::from_utf8_lossy(&body2);
        assert!(!b2_str.contains("sc_purge_1"), "purged score must not be re-exported");
        assert!(
            b2_str.contains("sc_user_1"),
            "held score batch #2 must contain u_sc_user scores"
        );
        let (st2, resp2) = sql_exec(&cluster.coord_b, &[], "DELETE USER 'u_sc_user'");
        assert_eq!(st2, 200, "DELETE USER failed on B: {resp2}");
        cluster.proxy3.disarm("hold_scores");
        cluster.proxy3.release_one("hold_scores");
        cluster.proxy3.wait_for_recorded_status(
            "POST",
            "/api/v1/scores",
            409,
            2,
            Duration::from_secs(20),
        );

        let (rc, rb) = rebal.join().expect("rebalance join");
        assert_eq!(rc, 200, "rebalance must COMMIT, got {rc}: {rb}");
        assert!(rb.contains("COMMITTED"), "{rb}");

        for (sid, saddr) in cluster.shard_addrs.iter().enumerate() {
            assert_eq!(
                sql_query_count(
                    saddr,
                    &[],
                    &format!("SELECT count(*) FROM scores WHERE trace_id = '{tid_purge}'")
                )
                .unwrap(),
                0,
                "shard {sid} must have 0 purged trace scores"
            );
            assert_eq!(
                sql_query_count(
                    saddr,
                    &[],
                    &format!(
                        "SELECT count(*) FROM scores WHERE trace_id IN ('{tid_u1_a}','{tid_u1_b}')"
                    )
                )
                .unwrap(),
                0,
                "shard {sid} must have 0 deleted user scores"
            );
        }
        assert_eq!(
            sql_query_count(&cluster.coord_a, &[], "SELECT count(*) FROM scores").unwrap(),
            1,
            "only keeper score must remain"
        );
    }

    // Part B: Hold POST /api/v1/scores, abort, release -> no further score import.
    {
        let cluster = TwoCoordCluster::spawn("two_coord_scores_abort", false, None, None);
        let tids = collect_trace_ids_matching(0x2200_0000_0000_0000u128, 3, Some(0), Some(3));
        let span_items: Vec<(String, String, Option<&str>)> = tids
            .iter()
            .map(|t| (t.clone(), "u_abort".into(), None))
            .collect();
        ingest_span_batches(&cluster.coord_a, &[], &span_items, 0x3100_0001);
        post_scores(
            &cluster.coord_a,
            &[
                (tids[0].clone(), "sc_ab_1", 0.5),
                (tids[1].clone(), "sc_ab_2", 0.6),
                (tids[2].clone(), "sc_ab_3", 0.7),
            ],
        );

        cluster.proxy3.add_rule("hold_scores", "POST", "/api/v1/scores", None, &[], None);
        let rebal = cluster.start_rebalance(None);

        let _ = cluster
            .proxy3
            .wait_for_held("hold_scores", Duration::from_secs(20));

        let (ab_st, ab_body) =
            http_req(&cluster.coord_a, "POST", "/api/v1/cluster/rebalance/abort", &[], Some(b"{}"))
                .unwrap();
        assert_eq!(ab_st, 200, "abort must succeed: {ab_body}");
        assert!(ab_body.contains("ABORTED"), "{ab_body}");

        cluster.proxy3.disarm("hold_scores");
        cluster.proxy3.release_one("hold_scores");

        let (rc, _rb) = rebal.join().expect("aborted rebalance join");
        assert_ne!(rc, 200, "aborted rebalance must not return 200");
        thread::sleep(Duration::from_millis(300));

        assert_eq!(
            cluster.proxy3.count_started("POST", "/api/v1/scores"),
            1,
            "no further POST /api/v1/scores may be sent after abort and release"
        );
        assert_eq!(
            sql_query_count(&cluster.shard_addrs[3], &[], "SELECT count(*) FROM scores").unwrap(),
            0,
            "aborted target shard must hold 0 scores"
        );
    }
}

/// Test 3: Hold export and erasure at shard 0, and the new shard's flush; release in this exact
/// order (export -> erasure -> flush) -> 0 rows. Repeat in Pruning.
#[test]
fn test_14_two_coordinators_erasure_ordered_new_shard_last_backfill_and_pruning() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    for &in_pruning in &[false, true] {
        let tag = if in_pruning {
            "two_coord_order_pruning"
        } else {
            "two_coord_order_backfill"
        };
        let key_dir = make_temp_dir(&format!("{tag}_keys"));
        let keys_file = key_dir.join("api_keys.txt");
        let admin_key = "rebal-order-admin-key-01234567";
        fs::write(&keys_file, format!("admin:{admin_key}\n")).unwrap();
        let auth_val = format!("Bearer {admin_key}");
        let auth_hdrs = [("Authorization", auth_val.as_str())];

        let cluster = TwoCoordCluster::spawn(tag, true, Some(&keys_file), None);
        let proxy0 = cluster.proxy0.as_ref().unwrap();

        let target_tids =
            collect_trace_ids_matching(0x3100_0000_0000_0000u128, 30, Some(0), Some(3));
        let mut batch: Vec<(String, String, Option<&str>)> = target_tids
            .into_iter()
            .map(|t| (t, "u_ord".into(), None))
            .collect();
        for k in 1..=10u128 {
            batch.push((
                format!("{:032x}", 0x3200_0000_0000_0000u128 + k),
                "u_keep".into(),
                None,
            ));
        }
        ingest_span_batches(&cluster.coord_a, &auth_hdrs, &batch, 0x4000_0001);

        let target_occ = if in_pruning { [2usize] } else { [1usize] };
        proxy0.add_rule(
            "hold_export",
            "GET",
            "/api/v1/internal/shard/export",
            None,
            &["preflight", "limit=1"],
            Some(&target_occ),
        );
        cluster.proxy3.add_rule(
            "hold_flush",
            "POST",
            "/api/v1/admin/flush",
            None,
            &[],
            Some(&target_occ),
        );

        let rebal = cluster.start_rebalance(Some(auth_val.clone()));
        let _ = proxy0.wait_for_held("hold_export", Duration::from_secs(30));

        if in_pruning {
            cluster.wait_coord_b_status("\"phase\":\"PRUNING\"");
        } else {
            cluster.wait_coord_b_status("\"dual_write_active\":true");
        }

        // Now arm shard 0's query gate to hold the erasure from Coordinator B.
        proxy0.add_rule("hold_erasure", "POST", "/api/v1/query", None, &[], None);
        let coord_b = cluster.coord_b.clone();
        let auth_b = auth_val.clone();
        let del_thread = thread::spawn(move || {
            let hdrs = [("Authorization", auth_b.as_str())];
            http_req_timeout(
                &coord_b,
                "POST",
                "/api/v1/query",
                &hdrs,
                Some(br#"{"query":"DELETE USER 'u_ord'"}"#),
                Duration::from_secs(60),
            )
            .expect("DELETE USER on B")
        });

        let _ = proxy0.wait_for_held("hold_erasure", Duration::from_secs(20));
        // Coordinator B must NOT send the erasure to shard 3 while shard 0 has not answered!
        thread::sleep(Duration::from_millis(150));
        assert_eq!(
            cluster.proxy3.count_started("POST", "/api/v1/query"),
            0,
            "[{tag}] Coordinator B must wait for old shards before sending erasure to new shard 3"
        );

        // Release in exact order: 1) export at shard 0, 2) erasure at shard 0, 3) flush at shard 3.
        proxy0.disarm("hold_export");
        proxy0.release_one("hold_export");
        let _ = cluster
            .proxy3
            .wait_for_held("hold_flush", Duration::from_secs(30));

        proxy0.disarm("hold_erasure");
        proxy0.release_one("hold_erasure");
        let (dst, dbody) = del_thread.join().expect("DELETE USER join");
        assert_eq!(dst, 200, "[{tag}] DELETE USER on B failed: {dbody}");

        cluster.proxy3.disarm("hold_flush");
        cluster.proxy3.release_one("hold_flush");
        let (rc, rb) = rebal.join().expect("rebalance join");
        assert_eq!(rc, 200, "[{tag}] rebalance must COMMIT, got {rc}: {rb}");
        assert!(rb.contains("COMMITTED"), "{rb}");

        for (sid, saddr) in cluster.shard_addrs.iter().enumerate() {
            assert_eq!(
                sql_query_count(
                    saddr,
                    &auth_hdrs,
                    "SELECT count(*) FROM spans WHERE user_id = 'u_ord'"
                )
                .unwrap(),
                0,
                "[{tag}] shard {sid} must have 0 erased rows"
            );
        }
        assert_eq!(
            sql_query_count(
                &cluster.coord_a,
                &auth_hdrs,
                "SELECT count(*) FROM spans WHERE user_id = 'u_ord'"
            )
            .unwrap(),
            0
        );
        assert_eq!(
            sql_query_count(
                &cluster.coord_a,
                &auth_hdrs,
                "SELECT count(*) FROM spans WHERE user_id = 'u_keep'"
            )
            .unwrap(),
            10
        );
        let _ = fs::remove_dir_all(&key_dir);
    }
}

/// Test 4: Five erasures sent through Coordinator B between two pages of one source shard
/// invalidate the source export snapshot five times; because the source's `erase_seq` advanced
/// each time, those restarts do not hit the 3-restart cap and the rebalance reaches COMMITTED
/// with 0 erased rows.
#[test]
fn test_15_two_coordinators_five_erasures_between_export_pages_commits() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cluster = TwoCoordCluster::spawn("two_coord_five_erasures_pages", true, None, None);
    let proxy0 = cluster.proxy0.as_ref().unwrap();

    // Seed 2,500 spans on shard 0: 5 users x 20 traces (all moving to shard 3) + 2,400 keepers on
    // shard 0 so shard 0 always spans 2 export pages (PAGE_LIMIT = 2,000) across all 5 erasures.
    let mut batch: Vec<(String, String, Option<&str>)> = Vec::with_capacity(2_500);
    let erased_tids = collect_trace_ids_matching(0x4100_0000_0000_0000u128, 100, Some(0), Some(3));
    for (idx, tid) in erased_tids.into_iter().enumerate() {
        let user = format!("u_e{}", (idx / 20) + 1);
        batch.push((tid, user, None));
    }
    let keeper_tids = collect_trace_ids_matching(0x4200_0000_0000_0000u128, 2_400, Some(0), None);
    for tid in keeper_tids {
        batch.push((tid, "u_keep".into(), None));
    }
    ingest_span_batches(&cluster.coord_a, &[], &batch, 0x5000_0001);
    assert_eq!(
        sql_query_count(&cluster.shard_addrs[0], &[], "SELECT count(*) FROM spans").unwrap(),
        2_500
    );

    proxy0.add_rule(
        "hold_page2",
        "GET",
        "/api/v1/internal/shard/export",
        Some("offset=2000"),
        &[],
        Some(&[1, 2, 3, 4, 5]),
    );

    let rebal = cluster.start_rebalance(None);
    cluster.wait_coord_b_status("\"dual_write_active\":true");

    for i in 1..=5usize {
        let _ = proxy0.wait_for_held("hold_page2", Duration::from_secs(30));
        let (st, resp) = sql_exec(&cluster.coord_b, &[], &format!("DELETE USER 'u_e{i}'"));
        assert_eq!(st, 200, "erasure #{i} on B failed: {resp}");
        proxy0.release_one("hold_page2");
        proxy0.wait_for_recorded_status(
            "GET",
            "/api/v1/internal/shard/export",
            409,
            i,
            Duration::from_secs(30),
        );
    }

    let (rc, rb) = rebal.join().expect("rebalance join");
    assert_eq!(
        rc, 200,
        "rebalance must COMMIT after 5 erasures between export pages, got {rc}: {rb}"
    );
    assert!(rb.contains("COMMITTED"), "{rb}");

    for i in 1..=5usize {
        let q = format!("SELECT count(*) FROM spans WHERE user_id = 'u_e{i}'");
        assert_eq!(sql_query_count(&cluster.coord_a, &[], &q).unwrap(), 0);
        assert_eq!(sql_query_count(&cluster.coord_b, &[], &q).unwrap(), 0);
        for (sid, saddr) in cluster.shard_addrs.iter().enumerate() {
            assert_eq!(
                sql_query_count(saddr, &[], &q).unwrap(),
                0,
                "shard {sid} must have 0 rows for u_e{i}"
            );
        }
    }
    assert_eq!(
        sql_query_count(
            &cluster.coord_a,
            &[],
            "SELECT count(*) FROM spans WHERE user_id = 'u_keep'"
        )
        .unwrap(),
        2_400
    );
    let (st_status, status_body) =
        http_req(&cluster.coord_a, "GET", "/api/v1/cluster/rebalance/status", &[], None).unwrap();
    assert_eq!(st_status, 200, "rebalance status failed: {status_body}");
    let status_val = json::parse(&status_body).expect("valid status JSON");
    assert!(
        status_val
            .get("source_restarts")
            .and_then(|v| v.as_u64())
            .is_some_and(|n| n >= 5),
        "rebalance status must report >= 5 source_restarts after 5 erasures: {status_body}"
    );
    assert!(
        status_val
            .get("last_source_restart_reason")
            .and_then(|v| v.as_str())
            .is_some_and(|r| !r.is_empty()),
        "rebalance status must report last_source_restart_reason: {status_body}"
    );
}

#[test]
fn test_16_two_coordinators_old_shard_503_skips_new_shard_and_idempotent_retry_erases_copied_rows() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cluster = TwoCoordCluster::spawn_with_proxies(
        "two_coord_old_shard_503_idem_retry",
        false,
        true,
        None,
        None,
    );
    let proxy1 = cluster.proxy1.as_ref().expect("proxy1 enabled");

    // Seed traces of u_idem and u_idem_alter on shard 1 that relocate to shard 3, plus keepers.
    let moving_tids = collect_trace_ids_matching(0x6100_0000_0000_0000u128, 30, Some(1), Some(3));
    let alter_tids = collect_trace_ids_matching(0x6150_0000_0000_0000u128, 30, Some(1), Some(3));
    let keeper_tids = collect_trace_ids_matching(0x6200_0000_0000_0000u128, 20, Some(1), Some(3));
    let mut batch: Vec<(String, String, Option<&str>)> = Vec::new();
    for tid in &moving_tids {
        batch.push((tid.clone(), "u_idem".into(), None));
    }
    for tid in &alter_tids {
        batch.push((tid.clone(), "u_idem_alter".into(), None));
    }
    for tid in &keeper_tids {
        batch.push((tid.clone(), "u_keep_16".into(), None));
    }
    ingest_span_batches(&cluster.coord_a, &[], &batch, 0x6000_0001);
    assert_eq!(
        sql_query_count(
            &cluster.shard_addrs[1],
            &[],
            "SELECT count(*) FROM spans WHERE user_id = 'u_idem'"
        )
        .unwrap(),
        30
    );
    assert_eq!(
        sql_query_count(
            &cluster.shard_addrs[1],
            &[],
            "SELECT count(*) FROM spans WHERE user_id = 'u_idem_alter'"
        )
        .unwrap(),
        30
    );

    // Pause shard 1's first span export so rows have not copied yet during attempt #1,
    // and pause shard 1's export_scores so the rebalance stays in Backfilling right after
    // shard 1's spans land on shard 3.
    proxy1.add_rule(
        "hold_s1_export",
        "GET",
        "/api/v1/internal/shard/export",
        Some("offset=0"),
        &[],
        Some(&[1]),
    );
    proxy1.add_rule(
        "hold_s1_scores",
        "GET",
        "/api/v1/internal/shard/export_scores",
        None,
        &[],
        Some(&[1]),
    );

    let rebal = cluster.start_rebalance(None);
    cluster.wait_coord_b_status("\"dual_write_active\":true");
    let _ = proxy1.wait_for_held("hold_s1_export", Duration::from_secs(30));

    // Arm the two synthetic HTTP 503 responses after the rebalance pre-check and backfill
    // stateless_s3 query have completed so they target DELETE USER and ALTER TABLE DELETE WHERE.
    proxy1.add_synthetic_status_rule(
        "fail_s1_query_twice",
        "POST",
        "/api/v1/query",
        &[1, 2],
        503,
        r#"{"error":"shard 1 temporarily unavailable"}"#,
    );

    // Attempt #1a (DELETE USER) & #1b (ALTER TABLE tracer_observation_span_v2 DELETE WHERE) with
    // Idempotency-Key: shard 1 returns 503 -> coord B must NOT send to shard 3 and must report
    // shard 3 as "not sent".
    let idem_hdrs = [("Idempotency-Key", "idem-delete-u-idem-503-retry")];
    let (st1, resp1) = sql_exec(&cluster.coord_b, &idem_hdrs, "DELETE USER 'u_idem'");
    assert_eq!(st1, 503, "expected 503 when shard 1 fails: {resp1}");
    assert!(
        resp1.contains("not sent"),
        "error response must report deferred new shard as 'not sent': {resp1}"
    );
    let alter_sql = "ALTER TABLE tracer_observation_span_v2 DELETE WHERE user_id = 'u_idem_alter'";
    let idem_alter_hdrs = [("Idempotency-Key", "idem-alter-u-idem-503-retry")];
    let (st1_alt, resp1_alt) = sql_exec(&cluster.coord_b, &idem_alter_hdrs, alter_sql);
    assert_eq!(st1_alt, 503, "expected 503 for ALTER DELETE when shard 1 fails: {resp1_alt}");
    assert!(
        resp1_alt.contains("not sent"),
        "ALTER DELETE failure must report deferred new shard as 'not sent': {resp1_alt}"
    );
    assert_eq!(
        cluster.proxy3.count_started("POST", "/api/v1/query"),
        0,
        "shard 3 must NOT receive DELETE USER or ALTER TABLE DELETE WHERE when old shard 1 failed with 503"
    );

    // Now let shard 1's span page copy into shard 3 before retrying with the same keys.
    proxy1.release_one("hold_s1_export");
    let _ = proxy1.wait_for_held("hold_s1_scores", Duration::from_secs(30));
    assert_eq!(
        sql_query_count(
            &cluster.shard_addrs[3],
            &[],
            "SELECT count(*) FROM spans WHERE user_id = 'u_idem'"
        )
        .unwrap(),
        30,
        "shard 1's u_idem rows must have been copied to shard 3 before retry"
    );
    assert_eq!(
        sql_query_count(
            &cluster.shard_addrs[3],
            &[],
            "SELECT count(*) FROM spans WHERE user_id = 'u_idem_alter'"
        )
        .unwrap(),
        30,
        "shard 1's u_idem_alter rows must have been copied to shard 3 before retry"
    );

    // Attempt #2a & #2b with the exact same Idempotency-Keys: shard 1 now erases and returns 200,
    // then shard 3 runs each erasure for the first time (no stale receipt) and erases the copied rows.
    let (st2, resp2) = sql_exec(&cluster.coord_b, &idem_hdrs, "DELETE USER 'u_idem'");
    assert_eq!(st2, 200, "idempotent DELETE USER retry must succeed: {resp2}");
    assert!(
        resp2.contains("OK (4/4 shards)") && resp2.contains("\"shards_queried\":4"),
        "retried DELETE USER must report OK (4/4 shards): {resp2}"
    );
    let (st2_alt, resp2_alt) = sql_exec(&cluster.coord_b, &idem_alter_hdrs, alter_sql);
    assert_eq!(st2_alt, 200, "idempotent ALTER DELETE retry must succeed: {resp2_alt}");
    assert!(
        resp2_alt.contains("OK (4/4 shards)") && resp2_alt.contains("\"shards_queried\":4"),
        "retried ALTER DELETE must report OK (4/4 shards): {resp2_alt}"
    );

    proxy1.release_one("hold_s1_scores");
    let (rc, rb) = rebal.join().expect("rebalance join");
    assert_eq!(rc, 200, "rebalance must COMMIT, got {rc}: {rb}");
    assert!(rb.contains("COMMITTED"), "{rb}");

    for q_erased in [
        "SELECT count(*) FROM spans WHERE user_id = 'u_idem'",
        "SELECT count(*) FROM spans WHERE user_id = 'u_idem_alter'",
    ] {
        assert_eq!(sql_query_count(&cluster.coord_a, &[], q_erased).unwrap(), 0);
        assert_eq!(sql_query_count(&cluster.coord_b, &[], q_erased).unwrap(), 0);
        for (sid, saddr) in cluster.shard_addrs.iter().enumerate() {
            assert_eq!(
                sql_query_count(saddr, &[], q_erased).unwrap(),
                0,
                "shard {sid} must have 0 rows for {q_erased} after COMMITTED"
            );
        }
    }
    assert_eq!(
        sql_query_count(
            &cluster.coord_a,
            &[],
            "SELECT count(*) FROM spans WHERE user_id = 'u_keep_16'"
        )
        .unwrap(),
        20
    );
}


fn find_trace_moving_shard0_to_shard3() -> String {
    use trajectdb::cluster::sharding::{ConsistentHashRing, DEFAULT_VNODES_PER_SHARD};

    let mut ring3 = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
    for sid in 0..3u32 {
        ring3.add_shard(sid, vec![format!("http://shard-{sid}:4318")]);
    }
    let mut ring4 = ring3.clone();
    ring4.add_shard(3, vec!["http://shard-3:4318".into()]);

    for i in 1..10_000u128 {
        let tid = format!("{:032x}", 0xD000_0000_0000_0000u128 + i);
        let from = ring3.route_span(Some(&tid), None).map(|g| g.shard_id);
        let to = ring4.route_span(Some(&tid), None).map(|g| g.shard_id);
        if from == Some(0) && to == Some(3) {
            return tid;
        }
    }
    panic!("failed to find trace_id migrating from shard 0 to shard 3");
}

fn query_single_span_name(addr: &str, trace_id: &str) -> String {
    let sql = format!("SELECT name FROM spans WHERE trace_id = '{trace_id}'");
    let (st, body) = sql_exec(addr, &[], &sql);
    assert_eq!(st, 200, "SELECT name failed ({st}): {body}");
    let val = json::parse(&body).expect("valid query JSON");
    let rows = val
        .get("rows")
        .and_then(|v| v.as_array())
        .expect("rows array");
    assert_eq!(rows.len(), 1, "expected exactly 1 row for {trace_id}: {body}");
    let cell = match &rows[0] {
        JsonValue::Array(a) => a.first(),
        JsonValue::Object(map) => map.get("name").or_else(|| map.values().next()),
        _ => None,
    }
    .expect("name cell");
    cell.as_str().expect("string name").to_string()
}

fn run_rebalance_final_delta_preserves_post_cutover_update(use_sql_insert: bool) {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir(if use_sql_insert {
        "final_delta_sql_insert"
    } else {
        "final_delta_http_span"
    });

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let mut shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();

    wait_until(Duration::from_secs(10), "all 4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, None);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    let trace_id = find_trace_moving_shard0_to_shard3();
    let span_id = "00000000000000a1";

    // Step 1: Write initial draft span (unversioned) onto shard 0.
    let draft_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"draft"}}"#
    );
    let (st1, body1) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[],
        Some(draft_body.as_bytes()),
    )
    .expect("post draft span");
    assert_eq!(st1, 201, "expected 201 for draft span, got {st1}: {body1}");

    // Step 2: Fail prune_traces on shard 0 so adding shard 3 stays in PRUNING.
    proxy0.cfg.lock().unwrap().fail_prune_500 = true;
    let rebal_body = format!(
        r#"{{"shard_id":3,"endpoints":["http://{}"]}}"#,
        shard_addrs[3]
    );
    let (rst, rbody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(rebal_body.as_bytes()),
    )
    .expect("post rebalance");
    assert!(
        rst == 502 || rst == 503,
        "expected PRUNING 502/503 while prune_traces fails, got {rst}: {rbody}"
    );
    let (sst, sbody) =
        http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
            .expect("rebalance status");
    assert_eq!(sst, 200, "status failed: {sbody}");
    assert!(
        sbody.contains("\"phase\":\"PRUNING\""),
        "expected PRUNING phase, got: {sbody}"
    );

    // Step 3: Post-cutover update to `final` routed to the new shard (shard 3).
    if use_sql_insert {
        let insert_sql = format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{trace_id}', '{span_id}', 'final')"
        );
        let (ist, ibody) = sql_exec(&coord_addr, &[], &insert_sql);
        assert_eq!(ist, 200, "INSERT INTO spans failed ({ist}): {ibody}");
    } else {
        let final_body = format!(
            r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"final"}}"#
        );
        let (st3, body3) = http_req(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &[],
            Some(final_body.as_bytes()),
        )
        .expect("post final span");
        assert_eq!(st3, 201, "expected 201 for final span, got {st3}: {body3}");
    }

    // Step 4: Heal prune_traces on shard 0, let final delta + prune reach COMMITTED.
    proxy0.reset();
    wait_until(Duration::from_secs(20), "rebalance COMMITTED", || {
        http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
            .is_ok_and(|(c, b)| c == 200 && b.contains("\"phase\":\"COMMITTED\""))
    });

    assert_eq!(
        query_single_span_name(&coord_addr, &trace_id),
        "final",
        "post-cutover update must survive final delta import before restart"
    );

    // Restart the new shard (shard 3) and confirm `final` persists across reopen.
    shards[3].kill_now();
    shards[3] = spawn_plain_shard(bin, &dir.join("shard_3"), "s3", &shard_addrs[3]);
    wait_until(Duration::from_secs(10), "restarted shard 3 healthy", || {
        http_req(&shard_addrs[3], "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    assert_eq!(
        query_single_span_name(&coord_addr, &trace_id),
        "final",
        "post-cutover update must persist after restarting the new shard"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rebalance_final_delta_preserves_post_cutover_span_update_after_target_restart() {
    run_rebalance_final_delta_preserves_post_cutover_update(false);
}

#[test]
fn rebalance_final_delta_preserves_post_cutover_sql_insert_after_target_restart() {
    run_rebalance_final_delta_preserves_post_cutover_update(true);
}

#[test]
fn rebalance_final_delta_export_500_preserves_duration_only_span_update() {
    let _guard = CLUSTER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("final_delta_export_500_duration_ms");

    let shard_addrs: Vec<String> = (0..4)
        .map(|_| format!("127.0.0.1:{}", free_port()))
        .collect();
    let mut shards: Vec<ChildGuard> = (0..4)
        .map(|i| {
            spawn_plain_shard(
                bin,
                &dir.join(format!("shard_{i}")),
                &format!("s{i}"),
                &shard_addrs[i],
            )
        })
        .collect();

    wait_until(Duration::from_secs(10), "all 4 shards healthy", || {
        shard_addrs
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(shard_addrs[0].clone());
    let proxy3 = FaultProxy::spawn(shard_addrs[3].clone());
    let shards_spec = format!(
        "0=http://{},1=http://{},2=http://{}",
        proxy0.listen_addr, shard_addrs[1], shard_addrs[2]
    );
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let _coord = spawn_rebalance_coordinator(bin, &coord_addr, &shards_spec, &state_dir, None);
    wait_until(Duration::from_secs(10), "coordinator ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    let trace_id = find_trace_moving_shard0_to_shard3();
    let span_id = "00000000000000a1";

    // Step 1: Write initial draft span with duration_ms and no explicit start timestamp.
    let draft_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"draft","duration_ms":500}}"#
    );
    let (st1, body1) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[],
        Some(draft_body.as_bytes()),
    )
    .expect("post duration-only draft span");
    assert_eq!(st1, 201, "expected 201 for draft span, got {st1}: {body1}");

    // Step 2: Arm FinalDeltaExport500 on shard 0 right after shard 3 sees Verifying flush #1.
    proxy0.cfg.lock().unwrap().fail_export_when_armed = true;
    let fc3 = proxy3.flush_calls.clone();
    let arm0 = proxy0.export_fail_armed.clone();
    let stop_arm = proxy0.stop.clone();
    let arm_thread = thread::spawn(move || {
        while !stop_arm.load(Ordering::Acquire) {
            if fc3.load(Ordering::Acquire) >= 1 {
                arm0.store(true, Ordering::Release);
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let rebal_body = format!(
        r#"{{"shard_id":3,"endpoints":["http://{}"]}}"#,
        proxy3.listen_addr
    );
    let (rst, rbody) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(rebal_body.as_bytes()),
    )
    .expect("post rebalance");
    assert!(
        rst == 502 || rst == 503,
        "expected PRUNING 502/503 while final delta export fails, got {rst}: {rbody}"
    );
    let (sst, sbody) =
        http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
            .expect("rebalance status");
    assert_eq!(sst, 200, "status failed: {sbody}");
    assert!(
        sbody.contains("\"phase\":\"PRUNING\""),
        "expected PRUNING phase, got: {sbody}"
    );
    assert!(
        proxy0.export_fail_armed.load(Ordering::Acquire),
        "expected FinalDeltaExport500 arming to have triggered after Verifying flush"
    );
    arm_thread.join().expect("arm thread joined");

    // Step 3: Post-cutover duration-only update to `final` routed to the new shard (shard 3).
    let final_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"final","duration_ms":500}}"#
    );
    let (st3, body3) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans",
        &[],
        Some(final_body.as_bytes()),
    )
    .expect("post duration-only final span");
    assert_eq!(st3, 201, "expected 201 for final span, got {st3}: {body3}");

    // Step 4: Heal final delta export on shard 0 and let retry reach COMMITTED.
    proxy0.reset();
    wait_until(Duration::from_secs(20), "rebalance COMMITTED", || {
        http_req(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &[], None)
            .is_ok_and(|(c, b)| c == 200 && b.contains("\"phase\":\"COMMITTED\""))
    });

    assert_eq!(
        query_single_span_name(&coord_addr, &trace_id),
        "final",
        "duration-only post-cutover update must survive final delta retry"
    );

    // Restart the new shard (shard 3) and confirm `final` persists across reopen.
    shards[3].kill_now();
    shards[3] = spawn_plain_shard(bin, &dir.join("shard_3"), "s3", &shard_addrs[3]);
    wait_until(Duration::from_secs(10), "restarted shard 3 healthy", || {
        http_req(&shard_addrs[3], "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    assert_eq!(
        query_single_span_name(&coord_addr, &trace_id),
        "final",
        "duration-only post-cutover update must persist after restarting the new shard"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_16_dict_get_score_after_prune_source_false_move() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_dict_after_move");
    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let s2_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord_state = dir.join("coord_state");

    let s0 = spawn_plain_shard(bin, &dir.join("s0"), "s0", &s0_addr);
    let s1 = spawn_plain_shard(bin, &dir.join("s1"), "s1", &s1_addr);
    let s2 = spawn_plain_shard(bin, &dir.join("s2"), "s2", &s2_addr);
    wait_until(Duration::from_secs(10), "3 shards healthy", || {
        [&s0_addr, &s1_addr, &s2_addr]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let coord = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{s0_addr},1=http://{s1_addr}"),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Pick a trace that moves from shard 0 to shard 2 when shard 2 is added.
    let mut ring2 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring2.add_shard(0, vec![format!("http://{s0_addr}")]);
    ring2.add_shard(1, vec![format!("http://{s1_addr}")]);
    let mut ring3 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring3.add_shard(0, vec![format!("http://{s0_addr}")]);
    ring3.add_shard(1, vec![format!("http://{s1_addr}")]);
    ring3.add_shard(2, vec![format!("http://{s2_addr}")]);
    let target_tid = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7200_0000_0000_0000u128 + i))
        .find(|tid| {
            let key = trajectdb::cluster::sharding::canonical_shard_key(tid);
            ring2.route(&key).map(|s| s.shard_id) == Some(0)
                && ring3.route(&key).map(|s| s.shard_id) == Some(2)
        })
        .expect("find trace moving shard 0 -> shard 2");

    // Rebalance adding shard 2 with prune_source: false.
    let r_body = format!(r#"{{"shard_id":2,"endpoints":["http://{s2_addr}"],"prune_source":false}}"#);
    let (rc, rb) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &[],
        Some(r_body.as_bytes()),
    )
    .expect("rebalance");
    assert_eq!(rc, 200, "rebalance failed: {rb}");
    assert!(rb.contains(r#""phase":"COMMITTED""#), "{rb}");

    // Create dictionary and insert score with dictGet for shard 2's trace.
    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
    );
    assert_eq!(st, 200, "CREATE DICTIONARY: {b}");
    let (st, b) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        &[],
        Some(br#"{"rows":[{"key":"a","value":"good"}]}"#),
    )
    .expect("dict rows");
    assert!((200..300).contains(&st), "dict rows: {st} {b}");

    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{target_tid}', 'q1', 0.9, dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "INSERT score with dictGet after move: {b}");

    assert_eq!(
        sql_query_count(
            &coord_addr,
            &[],
            &format!("SELECT count() FROM scores WHERE trace_id = '{target_tid}'")
        )
        .unwrap(),
        1,
        "point lookup by trace_id after prune_source:false move must find the score"
    );
    assert_eq!(
        sql_query_count(&coord_addr, &[], "SELECT count() FROM scores").unwrap(),
        1,
        "full scan after prune_source:false move must find the score"
    );
    assert_eq!(sql_query_count(&s2_addr, &[], "SELECT count() FROM scores").unwrap(), 1);
    assert_eq!(sql_query_count(&s0_addr, &[], "SELECT count() FROM scores").unwrap(), 0);
    assert_eq!(sql_query_count(&s1_addr, &[], "SELECT count() FROM scores").unwrap(), 0);

    drop(coord);
    drop(s2);
    drop(s1);
    drop(s0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_17_dict_get_score_during_hold_prune_survives_prune() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_dict_hold_prune");
    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let s2_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord_state = dir.join("coord_state");

    let s0 = spawn_plain_shard(bin, &dir.join("s0"), "s0", &s0_addr);
    let s1 = spawn_plain_shard(bin, &dir.join("s1"), "s1", &s1_addr);
    let s2 = spawn_plain_shard(bin, &dir.join("s2"), "s2", &s2_addr);
    wait_until(Duration::from_secs(10), "3 shards healthy", || {
        [&s0_addr, &s1_addr, &s2_addr]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(s0_addr.clone());
    let coord = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{},1=http://{s1_addr}", proxy0.listen_addr),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    // Pick a trace that moves from shard 0 to shard 2 when shard 2 is added.
    let mut ring2 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring2.add_shard(0, vec![format!("http://{}", proxy0.listen_addr)]);
    ring2.add_shard(1, vec![format!("http://{s1_addr}")]);
    let mut ring3 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring3.add_shard(0, vec![format!("http://{}", proxy0.listen_addr)]);
    ring3.add_shard(1, vec![format!("http://{s1_addr}")]);
    ring3.add_shard(2, vec![format!("http://{s2_addr}")]);
    let target_tid = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7300_0000_0000_0000u128 + i))
        .find(|tid| {
            let key = trajectdb::cluster::sharding::canonical_shard_key(tid);
            ring2.route(&key).map(|s| s.shard_id) == Some(0)
                && ring3.route(&key).map(|s| s.shard_id) == Some(2)
        })
        .expect("find trace moving shard 0 -> shard 2");

    // Seed a span on target_tid so shard 0 executes prune_traces during PRUNING.
    let seed = format!(
        r#"[{{"trace_id":"{target_tid}","span_id":"0000000000000001","name":"seed","start_ns":1700000000000000000,"end_ns":1700000000000001000}}]"#
    );
    let (st, b) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/spans/batch",
        &[],
        Some(seed.as_bytes()),
    )
    .expect("seed span");
    assert!((200..300).contains(&st), "seed span: {st} {b}");

    // Create dictionary before starting rebalance.
    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
    );
    assert_eq!(st, 200, "CREATE DICTIONARY: {b}");
    let (st, b) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        &[],
        Some(br#"{"rows":[{"key":"a","value":"good"}]}"#),
    )
    .expect("dict rows");
    assert!((200..300).contains(&st), "dict rows: {st} {b}");

    // Pause rebalance right before shard 0 runs prune_traces (after the last copy).
    proxy0.cfg.lock().unwrap().hold_prune = true;
    let ca_bg = coord_addr.clone();
    let s2_bg = s2_addr.clone();
    let rebal_thread = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":2,"endpoints":["http://{s2_bg}"]}}"#);
        http_req(
            &ca_bg,
            "POST",
            "/api/v1/cluster/rebalance",
            &[],
            Some(body.as_bytes()),
        )
        .expect("POST rebalance")
    });

    wait_until(Duration::from_secs(15), "rebalance held in PRUNING", || {
        proxy0.held_prune_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "PRUNING"
    });

    // Insert score with dictGet for target_tid while shard 0 is paused before prune_traces.
    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{target_tid}', 'q1', 0.9, dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "INSERT score during hold_prune: {b}");

    // Let prune_traces run and finish the rebalance.
    proxy0.release_held_prune.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_prune = false;
    let (rc, rb) = rebal_thread.join().expect("rebalance join");
    assert_eq!(rc, 200, "rebalance failed: {rb}");
    assert!(rb.contains(r#""phase":"COMMITTED""#), "{rb}");

    assert_eq!(
        sql_query_count(
            &coord_addr,
            &[],
            &format!("SELECT count() FROM scores WHERE trace_id = '{target_tid}'")
        )
        .unwrap(),
        1,
        "confirmed score inserted during PRUNING must survive shard 0 prune"
    );
    assert_eq!(sql_query_count(&s2_addr, &[], "SELECT count() FROM scores").unwrap(), 1);
    assert_eq!(sql_query_count(&s0_addr, &[], "SELECT count() FROM scores").unwrap(), 0);
    assert_eq!(sql_query_count(&s1_addr, &[], "SELECT count() FROM scores").unwrap(), 0);

    drop(coord);
    drop(proxy0);
    drop(s2);
    drop(s1);
    drop(s0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_18_dict_get_span_generate_uuid_and_past_end_ns_during_move() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("rebal_dict_uuid_end_ns");
    let s0_addr = format!("127.0.0.1:{}", free_port());
    let s1_addr = format!("127.0.0.1:{}", free_port());
    let s2_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let coord_state = dir.join("coord_state");

    let s0 = spawn_plain_shard(bin, &dir.join("s0"), "s0", &s0_addr);
    let s1 = spawn_plain_shard(bin, &dir.join("s1"), "s1", &s1_addr);
    let s2 = spawn_plain_shard(bin, &dir.join("s2"), "s2", &s2_addr);
    wait_until(Duration::from_secs(10), "3 shards healthy", || {
        [&s0_addr, &s1_addr, &s2_addr]
            .iter()
            .all(|a| http_req(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
    });

    let proxy0 = FaultProxy::spawn(s0_addr.clone());
    let coord = spawn_rebalance_coordinator(
        bin,
        &coord_addr,
        &format!("0=http://{},1=http://{s1_addr}", proxy0.listen_addr),
        &coord_state,
        None,
    );
    wait_until(Duration::from_secs(10), "coord ready", || {
        http_req(&coord_addr, "GET", "/readyz", &[], None).is_ok_and(|(c, _)| c == 200)
    });

    let mut ring2 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring2.add_shard(0, vec![format!("http://{}", proxy0.listen_addr)]);
    ring2.add_shard(1, vec![format!("http://{s1_addr}")]);
    let mut ring3 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
    ring3.add_shard(0, vec![format!("http://{}", proxy0.listen_addr)]);
    ring3.add_shard(1, vec![format!("http://{s1_addr}")]);
    ring3.add_shard(2, vec![format!("http://{s2_addr}")]);
    let seed_tid = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7e00_0000_0000_0000u128 + i))
        .find(|tid| {
            let key = trajectdb::cluster::sharding::canonical_shard_key(tid);
            ring2.route(&key).map(|s| s.shard_id) == Some(0)
                && ring3.route(&key).map(|s| s.shard_id) == Some(2)
        })
        .expect("find seed trace moving 0 -> 2");

    let seed = format!(
        r#"[{{"trace_id":"{seed_tid}","span_id":"0000000000000001","name":"seed","start_ns":1700000000000000000,"end_ns":1700000000000001000}}]"#
    );
    let (st, b) = http_req(&coord_addr, "POST", "/api/v1/spans/batch", &[], Some(seed.as_bytes()))
        .expect("seed span");
    assert!((200..300).contains(&st), "seed span: {st} {b}");

    let (st, b) = sql_exec(
        &coord_addr,
        &[],
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
    );
    assert_eq!(st, 200, "CREATE DICTIONARY: {b}");
    let (st, b) = http_req(
        &coord_addr,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        &[],
        Some(br#"{"rows":[{"key":"a","value":"good"}]}"#),
    )
    .expect("dict rows");
    assert!((200..300).contains(&st), "dict rows: {st} {b}");

    let parse_rows = |body: &str| -> Vec<Vec<String>> {
        let v = trajectdb::codec::json::parse(body)
            .unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
        let cols: Vec<String> = v
            .get("columns")
            .and_then(|c| c.as_array())
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap_or("").to_string())
            .collect();
        v.get("rows")
            .and_then(|r| r.as_array())
            .unwrap()
            .iter()
            .map(|r| {
                cols.iter()
                    .map(|c| {
                        let cell = r.get(c).unwrap();
                        cell.as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| cell.to_canonical_string())
                    })
                    .collect()
            })
            .collect()
    };

    // Pause rebalance in BACKFILLING so dual-write to both old owner and shard 2 is active.
    proxy0.cfg.lock().unwrap().hold_export = true;
    let ca_bg = coord_addr.clone();
    let s2_bg = s2_addr.clone();
    let rebal_thread = thread::spawn(move || {
        let body = format!(r#"{{"shard_id":2,"endpoints":["http://{s2_bg}"]}}"#);
        http_req(&ca_bg, "POST", "/api/v1/cluster/rebalance", &[], Some(body.as_bytes()))
            .expect("POST rebalance")
    });
    wait_until(Duration::from_secs(15), "rebalance held in BACKFILLING", || {
        proxy0.held_export_waiting.load(Ordering::Acquire) >= 1
            && rebalance_status_phase_and_id(&coord_addr).0 == "BACKFILLING"
    });

    // Case A: generateUUIDv4() as trace_id during move, omitting start_ns and end_ns.
    let mut moving_no_start: Option<(String, String, u32, String)> = None;
    for i in 0..64usize {
        let sid = format!("00000000000008{i:02}");
        let (st, b) = sql_exec(
            &coord_addr,
            &[],
            &format!(
                "INSERT INTO spans (trace_id, span_id, name) VALUES (generateUUIDv4(), '{sid}', dictGet('labels', 'value', 'a'))"
            ),
        );
        assert_eq!(st, 200, "generateUUIDv4 dictGet INSERT during move #{i}: {b}");
        let (st, qb) = sql_exec(
            &s2_addr,
            &[],
            &format!("SELECT trace_id, start_ns, name FROM spans WHERE span_id = '{sid}'"),
        );
        assert_eq!(st, 200, "query shard 2 for {sid}: {qb}");
        let rows = parse_rows(&qb);
        if !rows.is_empty() {
            assert_eq!(rows.len(), 1, "shard 2 must have 1 row for {sid}: {qb}");
            let tid = rows[0][0].clone();
            let s2_start = rows[0][1].clone();
            assert_eq!(rows[0][2], "good");
            let old_owner = ring2
                .route(&trajectdb::cluster::sharding::canonical_shard_key(&tid))
                .map(|sg| sg.shard_id)
                .unwrap();
            let old_addr = if old_owner == 0 { &s0_addr } else { &s1_addr };
            let (st, ob) = sql_exec(
                old_addr,
                &[],
                &format!("SELECT start_ns FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"),
            );
            assert_eq!(st, 200, "query old owner shard {old_owner}: {ob}");
            let orows = parse_rows(&ob);
            assert_eq!(
                orows,
                vec![vec![s2_start.clone()]],
                "both shards must store the exact same shared start_ns during move"
            );
            moving_no_start = Some((tid, sid, old_owner, s2_start));
            break;
        }
    }
    let (tid_a, sid_a, _old_a, start_a) =
        moving_no_start.expect("expected at least one generateUUIDv4 trace moving to shard 2");

    // Case B: generateUUIDv4() as trace_id during move, with ONLY a past end_ns (no start_ns).
    let past_end_ns = "1700000000000000000";
    let mut moving_past_end: Option<(String, String)> = None;
    for i in 0..64usize {
        let sid = format!("00000000000009{i:02}");
        let (st, b) = sql_exec(
            &coord_addr,
            &[],
            &format!(
                "INSERT INTO spans (trace_id, span_id, name, end_ns) VALUES (generateUUIDv4(), '{sid}', dictGet('labels', 'value', 'a'), {past_end_ns})"
            ),
        );
        assert_eq!(st, 200, "generateUUIDv4 past end_ns INSERT during move #{i}: {b}");
        let (st, qb) = sql_exec(
            &s2_addr,
            &[],
            &format!("SELECT trace_id, start_ns, end_ns, name FROM spans WHERE span_id = '{sid}'"),
        );
        assert_eq!(st, 200, "query shard 2 for past end_ns {sid}: {qb}");
        let rows = parse_rows(&qb);
        if !rows.is_empty() {
            assert_eq!(rows.len(), 1, "shard 2 must have 1 row for {sid}: {qb}");
            let tid = rows[0][0].clone();
            assert_eq!(
                rows[0][1], past_end_ns,
                "shared start_ns on shard 2 must equal past end_ns (not now): {qb}"
            );
            assert_eq!(
                rows[0][2], past_end_ns,
                "past end_ns must be preserved on shard 2: {qb}"
            );
            assert_eq!(rows[0][3], "good");
            let old_owner = ring2
                .route(&trajectdb::cluster::sharding::canonical_shard_key(&tid))
                .map(|sg| sg.shard_id)
                .unwrap();
            let old_addr = if old_owner == 0 { &s0_addr } else { &s1_addr };
            let (st, ob) = sql_exec(
                old_addr,
                &[],
                &format!(
                    "SELECT start_ns, end_ns FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                ),
            );
            assert_eq!(st, 200, "query old owner for past end_ns: {ob}");
            assert_eq!(
                parse_rows(&ob),
                vec![vec![past_end_ns.to_string(), past_end_ns.to_string()]],
                "old owner must also store start_ns == end_ns == past_end_ns: {ob}"
            );
            moving_past_end = Some((tid, sid));
            break;
        }
    }
    let (tid_b, sid_b) = moving_past_end
        .expect("expected at least one past-end_ns generateUUIDv4 trace moving to shard 2");

    // Finish rebalance.
    proxy0.release_held_export.store(true, Ordering::Release);
    proxy0.cfg.lock().unwrap().hold_export = false;
    let (rc, rb) = rebal_thread.join().expect("rebalance join");
    assert_eq!(rc, 200, "rebalance failed: {rb}");
    assert!(rb.contains(r#""phase":"COMMITTED""#), "{rb}");

    // Verify 1 span for Case A on shard 2 only (0 on shard 0/1) with matching start_ns.
    assert_eq!(
        sql_query_count(
            &coord_addr,
            &[],
            &format!("SELECT count() FROM spans WHERE trace_id = '{tid_a}'")
        )
        .unwrap(),
        1,
        "Case A must have exactly 1 span after move"
    );
    assert_eq!(
        sql_query_count(&s2_addr, &[], &format!("SELECT count() FROM spans WHERE trace_id = '{tid_a}'")).unwrap(),
        1
    );
    assert_eq!(
        sql_query_count(&s0_addr, &[], &format!("SELECT count() FROM spans WHERE trace_id = '{tid_a}'")).unwrap(),
        0
    );
    assert_eq!(
        sql_query_count(&s1_addr, &[], &format!("SELECT count() FROM spans WHERE trace_id = '{tid_a}'")).unwrap(),
        0
    );
    let (st, qb) = sql_exec(
        &coord_addr,
        &[],
        &format!("SELECT start_ns, name FROM spans WHERE trace_id = '{tid_a}' AND span_id = '{sid_a}'"),
    );
    assert_eq!(st, 200);
    assert_eq!(parse_rows(&qb), vec![vec![start_a, "good".to_string()]]);

    // Verify 1 span for Case B on shard 2 only with past end_ns preserved.
    assert_eq!(
        sql_query_count(
            &coord_addr,
            &[],
            &format!("SELECT count() FROM spans WHERE trace_id = '{tid_b}'")
        )
        .unwrap(),
        1,
        "Case B (past end_ns) must have exactly 1 span after move"
    );
    assert_eq!(
        sql_query_count(&s2_addr, &[], &format!("SELECT count() FROM spans WHERE trace_id = '{tid_b}'")).unwrap(),
        1
    );
    assert_eq!(
        sql_query_count(&s0_addr, &[], &format!("SELECT count() FROM spans WHERE trace_id = '{tid_b}'")).unwrap(),
        0
    );
    assert_eq!(
        sql_query_count(&s1_addr, &[], &format!("SELECT count() FROM spans WHERE trace_id = '{tid_b}'")).unwrap(),
        0
    );
    let (st, qb) = sql_exec(
        &coord_addr,
        &[],
        &format!(
            "SELECT start_ns, end_ns, name FROM spans WHERE trace_id = '{tid_b}' AND span_id = '{sid_b}'"
        ),
    );
    assert_eq!(st, 200);
    assert_eq!(
        parse_rows(&qb),
        vec![vec![
            past_end_ns.to_string(),
            past_end_ns.to_string(),
            "good".to_string(),
        ]]
    );

    drop(coord);
    drop(proxy0);
    drop(s2);
    drop(s1);
    drop(s0);
    let _ = fs::remove_dir_all(&dir);
}
