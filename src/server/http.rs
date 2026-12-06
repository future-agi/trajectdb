//! Production HTTP/1.1 + HTTPS/mTLS Server supporting:
//! - Persistent **HTTP/1.1 Keep-Alive** (up to 1000 requests/connection, 30s idle timeout)
//! - Streaming **`Transfer-Encoding: chunked`** responses (Arrow IPC RecordBatches, Zstd Parquet v2, NDJSON)
//! - Separate header deadline (10s) vs throughput-based body deadline (min 128 KiB/s up to 300s) + `Expect: 100-continue`
//! - Request-smuggling defense (rejects conflicting `Content-Length` + `Transfer-Encoding` or differing duplicate `Content-Length`)
//! - Per-API-key / per-peer token-bucket rate limiter returning **`429 Too Many Requests` + `Retry-After`**
//! - TLS-aware **`503 Service Unavailable` + `Retry-After`** admission overflow pool (no raw TCP `ECONNRESET`!)
//! - Dedicated plaintext **`--health-bind`** probe listener (`/health`, `/healthz`, `/readyz`, `/metrics`)
//! - Graceful drain (`begin_drain()` flips `/readyz -> 503`, stops accepting, drains queue, and joins ALL worker threads!)
//! - Resilient `accept()` loop that backs off on transient OS errors (`EMFILE`/`ECONNABORTED`) instead of dying permanently!

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::crypto::tls::{MaybeTlsStream, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::Result;
use crate::server::routes::handle_request;

const MAX_KEEPALIVE_REQUESTS: usize = 1000;
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HEADER_DEADLINE_SECS: u64 = 10;
const MAX_BODY_BYTES: usize = 96 * 1024 * 1024;
const MIN_UPLOAD_BYTES_PER_SEC: usize = 128 * 1024;
const MAX_BODY_DEADLINE_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

pub type ChunkStream = Box<dyn Iterator<Item = Result<Vec<u8>>> + Send>;

pub struct HttpResponse {
    pub status: u16,
    pub status_text: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub extra_headers: Vec<(String, String)>,
    pub stream: Option<ChunkStream>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .field("is_chunked_stream", &self.stream.is_some())
            .finish()
    }
}

impl HttpResponse {
    pub fn bytes(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: reason_phrase(status),
            content_type,
            body,
            extra_headers: Vec::new(),
            stream: None,
        }
    }

    pub fn chunked(status: u16, content_type: &'static str, stream: ChunkStream) -> Self {
        Self {
            status,
            status_text: reason_phrase(status),
            content_type,
            body: Vec::new(),
            extra_headers: Vec::new(),
            stream: Some(stream),
        }
    }

    pub fn json(status: u16, body: String) -> Self {
        Self::bytes(status, "application/json; charset=utf-8", body.into_bytes())
    }

    pub fn html(body: &str) -> Self {
        Self::bytes(200, "text/html; charset=utf-8", body.as_bytes().to_vec())
    }

    pub fn empty(status: u16) -> Self {
        Self::bytes(status, "text/plain", Vec::new())
    }

    pub fn error_json(status: u16, msg: &str) -> Self {
        let mut m = std::collections::BTreeMap::new();
        m.insert(
            "error".into(),
            crate::codec::json::JsonValue::String(msg.to_string()),
        );
        Self::json(
            status,
            crate::codec::json::JsonValue::Object(m).to_canonical_string(),
        )
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    /// Materialize a response body (joining chunks if streaming) — used for unit tests or proxies.
    pub fn into_body_bytes(mut self) -> Result<Vec<u8>> {
        if let Some(stream) = self.stream.take() {
            let mut out = Vec::new();
            for chunk in stream {
                out.extend_from_slice(&chunk?);
            }
            Ok(out)
        } else {
            Ok(self.body)
        }
    }
}

pub(crate) fn reason_phrase(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

/// Per-API-key / per-peer token-bucket rate limiter returning `429 Too Many Requests` + `Retry-After`.
struct RateLimiter {
    rps: f64,
    burst: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl RateLimiter {
    fn new(rps: u64) -> Self {
        let r = rps.max(1) as f64;
        Self {
            rps: r,
            burst: (r * 2.0).max(4.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    /// Hard-capped at 16,384 buckets (evicts idle entries first, then oldest half if flooded).
    fn check(&self, key: &str) -> std::result::Result<(), u64> {
        let Ok(mut map) = self.buckets.lock() else {
            return Ok(());
        };
        let now = Instant::now();
        if map.len() >= 16_384 && !map.contains_key(key) {
            let cutoff = now - Duration::from_secs(60);
            map.retain(|_, (_, ts)| *ts >= cutoff);
            if map.len() >= 16_384 {
                // Hard memory cap even inside a 60s flood window: evict oldest 25%!
                let mut by_age: Vec<(String, Instant)> =
                    map.iter().map(|(k, (_, ts))| (k.clone(), *ts)).collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                for (k, _) in by_age.into_iter().take(4_096) {
                    map.remove(&k);
                }
            }
        }
        let entry = map
            .entry(key.to_string())
            .or_insert((self.burst, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.rps).min(self.burst);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - entry.0) / self.rps).ceil().max(1.0) as u64;
            Err(wait)
        }
    }
}

/// Configuration for the HTTP/HTTPS server.
#[derive(Clone)]
pub struct HttpServerConfig {
    pub bind_addr: String,
    /// Optional dedicated plaintext health/readiness/metrics probe address (e.g. `0.0.0.0:8081`)
    /// isolated from the main mTLS query worker pool so K8s kubelet probes never fail or stall!
    pub health_bind_addr: Option<String>,
    pub workers: usize,
    pub tls: Option<TlsServerConfig>,
    /// Optional per-API-key / per-peer rate limit in requests/sec (`429 Too Many Requests` + `Retry-After`).
    pub rate_limit_rps: Option<u64>,
}

impl HttpServerConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            health_bind_addr: None,
            workers: 32,
            tls: None,
            rate_limit_rps: None,
        }
    }
}

pub struct ServerHandle {
    pub addr: String,
    pub health_addr: Option<String>,
    shutdown: Arc<AtomicBool>,
    draining: Arc<AtomicBool>,
    accept_join: Option<thread::JoinHandle<()>>,
    health_join: Option<thread::JoinHandle<()>>,
    worker_joins: Vec<thread::JoinHandle<()>>,
}

pub(crate) fn wake_blocking_listener(local_addr: &str) {
    let Ok(mut sock_addr) = local_addr.parse::<std::net::SocketAddr>() else {
        let _ = TcpStream::connect(local_addr);
        return;
    };
    if sock_addr.ip().is_unspecified() {
        match sock_addr {
            std::net::SocketAddr::V4(v4) => {
                sock_addr = std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                    std::net::Ipv4Addr::LOCALHOST,
                    v4.port(),
                ));
            }
            std::net::SocketAddr::V6(v6) => {
                sock_addr = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    std::net::Ipv6Addr::LOCALHOST,
                    v6.port(),
                    0,
                    0,
                ));
            }
        }
    }
    let _ = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(100));
}

impl ServerHandle {
    /// Flip `/readyz` -> `503 Service Unavailable` so K8s/LB stops sending new traffic during graceful drain.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    /// Graceful shutdown: flips readiness to 503, stops accepting new connections, closes the work queue,
    /// and joins the accept thread, health thread, and EVERY worker thread cleanly!
    pub fn stop(mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if self.accept_join.is_some() {
            wake_blocking_listener(&self.addr);
        }
        if self.health_join.is_some()
            && let Some(ref ha) = self.health_addr
        {
            wake_blocking_listener(ha);
        }
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.health_join.take() {
            let _ = j.join();
        }
        for wj in self.worker_joins.drain(..) {
            let _ = wj.join();
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if self.accept_join.is_some() {
            wake_blocking_listener(&self.addr);
        }
        if self.health_join.is_some()
            && let Some(ref ha) = self.health_addr
        {
            wake_blocking_listener(ha);
        }
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.health_join.take() {
            let _ = j.join();
        }
    }
}

/// Start TrajectDB HTTP + OTLP server in background threads and return a handle.
pub fn spawn_server(db: TrajectDb, bind_addr: &str, workers: usize) -> Result<ServerHandle> {
    spawn_server_tls(db, bind_addr, workers, None)
}

/// Start TrajectDB HTTP/HTTPS + OTLP server with optional native TLS 1.3 / mTLS (`rustls`).
pub fn spawn_server_tls(
    db: TrajectDb,
    bind_addr: &str,
    workers: usize,
    tls: Option<TlsServerConfig>,
) -> Result<ServerHandle> {
    let mut cfg = HttpServerConfig::new(bind_addr);
    cfg.workers = workers;
    cfg.tls = tls;
    spawn_server_with_config(db, cfg)
}

/// Start TrajectDB HTTP/HTTPS server with full `HttpServerConfig` (Keep-Alive, streaming chunked,
/// rate limiting, dedicated `--health-bind` probe listener, and graceful worker drain!).
pub fn spawn_server_with_config(db: TrajectDb, cfg: HttpServerConfig) -> Result<ServerHandle> {
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    crate::storage::kernel_io::tune_tcp_listener(&listener);
    let local_addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(false)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let draining = Arc::new(AtomicBool::new(false));
    let rate_limiter = cfg.rate_limit_rps.map(|r| Arc::new(RateLimiter::new(r)));
    let num_workers = cfg.workers.clamp(2, 256);

    // Optional dedicated plaintext probe listener (`/health`, `/healthz`, `/readyz`, `/metrics`)
    let (health_addr, health_join) = if let Some(ref hbind) = cfg.health_bind_addr {
        let h_listener = TcpListener::bind(hbind)?;
        let h_addr = h_listener.local_addr()?.to_string();
        h_listener.set_nonblocking(false)?;
        let sd_h = shutdown.clone();
        let dr_h = draining.clone();
        let db_h = db.clone();
        let hj = thread::Builder::new()
            .name("trajectdb-health-probe".into())
            .spawn(move || {
                while !sd_h.load(Ordering::SeqCst) {
                    match h_listener.accept() {
                        Ok((stream, _)) => {
                            if sd_h.load(Ordering::SeqCst) {
                                drop(stream);
                                break;
                            }
                            crate::storage::kernel_io::tune_tcp_stream(&stream);
                            handle_health_probe_connection(stream, &db_h, &dr_h);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if sd_h.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            })?;
        (Some(h_addr), Some(hj))
    } else {
        (None, None)
    };

    // Main worker pool (joins cleanly when accept thread drops `tx` on shutdown!)
    let (tx, rx) = mpsc::sync_channel::<(TcpStream, String)>(num_workers.saturating_mul(8).max(256));
    let rx = Arc::new(Mutex::new(rx));
    let mut worker_joins = Vec::with_capacity(num_workers);

    for wi in 0..num_workers {
        let rx_w = rx.clone();
        let db_w = db.clone();
        let tls_w = cfg.tls.clone();
        let sd_w = shutdown.clone();
        let dr_w = draining.clone();
        let rl_w = rate_limiter.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-http-w{wi}"))
            .spawn(move || loop {
                let item = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match item {
                    Ok((s, peer_ip)) => {
                        let tls_c = tls_w.clone();
                        let db_c = db_w.clone();
                        let sd_c = sd_w.clone();
                        let dr_c = dr_w.clone();
                        let rl_c = rl_w.clone();
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            crate::storage::kernel_io::tune_tcp_stream(&s);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(15)));
                            let transport = match tls_c {
                                Some(tcfg) => match tcfg.accept_with_deadline(
                                    s,
                                    Instant::now() + Duration::from_secs(10),
                                ) {
                                    Ok(tls_stream) => tls_stream,
                                    Err(_) => return,
                                },
                                None => MaybeTlsStream::Plain(s),
                            };
                            handle_connection(
                                transport,
                                &peer_ip,
                                &db_c,
                                &sd_c,
                                &dr_c,
                                rl_c.as_deref(),
                            );
                        }));
                    }
                    Err(_) => break,
                }
            })?;
        worker_joins.push(j);
    }

    // Dedicated tiny overflow reject pool so even TLS clients get a clean HTTP 503 + Retry-After!
    let (ov_tx, ov_rx) = mpsc::sync_channel::<TcpStream>(64);
    let ov_rx = Arc::new(Mutex::new(ov_rx));
    for _ in 0..2 {
        let orx = ov_rx.clone();
        let tls_o = cfg.tls.clone();
        let j = thread::Builder::new()
            .name("trajectdb-http-503".into())
            .spawn(move || loop {
                let s = {
                    let Ok(lock) = orx.lock() else {
                        break;
                    };
                    lock.recv()
                };
                let Ok(s) = s else {
                    break;
                };
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                let mut transport = match tls_o {
                    Some(ref tcfg) => match tcfg
                        .accept_with_deadline(s, Instant::now() + Duration::from_secs(3))
                    {
                        Ok(ts) => ts,
                        Err(_) => continue,
                    },
                    None => MaybeTlsStream::Plain(s),
                };
                let body = b"{\"error\":\"server overloaded: admission queue full\"}";
                let hdr = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = transport.write_all(hdr.as_bytes());
                let _ = transport.write_all(body);
                let _ = transport.flush();
            })?;
        worker_joins.push(j);
    }

    let sd_clone = shutdown.clone();
    let accept_join = thread::Builder::new()
        .name("trajectdb-http-accept".into())
        .spawn(move || {
            while !sd_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        if sd_clone.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        crate::storage::kernel_io::tune_tcp_stream(&stream);
                        let peer_ip = peer.ip().to_string();
                        if let Err(mpsc::TrySendError::Full((s, _))) = tx.try_send((stream, peer_ip)) {
                            let _ = ov_tx.try_send(s);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if sd_clone.load(Ordering::SeqCst) {
                            break;
                        }
                        // Resilient accept loop: NEVER exit permanently on EMFILE / ECONNABORTED!
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            // Dropping `tx` and `ov_tx` signals all worker threads to drain and exit cleanly!
            drop(tx);
            drop(ov_tx);
        })?;

    Ok(ServerHandle {
        addr: local_addr,
        health_addr,
        shutdown,
        draining,
        accept_join: Some(accept_join),
        health_join,
        worker_joins,
    })
}

/// Run server blocking on the current thread (for `trajectdb serve`).
pub fn serve_blocking(db: TrajectDb, bind_addr: &str, workers: usize) -> Result<()> {
    serve_blocking_tls(db, bind_addr, workers, None)
}

/// Run HTTP/HTTPS server blocking on the current thread with optional TLS 1.3 / mTLS.
pub fn serve_blocking_tls(
    db: TrajectDb,
    bind_addr: &str,
    workers: usize,
    tls: Option<TlsServerConfig>,
) -> Result<()> {
    let scheme = if tls.is_some() { "https" } else { "http" };
    let mut handle = spawn_server_tls(db, bind_addr, workers, tls)?;
    println!("TrajectDB listening on {scheme}://{}", handle.addr);
    println!("  Observatory UI:     {scheme}://{}/", handle.addr);
    println!(
        "  OTLP/HTTP:          POST {scheme}://{}/v1/traces (JSON & Protobuf)",
        handle.addr
    );
    println!(
        "  SQL/ATQL Query:     POST {scheme}://{}/api/v1/query",
        handle.addr
    );
    println!(
        "  Arrow IPC Stream:   POST {scheme}://{}/api/v1/flight/query",
        handle.addr
    );
    println!(
        "  Zstd Parquet v2:    POST {scheme}://{}/api/v1/export/parquet",
        handle.addr
    );
    if let Some(j) = handle.accept_join.take() {
        let _ = j.join();
    }
    Ok(())
}

fn handle_health_probe_connection(stream: TcpStream, db: &TrajectDb, draining: &AtomicBool) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let mut transport = MaybeTlsStream::Plain(stream);
    let mut reader = BufReader::new(&mut transport);
    let Ok(line) = read_bounded_line(&mut reader, 4096, Instant::now() + Duration::from_secs(3)) else {
        return;
    };
    let path = line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/");
    // Drain headers quickly
    for _ in 0..32 {
        match read_bounded_line(&mut reader, 4096, Instant::now() + Duration::from_secs(2)) {
            Ok(l) if l.is_empty() || l == "\r\n" || l == "\n" => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    drop(reader);
    let resp = match path {
        "/health" | "/healthz" | "/ping" => HttpResponse::json(200, "{\"status\":\"ok\"}".into()),
        "/readyz" | "/ready" => {
            if draining.load(Ordering::Acquire) {
                HttpResponse::error_json(503, "draining: shutting down gracefully")
                    .with_header("Retry-After", "5")
            } else {
                HttpResponse::json(200, "{\"status\":\"ready\"}".into())
            }
        }
        "/metrics" => match db.prometheus_metrics() {
            Ok(body) => HttpResponse::bytes(
                200,
                "text/plain; version=0.0.4; charset=utf-8",
                body.into_bytes(),
            ),
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        },
        _ => HttpResponse::error_json(404, "probe listener serves /healthz, /readyz, /metrics only"),
    };
    let _ = write_http_response(&mut transport, resp, false, false);
}

fn handle_connection(
    stream: MaybeTlsStream,
    peer_ip: &str,
    db: &TrajectDb,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
    rate_limiter: Option<&RateLimiter>,
) {
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut requests_served = 0usize;

    loop {
        if shutdown.load(Ordering::Acquire) || requests_served >= MAX_KEEPALIVE_REQUESTS {
            break;
        }
        let is_keepalive_idle = requests_served > 0;
        let header_timeout = if is_keepalive_idle {
            KEEPALIVE_IDLE_TIMEOUT
        } else {
            Duration::from_secs(HEADER_DEADLINE_SECS)
        };

        let parsed = match read_http_request_from_reader(&mut reader, header_timeout, is_keepalive_idle) {
            Ok(Some(p)) => p,
            Ok(None) => break, // clean EOF or idle keep-alive close
            Err((status, msg)) => {
                let err_resp = HttpResponse::error_json(status, &msg);
                let _ = write_http_response(reader.get_mut(), err_resp, false, !db.requires_auth());
                break;
            }
        };
        requests_served += 1;

        let req = parsed.req;
        let client_wants_keepalive = parsed.keep_alive
            && !shutdown.load(Ordering::Acquire)
            && !draining.load(Ordering::Acquire)
            && requests_served < MAX_KEEPALIVE_REQUESTS;

        // Check /readyz drain status immediately
        let resp = if req.path == "/readyz" && draining.load(Ordering::Acquire) {
            HttpResponse::error_json(503, "server draining for graceful shutdown")
                .with_header("Retry-After", "5")
        } else if req.method == "OPTIONS" {
            HttpResponse::empty(204)
        } else if let Some(rl) = rate_limiter
            && req.path != "/health"
            && req.path != "/healthz"
            && req.path != "/readyz"
        {
            // Key rate limiter by authenticated API key hash ONLY when authorized; unauthenticated
            // or garbage headers fall back strictly to `peer_ip` so header rotation cannot bypass limits!
            let supplied = req
                .headers
                .get("x-api-key")
                .map(|s| s.as_str())
                .or_else(|| {
                    req.headers
                        .get("authorization")
                        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
                });
            let rl_key_owned: String = if let Some(k) = supplied
                && db.is_api_key_authorized(Some(k))
            {
                let h = crate::crypto::blake3::hash(k.as_bytes());
                format!("key:{:02x}{:02x}{:02x}{:02x}", h[0], h[1], h[2], h[3])
            } else {
                format!("ip:{peer_ip}")
            };
            match rl.check(&rl_key_owned) {
                Ok(()) => handle_request(db, &req),
                Err(retry_secs) => HttpResponse::error_json(
                    429,
                    "rate limit exceeded; retry with exponential backoff",
                )
                .with_header("Retry-After", retry_secs.to_string()),
            }
        } else {
            handle_request(db, &req)
        };

        if write_http_response(
            reader.get_mut(),
            resp,
            client_wants_keepalive,
            !db.requires_auth(),
        )
        .is_err()
        {
            break;
        }
        if !client_wants_keepalive {
            break;
        }
    }
    let _ = reader.into_inner();
}

pub(crate) fn write_http_response(
    stream: &mut MaybeTlsStream,
    mut resp: HttpResponse,
    keep_alive: bool,
    emit_cors: bool,
) -> std::io::Result<()> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let cors_hdrs = if emit_cors {
        "Access-Control-Allow-Origin: *\r\n\
         Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key, Idempotency-Key\r\n"
    } else {
        ""
    };
    let conn_hdr = if keep_alive {
        "Connection: keep-alive\r\nKeep-Alive: timeout=30, max=1000\r\n"
    } else {
        "Connection: close\r\n"
    };
    let mut extra = String::new();
    for (k, v) in &resp.extra_headers {
        extra.push_str(k);
        extra.push_str(": ");
        extra.push_str(v);
        extra.push_str("\r\n");
    }

    if let Some(chunk_iter) = resp.stream.take() {
        let head = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Transfer-Encoding: chunked\r\n\
             {extra}{cors_hdrs}{conn_hdr}\r\n",
            resp.status, resp.status_text, resp.content_type
        );
        stream.write_all(head.as_bytes())?;
        stream.flush()?;
        for chunk_res in chunk_iter {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(_) => {
                    // Abort stream cleanly (force connection close by returning Err)
                    return Err(std::io::Error::other("chunked stream producer error"));
                }
            };
            if chunk.is_empty() {
                continue;
            }
            let sz_hdr = format!("{:x}\r\n", chunk.len());
            stream.write_all(sz_hdr.as_bytes())?;
            stream.write_all(&chunk)?;
            stream.write_all(b"\r\n")?;
            stream.flush()?;
        }
        stream.write_all(b"0\r\n\r\n")?;
        stream.flush()?;
    } else {
        let head = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             {extra}{cors_hdrs}{conn_hdr}\r\n",
            resp.status,
            resp.status_text,
            resp.content_type,
            resp.body.len()
        );
        if resp.body.is_empty() {
            stream.write_all(head.as_bytes())?;
        } else if resp.body.len() <= 512 * 1024 {
            let mut frame = Vec::with_capacity(head.len() + resp.body.len());
            frame.extend_from_slice(head.as_bytes());
            frame.extend_from_slice(&resp.body);
            stream.write_all(&frame)?;
        } else {
            stream.write_all(head.as_bytes())?;
            stream.write_all(&resp.body)?;
        }
        stream.flush()?;
    }
    Ok(())
}

pub(crate) struct ParsedHttpRequest {
    pub(crate) req: HttpRequest,
    pub(crate) keep_alive: bool,
}

pub(crate) fn update_socket_deadline(stream: &MaybeTlsStream, deadline: Instant) -> std::io::Result<()> {
    let now = Instant::now();
    if now >= deadline {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "request deadline exceeded",
        ));
    }
    let rem = (deadline - now).max(Duration::from_millis(1));
    stream.set_read_timeout(Some(rem))?;
    Ok(())
}

pub(crate) fn read_bounded_line<R>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<String>
where
    R: Read + AsRef<MaybeTlsStream>,
{
    let mut buf = Vec::new();
    loop {
        update_socket_deadline(reader.get_ref().as_ref(), deadline)?;
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + nl + 1 > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP header line too long",
                ));
            }
            buf.extend_from_slice(&available[..=nl]);
            reader.consume(nl + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header line too long",
            ));
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8 HTTP header")
    })
}

impl AsRef<MaybeTlsStream> for MaybeTlsStream {
    fn as_ref(&self) -> &MaybeTlsStream {
        self
    }
}

pub(crate) fn read_http_request_from_reader(
    reader: &mut BufReader<MaybeTlsStream>,
    first_line_timeout: Duration,
    is_keepalive_idle: bool,
) -> std::result::Result<Option<ParsedHttpRequest>, (u16, String)> {
    let first_deadline = Instant::now() + first_line_timeout;
    let request_line = match read_bounded_line(reader, 8192, first_deadline) {
        Ok(line) => line,
        Err(ref e)
            if is_keepalive_idle
                && (e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::UnexpectedEof
                    || e.kind() == std::io::ErrorKind::ConnectionReset) =>
        {
            return Ok(None);
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::TimedOut {
                return Err((408, "request header timeout".into()));
            }
            return Ok(None);
        }
    };
    if request_line.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err((400, "malformed HTTP request line".into()));
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_target = parts[1];
    let http_version = parts.get(2).copied().unwrap_or("HTTP/1.1");
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };
    // Reject non-canonical request paths (prevents `//v1/...`, `/./`, `/../`, or control-byte auth bypasses!)
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains("/./")
        || path.contains("/../")
        || path.ends_with("/.")
        || path.ends_with("/..")
        || path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err((400, "malformed or non-canonical HTTP request path".into()));
    }

    // Separate strict header deadline (10s)
    let hdr_deadline = Instant::now() + Duration::from_secs(HEADER_DEADLINE_SECS);
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut seen_content_length: Option<usize> = None;
    let mut saw_transfer_encoding = false;

    let mut saw_header_end = false;
    for _ in 0..=128 {
        let line = read_bounded_line(reader, 8192, hdr_deadline)
            .map_err(|e| (400, format!("header read error: {e}")))?;
        if line.is_empty() {
            return Err((400, "unexpected EOF in HTTP headers".into()));
        }
        if line == "\r\n" || line == "\n" {
            saw_header_end = true;
            break;
        }
        let Some((k_raw, v_raw)) = line.split_once(':') else {
            return Err((400, "malformed HTTP header line missing ':'".into()));
        };
        // RFC 9112 §5.1: NO whitespace allowed inside or before ':' in field-name (smuggling defense!)
        if k_raw.is_empty() || k_raw.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return Err((400, "invalid whitespace/control char in HTTP header name".into()));
        }
        let k = k_raw.to_ascii_lowercase();
        let v = v_raw.trim().to_string();
        if k == "content-length" {
            if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "invalid Content-Length header".to_string()));
            }
            let cl = v
                .parse::<usize>()
                .map_err(|_| (400, "invalid Content-Length header".to_string()))?;
            if let Some(prev) = seen_content_length
                && prev != cl
            {
                return Err((
                    400,
                    "conflicting duplicate Content-Length headers rejected (smuggling defense)"
                        .into(),
                ));
            }
            seen_content_length = Some(cl);
            headers.insert(k, v);
        } else if k == "transfer-encoding" {
            saw_transfer_encoding = true;
            headers
                .entry(k)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&v);
                })
                .or_insert(v);
        } else {
            // RFC 9110 §5.3: merge repeated headers instead of silently overwriting!
            headers
                .entry(k)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(&v);
                })
                .or_insert(v);
        }
    }
    if !saw_header_end {
        return Err((431, "too many HTTP headers".into()));
    }

    // RFC 9112 §6.3 request-smuggling defense: NEVER accept BOTH Content-Length AND Transfer-Encoding!
    if saw_transfer_encoding && seen_content_length.is_some() {
        return Err((
            400,
            "conflicting Transfer-Encoding and Content-Length headers rejected".into(),
        ));
    }
    // RFC 9112 §6.3: if Transfer-Encoding is present, ONLY exact final token "chunked" is supported!
    let is_valid_chunked = if saw_transfer_encoding {
        let tokens: Vec<String> = headers
            .get("transfer-encoding")
            .map(|v| {
                v.split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if tokens.as_slice() != ["chunked"] {
            return Err((
                400,
                "unsupported or malformed Transfer-Encoding header (only 'chunked' is accepted)"
                    .into(),
            ));
        }
        true
    } else {
        false
    };

    if let Some(cl) = seen_content_length
        && cl > MAX_BODY_BYTES
    {
        return Err((413, "request body exceeds 32 MiB limit".into()));
    }

    // Honor `Expect: 100-continue` so curl / urllib3 / large media uploads don't stall for 1 second!
    if headers
        .get("expect")
        .is_some_and(|e| e.to_ascii_lowercase().contains("100-continue"))
    {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }

    // Throughput-based body deadline (min 15s, up to 300s for 32 MiB cross-region voice/video uploads!)
    let body_secs = seen_content_length
        .map(|cl| (cl / MIN_UPLOAD_BYTES_PER_SEC + 15) as u64)
        .unwrap_or(60)
        .clamp(15, MAX_BODY_DEADLINE_SECS);
    let body_deadline = Instant::now() + Duration::from_secs(body_secs);

    let mut body = Vec::new();
    if is_valid_chunked {
        loop {
            let sz_line = read_bounded_line(reader, 1024, body_deadline)
                .map_err(|e| (400, format!("chunked size read error: {e}")))?;
            let sz_hex = sz_line
                .trim_end_matches(&['\r', '\n'][..])
                .split(';')
                .next()
                .unwrap_or("")
                .trim_end_matches(&[' ', '\t'][..]);
            if sz_hex.is_empty() || !sz_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err((400, "malformed chunked size".to_string()));
            }
            let sz = usize::from_str_radix(sz_hex, 16)
                .map_err(|_| (400, "malformed chunked size".to_string()))?;
            if sz == 0 {
                // Consume optional trailing headers until empty line
                let mut saw_trailer_end = false;
                for _ in 0..=32 {
                    let tline = read_bounded_line(reader, 4096, body_deadline)
                        .map_err(|e| (400, format!("chunk trailer error: {e}")))?;
                    if tline.is_empty() {
                        return Err((400, "unexpected EOF in chunk trailers".into()));
                    }
                    if tline == "\r\n" || tline == "\n" {
                        saw_trailer_end = true;
                        break;
                    }
                }
                if !saw_trailer_end {
                    return Err((400, "too many chunk trailers".into()));
                }
                break;
            }
            let new_len = body
                .len()
                .checked_add(sz)
                .ok_or_else(|| (400, "chunked body overflow".to_string()))?;
            if new_len > MAX_BODY_BYTES {
                return Err((413, "chunked body exceeds 32 MiB limit".into()));
            }
            let mut chunk = vec![0u8; sz];
            let mut pos = 0;
            while pos < sz {
                update_socket_deadline(reader.get_ref(), body_deadline)
                    .map_err(|_| (408, "chunked body timeout".to_string()))?;
                let n = reader
                    .read(&mut chunk[pos..])
                    .map_err(|e| (400, format!("chunk read error: {e}")))?;
                if n == 0 {
                    return Err((400, "unexpected EOF in chunked body".into()));
                }
                pos += n;
            }
            body.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            update_socket_deadline(reader.get_ref(), body_deadline)
                .map_err(|_| (408, "chunked terminator timeout".to_string()))?;
            reader
                .read_exact(&mut crlf)
                .map_err(|e| (400, format!("chunk terminator read error: {e}")))?;
            if &crlf != b"\r\n" {
                return Err((400, "missing CRLF chunk terminator".into()));
            }
        }
    } else if let Some(cl) = seen_content_length {
        body.resize(cl, 0);
        let mut pos = 0;
        while pos < cl {
            update_socket_deadline(reader.get_ref(), body_deadline)
                .map_err(|_| (408, "request body timeout".to_string()))?;
            let n = reader
                .read(&mut body[pos..])
                .map_err(|e| (400, format!("body read error: {e}")))?;
            if n == 0 {
                return Err((400, "unexpected EOF reading request body".into()));
            }
            pos += n;
        }
    }

    let conn_hdr = headers
        .get("connection")
        .map(|v| v.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if http_version.eq_ignore_ascii_case("HTTP/1.0") {
        conn_hdr.contains("keep-alive")
    } else {
        !conn_hdr.contains("close")
    };

    Ok(Some(ParsedHttpRequest {
        req: HttpRequest {
            method,
            path,
            query,
            headers,
            body,
        },
        keep_alive,
    }))
}
