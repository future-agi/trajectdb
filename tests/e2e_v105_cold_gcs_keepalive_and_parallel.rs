//! End-to-End Tests for v1.0.5 Cold GCS Storage 10× Speedup:
//! - Persistent TLS 1.3 / HTTP/1.1 Keep-Alive Connection Pool in `GcsHttpObjectStore`
//! - 8-way Parallel Coalesced `get_ranges` (`std::thread::scope`)
//! - Stale Server-Closed Keep-Alive Transparent Single-Retry Recovery
//! - Live TLS 1.3 Google Front End (GFE) Close-Without-`close_notify` Framing Safety
//! - Cold `--object-store-primary` `MerkleDagStore` Parallel + Coalesced Batch Hydration
//!
//! 100% deterministic offline tests — zero external network calls.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::model::ids::SpanId;
use trajectdb::model::span::ChatMessage;
use trajectdb::storage::gcs_store::{
    GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore,
};
use trajectdb::storage::merkle_dag::MerkleDagStore;
use trajectdb::storage::object_store::{
    ByteRange, ObjectStore, DEFAULT_COALESCE_MAX_GAP_BYTES, DEFAULT_COALESCE_MAX_MERGED_BYTES,
};

// ── Deterministic Local Keep-Alive HTTP/1.1 + TLS 1.3 Mock GCS Server ────────────────────────────

type MockObjects = BTreeMap<(String, String), (u64, Vec<u8>)>;

struct KeepAliveGcsState {
    objects: Mutex<MockObjects>,
    next_gen: AtomicU64,
    tcp_accepts: AtomicUsize,
    total_requests: AtomicUsize,
    keepalive_requests_seen: AtomicUsize,
    range_get_count: AtomicUsize,
    in_flight_range_gets: AtomicUsize,
    max_concurrent_range_gets: AtomicUsize,
    range_get_delay_ms: AtomicU64,
    /// When true, respond with `Connection: close` and close socket after each request.
    force_connection_close: AtomicBool,
    /// When true, encode full GET / Range GET responses with `Transfer-Encoding: chunked`.
    chunked_responses: AtomicBool,
    /// When true, close the socket right after sending the 1st response on a connection even though
    /// `Connection: keep-alive` was returned (simulates idle eviction before next write).
    close_after_first_response_silently: AtomicBool,
    /// When > 0, drop the Nth request (1-based) on a reused keep-alive connection BEFORE sending
    /// any response bytes (simulates mid-flight GFE keep-alive eviction race). Decremented once hit.
    drop_reused_req_before_response_once: AtomicBool,
    /// When true on TLS mode, close raw TCP after sending response WITHOUT TLS `close_notify`.
    gfe_close_without_tls_notify: AtomicBool,
}

impl KeepAliveGcsState {
    fn new() -> Self {
        Self {
            objects: Mutex::new(BTreeMap::new()),
            next_gen: AtomicU64::new(1),
            tcp_accepts: AtomicUsize::new(0),
            total_requests: AtomicUsize::new(0),
            keepalive_requests_seen: AtomicUsize::new(0),
            range_get_count: AtomicUsize::new(0),
            in_flight_range_gets: AtomicUsize::new(0),
            max_concurrent_range_gets: AtomicUsize::new(0),
            range_get_delay_ms: AtomicU64::new(0),
            force_connection_close: AtomicBool::new(false),
            chunked_responses: AtomicBool::new(false),
            close_after_first_response_silently: AtomicBool::new(false),
            drop_reused_req_before_response_once: AtomicBool::new(false),
            gfe_close_without_tls_notify: AtomicBool::new(false),
        }
    }

    fn insert_object(&self, bucket: &str, key: &str, data: Vec<u8>) {
        let gen_id = self.next_gen.fetch_add(1, Ordering::SeqCst);
        self.objects
            .lock()
            .unwrap()
            .insert((bucket.to_string(), key.to_string()), (gen_id, data));
    }
}

struct MockKeepAliveGcsServer {
    port: u16,
    use_tls: bool,
    state: Arc<KeepAliveGcsState>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockKeepAliveGcsServer {
    fn start_http() -> Self {
        Self::start_inner(None)
    }

    fn start_https(tls_srv: TlsServerConfig) -> Self {
        Self::start_inner(Some(tls_srv))
    }

    fn start_inner(tls_srv: Option<TlsServerConfig>) -> Self {
        let use_tls = tls_srv.is_some();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind keep-alive mock GCS");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let state = Arc::new(KeepAliveGcsState::new());
        let stop = Arc::new(AtomicBool::new(false));
        let st_srv = Arc::clone(&state);
        let stop_srv = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        if stop_srv.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_nodelay(true);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
                        st_srv.tcp_accepts.fetch_add(1, Ordering::SeqCst);
                        let st = Arc::clone(&st_srv);
                        let stop_c = Arc::clone(&stop_srv);
                        let tls_c = tls_srv.clone();
                        thread::spawn(move || {
                            if let Some(tls) = tls_c {
                                handle_tls_keepalive_conn(sock, &tls, &st, &stop_c);
                            } else {
                                handle_plain_keepalive_conn(sock, &st, &stop_c);
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            use_tls,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        let scheme = if self.use_tls { "https" } else { "http" };
        format!("{scheme}://127.0.0.1:{}", self.port)
    }
}

impl Drop for MockKeepAliveGcsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(format!("127.0.0.1:{}", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            m.insert(percent_decode(k), percent_decode(v));
        } else {
            m.insert(percent_decode(pair), String::new());
        }
    }
    m
}

struct ParsedReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// Persistent HTTP/1.1 request reader retaining any pipelined/extra bytes across requests on one socket.
fn read_next_http_request<R: Read>(
    stream: &mut R,
    carry: &mut Vec<u8>,
) -> Option<ParsedReq> {
    let mut buf = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => carry.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    };

    let head = String::from_utf8_lossy(&carry[..header_end - 4]).to_string();
    let first = head.lines().next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    let mut content_len = 0usize;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(kl, val);
        }
    }

    while carry.len() < header_end + content_len {
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => carry.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let body = carry[header_end..header_end + content_len].to_vec();
    carry.drain(..header_end + content_len);
    Some(ParsedReq {
        method,
        target,
        headers,
        body,
    })
}

fn write_http_response<W: Write>(
    stream: &mut W,
    status: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
    keep_alive: bool,
    chunked: bool,
    bodyless: bool,
) -> bool {
    let conn_val = if keep_alive { "keep-alive" } else { "close" };
    let mut head = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if bodyless {
        head.push_str(&format!("Connection: {conn_val}\r\n\r\n"));
        return stream.write_all(head.as_bytes()).is_ok() && stream.flush().is_ok();
    }
    if chunked {
        head.push_str(&format!(
            "Transfer-Encoding: chunked\r\nConnection: {conn_val}\r\n\r\n"
        ));
        if stream.write_all(head.as_bytes()).is_err() {
            return false;
        }
        // Emit in small chunks so multi-chunk keep-alive decoding is exercised thoroughly.
        for piece in body.chunks(37) {
            let sz = format!("{:x}\r\n", piece.len());
            if stream.write_all(sz.as_bytes()).is_err()
                || stream.write_all(piece).is_err()
                || stream.write_all(b"\r\n").is_err()
            {
                return false;
            }
        }
        return stream.write_all(b"0\r\n\r\n").is_ok() && stream.flush().is_ok();
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: {conn_val}\r\n\r\n",
        body.len()
    ));
    if stream.write_all(head.as_bytes()).is_err() {
        return false;
    }
    if !body.is_empty() && stream.write_all(body).is_err() {
        return false;
    }
    stream.flush().is_ok()
}

/// Dispatch one GCS request; returns `true` if connection should stay open for the next keep-alive request.
fn dispatch_gcs_request<W: Write>(
    stream: &mut W,
    req: ParsedReq,
    state: &KeepAliveGcsState,
    req_num_on_conn: usize,
) -> bool {
    state.total_requests.fetch_add(1, Ordering::SeqCst);
    if req
        .headers
        .get("connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("keep-alive"))
    {
        state.keepalive_requests_seen.fetch_add(1, Ordering::SeqCst);
    }

    // Fault injection: drop the 2nd request on a reused keep-alive socket with 0 response bytes!
    if req_num_on_conn >= 2
        && state
            .drop_reused_req_before_response_once
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    {
        return false;
    }

    let client_wants_close = req
        .headers
        .get("connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("close"));
    let force_close = state.force_connection_close.load(Ordering::Acquire);
    let keep_alive = !client_wants_close && !force_close;
    let chunked = state.chunked_responses.load(Ordering::Acquire);

    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    let qmap = parse_query_map(query);

    let wrote_ok = if let Some(rest) = path.strip_prefix("/upload/storage/v1/b/")
        && let Some((bucket_enc, tail)) = rest.split_once('/')
        && tail == "o"
        && req.method == "POST"
    {
        let bucket = percent_decode(bucket_enc);
        if let Some(name) = qmap.get("name").cloned() {
            let gen_id = state.next_gen.fetch_add(1, Ordering::SeqCst);
            let sz = req.body.len();
            state
                .objects
                .lock()
                .unwrap()
                .insert((bucket, name.clone()), (gen_id, req.body));
            let resp_body = format!(
                "{{\"name\":\"{}\",\"size\":\"{sz}\",\"generation\":\"{gen_id}\"}}",
                name.replace('"', "\\\"")
            );
            write_http_response(
                stream,
                "200 OK",
                &[],
                resp_body.as_bytes(),
                keep_alive,
                false,
                false,
            )
        } else {
            write_http_response(stream, "400 Bad Request", &[], b"missing name", keep_alive, false, false)
        }
    } else if let Some(rest) = path.strip_prefix("/storage/v1/b/")
        && let Some((bucket_enc, tail)) = rest.split_once('/')
    {
        let bucket = percent_decode(bucket_enc);
        if tail == "o" && req.method == "GET" {
            let prefix = qmap.get("prefix").cloned().unwrap_or_default();
            let objs = state.objects.lock().unwrap();
            let items: Vec<JsonValue> = objs
                .keys()
                .filter(|(b, k)| b == &bucket && k.starts_with(&prefix))
                .map(|(_, k)| {
                    let mut im = BTreeMap::new();
                    im.insert("name".into(), JsonValue::String(k.clone()));
                    JsonValue::Object(im)
                })
                .collect();
            drop(objs);
            let mut m = BTreeMap::new();
            m.insert("kind".into(), JsonValue::String("storage#objects".into()));
            m.insert("items".into(), JsonValue::Array(items));
            let resp_bytes = JsonValue::Object(m).to_canonical_string().into_bytes();
            write_http_response(stream, "200 OK", &[], &resp_bytes, keep_alive, false, false)
        } else if let Some(obj_enc) = tail.strip_prefix("o/") {
            let name = percent_decode(obj_enc);
            match req.method.as_str() {
                "GET" => {
                    let objs = state.objects.lock().unwrap();
                    let found = objs.get(&(bucket, name.clone())).cloned();
                    drop(objs);
                    let Some((gen_id, data)) = found else {
                        return write_http_response(
                            stream,
                            "404 Not Found",
                            &[],
                            b"{\"error\":\"not found\"}",
                            keep_alive,
                            false,
                            false,
                        ) && keep_alive;
                    };
                    let alt_media = qmap.get("alt").map(String::as_str) == Some("media");
                    if !alt_media {
                        let mut m = BTreeMap::new();
                        m.insert("name".into(), JsonValue::String(name));
                        m.insert("size".into(), JsonValue::String(data.len().to_string()));
                        m.insert("generation".into(), JsonValue::String(gen_id.to_string()));
                        let resp_bytes = JsonValue::Object(m).to_canonical_string().into_bytes();
                        write_http_response(
                            stream,
                            "200 OK",
                            &[],
                            &resp_bytes,
                            keep_alive,
                            false,
                            false,
                        )
                    } else if let Some(rng) = req.headers.get("range") {
                        state.range_get_count.fetch_add(1, Ordering::SeqCst);
                        let cur = state.in_flight_range_gets.fetch_add(1, Ordering::SeqCst) + 1;
                        state
                            .max_concurrent_range_gets
                            .fetch_max(cur, Ordering::SeqCst);

                        let delay_ms = state.range_get_delay_ms.load(Ordering::Acquire);
                        if delay_ms > 0 {
                            thread::sleep(Duration::from_millis(delay_ms));
                        }

                        state.in_flight_range_gets.fetch_sub(1, Ordering::SeqCst);

                        let bounds = rng.strip_prefix("bytes=").unwrap_or("0-0");
                        let (s_str, e_str) = bounds.split_once('-').unwrap_or(("0", "0"));
                        let s: usize = s_str.parse().unwrap_or(0);
                        let e: usize = e_str.parse().unwrap_or(0);
                        if s >= data.len() || e < s || e >= data.len() {
                            write_http_response(
                                stream,
                                "416 Range Not Satisfiable",
                                &[],
                                &[],
                                keep_alive,
                                false,
                                false,
                            )
                        } else {
                            let slice = &data[s..=e];
                            let cr = format!("bytes {s}-{e}/{}", data.len());
                            write_http_response(
                                stream,
                                "206 Partial Content",
                                &[("Content-Range", cr)],
                                slice,
                                keep_alive,
                                chunked,
                                false,
                            )
                        }
                    } else {
                        write_http_response(stream, "200 OK", &[], &data, keep_alive, chunked, false)
                    }
                }
                "DELETE" => {
                    let mut objs = state.objects.lock().unwrap();
                    if objs.remove(&(bucket, name)).is_some() {
                        write_http_response(stream, "204 No Content", &[], &[], keep_alive, false, true)
                    } else {
                        write_http_response(stream, "404 Not Found", &[], &[], keep_alive, false, false)
                    }
                }
                _ => write_http_response(stream, "405 Method Not Allowed", &[], &[], keep_alive, false, false),
            }
        } else {
            write_http_response(stream, "404 Not Found", &[], b"not found", keep_alive, false, false)
        }
    } else {
        write_http_response(stream, "404 Not Found", &[], b"unhandled", keep_alive, false, false)
    };

    if !wrote_ok || !keep_alive {
        return false;
    }
    if req_num_on_conn == 1
        && state
            .close_after_first_response_silently
            .load(Ordering::Acquire)
    {
        return false;
    }
    true
}

fn handle_plain_keepalive_conn(
    mut sock: TcpStream,
    state: &KeepAliveGcsState,
    stop: &AtomicBool,
) {
    let mut carry = Vec::new();
    let mut req_num = 0usize;
    while !stop.load(Ordering::Acquire) {
        let Some(req) = read_next_http_request(&mut sock, &mut carry) else {
            break;
        };
        req_num += 1;
        if !dispatch_gcs_request(&mut sock, req, state, req_num) {
            break;
        }
    }
    let _ = sock.shutdown(Shutdown::Both);
}

fn handle_tls_keepalive_conn(
    mut sock: TcpStream,
    tls_srv: &TlsServerConfig,
    state: &KeepAliveGcsState,
    stop: &AtomicBool,
) {
    let Ok(mut conn) = rustls::ServerConnection::new(tls_srv.inner.clone()) else {
        return;
    };
    // Complete TLS 1.3 handshake cleanly.
    while conn.is_handshaking() {
        if conn.wants_write() && conn.write_tls(&mut sock).is_err() {
            return;
        }
        if conn.wants_read() {
            match conn.read_tls(&mut sock) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            }
        }
    }
    while conn.wants_write() {
        if conn.write_tls(&mut sock).is_err() {
            return;
        }
    }

    let mut carry = Vec::new();
    let mut req_num = 0usize;
    let mut skip_close_notify = false;

    {
        let mut tls_stream = rustls::Stream::new(&mut conn, &mut sock);
        while !stop.load(Ordering::Acquire) {
            let Some(req) = read_next_http_request(&mut tls_stream, &mut carry) else {
                break;
            };
            req_num += 1;
            let stay_open = dispatch_gcs_request(&mut tls_stream, req, state, req_num);
            if state.gfe_close_without_tls_notify.load(Ordering::Acquire) {
                // Reproduce exact Google Front End TLS 1.3 behavior: flush application bytes and drop
                // raw TCP socket IMMEDIATELY without sending TLS `close_notify`!
                skip_close_notify = true;
                break;
            }
            if !stay_open {
                break;
            }
        }
    }
    if !skip_close_notify {
        conn.send_close_notify();
        while conn.wants_write() {
            if conn.write_tls(&mut sock).is_err() {
                break;
            }
        }
    }
    let _ = sock.shutdown(Shutdown::Both);
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_v105_{prefix}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// ── Test 1: 20 Sequential Range GETs Reuse ONE Keep-Alive Connection ─────────────────────────────

#[test]
fn test_gcs_keepalive_20_sequential_get_range_reuses_single_connection() {
    let mock = MockKeepAliveGcsServer::start_http();
    let payload: Vec<u8> = (0..65_536u32)
        .map(|i| (i.wrapping_mul(31).wrapping_add(7) & 0xFF) as u8)
        .collect();
    mock.state
        .insert_object("cold-gcs-bucket", "shard_0/merkle/pack_00000001.tpak", payload.clone());

    let store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("cold-gcs-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::Anonymous),
    )
    .unwrap();

    for i in 0..20usize {
        let start = (i * 2048) as u64;
        let end_incl = start + 511;
        let got = store
            .get_range("shard_0/merkle/pack_00000001.tpak", start, end_incl)
            .unwrap();
        assert_eq!(
            got.as_slice(),
            &payload[start as usize..=end_incl as usize],
            "range {i} byte mismatch"
        );
    }

    assert_eq!(
        store.new_handshakes(),
        1,
        "20 sequential get_range calls must open exactly 1 TCP connection (got {})",
        store.new_handshakes()
    );
    assert!(
        store.keepalive_reuses() >= 19,
        "expected >= 19 keep-alive reuses across 20 sequential get_range calls, got {}",
        store.keepalive_reuses()
    );
    assert_eq!(store.keepalive_reuses(), 19);
    assert_eq!(mock.state.tcp_accepts.load(Ordering::SeqCst), 1);
    assert_eq!(mock.state.keepalive_requests_seen.load(Ordering::SeqCst), 20);
    assert_eq!(store.idle_pool_len(), 1);

    // Also exercise HEAD/meta, chunked GET, PUT, and DELETE over the SAME pooled keep-alive socket!
    mock.state.chunked_responses.store(true, Ordering::Release);
    let chunked_slice = store
        .get_range("shard_0/merkle/pack_00000001.tpak", 100, 399)
        .unwrap();
    assert_eq!(chunked_slice.as_slice(), &payload[100..=399]);
    let chunked_slice2 = store
        .get_range("shard_0/merkle/pack_00000001.tpak", 400, 699)
        .unwrap();
    assert_eq!(chunked_slice2.as_slice(), &payload[400..=699]);
    mock.state.chunked_responses.store(false, Ordering::Release);

    let meta = store
        .head("shard_0/merkle/pack_00000001.tpak")
        .unwrap()
        .expect("head metadata");
    assert_eq!(meta.size, payload.len() as u64);
    store.put("shard_0/tmp.bin", b"hello-keepalive").unwrap();
    assert_eq!(store.get("shard_0/tmp.bin").unwrap(), b"hello-keepalive");
    store.delete("shard_0/tmp.bin").unwrap();
    assert!(!store.exists("shard_0/tmp.bin").unwrap());

    assert_eq!(
        store.new_handshakes(),
        1,
        "GET/Range/chunked/HEAD/PUT/DELETE/404-HEAD must ALL reuse the single keep-alive connection!"
    );
    assert_eq!(store.keepalive_reuses(), 26);
    assert_eq!(mock.state.tcp_accepts.load(Ordering::SeqCst), 1);

    // Verify `Connection: close` from server is NEVER returned to the pool!
    mock.state.force_connection_close.store(true, Ordering::Release);
    let closed_slice = store
        .get_range("shard_0/merkle/pack_00000001.tpak", 0, 63)
        .unwrap();
    assert_eq!(closed_slice.as_slice(), &payload[0..=63]);
    assert_eq!(
        store.idle_pool_len(),
        0,
        "socket with server `Connection: close` must NOT be returned to pool"
    );
}

// ── Test 2: 8-Way Parallel Coalesced `get_ranges` Speedup & Exact Ordering ───────────────────────

#[test]
fn test_gcs_parallel_coalesced_get_ranges_8way_speedup_and_order() {
    let mock = MockKeepAliveGcsServer::start_http();
    // 4 MiB object so 8 clusters spaced 384 KiB apart exceed the 64 KiB coalescing gap.
    let payload: Vec<u8> = (0..(4 * 1024 * 1024u32))
        .map(|i| (i.wrapping_mul(73).wrapping_add(19) & 0xFF) as u8)
        .collect();
    mock.state
        .insert_object("cold-gcs-bucket", "shard_0/segments/seg_0001.tseg", payload.clone());

    let per_req_delay_ms = 60u64;
    mock.state
        .range_get_delay_ms
        .store(per_req_delay_ms, Ordering::Release);

    let store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("cold-gcs-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::Anonymous),
    )
    .unwrap();

    // Measure single-request baseline latency (also warms 1 connection).
    let t_single = Instant::now();
    let single = store
        .get_range("shard_0/segments/seg_0001.tseg", 0, 1023)
        .unwrap();
    let single_elapsed = t_single.elapsed();
    assert_eq!(single.as_slice(), &payload[0..1024]);

    // Build 16 scrambled byte ranges across 8 distinct clusters (each cluster has 2 nearby ranges
    // within 2 KiB -> coalesces 16 input ranges into exactly 8 HTTP Range GETs!).
    let mut ranges = Vec::new();
    let scrambled_clusters = [5usize, 1, 7, 0, 4, 2, 6, 3];
    for &c in &scrambled_clusters {
        let base = (c as u64) * 384 * 1024;
        ranges.push(ByteRange::new(base + 4096, 1536));
        ranges.push(ByteRange::new(base + 128, 768));
    }

    let t_par = Instant::now();
    let (chunks, stats) = store
        .get_ranges_with_stats(
            "shard_0/segments/seg_0001.tseg",
            &ranges,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_MERGED_BYTES,
        )
        .unwrap();
    let par_elapsed = t_par.elapsed();

    assert_eq!(stats.original_range_requests, 16);
    assert_eq!(stats.coalesced_get_calls, 8);
    assert_eq!(
        stats.requested_bytes,
        ranges.iter().map(|r| r.len).sum::<u64>()
    );
    assert_eq!(chunks.len(), ranges.len());
    for (i, r) in ranges.iter().enumerate() {
        let expected = &payload[r.offset as usize..(r.offset + r.len) as usize];
        assert_eq!(
            chunks[i].as_slice(),
            expected,
            "parallel range output index {i} mismatch"
        );
    }

    let max_conc = mock.state.max_concurrent_range_gets.load(Ordering::SeqCst);
    eprintln!(
        "[v105-parallel] single_get={single_elapsed:?} 8way_parallel_get={par_elapsed:?} speedup={:.2}x max_concurrent={max_conc} reuses={} handshakes={}",
        (single_elapsed.as_secs_f64() * 8.0) / par_elapsed.as_secs_f64().max(1e-6),
        store.keepalive_reuses(),
        store.new_handshakes(),
    );
    assert!(
        max_conc >= 4,
        "expected genuine concurrent in-flight Range GETs (>= 4), observed max_concurrent={max_conc}"
    );
    assert!(
        par_elapsed < single_elapsed.mul_f64(3.0),
        "8-way parallel get_ranges ({par_elapsed:?}) must be < 3× single-request latency ({single_elapsed:?}); serial would be ~{}ms!",
        per_req_delay_ms * 8
    );
    assert_eq!(store.parallel_range_fetches(), 8);
    assert_eq!(
        store.idle_pool_len(),
        8,
        "all 8 parallel worker keep-alive connections should return to the idle pool"
    );

    // Run a SECOND 8-way parallel `get_ranges`: ALL 8 workers must reuse pooled keep-alive conns
    // with ZERO new TCP handshakes!
    let handshakes_before = store.new_handshakes();
    let reuses_before = store.keepalive_reuses();
    let (chunks2, stats2) = store
        .get_ranges_with_stats(
            "shard_0/segments/seg_0001.tseg",
            &ranges,
            DEFAULT_COALESCE_MAX_GAP_BYTES,
            DEFAULT_COALESCE_MAX_MERGED_BYTES,
        )
        .unwrap();
    assert_eq!(chunks2, chunks);
    assert_eq!(stats2, stats);
    assert_eq!(
        store.new_handshakes(),
        handshakes_before,
        "second 8-way parallel fetch should open 0 new handshakes"
    );
    assert_eq!(
        store.keepalive_reuses() - reuses_before,
        8,
        "second 8-way parallel fetch must reuse all 8 pooled keep-alive connections"
    );
    assert_eq!(store.parallel_range_fetches(), 16);
}

// ── Test 3: Stale Server-Closed Keep-Alive Connection Transparent Single Retry ───────────────────

#[test]
fn test_gcs_stale_keepalive_eviction_retries_once_transparently() {
    let mock = MockKeepAliveGcsServer::start_http();
    let payload: Vec<u8> = (0..8192u32).map(|i| (i & 0xFF) as u8).collect();
    mock.state
        .insert_object("cold-gcs-bucket", "stale/test.bin", payload.clone());

    let store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("cold-gcs-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::Anonymous),
    )
    .unwrap();

    // Case A: Mid-flight stale keep-alive eviction race — server keeps socket alive after req #1,
    // receives req #2 on the pooled socket, and IMMEDIATELY drops the socket sending 0 response bytes!
    mock.state
        .drop_reused_req_before_response_once
        .store(true, Ordering::Release);

    let r1 = store.get_range("stale/test.bin", 0, 255).unwrap();
    assert_eq!(r1.as_slice(), &payload[0..256]);
    assert_eq!(store.new_handshakes(), 1);
    assert_eq!(store.idle_pool_len(), 1);

    // Req #2 hits the pooled connection, server drops it with 0 bytes -> transparent retry ONCE!
    let r2 = store.get_range("stale/test.bin", 256, 511).unwrap();
    assert_eq!(r2.as_slice(), &payload[256..512]);
    assert!(
        !mock
            .state
            .drop_reused_req_before_response_once
            .load(Ordering::Acquire),
        "fault injection must have fired on the reused pooled connection"
    );
    assert_eq!(
        store.new_handshakes(),
        2,
        "stale pooled socket must transparently reconnect once on a brand-new connection"
    );
    assert_eq!(
        store.keepalive_reuses(),
        0,
        "failed stale attempt must not falsely count as a successful keep-alive reuse"
    );

    // Req #3 cleanly reuses the healthy 2nd connection!
    let r3 = store.get_range("stale/test.bin", 512, 767).unwrap();
    assert_eq!(r3.as_slice(), &payload[512..768]);
    assert_eq!(store.new_handshakes(), 2);
    assert_eq!(store.keepalive_reuses(), 1);

    // Case B: Idle server-closed socket — server silently closes socket right after sending response
    // (without `Connection: close`) while socket sits idle in pool!
    let mock2 = MockKeepAliveGcsServer::start_http();
    mock2
        .state
        .insert_object("cold-gcs-bucket", "stale/idle.bin", payload.clone());
    mock2
        .state
        .close_after_first_response_silently
        .store(true, Ordering::Release);

    let store2 = GcsHttpObjectStore::new(
        GcsHttpConfig::new("cold-gcs-bucket")
            .with_endpoint(mock2.endpoint())
            .with_auth(GcsAuthSource::Anonymous),
    )
    .unwrap();

    let a1 = store2.get_range("stale/idle.bin", 0, 127).unwrap();
    assert_eq!(a1.as_slice(), &payload[0..128]);
    // Give server FIN a moment to arrive in client's TCP receive buffer.
    thread::sleep(Duration::from_millis(25));

    mock2
        .state
        .close_after_first_response_silently
        .store(false, Ordering::Release);
    let a2 = store2.get_range("stale/idle.bin", 128, 255).unwrap();
    assert_eq!(a2.as_slice(), &payload[128..256]);
    assert_eq!(store2.new_handshakes(), 2);

    // Req #3 reuses connection #2!
    let a3 = store2.get_range("stale/idle.bin", 256, 383).unwrap();
    assert_eq!(a3.as_slice(), &payload[256..384]);
    assert_eq!(store2.new_handshakes(), 2);
    assert_eq!(store2.keepalive_reuses(), 1);
}

// ── Test 4: Live TLS 1.3 Keep-Alive Reuse + GFE Close-Without-`close_notify` Safety ──────────────

#[test]
fn test_gcs_live_tls13_keepalive_and_gfe_close_without_close_notify() {
    let cert = rcgen::generate_simple_self_signed(vec![
        "127.0.0.1".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let tls_srv =
        TlsServerConfig::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), None).unwrap();
    let tls_cli = TlsClientConfig::from_pem_bytes(cert_pem.as_bytes(), None).unwrap();

    let mock = MockKeepAliveGcsServer::start_https(tls_srv);
    let payload: Vec<u8> = (0..32_768u32)
        .map(|i| (i.wrapping_mul(17).wrapping_add(3) & 0xFF) as u8)
        .collect();
    mock.state
        .insert_object("tls-gcs-bucket", "shard_0/tls_pack.tpak", payload.clone());

    let store = GcsHttpObjectStore::new(
        GcsHttpConfig::new("tls-gcs-bucket")
            .with_endpoint(mock.endpoint())
            .with_auth(GcsAuthSource::Anonymous)
            .with_tls_config(Some(tls_cli)),
    )
    .unwrap();

    // 1. 20 sequential TLS 1.3 HTTPS Range GETs MUST reuse ONE single TLS 1.3 handshake!
    for i in 0..20usize {
        let start = (i * 1024) as u64;
        let end_incl = start + 511;
        let got = store
            .get_range("shard_0/tls_pack.tpak", start, end_incl)
            .unwrap();
        assert_eq!(got.as_slice(), &payload[start as usize..=end_incl as usize]);
    }
    assert_eq!(
        store.new_handshakes(),
        1,
        "20 sequential TLS 1.3 Range GETs must perform exactly 1 TLS 1.3 handshake!"
    );
    assert_eq!(store.keepalive_reuses(), 19);
    assert_eq!(mock.state.tcp_accepts.load(Ordering::SeqCst), 1);

    // 2. Enable exact GFE TLS 1.3 close-without-`close_notify` behavior on the live TLS server:
    //    server sends exact Content-Length 206 response and immediately drops TCP WITHOUT TLS
    //    `close_notify`! Both the response AND subsequent stale-pool recovery must pass 100% cleanly!
    mock.state
        .gfe_close_without_tls_notify
        .store(true, Ordering::Release);

    let gfe1 = store
        .get_range("shard_0/tls_pack.tpak", 0, 4095)
        .expect("GFE close-without-close_notify response #1 must succeed cleanly");
    assert_eq!(gfe1.as_slice(), &payload[0..4096]);

    // Give abrupt TCP FIN a moment to land, then issue a second GET over TLS 1.3:
    // stale socket must transparently drop and recover on a fresh TLS 1.3 connection!
    thread::sleep(Duration::from_millis(20));
    let gfe2 = store
        .get_range("shard_0/tls_pack.tpak", 4096, 8191)
        .expect("GFE close-without-close_notify recovery response #2 must succeed cleanly");
    assert_eq!(gfe2.as_slice(), &payload[4096..8192]);

    // Also test chunked response under live TLS 1.3 GFE close-without-`close_notify`!
    mock.state.chunked_responses.store(true, Ordering::Release);
    thread::sleep(Duration::from_millis(20));
    let gfe3 = store
        .get_range("shard_0/tls_pack.tpak", 8192, 10_239)
        .expect("GFE chunked close-without-close_notify response must succeed cleanly");
    assert_eq!(gfe3.as_slice(), &payload[8192..10_240]);
}

// ── Test 5: Cold `--object-store-primary` Merkle Pack Batch Hydration Over Pooled Keep-Alive ─────

#[test]
fn test_cold_merkle_remote_tpak_batch_hydration_coalesced_and_keepalive() {
    let mock = MockKeepAliveGcsServer::start_http();
    let writer_dir = temp_test_dir("merkle_writer");
    let reader_dir = temp_test_dir("merkle_cold_reader");

    let writer_store: Arc<dyn ObjectStore> = Arc::new(
        GcsHttpObjectStore::new(
            GcsHttpConfig::new("merkle-bucket")
                .with_endpoint(mock.endpoint())
                .with_auth(GcsAuthSource::Anonymous),
        )
        .unwrap(),
    );

    // 1. Write a 16-turn conversation + a large 8-chunk FastCDC blob into writer MerkleDagStore,
    //    and publish batched `.tpak` + `.tidx` packs to our mock GCS server.
    let mut writer = MerkleDagStore::open(&writer_dir).unwrap();
    writer.attach_remote_store(Arc::clone(&writer_store), "prod/shard_0");

    let messages: Vec<ChatMessage> = (0..16)
        .map(|i| {
            ChatMessage::new(
                if i % 2 == 0 { "user" } else { "assistant" },
                format!(
                    "Cold GCS keep-alive turn {i:02}: {}",
                    "payload-content-".repeat(64)
                ),
            )
        })
        .collect();
    let (head_hash_opt, depth) = writer.intern_messages(&messages).unwrap();
    let head_hash = head_hash_opt.expect("non-empty message chain head");
    assert_eq!(depth, 16);

    // Store an uncompressible pseudo-random 200 KiB FastCDC blob (splits into multiple FastCDC chunks).
    let mut state_rng = 0x9E37_79B9_7F4A_7C15u64;
    let fastcdc_payload: Vec<u8> = (0..(200 * 1024))
        .map(|_| {
            state_rng ^= state_rng << 13;
            state_rng ^= state_rng >> 7;
            state_rng ^= state_rng << 17;
            (state_rng & 0xFF) as u8
        })
        .collect();
    let blob_info = writer.put_blob_fastcdc(&fastcdc_payload).unwrap();
    assert!(
        blob_info.chunk_count >= 4,
        "expected multi-chunk FastCDC blob, got {} chunks",
        blob_info.chunk_count
    );

    // Also intern 12 standalone blobs for direct `read_blobs_batch` verification.
    let standalone_raws: Vec<Vec<u8>> = (0..12)
        .map(|i| format!("standalone-span-output-{i:02}-{}", "x".repeat(512)).into_bytes())
        .collect();
    let standalone_hashes: Vec<_> = standalone_raws
        .iter()
        .map(|b| writer.intern_blob(b).unwrap())
        .collect();

    writer.flush_local_batch(true).unwrap();
    let packs_uploaded = writer.publish_remote_packs().unwrap();
    assert!(packs_uploaded >= 1);
    drop(writer);

    // 2. Boot a completely EMPTY cold stateless reader (0 local `.pak` / `merkle_idx` / `dag_nodes.log`)
    //    with simulated 25ms GCS Range GET latency!
    mock.state.range_get_count.store(0, Ordering::SeqCst);
    mock.state.range_get_delay_ms.store(25, Ordering::Release);

    let cold_gcs = Arc::new(
        GcsHttpObjectStore::new(
            GcsHttpConfig::new("merkle-bucket")
                .with_endpoint(mock.endpoint())
                .with_auth(GcsAuthSource::Anonymous),
        )
        .unwrap(),
    );
    let mut reader = MerkleDagStore::open(&reader_dir).unwrap();
    reader.attach_remote_store(cold_gcs.clone(), "prod/shard_0");

    // Reconstruct ALL 16 messages cold from `.tpak`:
    // - DAG chain (16 nodes) resolves in 1 single contiguous Range GET (instead of 16 serial GETs!)
    // - Message chunks (16 blobs) batch via `read_blobs_batch` -> `store.get_ranges_coalesced`!
    let t_cold = Instant::now();
    let reconstructed = reader.reconstruct_messages(head_hash).unwrap();
    let cold_msg_elapsed = t_cold.elapsed();
    assert_eq!(reconstructed.len(), messages.len());
    for (got, want) in reconstructed.iter().zip(messages.iter()) {
        assert_eq!(got.role, want.role);
        assert_eq!(got.content, want.content);
    }

    let range_gets_for_16_turns = mock.state.range_get_count.load(Ordering::SeqCst);
    eprintln!(
        "[v105-merkle-cold] 16-turn cold reconstruct_messages={cold_msg_elapsed:?} range_gets={range_gets_for_16_turns} (down from 32 serial!) handshakes={} reuses={}",
        cold_gcs.new_handshakes(),
        cold_gcs.keepalive_reuses(),
    );
    assert!(
        range_gets_for_16_turns <= 4,
        "16-turn cold reconstruct_messages should coalesce into <= 4 HTTP Range GETs (1 DAG window + coalesced chunk GETs), got {range_gets_for_16_turns}!"
    );

    // Reconstruct multi-chunk FastCDC blob cold from `.tpak` via batched `read_blobs_batch`!
    let before_cdc = mock.state.range_get_count.load(Ordering::SeqCst);
    let got_cdc = reader
        .get_blob_fastcdc(&blob_info.blob_hash, 1024 * 1024)
        .unwrap()
        .expect("FastCDC blob");
    assert_eq!(got_cdc, fastcdc_payload);
    let cdc_gets = mock.state.range_get_count.load(Ordering::SeqCst) - before_cdc;
    assert!(
        cdc_gets < blob_info.chunk_count,
        "multi-chunk FastCDC cold read ({} chunks) should coalesce into fewer Range GETs (got {cdc_gets})",
        blob_info.chunk_count
    );

    // Direct `read_blobs_batch` with duplicate hashes preserves exact 1:1 ordering!
    let mut batch_req = standalone_hashes.clone();
    batch_req.push(standalone_hashes[0]);
    batch_req.push(standalone_hashes[5]);
    let batch_out = reader.read_blobs_batch(&batch_req).unwrap();
    assert_eq!(batch_out.len(), standalone_raws.len() + 2);
    for (i, want) in standalone_raws.iter().enumerate() {
        assert_eq!(&batch_out[i], want);
    }
    assert_eq!(batch_out[standalone_raws.len()], standalone_raws[0]);
    assert_eq!(batch_out[standalone_raws.len() + 1], standalone_raws[5]);

    // Verify keep-alive connection pooling worked throughout the cold stateless session!
    assert!(
        cold_gcs.keepalive_reuses() >= 3,
        "expected keep-alive reuses during cold Merkle hydration, got {}",
        cold_gcs.keepalive_reuses()
    );
    assert!(
        cold_gcs.new_handshakes() <= 4,
        "expected minimal handshakes via keep-alive pool, got {}",
        cold_gcs.new_handshakes()
    );

    let _ = fs::remove_dir_all(&writer_dir);
    let _ = fs::remove_dir_all(&reader_dir);
}
