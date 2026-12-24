use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::error::Result;
use trajectdb::server::http::{spawn_server_with_config, EarlyHealthProbeHandle, HttpServerConfig};
use trajectdb::storage::gcs_store::{GcsAuthSource, GcsHttpConfig, GcsHttpObjectStore};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra344_{tag}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct DelayedGetRangeStore {
    inner: Arc<dyn ObjectStore>,
    delay: Duration,
}

impl ObjectStore for DelayedGetRangeStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.inner.head_size(key)
    }

    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        std::thread::sleep(self.delay);
        self.inner.get_range(key, offset, len)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

fn http_get(addr: &str, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid socket addr"),
        Duration::from_secs(2),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, body))
}

fn http_post_json(addr: &str, path: &str, body: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid socket addr"),
        Duration::from_secs(5),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, resp_body))
}

fn make_span(idx: u64) -> Span {
    let start_ns = 1_745_000_000_000_000_000u64 + idx * 1_000_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("span_{idx}"),
        kind: SpanKind::Llm,
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        input_tokens: 10,
        output_tokens: 5,
        ..Default::default()
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn seed_segments(store_dir: &Path, data_dir: &Path, prefix: &str, count: usize) {
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(store_dir).unwrap());
    let mut cfg = DbConfig::new(data_dir);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).unwrap();
    for i in 0..count {
        db.ingest_spans(vec![make_span(i as u64)]).unwrap();
        db.flush().unwrap();
    }
    drop(db);
}

#[test]
fn early_health_probe_answers_healthz_200_and_readyz_503_during_slow_s3_mount() {
    let tmp = DirGuard::new("slow_mount");
    let store_dir = tmp.path().join("store");
    let seed_data = tmp.path().join("seed-data");
    let reopen_data = tmp.path().join("reopen-data");
    let seg_count = 35;
    seed_segments(&store_dir, &seed_data, "shard-0", seg_count);

    let raw_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&store_dir).unwrap());
    let slow_store: Arc<dyn ObjectStore> = Arc::new(DelayedGetRangeStore {
        inner: raw_store,
        delay: Duration::from_millis(300),
    });

    let early = EarlyHealthProbeHandle::spawn("127.0.0.1:0").unwrap();
    let health_addr = early.health_addr.clone();

    let mut cfg = DbConfig::new(&reopen_data);
    cfg.cold_store = Some(slow_store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = "shard-0".to_string();

    let server_slot: Arc<Mutex<Option<trajectdb::server::http::ServerHandle>>> =
        Arc::new(Mutex::new(None));
    let slot_bg = Arc::clone(&server_slot);
    let early_bg = early.clone();
    let t0 = Instant::now();
    let open_thread = std::thread::spawn(move || {
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.prebound_health = Some(early_bg);
        let handle = spawn_server_with_config(db, hcfg).unwrap();
        *slot_bg.lock().unwrap() = Some(handle);
    });

    // Within 2s while the slow mount is still in progress, /healthz must return 200
    // and /readyz must return 503.
    std::thread::sleep(Duration::from_millis(150));
    let (h_code, _) = http_get(&health_addr, "/healthz").expect("healthz reachable during mount");
    let (r_code, _) = http_get(&health_addr, "/readyz").expect("readyz reachable during mount");
    assert_eq!(h_code, 200, "/healthz must be 200 during slow mount");
    assert_eq!(r_code, 503, "/readyz must be 503 during slow mount");
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "probe check took too long"
    );

    open_thread.join().unwrap();
    let handle = server_slot.lock().unwrap().take().unwrap();
    let api_addr = handle.addr.clone();

    let (h_after, _) = http_get(&health_addr, "/healthz").unwrap();
    let (r_after, _) = http_get(&health_addr, "/readyz").unwrap();
    assert_eq!(h_after, 200);
    assert_eq!(r_after, 200, "/readyz must flip to 200 after mount");

    let (q_code, q_body) =
        http_post_json(&api_addr, "/api/v1/query", r#"{"query":"SELECT count() AS c FROM spans"}"#)
            .unwrap();
    assert_eq!(q_code, 200, "query body: {q_body}");
    assert!(
        q_body.contains(&seg_count.to_string()),
        "expected {seg_count} spans, got {q_body}"
    );
    handle.stop();
}

#[test]
fn bin_serve_and_reader_empty_prefix_positive_controls() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("bin_ctrl");
    let store_dir = tmp.path().join("store");
    std::fs::create_dir_all(&store_dir).unwrap();
    let serve_data = tmp.path().join("serve-data");
    let reader_data = tmp.path().join("reader-data");

    let serve_port = free_port();
    let serve_health = free_port();
    let _serve_child = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                serve_data.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{serve_port}"),
                "--health-bind",
                &format!("127.0.0.1:{serve_health}"),
                "--object-store-dir",
                store_dir.to_str().unwrap(),
                "--object-store-prefix",
                "empty-p0",
                "--object-store-primary",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((200, _)) = http_get(&format!("127.0.0.1:{serve_health}"), "/readyz") {
            let (hc, _) = http_get(&format!("127.0.0.1:{serve_health}"), "/healthz").unwrap();
            assert_eq!(hc, 200);
            break;
        }
        assert!(Instant::now() < deadline, "serve did not become ready in time");
        std::thread::sleep(Duration::from_millis(50));
    }

    let reader_port = free_port();
    let reader_health = free_port();
    let _reader_child = ChildGuard(
        Command::new(bin)
            .args([
                "reader",
                "--data",
                reader_data.to_str().unwrap(),
                "--bind",
                &format!("127.0.0.1:{reader_port}"),
                "--health-bind",
                &format!("127.0.0.1:{reader_health}"),
                "--object-store-dir",
                store_dir.to_str().unwrap(),
                "--object-store-prefixes",
                "empty-p0,empty-p1,empty-p2",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((200, body)) = http_get(&format!("127.0.0.1:{reader_health}"), "/readyz") {
            assert!(body.contains("\"mounted_shards\":3"), "body: {body}");
            let (hc, _) = http_get(&format!("127.0.0.1:{reader_health}"), "/healthz").unwrap();
            assert_eq!(hc, 200);
            break;
        }
        assert!(Instant::now() < deadline, "reader did not become ready in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ── Binary-level slow mount: the shipped `serve` / `reader` against a slow object store ─────────
//
// The binary cannot take an in-process `ObjectStore`, so these tests point it at a local
// GCS JSON API stub (`--object-store gs://... --gcs-endpoint http://127.0.0.1:...`) that sleeps
// before answering every ranged object read, the same requests the segment mount issues.

const GCS_BUCKET: &str = "tra344-bucket";
const GCS_TOKEN: &str = "tra344-token";
/// Delay added to every ranged GCS read once seeding is done. Each segment open makes at least
/// four dependent ranged reads (trailer, footer, zonemap block, then the `.tidx` header, which
/// the stub delays even when no `.tidx` exists; non-contiguous metadata sections add more), and
/// one prefix opens at most 16 segments at a time.
const SLOW_RANGE_MS: u64 = 500;
/// Minimum delayed ranged reads per segment open (see `SLOW_RANGE_MS`).
const DELAYED_READS_PER_OPEN: usize = 4;
/// Segments seeded per prefix. 80 opens x 4 reads x 0.5 s spread over 16 workers cannot finish
/// in under 10 s, the mount length the acceptance check asks for.
const SLOW_MOUNT_SEGMENTS: usize = 80;
/// `/healthz` must answer within 2 s of spawn and the mount needs at least 10 s, so `/readyz`
/// cannot turn 200 sooner than 8 s after `/healthz` first answers.
const MIN_SLOW_MOUNT_WINDOW: Duration = Duration::from_secs(8);

type StubObjects = BTreeMap<String, (u64, Vec<u8>)>;
type StubRequest = (String, String, HashMap<String, String>, Vec<u8>);

struct SlowGcsState {
    objects: Mutex<StubObjects>,
    next_gen: AtomicU64,
    range_delay_ms: AtomicU64,
    delayed_range_gets: AtomicUsize,
}

struct SlowGcsStub {
    port: u16,
    state: Arc<SlowGcsState>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SlowGcsStub {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind GCS stub");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(SlowGcsState {
            objects: Mutex::new(StubObjects::new()),
            next_gen: AtomicU64::new(1),
            range_delay_ms: AtomicU64::new(0),
            delayed_range_gets: AtomicUsize::new(0),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let st_srv = Arc::clone(&state);
        let stop_srv = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((sock, _)) => {
                        let _ = sock.set_nonblocking(false);
                        let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
                        let st = Arc::clone(&st_srv);
                        std::thread::spawn(move || handle_slow_gcs_conn(sock, &st));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn store(&self) -> Arc<dyn ObjectStore> {
        Arc::new(
            GcsHttpObjectStore::new(
                GcsHttpConfig::new(GCS_BUCKET)
                    .with_endpoint(self.endpoint())
                    .with_auth(GcsAuthSource::BearerToken(GCS_TOKEN.to_string())),
            )
            .expect("GCS stub object store"),
        )
    }

    fn delayed_range_gets(&self) -> usize {
        self.state.delayed_range_gets.load(Ordering::SeqCst)
    }
}

impl Drop for SlowGcsStub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn stub_percent_decode(s: &str) -> String {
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

fn stub_query_map(query: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        match pair.split_once('=') {
            Some((k, v)) => m.insert(stub_percent_decode(k), stub_percent_decode(v)),
            None => m.insert(stub_percent_decode(pair), String::new()),
        };
    }
    m
}

fn read_stub_request(sock: &mut TcpStream) -> Option<StubRequest> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        let n = sock.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&raw[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(he) = header_end
            && raw.len() >= he + content_len
        {
            break;
        }
    }
    let he = header_end?;
    let head = String::from_utf8_lossy(&raw[..he - 4]).to_string();
    let body = raw[he..raw.len().min(he + content_len)].to_vec();
    let mut first = head.lines().next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let mut headers = HashMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    Some((method, target, headers, body))
}

fn stub_send(sock: &mut TcpStream, status: &str, extra_headers: &[(&str, String)], body: &[u8]) {
    let mut resp = format!("HTTP/1.1 {status}\r\n");
    for (k, v) in extra_headers {
        resp.push_str(&format!("{k}: {v}\r\n"));
    }
    resp.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let _ = sock.write_all(resp.as_bytes());
    if !body.is_empty() {
        let _ = sock.write_all(body);
    }
    let _ = sock.flush();
}

/// Minimal GCS JSON API v1 for one bucket: media upload (with `ifGenerationMatch=0`), list,
/// metadata GET, `alt=media` GET with `Range`, and DELETE. Ranged reads sleep for
/// `range_delay_ms` first, found or not, so every segment-open read pays the latency.
fn handle_slow_gcs_conn(mut sock: TcpStream, st: &SlowGcsState) {
    let Some((method, target, headers, body)) = read_stub_request(&mut sock) else {
        return;
    };
    let expected_auth = format!("Bearer {GCS_TOKEN}");
    if headers.get("authorization") != Some(&expected_auth) {
        stub_send(&mut sock, "401 Unauthorized", &[], b"{\"error\":\"unauthorized\"}");
        return;
    }
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
    let q = stub_query_map(query);
    let objects_path = format!("/storage/v1/b/{GCS_BUCKET}/o");
    let upload_path = format!("/upload/storage/v1/b/{GCS_BUCKET}/o");

    if path == upload_path
        && method == "POST"
        && q.get("uploadType").map(String::as_str) == Some("media")
    {
        let Some(name) = q.get("name").cloned() else {
            stub_send(&mut sock, "400 Bad Request", &[], b"missing name");
            return;
        };
        let create_only = q.get("ifGenerationMatch").map(String::as_str) == Some("0");
        let mut objs = st.objects.lock().unwrap();
        if create_only && objs.contains_key(&name) {
            drop(objs);
            stub_send(&mut sock, "412 Precondition Failed", &[], b"{}");
            return;
        }
        let generation = st.next_gen.fetch_add(1, Ordering::SeqCst);
        let size = body.len();
        objs.insert(name.clone(), (generation, body));
        drop(objs);
        let resp = format!(
            "{{\"name\":\"{}\",\"size\":\"{size}\",\"generation\":\"{generation}\"}}",
            name.replace('"', "\\\"")
        );
        stub_send(&mut sock, "200 OK", &[], resp.as_bytes());
        return;
    }

    if path == objects_path && method == "GET" {
        let prefix = q.get("prefix").cloned().unwrap_or_default();
        let items: Vec<JsonValue> = st
            .objects
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(prefix.as_str()))
            .map(|k| {
                let mut item = BTreeMap::new();
                item.insert("name".to_string(), JsonValue::String(k.clone()));
                JsonValue::Object(item)
            })
            .collect();
        let mut root = BTreeMap::new();
        root.insert("kind".to_string(), JsonValue::String("storage#objects".into()));
        root.insert("items".to_string(), JsonValue::Array(items));
        let resp = JsonValue::Object(root).to_canonical_string();
        stub_send(&mut sock, "200 OK", &[], resp.as_bytes());
        return;
    }

    if let Some(enc_name) = path.strip_prefix(&format!("{objects_path}/")) {
        let name = stub_percent_decode(enc_name);
        if method == "GET" {
            let media = q.get("alt").map(String::as_str) == Some("media");
            let range = headers.get("range").cloned();
            if media && range.is_some() {
                let delay = st.range_delay_ms.load(Ordering::Acquire);
                if delay > 0 {
                    st.delayed_range_gets.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(delay));
                }
            }
            let found = st.objects.lock().unwrap().get(&name).cloned();
            let Some((generation, data)) = found else {
                stub_send(&mut sock, "404 Not Found", &[], b"{\"error\":\"not found\"}");
                return;
            };
            if !media {
                let meta = format!(
                    "{{\"name\":\"{}\",\"size\":\"{}\",\"generation\":\"{generation}\"}}",
                    name.replace('"', "\\\""),
                    data.len()
                );
                stub_send(&mut sock, "200 OK", &[], meta.as_bytes());
                return;
            }
            let Some(range) = range else {
                stub_send(&mut sock, "200 OK", &[], &data);
                return;
            };
            // Like GCS: an end past the object is clamped; a start past it is unsatisfiable.
            let bounds = range.trim().strip_prefix("bytes=").unwrap_or("");
            let (start_s, end_s) = bounds.split_once('-').unwrap_or(("", ""));
            match (start_s.parse::<usize>(), end_s.parse::<usize>()) {
                (Ok(start), Ok(end)) if start <= end && start < data.len() => {
                    let end = end.min(data.len() - 1);
                    let content_range = format!("bytes {start}-{end}/{}", data.len());
                    stub_send(
                        &mut sock,
                        "206 Partial Content",
                        &[("Content-Range", content_range)],
                        &data[start..=end],
                    );
                }
                _ => stub_send(&mut sock, "416 Range Not Satisfiable", &[], &[]),
            }
            return;
        }
        if method == "DELETE" {
            let removed = st.objects.lock().unwrap().remove(&name).is_some();
            let status = if removed { "204 No Content" } else { "404 Not Found" };
            stub_send(&mut sock, status, &[], &[]);
            return;
        }
    }

    stub_send(&mut sock, "404 Not Found", &[], b"unhandled GCS stub route");
}

/// Write `count` one-span segments under `prefix` through the stub (no delay yet).
fn seed_gcs_prefix(store: &Arc<dyn ObjectStore>, data_dir: &Path, prefix: &str, node_id: &str, count: usize) {
    let mut cfg = DbConfig::new(data_dir);
    cfg.cold_store = Some(Arc::clone(store));
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    cfg.node_id = node_id.to_string();
    let db = TrajectDb::open(cfg).unwrap();
    for i in 0..count {
        db.ingest_spans(vec![make_span(i as u64)]).unwrap();
        db.flush().unwrap();
    }
    drop(db);
}

fn log_tail(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let start = text
        .char_indices()
        .rev()
        .nth(4000)
        .map_or(0, |(i, _)| i);
    format!("\n--- process log tail ---\n{}", &text[start..])
}

/// Poll `/healthz` from `t0` (just before spawn) until it answers 200 and return the elapsed time.
fn wait_healthz(child: &mut Child, health: &str, t0: Instant, log: &Path, label: &str) -> Duration {
    let deadline = t0 + Duration::from_secs(20);
    loop {
        if let Ok((200, _)) = http_get(health, "/healthz") {
            return t0.elapsed();
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("{label} exited before /healthz answered ({status}){}", log_tail(log));
        }
        assert!(Instant::now() < deadline, "{label}: /healthz never answered{}", log_tail(log));
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Poll `/readyz` until it answers 200 and return `(elapsed since t0, body)`.
fn wait_readyz(child: &mut Child, health: &str, t0: Instant, log: &Path, label: &str) -> (Duration, String) {
    let deadline = t0 + Duration::from_secs(120);
    loop {
        if let Ok((200, body)) = http_get(health, "/readyz") {
            return (t0.elapsed(), body);
        }
        if let Ok(Some(status)) = child.try_wait() {
            panic!("{label} exited before /readyz turned 200 ({status}){}", log_tail(log));
        }
        assert!(Instant::now() < deadline, "{label}: /readyz never turned 200{}", log_tail(log));
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn post_query_once(
    addr: &str,
    sql_json: &str,
    extra_header: Option<(&str, &str)>,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().expect("valid socket addr"),
        Duration::from_secs(5),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let extra = extra_header
        .map(|(k, v)| format!("{k}: {v}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST /api/v1/query HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{sql_json}",
        sql_json.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string()))
}

/// `POST /api/v1/query` with one optional extra request header (for example the reader's target
/// shard), retried until it answers 200 or 10 s pass.
fn query_until_ok(
    addr: &str,
    sql_json: &str,
    extra_header: Option<(&str, &str)>,
    log: &Path,
    label: &str,
) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let attempt = post_query_once(addr, sql_json, extra_header);
        match attempt {
            Ok((200, body)) => return body,
            other => {
                assert!(
                    Instant::now() < deadline,
                    "{label}: count query failed after ready: {other:?}{}",
                    log_tail(log)
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn count_from_query_body(body: &str) -> Option<u64> {
    json::parse(body)
        .ok()?
        .get("rows")?
        .as_array()?
        .first()?
        .get("c")?
        .as_u64()
}

#[test]
fn bin_serve_slow_gcs_mount_answers_healthz_while_readyz_waits() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("bin_slow_serve");
    let gcs = SlowGcsStub::start();
    let seg_count = SLOW_MOUNT_SEGMENTS;
    seed_gcs_prefix(&gcs.store(), &tmp.path().join("seed"), "slow-shard", "tra344-slow", seg_count);
    gcs.state.range_delay_ms.store(SLOW_RANGE_MS, Ordering::Release);

    let data_dir = tmp.path().join("serve-data");
    let api = format!("127.0.0.1:{}", free_port());
    let health = format!("127.0.0.1:{}", free_port());
    let log_path = tmp.path().join("serve.log");
    let t0 = Instant::now();
    let mut child = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_DISABLE_HEDGE", "1")
            .args([
                "serve",
                "--node-id",
                "tra344-slow",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &api,
                "--health-bind",
                &health,
                "--object-store",
                &format!("gs://{GCS_BUCKET}"),
                "--object-store-prefix",
                "slow-shard",
                "--gcs-endpoint",
                &gcs.endpoint(),
                "--gcs-access-token",
                GCS_TOKEN,
                "--object-store-primary",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log_path).unwrap()))
            .spawn()
            .unwrap(),
    );

    // 1. Within 2 s of start /healthz answers 200 while /readyz still reports the mount.
    let healthy_at = wait_healthz(&mut child.0, &health, t0, &log_path, "serve");
    let (r_code, r_body) = http_get(&health, "/readyz").expect("/readyz reachable during mount");
    assert!(
        healthy_at < Duration::from_secs(2),
        "serve: /healthz first answered after {healthy_at:?}, not within 2 s{}",
        log_tail(&log_path)
    );
    assert_eq!(
        r_code, 503,
        "serve: /readyz must not be ready while the slow mount runs: {r_body}{}",
        log_tail(&log_path)
    );

    // 2. /readyz turns 200 only after the slow mount, and the count covers every segment.
    let (ready_at, _) = wait_readyz(&mut child.0, &health, t0, &log_path, "serve");
    assert!(
        gcs.delayed_range_gets() >= DELAYED_READS_PER_OPEN * seg_count,
        "serve mounted without the slow ranged reads ({} delayed GETs for {seg_count} segments)",
        gcs.delayed_range_gets()
    );
    assert!(
        ready_at.saturating_sub(healthy_at) >= MIN_SLOW_MOUNT_WINDOW,
        "serve: the mount was shorter than the 10 s the check needs (healthz at {healthy_at:?}, ready at {ready_at:?})"
    );
    let (h_after, _) = http_get(&health, "/healthz").unwrap();
    assert_eq!(h_after, 200);

    // The query reads segments too; drop the injected latency so it is not timed out.
    gcs.state.range_delay_ms.store(0, Ordering::Release);
    let body = query_until_ok(
        &api,
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
        None,
        &log_path,
        "serve",
    );
    assert_eq!(
        count_from_query_body(&body),
        Some(seg_count as u64),
        "serve: count after the slow mount: {body}"
    );
}

/// Segments seeded for the shutdown check: one background scrub pass opens each one
/// with at least `DELAYED_READS_PER_OPEN` delayed ranged reads, so a full pass takes at least
/// 40 x 4 x 0.2 s = 32 s, far longer than the 5 s shutdown budget.
#[cfg(unix)]
const SCRUB_SHUTDOWN_SEGMENTS: usize = 40;
/// Ranged-read delay for the shutdown check. Shorter than `SLOW_RANGE_MS` so the segment
/// open in flight at the signal finishes well inside the 5 s budget.
#[cfg(unix)]
const SCRUB_SHUTDOWN_RANGE_MS: u64 = 200;

///  check 2: `serve` stops within 5 s of SIGTERM while a background scrub pass is in
/// its slow remote segment reads, and still runs the final flush and exits 0. Before the scrub
/// pass checked the stop flag, shutdown joined the scrub thread first and waited for the whole
/// pass (over 30 s here), so the final flush lines and the exit came far too late.
#[cfg(unix)]
#[test]
fn bin_serve_sigterm_during_slow_remote_scrub_pass_flushes_and_exits_promptly() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("bin_scrub_sigterm");
    let gcs = SlowGcsStub::start();
    seed_gcs_prefix(
        &gcs.store(),
        &tmp.path().join("seed"),
        "scrub-shard",
        "tra370-scrub",
        SCRUB_SHUTDOWN_SEGMENTS,
    );

    let data_dir = tmp.path().join("serve-data");
    let api = format!("127.0.0.1:{}", free_port());
    let health = format!("127.0.0.1:{}", free_port());
    let log_path = tmp.path().join("serve.log");
    let mut child = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_DISABLE_HEDGE", "1")
            .args([
                "serve",
                "--node-id",
                "tra370-scrub",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &api,
                "--health-bind",
                &health,
                "--object-store",
                &format!("gs://{GCS_BUCKET}"),
                "--object-store-prefix",
                "scrub-shard",
                "--gcs-endpoint",
                &gcs.endpoint(),
                "--gcs-access-token",
                GCS_TOKEN,
                "--object-store-primary",
                "--block-cache-mb",
                "0",
                "--scrub-interval-secs",
                "5",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log_path).unwrap()))
            .spawn()
            .unwrap(),
    );

    // The mount runs without injected latency. Only after /readyz is 200 do ranged reads slow
    // down, so every delayed read counted below comes from work started after startup.
    let t0 = Instant::now();
    wait_readyz(&mut child.0, &health, t0, &log_path, "serve");
    let ready_at = Instant::now();
    gcs.state
        .range_delay_ms
        .store(SCRUB_SHUTDOWN_RANGE_MS, Ordering::Release);

    // The scrubber's first pass is due 5 s after it starts. Wait until the pass is in its remote
    // segment opens: delayed ranged reads are arriving and the interval has elapsed.
    let pass_deadline = ready_at + Duration::from_secs(40);
    while gcs.delayed_range_gets() == 0 || ready_at.elapsed() < Duration::from_secs(6) {
        if let Ok(Some(status)) = child.0.try_wait() {
            panic!("serve exited before the scrub pass ({status}){}", log_tail(&log_path));
        }
        assert!(
            Instant::now() < pass_deadline,
            "no background scrub pass reached the remote segment reads{}",
            log_tail(&log_path)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let reads_before_signal = gcs.delayed_range_gets();

    // The delay stays on through shutdown: the pass must stop, not finish faster.
    let signalled_at = Instant::now();
    unsafe {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        assert_eq!(kill(child.0.id() as i32, 15), 0, "SIGTERM delivery failed");
    }
    let exit_deadline = signalled_at + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll serve") {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "serve still running 5 s after SIGTERM during a scrub pass ({} delayed reads at \
             the signal, {} now){}",
            reads_before_signal,
            gcs.delayed_range_gets(),
            log_tail(&log_path)
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let log = std::fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        status.success(),
        "serve exit status after SIGTERM: {status}{}",
        log_tail(&log_path)
    );
    assert!(
        log.contains("flushing memtable"),
        "the final flush must run after SIGTERM{}",
        log_tail(&log_path)
    );
    assert!(
        log.contains("shutdown complete."),
        "serve must finish its shutdown{}",
        log_tail(&log_path)
    );
    // The pass was cut short: far fewer delayed reads than a full pass makes.
    assert!(
        gcs.delayed_range_gets() < DELAYED_READS_PER_OPEN * SCRUB_SHUTDOWN_SEGMENTS,
        "the scrub pass ran to the end ({} delayed reads for {} segments)",
        gcs.delayed_range_gets(),
        SCRUB_SHUTDOWN_SEGMENTS
    );
}

#[test]
fn bin_reader_slow_gcs_mount_of_three_prefixes_answers_healthz_while_readyz_waits() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("bin_slow_reader");
    let gcs = SlowGcsStub::start();
    let store = gcs.store();
    let per_prefix = SLOW_MOUNT_SEGMENTS;
    let prefixes = ["slow-p0", "slow-p1", "slow-p2"];
    for (i, prefix) in prefixes.iter().enumerate() {
        seed_gcs_prefix(
            &store,
            &tmp.path().join(format!("seed-{i}")),
            prefix,
            &format!("tra344-r{i}"),
            per_prefix,
        );
    }
    gcs.state.range_delay_ms.store(SLOW_RANGE_MS, Ordering::Release);

    let data_dir = tmp.path().join("reader-data");
    let api = format!("127.0.0.1:{}", free_port());
    let health = format!("127.0.0.1:{}", free_port());
    let log_path = tmp.path().join("reader.log");
    let t0 = Instant::now();
    let mut child = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_DISABLE_HEDGE", "1")
            .args([
                "reader",
                "--data",
                data_dir.to_str().unwrap(),
                "--bind",
                &api,
                "--health-bind",
                &health,
                "--object-store",
                &format!("gs://{GCS_BUCKET}"),
                "--object-store-prefixes",
                &prefixes.join(","),
                "--gcs-endpoint",
                &gcs.endpoint(),
                "--gcs-access-token",
                GCS_TOKEN,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log_path).unwrap()))
            .spawn()
            .unwrap(),
    );

    let healthy_at = wait_healthz(&mut child.0, &health, t0, &log_path, "reader");
    let (r_code, r_body) = http_get(&health, "/readyz").expect("/readyz reachable during mount");
    assert!(
        healthy_at < Duration::from_secs(2),
        "reader: /healthz first answered after {healthy_at:?}, not within 2 s{}",
        log_tail(&log_path)
    );
    assert_eq!(
        r_code, 503,
        "reader: /readyz must not be ready while the slow mounts run: {r_body}{}",
        log_tail(&log_path)
    );

    let (ready_at, ready_body) = wait_readyz(&mut child.0, &health, t0, &log_path, "reader");
    assert!(
        ready_body.contains("\"mounted_shards\":3"),
        "reader: all three prefixes must be mounted: {ready_body}"
    );
    assert!(
        gcs.delayed_range_gets() >= DELAYED_READS_PER_OPEN * prefixes.len() * per_prefix,
        "reader mounted without the slow ranged reads ({} delayed GETs for {} segments)",
        gcs.delayed_range_gets(),
        prefixes.len() * per_prefix
    );
    // Each prefix has its own 16-worker pool and the prefixes open in parallel. Readiness waits
    // for every prefix, and each one needs at least 10 s.
    assert!(
        ready_at.saturating_sub(healthy_at) >= MIN_SLOW_MOUNT_WINDOW,
        "reader: the mount was shorter than the 10 s the check needs (healthz at {healthy_at:?}, ready at {ready_at:?})"
    );
    let (h_after, _) = http_get(&health, "/healthz").unwrap();
    assert_eq!(h_after, 200);

    // Every row is readable after the mount. A multi-prefix reader serves a query from the shard
    // named in `X-TrajectDB-Target-Shard` (physical index per listed prefix).
    gcs.state.range_delay_ms.store(0, Ordering::Release);
    let mut total = 0u64;
    for shard in 0..prefixes.len() {
        let shard_id = shard.to_string();
        let body = query_until_ok(
            &api,
            r#"{"query":"SELECT count() AS c FROM spans"}"#,
            Some(("X-TrajectDB-Target-Shard", shard_id.as_str())),
            &log_path,
            "reader",
        );
        let c = count_from_query_body(&body)
            .unwrap_or_else(|| panic!("reader shard {shard}: no count in {body}"));
        assert_eq!(c, per_prefix as u64, "reader shard {shard}: {body}");
        total += c;
    }
    assert_eq!(total, (prefixes.len() * per_prefix) as u64);
}
