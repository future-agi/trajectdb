//! `TRA-55` standalone HTTP E2E test proving:
//! - `POST /v1/traces` (BOTH `application/json` AND `application/x-protobuf`) maps every
//!   `db.ingest_spans` failure class to an OTLP/HTTP-compliant status code:
//!   - `ResourceExhausted` -> `429` + `Retry-After`
//!   - `Http` -> `502` + `Retry-After`
//!   - `Storage` -> `503` + `Retry-After`
//!   - `Io` -> `503` + `Retry-After`
//!   - `Timeout` -> `504` + `Retry-After`
//!   - `InvalidArgument` -> `400`
//!   - `PermissionDenied` -> `403`
//! - Reproduces the exact `StatelessDurability::Async` + `max_retry_bytes = 0` outage scenario
//!   for both JSON and protobuf (`429` + `Retry-After`), then recovers cleanly (`200`) once
//!   the object store resumes so zero spans are lost on retry.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::coordinator::{
    CoordinatorConfig, parse_shard_spec, spawn_coordinator_with_config,
};
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::error::{DbError, Result};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{
    DEFAULT_S3_HTTP_TIMEOUT_SECS, DEFAULT_S3_STALL_TIMEOUT_SECS, InMemoryObjectStore, ObjectStore,
    S3HttpConfig, S3HttpObjectStore,
};
use trajectdb::storage::stateless_ingest::{
    StatelessDurability, StatelessS3Config, StatelessS3ServerEngine,
};
use trajectdb::{DbConfig, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone, Copy)]
enum FaultKind {
    None,
    ResourceExhausted,
    Timeout,
    Http,
    Storage,
    Io,
    InvalidArgument,
    PermissionDenied,
    PayloadTooLarge,
    LockPoisoned,
}

struct FaultyObjectStore {
    inner: InMemoryObjectStore,
    fault: Mutex<FaultKind>,
}

impl FaultyObjectStore {
    fn new() -> Self {
        Self {
            inner: InMemoryObjectStore::new(),
            fault: Mutex::new(FaultKind::None),
        }
    }

    fn set_fault(&self, f: FaultKind) {
        *self.fault.lock().unwrap() = f;
    }

    fn check_put_fault(&self) -> Result<()> {
        match *self.fault.lock().unwrap() {
            FaultKind::None => Ok(()),
            FaultKind::ResourceExhausted => {
                Err(DbError::ResourceExhausted("simulated S3 429 throttle".into()))
            }
            FaultKind::Timeout => Err(DbError::Timeout("simulated S3 put timeout".into())),
            FaultKind::Http => Err(DbError::Http("simulated S3 502 bad gateway".into())),
            FaultKind::Storage => Err(DbError::Storage("simulated storage backend failure".into())),
            FaultKind::Io => Err(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "simulated connection reset",
            ))),
            FaultKind::InvalidArgument => {
                Err(DbError::InvalidArgument("simulated invalid argument".into()))
            }
            FaultKind::PermissionDenied => {
                Err(DbError::PermissionDenied("simulated permission denied".into()))
            }
            FaultKind::PayloadTooLarge => {
                Err(DbError::PayloadTooLarge("simulated 413 payload too large".into()))
            }
            FaultKind::LockPoisoned => {
                Err(DbError::LockPoisoned("simulated lock poisoned".into()))
            }
        }
    }
}

impl ObjectStore for FaultyObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.check_put_fault()?;
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.check_put_fault()?;
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.inner.get(key)
    }

    fn get_range(&self, key: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        self.inner.get_range(key, offset, len)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
}

fn sample_otlp_json() -> Vec<u8> {
    br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"tra55-svc"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"1112131415161718","name":"otlp-op","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}]}]}]}"#.to_vec()
}

fn sample_otlp_protobuf() -> Vec<u8> {
    let mut span_w = ProtoWriter::new();
    span_w.write_bytes(1, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
    span_w.write_bytes(2, &[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]);
    span_w.write_string(5, "otlp-pb-op");
    span_w.write_fixed64(7, 1_700_000_000_000_000_000);
    span_w.write_fixed64(8, 1_700_000_000_001_000_000);
    let mut scope_w = ProtoWriter::new();
    scope_w.write_bytes(2, &span_w.into_bytes());
    let mut res_w = ProtoWriter::new();
    res_w.write_bytes(2, &scope_w.into_bytes());
    let mut req_w = ProtoWriter::new();
    req_w.write_bytes(1, &res_w.into_bytes());
    req_w.into_bytes()
}

fn post_otlp(addr: &str, content_type: &str, body: &[u8]) -> (u16, String, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    let (hdrs, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = hdrs
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, hdrs.to_ascii_lowercase(), resp_body.to_string())
}

#[test]
fn tra55_otlp_traces_maps_every_ingest_error_class_for_json_and_protobuf() {
    let tmp = DirGuard::new("tra55_sync_matrix");
    let store = Arc::new(FaultyObjectStore::new());
    let mut scfg = StatelessS3Config::new("tra55-sync", tmp.0.join("cache"));
    scfg.durability = StatelessDurability::Sync;
    scfg.flush_interval_ms = 60_000;
    let s3_eng = Arc::new(
        StatelessS3ServerEngine::new(store.clone(), scfg, None).expect("init stateless s3 sync"),
    );
    let mut db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).expect("open db");
    db.attach_stateless_s3(s3_eng);

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.clone();

    let payloads = [
        ("application/json", sample_otlp_json()),
        ("application/x-protobuf", sample_otlp_protobuf()),
    ];

    let cases: &[(FaultKind, u16, bool, &str)] = &[
        (FaultKind::ResourceExhausted, 429, true, "ResourceExhausted"),
        (FaultKind::Http, 502, true, "Http"),
        (FaultKind::Storage, 503, true, "Storage"),
        (FaultKind::Io, 503, true, "Io"),
        (FaultKind::Timeout, 504, true, "Timeout"),
        (FaultKind::InvalidArgument, 400, false, "InvalidArgument"),
        (FaultKind::PermissionDenied, 403, false, "PermissionDenied"),
        (FaultKind::PayloadTooLarge, 413, false, "PayloadTooLarge"),
        (FaultKind::LockPoisoned, 503, true, "LockPoisoned"),
    ];

    for &(fault, expected_status, expect_retry_after, label) in cases {
        store.set_fault(fault);
        for (ct, body) in &payloads {
            let (st, hdrs, rbody) = post_otlp(&addr, ct, body);
            assert_eq!(
                st, expected_status,
                "POST /v1/traces ({ct}) on {label} must return {expected_status}, got {st}: {rbody}"
            );
            if expect_retry_after {
                assert!(
                    hdrs.contains("retry-after:"),
                    "POST /v1/traces ({ct}) on retryable {label} ({st}) must include Retry-After header: {hdrs}"
                );
            }
        }
    }

    // Recovery control: clear fault -> both JSON & protobuf succeed with 200!
    store.set_fault(FaultKind::None);
    for (ct, body) in &payloads {
        let (st, _, rbody) = post_otlp(&addr, ct, body);
        assert_eq!(st, 200, "POST /v1/traces ({ct}) recovery failed: {rbody}");
    }
    srv.stop();
}

#[test]
fn tra55_async_max_retry_bytes_zero_returns_429_retry_after_and_recovers_on_resume() {
    let tmp = DirGuard::new("tra55_async_repro");
    let store = Arc::new(FaultyObjectStore::new());
    let mut scfg = StatelessS3Config::new("tra55-async", tmp.0.join("cache"));
    scfg.durability = StatelessDurability::Async;
    scfg.max_retry_bytes = 0;
    scfg.flush_interval_ms = 60_000;
    let s3_eng = Arc::new(
        StatelessS3ServerEngine::new(store.clone(), scfg, None).expect("init stateless s3 async"),
    );
    let mut db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).expect("open db");
    db.attach_stateless_s3(s3_eng);

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.clone();

    // Pause object store (simulated MinIO pause)
    store.set_fault(FaultKind::Http);
    for (ct, body) in [
        ("application/json", sample_otlp_json()),
        ("application/x-protobuf", sample_otlp_protobuf()),
    ] {
        let (st, hdrs, rbody) = post_otlp(&addr, ct, &body);
        assert_eq!(
            st, 429,
            "Async max_retry_bytes=0 outage ({ct}) MUST return exact 429 (never 400 or 503), got {st}: {rbody}"
        );
        assert!(
            hdrs.contains("retry-after:"),
            "Async max_retry_bytes=0 outage ({ct}) MUST include Retry-After header: {hdrs}"
        );
    }

    // Resume object store -> exporter retry succeeds and all spans are persisted
    store.set_fault(FaultKind::None);
    let (st1, _, b1) = post_otlp(&addr, "application/json", &sample_otlp_json());
    assert_eq!(st1, 200, "JSON retry after resume failed: {b1}");
    let (st2, _, b2) = post_otlp(&addr, "application/x-protobuf", &sample_otlp_protobuf());
    assert_eq!(st2, 200, "Protobuf retry after resume failed: {b2}");

    let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0].as_i64(), Some(2));
    srv.stop();
}

#[test]
fn tra55_async_default_cap_requeue_returns_200_no_duplicates_and_flushes_once() {
    let tmp = DirGuard::new("tra55_async_nodup");
    let store = Arc::new(FaultyObjectStore::new());
    let mut scfg = StatelessS3Config::new("tra55-nodup", tmp.0.join("cache"));
    scfg.durability = StatelessDurability::Async;
    scfg.max_batch_spans = 1; // Trigger immediate flush attempt on every POST
    scfg.flush_interval_ms = 50;
    let s3_eng = Arc::new(
        StatelessS3ServerEngine::new(store.clone(), scfg, None).expect("init stateless s3 async"),
    );
    let mut db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).expect("open db");
    db.attach_stateless_s3(s3_eng.clone());

    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.clone();

    // Pause S3 while default retry buffer (32 MiB) has plenty of room:
    // Both POSTs are safely retained in the retry buffer -> MUST return 200 (not 503!) so
    // OTLP exporters NEVER resend already-accepted spans and create duplicates.
    store.set_fault(FaultKind::Http);
    let (st1, _, b1) = post_otlp(&addr, "application/json", &sample_otlp_json());
    assert_eq!(
        st1, 200,
        "Buffered async JSON batch must return 200 to prevent duplicate OTLP retries, got {st1}: {b1}"
    );
    let (st2, _, b2) = post_otlp(&addr, "application/x-protobuf", &sample_otlp_protobuf());
    assert_eq!(
        st2, 200,
        "Buffered async protobuf batch must return 200 to prevent duplicate OTLP retries, got {st2}: {b2}"
    );

    // Resume S3 -> background flusher commits buffered spans exactly once (zero duplicates!)
    store.set_fault(FaultKind::None);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let _ = s3_eng.flush();
        let cnt = db.query("SELECT COUNT(*), COUNT(DISTINCT span_id) FROM spans").unwrap();
        if cnt.rows[0][0].as_i64() == Some(2) {
            assert_eq!(cnt.rows[0][1].as_i64(), Some(2), "must have 2 distinct spans");
            let manifest = s3_eng
                .refresh_manifest()
                .expect("refresh manifest")
                .expect("manifest present after flush");
            let manifest_rows: u64 = manifest.segments.iter().map(|s| s.row_count).sum();
            assert_eq!(
                manifest_rows, 2,
                "stored manifest row_count sum must equal 2 (proving zero duplicate flushes hidden by read dedup)"
            );
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "buffered async spans did not flush after S3 recovery: {:?}",
            cnt.rows
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    srv.stop();
}

#[test]
fn tra55_coordinator_failing_shard_500_maps_to_retryable_503_and_dual_write_only_returns_200() {
    // Part A: Failing primary shard returning HTTP 500 -> coordinator POST /v1/traces MUST map to
    // retryable 503 + Retry-After: 1 (never drop to 500!).
    let stop_mock = Arc::new(AtomicBool::new(false));
    let mock_l = TcpListener::bind("127.0.0.1:0").unwrap();
    mock_l.set_nonblocking(true).unwrap();
    let mock_addr = mock_l.local_addr().unwrap().to_string();
    let stop_a = Arc::clone(&stop_mock);
    let mock_thr = std::thread::spawn(move || {
        while !stop_a.load(Ordering::Acquire) {
            if let Ok((mut s, _)) = mock_l.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 35\r\nConnection: close\r\n\r\n{\"error\":\"simulated shard storage\"}";
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    });

    let ring_fail = parse_shard_spec(&format!("0=http://{mock_addr}")).unwrap();
    let coord_fail =
        spawn_coordinator_with_config(ring_fail, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let (st_f, hdrs_f, body_f) =
        post_otlp(&coord_fail.addr, "application/json", &sample_otlp_json());
    assert_eq!(
        st_f, 503,
        "Coordinator /v1/traces MUST map shard 500 to retryable 503 (never 500), got {st_f}: {body_f}"
    );
    assert!(
        hdrs_f.contains("retry-after:"),
        "Coordinator /v1/traces 503 MUST include Retry-After header: {hdrs_f}"
    );
    coord_fail.stop();
    stop_mock.store(true, Ordering::Release);
    let _ = mock_thr.join();

    // Part B: Dual-write-only shadow failure during rebalance -> primary shard succeeds so
    // coordinator POST /v1/traces MUST return 200!
    let tmp = DirGuard::new("tra55_coord_dual");
    let db0 = TrajectDb::open(DbConfig::new(tmp.0.join("s0"))).unwrap();
    // Seed 1 span on shard 0 so rebalance enters Backfilling with dual-write active.
    let srv0 = spawn_server(db0.clone(), "127.0.0.1:0", 2).unwrap();
    let (st_seed, _, _) = post_otlp(&srv0.addr, "application/json", &sample_otlp_json());
    assert_eq!(st_seed, 200);

    let stop_shadow = Arc::new(AtomicBool::new(false));
    let shadow_fail_hits = Arc::new(AtomicUsize::new(0));
    let shadow_l = TcpListener::bind("127.0.0.1:0").unwrap();
    shadow_l.set_nonblocking(true).unwrap();
    let shadow_addr = shadow_l.local_addr().unwrap().to_string();
    let stop_s = Arc::clone(&stop_shadow);
    let hits_s = Arc::clone(&shadow_fail_hits);
    let shadow_thr = std::thread::spawn(move || {
        while !stop_s.load(Ordering::Acquire) {
            if let Ok((mut s, _)) = shadow_l.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                if head.starts_with("GET /health") {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                } else if head.starts_with("GET /api/v1/internal/shard/rebalance_inventory") {
                    let inv = r#"{"auth_required":false,"custom_tables":{},"databases":["default","system"],"dictionaries":{},"geo_policies":{},"materialized_views":{},"moving_datasets":{"count":0,"sample_names":[]},"moving_memories":{"count":0,"sample_keys":[]},"non_main_branches":[],"oidc_configured":false,"policies":{},"roles":{},"user_tables":{},"views":{}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{inv}",
                        inv.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if head.contains("dedup_span_id=1") {
                    hits_s.fetch_add(1, Ordering::Relaxed);
                    let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 27\r\nConnection: close\r\n\r\n{\"error\":\"shadow target 500\"}");
                } else {
                    // Hold backfill import briefly so dual-write stays active during our OTLP POSTs
                    std::thread::sleep(Duration::from_millis(800));
                    let _ = s.write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"error\":\"hold-abort\"}");
                }
                let _ = s.flush();
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let ring_dw = parse_shard_spec(&format!("0=http://{}", srv0.addr)).unwrap();
    let coord_dw =
        spawn_coordinator_with_config(ring_dw, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let coord_dw_addr = coord_dw.addr.clone();
    let shadow_addr_c = shadow_addr.clone();
    let rebal_thr = std::thread::spawn(move || {
        let body = format!(
            r#"{{"shard_id":1,"endpoints":["http://{shadow_addr_c}"],"prune_source":false}}"#
        );
        if let Ok(mut s) = TcpStream::connect(&coord_dw_addr) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let req = format!(
                "POST /api/v1/cluster/rebalance HTTP/1.1\r\nHost: {coord_dw_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = s.write_all(req.as_bytes());
            let mut raw = Vec::new();
            let _ = s.read_to_end(&mut raw);
        }
    });

    std::thread::sleep(Duration::from_millis(150));
    for i in 0u8..24 {
        let tid = format!("aa{:030x}", i + 1);
        let sid = format!("bb{:014x}", i + 1);
        let payload = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{tid}","spanId":"{sid}","name":"dw-span","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}}]}}]}}]}}"#
        );
        let (st_dw, _, body_dw) =
            post_otlp(&coord_dw.addr, "application/json", payload.as_bytes());
        assert_eq!(
            st_dw, 200,
            "Dual-write shadow-only failure MUST still return HTTP 200 on /v1/traces, got {st_dw}: {body_dw}"
        );
    }
    assert!(
        shadow_fail_hits.load(Ordering::Relaxed) > 0,
        "test setup error: dual-write shadow shard was never hit"
    );

    let _ = rebal_thr.join();
    coord_dw.stop();
    stop_shadow.store(true, Ordering::Release);
    let _ = shadow_thr.join();
    srv0.stop();
}

/// One ExportTraceServiceRequest with `n` spans in one scope: trace id = 16-byte big-endian `i`.
fn otlp_protobuf_spans(n: u32, span_base: u64) -> Vec<u8> {
    let mut scope_w = ProtoWriter::new();
    for i in 1..=n {
        let mut span_w = ProtoWriter::new();
        span_w.write_bytes(1, &u128::from(i).to_be_bytes());
        span_w.write_bytes(2, &(span_base + u64::from(i)).to_be_bytes());
        span_w.write_string(5, &format!("tra190-op-{i}"));
        span_w.write_fixed64(7, 1_700_000_000_000_000_000 + u64::from(i));
        span_w.write_fixed64(8, 1_700_000_000_001_000_000 + u64::from(i));
        scope_w.write_bytes(2, &span_w.into_bytes());
    }
    let mut res_w = ProtoWriter::new();
    res_w.write_bytes(2, &scope_w.into_bytes());
    let mut req_w = ProtoWriter::new();
    req_w.write_bytes(1, &res_w.into_bytes());
    req_w.into_bytes()
}

/// Like `post_otlp`, but keeps the response body as raw bytes (protobuf is not UTF-8).
fn post_otlp_bytes(addr: &str, content_type: &str, body: &[u8]) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!(
        "POST /v1/traces HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let hdrs = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let resp_body = raw.get(split + 4..).map(<[u8]>::to_vec).unwrap_or_default();
    let status = hdrs
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, hdrs, resp_body)
}

#[test]
fn tra190_coordinator_protobuf_replies_empty_full_and_partial() {
    let tmp = DirGuard::new("tra190_coord_pb");
    let db0 = TrajectDb::open(DbConfig::new(tmp.0.join("s0"))).unwrap();
    let db1 = TrajectDb::open(DbConfig::new(tmp.0.join("s1"))).unwrap();
    let s0 = spawn_server(db0.clone(), "127.0.0.1:0", 2).unwrap();
    let s1 = spawn_server(db1.clone(), "127.0.0.1:0", 2).unwrap();
    let ring = parse_shard_spec(&format!("0=http://{},1=http://{}", s0.addr, s1.addr)).unwrap();
    let coord = spawn_coordinator_with_config(ring, CoordinatorConfig::new("127.0.0.1:0")).unwrap();
    let pb = "application/x-protobuf";

    // (a) Empty request: 200, protobuf content type, empty ExportTraceServiceResponse.
    let (st, hdrs, body) = post_otlp_bytes(&coord.addr, pb, &[]);
    assert_eq!(st, 200, "empty export: {hdrs}");
    assert!(hdrs.contains("content-type: application/x-protobuf"), "{hdrs}");
    assert!(body.is_empty(), "empty export must reply with an empty message: {body:?}");

    // (b) Full success: no partial_success.
    let (st, hdrs, body) = post_otlp_bytes(&coord.addr, pb, &otlp_protobuf_spans(24, 0x1000));
    assert_eq!(st, 200, "full export: {hdrs}");
    assert!(hdrs.contains("content-type: application/x-protobuf"), "{hdrs}");
    assert!(body.is_empty(), "full success must not carry partial_success: {body:?}");

    // (c) Both shards hold part of the batch.
    let count = |db: &TrajectDb| {
        db.query("SELECT count(*) FROM spans").unwrap().rows[0][0]
            .as_i64()
            .unwrap()
    };
    let (up, down) = (count(&db0), count(&db1));
    assert!(up > 0 && down > 0, "24 traces must spread over both shards: {up}/{down}");
    assert_eq!(up + down, 24);

    // (d) Shard 1 down: 200 with partial_success naming exactly shard 1's spans.
    s1.stop();
    let (st, hdrs, body) = post_otlp_bytes(&coord.addr, pb, &otlp_protobuf_spans(24, 0x2000));
    assert_eq!(st, 200, "partial export: {hdrs}");
    assert!(hdrs.contains("content-type: application/x-protobuf"), "{hdrs}");
    let mut resp_r = ProtoReader::new(&body);
    let mut partial_bytes = Vec::new();
    while let Some((f, w)) = resp_r.read_tag().unwrap() {
        if f == 1 && w == WireType::LengthDelimited {
            partial_bytes = resp_r.read_bytes().unwrap().to_vec();
        } else {
            resp_r.skip(w).unwrap();
        }
    }
    assert!(!partial_bytes.is_empty(), "missing partial_success submessage");
    let mut ps_r = ProtoReader::new(&partial_bytes);
    let mut rejected_spans = 0i64;
    let mut err_msg = String::new();
    while let Some((f, w)) = ps_r.read_tag().unwrap() {
        match (f, w) {
            (1, WireType::Varint) => rejected_spans = ps_r.read_varint().unwrap() as i64,
            (2, WireType::LengthDelimited) => err_msg = ps_r.read_string().unwrap(),
            _ => ps_r.skip(w).unwrap(),
        }
    }
    assert_eq!(rejected_spans, down, "rejected_spans must equal shard 1's share");
    assert!(!err_msg.is_empty(), "partial_success must carry an error_message");

    coord.stop();
    s0.stop();
}

/// Spawn a TCP listener that accepts connections and deliberately holds them open without sending
/// any response bytes, modeling a paused or unresponsive S3/MinIO server.
fn spawn_stalled_s3_listener() -> (u16, Arc<AtomicUsize>, Arc<AtomicBool>, std::thread::JoinHandle<()>)
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stalled s3 listener");
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let accepted_c = Arc::clone(&accepted);
    let stop_c = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut held_sockets = Vec::new();
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((sock, _)) => {
                    accepted_c.fetch_add(1, Ordering::AcqRel);
                    held_sockets.push(sock);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held_sockets);
    });
    (port, accepted, stop, handle)
}

#[test]
fn otlp_traces_stalled_s3_tcp_listener_completes_under_5s_with_retryable_status() {
    let (stalled_port, accepted, stop, listener_thr) = spawn_stalled_s3_listener();
    let make_s3 = |timeout_secs: u64| {
        Arc::new(S3HttpObjectStore::new(S3HttpConfig {
            endpoint_host: "127.0.0.1".into(),
            endpoint_port: stalled_port,
            bucket: "telemetry".into(),
            region: "us-east-1".into(),
            access_key: "minioadmin".into(),
            secret_key: "minioadmin".into(),
            session_token: None,
            timeout_secs,
            use_tls: false,
            tls_config: None,
        }))
    };

    // Part 1: Sync durability with default CLI S3 timeouts (`DEFAULT_S3_HTTP_TIMEOUT_SECS = 30`,
    // `DEFAULT_S3_STALL_TIMEOUT_SECS = 3`) must still fail fast in < 5s with retryable HTTP 503 +
    // Retry-After for both JSON and protobuf instead of blocking the HTTP worker for 90s (HTTP 000
    // on a 10s OTLP collector timeout).
    const {
        assert!(DEFAULT_S3_STALL_TIMEOUT_SECS < 5);
        assert!(DEFAULT_S3_HTTP_TIMEOUT_SECS >= 30);
    }
    let tmp_sync = DirGuard::new("otlp_stalled_s3_sync");
    let mut scfg_sync = StatelessS3Config::new("stalled-sync", tmp_sync.0.join("cache"));
    scfg_sync.durability = StatelessDurability::Sync;
    scfg_sync.flush_interval_ms = 60_000;
    let s3_sync = Arc::new(
        StatelessS3ServerEngine::new(make_s3(DEFAULT_S3_HTTP_TIMEOUT_SECS), scfg_sync, None)
            .expect("init sync stateless engine"),
    );
    let mut db_sync = TrajectDb::open(DbConfig::new(tmp_sync.0.join("db"))).expect("open db");
    db_sync.attach_stateless_s3(s3_sync);
    let srv_sync = spawn_server(db_sync, "127.0.0.1:0", 2).expect("spawn sync server");

    for (ct, body) in [
        ("application/json", sample_otlp_json()),
        ("application/x-protobuf", sample_otlp_protobuf()),
    ] {
        let before_conns = accepted.load(Ordering::Acquire);
        let started = std::time::Instant::now();
        let (status, hdrs, rbody) = post_otlp(&srv_sync.addr, ct, &body);
        let elapsed = started.elapsed();
        let conns_used = accepted.load(Ordering::Acquire) - before_conns;
        assert_eq!(
            status, 503,
            "stalled S3 sync POST /v1/traces ({ct}) must return retryable 503, got {status}: {rbody}"
        );
        assert!(
            hdrs.contains("retry-after:"),
            "stalled S3 sync POST /v1/traces ({ct}) must include Retry-After header: {hdrs}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "stalled S3 sync POST /v1/traces ({ct}) must finish in < 5s, took {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(DEFAULT_S3_STALL_TIMEOUT_SECS * 1000 - 400),
            "test must exercise a real stalled socket rather than instant refusal, took {elapsed:?}"
        );
        assert_eq!(
            conns_used, 1,
            "timed-out S3 PUT ({ct}) must not retry across multiple stalled attempts (used {conns_used})"
        );
    }
    srv_sync.stop();

    // Part 2: Async durability with `max_retry_bytes = 0` must fail fast in < 5s with 429 + Retry-After.
    let tmp_async_zero = DirGuard::new("otlp_stalled_s3_async_zero");
    let mut scfg_zero = StatelessS3Config::new("stalled-async-zero", tmp_async_zero.0.join("cache"));
    scfg_zero.durability = StatelessDurability::Async;
    scfg_zero.max_retry_bytes = 0;
    scfg_zero.flush_interval_ms = 60_000;
    let s3_zero = Arc::new(
        StatelessS3ServerEngine::new(make_s3(1), scfg_zero, None)
            .expect("init async zero-cap engine"),
    );
    let mut db_zero = TrajectDb::open(DbConfig::new(tmp_async_zero.0.join("db"))).expect("open db");
    db_zero.attach_stateless_s3(s3_zero);
    let srv_zero = spawn_server(db_zero, "127.0.0.1:0", 2).expect("spawn async zero-cap server");

    let before_zero = accepted.load(Ordering::Acquire);
    let started_zero = std::time::Instant::now();
    let (st_zero, hdrs_zero, body_zero) =
        post_otlp(&srv_zero.addr, "application/json", &sample_otlp_json());
    let elapsed_zero = started_zero.elapsed();
    assert_eq!(
        st_zero, 429,
        "stalled S3 async max_retry_bytes=0 must return 429, got {st_zero}: {body_zero}"
    );
    assert!(
        hdrs_zero.contains("retry-after:"),
        "stalled S3 async max_retry_bytes=0 must include Retry-After: {hdrs_zero}"
    );
    assert!(
        elapsed_zero < Duration::from_secs(5),
        "stalled S3 async max_retry_bytes=0 must finish in < 5s, took {elapsed_zero:?}"
    );
    assert_eq!(accepted.load(Ordering::Acquire) - before_zero, 1);
    srv_zero.stop();

    // Part 3: Async durability with default retry buffer and `max_batch_spans = 1` must retain
    // the batch and return HTTP 200 in < 5s instead of hanging 90s.
    let tmp_async_buf = DirGuard::new("otlp_stalled_s3_async_buf");
    let mut scfg_buf = StatelessS3Config::new("stalled-async-buf", tmp_async_buf.0.join("cache"));
    scfg_buf.durability = StatelessDurability::Async;
    scfg_buf.max_batch_spans = 1;
    scfg_buf.flush_interval_ms = 60_000;
    let s3_buf = Arc::new(
        StatelessS3ServerEngine::new(make_s3(1), scfg_buf, None)
            .expect("init async buffered engine"),
    );
    let mut db_buf = TrajectDb::open(DbConfig::new(tmp_async_buf.0.join("db"))).expect("open db");
    db_buf.attach_stateless_s3(s3_buf);
    let srv_buf = spawn_server(db_buf, "127.0.0.1:0", 2).expect("spawn async buffered server");

    let started_buf = std::time::Instant::now();
    let (st_buf, _, body_buf) =
        post_otlp(&srv_buf.addr, "application/x-protobuf", &sample_otlp_protobuf());
    let elapsed_buf = started_buf.elapsed();
    assert_eq!(
        st_buf, 200,
        "stalled S3 async buffered batch must return 200, got {st_buf}: {body_buf}"
    );
    assert!(
        elapsed_buf < Duration::from_secs(5),
        "stalled S3 async buffered batch must finish in < 5s, took {elapsed_buf:?}"
    );
    srv_buf.stop();

    stop.store(true, Ordering::Release);
    let _ = listener_thr.join();
}
