//! E2E regression tests:
//! Idle HTTP/1.1 keep-alive connections and saturated QueryConcurrencyGovernor waits
//! must never pin HTTP or Coordinator worker pools and starve ingest or fast queries.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Serializes tests that hold permits of the process-wide governor (shared with
/// `e2e_query_governor` tests in this harness; nextest already runs each test in its own process).
pub(super) static GOV_TEST_LOCK: Mutex<()> = Mutex::new(());

use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::server::{global_query_governor, QueryLane};
use trajectdb::{ConsistentHashRing, DbConfig, Span, SpanId, TraceId, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_e2e_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

struct RawResp {
    status: u16,
    connection_hdr: Option<String>,
    retry_after_hdr: Option<String>,
    overloaded_hdr: Option<String>,
    body: String,
}

fn read_http_response(reader: &mut BufReader<TcpStream>) -> RawResp {
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("read status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("bad status line: {status_line:?}"));

    let mut content_len: usize = 0;
    let mut is_chunked = false;
    let mut connection_hdr = None;
    let mut retry_after_hdr = None;
    let mut overloaded_hdr = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read header");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match kl.as_str() {
                "content-length" => content_len = val.parse().unwrap_or(0),
                "transfer-encoding" if val.to_ascii_lowercase().contains("chunked") => {
                    is_chunked = true;
                }
                "connection" => connection_hdr = Some(val),
                "retry-after" => retry_after_hdr = Some(val),
                "x-trajectdb-overloaded" => overloaded_hdr = Some(val),
                _ => {}
            }
        }
    }

    let body = if is_chunked {
        let mut out = Vec::new();
        loop {
            let mut sz_line = String::new();
            reader.read_line(&mut sz_line).expect("read chunk size");
            let sz = usize::from_str_radix(
                sz_line.trim().split(';').next().unwrap_or("0").trim(),
                16,
            )
            .unwrap_or(0);
            if sz == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer);
                break;
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk).expect("read chunk");
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
        String::from_utf8_lossy(&out).into_owned()
    } else {
        let mut buf = vec![0u8; content_len];
        reader.read_exact(&mut buf).expect("read body");
        String::from_utf8_lossy(&buf).into_owned()
    };

    RawResp {
        status,
        connection_hdr,
        retry_after_hdr,
        overloaded_hdr,
        body,
    }
}

fn send_on_stream(
    reader: &mut BufReader<TcpStream>,
    method: &str,
    path: &str,
    host: &str,
    body: Option<&str>,
    close: bool,
) -> RawResp {
    let conn_hdr = if close { "close" } else { "keep-alive" };
    let req = if let Some(b) = body {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{b}",
            b.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: {conn_hdr}\r\n\r\n")
    };
    reader.get_mut().write_all(req.as_bytes()).expect("write request");
    reader.get_mut().flush().expect("flush");
    read_http_response(reader)
}

/// Open `n` connections that never send a request. On the coordinator listener, which queues new
/// connections for a worker directly, each one holds a worker in the request-line read for up to
/// the 10 s header deadline.
fn pin_workers_with_silent_connections(addr: &str, n: usize) -> Vec<TcpStream> {
    (0..n)
        .map(|_| TcpStream::connect(addr).expect("connect silent client"))
        .collect()
}

/// Open `n` connections that send a request line but never finish the headers. The single-node
/// listener parks a socket that has sent nothing in its readiness reactor (no worker held), so a
/// worker is only taken once request bytes arrive; each of these then holds one in the header
/// read for up to the 10 s header deadline.
fn pin_workers_with_partial_requests(addr: &str, n: usize) -> Vec<TcpStream> {
    (0..n)
        .map(|_| {
            let mut s = TcpStream::connect(addr).expect("connect partial-request client");
            s.write_all(b"GET /health HTTP/1.1\r\n")
                .expect("write partial request");
            s
        })
        .collect()
}

/// Wait on a new connection while every worker is pinned. The probe sends `first_bytes` and never
/// completes a request: an unfinished request line on the single-node listener (so its reactor
/// queues the socket for a worker), nothing on the coordinator. The server discards bytes it
/// already received before answering, so its close carries no TCP reset racing the response. The
/// 8 s read timeout is below the 10 s header deadline that would otherwise free a worker.
fn await_queued_connection_response(addr: &str, first_bytes: &[u8]) -> (RawResp, Duration) {
    let mut stream = TcpStream::connect(addr).expect("connect queued client");
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    let t0 = Instant::now();
    if !first_bytes.is_empty() {
        stream.write_all(first_bytes).expect("write probe bytes");
    }
    let mut reader = BufReader::new(stream);
    let resp = read_http_response(&mut reader);
    (resp, t0.elapsed())
}

fn assert_admission_timeout_503(resp: &RawResp, waited: Duration) {
    assert_eq!(
        resp.status, 503,
        "a connection that cannot get a worker must get 503, got {}: {}",
        resp.status, resp.body
    );
    assert_eq!(resp.retry_after_hdr.as_deref(), Some("1"), "missing Retry-After: {}", resp.body);
    assert_eq!(
        resp.overloaded_hdr.as_deref(),
        Some("admission"),
        "an admission 503 must say the node is busy, not failing: {}",
        resp.body
    );
    assert!(
        resp.body.contains("admission queue timeout"),
        "503 must come from the admission deadline, not a full queue: {}",
        resp.body
    );
    assert!(
        waited >= Duration::from_millis(1500) && waited < Duration::from_secs(6),
        "admission timeout 503 should arrive after about 2 s, got {waited:?}"
    );
}

fn open_keepalive(addr: &str, path: &str) -> BufReader<TcpStream> {
    let stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(stream);
    let resp = send_on_stream(&mut reader, "GET", path, addr, None, false);
    assert_eq!(resp.status, 200, "keepalive warmup {path} failed: {}", resp.body);
    reader
}

#[test]
fn test_5_single_node_idle_keepalive_and_positive_controls() {
    let _gov_guard = GOV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = temp_dir("single");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 16;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    // 5(a): 15 idle keep-alive connections + 16th SELECT 1
    let mut conns = Vec::new();
    for _ in 0..15 {
        conns.push(open_keepalive(&srv.addr, "/health"));
    }
    let t0 = Instant::now();
    let mut c16 = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c16.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let r16 = send_on_stream(&mut c16, "POST", "/api/v1/query", &srv.addr, Some(r#"{"query":"SELECT 1"}"#), true);
    assert_eq!(r16.status, 200);
    assert!(t0.elapsed() < Duration::from_secs(2));

    // Check 1: 16th idle keep-alive connection -> all 16 worker slots would be pinned without KeepAliveMux.
    conns.push(open_keepalive(&srv.addr, "/health"));

    // 17th connection: POST /v1/traces and POST /api/v1/query SELECT 1 each < 2s
    let t1 = Instant::now();
    let mut c17_trace = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c17_trace.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let otlp_body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"probe","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}]}]}]}"#;
    let r_trace = send_on_stream(&mut c17_trace, "POST", "/v1/traces", &srv.addr, Some(otlp_body), true);
    assert_eq!(r_trace.status, 200, "POST /v1/traces failed: {}", r_trace.body);
    assert!(t1.elapsed() < Duration::from_secs(2), "POST /v1/traces took {:?}", t1.elapsed());

    let t2 = Instant::now();
    let mut c17_q = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c17_q.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let r_q = send_on_stream(&mut c17_q, "POST", "/api/v1/query", &srv.addr, Some(r#"{"query":"SELECT 1"}"#), true);
    assert_eq!(r_q.status, 200, "SELECT 1 failed: {}", r_q.body);
    assert!(t2.elapsed() < Duration::from_secs(2), "SELECT 1 took {:?}", t2.elapsed());

    // 5(b): two requests on one connection both return 200, first carries Connection: keep-alive
    let mut reuse = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    reuse.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let r_first = send_on_stream(&mut reuse, "GET", "/health", &srv.addr, None, false);
    assert_eq!(r_first.status, 200);
    assert_eq!(
        r_first.connection_hdr.as_deref().map(|s| s.to_ascii_lowercase()),
        Some("keep-alive".to_string())
    );
    let r_second = send_on_stream(&mut reuse, "POST", "/api/v1/query", &srv.addr, Some(r#"{"query":"SELECT 1"}"#), true);
    assert_eq!(r_second.status, 200);

    // 5(c): 8 concurrent ILIKE queries on separate connections all return 200, heavy_active <= 4
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let addr = srv.addr.clone();
        let b = barrier.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let mut c = BufReader::new(TcpStream::connect(&addr).unwrap());
            c.get_mut().set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let resp = send_on_stream(
                &mut c,
                "POST",
                "/api/v1/query",
                &addr,
                Some(r#"{"query":"SELECT count(*) FROM spans WHERE input_text ILIKE '%x%'"}"#),
                true,
            );
            assert_eq!(resp.status, 200, "concurrent ILIKE failed: {}", resp.body);
            let mut cm = BufReader::new(TcpStream::connect(&addr).unwrap());
            let rm = send_on_stream(&mut cm, "GET", "/metrics", &addr, None, true);
            assert_eq!(rm.status, 200);
            for line in rm.body.lines() {
                if let Some(val) = line.strip_prefix("trajectdb_query_governor_heavy_active ")
                    && let Ok(n) = val.trim().parse::<usize>()
                {
                    assert!(n <= 4, "heavy_active exceeded 4: {n}");
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    drop(conns);
    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_governor_saturation_does_not_starve_ingest_or_fast_lookup() {
    let _gov_guard = GOV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = temp_dir("gov");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let tid = TraceId::new_random();
    let sp = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: "seeded-fast-span".into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_001_000_000,
        output_text: "hello world".into(),
        ..Span::default()
    };
    db.ingest_spans(vec![sp]).expect("insert seeded span");

    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 16;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    // Hold all 4 heavy permits
    let gov = global_query_governor();
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(
            gov.try_acquire_lane(QueryLane::Heavy)
                .expect("acquire heavy permit"),
        );
    }

    // Launch 16 concurrent heavy ILIKE queries on separate connections
    let barrier = Arc::new(Barrier::new(17));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let addr = srv.addr.clone();
        let b = barrier.clone();
        handles.push(thread::spawn(move || {
            let mut c = BufReader::new(TcpStream::connect(&addr).unwrap());
            c.get_mut().set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            b.wait();
            send_on_stream(
                &mut c,
                "POST",
                "/api/v1/query",
                &addr,
                Some(r#"{"query":"SELECT count(*) FROM spans WHERE input_text ILIKE '%x%'"}"#),
                true,
            )
        }));
    }
    barrier.wait();
    thread::sleep(Duration::from_millis(150));

    // While heavy queries are waiting/saturating governor, ingest + fast trace lookup must succeed < 2s
    let t_ingest = Instant::now();
    let mut c_ingest = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c_ingest.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let otlp_body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"1112131415161718191a1b1c1d1e1f20","spanId":"1112131415161718","name":"fast-ingest","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}]}]}]}"#;
    let r_ingest = send_on_stream(&mut c_ingest, "POST", "/v1/traces", &srv.addr, Some(otlp_body), true);
    assert_eq!(r_ingest.status, 200, "POST /v1/traces failed under heavy saturation: {}", r_ingest.body);
    assert!(t_ingest.elapsed() < Duration::from_secs(2));

    let t_fast = Instant::now();
    let mut c_fast = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c_fast.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let fast_sql = format!(r#"{{"query":"SELECT name FROM spans WHERE trace_id = '{}'"}}"#, tid.to_hex());
    let r_fast = send_on_stream(&mut c_fast, "POST", "/api/v1/query", &srv.addr, Some(&fast_sql), true);
    assert_eq!(r_fast.status, 200, "fast trace_id lookup failed: {}", r_fast.body);
    assert!(r_fast.body.contains("seeded-fast-span"), "missing seeded row: {}", r_fast.body);
    assert!(t_fast.elapsed() < Duration::from_secs(2));

    // Release held heavy permits and verify all 16 heavy requests got 200 or 503 + Retry-After
    drop(held);
    for h in handles {
        let resp = h.join().unwrap();
        assert!(
            resp.status == 200 || (resp.status == 503 && resp.retry_after_hdr.is_some()),
            "unexpected heavy query response: status={}, retry_after={:?}, body={}",
            resp.status,
            resp.retry_after_hdr,
            resp.body
        );
    }

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_coordinator_idle_keepalive_does_not_pin_workers() {
    let dir = temp_dir("coord");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open shard db");
    let mut scfg = HttpServerConfig::new("127.0.0.1:0");
    scfg.workers = 8;
    let shard = spawn_server_with_config(db.clone(), scfg).expect("spawn shard");

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    ccfg.workers = 32;
    let coord = spawn_coordinator_with_config(ring, ccfg).expect("spawn coordinator");

    // Hold 32 idle keep-alive connections to coordinator
    let mut conns = Vec::new();
    for _ in 0..32 {
        conns.push(open_keepalive(&coord.addr, "/health"));
    }

    // 33rd client's query must be answered within 2s
    let t0 = Instant::now();
    let mut c33 = BufReader::new(TcpStream::connect(&coord.addr).unwrap());
    c33.get_mut().set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let r33 = send_on_stream(&mut c33, "POST", "/api/v1/query", &coord.addr, Some(r#"{"query":"SELECT 1"}"#), true);
    assert_eq!(r33.status, 200, "33rd coordinator query failed: {}", r33.body);
    assert!(t0.elapsed() < Duration::from_secs(2), "33rd query took {:?}", t0.elapsed());

    drop(conns);
    coord.stop();
    shard.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_fast_lane_saturation_and_small_worker_pool_do_not_starve_ingest() {
    let _gov_guard = GOV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = temp_dir("small_pool_and_fast_sat");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    // 1. With `--workers 8`, saturating heavy queries MUST still leave >= 4 HTTP workers free!
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 8;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    let gov = global_query_governor();
    let max_total = gov.snapshot().max_concurrent;
    let mut held_fast = Vec::new();
    while held_fast.len() < max_total {
        if let Some(p) = gov.try_acquire_lane(QueryLane::Fast) {
            held_fast.push(p);
        } else {
            break;
        }
    }

    // Launch 8 concurrent fast HTTP queries while all fast permits are held externally
    // (simulating PG wire / ClickHouse TCP holding all fast permits).
    let barrier = Arc::new(Barrier::new(9));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let addr = srv.addr.clone();
        let b = barrier.clone();
        handles.push(thread::spawn(move || {
            let mut c = BufReader::new(TcpStream::connect(&addr).unwrap());
            c.get_mut()
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            b.wait();
            send_on_stream(
                &mut c,
                "POST",
                "/api/v1/query",
                &addr,
                Some(r#"{"query":"SELECT 1"}"#),
                true,
            )
        }));
    }
    barrier.wait();
    thread::sleep(Duration::from_millis(150));

    // Half the HTTP workers MUST remain free for /health and /v1/traces!
    let t0 = Instant::now();
    let mut c_ingest = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c_ingest
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let otlp_body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"2122232425262728292a2b2c2d2e2f30","spanId":"2122232425262728","name":"fast-sat-ingest","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}]}]}]}"#;
    let r_ingest = send_on_stream(
        &mut c_ingest,
        "POST",
        "/v1/traces",
        &srv.addr,
        Some(otlp_body),
        true,
    );
    assert_eq!(r_ingest.status, 200, "ingest starved under fast-lane saturation: {}", r_ingest.body);
    assert!(t0.elapsed() < Duration::from_secs(2));

    drop(held_fast);
    let mut saw_503 = false;
    for h in handles {
        let resp = h.join().unwrap();
        if resp.status == 503 {
            assert!(resp.retry_after_hdr.is_some());
            saw_503 = true;
        } else {
            assert_eq!(resp.status, 200);
        }
    }
    assert!(
        saw_503,
        "at least half of 8 HTTP fast queries on --workers 8 must fast-reject with 503 + Retry-After"
    );

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Queued connections, single node: with every worker held, a new connection whose request bytes
/// have arrived gets 503 + `Retry-After: 1` after the 2 s admission deadline instead of waiting
/// silently in the queue.
#[test]
fn test_single_node_queued_connection_gets_503_after_admission_timeout() {
    let dir = temp_dir("admission_timeout");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 2; // clamp minimum
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    let pins = pin_workers_with_partial_requests(&srv.addr, 2);
    thread::sleep(Duration::from_millis(300));
    let (resp, waited) = await_queued_connection_response(&srv.addr, b"GET");
    assert_admission_timeout_503(&resp, waited);

    // Control: once the held connections close, a new connection is served at once.
    drop(pins);
    let t0 = Instant::now();
    let mut c = BufReader::new(TcpStream::connect(&srv.addr).unwrap());
    c.get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let ok = send_on_stream(&mut c, "GET", "/health", &srv.addr, None, true);
    assert_eq!(ok.status, 200, "control request failed: {}", ok.body);
    assert!(t0.elapsed() < Duration::from_secs(2), "control took {:?}", t0.elapsed());

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Queued connections, coordinator listener: the same 2 s admission deadline applies.
#[test]
fn test_coordinator_queued_connection_gets_503_after_admission_timeout() {
    let dir = temp_dir("coord_admission_timeout");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open shard db");
    let mut scfg = HttpServerConfig::new("127.0.0.1:0");
    scfg.workers = 8;
    let shard = spawn_server_with_config(db.clone(), scfg).expect("spawn shard");

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    ccfg.workers = 4; // clamp minimum
    let coord = spawn_coordinator_with_config(ring, ccfg).expect("spawn coordinator");

    let pins = pin_workers_with_silent_connections(&coord.addr, 4);
    thread::sleep(Duration::from_millis(300));
    let (resp, waited) = await_queued_connection_response(&coord.addr, b"");
    assert_admission_timeout_503(&resp, waited);

    // Control: once the held connections close, a new connection is served at once.
    drop(pins);
    let t0 = Instant::now();
    let mut c = BufReader::new(TcpStream::connect(&coord.addr).unwrap());
    c.get_mut()
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let ok = send_on_stream(&mut c, "GET", "/health", &coord.addr, None, true);
    assert_eq!(ok.status, 200, "control request failed: {}", ok.body);
    assert!(t0.elapsed() < Duration::from_secs(2), "control took {:?}", t0.elapsed());

    coord.stop();
    shard.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Send one keep-alive request with optional extra header lines and read the response.
fn send_with_headers(reader: &mut BufReader<TcpStream>, host: &str, extra: &str) -> RawResp {
    let req = format!("GET /health HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: keep-alive\r\n\r\n");
    reader.get_mut().write_all(req.as_bytes()).expect("write request");
    reader.get_mut().flush().expect("flush");
    read_http_response(reader)
}

/// Queued keep-alive requests, single node: with every worker held, the next request on a
/// keep-alive connection whose previous request carried `X-TrajectDB-Overload-Aware: 1` gets
/// `503` + `Retry-After: 1` + `X-TrajectDB-Overloaded: admission` + `Connection: close` within
/// the sojourn bound. A connection that never sent the header (for example a coordinator from an
/// older release, which ejects a replica on any 503) keeps waiting and is served once a worker
/// frees.
#[test]
fn test_overload_aware_keepalive_request_gets_503_after_queue_deadline() {
    let dir = temp_dir("ready_deadline");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 2; // clamp minimum
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");
    let aware_hdr = "X-TrajectDB-Overload-Aware: 1\r\n";

    let open = |extra: &str| {
        let stream = TcpStream::connect(&srv.addr).expect("connect");
        stream.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let mut reader = BufReader::new(stream);
        let warm = send_with_headers(&mut reader, &srv.addr, extra);
        assert_eq!(warm.status, 200, "warm-up failed: {}", warm.body);
        reader
    };
    let mut aware = open(aware_hdr);
    let mut legacy = open("");

    let pins = pin_workers_with_partial_requests(&srv.addr, 2);
    thread::sleep(Duration::from_millis(300));

    // The legacy connection's request queues first and must not be refused.
    legacy
        .get_mut()
        .write_all(format!("GET /health HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\n\r\n", srv.addr).as_bytes())
        .expect("write legacy request");
    let t0 = Instant::now();
    let resp = send_with_headers(&mut aware, &srv.addr, aware_hdr);
    let waited = t0.elapsed();
    assert_eq!(resp.status, 503, "expected an admission 503, got {}: {}", resp.status, resp.body);
    assert_eq!(resp.retry_after_hdr.as_deref(), Some("1"));
    assert_eq!(resp.overloaded_hdr.as_deref(), Some("admission"));
    assert_eq!(resp.connection_hdr.as_deref(), Some("close"));
    assert!(resp.body.contains("admission queue timeout"), "{}", resp.body);
    assert!(
        waited >= Duration::from_millis(200) && waited < Duration::from_secs(3),
        "the keep-alive 503 should arrive within the sojourn bound, got {waited:?}"
    );

    // Once the held connections close, the legacy request is served on its connection.
    drop(pins);
    let ok = read_http_response(&mut legacy);
    assert_eq!(ok.status, 200, "the queued legacy request must be served: {}", ok.body);
    assert_eq!(ok.overloaded_hdr, None);

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Refreshed keep-alive sessions: on a server with 16 workers, 16 keep-alive connections each
/// send another `GET /health` every 20 s for 3 minutes, as dashboards that refresh do. Every
/// 10 s a new connection sends `SELECT 1`, and each one must be answered with 200 within 2 s.
/// It runs for 3 minutes, so it is ignored by default; run it with
/// `cargo test --features full --test suite_query refreshed_keepalive -- --ignored`.
#[test]
#[ignore = "runs for 3 minutes"]
fn refreshed_keepalive_sessions_leave_new_queries_answered_within_2_s() {
    const RUN_FOR: Duration = Duration::from_secs(180);
    const REFRESH_EVERY: Duration = Duration::from_secs(20);
    const PROBE_EVERY: Duration = Duration::from_secs(10);
    const ANSWER_WITHIN: Duration = Duration::from_secs(2);
    let _gov_guard = GOV_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let dir = temp_dir("refreshed_keepalive");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.workers = 16;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    let start = Instant::now();
    let end = start + RUN_FOR;
    let sessions: Vec<_> = (0..16)
        .map(|_| {
            let mut reader = open_keepalive(&srv.addr, "/health");
            let addr = srv.addr.clone();
            thread::spawn(move || {
                let mut refreshes = 0usize;
                let mut next = Instant::now() + REFRESH_EVERY;
                while next < end {
                    thread::sleep(next.saturating_duration_since(Instant::now()));
                    let resp = send_on_stream(&mut reader, "GET", "/health", &addr, None, false);
                    assert_eq!(resp.status, 200, "a session refresh failed: {}", resp.body);
                    refreshes += 1;
                    next += REFRESH_EVERY;
                }
                refreshes
            })
        })
        .collect();

    let mut late = Vec::new();
    let mut probes = 0usize;
    let mut next_probe = start + PROBE_EVERY;
    while next_probe < end {
        thread::sleep(next_probe.saturating_duration_since(Instant::now()));
        let t0 = Instant::now();
        let mut c = BufReader::new(TcpStream::connect(&srv.addr).expect("connect probe"));
        c.get_mut()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let resp = send_on_stream(
            &mut c,
            "POST",
            "/api/v1/query",
            &srv.addr,
            Some(r#"{"query":"SELECT 1"}"#),
            true,
        );
        let took = t0.elapsed();
        if resp.status != 200 || took >= ANSWER_WITHIN {
            late.push(format!(
                "probe at {:?}: status {} after {took:?}: {}",
                t0.duration_since(start),
                resp.status,
                resp.body
            ));
        }
        probes += 1;
        next_probe += PROBE_EVERY;
    }
    for session in sessions {
        let refreshes = session.join().expect("a session thread failed");
        assert!(refreshes >= 8, "a session refreshed only {refreshes} times in 3 minutes");
    }
    assert!(probes >= 17, "only {probes} probes ran");
    assert!(late.is_empty(), "new queries were not answered within 2 s: {late:?}");

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
