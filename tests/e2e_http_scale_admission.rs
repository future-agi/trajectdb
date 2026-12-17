//! HTTP admission scales with concurrent agents (standalone listener, Unix readiness reactor):
//! sockets that have not sent request bytes wait in the reactor and take no worker or
//! admission-queue slot, and the reactor's connection cap answers `503` + `Retry-After: 1`.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, SpanId, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_http_admission_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

/// Read a whole `Connection: close` response and return `(status, raw text)`.
fn read_response(stream: &mut TcpStream) -> (u16, String) {
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

/// Send one request with `Connection: close` on a fresh connection.
fn send_request(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).expect("write request");
    read_response(&mut stream)
}

#[test]
fn idle_sockets_take_no_admission_slot_and_concurrent_ingest_succeeds() {
    let dir = temp_dir("idle");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    // The ready queue (128) holds all 64 writers at once but not the 300 silent sockets, so a
    // silent socket that took a queue slot would fill it and the writers would get `503`.
    let mut cfg = HttpServerConfig::new("127.0.0.1:0")
        .with_max_queue_depth(128)
        .with_max_connections(1024);
    cfg.workers = 8;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    // 300 silent sockets plus 64 writers on 8 workers. If a silent socket took a worker, eight of
    // them would hold every worker for the 10 s header deadline and the writers would get `503`
    // (admission timeout); if silent sockets took queue slots, they would fill the 128-slot queue.
    let idle: Vec<TcpStream> = (0..300)
        .map(|_| TcpStream::connect(&srv.addr).expect("idle connect"))
        .collect();
    thread::sleep(Duration::from_millis(100));

    let start = Instant::now();
    let writers: Vec<_> = (1..=64u32)
        .map(|n| {
            let addr = srv.addr.clone();
            thread::spawn(move || {
                let body = format!(
                    r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{n:032x}","spanId":"{n:016x}","name":"agent-step","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}}]}}]}}]}}"#
                );
                send_request(&addr, "POST", "/v1/traces", &body)
            })
        })
        .collect();
    let mut failures = Vec::new();
    for writer in writers {
        let (status, raw) = writer.join().expect("writer thread");
        if status != 200 {
            failures.push(format!("{status}: {raw}"));
        }
    }
    let elapsed = start.elapsed();
    assert!(
        failures.is_empty(),
        "every writer must get 200 while 300 sockets sit idle: {failures:?}"
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "64 writers took {elapsed:?} with idle sockets parked"
    );

    drop(idle);
    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reactor_connection_cap_answers_503_and_frees_slots_on_close() {
    let dir = temp_dir("cap");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let mut cfg = HttpServerConfig::new("127.0.0.1:0").with_max_connections(64);
    cfg.workers = 4;
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");

    // Fill the reactor with 64 silent sockets (the smallest cap). The accept loop takes them in
    // order, so the next connection finds every slot in use.
    let idle: Vec<TcpStream> = (0..64)
        .map(|_| TcpStream::connect(&srv.addr).expect("idle connect"))
        .collect();
    thread::sleep(Duration::from_millis(200));

    let mut over = TcpStream::connect(&srv.addr).expect("connect over the cap");
    over.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let (status, raw) = read_response(&mut over);
    assert_eq!(status, 503, "a connection over the cap must get 503: {raw}");
    assert!(
        raw.contains("Retry-After: 1"),
        "the 503 must carry Retry-After: 1: {raw}"
    );

    // Closing the silent sockets releases their slots, so a request is served again.
    drop(idle);
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        let (status, _) = send_request(&srv.addr, "GET", "/health", "");
        if status == 200 || Instant::now() >= deadline {
            break status;
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status, 200, "slots must be released once the idle sockets close");

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
