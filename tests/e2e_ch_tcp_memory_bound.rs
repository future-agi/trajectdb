//! heap bound for the live ClickHouse Native TCP server at the shipped caps.
//!
//! The server runs with `ClickHouseTcpConfig::new` defaults: 64 MiB `max_packet_bytes` and
//! `max_query_decoded_bytes`, 256 connections. Every connection completes the handshake and
//! sends a query whose SQL length prefix is at or near the cap, followed by only 8 bytes. Three
//! in four stay open, so their server threads are blocked inside the SQL body read when the
//! bound is checked. The rest are just over the cap and must be refused.
//!
//! The bound applies to heap bytes requested through this process's allocator, sampled while
//! the connections are held. Resident memory cannot show a buffer sized from the prefix: a
//! zeroed allocation is not resident until its pages are touched, and a check after the
//! connections close would only see memory that was already freed.
//!
//! A standalone `[[test]]`, because the counting allocator is process-wide.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::server::clickhouse_tcp::{
    read_ch_string, read_varint, spawn_clickhouse_tcp_server_with_config, write_ch_string,
    write_varint, ClickHouseTcpConfig, ClickHouseTcpHandle, SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::{DbConfig, SpanId, TrajectDb};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOC: Counting = Counting;

fn grew(bytes: usize) {
    let live = LIVE.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK.fetch_max(live, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    // Forwarded so that a zeroed buffer sized from a length prefix is counted without its
    // pages being written. The default would zero, and commit, every page.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grew(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = unsafe { System.realloc(ptr, layout, new_size) };
        if !moved.is_null() {
            if new_size >= layout.size() {
                grew(new_size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        moved
    }
}

/// Shipped `max_packet_bytes` and `max_query_decoded_bytes`.
const CAP: usize = 64 * 1024 * 1024;
/// Heap growth allowed while every connection is held.
const BOUND: usize = 128 * 1024 * 1024;

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `Client::Hello` at the server's protocol revision, followed by the Addendum quota key.
fn hello_frame() -> Vec<u8> {
    let mut frame = Vec::new();
    write_varint(&mut frame, 0).unwrap(); // Client::Hello
    write_ch_string(&mut frame, "tra96-memory-bound").unwrap();
    write_varint(&mut frame, 24).unwrap();
    write_varint(&mut frame, 8).unwrap();
    write_varint(&mut frame, SERVER_TCP_PROTOCOL_VERSION).unwrap();
    write_ch_string(&mut frame, "default").unwrap();
    write_ch_string(&mut frame, "default").unwrap();
    write_ch_string(&mut frame, "").unwrap();
    write_ch_string(&mut frame, "").unwrap(); // Addendum quota key (revision >= 54458)
    frame
}

/// Handshake plus a `Client::Query` whose SQL length prefix is `sql_len`, of which only
/// `SELECT 1` is sent.
fn query_frame(sql_len: usize) -> Vec<u8> {
    let mut frame = hello_frame();
    write_varint(&mut frame, 1).unwrap(); // Client::Query
    write_ch_string(&mut frame, "tra96").unwrap(); // query_id
    frame.push(0); // ClientInfo kind 0: no client info body
    write_ch_string(&mut frame, "").unwrap(); // end of settings
    write_ch_string(&mut frame, "").unwrap(); // interserver secret
    write_varint(&mut frame, 2).unwrap(); // stage = Complete
    write_varint(&mut frame, 0).unwrap(); // no compression
    write_varint(&mut frame, sql_len as u64).unwrap();
    frame.extend_from_slice(b"SELECT 1");
    frame
}

fn read_server_hello(stream: &mut TcpStream) -> io::Result<()> {
    let packet = read_varint(stream)?;
    if packet != 0 {
        return Err(io::Error::other(format!(
            "expected Server::Hello (0), got packet {packet}"
        )));
    }
    let _name = read_ch_string(stream, 4096)?;
    let _major = read_varint(stream)?;
    let _minor = read_varint(stream)?;
    let revision = read_varint(stream)?;
    if revision >= 54058 {
        let _timezone = read_ch_string(stream, 4096)?;
    }
    if revision >= 54372 {
        let _display_name = read_ch_string(stream, 4096)?;
    }
    if revision >= 54401 {
        let _patch = read_varint(stream)?;
    }
    Ok(())
}

/// Connect and send the whole frame. A connection that the server keeps reading from must
/// also answer with `Server::Hello`. An over-cap connection is refused and closed with unread
/// bytes, which can reset the socket, so its reply is not read.
fn open_and_send(addr: SocketAddr, sql_len: usize) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(30))
        .map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    stream
        .write_all(&query_frame(sql_len))
        .map_err(|e| format!("send: {e}"))?;
    if sql_len <= CAP {
        read_server_hello(&mut stream).map_err(|e| format!("Server::Hello: {e}"))?;
    }
    Ok(stream)
}

fn wait_for_active(handle: &ClickHouseTcpHandle, target: usize, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while handle.active_connections() != target {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Handshake, then `Client::Ping`, which must be answered with `Server::Pong`.
fn assert_ping(addr: SocketAddr, label: &str) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .unwrap_or_else(|e| panic!("{label}: connect failed: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(&hello_frame()).unwrap();
    read_server_hello(&mut stream).unwrap_or_else(|e| panic!("{label}: {e}"));
    let mut ping = Vec::new();
    write_varint(&mut ping, 4).unwrap(); // Client::Ping
    stream.write_all(&ping).unwrap();
    let reply = read_varint(&mut stream).unwrap_or_else(|e| panic!("{label}: no pong: {e}"));
    assert_eq!(reply, 4, "{label}: expected Server::Pong (4), got packet {reply}");
}

#[test]
fn clickhouse_tcp_shipped_caps_bound_heap_while_connections_are_held() {
    let tmp = TempDir(std::env::temp_dir().join(format!(
        "trajectdb_tra96_ch_memory_{}",
        SpanId::new_random().to_hex()
    )));
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).expect("open trajectdb");
    let cfg = ClickHouseTcpConfig::new("127.0.0.1:0");
    assert_eq!(cfg.max_packet_bytes, CAP, "shipped packet cap");
    assert_eq!(cfg.max_query_decoded_bytes, CAP, "shipped decoded-query cap");
    let connections = cfg.max_connections;
    let handle =
        spawn_clickhouse_tcp_server_with_config(db.clone(), cfg).expect("spawn ClickHouse TCP");
    let addr = handle.addr();
    assert_ping(addr, "baseline");
    assert!(
        wait_for_active(&handle, 0, Duration::from_secs(5)),
        "baseline connection still active"
    );

    let sql_len_for = |idx: usize| match idx % 4 {
        0 => CAP,
        1 => CAP - 1,
        2 => 63 * 1024 * 1024,
        _ => CAP + 1,
    };
    let held = (0..connections).filter(|&idx| sql_len_for(idx) <= CAP).count();
    let ready = Arc::new(AtomicUsize::new(0));
    let release = Arc::new(Barrier::new(connections + 1));

    let baseline = LIVE.load(Ordering::SeqCst);
    PEAK.store(baseline, Ordering::SeqCst);

    let mut workers = Vec::with_capacity(connections);
    for idx in 0..connections {
        let ready = Arc::clone(&ready);
        let release = Arc::clone(&release);
        let sql_len = sql_len_for(idx);
        workers.push(thread::spawn(move || -> Result<(), String> {
            let opened = open_and_send(addr, sql_len);
            ready.fetch_add(1, Ordering::SeqCst);
            // Every worker reaches the barrier, so the sampling thread never waits forever.
            release.wait();
            let mut stream = opened.map_err(|e| format!("connection {idx}: {e}"))?;
            if sql_len > CAP {
                return Ok(());
            }
            // The server must still be waiting for the SQL body: no reply and no close yet.
            stream
                .set_read_timeout(Some(Duration::from_millis(100)))
                .map_err(|e| e.to_string())?;
            let mut byte = [0u8; 1];
            let outcome = match stream.read(&mut byte) {
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                    Ok(())
                }
                Ok(0) => Err(format!("connection {idx}: server closed an under-cap query")),
                Ok(_) => Err(format!(
                    "connection {idx}: server answered an under-cap query before its body arrived"
                )),
                Err(e) => Err(format!("connection {idx}: {e}")),
            };
            let _ = stream.shutdown(Shutdown::Both);
            outcome
        }));
    }

    let deadline = Instant::now() + Duration::from_secs(120);
    while ready.load(Ordering::SeqCst) < connections && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    // Over-cap connections are refused. The others hold their server threads in the body read.
    let _ = wait_for_active(&handle, held, Duration::from_secs(10));
    thread::sleep(Duration::from_millis(500));
    let active_while_held = handle.active_connections();
    let peak = PEAK.load(Ordering::SeqCst).saturating_sub(baseline);
    let live = LIVE.load(Ordering::SeqCst).saturating_sub(baseline);
    release.wait();

    let failures: Vec<String> = workers
        .into_iter()
        .filter_map(|worker| match worker.join() {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some("client thread panicked".to_string()),
        })
        .collect();
    assert!(failures.is_empty(), "client failures: {failures:?}");
    assert!(
        active_while_held >= held,
        "only {active_while_held} of {held} under-cap connections were still open when sampled"
    );
    assert!(
        peak < BOUND,
        "{held} held connections at the shipped 64 MiB caps grew the heap by {} MiB at peak \
         ({} MiB live when sampled); the bound is {} MiB",
        peak / (1024 * 1024),
        live / (1024 * 1024),
        BOUND / (1024 * 1024)
    );

    assert!(
        wait_for_active(&handle, 0, Duration::from_secs(10)),
        "leaked connection slots after the wave: active={}",
        handle.active_connections()
    );
    assert_eq!(
        handle.panic_count(),
        0,
        "ClickHouse TCP server-thread panic during the wave"
    );
    assert_ping(addr, "after the wave");
    assert!(
        wait_for_active(&handle, 0, Duration::from_secs(5)),
        "health connection still active"
    );
    handle.stop();
    drop(db);
}
