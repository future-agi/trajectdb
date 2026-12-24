//! E2E regression tests:
//! `--health-bind` probe listeners (HTTP server and Coordinator) must serve `/healthz` and
//! `/readyz` within 1s even while slow-header and idle TCP clients are connected.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{ConsistentHashRing, DbConfig, SpanId, TrajectDb};

fn temp_dir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "trajectdb_tra111_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&p);
    p
}

fn probe_get(addr: &str, path: &str) -> (u16, Duration) {
    let t0 = Instant::now();
    let mut s = TcpStream::connect(addr).expect("connect health probe");
    s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).expect("write probe");
    s.flush().unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, t0.elapsed())
}

#[test]
fn test_server_health_bind_resists_slow_headers_and_idle_flood() {
    let dir = temp_dir("server");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let mut cfg = HttpServerConfig::new("127.0.0.1:0");
    cfg.health_bind_addr = Some("127.0.0.1:0".into());
    let srv = spawn_server_with_config(db.clone(), cfg).expect("spawn server");
    let health_addr = srv.health_addr.clone().expect("health_addr");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_slow = stop.clone();
    let addr_slow = health_addr.clone();
    let slow_thread = thread::spawn(move || {
        if let Ok(mut s) = TcpStream::connect(&addr_slow) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\n");
            let _ = s.flush();
            for _ in 0..8 {
                if stop_slow.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(300));
                if s.write_all(b"X-Slow: header\r\n").is_err() {
                    break;
                }
            }
        }
    });

    // Open 50 idle TCP connections that send nothing.
    let mut idle_conns = Vec::with_capacity(50);
    for _ in 0..50 {
        if let Ok(s) = TcpStream::connect(&health_addr) {
            idle_conns.push(s);
        }
    }
    thread::sleep(Duration::from_millis(100));

    for _ in 0..10 {
        let (st_h, el_h) = probe_get(&health_addr, "/healthz");
        assert_eq!(st_h, 200, "/healthz failed under slow/idle flood");
        assert!(el_h < Duration::from_secs(1), "/healthz took {el_h:?}");

        let (st_r, el_r) = probe_get(&health_addr, "/readyz");
        assert_eq!(st_r, 200, "/readyz failed under slow/idle flood");
        assert!(el_r < Duration::from_secs(1), "/readyz took {el_r:?}");
    }

    stop.store(true, Ordering::Release);
    let _ = slow_thread.join();
    drop(idle_conns);
    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_coordinator_health_bind_resists_slow_headers_and_idle_flood() {
    let dir = temp_dir("coord");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open shard db");
    let shard = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0"))
        .expect("spawn shard");

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);
    let mut ccfg = CoordinatorConfig::new("127.0.0.1:0");
    ccfg.health_bind_addr = Some("127.0.0.1:0".into());
    let coord = spawn_coordinator_with_config(ring, ccfg).expect("spawn coordinator");
    let health_addr = coord.health_addr.clone().expect("coord health_addr");

    let stop = Arc::new(AtomicBool::new(false));
    let stop_slow = stop.clone();
    let addr_slow = health_addr.clone();
    let slow_thread = thread::spawn(move || {
        if let Ok(mut s) = TcpStream::connect(&addr_slow) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\n");
            let _ = s.flush();
            for _ in 0..8 {
                if stop_slow.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(300));
                if s.write_all(b"X-Slow: header\r\n").is_err() {
                    break;
                }
            }
        }
    });

    // Open 16 idle TCP connections that send nothing.
    let mut idle_conns = Vec::with_capacity(16);
    for _ in 0..16 {
        if let Ok(s) = TcpStream::connect(&health_addr) {
            idle_conns.push(s);
        }
    }
    thread::sleep(Duration::from_millis(100));

    for _ in 0..5 {
        let (st_h, el_h) = probe_get(&health_addr, "/healthz");
        assert_eq!(st_h, 200, "coordinator /healthz failed under slow/idle flood");
        assert!(el_h < Duration::from_secs(1), "coordinator /healthz took {el_h:?}");
    }

    stop.store(true, Ordering::Release);
    let _ = slow_thread.join();
    drop(idle_conns);
    coord.stop();
    shard.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

/// On the custom probe listener, an address at its per-IP cap may only evict its own idle
/// sockets, never an idle socket that belongs to another address.
#[cfg(unix)]
#[test]
fn test_custom_listener_per_ip_cap_evicts_only_same_ip() {
    use std::net::TcpListener;
    use trajectdb::server::http::{run_custom_health_probe_listener, HttpRequest, HttpResponse};

    let Ok(listener) = TcpListener::bind("[::]:0") else {
        return;
    };
    let port = listener.local_addr().expect("listener addr").port();
    let shutdown = Arc::new(AtomicBool::new(false));
    let handler: Arc<dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync> =
        Arc::new(|_r: &HttpRequest| HttpResponse::json(200, "{\"status\":\"ok\"}".into()));
    let shutdown_r = shutdown.clone();
    let reactor =
        thread::spawn(move || run_custom_health_probe_listener(listener, shutdown_r, handler));

    // Zero-byte victim from a loopback address (::1 uses the loopback cap).
    let Ok(mut victim) = TcpStream::connect(("::1", port)) else {
        shutdown.store(true, Ordering::Release);
        let _ = reactor.join();
        return;
    };
    thread::sleep(Duration::from_millis(150));

    // 65 idle connections from one v4-mapped peer, which is not `is_loopback`, so its cap is
    // HEALTH_MAX_CONNS_PER_IP (64). The 65th accept must evict one of its own sockets.
    let mut flood = Vec::with_capacity(65);
    for i in 0..65 {
        match TcpStream::connect(("127.0.0.1", port)) {
            Ok(s) => flood.push(s),
            Err(_) if i == 0 => {
                shutdown.store(true, Ordering::Release);
                let _ = reactor.join();
                return;
            }
            Err(e) => panic!("IPv4 connect {i} failed: {e}"),
        }
    }
    thread::sleep(Duration::from_millis(150));

    victim
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect("set read timeout");
    let _ = victim.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    let _ = victim.flush();
    let mut buf = Vec::new();
    let _ = victim.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);

    shutdown.store(true, Ordering::Release);
    drop(flood);
    drop(victim);
    let _ = reactor.join();
    assert_eq!(
        status, 200,
        "idle ::1 probe was evicted by another address at its per-IP cap: {text:?}"
    );
}
