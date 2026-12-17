//! E2E test for TRA-86: `trajectdb serve --disable-query-cache` keeps
//! `trajectdb_query_cache_hits_total` at 0 across repeated identical SELECT queries,
//! while default `serve` (positive control) increments it by 1.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn http_req(port: u16, method: &str, path_and_query: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).unwrap();
    let raw = String::from_utf8_lossy(&buf).to_string();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

fn wait_ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
            let mut buf = String::new();
            let _ = s.read_to_string(&mut buf);
            if buf.contains("200 OK") {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("trajectdb serve failed to become ready on 127.0.0.1:{port}");
}

fn parse_query_cache_hits(metrics: &str) -> u64 {
    for line in metrics.lines() {
        if let Some(rest) = line.strip_prefix("trajectdb_query_cache_hits_total ") {
            return rest.trim().parse::<u64>().unwrap();
        }
    }
    panic!("missing trajectdb_query_cache_hits_total in /metrics:\n{metrics}");
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Serve flags that `benchmarks/tpch/run_tpch.py` passes besides `--disable-query-cache`.
const TPCH_SERVE_ARGS: &[&str] = &["--wal-fsync-every", "0"];
/// Serve flags that `benchmarks/clickbench/run_clickbench.py` passes besides `--disable-query-cache`.
const CLICKBENCH_SERVE_ARGS: &[&str] = &["--wal-fsync-every", "0", "--compression-profile", "balanced"];

fn run_cache_probe(disable_cache: bool, serve_args: &[&str]) -> u64 {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let port = free_port();
    let data_dir = std::env::temp_dir().join(format!(
        "tra86_serve_{}_{}_{}_{}",
        disable_cache,
        serve_args.len(),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&data_dir);

    let mut cmd = Command::new(bin);
    cmd.arg("serve")
        .arg("--data")
        .arg(&data_dir)
        .arg("--bind")
        .arg(format!("127.0.0.1:{port}"))
        .args(serve_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if disable_cache {
        cmd.arg("--disable-query-cache");
    }
    let _guard = ChildGuard(cmd.spawn().expect("spawn trajectdb serve"));
    wait_ready(port);

    let (st, b) = http_req(
        port,
        "POST",
        "/?query=CREATE%20TABLE%20t%20(k%20Int64)%20ENGINE%20=%20MergeTree()%20ORDER%20BY%20k",
        "",
    );
    assert_eq!(st, 200, "CREATE TABLE failed: {b}");

    let (st, b) = http_req(
        port,
        "POST",
        "/?query=INSERT%20INTO%20t%20VALUES%20(42)",
        "",
    );
    assert_eq!(st, 200, "INSERT failed: {b}");

    let (st, m0) = http_req(port, "GET", "/metrics", "");
    assert_eq!(st, 200);
    let hits_before = parse_query_cache_hits(&m0);

    let q = "/?query=SELECT%20COUNT(*)%20FROM%20t%20FORMAT%20JSONCompact";
    let (st1, b1) = http_req(port, "POST", q, "");
    assert_eq!(st1, 200, "first SELECT failed: {b1}");
    let (st2, b2) = http_req(port, "POST", q, "");
    assert_eq!(st2, 200, "second SELECT failed: {b2}");
    assert!(b2.contains("1"), "unexpected SELECT output: {b2}");

    let (st, m1) = http_req(port, "GET", "/metrics", "");
    assert_eq!(st, 200);
    let hits_after = parse_query_cache_hits(&m1);

    drop(_guard);
    let _ = std::fs::remove_dir_all(&data_dir);
    hits_after - hits_before
}

#[test]
fn tra86_serve_disable_query_cache_keeps_hits_at_zero() {
    // Positive control: default `serve` caches repeated SELECT and increments hits by 1.
    let delta_default = run_cache_probe(false, TPCH_SERVE_ARGS);
    assert_eq!(delta_default, 1, "expected default serve to hit query cache once");

    // Fix verification: `--disable-query-cache` keeps hits delta == 0.
    let delta_disabled = run_cache_probe(true, TPCH_SERVE_ARGS);
    assert_eq!(delta_disabled, 0, "expected --disable-query-cache to keep cache hits at 0");
}

#[test]
fn tra86_clickbench_serve_args_disable_query_cache_keeps_hits_at_zero() {
    // Same probe with the ClickBench harness serve args (`--compression-profile balanced`).
    let delta_default = run_cache_probe(false, CLICKBENCH_SERVE_ARGS);
    assert_eq!(
        delta_default, 1,
        "expected serve with the ClickBench args to hit query cache once"
    );
    let delta_disabled = run_cache_probe(true, CLICKBENCH_SERVE_ARGS);
    assert_eq!(
        delta_disabled, 0,
        "expected --disable-query-cache with the ClickBench args to keep cache hits at 0"
    );
}

#[test]
fn tra86_harnesses_pass_the_switch_and_check_the_hit_counter() {
    // CI does not run the Python harnesses. This source check keeps the serve flags probed
    // above, the switch and the post-sweep counter check in each harness. It does not run
    // either harness.
    let root = env!("CARGO_MANIFEST_DIR");
    for (path, serve_args) in [
        ("benchmarks/clickbench/run_clickbench.py", CLICKBENCH_SERVE_ARGS),
        ("benchmarks/tpch/run_tpch.py", TPCH_SERVE_ARGS),
    ] {
        let src = std::fs::read_to_string(format!("{root}/{path}"))
            .unwrap_or_else(|e| panic!("read {path}: {e}"));
        let flags = serve_args
            .iter()
            .copied()
            .filter(|arg| arg.starts_with("--"))
            .chain(["--disable-query-cache"]);
        for flag in flags {
            assert!(
                src.contains(&format!("\"{flag}\",")),
                "{path} no longer passes serve flag {flag}"
            );
        }
        for needle in [
            "cache_hits_before = fetch_query_cache_hits(base_url)",
            "cache_hits_after = fetch_query_cache_hits(base_url)",
            "if cache_hits_delta > 0:",
            "\"query_cache_hits_delta\": cache_hits_delta,",
        ] {
            assert!(src.contains(needle), "{path} lost its query-cache check: {needle}");
        }
    }
}
