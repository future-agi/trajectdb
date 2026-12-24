//! Regression tests: the container images set `TRAJECTDB_HEALTH_BIND=0.0.0.0:8081` for
//! every subcommand. A `raft` node without TLS must not serve the unauthenticated `/topology` and
//! `POST /propose` routes on that non-loopback probe listener, and must refuse a plaintext
//! non-loopback `--topology-bind`, unless `--allow-insecure-bind` is passed.
//!
//! Controls: a loopback `--health-bind` keeps serving both routes (the `--raft-endpoints` tests in
//! `e2e_live_rebalance.rs` depend on that), and `--allow-insecure-bind` keeps the old
//! behaviour for isolated development.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tra371_{}_{}_{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    l.local_addr().unwrap().port()
}

/// `trajectdb raft` with every inherited `TRAJECTDB_*` variable removed, so no TLS, insecure or
/// bind setting leaks in from the test environment.
fn raft_command(dir: &DirGuard, rpc_addr: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("TRAJECTDB_") {
            cmd.env_remove(k);
        }
    }
    cmd.env_remove("POD_NAME");
    cmd.args([
        "raft",
        "--id",
        "1",
        "--bind",
        rpc_addr,
        "--data",
        dir.0.join("raft1").to_str().unwrap(),
    ]);
    cmd
}

fn http_request(addr: &str, method: &str, path: &str, body: &str) -> std::io::Result<(u16, String)> {
    let mut stream =
        TcpStream::connect_timeout(&addr.parse().expect("valid socket addr"), Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let status: u16 = resp
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_out = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body_out))
}

fn wait_healthz(addr: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_request(addr, "GET", "/healthz", "") {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {addr}/healthz");
}

#[test]
fn test_raft_env_health_bind_on_all_interfaces_serves_probes_only() {
    let dir = DirGuard::new("env_any");
    let rpc_addr = format!("127.0.0.1:{}", free_port());
    let health_port = free_port();
    let mut cmd = raft_command(&dir, &rpc_addr);
    // Same shape as the image-wide `ENV TRAJECTDB_HEALTH_BIND="0.0.0.0:8081"`.
    cmd.env("TRAJECTDB_HEALTH_BIND", format!("0.0.0.0:{health_port}"));
    let _raft = ChildGuard(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    let probe_addr = format!("127.0.0.1:{health_port}");
    wait_healthz(&probe_addr, Duration::from_secs(15));

    let (st_topo, body_topo) = http_request(&probe_addr, "GET", "/topology", "").expect("GET /topology");
    assert_eq!(
        st_topo, 404,
        "TRA-371: plaintext raft must not serve /topology on a non-loopback health bind (got {st_topo}: {body_topo})"
    );
    // With the propose callback wired, a garbage body is answered 400 "invalid catalog command".
    let (st_prop, body_prop) =
        http_request(&probe_addr, "POST", "/propose", "not-a-catalog-command").expect("POST /propose");
    assert_eq!(
        st_prop, 404,
        "TRA-371: plaintext raft must not serve POST /propose on a non-loopback health bind (got {st_prop}: {body_prop})"
    );

    // Probes keep working on the same listener.
    let (st_metrics, metrics) = http_request(&probe_addr, "GET", "/metrics", "").expect("GET /metrics");
    assert_eq!(st_metrics, 200, "/metrics must stay available: {metrics}");
    assert!(metrics.contains("trajectdb_component_ready{role=\"raft\"}"), "{metrics}");
}

#[test]
fn test_raft_loopback_health_bind_keeps_control_routes() {
    let dir = DirGuard::new("loopback");
    let rpc_addr = format!("127.0.0.1:{}", free_port());
    let probe_addr = format!("127.0.0.1:{}", free_port());
    let mut cmd = raft_command(&dir, &rpc_addr);
    cmd.args(["--health-bind", &probe_addr]);
    let _raft = ChildGuard(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    wait_healthz(&probe_addr, Duration::from_secs(15));

    let (st_topo, body_topo) = http_request(&probe_addr, "GET", "/topology", "").expect("GET /topology");
    assert_ne!(st_topo, 404, "loopback health bind must keep /topology: {body_topo}");
    let (st_prop, body_prop) =
        http_request(&probe_addr, "POST", "/propose", "not-a-catalog-command").expect("POST /propose");
    assert_eq!(
        st_prop, 400,
        "loopback health bind must keep POST /propose wired (garbage body => 400), got {st_prop}: {body_prop}"
    );
}

#[test]
fn test_raft_allow_insecure_keeps_control_routes_on_any_interface() {
    let dir = DirGuard::new("insecure");
    let rpc_addr = format!("127.0.0.1:{}", free_port());
    let health_port = free_port();
    let mut cmd = raft_command(&dir, &rpc_addr);
    cmd.args(["--health-bind", &format!("0.0.0.0:{health_port}"), "--allow-insecure-bind"]);
    let _raft = ChildGuard(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    let probe_addr = format!("127.0.0.1:{health_port}");
    wait_healthz(&probe_addr, Duration::from_secs(15));

    let (st_prop, body_prop) =
        http_request(&probe_addr, "POST", "/propose", "not-a-catalog-command").expect("POST /propose");
    assert_eq!(
        st_prop, 400,
        "--allow-insecure-bind must keep POST /propose wired (garbage body => 400), got {st_prop}: {body_prop}"
    );
}

#[test]
fn test_raft_refuses_plaintext_non_loopback_topology_bind() {
    let dir = DirGuard::new("topo_any");
    let rpc_addr = format!("127.0.0.1:{}", free_port());
    let topo_port = free_port();
    let mut cmd = raft_command(&dir, &rpc_addr);
    cmd.args(["--topology-bind", &format!("0.0.0.0:{topo_port}")]);
    let mut child = cmd
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn raft");

    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        match child.try_wait().expect("try_wait raft") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "TRA-371: raft kept running with a plaintext non-loopback --topology-bind and no --allow-insecure-bind"
                );
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let mut stderr = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr);
    }
    assert!(!status.success(), "raft must exit non-zero, stderr: {stderr}");
    assert!(
        stderr.contains("--topology-bind") && stderr.contains("--allow-insecure-bind"),
        "refusal must name --topology-bind and the opt-in flag, stderr: {stderr}"
    );
}
