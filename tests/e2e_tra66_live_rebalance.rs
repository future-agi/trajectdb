//! TRA-66 Regression Tests: Live shard rebalance across shipped topologies using the `trajectdb`
//! binary:
//! 1. External Raft StatefulSet (`--raft-endpoints`, default Helm topology): rebalance reaches
//!    `committed`, sibling coordinators converge, and both survive restart with exact `COUNT(*)`.
//! 2. Single coordinator with `--shards`: after `committed` and restart with identical flags,
//!    topology still lists shard 3 and `COUNT(*)` equals `N`. A different cluster that then
//!    reuses the port (same `--bind`, other `--shards`, no `--state-dir`) does not inherit that
//!    migration, and the original cluster still recovers it afterwards.
//! 3. Two coordinators without Raft (`TRAJECTDB_COORDINATOR_REPLICAS=2`): rebalance is refused
//!    with HTTP 400 and zero source pruning.
//! 4. `--multi-raft-shards` with a Raft control plane (`--raft-endpoints`): rebalance is refused
//!    with HTTP 400 before the new shard is registered.
//! 5. Standalone `--multi-raft-shards` with `--state-dir`: after `committed` and a restart with
//!    identical flags, the new shard keeps its Multi-Raft replicas and accepts writes.
//! 6. `TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR` (set by the Helm chart without Raft): rebalance is
//!    refused while the journal would land in the temp-dir fallback, and allowed with
//!    `--state-dir`, whose journal keeps shard 3 and `COUNT(*)` across a restart.
//! 7. Standalone `--multi-raft-shards`: when the new shard's Multi-Raft replicas cannot be
//!    persisted, rebalance aborts before cutover (no new shard, no prune, also after a restart).
//! 8. External Raft with `prune_source: false`: the sources keep their copies, and both
//!    coordinators count every span once, before and after a restart.
//! 9. Standalone `--multi-raft-shards` onto a new three-replica Multi-Raft group: after
//!    `COMMITTED` every target replica holds the same moved spans, and after the target leader
//!    (also the first registered replica) stops, the coordinator still reads every span and new
//!    writes commit on the re-elected group.
//! 10. Test 1 over a mutual-TLS Raft control plane: the coordinators reach `/topology` and
//!     `POST /propose` only with a client certificate (`--raft-ca`, `--raft-client-cert`,
//!     `--raft-client-key`), the rebalance commits through that path and the sibling converges.
//!
//! Uses only CLI flags present on the pre-fix baseline so it compiles and proves failure there
//! and passes after the TRA-66 fix.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use trajectdb::codec::json;
use trajectdb::crypto::tls::TlsClientConfig;

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    l.local_addr().unwrap().port()
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra66_{}_{}_{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_request(addr: &str, method: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read");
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
    (status, body_out)
}

fn wait_ready(addr: &str, path: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout.max(Duration::from_secs(45));
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                if s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {addr}{path}");
}

fn query_span_count(addr: &str) -> u64 {
    let (st, body) = http_request(
        addr,
        "POST",
        "/api/v1/query",
        r#"{"sql":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(st, 200, "count query on {addr} failed: {body}");
    let v = json::parse(&body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    v.get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .and_then(|row| row.get("c").and_then(|c| c.as_u64()))
        .unwrap_or_else(|| panic!("missing count in {body}"))
}

fn topology_has_shard(addr: &str, shard_id: u64) -> bool {
    let (st, body) = http_request(addr, "GET", "/api/v1/cluster/topology", "");
    if st != 200 {
        return false;
    }
    let Ok(v) = json::parse(&body) else {
        return false;
    };
    v.get("shards")
        .and_then(|s| s.as_array())
        .is_some_and(|arr| {
            arr.iter()
                .any(|item| item.get("shard_id").and_then(|x| x.as_u64()) == Some(shard_id))
        })
}

/// `host:port` of a shard URL or address (`http://127.0.0.1:4318/` -> `127.0.0.1:4318`).
fn endpoint_host_port(endpoint: &str) -> &str {
    endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .unwrap_or(endpoint)
        .trim_end_matches('/')
}

/// Call after `wait_ready` on a coordinator this test spawned: fails unless the process answering
/// on `bind` is that coordinator. `free_port()` releases its port when it returns, so a server
/// started by a test running at the same time can bind the port first. The coordinator then exits
/// on `AddrInUse`, while `wait_ready` accepts the other server's `200`. A coordinator started by
/// this test lists at least one of `own_endpoints` (this test's shard URLs or addresses) in its
/// ring, so the check compares the ring's endpoints by `host:port`.
fn assert_own_coordinator(guard: &mut ChildGuard, bind: &str, own_endpoints: &[String]) {
    let (st, topo) = http_request(bind, "GET", "/api/v1/cluster/topology", "");
    let listed: Vec<String> = json::parse(&topo)
        .ok()
        .and_then(|doc| {
            doc.get("shards").and_then(|s| s.as_array()).map(|shards| {
                shards
                    .iter()
                    .filter_map(|sg| sg.get("endpoints").and_then(|e| e.as_array()))
                    .flatten()
                    .filter_map(|ep| ep.as_str())
                    .map(|ep| endpoint_host_port(ep).to_string())
                    .collect::<Vec<String>>()
            })
        })
        .unwrap_or_default();
    let own_process = st == 200
        && listed.iter().any(|ep| {
            own_endpoints
                .iter()
                .any(|own| endpoint_host_port(own) == ep.as_str())
        });
    // A coordinator that lost the port exits soon after; wait briefly so the failure names it.
    let deadline = Instant::now() + Duration::from_secs(2);
    let exited = loop {
        let status = guard.0.try_wait().expect("poll coordinator");
        if status.is_some() || own_process || Instant::now() >= deadline {
            break status;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        own_process && exited.is_none(),
        "the process on {bind} is not this test's coordinator (port taken?): coordinator exit status {exited:?}; GET /api/v1/cluster/topology returned HTTP {st}: {topo}"
    );
}

fn ingest_n_spans(addr: &str, n: u64, prefix: &str) {
    let mut spans = String::from(r#"{"spans":["#);
    for i in 1..=n {
        if i > 1 {
            spans.push(',');
        }
        let tid = format!("{:032x}", i + 10_000);
        let sid = format!("{:016x}", i + 10_000);
        spans.push_str(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{prefix}_{i}","kind":"llm"}}"#
        ));
    }
    spans.push_str("]}");
    let (st, body) = http_request(addr, "POST", "/api/v1/spans/batch", &spans);
    assert!(
        (200..300).contains(&st),
        "ingest {n} spans on {addr} failed (HTTP {st}): {body}"
    );
}

#[test]
fn test_tra66_1_external_raft_endpoints_rebalance_converges_and_survives_restart() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("ext_raft");

    let raft_rpc_port = free_port();
    let raft_http_port = free_port();
    let raft_rpc_addr = format!("127.0.0.1:{raft_rpc_port}");
    let raft_http_addr = format!("127.0.0.1:{raft_http_port}");
    let _raft = ChildGuard(
        Command::new(bin)
            .args([
                "raft",
                "--id",
                "1",
                "--bind",
                &raft_rpc_addr,
                "--health-bind",
                &raft_http_addr,
                "--data",
                dir.join("raft1").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    wait_ready(&raft_http_addr, "/readyz", Duration::from_secs(15));

    let mut shard_guards = Vec::new();
    let mut shard_urls = Vec::new();
    for s in 0..4 {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_urls.push(format!("http://{addr}"));
    }

    let initial_shards_arg = format!("{},{},{}", shard_urls[0], shard_urls[1], shard_urls[2]);
    let raft_ep_url = format!("http://{raft_http_addr}");
    let coord_a_addr = format!("127.0.0.1:{}", free_port());

    let spawn_coord = |bind: &str| {
        let mut g = ChildGuard(
            Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    bind,
                    "--shards",
                    &initial_shards_arg,
                    "--raft-endpoints",
                    &raft_ep_url,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator"),
        );
        wait_ready(bind, "/health", Duration::from_secs(15));
        assert_own_coordinator(&mut g, bind, &shard_urls);
        g
    };

    let coord_a = spawn_coord(&coord_a_addr);
    // Pick B's port only now, so it stays free for as short a time as possible.
    let coord_b_addr = format!("127.0.0.1:{}", free_port());
    let coord_b = spawn_coord(&coord_b_addr);

    ingest_n_spans(&coord_a_addr, 50, "tra66_ext");
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    let rebal_body = format!(r#"{{"shard_id":3,"endpoints":["{}"]}}"#, shard_urls[3]);
    let (st, body) = http_request(
        &coord_a_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &rebal_body,
    );
    assert_eq!(
        st, 200,
        "TRA-66(1) violation: rebalance in --raft-endpoints mode failed with HTTP {st}: {body}"
    );
    assert!(
        body.to_ascii_lowercase().contains("\"committed\""),
        "expected committed rebalance response, got: {body}"
    );

    // Sibling coordinator B must converge via Raft `/topology` poll!
    let conv_deadline = Instant::now() + Duration::from_secs(8);
    while !topology_has_shard(&coord_b_addr, 3) {
        assert!(
            Instant::now() < conv_deadline,
            "coordinator B did not converge to include shard 3"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    // Restart BOTH coordinators with identical flags (simulating `kubectl rollout restart`)!
    drop(coord_a);
    drop(coord_b);
    std::thread::sleep(Duration::from_millis(150));

    let _coord_a2 = spawn_coord(&coord_a_addr);
    let _coord_b2 = spawn_coord(&coord_b_addr);

    let restart_deadline = Instant::now() + Duration::from_secs(8);
    while !topology_has_shard(&coord_a_addr, 3) || !topology_has_shard(&coord_b_addr, 3) {
        assert!(
            Instant::now() < restart_deadline,
            "restarted coordinators did not restore shard 3 from Raft"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    drop(_coord_a2);
    drop(_coord_b2);
    drop(shard_guards);
    drop(_raft);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra66_2_single_coordinator_shards_restart_preserves_ring_and_count() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("single_coord");

    let mut shard_guards = Vec::new();
    let mut shard_urls = Vec::new();
    for s in 0..4 {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_urls.push(format!("http://{addr}"));
    }

    let initial_shards_arg = format!("{},{},{}", shard_urls[0], shard_urls[1], shard_urls[2]);
    let coord_addr = format!("127.0.0.1:{}", free_port());

    // No --state-dir: the journal lands in the temp-dir fallback, which TMPDIR keeps inside
    // this test's own directory.
    let spawn_coord = |spec: &str| {
        let mut g = ChildGuard(
            Command::new(bin)
                .env("TMPDIR", &dir)
                .env_remove("TRAJECTDB_STATE_DIR")
                .args([
                    "coordinator",
                    "--bind",
                    &coord_addr,
                    "--shards",
                    spec,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator"),
        );
        wait_ready(&coord_addr, "/health", Duration::from_secs(15));
        assert_own_coordinator(&mut g, &coord_addr, &shard_urls);
        g
    };

    let coord = spawn_coord(&initial_shards_arg);
    ingest_n_spans(&coord_addr, 50, "tra66_single");
    assert_eq!(query_span_count(&coord_addr), 50);

    let rebal_body = format!(r#"{{"shard_id":3,"endpoints":["{}"]}}"#, shard_urls[3]);
    let (st, body) = http_request(&coord_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(st, 200, "single-coordinator rebalance failed: {body}");
    assert!(topology_has_shard(&coord_addr, 3));
    assert_eq!(query_span_count(&coord_addr), 50);

    // Restart with the EXACT same flags (`--bind` + `--shards` of 3 shards)
    drop(coord);
    std::thread::sleep(Duration::from_millis(150));
    let _coord2 = spawn_coord(&initial_shards_arg);

    assert!(
        topology_has_shard(&coord_addr, 3),
        "TRA-66(2) violation: restarted single coordinator lost shard 3 from topology!"
    );
    let after_count = query_span_count(&coord_addr);
    assert_eq!(
        after_count, 50,
        "TRA-66(2) violation: restarted single coordinator lost spans after prune (got {after_count}, expected 50)!"
    );

    drop(_coord2);
    std::thread::sleep(Duration::from_millis(150));

    // Reusing the port for a second cluster must not redirect its requests to the first
    // cluster's shards. The first cluster's recovery state must also remain intact.
    let different = format!("2={}", shard_urls[2]);
    let other = spawn_coord(&different);
    assert!(
        !topology_has_shard(&coord_addr, 3),
        "TRA-66(2) violation: a different cluster on the same port inherited a different cluster's migration"
    );
    assert!(!topology_has_shard(&coord_addr, 0));
    assert!(topology_has_shard(&coord_addr, 2));
    drop(other);
    std::thread::sleep(Duration::from_millis(150));
    let original = spawn_coord(&initial_shards_arg);
    assert!(
        topology_has_shard(&coord_addr, 3),
        "TRA-66(2) violation: the original cluster lost shard 3 after another cluster used its port"
    );
    assert_eq!(query_span_count(&coord_addr), 50);
    drop(original);
    drop(shard_guards);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra66_3_two_coordinators_without_raft_refuses_rebalance_with_no_prune() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("two_coords_no_raft");

    let mut shard_guards = Vec::new();
    let mut shard_urls = Vec::new();
    for s in 0..4 {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_urls.push(format!("http://{addr}"));
    }

    let initial_shards_arg = format!("{},{},{}", shard_urls[0], shard_urls[1], shard_urls[2]);
    let coord_a_addr = format!("127.0.0.1:{}", free_port());
    let coord_b_addr = format!("127.0.0.1:{}", free_port());

    let mut _coord_a = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_COORDINATOR_REPLICAS", "2")
            .args([
                "coordinator",
                "--bind",
                &coord_a_addr,
                "--shards",
                &initial_shards_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coord A"),
    );
    let mut _coord_b = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_COORDINATOR_REPLICAS", "2")
            .args([
                "coordinator",
                "--bind",
                &coord_b_addr,
                "--shards",
                &initial_shards_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coord B"),
    );
    wait_ready(&coord_a_addr, "/health", Duration::from_secs(15));
    wait_ready(&coord_b_addr, "/health", Duration::from_secs(15));
    assert_own_coordinator(&mut _coord_a, &coord_a_addr, &shard_urls);
    assert_own_coordinator(&mut _coord_b, &coord_b_addr, &shard_urls);

    ingest_n_spans(&coord_a_addr, 30, "tra66_noraft");
    assert_eq!(query_span_count(&coord_a_addr), 30);
    assert_eq!(query_span_count(&coord_b_addr), 30);

    let rebal_body = format!(r#"{{"shard_id":3,"endpoints":["{}"]}}"#, shard_urls[3]);
    let (st, body) = http_request(
        &coord_a_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &rebal_body,
    );
    assert_eq!(
        st, 400,
        "TRA-66(3) violation: 2 coordinators without Raft must refuse rebalance with HTTP 400 (got {st}: {body})"
    );
    assert!(
        body.contains("coordinator_replicas") || body.contains("Raft"),
        "expected refusal reason mentioning coordinator_replicas/Raft, got: {body}"
    );
    // Zero pruning occurred: both coordinators still see all 30 spans!
    assert_eq!(query_span_count(&coord_a_addr), 30);
    assert_eq!(query_span_count(&coord_b_addr), 30);

    drop(_coord_b);
    drop(_coord_a);
    drop(shard_guards);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra66_4_raft_control_plane_with_multi_raft_shards_refuses_rebalance() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("mr_raft_cp");

    let raft_rpc_addr = format!("127.0.0.1:{}", free_port());
    let raft_http_addr = format!("127.0.0.1:{}", free_port());
    let _raft = ChildGuard(
        Command::new(bin)
            .args([
                "raft",
                "--id",
                "1",
                "--bind",
                &raft_rpc_addr,
                "--health-bind",
                &raft_http_addr,
                "--data",
                dir.join("raft1").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    wait_ready(&raft_http_addr, "/readyz", Duration::from_secs(15));

    let tok = "tra66-mr-peer-tok";
    let s0_http = format!("127.0.0.1:{}", free_port());
    let s0_raft = format!("127.0.0.1:{}", free_port());
    let _s0 = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join("mr_s0").to_str().unwrap(),
                "--node-id",
                "mr_s0",
                "--bind",
                &s0_http,
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "1",
                "--multi-raft-bind",
                &s0_raft,
                "--multi-raft-peers",
                &format!("1={s0_raft}"),
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "150",
                "--raft-peer-token",
                tok,
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn multi-raft shard"),
    );
    wait_ready(&s0_http, "/health", Duration::from_secs(15));

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{s0_http}|{s0_raft}");
    let raft_ep_url = format!("http://{raft_http_addr}");
    let mut _coord = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &mr_spec,
                "--raft-peer-token",
                tok,
                "--raft-endpoints",
                &raft_ep_url,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    );
    wait_ready(&coord_addr, "/health", Duration::from_secs(15));
    assert_own_coordinator(&mut _coord, &coord_addr, std::slice::from_ref(&s0_http));

    let s1_http = format!("127.0.0.1:{}", free_port());
    let s1_raft = format!("127.0.0.1:{}", free_port());
    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":["http://{s1_http}"],"multi_raft_replicas":["2@http://{s1_http}|{s1_raft}"]}}"#
    );
    let (st, body) = http_request(&coord_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(
        st, 400,
        "TRA-66(4) violation: --multi-raft-shards with --raft-endpoints must refuse rebalance with HTTP 400 (got {st}: {body})"
    );
    assert!(
        body.contains("--multi-raft-shards") && body.contains("is not supported"),
        "expected the Multi-Raft + Raft control plane refusal, got: {body}"
    );
    assert!(
        !topology_has_shard(&coord_addr, 1),
        "refused rebalance must not register shard 1"
    );

    drop(_coord);
    drop(_s0);
    drop(_raft);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra391_invalid_coordinator_replicas_fails_startup() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    for (label, flag, env_val, expected) in [
        ("flag abc", Some("abc"), None, "invalid --coordinator-replicas value 'abc'"),
        ("flag 0", Some("0"), None, "invalid --coordinator-replicas value '0'"),
        ("env abc", None, Some("abc"), "invalid --coordinator-replicas value 'abc'"),
    ] {
        let mut cmd = Command::new(bin);
        cmd.args([
            "coordinator",
            "--bind",
            &format!("127.0.0.1:{}", free_port()),
            "--shards",
            &format!("http://127.0.0.1:{}", free_port()),
        ]);
        if let Some(v) = flag {
            cmd.args(["--coordinator-replicas", v]);
            cmd.env_remove("TRAJECTDB_COORDINATOR_REPLICAS");
        }
        if let Some(v) = env_val {
            cmd.env("TRAJECTDB_COORDINATOR_REPLICAS", v);
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "{label}: coordinator kept running with invalid --coordinator-replicas: the startup check regressed"
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        assert!(!status.success(), "{label}: coordinator must exit non-zero");
        assert!(stderr.contains(expected), "{label}: stderr: {stderr}");
    }
}

/// TRA-66: the Helm chart runs a Raft-less coordinator with `/tmp` on an `emptyDir` and sets
/// `TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR`. Without an explicit `--state-dir` the journal would
/// land in that temp dir and a pod replacement after the prune would restore the old ring, so
/// rebalance must be refused before anything moves. With an explicit `--state-dir` it proceeds.
#[test]
fn test_tra66_6_require_state_dir_env_refuses_temp_fallback_rebalance() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("require_state_dir");

    let mut shard_guards = Vec::new();
    let mut shard_urls = Vec::new();
    for s in 0..4 {
        let port = free_port();
        let addr = format!("127.0.0.1:{port}");
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_urls.push(format!("http://{addr}"));
    }
    let initial_shards_arg = format!("{},{},{}", shard_urls[0], shard_urls[1], shard_urls[2]);
    let rebal_body = format!(r#"{{"shard_id":3,"endpoints":["{}"]}}"#, shard_urls[3]);

    // 1. Env set, no --state-dir: refused with 400 and nothing moves.
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mut coord = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR", "true")
            .env_remove("TRAJECTDB_STATE_DIR")
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--shards",
                &initial_shards_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    );
    wait_ready(&coord_addr, "/health", Duration::from_secs(15));
    assert_own_coordinator(&mut coord, &coord_addr, &shard_urls);
    ingest_spans_range(&coord_addr, 1, 40, "tra66_require_state_dir");
    assert_eq!(query_span_count(&coord_addr), 40);

    let (st, body) = http_request(&coord_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(
        st, 400,
        "TRA-66 violation: rebalance with only a temp-dir journal must be refused when TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR is set (got {st}: {body})"
    );
    assert!(
        body.contains("--state-dir"),
        "refusal must name --state-dir, got: {body}"
    );
    assert!(
        !topology_has_shard(&coord_addr, 3),
        "refused rebalance must not add shard 3"
    );
    assert_eq!(query_span_count(&coord_addr), 40, "refused rebalance must not prune");
    drop(coord);
    std::thread::sleep(Duration::from_millis(150));

    // 2. Env set with an explicit --state-dir: rebalance proceeds.
    let coord2_addr = format!("127.0.0.1:{}", free_port());
    let state_dir = dir.join("coord_state");
    let mut _coord2 = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR", "true")
            .env_remove("TRAJECTDB_STATE_DIR")
            .args([
                "coordinator",
                "--bind",
                &coord2_addr,
                "--shards",
                &initial_shards_arg,
                "--state-dir",
                state_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator with --state-dir"),
    );
    wait_ready(&coord2_addr, "/health", Duration::from_secs(15));
    assert_own_coordinator(&mut _coord2, &coord2_addr, &shard_urls);
    assert_eq!(query_span_count(&coord2_addr), 40);
    let (st2, body2) = http_request(&coord2_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(st2, 200, "rebalance with an explicit --state-dir failed: {body2}");
    assert!(topology_has_shard(&coord2_addr, 3));
    assert_eq!(query_span_count(&coord2_addr), 40);

    // 3. Restart with the same flags: the journal in the explicit --state-dir (not the temp-dir
    //    fallback) restores the cut-over ring, so shard 3 and every span are still there.
    drop(_coord2);
    std::thread::sleep(Duration::from_millis(150));
    let mut _coord3 = ChildGuard(
        Command::new(bin)
            .env("TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR", "true")
            .env_remove("TRAJECTDB_STATE_DIR")
            .args([
                "coordinator",
                "--bind",
                &coord2_addr,
                "--shards",
                &initial_shards_arg,
                "--state-dir",
                state_dir.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("respawn coordinator with --state-dir"),
    );
    wait_ready(&coord2_addr, "/health", Duration::from_secs(15));
    assert_own_coordinator(&mut _coord3, &coord2_addr, &shard_urls);
    assert!(
        topology_has_shard(&coord2_addr, 3),
        "TRA-66 violation: coordinator restarted with the same --state-dir lost shard 3"
    );
    assert_eq!(
        query_span_count(&coord2_addr),
        40,
        "TRA-66 violation: coordinator restarted with the same --state-dir lost spans"
    );

    drop(_coord3);
    drop(shard_guards);
    let _ = fs::remove_dir_all(&dir);
}

/// Ingest `n` spans whose trace and span ids start at `start`, so repeated calls with disjoint
/// ranges add new spans instead of upserting the same ones.
fn ingest_spans_range(addr: &str, start: u64, n: u64, prefix: &str) {
    let mut spans = String::from(r#"{"spans":["#);
    for i in 0..n {
        if i > 0 {
            spans.push(',');
        }
        let id = start + i;
        let tid = format!("{:032x}", id + 20_000);
        let sid = format!("{:016x}", id + 20_000);
        spans.push_str(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"{prefix}_{id}","kind":"llm"}}"#
        ));
    }
    spans.push_str("]}");
    let (st, body) = http_request(addr, "POST", "/api/v1/spans/batch", &spans);
    assert!(
        (200..300).contains(&st),
        "ingest {n} spans from {start} on {addr} failed (HTTP {st}): {body}"
    );
}

/// TRA-66 acceptance 4 (standalone half): a coordinator started with `--multi-raft-shards` and an
/// explicit `--state-dir` must keep the rebalance-added shard's Multi-Raft replicas across a
/// restart with the same flags. Before the fix the replicas lived only in the router's memory, so
/// after the restart the recovered ring contained shard 1 but writes routed to it returned 503.
#[test]
fn test_tra66_5_standalone_multi_raft_shards_restart_keeps_new_shard_replicas() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("mr_standalone_restart");
    let state_dir = dir.join("coord_state");
    let tok = "tra66-mr-standalone-tok";

    let spawn_mr_shard = |name: &str, shard_id: u32, node_id: u64, http: &str, raft: &str| {
        ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    dir.join(name).to_str().unwrap(),
                    "--node-id",
                    name,
                    "--bind",
                    http,
                    "--multi-raft-shard-id",
                    &shard_id.to_string(),
                    "--multi-raft-node-id",
                    &node_id.to_string(),
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    &format!("{node_id}={raft}"),
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "150",
                    "--raft-peer-token",
                    tok,
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn multi-raft shard"),
        )
    };

    let s0_http = format!("127.0.0.1:{}", free_port());
    let s0_raft = format!("127.0.0.1:{}", free_port());
    let s1_http = format!("127.0.0.1:{}", free_port());
    let s1_raft = format!("127.0.0.1:{}", free_port());
    let _s0 = spawn_mr_shard("mr_s0", 0, 1, &s0_http, &s0_raft);
    let _s1 = spawn_mr_shard("mr_s1", 1, 2, &s1_http, &s1_raft);
    wait_ready(&s0_http, "/health", Duration::from_secs(15));
    wait_ready(&s1_http, "/health", Duration::from_secs(15));

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{s0_http}|{s0_raft}");
    let own_shards = [s0_http.clone(), s1_http.clone()];
    let spawn_coord = || {
        let mut g = ChildGuard(
            Command::new(bin)
                .env_remove("TRAJECTDB_STATE_DIR")
                .args([
                    "coordinator",
                    "--bind",
                    &coord_addr,
                    "--multi-raft-shards",
                    &mr_spec,
                    "--raft-peer-token",
                    tok,
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--workers",
                    "8",
                    "--drain-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn multi-raft coordinator"),
        );
        wait_ready(&coord_addr, "/readyz", Duration::from_secs(15));
        assert_own_coordinator(&mut g, &coord_addr, &own_shards);
        g
    };

    let coord = spawn_coord();
    ingest_spans_range(&coord_addr, 1, 30, "tra66_mr_before");
    assert_eq!(query_span_count(&coord_addr), 30);

    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":["http://{s1_http}"],"multi_raft_replicas":["2@http://{s1_http}|{s1_raft}"]}}"#
    );
    let (st, body) = http_request(&coord_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(st, 200, "standalone Multi-Raft rebalance failed: {body}");
    assert!(
        body.contains("\"phase\":\"COMMITTED\""),
        "expected COMMITTED: {body}"
    );
    assert_eq!(query_span_count(&coord_addr), 30);
    assert!(
        state_dir.join("multi_raft_replicas.json").exists(),
        "rebalance must persist the new shard's Multi-Raft replicas in the state dir"
    );

    // Restart with the EXACT same flags.
    drop(coord);
    std::thread::sleep(Duration::from_millis(150));
    let _coord2 = spawn_coord();

    assert!(
        topology_has_shard(&coord_addr, 1),
        "restarted coordinator lost shard 1 from its recovered ring"
    );
    assert_eq!(query_span_count(&coord_addr), 30);

    // New writes after the restart must reach shard 1 through its re-registered replicas.
    ingest_spans_range(&coord_addr, 1_000, 30, "tra66_mr_after");
    assert_eq!(
        query_span_count(&coord_addr),
        60,
        "TRA-66(4) violation: writes after restart did not all commit (shard 1 has no candidate replicas?)"
    );

    drop(_coord2);
    drop(_s1);
    drop(_s0);
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-66: a standalone `--multi-raft-shards` coordinator persists the new shard's Multi-Raft
/// replicas before any data moves. When that write fails, the rebalance must abort before the
/// cutover. Before the fix the file was written only after the ring swap and a failure was only
/// logged, so this request returned 200 COMMITTED, and a crash or failed write in that window
/// restarted the coordinator with shard 1 in its ring but no candidate replicas.
#[test]
fn test_tra66_7_multi_raft_replicas_persist_failure_aborts_before_cutover() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("mr_persist_fail");
    let state_dir = dir.join("coord_state");
    let tok = "tra66-mr-persist-fail-tok";

    let spawn_mr_shard = |name: &str, shard_id: u32, node_id: u64, http: &str, raft: &str| {
        ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    dir.join(name).to_str().unwrap(),
                    "--node-id",
                    name,
                    "--bind",
                    http,
                    "--multi-raft-shard-id",
                    &shard_id.to_string(),
                    "--multi-raft-node-id",
                    &node_id.to_string(),
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    &format!("{node_id}={raft}"),
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "150",
                    "--raft-peer-token",
                    tok,
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                    "--scrub-interval-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn multi-raft shard"),
        )
    };

    let s0_http = format!("127.0.0.1:{}", free_port());
    let s0_raft = format!("127.0.0.1:{}", free_port());
    let s1_http = format!("127.0.0.1:{}", free_port());
    let s1_raft = format!("127.0.0.1:{}", free_port());
    let _s0 = spawn_mr_shard("mr_s0", 0, 1, &s0_http, &s0_raft);
    let _s1 = spawn_mr_shard("mr_s1", 1, 2, &s1_http, &s1_raft);
    wait_ready(&s0_http, "/health", Duration::from_secs(15));
    wait_ready(&s1_http, "/health", Duration::from_secs(15));

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{s0_http}|{s0_raft}");
    let own_shards = [s0_http.clone(), s1_http.clone()];
    let spawn_coord = || {
        let mut g = ChildGuard(
            Command::new(bin)
                .env_remove("TRAJECTDB_STATE_DIR")
                .args([
                    "coordinator",
                    "--bind",
                    &coord_addr,
                    "--multi-raft-shards",
                    &mr_spec,
                    "--raft-peer-token",
                    tok,
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--workers",
                    "8",
                    "--drain-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn multi-raft coordinator"),
        );
        wait_ready(&coord_addr, "/readyz", Duration::from_secs(15));
        assert_own_coordinator(&mut g, &coord_addr, &own_shards);
        g
    };

    let coord = spawn_coord();
    ingest_spans_range(&coord_addr, 1, 30, "tra66_mr_persist_fail");
    assert_eq!(query_span_count(&coord_addr), 30);

    // The replicas file is written through `multi_raft_replicas.json.tmp`. A directory at that
    // path makes the write fail for any user, while the rebalance journal still persists.
    let blocker = state_dir.join("multi_raft_replicas.json.tmp");
    fs::create_dir_all(&blocker).expect("create blocker directory");

    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":["http://{s1_http}"],"multi_raft_replicas":["2@http://{s1_http}|{s1_raft}"]}}"#
    );
    let (st, body) = http_request(&coord_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(
        st, 500,
        "TRA-66 violation: a rebalance whose Multi-Raft replicas cannot be persisted must abort before cutover (got {st}: {body})"
    );
    assert!(
        body.contains("multi_raft_replicas"),
        "abort reason must name multi_raft_replicas, got: {body}"
    );
    assert!(
        !topology_has_shard(&coord_addr, 1),
        "aborted rebalance must not add shard 1 to the ring"
    );
    assert_eq!(query_span_count(&coord_addr), 30, "aborted rebalance must not prune");
    let (st_status, status) =
        http_request(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", "");
    assert_eq!(st_status, 200, "rebalance status failed: {status}");
    assert!(
        status.contains("ABORTED"),
        "expected an ABORTED rebalance, got: {status}"
    );
    assert!(
        !state_dir.join("multi_raft_replicas.json").exists(),
        "the blocked replicas write must not leave a replicas file"
    );

    // Restart with the same flags: the aborted rebalance must not come back.
    drop(coord);
    std::thread::sleep(Duration::from_millis(150));
    let _coord2 = spawn_coord();
    assert!(
        !topology_has_shard(&coord_addr, 1),
        "restarted coordinator must not recover shard 1 from an aborted rebalance"
    );
    assert_eq!(query_span_count(&coord_addr), 30);

    drop(_coord2);
    drop(_s1);
    drop(_s0);
    let _ = fs::remove_dir_all(&dir);
}

/// Local `count()` of spans on one shard, read directly (no coordinator exclusions).
fn shard_local_span_count(addr: &str) -> u64 {
    let (st, body) = http_request(
        addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(st, 200, "count query on shard {addr} failed: {body}");
    let v = json::parse(&body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let first = v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .unwrap_or_else(|| panic!("missing rows in {body}"));
    let cell = match first {
        json::JsonValue::Array(a) => a.first(),
        json::JsonValue::Object(m) => m.values().next(),
        _ => None,
    };
    cell.and_then(|c| c.as_u64().or_else(|| c.as_f64().map(|f| f as u64)))
        .unwrap_or_else(|| panic!("missing count in {body}"))
}

/// TRA-66 acceptance 1 with `prune_source: false`: under an external Raft StatefulSet
/// (`--raft-endpoints`) the sources keep their migrated copies, so every coordinator must apply
/// the retained source exclusions it reads from the Raft catalog. Both coordinators must count
/// each span exactly once after the rebalance, and again after both restart with identical flags.
#[test]
fn test_tra66_8_external_raft_prune_source_false_counts_once_on_siblings_and_after_restart() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("ext_raft_keep_sources");

    let raft_rpc_addr = format!("127.0.0.1:{}", free_port());
    let raft_http_addr = format!("127.0.0.1:{}", free_port());
    let _raft = ChildGuard(
        Command::new(bin)
            .args([
                "raft",
                "--id",
                "1",
                "--bind",
                &raft_rpc_addr,
                "--health-bind",
                &raft_http_addr,
                "--data",
                dir.join("raft1").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    wait_ready(&raft_http_addr, "/readyz", Duration::from_secs(15));

    let mut shard_guards = Vec::new();
    let mut shard_addrs = Vec::new();
    for s in 0..4 {
        let addr = format!("127.0.0.1:{}", free_port());
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_addrs.push(addr);
    }

    let initial_shards_arg = format!(
        "http://{},http://{},http://{}",
        shard_addrs[0], shard_addrs[1], shard_addrs[2]
    );
    let raft_ep_url = format!("http://{raft_http_addr}");
    let coord_a_addr = format!("127.0.0.1:{}", free_port());
    let spawn_coord = |bind: &str| {
        let mut g = ChildGuard(
            Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    bind,
                    "--shards",
                    &initial_shards_arg,
                    "--raft-endpoints",
                    &raft_ep_url,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator"),
        );
        wait_ready(bind, "/health", Duration::from_secs(15));
        assert_own_coordinator(&mut g, bind, &shard_addrs);
        g
    };

    let coord_a = spawn_coord(&coord_a_addr);
    // Pick B's port only now, so it stays free for as short a time as possible.
    let coord_b_addr = format!("127.0.0.1:{}", free_port());
    let coord_b = spawn_coord(&coord_b_addr);
    ingest_n_spans(&coord_a_addr, 50, "tra66_keep_sources");
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    let rebal_body = format!(
        r#"{{"shard_id":3,"endpoints":["http://{}"],"prune_source":false}}"#,
        shard_addrs[3]
    );
    let (st, body) = http_request(
        &coord_a_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &rebal_body,
    );
    assert_eq!(
        st, 200,
        "rebalance with prune_source:false in --raft-endpoints mode failed with HTTP {st}: {body}"
    );
    assert!(
        body.to_ascii_lowercase().contains("\"committed\""),
        "expected committed rebalance response, got: {body}"
    );

    // prune_source:false: the three sources still hold all 50 spans, and shard 3 holds copies.
    let source_rows: u64 = shard_addrs[..3]
        .iter()
        .map(|a| shard_local_span_count(a.as_str()))
        .sum();
    assert_eq!(source_rows, 50, "prune_source:false must not prune the sources");
    assert!(
        shard_local_span_count(&shard_addrs[3]) > 0,
        "shard 3 must hold the migrated copies"
    );

    let assert_counted_once = |stage: &str| {
        let deadline = Instant::now() + Duration::from_secs(8);
        while !topology_has_shard(&coord_a_addr, 3) || !topology_has_shard(&coord_b_addr, 3) {
            assert!(
                Instant::now() < deadline,
                "{stage}: coordinators did not converge to include shard 3"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        for addr in [&coord_a_addr, &coord_b_addr] {
            let c = query_span_count(addr);
            assert_eq!(
                c, 50,
                "TRA-66 violation ({stage}): coordinator {addr} counted {c} spans, expected 50 (retained source copies double-counted or lost)"
            );
        }
    };
    assert_counted_once("after rebalance");

    // Restart BOTH coordinators with identical flags (simulating `kubectl rollout restart`).
    drop(coord_a);
    drop(coord_b);
    std::thread::sleep(Duration::from_millis(150));
    let _coord_a2 = spawn_coord(&coord_a_addr);
    let _coord_b2 = spawn_coord(&coord_b_addr);
    assert_counted_once("after restart");

    drop(_coord_a2);
    drop(_coord_b2);
    drop(shard_guards);
    drop(_raft);
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-18: the first rebalance under `--raft-endpoints` seeds the CLI source shards into the Raft
/// catalog with one `RegisterShard` each, after `rebalance.dual_write` is already active. A
/// coordinator that syncs between two of those commands sees a catalog with only some sources and
/// must not drop the rest from its ring. This reproduces the gap after the first source
/// `RegisterShard` deterministically, without racing a coordinator poll against a backfill.
#[test]
fn source_ring_survives_partial_raft_seed_during_dual_write() {
    use trajectdb::cluster::raft_net::ClusterCatalogCommand;

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("partial_seed");
    let raft_http_addr = format!("127.0.0.1:{}", free_port());
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let raft_process = ChildGuard(
        Command::new(bin)
            .args([
                "raft",
                "--id",
                "1",
                "--bind",
                &format!("127.0.0.1:{}", free_port()),
                "--health-bind",
                &raft_http_addr,
                "--data",
                dir.join("raft").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    wait_ready(&raft_http_addr, "/readyz", Duration::from_secs(30));

    // No shard processes are needed: the test only inspects the coordinator's ring.
    let urls: Vec<String> = (0..4)
        .map(|_| format!("http://127.0.0.1:{}", free_port()))
        .collect();
    let mut coordinator = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--shards",
                &urls[..3].join(","),
                "--raft-endpoints",
                &format!("http://{raft_http_addr}"),
                "--state-dir",
                dir.join("coord").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    );
    wait_ready(&coord_addr, "/health", Duration::from_secs(30));
    assert_own_coordinator(&mut coordinator, &coord_addr, &urls);
    for sid in 0..3 {
        assert!(
            topology_has_shard(&coord_addr, sid),
            "coordinator did not start with source {sid}"
        );
    }

    let propose = |cmd: ClusterCatalogCommand| {
        let data = String::from_utf8(cmd.to_bytes()).unwrap();
        let (status, body) = http_request(&raft_http_addr, "POST", "/propose", &data);
        assert_eq!(status, 200, "Raft propose failed: {body}");
    };
    // The cutover order: dual-write metadata first, then the first source seed.
    propose(ClusterCatalogCommand::SetMetadata {
        key: "rebalance.dual_write".into(),
        value: format!(
            r#"{{"active":true,"shard_id":3,"endpoints":["{}"]}}"#,
            urls[3]
        ),
    });
    propose(ClusterCatalogCommand::RegisterShard {
        shard_id: 0,
        endpoints: vec![urls[0].clone()],
    });

    // The gauge flips in the same ring-swap critical section, so once it reads 1 the coordinator
    // has applied the partial catalog.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !http_request(&coord_addr, "GET", "/metrics", "")
        .1
        .contains("trajectdb_rebalancer_dual_write_active 1")
    {
        assert!(
            Instant::now() < deadline,
            "coordinator did not observe the partial Raft catalog"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    for sid in 0..3 {
        assert!(
            topology_has_shard(&coord_addr, sid),
            "TRA-18 violation: partial Raft seed dropped source {sid} from the coordinator ring"
        );
    }
    assert!(
        !topology_has_shard(&coord_addr, 3),
        "target shard 3 must not be routable before its RegisterShard"
    );

    drop(coordinator);
    drop(raft_process);
    let _ = fs::remove_dir_all(&dir);
}

/// `GET /raft/group/{shard_id}/status` on a Multi-Raft listener. Returns `None` while the replica
/// is unreachable, starting or not serving the group, so a stopped replica can be polled safely.
fn raft_group_status(raft_addr: &str, shard_id: u32) -> Option<json::JsonValue> {
    let mut stream = TcpStream::connect(raft_addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let req = format!(
        "GET /raft/group/{shard_id}/status HTTP/1.1\r\nHost: {raft_addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).ok()?;
    let (head, body) = resp.split_once("\r\n\r\n")?;
    if head.split_whitespace().nth(1) != Some("200") {
        return None;
    }
    json::parse(body).ok()
}

/// Numbers `N` of the `{prefix}_N` spans (written by `ingest_spans_range`) that `addr` returns for
/// `SELECT name FROM spans`. Fails if any span is returned twice.
fn span_numbers(addr: &str, prefix: &str) -> BTreeSet<u64> {
    let (st, body) = http_request(
        addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT name FROM spans"}"#,
    );
    assert_eq!(st, 200, "span query on {addr} failed: {body}");
    let v = json::parse(&body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let rows = v
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("missing rows in {body}"));
    let numbers: BTreeSet<u64> = rows
        .iter()
        .map(|row| {
            row.get("name")
                .or_else(|| row.as_array().and_then(|cells| cells.first()))
                .and_then(|name| name.as_str())
                .and_then(|name| name.strip_prefix(prefix))
                .and_then(|rest| rest.strip_prefix('_'))
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("unexpected span row {row:?} from {addr}"))
        })
        .collect();
    assert_eq!(
        numbers.len(),
        rows.len(),
        "duplicate spans from {addr}: {body}"
    );
    numbers
}

/// One Multi-Raft shard group of three `trajectdb serve` replicas on loopback. No peer token is
/// configured (loopback binds allow that), so the status probe needs no credentials. Node IDs,
/// ports and data directories stay fixed; a stopped replica keeps its slot as `None`.
struct MultiRaftGroup {
    shard_id: u32,
    http: Vec<String>,
    raft: Vec<String>,
    replicas: Vec<Option<ChildGuard>>,
}

impl MultiRaftGroup {
    fn start(bin: &str, dir: &Path, shard_id: u32) -> Self {
        let http: Vec<String> = (0..3)
            .map(|_| format!("127.0.0.1:{}", free_port()))
            .collect();
        let raft: Vec<String> = (0..3)
            .map(|_| format!("127.0.0.1:{}", free_port()))
            .collect();
        let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
        let replicas: Vec<Option<ChildGuard>> = (0..3)
            .map(|i| {
                let data = dir.join(format!("mr_s{shard_id}_n{}", i + 1));
                Some(ChildGuard(
                    Command::new(bin)
                        .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
                        .args([
                            "serve",
                            "--data",
                            data.to_str().unwrap(),
                            "--bind",
                            &http[i],
                            "--multi-raft-shard-id",
                            &shard_id.to_string(),
                            "--multi-raft-node-id",
                            &(i + 1).to_string(),
                            "--multi-raft-bind",
                            &raft[i],
                            "--multi-raft-peers",
                            &peers,
                            "--multi-raft-heartbeat-ms",
                            "50",
                            "--multi-raft-election-timeout-ms",
                            "500",
                            "--workers",
                            "4",
                            "--drain-secs",
                            "0",
                            "--scrub-interval-secs",
                            "0",
                        ])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                        .expect("spawn multi-raft replica"),
                ))
            })
            .collect();
        for addr in &http {
            wait_ready(addr, "/health", Duration::from_secs(15));
        }
        let group = Self {
            shard_id,
            http,
            raft,
            replicas,
        };
        group.wait_for_leader("initial leader");
        group
    }

    /// `node_id@http://host:port|raft_host:port` for replica `i`.
    fn replica_spec(&self, i: usize) -> String {
        format!("{}@http://{}|{}", i + 1, self.http[i], self.raft[i])
    }

    fn running(&self) -> Vec<usize> {
        self.replicas
            .iter()
            .enumerate()
            .filter_map(|(i, replica)| replica.is_some().then_some(i))
            .collect()
    }

    /// Kill replica `i` (SIGKILL through `ChildGuard`).
    fn stop(&mut self, i: usize) {
        self.replicas[i] = None;
    }

    /// The running replica that reports itself `LEADER` in the highest term.
    fn leader(&self) -> Option<usize> {
        self.running()
            .into_iter()
            .filter_map(|i| {
                let status = raft_group_status(&self.raft[i], self.shard_id)?;
                let leads = status
                    .get("role")
                    .and_then(|r| r.as_str())
                    .is_some_and(|r| r.eq_ignore_ascii_case("LEADER"));
                let term = status.get("current_term").and_then(|t| t.as_u64())?;
                leads.then_some((term, i))
            })
            .max()
            .map(|(_, i)| i)
    }

    fn wait_for_leader(&self, label: &str) -> usize {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(i) = self.leader() {
                return i;
            }
            assert!(
                Instant::now() < deadline,
                "shard {}: timed out waiting for {label}",
                self.shard_id
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait until every running replica has applied the highest commit index any of them reports.
    fn synchronize(&self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut high: Option<u64> = None;
        loop {
            let progress: Option<Vec<(u64, u64)>> = self
                .running()
                .into_iter()
                .map(|i| {
                    let status = raft_group_status(&self.raft[i], self.shard_id)?;
                    let commit = status.get("commit_index").and_then(|v| v.as_u64())?;
                    let applied = status.get("last_applied").and_then(|v| v.as_u64())?;
                    Some((commit, applied))
                })
                .collect();
            if let Some(progress) = progress {
                let target = *high.get_or_insert_with(|| {
                    progress
                        .iter()
                        .map(|&(commit, _)| commit)
                        .max()
                        .unwrap_or(0)
                });
                if progress.iter().all(|&(_, applied)| applied >= target) {
                    return;
                }
            }
            assert!(
                Instant::now() < deadline,
                "shard {}: replicas did not apply index {high:?}",
                self.shard_id
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// TRA-66 acceptance 4 with a replicated target: rebalance onto a new three-replica Multi-Raft
/// group, then stop that group's leader. The leader is registered first, so stopping it also
/// removes the coordinator's first candidate replica. Every target replica must hold the same
/// moved spans, the coordinator must keep reading every span exactly once after the leader stops,
/// and new writes routed to the new shard must commit on the re-elected group.
#[test]
fn test_tra66_9_new_multi_raft_group_serves_reads_and_writes_after_target_leader_loss() {
    const PREFIX: &str = "tra66_mr_leader_loss";
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("mr_target_leader_loss");

    let source = MultiRaftGroup::start(bin, &dir, 0);
    let mut target = MultiRaftGroup::start(bin, &dir, 1);

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let source_replicas: Vec<String> = (0..3).map(|i| source.replica_spec(i)).collect();
    let mr_spec = format!("0={}", source_replicas.join("+"));
    let mut coord = ChildGuard(
        Command::new(bin)
            .env_remove("TRAJECTDB_STATE_DIR")
            .env_remove("TRAJECTDB_REBALANCE_REQUIRE_STATE_DIR")
            .env_remove("TRAJECTDB_RAFT_PEER_TOKEN")
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &mr_spec,
                "--state-dir",
                dir.join("coord_state").to_str().unwrap(),
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn multi-raft coordinator"),
    );
    wait_ready(&coord_addr, "/readyz", Duration::from_secs(15));
    assert_own_coordinator(&mut coord, &coord_addr, &source.http);

    ingest_spans_range(&coord_addr, 1, 96, PREFIX);
    source.synchronize();
    let initial: BTreeSet<u64> = (1..=96).collect();
    assert_eq!(span_numbers(&coord_addr, PREFIX), initial);

    // Register the current leader first so stopping it also removes the first candidate.
    let leader = target.wait_for_leader("target leader before rebalance");
    let order: Vec<usize> = std::iter::once(leader)
        .chain((0..3).filter(|&i| i != leader))
        .collect();
    let endpoints: Vec<String> = order
        .iter()
        .map(|&i| format!("\"http://{}\"", target.http[i]))
        .collect();
    let replicas: Vec<String> = order
        .iter()
        .map(|&i| format!("\"{}\"", target.replica_spec(i)))
        .collect();
    let rebal_body = format!(
        r#"{{"shard_id":1,"endpoints":[{}],"multi_raft_replicas":[{}]}}"#,
        endpoints.join(","),
        replicas.join(",")
    );
    let (st, body) = http_request(&coord_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
    assert_eq!(
        st, 200,
        "rebalance onto a three-replica Multi-Raft group failed: {body}"
    );
    assert!(
        body.contains("\"phase\":\"COMMITTED\""),
        "expected COMMITTED: {body}"
    );

    source.synchronize();
    target.synchronize();
    let moved = span_numbers(&target.http[leader], PREFIX);
    assert!(
        !moved.is_empty() && moved.is_subset(&initial) && moved.len() < initial.len(),
        "shard 1 must hold some but not all spans after the rebalance: {moved:?}"
    );
    for addr in &target.http {
        assert_eq!(
            span_numbers(addr, PREFIX),
            moved,
            "target replica {addr} diverged after the backfill"
        );
    }
    assert_eq!(span_numbers(&coord_addr, PREFIX), initial);

    target.stop(leader);
    target.wait_for_leader("target re-election after leader loss");
    assert_eq!(
        span_numbers(&coord_addr, PREFIX),
        initial,
        "coordinator lost or duplicated spans after the target leader stopped"
    );

    // New writes routed to shard 1 must commit on the re-elected group.
    ingest_spans_range(&coord_addr, 97, 96, PREFIX);
    source.synchronize();
    target.synchronize();
    let all: BTreeSet<u64> = (1..=192).collect();
    assert_eq!(
        span_numbers(&coord_addr, PREFIX),
        all,
        "coordinator must read every span written before and after the target leader stopped"
    );
    let surviving: Vec<BTreeSet<u64>> = target
        .running()
        .into_iter()
        .map(|i| span_numbers(&target.http[i], PREFIX))
        .collect();
    assert_eq!(surviving.len(), 2);
    assert_eq!(surviving[0], surviving[1], "surviving target replicas diverged");
    assert!(
        moved.is_subset(&surviving[0]) && surviving[0].len() > moved.len(),
        "shard 1 must keep its {} moved spans and accept new ones: {:?}",
        moved.len(),
        surviving[0]
    );

    drop(coord);
    drop(target);
    drop(source);
    let _ = fs::remove_dir_all(&dir);
}

/// A self-signed CA (`ca == None`) or a leaf it signs, valid for `localhost` and `127.0.0.1`.
fn make_tls_identity(
    cn: &str,
    ca: Option<(&rcgen::Certificate, &KeyPair)>,
) -> (rcgen::Certificate, KeyPair) {
    let mut params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    let key = KeyPair::generate().unwrap();
    let cert = match ca {
        Some((ca_cert, ca_key)) => params.signed_by(&key, ca_cert, ca_key).unwrap(),
        None => {
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.self_signed(&key).unwrap()
        }
    };
    (cert, key)
}

/// `GET path` over TLS. A refused handshake or a connection closed without a reply returns
/// `Err` or status 0.
fn tls_get(addr: &str, tls: &TlsClientConfig, path: &str) -> Result<(u16, String), String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    let mut s = tls
        .connect_with_deadline("localhost", tcp, Instant::now() + Duration::from_secs(5))
        .map_err(|e| format!("tls: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    s.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

/// TRA-66: test 1 with a mutual-TLS Raft control plane. With TLS on, the `raft` node serves
/// `/topology` and `POST /propose` only on its `--topology-bind` listener, which requires a
/// client certificate signed by `--tls-client-ca`. Both coordinators reach it with `--raft-ca`,
/// `--raft-client-cert` and `--raft-client-key`. The rebalance commits its metadata and
/// `RegisterShard` through that mTLS `/propose`, the sibling converges through mTLS `/topology`,
/// both survive a restart with exact counts, and a client without a certificate is not served.
#[test]
fn test_tra66_10_external_raft_mtls_propose_commits_and_siblings_converge() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("ext_raft_mtls");

    let (ca_cert, ca_key) = make_tls_identity("TRA66 Raft CA", None);
    let (srv_cert, srv_key) = make_tls_identity("raft-1", Some((&ca_cert, &ca_key)));
    let (coord_cert, coord_key) = make_tls_identity("coordinator", Some((&ca_cert, &ca_key)));
    let write_pem = |name: &str, pem: String| -> String {
        let p = dir.join(name);
        fs::write(&p, pem).unwrap();
        p.to_str().unwrap().to_string()
    };
    let ca_p = write_pem("ca.crt", ca_cert.pem());
    let srv_cert_p = write_pem("raft.crt", srv_cert.pem());
    let srv_key_p = write_pem("raft.key", srv_key.serialize_pem());
    let coord_cert_p = write_pem("coord.crt", coord_cert.pem());
    let coord_key_p = write_pem("coord.key", coord_key.serialize_pem());

    let raft_rpc_addr = format!("127.0.0.1:{}", free_port());
    let raft_health_addr = format!("127.0.0.1:{}", free_port());
    let raft_topo_addr = format!("127.0.0.1:{}", free_port());
    let _raft = ChildGuard(
        Command::new(bin)
            .args([
                "raft",
                "--id",
                "1",
                "--bind",
                &raft_rpc_addr,
                "--health-bind",
                &raft_health_addr,
                "--topology-bind",
                &raft_topo_addr,
                "--data",
                dir.join("raft1").to_str().unwrap(),
                "--tls-cert",
                &srv_cert_p,
                "--tls-key",
                &srv_key_p,
                "--tls-client-ca",
                &ca_p,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mTLS raft"),
    );
    wait_ready(&raft_health_addr, "/readyz", Duration::from_secs(15));

    let ca_pem = ca_cert.pem().into_bytes();
    let tls_no_cert = TlsClientConfig::from_pem_bytes(&ca_pem, None).unwrap();
    let tls_coord = TlsClientConfig::from_pem_bytes(
        &ca_pem,
        Some((coord_cert.pem().as_bytes(), coord_key.serialize_pem().as_bytes())),
    )
    .unwrap();
    // Positive control: the listener serves a client with a certificate.
    let (st, body) = tls_get(&raft_topo_addr, &tls_coord, "/topology").expect("mTLS /topology");
    assert_eq!(st, 200, "mTLS GET /topology with a client certificate: {body}");
    let no_cert = tls_get(&raft_topo_addr, &tls_no_cert, "/topology");
    assert!(
        !matches!(no_cert, Ok((200, _))),
        "the TLS control listener must not serve a client without a certificate: {no_cert:?}"
    );

    let mut shard_guards = Vec::new();
    let mut shard_urls = Vec::new();
    for s in 0..4 {
        let addr = format!("127.0.0.1:{}", free_port());
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_urls.push(format!("http://{addr}"));
    }

    let initial_shards_arg = format!("{},{},{}", shard_urls[0], shard_urls[1], shard_urls[2]);
    let raft_ep_url = format!("https://{raft_topo_addr}");
    let coord_a_addr = format!("127.0.0.1:{}", free_port());
    let spawn_coord = |bind: &str| {
        let mut g = ChildGuard(
            Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    bind,
                    "--shards",
                    &initial_shards_arg,
                    "--raft-endpoints",
                    &raft_ep_url,
                    "--raft-ca",
                    &ca_p,
                    "--raft-client-cert",
                    &coord_cert_p,
                    "--raft-client-key",
                    &coord_key_p,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn mTLS coordinator"),
        );
        wait_ready(bind, "/health", Duration::from_secs(15));
        assert_own_coordinator(&mut g, bind, &shard_urls);
        g
    };
    let coord_a = spawn_coord(&coord_a_addr);
    // Pick B's port only now, so it stays free for as short a time as possible.
    let coord_b_addr = format!("127.0.0.1:{}", free_port());
    let coord_b = spawn_coord(&coord_b_addr);

    ingest_n_spans(&coord_a_addr, 50, "tra66_mtls");
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    let rebal_body = format!(r#"{{"shard_id":3,"endpoints":["{}"]}}"#, shard_urls[3]);
    let (st, body) = http_request(
        &coord_a_addr,
        "POST",
        "/api/v1/cluster/rebalance",
        &rebal_body,
    );
    assert_eq!(
        st, 200,
        "TRA-66 rebalance through an mTLS Raft /propose failed with HTTP {st}: {body}"
    );
    assert!(
        body.to_ascii_lowercase().contains("\"committed\""),
        "expected committed rebalance response, got: {body}"
    );

    // The new shard is in the Raft catalog, read back over mTLS.
    let (st, topo) = tls_get(&raft_topo_addr, &tls_coord, "/topology").expect("mTLS /topology");
    assert_eq!(st, 200, "mTLS GET /topology after the rebalance: {topo}");
    let topo_doc = json::parse(&topo).unwrap_or_else(|e| panic!("invalid JSON ({e}): {topo}"));
    assert!(
        topo_doc
            .get("shards")
            .and_then(|s| s.as_object())
            .is_some_and(|m| m.contains_key("3")),
        "RegisterShard for shard 3 must be committed through mTLS /propose: {topo}"
    );

    // Sibling coordinator B converges through mTLS /topology.
    let conv_deadline = Instant::now() + Duration::from_secs(8);
    while !topology_has_shard(&coord_b_addr, 3) {
        assert!(
            Instant::now() < conv_deadline,
            "coordinator B did not converge to include shard 3 over mTLS"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    // Restart both coordinators with identical flags.
    drop(coord_a);
    drop(coord_b);
    std::thread::sleep(Duration::from_millis(150));
    let _coord_a2 = spawn_coord(&coord_a_addr);
    let _coord_b2 = spawn_coord(&coord_b_addr);
    let restart_deadline = Instant::now() + Duration::from_secs(8);
    while !topology_has_shard(&coord_a_addr, 3) || !topology_has_shard(&coord_b_addr, 3) {
        assert!(
            Instant::now() < restart_deadline,
            "restarted coordinators did not restore shard 3 from the mTLS Raft control plane"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(query_span_count(&coord_a_addr), 50);
    assert_eq!(query_span_count(&coord_b_addr), 50);

    drop(_coord_a2);
    drop(_coord_b2);
    drop(shard_guards);
    drop(_raft);
    let _ = fs::remove_dir_all(&dir);
}

/// External Raft (`--raft-endpoints`) consecutive rebalances (`prune_source: false` for shard 3,
/// then `prune_source: true` for shard 4) with concurrent span-batch writes through sibling
/// coordinator B and live `COUNT(*)` checks on coordinator A, followed by restarting both
/// stateless coordinators:
/// - Both rebalances must return HTTP 200 `COMMITTED` (never 503 while PRUNING).
/// - Coordinator A's `COUNT(*)` must never dip below acknowledged writes during either rebalance.
/// - After restarting both coordinators with identical flags (no `--state-dir`), both must list
///   shards 0..=4 and report exact `COUNT(*)` with zero duplicates from shard 3's unpruned sources.
#[test]
fn test_external_raft_two_rebalances_with_concurrent_sibling_writes_and_restart() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("ext_raft_two_rebal_concurrent");

    let raft_rpc_addr = format!("127.0.0.1:{}", free_port());
    let raft_http_addr = format!("127.0.0.1:{}", free_port());
    let _raft = ChildGuard(
        Command::new(bin)
            .args([
                "raft",
                "--id",
                "1",
                "--bind",
                &raft_rpc_addr,
                "--health-bind",
                &raft_http_addr,
                "--data",
                dir.join("raft1").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn raft"),
    );
    wait_ready(&raft_http_addr, "/readyz", Duration::from_secs(15));

    let mut shard_guards = Vec::new();
    let mut shard_urls = Vec::new();
    for s in 0..5 {
        let addr = format!("127.0.0.1:{}", free_port());
        shard_guards.push(ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    &addr,
                    "--data",
                    dir.join(format!("shard_{s}")).to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn shard"),
        ));
        wait_ready(&addr, "/health", Duration::from_secs(15));
        shard_urls.push(format!("http://{addr}"));
    }

    let initial_shards_arg = format!("{},{},{}", shard_urls[0], shard_urls[1], shard_urls[2]);
    let raft_ep_url = format!("http://{raft_http_addr}");
    let spawn_coord = |bind: &str| {
        let mut g = ChildGuard(
            Command::new(bin)
                .args([
                    "coordinator",
                    "--bind",
                    bind,
                    "--shards",
                    &initial_shards_arg,
                    "--raft-endpoints",
                    &raft_ep_url,
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn coordinator"),
        );
        wait_ready(bind, "/health", Duration::from_secs(15));
        assert_own_coordinator(&mut g, bind, &shard_urls);
        g
    };

    let coord_a_addr = format!("127.0.0.1:{}", free_port());
    let coord_a = spawn_coord(&coord_a_addr);
    let coord_b_addr = format!("127.0.0.1:{}", free_port());
    let coord_b = spawn_coord(&coord_b_addr);

    // Seed initial rows before the first rebalance.
    ingest_n_spans(&coord_a_addr, 60, "seed_two_rebal");
    assert_eq!(query_span_count(&coord_a_addr), 60);
    assert_eq!(query_span_count(&coord_b_addr), 60);

    let acked = Arc::new(AtomicU64::new(60));
    let next_batch = Arc::new(AtomicU64::new(0));
    let run_rebalance_with_sibling_writer =
        |shard_id: u32, endpoint: &str, prune_source: bool| {
            let stop = Arc::new(AtomicBool::new(false));
            let stop_w = stop.clone();
            let acked_w = acked.clone();
            let next_b = next_batch.clone();
            let b_addr = coord_b_addr.clone();
            let writer = std::thread::spawn(move || -> Vec<String> {
                let mut errs = Vec::new();
                while !stop_w.load(Ordering::Acquire) {
                    let seq = next_b.fetch_add(1, Ordering::Relaxed);
                    let mut spans = String::from(r#"{"spans":["#);
                    for i in 0..5u64 {
                        if i > 0 {
                            spans.push(',');
                        }
                        let idx = seq * 5 + i + 1;
                        let tid = format!("{:032x}", idx + 0xaa00_0000);
                        let sid = format!("{:016x}", idx + 0xbb00_0000);
                        spans.push_str(&format!(
                            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"sib_b_{seq}_{i}","kind":"llm","start_ns":1700000000000000000,"end_ns":1700000001000000000}}"#
                        ));
                    }
                    spans.push_str("]}");
                    let (st, body) = http_request(&b_addr, "POST", "/api/v1/spans/batch", &spans);
                    if (200..300).contains(&st) {
                        acked_w.fetch_add(5, Ordering::Release);
                    } else {
                        errs.push(format!("batch {seq} HTTP {st}: {body}"));
                    }
                    std::thread::sleep(Duration::from_millis(30));
                }
                errs
            });

            let stop_r = stop.clone();
            let acked_r = acked.clone();
            let a_addr = coord_a_addr.clone();
            let reader = std::thread::spawn(move || -> Vec<String> {
                let mut violations = Vec::new();
                while !stop_r.load(Ordering::Acquire) {
                    let lower = acked_r.load(Ordering::Acquire);
                    let got = query_span_count(&a_addr);
                    if got < lower {
                        violations.push(format!(
                            "shard {shard_id} rebalance undercount on coordinator A: count={got} < acked={lower}"
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
                violations
            });

            let rebal_body = format!(
                r#"{{"shard_id":{shard_id},"endpoints":["{endpoint}"],"prune_source":{prune_source}}}"#
            );
            let (st, body) =
                http_request(&coord_a_addr, "POST", "/api/v1/cluster/rebalance", &rebal_body);
            stop.store(true, Ordering::Release);
            let write_errs = writer.join().expect("writer thread");
            let read_violations = reader.join().expect("reader thread");

            assert_eq!(
                st, 200,
                "rebalance shard {shard_id} (prune_source={prune_source}) must commit with HTTP 200, got {st}: {body}"
            );
            assert!(
                body.to_ascii_lowercase().contains("\"committed\""),
                "rebalance shard {shard_id} expected committed status, got: {body}"
            );
            assert!(
                write_errs.is_empty(),
                "concurrent sibling writes through coordinator B failed during shard {shard_id} rebalance: {write_errs:?}"
            );
            assert!(
                read_violations.is_empty(),
                "coordinator A undercounted during shard {shard_id} rebalance: {read_violations:?}"
            );
        };

    // Rebalance 1: add shard 3 with prune_source: false.
    run_rebalance_with_sibling_writer(3, &shard_urls[3], false);
    let conv3 = Instant::now() + Duration::from_secs(10);
    while !topology_has_shard(&coord_b_addr, 3) {
        assert!(Instant::now() < conv3, "coordinator B did not converge on shard 3");
        std::thread::sleep(Duration::from_millis(50));
    }
    let truth_after_r3 = acked.load(Ordering::Acquire);
    assert_eq!(query_span_count(&coord_a_addr), truth_after_r3);
    assert_eq!(query_span_count(&coord_b_addr), truth_after_r3);

    // Rebalance 2: add shard 4 with prune_source: true (overwrites `rebalance.pruning`).
    run_rebalance_with_sibling_writer(4, &shard_urls[4], true);
    let conv4 = Instant::now() + Duration::from_secs(10);
    while !topology_has_shard(&coord_b_addr, 4) {
        assert!(Instant::now() < conv4, "coordinator B did not converge on shard 4");
        std::thread::sleep(Duration::from_millis(50));
    }
    let truth_after_r4 = acked.load(Ordering::Acquire);
    assert_eq!(query_span_count(&coord_a_addr), truth_after_r4);
    assert_eq!(query_span_count(&coord_b_addr), truth_after_r4);

    // Restart both stateless coordinators with identical flags (no `--state-dir`).
    drop(coord_a);
    drop(coord_b);
    std::thread::sleep(Duration::from_millis(150));
    let _coord_a2 = spawn_coord(&coord_a_addr);
    let _coord_b2 = spawn_coord(&coord_b_addr);

    let restart_deadline = Instant::now() + Duration::from_secs(10);
    while !topology_has_shard(&coord_a_addr, 3)
        || !topology_has_shard(&coord_a_addr, 4)
        || !topology_has_shard(&coord_b_addr, 3)
        || !topology_has_shard(&coord_b_addr, 4)
    {
        assert!(
            Instant::now() < restart_deadline,
            "restarted coordinators did not restore shards 3 and 4 from Raft"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        query_span_count(&coord_a_addr),
        truth_after_r4,
        "restarted coordinator A must not expose duplicate rows from shard 3's unpruned sources"
    );
    assert_eq!(
        query_span_count(&coord_b_addr),
        truth_after_r4,
        "restarted coordinator B must not expose duplicate rows from shard 3's unpruned sources"
    );

    // Further writes after restart stay exact on both pods (disjoint IDs from seed and writer).
    let mut post_spans = String::from(r#"{"spans":["#);
    for i in 1..=10u64 {
        if i > 1 {
            post_spans.push(',');
        }
        let tid = format!("{:032x}", i + 0xcc00_0000);
        let sid = format!("{:016x}", i + 0xdd00_0000);
        post_spans.push_str(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"post_restart_two_rebal_{i}","kind":"llm"}}"#
        ));
    }
    post_spans.push_str("]}");
    let (st, body) = http_request(&coord_b_addr, "POST", "/api/v1/spans/batch", &post_spans);
    assert!(
        (200..300).contains(&st),
        "post-restart ingest on coordinator B failed (HTTP {st}): {body}"
    );
    assert_eq!(query_span_count(&coord_a_addr), truth_after_r4 + 10);
    assert_eq!(query_span_count(&coord_b_addr), truth_after_r4 + 10);

    drop(_coord_a2);
    drop(_coord_b2);
    drop(shard_guards);
    drop(_raft);
    let _ = fs::remove_dir_all(&dir);
}
