//! TRA-39 Regression Test: Shipped `trajectdb` binary with default cache settings and two
//! coordinator processes (`A` and `B`) over the same shard.
//! Runs 1000 loops of: query `B` with identical cacheable SELECT, write via `A`, wait for 2xx,
//! query `B` again -> ZERO `B` results may omit an acked write.
//!
//! Uses only CLI flags and HTTP endpoints present on the pre-fix baseline so it compiles and proves
//! failure there and passes after the TRA-39 fix.
//!
//! Two more tests pin the opt-in rules of the process-local cache:
//! - `TRAJECTDB_COORD_QUERY_CACHE=1` with no cache flag turns it on, and `--no-coord-query-cache`
//!   overrides the env var.
//! - With a Multi-Raft router (`--multi-raft-shards`) the cache is never used, even when opted in.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use trajectdb::codec::json;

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
        "trajectdb_tra39_{}_{}_{}",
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
        .set_read_timeout(Some(Duration::from_secs(10)))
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

fn wait_ready(addr: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(mut s) = TcpStream::connect(addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = String::new();
                if s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                    return;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {addr} /health");
}

fn parse_count_from_query_resp(body: &str) -> u64 {
    let v = json::parse(body).unwrap_or_else(|e| panic!("invalid JSON ({e}): {body}"));
    let rows = v
        .get("rows")
        .and_then(|r| r.as_array())
        .unwrap_or_else(|| panic!("missing rows in query resp: {body}"));
    let first_row = rows
        .first()
        .unwrap_or_else(|| panic!("missing first row in query resp: {body}"));
    first_row
        .get("c")
        .or_else(|| first_row.as_array().and_then(|a| a.first()))
        .and_then(|c| c.as_u64())
        .unwrap_or_else(|| panic!("missing integer count in query resp: {body}"))
}

#[test]
fn test_tra39_two_coordinators_default_settings_1000_read_after_write_loops() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("two_coords");

    let shard_port = free_port();
    let coord_a_port = free_port();
    let coord_b_port = free_port();
    let shard_addr = format!("127.0.0.1:{shard_port}");
    let coord_a_addr = format!("127.0.0.1:{coord_a_port}");
    let coord_b_addr = format!("127.0.0.1:{coord_b_port}");

    let _shard = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--bind",
                &shard_addr,
                "--data",
                dir.join("shard0").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard"),
    );
    wait_ready(&shard_addr, Duration::from_secs(15));

    let shard_url = format!("http://{shard_addr}");
    let _coord_a = ChildGuard(
        Command::new(bin)
            .args(["coordinator", "--bind", &coord_a_addr, "--shards", &shard_url])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator A"),
    );
    let _coord_b = ChildGuard(
        Command::new(bin)
            .args(["coordinator", "--bind", &coord_b_addr, "--shards", &shard_url])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator B"),
    );
    wait_ready(&coord_a_addr, Duration::from_secs(15));
    wait_ready(&coord_b_addr, Duration::from_secs(15));

    let query_body = r#"{"sql":"SELECT count() AS c FROM spans"}"#;

    // Warm B twice before loop 0 (exact repro step 2)
    let (st0, b0) = http_request(&coord_b_addr, "POST", "/api/v1/query", query_body);
    assert_eq!(st0, 200, "initial query on B failed: {b0}");
    assert_eq!(parse_count_from_query_resp(&b0), 0);
    let (st0b, b0b) = http_request(&coord_b_addr, "POST", "/api/v1/query", query_body);
    assert_eq!(st0b, 200, "second warm query on B failed: {b0b}");
    assert_eq!(parse_count_from_query_resp(&b0b), 0);

    // 1000 loops: query B -> write via A -> wait for 2xx -> query B again!
    for i in 1..=1000u64 {
        let (st_pre, body_pre) = http_request(&coord_b_addr, "POST", "/api/v1/query", query_body);
        assert_eq!(st_pre, 200, "loop {i} pre-write query B failed: {body_pre}");
        assert_eq!(
            parse_count_from_query_resp(&body_pre),
            i - 1,
            "loop {i} pre-write count mismatch on B"
        );

        let tid = format!("{:032x}", i);
        let sid = format!("{:016x}", i);
        let ingest_body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"tra39_span_{i}","kind":"llm"}}]}}"#
        );
        let (st_w, body_w) =
            http_request(&coord_a_addr, "POST", "/api/v1/spans/batch", &ingest_body);
        assert!(
            (200..300).contains(&st_w),
            "loop {i} write via A failed with HTTP {st_w}: {body_w}"
        );

        let (st_post, body_post) =
            http_request(&coord_b_addr, "POST", "/api/v1/query", query_body);
        assert_eq!(st_post, 200, "loop {i} post-write query B failed: {body_post}");
        let got_b = parse_count_from_query_resp(&body_post);
        assert_eq!(
            got_b, i,
            "TRA-39 violation at loop {i}: coordinator B returned stale count {got_b} after coordinator A acked write #{i}!"
        );
    }

    // Positive control: coordinator A also reports 1000
    let (st_a, body_a) = http_request(&coord_a_addr, "POST", "/api/v1/query", query_body);
    assert_eq!(st_a, 200);
    assert_eq!(parse_count_from_query_resp(&body_a), 1000);

    drop(_coord_b);
    drop(_coord_a);
    drop(_shard);
    let _ = fs::remove_dir_all(&dir);
}

const COORD_CACHE_HITS_METRIC: &str = "trajectdb_coordinator_query_cache_hits_total";

/// `GET /metrics` on `addr` and return the coordinator query cache hit counter. Panics when the
/// counter is missing, so a renamed metric can never read as 0 hits.
fn coord_cache_hits(addr: &str) -> u64 {
    let (st, body) = http_request(addr, "GET", "/metrics", "");
    assert_eq!(st, 200, "GET /metrics on {addr} failed: {body}");
    let prefix = format!("{COORD_CACHE_HITS_METRIC} ");
    let raw = body
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("missing metric {COORD_CACHE_HITS_METRIC} on {addr}:\n{body}"));
    raw.trim()
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("bad {COORD_CACHE_HITS_METRIC} value '{raw}' on {addr}: {e}"))
}

/// Send the same cacheable SELECT twice with byte-identical bodies (the body is part of the cache
/// key) and return both counts. Both requests must succeed.
fn repeat_count_query(addr: &str) -> (u64, u64) {
    let body = r#"{"sql":"SELECT count() AS c FROM spans"}"#;
    let (s1, b1) = http_request(addr, "POST", "/api/v1/query", body);
    assert_eq!(s1, 200, "first SELECT on {addr} failed: {b1}");
    let (s2, b2) = http_request(addr, "POST", "/api/v1/query", body);
    assert_eq!(s2, 200, "second SELECT on {addr} failed: {b2}");
    (
        parse_count_from_query_resp(&b1),
        parse_count_from_query_resp(&b2),
    )
}

/// Spawn `trajectdb coordinator --bind <addr> <args>` and wait for `/health`.
/// `TRAJECTDB_COORD_QUERY_CACHE` is removed from the inherited environment and set only to
/// `cache_env`, so an ambient value can never decide the outcome.
fn spawn_coordinator(bin: &str, addr: &str, args: &[&str], cache_env: Option<&str>) -> ChildGuard {
    let mut cmd = Command::new(bin);
    cmd.env_remove("TRAJECTDB_COORD_QUERY_CACHE")
        .env_remove("TRAJECTDB_STATE_DIR");
    if let Some(v) = cache_env {
        cmd.env("TRAJECTDB_COORD_QUERY_CACHE", v);
    }
    cmd.args(["coordinator", "--bind", addr]).args(args);
    let guard = ChildGuard(
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn coordinator"),
    );
    wait_ready(addr, Duration::from_secs(15));
    guard
}

/// TRA-39: `TRAJECTDB_COORD_QUERY_CACHE=1` with no cache flag turns the process-local
/// coordinator cache on, so a repeated cacheable SELECT is served from it (hits +1).
/// `--no-coord-query-cache` overrides the env var, and a coordinator with neither stays at 0 hits.
#[test]
fn test_tra39_env_var_opts_coordinator_cache_in_without_flag() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("env_opt_in");
    let shard_addr = format!("127.0.0.1:{}", free_port());
    let _shard = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--bind",
                &shard_addr,
                "--data",
                dir.join("shard0").to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn shard"),
    );
    wait_ready(&shard_addr, Duration::from_secs(15));
    let shard_url = format!("http://{shard_addr}");

    // (case, TRAJECTDB_COORD_QUERY_CACHE value, extra flag, expected hits from the repeat)
    let cases = [
        ("env_on_no_flag", Some("1"), None, 1u64),
        ("env_on_flag_off", Some("1"), Some("--no-coord-query-cache"), 0),
        ("no_env_no_flag", None, None, 0),
    ];
    for (case, cache_env, extra_flag, want_hits) in cases {
        let addr = format!("127.0.0.1:{}", free_port());
        let state_dir = dir.join(format!("coord_state_{case}"));
        let mut args = vec![
            "--shards",
            shard_url.as_str(),
            "--state-dir",
            state_dir.to_str().unwrap(),
        ];
        if let Some(flag) = extra_flag {
            args.push(flag);
        }
        let coord = spawn_coordinator(bin, &addr, &args, cache_env);
        let before = coord_cache_hits(&addr);
        assert_eq!(
            repeat_count_query(&addr),
            (0, 0),
            "{case}: the empty shard must count 0 spans"
        );
        let hits = coord_cache_hits(&addr) - before;
        assert_eq!(
            hits, want_hits,
            "TRA-39 {case}: a repeated cacheable SELECT must add {want_hits} coordinator cache hit(s), got {hits}"
        );
        drop(coord);
    }

    drop(_shard);
    let _ = fs::remove_dir_all(&dir);
}

/// True once the one-node Multi-Raft group on `raft_addr` reports a leader for shard 0.
fn shard0_has_leader(raft_addr: &str) -> bool {
    let Ok(mut stream) = TcpStream::connect(raft_addr) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let req = format!(
        "GET /raft/group/0/status HTTP/1.1\r\nHost: {raft_addr}\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut resp = String::new();
    if stream.read_to_string(&mut resp).is_err() || !resp.contains(" 200 ") {
        return false;
    }
    resp.split_once("\r\n\r\n")
        .and_then(|(_, body)| json::parse(body).ok())
        .and_then(|v| {
            v.get("role")
                .and_then(|r| r.as_str())
                .map(|s| s.eq_ignore_ascii_case("LEADER"))
        })
        .unwrap_or(false)
}

/// TRA-39: a coordinator with a Multi-Raft router (`--multi-raft-shards`) never serves a SELECT
/// from its process-local cache, even with the cache opted in by flag and env var
/// (`multi_raft_router.is_none()` in the cacheable check). Control: a plain `--shards`
/// coordinator over the same shard HTTP endpoint with the same opt-in serves the identical
/// SELECT from the cache, so the SELECT itself is cacheable and the 0 comes from the bypass.
#[test]
fn test_tra39_multi_raft_router_bypasses_opted_in_cache() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let dir = make_temp_dir("multi_raft_bypass");
    let shard_http = format!("127.0.0.1:{}", free_port());
    let shard_raft = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={shard_raft}");

    // One-node Multi-Raft group for shard 0 (the fixture of tra66 test 5).
    let _shard = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--data",
                dir.join("mr_s0").to_str().unwrap(),
                "--bind",
                &shard_http,
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "1",
                "--multi-raft-bind",
                &shard_raft,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "150",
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
    wait_ready(&shard_http, Duration::from_secs(15));
    let deadline = Instant::now() + Duration::from_secs(15);
    while !shard0_has_leader(&shard_raft) {
        assert!(
            Instant::now() < deadline,
            "one-node Multi-Raft group on {shard_raft} elected no leader"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // 1. Multi-Raft coordinator, cache opted in by flag AND env var: 0 hits.
    let mr_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{shard_http}|{shard_raft}");
    let mr_state = dir.join("coord_state_mr");
    let mr_coord = spawn_coordinator(
        bin,
        &mr_addr,
        &[
            "--multi-raft-shards",
            mr_spec.as_str(),
            "--coord-query-cache",
            "--state-dir",
            mr_state.to_str().unwrap(),
        ],
        Some("1"),
    );
    let before = coord_cache_hits(&mr_addr);
    assert_eq!(
        repeat_count_query(&mr_addr),
        (0, 0),
        "the empty Multi-Raft shard must count 0 spans"
    );
    let mr_hits = coord_cache_hits(&mr_addr) - before;
    assert_eq!(
        mr_hits, 0,
        "TRA-39: with a Multi-Raft router the coordinator cache must stay at 0 hits even when opted in, got {mr_hits}"
    );
    drop(mr_coord);

    // 2. Control: plain `--shards` coordinator over the same shard HTTP endpoint, same opt-in.
    let plain_addr = format!("127.0.0.1:{}", free_port());
    let shard_url = format!("http://{shard_http}");
    let plain_state = dir.join("coord_state_plain");
    let plain_coord = spawn_coordinator(
        bin,
        &plain_addr,
        &[
            "--shards",
            shard_url.as_str(),
            "--coord-query-cache",
            "--state-dir",
            plain_state.to_str().unwrap(),
        ],
        None,
    );
    let before = coord_cache_hits(&plain_addr);
    assert_eq!(repeat_count_query(&plain_addr), (0, 0));
    let plain_hits = coord_cache_hits(&plain_addr) - before;
    assert_eq!(
        plain_hits, 1,
        "control: the same SELECT through a plain --shards coordinator with --coord-query-cache must hit the cache once, got {plain_hits}"
    );
    drop(plain_coord);

    drop(_shard);
    let _ = fs::remove_dir_all(&dir);
}
