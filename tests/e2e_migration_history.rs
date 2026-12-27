//! `trajectdb migrate` through a coordinator compares the history of every shard and
//! replica, refuses to read an unreachable replica as converged, and after each `up` waits until
//! every replica (including Multi-Raft voters the read ring does not list) records the checksum.
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::SpanId;

const EVENTS_SQL: &str = "CREATE TABLE app_events (id Int64) ENGINE = MergeTree ORDER BY id;";

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    for name in [
        "TRAJECTDB_API_KEY",
        "TRAJECTDB_API_KEYS_FILE",
        "TRAJECTDB_API_KEYS",
        "TRAJECTDB_URL",
        "TRAJECTDB_DATA_DIR",
        "TRAJECTDB_STATE_DIR",
        "TRAJECTDB_SHARDS",
        "TRAJECTDB_MULTI_RAFT_SHARDS",
    ] {
        cmd.env_remove(name);
    }
    cmd
}

fn free_addr() -> String {
    format!("127.0.0.1:{}", crate::ports::reserve_port())
}

fn wait_until(timeout: Duration, what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(40));
    }
}

fn wait_healthy(url: &str) {
    wait_until(Duration::from_secs(30), url, || {
        cli()
            .args(["healthcheck", "--url", &format!("{url}/healthz")])
            .output()
            .unwrap()
            .status
            .success()
    });
}

/// Plain HTTP/1.1 GET returning the status code and body.
fn http_get(addr: &str, path: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

/// `GET /api/v1/admin/migrations` from a node or coordinator URL.
fn history(url: &str) -> JsonValue {
    let addr = url.strip_prefix("http://").unwrap();
    let (status, body) = http_get(addr, "/api/v1/admin/migrations")
        .unwrap_or_else(|| panic!("GET {url}/api/v1/admin/migrations failed"));
    assert_eq!(status, 200, "{url}: {body}");
    json::parse(&body).unwrap()
}

fn history_count(url: &str) -> Option<u64> {
    history(url).get("count").and_then(JsonValue::as_u64)
}

struct Cluster {
    dir: PathBuf,
    processes: Vec<Child>,
    endpoints: Vec<String>,
    coord: String,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for child in &mut self.processes {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Cluster {
    fn fixture() -> Self {
        let dir = std::env::temp_dir().join(format!("tdb-{}", SpanId::new_random().to_hex()));
        fs::create_dir_all(dir.join("migrations")).unwrap();
        fs::write(dir.join("migrations/001_events.sql"), EVENTS_SQL).unwrap();
        Self {
            dir,
            processes: Vec::new(),
            endpoints: Vec::new(),
            coord: String::new(),
        }
    }

    /// Start `trajectdb <args>` on a free loopback port without waiting for it.
    fn spawn(&mut self, args: &[&str]) -> String {
        let addr = free_addr();
        self.processes.push(
            cli()
                .args(args)
                .args(["--bind", &addr, "--workers", "4", "--drain-secs", "0"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        format!("http://{addr}")
    }

    fn launch(&mut self, args: &[&str]) -> String {
        let url = self.spawn(args);
        wait_healthy(&url);
        url
    }

    fn start_coordinator(&mut self, topology: &[&str]) {
        let state = self.dir.join("state");
        let mut args = vec!["coordinator", "--state-dir", state.to_str().unwrap()];
        args.extend_from_slice(topology);
        self.coord = self.launch(&args);
    }

    /// Two storage nodes behind a coordinator, as one replica set (`0=a|b`) or two shards.
    fn new(replica_set: bool) -> Self {
        let mut c = Self::fixture();
        for i in 0..2 {
            let data = c.dir.join(format!("db{i}"));
            let url = c.launch(&["serve", "--data", data.to_str().unwrap()]);
            c.endpoints.push(url);
        }
        let sep = if replica_set { "|" } else { ",1=" };
        let spec = format!("0={}{sep}{}", c.endpoints[0], c.endpoints[1]);
        c.start_coordinator(&["--shards", &spec]);
        c
    }

    fn stop(&mut self, idx: usize) {
        let child = &mut self.processes[idx];
        let _ = child.kill();
        let _ = child.wait();
    }

    fn run(&self, url: &str, action: &str, as_json: bool) -> Output {
        let mut cmd = cli();
        cmd.args([
            "migrate",
            action,
            "--dir",
            self.dir.join("migrations").to_str().unwrap(),
            "--url",
            url,
        ]);
        if as_json {
            cmd.arg("--json");
        }
        cmd.output().unwrap()
    }

    /// `up` through the coordinator reaches every endpoint, and the cluster then reads as uniform.
    fn check_repaired(&self) {
        let up = self.run(&self.coord, "up", false);
        assert!(up.status.success(), "{up:?}");
        for ep in &self.endpoints {
            assert_eq!(history_count(ep), Some(1), "{ep}: {up:?}");
            let q = cli()
                .args(["query", "--url", ep, "SELECT count() FROM app_events"])
                .output()
                .unwrap();
            assert!(q.status.success(), "{ep}: {q:?}");
        }
        let up = self.run(&self.coord, "up", false);
        assert!(
            up.status.success() && String::from_utf8_lossy(&up.stdout).contains("Up to date"),
            "{up:?}"
        );
        let check = self.run(&self.coord, "validate", false);
        assert!(
            check.status.success() && String::from_utf8_lossy(&check.stdout).contains("VALID: 1"),
            "{check:?}"
        );
        let report = history(&self.coord);
        assert_eq!(
            report.get("drift_detected").and_then(JsonValue::as_bool),
            Some(false),
            "{report:?}"
        );
    }
}

#[test]
fn replica_gap_is_reported_by_replica_index_and_repaired() {
    let c = Cluster::new(true);
    let up = c.run(&c.endpoints[0], "up", false);
    assert!(up.status.success(), "{up:?}");

    let report = history(&c.coord);
    assert_eq!(
        report.get("drift_detected").and_then(JsonValue::as_bool),
        Some(true),
        "{report:?}"
    );
    assert_eq!(
        report.get("replicas_checked").and_then(JsonValue::as_u64),
        Some(2),
        "{report:?}"
    );

    let expected = "shard 0 replica 1";
    let status = c.run(&c.coord, "status", false);
    let text = String::from_utf8_lossy(&status.stdout);
    assert!(
        status.status.success() && text.contains("001_events") && text.contains(expected),
        "{status:?}"
    );
    let status = c.run(&c.coord, "status", true);
    assert!(status.status.success(), "{status:?}");
    let report = json::parse(&String::from_utf8_lossy(&status.stdout)).unwrap();
    let missing_on = report
        .get("missing_on")
        .and_then(|m| m.get("001_events"))
        .map(JsonValue::to_canonical_string)
        .unwrap_or_default();
    assert!(missing_on.contains(expected), "{report:?}");
    assert_eq!(
        report.get("drifted_on").and_then(JsonValue::as_object).map(|m| m.len()),
        Some(0),
        "{report:?}"
    );

    for action in ["plan", "validate"] {
        let out = c.run(&c.coord, action, false);
        assert_eq!(out.status.code(), Some(1), "{action}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expected),
            "{action}: {out:?}"
        );
    }
    c.check_repaired();
}

#[test]
fn mismatched_checksum_never_repairs_other_nodes() {
    let c = Cluster::new(false);
    let file = c.dir.join("migrations/001_events.sql");
    fs::write(
        &file,
        "CREATE TABLE wrong (id Int64) ENGINE = MergeTree ORDER BY id;",
    )
    .unwrap();
    assert!(c.run(&c.endpoints[1], "up", false).status.success());
    fs::write(&file, EVENTS_SQL).unwrap();

    let status = c.run(&c.coord, "status", true);
    assert!(status.status.success(), "{status:?}");
    let report = json::parse(&String::from_utf8_lossy(&status.stdout)).unwrap();
    let drifted_on = report
        .get("drifted_on")
        .and_then(|m| m.get("001_events"))
        .map(JsonValue::to_canonical_string)
        .unwrap_or_default();
    assert!(drifted_on.contains("shard 1"), "{report:?}");

    let up = c.run(&c.coord, "up", false);
    assert!(!up.status.success(), "{up:?}");
    assert!(
        String::from_utf8_lossy(&up.stderr).contains("shard 1"),
        "{up:?}"
    );
    assert_eq!(history_count(&c.endpoints[0]), Some(0));
}

#[test]
fn unreachable_replica_is_never_read_as_converged() {
    let mut c = Cluster::new(true);
    c.stop(1);

    let report = history(&c.coord);
    assert_eq!(
        report.get("drift_detected").and_then(JsonValue::as_bool),
        Some(true),
        "{report:?}"
    );
    for action in ["status", "plan", "validate", "up"] {
        let out = c.run(&c.coord, action, false);
        assert_eq!(out.status.code(), Some(1), "{action}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("unavailable from shard 0 replica 1"),
            "{action}: {out:?}"
        );
    }
    assert_eq!(history_count(&c.endpoints[0]), Some(0));
}

#[test]
fn multi_raft_checks_all_voters_even_with_one_read_endpoint() {
    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    // Start every voter before waiting on any of them.
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("raft{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    wait_until(Duration::from_secs(30), "a shard 0 Raft leader", || {
        raft.iter().any(|addr| {
            http_get(addr, "/raft/group/0/status")
                .filter(|(code, _)| *code == 200)
                .and_then(|(_, body)| json::parse(&body).ok())
                .is_some_and(|st| {
                    st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                        && st
                            .get("commit_index")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0)
                            >= 1
                })
        })
    });

    // The read ring lists one voter. The migration history check must still read all three.
    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}", c.endpoints[0]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let report = history(&c.coord);
    assert_eq!(
        report.get("replicas_checked").and_then(JsonValue::as_u64),
        Some(3),
        "{report:?}"
    );
    c.check_repaired();
}

/// Plain HTTP/1.1 POST returning the status code and body.
fn http_post(addr: &str, path: &str, content_type: &str, body: &str) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, resp_body) = raw.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, resp_body.to_string()))
}

fn raft_group_status(raft_addr: &str, shard_id: u32) -> JsonValue {
    let (code, body) = http_get(raft_addr, &format!("/raft/group/{shard_id}/status"))
        .unwrap_or_else(|| panic!("GET {raft_addr}/raft/group/{shard_id}/status failed"));
    assert_eq!(code, 200, "{raft_addr}: {body}");
    json::parse(&body).unwrap()
}

fn wait_for_shard_leader(raft_addrs: &[String], shard_id: u32) -> String {
    let mut leader = String::new();
    wait_until(
        Duration::from_secs(30),
        &format!("shard {shard_id} Raft leader"),
        || {
            for addr in raft_addrs {
                if let Some((200, body)) = http_get(addr, &format!("/raft/group/{shard_id}/status"))
                    && let Ok(st) = json::parse(&body)
                    && st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                    && st
                        .get("commit_index")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0)
                        >= 1
                {
                    leader = addr.clone();
                    return true;
                }
            }
            false
        },
    );
    leader
}

fn assert_no_replica_apply_errors(raft_addrs: &[String], shard_id: u32) {
    for addr in raft_addrs {
        let st = raft_group_status(addr, shard_id);
        assert_eq!(
            st.get("apply_error_count").and_then(JsonValue::as_u64),
            Some(0),
            "shard {shard_id} voter {addr} recorded apply error: {st:?}"
        );
        assert!(
            st.get("last_apply_error").is_none(),
            "shard {shard_id} voter {addr} halted apply: {st:?}"
        );
    }
}

#[test]
fn sql_parse_errors_are_answered_before_raft_log() {
    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("parse_raft{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    let leader = wait_for_shard_leader(&raft, 0);
    // Wait until every voter has applied the initial entries so commit_index is stable.
    wait_until(Duration::from_secs(15), "shard 0 voters caught up", || {
        let ci = raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        ci >= 1
            && raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("last_applied")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= ci
            })
    });

    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}|{}|{}", c.endpoints[0], c.endpoints[1], c.endpoints[2]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let commit_before = raft_group_status(&leader, 0)
        .get("commit_index")
        .and_then(JsonValue::as_u64)
        .unwrap();

    // 1. Invalid SQL via coordinator `POST /api/v1/query` returns 400 before the log.
    let bad_body = r#"{"query":"'read-only replica'"}"#;
    let (code, resp) = http_post(&coord_addr, "/api/v1/query", "application/json", bad_body)
        .expect("POST /api/v1/query via coordinator");
    assert_eq!(code, 400, "coordinator /api/v1/query bad SQL: {resp}");
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "commit_index must not advance on /api/v1/query parse error"
    );
    assert_no_replica_apply_errors(&raft, 0);

    // 2. Direct `apply_local_http_write` to leader `/raft/group/0/propose` returns 400 before the log.
    let bad_b64 = trajectdb::codec::base64::base64_encode(bad_body.as_bytes());
    let propose_body = format!(
        r#"{{"op":"apply_local_http_write","method":"POST","path":"/api/v1/query","query":"","body_b64":"{bad_b64}","headers":{{"content-type":"application/json"}}}}"#
    );
    let (code, resp) = http_post(
        &leader,
        "/raft/group/0/propose",
        "application/json",
        &propose_body,
    )
    .expect("POST /raft/group/0/propose");
    assert_eq!(code, 400, "direct leader propose bad SQL: {resp}");
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "commit_index must not advance on direct propose parse error"
    );
    assert_no_replica_apply_errors(&raft, 0);

    // 3. ClickHouse HTTP `TRUNCATE TABLE t 'read-only replica'` via coordinator returns 400 before the log.
    let (code, resp) = http_post(
        &coord_addr,
        "/",
        "text/plain",
        "TRUNCATE TABLE t 'read-only replica'",
    )
    .expect("POST / ClickHouse HTTP bad TRUNCATE");
    assert_eq!(code, 400, "ClickHouse HTTP bad TRUNCATE: {resp}");
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "commit_index must not advance on ClickHouse HTTP bad TRUNCATE"
    );
    assert_no_replica_apply_errors(&raft, 0);

    // 4. Valid SQL and named-database rewrites continue to succeed.
    let (code, resp) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CREATE DATABASE analytics"}"#,
    )
    .expect("CREATE DATABASE analytics");
    assert_eq!(code, 200, "CREATE DATABASE analytics failed: {resp}");
    let (code, resp) = http_post(
        &coord_addr,
        "/api/v1/query?database=analytics",
        "application/json",
        r#"{"query":"CREATE TABLE db_items (db String DEFAULT currentDatabase()) ENGINE = MergeTree ORDER BY db"}"#,
    )
    .expect("CREATE TABLE with named-database rewrite");
    assert_eq!(code, 200, "named-database CREATE TABLE failed: {resp}");

    // 5. Subsequent span write succeeds and replicates to all three voters.
    let trace_id = "0102030405060708090a0b0c0d0e0f10";
    let span_id = "1112131415161718";
    let span_body = format!(
        r#"{{"trace_id":"{trace_id}","span_id":"{span_id}","name":"after-parse-err","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
    );
    let (code, resp) = http_post(&coord_addr, "/api/v1/spans", "application/json", &span_body)
        .expect("POST /api/v1/spans");
    assert!(
        code == 200 || code == 201,
        "span write after parse error failed ({code}): {resp}"
    );
    wait_until(
        Duration::from_secs(15),
        "all 3 voters store the span",
        || {
            raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("total_spans")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= 1
            })
        },
    );
    assert_no_replica_apply_errors(&raft, 0);
}

#[test]
fn clickhouse_bad_truncate_leaves_two_shard_logs_unchanged() {
    let mut c = Cluster::fixture();
    let mut shard_rafts: Vec<Vec<String>> = Vec::new();
    let mut shard_http: Vec<Vec<String>> = Vec::new();

    for shard_id in 0..2u32 {
        let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
        let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
        let mut urls = Vec::new();
        for (i, addr) in raft.iter().enumerate() {
            let data = c.dir.join(format!("s{shard_id}_r{i}"));
            let node_id = (i + 1).to_string();
            let sid = shard_id.to_string();
            let url = c.spawn(&[
                "serve",
                "--data",
                data.to_str().unwrap(),
                "--multi-raft-shard-id",
                &sid,
                "--multi-raft-node-id",
                &node_id,
                "--multi-raft-bind",
                addr,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "40",
                "--multi-raft-election-timeout-ms",
                "300",
            ]);
            urls.push(url);
        }
        shard_rafts.push(raft);
        shard_http.push(urls);
    }
    for urls in &shard_http {
        for url in urls {
            wait_healthy(url);
        }
    }
    let leaders: Vec<String> = (0..2u32)
        .map(|sid| wait_for_shard_leader(&shard_rafts[sid as usize], sid))
        .collect();
    for sid in 0..2u32 {
        let leader = &leaders[sid as usize];
        let voters = &shard_rafts[sid as usize];
        wait_until(
            Duration::from_secs(15),
            &format!("shard {sid} voters caught up"),
            || {
                let ci = raft_group_status(leader, sid)
                    .get("commit_index")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                ci >= 1
                    && voters.iter().all(|addr| {
                        raft_group_status(addr, sid)
                            .get("last_applied")
                            .and_then(JsonValue::as_u64)
                            .unwrap_or(0)
                            >= ci
                    })
            },
        );
    }

    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{},1=1@{}|{}+2@{}|{}+3@{}|{}",
        shard_http[0][0],
        shard_rafts[0][0],
        shard_http[0][1],
        shard_rafts[0][1],
        shard_http[0][2],
        shard_rafts[0][2],
        shard_http[1][0],
        shard_rafts[1][0],
        shard_http[1][1],
        shard_rafts[1][1],
        shard_http[1][2],
        shard_rafts[1][2],
    );
    let reads = format!(
        "0={}|{}|{},1={}|{}|{}",
        shard_http[0][0],
        shard_http[0][1],
        shard_http[0][2],
        shard_http[1][0],
        shard_http[1][1],
        shard_http[1][2],
    );
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let commits_before: Vec<u64> = (0..2u32)
        .map(|sid| {
            raft_group_status(&leaders[sid as usize], sid)
                .get("commit_index")
                .and_then(JsonValue::as_u64)
                .unwrap()
        })
        .collect();

    let (code, resp) = http_post(
        &coord_addr,
        "/",
        "text/plain",
        "TRUNCATE TABLE t 'read-only replica'",
    )
    .expect("POST / ClickHouse HTTP bad TRUNCATE across two shards");
    assert_eq!(code, 400, "2-shard ClickHouse HTTP bad TRUNCATE: {resp}");

    for sid in 0..2u32 {
        assert_eq!(
            raft_group_status(&leaders[sid as usize], sid)
                .get("commit_index")
                .and_then(JsonValue::as_u64),
            Some(commits_before[sid as usize]),
            "shard {sid} commit_index must remain unchanged"
        );
        assert_no_replica_apply_errors(&shard_rafts[sid as usize], sid);
    }
}

fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").expect("http response");
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("http status");
    (status, resp_body.to_string())
}

fn post_sql_url(url: &str, sql: &str) -> (u16, String) {
    let addr = url.strip_prefix("http://").unwrap();
    let body = JsonValue::Object(std::collections::BTreeMap::from([(
        "query".to_string(),
        JsonValue::String(sql.to_string()),
    )]))
    .to_canonical_string();
    http_post_json(addr, "/api/v1/query", &body)
}

fn record_migration(coord_url: &str, version: &str, name: &str, statements: &[&str]) -> (u16, String) {
    let addr = coord_url.strip_prefix("http://").unwrap();
    let mut m = std::collections::BTreeMap::new();
    m.insert("version".to_string(), JsonValue::String(version.to_string()));
    m.insert("name".to_string(), JsonValue::String(name.to_string()));
    m.insert(
        "checksum".to_string(),
        JsonValue::String(format!("abcd{version}")),
    );
    m.insert(
        "statements".to_string(),
        JsonValue::Array(
            statements
                .iter()
                .map(|s| JsonValue::String((*s).to_string()))
                .collect(),
        ),
    );
    http_post_json(
        addr,
        "/api/v1/admin/migrations/record",
        &JsonValue::Object(m).to_canonical_string(),
    )
}

fn single_cell_str(resp: &str) -> String {
    let v = json::parse(resp).expect("parse query json");
    let row = v
        .get("rows")
        .and_then(|r| r.as_array())
        .and_then(|a| a.first())
        .expect("expected 1 row");
    let cell = if let Some(arr) = row.as_array() {
        arr.first()
    } else if let Some(obj) = row.as_object() {
        obj.values().next()
    } else {
        None
    };
    match cell {
        Some(JsonValue::String(s)) => s.clone(),
        Some(JsonValue::Int(i)) => i.to_string(),
        Some(JsonValue::Float(f)) => f.to_string(),
        _ => String::new(),
    }
}

#[test]
fn migration_split_source() {
    let c = Cluster::new(false);

    let (st, body) = post_sql_url(
        &c.coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    let (st, body) = post_sql_url(&c.coord, "INSERT INTO accounts VALUES ('u1','pro')");
    assert_eq!(st, 200, "insert accounts: {body}");

    // Migrations are never refused for split dictionaries; after applying, the coordinator returns
    // a warning sentence naming the dictionary and source table.
    let (st, body) = record_migration(
        &c.coord,
        "101",
        "create_acc_dict",
        &[
            "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        ],
    );
    assert_eq!(
        st, 200,
        "migration creating dictionary over split table must return 200 with warning: {body}"
    );
    let doc = json::parse(&body).expect("parse migration record response");
    let warnings = doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array for split-source dictionary migration");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'acc'")
                && w.contains("accounts")
                && w.contains("is not complete on every shard")
                && !w.contains("could not be compared")
        }),
        "warnings must state accounts is not complete on every shard (and not 'could not be compared'): {warnings:?}"
    );
    assert!(
        !warnings
            .iter()
            .filter_map(|v| v.as_str())
            .any(|w| w.contains("could not be compared")),
        "split-source migration must not emit 'could not be compared': {warnings:?}"
    );

    for ep in &c.endpoints {
        assert_eq!(
            history_count(ep),
            Some(1),
            "migration must be recorded on {ep}"
        );
        let (st, show) = post_sql_url(ep, "SHOW DICTIONARIES");
        assert_eq!(st, 200, "SHOW DICTIONARIES on {ep}: {show}");
        let rows = json::parse(&show)
            .unwrap()
            .get("rows")
            .and_then(|r| r.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        assert_eq!(rows, 1, "dictionary should exist on {ep}: {show}");
    }
}

#[test]
fn migration_seeded_source() {
    let c = Cluster::new(false);

    // 1. Single migration: CREATE TABLE + INSERT + CREATE DICTIONARY.
    let (st, body) = record_migration(
        &c.coord,
        "201",
        "seeded_one_migration",
        &[
            "CREATE TABLE seeded_one (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
            "INSERT INTO seeded_one VALUES ('u1','pro')",
            "CREATE DICTIONARY dict_one (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'seeded_one')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        ],
    );
    assert_eq!(st, 200, "single seeded migration must succeed: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "equal rows must omit warnings: {body}"
    );
    for ep in &c.endpoints {
        let (st, resp) = post_sql_url(ep, "SELECT dictGetString('dict_one','plan','u1')");
        assert_eq!(st, 200, "dictGetString on {ep}: {resp}");
        assert_eq!(
            single_cell_str(&resp),
            "pro",
            "shard {ep} must have dict_one populated: {resp}"
        );
    }

    // 2. Two migrations: first seeds table, second creates dictionary.
    let (st, body) = record_migration(
        &c.coord,
        "202",
        "seeded_two_table",
        &[
            "CREATE TABLE seeded_two (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
            "INSERT INTO seeded_two VALUES ('u2','team')",
        ],
    );
    assert_eq!(st, 200, "migration 202 must succeed: {body}");
    let (st, body) = record_migration(
        &c.coord,
        "203",
        "seeded_two_dict",
        &[
            "CREATE DICTIONARY dict_two (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'seeded_two')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        ],
    );
    assert_eq!(st, 200, "migration 203 over identical shards must succeed: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "equal rows must omit warnings: {body}"
    );
    for ep in &c.endpoints {
        let (st, resp) = post_sql_url(ep, "SELECT dictGetString('dict_two','plan','u2')");
        assert_eq!(st, 200, "dictGetString dict_two on {ep}: {resp}");
        assert_eq!(
            single_cell_str(&resp),
            "team",
            "shard {ep} must have dict_two populated: {resp}"
        );
    }

    // 3. Previously split table truncated and re-seeded inside the same migration before CREATE DICTIONARY.
    let (st, body) = post_sql_url(
        &c.coord,
        "CREATE TABLE seeded_three (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create seeded_three: {body}");
    let (st, body) = post_sql_url(&c.coord, "INSERT INTO seeded_three VALUES ('old','stale')");
    assert_eq!(st, 200, "split insert seeded_three: {body}");
    let (st, body) = record_migration(
        &c.coord,
        "204",
        "truncate_reseed_dict",
        &[
            "TRUNCATE TABLE seeded_three",
            "INSERT INTO seeded_three VALUES ('u3','ent')",
            "CREATE DICTIONARY dict_three (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'seeded_three')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        ],
    );
    assert_eq!(st, 200, "truncate+reseed migration must succeed: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "equal rows must omit warnings: {body}"
    );
    for ep in &c.endpoints {
        let (st, resp) = post_sql_url(ep, "SELECT dictGetString('dict_three','plan','u3')");
        assert_eq!(st, 200, "dictGetString dict_three on {ep}: {resp}");
        assert_eq!(
            single_cell_str(&resp),
            "ent",
            "shard {ep} must have dict_three populated: {resp}"
        );
    }
}

#[test]
fn migrations_001_to_040_two_shards_no_list_warn_and_succeed() {
    let migrations_dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/clickhouse_v2_schema_40");
    assert!(
        migrations_dir.exists(),
        "40-migration fixture dir missing: {}",
        migrations_dir.display()
    );
    let discovered = trajectdb::storage::migrations::discover_migrations(&migrations_dir)
        .expect("discover 40 migrations");
    assert_eq!(discovered.len(), 40, "expected 40 fixture migrations");

    // Part A: 2 shards, no --broadcast-dimension-tables, empty cluster.
    // Record all 40 migrations through the coordinator and verify:
    // - every single migration returns HTTP 200
    // - migration 017 returns a warning for `end_users_dict`
    // - migration 018 returns a warning for `trace_sessions_dict`
    // - migration 015 (`trace_dict` over `traces` keyed by `id`) returns no warning
    // - the coordinator log prints a warning line for `end_users_dict`.
    {
        let mut c = Cluster::fixture();
        let mut spec = Vec::new();
        for i in 0..2 {
            let data = c.dir.join(format!("a_s{i}"));
            let url = c.launch(&["serve", "--data", data.to_str().unwrap()]);
            spec.push(format!("{i}={url}"));
            c.endpoints.push(url);
        }
        let coord_log = c.dir.join("coord_a_stderr.log");
        let log_file = fs::File::create(&coord_log).unwrap();
        let coord_addr = free_addr();
        let state = c.dir.join("state_a");
        let shards_arg = spec.join(",");
        c.processes.push(
            cli()
                .args([
                    "coordinator",
                    "--state-dir",
                    state.to_str().unwrap(),
                    "--shards",
                    &shards_arg,
                    "--bind",
                    &coord_addr,
                    "--workers",
                    "4",
                    "--drain-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::from(log_file))
                .spawn()
                .unwrap(),
        );
        c.coord = format!("http://{coord_addr}");
        wait_healthy(&c.coord);

        let mut saw_end_users_warn = false;
        let mut saw_trace_sessions_warn = false;
        for mig in &discovered {
            let mut m = std::collections::BTreeMap::new();
            m.insert("version".into(), JsonValue::String(mig.version.clone()));
            m.insert("name".into(), JsonValue::String(mig.name.clone()));
            m.insert("checksum".into(), JsonValue::String(mig.checksum.clone()));
            m.insert("sql".into(), JsonValue::String(mig.sql.clone()));
            let payload = JsonValue::Object(m).to_canonical_string();
            let (st, body) = http_post_json(&coord_addr, "/api/v1/admin/migrations/record", &payload);
            assert_eq!(
                st, 200,
                "migration {} ({}) must return 200 on 2-shard cluster without broadcast list: {body}",
                mig.version, mig.name
            );
            let doc = json::parse(&body).expect("parse migration record json");
            let warnings: Vec<&str> = doc
                .get("warnings")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            assert!(
                !warnings.iter().any(|w| w.contains("could not be compared")),
                "migration {} ({}) must not emit 'could not be compared': {warnings:?}",
                mig.version,
                mig.name
            );
            if mig.version.starts_with("015") {
                assert!(
                    warnings.is_empty(),
                    "015 trace_dict (traces keyed by id) must not warn: {warnings:?}"
                );
            }
            if mig.version.starts_with("017") {
                assert!(
                    warnings.iter().any(|w| {
                        w.contains("end_users_dict")
                            && w.contains("end_users")
                            && w.contains("which is empty across shards")
                            && !w.contains("could not be compared")
                    }),
                    "017 must return empty-across-shards warning for end_users_dict: {body}"
                );
                saw_end_users_warn = true;
            }
            if mig.version.starts_with("018") {
                assert!(
                    warnings.iter().any(|w| {
                        w.contains("trace_sessions_dict")
                            && w.contains("trace_sessions")
                            && w.contains("which is empty across shards")
                            && !w.contains("could not be compared")
                    }),
                    "018 must return empty-across-shards warning for trace_sessions_dict: {body}"
                );
                saw_trace_sessions_warn = true;
            }
        }
        assert!(saw_end_users_warn, "expected warning on migration 017");
        assert!(saw_trace_sessions_warn, "expected warning on migration 018");

        let stderr_text = fs::read_to_string(&coord_log).unwrap_or_default();
        assert!(
            stderr_text.contains("end_users_dict")
                && stderr_text.contains("which is empty across shards")
                && !stderr_text.contains("could not be compared"),
            "coordinator stderr must log empty-across-shards warning for end_users_dict (without 'could not be compared'): {stderr_text}"
        );
    }

    // Part B: 2 shards, no --broadcast-dimension-tables, with spans on shard 0 ONLY.
    // 1. Direct CREATE DICTIONARY over `end_users` before physical `end_users` exists must count
    //    `end_users` as empty (not count spans' users) -> 200 with warning, then DROP.
    // 2. `trajectdb migrate up` applies all 40 migrations cleanly (exit 0) and prints the warning
    //    for `end_users_dict`.
    {
        let c = Cluster::new(false);
        let s0_addr = c.endpoints[0].strip_prefix("http://").unwrap();
        let span_payload = r#"{"spans":[{"trace_id":"000000000000000000000000000000aa","span_id":"0000000000000001","name":"root","kind":"llm","user_id":"only_shard0_user","session_id":"only_shard0_sess"}]}"#;
        let (st, body) = http_post_json(s0_addr, "/api/v1/spans/batch", span_payload);
        assert!((200..300).contains(&st), "ingest span directly to shard 0: {st} {body}");

        let (st0, c0_body) = post_sql_url(&c.endpoints[0], "SELECT count() FROM spans");
        let (st1, c1_body) = post_sql_url(&c.endpoints[1], "SELECT count() FROM spans");
        assert_eq!(st0, 200);
        assert_eq!(st1, 200);
        assert_eq!(single_cell_str(&c0_body), "1", "shard 0 must hold 1 span");
        assert_eq!(single_cell_str(&c1_body), "0", "shard 1 must hold 0 spans");

        // Before physical `end_users` exists, direct CREATE DICTIONARY over `end_users` must NOT
        // scan span users and falsely refuse with 400; it must accept with a warning.
        let (st, body) = post_sql_url(
            &c.coord,
            "CREATE DICTIONARY pre_end_users_dict (end_user_id String, user_id String DEFAULT '') \
             PRIMARY KEY end_user_id SOURCE(CLICKHOUSE(TABLE 'end_users')) \
             LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 200,
            "direct CREATE DICTIONARY over missing physical end_users with spans on 1 shard must return 200: {body}"
        );
        assert!(
            body.contains("pre_end_users_dict")
                && body.contains("warnings")
                && body.contains("which is empty across shards")
                && !body.contains("could not be compared"),
            "direct CREATE DICTIONARY over missing end_users must return empty-across-shards warning: {body}"
        );
        let (st, body) = post_sql_url(&c.coord, "DROP DICTIONARY pre_end_users_dict");
        assert_eq!(st, 200, "drop pre_end_users_dict: {body}");

        // Run `trajectdb migrate up` for all 40 migrations through the coordinator.
        let out = cli()
            .args([
                "migrate",
                "up",
                "--dir",
                migrations_dir.to_str().unwrap(),
                "--url",
                &c.coord,
            ])
            .output()
            .expect("run trajectdb migrate up");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "trajectdb migrate up over all 40 migrations with spans on 1 shard must succeed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("Applied 40 migration(s)"),
            "expected 40 migrations applied:\n{stdout}"
        );
        assert!(
            stdout.contains("[WARNING]")
                && stdout.contains("end_users_dict")
                && stdout.contains("which is empty across shards")
                && !stdout.contains("could not be compared"),
            "trajectdb migrate up must print empty-across-shards warning for end_users_dict (without 'could not be compared'):\n{stdout}"
        );
    }
}

/// Plain HTTP/1.1 GET with custom headers returning `(status, body)`.
fn http_get_with_headers(
    addr: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Content-Length: 0\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, body) = raw.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, body.to_string()))
}

/// Plain HTTP/1.1 POST with custom headers returning `(status, body)`.
fn http_post_with_headers(
    addr: &str,
    path: &str,
    content_type: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> Option<(u16, String)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ));
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let (head, resp_body) = raw.split_once("\r\n\r\n")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, resp_body.to_string()))
}

/// Direct `POST /raft/group/0/propose` of `apply_local_http_write`.
fn propose_direct_http(
    leader_raft_addr: &str,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
    content_type: Option<&str>,
) -> (u16, String) {
    let b64 = trajectdb::codec::base64::base64_encode(body);
    let hdrs = match content_type {
        Some(ct) => format!(r#"{{"content-type":"{ct}"}}"#),
        None => "{}".to_string(),
    };
    let payload = format!(
        r#"{{"cmd":{{"op":"apply_local_http_write","method":"{method}","path":"{path}","query":"{query}","body_b64":"{b64}","headers":{hdrs}}},"timeout_ms":15000}}"#
    );
    http_post(
        leader_raft_addr,
        "/raft/group/0/propose",
        "application/json",
        &payload,
    )
    .unwrap_or_else(|| panic!("direct propose {method} {path} failed"))
}

/// Decode `(http_status, decoded_body)` from a `committed: true` direct propose reply.
fn decode_direct_propose_http_reply(propose_status: u16, raw: &str, label: &str) -> (u16, String) {
    assert_eq!(propose_status, 200, "{label}: propose HTTP {propose_status}: {raw}");
    let v = json::parse(raw).unwrap_or_else(|e| panic!("{label}: invalid JSON ({e}): {raw}"));
    assert_eq!(
        v.get("committed").and_then(JsonValue::as_bool),
        Some(true),
        "{label}: expected committed=true: {raw}"
    );
    let http_status = v
        .get("http_status")
        .and_then(JsonValue::as_u64)
        .unwrap_or_else(|| panic!("{label}: missing http_status: {raw}")) as u16;
    let decoded = v
        .get("http_body_b64")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(|b64| {
            let bytes = trajectdb::codec::base64::base64_decode(b64)
                .unwrap_or_else(|e| panic!("{label}: bad base64 ({e})"));
            String::from_utf8_lossy(&bytes).into_owned()
        })
        .unwrap_or_default();
    (http_status, decoded)
}

/// Serialize in-process tests that saturate the process-global leader-local read slot counter.
static IN_PROCESS_LEADER_LOCAL_READ_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Plain HTTP/1.1 HEAD returning the status code.
fn http_head(addr: &str, path: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .ok()?;
    write!(
        stream,
        "HEAD {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).ok()?;
    let head = raw.split("\r\n\r\n").next()?;
    head.split_whitespace().nth(1)?.parse().ok()
}

#[test]
fn single_shard_multiraft_readonly_sql_rl_mine_and_head_skip_raft_log() {
    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("raft_ro_p2_{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    let leader = wait_for_shard_leader(&raft, 0);
    wait_until(Duration::from_secs(15), "shard 0 voters caught up", || {
        let ci = raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        ci >= 1
            && raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("last_applied")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= ci
            })
    });

    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!(
        "0={}|{}|{}",
        c.endpoints[0], c.endpoints[1], c.endpoints[2]
    );
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let max_commit_index = || -> u64 {
        raft.iter()
            .filter_map(|addr| {
                let (code, body) = http_get(addr, "/raft/group/0/status")?;
                if code != 200 {
                    return None;
                }
                json::parse(&body)
                    .ok()?
                    .get("commit_index")
                    .and_then(JsonValue::as_u64)
            })
            .max()
            .unwrap_or(0)
    };
    let wait_all_applied = |target_idx: u64| {
        wait_until(
            Duration::from_secs(15),
            "all shard 0 voters applied target_idx",
            || {
                raft.iter().all(|addr| {
                    raft_group_status(addr, 0)
                        .get("last_applied")
                        .and_then(JsonValue::as_u64)
                        .unwrap_or(0)
                        >= target_idx
                })
            },
        );
    };

    // Seed one trace, one event, and a custom table so both error and success read paths run.
    let seed_tid = "0102030405060708090a0b0c0d0e0f10";
    let seed_span = format!(
        r#"{{"trace_id":"{seed_tid}","span_id":"1112131415161718","name":"seed-span","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
    );
    let (st, body) =
        http_post(&coord_addr, "/api/v1/spans", "application/json", &seed_span).expect("seed span");
    assert!(st == 200 || st == 201, "seed span failed ({st}): {body}");

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"NOTIFY 'ops_ch', 'event-1'"}"#,
    )
    .expect("NOTIFY seed");
    assert_eq!(st, 200, "NOTIFY seed failed: {body}");

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CREATE TABLE items (id Int64, val String) ENGINE = MergeTree ORDER BY id"}"#,
    )
    .expect("CREATE TABLE items");
    assert_eq!(st, 200, "CREATE TABLE items failed: {body}");

    let initial_idx = max_commit_index();
    wait_all_applied(initial_idx);
    assert_no_replica_apply_errors(&raft, 0);

    // Positive control: plain SELECT 1 succeeds without advancing the Raft log.
    let (sel_status, sel_body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"SELECT 1"}"#,
    )
    .expect("SELECT 1 through coordinator");
    assert_eq!(sel_status, 200, "{sel_body}");
    assert_eq!(max_commit_index(), initial_idx);

    // Client-error read-only queries (missing database/table/trace) must execute on the read path
    // without entering the Raft log or stopping any follower.
    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"USE nosuchdb"}"#,
    )
    .expect("USE nosuchdb");
    assert_eq!(st, 400, "USE nosuchdb expected 400: {body}");
    assert_eq!(max_commit_index(), initial_idx, "USE nosuchdb must not advance commit_index");

    for sql in ["BEGIN", "SET ROLE NONE"] {
        let payload = format!(r#"{{"query":"{sql}"}}"#);
        let (st, body) =
            http_post(&coord_addr, "/api/v1/query", "application/json", &payload).expect(sql);
        assert_eq!(st, 400, "{sql}: {body}");
        assert!(body.contains("0A000"), "{sql} expected 0A000: {body}");
        assert_eq!(max_commit_index(), initial_idx, "{sql} must not advance commit_index");
    }

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CHECK TABLE nosuchtable"}"#,
    )
    .expect("CHECK TABLE nosuchtable");
    assert!(
        st == 400 || st == 404,
        "CHECK TABLE nosuchtable expected 400/404, got {st}: {body}"
    );
    assert_eq!(max_commit_index(), initial_idx, "CHECK TABLE nosuchtable must not advance log");

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"PROVE TRACE '00000000000000000000000000000099'"}"#,
    )
    .expect("PROVE TRACE missing");
    assert!(
        st == 400 || st == 404,
        "PROVE TRACE missing expected 400/404, got {st}: {body}"
    );
    assert_eq!(max_commit_index(), initial_idx, "PROVE TRACE missing must not advance log");

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"DIFF TRAJECTORIES '00000000000000000000000000000001' VS '00000000000000000000000000000002'"}"#,
    )
    .expect("DIFF TRAJECTORIES");
    assert!(st == 400 || st == 404, "DIFF expected 400/404, got {st}: {body}");
    assert_eq!(max_commit_index(), initial_idx, "DIFF must not advance commit_index");

    // Successful read-only analytical, proof, listen, check, and mining SQL must also skip Raft.
    let prove_existing = format!("PROVE TRACE '{seed_tid}'");
    for (sql, expected_substr) in [
        ("USE default", ""),
        ("CHECK TABLE spans", ""),
        (prove_existing.as_str(), "trace_inclusion"),
        ("DETECT AGENT_LOOPS", ""),
        ("DISCOVER CAUSAL_FORKS LIMIT 5", ""),
        ("SCAN MERKLE_PII", ""),
        ("MINE DPO PAIRS", ""),
        ("MINE GRPO GROUPS", ""),
        ("LISTEN 'ops_ch'", "event-1"),
    ] {
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        let (st, body) = http_post(&coord_addr, "/api/v1/query", "application/json", &payload)
            .unwrap_or_else(|| panic!("{sql} failed"));
        assert_eq!(st, 200, "{sql}: {body}");
        if !expected_substr.is_empty() {
            assert!(
                body.contains(expected_substr),
                "{sql} expected {expected_substr} in: {body}"
            );
        }
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "read-only {sql} must not advance Raft commit_index"
        );
    }

    // Step 7: RL mining HTTP endpoints must route as reads off the Raft log.
    for (path, payload) in [
        ("/api/v1/rl/mine/dpo", r#"{"min_margin":0.2}"#),
        ("/api/v1/rl/mine/grpo", r#"{"min_std":0.01}"#),
    ] {
        let (st, body) =
            http_post(&coord_addr, path, "application/json", payload).expect("RL mine");
        assert_eq!(st, 200, "{path}: {body}");
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "{path} must not advance Raft commit_index"
        );
    }

    // Additional non-mutating SQL statements (`SLICE VIDEO`, `EXPORT LEROBOT`,
    // `REHYDRATE TRAJECTORY` with an unknown name, `MINE SCENARIOS`,
    // `EXPLAIN ESTIMATE ANALYZE TABLE spans`) must run on the leader without entering the log,
    // both through the coordinator and directly via `/raft/group/0/propose`.
    let sql_matrix: &[(&str, &str)] = &[
        ("USE default", "USE default"),
        ("USE nosuchdb", "USE nosuchdb"),
        ("CHECK TABLE spans", "CHECK TABLE spans"),
        ("CHECK TABLE nosuchtable", "CHECK TABLE nosuchtable"),
        (prove_existing.as_str(), "PROVE TRACE existing"),
        (
            "PROVE TRACE '00000000000000000000000000000099'",
            "PROVE TRACE missing",
        ),
        (
            "DIFF TRAJECTORIES '00000000000000000000000000000001' VS '00000000000000000000000000000002'",
            "DIFF missing",
        ),
        ("SLICE VIDEO 'nosuch_vid' FROM 0 TO 10", "SLICE VIDEO"),
        ("EXPORT LEROBOT 'nosuch_ep'", "EXPORT LEROBOT"),
        (
            "REHYDRATE TRAJECTORY '00000000000000000000000000000099'",
            "REHYDRATE TRAJECTORY unknown",
        ),
        ("MINE SCENARIOS", "MINE SCENARIOS"),
        (
            "EXPLAIN ESTIMATE ANALYZE TABLE spans",
            "EXPLAIN ESTIMATE ANALYZE TABLE spans",
        ),
    ];
    for &(sql, label) in sql_matrix {
        let payload = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        let (coord_st, coord_body) =
            http_post(&coord_addr, "/api/v1/query", "application/json", &payload)
                .unwrap_or_else(|| panic!("coordinator {label} failed"));
        assert!(
            coord_st < 500,
            "coordinator {label} returned unexpected 5xx ({coord_st}): {coord_body}"
        );
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "coordinator {label} must not advance Raft commit_index"
        );

        let (prop_st, prop_raw) = propose_direct_http(
            &leader,
            "POST",
            "/api/v1/query",
            "",
            payload.as_bytes(),
            Some("application/json"),
        );
        let (direct_st, direct_body) = decode_direct_propose_http_reply(prop_st, &prop_raw, label);
        assert_eq!(
            direct_st, coord_st,
            "{label}: direct propose status ({direct_st}: {direct_body}) != coordinator ({coord_st}: {coord_body})"
        );
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "direct propose {label} must not advance Raft commit_index"
        );
    }

    // `EXECUTE nosuch` must be refused on the leader before entering the log (both through
    // the coordinator and directly via `/raft/group/0/propose`).
    let exec_missing_payload = r#"{"query":"EXECUTE nosuch"}"#;
    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        exec_missing_payload,
    )
    .expect("coordinator EXECUTE nosuch");
    assert_eq!(st, 404, "coordinator EXECUTE nosuch expected 404: {body}");
    assert!(
        body.contains("prepared statement 'nosuch' not found"),
        "coordinator EXECUTE nosuch body: {body}"
    );
    assert_eq!(
        max_commit_index(),
        initial_idx,
        "coordinator EXECUTE nosuch must not advance Raft commit_index"
    );
    let (prop_st, prop_raw) = propose_direct_http(
        &leader,
        "POST",
        "/api/v1/query",
        "",
        exec_missing_payload.as_bytes(),
        Some("application/json"),
    );
    assert_eq!(prop_st, 404, "direct propose EXECUTE nosuch expected 404: {prop_raw}");
    assert!(
        prop_raw.contains("prepared statement 'nosuch' not found"),
        "direct propose EXECUTE nosuch body: {prop_raw}"
    );
    assert_eq!(
        max_commit_index(),
        initial_idx,
        "direct propose EXECUTE nosuch must not advance Raft commit_index"
    );

    // Direct propose of RL mining endpoints and ClickHouse HTTP read SQL must also skip Raft.
    for (path, payload) in [
        ("/api/v1/rl/mine/dpo", r#"{"min_margin":0.2}"#),
        ("/api/v1/rl/mine/grpo", r#"{"min_std":0.01}"#),
    ] {
        let (prop_st, prop_raw) = propose_direct_http(
            &leader,
            "POST",
            path,
            "",
            payload.as_bytes(),
            Some("application/json"),
        );
        let (direct_st, direct_body) = decode_direct_propose_http_reply(prop_st, &prop_raw, path);
        assert_eq!(direct_st, 200, "direct propose {path}: {direct_body}");
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "direct propose {path} must not advance Raft commit_index"
        );
    }
    let (prop_st, prop_raw) = propose_direct_http(
        &leader,
        "POST",
        "/",
        "",
        b"CHECK TABLE spans FORMAT JSON",
        Some("text/plain"),
    );
    let (ch_st, ch_body) =
        decode_direct_propose_http_reply(prop_st, &prop_raw, "CH POST / CHECK TABLE");
    assert_eq!(ch_st, 200, "direct propose CH CHECK TABLE: {ch_body}");
    assert_eq!(max_commit_index(), initial_idx);

    // Step 8: HEAD /api/v1/traces/<id> must return its 404 from the handler without entering
    // the Raft log, both through the coordinator and via direct propose.
    for path in ["/api/v1/traces/x", &format!("/api/v1/traces/{seed_tid}")] {
        let st = http_head(&coord_addr, path).unwrap_or_else(|| panic!("HEAD {path} failed"));
        assert_eq!(st, 404, "coordinator HEAD {path} expected 404, got {st}");
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "HEAD {path} must not advance Raft commit_index"
        );
        let (prop_st, prop_raw) = propose_direct_http(&leader, "HEAD", path, "", b"", None);
        let (direct_st, direct_body) = decode_direct_propose_http_reply(prop_st, &prop_raw, path);
        assert_eq!(direct_st, 404, "direct propose HEAD {path}: {direct_body}");
        assert_eq!(
            max_commit_index(),
            initial_idx,
            "direct propose HEAD {path} must not advance Raft commit_index"
        );
    }

    // Every replica must remain healthy with zero apply errors, and the next span must replicate.
    assert_no_replica_apply_errors(&raft, 0);
    for ep in &c.endpoints {
        let addr = ep.strip_prefix("http://").unwrap();
        let (st, body) = http_get(addr, "/readyz").expect("/readyz");
        assert_eq!(st, 200, "replica {ep} /readyz not 200: {body}");
    }

    let next_span = r#"{"trace_id":"2122232425262728292a2b2c2d2e2f30","span_id":"3132333435363738","name":"after-reads","kind":"INTERNAL","start_time_ns":1700000002000000000,"end_time_ns":1700000003000000000}"#;
    let (st, body) =
        http_post(&coord_addr, "/api/v1/spans", "application/json", next_span).expect("next span");
    assert!(st == 200 || st == 201, "next span failed ({st}): {body}");
    wait_until(
        Duration::from_secs(15),
        "all 3 voters store both spans",
        || {
            raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("total_spans")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= 2
            })
        },
    );
    assert_no_replica_apply_errors(&raft, 0);

    // Mutating operations (REPLAY, SQL INSERT, ClickHouse INSERT FORMAT JSONEachRow) must still
    // add one Raft log entry each and replicate cleanly.
    let before_replay = max_commit_index();
    let replay_payload = format!(r#"{{"query":"REPLAY '{seed_tid}' FROM STEP 0"}}"#);
    let (st, body) = http_post(&coord_addr, "/api/v1/query", "application/json", &replay_payload)
        .expect("REPLAY");
    assert_eq!(st, 200, "REPLAY failed: {body}");
    let after_replay = max_commit_index();
    assert_eq!(
        after_replay,
        before_replay + 1,
        "REPLAY must commit one entry to the Raft log"
    );

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"INSERT INTO items VALUES (1, 'a')"}"#,
    )
    .expect("SQL INSERT");
    assert_eq!(st, 200, "SQL INSERT failed: {body}");
    let after_insert = max_commit_index();
    assert_eq!(
        after_insert,
        after_replay + 1,
        "SQL INSERT must commit one entry to the Raft log"
    );

    let (st, body) = http_post(
        &coord_addr,
        "/",
        "text/plain",
        "INSERT INTO items FORMAT JSONEachRow\n{\"id\":2,\"val\":\"b\"}\n",
    )
    .expect("ClickHouse JSONEachRow INSERT");
    assert_eq!(st, 200, "ClickHouse INSERT FORMAT JSONEachRow failed: {body}");
    let after_ch_insert = max_commit_index();
    assert_eq!(
        after_ch_insert,
        after_insert + 1,
        "ClickHouse INSERT FORMAT JSONEachRow must commit one entry to the Raft log"
    );

    wait_all_applied(after_ch_insert);
    assert_no_replica_apply_errors(&raft, 0);

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"SELECT count() AS c FROM items"}"#,
    )
    .expect("SELECT count() FROM items");
    assert_eq!(st, 200, "SELECT count() FROM items failed: {body}");
    let parsed = json::parse(&body).unwrap();
    let cnt = parsed
        .get("rows")
        .and_then(JsonValue::as_array)
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("c"))
        .and_then(JsonValue::as_u64);
    assert_eq!(cnt, Some(2), "expected 2 rows in items: {body}");
}

#[test]
fn single_shard_multiraft_with_readers_routes_prove_trace_and_listen_to_leader() {
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("raft_readers_{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    let leader = wait_for_shard_leader(&raft, 0);
    wait_until(Duration::from_secs(15), "shard 0 voters caught up", || {
        let ci = raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        ci >= 1
            && raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("last_applied")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= ci
            })
    });

    // Mock reader server: answers SELECT 1 with a sentinel so we verify reader routing is active,
    // and rejects any other SQL with 500 + increments `unexpected_hits`.
    let reader_select_hits = Arc::new(AtomicU64::new(0));
    let reader_unexpected_hits = Arc::new(AtomicU64::new(0));
    let reader_stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let reader_addr = listener.local_addr().unwrap();
    let sel_hits_t = Arc::clone(&reader_select_hits);
    let unexp_hits_t = Arc::clone(&reader_unexpected_hits);
    let stop_t = Arc::clone(&reader_stop);
    let reader_thread = thread::spawn(move || {
        while !stop_t.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 16 * 1024];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let (status, resp_body) = if req_text.starts_with("GET /readyz")
                        || req_text.starts_with("GET /health")
                    {
                        (200u16, r#"{"ready":true}"#.to_string())
                    } else if req_text.contains("SELECT 1") {
                        sel_hits_t.fetch_add(1, Ordering::AcqRel);
                        (
                            200u16,
                            r#"{"columns":["reader_sentinel"],"rows":[{"reader_sentinel":999}],"row_count":1}"#.to_string(),
                        )
                    } else {
                        unexp_hits_t.fetch_add(1, Ordering::AcqRel);
                        (500u16, r#"{"error":"reader cannot serve this statement"}"#.to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nX-TrajectDB-Served-Shard: 0\r\nX-TrajectDB-Raft-Index: 99\r\nX-TrajectDB-Checkpoint-Age-Ms: 5\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!(
        "0={}|{}|{}",
        c.endpoints[0], c.endpoints[1], c.endpoints[2]
    );
    let reader_ep = format!("http://{reader_addr}");
    c.start_coordinator(&[
        "--multi-raft-shards",
        &map,
        "--shards",
        &reads,
        "--reader-endpoints",
        &reader_ep,
        "--read-routing-policy",
        "readers-only",
    ]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    // Seed a trace and an event through the coordinator (writes replicate via Multi-Raft leader).
    let tid = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0";
    let span = format!(
        r#"{{"trace_id":"{tid}","span_id":"b1b2b3b4b5b6b7b8","name":"reader-split-seed","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
    );
    let (st, body) =
        http_post(&coord_addr, "/api/v1/spans", "application/json", &span).expect("seed span");
    assert!(st == 200 || st == 201, "seed span failed ({st}): {body}");
    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"NOTIFY 'reader_ch', 'live-evt'"}"#,
    )
    .expect("seed NOTIFY");
    assert_eq!(st, 200, "seed NOTIFY failed: {body}");

    let commit_before = raft_group_status(&leader, 0)
        .get("commit_index")
        .and_then(JsonValue::as_u64)
        .unwrap();
    wait_until(Duration::from_secs(15), "voters caught up to commit_before", || {
        raft.iter().all(|addr| {
            raft_group_status(addr, 0)
                .get("last_applied")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
                >= commit_before
        })
    });

    // Positive control: SELECT 1 is served by the configured reader server.
    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"SELECT 1"}"#,
    )
    .expect("SELECT 1 via reader");
    assert_eq!(st, 200, "SELECT 1 failed: {body}");
    assert!(body.contains("999"), "SELECT 1 must hit mock reader: {body}");
    assert!(reader_select_hits.load(Ordering::Acquire) >= 1);

    // PROVE TRACE and LISTEN must route directly to the shard leader instead of reader servers
    // without entering the Raft log.
    let prove_payload = format!(r#"{{"query":"PROVE TRACE '{tid}'"}}"#);
    let (st, body) = http_post(&coord_addr, "/api/v1/query", "application/json", &prove_payload)
        .expect("PROVE TRACE with readers");
    assert_eq!(st, 200, "PROVE TRACE with readers failed: {body}");
    assert!(body.contains("trace_inclusion"), "PROVE TRACE body: {body}");

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"LISTEN 'reader_ch'"}"#,
    )
    .expect("LISTEN with readers");
    assert_eq!(st, 200, "LISTEN with readers failed: {body}");
    assert!(body.contains("live-evt"), "LISTEN body: {body}");

    assert_eq!(
        reader_unexpected_hits.load(Ordering::Acquire),
        0,
        "PROVE TRACE and LISTEN must never be sent to reader servers"
    );
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "PROVE TRACE and LISTEN must not advance Raft commit_index"
    );
    assert_no_replica_apply_errors(&raft, 0);

    reader_stop.store(true, Ordering::Release);
    let _ = reader_thread.join();
}


/// Spawn a 3-node single-shard Multi-Raft cluster (`Cluster` + `(raft_addrs, leader_addr)`).
fn spawn_three_node_multiraft_cluster(label: &str) -> (Cluster, Vec<String>, String) {
    let mut c = Cluster::fixture();
    let raft: Vec<String> = (0..3).map(|_| free_addr()).collect();
    let peers = format!("1={},2={},3={}", raft[0], raft[1], raft[2]);
    for (i, addr) in raft.iter().enumerate() {
        let data = c.dir.join(format!("{label}_{i}"));
        let node_id = (i + 1).to_string();
        let url = c.spawn(&[
            "serve",
            "--data",
            data.to_str().unwrap(),
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id,
            "--multi-raft-bind",
            addr,
            "--multi-raft-peers",
            &peers,
            "--multi-raft-heartbeat-ms",
            "40",
            "--multi-raft-election-timeout-ms",
            "300",
        ]);
        c.endpoints.push(url);
    }
    for url in &c.endpoints {
        wait_healthy(url);
    }
    let leader = wait_for_shard_leader(&raft, 0);
    wait_until(Duration::from_secs(15), "shard 0 voters caught up", || {
        let ci = raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        ci >= 1
            && raft.iter().all(|addr| {
                raft_group_status(addr, 0)
                    .get("last_applied")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    >= ci
            })
    });
    (c, raft, leader)
}

#[test]
fn prove_trace_then_new_coordinator_starting_with_follower_verifies_valid_true() {
    let (mut c, raft, leader) = spawn_three_node_multiraft_cluster("prove_verify");
    let map1 = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads1 = format!("0={}|{}|{}", c.endpoints[0], c.endpoints[1], c.endpoints[2]);
    c.start_coordinator(&["--multi-raft-shards", &map1, "--shards", &reads1]);
    let coord1_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let tid = "5152535455565758595a5b5c5d5e5f60";
    let span = format!(
        r#"{{"trace_id":"{tid}","span_id":"6162636465666768","name":"proof-span","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
    );
    let (st, body) =
        http_post(&coord1_addr, "/api/v1/spans", "application/json", &span).expect("seed span");
    assert!(st == 200 || st == 201, "seed span ({st}): {body}");

    let commit_before = raft_group_status(&leader, 0)
        .get("commit_index")
        .and_then(JsonValue::as_u64)
        .unwrap();

    // 1. Run PROVE TRACE via Coordinator 1 (executes on leader without entering Raft log).
    let prove_payload = format!(r#"{{"query":"PROVE TRACE '{tid}'"}}"#);
    let (st, body) = http_post(&coord1_addr, "/api/v1/query", "application/json", &prove_payload)
        .expect("PROVE TRACE");
    assert_eq!(st, 200, "PROVE TRACE failed: {body}");
    let parsed = json::parse(&body).expect("parse PROVE TRACE response");
    let proof_json = parsed
        .get("rows")
        .and_then(JsonValue::as_array)
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("proof_json"))
        .and_then(JsonValue::as_str)
        .unwrap_or_else(|| panic!("missing proof_json in PROVE TRACE response: {body}"))
        .to_string();

    // 2. Start a NEW coordinator whose replica list does NOT start with the current leader.
    let leader_idx = raft
        .iter()
        .position(|a| a == &leader)
        .expect("leader index in raft list");
    let order = [
        (leader_idx + 1) % 3,
        (leader_idx + 2) % 3,
        leader_idx,
    ];
    assert_ne!(order[0], leader_idx);
    let map2 = format!(
        "0={}@{}|{}+{}@{}|{}+{}@{}|{}",
        order[0] + 1,
        c.endpoints[order[0]],
        raft[order[0]],
        order[1] + 1,
        c.endpoints[order[1]],
        raft[order[1]],
        order[2] + 1,
        c.endpoints[order[2]],
        raft[order[2]],
    );
    let reads2 = format!(
        "0={}|{}|{}",
        c.endpoints[order[0]], c.endpoints[order[1]], c.endpoints[order[2]]
    );
    let state2 = c.dir.join("state_coord2");
    let coord2_url = c.launch(&[
        "coordinator",
        "--state-dir",
        state2.to_str().unwrap(),
        "--multi-raft-shards",
        &map2,
        "--shards",
        &reads2,
    ]);
    let coord2_addr = coord2_url.strip_prefix("http://").unwrap().to_string();

    // 3. Send VERIFY PROOF through Coordinator 2: must route to the leader and verify valid:true.
    let escaped_proof = proof_json.replace('\'', "''");
    let verify_sql = format!("VERIFY PROOF '{escaped_proof}'");
    let verify_payload = format!(
        r#"{{"query":{}}}"#,
        JsonValue::String(verify_sql).to_canonical_string()
    );
    let (st, body) = http_post(&coord2_addr, "/api/v1/query", "application/json", &verify_payload)
        .expect("VERIFY PROOF");
    assert_eq!(st, 200, "VERIFY PROOF failed: {body}");
    let vparsed = json::parse(&body).expect("parse VERIFY PROOF response");
    let valid = vparsed
        .get("rows")
        .and_then(JsonValue::as_array)
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("valid"))
        .and_then(JsonValue::as_bool);
    assert_eq!(
        valid,
        Some(true),
        "VERIFY PROOF via follower-first coordinator must return valid:true: {body}"
    );
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "PROVE TRACE + VERIFY PROOF must not advance Raft commit_index"
    );
    assert_no_replica_apply_errors(&raft, 0);
}

#[test]
fn leader_local_read_after_leader_change_and_beside_notify_loop() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let (mut c, raft, old_leader) = spawn_three_node_multiraft_cluster("leader_switch_notify");
    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}|{}|{}", c.endpoints[0], c.endpoints[1], c.endpoints[2]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let tid = "7172737475767778797a7b7c7d7e7f80";
    let span = format!(
        r#"{{"trace_id":"{tid}","span_id":"8182838485868788","name":"switch-span","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
    );
    let (st, body) =
        http_post(&coord_addr, "/api/v1/spans", "application/json", &span).expect("seed span");
    assert!(st == 200 || st == 201, "seed span ({st}): {body}");

    // 1. Force a leader change by stopping the current leader so one of the two remaining
    //    voters wins election in a higher term, then send leader-local reads immediately after.
    let old_idx = raft
        .iter()
        .position(|a| a == &old_leader)
        .expect("old leader index");
    let old_term = raft_group_status(&old_leader, 0)
        .get("current_term")
        .and_then(JsonValue::as_u64)
        .unwrap();
    c.stop(old_idx);
    let live_raft: Vec<String> = raft
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != old_idx)
        .map(|(_, a)| a.clone())
        .collect();
    wait_until(Duration::from_secs(15), "new leader elected", || {
        live_raft.iter().any(|addr| {
            let Some((200, body)) = http_get(addr, "/raft/group/0/status") else {
                return false;
            };
            let Ok(st) = json::parse(&body) else {
                return false;
            };
            st.get("role").and_then(JsonValue::as_str) == Some("LEADER")
                && st
                    .get("current_term")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0)
                    > old_term
        })
    });

    // Immediately issue leader-local statements right after the leadership change.
    let prove_payload = format!(r#"{{"query":"PROVE TRACE '{tid}'"}}"#);
    let (st, body) = http_post(&coord_addr, "/api/v1/query", "application/json", &prove_payload)
        .expect("PROVE TRACE right after leader change");
    assert_eq!(
        st, 200,
        "PROVE TRACE immediately after leader change must return 200: {body}"
    );
    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CHECK TABLE spans"}"#,
    )
    .expect("CHECK TABLE right after leader change");
    assert_eq!(
        st, 200,
        "CHECK TABLE immediately after leader change must return 200: {body}"
    );

    // 2. Run a continuous NOTIFY loop while concurrently executing leader-local statements.
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let coord_bg = coord_addr.clone();
    let notify_thread = thread::spawn(move || {
        let mut i = 0u64;
        while !stop_bg.load(Ordering::Acquire) && i < 60 {
            let payload = format!(r#"{{"query":"NOTIFY 'busy_ch', 'evt-{i}'"}}"#);
            let (st, body) = http_post(&coord_bg, "/api/v1/query", "application/json", &payload)
                .unwrap_or_else(|| panic!("NOTIFY #{i} failed"));
            assert_eq!(st, 200, "NOTIFY #{i} failed: {body}");
            i += 1;
        }
        i
    });

    // Give the NOTIFY loop a moment to start writing.
    thread::sleep(Duration::from_millis(60));
    for round in 0..8 {
        let (st, body) = http_post(
            &coord_addr,
            "/api/v1/query",
            "application/json",
            r#"{"query":"LISTEN 'busy_ch'"}"#,
        )
        .unwrap_or_else(|| panic!("LISTEN round {round} failed"));
        assert_eq!(st, 200, "LISTEN beside NOTIFY loop round {round}: {body}");

        let (st, body) =
            http_post(&coord_addr, "/api/v1/query", "application/json", &prove_payload)
                .unwrap_or_else(|| panic!("PROVE TRACE round {round} failed"));
        assert_eq!(
            st, 200,
            "PROVE TRACE beside NOTIFY loop round {round}: {body}"
        );
    }
    stop.store(true, Ordering::Release);
    let notifies = notify_thread.join().expect("NOTIFY thread panicked");
    assert!(notifies >= 1, "expected NOTIFY loop to run at least once");
    assert_no_replica_apply_errors(&live_raft, 0);
}

#[test]
fn four_long_leader_local_reads_allow_insert_and_refuse_fifth_then_succeed() {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardLeaderRouter,
        ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::{DbConfig, TrajectDb};

    let _serial = IN_PROCESS_LEADER_LOCAL_READ_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = std::env::temp_dir().join(format!("tra211-conc4-{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    let mut dbs = Vec::new();
    let mut nodes = Vec::new();
    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 25;
        cfg.election_timeout_ms = 140;
        cfg.snapshot_threshold = 4096;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open db"),
        );
        db.set_multi_raft_replica_guard(true);
        db.init_multi_raft_attestation_keys();
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    wait_until(Duration::from_secs(10), "3-node leader elected", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        })
    });
    let leader_idx = nodes
        .iter()
        .position(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader)
        })
        .expect("leader idx");
    let leader_addr = nodes[leader_idx].addr().to_string();

    // Create a table so we can confirm an INSERT commits while 4 reads are held open.
    router
        .propose_ddl_quorum(
            0,
            "CREATE TABLE conc_items (id Int64) ENGINE = MergeTree ORDER BY id".into(),
            None,
            Duration::from_secs(10),
        )
        .expect("create conc_items");

    // Install a hook that parks the first 4 leader-local reads inside step 3d.
    let gate = Arc::new((Mutex::new((0usize, false)), Condvar::new()));
    let hook_gate = gate.clone();
    let active_hook = Arc::new(AtomicBool::new(true));
    let hook_flag = active_hook.clone();
    nodes[leader_idx]
        .shard_group(0)
        .unwrap()
        .set_test_leader_local_read_hook(Some(Arc::new(move |_group| {
            if !hook_flag.load(Ordering::Acquire) {
                return;
            }
            let (lock, cv) = &*hook_gate;
            let mut st = lock.lock().unwrap();
            st.0 += 1;
            cv.notify_all();
            while !st.1 {
                st = cv.wait(st).unwrap();
            }
        })));

    // Spawn 4 concurrent leader-local reads that will all park inside the hook.
    let mut read_handles = Vec::new();
    for i in 0..4 {
        let addr = leader_addr.clone();
        read_handles.push(thread::spawn(move || {
            let body = br#"{"query":"CHECK TABLE spans"}"#;
            let (st, raw) = propose_direct_http(
                &addr,
                "POST",
                "/api/v1/query",
                "",
                body,
                Some("application/json"),
            );
            let (http_st, decoded) =
                decode_direct_propose_http_reply(st, &raw, &format!("held read #{i}"));
            assert_eq!(http_st, 200, "held read #{i}: {decoded}");
        }));
    }

    // Wait until all 4 leader-local reads are held open.
    {
        let (lock, cv) = &*gate;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut st = lock.lock().unwrap();
        while st.0 < 4 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for 4 held reads (got {})", st.0);
            st = cv.wait_timeout(st, rem).unwrap().0;
        }
    }

    // While all 4 reads are held open, an INSERT must still commit cleanly on all 3 servers.
    let mut ins_hdrs = BTreeMap::new();
    ins_hdrs.insert("content-type".into(), "application/json".into());
    let insert_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"query":"INSERT INTO conc_items VALUES (42)"}"#,
        ),
        headers: ins_hdrs,
        auth_token: None,
        principal: None,
    };
    let ins_receipt = router
        .propose_cmd_with_failover(0, &insert_cmd, None, Duration::from_secs(10))
        .expect("INSERT must commit while 4 leader-local reads are held open");
    assert_eq!(ins_receipt.http_status, Some(200));

    wait_until(Duration::from_secs(10), "all 3 replicas hold inserted row", || {
        dbs.iter().all(|db| {
            db.query("SELECT count() AS c FROM conc_items")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(JsonValue::as_i64))
                == Some(1)
        })
    });

    // The 5th concurrent leader-local read must be refused with HTTP 503 class `unavailable`.
    let (fifth_st, fifth_raw) = propose_direct_http(
        &leader_addr,
        "POST",
        "/api/v1/query",
        "",
        br#"{"query":"CHECK TABLE spans"}"#,
        Some("application/json"),
    );
    assert_eq!(fifth_st, 503, "5th read expected 503: {fifth_raw}");
    let fifth_json = json::parse(&fifth_raw).expect("parse 5th read 503 JSON");
    assert_eq!(
        fifth_json.get("error_class").and_then(JsonValue::as_str),
        Some("unavailable"),
        "5th read refusal must carry error_class=unavailable: {fifth_raw}"
    );

    // Release the 4 held reads and disable the hook.
    active_hook.store(false, Ordering::Release);
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cv.notify_all();
    }
    for h in read_handles {
        h.join().expect("held read thread panicked");
    }
    nodes[leader_idx]
        .shard_group(0)
        .unwrap()
        .set_test_leader_local_read_hook(None);

    // Now the 5th read succeeds with HTTP 200.
    let (retry_st, retry_raw) = propose_direct_http(
        &leader_addr,
        "POST",
        "/api/v1/query",
        "",
        br#"{"query":"CHECK TABLE spans"}"#,
        Some("application/json"),
    );
    let (http_st, decoded) =
        decode_direct_propose_http_reply(retry_st, &retry_raw, "5th read retry");
    assert_eq!(http_st, 200, "5th read retry failed: {decoded}");

    for n in &nodes {
        let st = n.shard_status(0).unwrap();
        assert_eq!(st.apply_error_count, 0, "node {} apply error: {:?}", n.node_id(), st.last_apply_error);
    }
    drop(nodes);
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn leader_loses_lead_during_local_read_client_gets_new_leader_answer() {
    use std::collections::{BTreeMap, HashMap};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use trajectdb::cluster::multi_raft::{
        MultiRaftClusterNode, MultiRaftCmd, MultiRaftNodeConfig, ShardLeaderRouter,
        ShardReplicaEndpoint,
    };
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::{DbConfig, TrajectDb};

    let _serial = IN_PROCESS_LEADER_LOCAL_READ_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let dir = std::env::temp_dir().join(format!("tra211-lostlead-{}", SpanId::new_random().to_hex()));
    fs::create_dir_all(&dir).unwrap();

    let mut dbs = Vec::new();
    let mut nodes: Vec<Arc<MultiRaftClusterNode>> = Vec::new();
    let mut key_ids = Vec::new();
    for i in 1..=3u64 {
        let mut cfg = MultiRaftNodeConfig::new(i, "127.0.0.1:0", dir.join(format!("mr_{i}")));
        cfg.heartbeat_ms = 25;
        cfg.election_timeout_ms = 140;
        cfg.snapshot_threshold = 4096;
        nodes.push(MultiRaftClusterNode::spawn(cfg).expect("spawn raft node"));
    }
    for (idx, node) in nodes.iter().enumerate() {
        let nid = (idx + 1) as u64;
        let db = Arc::new(
            TrajectDb::open(DbConfig::new(dir.join(format!("db_{nid}")))).expect("open db"),
        );
        db.set_multi_raft_replica_guard(true);
        db.init_multi_raft_attestation_keys();
        key_ids.push(db.attestation_verifying_key().unwrap().key_id());
        dbs.push(db.clone());
        let peers: HashMap<u64, String> = nodes
            .iter()
            .filter(|n| n.node_id() != nid)
            .map(|n| (n.node_id(), n.addr().to_string()))
            .collect();
        node.add_shard(0, peers, db, None).expect("add shard 0");
    }

    let mut topology: HashMap<u32, Vec<ShardReplicaEndpoint>> = HashMap::new();
    topology.insert(
        0,
        nodes
            .iter()
            .map(|n| ShardReplicaEndpoint {
                node_id: n.node_id(),
                shard_id: 0,
                raft_addr: n.addr().to_string(),
                http_addr: n.addr().to_string(),
            })
            .collect(),
    );
    let router = ShardLeaderRouter::with_replicas(topology, None, "localhost");

    wait_until(Duration::from_secs(10), "3-node leader elected", || {
        nodes.iter().any(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader && s.commit_index >= 1)
        })
    });
    let old_idx = nodes
        .iter()
        .position(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.role == RaftRole::Leader)
        })
        .expect("old leader idx");
    let old_term = nodes[old_idx].shard_status(0).unwrap().current_term;

    // Seed a span so PROVE TRACE succeeds on whichever node leads.
    let tid = "9192939495969798999a9b9c9d9e9fa0";
    let mut seed_hdrs = BTreeMap::new();
    seed_hdrs.insert("content-type".into(), "application/json".into());
    let seed_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/spans".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            format!(
                r#"{{"trace_id":"{tid}","span_id":"a1a2a3a4a5a6a7a8","name":"lostlead-span","kind":"INTERNAL","start_time_ns":1700000000000000000,"end_time_ns":1700000001000000000}}"#
            )
            .as_bytes(),
        ),
        headers: seed_hdrs,
        auth_token: None,
        principal: None,
    };
    let seed_receipt = router
        .propose_cmd_with_failover(0, &seed_cmd, None, Duration::from_secs(10))
        .expect("seed span");
    wait_until(Duration::from_secs(10), "all 3 replicas applied seed span", || {
        nodes.iter().all(|n| {
            n.shard_status(0)
                .is_ok_and(|s| s.last_applied >= seed_receipt.index)
        })
    });

    // Install a one-shot hook on the old leader: during the local read (before step 3f re-checks
    // leadership), gracefully transfer leadership to a follower so the old leader steps down
    // and a new leader wins a higher term.
    let fired = Arc::new(AtomicBool::new(false));
    let fired_hook = fired.clone();
    let elected_new_idx = Arc::new(AtomicUsize::new(usize::MAX));
    let elected_new_idx_hook = elected_new_idx.clone();
    let old_node_hook = nodes[old_idx].clone();
    let all_nodes_hook = nodes.clone();
    nodes[old_idx]
        .shard_group(0)
        .unwrap()
        .set_test_leader_local_read_hook(Some(Arc::new(move |_group| {
            if fired_hook.swap(true, Ordering::AcqRel) {
                return;
            }
            let transferred = old_node_hook.transfer_all_leaderships_gracefully(Duration::from_secs(5));
            assert!(transferred >= 1, "expected graceful leadership transfer during local read");
            let mut found = None;
            wait_until(Duration::from_secs(10), "new leader elected after graceful transfer", || {
                for (idx, node) in all_nodes_hook.iter().enumerate() {
                    if idx == old_idx {
                        continue;
                    }
                    if node
                        .shard_status(0)
                        .is_ok_and(|s| s.role == RaftRole::Leader && s.current_term > old_term)
                    {
                        found = Some(idx);
                        return true;
                    }
                }
                false
            });
            elected_new_idx_hook.store(found.unwrap(), Ordering::Release);
        })));

    // Issue `SHOW ATTESTATION PUBLIC KEY` through the failover router: the old leader must
    // discard its answer at step 3f and return NotLeader, and the client must get the new
    // leader's attestation key (proving the answer came from the new leader).
    let mut read_hdrs = BTreeMap::new();
    read_hdrs.insert("content-type".into(), "application/json".into());
    let read_cmd = MultiRaftCmd::ApplyLocalHttpWrite {
        fencing_term: 0,
        method: "POST".into(),
        path: "/api/v1/query".into(),
        query: String::new(),
        body_b64: trajectdb::codec::base64::base64_encode(
            br#"{"query":"SHOW ATTESTATION PUBLIC KEY"}"#,
        ),
        headers: read_hdrs,
        auth_token: None,
        principal: None,
    };
    let receipt = router
        .propose_cmd_with_failover(0, &read_cmd, None, Duration::from_secs(15))
        .expect("failover after leadership loss during local read must succeed");

    assert!(fired.load(Ordering::Acquire), "leadership-loss hook must have fired");
    let new_idx = elected_new_idx.load(Ordering::Acquire);
    assert!(new_idx < nodes.len() && new_idx != old_idx, "expected distinct new leader idx, got {new_idx}");
    assert_eq!(receipt.http_status, Some(200));
    assert_eq!(
        receipt.leader_id,
        nodes[new_idx].node_id(),
        "receipt must come from the new leader"
    );
    let body_bytes = trajectdb::codec::base64::base64_decode(
        receipt.http_body_b64.as_deref().unwrap_or(""),
    )
    .expect("decode response body");
    let body_str = String::from_utf8_lossy(&body_bytes);
    assert!(
        body_str.contains(&key_ids[new_idx]),
        "client must receive the new leader's key_id ({}) in response: {body_str}",
        key_ids[new_idx]
    );
    assert!(
        !body_str.contains(&key_ids[old_idx]),
        "client must NOT receive the old leader's key_id ({}) in response: {body_str}",
        key_ids[old_idx]
    );

    nodes[old_idx]
        .shard_group(0)
        .unwrap()
        .set_test_leader_local_read_hook(None);
    for n in &nodes {
        let st = n.shard_status(0).unwrap();
        assert_eq!(st.apply_error_count, 0, "node {} apply error: {:?}", n.node_id(), st.last_apply_error);
    }
    drop(nodes);
    drop(dbs);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn direct_propose_streams_1025_rows_to_completion() {
    let (mut c, raft, leader) = spawn_three_node_multiraft_cluster("stream_1025");
    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}|{}|{}", c.endpoints[0], c.endpoints[1], c.endpoints[2]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CREATE TABLE big_stream (id Int64) ENGINE = MergeTree ORDER BY id"}"#,
    )
    .expect("CREATE TABLE big_stream");
    assert_eq!(st, 200, "CREATE TABLE big_stream: {body}");

    // Insert 1,025 rows via ClickHouse HTTP JSONEachRow (replicated through Multi-Raft).
    let mut ndjson = String::from("INSERT INTO big_stream FORMAT JSONEachRow\n");
    for id in 0..1025i64 {
        ndjson.push_str(&format!("{{\"id\":{id}}}\n"));
    }
    let (st, body) =
        http_post(&coord_addr, "/", "text/plain", &ndjson).expect("insert 1025 rows");
    assert_eq!(st, 200, "insert 1025 rows failed: {body}");

    let commit_before = raft_group_status(&leader, 0)
        .get("commit_index")
        .and_then(JsonValue::as_u64)
        .unwrap();
    wait_until(Duration::from_secs(15), "all voters applied 1025 rows", || {
        raft.iter().all(|addr| {
            raft_group_status(addr, 0)
                .get("last_applied")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0)
                >= commit_before
        })
    });

    // Send `SELECT id FROM big_stream ORDER BY id` directly to `/raft/group/0/propose`.
    // 1,025 rows triggers chunked streaming (`> 1024`), so step 3e must drain all chunks.
    let (prop_st, prop_raw) = propose_direct_http(
        &leader,
        "POST",
        "/api/v1/query",
        "",
        br#"{"query":"SELECT id FROM big_stream ORDER BY id"}"#,
        Some("application/json"),
    );
    let (http_st, decoded) =
        decode_direct_propose_http_reply(prop_st, &prop_raw, "direct propose 1025 rows");
    assert_eq!(http_st, 200, "direct propose 1025 rows HTTP {http_st}: {decoded}");
    let v = json::parse(&decoded).expect("parse 1025-row JSON");
    assert_eq!(
        v.get("row_count").and_then(JsonValue::as_u64),
        Some(1025),
        "expected row_count=1025"
    );
    let rows = v
        .get("rows")
        .and_then(JsonValue::as_array)
        .expect("rows array");
    assert_eq!(rows.len(), 1025, "must receive all 1,025 streamed rows");
    assert_eq!(rows.first().and_then(|r| r.get("id")).and_then(JsonValue::as_i64), Some(0));
    assert_eq!(rows.last().and_then(|r| r.get("id")).and_then(JsonValue::as_i64), Some(1024));
    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "direct propose SELECT must not advance Raft commit_index"
    );
    assert_no_replica_apply_errors(&raft, 0);
}

#[test]
fn fresh_multiraft_servers_answer_readonly_attestation_key_200() {
    let (c, raft, _leader) = spawn_three_node_multiraft_cluster("fresh_att_key");

    // Immediately after a fresh start (with zero prior PROVE TRACE or writes), every one of the
    // three Multi-Raft servers must answer `GET /api/v1/security/attestation-key` marked
    // read-only with HTTP 200.
    for (idx, ep) in c.endpoints.iter().enumerate() {
        let addr = ep.strip_prefix("http://").unwrap();
        let (st, body) = http_get_with_headers(
            addr,
            "/api/v1/security/attestation-key",
            &[("X-TrajectDB-Read-Only", "1")],
        )
        .unwrap_or_else(|| panic!("server {idx} GET attestation-key (header) failed"));
        assert_eq!(
            st, 200,
            "server {idx} fresh read-only header attestation-key expected 200: {body}"
        );
        let parsed = json::parse(&body).expect("parse attestation-key JSON");
        assert!(
            parsed
                .get("key_id")
                .and_then(JsonValue::as_str)
                .is_some_and(|k| !k.is_empty()),
            "server {idx} missing key_id: {body}"
        );

        let (st_q, body_q) = http_get(addr, "/api/v1/security/attestation-key?readonly=1")
            .unwrap_or_else(|| panic!("server {idx} GET attestation-key (?readonly=1) failed"));
        assert_eq!(
            st_q, 200,
            "server {idx} fresh ?readonly=1 attestation-key expected 200: {body_q}"
        );
    }
    assert_no_replica_apply_errors(&raft, 0);
}

#[test]
fn superuser_admin_key_prepare_execute_ch_http_and_query_with_and_without_database_header() {
    let (mut c, raft, leader) = spawn_three_node_multiraft_cluster("su_admin_exec");
    let map = format!(
        "0=1@{}|{}+2@{}|{}+3@{}|{}",
        c.endpoints[0], raft[0], c.endpoints[1], raft[1], c.endpoints[2], raft[2]
    );
    let reads = format!("0={}|{}|{}", c.endpoints[0], c.endpoints[1], c.endpoints[2]);
    c.start_coordinator(&["--multi-raft-shards", &map, "--shards", &reads]);
    let coord_addr = c.coord.strip_prefix("http://").unwrap().to_string();

    let admin_key = "pr325-admin-superuser-key";
    let (st, body) = http_post(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        &format!(r#"{{"query":"CREATE ROLE admin SUPERUSER WRITE API_KEY '{admin_key}'"}}"#),
    )
    .expect("CREATE ROLE admin");
    assert_eq!(st, 200, "CREATE ROLE admin failed: {body}");

    let (st, body) = http_post_with_headers(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"CREATE DATABASE analytics"}"#,
        &[("Authorization", &format!("Bearer {admin_key}"))],
    )
    .expect("CREATE DATABASE analytics");
    assert_eq!(st, 200, "CREATE DATABASE analytics failed: {body}");

    let auth_header = format!("Bearer {admin_key}");
    let auth_only = [("Authorization", auth_header.as_str())];
    let auth_with_db_analytics = [
        ("Authorization", auth_header.as_str()),
        ("X-ClickHouse-Database", "analytics"),
    ];
    let auth_with_db_default = [
        ("Authorization", auth_header.as_str()),
        ("X-ClickHouse-Database", "default"),
    ];

    // 1. ClickHouse HTTP POST /: PREPARE and EXECUTE with admin superuser API key -> 200 each.
    let (st, body) = http_post_with_headers(
        &coord_addr,
        "/",
        "text/plain",
        "PREPARE p_ch AS SELECT 1",
        &auth_only,
    )
    .expect("POST / PREPARE p_ch");
    assert_eq!(st, 200, "POST / PREPARE p_ch: {body}");
    let (st, body) = http_post_with_headers(
        &coord_addr,
        "/",
        "text/plain",
        "EXECUTE p_ch",
        &auth_only,
    )
    .expect("POST / EXECUTE p_ch");
    assert_eq!(st, 200, "POST / EXECUTE p_ch: {body}");

    // 2. POST /api/v1/query WITH X-ClickHouse-Database (both non-default and default) -> 200 each.
    for (db_label, hdrs, name) in [
        ("analytics", &auth_with_db_analytics[..], "p_db_analytics"),
        ("default", &auth_with_db_default[..], "p_db_default"),
    ] {
        let (st, body) = http_post_with_headers(
            &coord_addr,
            "/api/v1/query",
            "application/json",
            &format!(r#"{{"query":"PREPARE {name} AS SELECT 1"}}"#),
            hdrs,
        )
        .unwrap_or_else(|| panic!("POST /api/v1/query ({db_label}) PREPARE {name} failed"));
        assert_eq!(st, 200, "POST /api/v1/query ({db_label}) PREPARE {name}: {body}");
        let (st, body) = http_post_with_headers(
            &coord_addr,
            "/api/v1/query",
            "application/json",
            &format!(r#"{{"query":"EXECUTE {name}"}}"#),
            hdrs,
        )
        .unwrap_or_else(|| panic!("POST /api/v1/query ({db_label}) EXECUTE {name} failed"));
        assert_eq!(st, 200, "POST /api/v1/query ({db_label}) EXECUTE {name}: {body}");
    }

    // 3. POST /api/v1/query WITHOUT X-ClickHouse-Database -> 200 each.
    let (st, body) = http_post_with_headers(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"PREPARE p_plain AS SELECT 1"}"#,
        &auth_only,
    )
    .expect("POST /api/v1/query PREPARE p_plain");
    assert_eq!(st, 200, "POST /api/v1/query PREPARE p_plain: {body}");
    let (st, body) = http_post_with_headers(
        &coord_addr,
        "/api/v1/query",
        "application/json",
        r#"{"query":"EXECUTE p_plain"}"#,
        &auth_only,
    )
    .expect("POST /api/v1/query EXECUTE p_plain");
    assert_eq!(st, 200, "POST /api/v1/query EXECUTE p_plain: {body}");

    // 4. `EXECUTE nosuch` on all three ways: refused with not found and nothing appended to log.
    let commit_before = raft_group_status(&leader, 0)
        .get("commit_index")
        .and_then(JsonValue::as_u64)
        .unwrap();
    let (st, body) = http_post_with_headers(
        &coord_addr,
        "/",
        "text/plain",
        "EXECUTE nosuch",
        &auth_only,
    )
    .expect("POST / EXECUTE nosuch");
    assert_eq!(st, 404, "POST / EXECUTE nosuch expected 404: {body}");
    assert!(
        body.contains("prepared statement 'nosuch' not found"),
        "POST / EXECUTE nosuch body: {body}"
    );

    for (label, hdrs) in [
        ("with X-ClickHouse-Database", &auth_with_db_analytics[..]),
        ("without X-ClickHouse-Database", &auth_only[..]),
    ] {
        let (st, body) = http_post_with_headers(
            &coord_addr,
            "/api/v1/query",
            "application/json",
            r#"{"query":"EXECUTE nosuch"}"#,
            hdrs,
        )
        .unwrap_or_else(|| panic!("POST /api/v1/query ({label}) EXECUTE nosuch failed"));
        assert_eq!(
            st, 404,
            "POST /api/v1/query ({label}) EXECUTE nosuch expected 404: {body}"
        );
        assert!(
            body.contains("prepared statement 'nosuch' not found"),
            "POST /api/v1/query ({label}) EXECUTE nosuch body: {body}"
        );
    }

    assert_eq!(
        raft_group_status(&leader, 0)
            .get("commit_index")
            .and_then(JsonValue::as_u64),
        Some(commit_before),
        "EXECUTE nosuch must not append to the Raft log"
    );
    assert_no_replica_apply_errors(&raft, 0);
}
