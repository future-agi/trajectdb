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
