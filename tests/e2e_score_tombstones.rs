//! Multi-process and unit tests:
//! Direct Multi-Raft score and annotation tombstones (`is_deleted` / `_peerdb_is_deleted`)
//! across ClickHouse `POST /` and `POST /api/v1/scores` in no-auth, admin-key, and
//! tenant-scoped policy-role modes.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::cluster::multi_raft::MultiRaftCmd;
use trajectdb::codec::base64::base64_decode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::SpanId;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::wal::WalRecordType;
use trajectdb::{DbConfig, TrajectDb};

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra198_{label}_{}",
        SpanId::new_random().to_hex()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    /// Exit status of the child if it has already exited. Never blocks.
    fn try_wait(&mut self) -> Option<ExitStatus> {
        self.child.as_mut().and_then(|c| c.try_wait().ok().flatten())
    }
}

/// Panics with the exit status and captured stderr of `child` if it has already exited. A server
/// this test launched must stay up for the whole test, so an early exit is the failure to report.
fn panic_if_exited(child: &mut ChildGuard, label: &str, stderr_path: &Path) {
    if let Some(status) = child.try_wait() {
        let stderr = fs::read_to_string(stderr_path)
            .unwrap_or_else(|e| format!("<cannot read {}: {e}>", stderr_path.display()));
        panic!(
            "{label} exited ({status}) before the cluster was healthy; stderr ({}):\n{stderr}",
            stderr_path.display()
        );
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().map_err(|e| format!("bad addr {addr}: {e}"))?,
        Duration::from_secs(2),
    )
    .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let payload = body.unwrap_or(&[]);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write headers: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload)
            .map_err(|e| format!("write body: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read response: {e}"))?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| format!("missing status code in '{head}'"))?;
    Ok((status, raw[split + 4..].to_vec()))
}

fn wait_until<F>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {desc}");
}

fn query_score_values(
    http_addr: &str,
    score_id: &str,
    auth_hdr: Option<(&str, &str)>,
) -> Option<Vec<f64>> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "query".into(),
        JsonValue::String(format!(
            "SELECT score_id, value_num FROM scores WHERE score_id = '{score_id}'"
        )),
    );
    let body = JsonValue::Object(obj).to_canonical_string().into_bytes();
    let mut hdrs = vec![("Content-Type", "application/json")];
    if let Some(ah) = auth_hdr {
        hdrs.push(ah);
    }
    let (code, resp) = http_request(http_addr, "POST", "/api/v1/query", &hdrs, Some(&body)).ok()?;
    if code != 200 {
        eprintln!(
            "query_score_values({http_addr}, {score_id}) HTTP {code}: {}",
            String::from_utf8_lossy(&resp)
        );
        return None;
    }
    let s = std::str::from_utf8(&resp).ok()?;
    let v = json::parse(s).ok()?;
    let rows = v.get("rows")?.as_array()?;
    let mut out = Vec::new();
    for r in rows {
        if let Some(val) = r
            .get("value_num")
            .or_else(|| r.as_array().and_then(|a| a.get(1)))
            .and_then(|x| x.as_f64())
        {
            out.push(val);
        }
    }
    Some(out)
}

/// Versions of every `EvalDelete` WAL record on `http_addr` whose LSM key contains `score_id`
/// (payload is `[version u64 LE][lsm key]`), read through the admin WAL replication route.
fn eval_delete_versions(
    http_addr: &str,
    score_id: &str,
    auth_hdr: Option<(&str, &str)>,
) -> Option<Vec<u64>> {
    let mut hdrs = Vec::new();
    if let Some(ah) = auth_hdr {
        hdrs.push(ah);
    }
    let (code, resp) = http_request(
        http_addr,
        "GET",
        "/api/v1/replication/wal?from_lsn=0&limit=5000",
        &hdrs,
        None,
    )
    .ok()?;
    if code != 200 {
        eprintln!(
            "eval_delete_versions({http_addr}, {score_id}) HTTP {code}: {}",
            String::from_utf8_lossy(&resp)
        );
        return None;
    }
    let s = std::str::from_utf8(&resp).ok()?;
    let v = json::parse(s).ok()?;
    let entries = v.get("entries")?.as_array()?;
    let mut out = Vec::new();
    for e in entries {
        if e.get("type").and_then(|t| t.as_i64()) != Some(WalRecordType::EvalDelete as u8 as i64) {
            continue;
        }
        let p = base64_decode(e.get("payload_b64")?.as_str()?).ok()?;
        if p.len() < 8 {
            return None;
        }
        if std::str::from_utf8(&p[8..]).is_ok_and(|k| k.contains(score_id)) {
            out.push(u64::from_le_bytes(p[0..8].try_into().ok()?));
        }
    }
    Some(out)
}

fn run_score_tombstone_suite(
    target_url: &str,
    auth_hdr: Option<(&str, &str)>,
    tenant_extra: Option<(&str, &str)>,
    replicas: &[String],
    read_auth: Option<(&str, &str)>,
) {
    let mut hdrs = Vec::new();
    if let Some(ah) = auth_hdr {
        hdrs.push(ah);
    }

    let make_row = |trace_id: &str,
                    score_id: &str,
                    ver: u64,
                    val: f64,
                    extra: &[(&str, JsonValue)]|
     -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("trace_id".into(), JsonValue::String(trace_id.to_string()));
        m.insert("score_id".into(), JsonValue::String(score_id.to_string()));
        m.insert("name".into(), JsonValue::String("quality".to_string()));
        m.insert("value_num".into(), JsonValue::Float(val));
        m.insert("_version".into(), JsonValue::Int(ver as i64));
        if let Some((tk, tv)) = tenant_extra {
            m.insert(tk.into(), JsonValue::String(tv.to_string()));
        }
        for (k, v) in extra {
            m.insert((*k).to_string(), v.clone());
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    };

    let t_hex = "0123456789abcdef0123456789abcdef";
    let t_uuid = "01234567-89ab-cdef-0123-456789abcdef";

    // Each live row must be stored and visible on every replica before its tombstone is sent,
    // so the later "0 rows" checks cannot pass for a row that was never stored.
    let assert_live = |sid: &str, val: f64| {
        wait_until(
            Duration::from_secs(5),
            &format!("live {sid}={val} visible on all replicas before its tombstone"),
            || {
                replicas
                    .iter()
                    .all(|r| query_score_values(r, sid, read_auth) == Some(vec![val]))
            },
        )
    };

    // Case 1: basic is_deleted: 1
    let (c, b) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "quality-42", 10, 0.8, &[])),
    )
    .expect("live score");
    assert_eq!(c, 200, "{}", String::from_utf8_lossy(&b));
    assert_live("quality-42", 0.8);
    let (c, b) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_hex,
            "quality-42",
            11,
            0.8,
            &[("is_deleted", JsonValue::Int(1))],
        )),
    )
    .expect("tombstone score");
    assert_eq!(c, 200, "{}", String::from_utf8_lossy(&b));

    // Positive control: stale v9 after tombstone must NOT bring it back
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "quality-42", 9, 0.3, &[])),
    )
    .expect("stale v9");
    assert_eq!(c, 200);

    // Case 2: _peerdb_is_deleted: true
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "peerdb-del", 10, 0.5, &[])),
    )
    .expect("live peerdb-del");
    assert_eq!(c, 200);
    assert_live("peerdb-del", 0.5);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_hex,
            "peerdb-del",
            11,
            0.5,
            &[("_peerdb_is_deleted", JsonValue::Bool(true))],
        )),
    )
    .expect("tombstone peerdb-del");
    assert_eq!(c, 200);

    // Case 3: is_deleted: "true" + comment + dashed UUID
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_uuid, "str-del", 10, 0.6, &[("comment", JsonValue::String("x".into()))])),
    )
    .expect("live str-del");
    assert_eq!(c, 200);
    assert_live("str-del", 0.6);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_uuid,
            "str-del",
            11,
            0.6,
            &[
                ("is_deleted", JsonValue::String("true".into())),
                ("comment", JsonValue::String("x".into())),
            ],
        )),
    )
    .expect("tombstone str-del");
    assert_eq!(c, 200);

    // Case 4: target annotations
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20annotations%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "ann-del", 10, 0.7, &[])),
    )
    .expect("live ann-del");
    assert_eq!(c, 200);
    assert_live("ann-del", 0.7);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20annotations%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_hex,
            "ann-del",
            11,
            0.7,
            &[("is_deleted", JsonValue::Int(1))],
        )),
    )
    .expect("tombstone ann-del");
    assert_eq!(c, 200);

    // Case 5: target tracer_eval_logger_v2 (legacy score alias)
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20tracer_eval_logger_v2%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "legacy-del", 10, 0.4, &[])),
    )
    .expect("live legacy-del");
    assert_eq!(c, 200);
    assert_live("legacy-del", 0.4);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20tracer_eval_logger_v2%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_hex,
            "legacy-del",
            11,
            0.4,
            &[("is_deleted", JsonValue::Bool(true))],
        )),
    )
    .expect("tombstone legacy-del");
    assert_eq!(c, 200);

    // Case 6: POST /api/v1/scores
    let mut json_hdrs = hdrs.clone();
    json_hdrs.push(("Content-Type", "application/json"));
    let (c, _) = http_request(
        target_url,
        "POST",
        "/api/v1/scores",
        &json_hdrs,
        Some(&make_row(t_hex, "rest-del", 10, 0.9, &[])),
    )
    .expect("live rest-del");
    assert_eq!(c, 201);
    assert_live("rest-del", 0.9);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/api/v1/scores",
        &json_hdrs,
        Some(&make_row(
            t_hex,
            "rest-del",
            11,
            0.9,
            &[("is_deleted", JsonValue::Int(1))],
        )),
    )
    .expect("tombstone rest-del");
    assert_eq!(c, 201);

    // Case 7: Positive control is_deleted: 0 stays live, and later v12 resurrects quality-42
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_hex,
            "live-zero",
            10,
            0.55,
            &[("is_deleted", JsonValue::Int(0))],
        )),
    )
    .expect("live-zero");
    assert_eq!(c, 200);

    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "resurrect-42", 10, 0.1, &[])),
    )
    .expect("resurrect-42 v10");
    assert_eq!(c, 200);
    assert_live("resurrect-42", 0.1);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(
            t_hex,
            "resurrect-42",
            11,
            0.1,
            &[("is_deleted", JsonValue::Int(1))],
        )),
    )
    .expect("resurrect-42 v11 del");
    assert_eq!(c, 200);
    let (c, _) = http_request(
        target_url,
        "POST",
        "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow",
        &hdrs,
        Some(&make_row(t_hex, "resurrect-42", 12, 0.95, &[])),
    )
    .expect("resurrect-42 v12 live");
    assert_eq!(c, 200);
}

fn assert_all_replicas_score_state(
    replicas: &[String],
    auth_hdr: Option<(&str, &str)>,
) {
    for sid in [
        "quality-42",
        "peerdb-del",
        "str-del",
        "ann-del",
        "legacy-del",
        "rest-del",
    ] {
        wait_until(
            Duration::from_secs(5),
            &format!("all replicas tombstoned {sid}"),
            || {
                replicas
                    .iter()
                    .all(|r| query_score_values(r, sid, auth_hdr) == Some(vec![]))
            },
        );
        // Acceptance 1 and 2: every tombstoned id, not only quality-42, must reach each
        // replica's WAL as an EvalDelete at the tombstone's `_version` (11). `contains`, not an
        // exact count: a legacy key can add a second EvalDelete at the same version.
        wait_until(
            Duration::from_secs(5),
            &format!("every replica logged EvalDelete v11 for {sid}"),
            || {
                replicas.iter().all(|r| {
                    eval_delete_versions(r, sid, auth_hdr).is_some_and(|v| v.contains(&11))
                })
            },
        );
    }
    wait_until(Duration::from_secs(5), "live-zero is 0.55 on all replicas", || {
        replicas
            .iter()
            .all(|r| query_score_values(r, "live-zero", auth_hdr) == Some(vec![0.55]))
    });
    wait_until(
        Duration::from_secs(5),
        "resurrect-42 is 0.95 on all replicas",
        || {
            replicas
                .iter()
                .all(|r| query_score_values(r, "resurrect-42", auth_hdr) == Some(vec![0.95]))
        },
    );
}

fn run_multiraft_score_tombstones(mode: &str) {
    let dir = make_temp_dir(mode);
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let keys_file = dir.join("api_keys.txt");
    if mode != "noauth" {
        fs::write(
            &keys_file,
            "admin:adm_key_198\ningestor:t1_key_198:project_id=proj_198\n",
        )
        .expect("write keys");
    }

    let http_addrs: Vec<String> = (0..3)
        .map(|_| format!("127.0.0.1:{}", free_local_port()))
        .collect();
    let raft_addrs: Vec<String> = (0..3)
        .map(|_| format!("127.0.0.1:{}", free_local_port()))
        .collect();
    let coord_addr = format!("127.0.0.1:{}", free_local_port());

    let peers_spec = format!(
        "1={},2={},3={}",
        raft_addrs[0], raft_addrs[1], raft_addrs[2]
    );
    let multi_raft_shards_spec = format!(
        "0=1@http://{}|{}+2@http://{}|{}+3@http://{}|{}",
        http_addrs[0],
        raft_addrs[0],
        http_addrs[1],
        raft_addrs[1],
        http_addrs[2],
        raft_addrs[2]
    );

    let mut shard_procs = Vec::new();
    let mut shard_stderr_paths = Vec::new();
    for idx in 0..3usize {
        let node_id = (idx + 1) as u64;
        let data_dir = dir.join(format!("s0_n{node_id}"));
        let mut cmd = Command::new(bin);
        cmd.args([
            "serve",
            "--data",
            data_dir.to_str().unwrap(),
            "--bind",
            &http_addrs[idx],
            "--workers",
            "4",
            "--drain-secs",
            "0",
            "--scrub-interval-secs",
            "0",
            "--multi-raft-shard-id",
            "0",
            "--multi-raft-node-id",
            &node_id.to_string(),
            "--multi-raft-bind",
            &raft_addrs[idx],
            "--multi-raft-peers",
            &peers_spec,
            "--multi-raft-heartbeat-ms",
            "30",
            "--multi-raft-election-timeout-ms",
            "180",
        ]);
        if mode != "noauth" {
            cmd.args(["--api-keys-file", keys_file.to_str().unwrap()]);
        }
        // Stderr goes to a file (not a pipe, which could fill and block the child), so a child
        // that exits early can be reported with its error.
        let stderr_path = dir.join(format!("s0_n{node_id}.stderr"));
        let stderr_file = fs::File::create(&stderr_path).expect("create shard stderr file");
        shard_procs.push(ChildGuard::new(
            cmd.stdout(Stdio::null())
                .stderr(Stdio::from(stderr_file))
                .spawn()
                .expect("spawn serve"),
        ));
        shard_stderr_paths.push(stderr_path);
    }

    let mut coord_cmd = Command::new(bin);
    coord_cmd.args([
        "coordinator",
        "--bind",
        &coord_addr,
        "--workers",
        "8",
        "--drain-secs",
        "0",
        "--multi-raft-shards",
        &multi_raft_shards_spec,
    ]);
    if mode != "noauth" {
        coord_cmd.args(["--api-keys-file", keys_file.to_str().unwrap()]);
    }
    let coord_stderr_path = dir.join("coordinator.stderr");
    let coord_stderr_file =
        fs::File::create(&coord_stderr_path).expect("create coordinator stderr file");
    let mut coord_proc = ChildGuard::new(
        coord_cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(coord_stderr_file))
            .spawn()
            .expect("spawn coordinator"),
    );

    wait_until(Duration::from_secs(12), "cluster healthy", || {
        let healthy = http_addrs
            .iter()
            .all(|a| http_request(a, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200))
            && http_request(&coord_addr, "GET", "/health", &[], None).is_ok_and(|(c, _)| c == 200);
        if !healthy {
            // A child that has exited can never become healthy: report its exit status and
            // stderr now instead of the bare timeout.
            for (idx, (child, stderr_path)) in
                shard_procs.iter_mut().zip(&shard_stderr_paths).enumerate()
            {
                panic_if_exited(child, &format!("shard 0 node {}", idx + 1), stderr_path);
            }
            panic_if_exited(&mut coord_proc, "coordinator", &coord_stderr_path);
        }
        healthy
    });
    wait_until(Duration::from_secs(10), "leader elected", || {
        raft_addrs.iter().any(|ra| {
            http_request(ra, "GET", "/raft/group/0/status", &[], None)
                .ok()
                .and_then(|(c, b)| {
                    if c != 200 {
                        return None;
                    }
                    json::parse(std::str::from_utf8(&b).ok()?).ok()
                })
                .and_then(|v| {
                    v.get("role")
                        .and_then(|r| r.as_str())
                        .map(|s| s.eq_ignore_ascii_case("LEADER"))
                })
                .unwrap_or(false)
        })
    });

    let (auth_hdr, tenant_extra) = match mode {
        "admin" => (Some(("Authorization", "Bearer adm_key_198")), None),
        "policy" => (
            Some(("Authorization", "Bearer t1_key_198")),
            Some(("project_id", "proj_198")),
        ),
        _ => (None, None),
    };

    let read_auth = if mode == "noauth" {
        None
    } else {
        Some(("Authorization", "Bearer adm_key_198"))
    };
    run_score_tombstone_suite(&coord_addr, auth_hdr, tenant_extra, &http_addrs, read_auth);
    assert_all_replicas_score_state(&http_addrs, read_auth);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_multiraft_score_tombstones_no_auth() {
    run_multiraft_score_tombstones("noauth");
}

#[test]
fn test_multiraft_score_tombstones_admin_key() {
    run_multiraft_score_tombstones("admin");
}

#[test]
fn test_multiraft_score_tombstones_policy_role() {
    run_multiraft_score_tombstones("policy");
}

#[test]
fn test_standalone_serve_score_tombstones_control() {
    let dir = make_temp_dir("standalone");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");
    let srv = spawn_server(db, "127.0.0.1:0", 2).expect("spawn server");
    let addr = srv.addr.to_string();

    run_score_tombstone_suite(&addr, None, None, std::slice::from_ref(&addr), None);
    assert_all_replicas_score_state(&[addr], None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ingest_score_batch_command_builder_tombstone_unit() {
    let dir = make_temp_dir("unit_cmd");
    let db = TrajectDb::open(DbConfig::new(&dir)).expect("open db");

    let live = EvalScore::from_json(
        &json::parse(
            r#"{"trace_id":"0123456789abcdef0123456789abcdef","score_id":"quality-42","name":"quality","value_num":0.8,"_version":10}"#,
        )
        .unwrap(),
    )
    .unwrap();
    let del = EvalScore::from_json(
        &json::parse(
            r#"{"trace_id":"0123456789abcdef0123456789abcdef","score_id":"quality-42","name":"quality","value_num":0.8,"_version":11}"#,
        )
        .unwrap(),
    )
    .unwrap();

    let cmd = MultiRaftCmd::from_scores_lww_scoped(
        1,
        &[(live, false), (del, true)],
        None,
        None,
    );
    let MultiRaftCmd::IngestScoreBatch { scores_json, .. } = cmd else {
        panic!("expected IngestScoreBatch");
    };
    let parsed = MultiRaftCmd::parse_scores_lww_json(&scores_json).expect("parse lww");
    db.put_scores_lww(parsed).expect("apply scores lww");

    let res = db
        .query("SELECT score_id FROM scores WHERE score_id = 'quality-42'")
        .expect("query scores");
    assert!(
        res.rows.is_empty(),
        "expected 0 live scores after v10 live + v11 is_deleted, got {:?}",
        res.rows
    );

    let _ = fs::remove_dir_all(&dir);
}
