use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ports::{ManagedChild, reserve_port, retry_on_addr_in_use, wait_ready_or_addr_in_use};
use trajectdb::codec::json;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, Span, SpanId, SpanKind, SpanStatus, TraceId, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra347_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_port() -> u16 {
    reserve_port()
}

fn make_span(idx: u64) -> Span {
    let start_ns = 1_745_000_000_000_000_000u64 + idx * 1_000_000;
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: format!("span_{idx}"),
        kind: SpanKind::Llm,
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        start_ns,
        end_ns: start_ns + 500_000,
        status: SpanStatus::Ok,
        input_tokens: 10,
        output_tokens: 5,
        ..Default::default()
    }
}

fn seed_prefix(store_dir: &Path, data_dir: &Path, prefix: &str) {
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(store_dir).unwrap());
    let mut cfg = DbConfig::new(data_dir);
    cfg.cold_store = Some(store);
    cfg.object_store_primary = true;
    cfg.object_store_prefix = prefix.to_string();
    let db = TrajectDb::open(cfg).unwrap();
    db.ingest_spans(vec![make_span(1)]).unwrap();
    db.flush().unwrap();
}

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    shard: Option<usize>,
    body: Option<&str>,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().unwrap(),
        Duration::from_secs(3),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    if let Some(s) = shard {
        req.push_str(&format!("X-TrajectDB-Target-Shard: {s}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("Connection: close\r\n\r\n");
    }
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, resp_body))
}

fn spawn_ready_reader(
    label: &str,
    log_dir: &Path,
    mut build_cmd: impl FnMut(&str, &str) -> Command,
) -> (String, ManagedChild) {
    retry_on_addr_in_use(3, label, |attempt| {
        let addr = format!("127.0.0.1:{}", free_port());
        let haddr = format!("127.0.0.1:{}", free_port());
        let mut cmd = build_cmd(&addr, &haddr);
        let stderr_path = log_dir.join(format!("{label}_try{attempt}.stderr"));
        let mut children = vec![ManagedChild::spawn(label, &mut cmd, stderr_path).unwrap()];
        wait_ready_or_addr_in_use(
            Duration::from_secs(10),
            &format!("{label} ready on {haddr}"),
            &mut children,
            || http_req(&haddr, "GET", "/readyz", None, None).is_ok_and(|(c, _)| c == 200),
        )?;
        Ok((addr, children.pop().unwrap()))
    })
}

#[test]
fn multi_prefix_reader_shared_audit_log_preserves_single_chain() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("shared_chain");
    let store_dir = tmp.path().join("store");
    seed_prefix(&store_dir, &tmp.path().join("s0"), "p0");
    seed_prefix(&store_dir, &tmp.path().join("s1"), "p1");

    let audit_path = tmp.path().join("audit").join("reader.jsonl");
    let reader_data = tmp.path().join("reader-data");
    let (addr, _child) = spawn_ready_reader("reader_shared_chain", tmp.path(), |addr, haddr| {
        let mut cmd = Command::new(bin);
        cmd.args([
            "reader",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefixes",
            "p0,p1",
            "--data",
            reader_data.to_str().unwrap(),
            "--audit-log-path",
            audit_path.to_str().unwrap(),
            "--bind",
            addr,
            "--health-bind",
            haddr,
        ]);
        cmd
    });

    // 1. Sequential SELECT on shard 0 then shard 1
    let (c0, _) = http_req(&addr, "POST", "/api/v1/query", Some(0), Some(r#"{"query":"SELECT 1"}"#)).unwrap();
    let (c1, _) = http_req(&addr, "POST", "/api/v1/query", Some(1), Some(r#"{"query":"SELECT 1"}"#)).unwrap();
    assert_eq!(c0, 200);
    assert_eq!(c1, 200);

    for s in [0, 1] {
        let (vc, vb) = http_req(&addr, "GET", "/api/v1/audit/verify", Some(s), None).unwrap();
        assert_eq!(vc, 200);
        let j = json::parse(&vb).unwrap();
        assert_eq!(j.get("valid").and_then(|v| v.as_bool()), Some(true), "vb: {vb}");
        assert_eq!(j.get("total_entries").and_then(|v| v.as_u64()), Some(2), "vb: {vb}");
    }

    let (lc, lb) = http_req(&addr, "GET", "/api/v1/audit/logs?limit=10", Some(0), None).unwrap();
    assert_eq!(lc, 200);
    let lj = json::parse(&lb).unwrap();
    let entries = lj.get("entries").and_then(|v| v.as_array()).unwrap();
    assert_eq!(entries.len(), 2);
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|e| e.get("seq").and_then(|v| v.as_u64()).unwrap_or(0));
    assert_eq!(sorted[0].get("seq").and_then(|v| v.as_u64()), Some(1));
    assert_eq!(sorted[1].get("seq").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        sorted[1].get("prev_hash").and_then(|v| v.as_str()),
        sorted[0].get("entry_hash").and_then(|v| v.as_str())
    );

    // 2. 98 concurrent alternating SELECTs across 8 threads -> total 100 entries, valid:true
    let addr_arc = Arc::new(addr.clone());
    let mut handles = Vec::new();
    for t in 0..8 {
        let a = Arc::clone(&addr_arc);
        handles.push(std::thread::spawn(move || {
            for k in 0..12 + usize::from(t < 2) {
                let shard = (t + k) % 2;
                let (c, _) = http_req(&a, "POST", "/api/v1/query", Some(shard), Some(r#"{"query":"SELECT 1"}"#)).unwrap();
                assert_eq!(c, 200);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let (vc, vb) = http_req(&addr, "GET", "/api/v1/audit/verify", Some(0), None).unwrap();
    assert_eq!(vc, 200);
    let j = json::parse(&vb).unwrap();
    assert_eq!(j.get("valid").and_then(|v| v.as_bool()), Some(true), "vb: {vb}");
    assert_eq!(j.get("total_entries").and_then(|v| v.as_u64()), Some(100), "vb: {vb}");

    let (lc2, lb2) = http_req(&addr, "GET", "/api/v1/audit/logs?limit=200", Some(1), None).unwrap();
    assert_eq!(lc2, 200);
    let lj2 = json::parse(&lb2).unwrap();
    let entries2 = lj2.get("entries").and_then(|v| v.as_array()).unwrap();
    let mut seqs: Vec<u64> = entries2
        .iter()
        .map(|e| e.get("seq").and_then(|v| v.as_u64()).unwrap())
        .collect();
    seqs.sort_unstable();
    assert_eq!(seqs, (1..=100).collect::<Vec<u64>>());

    // 3. Second process on the same --audit-log-path must fail fast due to exclusive lock
    let p2 = free_port();
    let dup = Command::new(bin)
        .args([
            "reader",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefix",
            "p0",
            "--data",
            tmp.path().join("reader-dup").to_str().unwrap(),
            "--audit-log-path",
            audit_path.to_str().unwrap(),
            "--bind",
            &format!("127.0.0.1:{p2}"),
        ])
        .output()
        .unwrap();
    assert!(!dup.status.success(), "duplicate process on same audit log must fail");
    let err = String::from_utf8_lossy(&dup.stderr);
    assert!(err.contains("locked"), "stderr: {err}");
}

/// Acceptance check 2, sequential half: 100 SELECTs alternating between the two shards of one
/// reader, one after another, form one unbroken chain in the shared `--audit-log-path` file.
#[test]
fn multi_prefix_reader_shared_audit_log_chains_100_sequential_alternating_selects() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("sequential_100");
    let store_dir = tmp.path().join("store");
    seed_prefix(&store_dir, &tmp.path().join("s0"), "p0");
    seed_prefix(&store_dir, &tmp.path().join("s1"), "p1");

    let audit_path = tmp.path().join("audit").join("reader.jsonl");
    let reader_data = tmp.path().join("reader-data");
    let (addr, _child) = spawn_ready_reader("reader_seq_chain", tmp.path(), |addr, haddr| {
        let mut cmd = Command::new(bin);
        cmd.args([
            "reader",
            "--object-store-dir",
            store_dir.to_str().unwrap(),
            "--object-store-prefixes",
            "p0,p1",
            "--data",
            reader_data.to_str().unwrap(),
            "--audit-log-path",
            audit_path.to_str().unwrap(),
            "--bind",
            addr,
            "--health-bind",
            haddr,
        ]);
        cmd
    });

    for i in 0..100usize {
        let shard = i % 2;
        let sql = Some(r#"{"query":"SELECT 1"}"#);
        let (c, b) = http_req(&addr, "POST", "/api/v1/query", Some(shard), sql).unwrap();
        assert_eq!(c, 200, "query {i} on shard {shard}: {b}");
    }

    for s in [0, 1] {
        let (vc, vb) = http_req(&addr, "GET", "/api/v1/audit/verify", Some(s), None).unwrap();
        assert_eq!(vc, 200, "verify on shard {s}: {vb}");
        let j = json::parse(&vb).unwrap();
        assert_eq!(j.get("valid").and_then(|v| v.as_bool()), Some(true), "shard {s}: {vb}");
        assert_eq!(j.get("total_entries").and_then(|v| v.as_u64()), Some(100), "shard {s}: {vb}");
    }

    let (lc, lb) = http_req(&addr, "GET", "/api/v1/audit/logs?limit=200", Some(1), None).unwrap();
    assert_eq!(lc, 200, "logs: {lb}");
    let lj = json::parse(&lb).unwrap();
    let mut entries = lj.get("entries").and_then(|v| v.as_array()).unwrap().to_vec();
    entries.sort_by_key(|e| e.get("seq").and_then(|v| v.as_u64()).unwrap_or(0));
    let seqs: Vec<u64> = entries
        .iter()
        .map(|e| e.get("seq").and_then(|v| v.as_u64()).unwrap())
        .collect();
    assert_eq!(seqs, (1..=100).collect::<Vec<u64>>(), "seqs must run 1..=100 with no repeats");
    for pair in entries.windows(2) {
        let prev_entry_hash = pair[0].get("entry_hash").and_then(|v| v.as_str());
        assert!(
            prev_entry_hash.is_some_and(|h| !h.is_empty()),
            "seq {:?} has no entry_hash",
            pair[0].get("seq")
        );
        assert_eq!(
            pair[1].get("prev_hash").and_then(|v| v.as_str()),
            prev_entry_hash,
            "seq {:?} must chain from seq {:?}",
            pair[1].get("seq"),
            pair[0].get("seq")
        );
    }
}

#[test]
fn reader_default_audit_log_persists_across_restarts() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("persist_restart");
    let store_dir = tmp.path().join("store");
    seed_prefix(&store_dir, &tmp.path().join("s0"), "p0");
    seed_prefix(&store_dir, &tmp.path().join("s1"), "p1");

    // Two-prefix reader with --data D and no --audit-log-path
    let d_multi = tmp.path().join("reader-multi");
    for round in 0..2 {
        let (addr, mut child) = spawn_ready_reader(
            &format!("reader_multi_r{round}"),
            tmp.path(),
            |addr, haddr| {
                let mut cmd = Command::new(bin);
                cmd.args([
                    "reader",
                    "--object-store-dir",
                    store_dir.to_str().unwrap(),
                    "--object-store-prefixes",
                    "p0,p1",
                    "--data",
                    d_multi.to_str().unwrap(),
                    "--bind",
                    addr,
                    "--health-bind",
                    haddr,
                    "--drain-secs",
                    "0",
                ]);
                cmd
            },
        );

        if round == 0 {
            let (c, _) = http_req(&addr, "POST", "/api/v1/query", Some(0), Some(r#"{"query":"SELECT 1"}"#)).unwrap();
            assert_eq!(c, 200);
        } else {
            let (vc, vb) = http_req(&addr, "GET", "/api/v1/audit/verify", Some(0), None).unwrap();
            assert_eq!(vc, 200);
            let j = json::parse(&vb).unwrap();
            assert_eq!(j.get("valid").and_then(|v| v.as_bool()), Some(true), "vb: {vb}");
            assert_eq!(j.get("total_entries").and_then(|v| v.as_u64()), Some(1), "vb: {vb}");
        }
        child.stop_gracefully(Duration::from_secs(10));
    }

    // Single-prefix reader with --data D and no --audit-log-path
    let d_single = tmp.path().join("reader-single");
    for round in 0..2 {
        let (addr, mut child) = spawn_ready_reader(
            &format!("reader_single_r{round}"),
            tmp.path(),
            |addr, haddr| {
                let mut cmd = Command::new(bin);
                cmd.args([
                    "reader",
                    "--object-store-dir",
                    store_dir.to_str().unwrap(),
                    "--object-store-prefix",
                    "p0",
                    "--data",
                    d_single.to_str().unwrap(),
                    "--bind",
                    addr,
                    "--health-bind",
                    haddr,
                    "--drain-secs",
                    "0",
                ]);
                cmd
            },
        );

        if round == 0 {
            let (c, _) = http_req(&addr, "POST", "/api/v1/query", None, Some(r#"{"query":"SELECT 1"}"#)).unwrap();
            assert_eq!(c, 200);
        } else {
            let (vc, vb) = http_req(&addr, "GET", "/api/v1/audit/verify", None, None).unwrap();
            assert_eq!(vc, 200);
            let j = json::parse(&vb).unwrap();
            assert_eq!(j.get("valid").and_then(|v| v.as_bool()), Some(true), "vb: {vb}");
            assert_eq!(j.get("total_entries").and_then(|v| v.as_u64()), Some(1), "vb: {vb}");
        }
        child.stop_gracefully(Duration::from_secs(10));
    }
}

/// A reader command with the audit-related environment cleared, so the CI environment cannot
/// supply a ledger path, keys or the ephemeral opt-in.
fn reader_cmd(store_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
    for var in [
        "TRAJECTDB_API_KEYS",
        "TRAJECTDB_API_KEYS_FILE",
        "TRAJECTDB_AUDIT_LOG_PATH",
        "TRAJECTDB_AUDIT_EPHEMERAL",
        "TRAJECTDB_OIDC_ISSUER",
        "TRAJECTDB_OIDC_AUDIENCE",
        "TRAJECTDB_OIDC_HS256_SECRET",
        "TRAJECTDB_OIDC_JWKS_FILE",
        "TRAJECTDB_OIDC_JWKS_URI",
        "TRAJECTDB_ALLOW_INSECURE_BIND",
    ] {
        cmd.env_remove(var);
    }
    cmd.args([
        "reader",
        "--object-store-dir",
        store_dir.to_str().unwrap(),
        "--object-store-prefix",
        "p0",
    ]);
    cmd
}

/// How long a reader that must refuse to start may run before the test fails instead of hanging.
const REFUSAL_DEADLINE: Duration = Duration::from_secs(20);

/// Run `cmd` to completion with captured output, but kill it and fail if it is still running
/// after `deadline`: a reader that wrongly starts would otherwise serve until the CI job times out.
fn output_within(mut cmd: Command, case: &str, deadline: Duration) -> std::process::Output {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if start.elapsed() >= deadline {
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            panic!(
                "{case}: reader still running after {deadline:?} instead of refusing to start; stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Without `--data` or `--audit-log-path`, a reader with authentication configured, or one bound
/// to a non-loopback address, refuses to start and names both options and the opt-in.
#[test]
fn reader_without_durable_audit_location_refuses_production_shape() {
    let tmp = DirGuard::new("no_audit_refuse");
    let store_dir = tmp.path().join("store");
    seed_prefix(&store_dir, &tmp.path().join("s0"), "p0");
    let keys = tmp.path().join("keys.txt");
    fs::write(&keys, "READERKEY_1\n").unwrap();

    let mut auth_loopback = reader_cmd(&store_dir);
    auth_loopback
        .args(["--api-keys-file", keys.to_str().unwrap()])
        .args(["--bind", &format!("127.0.0.1:{}", free_port())]);
    let auth_loopback = output_within(auth_loopback, "auth on loopback", REFUSAL_DEADLINE);
    // A non-loopback bind is refused for the missing audit location whatever the TLS setting:
    // --allow-insecure-bind passes the TLS guard, and the audit check still refuses.
    let mut non_loopback = reader_cmd(&store_dir);
    non_loopback.args(["--allow-insecure-bind", "--bind", &format!("0.0.0.0:{}", free_port())]);
    let non_loopback = output_within(non_loopback, "non-loopback", REFUSAL_DEADLINE);
    for (case, out) in [("auth on loopback", auth_loopback), ("non-loopback", non_loopback)] {
        assert!(!out.status.success(), "{case}: reader must refuse to start");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("no durable audit location"), "{case}: {err}");
        assert!(err.contains("--data DIR"), "{case}: {err}");
        // One prefix keeps its ledger under DIR/audit, as the usage text says.
        assert!(err.contains("ledger under DIR/audit"), "{case}: {err}");
        assert!(err.contains("--audit-log-path FILE"), "{case}: {err}");
        assert!(err.contains("--audit-ephemeral"), "{case}: {err}");
    }
}

fn start_and_capture_stderr(
    store_dir: &Path,
    extra_args: &[&str],
    log: &Path,
) -> String {
    retry_on_addr_in_use(3, "reader stderr capture", |_attempt| {
        let health = format!("127.0.0.1:{}", free_port());
        let bind = format!("127.0.0.1:{}", free_port());
        let mut cmd = reader_cmd(store_dir);
        cmd.args(extra_args)
            .args(["--health-bind", &health])
            .args(["--bind", &bind])
            .args(["--drain-secs", "0"]);
        let mut children =
            vec![ManagedChild::spawn("reader_warn", &mut cmd, log.to_path_buf()).unwrap()];
        wait_ready_or_addr_in_use(
            Duration::from_secs(10),
            &format!("reader ready on {health}"),
            &mut children,
            || http_req(&health, "GET", "/readyz", None, None).is_ok_and(|(c, _)| c == 200),
        )?;
        let mut child = children.pop().unwrap();
        child.stop_gracefully(Duration::from_secs(10));
        Ok(child.stderr_contents())
    })
}

/// `--audit-ephemeral` accepts the temporary ledger on an authenticated reader, and a loopback
/// reader without authentication starts; both warn that the ledger is lost on restart.
#[test]
fn reader_temporary_audit_ledger_starts_with_warning_when_accepted() {
    let tmp = DirGuard::new("no_audit_warn");
    let store_dir = tmp.path().join("store");
    seed_prefix(&store_dir, &tmp.path().join("s0"), "p0");
    let keys = tmp.path().join("keys.txt");
    fs::write(&keys, "READERKEY_1\n").unwrap();
    let suffix = format!(
        "{}_{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    );

    let ephemeral_id = format!("audit-ephemeral-{suffix}");
    let err = start_and_capture_stderr(
        &store_dir,
        &[
            "--api-keys-file",
            keys.to_str().unwrap(),
            "--audit-ephemeral",
            "--node-id",
            &ephemeral_id,
        ],
        &tmp.path().join("ephemeral.log"),
    );
    assert!(err.contains("WARN: reader audit ledger is under the temporary directory"), "{err}");
    let _ = fs::remove_dir_all(std::env::temp_dir().join(format!("trajectdb_reader_{ephemeral_id}")));

    let dev_id = format!("audit-dev-{suffix}");
    let err = start_and_capture_stderr(
        &store_dir,
        &["--node-id", &dev_id],
        &tmp.path().join("dev.log"),
    );
    assert!(err.contains("WARN: reader audit ledger is under the temporary directory"), "{err}");
    let _ = fs::remove_dir_all(std::env::temp_dir().join(format!("trajectdb_reader_{dev_id}")));
}
