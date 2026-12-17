use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::codec::json;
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

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

fn wait_ready(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((200, _)) = http_req(addr, "GET", "/readyz", None, None) {
            return;
        }
        assert!(Instant::now() < deadline, "server {addr} not ready in time");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn stop_gracefully(child: &mut Child) {
    #[cfg(unix)]
    unsafe {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let _ = kill(child.id() as i32, 15);
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            assert!(st.success(), "child exited with {st}");
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("child did not exit on SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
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
    let port = free_port();
    let health_port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let haddr = format!("127.0.0.1:{health_port}");

    let _child = ChildGuard(
        Command::new(bin)
            .args([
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
                &addr,
                "--health-bind",
                &haddr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&haddr);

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
    let addr = format!("127.0.0.1:{}", free_port());
    let haddr = format!("127.0.0.1:{}", free_port());

    let _child = ChildGuard(
        Command::new(bin)
            .args([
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
                &addr,
                "--health-bind",
                &haddr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_ready(&haddr);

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
        let port = free_port();
        let hport = free_port();
        let addr = format!("127.0.0.1:{port}");
        let haddr = format!("127.0.0.1:{hport}");
        let mut child = Command::new(bin)
            .args([
                "reader",
                "--object-store-dir",
                store_dir.to_str().unwrap(),
                "--object-store-prefixes",
                "p0,p1",
                "--data",
                d_multi.to_str().unwrap(),
                "--bind",
                &addr,
                "--health-bind",
                &haddr,
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_ready(&haddr);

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
        stop_gracefully(&mut child);
    }

    // Single-prefix reader with --data D and no --audit-log-path
    let d_single = tmp.path().join("reader-single");
    for round in 0..2 {
        let port = free_port();
        let hport = free_port();
        let addr = format!("127.0.0.1:{port}");
        let haddr = format!("127.0.0.1:{hport}");
        let mut child = Command::new(bin)
            .args([
                "reader",
                "--object-store-dir",
                store_dir.to_str().unwrap(),
                "--object-store-prefix",
                "p0",
                "--data",
                d_single.to_str().unwrap(),
                "--bind",
                &addr,
                "--health-bind",
                &haddr,
                "--drain-secs",
                "0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        wait_ready(&haddr);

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
        stop_gracefully(&mut child);
    }
}
