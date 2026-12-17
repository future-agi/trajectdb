//! TRA-393: an API-key span write that returns 201 has its `auth.success` audit line on disk
//! and covered by the anchor checkpoint at that moment. After a crash (SIGKILL) and truncation
//! of the ledger to the anchored entries, a reopen verifies the chain and the anchor.
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use trajectdb::codec::json;
use trajectdb::security::enterprise::AuditEvent;
use trajectdb::security::AuditLogger;
use trajectdb::{SpanId, TraceId};

struct DirGuard(PathBuf);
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

fn http_req(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(&addr.parse().unwrap(), Duration::from_secs(3))?;
    // Reject a TCP simultaneous self-connect to an ephemeral port nobody listens on yet.
    if stream.local_addr().ok() == stream.peer_addr().ok() {
        return Err(std::io::Error::other("self-connect"));
    }
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        req.push_str(&format!("{name}: {value}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, raw))
}

/// `total_entries` of the anchor checkpoint.
fn anchored_entries(anchor: &Path) -> u64 {
    let raw = fs::read_to_string(anchor).unwrap();
    json::parse(raw.trim())
        .unwrap()
        .get("total_entries")
        .and_then(|v| v.as_u64())
        .unwrap()
}

/// Complete ledger lines, each with the byte offset just past its newline.
fn complete_lines(ledger: &Path) -> Vec<(String, u64)> {
    let bytes = fs::read(ledger).unwrap();
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\n' {
            let line = String::from_utf8_lossy(&bytes[start..i]).into_owned();
            out.push((line, (i + 1) as u64));
            start = i + 1;
        }
    }
    out
}

/// Sequence number of the `auth.success` line for `POST /api/v1/spans/batch`, if present.
fn auth_success_seq(lines: &[(String, u64)]) -> Option<u64> {
    lines.iter().find_map(|(line, _)| {
        let ev = AuditEvent::from_json(&json::parse(line.trim()).ok()?).ok()?;
        (ev.action == "auth.success" && ev.resource.contains("/api/v1/spans/batch"))
            .then_some(ev.seq)
    })
}

#[test]
fn tra393_acknowledged_span_write_keeps_its_auth_success_line_across_a_crash() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard(
        std::env::temp_dir().join(format!("tra393-ingest-audit-{}", SpanId::new_random().to_hex())),
    );
    fs::create_dir_all(&tmp.0).unwrap();
    let key = "tra393_ingest_admin_key";
    let keys_path = tmp.0.join("keys.txt");
    fs::write(&keys_path, format!("admin:{key}\n")).unwrap();
    let ledger = tmp.0.join("ledger").join("events.jsonl");
    let anchor = tmp.0.join("ledger").join(".events_anchor.json");
    let auth = format!("Bearer {key}");

    let mut started = None;
    for attempt in 0..5 {
        let addr = format!("127.0.0.1:{}", free_port());
        let mut child = ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--data",
                    tmp.0.join(format!("data{attempt}")).to_str().unwrap(),
                    "--bind",
                    &addr,
                    "--api-keys-file",
                    keys_path.to_str().unwrap(),
                    "--audit-log-path",
                    ledger.to_str().unwrap(),
                    "--workers",
                    "2",
                    "--drain-secs",
                    "0",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn serve"),
        );
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut ready = false;
        while Instant::now() < deadline {
            if child.0.try_wait().unwrap().is_some() {
                break;
            }
            if matches!(http_req(&addr, "GET", "/readyz", &[], ""), Ok((200, _))) {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if ready {
            started = Some((child, addr));
            break;
        }
        drop(child);
        // A failed start may have taken the ledger lock or left a partial ledger behind.
        let _ = fs::remove_dir_all(tmp.0.join("ledger"));
    }
    let (mut child, addr) = started.expect("serve did not become ready");

    let body = format!(
        r#"[{{"trace_id":"{}","name":"tra393_ingest"}}]"#,
        TraceId::new_random().to_hex()
    );
    let (status, resp) = http_req(
        &addr,
        "POST",
        "/api/v1/spans/batch",
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        &body,
    )
    .expect("span write");
    assert_eq!(status, 201, "{resp}");

    // At the moment of the 201: the auth.success line is a complete line in the ledger and the
    // anchor checkpoint already counts it.
    let at_ack = complete_lines(&ledger);
    let auth_seq = auth_success_seq(&at_ack).expect("auth.success line on disk at the 201");
    let anchored_at_ack = anchored_entries(&anchor);
    assert!(
        auth_seq <= anchored_at_ack,
        "anchor ({anchored_at_ack} entries) does not cover auth.success seq {auth_seq}"
    );

    // Crash: no shutdown checkpoint runs.
    child.0.kill().unwrap();
    child.0.wait().unwrap();

    // Keep only the entries the anchor attests, as if every unsynced byte after them was lost.
    let anchored = anchored_entries(&anchor);
    assert!(anchored >= anchored_at_ack);
    let lines = complete_lines(&ledger);
    assert!(
        lines.len() as u64 >= anchored,
        "ledger has {} complete lines but the anchor counts {anchored}",
        lines.len()
    );
    let keep = if anchored == 0 { 0 } else { lines[anchored as usize - 1].1 };
    fs::OpenOptions::new()
        .write(true)
        .open(&ledger)
        .unwrap()
        .set_len(keep)
        .unwrap();

    let reopened = AuditLogger::open(&ledger, true).unwrap();
    let report = reopened.verify_chain().unwrap();
    assert!(report.valid, "chain must verify after truncation to the anchor: {report:?}");
    assert_eq!(report.total_entries, anchored);
    assert_eq!(
        auth_success_seq(&complete_lines(&ledger)),
        Some(auth_seq),
        "the acknowledged write's auth.success line must survive"
    );
}
