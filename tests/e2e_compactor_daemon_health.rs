use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("tra374_{tag}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = restore_perms(&self.0);
            fn restore_perms(d: &Path) -> std::io::Result<()> {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o755));
                if let Ok(rd) = fs::read_dir(d) {
                    for ent in rd.flatten() {
                        let p = ent.path();
                        if p.is_dir() {
                            let _ = restore_perms(&p);
                        }
                    }
                }
                Ok(())
            }
        }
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

fn http_get(addr: &str, path: &str) -> std::io::Result<(u16, String)> {
    let mut stream = TcpStream::connect_timeout(
        &addr.parse().unwrap(),
        Duration::from_secs(2),
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    Ok((status, body))
}

#[test]
fn compactor_daemon_reports_outage_recovery_and_per_prefix_health() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("daemon_health");
    let os_dir = tmp.path().join("os");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(os_dir.join("a").join("manifests")).unwrap();
    fs::create_dir_all(os_dir.join("b").join("manifests")).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    // Positive control: healthy --once exits 0
    let ok_once = Command::new(bin)
        .args([
            "compactor",
            "--once",
            "--object-store",
            &format!("file://{}", os_dir.display()),
            "--object-store-prefixes",
            "a,b",
            "--scratch-dir",
            scratch_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ok_once.status.success(), "stderr: {}", String::from_utf8_lossy(&ok_once.stderr));

    // Break prefix `b` with an unreadable/corrupt manifest while keeping `a` healthy
    let b_corrupt = os_dir.join("b").join("manifests").join("v0000000000000001.json");
    fs::write(&b_corrupt, b"NOT_VALID_JSON").unwrap();

    // Positive control: broken --once exits non-zero
    let bad_once = Command::new(bin)
        .args([
            "compactor",
            "--once",
            "--object-store",
            &format!("file://{}", os_dir.display()),
            "--object-store-prefix",
            "b",
            "--scratch-dir",
            scratch_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_once.status.success(), "--once must fail on broken store");

    // Start daemon with both prefixes `a,b` and 1s interval
    let hport = free_port();
    let haddr = format!("127.0.0.1:{hport}");
    let stderr_log = tmp.path().join("compactor.stderr.log");
    let stderr_file = fs::File::create(&stderr_log).unwrap();
    let _daemon = ChildGuard(
        Command::new(bin)
            .args([
                "compactor",
                "--object-store",
                &format!("file://{}", os_dir.display()),
                "--object-store-prefixes",
                "a,b",
                "--scratch-dir",
                scratch_dir.to_str().unwrap(),
                "--interval-secs",
                "1",
                "--health-bind",
                &haddr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap(),
    );

    // Wait up to 8s for >= 3 failed cycles on `b` -> /readyz must return 503 naming `b`
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if let Ok((503, body)) = http_get(&haddr, "/readyz") {
            assert!(body.contains("b:"), "readyz body must name failing prefix b: {body}");
            assert!(
                body.contains("a: healthy"),
                "readyz body must report healthy prefix a: {body}"
            );
            break;
        }
        assert!(Instant::now() < deadline, "compactor /readyz never became 503 during outage");
        std::thread::sleep(Duration::from_millis(200));
    }

    // /metrics must report component_ready=0, b errors > 0, a errors == 0
    let (mc, mb) = http_get(&haddr, "/metrics").unwrap();
    assert_eq!(mc, 200);
    assert!(
        mb.contains("trajectdb_component_ready{role=\"compactor\"} 0"),
        "metrics: {mb}"
    );
    for step in ["compact", "gc", "prune", "stateless_maintain"] {
        assert_eq!(
            metric_value(
                &mb,
                &format!("trajectdb_compactor_cycle_errors_total{{prefix=\"a\",step=\"{step}\"}}")
            ),
            Some(0),
            "prefix a should have 0 {step} errors: {mb}"
        );
    }
    // 503 means >= 3 consecutive failed cycles on b, and each one fails the compact step.
    let b_compact_errors = metric_value(
        &mb,
        "trajectdb_compactor_cycle_errors_total{prefix=\"b\",step=\"compact\"}",
    )
    .unwrap_or_else(|| panic!("prefix b compact error counter missing: {mb}"));
    assert!(
        b_compact_errors >= 3,
        "prefix b should have >= 3 compact errors, got {b_compact_errors}: {mb}"
    );
    assert!(
        metric_value(&mb, "trajectdb_compactor_consecutive_failures{prefix=\"b\"}")
            .is_some_and(|n| n >= 3),
        "prefix b should report >= 3 consecutive failures: {mb}"
    );
    assert_eq!(
        metric_value(&mb, "trajectdb_compactor_consecutive_failures{prefix=\"a\"}"),
        Some(0),
        "prefix a should report 0 consecutive failures: {mb}"
    );

    // Daemon stderr log must contain prefix and step error line
    let log_text = fs::read_to_string(&stderr_log).unwrap_or_default();
    assert!(
        log_text.contains("prefix='b'") && log_text.contains("step='compact'"),
        "stderr log missing prefix/step: {log_text}"
    );

    // Recovery: remove the corrupt manifest on `b`, then count b's cycles from a scrape taken
    // after the fix. The cycle in flight at that point may still fail; the gauge must read 1
    // again by the second cycle after it. The deadline is only a safety net.
    fs::remove_file(&b_corrupt).unwrap();
    let (_, mb_fixed) = http_get(&haddr, "/metrics").unwrap();
    let cycles_at_fix = metric_value(&mb_fixed, "trajectdb_compactor_cycles_total{prefix=\"b\"}")
        .unwrap_or_else(|| panic!("prefix b cycle counter missing: {mb_fixed}"));
    let rec_deadline = Instant::now() + Duration::from_secs(20);
    let ready_at_cycle = loop {
        if let Ok((200, body)) = http_get(&haddr, "/metrics")
            && body.contains("trajectdb_component_ready{role=\"compactor\"} 1")
        {
            break metric_value(&body, "trajectdb_compactor_cycles_total{prefix=\"b\"}")
                .unwrap_or_else(|| panic!("prefix b cycle counter missing: {body}"));
        }
        assert!(Instant::now() < rec_deadline, "compactor did not recover");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        ready_at_cycle <= cycles_at_fix + 2,
        "readiness must return within 2 cycles of the fix: fixed at cycle {cycles_at_fix}, ready at cycle {ready_at_cycle}"
    );
    let (rc, rb) = http_get(&haddr, "/readyz").unwrap();
    assert_eq!(rc, 200, "readyz after recovery: {rb}");
    assert!(rb.contains("\"status\":\"ready\""), "body: {rb}");
}

/// Value of the exact series `series` (name plus labels) in a Prometheus text body.
fn metric_value(body: &str, series: &str) -> Option<u64> {
    body.lines().find_map(|line| {
        line.strip_prefix(series)
            .and_then(|rest| rest.strip_prefix(' '))
            .and_then(|v| v.trim().parse::<u64>().ok())
    })
}

#[test]
fn compactor_daemon_healthy_store_positive_control() {
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let tmp = DirGuard::new("daemon_healthy");
    let os_dir = tmp.path().join("os");
    let scratch_dir = tmp.path().join("scratch");
    fs::create_dir_all(os_dir.join("a").join("manifests")).unwrap();
    fs::create_dir_all(os_dir.join("b").join("manifests")).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    let hport = free_port();
    let haddr = format!("127.0.0.1:{hport}");
    let _daemon = ChildGuard(
        Command::new(bin)
            .args([
                "compactor",
                "--object-store",
                &format!("file://{}", os_dir.display()),
                "--object-store-prefixes",
                "a,b",
                "--scratch-dir",
                scratch_dir.to_str().unwrap(),
                "--interval-secs",
                "1",
                "--health-bind",
                &haddr,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );

    // Several cycles on both prefixes of a healthy, empty store.
    let deadline = Instant::now() + Duration::from_secs(30);
    let body = loop {
        if let Ok((200, body)) = http_get(&haddr, "/metrics") {
            let a = metric_value(&body, "trajectdb_compactor_cycles_total{prefix=\"a\"}");
            let b = metric_value(&body, "trajectdb_compactor_cycles_total{prefix=\"b\"}");
            if a.is_some_and(|n| n >= 3) && b.is_some_and(|n| n >= 3) {
                break body;
            }
        }
        assert!(
            Instant::now() < deadline,
            "healthy compactor never finished 3 cycles per prefix"
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(
        body.contains("trajectdb_component_ready{role=\"compactor\"} 1"),
        "metrics: {body}"
    );
    for prefix in ["a", "b"] {
        for step in ["compact", "gc", "prune", "stateless_maintain"] {
            assert_eq!(
                metric_value(
                    &body,
                    &format!(
                        "trajectdb_compactor_cycle_errors_total{{prefix=\"{prefix}\",step=\"{step}\"}}"
                    )
                ),
                Some(0),
                "healthy prefix {prefix} should have 0 {step} errors: {body}"
            );
        }
        for (family, expected) in [
            ("trajectdb_compactor_consecutive_failures", 0),
            ("trajectdb_compactor_stalled", 0),
        ] {
            assert_eq!(
                metric_value(&body, &format!("{family}{{prefix=\"{prefix}\"}}")),
                Some(expected),
                "healthy prefix {prefix}: {family}: {body}"
            );
        }
        assert!(
            metric_value(
                &body,
                &format!("trajectdb_compactor_last_success_timestamp_seconds{{prefix=\"{prefix}\"}}")
            )
            .is_some_and(|t| t > 0),
            "healthy prefix {prefix} should record a last success: {body}"
        );
    }
    let (rc, rb) = http_get(&haddr, "/readyz").unwrap();
    assert_eq!(rc, 200, "readyz: {rb}");
    assert!(
        rb.contains("\"status\":\"ready\"") && !rb.contains("\"healthy\":false"),
        "readyz: {rb}"
    );
}
