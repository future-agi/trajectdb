//! A `trajectdb serve` process whose open-file limit is 1,024 keeps its health listener and its
//! engine working while 3,000 clients connect to its HTTP port and each send one byte. Client
//! connections hold descriptors only from the budget left after the engine reserve; over the
//! budget they are answered `503` and closed, or wait in the kernel backlog, instead of the process
//! running out of descriptors.
//!
//! This is its own test binary because it raises the soft open-file limit of the test process for
//! its 3,000 client sockets. It runs on Linux only: it lowers the server's limit with `ulimit` in
//! `sh` and reads `/proc/<pid>/limits`.

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// The server's soft and hard open-file limit.
    const SERVER_NOFILE: usize = 1_024;
    /// Descriptors client connections may hold at that limit: 1,024 minus a reserve of 256.
    const SERVER_FD_BUDGET: u64 = 768;
    /// Clients that connect to the HTTP port and send one byte.
    const CLIENTS: usize = 3_000;
    /// Threads that open the client connections.
    const CLIENT_THREADS: usize = 60;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct DirGuard(std::path::PathBuf);

    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// One `Connection: close` request: `(status, body)`, or `None` when no response arrives.
    fn request(addr: &str, method: &str, path: &str, body: &str) -> Option<(u16, String)> {
        let sock: SocketAddr = addr.parse().ok()?;
        let mut stream = TcpStream::connect_timeout(&sock, Duration::from_secs(2)).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        stream.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).ok()?;
        let mut raw = String::new();
        let _ = stream.read_to_string(&mut raw);
        let status = raw.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
        let body = raw.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        Some((status, body))
    }

    fn metric(text: &str, name: &str) -> Option<u64> {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok())
    }

    /// The soft "Max open files" limit of process `pid`.
    fn soft_nofile_of(pid: u32) -> Option<usize> {
        let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).ok()?;
        limits
            .lines()
            .find(|line| line.starts_with("Max open files"))?
            .split_whitespace()
            .nth(3)?
            .parse()
            .ok()
    }

    /// Descriptors process `pid` has open now.
    fn open_fds_of(pid: u32) -> Option<usize> {
        Some(std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?.count())
    }

    /// What the health prober saw while the clients connected.
    struct ProbeReport {
        probes: usize,
        failures: Vec<String>,
        budget: Option<u64>,
        max_in_use: u64,
        rejected_total: u64,
        max_open_fds: usize,
    }

    #[test]
    fn server_at_nofile_1024_keeps_health_and_ingest_under_3000_clients() {
        // The clients live in this process, so give it room for them.
        let raised = trajectdb::server::http::raise_open_file_limit();
        if raised < CLIENTS + 1_000 {
            eprintln!(
                "skipped: this process may open {raised} files and the test needs {}",
                CLIENTS + 1_000
            );
            return;
        }
        let dir = DirGuard(std::env::temp_dir().join(format!(
            "trajectdb_fd_budget_{}",
            trajectdb::SpanId::new_random().to_hex()
        )));
        std::fs::create_dir_all(&dir.0).unwrap();
        let log_path = dir.0.join("server.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let data = dir.0.join("data");
        let addr = format!("127.0.0.1:{}", free_port());
        let health = format!("127.0.0.1:{}", free_port());

        // Lower the soft limit, then the hard limit, so `serve` cannot raise it above 1,024.
        let script = format!(
            "ulimit -S -n {SERVER_NOFILE} && ulimit -H -n {SERVER_NOFILE} && exec \"$0\" \"$@\""
        );
        let child = ChildGuard(
            Command::new("sh")
                .arg("-c")
                .arg(&script)
                .arg(env!("CARGO_BIN_EXE_trajectdb"))
                .args([
                    "serve",
                    "--data",
                    data.to_str().unwrap(),
                    "--bind",
                    &addr,
                    "--health-bind",
                    &health,
                    "--workers",
                    "4",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::from(log))
                .spawn()
                .expect("spawn the server"),
        );

        let deadline = Instant::now() + Duration::from_secs(30);
        while !matches!(request(&health, "GET", "/readyz", ""), Some((200, _))) {
            assert!(
                Instant::now() < deadline,
                "the server did not become ready: {}",
                std::fs::read_to_string(&log_path).unwrap_or_default()
            );
            thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(
            soft_nofile_of(child.0.id()),
            Some(SERVER_NOFILE),
            "the server must run with a {SERVER_NOFILE}-descriptor limit"
        );

        // Probe the health listener and count the server's open descriptors every 100 ms while
        // the clients connect.
        let pid = child.0.id();
        let flooding = Arc::new(AtomicBool::new(true));
        let prober = {
            let (health, flooding) = (health.clone(), Arc::clone(&flooding));
            thread::spawn(move || {
                let mut report = ProbeReport {
                    probes: 0,
                    failures: Vec::new(),
                    budget: None,
                    max_in_use: 0,
                    rejected_total: 0,
                    max_open_fds: 0,
                };
                while flooding.load(Ordering::Acquire) {
                    report.probes += 1;
                    if let Some(open) = open_fds_of(pid) {
                        report.max_open_fds = report.max_open_fds.max(open);
                    }
                    match request(&health, "GET", "/healthz", "") {
                        Some((200, _)) => {}
                        other => report.failures.push(format!("{other:?}")),
                    }
                    if let Some((200, text)) = request(&health, "GET", "/metrics", "") {
                        if let Some(budget) = metric(&text, "trajectdb_process_fd_budget") {
                            report.budget = Some(budget);
                        }
                        if let Some(in_use) = metric(&text, "trajectdb_process_fd_in_use") {
                            report.max_in_use = report.max_in_use.max(in_use);
                        }
                        if let Some(rejected) =
                            metric(&text, "trajectdb_http_admission_rejected_total")
                        {
                            report.rejected_total = report.rejected_total.max(rejected);
                        }
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                report
            })
        };

        // 3,000 clients connect and each send one byte of a request line, more than the server
        // can hold. A connection the server cannot take waits in the backlog or times out.
        let sock: SocketAddr = addr.parse().unwrap();
        let openers: Vec<_> = (0..CLIENT_THREADS)
            .map(|_| {
                thread::spawn(move || {
                    let mut held = Vec::with_capacity(CLIENTS / CLIENT_THREADS);
                    for _ in 0..CLIENTS / CLIENT_THREADS {
                        if let Ok(mut stream) =
                            TcpStream::connect_timeout(&sock, Duration::from_millis(200))
                        {
                            let _ = stream.write_all(b"G");
                            held.push(stream);
                        }
                    }
                    held
                })
            })
            .collect();
        let clients: Vec<TcpStream> = openers
            .into_iter()
            .flat_map(|opener| opener.join().unwrap())
            .collect();
        // Keep the clients connected past the 2 s admission deadline of the first ones.
        thread::sleep(Duration::from_secs(3));
        flooding.store(false, Ordering::Release);
        let report = prober.join().unwrap();

        eprintln!(
            "fd_budget_low_nofile summary: connected_clients={} peak_open_fds={}/{} max_fd_in_use={}/{} rejected_total={} health_probes={}",
            clients.len(),
            report.max_open_fds,
            SERVER_NOFILE,
            report.max_in_use,
            SERVER_FD_BUDGET,
            report.rejected_total,
            report.probes,
        );

        assert!(
            clients.len() >= SERVER_NOFILE,
            "expected at least {SERVER_NOFILE} clients to connect so the flood exceeds RLIMIT_NOFILE, got {}",
            clients.len()
        );
        assert!(report.probes > 0);
        assert!(
            report.failures.is_empty(),
            "the health listener must answer while {} clients connect: {:?}",
            clients.len(),
            report.failures
        );
        // The server was saturated: it answered connections it could not serve with `503`,
        // and its client connections filled most of the budget.
        assert!(
            report.rejected_total > 0,
            "{} clients connected and none was refused",
            clients.len()
        );
        assert_eq!(report.budget, Some(SERVER_FD_BUDGET), "1,024 descriptors minus 256");
        assert!(
            (100..=SERVER_FD_BUDGET).contains(&report.max_in_use),
            "the HTTP listener must hold its connections within the budget: at most {} in use",
            report.max_in_use
        );
        // It never reached its descriptor limit.
        assert!(
            report.max_open_fds > 0 && report.max_open_fds < SERVER_NOFILE,
            "the server had up to {} descriptors open, limit {SERVER_NOFILE}",
            report.max_open_fds
        );

        // Once the clients go away, both the main HTTP port's `/health` and a write to the WAL
        // and segments succeed: the engine kept its descriptors throughout.
        drop(clients);
        let body = r#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"0000000000000000000000000000f00d","spanId":"000000000000f00d","name":"after-flood","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000001000000"}]}]}]}"#;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let resp = request(&addr, "POST", "/v1/traces", body);
            if matches!(resp, Some((200, _))) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "ingest did not succeed after the clients left: {resp:?}"
            );
            thread::sleep(Duration::from_millis(250));
        }
        assert!(
            matches!(request(&addr, "GET", "/health", ""), Some((200, _))),
            "main HTTP listener /health must answer 200 after the flood clears"
        );
        assert!(
            matches!(request(&health, "GET", "/readyz", ""), Some((200, _))),
            "the server must stay ready"
        );

        let log_text = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(
            !log_text.contains("Too many open files") && !log_text.contains("os error 24"),
            "the server ran out of descriptors:\n{log_text}"
        );
    }
}

/// Spawning the CLI binary with malformed or zero HTTP admission flags must exit non-zero with
/// an explicit validation message instead of silently falling back to auto-sized defaults.
#[test]
fn malformed_http_admission_flags_exit_nonzero() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_bad_admission_flags_{}",
        trajectdb::SpanId::new_random().to_hex()
    ));
    let data_dir = base.join("data");
    let store_dir = base.join("store");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&store_dir).unwrap();
    let data_str = data_dir.to_str().unwrap().to_string();
    let store_str = store_dir.to_str().unwrap().to_string();

    let cases: &[(&[&str], &str)] = &[
        (
            &["serve", "--data", &data_str, "--http-max-queue", "2k"],
            "invalid --http-max-queue '2k'",
        ),
        (
            &["serve", "--data", &data_str, "--http-max-queue", "0"],
            "invalid --http-max-queue '0'",
        ),
        (
            &[
                "serve",
                "--data",
                &data_str,
                "--http-max-connections",
                "not-a-number",
            ],
            "invalid --http-max-connections 'not-a-number'",
        ),
        (
            &[
                "serve",
                "--data",
                &data_str,
                "--http-max-pending-per-ip",
                "-1",
            ],
            "invalid --http-max-pending-per-ip '-1'",
        ),
        (
            &[
                "reader",
                "--object-store-dir",
                &store_str,
                "--http-max-queue",
                "0",
            ],
            "invalid --http-max-queue '0'",
        ),
    ];

    for (args, expected_err) in cases {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args(*args)
            .output()
            .expect("spawn trajectdb binary");
        assert!(
            !out.status.success(),
            "args {args:?} unexpectedly exited with {}",
            out.status
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "args {args:?}: expected stderr to contain {expected_err:?}, got:\n{stderr}"
        );
    }

    let _ = std::fs::remove_dir_all(&base);
}
