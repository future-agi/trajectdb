//! Live-PostgreSQL regression tests:
//! Invalidated replication slot (`wal_status = 'lost'`) fail-closed detection + `/status` error text.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::streaming::pg_cdc::{
    spawn_pg_mirror_metrics_server, LocalTrajectDbSink, PgCdcCompatColumns, PgMirrorConfig,
    PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra251_{label}_{}_{}_{}",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn wait_until(timeout: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

fn http_get(addr: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect metrics");
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    let txt = String::from_utf8_lossy(&buf).into_owned();
    let (head, body) = txt.split_once("\r\n\r\n").unwrap_or((&txt, ""));
    let code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, body.to_string())
}

/// True when `TDB_STRICT_SKIPS` or `TDB_REQUIRE_LIVE_PG` is set (tests/support/require.rs).
fn require_live_pg() -> bool {
    crate::require::strict_var(crate::require::Capability::LivePg).is_some()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    let candidates = [
        PathBuf::from(format!("/usr/lib/postgresql/17/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/16/bin/{name}")),
        PathBuf::from(format!("/usr/lib/postgresql/15/bin/{name}")),
        PathBuf::from(format!("/opt/homebrew/opt/postgresql@17/bin/{name}")),
        PathBuf::from(format!("/opt/homebrew/bin/{name}")),
        PathBuf::from(format!("/usr/bin/{name}")),
    ];
    for c in candidates {
        if c.exists() {
            return Some(c);
        }
    }
    Command::new("which")
        .arg(name)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
}

struct LivePostgresGuard {
    pgdata: PathBuf,
    port: u16,
    user: String,
    password: String,
    psql_bin: PathBuf,
    child: Option<Child>,
}

impl LivePostgresGuard {
    fn try_spawn(root: &Path, extra_args: &[&str]) -> Option<Self> {
        let (Some(initdb), Some(postgres), Some(psql)) = (
            find_pg_bin("initdb"),
            find_pg_bin("postgres"),
            find_pg_bin("psql"),
        ) else {
            if require_live_pg() {
                panic!(
                    "TDB_REQUIRE_LIVE_PG=1 is set but PostgreSQL server binaries (initdb/postgres/psql) were not found"
                );
            }
            return None;
        };

        let pgdata = root.join("pgdata");
        let pwfile = root.join("pgpass.txt");
        let password = "pg_tra251_pw_42".to_string();
        let user = "pgmirror_user".to_string();
        fs::write(&pwfile, format!("{password}\n")).unwrap();

        let init_out = Command::new(&initdb)
            .args([
                "-D",
                pgdata.to_str().unwrap(),
                "-U",
                &user,
                "--pwfile",
                pwfile.to_str().unwrap(),
                "--auth=scram-sha-256",
                "--encoding=UTF8",
                "--locale=C",
            ])
            .output()
            .unwrap();
        assert!(
            init_out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let port = free_tcp_port();
        let log_path = root.join("postgres.log");
        let log_file = fs::File::create(&log_path).unwrap();
        let log_err = log_file.try_clone().unwrap();

        let mut cmd = Command::new(&postgres);
        cmd.args([
            "-D",
            pgdata.to_str().unwrap(),
            "-h",
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-c",
            "unix_socket_directories=",
            "-c",
            "wal_level=logical",
            "-c",
            "max_replication_slots=8",
            "-c",
            "max_wal_senders=8",
            "-c",
            "listen_addresses=127.0.0.1",
            "-c",
            "ssl=off",
            "-c",
            "fsync=off",
        ]);
        for a in extra_args {
            cmd.arg(a);
        }
        let child = cmd
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .spawn()
            .unwrap();

        let guard = Self {
            pgdata,
            port,
            user,
            password,
            psql_bin: psql,
            child: Some(child),
        };

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(12) {
            if guard.try_exec_sql("SELECT 1").is_ok() {
                return Some(guard);
            }
            thread::sleep(Duration::from_millis(80));
        }
        panic!(
            "live postgres failed to become ready; log:\n{}",
            fs::read_to_string(&log_path).unwrap_or_default()
        );
    }

    fn try_exec_sql(&self, sql: &str) -> std::result::Result<String, String> {
        let out = Command::new(&self.psql_bin)
            .env("PGPASSWORD", &self.password)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &self.port.to_string(),
                "-U",
                &self.user,
                "-d",
                "postgres",
                "-v",
                "ON_ERROR_STOP=1",
                "-t",
                "-A",
                "-c",
                sql,
            ])
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    fn exec_sql(&self, sql: &str) -> String {
        self.try_exec_sql(sql)
            .unwrap_or_else(|e| panic!("psql failed for `{sql}`: {e}"))
    }
}

impl Drop for LivePostgresGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.pgdata);
    }
}

#[test]
fn test_live_pg_invalidated_slot_exits_fast_zero_reconnects() {
    let dir = temp_dir("lost_slot");
    let Some(pg) = LivePostgresGuard::try_spawn(
        &dir,
        &[
            "-c",
            "max_slot_wal_keep_size=1MB",
            "-c",
            "wal_keep_size=0",
            "-c",
            "max_wal_size=32MB",
            "-c",
            "min_wal_size=32MB",
        ],
    ) else {
        eprintln!("SKIPPING test_tra251_live_pg_invalidated_slot: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE t(id int PRIMARY KEY, v text);
        INSERT INTO t VALUES (1, 'a');
        CREATE PUBLICATION p_251 FOR TABLE t;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_251.pgcd");

    let make_cfg = || {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_251",
            "p_251",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec!["public.t".into()];
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.flush_interval = Duration::from_millis(50);
        cfg.status_interval = Duration::from_millis(250);
        cfg
    };

    // Bootstrap & stop cleanly
    let runner1 = Arc::new(PgMirrorRunner::new(make_cfg(), sink.clone()).unwrap());
    let m1 = runner1.metrics();
    let s1 = Arc::new(AtomicBool::new(false));
    let r1 = Arc::clone(&runner1);
    let sb1 = Arc::clone(&s1);
    let h1 = thread::spawn(move || r1.run_until_shutdown(sb1));
    wait_until(Duration::from_secs(15), "bootstrap complete", || {
        m1.snapshot_complete.load(Ordering::Acquire) && m1.ready.load(Ordering::Acquire)
    });
    s1.store(true, Ordering::Release);
    h1.join().unwrap().unwrap();

    // Positive control: warm restart on healthy slot mirrors a new row!
    let runner_ok = Arc::new(PgMirrorRunner::new(make_cfg(), sink.clone()).unwrap());
    let m_ok = runner_ok.metrics();
    let s_ok = Arc::new(AtomicBool::new(false));
    let r_ok = Arc::clone(&runner_ok);
    let sb_ok = Arc::clone(&s_ok);
    let h_ok = thread::spawn(move || r_ok.run_until_shutdown(sb_ok));
    wait_until(Duration::from_secs(15), "warm restart ready", || {
        m_ok.ready.load(Ordering::Acquire)
    });
    pg.exec_sql("INSERT INTO t VALUES (2, 'warm_ok');");
    wait_until(Duration::from_secs(10), "warm restart mirrors row 2", || {
        db.query("SELECT COUNT(*) FROM `t` FINAL WHERE `id` = 2")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(1)
    });
    s_ok.store(true, Ordering::Release);
    h_ok.join().unwrap().unwrap();

    // Now invalidate the slot (`wal_status = 'lost'`) while mirror is stopped!
    let mut next_id = 100i64;
    let mut became_lost = false;
    for _ in 0..12 {
        pg.exec_sql(&format!(
            "INSERT INTO t SELECT g, repeat('x', 1000) FROM generate_series({next_id}, {}) g; \
             SELECT pg_switch_wal(); CHECKPOINT;",
            next_id + 10000
        ));
        next_id += 10001;
        let ws = pg
            .exec_sql("SELECT wal_status FROM pg_replication_slots WHERE slot_name = 'slot_251';")
            .trim()
            .to_string();
        if ws == "lost" {
            became_lost = true;
            break;
        }
    }
    assert!(became_lost, "slot_251 did not reach wal_status='lost'");

    // Restart mirror via run_until_shutdown: MUST return Err(Corruption) within 10s with 0 reconnects!
    let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(), sink).unwrap());
    let m2 = runner2.metrics();
    let s2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let sb2 = Arc::clone(&s2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(sb2));

    let start = Instant::now();
    while !h2.is_finished() && start.elapsed() < Duration::from_secs(10) {
        thread::sleep(Duration::from_millis(50));
    }
    if !h2.is_finished() {
        s2.store(true, Ordering::Release);
        let _ = h2.join();
        panic!(
            "pg-mirror kept retrying invalidated slot instead of exiting fatally (reconnects={})",
            m2.reconnects_total.load(Ordering::Acquire)
        );
    }

    let err = h2
        .join()
        .unwrap()
        .expect_err("invalidated slot must return Err(Corruption)");
    assert!(
        matches!(err, DbError::Corruption(_)),
        "expected DbError::Corruption, got {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("slot_251") && msg.contains("re-bootstrap"),
        "error message must name slot and mention re-bootstrap, got: {msg}"
    );
    assert_eq!(
        m2.reconnects_total.load(Ordering::Acquire),
        0,
        "invalidated slot must fail fast with reconnects_total == 0"
    );

    // Acceptance check 1, binary half: the shipped `pg-mirror` binary on the same lost slot and
    // checkpoint must exit 1 and print `Error: ...` naming the slot and re-bootstrap on stderr.
    // The session fails at the slot-state gate, before any sink call, so the binary gets its own
    // `--data` dir (the in-process TrajectDb above still holds `dir/tdb`). stderr goes to a file
    // and the run has a deadline, so a regression to the retry loop fails instead of hanging.
    let bin_dir = dir.join("bin_run");
    fs::create_dir_all(&bin_dir).unwrap();
    let dsn = format!(
        "postgres://{}:{}@127.0.0.1:{}/postgres?sslmode=disable",
        pg.user, pg.password, pg.port
    );
    let stderr_path = bin_dir.join("pg_mirror.stderr.log");
    let mut child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "pg-mirror",
            "--pg-dsn",
            &dsn,
            "--slot",
            "slot_251",
            "--publication",
            "p_251",
            "--tables",
            "public.t",
            "--compat-columns",
            "peerdb",
            "--checkpoint",
            ck_path.to_str().unwrap(),
            "--data",
            bin_dir.join("tdb").to_str().unwrap(),
            "--allow-private-endpoints",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(fs::File::create(&stderr_path).unwrap()))
        .spawn()
        .expect("spawn trajectdb pg-mirror");
    let bin_started = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait pg-mirror") {
            break st;
        }
        if bin_started.elapsed() > Duration::from_secs(60) {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "pg-mirror binary kept running on the invalidated slot instead of exiting; stderr:\n{}",
                fs::read_to_string(&stderr_path).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_millis(50));
    };
    let bin_stderr = fs::read_to_string(&stderr_path).unwrap_or_default();
    assert_eq!(
        status.code(),
        Some(1),
        "pg-mirror binary must exit 1 on the invalidated slot; stderr:\n{bin_stderr}"
    );
    assert!(
        bin_stderr.lines().any(|l| l.starts_with("Error: ")
            && l.contains("slot_251")
            && l.contains("re-bootstrap")),
        "pg-mirror binary must print `Error: ...` naming slot_251 and re-bootstrap; stderr:\n{bin_stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_status_endpoint_shows_error_reason() {
    let dir = temp_dir("status_err");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let dead_port = free_tcp_port();
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        dead_port,
        "postgres",
        "pguser",
        "super_secret_pw_999",
        "slot_status_251",
        "pub_status_251",
        dir.join("slot.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.reconnect_base_delay = Duration::from_millis(100);
    cfg.reconnect_max_delay = Duration::from_millis(200);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let (metrics_addr, _srv) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "slot_status_251".to_string(),
        "pub_status_251".to_string(),
        Arc::clone(&metrics),
        Arc::clone(&shutdown),
    )
    .unwrap();

    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    wait_until(Duration::from_secs(5), "at least one retry error recorded", || {
        metrics.errors_total.load(Ordering::Acquire) >= 1
    });

    let (code, body) = http_get(&metrics_addr, "/status");
    assert_eq!(code, 200);
    let v = json::parse(&body).unwrap();
    assert_eq!(v.get("has_error").and_then(|x| x.as_bool()), Some(true));
    let last_err = v
        .get("last_error")
        .and_then(|x| x.as_str())
        .expect("/status must include non-empty 'last_error' string when has_error is true");
    assert!(!last_err.is_empty(), "last_error must not be empty");
    assert!(
        !last_err.contains("super_secret_pw_999"),
        "last_error must not leak password: {last_err}"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
