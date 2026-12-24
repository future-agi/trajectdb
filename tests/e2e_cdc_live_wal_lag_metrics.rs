//! Live-PostgreSQL regression tests:
//! Sampling `pg_current_wal_lsn()` and updating WAL lag / lag-alert metrics during initial COPY
//! and warm-restart backfill (not just during streaming keepalives).
//!
//! The acceptance checks are run with `max_slot_lag_bytes` = 64 MiB:
//! 1. While the initial COPY is still running and PostgreSQL reports a slot backlog above 64 MiB,
//!    `/metrics` shows `wal_lag_bytes` > 64 MiB, `lag_alert_active` 1 and non-zero
//!    `server_wal_end_lsn` / `confirmed_flush_lsn` within 2 x `status_interval`.
//! 2. After `snapshot_complete` turns 1 and before the first streamed batch is applied,
//!    `wal_lag_bytes` is still above 64 MiB while the backlog is.
//! 3. The same as check 1 during a warm-restart backfill of a newly added table (plus the same
//!    pre-streaming check as 2 after the backfill).
//! 4. Controls: an idle COPY keeps the alert at 0 and the lag under 64 MiB at every observation,
//!    and once the backlog drains the alert clears within one status interval.
//!
//! Most of the retained WAL is written to a table outside the publication, so the slot retains it
//! while the mirror has little to apply.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::Result;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    spawn_pg_mirror_metrics_server, LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink,
    PgMirrorConfig, PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

const MIB: u64 = 1024 * 1024;
/// `--max-slot-lag-mb 64` from the acceptance check.
const LAG_THRESHOLD: u64 = 64 * MIB;
/// Unpublished ballast written during each COPY phase: 9 transactions x 10,000 rows of 1,000
/// incompressible-in-place bytes (below the TOAST threshold, so stored inline) is ~95 MB of WAL.
const BALLAST_TXS: usize = 9;
const BALLAST_ROWS_PER_TX: usize = 10_000;
/// Upper bound for any test gate so a failed assertion never parks the mirror thread forever.
const GATE_MAX_WAIT: Duration = Duration::from_secs(180);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra373_{label}_{}_{}_{}",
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
        thread::sleep(Duration::from_millis(40));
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

fn parse_prom_metric(body: &str, metric_prefix: &str) -> Option<u64> {
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(metric_prefix) {
            return trimmed
                .split_whitespace()
                .last()
                .and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

/// The `/metrics` gauges this suite verifies.
#[derive(Debug, Clone, Copy)]
struct LagScrape {
    ready: u64,
    snapshot_complete: u64,
    wal_lag: u64,
    alert: u64,
    wal_end: u64,
    flush_lsn: u64,
}

fn scrape(addr: &str) -> LagScrape {
    let (code, body) = http_get(addr, "/metrics");
    assert_eq!(code, 200, "/metrics returned HTTP {code}: {body}");
    let get = |name: &str| {
        parse_prom_metric(&body, name).unwrap_or_else(|| panic!("/metrics has no {name}:\n{body}"))
    };
    LagScrape {
        ready: get("trajectdb_pg_mirror_ready"),
        snapshot_complete: get("trajectdb_pg_mirror_snapshot_complete"),
        wal_lag: get("trajectdb_pg_mirror_wal_lag_bytes"),
        alert: get("trajectdb_pg_mirror_lag_alert_active"),
        wal_end: get("trajectdb_pg_mirror_server_wal_end_lsn"),
        flush_lsn: get("trajectdb_pg_mirror_confirmed_flush_lsn"),
    }
}

/// True when `TDB_STRICT_SKIPS` or `TDB_REQUIRE_LIVE_PG` is set (tests/support/require.rs).
fn require_live_pg() -> bool {
    crate::require::strict_var(crate::require::Capability::LivePg).is_some()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("PG_BIN_DIR") {
        let p = PathBuf::from(dir).join(name);
        if p.exists() {
            return Some(p);
        }
    }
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
    fn try_spawn(root: &Path) -> Option<Self> {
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
        let password = "pg_tra373_pw_42".to_string();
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

        let child = Command::new(&postgres)
            .args([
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
                // No background vacuum WAL, so PostgreSQL's WAL position moves only with the
                // test's own writes and the comparisons below stay tight.
                "-c",
                "autovacuum=off",
            ])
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

    fn query_u64(&self, sql: &str) -> u64 {
        let out = self.exec_sql(sql);
        out.trim()
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("`{sql}` returned {out:?}: {e}"))
    }

    /// Retained WAL as PostgreSQL reports it: `pg_current_wal_lsn() - confirmed_flush_lsn`.
    fn slot_backlog_bytes(&self, slot: &str) -> u64 {
        self.query_u64(&format!(
            "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint FROM pg_replication_slots WHERE slot_name = '{slot}'"
        ))
    }

    /// `pg_current_wal_lsn()` as a byte position.
    fn current_wal_lsn(&self) -> u64 {
        self.query_u64("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0')::bigint")
    }

    /// Source writes during a COPY phase: published rows (so streaming has a first batch to
    /// apply), then more than 64 MiB of WAL in a table outside the publication, then one more
    /// published row so the mirror's flush acknowledges past the ballast.
    fn write_backlog_during_copy(&self, tag: char) {
        self.exec_sql(&format!(
            "INSERT INTO busy(v) SELECT repeat('{tag}', 1000) FROM generate_series(1, 3000);"
        ));
        for _ in 0..BALLAST_TXS {
            self.exec_sql(&format!(
                "INSERT INTO ballast SELECT g, repeat('{tag}', 1000) FROM generate_series(1, {BALLAST_ROWS_PER_TX}) g;"
            ));
        }
        self.exec_sql(&format!("INSERT INTO busy(v) VALUES (repeat('{tag}', 10));"));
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

/// Test gates for [`GatedSink`].
#[derive(Default)]
struct Gates {
    /// Pause snapshot/backfill batches from the second one on while set.
    hold_copy: AtomicBool,
    copy_batches: AtomicU64,
    /// Set once a snapshot/backfill batch is parked on `hold_copy` (the COPY is mid-table).
    copy_blocked: AtomicBool,
    /// Per-batch delay for snapshot/backfill batches.
    copy_delay_ms: AtomicU64,
    /// Pause the first streamed (non-snapshot) batch while set.
    hold_stream: AtomicBool,
    /// Set once a streamed batch is parked on `hold_stream`: streaming started, nothing applied.
    stream_blocked: AtomicBool,
}

impl Gates {
    fn reset_for_copy_phase(&self) {
        self.copy_batches.store(0, Ordering::Release);
        self.copy_blocked.store(false, Ordering::Release);
        self.stream_blocked.store(false, Ordering::Release);
        self.hold_copy.store(true, Ordering::Release);
        self.hold_stream.store(true, Ordering::Release);
    }

    fn release_all(&self) {
        self.hold_copy.store(false, Ordering::Release);
        self.hold_stream.store(false, Ordering::Release);
    }
}

fn wait_while_held(flag: &AtomicBool) {
    let start = Instant::now();
    while flag.load(Ordering::Acquire) && start.elapsed() < GATE_MAX_WAIT {
        thread::sleep(Duration::from_millis(20));
    }
}

/// Sink wrapper whose gates pause the COPY mid-table and the first streamed batch, so the test
/// reads `/metrics` in exactly the phases this suite covers while PostgreSQL keeps writing WAL.
struct GatedSink {
    inner: LocalTrajectDbSink,
    gates: Arc<Gates>,
}

impl PgCdcSink for GatedSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        let is_copy = idempotency_key.starts_with("pgcdc-snap-")
            || idempotency_key.starts_with("pgcdc-backfill-");
        if is_copy {
            let n = self.gates.copy_batches.fetch_add(1, Ordering::AcqRel);
            if n >= 1 && self.gates.hold_copy.load(Ordering::Acquire) {
                self.gates.copy_blocked.store(true, Ordering::Release);
                wait_while_held(&self.gates.hold_copy);
            }
            let ms = self.gates.copy_delay_ms.load(Ordering::Acquire);
            if ms > 0 {
                thread::sleep(Duration::from_millis(ms));
            }
        } else if self.gates.hold_stream.load(Ordering::Acquire) {
            self.gates.stream_blocked.store(true, Ordering::Release);
            wait_while_held(&self.gates.hold_stream);
        }
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(&self, target_table: &str, is_deleted_col: &str) -> Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }
}

/// On drop (including a failed assertion) stop the mirror and open every gate.
struct StopOnDrop {
    shutdown: Arc<AtomicBool>,
    gates: Arc<Gates>,
}

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        self.gates.release_all();
    }
}

/// Checks 1 and 3: the COPY/backfill is parked mid-table and PostgreSQL reports more than 64 MiB
/// retained; `/metrics` must show it within 2 x `status_interval`.
fn assert_lag_visible_during_copy(
    pg: &LivePostgresGuard,
    metrics_addr: &str,
    slot: &str,
    status_interval: Duration,
    gates: &Gates,
    phase: &str,
) {
    let pg_backlog = pg.slot_backlog_bytes(slot);
    assert!(
        pg_backlog > LAG_THRESHOLD,
        "{phase}: setup must retain more than {LAG_THRESHOLD} bytes of WAL, PostgreSQL reports {pg_backlog}"
    );
    let pg_wal_now = pg.current_wal_lsn();
    let seen_at = Instant::now();
    let deadline = status_interval * 2;
    let (observed, at) = loop {
        let s = scrape(metrics_addr);
        let at = seen_at.elapsed();
        assert_eq!(s.ready, 0, "{phase}: streaming must not have started yet: {s:?}");
        if s.wal_lag > LAG_THRESHOLD
            && s.alert == 1
            && s.flush_lsn > 0
            && s.wal_end.saturating_add(MIB) >= pg_wal_now
        {
            break (s, at);
        }
        assert!(
            at <= deadline,
            "TRA-373 {phase}: PostgreSQL reports {pg_backlog} bytes retained (WAL end {pg_wal_now}), but /metrics did not show wal_lag_bytes > {LAG_THRESHOLD}, lag_alert_active=1, a WAL end tracking PostgreSQL and a non-zero confirmed_flush_lsn within 2 x status interval ({deadline:?}); last scrape: {s:?}"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert!(
        at <= deadline,
        "TRA-373 {phase}: lag became visible after {at:?}, over 2 x status interval ({deadline:?}): {observed:?}"
    );
    assert!(
        gates.copy_blocked.load(Ordering::Acquire) && gates.hold_copy.load(Ordering::Acquire),
        "{phase}: the COPY must still be in progress when the lag is checked"
    );
}

/// Check 2 (and its warm-restart analogue): streaming has started but its first batch is parked,
/// so nothing has been applied or acknowledged; the lag measured before streaming must still show
/// the backlog instead of 0.
fn assert_lag_visible_before_first_streamed_batch(
    pg: &LivePostgresGuard,
    metrics_addr: &str,
    slot: &str,
    gates: &Gates,
    phase: &str,
) {
    wait_until(
        Duration::from_secs(90),
        &format!("{phase}: first streamed batch reaches the sink"),
        || gates.stream_blocked.load(Ordering::Acquire),
    );
    let s = scrape(metrics_addr);
    let pg_backlog = pg.slot_backlog_bytes(slot);
    assert!(
        pg_backlog > LAG_THRESHOLD,
        "{phase}: the backlog must still exceed {LAG_THRESHOLD} bytes before anything is applied, PostgreSQL reports {pg_backlog}"
    );
    assert_eq!(s.snapshot_complete, 1, "{phase}: {s:?}");
    assert!(
        s.wal_lag > LAG_THRESHOLD && s.alert == 1 && s.wal_end > 0 && s.flush_lsn > 0,
        "TRA-373 {phase}: with {pg_backlog} bytes retained and streaming not yet applied, /metrics must not report the lag as 0 or below the threshold: {s:?}"
    );
}

/// Check 4 (second control): once PostgreSQL reports the backlog drained below 64 MiB, the gauge
/// and alert must follow within one status interval.
fn assert_lag_clears_after_drain(
    pg: &LivePostgresGuard,
    metrics_addr: &str,
    slot: &str,
    status_interval: Duration,
    gates: &Gates,
    phase: &str,
) {
    gates.hold_stream.store(false, Ordering::Release);
    wait_until(
        Duration::from_secs(120),
        &format!("{phase}: PostgreSQL slot backlog drains below {LAG_THRESHOLD} bytes"),
        || pg.slot_backlog_bytes(slot) < LAG_THRESHOLD,
    );
    let drained_at = Instant::now();
    loop {
        let s = scrape(metrics_addr);
        if s.alert == 0 && s.wal_lag <= LAG_THRESHOLD {
            break;
        }
        assert!(
            drained_at.elapsed() <= status_interval,
            "TRA-373 {phase}: the backlog drained but the lag alert did not clear within one status interval ({status_interval:?}): {s:?}"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn test_live_pg_wal_lag_and_alert_during_initial_copy_and_backfill() {
    let dir = temp_dir("copy_lag");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING test_tra373_live_pg_wal_lag: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE big (id bigint PRIMARY KEY, v text);
        INSERT INTO big SELECT g, repeat('x', 200) FROM generate_series(1, 2000) g;
        CREATE TABLE big2 (id bigint PRIMARY KEY, v text);
        INSERT INTO big2 SELECT g, repeat('y', 200) FROM generate_series(1, 2000) g;
        CREATE TABLE busy (id bigserial PRIMARY KEY, v text);
        CREATE TABLE ballast (id bigint, v text);
        CREATE PUBLICATION p_373 FOR TABLE big, big2, busy;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let gates = Arc::new(Gates::default());
    let sink = Arc::new(GatedSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        gates: Arc::clone(&gates),
    });
    let ck_path = dir.join("slot_373.pgcd");
    let status_interval = Duration::from_secs(2);

    let make_cfg = |tables: Vec<String>| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_373",
            "p_373",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = tables;
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.snapshot_batch_rows = 100; // 20 batches per 2,000-row table
        cfg.status_interval = status_interval;
        cfg.flush_interval = Duration::from_millis(50);
        cfg.max_slot_lag_bytes = Some(LAG_THRESHOLD);
        cfg
    };

    // --- Part 1: initial COPY (checks 1, 2 and the drain control) ---
    gates.reset_for_copy_phase();
    let runner1 = Arc::new(
        PgMirrorRunner::new(
            make_cfg(vec!["public.big".into(), "public.busy".into()]),
            sink.clone(),
        )
        .unwrap(),
    );
    let m1 = runner1.metrics();
    let s1 = Arc::new(AtomicBool::new(false));
    let stop1 = StopOnDrop {
        shutdown: Arc::clone(&s1),
        gates: Arc::clone(&gates),
    };
    let (metrics_addr1, _msrv1) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "slot_373".into(),
        "p_373".into(),
        Arc::clone(&m1),
        Arc::clone(&s1),
    )
    .unwrap();

    let r1 = Arc::clone(&runner1);
    let sb1 = Arc::clone(&s1);
    let h1 = thread::spawn(move || r1.run_until_shutdown(sb1));

    wait_until(Duration::from_secs(30), "initial COPY parked mid-table", || {
        gates.copy_blocked.load(Ordering::Acquire)
    });
    assert!(m1.snapshot_rows_total.load(Ordering::Acquire) > 0);
    assert!(!m1.snapshot_complete.load(Ordering::Acquire));

    pg.write_backlog_during_copy('w');
    assert_lag_visible_during_copy(
        &pg,
        &metrics_addr1,
        "slot_373",
        status_interval,
        &gates,
        "initial COPY",
    );
    assert!(!m1.snapshot_complete.load(Ordering::Acquire));

    gates.hold_copy.store(false, Ordering::Release);
    assert_lag_visible_before_first_streamed_batch(
        &pg,
        &metrics_addr1,
        "slot_373",
        &gates,
        "after initial COPY",
    );
    assert_lag_clears_after_drain(
        &pg,
        &metrics_addr1,
        "slot_373",
        status_interval,
        &gates,
        "initial COPY",
    );

    drop(stop1);
    h1.join().unwrap().unwrap();

    // --- Part 2: warm restart adding `public.big2`, WAL writes during its backfill (check 3) ---
    gates.reset_for_copy_phase();
    let runner2 = Arc::new(
        PgMirrorRunner::new(
            make_cfg(vec![
                "public.big".into(),
                "public.big2".into(),
                "public.busy".into(),
            ]),
            sink,
        )
        .unwrap(),
    );
    let m2 = runner2.metrics();
    let s2 = Arc::new(AtomicBool::new(false));
    let stop2 = StopOnDrop {
        shutdown: Arc::clone(&s2),
        gates: Arc::clone(&gates),
    };
    let (metrics_addr2, _msrv2) = spawn_pg_mirror_metrics_server(
        "127.0.0.1:0",
        "slot_373".into(),
        "p_373".into(),
        Arc::clone(&m2),
        Arc::clone(&s2),
    )
    .unwrap();

    let r2 = Arc::clone(&runner2);
    let sb2 = Arc::clone(&s2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(sb2));

    wait_until(Duration::from_secs(30), "warm-restart backfill parked mid-table", || {
        gates.copy_blocked.load(Ordering::Acquire)
    });
    assert!(!m2.ready.load(Ordering::Acquire));

    pg.write_backlog_during_copy('z');
    assert_lag_visible_during_copy(
        &pg,
        &metrics_addr2,
        "slot_373",
        status_interval,
        &gates,
        "warm-restart backfill",
    );

    gates.hold_copy.store(false, Ordering::Release);
    assert_lag_visible_before_first_streamed_batch(
        &pg,
        &metrics_addr2,
        "slot_373",
        &gates,
        "after warm-restart backfill",
    );
    assert_lag_clears_after_drain(
        &pg,
        &metrics_addr2,
        "slot_373",
        status_interval,
        &gates,
        "warm-restart backfill",
    );

    drop(stop2);
    h2.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_idle_copy_keeps_lag_alert_zero() {
    let dir = temp_dir("idle_copy");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING test_tra373_live_pg_idle_copy: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE small (id bigint PRIMARY KEY, v text);
        INSERT INTO small SELECT g, repeat('x', 100) FROM generate_series(1, 500) g;
        CREATE PUBLICATION p_373_idle FOR TABLE small;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let gates = Arc::new(Gates::default());
    // 10 batches x 150 ms keeps the idle COPY open across several 200 ms lag samples.
    gates.copy_delay_ms.store(150, Ordering::Release);
    let sink = Arc::new(GatedSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        gates: Arc::clone(&gates),
    });
    let status_interval = Duration::from_millis(200);
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_373_idle",
        "p_373_idle",
        dir.join("slot_373_idle.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.small".into()];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.snapshot_batch_rows = 50;
    cfg.status_interval = status_interval;
    cfg.max_slot_lag_bytes = Some(LAG_THRESHOLD);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let m = runner.metrics();
    let s = Arc::new(AtomicBool::new(false));
    let stop = StopOnDrop {
        shutdown: Arc::clone(&s),
        gates: Arc::clone(&gates),
    };
    let r = Arc::clone(&runner);
    let sb = Arc::clone(&s);
    let h = thread::spawn(move || r.run_until_shutdown(sb));

    // Check the control at every observation: from start, through the whole COPY, and for two
    // status intervals after streaming starts.
    let start = Instant::now();
    let mut copy_observations = 0u32;
    let mut ready_since: Option<Instant> = None;
    loop {
        let lag = m.wal_lag_bytes.load(Ordering::Acquire);
        let alert = m.lag_alert_active.load(Ordering::Acquire);
        assert!(
            !alert,
            "idle COPY control: lag_alert_active fired with wal_lag_bytes={lag}"
        );
        assert!(
            lag < LAG_THRESHOLD,
            "idle COPY control: wal_lag_bytes={lag} reached the {LAG_THRESHOLD}-byte threshold"
        );
        if !m.snapshot_complete.load(Ordering::Acquire) {
            copy_observations += 1;
        }
        if m.ready.load(Ordering::Acquire) {
            let since = *ready_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= status_interval * 2 {
                break;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "idle mirror did not reach streaming within 60 s"
        );
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        copy_observations >= 5,
        "idle COPY control must observe the COPY phase repeatedly, saw {copy_observations} observations"
    );

    drop(stop);
    h.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
