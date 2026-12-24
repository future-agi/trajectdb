//! Live-PostgreSQL regression tests:
//! Pinning `TimeZone=UTC`, `DateStyle=ISO,MDY`, and `bytea_output=hex` on every PG connection
//! (parallel CTID snapshot workers, `verify_parity_deep`, and `heal_table_drift`).

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    compute_ctid_ranges, LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink, PgMirrorConfig,
    PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra92_{label}_{}_{}_{}",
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
        let password = "pg_tra92_pw_42".to_string();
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
                "max_wal_senders=16",
                "-c",
                "listen_addresses=127.0.0.1",
                "-c",
                "ssl=off",
                "-c",
                "fsync=off",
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

fn run_guc_pinning_scenario(parallelism: usize) {
    let dir = temp_dir(&format!("p{parallelism}"));
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING tra92 (p={parallelism}): local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    // Set non-UTC / non-ISO / non-hex database defaults!
    pg.exec_sql(
        r#"
        ALTER DATABASE postgres SET TimeZone = 'America/New_York';
        ALTER DATABASE postgres SET DateStyle = 'SQL, DMY';
        ALTER DATABASE postgres SET bytea_output = 'escape';
        CREATE TABLE t (
            id int PRIMARY KEY,
            ts timestamptz NOT NULL,
            ts_naive timestamp NOT NULL,
            d date NOT NULL,
            b bytea NOT NULL,
            pad text NOT NULL
        );
        INSERT INTO t
        SELECT
            g,
            '2026-01-15 12:34:56+00'::timestamptz,
            '2026-01-15 12:34:56'::timestamp,
            '2026-01-15'::date,
            E'\\xdeadbeef'::bytea,
            repeat('p', 450)
        FROM generate_series(1, 2500) g;
        CREATE PUBLICATION p_tra92 FOR TABLE t;
        "#,
    );

    // Prove which snapshot path each run takes: `compute_ctid_ranges` falls back to one serial
    // range below 4 heap pages per worker, so with p>1 the table must be large enough to split
    // into parallel CTID ranges (the same page count the snapshot computes from
    // pg_relation_size / block_size), and p=1 must stay serial.
    let size_out = pg.exec_sql(
        "SELECT pg_relation_size('public.t'::regclass)::bigint, current_setting('block_size')::bigint;",
    );
    let mut size_parts = size_out.trim().split('|');
    let rel_bytes: u64 = size_parts
        .next()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or_else(|| panic!("unexpected pg_relation_size output: {size_out:?}"));
    let blk_bytes: u64 = size_parts
        .next()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&b| b > 0)
        .unwrap_or_else(|| panic!("unexpected block_size output: {size_out:?}"));
    let total_pages = rel_bytes.div_ceil(blk_bytes);
    let ranges = compute_ctid_ranges(total_pages, parallelism);
    if parallelism > 1 {
        assert!(
            ranges.len() > 1,
            "p={parallelism}: {total_pages} heap pages must split into parallel CTID ranges, got {ranges:?}"
        );
    } else {
        assert_eq!(ranges.len(), 1, "p=1 must use the serial snapshot path, got {ranges:?}");
    }

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_tra92",
        "p_tra92",
        dir.join("slot_tra92.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.t".into()];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.snapshot_parallelism = parallelism;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(250);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let runner_bg = Arc::clone(&runner);
    let shutdown_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || runner_bg.run_until_shutdown(shutdown_bg));

    wait_until(Duration::from_secs(30), "initial snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // Trigger a WAL update on id=1 and wait for it to stream.
    let tx_before = metrics.tx_committed_total.load(Ordering::Acquire);
    pg.exec_sql("UPDATE t SET ts = ts WHERE id = 1;");
    wait_until(Duration::from_secs(15), "WAL update mirrored", || {
        metrics.tx_committed_total.load(Ordering::Acquire) > tx_before
    });

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();

    // (a) Check pinned format on WAL-updated row 1 and snapshot rows!
    let res = db
        .query("SELECT `id`, `ts`, `ts_naive`, `d`, `b` FROM `t` FINAL")
        .unwrap();
    assert_eq!(res.rows.len(), 2500);
    let mut row1_vals: Option<(String, String, String, String)> = None;
    for row in &res.rows {
        let id = row[0].as_i64().unwrap();
        let ts = row[1].as_str().unwrap();
        let ts_naive = row[2].as_str().unwrap();
        let d = row[3].as_str().unwrap();
        let b = row[4].as_str().unwrap();
        assert!(
            ts.ends_with("+00"),
            "p={parallelism} id={id}: expected UTC '+00' timestamptz, got {ts:?}"
        );
        assert_eq!(
            ts_naive, "2026-01-15 12:34:56",
            "p={parallelism} id={id}: expected ISO timestamp, got {ts_naive:?}"
        );
        assert_eq!(
            d, "2026-01-15",
            "p={parallelism} id={id}: expected ISO date, got {d:?}"
        );
        assert_eq!(
            b, r"\xdeadbeef",
            "p={parallelism} id={id}: expected hex bytea, got {b:?}"
        );
        if id == 1 {
            row1_vals = Some((ts.into(), ts_naive.into(), d.into(), b.into()));
        }
    }
    let row1 = row1_vals.expect("row 1 present");
    for row in &res.rows {
        assert_eq!(row[1].as_str().unwrap(), row1.0);
        assert_eq!(row[2].as_str().unwrap(), row1.1);
        assert_eq!(row[3].as_str().unwrap(), row1.2);
        assert_eq!(row[4].as_str().unwrap(), row1.3);
    }

    // (b) verify_parity_deep returns matched=true
    let reports = runner.verify_parity_deep().unwrap();
    assert_eq!(reports.len(), 1);
    assert!(
        reports[0].matched,
        "p={parallelism}: verify_parity_deep must return matched=true, got {:?}",
        reports[0]
    );

    // (c) Corrupt row 2 in TrajectDB, heal_table_drift repairs it in pinned format, and second
    //     verify_parity_deep returns matched=true!
    let mut bad_row: CustomRow = BTreeMap::new();
    bad_row.insert("id".into(), JsonValue::Int(2));
    bad_row.insert("ts".into(), JsonValue::String("CORRUPTED".into()));
    bad_row.insert("ts_naive".into(), JsonValue::String("CORRUPTED".into()));
    bad_row.insert("d".into(), JsonValue::String("CORRUPTED".into()));
    bad_row.insert("b".into(), JsonValue::String("CORRUPTED".into()));
    bad_row.insert("pad".into(), JsonValue::String("p".repeat(450)));
    bad_row.insert("_peerdb_synced_at".into(), JsonValue::Int(now_unix_nanos() as i64));
    bad_row.insert("_peerdb_is_deleted".into(), JsonValue::Int(0));
    let corrupt_ver = metrics.confirmed_flush_lsn.load(Ordering::Acquire) as i64 + 1;
    bad_row.insert("_peerdb_version".into(), JsonValue::Int(corrupt_ver));
    sink.insert_rows("t", vec![bad_row], "corrupt-row-2").unwrap();

    let drifted = runner.verify_parity_deep().unwrap();
    assert!(!drifted[0].matched, "expected drift after corrupting row 2");
    runner.heal_table_drift(&drifted[0]).unwrap();

    let healed_row = db
        .query("SELECT `ts`, `d`, `b`, `ts_naive` FROM `t` FINAL WHERE `id` = 2")
        .unwrap();
    assert!(
        healed_row.rows[0][0].as_str().unwrap().ends_with("+00"),
        "healed timestamptz must be UTC, got {:?}",
        healed_row.rows[0][0]
    );
    assert_eq!(healed_row.rows[0][1].as_str(), Some("2026-01-15"));
    assert_eq!(healed_row.rows[0][2].as_str(), Some(r"\xdeadbeef"));
    // `timestamp` without time zone depends only on DateStyle, so check it directly too.
    assert_eq!(
        healed_row.rows[0][3].as_str(),
        Some("2026-01-15 12:34:56"),
        "healed timestamp must be ISO, got {:?}",
        healed_row.rows[0][3]
    );

    let after_heal = runner.verify_parity_deep().unwrap();
    assert!(
        after_heal[0].matched,
        "p={parallelism}: verify_parity_deep after heal must return matched=true, got {:?}",
        after_heal[0]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_pinned_gucs_parallel_and_serial_parity_and_heal() {
    run_guc_pinning_scenario(4);
    run_guc_pinning_scenario(1);
}
