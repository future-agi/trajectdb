//! Live-PostgreSQL end-to-end tests for:
//! 1. PostgreSQL 15+ publication row filters (`FOR TABLE t WHERE (...)`) and column lists
//!    (`FOR TABLE t (id, a)`) across initial snapshot, streaming DML transitions, parity checks,
//!    and mirror restarts.
//! 2. Online `ADD COLUMN` followed by `RENAME COLUMN` (and `DROP COLUMN`) when caught up, behind,
//!    and stopped, plus interrupted initial-copy recovery when a column is added before restart
//!    and subsequently renamed.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink, PgMirrorCheckpoint, PgMirrorConfig,
    PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_pg_pub_ddl_{label}_{}_{}_{}",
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

fn require_live_pg() -> bool {
    crate::require::strict_var(crate::require::Capability::LivePg).is_some()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("TDB_PG_BIN") {
        let dir = dir.trim();
        if !dir.is_empty() {
            let candidate = PathBuf::from(dir).join(name);
            if candidate.exists() {
                return Some(candidate);
            }
            if require_live_pg() {
                panic!(
                    "TDB_PG_BIN is set to '{dir}' but '{}' does not exist",
                    candidate.display()
                );
            }
            return None;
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
    pg_ctl_bin: Option<PathBuf>,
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
        let pg_ctl_bin = find_pg_bin("pg_ctl");

        let pgdata = root.join("pgdata");
        let pwfile = root.join("pgpass.txt");
        let password = "pg_pub_ddl_pw_42".to_string();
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
            pg_ctl_bin,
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

    fn server_version_num(&self) -> u32 {
        self.exec_sql("SHOW server_version_num")
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
    }
}

impl Drop for LivePostgresGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Some(ref pg_ctl) = self.pg_ctl_bin {
                crate::postgres_fixture::stop(&mut child, pg_ctl, &self.pgdata);
            } else {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        let _ = fs::remove_dir_all(&self.pgdata);
    }
}

fn make_mirror_cfg(
    pg: &LivePostgresGuard,
    slot_name: &str,
    pub_name: &str,
    ck_path: &Path,
) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        slot_name,
        pub_name,
        ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.auto_create_publication = false;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(200);
    cfg.snapshot_batch_rows = 4;
    cfg
}

fn query_i64(db: &TrajectDb, sql: &str) -> i64 {
    db.query(sql)
        .unwrap()
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_i64())
        .unwrap_or(-1)
}

fn table_column_names(db: &TrajectDb, table: &str) -> Vec<String> {
    db.custom_tables()
        .describe_table(table)
        .unwrap_or_else(|e| panic!("describe_table({table}) failed: {e}"))
        .columns
        .into_iter()
        .map(|c| c.name)
        .collect()
}

struct RunnerHandle {
    shutdown: Arc<AtomicBool>,
    rx: mpsc::Receiver<Result<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl RunnerHandle {
    fn spawn(runner: Arc<PgMirrorRunner>) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&shutdown);
        let (tx, rx) = mpsc::channel();
        let join = thread::spawn(move || {
            let res = runner.run_until_shutdown(s);
            let _ = tx.send(res);
        });
        Self {
            shutdown,
            rx,
            join: Some(join),
        }
    }

    fn stop_and_join(mut self, timeout: Duration, label: &str) -> Result<()> {
        self.shutdown.store(true, Ordering::Release);
        let res = self.rx.recv_timeout(timeout).unwrap_or_else(|e| {
            panic!("timed out after {timeout:?} waiting for runner '{label}' to stop: {e}")
        });
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        res
    }
}

impl Drop for RunnerHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

/// Sink wrapper that pauses the mirror stream once when a specific control row arrives,
/// keeping the runner alive and connected so DDL committed in PostgreSQL arrives while
/// the mirror is running and behind.
struct PauseGateSink {
    inner: Arc<LocalTrajectDbSink>,
    trigger_table: String,
    trigger_pk_id: i64,
    armed: AtomicBool,
    entered: AtomicBool,
    released: Arc<(Mutex<bool>, Condvar)>,
}

impl PauseGateSink {
    fn new(inner: Arc<LocalTrajectDbSink>, trigger_table: &str, trigger_pk_id: i64) -> Self {
        Self {
            inner,
            trigger_table: trigger_table.to_string(),
            trigger_pk_id,
            armed: AtomicBool::new(false),
            entered: AtomicBool::new(false),
            released: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn arm(&self) {
        *self.released.0.lock().unwrap() = false;
        self.entered.store(false, Ordering::Release);
        self.armed.store(true, Ordering::Release);
    }

    fn release(&self) {
        let mut guard = self.released.0.lock().unwrap();
        *guard = true;
        self.released.1.notify_all();
    }
}

impl PgCdcSink for PauseGateSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        let should_pause = target_table == self.trigger_table
            && self.armed.load(Ordering::Acquire)
            && rows
                .iter()
                .any(|r| r.get("id").and_then(|v| v.as_i64()) == Some(self.trigger_pk_id));
        if should_pause && self.armed.swap(false, Ordering::AcqRel) {
            let n = self.inner.insert_rows(target_table, rows, idempotency_key)?;
            self.entered.store(true, Ordering::Release);
            let (lock, cvar) = &*self.released;
            let guard = lock.lock().unwrap();
            let _ = cvar.wait_timeout_while(guard, Duration::from_secs(20), |rel| !*rel);
            return Ok(n);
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

/// Sink wrapper used by the SIGKILL child process: commits the first batch of `target_table`
/// rows to TrajectDB, writes `flag_path`, and parks all writers for `target_table` until the
/// parent sends `SIGKILL`.
struct SignalAfterFirstCopyBatchSink {
    inner: Arc<LocalTrajectDbSink>,
    target_table: String,
    flag_path: PathBuf,
    blocked: AtomicBool,
}

impl PgCdcSink for SignalAfterFirstCopyBatchSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        if target_table == self.target_table {
            if self.blocked.load(Ordering::Acquire) {
                thread::sleep(Duration::from_secs(30));
                return Err(DbError::Http("child was not killed by SIGKILL".into()));
            }
            let n = self.inner.insert_rows(target_table, rows, idempotency_key)?;
            if !self.blocked.swap(true, Ordering::AcqRel) {
                let tmp = self.flag_path.with_extension("tmp");
                fs::write(&tmp, format!("{n}\n")).unwrap();
                fs::rename(&tmp, &self.flag_path).unwrap();
            }
            thread::sleep(Duration::from_secs(30));
            return Err(DbError::Http("child was not killed by SIGKILL".into()));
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

/// Sink wrapper that lets table creation succeed and then fails the first row insert on
/// `abort_table`, reproducing the exact on-disk state of a crash mid-initial-copy.
struct AbortFirstCopyInsertSink {
    inner: Arc<LocalTrajectDbSink>,
    abort_table: String,
    aborted: AtomicBool,
}

impl PgCdcSink for AbortFirstCopyInsertSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        if target_table == self.abort_table && !self.aborted.swap(true, Ordering::AcqRel) {
            return Err(DbError::InvalidArgument(format!(
                "simulated mid-initial-copy crash on '{target_table}'"
            )));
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

#[test]
fn test_live_pg_mirror_publication_row_filter_snapshot_streaming_and_restart() {
    let dir = temp_dir("row_filter");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING row_filter: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    if pg.server_version_num() < 150000 {
        eprintln!("SKIPPING row_filter: PostgreSQL 15+ required for publication row filters");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    pg.exec_sql(
        r#"
        CREATE TABLE ctl (id int PRIMARY KEY, v text);
        INSERT INTO ctl SELECT g, 'ctl-' || g FROM generate_series(1, 10) g;

        CREATE TABLE rf (id int PRIMARY KEY, region text NOT NULL, val int NOT NULL);
        ALTER TABLE rf REPLICA IDENTITY FULL;
        INSERT INTO rf VALUES
            (1, 'eu', 10),
            (2, 'eu', 20),
            (3, 'eu', 30),
            (4, 'eu', 40),
            (5, 'us', 50),
            (6, 'us', 60),
            (7, 'us', 70),
            (8, 'us', 80);

        CREATE PUBLICATION pub_rf FOR TABLE ctl, rf WHERE (region = 'eu');
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("ck_rf.pgcd");

    let cfg = make_mirror_cfg(&pg, "slot_pub_rf", "pub_rf", &ck_path);
    let runner = Arc::new(PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r1 = Arc::clone(&runner);
    let s1 = Arc::clone(&shutdown);
    let h1 = thread::spawn(move || r1.run_until_shutdown(s1));

    wait_until(Duration::from_secs(15), "row_filter initial snapshot ready", || {
        metrics.ready.load(Ordering::Acquire) && metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // Initial copy MUST contain only rows matching `region = 'eu'` (ids 1..=4).
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        4,
        "initial snapshot must exclude non-matching 'us' rows"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0 AND `region` != 'eu'"
        ),
        0,
        "no non-eu rows may exist after initial copy"
    );

    // Stream DML: insert matching/non-matching, UPDATE moving row INTO filter, UPDATE moving row
    // OUT OF filter, UPDATE/DELETE outside filter, DELETE inside filter, plus control row.
    pg.exec_sql(
        r#"
        INSERT INTO rf VALUES (9, 'eu', 90), (10, 'us', 100);
        UPDATE rf SET region = 'eu', val = 55 WHERE id = 5;
        UPDATE rf SET region = 'us', val = 22 WHERE id = 2;
        UPDATE rf SET val = 777 WHERE id = 7;
        DELETE FROM rf WHERE id = 8;
        DELETE FROM rf WHERE id = 3;
        INSERT INTO ctl VALUES (11, 'ctl-11');
        "#,
    );

    wait_until(Duration::from_secs(15), "row_filter streamed ctl row 11", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 11",
        ) == 1
    });

    // Live eu rows in PG are now: 1(10), 4(40), 5(55), 9(90).
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        4
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT `val` FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 5"
        ),
        55,
        "row 5 moved into filter via UPDATE must appear"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 2"
        ),
        0,
        "row 2 moved out of filter via UPDATE must be deleted"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` IN (3, 6, 7, 8, 10)"
        ),
        0,
        "excluded or deleted rows must not be live"
    );

    let parity = runner.verify_parity().unwrap();
    assert!(
        parity.iter().all(|r| r.matched),
        "verify_parity must match with row filter active: {parity:?}"
    );

    shutdown.store(true, Ordering::Release);
    h1.join().unwrap().unwrap();

    // Restart mirror and verify continued streaming stays consistent.
    let runner2 = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics2 = runner2.metrics();
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let s2 = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(s2));

    wait_until(Duration::from_secs(15), "row_filter restart ready", || {
        metrics2.ready.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        INSERT INTO rf VALUES (12, 'eu', 120), (13, 'us', 130);
        INSERT INTO ctl VALUES (12, 'ctl-12');
        "#,
    );
    wait_until(Duration::from_secs(15), "row_filter post-restart ctl row 12", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 12",
        ) == 1
    });
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        5
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT `val` FROM `rf` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 12"
        ),
        120
    );

    shutdown2.store(true, Ordering::Release);
    h2.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_mirror_publication_column_list_excludes_unlisted_columns() {
    let dir = temp_dir("col_list");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING col_list: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    if pg.server_version_num() < 150000 {
        eprintln!("SKIPPING col_list: PostgreSQL 15+ required for publication column lists");
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    pg.exec_sql(
        r#"
        CREATE TABLE ctl (id int PRIMARY KEY, v text);
        INSERT INTO ctl SELECT g, 'ctl-' || g FROM generate_series(1, 10) g;

        CREATE TABLE cl (id int PRIMARY KEY, a text NOT NULL, secret text NOT NULL);
        INSERT INTO cl VALUES
            (1, 'alpha', 'top-secret-1'),
            (2, 'beta', 'top-secret-2'),
            (3, 'gamma', 'top-secret-3');

        CREATE PUBLICATION pub_cl FOR TABLE ctl, cl (id, a);
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("ck_cl.pgcd");

    let cfg = make_mirror_cfg(&pg, "slot_pub_cl", "pub_cl", &ck_path);
    let runner = Arc::new(PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r1 = Arc::clone(&runner);
    let s1 = Arc::clone(&shutdown);
    let h1 = thread::spawn(move || r1.run_until_shutdown(s1));

    wait_until(Duration::from_secs(15), "col_list initial snapshot ready", || {
        metrics.ready.load(Ordering::Acquire) && metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // Excluded column `secret` must NEVER be created in TrajectDB.
    let cols = table_column_names(&db, "cl");
    assert!(cols.iter().any(|c| c == "id"), "id must exist: {cols:?}");
    assert!(cols.iter().any(|c| c == "a"), "a must exist: {cols:?}");
    assert!(
        !cols.iter().any(|c| c == "secret"),
        "excluded column 'secret' must never be created: {cols:?}"
    );

    // Stream INSERT, UPDATE, DELETE on `cl` and a control row on `ctl`.
    // Must not halt on absent `secret` column!
    pg.exec_sql(
        r#"
        INSERT INTO cl VALUES (4, 'delta', 'top-secret-4');
        UPDATE cl SET a = 'alpha-updated', secret = 'rotated-secret-1' WHERE id = 1;
        DELETE FROM cl WHERE id = 2;
        INSERT INTO ctl VALUES (11, 'ctl-11');
        "#,
    );

    wait_until(Duration::from_secs(15), "col_list streamed ctl row 11", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 11",
        ) == 1
    });

    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `cl` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        3
    );
    let updated_a = db
        .query("SELECT `a` FROM `cl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 1")
        .unwrap()
        .rows[0][0]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(updated_a, "alpha-updated");

    shutdown.store(true, Ordering::Release);
    h1.join().unwrap().unwrap();

    // Restart mirror and confirm continued streaming stays healthy.
    let runner2 = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics2 = runner2.metrics();
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let s2 = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(s2));

    wait_until(Duration::from_secs(15), "col_list restart ready", || {
        metrics2.ready.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        UPDATE cl SET a = 'delta-v2', secret = 'rotated-secret-4' WHERE id = 4;
        INSERT INTO ctl VALUES (12, 'ctl-12');
        "#,
    );
    wait_until(Duration::from_secs(15), "col_list post-restart ctl row 12", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 12",
        ) == 1
    });
    let cols_after = table_column_names(&db, "cl");
    assert!(
        !cols_after.iter().any(|c| c == "secret"),
        "excluded column 'secret' must remain absent after restart: {cols_after:?}"
    );

    shutdown2.store(true, Ordering::Release);
    h2.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_mirror_add_then_rename_and_drop_caught_up_behind_and_stopped() {
    let dir = temp_dir("add_rename_ddl");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING add_rename_ddl: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE ctl (id int PRIMARY KEY, v text);
        INSERT INTO ctl SELECT g, 'ctl-' || g FROM generate_series(1, 10) g;

        CREATE TABLE ev (id int PRIMARY KEY, v int NOT NULL);
        INSERT INTO ev SELECT g, g * 10 FROM generate_series(1, 5) g;

        CREATE PUBLICATION pub_ev FOR TABLE ctl, ev;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("ck_ev.pgcd");
    let cfg = make_mirror_cfg(&pg, "slot_ev", "pub_ev", &ck_path);

    // Phase 1: Caught up — ADD COLUMN then RENAME COLUMN.
    let runner1 = Arc::new(PgMirrorRunner::new(cfg.clone(), sink.clone()).unwrap());
    let metrics1 = runner1.metrics();
    let h1 = RunnerHandle::spawn(Arc::clone(&runner1));

    wait_until(Duration::from_secs(15), "phase1 ready", || {
        metrics1.ready.load(Ordering::Acquire) && metrics1.snapshot_complete.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        ALTER TABLE ev ADD COLUMN extra_a int;
        UPDATE ev SET extra_a = 101 WHERE id = 1;
        "#,
    );
    wait_until(Duration::from_secs(15), "phase1 extra_a applied", || {
        table_column_names(&db, "ev").iter().any(|c| c == "extra_a")
            && query_i64(&db, "SELECT `extra_a` FROM `ev` FINAL WHERE `id` = 1") == 101
    });

    pg.exec_sql(
        r#"
        ALTER TABLE ev RENAME COLUMN extra_a TO extra_a2;
        UPDATE ev SET extra_a2 = 202 WHERE id = 2;
        "#,
    );
    wait_until(Duration::from_secs(15), "phase1 extra_a2 applied", || {
        table_column_names(&db, "ev").iter().any(|c| c == "extra_a2")
            && query_i64(&db, "SELECT `extra_a2` FROM `ev` FINAL WHERE `id` = 2") == 202
    });
    assert_eq!(
        query_i64(&db, "SELECT `extra_a2` FROM `ev` FINAL WHERE `id` = 1"),
        101
    );

    h1.stop_and_join(Duration::from_secs(15), "phase1").unwrap();

    // Phase 2: Stopped — ADD COLUMN + DML + RENAME COLUMN + DML all committed before the mirror
    // processes the ADD Relation message. Because `extra_b` has no tracked attnum in the
    // checkpoint and is no longer live in `pg_attribute`, the mirror must reconcile via the
    // TRUNCATE + consistent re-copy path on this non-shared destination, converge with source,
    // and stay ready (never guessing a rename and never permanently halting the mirror).
    pg.exec_sql(
        r#"
        ALTER TABLE ev ADD COLUMN extra_b int;
        UPDATE ev SET extra_b = 303 WHERE id = 3;
        ALTER TABLE ev RENAME COLUMN extra_b TO extra_b2;
        UPDATE ev SET extra_b2 = 404 WHERE id = 4;
        INSERT INTO ctl VALUES (11, 'ctl-11');
        "#,
    );

    let gate_sink = Arc::new(PauseGateSink::new(Arc::clone(&sink), "ctl", 13));
    let runner2 = Arc::new(PgMirrorRunner::new(cfg.clone(), gate_sink.clone()).unwrap());
    let metrics2 = runner2.metrics();
    let h2 = RunnerHandle::spawn(Arc::clone(&runner2));

    wait_until(Duration::from_secs(15), "phase2 ctl row 11 applied", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 11",
        ) == 1
    });
    assert!(
        metrics2.ready.load(Ordering::Acquire),
        "mirror must remain ready after stopped ADD+RENAME reconciliation"
    );
    let cols_phase2 = table_column_names(&db, "ev");
    assert!(
        cols_phase2.iter().any(|c| c == "extra_b2")
            && !cols_phase2.iter().any(|c| c == "extra_b"),
        "phase2 schema must converge to extra_b2 without extra_b: {cols_phase2:?}"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ev` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        5
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_b2` FROM `ev` FINAL WHERE `id` = 3"),
        303,
        "value written before rename while stopped must match source after re-copy"
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_b2` FROM `ev` FINAL WHERE `id` = 4"),
        404
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_a2` FROM `ev` FINAL WHERE `id` = 1"),
        101
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_a2` FROM `ev` FINAL WHERE `id` = 2"),
        202
    );

    // Verify normal live streaming continues cleanly after phase 2 re-copy.
    pg.exec_sql(
        r#"
        UPDATE ev SET extra_b2 = 405 WHERE id = 4;
        INSERT INTO ctl VALUES (12, 'ctl-12');
        "#,
    );
    wait_until(Duration::from_secs(15), "phase2 post-recopy ctl row 12 applied", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 12",
        ) == 1
    });
    assert_eq!(
        query_i64(&db, "SELECT `extra_b2` FROM `ev` FINAL WHERE `id` = 4"),
        405
    );

    // Phase 3: Running and behind — pause stream delivery at `ctl` row 13 while keeping the
    // mirror process running, commit ADD + DML + RENAME + DML in PostgreSQL, then release the
    // gate and verify convergence with zero restart.
    gate_sink.arm();
    pg.exec_sql("INSERT INTO ctl VALUES (13, 'ctl-13');");
    wait_until(Duration::from_secs(15), "phase3 gate entered at ctl row 13", || {
        gate_sink.entered.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        ALTER TABLE ev ADD COLUMN extra_r int;
        UPDATE ev SET extra_r = 707 WHERE id = 1;
        ALTER TABLE ev RENAME COLUMN extra_r TO extra_r2;
        UPDATE ev SET extra_r2 = 808 WHERE id = 2;
        INSERT INTO ctl VALUES (14, 'ctl-14');
        "#,
    );
    gate_sink.release();

    wait_until(Duration::from_secs(15), "phase3 ctl row 14 applied", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 14",
        ) == 1
    });
    assert!(
        metrics2.ready.load(Ordering::Acquire),
        "mirror must remain ready after running-and-behind ADD+RENAME"
    );
    let cols_phase3 = table_column_names(&db, "ev");
    assert!(
        cols_phase3.iter().any(|c| c == "extra_r2")
            && !cols_phase3.iter().any(|c| c == "extra_r"),
        "phase3 schema must converge to extra_r2 without extra_r: {cols_phase3:?}"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ev` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        5
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_r2` FROM `ev` FINAL WHERE `id` = 1"),
        707
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_r2` FROM `ev` FINAL WHERE `id` = 2"),
        808
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_b2` FROM `ev` FINAL WHERE `id` = 3"),
        303
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_b2` FROM `ev` FINAL WHERE `id` = 4"),
        405
    );

    h2.stop_and_join(Duration::from_secs(15), "phase2+3").unwrap();

    // Phase 4: Stopped — ADD COLUMN + DML + RENAME COLUMN + DML + DROP COLUMN + INSERT all
    // committed before the mirror resumes.
    pg.exec_sql(
        r#"
        ALTER TABLE ev ADD COLUMN extra_c int;
        UPDATE ev SET extra_c = 505 WHERE id = 5;
        ALTER TABLE ev RENAME COLUMN extra_c TO extra_c2;
        UPDATE ev SET extra_c2 = 606 WHERE id = 5;
        ALTER TABLE ev DROP COLUMN extra_c2;
        INSERT INTO ev (id, v) VALUES (6, 60);
        INSERT INTO ctl VALUES (15, 'ctl-15');
        "#,
    );

    let runner4 = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics4 = runner4.metrics();
    let h4 = RunnerHandle::spawn(Arc::clone(&runner4));

    wait_until(Duration::from_secs(15), "phase4 ctl row 15 applied", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 15",
        ) == 1
    });
    assert!(
        metrics4.ready.load(Ordering::Acquire),
        "mirror must remain ready after stopped ADD+RENAME+DROP"
    );
    let cols_final = table_column_names(&db, "ev");
    assert!(
        !cols_final.iter().any(|c| c == "extra_c" || c == "extra_c2"),
        "dropped column must not remain in schema: {cols_final:?}"
    );
    assert!(
        cols_final.iter().any(|c| c == "extra_b2")
            && cols_final.iter().any(|c| c == "extra_r2"),
        "earlier renamed columns must remain intact: {cols_final:?}"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ev` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        6
    );
    assert_eq!(
        query_i64(&db, "SELECT `v` FROM `ev` FINAL WHERE `id` = 6"),
        60
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_b2` FROM `ev` FINAL WHERE `id` = 3"),
        303
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra_r2` FROM `ev` FINAL WHERE `id` = 1"),
        707
    );

    h4.stop_and_join(Duration::from_secs(15), "phase4").unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_mirror_interrupted_initial_copy_add_column_before_restart_then_rename() {
    let dir = temp_dir("interrupted_copy_add_rename");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING interrupted_copy_add_rename: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE ctl (id int PRIMARY KEY, v text);
        INSERT INTO ctl SELECT g, 'ctl-' || g FROM generate_series(1, 10) g;

        CREATE TABLE t_rec (id int PRIMARY KEY, v int NOT NULL);
        INSERT INTO t_rec SELECT g, g * 10 FROM generate_series(1, 8) g;

        CREATE PUBLICATION pub_rec FOR TABLE ctl, t_rec;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let real_sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("ck_rec.pgcd");
    let cfg = make_mirror_cfg(&pg, "slot_rec", "pub_rec", &ck_path);

    // Attempt 1: Interrupt during initial copy of `t_rec` AFTER `CREATE TABLE` has created `t_rec`
    // in TrajectDB with the initial `(id, v)` schema and checkpoint has `snapshot_complete = false`.
    let abort_sink = Arc::new(AbortFirstCopyInsertSink {
        inner: Arc::clone(&real_sink),
        abort_table: "t_rec".to_string(),
        aborted: AtomicBool::new(false),
    });
    let runner1 = PgMirrorRunner::new(cfg.clone(), abort_sink).unwrap();
    let err = runner1
        .run_until_shutdown(Arc::new(AtomicBool::new(false)))
        .expect_err("simulated mid-copy crash must fail attempt 1");
    assert!(
        err.to_string().contains("simulated mid-initial-copy crash"),
        "unexpected error from attempt 1: {err}"
    );
    assert!(
        !table_column_names(&db, "t_rec").iter().any(|c| c == "extra"),
        "pre-crash table must not yet have 'extra'"
    );

    // Before restart, add `extra` column in PostgreSQL and populate it.
    pg.exec_sql(
        r#"
        ALTER TABLE t_rec ADD COLUMN extra int;
        UPDATE t_rec SET extra = id * 100;
        "#,
    );

    // Attempt 2: Restart mirror; interrupted-copy recovery must truncate, re-introspect, update
    // TrajectDB's `t_rec` schema to include `extra`, and re-snapshot into the current schema.
    let runner2 = Arc::new(PgMirrorRunner::new(cfg, real_sink).unwrap());
    let metrics2 = runner2.metrics();
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let s2 = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(s2));

    wait_until(Duration::from_secs(15), "recovery re-snapshot ready", || {
        metrics2.ready.load(Ordering::Acquire) && metrics2.snapshot_complete.load(Ordering::Acquire)
    });

    let cols_after_recovery = table_column_names(&db, "t_rec");
    assert!(
        cols_after_recovery.iter().any(|c| c == "extra"),
        "DESCRIBE t_rec must include 'extra' after interrupted-copy recovery: {cols_after_recovery:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra` FROM `t_rec` FINAL WHERE `id` = 2"),
        200
    );

    // Now RENAME `extra` -> `extra2` and stream an update plus control row 11.
    // Must succeed cleanly with zero reconnect loops and healthy `/readyz` (`ready == true`).
    pg.exec_sql(
        r#"
        ALTER TABLE t_rec RENAME COLUMN extra TO extra2;
        UPDATE t_rec SET extra2 = 999 WHERE id = 1;
        INSERT INTO ctl VALUES (11, 'ctl-11');
        "#,
    );

    wait_until(Duration::from_secs(15), "post-recovery rename and ctl row 11", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 11",
        ) == 1
    });

    assert!(
        metrics2.ready.load(Ordering::Acquire),
        "mirror must stay ready after post-recovery RENAME COLUMN"
    );
    assert_eq!(
        metrics2.reconnects_total.load(Ordering::Acquire),
        0,
        "mirror must not enter a reconnect loop on RENAME COLUMN"
    );
    let cols_after_rename = table_column_names(&db, "t_rec");
    assert!(
        cols_after_rename.iter().any(|c| c == "extra2")
            && !cols_after_rename.iter().any(|c| c == "extra"),
        "t_rec schema must reflect extra -> extra2: {cols_after_rename:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra2` FROM `t_rec` FINAL WHERE `id` = 1"),
        999
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra2` FROM `t_rec` FINAL WHERE `id` = 2"),
        200
    );

    shutdown2.store(true, Ordering::Release);
    h2.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_kill9_initial_copy_child_helper() {
    let Ok(port_str) = std::env::var("TDB_KILL9_HELPER_PORT") else {
        return;
    };
    let port: u16 = port_str.parse().unwrap();
    let user = std::env::var("TDB_KILL9_HELPER_USER").unwrap();
    let password = std::env::var("TDB_KILL9_HELPER_PASSWORD").unwrap();
    let tdb_dir = PathBuf::from(std::env::var("TDB_KILL9_HELPER_TDB_DIR").unwrap());
    let ck_path = PathBuf::from(std::env::var("TDB_KILL9_HELPER_CK_PATH").unwrap());
    let slot_name = std::env::var("TDB_KILL9_HELPER_SLOT").unwrap();
    let pub_name = std::env::var("TDB_KILL9_HELPER_PUB").unwrap();
    let flag_path = PathBuf::from(std::env::var("TDB_KILL9_HELPER_FLAG_PATH").unwrap());

    let db = Arc::new(TrajectDb::open(DbConfig::new(tdb_dir)).unwrap());
    let inner = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let sink = Arc::new(SignalAfterFirstCopyBatchSink {
        inner,
        target_table: "t_rec".to_string(),
        flag_path,
        blocked: AtomicBool::new(false),
    });

    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        port,
        "postgres",
        &user,
        &password,
        &slot_name,
        &pub_name,
        &ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.auto_create_publication = false;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(200);
    cfg.snapshot_batch_rows = 2;

    let runner = PgMirrorRunner::new(cfg, sink).unwrap();
    let _ = runner.run_until_shutdown(Arc::new(AtomicBool::new(false)));
}

struct KillChildOnDrop(Option<Child>);

impl Drop for KillChildOnDrop {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Sink wrapper that injects one transient `DbError::Http` on the first `execute_ddl` containing
/// `needle`, recording whether `expected_pending_key` / `expected_pending_col` was durably
/// persisted in `ck_path` at the exact moment the fault fired.
struct FailFirstDdlOnceSink {
    inner: Arc<LocalTrajectDbSink>,
    needle: String,
    fired: AtomicBool,
    ck_path: PathBuf,
    expected_pending_key: String,
    expected_pending_col: String,
    require_empty_tables: bool,
    observed_pending_on_disk: AtomicBool,
    observed_tables_invariant: AtomicBool,
}

impl PgCdcSink for FailFirstDdlOnceSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        if sql.contains(&self.needle) && !self.fired.swap(true, Ordering::AcqRel) {
            if let Ok(Some(ck)) = PgMirrorCheckpoint::load(&self.ck_path, None, None) {
                let has_pending = ck
                    .pending_drop_reconcile
                    .get(&self.expected_pending_key)
                    .is_some_and(|cols| cols.iter().any(|c| c == &self.expected_pending_col));
                self.observed_pending_on_disk
                    .store(has_pending, Ordering::Release);
                let tables_ok = if self.require_empty_tables {
                    ck.tables.is_empty()
                } else {
                    !ck.tables.contains_key(&self.expected_pending_key)
                };
                self.observed_tables_invariant
                    .store(tables_ok, Ordering::Release);
            }
            return Err(DbError::Http(format!(
                "injected transient DDL failure matching '{}'",
                self.needle
            )));
        }
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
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

fn run_kill9_drop_with_transient_ddl_fault(
    label: &str,
    slot_name: &str,
    pub_name: &str,
    fault_needle: &str,
    require_empty_tables: bool,
) {
    let dir = temp_dir(label);
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING {label}: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(&format!(
        r#"
        CREATE TABLE ctl (id int PRIMARY KEY, v text);
        INSERT INTO ctl SELECT g, 'ctl-' || g FROM generate_series(1, 10) g;

        CREATE TABLE t_rec (id int PRIMARY KEY, v int NOT NULL, to_drop int NOT NULL);
        INSERT INTO t_rec SELECT g, g * 10, g * 100 FROM generate_series(1, 40) g;

        CREATE PUBLICATION {pub_name} FOR TABLE ctl, t_rec;
        "#
    ));

    let tdb_dir = dir.join("tdb");
    let ck_path = dir.join(format!("ck_{label}.pgcd"));
    let flag_path = dir.join("partial_rows_written.flag");

    let child = Command::new(std::env::current_exe().unwrap())
        .args(["test_kill9_initial_copy_child_helper", "--nocapture"])
        .env("TDB_KILL9_HELPER_PORT", pg.port.to_string())
        .env("TDB_KILL9_HELPER_USER", &pg.user)
        .env("TDB_KILL9_HELPER_PASSWORD", &pg.password)
        .env("TDB_KILL9_HELPER_TDB_DIR", &tdb_dir)
        .env("TDB_KILL9_HELPER_CK_PATH", &ck_path)
        .env("TDB_KILL9_HELPER_SLOT", slot_name)
        .env("TDB_KILL9_HELPER_PUB", pub_name)
        .env("TDB_KILL9_HELPER_FLAG_PATH", &flag_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut child_guard = KillChildOnDrop(Some(child));

    let wait_start = Instant::now();
    loop {
        if flag_path.exists() {
            break;
        }
        if let Some(status) = child_guard.0.as_mut().unwrap().try_wait().unwrap() {
            let out = child_guard.0.take().unwrap().wait_with_output().unwrap();
            panic!(
                "kill9 child exited early with {status} before writing partial rows:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(15),
            "timed out waiting for kill9 child to commit partial rows"
        );
        thread::sleep(Duration::from_millis(50));
    }

    let mut child = child_guard.0.take().unwrap();
    child.kill().unwrap();
    let kill_status = child.wait().unwrap();
    assert!(
        !kill_status.success(),
        "SIGKILL child must exit unsuccessfully, got: {kill_status}"
    );

    // Confirm partial rows and `to_drop` exist before recovery, then release TrajectDB lock.
    {
        let check_db = TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap();
        let partial_rows = query_i64(
            &check_db,
            "SELECT COUNT(*) FROM `t_rec` FINAL WHERE `_peerdb_is_deleted` = 0",
        );
        assert!(
            partial_rows > 0 && partial_rows < 40,
            "expected partial rows in t_rec after SIGKILL, got {partial_rows}"
        );
        let pre_cols = table_column_names(&check_db, "t_rec");
        assert!(
            pre_cols.iter().any(|c| c == "to_drop"),
            "pre-crash t_rec schema should include 'to_drop': {pre_cols:?}"
        );
    }

    // While the mirror is down, DROP `to_drop` and ADD `extra` with populated values.
    pg.exec_sql(
        r#"
        ALTER TABLE t_rec DROP COLUMN to_drop;
        ALTER TABLE t_rec ADD COLUMN extra int;
        UPDATE t_rec SET extra = id * 1000;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap());
    let inner = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let sink = Arc::new(FailFirstDdlOnceSink {
        inner,
        needle: fault_needle.to_string(),
        fired: AtomicBool::new(false),
        ck_path: ck_path.clone(),
        expected_pending_key: "public.t_rec".to_string(),
        expected_pending_col: "to_drop".to_string(),
        require_empty_tables,
        observed_pending_on_disk: AtomicBool::new(false),
        observed_tables_invariant: AtomicBool::new(false),
    });
    let mut cfg = make_mirror_cfg(&pg, slot_name, pub_name, &ck_path);
    cfg.snapshot_batch_rows = 2;
    cfg.reconnect_base_delay = Duration::from_millis(100);
    cfg.reconnect_max_delay = Duration::from_millis(500);

    let runner = Arc::new(PgMirrorRunner::new(cfg, Arc::clone(&sink) as Arc<dyn PgCdcSink>).unwrap());
    let metrics = runner.metrics();
    let handle = RunnerHandle::spawn(Arc::clone(&runner));

    wait_until(
        Duration::from_secs(20),
        &format!("{label} recovery ready"),
        || metrics.ready.load(Ordering::Acquire) && metrics.snapshot_complete.load(Ordering::Acquire),
    );

    assert!(
        sink.fired.load(Ordering::Acquire),
        "expected transient DDL fault '{fault_needle}' to fire"
    );
    assert!(
        sink.observed_pending_on_disk.load(Ordering::Acquire),
        "expected public.t_rec/to_drop to be persisted in pending_drop_reconcile on disk when '{fault_needle}' failed"
    );
    assert!(
        sink.observed_tables_invariant.load(Ordering::Acquire),
        "expected ck.tables invariant to hold when '{fault_needle}' failed"
    );
    assert!(
        metrics.reconnects_total.load(Ordering::Acquire) >= 1,
        "expected at least one reconnect after transient DDL fault '{fault_needle}'"
    );

    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `t_rec` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        40,
        "recovered t_rec must contain all 40 rows from PostgreSQL"
    );
    let cols_recovered = table_column_names(&db, "t_rec");
    assert!(
        cols_recovered.iter().any(|c| c == "extra"),
        "recovered t_rec schema must include 'extra': {cols_recovered:?}"
    );
    assert!(
        !cols_recovered.iter().any(|c| c == "to_drop"),
        "recovered t_rec schema must not retain orphan 'to_drop': {cols_recovered:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra` FROM `t_rec` FINAL WHERE `id` = 2"),
        2000
    );

    let final_ck = PgMirrorCheckpoint::load(&ck_path, None, None)
        .unwrap()
        .expect("checkpoint must exist after convergence");
    assert!(
        final_ck.pending_drop_reconcile.is_empty(),
        "pending_drop_reconcile must be empty after snapshot completion: {:?}",
        final_ck.pending_drop_reconcile
    );

    handle.stop_and_join(Duration::from_secs(15), label).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_mirror_kill9_drop_survives_transient_error_before_table_reached() {
    run_kill9_drop_with_transient_ddl_fault(
        "kill9_drop_before_table",
        "slot_kill9_before_tbl",
        "pub_kill9_before_tbl",
        "CREATE TABLE IF NOT EXISTS `ctl`",
        true,
    );
}

#[test]
fn test_live_pg_mirror_kill9_drop_retries_after_failing_drop_column() {
    run_kill9_drop_with_transient_ddl_fault(
        "kill9_drop_failing_ddl",
        "slot_kill9_fail_drop",
        "pub_kill9_fail_drop",
        "ALTER TABLE `t_rec` DROP COLUMN IF EXISTS `to_drop`",
        false,
    );
}

#[test]
fn test_live_pg_mirror_kill9_initial_copy_partial_rows_drop_and_add_before_restart() {
    let dir = temp_dir("kill9_copy_drop_add");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING kill9_copy_drop_add: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE ctl (id int PRIMARY KEY, v text);
        INSERT INTO ctl SELECT g, 'ctl-' || g FROM generate_series(1, 10) g;

        CREATE TABLE t_rec (id int PRIMARY KEY, v int NOT NULL, to_drop int NOT NULL);
        INSERT INTO t_rec SELECT g, g * 10, g * 100 FROM generate_series(1, 40) g;

        CREATE PUBLICATION pub_kill9 FOR TABLE ctl, t_rec;
        "#,
    );

    let tdb_dir = dir.join("tdb");
    let ck_path = dir.join("ck_kill9.pgcd");
    let flag_path = dir.join("partial_rows_written.flag");
    let slot_name = "slot_kill9";
    let pub_name = "pub_kill9";

    // Spawn a child process that writes the first batch of `t_rec` rows and parks until SIGKILL.
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["test_kill9_initial_copy_child_helper", "--nocapture"])
        .env("TDB_KILL9_HELPER_PORT", pg.port.to_string())
        .env("TDB_KILL9_HELPER_USER", &pg.user)
        .env("TDB_KILL9_HELPER_PASSWORD", &pg.password)
        .env("TDB_KILL9_HELPER_TDB_DIR", &tdb_dir)
        .env("TDB_KILL9_HELPER_CK_PATH", &ck_path)
        .env("TDB_KILL9_HELPER_SLOT", slot_name)
        .env("TDB_KILL9_HELPER_PUB", pub_name)
        .env("TDB_KILL9_HELPER_FLAG_PATH", &flag_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let wait_start = Instant::now();
    loop {
        if flag_path.exists() {
            break;
        }
        if let Some(status) = child.try_wait().unwrap() {
            let out = child.wait_with_output().unwrap();
            panic!(
                "kill9 child exited early with {status} before writing partial rows:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(15),
            "timed out waiting for kill9 child to commit partial rows"
        );
        thread::sleep(Duration::from_millis(50));
    }

    // Send SIGKILL (`kill -9`) mid-initial-copy while partial rows are on disk.
    child.kill().unwrap();
    let kill_status = child.wait().unwrap();
    assert!(
        !kill_status.success(),
        "SIGKILL child must exit unsuccessfully, got: {kill_status}"
    );

    // Confirm partial rows and `to_drop` exist in TrajectDB before recovery, then release lock.
    {
        let check_db = TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap();
        let partial_rows = query_i64(
            &check_db,
            "SELECT COUNT(*) FROM `t_rec` FINAL WHERE `_peerdb_is_deleted` = 0",
        );
        assert!(
            partial_rows > 0 && partial_rows < 40,
            "expected partial rows in t_rec after SIGKILL, got {partial_rows}"
        );
        let pre_cols = table_column_names(&check_db, "t_rec");
        assert!(
            pre_cols.iter().any(|c| c == "to_drop"),
            "pre-crash t_rec schema should include 'to_drop': {pre_cols:?}"
        );
    }

    // While the mirror is down, DROP `to_drop` and ADD `extra` with populated values.
    pg.exec_sql(
        r#"
        ALTER TABLE t_rec DROP COLUMN to_drop;
        ALTER TABLE t_rec ADD COLUMN extra int;
        UPDATE t_rec SET extra = id * 1000;
        "#,
    );

    // Restart mirror: recovery must clear partial rows, drop `to_drop`, add `extra`, copy all 40
    // rows cleanly, and handle a subsequent online RENAME COLUMN without halting or reconnecting.
    let db = Arc::new(TrajectDb::open(DbConfig::new(&tdb_dir)).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = make_mirror_cfg(&pg, slot_name, pub_name, &ck_path);
    cfg.snapshot_batch_rows = 2;

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let handle = RunnerHandle::spawn(Arc::clone(&runner));

    wait_until(Duration::from_secs(15), "kill9 recovery ready", || {
        metrics.ready.load(Ordering::Acquire) && metrics.snapshot_complete.load(Ordering::Acquire)
    });

    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `t_rec` FINAL WHERE `_peerdb_is_deleted` = 0"
        ),
        40,
        "recovered t_rec must contain all 40 rows from PostgreSQL"
    );
    let cols_recovered = table_column_names(&db, "t_rec");
    assert!(
        cols_recovered.iter().any(|c| c == "extra"),
        "recovered t_rec schema must include 'extra': {cols_recovered:?}"
    );
    assert!(
        !cols_recovered.iter().any(|c| c == "to_drop"),
        "recovered t_rec schema must drop 'to_drop': {cols_recovered:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra` FROM `t_rec` FINAL WHERE `id` = 2"),
        2000
    );

    pg.exec_sql(
        r#"
        ALTER TABLE t_rec RENAME COLUMN extra TO extra2;
        UPDATE t_rec SET extra2 = 9999 WHERE id = 1;
        INSERT INTO ctl VALUES (11, 'ctl-11');
        "#,
    );
    wait_until(Duration::from_secs(15), "kill9 post-recovery rename and ctl 11", || {
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `ctl` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 11",
        ) == 1
    });

    assert!(metrics.ready.load(Ordering::Acquire));
    assert_eq!(metrics.reconnects_total.load(Ordering::Acquire), 0);
    let cols_renamed = table_column_names(&db, "t_rec");
    assert!(
        cols_renamed.iter().any(|c| c == "extra2")
            && !cols_renamed.iter().any(|c| c == "extra")
            && !cols_renamed.iter().any(|c| c == "to_drop"),
        "post-rename t_rec schema mismatch: {cols_renamed:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra2` FROM `t_rec` FINAL WHERE `id` = 1"),
        9999
    );
    assert_eq!(
        query_i64(&db, "SELECT `extra2` FROM `t_rec` FINAL WHERE `id` = 2"),
        2000
    );

    handle
        .stop_and_join(Duration::from_secs(15), "kill9_recovery")
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
}
