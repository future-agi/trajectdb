//! A throwaway PostgreSQL server and an embedded `pg-mirror`, shared by the live CDC tests.
//!
//! `PG_BIN_DIR` selects the PostgreSQL version (CI points it at 17); without it the newest
//! installed version from 17 down to 15 is used. Tests that find no server binaries skip through
//! `require_or_skip`, which fails instead when live PostgreSQL is required.
#![allow(dead_code)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcSink, PgMirrorCheckpoint, PgMirrorConfig, PgMirrorMetrics,
    PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

use crate::require::{require_or_skip, Capability};

pub const WAIT: Duration = Duration::from_secs(30);

static SEQ: AtomicU64 = AtomicU64::new(1);

pub fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < WAIT, "timed out waiting for: {what}");
        thread::sleep(Duration::from_millis(25));
    }
}

fn pg_bin_dir() -> Option<PathBuf> {
    let has_server = |dir: &PathBuf| dir.join("initdb").exists() && dir.join("postgres").exists();
    if let Some(dir) = std::env::var_os("PG_BIN_DIR").map(PathBuf::from) {
        return Some(dir).filter(has_server);
    }
    ["17", "16", "15"]
        .iter()
        .flat_map(|v| {
            [
                PathBuf::from(format!("/usr/lib/postgresql/{v}/bin")),
                PathBuf::from(format!("/opt/homebrew/opt/postgresql@{v}/bin")),
            ]
        })
        .find(has_server)
}

/// One test's PostgreSQL server, database directory and embedded TrajectDB.
pub struct Fixture {
    pub dir: PathBuf,
    pub bin: PathBuf,
    pub pgdata: PathBuf,
    pub port: u16,
    pub db: Arc<TrajectDb>,
    /// The settings given to `start_with`, which every later start of the server needs too.
    settings: Vec<String>,
    server: Option<Child>,
}

pub const PG_USER: &str = "mirror_admin";
pub const PG_PASSWORD: &str = "live_test_password";

impl Fixture {
    /// Start a server, or return `None` (after the visible skip line) without server binaries.
    pub fn start(tag: &str) -> Option<Self> {
        Self::start_with(tag, &[])
    }

    /// `start` with extra `postgres -c` settings.
    pub fn start_with(tag: &str, settings: &[&str]) -> Option<Self> {
        let Some(bin) = pg_bin_dir() else {
            require_or_skip(Capability::LivePg, "initdb and postgres not found");
            return None;
        };
        let dir = std::env::temp_dir().join(format!(
            "tdb_live_{tag}_{}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let pgdata = dir.join("pg");
        let pwfile = dir.join("pw");
        fs::write(&pwfile, format!("{PG_PASSWORD}\n")).unwrap();
        let init = Command::new(bin.join("initdb"))
            .arg("-D")
            .arg(&pgdata)
            .args(["-U", PG_USER, "--auth=scram-sha-256", "--encoding=UTF8", "--locale=C"])
            .arg("--no-sync")
            .arg("--pwfile")
            .arg(&pwfile)
            .output()
            .unwrap();
        assert!(init.status.success(), "initdb: {}", String::from_utf8_lossy(&init.stderr));
        let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
        let mut fx = Self {
            dir,
            bin,
            pgdata,
            port: 0,
            db,
            settings: settings.iter().map(|s| s.to_string()).collect(),
            server: None,
        };
        fx.start_server(&[]);
        Some(fx)
    }

    /// Start the server with the settings of `start_with` and `extra` ones.
    pub fn start_server(&mut self, extra: &[&str]) {
        self.port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let log = fs::File::create(self.dir.join("postgres.log")).unwrap();
        let mut cmd = Command::new(self.bin.join("postgres"));
        cmd.arg("-D").arg(&self.pgdata).args(["-p", &self.port.to_string()]);
        for setting in [
            "listen_addresses=127.0.0.1",
            "unix_socket_directories=",
            "wal_level=logical",
            "max_replication_slots=10",
            "max_wal_senders=10",
            "max_prepared_transactions=10",
            "fsync=off",
            "synchronous_commit=off",
        ]
        .into_iter()
        .chain(self.settings.iter().map(String::as_str))
        .chain(extra.iter().copied())
        {
            cmd.args(["-c", setting]);
        }
        let err = log.try_clone().unwrap();
        self.server = Some(cmd.stdout(log).stderr(err).spawn().unwrap());
        let start = Instant::now();
        while self.try_sql("SELECT 1").is_err() {
            assert!(
                start.elapsed() < WAIT,
                "postgres did not start: {}",
                fs::read_to_string(self.dir.join("postgres.log")).unwrap_or_default()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn stop_server(&mut self) {
        if let Some(mut child) = self.server.take() {
            crate::postgres_fixture::stop(&mut child, &self.bin.join("pg_ctl"), &self.pgdata);
        }
    }

    /// Turn this server into a standby that follows a new primary, and return the primary. Slots
    /// stay on the standby.
    pub fn follow_new_primary(&mut self) -> Fixture {
        self.stop_server();
        let dir = self.dir.join("primary");
        fs::create_dir_all(&dir).unwrap();
        let pgdata = dir.join("pg");
        let copied = Command::new("cp").arg("-a").arg(&self.pgdata).arg(&pgdata).status().unwrap();
        assert!(copied.success());
        let mut primary = Fixture {
            dir,
            bin: self.bin.clone(),
            pgdata,
            port: 0,
            db: Arc::clone(&self.db),
            settings: self.settings.clone(),
            server: None,
        };
        primary.start_server(&[]);
        fs::write(self.pgdata.join("standby.signal"), "").unwrap();
        let conninfo = format!(
            "primary_conninfo=host=127.0.0.1 port={} user={PG_USER} password={PG_PASSWORD}",
            primary.port
        );
        self.start_server(&["hot_standby=on", "hot_standby_feedback=on", &conninfo]);
        primary
    }

    /// Major version of the running server, for example `17`.
    pub fn major(&self) -> u32 {
        self.sql("SHOW server_version_num").trim().parse::<u32>().unwrap() / 10_000
    }

    /// A client of this server that can move into a sink hook or another thread.
    pub fn psql(&self) -> Psql {
        Psql {
            bin: self.bin.join("psql"),
            port: self.port,
        }
    }

    pub fn try_sql(&self, sql: &str) -> std::result::Result<String, String> {
        self.psql().try_sql(sql)
    }

    pub fn sql(&self, sql: &str) -> String {
        self.psql().sql(sql)
    }

    pub fn each(&self, statements: &[&str]) {
        self.psql().each(statements);
    }

    /// A `psql` session that stays open, for transactions held open across other statements.
    pub fn session(&self) -> Session {
        let mut child = self
            .psql()
            .command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Session {
            child,
            stdin,
            stdout,
        }
    }

    pub fn checkpoint_path(&self, slot: &str) -> PathBuf {
        self.dir.join(format!("{slot}.pgcd"))
    }

    pub fn checkpoint(&self, slot: &str) -> PgMirrorCheckpoint {
        PgMirrorCheckpoint::load(&self.checkpoint_path(slot), None, None).unwrap().unwrap()
    }

    /// Mirror settings for this server: slot `slot`, publication `publication`, quick flushes and
    /// status checks, no `--tables` filter.
    pub fn config(&self, slot: &str, publication: &str) -> PgMirrorConfig {
        self.config_as(slot, publication, PG_USER, PG_PASSWORD)
    }

    pub fn config_as(&self, slot: &str, publication: &str, user: &str, pw: &str) -> PgMirrorConfig {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            self.port,
            "postgres",
            user,
            pw,
            slot,
            publication,
            self.checkpoint_path(slot),
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.flush_interval = Duration::from_millis(30);
        cfg.status_interval = Duration::from_millis(200);
        cfg.reconnect_base_delay = Duration::from_millis(50);
        cfg
    }

    pub fn sink(&self) -> Arc<dyn PgCdcSink> {
        Arc::new(LocalTrajectDbSink::new(Arc::clone(&self.db)))
    }

    /// Start a mirror into the embedded database and wait until it streams.
    pub fn mirror(&self, cfg: PgMirrorConfig) -> Mirror {
        let mirror = Mirror::start(cfg, self.sink());
        mirror.wait_ready();
        mirror
    }

    /// Rows of a query against the embedded database.
    pub fn rows(&self, sql: &str) -> Vec<Vec<JsonValue>> {
        self.db.query(sql).unwrap_or_else(|e| panic!("`{sql}`: {e}")).rows
    }

    /// Live rows of a mirrored table as text, `col|col|...` per row, ordered by the first column.
    pub fn live(&self, table: &str, cols: &str) -> Vec<String> {
        let sql = format!("SELECT {cols} FROM `{table}` FINAL WHERE `_peerdb_is_deleted` = 0");
        let Ok(res) = self.db.query(&sql) else {
            return Vec::new();
        };
        let text = |v: &JsonValue| match v {
            JsonValue::String(s) => s.clone(),
            other => other.to_canonical_string(),
        };
        let mut rows: Vec<Vec<String>> =
            res.rows.iter().map(|r| r.iter().map(text).collect()).collect();
        rows.sort_by(|a, b| match (a[0].parse::<i64>(), b[0].parse::<i64>()) {
            (Ok(x), Ok(y)) => x.cmp(&y),
            _ => a.cmp(b),
        });
        rows.into_iter().map(|r| r.join("|")).collect()
    }

    pub fn wait_live(&self, table: &str, cols: &str, want: &[&str]) {
        let start = Instant::now();
        loop {
            let got = self.live(table, cols);
            if got == want {
                return;
            }
            assert!(start.elapsed() < WAIT, "{table} ({cols}): want {want:?}, got {got:?}");
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// Column names of a destination table without the mirror's metadata columns.
    pub fn columns(&self, table: &str) -> Vec<String> {
        self.rows(&format!("DESCRIBE TABLE `{table}`"))
            .iter()
            .filter_map(|r| r[0].as_str().map(str::to_string))
            .filter(|c| !c.starts_with("_peerdb_"))
            .collect()
    }

    pub fn has_table(&self, table: &str) -> bool {
        self.db.query(&format!("DESCRIBE TABLE `{table}`")).is_ok()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop_server();
        if !thread::panicking() {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

/// Runs SQL as the superuser of one server.
#[derive(Debug, Clone)]
pub struct Psql {
    bin: PathBuf,
    port: u16,
}

impl Psql {
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.bin);
        cmd.env("PGPASSWORD", PG_PASSWORD)
            .args(["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1"])
            .args(["-p", &self.port.to_string(), "-U", PG_USER, "-d", "postgres"]);
        cmd
    }

    /// Every `;`-separated statement of one call is one transaction, as with `psql -c`, unless it
    /// contains its own `BEGIN`/`COMMIT`.
    pub fn try_sql(&self, sql: &str) -> std::result::Result<String, String> {
        let out = self.command().args(["-c", sql]).output().map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    pub fn sql(&self, sql: &str) -> String {
        self.try_sql(sql).unwrap_or_else(|e| panic!("psql failed for `{sql}`: {e}"))
    }

    /// Run each statement in its own transaction.
    pub fn each(&self, statements: &[&str]) {
        for sql in statements {
            self.sql(sql);
        }
    }
}

/// What the mirror is about to write to its destination.
#[derive(Debug, Clone, Copy)]
pub enum SinkCall<'a> {
    Insert(&'a str, &'a [CustomRow]),
    Ddl(&'a str),
}

type SinkHook = dyn Fn(SinkCall<'_>) -> Result<()> + Send + Sync;

/// The embedded sink with a hook that runs before every insert and DDL statement. The hook can act
/// on PostgreSQL at an exact point of the mirror's work, or return an error to refuse the call.
pub struct HookedSink {
    inner: Arc<dyn PgCdcSink>,
    hook: Box<SinkHook>,
}

impl HookedSink {
    pub fn wrap(
        inner: Arc<dyn PgCdcSink>,
        hook: impl Fn(SinkCall<'_>) -> Result<()> + Send + Sync + 'static,
    ) -> Arc<dyn PgCdcSink> {
        Arc::new(Self {
            inner,
            hook: Box::new(hook),
        })
    }
}

impl PgCdcSink for HookedSink {
    fn execute_ddl(&self, sql: &str) -> Result<()> {
        (self.hook)(SinkCall::Ddl(sql))?;
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(&self, table: &str, rows: Vec<CustomRow>, key: &str) -> Result<usize> {
        (self.hook)(SinkCall::Insert(table, &rows))?;
        self.inner.insert_rows(table, rows, key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        table: &str,
        pk: &[(String, JsonValue)],
    ) -> Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(table, pk)
    }

    fn count_live_rows(&self, table: &str, is_deleted_col: &str) -> Result<u64> {
        self.inner.count_live_rows(table, is_deleted_col)
    }

    fn column_is_nullable(&self, table: &str, column: &str) -> Option<bool> {
        self.inner.column_is_nullable(table, column)
    }

    fn sorting_key(&self, table: &str) -> Result<Option<Vec<String>>> {
        self.inner.sorting_key(table)
    }

    fn stored_row_count(&self, table: &str) -> Result<Option<u64>> {
        self.inner.stored_row_count(table)
    }
}

/// An open `psql` session.
pub struct Session {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Session {
    /// Run SQL and wait until the server finished it.
    pub fn run(&mut self, sql: &str) {
        writeln!(self.stdin, "{sql}\n\\echo __done__").unwrap();
        self.stdin.flush().unwrap();
        let mut line = String::new();
        while line.trim() != "__done__" {
            line.clear();
            assert!(self.stdout.read_line(&mut line).unwrap() > 0, "session ended at `{sql}`");
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A running mirror.
pub struct Mirror {
    pub metrics: Arc<PgMirrorMetrics>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<Result<()>>>,
}

impl Mirror {
    pub fn start(cfg: PgMirrorConfig, sink: Arc<dyn PgCdcSink>) -> Self {
        let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
        let metrics = runner.metrics();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let handle = thread::spawn(move || runner.run_until_shutdown(flag));
        Self {
            metrics,
            stop,
            handle: Some(handle),
        }
    }

    pub fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(|h| h.is_finished())
    }

    pub fn wait_ready(&self) {
        let last = || self.metrics.last_error.lock().unwrap().clone();
        wait_until("the mirror to stream", || {
            assert!(!self.finished(), "mirror stopped before streaming: {:?}", last());
            self.metrics.ready.load(Ordering::Acquire)
        });
    }

    /// Wait until the mirror reports an error with this text and goes on running.
    pub fn wait_reported(&self, text: &str) {
        wait_until(text, || {
            let last = self.metrics.last_error.lock().unwrap().clone();
            assert!(!self.finished(), "mirror stopped: {last:?}");
            last.is_some_and(|e| e.contains(text))
        });
    }

    /// Stop the mirror and return the result of its run.
    pub fn stop(mut self) -> Result<()> {
        self.stop.store(true, Ordering::Release);
        self.handle.take().unwrap().join().unwrap()
    }

    /// Wait until the mirror stops by itself and return its error.
    pub fn wait_error(mut self) -> DbError {
        wait_until("the mirror to stop with an error", || self.finished());
        self.handle.take().unwrap().join().unwrap().expect_err("the mirror must stop with an error")
    }

    /// Status JSON of the mirror, as `/status` serves it.
    pub fn status(&self) -> JsonValue {
        trajectdb::codec::json::parse(&self.metrics.to_status_json("slot", "pub")).unwrap()
    }
}

impl Drop for Mirror {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Remove a file that may not exist.
pub fn remove_file(path: &Path) {
    if let Err(e) = fs::remove_file(path) {
        assert_eq!(e.kind(), std::io::ErrorKind::NotFound, "{}: {e}", path.display());
    }
}
