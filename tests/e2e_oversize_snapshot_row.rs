//! Live-PostgreSQL integration tests:
//! oversize (>64 MiB COPY wire row) in initial snapshot or late-added backfill fails fatally
//! with table name + 64 MiB limit (zero destructive reset loop), while transient errors still retry.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcSink, PgMirrorConfig, PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

/// Rows in `public.a`, the small table published next to every oversize table. A run that copies
/// it more than once reports more snapshot rows than this.
const A_ROWS: u64 = 5_000;
/// Acceptance checks 1-3 give the process 5 minutes to stop.
const MIRROR_EXIT_LIMIT: Duration = Duration::from_secs(300);
/// Time to reach /readyz for runs that copy only small tables.
const READY_LIMIT: Duration = Duration::from_secs(30);

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra249_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind free port")
        .local_addr()
        .unwrap()
        .port()
}

fn find_pg_bin(name: &str) -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for prefix in [
        "/usr/lib/postgresql/17/bin",
        "/usr/lib/postgresql/16/bin",
        "/usr/lib/postgresql/15/bin",
        "/usr/lib/postgresql/14/bin",
        "/opt/homebrew/opt/postgresql@17/bin",
        "/opt/homebrew/opt/postgresql@16/bin",
        "/opt/homebrew/opt/postgresql@15/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ] {
        let cand = Path::new(prefix).join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_trajectdb_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_BIN_EXE_trajectdb") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    let exe = std::env::current_exe().expect("current_exe");
    for ancestor in exe.ancestors() {
        let cand = ancestor.join("trajectdb");
        if cand.is_file() {
            return cand;
        }
    }
    panic!("trajectdb binary not found (run `cargo build --bin trajectdb` first)");
}

struct LivePg {
    pgdata: PathBuf,
    port: u16,
    user: String,
    password: String,
    psql: PathBuf,
    pg_ctl: PathBuf,
}

impl LivePg {
    fn spawn(root: &Path) -> Self {
        let initdb = find_pg_bin("initdb")
            .expect("PostgreSQL initdb binary required for live TRA-249 tests");
        let pg_ctl = find_pg_bin("pg_ctl")
            .expect("PostgreSQL pg_ctl binary required for live TRA-249 tests");
        let psql =
            find_pg_bin("psql").expect("PostgreSQL psql binary required for live TRA-249 tests");

        let pgdata = root.join("pgdata");
        let sock_dir = root.join("pgsock");
        let _ = fs::create_dir_all(&sock_dir);
        let user = "tdb_cdc_249".to_string();
        let password = "tdb_cdc_249_pw".to_string();
        let pwfile = root.join("pgpw.txt");
        fs::write(&pwfile, format!("{password}\n")).unwrap();

        let init_out = Command::new(&initdb)
            .arg("-D")
            .arg(&pgdata)
            .arg("-U")
            .arg(&user)
            .arg("--pwfile")
            .arg(&pwfile)
            .arg("-A")
            .arg("scram-sha-256")
            .arg("--encoding=UTF8")
            .arg("--no-locale")
            .output()
            .expect("run initdb");
        assert!(init_out.status.success());

        let port = free_port();
        let mut conf = fs::OpenOptions::new()
            .append(true)
            .open(pgdata.join("postgresql.conf"))
            .unwrap();
        writeln!(
            conf,
            "listen_addresses = '127.0.0.1'\n\
             port = {port}\n\
             unix_socket_directories = '{}'\n\
             wal_level = logical\n\
             max_wal_senders = 10\n\
             max_replication_slots = 10\n\
             fsync = off\n\
             synchronous_commit = off\n",
            sock_dir.display()
        )
        .unwrap();

        let log_file = root.join("pg.log");
        let start_out = Command::new(&pg_ctl)
            .arg("-D")
            .arg(&pgdata)
            .arg("-l")
            .arg(&log_file)
            .arg("-w")
            .arg("start")
            .output()
            .expect("pg_ctl start");
        assert!(start_out.status.success());

        Self {
            pgdata,
            port,
            user,
            password,
            psql,
            pg_ctl,
        }
    }

    fn dsn(&self) -> String {
        format!(
            "postgres://{}:{}@127.0.0.1:{}/postgres?sslmode=disable",
            self.user, self.password, self.port
        )
    }

    fn exec_sql(&self, sql: &str) {
        let out = Command::new(&self.psql)
            .env("PGPASSWORD", &self.password)
            .arg("-h")
            .arg("127.0.0.1")
            .arg("-p")
            .arg(self.port.to_string())
            .arg("-U")
            .arg(&self.user)
            .arg("-d")
            .arg("postgres")
            .arg("-v")
            .arg("ON_ERROR_STOP=1")
            .arg("-c")
            .arg(sql)
            .output()
            .expect("run psql");
        assert!(
            out.status.success(),
            "psql failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Run `sql` and return psql's unaligned, tuples-only stdout.
    fn query(&self, sql: &str) -> String {
        let out = Command::new(&self.psql)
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
            .expect("run psql");
        assert!(
            out.status.success(),
            "psql failed for `{sql}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

impl Drop for LivePg {
    fn drop(&mut self) {
        let _ = Command::new(&self.pg_ctl)
            .arg("-D")
            .arg(&self.pgdata)
            .arg("-m")
            .arg("immediate")
            .arg("stop")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn http_get(addr: &str, path: &str) -> Option<(u16, String)> {
    let mut s = TcpStream::connect(addr).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).ok()?;
    let (head, body) = buf.split_once("\r\n\r\n")?;
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((status, body.to_string()))
}

fn wait_readyz(maddr: &str, child: &mut Child, tag: &str, limit: Duration) {
    let dl = Instant::now() + limit;
    while Instant::now() < dl {
        if let Some(st) = child.try_wait().unwrap() {
            panic!("pg-mirror exited early during {tag}: {st}");
        }
        if let Some((200, _)) = http_get(maddr, "/readyz") {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("timed out waiting for /readyz during {tag}");
}

fn stop_graceful(child: &mut Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(40));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// A `trajectdb` run that is expected to stop on its own, plus the `/metrics` samples taken while
/// it ran (the metrics endpoint goes away with the process).
struct MirrorRun {
    status: ExitStatus,
    stderr: String,
    samples: usize,
    max_reconnects: u64,
    max_snapshot_rows: u64,
}

/// Value of the Prometheus sample `name{...} <value>` in a `/metrics` body.
fn prom_value(body: &str, name: &str) -> Option<u64> {
    body.lines()
        .find(|l| l.strip_prefix(name).is_some_and(|rest| rest.starts_with('{')))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// Run `trajectdb <args>` until it exits. stdout and stderr go to files, so a chatty child never
/// blocks on a full pipe. With `scrape_metrics`, the run gets `--metrics-bind` and `/metrics` is
/// sampled every 10 ms. The child is killed and the test fails once it passes `limit` or reports a
/// reconnect, so a regression to the retry loop fails fast instead of hanging the suite.
fn run_mirror_until_exit(
    bin: &Path,
    args: &[&str],
    log_dir: &Path,
    tag: &str,
    limit: Duration,
    scrape_metrics: bool,
) -> MirrorRun {
    let stdout_log = log_dir.join(format!("{tag}.stdout.log"));
    let stderr_log = log_dir.join(format!("{tag}.stderr.log"));
    let maddr = format!("127.0.0.1:{}", free_port());
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if scrape_metrics {
        cmd.args(["--metrics-bind", maddr.as_str()]);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            fs::File::create(&stdout_log).expect("create stdout log"),
        ))
        .stderr(Stdio::from(
            fs::File::create(&stderr_log).expect("create stderr log"),
        ))
        .spawn()
        .unwrap_or_else(|e| panic!("{tag}: spawn trajectdb: {e}"));
    let deadline = Instant::now() + limit;
    let mut samples = 0usize;
    let mut max_reconnects = 0u64;
    let mut max_snapshot_rows = 0u64;
    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait trajectdb") {
            break st;
        }
        if scrape_metrics
            && let Some((200, body)) = http_get(&maddr, "/metrics")
            && let (Some(reconnects), Some(snapshot_rows)) = (
                prom_value(&body, "trajectdb_pg_mirror_reconnects_total"),
                prom_value(&body, "trajectdb_pg_mirror_snapshot_rows_total"),
            )
        {
            samples += 1;
            max_reconnects = max_reconnects.max(reconnects);
            max_snapshot_rows = max_snapshot_rows.max(snapshot_rows);
        }
        if max_reconnects > 0 || Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "{tag}: trajectdb still running (limit {limit:?}, reconnects_total={max_reconnects}, snapshot_rows_total={max_snapshot_rows}); it must exit instead of retrying. stderr:\n{}",
                fs::read_to_string(&stderr_log).unwrap_or_default()
            );
        }
        thread::sleep(Duration::from_millis(10));
    };
    MirrorRun {
        status,
        stderr: fs::read_to_string(&stderr_log).unwrap_or_default(),
        samples,
        max_reconnects,
        max_snapshot_rows,
    }
}

/// Acceptance checks 1-3: the fatal oversize-row error ended the process in its first
/// session. `reconnects_total` never rose, `snapshot_rows_total` never passed the rows of
/// `public.a` (copied at most once), and the destructive mid-snapshot reset (drop slot, truncate,
/// re-copy), which only a second session runs, never happened.
fn assert_no_retry(run: &MirrorRun, tag: &str) {
    assert!(
        run.samples >= 1,
        "{tag}: /metrics was never scraped while pg-mirror ran, so its counters were not checked"
    );
    assert_eq!(
        run.max_reconnects, 0,
        "{tag}: reconnects_total must not rise for a fatal oversize-row error"
    );
    assert!(
        run.max_snapshot_rows <= A_ROWS,
        "{tag}: snapshot_rows_total reached {} (> {A_ROWS}), so public.a was copied more than once",
        run.max_snapshot_rows
    );
    assert!(
        !run.stderr.contains("mid-snapshot crash recovery"),
        "{tag}: the destructive mid-snapshot reset ran; stderr:\n{}",
        run.stderr
    );
}

/// Check 5 sink: parks the first snapshot batch until the test releases it. The mirror stops
/// reading the COPY meanwhile, so once the socket buffers fill, the PostgreSQL COPY backend is
/// still `active` (blocked writing rows) when the test terminates it.
struct ParkFirstBatchSink {
    inner: LocalTrajectDbSink,
    parked: AtomicBool,
    release: AtomicBool,
}

impl PgCdcSink for ParkFirstBatchSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        if !self.parked.swap(true, Ordering::AcqRel) {
            // Bounded, so a failed test never leaves the mirror thread parked forever.
            let give_up = Instant::now() + Duration::from_secs(120);
            while !self.release.load(Ordering::Acquire) && Instant::now() < give_up {
                thread::sleep(Duration::from_millis(10));
            }
        }
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(
        &self,
        target_table: &str,
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }
}

#[test]
fn test_oversize_snapshot_and_backfill_fail_fast_with_table_name() {
    let dir = temp_dir("oversize");
    let pg = LivePg::spawn(&dir);
    let bin = find_trajectdb_bin();
    let dsn = pg.dsn();

    pg.exec_sql(
        "CREATE TABLE public.a (id int primary key, v text); \
         INSERT INTO public.a SELECT g, md5(g::text) FROM generate_series(1, 5000) g; \
         CREATE TABLE public.z_bytea (id int primary key, f bytea); \
         INSERT INTO public.z_bytea VALUES (1, decode(repeat('ab', 36 * 1024 * 1024), 'hex')); \
         CREATE TABLE public.z_text (id int primary key, t text); \
         INSERT INTO public.z_text VALUES (1, repeat('x', 68 * 1024 * 1024)); \
         CREATE TABLE public.z_ok (id int primary key, f bytea); \
         INSERT INTO public.z_ok VALUES (1, decode(repeat('cd', 1024 * 1024), 'hex')); \
         CREATE PUBLICATION p_bytea FOR TABLE public.a, public.z_bytea; \
         CREATE PUBLICATION p_text FOR TABLE public.a, public.z_text; \
         CREATE PUBLICATION p_ok FOR TABLE public.a, public.z_ok; \
         CREATE PUBLICATION p_late FOR TABLE public.a;",
    );

    // 1. Oversize bytea (~72 MiB COPY hex): must exit non-zero quickly, name `public.z_bytea` + `64 MiB`.
    {
        let out = run_mirror_until_exit(
            &bin,
            &[
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_bytea",
                "--publication",
                "p_bytea",
                "--checkpoint",
                dir.join("s_bytea.pgcd").to_str().unwrap(),
                "--data",
                dir.join("d_bytea").to_str().unwrap(),
                "--allow-private-endpoints",
            ],
            &dir,
            "bytea",
            MIRROR_EXIT_LIMIT,
            true,
        );
        assert!(
            !out.status.success(),
            "oversize bytea snapshot must fail fatally (exit non-zero)"
        );
        let stderr = &out.stderr;
        assert!(
            stderr.contains("public.z_bytea") && stderr.contains("64 MiB"),
            "stderr must name public.z_bytea and 64 MiB limit; got: {stderr}"
        );
        assert_no_retry(&out, "bytea");
    }

    // 2. Oversize 68 MiB text: must exit non-zero quickly, name `public.z_text` + `64 MiB`.
    {
        let out = run_mirror_until_exit(
            &bin,
            &[
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_text",
                "--publication",
                "p_text",
                "--checkpoint",
                dir.join("s_text.pgcd").to_str().unwrap(),
                "--data",
                dir.join("d_text").to_str().unwrap(),
                "--allow-private-endpoints",
            ],
            &dir,
            "text",
            MIRROR_EXIT_LIMIT,
            true,
        );
        assert!(
            !out.status.success(),
            "oversize text snapshot must fail fatally (exit non-zero)"
        );
        let stderr = &out.stderr;
        assert!(
            stderr.contains("public.z_text") && stderr.contains("64 MiB"),
            "stderr must name public.z_text and 64 MiB limit; got: {stderr}"
        );
        assert_no_retry(&out, "text");
    }

    // 3. Late-added oversize table via warm-restart `--tables`: must fail fast naming `public.z_bytea`.
    {
        let ck_late = dir.join("s_late.pgcd");
        let data_late = dir.join("d_late");
        let maddr = format!("127.0.0.1:{}", free_port());
        let mut c1 = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_late",
                "--publication",
                "p_late",
                "--tables",
                "public.a",
                "--checkpoint",
                ck_late.to_str().unwrap(),
                "--data",
                data_late.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn late boot");
        wait_readyz(&maddr, &mut c1, "late_boot", READY_LIMIT);
        stop_graceful(&mut c1);

        pg.exec_sql("ALTER PUBLICATION p_late ADD TABLE public.z_bytea;");
        let out2 = run_mirror_until_exit(
            &bin,
            &[
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_late",
                "--publication",
                "p_late",
                "--tables",
                "public.a,public.z_bytea",
                "--checkpoint",
                ck_late.to_str().unwrap(),
                "--data",
                data_late.to_str().unwrap(),
                "--allow-private-endpoints",
            ],
            &dir,
            "late_backfill",
            MIRROR_EXIT_LIMIT,
            true,
        );
        assert!(
            !out2.status.success(),
            "late-added oversize backfill must exit non-zero instead of looping"
        );
        let stderr2 = &out2.stderr;
        assert!(
            stderr2.contains("public.z_bytea") && stderr2.contains("64 MiB"),
            "late-added backfill stderr must name public.z_bytea and 64 MiB; got: {stderr2}"
        );
        assert_no_retry(&out2, "late_backfill");
        // The backfill ran after streaming had started: the halt marker is written and the slot
        // is kept, because it holds changes made after the copy.
        assert!(
            dir.join("s_late.pgcd.halt").is_file(),
            "a late-table backfill stop must write the halt marker"
        );
        assert!(
            slot_exists(&pg, "s_249_late"),
            "a stop after streaming started must keep the slot"
        );
        // A supervisor restart with the same arguments is refused at once.
        let started = Instant::now();
        let out3 = run_mirror_until_exit(
            &bin,
            &[
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_late",
                "--publication",
                "p_late",
                "--tables",
                "public.a,public.z_bytea",
                "--checkpoint",
                ck_late.to_str().unwrap(),
                "--data",
                data_late.to_str().unwrap(),
                "--allow-private-endpoints",
            ],
            &dir,
            "late_restart",
            Duration::from_secs(10),
            false,
        );
        assert!(!out3.status.success(), "a halted mirror must not start");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "late_restart: the refusal must be immediate"
        );
        assert!(
            out3.stderr.contains("public.z_bytea") && out3.stderr.contains("--clear-halt"),
            "late_restart: the refusal names the table and the remedy; got: {}",
            out3.stderr
        );
        assert!(
            !out3.stderr.contains("mid-snapshot crash recovery"),
            "late_restart: the destructive reset must not run; stderr:\n{}",
            out3.stderr
        );
        assert!(slot_exists(&pg, "s_249_late"), "the refusal keeps the slot");
    }

    // 4. Positive control: 1 MiB bytea in `public.z_ok` completes snapshot and matches parity.
    {
        let ck_ok = dir.join("s_ok.pgcd");
        let data_ok = dir.join("d_ok");
        let maddr = format!("127.0.0.1:{}", free_port());
        let mut c_ok = Command::new(&bin)
            .args([
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_ok",
                "--publication",
                "p_ok",
                "--checkpoint",
                ck_ok.to_str().unwrap(),
                "--data",
                data_ok.to_str().unwrap(),
                "--allow-private-endpoints",
                "--metrics-bind",
                &maddr,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn control ok");
        wait_readyz(&maddr, &mut c_ok, "control_1mib_ok", READY_LIMIT);
        stop_graceful(&mut c_ok);

        let vp = run_mirror_until_exit(
            &bin,
            &[
                "pg-mirror",
                "--pg-dsn",
                &dsn,
                "--slot",
                "s_249_ok",
                "--publication",
                "p_ok",
                "--checkpoint",
                ck_ok.to_str().unwrap(),
                "--data",
                data_ok.to_str().unwrap(),
                "--allow-private-endpoints",
                "--verify-parity",
            ],
            &dir,
            "control_parity",
            MIRROR_EXIT_LIMIT,
            false,
        );
        assert!(
            vp.status.success(),
            "1 MiB bytea control parity failed: {}",
            vp.stderr
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

/// `pg-mirror <common args> <extra>` for one slot, checkpoint and data directory.
fn mirror_args<'a>(
    dsn: &'a str,
    slot: &'a str,
    publication: &'a str,
    checkpoint: &'a str,
    data: &'a str,
    extra: &[&'a str],
) -> Vec<&'a str> {
    let mut args = vec![
        "pg-mirror",
        "--pg-dsn",
        dsn,
        "--slot",
        slot,
        "--publication",
        publication,
        "--checkpoint",
        checkpoint,
        "--data",
        data,
        "--allow-private-endpoints",
    ];
    args.extend_from_slice(extra);
    args
}

fn slot_exists(pg: &LivePg, slot: &str) -> bool {
    let count = pg.query(&format!(
        "SELECT count(*) FROM pg_replication_slots WHERE slot_name = '{slot}';"
    ));
    count.trim() != "0"
}

/// Live (not deleted) rows of a mirrored table, read from a stopped mirror's data directory.
fn live_rows(data: &Path, table: &str) -> i64 {
    let db = TrajectDb::open(DbConfig::new(data)).unwrap();
    let n = db
        .query(&format!(
            "SELECT COUNT(*) FROM `{table}` FINAL WHERE `_peerdb_is_deleted` = 0"
        ))
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    drop(db);
    n
}

/// Start a mirror that is expected to finish its snapshot within `limit`, wait for /readyz and
/// stop it.
fn run_until_ready_and_stop(bin: &Path, args: &[&str], tag: &str, limit: Duration) {
    let maddr = format!("127.0.0.1:{}", free_port());
    let mut child = Command::new(bin)
        .args(args)
        .args(["--metrics-bind", maddr.as_str()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("{tag}: spawn trajectdb: {e}"));
    wait_readyz(&maddr, &mut child, tag, limit);
    stop_graceful(&mut child);
}

/// A row the mirror cannot copy leaves a halt marker. Restarts with the same arguments, as a
/// supervisor does, are refused at once without truncating or copying anything, the slot is
/// released, and a single `--clear-halt` run resumes after the row is fixed. A lost marker and
/// checkpoint still lead to a clean copy, because the partly copied targets were truncated
/// before the slot was dropped.
#[test]
fn test_halt_marker_blocks_restarts_and_clear_halt_recovers() {
    let dir = temp_dir("halt");
    let pg = LivePg::spawn(&dir);
    let bin = find_trajectdb_bin();
    let dsn = pg.dsn();
    pg.exec_sql(
        "CREATE TABLE public.a (id int primary key, v text); \
         INSERT INTO public.a SELECT g, md5(g::text) FROM generate_series(1, 5000) g; \
         CREATE TABLE public.z_bytea (id int primary key, f bytea); \
         INSERT INTO public.z_bytea VALUES (1, decode(repeat('ab', 36 * 1024 * 1024), 'hex')); \
         CREATE PUBLICATION p_halt FOR TABLE public.a, public.z_bytea; \
         CREATE TABLE public.b (id int primary key, v text); \
         INSERT INTO public.b SELECT g, md5(g::text) FROM generate_series(1, 1000) g; \
         CREATE TABLE public.z_big (id int primary key, t text); \
         INSERT INTO public.z_big VALUES (1, repeat('x', 68 * 1024 * 1024)); \
         CREATE PUBLICATION p_lost FOR TABLE public.b, public.z_big;",
    );

    let ck = dir.join("s_halt.pgcd");
    let marker = dir.join("s_halt.pgcd.halt");
    let data = dir.join("d_halt");
    let (ck_s, data_s) = (ck.to_str().unwrap(), data.to_str().unwrap());
    let args = mirror_args(&dsn, "s_249_halt", "p_halt", ck_s, data_s, &[]);

    // 1. The first run stops on public.z_bytea, writes the marker and releases the slot.
    let run1 = run_mirror_until_exit(&bin, &args, &dir, "halt_run1", MIRROR_EXIT_LIMIT, true);
    assert!(!run1.status.success(), "oversize row must stop the mirror");
    assert!(
        run1.stderr.contains("public.z_bytea") && run1.stderr.contains("64 MiB"),
        "stderr must name public.z_bytea and the 64 MiB limit; got: {}",
        run1.stderr
    );
    assert_no_retry(&run1, "halt_run1");
    assert!(marker.is_file(), "halt marker must exist after the stop");
    assert!(
        !slot_exists(&pg, "s_249_halt"),
        "a stop during the initial copy must drop the slot so it does not retain WAL"
    );
    assert_eq!(
        live_rows(&data, "a"),
        0,
        "the partly copied target is truncated before the slot is dropped"
    );

    // 2. Plant a sentinel row, then restart with the same arguments: refused at once, nothing
    //    truncated or copied.
    {
        let db = TrajectDb::open(DbConfig::new(&data)).unwrap();
        let mut row = std::collections::BTreeMap::new();
        row.insert("id".to_string(), JsonValue::Int(999_999));
        row.insert("v".to_string(), JsonValue::String("sentinel".into()));
        row.insert("_peerdb_version".to_string(), JsonValue::Int(1));
        row.insert("_peerdb_is_deleted".to_string(), JsonValue::Int(0));
        row.insert(
            "_peerdb_synced_at".to_string(),
            JsonValue::String("2026-01-01 00:00:00.000".into()),
        );
        db.insert_custom_rows("a", vec![row]).unwrap();
        db.flush().unwrap();
    }
    for attempt in 0..2 {
        let tag = format!("halt_restart{attempt}");
        let started = Instant::now();
        let run = run_mirror_until_exit(&bin, &args, &dir, &tag, Duration::from_secs(10), false);
        assert!(!run.status.success(), "{tag}: a halted mirror must not start");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{tag}: the refusal must be immediate"
        );
        assert!(
            run.stderr.contains("public.z_bytea") && run.stderr.contains("--clear-halt"),
            "{tag}: the refusal names the table and the remedy; got: {}",
            run.stderr
        );
        assert!(
            !run.stderr.contains("mid-snapshot crash recovery"),
            "{tag}: the destructive reset must not run; stderr:\n{}",
            run.stderr
        );
    }
    assert_eq!(live_rows(&data, "a"), 1, "restarts must not truncate the target");
    assert!(!slot_exists(&pg, "s_249_halt"), "restarts must not create a slot");
    assert!(marker.is_file());

    // 3. Fix the row and run once with --clear-halt: the marker goes, the mirror copies again
    //    from a fresh slot, and parity matches.
    pg.exec_sql("DELETE FROM public.z_bytea; DELETE FROM public.a WHERE id > 4000;");
    let clear_args = mirror_args(&dsn, "s_249_halt", "p_halt", ck_s, data_s, &["--clear-halt"]);
    run_until_ready_and_stop(&bin, &clear_args, "halt_clear", MIRROR_EXIT_LIMIT);
    assert!(!marker.exists(), "--clear-halt must remove the marker");
    assert_eq!(live_rows(&data, "a"), 4000, "the re-copy replaces the old target rows");
    let parity_args =
        mirror_args(&dsn, "s_249_halt", "p_halt", ck_s, data_s, &["--verify-parity"]);
    let vp = run_mirror_until_exit(&bin, &parity_args, &dir, "halt_parity", MIRROR_EXIT_LIMIT, false);
    assert!(vp.status.success(), "parity after --clear-halt failed: {}", vp.stderr);

    // 4. Lost marker and checkpoint (for example a replaced pod without an object store): the
    //    next start finds no slot and no checkpoint and copies into targets that the halt
    //    already truncated, so no row of the stopped attempt survives.
    let ck_lost = dir.join("s_lost.pgcd");
    let data_lost = dir.join("d_lost");
    let (ckl_s, datal_s) = (ck_lost.to_str().unwrap(), data_lost.to_str().unwrap());
    let lost_args = mirror_args(&dsn, "s_249_lost", "p_lost", ckl_s, datal_s, &[]);
    let lost1 = run_mirror_until_exit(&bin, &lost_args, &dir, "lost_run1", MIRROR_EXIT_LIMIT, true);
    assert!(!lost1.status.success());
    assert!(lost1.stderr.contains("public.z_big"), "{}", lost1.stderr);
    fs::remove_file(&ck_lost).unwrap();
    fs::remove_file(dir.join("s_lost.pgcd.halt")).unwrap();
    pg.exec_sql("DELETE FROM public.b WHERE id > 500;");
    let lost_b_args = mirror_args(
        &dsn,
        "s_249_lost",
        "p_lost",
        ckl_s,
        datal_s,
        &["--tables", "public.b"],
    );
    run_until_ready_and_stop(&bin, &lost_b_args, "lost_restart", READY_LIMIT);
    assert_eq!(
        live_rows(&data_lost, "b"),
        500,
        "rows the stopped attempt copied must not survive a fresh start"
    );

    // 5. With an Object Store, a replacement pod with an empty disk (no local checkpoint and no
    //    local marker) still refuses to start.
    pg.exec_sql("CREATE PUBLICATION p_remote FOR TABLE public.b, public.z_big;");
    let obj = dir.join("obj");
    let obj_uri = format!("file://{}", obj.display());
    let ck_remote = dir.join("s_remote.pgcd");
    let data_remote = dir.join("d_remote");
    let (ckr_s, datar_s) = (ck_remote.to_str().unwrap(), data_remote.to_str().unwrap());
    let remote_args = mirror_args(
        &dsn,
        "s_249_remote",
        "p_remote",
        ckr_s,
        datar_s,
        &["--object-store", obj_uri.as_str()],
    );
    let remote1 =
        run_mirror_until_exit(&bin, &remote_args, &dir, "remote_run1", MIRROR_EXIT_LIMIT, true);
    assert!(!remote1.status.success());
    assert!(remote1.stderr.contains("public.z_big"), "{}", remote1.stderr);
    let remote_marker = dir.join("s_remote.pgcd.halt");
    assert!(remote_marker.is_file(), "the local marker is written first");
    fs::remove_file(&ck_remote).unwrap();
    fs::remove_file(&remote_marker).unwrap();
    let started = Instant::now();
    let remote2 = run_mirror_until_exit(
        &bin,
        &remote_args,
        &dir,
        "remote_restart",
        Duration::from_secs(10),
        false,
    );
    assert!(!remote2.status.success(), "the Object Store marker must refuse the start");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(
        remote2.stderr.contains("public.z_big") && remote2.stderr.contains("--clear-halt"),
        "remote_restart: the refusal names the table and the remedy; got: {}",
        remote2.stderr
    );
    assert!(
        !remote2.stderr.contains("mid-snapshot crash recovery"),
        "remote_restart: the destructive reset must not run; stderr:\n{}",
        remote2.stderr
    );
    assert!(!slot_exists(&pg, "s_249_remote"), "the refusal must not create a slot");

    // 6. Parallel snapshot: a table large enough to split into CTID ranges stops in a worker,
    //    which writes the same halt marker.
    pg.exec_sql(
        "CREATE TABLE public.z_par (id int primary key, v text, f bytea); \
         INSERT INTO public.z_par SELECT g, md5(g::text), NULL FROM generate_series(1, 4000) g; \
         INSERT INTO public.z_par VALUES (4001, 'big', decode(repeat('ab', 36 * 1024 * 1024), 'hex')); \
         CREATE PUBLICATION p_par FOR TABLE public.z_par;",
    );
    let ck_par = dir.join("s_par.pgcd");
    let data_par = dir.join("d_par");
    let par_args = mirror_args(
        &dsn,
        "s_249_par",
        "p_par",
        ck_par.to_str().unwrap(),
        data_par.to_str().unwrap(),
        &["--snapshot-parallelism", "2"],
    );
    let par = run_mirror_until_exit(&bin, &par_args, &dir, "par_run1", MIRROR_EXIT_LIMIT, true);
    assert!(!par.status.success(), "an oversize row in a parallel worker must stop the mirror");
    assert!(
        par.stderr.contains("public.z_par") && par.stderr.contains("64 MiB"),
        "stderr must name public.z_par and the 64 MiB limit; got: {}",
        par.stderr
    );
    assert!(
        !par.stderr.contains("mid-snapshot crash recovery"),
        "par_run1: the destructive reset ran; stderr:\n{}",
        par.stderr
    );
    assert!(
        dir.join("s_par.pgcd.halt").is_file(),
        "a parallel worker's row-size error must write the halt marker"
    );
    let par2 = run_mirror_until_exit(
        &bin,
        &par_args,
        &dir,
        "par_restart",
        Duration::from_secs(10),
        false,
    );
    assert!(!par2.status.success());
    assert!(
        par2.stderr.contains("public.z_par") && par2.stderr.contains("--clear-halt"),
        "par_restart: the refusal names the table and the remedy; got: {}",
        par2.stderr
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `--max-copy-row-mb` sets the COPY row limit: a lower limit stops on a row the default
/// accepts, and a higher one copies a 68 MiB row the default refuses.
#[test]
fn test_max_copy_row_mb_lowers_and_raises_the_copy_limit() {
    let dir = temp_dir("row_limit");
    let pg = LivePg::spawn(&dir);
    let bin = find_trajectdb_bin();
    let dsn = pg.dsn();
    pg.exec_sql(
        "CREATE TABLE public.a (id int primary key, v text); \
         INSERT INTO public.a SELECT g, md5(g::text) FROM generate_series(1, 5000) g; \
         CREATE TABLE public.z_ok (id int primary key, f bytea); \
         INSERT INTO public.z_ok VALUES (1, decode(repeat('cd', 1024 * 1024), 'hex')); \
         CREATE PUBLICATION p_low FOR TABLE public.a, public.z_ok; \
         CREATE TABLE public.z_text (id int primary key, t text); \
         INSERT INTO public.z_text VALUES (1, repeat('x', 68 * 1024 * 1024)); \
         CREATE PUBLICATION p_high FOR TABLE public.z_text;",
    );

    // 1 MiB limit: the 1 MiB bytea is about 2 MiB of hex on the wire.
    let ck_low = dir.join("s_low.pgcd");
    let data_low = dir.join("d_low");
    let low_args = mirror_args(
        &dsn,
        "s_249_low",
        "p_low",
        ck_low.to_str().unwrap(),
        data_low.to_str().unwrap(),
        &["--max-copy-row-mb", "1"],
    );
    let low = run_mirror_until_exit(&bin, &low_args, &dir, "limit_low", MIRROR_EXIT_LIMIT, true);
    assert!(!low.status.success(), "a row over a 1 MiB limit must stop the mirror");
    assert!(
        low.stderr.contains("public.z_ok") && low.stderr.contains("1 MiB"),
        "stderr must name public.z_ok and the 1 MiB limit; got: {}",
        low.stderr
    );
    // This run can end before /metrics is first scraped, so check the reset log line instead
    // of the sampled counters (a reconnect still fails the run inside run_mirror_until_exit).
    assert!(
        !low.stderr.contains("mid-snapshot crash recovery"),
        "limit_low: the destructive reset ran; stderr:\n{}",
        low.stderr
    );
    assert!(dir.join("s_low.pgcd.halt").is_file());

    // 128 MiB limit: the 68 MiB text row is copied and parity matches.
    let ck_high = dir.join("s_high.pgcd");
    let data_high = dir.join("d_high");
    let high_args = mirror_args(
        &dsn,
        "s_249_high",
        "p_high",
        ck_high.to_str().unwrap(),
        data_high.to_str().unwrap(),
        &["--max-copy-row-mb", "128"],
    );
    // Generating, parsing, encoding and fsyncing a 68 MiB row can take longer than 30 s on a
    // slow runner.
    run_until_ready_and_stop(&bin, &high_args, "limit_high", MIRROR_EXIT_LIMIT);
    assert_eq!(live_rows(&data_high, "z_text"), 1);
    let mut parity_args = high_args.clone();
    parity_args.push("--verify-parity");
    let vp = run_mirror_until_exit(&bin, &parity_args, &dir, "limit_high_parity", MIRROR_EXIT_LIMIT, false);
    assert!(vp.status.success(), "68 MiB row parity failed: {}", vp.stderr);
    assert!(!dir.join("s_high.pgcd.halt").exists());

    let _ = fs::remove_dir_all(&dir);
}

/// Acceptance check 5 (positive control): a transient COPY failure stays retryable. The backend
/// running the initial snapshot COPY of `public.a` is terminated with `pg_terminate_backend`
/// while it is still streaming rows; the mirror must reconnect, re-snapshot and reach ready with
/// every row. This runs the library runner in-process (the `pg-mirror` binary drives the same
/// `PgMirrorRunner::run_until_shutdown` loop) so a sink hook can hold the COPY open
/// deterministically instead of racing a fast COPY.
#[test]
fn test_terminated_copy_backend_reconnects_and_completes_snapshot() {
    // ~40 MiB of COPY text: far more than loopback socket buffers hold, so the backend is still
    // mid-COPY (blocked writing to the client) while the first batch is parked.
    const ROWS: i64 = 40_000;
    let dir = temp_dir("copy_kill");
    let pg = LivePg::spawn(&dir);
    pg.exec_sql(&format!(
        "CREATE TABLE public.a (id int primary key, v text); \
         INSERT INTO public.a SELECT g, repeat('x', 1000) FROM generate_series(1, {ROWS}) g; \
         CREATE PUBLICATION p_term FOR TABLE public.a;"
    ));

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(ParkFirstBatchSink {
        inner: LocalTrajectDbSink::new(Arc::clone(&db)),
        parked: AtomicBool::new(false),
        release: AtomicBool::new(false),
    });
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "s_249_term",
        "p_term",
        dir.join("s_term.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    // First sink batch after ~1 MiB of rows, with ~39 MiB of the COPY still unsent.
    cfg.snapshot_batch_rows = 1_000;
    let runner = Arc::new(PgMirrorRunner::new(cfg, sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    // 1. The first snapshot batch of public.a is parked, so its COPY is open.
    let parked_by = Instant::now() + Duration::from_secs(60);
    while !sink.parked.load(Ordering::Acquire) {
        assert!(
            Instant::now() < parked_by && !handle.is_finished(),
            "snapshot never reached its first batch of public.a (errors_total={})",
            metrics.errors_total.load(Ordering::Acquire)
        );
        thread::sleep(Duration::from_millis(20));
    }

    // 2. Terminate the COPY backend while it is still `active`, i.e. while public.a is being
    //    copied (a kill after the COPY finished would not exercise this path).
    let kill_by = Instant::now() + Duration::from_secs(30);
    loop {
        let out = pg.query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE state = 'active' AND query LIKE 'COPY (SELECT%' AND pid <> pg_backend_pid();",
        );
        if out.lines().any(|l| l.trim() == "t") {
            break;
        }
        assert!(
            Instant::now() < kill_by,
            "no active COPY backend to terminate while the first batch of public.a was parked"
        );
        thread::sleep(Duration::from_millis(50));
    }
    sink.release.store(true, Ordering::Release);

    // 3. The broken COPY is a transient error: the mirror reconnects, resets the half-done
    //    snapshot and completes it.
    let ready_by = Instant::now() + Duration::from_secs(180);
    while !(metrics.ready.load(Ordering::Acquire)
        && metrics.snapshot_complete.load(Ordering::Acquire))
    {
        if handle.is_finished() {
            let res = handle.join();
            panic!(
                "pg-mirror stopped instead of reconnecting after its COPY backend was terminated: {res:?}"
            );
        }
        assert!(
            Instant::now() < ready_by,
            "pg-mirror did not reach ready after its COPY backend was terminated (reconnects_total={}, errors_total={})",
            metrics.reconnects_total.load(Ordering::Acquire),
            metrics.errors_total.load(Ordering::Acquire)
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        metrics.reconnects_total.load(Ordering::Acquire) >= 1,
        "the terminated COPY must be retried through a reconnect"
    );
    assert!(
        metrics.errors_total.load(Ordering::Acquire) >= 1,
        "the terminated COPY must be recorded as an error"
    );
    let mirrored = db
        .query("SELECT COUNT(*) FROM `a` FINAL")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(
        mirrored, ROWS,
        "the re-run snapshot must mirror every row of public.a"
    );
    assert!(
        !dir.join("s_term.pgcd.halt").exists(),
        "a transient COPY error must not write the halt marker"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}

/// Size of the one large row in `public.p`, well over the 1 MiB batch budget used below.
const BIG_ROW_BYTES: usize = 2 * 1024 * 1024;

/// Records every snapshot write to table `p`: row count, whether it holds the large row, and the
/// idempotency key. With `fail_big`, a write holding the large row fails the way the local
/// sink's WAL frame limit does.
struct BatchRecordingSink {
    inner: LocalTrajectDbSink,
    calls: std::sync::Mutex<Vec<(usize, bool, String)>>,
    fail_big: AtomicBool,
}

impl BatchRecordingSink {
    fn new(data: &Path, fail_big: bool) -> Arc<Self> {
        let db = Arc::new(TrajectDb::open(DbConfig::new(data)).unwrap());
        Arc::new(Self {
            inner: LocalTrajectDbSink::new(db),
            calls: std::sync::Mutex::new(Vec::new()),
            fail_big: AtomicBool::new(fail_big),
        })
    }

    fn calls(&self) -> Vec<(usize, bool, String)> {
        self.calls.lock().unwrap().clone()
    }
}

impl PgCdcSink for BatchRecordingSink {
    fn execute_ddl(&self, sql: &str) -> trajectdb::error::Result<()> {
        self.inner.execute_ddl(sql)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> trajectdb::error::Result<usize> {
        if target_table == "p" {
            let big = rows.iter().any(|r| {
                matches!(r.get("v"), Some(JsonValue::String(s)) if s.len() >= BIG_ROW_BYTES)
            });
            self.calls
                .lock()
                .unwrap()
                .push((rows.len(), big, idempotency_key.to_string()));
            if big && self.fail_big.load(Ordering::Acquire) {
                return Err(trajectdb::error::DbError::PayloadTooLarge(
                    "WAL batch payload (300000000 bytes) exceeds maximum custom-table WAL frame size (134217728 bytes)".into(),
                ));
            }
        }
        self.inner.insert_rows(target_table, rows, idempotency_key)
    }

    fn fetch_latest_row_by_pk(
        &self,
        target_table: &str,
        pk_filters: &[(String, JsonValue)],
    ) -> trajectdb::error::Result<Option<CustomRow>> {
        self.inner.fetch_latest_row_by_pk(target_table, pk_filters)
    }

    fn count_live_rows(
        &self,
        target_table: &str,
        is_deleted_col: &str,
    ) -> trajectdb::error::Result<u64> {
        self.inner.count_live_rows(target_table, is_deleted_col)
    }
}

/// Run the in-process mirror until its initial snapshot completes, then stop it.
fn snapshot_in_process(cfg: PgMirrorConfig, sink: Arc<BatchRecordingSink>, tag: &str) {
    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let (r_bg, s_bg) = (Arc::clone(&runner), Arc::clone(&shutdown));
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));
    let ready_by = Instant::now() + MIRROR_EXIT_LIMIT;
    while !(metrics.ready.load(Ordering::Acquire)
        && metrics.snapshot_complete.load(Ordering::Acquire))
    {
        if handle.is_finished() {
            let res = handle.join();
            panic!("{tag}: pg-mirror stopped before its snapshot completed: {res:?}");
        }
        assert!(Instant::now() < ready_by, "{tag}: the snapshot did not complete");
        thread::sleep(Duration::from_millis(50));
    }
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
}

/// A row that would take the pending snapshot batch past its byte budget is written on its own,
/// on the serial and the parallel copy path. A sink write of that row that is too large stops the
/// mirror with an error naming the table (not the COPY wire limit, which the row is under) and
/// writes the halt marker.
#[test]
fn test_large_snapshot_row_is_written_on_its_own() {
    let dir = temp_dir("preflush");
    let pg = LivePg::spawn(&dir);
    pg.exec_sql(&format!(
        "CREATE TABLE public.p (id int primary key, v text); \
         INSERT INTO public.p SELECT g, repeat('x', 100) FROM generate_series(1, 2000) g; \
         INSERT INTO public.p VALUES (2001, repeat('y', {BIG_ROW_BYTES})); \
         CREATE PUBLICATION p_pre FOR TABLE public.p;"
    ));
    // The small rows (about 240 KB) stay under the 1 MiB budget, so without the early write the
    // large row would join them in one batch.
    let cfg_for = |slot: &str, parallelism: usize| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            slot,
            "p_pre",
            dir.join(format!("{slot}.pgcd")),
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.snapshot_batch_rows = 100_000;
        cfg.snapshot_batch_bytes = 1024 * 1024;
        cfg.snapshot_parallelism = parallelism;
        cfg
    };
    let assert_big_row_alone = |calls: &[(usize, bool, String)], tag: &str| {
        let big: Vec<_> = calls.iter().filter(|c| c.1).collect();
        assert_eq!(big.len(), 1, "{tag}: one write holds the large row: {calls:?}");
        assert_eq!(big[0].0, 1, "{tag}: the large row is written on its own: {calls:?}");
        assert_eq!(
            calls.iter().map(|c| c.0).sum::<usize>(),
            2001,
            "{tag}: every row is written once: {calls:?}"
        );
    };

    // Serial copy.
    let serial = BatchRecordingSink::new(&dir.join("d_serial"), false);
    snapshot_in_process(cfg_for("s_pre_serial", 1), Arc::clone(&serial), "serial");
    assert_big_row_alone(&serial.calls(), "serial");

    // Parallel copy: the table spans enough pages for two CTID ranges, and the keys show the
    // second worker wrote.
    let parallel = BatchRecordingSink::new(&dir.join("d_parallel"), false);
    snapshot_in_process(cfg_for("s_pre_par", 2), Arc::clone(&parallel), "parallel");
    let calls = parallel.calls();
    assert!(
        calls.iter().any(|c| c.2.contains("-c1-")),
        "the parallel copy path must run: {calls:?}"
    );
    assert_big_row_alone(&calls, "parallel");

    // A sink write of the large row that is too large stops the mirror and writes the marker.
    let failing = BatchRecordingSink::new(&dir.join("d_fail"), true);
    let runner = PgMirrorRunner::new(cfg_for("s_pre_fail", 1), failing).unwrap();
    let err = runner
        .run_single_session(&AtomicBool::new(false))
        .expect_err("a sink row-size error must stop the mirror");
    let msg = err.to_string();
    assert!(
        msg.contains("public.p") && msg.contains("WAL frame"),
        "the error names the table and the sink limit: {msg}"
    );
    assert!(
        !msg.contains("COPY wire limit"),
        "the row is under the COPY wire limit, so the error must not point at it: {msg}"
    );
    assert!(
        dir.join("s_pre_fail.pgcd.halt").is_file(),
        "a sink row-size error during the copy writes the halt marker"
    );

    drop(pg);
    let _ = fs::remove_dir_all(&dir);
}
