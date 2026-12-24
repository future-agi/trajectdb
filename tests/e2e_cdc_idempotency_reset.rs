//! Live-PostgreSQL and HTTP-node integration tests:
//! mid-snapshot restart & streaming TRUNCATE replay `Idempotency-Key` safety.

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::{DbError, Result};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    PgCdcCompatColumns, PgCdcSink, PgMirrorConfig, PgMirrorRunner, PgTlsMode,
    RemoteHttpTrajectDbSink,
};
use trajectdb::streaming::NetworkEndpointPolicy;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "tdb_tra247_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind free port");
    l.local_addr().unwrap().port()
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
            .expect("PostgreSQL initdb binary required for live TRA-247 tests");
        let pg_ctl = find_pg_bin("pg_ctl")
            .expect("PostgreSQL pg_ctl binary required for live TRA-247 tests");
        let psql =
            find_pg_bin("psql").expect("PostgreSQL psql binary required for live TRA-247 tests");

        let pgdata = root.join("pgdata");
        let sock_dir = root.join("pgsock");
        let _ = fs::create_dir_all(&sock_dir);
        let user = "tdb_cdc_test".to_string();
        let password = "tdb_cdc_test_pw".to_string();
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
        assert!(
            init_out.status.success(),
            "initdb failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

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
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .expect("pg_ctl start");
        assert!(
            start_out.status.success(),
            "pg_ctl start failed: {} / {}",
            String::from_utf8_lossy(&start_out.stderr),
            fs::read_to_string(&log_file).unwrap_or_default()
        );

        Self {
            pgdata,
            port,
            user,
            password,
            psql,
            pg_ctl,
        }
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
            "psql failed for SQL `{sql}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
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

/// Sink wrapper that injects a single `DbError::Http` on a chosen table & batch index.
struct FailOnceHttpSink {
    inner: Arc<RemoteHttpTrajectDbSink>,
    target_table: String,
    fail_on_call: usize,
    calls: AtomicUsize,
    failed_once: AtomicBool,
}

impl FailOnceHttpSink {
    fn new(inner: Arc<RemoteHttpTrajectDbSink>, target_table: &str, fail_on_call: usize) -> Self {
        Self {
            inner,
            target_table: target_table.to_string(),
            fail_on_call,
            calls: AtomicUsize::new(0),
            failed_once: AtomicBool::new(false),
        }
    }
}

impl PgCdcSink for FailOnceHttpSink {
    fn execute_ddl(&self, ddl: &str) -> Result<()> {
        self.inner.execute_ddl(ddl)
    }

    fn insert_rows(
        &self,
        target_table: &str,
        rows: Vec<CustomRow>,
        idempotency_key: &str,
    ) -> Result<usize> {
        if target_table == self.target_table {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == self.fail_on_call && !self.failed_once.swap(true, Ordering::SeqCst) {
                return Err(DbError::Http(format!(
                    "injected transient HTTP failure on {target_table} batch #{n}"
                )));
            }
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

    fn count_live_rows(&self, target_table: &str, deleted_col: &str) -> Result<u64> {
        self.inner.count_live_rows(target_table, deleted_col)
    }

    fn fetch_live_rows_for_parity(
        &self,
        target_table: &str,
        columns: &[String],
        is_deleted_col: &str,
    ) -> Result<Vec<CustomRow>> {
        self.inner
            .fetch_live_rows_for_parity(target_table, columns, is_deleted_col)
    }
}

fn query_count(db: &TrajectDb, table: &str) -> i64 {
    let qr = db
        .query(&format!(
            "SELECT count() FROM `{table}` FINAL WHERE _peerdb_is_deleted = 0"
        ))
        .expect("query count");
    qr.rows[0][0].as_i64().unwrap_or(-1)
}

fn raw_http_post(addr: &str, path: &str, idemp_key: Option<&str>, body: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(k) = idemp_key {
        req.push_str(&format!("Idempotency-Key: {k}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let (head, body_out) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), body_out.to_string())
}

#[test]
fn test_idempotency_controls_replay_and_ddl_invalidation() {
    let dir = temp_dir("controls");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.to_string();

    db.query("CREATE TABLE items (id Int64, v String) ENGINE = ReplacingMergeTree ORDER BY id")
        .unwrap();

    let insert_path = "/?query=INSERT%20INTO%20items%20FORMAT%20JSONEachRow";
    let body = "{\"id\":1,\"v\":\"a\"}\n{\"id\":2,\"v\":\"b\"}\n";

    // 1. First insert succeeds without replay header.
    let (s1, h1, _) = raw_http_post(&addr, insert_path, Some("key-batch-0"), body);
    assert_eq!(s1, 200);
    assert!(
        !h1.to_ascii_lowercase().contains("x-idempotency-replayed"),
        "fresh key must not replay: {h1}"
    );
    assert_eq!(
        db.query("SELECT count() FROM items").unwrap().rows[0][0].as_i64(),
        Some(2)
    );

    // 2. Positive control: repeating the same key within one attempt replays cached 200.
    let (s2, h2, _) = raw_http_post(&addr, insert_path, Some("key-batch-0"), body);
    assert_eq!(s2, 200);
    assert!(
        h2.to_ascii_lowercase()
            .contains("x-idempotency-replayed: true"),
        "expected X-Idempotency-Replayed: true on duplicate key, got: {h2}"
    );
    assert_eq!(
        db.query("SELECT count() FROM items").unwrap().rows[0][0].as_i64(),
        Some(2)
    );

    // 3. After TRUNCATE TABLE, reusing the same Idempotency-Key MUST NOT replay cached 200!
    db.query("TRUNCATE TABLE items").unwrap();
    assert_eq!(
        db.query("SELECT count() FROM items").unwrap().rows[0][0].as_i64(),
        Some(0)
    );
    let (s3, h3, _) = raw_http_post(&addr, insert_path, Some("key-batch-0"), body);
    assert_eq!(s3, 200);
    assert!(
        !h3.to_ascii_lowercase().contains("x-idempotency-replayed"),
        "post-TRUNCATE insert must NOT replay pre-TRUNCATE cached 200: {h3}"
    );
    assert_eq!(
        db.query("SELECT count() FROM items").unwrap().rows[0][0].as_i64(),
        Some(2),
        "rows must actually be inserted after TRUNCATE even when Idempotency-Key is reused"
    );

    // 4. After DROP TABLE + CREATE TABLE, reusing the same Idempotency-Key MUST NOT replay!
    db.query("DROP TABLE items").unwrap();
    db.query("CREATE TABLE items (id Int64, v String) ENGINE = ReplacingMergeTree ORDER BY id")
        .unwrap();
    let (s4, h4, _) = raw_http_post(&addr, insert_path, Some("key-batch-0"), body);
    assert_eq!(s4, 200);
    assert!(
        !h4.to_ascii_lowercase().contains("x-idempotency-replayed"),
        "post-DROP+CREATE insert must NOT replay prior cached 200: {h4}"
    );
    assert_eq!(
        db.query("SELECT count() FROM items").unwrap().rows[0][0].as_i64(),
        Some(2)
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_mid_snapshot_reconnect_and_restart_http_sink() {
    let dir = temp_dir("snapshot_reset");
    let pg = LivePg::spawn(&dir);
    pg.exec_sql(
        "CREATE TABLE public.snap_t (id BIGINT PRIMARY KEY, v TEXT NOT NULL); \
         INSERT INTO public.snap_t SELECT g, md5(g::text) FROM generate_series(1, 1000) g; \
         CREATE PUBLICATION pub_snap FOR TABLE public.snap_t;",
    );

    // One persistent HTTP TrajectDB node that stays up across reconnect & restart (< 600s TTL).
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let target_url = format!("http://{}", srv.addr);
    let base_sink = Arc::new(
        RemoteHttpTrajectDbSink::from_url(
            &target_url,
            None,
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap(),
    );

    // --- Check 1: In-process reconnect after failing batch 5 of 10 (100 rows/batch) ---
    {
        let ck_path = dir.join("slot_recon.pgcd");
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_tra247_recon",
            "pub_snap",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.snapshot_batch_rows = 100;
        cfg.reconnect_base_delay = Duration::from_millis(100);
        cfg.reconnect_max_delay = Duration::from_millis(200);
        cfg.status_interval = Duration::from_millis(200);

        let sink = Arc::new(FailOnceHttpSink::new(Arc::clone(&base_sink), "snap_t", 5));
        let runner = Arc::new(PgMirrorRunner::new(cfg, sink.clone()).unwrap());
        let metrics = runner.metrics();
        let shutdown = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner);
        let s2 = Arc::clone(&shutdown);
        let h = std::thread::spawn(move || r2.run_until_shutdown(s2));

        let deadline = Instant::now() + Duration::from_secs(60);
        while !metrics.snapshot_complete.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        shutdown.store(true, Ordering::Release);
        h.join().unwrap().expect("runner should recover cleanly");

        assert!(sink.failed_once.load(Ordering::SeqCst), "must have triggered batch 5 failure");
        assert!(metrics.snapshot_complete.load(Ordering::Acquire));
        assert!(
            metrics.reconnects_total.load(Ordering::Relaxed) >= 1,
            "runner must have reconnected after batch 5 failure"
        );
        assert_eq!(
            query_count(&db, "snap_t"),
            1000,
            "all 1000 rows must be present after mid-snapshot reconnect (no replayed cached 200s)"
        );
    }

    // --- Check 2: Full process restart (drop runner 1 after batch 5 failure, start runner 2) ---
    {
        db.query("DROP TABLE IF EXISTS snap_t").unwrap();
        let ck_path = dir.join("slot_restart.pgcd");
        let make_cfg = || {
            let mut cfg = PgMirrorConfig::new(
                "127.0.0.1",
                pg.port,
                "postgres",
                &pg.user,
                &pg.password,
                "slot_tra247_restart",
                "pub_snap",
                &ck_path,
            );
            cfg.pg_tls_mode = PgTlsMode::Disable;
            cfg.network_policy = NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            };
            cfg.compat_columns = PgCdcCompatColumns::PeerDb;
            cfg.snapshot_batch_rows = 100;
            cfg.status_interval = Duration::from_millis(200);
            cfg
        };

        // Runner 1: single session fails at batch 5 -> drops runner completely (simulates restart).
        let fail_sink = Arc::new(FailOnceHttpSink::new(Arc::clone(&base_sink), "snap_t", 5));
        let runner1 = PgMirrorRunner::new(make_cfg(), fail_sink.clone()).unwrap();
        let sd1 = AtomicBool::new(false);
        let err = runner1.run_single_session(&sd1).unwrap_err();
        assert!(
            matches!(err, DbError::Http(_)),
            "runner1 expected injected Http error, got {err:?}"
        );
        assert!(fail_sink.failed_once.load(Ordering::SeqCst));
        assert_eq!(
            query_count(&db, "snap_t"),
            400,
            "batches 1..4 should have been cached on the HTTP node"
        );
        drop(runner1);

        // Runner 2: fresh PgMirrorRunner on same checkpoint & same running HTTP node (< 600s).
        let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(), base_sink.clone()).unwrap());
        let metrics2 = runner2.metrics();
        let sd2 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner2);
        let s2 = Arc::clone(&sd2);
        let h2 = std::thread::spawn(move || r2.run_until_shutdown(s2));

        let deadline = Instant::now() + Duration::from_secs(60);
        while !metrics2.snapshot_complete.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        sd2.store(true, Ordering::Release);
        h2.join().unwrap().expect("runner2 should complete snapshot cleanly");

        assert!(metrics2.snapshot_complete.load(Ordering::Acquire));
        assert_eq!(
            query_count(&db, "snap_t"),
            1000,
            "all 1000 rows must be present after runner restart on the same HTTP node"
        );
    }

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_streaming_truncate_tx_replay_http_sink() {
    let dir = temp_dir("streaming_trunc");
    let pg = LivePg::spawn(&dir);
    pg.exec_sql(
        "CREATE TABLE public.daily_stats (id BIGINT PRIMARY KEY, v TEXT NOT NULL); \
         CREATE TABLE public.job_log (id BIGINT PRIMARY KEY, v TEXT NOT NULL); \
         INSERT INTO public.daily_stats VALUES (1, 'old'); \
         CREATE PUBLICATION pub_trunc FOR TABLE public.daily_stats, public.job_log;",
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let target_url = format!("http://{}", srv.addr);
    let base_sink = Arc::new(
        RemoteHttpTrajectDbSink::from_url(
            &target_url,
            None,
            None,
            None,
            NetworkEndpointPolicy {
                allow_private_endpoints_for_test: true,
            },
        )
        .unwrap(),
    );

    let ck_path = dir.join("slot_trunc.pgcd");
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_tra247_trunc",
        "pub_trunc",
        &ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_max_rows = 4096;
    cfg.flush_interval = Duration::from_millis(80);
    cfg.status_interval = Duration::from_millis(200);
    cfg.reconnect_base_delay = Duration::from_millis(100);
    cfg.reconnect_max_delay = Duration::from_millis(200);

    // Fail the very first insert into `job_log` once!
    // During streaming, the TX flushes `TRUNCATE daily_stats` + 4096 rows of `daily_stats` (succeeds & cached),
    // then `job_log` fails -> session reconnects & replays the ENTIRE TX (TRUNCATE daily_stats + same WAL keys!).
    let sink = Arc::new(FailOnceHttpSink::new(Arc::clone(&base_sink), "job_log", 1));
    let runner = Arc::new(PgMirrorRunner::new(cfg, sink.clone()).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner);
    let s2 = Arc::clone(&shutdown);
    let h = std::thread::spawn(move || r2.run_until_shutdown(s2));

    let deadline = Instant::now() + Duration::from_secs(60);
    while !metrics.ready.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(metrics.ready.load(Ordering::Acquire), "mirror must reach ready");
    assert_eq!(query_count(&db, "daily_stats"), 1);

    // Single PG transaction: TRUNCATE daily_stats + insert 4096 rows + insert 1 job_log row.
    pg.exec_sql(
        "BEGIN; \
         TRUNCATE public.daily_stats; \
         INSERT INTO public.daily_stats SELECT g, 'day_' || g FROM generate_series(1, 4096) g; \
         INSERT INTO public.job_log VALUES (1, 'done'); \
         COMMIT;",
    );

    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        if sink.failed_once.load(Ordering::SeqCst)
            && query_count(&db, "job_log") == 1
            && query_count(&db, "daily_stats") == 4096
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    shutdown.store(true, Ordering::Release);
    h.join().unwrap().expect("runner should recover cleanly");

    assert!(
        sink.failed_once.load(Ordering::SeqCst),
        "must have injected job_log failure once"
    );
    assert_eq!(query_count(&db, "job_log"), 1);
    assert_eq!(
        query_count(&db, "daily_stats"),
        4096,
        "daily_stats must hold all 4096 rows after replaying a TX with TRUNCATE"
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}
