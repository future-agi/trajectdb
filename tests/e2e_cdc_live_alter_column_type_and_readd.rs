//! Live-PostgreSQL regression tests:
//! ALTER COLUMN TYPE ... USING (same storage type / typmod change) and DROP + re-ADD
//! (online, across restart, and back-to-back without intervening DML).

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcCompatColumns, PgMirrorConfig, PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_e2e_{label}_{}_{}_{}",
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

fn wait_until_with_diag(
    timeout: Duration,
    desc: &str,
    mut cond: impl FnMut() -> bool,
    diag: impl FnOnce() -> String,
) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out after {timeout:?} waiting for: {desc} ({})", diag());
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
        let password = "pg_tdb_pw_42".to_string();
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
                "max_prepared_transactions=8",
                "-c",
                "logical_decoding_work_mem=64kB",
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

    /// The newest `pgoutput` protocol of this server. Version 4 is new in PostgreSQL 16.
    fn pgoutput_proto_version(&self) -> u8 {
        let version: u32 = self.exec_sql("SHOW server_version_num").trim().parse().unwrap();
        if version >= 160_000 { 4 } else { 3 }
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

fn query_i64(db: &TrajectDb, sql: &str) -> i64 {
    db.query(sql)
        .unwrap()
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_i64())
        .unwrap_or(-1)
}

#[test]
fn test_live_pg_retype_using_and_numeric_typmod() {
    let dir = temp_dir("retype_using");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!("SKIPPING test_live_pg_retype_using_and_numeric_typmod: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE o(id int PRIMARY KEY, amount int, note text);
        INSERT INTO o SELECT g, 10, '' FROM generate_series(1, 200) g;
        CREATE TABLE prices(id int PRIMARY KEY, price numeric(10,2), note text);
        INSERT INTO prices VALUES (1, 12.34, 'a'), (2, 99.80, 'b');
        CREATE TABLE vc(id int PRIMARY KEY, label varchar(20), n int);
        INSERT INTO vc VALUES (1, 'hello', 0);
        CREATE TABLE plain_widen(id int PRIMARY KEY, amount int, note text);
        INSERT INTO plain_widen SELECT g, g, '' FROM generate_series(1, 50) g;
        CREATE PUBLICATION p_tdb_a FOR TABLE o, prices, vc, plain_widen;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_tdb_a",
        "p_tdb_a",
        dir.join("slot_tdb_a.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec![
        "public.o".into(),
        "public.prices".into(),
        "public.vc".into(),
        "public.plain_widen".into(),
    ];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(250);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let runner_bg = Arc::clone(&runner);
    let shutdown_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || runner_bg.run_until_shutdown(shutdown_bg));

    wait_until(Duration::from_secs(20), "initial snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        ALTER TABLE o ALTER COLUMN amount TYPE bigint USING amount * 100;
        UPDATE o SET note = 'x' WHERE id = 1;
        ALTER TABLE prices ALTER COLUMN price TYPE numeric(10,0);
        UPDATE prices SET note = 'b2' WHERE id = 2;
        ALTER TABLE vc ALTER COLUMN label TYPE text;
        UPDATE vc SET n = 1 WHERE id = 1;
        ALTER TABLE plain_widen ALTER COLUMN amount TYPE bigint;
        UPDATE plain_widen SET note = 'ok' WHERE id = 1;
        ALTER TABLE o ADD COLUMN extra int;
        INSERT INTO o (id, amount, note, extra) VALUES (201, 2000, 'new', 77);
        "#,
    );

    wait_until(Duration::from_secs(20), "post-DDL rows replicated", || {
        if handle.is_finished() {
            return true;
        }
        query_i64(&db, "SELECT COUNT(*) FROM `o` FINAL WHERE `id` = 201") == 1
            && query_i64(&db, "SELECT COUNT(*) FROM `vc` FINAL WHERE `n` = 1") == 1
            && query_i64(
                &db,
                "SELECT COUNT(*) FROM `plain_widen` FINAL WHERE `note` = 'ok'",
            ) == 1
    });

    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly during retype/add-column"
    );

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `o` FINAL WHERE `amount` = 10"),
        0,
        "stale pre-USING amount=10 rows must not remain after ALTER COLUMN TYPE ... USING"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `o` FINAL WHERE `amount` = 1000"),
        200,
        "all 200 rewritten rows must have amount=1000"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT `extra` FROM `o` FINAL WHERE `id` = 201"
        ),
        77
    );

    let price_row = db
        .query("SELECT `price` FROM `prices` FINAL WHERE `id` = 1")
        .unwrap();
    assert_eq!(
        price_row.rows[0][0].as_str(),
        Some("12"),
        "numeric(10,2)->numeric(10,0) must reflect rounded value '12', not stale '12.34'"
    );

    let vc_row = db
        .query("SELECT `label`, `n` FROM `vc` FINAL WHERE `id` = 1")
        .unwrap();
    assert_eq!(vc_row.rows[0][0].as_str(), Some("hello"));
    assert_eq!(vc_row.rows[0][1].as_i64(), Some(1));

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `plain_widen` FINAL WHERE `amount` = `id`"),
        50
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_drop_and_readd_online_restart_and_back_to_back() {
    let dir = temp_dir("drop_readd");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!("SKIPPING test_tdb_live_pg_drop_and_readd: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE s(id int PRIMARY KEY, status text);
        INSERT INTO s SELECT g, 'old' FROM generate_series(1, 100) g;
        CREATE TABLE s_b2b(id int PRIMARY KEY, status text);
        INSERT INTO s_b2b SELECT g, 'old' FROM generate_series(1, 100) g;
        CREATE TABLE s_restart(id int PRIMARY KEY, status text);
        INSERT INTO s_restart SELECT g, 'old' FROM generate_series(1, 100) g;
        CREATE PUBLICATION p_tdb_b FOR TABLE s, s_b2b, s_restart;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_tdb_b.pgcd");

    let make_cfg = || {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_tdb_b",
            "p_tdb_b",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec![
            "public.s".into(),
            "public.s_b2b".into(),
            "public.s_restart".into(),
        ];
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.flush_interval = Duration::from_millis(50);
        cfg.status_interval = Duration::from_millis(250);
        cfg
    };

    // Session 1
    let runner1 = Arc::new(PgMirrorRunner::new(make_cfg(), sink.clone()).unwrap());
    let metrics1 = runner1.metrics();
    let shutdown1 = Arc::new(AtomicBool::new(false));
    let r1 = Arc::clone(&runner1);
    let s1 = Arc::clone(&shutdown1);
    let h1 = thread::spawn(move || r1.run_until_shutdown(s1));

    wait_until(Duration::from_secs(20), "session 1 snapshot complete", || {
        metrics1.snapshot_complete.load(Ordering::Acquire)
    });

    // Repro B (online) + Repro C (back-to-back) + first half of restart case
    pg.exec_sql(
        r#"
        ALTER TABLE s DROP COLUMN status;
        UPDATE s SET id = id WHERE id = 1;
        ALTER TABLE s_b2b DROP COLUMN status;
        ALTER TABLE s_b2b ADD COLUMN status text;
        UPDATE s_b2b SET id = id WHERE id = 1;
        ALTER TABLE s_restart DROP COLUMN status;
        UPDATE s_restart SET id = id WHERE id = 1;
        "#,
    );
    let tx_before = metrics1.tx_committed_total.load(Ordering::Acquire);
    pg.exec_sql("INSERT INTO s (id) VALUES (101);");
    wait_until(Duration::from_secs(15), "session 1 processes drops", || {
        metrics1.tx_committed_total.load(Ordering::Acquire) > tx_before
            && query_i64(&db, "SELECT COUNT(*) FROM `s` FINAL WHERE `id` = 101") == 1
    });

    pg.exec_sql(
        r#"
        ALTER TABLE s ADD COLUMN status text;
        UPDATE s SET status = 'fresh' WHERE id = 2;
        "#,
    );
    wait_until(Duration::from_secs(15), "s re-add replicated", || {
        db.query("SELECT COUNT(*) FROM `s` FINAL WHERE `status` = 'fresh'")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(1)
    });

    // Restart mirror between DROP and ADD on `s_restart`!
    shutdown1.store(true, Ordering::Release);
    h1.join().unwrap().unwrap();

    let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(), sink).unwrap());
    let metrics2 = runner2.metrics();
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let s2 = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(s2));

    wait_until(Duration::from_secs(15), "session 2 streaming ready", || {
        metrics2.ready.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        ALTER TABLE s_restart ADD COLUMN status text;
        UPDATE s_restart SET status = 'fresh2' WHERE id = 2;
        "#,
    );
    wait_until(Duration::from_secs(15), "s_restart re-add replicated", || {
        db.query("SELECT COUNT(*) FROM `s_restart` FINAL WHERE `status` = 'fresh2'")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(1)
    });

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s` FINAL WHERE `status` = 'old'"),
        0,
        "online DROP + re-ADD must not resurrect old 'old' values"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_b2b` FINAL WHERE `status` = 'old'"),
        0,
        "back-to-back DROP + re-ADD must not resurrect old 'old' values"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_restart` FINAL WHERE `status` = 'old'"),
        0,
        "DROP + restart + re-ADD must not resurrect old 'old' values"
    );

    shutdown2.store(true, Ordering::Release);
    h2.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// Destination, shutdown flag and runner thread of an in-process mirror.
type RetypeMirror = (
    Arc<TrajectDb>,
    Arc<AtomicBool>,
    thread::JoinHandle<trajectdb::Result<()>>,
);

/// Start an in-process mirror of `table` (publication `publication`, slot `slot`) and wait for the
/// initial snapshot, then prime the session so the table's Relation message is already applied.
fn start_retype_mirror(
    pg: &LivePostgresGuard,
    dir: &Path,
    slot: &str,
    publication: &str,
    table: &str,
    flush_interval: Duration,
) -> RetypeMirror {
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        slot,
        publication,
        dir.join(format!("{slot}.pgcd")),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec![format!("public.{table}")];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_interval = flush_interval;
    cfg.flush_max_rows = 1_000_000;
    cfg.status_interval = Duration::from_millis(250);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let runner_bg = Arc::clone(&runner);
    let shutdown_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || runner_bg.run_until_shutdown(shutdown_bg));

    wait_until(Duration::from_secs(20), "initial snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });
    // Prime: the Relation message for `table` is sent and applied before the retype, so the
    // pre-DDL change below is decoded under the OLD Relation and buffered.
    pg.exec_sql(&format!("UPDATE {table} SET note = 'prime' WHERE id = 20;"));
    wait_until(Duration::from_secs(30), "prime row replicated", || {
        handle.is_finished()
            || query_i64(
                &db,
                &format!("SELECT COUNT(*) FROM `{table}` FINAL WHERE `note` = 'prime'"),
            ) == 1
    });
    assert!(!handle.is_finished(), "mirror stopped while priming {table}");
    (db, shutdown, handle)
}

/// Every row equals PostgreSQL after `amount TYPE bigint USING amount * 100`, where row 3 was set
/// to 7 by a change decoded before the re-snapshot (so 700, never the pre-DDL 7).
fn assert_retype_reconciled(db: &TrajectDb, table: &str, label: &str) {
    assert_eq!(
        query_i64(db, &format!("SELECT `amount` FROM `{table}` FINAL WHERE `id` = 3")),
        700,
        "{label}: a change decoded before the re-snapshot must not revert the copied row (PostgreSQL has 700)"
    );
    assert_eq!(
        query_i64(
            db,
            &format!("SELECT COUNT(*) FROM `{table}` FINAL WHERE `amount` = 7")
        ),
        0,
        "{label}: no pre-DDL amount=7 may survive"
    );
    assert_eq!(
        query_i64(
            db,
            &format!("SELECT COUNT(*) FROM `{table}` FINAL WHERE `amount` = 1000")
        ),
        19,
        "{label}: the 19 untouched rows must hold amount=1000"
    );
    assert_eq!(
        query_i64(
            db,
            &format!("SELECT COUNT(*) FROM `{table}` FINAL WHERE `note` = 'post'")
        ),
        1,
        "{label}: the post-DDL change must be present"
    );
}

/// A change in the SAME transaction as `ALTER COLUMN TYPE... USING`, decoded before the
/// post-ALTER Relation message triggers the re-snapshot, is already reflected in the copy and must
/// not be applied on top of it at the transaction's commit LSN (deterministic: one transaction).
#[test]
fn test_live_pg_same_tx_change_before_retype_not_reverted() {
    let dir = temp_dir("same_tx_retype");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_same_tx_change_before_retype_not_reverted: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE o2(id int PRIMARY KEY, amount int, note text);
        INSERT INTO o2 SELECT g, 10, '' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_tdb_c FOR TABLE o2;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_tdb_c",
        "p_tdb_c",
        "o2",
        Duration::from_millis(50),
    );

    pg.exec_sql(
        "BEGIN; \
         UPDATE o2 SET amount = 7 WHERE id = 3; \
         ALTER TABLE o2 ALTER COLUMN amount TYPE bigint USING amount * 100; \
         UPDATE o2 SET note = 'post' WHERE id = 4; \
         COMMIT;",
    );
    // A later transaction proves the DDL transaction's commit was applied.
    pg.exec_sql("INSERT INTO o2 (id, amount, note) VALUES (21, 1, 'after');");
    wait_until(Duration::from_secs(30), "post-DDL commit applied", || {
        handle.is_finished() || query_i64(&db, "SELECT COUNT(*) FROM `o2` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly during same-transaction retype"
    );
    assert_retype_reconciled(&db, "o2", "same_tx");

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// A committed change still buffered (not yet flushed) when the post-ALTER
/// Relation message triggers the re-snapshot must be flushed before the truncate-and-recopy, not
/// after it. A long flush interval plus a large unpublished transaction committed first (which keeps
/// the walsender busy decoding, so no keepalive flush lands in between) puts the pre-DDL update,
/// the ALTER and the post-DDL update into one decoded burst.
#[test]
fn test_live_pg_buffered_update_before_retype_not_reverted() {
    let dir = temp_dir("pending_retype");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_buffered_update_before_retype_not_reverted: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE o3(id int PRIMARY KEY, amount int, note text);
        INSERT INTO o3 SELECT g, 10, '' FROM generate_series(1, 20) g;
        CREATE TABLE filler_unpublished(id bigint PRIMARY KEY, pad text);
        CREATE PUBLICATION p_tdb_d FOR TABLE o3;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_tdb_d",
        "p_tdb_d",
        "o3",
        Duration::from_secs(600),
    );

    pg.exec_sql(
        "BEGIN; \
         INSERT INTO filler_unpublished SELECT g, repeat('f', 64) FROM generate_series(1, 300000) g; \
         COMMIT; \
         BEGIN; UPDATE o3 SET amount = 7 WHERE id = 3; COMMIT; \
         BEGIN; ALTER TABLE o3 ALTER COLUMN amount TYPE bigint USING amount * 100; COMMIT; \
         BEGIN; UPDATE o3 SET note = 'post' WHERE id = 4; COMMIT;",
    );
    pg.exec_sql("INSERT INTO o3 (id, amount, note) VALUES (21, 1, 'after');");
    wait_until(Duration::from_secs(60), "post-DDL commits applied", || {
        handle.is_finished() || query_i64(&db, "SELECT COUNT(*) FROM `o3` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly during buffered-update retype"
    );
    assert_retype_reconciled(&db, "o3", "buffered");

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// back-to-back `DROP COLUMN` + `ADD COLUMN` of the same name inside ONE transaction,
/// with a change before the DROP and one after the ADD. The change before the DROP is decoded under
/// the old Relation and buffered with the old value; the first Relation that shows the changed
/// attnum re-copies the table from a snapshot that already holds the transaction's final state,
/// so that buffered value must not be applied over the empty column at commit.
///
/// PostgreSQL can also send a Relation before the first change of the transaction (after a
/// reconnect or relcache invalidation). That Relation already shows the changed attnum in the live
/// catalog, so the re-copy happens before the change is buffered, and the change is skipped as
/// covered by the copy: the pre-DROP value does not survive either way.
#[test]
fn test_live_pg_same_tx_change_before_back_to_back_drop_readd() {
    let dir = temp_dir("same_tx_b2b");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_same_tx_change_before_back_to_back_drop_readd: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE s_tx_b2b(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_tx_b2b SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_tdb_e FOR TABLE s_tx_b2b;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_tdb_e",
        "p_tdb_e",
        "s_tx_b2b",
        Duration::from_millis(50),
    );

    pg.exec_sql(
        "BEGIN; \
         UPDATE s_tx_b2b SET status = 'x' WHERE id = 5; \
         ALTER TABLE s_tx_b2b DROP COLUMN status; \
         ALTER TABLE s_tx_b2b ADD COLUMN status text; \
         UPDATE s_tx_b2b SET note = 'post' WHERE id = 1; \
         COMMIT;",
    );
    // A later transaction proves the DDL transaction's commit was applied.
    pg.exec_sql("INSERT INTO s_tx_b2b (id, note) VALUES (21, 'after');");
    wait_until(Duration::from_secs(30), "post-DDL commit applied", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `s_tx_b2b` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly during same-transaction DROP + ADD"
    );
    assert_eq!(
        pg.exec_sql("SELECT count(*) FROM s_tx_b2b WHERE status IS NOT NULL").trim(),
        "0",
        "PostgreSQL itself has status NULL on every row"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_b2b` FINAL WHERE `status` = 'x'"),
        0,
        "a change buffered before the DROP must not bring 'x' back after the re-ADD"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_b2b` FINAL WHERE `status` = 'old'"),
        0,
        "the re-added column must not resurrect 'old'"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_b2b` FINAL WHERE `id` = 5"),
        1,
        "row 5 itself must still be present"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_b2b` FINAL WHERE `note` = 'post'"),
        1,
        "the change after the ADD must be present"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// , deterministic form of the early-Relation case: the mirror is stopped while one
/// transaction changes a row, drops and re-adds the column and changes another row. After the
/// restart, PostgreSQL sends a Relation before that transaction's first change (the old layout),
/// while the live catalog already shows the re-added column's new attnum. The value written
/// before the DROP must not reach the re-added column.
#[test]
fn test_live_pg_restart_before_same_tx_drop_readd_relation_sent_first() {
    let dir = temp_dir("restart_same_tx_b2b");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_restart_before_same_tx_drop_readd_relation_sent_first: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE s_early(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_early SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_tdb_g FOR TABLE s_early;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_tdb_g",
        "p_tdb_g",
        "s_early",
        Duration::from_millis(50),
    );
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    drop(db);

    pg.exec_sql(
        "BEGIN; \
         UPDATE s_early SET status = 'x' WHERE id = 5; \
         ALTER TABLE s_early DROP COLUMN status; \
         ALTER TABLE s_early ADD COLUMN status text; \
         UPDATE s_early SET note = 'post' WHERE id = 1; \
         COMMIT;",
    );
    pg.exec_sql("INSERT INTO s_early (id, note) VALUES (21, 'after');");

    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_tdb_g",
        "p_tdb_g",
        "s_early",
        Duration::from_millis(50),
    );
    wait_until(Duration::from_secs(30), "post-DDL commit applied", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `s_early` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly after restarting behind a same-transaction DROP + ADD"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_early` FINAL WHERE `status` = 'x'"),
        0,
        "a change made before the DROP must not bring 'x' back after the re-ADD"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_early` FINAL WHERE `status` = 'old'"),
        0,
        "the re-added column must not resurrect 'old'"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_early` FINAL WHERE `id` = 5"),
        1,
        "row 5 itself must still be present"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_early` FINAL WHERE `note` = 'post'"),
        1,
        "the change after the ADD must be present"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// The mirror restarts behind a same-transaction DROP + re-ADD, and a later transaction adds one
/// column and drops another before the mirror resumes. The re-copy reads the live column list,
/// and the later transaction's relation message is skipped as covered by the copy, so the
/// destination must already match the live catalog: the added column exists and holds its
/// copied values, and the dropped column is gone.
#[test]
fn test_live_pg_drop_readd_recopy_reconciles_columns_changed_after_it() {
    let dir = temp_dir("recopy_reconcile");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_drop_readd_recopy_reconciles_columns_changed_after_it: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE s_rec(id int PRIMARY KEY, status text, note text, gone text);
        INSERT INTO s_rec SELECT g, 'old', '', 'g' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_recopy_reconcile FOR TABLE s_rec;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_recopy_reconcile",
        "p_recopy_reconcile",
        "s_rec",
        Duration::from_millis(50),
    );
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    drop(db);

    pg.exec_sql(
        "BEGIN; \
         UPDATE s_rec SET status = 'x' WHERE id = 5; \
         ALTER TABLE s_rec DROP COLUMN status; \
         ALTER TABLE s_rec ADD COLUMN status text; \
         UPDATE s_rec SET note = 'post' WHERE id = 1; \
         COMMIT;",
    );
    pg.exec_sql(
        "BEGIN; \
         ALTER TABLE s_rec ADD COLUMN extra text; \
         UPDATE s_rec SET extra = 'e' WHERE id = 2; \
         ALTER TABLE s_rec DROP COLUMN gone; \
         COMMIT;",
    );
    pg.exec_sql("INSERT INTO s_rec (id, note, extra) VALUES (21, 'after', 'e21');");

    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_recopy_reconcile",
        "p_recopy_reconcile",
        "s_rec",
        Duration::from_millis(50),
    );
    wait_until(Duration::from_secs(30), "post-DDL commits applied", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `s_rec` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly while re-copying behind a DROP + ADD and later column changes"
    );
    let cols: Vec<String> = db
        .custom_tables()
        .describe_table("s_rec")
        .unwrap()
        .columns
        .iter()
        .map(|c| c.name.clone())
        .collect();
    assert!(
        cols.iter().any(|c| c == "extra"),
        "the column PostgreSQL added after the DROP + re-ADD must exist on the destination: {cols:?}"
    );
    assert!(
        !cols.iter().any(|c| c == "gone"),
        "the column PostgreSQL dropped after the DROP + re-ADD must be gone from the destination: {cols:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_rec` FINAL WHERE `extra` = 'e'"),
        1,
        "the copied value of the added column must be present"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_rec` FINAL WHERE `extra` = 'e21'"),
        1,
        "the row inserted after the column changes must carry the added column"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_rec` FINAL WHERE `status` = 'x'"),
        0,
        "a change made before the DROP must not bring 'x' back after the re-ADD"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// The mirror restarts behind a non-binary-coercible `ALTER COLUMN TYPE ... USING`, and a later
/// transaction adds one column and drops another before the mirror resumes. The re-copy introspects
/// inside its REPEATABLE READ snapshot, and the later transaction's relation message is skipped as
/// covered by the copy, so the destination schema, copied values, and checkpoint must already match
/// the snapshot layout.
#[test]
fn test_live_pg_retype_recopy_reconciles_columns_changed_after_it() {
    let dir = temp_dir("retype_recopy_reconcile");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!(
            "SKIPPING test_live_pg_retype_recopy_reconciles_columns_changed_after_it: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE o_rec(id int PRIMARY KEY, amount int, note text, gone text);
        INSERT INTO o_rec SELECT g, 10, '', 'g' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_retype_recopy_reconcile FOR TABLE o_rec;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_retype_recopy_reconcile",
        "p_retype_recopy_reconcile",
        "o_rec",
        Duration::from_millis(50),
    );
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    drop(db);

    pg.exec_sql(
        "BEGIN; \
         UPDATE o_rec SET amount = 77 WHERE id = 5; \
         ALTER TABLE o_rec ALTER COLUMN amount TYPE bigint USING amount::bigint * 100; \
         UPDATE o_rec SET note = 'post' WHERE id = 1; \
         COMMIT;",
    );
    pg.exec_sql(
        "BEGIN; \
         ALTER TABLE o_rec ADD COLUMN extra text; \
         UPDATE o_rec SET extra = 'e' WHERE id = 2; \
         ALTER TABLE o_rec DROP COLUMN gone; \
         COMMIT;",
    );
    pg.exec_sql("INSERT INTO o_rec (id, amount, note, extra) VALUES (21, 500, 'after', 'e21');");

    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_retype_recopy_reconcile",
        "p_retype_recopy_reconcile",
        "o_rec",
        Duration::from_millis(50),
    );
    wait_until(Duration::from_secs(30), "post-DDL commits applied", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `o_rec` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly while re-copying behind a retype and later column changes"
    );
    let cols: Vec<String> = db
        .custom_tables()
        .describe_table("o_rec")
        .unwrap()
        .columns
        .iter()
        .map(|c| c.name.clone())
        .collect();
    assert!(
        cols.iter().any(|c| c == "extra"),
        "the column PostgreSQL added after the retype must exist on the destination: {cols:?}"
    );
    assert!(
        !cols.iter().any(|c| c == "gone"),
        "the column PostgreSQL dropped after the retype must be gone from the destination: {cols:?}"
    );
    assert_eq!(
        query_i64(&db, "SELECT amount FROM `o_rec` FINAL WHERE `id` = 5"),
        7700,
        "the retyped column value must reflect the USING expression"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `o_rec` FINAL WHERE `extra` = 'e'"),
        1,
        "the copied value of the added column must be present"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `o_rec` FINAL WHERE `extra` = 'e21'"),
        1,
        "the row inserted after the column changes must carry the added column"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// A same-transaction DROP + re-ADD on one source of a destination shared through
/// `table_route_overrides` cannot be re-copied without wiping the sibling source's rows: the
/// mirror stops with an error naming the column and the shared destination, applies nothing of
/// that transaction, and leaves the sibling's rows in place.
#[test]
fn test_live_pg_drop_readd_on_shared_destination_fails_closed() {
    let dir = temp_dir("shared_b2b");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_drop_readd_on_shared_destination_fails_closed: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE ev_a(id int PRIMARY KEY, status text, note text);
        CREATE TABLE ev_b(id int PRIMARY KEY, status text, note text);
        INSERT INTO ev_a SELECT g, 'a', '' FROM generate_series(1, 10) g;
        INSERT INTO ev_b SELECT g, 'b', '' FROM generate_series(11, 20) g;
        CREATE PUBLICATION p_shared_b2b FOR TABLE ev_a, ev_b;
        "#,
    );
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_shared_b2b",
        "p_shared_b2b",
        dir.join("slot_shared_b2b.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.ev_a".into(), "public.ev_b".into()];
    cfg.table_route_overrides
        .insert("public.ev_a".into(), "ev_shared".into());
    cfg.table_route_overrides
        .insert("public.ev_b".into(), "ev_shared".into());
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.flush_max_rows = 1_000_000;
    cfg.status_interval = Duration::from_millis(250);
    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let runner_bg = Arc::clone(&runner);
    let shutdown_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || runner_bg.run_until_shutdown(shutdown_bg));
    wait_until(Duration::from_secs(20), "initial snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });
    pg.exec_sql("UPDATE ev_a SET note = 'prime' WHERE id = 1;");
    wait_until(Duration::from_secs(30), "prime row replicated", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `ev_shared` FINAL WHERE `note` = 'prime'") == 1
    });
    assert!(!handle.is_finished(), "mirror stopped while priming ev_a");

    pg.exec_sql(
        "BEGIN; \
         UPDATE ev_a SET status = 'x' WHERE id = 5; \
         ALTER TABLE ev_a DROP COLUMN status; \
         ALTER TABLE ev_a ADD COLUMN status text; \
         UPDATE ev_a SET note = 'post' WHERE id = 2; \
         COMMIT;",
    );
    wait_until(Duration::from_secs(30), "mirror stops on the shared destination", || {
        handle.is_finished()
    });
    shutdown.store(true, Ordering::Release);
    let err = handle
        .join()
        .unwrap()
        .expect_err("a DROP + re-ADD on a shared destination must stop the mirror");
    let msg = err.to_string();
    assert!(
        msg.contains("public.ev_a.status")
            && msg.contains("shared destination")
            && msg.contains("ev_shared"),
        "the error must name the column and the shared destination: {msg}"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `ev_shared` FINAL WHERE `status` = 'b'"),
        10,
        "the sibling source's rows must not be truncated"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `ev_shared` FINAL WHERE `status` = 'x'"),
        0,
        "nothing of the refused transaction may be applied"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// `DROP COLUMN`, a change, then `ADD COLUMN` of the same name inside ONE transaction,
/// with a change before the DROP and one after the ADD. The DROP Relation drops the target column
/// and the re-ADD Relation re-adds the retired name empty; the value buffered before the DROP must
/// not reach the re-added column at commit.
#[test]
fn test_live_pg_same_tx_change_before_drop_change_readd() {
    let dir = temp_dir("same_tx_drop_mid_readd");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!(
            "SKIPPING test_live_pg_same_tx_change_before_drop_change_readd: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE s_tx_mid(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_tx_mid SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_tdb_f FOR TABLE s_tx_mid;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_tdb_f",
        "p_tdb_f",
        "s_tx_mid",
        Duration::from_millis(50),
    );

    pg.exec_sql(
        "BEGIN; \
         UPDATE s_tx_mid SET status = 'y' WHERE id = 6; \
         ALTER TABLE s_tx_mid DROP COLUMN status; \
         UPDATE s_tx_mid SET note = 'mid' WHERE id = 2; \
         ALTER TABLE s_tx_mid ADD COLUMN status text; \
         UPDATE s_tx_mid SET status = 'fresh' WHERE id = 3; \
         COMMIT;",
    );
    pg.exec_sql("INSERT INTO s_tx_mid (id, note) VALUES (21, 'after');");
    wait_until(Duration::from_secs(30), "post-DDL commit applied", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `s_tx_mid` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly during same-transaction DROP, change, ADD"
    );
    assert_eq!(
        pg.exec_sql("SELECT count(*) FROM s_tx_mid WHERE status IS NOT NULL").trim(),
        "1",
        "PostgreSQL itself has a status only on row 3"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_mid` FINAL WHERE `status` = 'y'"),
        0,
        "a change buffered before the DROP must not bring 'y' back after the re-ADD"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_mid` FINAL WHERE `status` = 'old'"),
        0,
        "the re-added column must not resurrect 'old'"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_mid` FINAL WHERE `status` = 'fresh'"),
        1,
        "the change after the ADD must be present"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_mid` FINAL WHERE `note` = 'mid'"),
        1,
        "the change between the DROP and the ADD must be present"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_tx_mid` FINAL WHERE `id` = 6"),
        1,
        "row 6 itself must still be present"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_retype_using_and_drop_readd_buffered_batch_race() {
    let dir = temp_dir("buffered_batch_race");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!("SKIPPING buffered_batch_race: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE o_race(id int PRIMARY KEY, amount int, note text);
        INSERT INTO o_race SELECT g, 10, '' FROM generate_series(1, 20) g;
        CREATE TABLE s_race(id int PRIMARY KEY, status text);
        INSERT INTO s_race SELECT g, 'old' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_ddl_race FOR TABLE o_race, s_race;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_ddl_race",
        "p_ddl_race",
        dir.join("slot_ddl_race.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.o_race".into(), "public.s_race".into()];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    // Large 60s flush interval forces pre-DDL UPDATEs into pending_batches when Relation arrives!
    cfg.flush_interval = Duration::from_secs(60);
    cfg.status_interval = Duration::from_millis(250);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    wait_until(Duration::from_secs(20), "race snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // Execute pre-DDL UPDATEs first and wait briefly so they are decoded into `pending_batches`
    // (still unflushed inside the 60s flush window!) BEFORE the ALTER TABLE DDLs execute in PG!
    pg.exec_sql("UPDATE o_race SET amount = 777 WHERE id = 5;");
    pg.exec_sql("UPDATE s_race SET status = 'pre_drop' WHERE id = 2;");
    thread::sleep(Duration::from_millis(300));
    pg.exec_sql("ALTER TABLE o_race ALTER COLUMN amount TYPE bigint USING amount::bigint * 100;");
    pg.exec_sql("UPDATE o_race SET note = 'post' WHERE id = 1;");
    pg.exec_sql("ALTER TABLE s_race DROP COLUMN status;");
    pg.exec_sql("ALTER TABLE s_race ADD COLUMN status text;");
    pg.exec_sql("UPDATE s_race SET status = 'after' WHERE id = 1;");
    wait_until(Duration::from_secs(15), "schema evolutions applied", || {
        metrics.schema_evolutions_total.load(Ordering::Acquire) >= 2
    });
    thread::sleep(Duration::from_millis(300));
    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();

    assert_eq!(
        query_i64(&db, "SELECT amount FROM `o_race` FINAL WHERE id = 5"),
        77700,
        "pre-DDL buffered UPDATE must not overwrite post-USING value on id=5"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_race` FINAL WHERE status = 'pre_drop'"),
        0,
        "pre-DROP buffered UPDATE must not resurrect value after DROP+re-ADD"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_race` FINAL WHERE id = 1 AND status = 'after'"),
        1,
        "post-ADD UPDATE must land cleanly"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Same-transaction `DROP COLUMN` + `ADD COLUMN` under the same name with a different destination
/// type (e.g. `text` -> `int`): the re-copy drops and re-adds the column with its live type
/// because `pg_attribute.attnum` changed, instead of failing the in-place type-equality check.
#[test]
fn test_live_pg_same_tx_drop_readd_different_type() {
    let dir = temp_dir("same_tx_drop_readd_diff_type");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!("SKIPPING test_live_pg_same_tx_drop_readd_different_type: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };
    pg.exec_sql(
        r#"
        CREATE TABLE s_readd_int(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_readd_int SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_readd_int FOR TABLE s_readd_int;
        "#,
    );
    let (db, shutdown, handle) = start_retype_mirror(
        &pg,
        &dir,
        "slot_readd_int",
        "p_readd_int",
        "s_readd_int",
        Duration::from_millis(50),
    );

    pg.exec_sql(
        "BEGIN; \
         UPDATE s_readd_int SET status = 'x' WHERE id = 5; \
         ALTER TABLE s_readd_int DROP COLUMN status; \
         ALTER TABLE s_readd_int ADD COLUMN status int; \
         UPDATE s_readd_int SET status = 42, note = 'post' WHERE id = 1; \
         COMMIT;",
    );
    pg.exec_sql("INSERT INTO s_readd_int (id, status, note) VALUES (21, 99, 'after');");

    wait_until(Duration::from_secs(30), "post-DDL insert applied", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `s_readd_int` FINAL WHERE `id` = 21") == 1
    });
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly on same-transaction DROP text + ADD int"
    );
    assert_eq!(
        query_i64(&db, "SELECT `status` FROM `s_readd_int` FINAL WHERE `id` = 1"),
        42,
        "re-added int column must hold copied value 42 on row 1"
    );
    assert_eq!(
        query_i64(&db, "SELECT `status` FROM `s_readd_int` FINAL WHERE `id` = 21"),
        99,
        "post-DDL insert must carry the new int column value"
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `s_readd_int` FINAL WHERE `id` = 5 AND `status` IS NULL"
        ),
        1,
        "pre-DROP update on row 5 must not populate the re-added int column"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// With `--pgoutput-streaming` and `--pgoutput-two-phase` enabled (and `logical_decoding_work_mem`
/// set to 64kB so large transactions stream while in progress), uncommitted DDL is deferred until
/// `StreamCommit` / `CommitPrepared`, when PostgreSQL catalogs reflect the committed transaction:
///   1. Streamed same-tx UPDATE + DROP + ADD (same type) never leaks pre-DROP values.
///   2. Streamed same-tx DROP (text) + ADD (int) re-copies cleanly with the new Int64 column.
///   3. Prepared (2PC) same-tx UPDATE + DROP + ADD (same type) reconciles on `COMMIT PREPARED`.
///   4. Prepared (2PC) same-tx UPDATE + `ALTER COLUMN TYPE ... USING` reconciles on `COMMIT PREPARED`
///      without deadlocking against the prepared transaction's `ACCESS EXCLUSIVE` lock.
///   5. Prepared (2PC) `ADD COLUMN` followed by `ROLLBACK PREPARED` never mutates the destination.
#[test]
fn test_live_pg_streaming_and_two_phase_drop_readd_and_retype() {
    let dir = temp_dir("stream_2pc_ddl");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!(
            "SKIPPING test_live_pg_streaming_and_two_phase_drop_readd_and_retype: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE s_str(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_str SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE TABLE s_str_int(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_str_int SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE TABLE s_2pc(id int PRIMARY KEY, status text, note text);
        INSERT INTO s_2pc SELECT g, 'old', '' FROM generate_series(1, 20) g;
        CREATE TABLE o_2pc(id int PRIMARY KEY, amount int, note text);
        INSERT INTO o_2pc SELECT g, 10, '' FROM generate_series(1, 20) g;
        CREATE TABLE filler_stream(id int PRIMARY KEY, pad text);
        CREATE PUBLICATION p_s2pc_ddl FOR TABLE s_str, s_str_int, s_2pc, o_2pc, filler_stream;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_s2pc_ddl",
        "p_s2pc_ddl",
        dir.join("slot_s2pc_ddl.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec![
        "public.s_str".into(),
        "public.s_str_int".into(),
        "public.s_2pc".into(),
        "public.o_2pc".into(),
        "public.filler_stream".into(),
    ];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.pgoutput_proto_version = pg.pgoutput_proto_version();
    cfg.pgoutput_streaming = true;
    cfg.pgoutput_two_phase = true;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(250);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let shutdown = Arc::new(AtomicBool::new(false));
    let r_bg = Arc::clone(&runner);
    let s_bg = Arc::clone(&shutdown);
    let handle = thread::spawn(move || r_bg.run_until_shutdown(s_bg));

    wait_until(Duration::from_secs(20), "initial snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });
    pg.exec_sql(
        "UPDATE s_str SET note = 'prime' WHERE id = 20; \
         UPDATE s_str_int SET note = 'prime' WHERE id = 20; \
         UPDATE s_2pc SET note = 'prime' WHERE id = 20; \
         UPDATE o_2pc SET note = 'prime' WHERE id = 20;",
    );
    wait_until(Duration::from_secs(20), "prime rows replicated", || {
        handle.is_finished()
            || query_i64(&db, "SELECT COUNT(*) FROM `o_2pc` FINAL WHERE `note` = 'prime'") == 1
    });
    assert!(!handle.is_finished(), "mirror stopped during priming");

    // 1. Streamed tx (>64kB) with pre-DROP UPDATE + DROP + ADD (same type) + post-ADD UPDATE.
    pg.exec_sql(
        "BEGIN; \
         UPDATE s_str SET status = 'x' WHERE id = 5; \
         INSERT INTO filler_stream SELECT g, repeat('a', 512) FROM generate_series(1, 300) g; \
         ALTER TABLE s_str DROP COLUMN status; \
         ALTER TABLE s_str ADD COLUMN status text; \
         UPDATE s_str SET note = 'post' WHERE id = 1; \
         COMMIT;",
    );

    // 2. Streamed tx (>64kB) with DROP text + ADD int.
    pg.exec_sql(
        "BEGIN; \
         UPDATE s_str_int SET status = 'x' WHERE id = 5; \
         INSERT INTO filler_stream SELECT g, repeat('b', 512) FROM generate_series(301, 600) g; \
         ALTER TABLE s_str_int DROP COLUMN status; \
         ALTER TABLE s_str_int ADD COLUMN status int; \
         UPDATE s_str_int SET status = 42, note = 'post' WHERE id = 1; \
         COMMIT;",
    );

    // 3. 2PC tx: pre-DROP UPDATE + DROP + ADD (same type) + post-ADD UPDATE.
    pg.exec_sql(
        "BEGIN; \
         UPDATE s_2pc SET status = 'x' WHERE id = 5; \
         ALTER TABLE s_2pc DROP COLUMN status; \
         ALTER TABLE s_2pc ADD COLUMN status text; \
         UPDATE s_2pc SET note = 'post' WHERE id = 1; \
         PREPARE TRANSACTION 'gid_s2pc_b2b';",
    );
    let wait_diag = || {
        format!(
            "streamed_tx_committed_total={}, two_phase_prepared_total={}, two_phase_committed_total={}, handle_finished={}",
            metrics.streamed_tx_committed_total.load(Ordering::Acquire),
            metrics.two_phase_prepared_total.load(Ordering::Acquire),
            metrics.two_phase_committed_total.load(Ordering::Acquire),
            handle.is_finished(),
        )
    };
    wait_until_with_diag(
        Duration::from_secs(90),
        "2PC gid_s2pc_b2b prepared",
        || handle.is_finished() || metrics.two_phase_prepared_total.load(Ordering::Acquire) >= 1,
        wait_diag,
    );
    pg.exec_sql("COMMIT PREPARED 'gid_s2pc_b2b';");

    // 4. 2PC tx: pre-ALTER UPDATE + ALTER COLUMN TYPE ... USING + post-ALTER UPDATE.
    pg.exec_sql(
        "BEGIN; \
         UPDATE o_2pc SET amount = 77 WHERE id = 5; \
         ALTER TABLE o_2pc ALTER COLUMN amount TYPE bigint USING amount::bigint * 100; \
         UPDATE o_2pc SET note = 'post' WHERE id = 1; \
         PREPARE TRANSACTION 'gid_o2pc_retype';",
    );
    wait_until_with_diag(
        Duration::from_secs(90),
        "2PC gid_o2pc_retype prepared",
        || handle.is_finished() || metrics.two_phase_prepared_total.load(Ordering::Acquire) >= 2,
        wait_diag,
    );
    pg.exec_sql("COMMIT PREPARED 'gid_o2pc_retype';");
    // Let `gid_o2pc_retype`'s CommitPrepared re-snapshot of `o_2pc` complete before step 5
    // takes an ACCESS EXCLUSIVE lock on the same table (`o_2pc`) inside a prepared 2PC tx
    // and waits for the mirror to advance past step 4 to step 5.
    wait_until_with_diag(
        Duration::from_secs(90),
        "2PC gid_o2pc_retype committed",
        || handle.is_finished() || metrics.two_phase_committed_total.load(Ordering::Acquire) >= 2,
        wait_diag,
    );

    // 5. 2PC tx with ADD COLUMN followed by ROLLBACK PREPARED must not mutate destination.
    pg.exec_sql(
        "BEGIN; \
         ALTER TABLE o_2pc ADD COLUMN rolled_back_col text; \
         UPDATE o_2pc SET rolled_back_col = 'nope' WHERE id = 2; \
         PREPARE TRANSACTION 'gid_o2pc_abort';",
    );
    wait_until_with_diag(
        Duration::from_secs(90),
        "2PC gid_o2pc_abort prepared",
        || handle.is_finished() || metrics.two_phase_prepared_total.load(Ordering::Acquire) >= 3,
        wait_diag,
    );
    pg.exec_sql("ROLLBACK PREPARED 'gid_o2pc_abort';");

    pg.exec_sql("INSERT INTO o_2pc (id, amount, note) VALUES (21, 900, 'sentinel');");
    wait_until_with_diag(
        Duration::from_secs(90),
        "all streaming and 2PC tx applied",
        || {
            handle.is_finished()
                || query_i64(&db, "SELECT COUNT(*) FROM `o_2pc` FINAL WHERE `id` = 21") == 1
        },
        wait_diag,
    );
    assert!(
        !handle.is_finished(),
        "mirror stopped unexpectedly during streaming/2PC DDL transactions"
    );
    assert!(
        metrics.streamed_tx_committed_total.load(Ordering::Acquire) >= 2,
        "expected >= 2 streamed transactions to commit, saw {}",
        metrics.streamed_tx_committed_total.load(Ordering::Acquire)
    );
    assert!(
        metrics.two_phase_committed_total.load(Ordering::Acquire) >= 2,
        "expected >= 2 two-phase transactions to commit, saw {}",
        metrics.two_phase_committed_total.load(Ordering::Acquire)
    );

    // Leg 1 assertions (streamed DROP+ADD same type)
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_str` FINAL WHERE `status` = 'x'"),
        0,
        "streamed pre-DROP update must not survive StreamCommit"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_str` FINAL WHERE `status` = 'old'"),
        0
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_str` FINAL WHERE `note` = 'post'"),
        1
    );

    // Leg 2 assertions (streamed DROP text + ADD int)
    assert_eq!(
        query_i64(&db, "SELECT `status` FROM `s_str_int` FINAL WHERE `id` = 1"),
        42
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `s_str_int` FINAL WHERE `id` = 5 AND `status` IS NULL"
        ),
        1
    );

    // Leg 3 assertions (2PC DROP+ADD same type)
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_2pc` FINAL WHERE `status` = 'x'"),
        0,
        "2PC pre-DROP update must not survive CommitPrepared"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_2pc` FINAL WHERE `status` = 'old'"),
        0
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `s_2pc` FINAL WHERE `note` = 'post'"),
        1
    );

    // Leg 4 assertions (2PC ALTER COLUMN TYPE ... USING)
    assert_eq!(
        query_i64(&db, "SELECT `amount` FROM `o_2pc` FINAL WHERE `id` = 5"),
        7700
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `o_2pc` FINAL WHERE `amount` = 1000"),
        19
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `o_2pc` FINAL WHERE `note` = 'post'"),
        1
    );

    // Leg 5 assertions (rolled-back 2PC ADD COLUMN)
    let o_2pc_cols: Vec<String> = db
        .custom_tables()
        .describe_table("o_2pc")
        .unwrap()
        .columns
        .iter()
        .map(|c| c.name.clone())
        .collect();
    assert!(
        !o_2pc_cols.iter().any(|c| c == "rolled_back_col"),
        "rolled-back 2PC ADD COLUMN must not exist on destination: {o_2pc_cols:?}"
    );

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// Live-PostgreSQL regression test: when the mirror lags behind a later `RENAME COLUMN` or
/// `DROP COLUMN` and replays a spilled streamed transaction (`T1`, DML only) followed by an
/// intervening pre-DDL transaction (`Tx`) and then the DDL transaction (`T2`), `StreamCommit`
/// must not apply `T2`'s RENAME/DROP early from live `pg_attribute`.
#[test]
fn test_live_pg_stream_commit_with_ahead_rename_and_drop_after_lag() {
    let dir = temp_dir("stream_ahead_ddl");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if require_live_pg() {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!(
            "SKIPPING test_live_pg_stream_commit_with_ahead_rename_and_drop_after_lag: local postgres unavailable"
        );
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE t_ren_lag(id int PRIMARY KEY, y text, note text);
        INSERT INTO t_ren_lag VALUES (1, 'init1', ''), (2, 'init2', ''), (3, 'init3', '');
        CREATE TABLE t_drop_lag(id int PRIMARY KEY, y text, note text);
        INSERT INTO t_drop_lag VALUES (1, 'init1', ''), (2, 'init2', ''), (3, 'init3', '');
        CREATE TABLE filler_lag(id int PRIMARY KEY, pad text);
        CREATE PUBLICATION p_ahead_lag FOR TABLE t_ren_lag, t_drop_lag, filler_lag;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_ahead_lag.pgcd");

    let make_cfg = |spill_thresh: Option<usize>| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_ahead_lag",
            "p_ahead_lag",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec![
            "public.t_ren_lag".into(),
            "public.t_drop_lag".into(),
            "public.filler_lag".into(),
        ];
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.pgoutput_proto_version = pg.pgoutput_proto_version();
        cfg.pgoutput_streaming = true;
        cfg.tx_spill_threshold_bytes = spill_thresh;
        cfg.flush_interval = Duration::from_millis(50);
        cfg.status_interval = Duration::from_millis(250);
        cfg
    };

    // Session 1: complete initial snapshot, then stop the mirror so PG moves ahead while lagging.
    let runner1 = Arc::new(PgMirrorRunner::new(make_cfg(None), sink.clone()).unwrap());
    let m1 = runner1.metrics();
    let s1 = Arc::new(AtomicBool::new(false));
    let r1_bg = Arc::clone(&runner1);
    let s1_bg = Arc::clone(&s1);
    let h1 = thread::spawn(move || r1_bg.run_until_shutdown(s1_bg));
    wait_until(Duration::from_secs(20), "session 1 snapshot complete", || {
        m1.snapshot_complete.load(Ordering::Acquire)
    });
    s1.store(true, Ordering::Release);
    h1.join().unwrap().unwrap();

    // While the mirror is stopped, commit:
    //   T1 (streamed >64kB, DML only on t_ren_lag and t_drop_lag)
    //   Tx (regular pre-DDL UPDATE on t_ren_lag.y and t_drop_lag.y)
    //   T2 (RENAME y -> z on t_ren_lag and DROP COLUMN y on t_drop_lag + post-DDL UPDATEs)
    pg.exec_sql(
        "BEGIN; \
         UPDATE t_ren_lag SET y = 'from_t1', note = 'n1' WHERE id = 1; \
         UPDATE t_drop_lag SET y = 'stale_t1', note = 'n1' WHERE id = 1; \
         INSERT INTO filler_lag SELECT g, repeat('x', 512) FROM generate_series(1, 300) g; \
         COMMIT;",
    );
    pg.exec_sql(
        "BEGIN; \
         UPDATE t_ren_lag SET y = 'from_tx', note = 'n2' WHERE id = 2; \
         UPDATE t_drop_lag SET y = 'stale_tx', note = 'n2' WHERE id = 2; \
         COMMIT;",
    );
    pg.exec_sql(
        "BEGIN; \
         ALTER TABLE t_ren_lag RENAME COLUMN y TO z; \
         UPDATE t_ren_lag SET z = 'from_t2', note = 'n3' WHERE id = 3; \
         ALTER TABLE t_drop_lag DROP COLUMN y; \
         UPDATE t_drop_lag SET note = 'n3' WHERE id = 3; \
         COMMIT;",
    );

    // Session 2: restart with spill enabled (1-byte threshold so T1 spills to disk) while live
    // pg_attribute already shows t_ren_lag.z and t_drop_lag without y.
    let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(Some(1)), sink).unwrap());
    let m2 = runner2.metrics();
    let s2 = Arc::new(AtomicBool::new(false));
    let r2_bg = Arc::clone(&runner2);
    let s2_bg = Arc::clone(&s2);
    let h2 = thread::spawn(move || r2_bg.run_until_shutdown(s2_bg));

    wait_until(Duration::from_secs(30), "lagged streaming + DDL caught up", || {
        h2.is_finished()
            || (query_i64(
                &db,
                "SELECT COUNT(*) FROM `t_ren_lag` FINAL WHERE `id` = 3 AND `note` = 'n3'",
            ) == 1
                && query_i64(
                    &db,
                    "SELECT COUNT(*) FROM `t_drop_lag` FINAL WHERE `id` = 3 AND `note` = 'n3'",
                ) == 1)
    });
    assert!(
        !h2.is_finished(),
        "mirror stopped unexpectedly while replaying spilled T1 ahead of later RENAME/DROP"
    );
    assert!(
        m2.streamed_tx_committed_total.load(Ordering::Acquire) >= 1,
        "expected >= 1 streamed tx committed"
    );
    assert!(
        m2.tx_spills_total.load(Ordering::Acquire) >= 1,
        "expected spilled T1"
    );

    for (id, expected) in [(1, "from_t1"), (2, "from_tx"), (3, "from_t2")] {
        let res = db
            .query(&format!(
                "SELECT `z` FROM `t_ren_lag` FINAL WHERE `id` = {id}"
            ))
            .unwrap();
        assert_eq!(
            res.rows[0][0].as_str(),
            Some(expected),
            "t_ren_lag id={id} must preserve value under renamed column z"
        );
    }

    // Re-add `y` on t_drop_lag in PostgreSQL and update row 3; rows 1 and 2 must remain NULL
    // (proving pre-DROP T1 and Tx did not leak undeclared `y` keys).
    pg.exec_sql(
        "ALTER TABLE t_drop_lag ADD COLUMN y text; \
         UPDATE t_drop_lag SET y = 'fresh' WHERE id = 3;",
    );
    wait_until(Duration::from_secs(20), "re-added y replicated", || {
        h2.is_finished()
            || db
                .query("SELECT `y` FROM `t_drop_lag` FINAL WHERE `id` = 3")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_str()).map(|s| s == "fresh"))
                .unwrap_or(false)
    });
    assert!(!h2.is_finished(), "mirror stopped after re-add of dropped column");
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `t_drop_lag` FINAL WHERE `id` IN (1, 2) AND `y` IS NULL"
        ),
        2,
        "pre-DROP T1 and Tx values must not resurrect after re-add"
    );

    s2.store(true, Ordering::Release);
    h2.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
