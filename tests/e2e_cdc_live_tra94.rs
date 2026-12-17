//! Live-PostgreSQL regression tests for TRA-94:
//! RENAME COLUMN detection via `pg_attribute.attnum` (propagated via `ALTER TABLE RENAME COLUMN`,
//! preserving data on both TOAST and plain columns with and without restart) + fail-closed NULL
//! prior value check on `'u'` unchanged-TOAST hydration.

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
    LocalTrajectDbSink, PgCdcCompatColumns, PgMirrorCheckpoint, PgMirrorConfig, PgMirrorRunner,
    PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra94_{label}_{}_{}_{}",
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
    std::env::var("TDB_REQUIRE_LIVE_PG")
        .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false)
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
        let password = "pg_tra94_pw_42".to_string();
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

fn query_i64(db: &TrajectDb, sql: &str) -> i64 {
    db.query(sql)
        .unwrap()
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_i64())
        .unwrap_or(-1)
}

fn run_rename_scenario(with_restart: bool) {
    let label = if with_restart { "restart" } else { "hot_cache" };
    let dir = temp_dir(label);
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if std::env::var("TDB_REQUIRE_LIVE_PG").as_deref() == Ok("1") {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!("SKIPPING tra94 ({label}): local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE r_toast(id int PRIMARY KEY, a text, n int);
        ALTER TABLE r_toast ALTER COLUMN a SET STORAGE EXTERNAL;
        INSERT INTO r_toast SELECT g, repeat('q', 5000), 0 FROM generate_series(1, 50) g;
        CREATE TABLE r_plain(id int PRIMARY KEY, a int, n int);
        INSERT INTO r_plain SELECT g, g * 10, 0 FROM generate_series(1, 50) g;
        CREATE PUBLICATION p_tra94 FOR TABLE r_toast, r_plain;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_tra94.pgcd");

    let make_cfg = || {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_tra94",
            "p_tra94",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec!["public.r_toast".into(), "public.r_plain".into()];
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.flush_interval = Duration::from_millis(50);
        cfg.status_interval = Duration::from_millis(250);
        cfg
    };

    let runner1 = Arc::new(PgMirrorRunner::new(make_cfg(), sink.clone()).unwrap());
    let metrics1 = runner1.metrics();
    let shutdown1 = Arc::new(AtomicBool::new(false));
    let r1 = Arc::clone(&runner1);
    let s1 = Arc::clone(&shutdown1);
    let h1 = thread::spawn(move || r1.run_until_shutdown(s1));

    wait_until(Duration::from_secs(20), "initial snapshot complete", || {
        metrics1.snapshot_complete.load(Ordering::Acquire)
    });

    // Warm ToastRowCache for id=1..=10 before rename in the hot-cache variant!
    if !with_restart {
        pg.exec_sql("UPDATE r_toast SET a = repeat('q', 5000) WHERE id <= 10;");
        let tx0 = metrics1.tx_committed_total.load(Ordering::Acquire);
        pg.exec_sql("UPDATE r_plain SET n = 0 WHERE id = 1;");
        wait_until(Duration::from_secs(10), "warm cache", || {
            metrics1.tx_committed_total.load(Ordering::Acquire) > tx0
        });
    }

    let (shutdown_active, handle_active, _runner_keep) = if with_restart {
        shutdown1.store(true, Ordering::Release);
        h1.join().unwrap().unwrap();
        let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(), sink).unwrap());
        let metrics2 = runner2.metrics();
        let shutdown2 = Arc::new(AtomicBool::new(false));
        let r2 = Arc::clone(&runner2);
        let s2 = Arc::clone(&shutdown2);
        let h2 = thread::spawn(move || r2.run_until_shutdown(s2));
        wait_until(Duration::from_secs(15), "restarted mirror ready", || {
            metrics2.ready.load(Ordering::Acquire)
        });
        (shutdown2, h2, runner2)
    } else {
        (shutdown1, h1, runner1)
    };

    pg.exec_sql(
        r#"
        ALTER TABLE r_toast RENAME COLUMN a TO b;
        UPDATE r_toast SET n = 1 WHERE id <= 10;
        ALTER TABLE r_plain RENAME COLUMN a TO b;
        UPDATE r_plain SET n = 1 WHERE id <= 10;
        "#,
    );

    wait_until(Duration::from_secs(20), "post-rename updates mirrored", || {
        if handle_active.is_finished() {
            return true;
        }
        db.query("SELECT COUNT(*) FROM `r_toast` FINAL WHERE `n` = 1")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(10)
            && db
                .query("SELECT COUNT(*) FROM `r_plain` FINAL WHERE `n` = 1")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
                == Some(10)
    });

    assert!(
        !handle_active.is_finished(),
        "mirror stopped unexpectedly during RENAME COLUMN ({label})"
    );

    // Zero NULLs in renamed column `b` on both tables!
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `r_toast` FINAL WHERE `b` IS NULL"),
        0,
        "r_toast.b must have 0 NULLs after RENAME COLUMN ({label})"
    );
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `r_plain` FINAL WHERE `b` IS NULL"),
        0,
        "r_plain.b must have 0 NULLs after RENAME COLUMN ({label})"
    );

    // Verify exact values for every row
    let expected_toast = "q".repeat(5000);
    let toast_rows = db
        .query("SELECT `id`, `b`, `n` FROM `r_toast` FINAL")
        .unwrap();
    assert_eq!(toast_rows.rows.len(), 50);
    for row in &toast_rows.rows {
        assert_eq!(row[1].as_str(), Some(expected_toast.as_str()));
    }

    let plain_rows = db
        .query("SELECT `id`, `b`, `n` FROM `r_plain` FINAL")
        .unwrap();
    assert_eq!(plain_rows.rows.len(), 50);
    for row in &plain_rows.rows {
        let id = row[0].as_i64().unwrap();
        let b = row[1].as_i64().unwrap();
        assert_eq!(b, id * 10, "r_plain.b mismatch for id={id}");
    }

    shutdown_active.store(true, Ordering::Release);
    handle_active.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tra94_live_pg_rename_column_toast_and_plain_with_and_without_restart() {
    run_rename_scenario(false);
    run_rename_scenario(true);
}

fn make_mirror_cfg(
    pg: &LivePostgresGuard,
    slot: &str,
    publication: &str,
    ck_path: &Path,
    tables: &[&str],
    flush_interval: Duration,
) -> PgMirrorConfig {
    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        slot,
        publication,
        ck_path,
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = tables.iter().map(|t| t.to_string()).collect();
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_interval = flush_interval;
    cfg.status_interval = Duration::from_millis(250);
    cfg
}

/// TRA-94 follow-up: rows decoded under the pre-rename Relation must never reach the target after
/// the rename with the old column name. Covers (1) a committed-but-unflushed batch that is still
/// pending when the post-rename Relation arrives, and (2) DML before and after the ALTER inside one
/// transaction (buffered in-RAM ops plus an unchanged-TOAST `'u'` hydration from the same tx).
/// The mirror is stopped while PostgreSQL runs the SQL so the restart decodes every transaction
/// back to back, with a 2 s flush interval that keeps the first batch pending at the rename.
#[test]
fn test_tra94_live_pg_rename_with_pending_batch_and_same_tx_dml() {
    let dir = temp_dir("pending_same_tx");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING tra94 (pending_same_tx): local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE rp_pend(id int PRIMARY KEY, a int, n int);
        INSERT INTO rp_pend SELECT g, g * 10, 0 FROM generate_series(1, 50) g;
        CREATE TABLE rp_same(id int PRIMARY KEY, a text, n int);
        ALTER TABLE rp_same ALTER COLUMN a SET STORAGE EXTERNAL;
        INSERT INTO rp_same SELECT g, repeat('s', 5000), 0 FROM generate_series(1, 50) g;
        CREATE PUBLICATION p_tra94_pend FOR TABLE rp_pend, rp_same;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_tra94_pend.pgcd");
    let tables = ["public.rp_pend", "public.rp_same"];

    // Session 1: initial snapshot, then stop.
    {
        let runner = Arc::new(
            PgMirrorRunner::new(
                make_mirror_cfg(
                    &pg,
                    "slot_tra94_pend",
                    "p_tra94_pend",
                    &ck_path,
                    &tables,
                    Duration::from_millis(50),
                ),
                sink.clone(),
            )
            .unwrap(),
        );
        let metrics = runner.metrics();
        let sd = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&runner);
        let s = Arc::clone(&sd);
        let h = thread::spawn(move || r.run_until_shutdown(s));
        wait_until(Duration::from_secs(20), "initial snapshot complete", || {
            metrics.snapshot_complete.load(Ordering::Acquire)
        });
        sd.store(true, Ordering::Release);
        h.join().unwrap().unwrap();
    }

    // While the mirror is down: a pre-rename committed batch, the rename, and a post-rename tx
    // on rp_pend; DML + ALTER + DML in ONE transaction on rp_same.
    pg.exec_sql("UPDATE rp_pend SET a = a + 1 WHERE id <= 5;");
    pg.exec_sql("ALTER TABLE rp_pend RENAME COLUMN a TO b;");
    pg.exec_sql("UPDATE rp_pend SET n = 1 WHERE id > 40;");
    pg.exec_sql(
        "BEGIN; \
         UPDATE rp_same SET n = 2 WHERE id <= 5; \
         ALTER TABLE rp_same RENAME COLUMN a TO b; \
         UPDATE rp_same SET n = 3 WHERE id <= 5; \
         UPDATE rp_same SET n = 4 WHERE id > 45; \
         COMMIT;",
    );

    // Session 2: decodes the backlog back to back.
    let runner = Arc::new(
        PgMirrorRunner::new(
            make_mirror_cfg(
                &pg,
                "slot_tra94_pend",
                "p_tra94_pend",
                &ck_path,
                &tables,
                Duration::from_secs(2),
            ),
            sink,
        )
        .unwrap(),
    );
    let sd = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&runner);
    let s = Arc::clone(&sd);
    let h = thread::spawn(move || r.run_until_shutdown(s));
    // A trailing transaction after the flush interval forces the final commit-time flush.
    thread::sleep(Duration::from_millis(2500));
    pg.exec_sql("UPDATE rp_pend SET n = n WHERE id = 50;");

    wait_until(Duration::from_secs(40), "post-rename changes mirrored", || {
        if h.is_finished() {
            return true;
        }
        let pend_ok = db
            .query("SELECT COUNT(*) FROM `rp_pend` FINAL WHERE `n` = 1")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(10);
        let same_ok = db
            .query("SELECT COUNT(*) FROM `rp_same` FINAL WHERE `n` = 3 OR `n` = 4")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(10);
        pend_ok && same_ok
    });
    assert!(
        !h.is_finished(),
        "mirror stopped unexpectedly during RENAME COLUMN with pending/same-tx rows"
    );

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `rp_pend` FINAL WHERE `b` IS NULL"),
        0,
        "rp_pend.b must have 0 NULLs (pending pre-rename batch must be written before the rename)"
    );
    let pend_rows = db
        .query("SELECT `id`, `b`, `n` FROM `rp_pend` FINAL")
        .unwrap();
    assert_eq!(pend_rows.rows.len(), 50);
    for row in &pend_rows.rows {
        let id = row[0].as_i64().unwrap();
        let expected = id * 10 + if id <= 5 { 1 } else { 0 };
        assert_eq!(row[1].as_i64(), Some(expected), "rp_pend.b mismatch for id={id}");
    }

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `rp_same` FINAL WHERE `b` IS NULL"),
        0,
        "rp_same.b must have 0 NULLs (same-tx pre-rename rows must be rewritten to `b`)"
    );
    let expected_toast = "s".repeat(5000);
    let same_rows = db
        .query("SELECT `id`, `b`, `n` FROM `rp_same` FINAL")
        .unwrap();
    assert_eq!(same_rows.rows.len(), 50);
    for row in &same_rows.rows {
        let id = row[0].as_i64().unwrap();
        assert_eq!(
            row[1].as_str(),
            Some(expected_toast.as_str()),
            "rp_same.b mismatch for id={id}"
        );
        let expected_n = if id <= 5 {
            3
        } else if id > 45 {
            4
        } else {
            0
        };
        assert_eq!(row[2].as_i64(), Some(expected_n), "rp_same.n mismatch for id={id}");
    }

    sd.store(true, Ordering::Release);
    h.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_rename_buffered_batch_race_and_legacy_checkpoint_upgrade() {
    let dir = temp_dir("rename_race_and_upgrade");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        if std::env::var("TDB_REQUIRE_LIVE_PG").as_deref() == Ok("1") {
            panic!("TDB_REQUIRE_LIVE_PG=1 is set but local postgres/initdb binaries are unavailable");
        }
        eprintln!("SKIPPING rename_race_and_upgrade: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE r_race(id int PRIMARY KEY, a int, n int);
        INSERT INTO r_race SELECT g, g * 10, 0 FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_ren_race FOR TABLE r_race;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_ren_race.pgcd");

    let make_cfg = |flush_iv: Duration| {
        let mut cfg = PgMirrorConfig::new(
            "127.0.0.1",
            pg.port,
            "postgres",
            &pg.user,
            &pg.password,
            "slot_ren_race",
            "p_ren_race",
            &ck_path,
        );
        cfg.pg_tls_mode = PgTlsMode::Disable;
        cfg.network_policy = NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        };
        cfg.tables = vec!["public.r_race".into()];
        cfg.compat_columns = PgCdcCompatColumns::PeerDb;
        cfg.flush_interval = flush_iv;
        cfg.status_interval = Duration::from_millis(250);
        cfg
    };

    // Phase 1: Large 60s flush window — UPDATE, RENAME COLUMN a -> b, UPDATE inside one window!
    let runner1 = Arc::new(PgMirrorRunner::new(make_cfg(Duration::from_secs(60)), sink.clone()).unwrap());
    let metrics1 = runner1.metrics();
    let shutdown1 = Arc::new(AtomicBool::new(false));
    let r1 = Arc::clone(&runner1);
    let s1 = Arc::clone(&shutdown1);
    let h1 = thread::spawn(move || r1.run_until_shutdown(s1));
    wait_until(Duration::from_secs(20), "phase1 snapshot complete", || {
        metrics1.snapshot_complete.load(Ordering::Acquire)
    });

    // Execute UPDATE, RENAME COLUMN a -> b, and post-rename UPDATE as separate committed
    // transactions back-to-back inside the 60s flush window!
    pg.exec_sql("UPDATE r_race SET a = 777 WHERE id = 5;");
    pg.exec_sql("ALTER TABLE r_race RENAME COLUMN a TO b;");
    pg.exec_sql("UPDATE r_race SET n = 9 WHERE id = 1;");
    wait_until(Duration::from_secs(15), "phase1 rename applied", || {
        metrics1.schema_evolutions_total.load(Ordering::Acquire) >= 1
    });
    thread::sleep(Duration::from_millis(250));
    shutdown1.store(true, Ordering::Release);
    h1.join().unwrap().unwrap();

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `r_race` FINAL WHERE `b` IS NULL"),
        0,
        "pre-rename buffered UPDATE must not produce NULL in renamed column b"
    );
    assert_eq!(
        query_i64(&db, "SELECT `b` FROM `r_race` FINAL WHERE id = 5"),
        777,
        "pre-rename buffered UPDATE value 777 must be preserved in column b"
    );

    // Phase 2: Strip `table_column_ddl` from checkpoint to simulate upgrading a legacy pre-attnum
    // checkpoint, restart mirror (which must backfill attnums), then RENAME COLUMN b -> c!
    let mut ck = PgMirrorCheckpoint::load(&ck_path, None, None)
        .unwrap()
        .expect("checkpoint exists");
    ck.table_column_ddl.clear();
    ck.save(&ck_path, None, None).unwrap();

    let runner2 = Arc::new(PgMirrorRunner::new(make_cfg(Duration::from_millis(50)), sink).unwrap());
    let metrics2 = runner2.metrics();
    let shutdown2 = Arc::new(AtomicBool::new(false));
    let r2 = Arc::clone(&runner2);
    let s2 = Arc::clone(&shutdown2);
    let h2 = thread::spawn(move || r2.run_until_shutdown(s2));
    wait_until(Duration::from_secs(15), "phase2 streaming ready", || {
        metrics2.ready.load(Ordering::Acquire)
    });

    pg.exec_sql(
        r#"
        ALTER TABLE r_race RENAME COLUMN b TO c;
        UPDATE r_race SET n = 10 WHERE id = 1;
        "#,
    );
    wait_until(Duration::from_secs(15), "phase2 rename applied after legacy upgrade", || {
        metrics2.schema_evolutions_total.load(Ordering::Acquire) >= 1
            && query_i64(&db, "SELECT `n` FROM `r_race` FINAL WHERE id = 1") == 10
    });
    shutdown2.store(true, Ordering::Release);
    h2.join().unwrap().unwrap();

    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `r_race` FINAL WHERE `c` IS NULL"),
        0,
        "upgraded legacy checkpoint must preserve all values across RENAME COLUMN b -> c"
    );
    assert_eq!(
        query_i64(&db, "SELECT `c` FROM `r_race` FINAL WHERE id = 5"),
        777
    );
    let _ = fs::remove_dir_all(&dir);
}

/// TRA-94: when the post-rename `Relation` arrives while the same in-flight transaction has
/// already spilled rows for that table to disk, those rows carry the old column name and cannot be
/// rewritten. The mirror must stop with the explicit spilled-rows error before the destination
/// column is renamed, and nothing from that transaction may be applied.
#[test]
fn test_tra94_live_pg_rename_refused_when_same_tx_rows_spilled() {
    let dir = temp_dir("spill_refusal");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING tra94 (spill_refusal): local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE rs_spill(id int PRIMARY KEY, a int, n int);
        INSERT INTO rs_spill SELECT g, g * 10, 0 FROM generate_series(1, 20) g;
        CREATE PUBLICATION p_tra94_spill FOR TABLE rs_spill;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let sink = Arc::new(LocalTrajectDbSink::new(Arc::clone(&db)));
    let ck_path = dir.join("slot_tra94_spill.pgcd");
    let mut cfg = make_mirror_cfg(
        &pg,
        "slot_tra94_spill",
        "p_tra94_spill",
        &ck_path,
        &["public.rs_spill"],
        Duration::from_millis(50),
    );
    // Every buffered op of a transaction spills to disk.
    cfg.tx_spill_threshold_bytes = Some(1);

    let runner = Arc::new(PgMirrorRunner::new(cfg, sink).unwrap());
    let metrics = runner.metrics();
    let sd = Arc::new(AtomicBool::new(false));
    let r = Arc::clone(&runner);
    let s = Arc::clone(&sd);
    let h = thread::spawn(move || r.run_until_shutdown(s));
    wait_until(Duration::from_secs(20), "initial snapshot complete", || {
        metrics.snapshot_complete.load(Ordering::Acquire)
    });

    // A pre-rename transaction, so this session has already sent the `(id, a, n)` Relation.
    let tx0 = metrics.tx_committed_total.load(Ordering::Acquire);
    pg.exec_sql("UPDATE rs_spill SET n = 0 WHERE id = 1;");
    wait_until(Duration::from_secs(15), "pre-rename transaction mirrored", || {
        metrics.tx_committed_total.load(Ordering::Acquire) > tx0
    });
    let spills_before = metrics.tx_spills_total.load(Ordering::Acquire);

    // DML before the ALTER spills; the DML after it makes pgoutput send the `(id, b, n)` Relation
    // inside the same transaction, while the spilled rows are still in flight.
    pg.exec_sql(
        "BEGIN; \
         UPDATE rs_spill SET n = 1 WHERE id <= 5; \
         ALTER TABLE rs_spill RENAME COLUMN a TO b; \
         UPDATE rs_spill SET n = 2 WHERE id <= 5; \
         COMMIT;",
    );

    wait_until(
        Duration::from_secs(30),
        "mirror stops on the rename over spilled rows",
        || h.is_finished(),
    );
    let err = h
        .join()
        .unwrap()
        .expect_err("a rename over spilled rows must stop the mirror with an error");
    let msg = err.to_string();
    assert!(msg.contains("RENAME COLUMN"), "unexpected error: {msg}");
    assert!(msg.contains("public.rs_spill"), "unexpected error: {msg}");
    assert!(msg.contains("spilled rows"), "unexpected error: {msg}");
    assert!(msg.contains("NOT renamed"), "unexpected error: {msg}");
    assert!(
        metrics.tx_spills_total.load(Ordering::Acquire) > spills_before,
        "the renaming transaction must have spilled to disk"
    );

    // The destination column was not renamed and keeps every pre-rename value.
    let desc = db
        .query("DESCRIBE TABLE rs_spill")
        .expect("DESCRIBE rs_spill");
    let col_names: Vec<String> = desc
        .rows
        .iter()
        .map(|r| r[0].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        col_names.iter().any(|c| c == "a"),
        "destination column `a` must still exist: {col_names:?}"
    );
    assert!(
        !col_names.iter().any(|c| c == "b"),
        "destination must not have a column `b`: {col_names:?}"
    );
    let rows = db
        .query("SELECT `id`, `a`, `n` FROM `rs_spill` FINAL")
        .unwrap();
    assert_eq!(rows.rows.len(), 20);
    for row in &rows.rows {
        let id = row[0].as_i64().unwrap();
        assert_eq!(row[1].as_i64(), Some(id * 10), "rs_spill.a mismatch for id={id}");
        assert_eq!(
            row[2].as_i64(),
            Some(0),
            "no op of the refused transaction may be applied (id={id})"
        );
    }

    // The checkpoint still tracks the old column name.
    let ck = PgMirrorCheckpoint::load(&ck_path, None, None)
        .unwrap()
        .expect("checkpoint exists");
    let meta = ck
        .tables
        .get("public.rs_spill")
        .expect("public.rs_spill tracked in checkpoint");
    assert!(meta.columns.iter().any(|(c, _, _)| c == "a"));
    assert!(!meta.columns.iter().any(|(c, _, _)| c == "b"));
    let _ = fs::remove_dir_all(&dir);
}
