//! Live-PostgreSQL regression tests:
//! Tables with BOTH a PRIMARY KEY and `REPLICA IDENTITY USING INDEX` on a different unique index,
//! plus runtime `ALTER TABLE ... REPLICA IDENTITY USING INDEX` key-mismatch detection.

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcCompatColumns, PgMirrorConfig, PgMirrorRunner, PgTlsMode,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra254_{label}_{}_{}_{}",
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
        let password = "pg_tra254_pw_42".to_string();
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

#[test]
fn test_live_pg_pk_plus_replica_identity_using_index() {
    let dir = temp_dir("ri_index");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING test_live_pg_pk_plus_replica_identity_using_index: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE r(id bigint PRIMARY KEY, tenant_id int NOT NULL, ext_id text NOT NULL, v text);
        CREATE UNIQUE INDEX r_nat ON r(tenant_id, ext_id);
        ALTER TABLE r REPLICA IDENTITY USING INDEX r_nat;

        CREATE TABLE o(id bigint PRIMARY KEY, v text);

        CREATE TABLE nopk(tenant_id int NOT NULL, ext_id text NOT NULL, v text);
        CREATE UNIQUE INDEX nopk_nat ON nopk(tenant_id, ext_id);
        ALTER TABLE nopk REPLICA IDENTITY USING INDEX nopk_nat;

        INSERT INTO r SELECT g, 1, g::text, 'x' FROM generate_series(1, 20) g;
        INSERT INTO nopk VALUES (1, 'a', 'v1'), (1, 'b', 'v2');
        CREATE PUBLICATION p_tra254 FOR TABLE r, o, nopk;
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
        "slot_tra254",
        "p_tra254",
        dir.join("slot_tra254.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.r".into(), "public.o".into(), "public.nopk".into()];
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
    let lsn_before = metrics.confirmed_flush_lsn.load(Ordering::Acquire);

    // Checks 1-4 + Positive control (nopk DELETE & o INSERT):
    pg.exec_sql(
        r#"
        DELETE FROM r WHERE id = 5;
        UPDATE r SET ext_id = 'x6' WHERE id = 6;
        UPDATE r SET id = 1000 WHERE id = 7;
        DELETE FROM nopk WHERE ext_id = 'a';
        INSERT INTO o VALUES (1, 'a');
        "#,
    );

    wait_until(Duration::from_secs(20), "post-DML replicated", || {
        if handle.is_finished() {
            return true;
        }
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `o` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 1",
        ) == 1
    });

    assert!(
        !handle.is_finished(),
        "pg-mirror exited unexpectedly on PK + REPLICA IDENTITY USING INDEX DML"
    );

    // Check 1: 19 live rows in r, no row for id=5
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `r` FINAL WHERE `_peerdb_is_deleted` = 0"),
        19
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `r` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 5"
        ),
        0
    );

    // Check 2: exactly 1 live row for id=6 with ext_id='x6'
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `r` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 6"
        ),
        1
    );
    let r6 = db
        .query("SELECT `ext_id` FROM `r` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 6")
        .unwrap();
    assert_eq!(r6.rows[0][0].as_str(), Some("x6"));

    // Check 3: live row for id=1000 and NONE for id=7
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `r` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 1000"
        ),
        1
    );
    assert_eq!(
        query_i64(
            &db,
            "SELECT COUNT(*) FROM `r` FINAL WHERE `_peerdb_is_deleted` = 0 AND `id` = 7"
        ),
        0
    );

    // Positive control: nopk DELETE worked
    assert_eq!(
        query_i64(&db, "SELECT COUNT(*) FROM `nopk` FINAL WHERE `_peerdb_is_deleted` = 0"),
        1
    );

    wait_until(Duration::from_secs(10), "confirmed_flush_lsn advances", || {
        metrics.confirmed_flush_lsn.load(Ordering::Acquire) > lsn_before
    });

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_live_pg_post_bootstrap_replica_identity_change_fails_with_key_mismatch() {
    let dir = temp_dir("ri_change");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING test_tra254_live_pg_post_bootstrap_replica_identity_change: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE r(id bigint PRIMARY KEY, tenant_id int NOT NULL, ext_id text NOT NULL, v text);
        CREATE UNIQUE INDEX r_nat ON r(tenant_id, ext_id);
        INSERT INTO r VALUES (1, 1, 'e1', 'x'), (2, 1, 'e2', 'x');
        CREATE PUBLICATION p_tra254_chg FOR TABLE r;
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
        "slot_tra254_chg",
        "p_tra254_chg",
        dir.join("slot_tra254_chg.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.r".into()];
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

    // Change replica identity AFTER bootstrap, then DELETE.
    pg.exec_sql(
        r#"
        ALTER TABLE r REPLICA IDENTITY USING INDEX r_nat;
        DELETE FROM r WHERE id = 1;
        "#,
    );

    wait_until(Duration::from_secs(15), "mirror exits on replica identity mismatch", || {
        handle.is_finished()
    });
    let err = handle
        .join()
        .unwrap()
        .expect_err("post-bootstrap replica identity change must fail closed");
    let msg = err.to_string();
    assert!(
        matches!(err, DbError::InvalidArgument(_)),
        "expected InvalidArgument, got {err:?}"
    );
    assert!(
        msg.contains("replica identity key mismatch"),
        "error must name the key mismatch instead of misleading NULL-PK message, got: {msg}"
    );
    assert!(
        !msg.contains("is NULL in pgoutput tuple"),
        "must not fail with misleading NULL-PK message, got: {msg}"
    );
    let _ = fs::remove_dir_all(&dir);
}
