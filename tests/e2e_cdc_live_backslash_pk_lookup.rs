//! Regression & Live-PostgreSQL tests:
//! pg-mirror HTTP sink backslash escaping in text PK lookups + PK-mismatch guard.

use std::collections::BTreeMap;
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
use trajectdb::error::DbError;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::server::http::spawn_server;
use trajectdb::storage::custom_tables::CustomRow;
use trajectdb::streaming::pg_cdc::{
    LocalTrajectDbSink, PgCdcCompatColumns, PgCdcSink, PgMirrorConfig, PgMirrorRunner, PgTlsMode,
    RemoteHttpTrajectDbSink,
};
use trajectdb::streaming::NetworkEndpointPolicy;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "tdb_tra250_{label}_{}_{}_{}",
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
        let initdb = find_pg_bin("initdb");
        let postgres = find_pg_bin("postgres");
        let psql = find_pg_bin("psql");
        let (Some(initdb), Some(postgres), Some(psql)) = (initdb, postgres, psql) else {
            if require_live_pg() {
                panic!(
                    "TDB_REQUIRE_LIVE_PG=1 is set but PostgreSQL server binaries (initdb/postgres/psql) were not found"
                );
            }
            return None;
        };

        let pgdata = root.join("pgdata");
        let pwfile = root.join("pgpass.txt");
        let password = "pg_tra250_pw_42".to_string();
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

fn http_post_sql(addr: &str, sql: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect http");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        sql.len(),
        sql
    );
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

#[test]
fn test_http_and_local_sink_backslash_pk_lookup() {
    let dir = temp_dir("http_lookup");
    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let http_srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 2).unwrap();
    let target_url = format!("http://{}", http_srv.addr);

    let http_sink = RemoteHttpTrajectDbSink::from_url(
        &target_url,
        None,
        None,
        None,
        NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        },
    )
    .unwrap();
    let local_sink = LocalTrajectDbSink::new(Arc::clone(&db));

    http_sink
        .execute_ddl(
            "CREATE TABLE IF NOT EXISTS `docs` (\
             `path` String, \
             `body` String, \
             `views` Int64, \
             `_peerdb_version` Int64\
             ) ENGINE = ReplacingMergeTree(_peerdb_version) ORDER BY (`path`)",
        )
        .unwrap();

    let cases: Vec<(&str, &str)> = vec![
        (r"C:\temp\new.txt", "body_win_path"),
        (r"dir\", "body_trailing_bs"),
        (r"a\b", "body_single_bs"),
        (r"a\\b", "body_double_bs"),
        ("it's", "body_apostrophe"),
        (r"x\'y", "body_bs_quote"),
        ("readme", "body_plain"),
    ];

    let rows: Vec<CustomRow> = cases
        .iter()
        .enumerate()
        .map(|(idx, (k, b))| {
            let mut r = BTreeMap::new();
            r.insert("path".into(), JsonValue::String((*k).into()));
            r.insert("body".into(), JsonValue::String((*b).into()));
            r.insert("views".into(), JsonValue::Int(0));
            r.insert("_peerdb_version".into(), JsonValue::Int(idx as i64 + 1));
            r
        })
        .collect();
    http_sink.insert_rows("docs", rows, "tra250-seed").unwrap();

    for (key, expected_body) in &cases {
        let http_row = http_sink
            .fetch_latest_row_by_pk("docs", &[("path".into(), JsonValue::String((*key).into()))])
            .unwrap_or_else(|e| panic!("HTTP lookup failed for key {key:?}: {e}"))
            .unwrap_or_else(|| panic!("HTTP lookup returned None for key {key:?}"));
        assert_eq!(
            http_row.get("path").and_then(|v| v.as_str()),
            Some(*key),
            "HTTP lookup returned wrong PK for {key:?}"
        );
        assert_eq!(
            http_row.get("body").and_then(|v| v.as_str()),
            Some(*expected_body),
            "HTTP lookup returned wrong body for {key:?}"
        );

        let local_row = local_sink
            .fetch_latest_row_by_pk("docs", &[("path".into(), JsonValue::String((*key).into()))])
            .unwrap_or_else(|e| panic!("local lookup failed for key {key:?}: {e}"))
            .unwrap_or_else(|| panic!("local lookup returned None for key {key:?}"));
        assert_eq!(
            local_row.get("path").and_then(|v| v.as_str()),
            Some(*key),
            "local lookup returned wrong PK for {key:?}"
        );
        assert_eq!(
            local_row.get("body").and_then(|v| v.as_str()),
            Some(*expected_body),
            "local lookup returned wrong body for {key:?}"
        );
    }

    // Positive control: ClickHouse backslash-escape decoding on `/` is preserved.
    let (status, body) = http_post_sql(
        &http_srv.addr.to_string(),
        r"SELECT count() FROM docs WHERE path = 'C:\\temp\\new.txt'",
    );
    assert_eq!(status, 200, "unexpected HTTP status: {status}, body={body}");
    assert_eq!(body.trim(), "1", "expected TRA-21 ClickHouse escape query to return 1");

    drop(http_srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pk_mismatch_returns_error() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_buf = [0u8; 4096];
            let _ = s.read(&mut req_buf);
            // Return a row with PK "a\b" even though caller asked for "a\\b".
            let body = "{\"path\":\"a\\\\b\",\"body\":\"wrong_row_body\"}\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes());
            let _ = s.flush();
        }
    });

    let sink = RemoteHttpTrajectDbSink::from_url(
        &format!("http://127.0.0.1:{port}"),
        None,
        None,
        None,
        NetworkEndpointPolicy {
            allow_private_endpoints_for_test: true,
        },
    )
    .unwrap();

    let err = sink
        .fetch_latest_row_by_pk("docs", &[("path".into(), JsonValue::String(r"a\\b".into()))])
        .expect_err("mismatched PK row must return Err instead of hydrating");
    assert!(
        matches!(err, DbError::Corruption(_)),
        "expected DbError::Corruption on PK mismatch, got {err:?}"
    );
    srv.join().unwrap();
}

#[test]
fn test_live_pg_toast_update_backslash_pks() {
    let dir = temp_dir("live_pg_toast");
    let Some(pg) = LivePostgresGuard::try_spawn(&dir) else {
        eprintln!("SKIPPING test_live_pg_toast_update_backslash_pks: local postgres unavailable");
        let _ = fs::remove_dir_all(&dir);
        return;
    };

    pg.exec_sql(
        r#"
        CREATE TABLE docs (path text PRIMARY KEY, body text, views int);
        ALTER TABLE docs ALTER COLUMN body SET STORAGE EXTERNAL;
        INSERT INTO docs VALUES
            ('C:\temp\new.txt', repeat('x', 5000), 0),
            ('dir\', repeat('d', 5000), 0),
            ('a\b', repeat('y', 5000), 0),
            ('a\\b', repeat('z', 5000), 0),
            ('readme', repeat('r', 5000), 0);
        CREATE PUBLICATION p_tra250 FOR TABLE docs;
        "#,
    );

    let db = Arc::new(TrajectDb::open(DbConfig::new(dir.join("tdb"))).unwrap());
    let http_srv = spawn_server(db.as_ref().clone(), "127.0.0.1:0", 4).unwrap();
    let target_url = format!("http://{}", http_srv.addr);

    let mut cfg = PgMirrorConfig::new(
        "127.0.0.1",
        pg.port,
        "postgres",
        &pg.user,
        &pg.password,
        "slot_tra250",
        "p_tra250",
        dir.join("slot_tra250.pgcd"),
    );
    cfg.pg_tls_mode = PgTlsMode::Disable;
    cfg.network_policy = NetworkEndpointPolicy {
        allow_private_endpoints_for_test: true,
    };
    cfg.tables = vec!["public.docs".into()];
    cfg.compat_columns = PgCdcCompatColumns::PeerDb;
    cfg.flush_interval = Duration::from_millis(50);
    cfg.status_interval = Duration::from_millis(250);

    let sink = Arc::new(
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

    // Update non-TOAST column on each backslash/plain PK row so PG sends unchanged-TOAST ('u') for body.
    pg.exec_sql(
        r#"
        UPDATE docs SET views = 1 WHERE path = 'C:\temp\new.txt';
        UPDATE docs SET views = 1 WHERE path = 'dir\';
        UPDATE docs SET views = 1 WHERE path = 'a\\b';
        UPDATE docs SET views = 1 WHERE path = 'readme';
        "#,
    );

    wait_until(Duration::from_secs(20), "4 updated rows replicated", || {
        if handle.is_finished() {
            return true;
        }
        db.query("SELECT COUNT(*) FROM `docs` FINAL WHERE `views` = 1")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row.first()).and_then(|v| v.as_i64()))
            == Some(4)
    });

    assert!(
        !handle.is_finished(),
        "pg-mirror exited unexpectedly during backslash-PK TOAST updates"
    );

    let res = db
        .query("SELECT `path`, `views`, `body` FROM `docs` FINAL")
        .unwrap();
    let mut got: BTreeMap<String, (i64, String)> = BTreeMap::new();
    for row in &res.rows {
        let p = row[0].as_str().unwrap().to_string();
        let v = row[1].as_i64().unwrap();
        let b = row[2].as_str().unwrap().to_string();
        got.insert(p, (v, b));
    }

    assert_eq!(got.len(), 5);
    assert_eq!(got[r"C:\temp\new.txt"].0, 1);
    assert_eq!(got[r"C:\temp\new.txt"].1, "x".repeat(5000));
    assert_eq!(got[r"dir\"].0, 1);
    assert_eq!(got[r"dir\"].1, "d".repeat(5000));
    assert_eq!(got[r"a\b"].0, 0);
    assert_eq!(got[r"a\b"].1, "y".repeat(5000));
    assert_eq!(got[r"a\\b"].0, 1);
    assert_eq!(got[r"a\\b"].1, "z".repeat(5000));
    assert_eq!(got["readme"].0, 1);
    assert_eq!(got["readme"].1, "r".repeat(5000));

    wait_until(Duration::from_secs(10), "confirmed_flush_lsn advances", || {
        metrics.confirmed_flush_lsn.load(Ordering::Acquire) > lsn_before
    });

    shutdown.store(true, Ordering::Release);
    handle.join().unwrap().unwrap();
    drop(http_srv);
    let _ = fs::remove_dir_all(&dir);
}
